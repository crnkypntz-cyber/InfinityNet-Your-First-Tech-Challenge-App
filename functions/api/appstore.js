// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/appstore
// File: functions/api/appstore.js
// Shared HTML Tool App Store: any team can publish encrypted HTML tools;
// team ADMINs can install any published tool directly onto their team's
// dashboard (copies encrypted into team_widgets).
// ============================================================================

import {
    json,
    methodNotAllowed,
    readJson,
    mapDbError,
    cleanColor,
    checkRuntimeConfig,
    getAesKeys,
    encryptField,
    tryDecryptField,
    resolveUsername,
    ensureModuleTables,
    requireAuth,
    writeAuditLog
} from '../_lib/shared.js';

const ALLOWED_CATEGORIES = new Set(['TOOL', 'TIMER', 'SCORE', 'CHECKLIST', 'FRC', 'FTC', 'CUSTOM']);
const STORE_AAD = 'appstore:global';
const MAX_STORE_JSON_BYTES = 5_242_880; // 5 MB

function mapListingToWidgetCategory(category) {
    return ['TOOL', 'TIMER', 'SCORE', 'CHECKLIST', 'CUSTOM'].includes(category) ? category : 'TOOL';
}

async function handleGet(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const { keysByVersion } = await getAesKeys(env);
    const { results } = await env.DB.prepare(
        `SELECT a.*, u.username AS pub_username, u.username_ciphertext AS pub_ct, t.name AS team_name
         FROM app_store_listings a
         JOIN users u ON u.id = a.publisher_user_id
         JOIN teams t ON t.id = a.publisher_group_id
         ORDER BY a.installs DESC, a.id DESC
         LIMIT 60`
    ).all();

    const teamWidgetsRes = await env.DB.prepare(
        `SELECT id, title, category FROM team_widgets WHERE group_id = ?`
    ).bind(session.group_id).all();
    const teamWidgets = teamWidgetsRes.results || [];
    const widgetIdSet = new Set(teamWidgets.map((w) => Number(w.id)));

    const installsRes = await env.DB.prepare(
        `SELECT listing_id, widget_id FROM team_app_installs WHERE group_id = ?`
    ).bind(session.group_id).all();
    const trackedByListing = new Map();
    for (const row of installsRes.results || []) {
        const wid = Number(row.widget_id);
        if (!widgetIdSet.has(wid)) continue;
        const lid = Number(row.listing_id);
        if (!trackedByListing.has(lid)) trackedByListing.set(lid, []);
        trackedByListing.get(lid).push(wid);
    }

    const legacyByKey = new Map();
    for (const w of teamWidgets) {
        const key = `${String(w.title || '').trim().toLowerCase()}::${String(w.category || 'TOOL').trim().toUpperCase()}`;
        if (!legacyByKey.has(key)) legacyByKey.set(key, []);
        legacyByKey.get(key).push(Number(w.id));
    }

    const listings = await Promise.all((results || []).map(async (r) => {
        const title = await tryDecryptField(r.title_ciphertext, keysByVersion, STORE_AAD, '');
        const widgetCat = mapListingToWidgetCategory(r.category);
        const trackedIds = trackedByListing.get(Number(r.id)) || [];
        const legacyKey = `${title.trim().toLowerCase()}::${widgetCat}`;
        const legacyIds = trackedIds.length ? [] : (legacyByKey.get(legacyKey) || []);
        const installedWidgetIds = trackedIds.length ? trackedIds : legacyIds;
        const canUnpublish =
            (r.publisher_group_id === session.group_id && session.role === 'ADMIN') ||
            Number(r.publisher_user_id) === Number(session.user_id);

        return {
            id: r.id,
            publisher_group_id: r.publisher_group_id,
            publisher_user_id: r.publisher_user_id,
            publisher_team: r.team_name,
            publisher_username: await resolveUsername(r.publisher_group_id, r.pub_username, r.pub_ct, keysByVersion),
            title,
            description: await tryDecryptField(r.description_ciphertext, keysByVersion, STORE_AAD, ''),
            html: await tryDecryptField(r.html_ciphertext, keysByVersion, STORE_AAD, ''),
            category: r.category,
            accent: r.accent,
            installs: Number(r.installs || 0),
            is_owner: r.publisher_group_id === session.group_id,
            can_unpublish: canUnpublish,
            is_installed: installedWidgetIds.length > 0,
            installed_widget_ids: installedWidgetIds,
            created_at: r.created_at,
            updated_at: r.updated_at
        };
    }));

    return json({
        listings,
        is_admin: session.role === 'ADMIN',
        can_uninstall: session.role === 'ADMIN' || session.role === 'CAPTAIN'
    });
}

async function handlePost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, MAX_STORE_JSON_BYTES);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });
    const action = String(parsed.data.action || 'publish').trim();
    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);

    if (action === 'install') {
        if (session.role !== 'ADMIN') {
            return json({ error: 'Only team ADMINs can install App Store tools onto the team dashboard.' }, { status: 403 });
        }
        const listingId = Number(parsed.data.listing_id);
        if (!Number.isInteger(listingId) || listingId <= 0) {
            return json({ error: 'Invalid listing_id.' }, { status: 400 });
        }
        const item = await env.DB.prepare(`SELECT * FROM app_store_listings WHERE id = ?`).bind(listingId).first();
        if (!item) return json({ error: 'App Store listing not found.' }, { status: 404 });

        const force = Boolean(parsed.data.force);
        if (!force) {
            const existingInstall = await env.DB.prepare(
                `SELECT i.widget_id FROM team_app_installs i
                 JOIN team_widgets w ON w.id = i.widget_id AND w.group_id = i.group_id
                 WHERE i.group_id = ? AND i.listing_id = ? LIMIT 1`
            ).bind(session.group_id, listingId).first();
            if (existingInstall) {
                return json({ error: 'This app is already installed on your team dashboard.', already_installed: true, widget_id: existingInstall.widget_id }, { status: 409 });
            }
        }

        const title = (await tryDecryptField(item.title_ciphertext, keysByVersion, STORE_AAD, 'Installed App')).slice(0, 80);
        const description = (await tryDecryptField(item.description_ciphertext, keysByVersion, STORE_AAD, '')).slice(0, 200);
        const html = await tryDecryptField(item.html_ciphertext, keysByVersion, STORE_AAD, '');
        const widgetCat = mapListingToWidgetCategory(item.category);
        const teamHtmlCt = await encryptField(html, activeAesKey, { keyVersion: activeVersion, aad: `wg:${session.group_id}` });

        const ins = await env.DB.prepare(
            `INSERT INTO team_widgets (group_id, title, description, category, accent, html_ciphertext, author_user_id, encryption_key_version)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        ).bind(session.group_id, title, description, widgetCat, item.accent || '#10b981', teamHtmlCt, session.user_id, activeVersion).run();

        const widgetId = Number(ins.meta?.last_row_id);
        await env.DB.batch([
            env.DB.prepare(
                `INSERT OR REPLACE INTO team_app_installs (group_id, listing_id, widget_id, installed_by_user_id)
                 VALUES (?, ?, ?, ?)`
            ).bind(session.group_id, listingId, widgetId, session.user_id),
            env.DB.prepare(
                `UPDATE app_store_listings SET installs = installs + 1 WHERE id = ?`
            ).bind(listingId)
        ]);

        await writeAuditLog(env, session, 'app_installed', `@${session.username} installed "${title}" from App Store.`);

        return json({
            ok: true,
            listing_id: listingId,
            widget: {
                id: widgetId,
                title,
                description,
                category: widgetCat,
                accent: item.accent || '#10b981',
                html
            }
        }, { status: 201 });
    }

    if (action === 'uninstall') {
        if (session.role !== 'ADMIN' && session.role !== 'CAPTAIN') {
            return json({ error: 'Only team ADMINs or CAPTAINs can uninstall apps from the team dashboard.' }, { status: 403 });
        }
        const listingId = Number(parsed.data.listing_id);
        if (!Number.isInteger(listingId) || listingId <= 0) {
            return json({ error: 'Invalid listing_id.' }, { status: 400 });
        }

        const trackedRes = await env.DB.prepare(
            `SELECT widget_id FROM team_app_installs WHERE group_id = ? AND listing_id = ?`
        ).bind(session.group_id, listingId).all();
        let targetIds = (trackedRes.results || []).map((r) => Number(r.widget_id)).filter((n) => n > 0);

        if (!targetIds.length) {
            // Fallback for legacy apps installed before team_app_installs existed (only if not owned as custom widget)
            const item = await env.DB.prepare(`SELECT title_ciphertext, category FROM app_store_listings WHERE id = ?`).bind(listingId).first();
            if (item) {
                const title = (await tryDecryptField(item.title_ciphertext, keysByVersion, STORE_AAD, '')).trim();
                const widgetCat = mapListingToWidgetCategory(item.category);
                if (title) {
                    const legacyRes = await env.DB.prepare(
                        `SELECT id FROM team_widgets WHERE group_id = ? AND LOWER(TRIM(title)) = LOWER(TRIM(?)) AND UPPER(TRIM(category)) = ?`
                    ).bind(session.group_id, title, widgetCat).all();
                    targetIds = (legacyRes.results || []).map((r) => Number(r.id)).filter((n) => n > 0);
                }
            }
        }

        const stmts = targetIds.map((wid) =>
            env.DB.prepare(`DELETE FROM team_widgets WHERE id = ? AND group_id = ?`).bind(wid, session.group_id)
        );
        stmts.push(
            env.DB.prepare(`DELETE FROM team_app_installs WHERE group_id = ? AND listing_id = ?`).bind(session.group_id, listingId)
        );
        if (targetIds.length > 0) {
            stmts.push(
                env.DB.prepare(
                    `UPDATE app_store_listings SET installs = CASE WHEN installs > ? THEN installs - ? ELSE 0 END WHERE id = ?`
                ).bind(targetIds.length, targetIds.length, listingId)
            );
        }
        await env.DB.batch(stmts);
        await writeAuditLog(env, session, 'app_uninstalled', `@${session.username} uninstalled App Store listing #${listingId} (${targetIds.length} widget${targetIds.length === 1 ? '' : 's'}).`);

        return json({
            ok: true,
            listing_id: listingId,
            removed_widget_ids: targetIds,
            removed_count: targetIds.length
        });
    }

    if (action === 'update') {
        const listingId = Number(parsed.data.listing_id ?? parsed.data.id);
        if (!Number.isInteger(listingId) || listingId <= 0) {
            return json({ error: 'Invalid listing_id.' }, { status: 400 });
        }
        const row = await env.DB.prepare(`SELECT * FROM app_store_listings WHERE id = ?`).bind(listingId).first();
        if (!row) return json({ error: 'Listing not found.' }, { status: 404 });
        const canUpdate = (row.publisher_group_id === session.group_id && session.role === 'ADMIN') ||
            Number(row.publisher_user_id) === Number(session.user_id);
        if (!canUpdate) {
            return json({ error: 'Only the publisher or their team ADMIN can update this listing.' }, { status: 403 });
        }

        const title = parsed.data.title !== undefined
            ? String(parsed.data.title || '').trim().slice(0, 80)
            : await tryDecryptField(row.title_ciphertext, keysByVersion, STORE_AAD, '');
        if (!title) return json({ error: 'Tool title is required.' }, { status: 400 });
        const description = parsed.data.description !== undefined
            ? String(parsed.data.description || '').trim().slice(0, 200)
            : await tryDecryptField(row.description_ciphertext, keysByVersion, STORE_AAD, '');
        const html = parsed.data.html !== undefined
            ? (typeof parsed.data.html === 'string' ? parsed.data.html : '')
            : await tryDecryptField(row.html_ciphertext, keysByVersion, STORE_AAD, '');
        if (!html.trim()) return json({ error: 'HTML code is required.' }, { status: 400 });
        const catCandidate = parsed.data.category !== undefined
            ? String(parsed.data.category || 'TOOL').trim().toUpperCase()
            : row.category;
        const category = ALLOWED_CATEGORIES.has(catCandidate) ? catCandidate : row.category;
        const accent = parsed.data.accent !== undefined ? cleanColor(parsed.data.accent, row.accent || '#10b981') : row.accent;

        const [titleCt, descCt, htmlCt] = await Promise.all([
            encryptField(title, activeAesKey, { keyVersion: activeVersion, aad: STORE_AAD }),
            encryptField(description, activeAesKey, { keyVersion: activeVersion, aad: STORE_AAD }),
            encryptField(html, activeAesKey, { keyVersion: activeVersion, aad: STORE_AAD })
        ]);

        await env.DB.prepare(
            `UPDATE app_store_listings
             SET title_ciphertext = ?, description_ciphertext = ?, html_ciphertext = ?,
                 category = ?, accent = ?, encryption_key_version = ?,
                 updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = ?`
        ).bind(titleCt, descCt, htmlCt, category, accent, activeVersion, listingId).run();

        return json({ ok: true, id: listingId });
    }

    // Default: publish new HTML tool to the App Store
    const title = String(parsed.data.title || '').trim().slice(0, 80);
    if (!title) return json({ error: 'Tool title is required.' }, { status: 400 });
    const description = String(parsed.data.description || '').trim().slice(0, 200);
    const html = typeof parsed.data.html === 'string' ? parsed.data.html : '';
    if (!html.trim()) return json({ error: 'HTML code is required.' }, { status: 400 });
    const catCandidate = String(parsed.data.category || 'TOOL').trim().toUpperCase();
    const category = ALLOWED_CATEGORIES.has(catCandidate) ? catCandidate : 'TOOL';
    const accent = cleanColor(parsed.data.accent, '#10b981');

    const [titleCt, descCt, htmlCt] = await Promise.all([
        encryptField(title, activeAesKey, { keyVersion: activeVersion, aad: STORE_AAD }),
        encryptField(description, activeAesKey, { keyVersion: activeVersion, aad: STORE_AAD }),
        encryptField(html, activeAesKey, { keyVersion: activeVersion, aad: STORE_AAD })
    ]);

    const ins = await env.DB.prepare(
        `INSERT INTO app_store_listings (
            publisher_group_id, publisher_user_id, title_ciphertext, description_ciphertext,
            html_ciphertext, category, accent, encryption_key_version
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(session.group_id, session.user_id, titleCt, descCt, htmlCt, category, accent, activeVersion).run();

    return json({ ok: true, id: Number(ins.meta?.last_row_id) }, { status: 201 });
}

async function handleDelete(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const id = Number(url.searchParams.get('id'));
    if (!Number.isInteger(id) || id <= 0) return json({ error: 'Invalid listing id.' }, { status: 400 });

    const row = await env.DB.prepare(
        `SELECT publisher_group_id, publisher_user_id FROM app_store_listings WHERE id = ?`
    ).bind(id).first();
    if (!row) return json({ error: 'Listing not found.' }, { status: 404 });

    const canDelete = (row.publisher_group_id === session.group_id && session.role === 'ADMIN') ||
        Number(row.publisher_user_id) === Number(session.user_id);
    if (!canDelete) return json({ error: 'Only the publisher or their team ADMIN can unpublish this tool.' }, { status: 403 });

    await env.DB.batch([
        env.DB.prepare(`DELETE FROM team_app_installs WHERE listing_id = ?`).bind(id),
        env.DB.prepare(`DELETE FROM app_store_listings WHERE id = ?`).bind(id)
    ]);
    return json({ ok: true, deleted_id: id });
}

export async function onRequest({ request, env }) {
    const missing = checkRuntimeConfig(env);
    if (missing.length > 0) {
        return json({ error: `Server is not fully configured. Missing ${missing.join(', ')}.` }, { status: 503 });
    }
    const url = new URL(request.url);
    const method = request.method.toUpperCase();
    try {
        await ensureModuleTables(env, 'appstore');
        if (method === 'GET') return await handleGet(request, env);
        if (method === 'POST') return await handlePost(request, env);
        if (method === 'DELETE') return await handleDelete(request, env, url);
        return methodNotAllowed('GET, POST, DELETE');
    } catch (err) {
        return mapDbError(err, 'App Store API');
    }
}
