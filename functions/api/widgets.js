// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/widgets
// File: functions/api/widgets.js
// Shared encrypted HTML Widgets backing the localStorage-first widget library.
// Widgets are ALWAYS rendered client-side inside sandboxed iframes
// (`sandbox="allow-scripts"`) so custom widget JS cannot access session tokens.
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
    requireAuth
} from '../_lib/shared.js';

const ALLOWED_CATEGORIES = new Set(['TOOL', 'TIMER', 'SCORE', 'CHECKLIST', 'CUSTOM']);
const MAX_WIDGET_JSON_BYTES = 5_242_880; // 5 MB

function widgetAad(groupId) {
    return `wg:${groupId}`;
}

async function formatWidgetRow(w, groupId, keysByVersion) {
    return {
        id: w.id,
        title: w.title,
        description: w.description,
        category: w.category,
        accent: w.accent,
        html: await tryDecryptField(w.html_ciphertext, keysByVersion, widgetAad(groupId), ''),
        author_username: await resolveUsername(groupId, w.author_username, w.author_ct, keysByVersion),
        author_user_id: w.author_user_id,
        created_at: w.created_at,
        updated_at: w.updated_at
    };
}

async function fetchWidgetById(env, id, groupId) {
    return env.DB.prepare(
        `SELECT w.*, u.username AS author_username, u.username_ciphertext AS author_ct
         FROM team_widgets w
         JOIN users u ON u.id = w.author_user_id
         WHERE w.id = ? AND w.group_id = ?`
    ).bind(id, groupId).first();
}

async function handleGet(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const { keysByVersion } = await getAesKeys(env);
    const { results } = await env.DB.prepare(
        `SELECT w.*, u.username AS author_username, u.username_ciphertext AS author_ct
         FROM team_widgets w
         JOIN users u ON u.id = w.author_user_id
         WHERE w.group_id = ?
         ORDER BY w.updated_at DESC, w.id DESC
         LIMIT 100`
    ).bind(session.group_id).all();

    const widgets = await Promise.all((results || []).map((w) => formatWidgetRow(w, session.group_id, keysByVersion)));
    return json({ widgets });
}

async function handlePost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, MAX_WIDGET_JSON_BYTES);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const title = String(parsed.data.title || '').trim().slice(0, 80);
    if (!title) return json({ error: 'Widget title is required.' }, { status: 400 });
    const description = String(parsed.data.description || '').trim().slice(0, 200);
    const catCandidate = String(parsed.data.category || 'CUSTOM').trim().toUpperCase();
    const category = ALLOWED_CATEGORIES.has(catCandidate) ? catCandidate : 'CUSTOM';
    const accent = cleanColor(parsed.data.accent, '#10b981');
    const html = typeof parsed.data.html === 'string' ? parsed.data.html : '';
    if (!html.trim()) return json({ error: 'Widget HTML code is required.' }, { status: 400 });

    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    const ct = await encryptField(html, activeAesKey, { keyVersion: activeVersion, aad: widgetAad(session.group_id) });

    const inserted = await env.DB.prepare(
        `INSERT INTO team_widgets (group_id, title, description, category, accent, html_ciphertext, author_user_id, encryption_key_version)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(session.group_id, title, description, category, accent, ct, session.user_id, activeVersion).run();

    const id = Number(inserted.meta?.last_row_id);
    const row = await fetchWidgetById(env, id, session.group_id);
    return json({
        ok: true,
        widget: row ? await formatWidgetRow(row, session.group_id, keysByVersion) : {
            id,
            title,
            description,
            category,
            accent,
            html,
            author_username: session.username,
            author_user_id: session.user_id,
            created_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
            updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z')
        }
    }, { status: 201 });
}

async function handlePut(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, MAX_WIDGET_JSON_BYTES);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const id = Number(parsed.data.id);
    if (!Number.isInteger(id) || id <= 0) return json({ error: 'Invalid widget id.' }, { status: 400 });

    const existing = await fetchWidgetById(env, id, session.group_id);
    if (!existing) return json({ error: 'Widget not found.' }, { status: 404 });

    const canEdit = Number(existing.author_user_id) === Number(session.user_id) ||
        session.role === 'ADMIN' ||
        session.role === 'CAPTAIN';
    if (!canEdit) {
        return json({ error: 'Only the author, a CAPTAIN, or an ADMIN can edit this shared widget.' }, { status: 403 });
    }

    const title = parsed.data.title !== undefined
        ? String(parsed.data.title || '').trim().slice(0, 80)
        : existing.title;
    if (!title) return json({ error: 'Widget title is required.' }, { status: 400 });
    const description = parsed.data.description !== undefined
        ? String(parsed.data.description || '').trim().slice(0, 200)
        : existing.description;
    const catCandidate = parsed.data.category !== undefined
        ? String(parsed.data.category || 'CUSTOM').trim().toUpperCase()
        : existing.category;
    const category = ALLOWED_CATEGORIES.has(catCandidate) ? catCandidate : existing.category;
    const accent = parsed.data.accent !== undefined ? cleanColor(parsed.data.accent, existing.accent || '#10b981') : existing.accent;

    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    let htmlCt = existing.html_ciphertext;
    let keyVer = existing.encryption_key_version;
    if (parsed.data.html !== undefined) {
        const html = typeof parsed.data.html === 'string' ? parsed.data.html : '';
        if (!html.trim()) return json({ error: 'Widget HTML code is required.' }, { status: 400 });
        htmlCt = await encryptField(html, activeAesKey, { keyVersion: activeVersion, aad: widgetAad(session.group_id) });
        keyVer = activeVersion;
    }

    await env.DB.prepare(
        `UPDATE team_widgets
         SET title = ?, description = ?, category = ?, accent = ?,
             html_ciphertext = ?, encryption_key_version = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ? AND group_id = ?`
    ).bind(title, description, category, accent, htmlCt, keyVer, id, session.group_id).run();

    const updated = await fetchWidgetById(env, id, session.group_id);
    return json({ ok: true, widget: updated ? await formatWidgetRow(updated, session.group_id, keysByVersion) : null });
}

async function handleDelete(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const id = Number(url.searchParams.get('id'));
    if (!Number.isInteger(id) || id <= 0) return json({ error: 'Invalid widget id.' }, { status: 400 });

    const row = await env.DB.prepare(
        `SELECT id, author_user_id FROM team_widgets WHERE id = ? AND group_id = ?`
    ).bind(id, session.group_id).first();
    if (!row) return json({ error: 'Widget not found.' }, { status: 404 });

    const canDelete = Number(row.author_user_id) === Number(session.user_id) ||
        session.role === 'ADMIN' ||
        session.role === 'CAPTAIN';
    if (!canDelete) return json({ error: 'Only the author, a CAPTAIN, or an ADMIN can remove this shared widget.' }, { status: 403 });

    await env.DB.prepare(`DELETE FROM team_widgets WHERE id = ? AND group_id = ?`).bind(id, session.group_id).run();
    try {
        await ensureModuleTables(env, 'appstore');
        const tracked = await env.DB.prepare(
            `SELECT listing_id FROM team_app_installs WHERE group_id = ? AND widget_id = ?`
        ).bind(session.group_id, id).all();
        const listingIds = (tracked.results || []).map((r) => Number(r.listing_id)).filter((n) => n > 0);
        if (listingIds.length) {
            await env.DB.prepare(
                `DELETE FROM team_app_installs WHERE group_id = ? AND widget_id = ?`
            ).bind(session.group_id, id).run();
            for (const lid of listingIds) {
                await env.DB.prepare(
                    `UPDATE app_store_listings SET installs = CASE WHEN installs > 0 THEN installs - 1 ELSE 0 END WHERE id = ?`
                ).bind(lid).run();
            }
        }
    } catch {
        // Ignore appstore cleanup errors if table unavailable
    }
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
        await ensureModuleTables(env, 'widgets');
        if (method === 'GET') return await handleGet(request, env);
        if (method === 'POST') return await handlePost(request, env);
        if (method === 'PUT' || method === 'PATCH') return await handlePut(request, env);
        if (method === 'DELETE') return await handleDelete(request, env, url);
        return methodNotAllowed('GET, POST, PUT, PATCH, DELETE');
    } catch (err) {
        return mapDbError(err, 'Widgets API');
    }
}
