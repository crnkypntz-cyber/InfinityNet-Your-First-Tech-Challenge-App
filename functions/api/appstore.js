// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/appstore
// File: functions/api/appstore.js
// Shared HTML Tool App Store: any team can publish encrypted HTML tools;
// team ADMINs can install any published tool directly onto their team's
// dashboard (copies encrypted into team_widgets).
// ============================================================================

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const AES_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const ENVELOPE_REGEX = /^v\d+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/;
const ALLOWED_CATEGORIES = new Set(['TOOL', 'TIMER', 'SCORE', 'CHECKLIST', 'FRC', 'FTC', 'CUSTOM']);
const MAX_HTML_CHARS = 60_000;

function json(body, init = {}) {
    const headers = new Headers(init.headers || {});
    if (!headers.has('Content-Type')) headers.set('Content-Type', 'application/json; charset=utf-8');
    if (!headers.has('Cache-Control')) headers.set('Cache-Control', 'no-store');
    return new Response(JSON.stringify(body), { ...init, headers });
}

function bytesToBase64(bytes) {
    let binary = '';
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
}

function base64ToBytes(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
}

async function sha256Hex(text) {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(text)));
    let hex = '';
    for (const b of digest) hex += b.toString(16).padStart(2, '0');
    return hex;
}

async function importAesKey(base64Secret) {
    const raw = base64ToBytes(String(base64Secret || '').trim());
    if (raw.byteLength !== 32) throw new Error('DATA_ENCRYPTION_KEY must decode to 32 bytes');
    return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

async function getAesKeys(env) {
    const keysByVersion = {};
    if (env.DATA_ENCRYPTION_KEY) keysByVersion[1] = await importAesKey(env.DATA_ENCRYPTION_KEY);
    for (let v = 2; v <= 10; v++) {
        if (env[`DATA_ENCRYPTION_KEY_V${v}`]) keysByVersion[v] = await importAesKey(env[`DATA_ENCRYPTION_KEY_V${v}`]);
    }
    const activeVersion = Number(env.ACTIVE_KEY_VERSION || '1');
    if (!Number.isInteger(activeVersion) || !keysByVersion[activeVersion]) {
        throw new Error(`Missing DATA_ENCRYPTION_KEY for active version ${activeVersion}`);
    }
    return { activeVersion, activeAesKey: keysByVersion[activeVersion], keysByVersion };
}

function isEncryptedEnvelope(value) {
    if (typeof value !== 'string' || !ENVELOPE_REGEX.test(value)) return false;
    const parts = value.split(':');
    try {
        return base64ToBytes(parts[1]).byteLength === AES_IV_BYTES &&
               base64ToBytes(parts[2]).byteLength >= AES_GCM_TAG_BYTES;
    } catch { return false; }
}

async function encryptField(plaintext, aesKey, { keyVersion = 1, aad = '' } = {}) {
    const iv = crypto.getRandomValues(new Uint8Array(AES_IV_BYTES));
    const params = { name: 'AES-GCM', iv };
    if (aad) params.additionalData = encoder.encode(aad);
    const ct = await crypto.subtle.encrypt(params, aesKey, encoder.encode(plaintext));
    return `v${keyVersion}:${bytesToBase64(iv)}:${bytesToBase64(new Uint8Array(ct))}`;
}

async function tryDecryptField(stored, keysByVersion, aad, fallback = '') {
    if (!stored || !isEncryptedEnvelope(stored)) return fallback;
    const parts = stored.split(':');
    const aesKey = keysByVersion[Number(parts[0].slice(1))];
    if (!aesKey) return fallback;
    try {
        const params = { name: 'AES-GCM', iv: base64ToBytes(parts[1]) };
        if (aad) params.additionalData = encoder.encode(aad);
        return decoder.decode(await crypto.subtle.decrypt(params, aesKey, base64ToBytes(parts[2])));
    } catch {
        return fallback;
    }
}

async function resolveUsername(groupId, rawUsername, usernameCt, keysByVersion) {
    if (usernameCt && isEncryptedEnvelope(usernameCt)) {
        return tryDecryptField(usernameCt, keysByVersion, `user:${groupId}:username`, String(rawUsername || 'operator'));
    }
    return String(rawUsername || '');
}

async function readJson(request, maxBytes = 120_000) {
    const text = await request.text().catch(() => '');
    if (encoder.encode(text).byteLength > maxBytes) return { ok: false, error: 'Payload too large.' };
    if (!text.trim()) return { ok: false, error: 'Empty request body.' };
    try {
        const data = JSON.parse(text);
        return data && typeof data === 'object' && !Array.isArray(data)
            ? { ok: true, data }
            : { ok: false, error: 'Expected JSON object.' };
    } catch {
        return { ok: false, error: 'Invalid JSON.' };
    }
}

function readSessionHeader(request) {
    const direct = request.headers.get('X-Session-Token');
    if (direct && direct.trim()) return direct.trim();
    const auth = request.headers.get('Authorization') || '';
    if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
    return null;
}

async function requireAuth(request, env) {
    const token = readSessionHeader(request);
    if (!token || !/^[A-Za-z0-9_-]{43}$/.test(token)) {
        return { response: json({ error: 'Authentication required.' }, { status: 401 }) };
    }
    const tokenHash = await sha256Hex(token);
    const user = await env.DB.prepare(
        `SELECT u.id, u.group_id, u.username, u.username_ciphertext, u.role
         FROM sessions s
         JOIN users u ON u.id = s.user_id AND u.group_id = s.group_id
         WHERE s.token_hash = ? AND s.revoked_at IS NULL
           AND s.expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')`
    ).bind(tokenHash).first();
    if (!user) return { response: json({ error: 'Authentication required.' }, { status: 401 }) };
    const { keysByVersion } = await getAesKeys(env);
    const username = await resolveUsername(user.group_id, user.username, user.username_ciphertext, keysByVersion);
    return { session: { user_id: user.id, group_id: user.group_id, username, role: user.role } };
}

let _storeBoot = false;
async function ensureAppStoreTables(env) {
    if (_storeBoot) return;
    await env.DB.prepare(
        `CREATE TABLE IF NOT EXISTS app_store_listings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            publisher_group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            publisher_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            title_ciphertext TEXT NOT NULL CHECK (title_ciphertext GLOB 'v[0-9]*:*:*'),
            description_ciphertext TEXT NOT NULL CHECK (description_ciphertext GLOB 'v[0-9]*:*:*'),
            html_ciphertext TEXT NOT NULL CHECK (html_ciphertext GLOB 'v[0-9]*:*:*'),
            category TEXT NOT NULL DEFAULT 'TOOL' CHECK (category IN ('TOOL', 'TIMER', 'SCORE', 'CHECKLIST', 'FRC', 'FTC', 'CUSTOM')),
            accent TEXT NOT NULL DEFAULT '#10b981' CHECK (length(accent) BETWEEN 4 AND 20),
            installs INTEGER NOT NULL DEFAULT 0 CHECK (installs >= 0),
            encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`
    ).run();
    await env.DB.prepare(
        `CREATE TABLE IF NOT EXISTS team_app_installs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            listing_id INTEGER NOT NULL,
            widget_id INTEGER NOT NULL,
            installed_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            UNIQUE(group_id, widget_id)
        )`
    ).run();
    await env.DB.prepare(
        `CREATE INDEX IF NOT EXISTS idx_team_app_installs_group_listing
         ON team_app_installs(group_id, listing_id)`
    ).run();
    _storeBoot = true;
}

const STORE_AAD = 'appstore:global';

function mapListingToWidgetCategory(category) {
    return ['TOOL', 'TIMER', 'SCORE', 'CHECKLIST', 'CUSTOM'].includes(category) ? category : 'TOOL';
}

function cleanColor(raw) {
    const s = String(raw || '').trim();
    return /^#[0-9a-fA-F]{3,8}$/.test(s) ? s : '#10b981';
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
        return {
            id: r.id,
            publisher_group_id: r.publisher_group_id,
            publisher_team: r.team_name,
            publisher_username: await resolveUsername(r.publisher_group_id, r.pub_username, r.pub_ct, keysByVersion),
            title,
            description: await tryDecryptField(r.description_ciphertext, keysByVersion, STORE_AAD, ''),
            html: await tryDecryptField(r.html_ciphertext, keysByVersion, STORE_AAD, ''),
            category: r.category,
            accent: r.accent,
            installs: Number(r.installs || 0),
            is_owner: r.publisher_group_id === session.group_id,
            is_installed: installedWidgetIds.length > 0,
            installed_widget_ids: installedWidgetIds,
            created_at: r.created_at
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

    const parsed = await readJson(request);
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
        await env.DB.prepare(
            `INSERT OR REPLACE INTO team_app_installs (group_id, listing_id, widget_id, installed_by_user_id)
             VALUES (?, ?, ?, ?)`
        ).bind(session.group_id, listingId, widgetId, session.user_id).run();

        await env.DB.prepare(`UPDATE app_store_listings SET installs = installs + 1 WHERE id = ?`).bind(listingId).run();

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
            // Fallback for legacy apps installed before team_app_installs existed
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

        for (const wid of targetIds) {
            await env.DB.prepare(`DELETE FROM team_widgets WHERE id = ? AND group_id = ?`).bind(wid, session.group_id).run();
        }
        await env.DB.prepare(`DELETE FROM team_app_installs WHERE group_id = ? AND listing_id = ?`).bind(session.group_id, listingId).run();

        if (targetIds.length > 0) {
            await env.DB.prepare(
                `UPDATE app_store_listings SET installs = CASE WHEN installs > ? THEN installs - ? ELSE 0 END WHERE id = ?`
            ).bind(targetIds.length, targetIds.length, listingId).run();
        }

        return json({
            ok: true,
            listing_id: listingId,
            removed_widget_ids: targetIds,
            removed_count: targetIds.length
        });
    }

    // Default: publish new HTML tool to the App Store
    const title = String(parsed.data.title || '').trim().slice(0, 80);
    if (!title) return json({ error: 'Tool title is required.' }, { status: 400 });
    const description = String(parsed.data.description || '').trim().slice(0, 200);
    const html = typeof parsed.data.html === 'string' ? parsed.data.html : '';
    if (!html.trim()) return json({ error: 'HTML code is required.' }, { status: 400 });
    if (html.length > MAX_HTML_CHARS) {
        return json({ error: `HTML exceeds maximum size (${MAX_HTML_CHARS.toLocaleString()} chars).` }, { status: 400 });
    }
    const catCandidate = String(parsed.data.category || 'TOOL').trim().toUpperCase();
    const category = ALLOWED_CATEGORIES.has(catCandidate) ? catCandidate : 'TOOL';
    const accent = cleanColor(parsed.data.accent);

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

async function handleDelete(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const id = Number(new URL(request.url).searchParams.get('id'));
    if (!Number.isInteger(id) || id <= 0) return json({ error: 'Invalid listing id.' }, { status: 400 });

    const row = await env.DB.prepare(`SELECT publisher_group_id, publisher_user_id FROM app_store_listings WHERE id = ?`).bind(id).first();
    if (!row) return json({ error: 'Listing not found.' }, { status: 404 });

    const canDelete = (row.publisher_group_id === session.group_id && session.role === 'ADMIN') || row.publisher_user_id === session.user_id;
    if (!canDelete) return json({ error: 'Only the publisher or their team ADMIN can unpublish this tool.' }, { status: 403 });

    await env.DB.prepare(`DELETE FROM app_store_listings WHERE id = ?`).bind(id).run();
    return json({ ok: true, deleted_id: id });
}

export async function onRequest({ request, env }) {
    if (!env?.DB || !env?.DATA_ENCRYPTION_KEY) {
        return json({ error: 'Server is not fully configured.' }, { status: 503 });
    }
    try {
        await ensureAppStoreTables(env);
        const method = request.method.toUpperCase();
        if (method === 'GET') return await handleGet(request, env);
        if (method === 'POST') return await handlePost(request, env);
        if (method === 'DELETE') return await handleDelete(request, env);
        return json({ error: 'Method not allowed.' }, { status: 405, headers: { Allow: 'GET, POST, DELETE' } });
    } catch (err) {
        console.error('AppStore API error:', err?.message || err);
        return json({ error: 'App Store request failed.' }, { status: 500 });
    }
}
