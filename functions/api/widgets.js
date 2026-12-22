// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/widgets
// File: functions/api/widgets.js
// Shared encrypted HTML Widgets backing the localStorage-first widget library.
// Widgets are ALWAYS rendered client-side inside sandboxed iframes
// (`sandbox="allow-scripts"`) so custom widget JS cannot access session tokens.
// ============================================================================

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const AES_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const ENVELOPE_REGEX = /^v\d+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/;
const ALLOWED_CATEGORIES = new Set(['TOOL', 'TIMER', 'SCORE', 'CHECKLIST', 'CUSTOM']);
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

function widgetAad(groupId) {
    return `wg:${groupId}`;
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
    const len = Number(request.headers.get('Content-Length') || 0);
    if (len > maxBytes) return { ok: false, error: 'Request payload too large.' };
    const text = await request.text().catch(() => '');
    if (encoder.encode(text).byteLength > maxBytes) return { ok: false, error: 'Request payload too large.' };
    if (!text.trim()) return { ok: false, error: 'Empty request body.' };
    try {
        const data = JSON.parse(text);
        return data && typeof data === 'object' && !Array.isArray(data)
            ? { ok: true, data }
            : { ok: false, error: 'Expected a JSON object.' };
    } catch {
        return { ok: false, error: 'Invalid JSON payload.' };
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

function cleanColor(raw) {
    const s = String(raw || '').trim();
    return /^#[0-9a-fA-F]{3,8}$/.test(s) ? s : '#10b981';
}

async function handleGet(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const { keysByVersion } = await getAesKeys(env);
    const aad = widgetAad(session.group_id);
    const { results } = await env.DB.prepare(
        `SELECT w.*, u.username AS author_username, u.username_ciphertext AS author_ct
         FROM team_widgets w
         JOIN users u ON u.id = w.author_user_id
         WHERE w.group_id = ?
         ORDER BY w.updated_at DESC, w.id DESC
         LIMIT 50`
    ).bind(session.group_id).all();

    const widgets = await Promise.all((results || []).map(async (w) => ({
        id: w.id,
        title: w.title,
        description: w.description,
        category: w.category,
        accent: w.accent,
        html: await tryDecryptField(w.html_ciphertext, keysByVersion, aad, ''),
        author_username: await resolveUsername(session.group_id, w.author_username, w.author_ct, keysByVersion),
        author_user_id: w.author_user_id,
        created_at: w.created_at,
        updated_at: w.updated_at
    })));

    return json({ widgets });
}

async function handlePost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const title = String(parsed.data.title || '').trim().slice(0, 80);
    if (!title) return json({ error: 'Widget title is required.' }, { status: 400 });
    const description = String(parsed.data.description || '').trim().slice(0, 200);
    const catCandidate = String(parsed.data.category || 'CUSTOM').trim().toUpperCase();
    const category = ALLOWED_CATEGORIES.has(catCandidate) ? catCandidate : 'CUSTOM';
    const accent = cleanColor(parsed.data.accent);
    const html = typeof parsed.data.html === 'string' ? parsed.data.html : '';
    if (!html.trim()) return json({ error: 'Widget HTML code is required.' }, { status: 400 });
    if (html.length > MAX_HTML_CHARS) {
        return json({ error: `Widget HTML exceeds maximum size (${MAX_HTML_CHARS.toLocaleString()} chars).` }, { status: 400 });
    }

    const { activeVersion, activeAesKey } = await getAesKeys(env);
    const ct = await encryptField(html, activeAesKey, { keyVersion: activeVersion, aad: widgetAad(session.group_id) });

    const inserted = await env.DB.prepare(
        `INSERT INTO team_widgets (group_id, title, description, category, accent, html_ciphertext, author_user_id, encryption_key_version)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(session.group_id, title, description, category, accent, ct, session.user_id, activeVersion).run();

    return json({
        ok: true,
        widget: {
            id: Number(inserted.meta?.last_row_id),
            title,
            description,
            category,
            accent,
            html,
            author_username: session.username,
            author_user_id: session.user_id,
            created_at: new Date().toISOString()
        }
    }, { status: 201 });
}

async function handleDelete(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const url = new URL(request.url);
    const id = Number(url.searchParams.get('id'));
    if (!Number.isInteger(id) || id <= 0) return json({ error: 'Invalid widget id.' }, { status: 400 });

    const row = await env.DB.prepare(
        `SELECT id, author_user_id FROM team_widgets WHERE id = ? AND group_id = ?`
    ).bind(id, session.group_id).first();
    if (!row) return json({ error: 'Widget not found.' }, { status: 404 });

    const canDelete = row.author_user_id === session.user_id || session.role === 'ADMIN' || session.role === 'CAPTAIN';
    if (!canDelete) return json({ error: 'Only the author, a CAPTAIN, or an ADMIN can remove this shared widget.' }, { status: 403 });

    await env.DB.prepare(`DELETE FROM team_widgets WHERE id = ? AND group_id = ?`).bind(id, session.group_id).run();
    try {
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
        // Ignore if team_app_installs table has not been initialized yet.
    }
    return json({ ok: true, deleted_id: id });
}

export async function onRequest({ request, env }) {
    if (!env?.DB || typeof env.DB.prepare !== 'function' || !env?.DATA_ENCRYPTION_KEY) {
        return json({ error: 'Server is not fully configured (missing DB or DATA_ENCRYPTION_KEY).' }, { status: 503 });
    }
    const method = request.method.toUpperCase();
    try {
        if (method === 'GET') return await handleGet(request, env);
        if (method === 'POST') return await handlePost(request, env);
        if (method === 'DELETE') return await handleDelete(request, env);
        return json({ error: 'Method not allowed.' }, { status: 405, headers: { Allow: 'GET, POST, DELETE' } });
    } catch (err) {
        const msg = String(err?.message || err || '');
        if (msg.includes('no such table') || msg.includes('no such column')) {
            return json({ error: 'team_widgets table is not ready. Apply schema.sql migration to D1.' }, { status: 503 });
        }
        console.error('Widgets API error:', msg);
        return json({ error: 'Widgets request failed.' }, { status: 500 });
    }
}
