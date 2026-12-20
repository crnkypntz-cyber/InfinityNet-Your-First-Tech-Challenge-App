// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/calendar
// File: functions/api/calendar.js
// Shared team calendar editable by any authenticated team member.
// Title, location, and notes are encrypted at rest with random-IV AES-256-GCM
// (AAD: cal:<group_id>).
// ============================================================================

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const AES_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const ENVELOPE_REGEX = /^v\d+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/;
const ALLOWED_CATEGORIES = new Set(['BUILD', 'COMPETITION', 'OUTREACH', 'DEADLINE', 'MEETING', 'OTHER']);
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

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

async function readJson(request, maxBytes = 16_384) {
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

let _calBoot = false;
async function ensureCalendarTable(env) {
    if (_calBoot) return;
    await env.DB.prepare(
        `CREATE TABLE IF NOT EXISTS team_calendar_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            event_date TEXT NOT NULL CHECK (length(event_date) = 10 AND event_date GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
            start_time TEXT NOT NULL DEFAULT '' CHECK (length(start_time) <= 10),
            end_time TEXT NOT NULL DEFAULT '' CHECK (length(end_time) <= 10),
            category TEXT NOT NULL DEFAULT 'BUILD' CHECK (category IN ('BUILD', 'COMPETITION', 'OUTREACH', 'DEADLINE', 'MEETING', 'OTHER')),
            title_ciphertext TEXT NOT NULL CHECK (title_ciphertext GLOB 'v[0-9]*:*:*'),
            location_ciphertext TEXT DEFAULT NULL CHECK (location_ciphertext IS NULL OR location_ciphertext GLOB 'v[0-9]*:*:*'),
            notes_ciphertext TEXT DEFAULT NULL CHECK (notes_ciphertext IS NULL OR notes_ciphertext GLOB 'v[0-9]*:*:*'),
            created_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            updated_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`
    ).run();
    _calBoot = true;
}

function cleanTime(raw) {
    const s = String(raw || '').trim().slice(0, 10);
    return /^\d{2}:\d{2}$/.test(s) ? s : '';
}

async function handleGet(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const { keysByVersion } = await getAesKeys(env);
    const aad = `cal:${session.group_id}`;
    const { results } = await env.DB.prepare(
        `SELECT e.*, u.username AS updated_by_username, u.username_ciphertext AS updated_by_ct
         FROM team_calendar_events e
         JOIN users u ON u.id = e.updated_by_user_id
         WHERE e.group_id = ?
         ORDER BY e.event_date ASC, e.start_time ASC, e.id ASC
         LIMIT 300`
    ).bind(session.group_id).all();

    const events = await Promise.all((results || []).map(async (e) => ({
        id: e.id,
        event_date: e.event_date,
        start_time: e.start_time,
        end_time: e.end_time,
        category: e.category,
        title: await tryDecryptField(e.title_ciphertext, keysByVersion, aad, ''),
        location: await tryDecryptField(e.location_ciphertext, keysByVersion, aad, ''),
        notes: await tryDecryptField(e.notes_ciphertext, keysByVersion, aad, ''),
        updated_by: await resolveUsername(session.group_id, e.updated_by_username, e.updated_by_ct, keysByVersion),
        updated_at: e.updated_at
    })));

    return json({ events });
}

async function handlePost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const eventDate = String(parsed.data.event_date || '').trim();
    if (!DATE_RE.test(eventDate)) return json({ error: 'Valid event_date (YYYY-MM-DD) is required.' }, { status: 400 });
    const title = String(parsed.data.title || '').trim().slice(0, 120);
    if (!title) return json({ error: 'Event title is required.' }, { status: 400 });
    const cat = String(parsed.data.category || 'BUILD').trim().toUpperCase();
    const category = ALLOWED_CATEGORIES.has(cat) ? cat : 'OTHER';
    const startTime = cleanTime(parsed.data.start_time);
    const endTime = cleanTime(parsed.data.end_time);
    const location = String(parsed.data.location || '').trim().slice(0, 120);
    const notes = String(parsed.data.notes || '').trim().slice(0, 1000);

    const { activeVersion, activeAesKey } = await getAesKeys(env);
    const aad = `cal:${session.group_id}`;
    const titleCt = await encryptField(title, activeAesKey, { keyVersion: activeVersion, aad });
    const locCt = location ? await encryptField(location, activeAesKey, { keyVersion: activeVersion, aad }) : null;
    const notesCt = notes ? await encryptField(notes, activeAesKey, { keyVersion: activeVersion, aad }) : null;

    const ins = await env.DB.prepare(
        `INSERT INTO team_calendar_events (
            group_id, event_date, start_time, end_time, category,
            title_ciphertext, location_ciphertext, notes_ciphertext,
            created_by_user_id, updated_by_user_id, encryption_key_version
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(
        session.group_id, eventDate, startTime, endTime, category,
        titleCt, locCt, notesCt,
        session.user_id, session.user_id, activeVersion
    ).run();

    return json({ ok: true, id: Number(ins.meta?.last_row_id) }, { status: 201 });
}

async function handlePut(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });
    const id = Number(parsed.data.id);
    if (!Number.isInteger(id) || id <= 0) return json({ error: 'Invalid event id.' }, { status: 400 });

    const existing = await env.DB.prepare(`SELECT id FROM team_calendar_events WHERE id = ? AND group_id = ?`).bind(id, session.group_id).first();
    if (!existing) return json({ error: 'Event not found.' }, { status: 404 });

    const eventDate = String(parsed.data.event_date || '').trim();
    if (!DATE_RE.test(eventDate)) return json({ error: 'Valid event_date (YYYY-MM-DD) is required.' }, { status: 400 });
    const title = String(parsed.data.title || '').trim().slice(0, 120);
    if (!title) return json({ error: 'Event title is required.' }, { status: 400 });
    const cat = String(parsed.data.category || 'BUILD').trim().toUpperCase();
    const category = ALLOWED_CATEGORIES.has(cat) ? cat : 'OTHER';
    const startTime = cleanTime(parsed.data.start_time);
    const endTime = cleanTime(parsed.data.end_time);
    const location = String(parsed.data.location || '').trim().slice(0, 120);
    const notes = String(parsed.data.notes || '').trim().slice(0, 1000);

    const { activeVersion, activeAesKey } = await getAesKeys(env);
    const aad = `cal:${session.group_id}`;
    const titleCt = await encryptField(title, activeAesKey, { keyVersion: activeVersion, aad });
    const locCt = location ? await encryptField(location, activeAesKey, { keyVersion: activeVersion, aad }) : null;
    const notesCt = notes ? await encryptField(notes, activeAesKey, { keyVersion: activeVersion, aad }) : null;

    await env.DB.prepare(
        `UPDATE team_calendar_events
         SET event_date = ?, start_time = ?, end_time = ?, category = ?,
             title_ciphertext = ?, location_ciphertext = ?, notes_ciphertext = ?,
             updated_by_user_id = ?, encryption_key_version = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ? AND group_id = ?`
    ).bind(eventDate, startTime, endTime, category, titleCt, locCt, notesCt, session.user_id, activeVersion, id, session.group_id).run();

    return json({ ok: true, id });
}

async function handleDelete(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const id = Number(new URL(request.url).searchParams.get('id'));
    if (!Number.isInteger(id) || id <= 0) return json({ error: 'Invalid event id.' }, { status: 400 });

    const res = await env.DB.prepare(
        `DELETE FROM team_calendar_events WHERE id = ? AND group_id = ?`
    ).bind(id, session.group_id).run();
    if (!res.meta?.changes) return json({ error: 'Event not found.' }, { status: 404 });

    return json({ ok: true, deleted_id: id });
}

export async function onRequest({ request, env }) {
    if (!env?.DB || !env?.DATA_ENCRYPTION_KEY) {
        return json({ error: 'Server is not fully configured.' }, { status: 503 });
    }
    try {
        await ensureCalendarTable(env);
        const method = request.method.toUpperCase();
        if (method === 'GET') return await handleGet(request, env);
        if (method === 'POST') return await handlePost(request, env);
        if (method === 'PUT') return await handlePut(request, env);
        if (method === 'DELETE') return await handleDelete(request, env);
        return json({ error: 'Method not allowed.' }, { status: 405, headers: { Allow: 'GET, POST, PUT, DELETE' } });
    } catch (err) {
        console.error('Calendar API error:', err?.message || err);
        return json({ error: 'Calendar request failed.' }, { status: 500 });
    }
}
