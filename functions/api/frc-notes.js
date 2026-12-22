// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/frc-notes
// File: functions/api/frc-notes.js
// Quick FRC Team Scratchpad synced with D1.
// Note text is encrypted at rest with random-IV AES-256-GCM
// (AAD: frcnotes:<group_id>). Supports idempotent offline-queue sync via
// client_id.
// ============================================================================

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const AES_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const ENVELOPE_REGEX = /^v\d+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/;
const ALLOWED_TAGS = new Set([
    'Drivetrain',
    'Intake',
    'Shooter',
    'Climb',
    'Auto',
    'Defense',
    'Electrical',
    'Software',
    'Reliability',
    'Strategy'
]);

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
    } catch {
        return false;
    }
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

let _frcNotesBoot = false;
async function ensureFrcNotesTable(env) {
    if (_frcNotesBoot) return;
    await env.DB.prepare(
        `CREATE TABLE IF NOT EXISTS frc_notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            team_number INTEGER NOT NULL CHECK (team_number > 0 AND team_number <= 99999),
            match_number TEXT NOT NULL DEFAULT '' CHECK (length(match_number) <= 24),
            tags_json TEXT NOT NULL DEFAULT '[]' CHECK (length(tags_json) <= 400),
            note_ciphertext TEXT NOT NULL CHECK (note_ciphertext GLOB 'v[0-9]*:*:*'),
            pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
            client_id TEXT DEFAULT NULL CHECK (client_id IS NULL OR length(client_id) <= 80),
            created_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`
    ).run();
    await env.DB.prepare(
        `CREATE INDEX IF NOT EXISTS idx_frc_notes_group_team
         ON frc_notes(group_id, team_number, created_at DESC, id DESC)`
    ).run();
    await env.DB.prepare(
        `CREATE UNIQUE INDEX IF NOT EXISTS idx_frc_notes_group_client
         ON frc_notes(group_id, client_id)
         WHERE client_id IS NOT NULL`
    ).run();
    _frcNotesBoot = true;
}

function sanitizeTags(rawTags) {
    if (!Array.isArray(rawTags)) return [];
    const seen = new Set();
    const out = [];
    for (const item of rawTags) {
        const tag = String(item || '').trim().slice(0, 24);
        if (tag && ALLOWED_TAGS.has(tag) && !seen.has(tag)) {
            seen.add(tag);
            out.push(tag);
        }
        if (out.length >= 10) break;
    }
    return out;
}

function parseTagsJson(raw) {
    try {
        const parsed = JSON.parse(raw || '[]');
        return Array.isArray(parsed) ? parsed.filter((t) => typeof t === 'string') : [];
    } catch {
        return [];
    }
}

function cleanClientId(raw) {
    const s = String(raw || '').trim();
    if (!s) return null;
    if (!/^[A-Za-z0-9_-]{6,80}$/.test(s)) return null;
    return s;
}

async function handleGet(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const url = new URL(request.url);
    const teamFilter = String(url.searchParams.get('team') || '').replace(/[^\d]/g, '').slice(0, 5);
    const tagFilter = String(url.searchParams.get('tag') || '').trim();
    const qFilter = String(url.searchParams.get('q') || '').trim().toLowerCase();

    const { keysByVersion } = await getAesKeys(env);
    const aad = `frcnotes:${session.group_id}`;

    let stmt;
    if (teamFilter && Number(teamFilter) > 0) {
        stmt = env.DB.prepare(
            `SELECT n.*, u.username AS author_username, u.username_ciphertext AS author_ct
             FROM frc_notes n
             JOIN users u ON u.id = n.created_by_user_id
             WHERE n.group_id = ? AND n.team_number = ?
             ORDER BY n.pinned DESC, n.created_at DESC, n.id DESC
             LIMIT 300`
        ).bind(session.group_id, Number(teamFilter));
    } else {
        stmt = env.DB.prepare(
            `SELECT n.*, u.username AS author_username, u.username_ciphertext AS author_ct
             FROM frc_notes n
             JOIN users u ON u.id = n.created_by_user_id
             WHERE n.group_id = ?
             ORDER BY n.pinned DESC, n.created_at DESC, n.id DESC
             LIMIT 300`
        ).bind(session.group_id);
    }

    const { results } = await stmt.all();
    let notes = await Promise.all((results || []).map(async (row) => ({
        id: row.id,
        client_id: row.client_id || null,
        team_number: row.team_number,
        match_number: row.match_number || '',
        tags: parseTagsJson(row.tags_json),
        note: await tryDecryptField(row.note_ciphertext, keysByVersion, aad, ''),
        pinned: Boolean(row.pinned),
        author: await resolveUsername(session.group_id, row.author_username, row.author_ct, keysByVersion),
        created_at: row.created_at,
        updated_at: row.updated_at
    })));

    if (tagFilter && ALLOWED_TAGS.has(tagFilter)) {
        notes = notes.filter((n) => n.tags.includes(tagFilter));
    }
    if (qFilter) {
        notes = notes.filter((n) =>
            String(n.team_number).includes(qFilter) ||
            n.match_number.toLowerCase().includes(qFilter) ||
            n.note.toLowerCase().includes(qFilter) ||
            n.tags.some((t) => t.toLowerCase().includes(qFilter))
        );
    }

    return json({ notes });
}

async function handlePost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const teamNumber = Number(String(parsed.data.team_number || '').replace(/[^\d]/g, '').slice(0, 5));
    if (!Number.isInteger(teamNumber) || teamNumber <= 0 || teamNumber > 99999) {
        return json({ error: 'Valid FRC team_number (1–99999) is required.' }, { status: 400 });
    }
    const matchNumber = String(parsed.data.match_number || '').trim().slice(0, 24);
    const tags = sanitizeTags(parsed.data.tags);
    const noteText = String(parsed.data.note || '').trim().slice(0, 500);
    if (!noteText) {
        return json({ error: 'Note text is required.' }, { status: 400 });
    }
    const pinned = parsed.data.pinned ? 1 : 0;
    const clientId = cleanClientId(parsed.data.client_id);

    // Idempotent offline-queue retry handling
    if (clientId) {
        const existing = await env.DB.prepare(
            `SELECT id, created_at, updated_at FROM frc_notes WHERE group_id = ? AND client_id = ?`
        ).bind(session.group_id, clientId).first();
        if (existing) {
            return json({
                ok: true,
                duplicate: true,
                note: {
                    id: existing.id,
                    client_id: clientId,
                    team_number: teamNumber,
                    match_number: matchNumber,
                    tags,
                    note: noteText,
                    pinned: Boolean(pinned),
                    author: session.username,
                    created_at: existing.created_at,
                    updated_at: existing.updated_at
                }
            }, { status: 200 });
        }
    }

    const { activeVersion, activeAesKey } = await getAesKeys(env);
    const aad = `frcnotes:${session.group_id}`;
    const noteCt = await encryptField(noteText, activeAesKey, { keyVersion: activeVersion, aad });

    const ins = await env.DB.prepare(
        `INSERT INTO frc_notes (
            group_id, team_number, match_number, tags_json,
            note_ciphertext, pinned, client_id,
            created_by_user_id, encryption_key_version
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(
        session.group_id,
        teamNumber,
        matchNumber,
        JSON.stringify(tags),
        noteCt,
        pinned,
        clientId,
        session.user_id,
        activeVersion
    ).run();

    const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
    return json({
        ok: true,
        note: {
            id: Number(ins.meta?.last_row_id),
            client_id: clientId,
            team_number: teamNumber,
            match_number: matchNumber,
            tags,
            note: noteText,
            pinned: Boolean(pinned),
            author: session.username,
            created_at: nowIso,
            updated_at: nowIso
        }
    }, { status: 201 });
}

async function handlePatch(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const id = Number(parsed.data.id);
    if (!Number.isInteger(id) || id <= 0) {
        return json({ error: 'Valid note id is required.' }, { status: 400 });
    }

    const existing = await env.DB.prepare(
        `SELECT * FROM frc_notes WHERE id = ? AND group_id = ?`
    ).bind(id, session.group_id).first();
    if (!existing) return json({ error: 'Note not found.' }, { status: 404 });

    const pinned = typeof parsed.data.pinned === 'boolean'
        ? (parsed.data.pinned ? 1 : 0)
        : existing.pinned;
    const matchNumber = typeof parsed.data.match_number === 'string'
        ? parsed.data.match_number.trim().slice(0, 24)
        : existing.match_number;
    const tagsJson = Array.isArray(parsed.data.tags)
        ? JSON.stringify(sanitizeTags(parsed.data.tags))
        : existing.tags_json;

    let noteCt = existing.note_ciphertext;
    let keyVersion = existing.encryption_key_version;
    if (typeof parsed.data.note === 'string') {
        const cleaned = parsed.data.note.trim().slice(0, 500);
        if (!cleaned) return json({ error: 'Note text cannot be empty.' }, { status: 400 });
        const { activeVersion, activeAesKey } = await getAesKeys(env);
        noteCt = await encryptField(cleaned, activeAesKey, {
            keyVersion: activeVersion,
            aad: `frcnotes:${session.group_id}`
        });
        keyVersion = activeVersion;
    }

    await env.DB.prepare(
        `UPDATE frc_notes
         SET pinned = ?, match_number = ?, tags_json = ?,
             note_ciphertext = ?, encryption_key_version = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ? AND group_id = ?`
    ).bind(pinned, matchNumber, tagsJson, noteCt, keyVersion, id, session.group_id).run();

    return json({ ok: true, id, pinned: Boolean(pinned) });
}

async function handleDelete(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const id = Number(new URL(request.url).searchParams.get('id'));
    if (!Number.isInteger(id) || id <= 0) {
        return json({ error: 'Valid note id is required.' }, { status: 400 });
    }

    const res = await env.DB.prepare(
        `DELETE FROM frc_notes WHERE id = ? AND group_id = ?`
    ).bind(id, session.group_id).run();
    if (!res.meta?.changes) return json({ error: 'Note not found.' }, { status: 404 });

    return json({ ok: true, deleted_id: id });
}

export async function onRequest({ request, env }) {
    if (!env?.DB || !env?.DATA_ENCRYPTION_KEY) {
        return json({ error: 'Server is not fully configured.' }, { status: 503 });
    }
    try {
        await ensureFrcNotesTable(env);
        const method = request.method.toUpperCase();
        if (method === 'GET') return await handleGet(request, env);
        if (method === 'POST') return await handlePost(request, env);
        if (method === 'PATCH') return await handlePatch(request, env);
        if (method === 'DELETE') return await handleDelete(request, env);
        return json({ error: 'Method not allowed.' }, { status: 405, headers: { Allow: 'GET, POST, PATCH, DELETE' } });
    } catch (err) {
        console.error('FRC Notes API error:', err?.message || err);
        return json({ error: 'FRC Notes request failed.' }, { status: 500 });
    }
}
