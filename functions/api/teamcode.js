// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/teamcode
// File: functions/api/teamcode.js
// Encrypted collaborative code vault with full version history, optimistic
// concurrency (409 conflict detection), and live collaborator presence.
// All source code is encrypted at rest with random-IV AES-256-GCM
// (AAD: tc:<group_id>).
// ============================================================================

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const AES_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const ENVELOPE_REGEX = /^v\d+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/;
const ALLOWED_LANGUAGES = new Set(['java', 'python', 'js', 'ts', 'html', 'css', 'json', 'cpp', 'md', 'text']);
const MAX_CODE_CHARS = 120_000;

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

function codeAad(groupId) {
    return `tc:${groupId}`;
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

async function readJson(request, maxBytes = 250_000) {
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

function inferLanguage(filename, explicit) {
    const exp = String(explicit || '').trim().toLowerCase();
    if (ALLOWED_LANGUAGES.has(exp)) return exp;
    const ext = String(filename || '').split('.').pop().toLowerCase();
    const map = {
        java: 'java', py: 'python', js: 'js', mjs: 'js', ts: 'ts',
        html: 'html', htm: 'html', css: 'css', json: 'json',
        cpp: 'cpp', cc: 'cpp', h: 'cpp', md: 'md', txt: 'text'
    };
    return map[ext] || 'text';
}

function cleanFilename(raw) {
    return String(raw || '').trim().replace(/[^\w.\-\/ ]+/g, '_').replace(/\.{2,}/g, '.').slice(0, 120);
}

async function getCollaborators(env, fileId, groupId, keysByVersion) {
    const { results } = await env.DB.prepare(
        `SELECT p.user_id, p.cursor_line, p.last_seen_at,
                u.username, u.username_ciphertext, u.role
         FROM team_code_presence p
         JOIN users u ON u.id = p.user_id AND u.group_id = p.group_id
         WHERE p.file_id = ? AND p.group_id = ?
           AND p.last_seen_at >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-30 seconds')
         ORDER BY p.last_seen_at DESC`
    ).bind(fileId, groupId).all();

    return Promise.all((results || []).map(async (r) => ({
        user_id: r.user_id,
        username: await resolveUsername(groupId, r.username, r.username_ciphertext, keysByVersion),
        role: r.role,
        cursor_line: Number(r.cursor_line || 1),
        last_seen_at: r.last_seen_at
    })));
}

async function handleGet(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const url = new URL(request.url);
    const fileIdParam = url.searchParams.get('id');
    const versionParam = url.searchParams.get('version');
    const { keysByVersion } = await getAesKeys(env);
    const aad = codeAad(session.group_id);

    if (fileIdParam) {
        const fileId = Number(fileIdParam);
        if (!Number.isInteger(fileId) || fileId <= 0) {
            return json({ error: 'Invalid file id.' }, { status: 400 });
        }
        const file = await env.DB.prepare(
            `SELECT f.*,
                    uc.username AS created_by_username, uc.username_ciphertext AS created_by_ct,
                    ue.username AS edited_by_username, ue.username_ciphertext AS edited_by_ct
             FROM team_code_files f
             JOIN users uc ON uc.id = f.created_by_user_id
             JOIN users ue ON ue.id = f.last_edited_by_user_id
             WHERE f.id = ? AND f.group_id = ?`
        ).bind(fileId, session.group_id).first();
        if (!file) return json({ error: 'Code file not found.' }, { status: 404 });

        if (versionParam) {
            const rev = Number(versionParam);
            if (!Number.isInteger(rev) || rev <= 0) return json({ error: 'Invalid version number.' }, { status: 400 });
            const ver = await env.DB.prepare(
                `SELECT v.revision, v.commit_note, v.content_ciphertext, v.created_at,
                        u.username, u.username_ciphertext
                 FROM team_code_versions v
                 JOIN users u ON u.id = v.author_user_id
                 WHERE v.file_id = ? AND v.group_id = ? AND v.revision = ?`
            ).bind(fileId, session.group_id, rev).first();
            if (!ver) return json({ error: 'Version not found.' }, { status: 404 });
            return json({
                version: {
                    file_id: fileId,
                    revision: ver.revision,
                    commit_note: ver.commit_note,
                    content: await tryDecryptField(ver.content_ciphertext, keysByVersion, aad, ''),
                    author_username: await resolveUsername(session.group_id, ver.username, ver.username_ciphertext, keysByVersion),
                    created_at: ver.created_at
                }
            });
        }

        const { results: rawVersions } = await env.DB.prepare(
            `SELECT v.id, v.revision, v.commit_note, v.created_at,
                    u.username, u.username_ciphertext
             FROM team_code_versions v
             JOIN users u ON u.id = v.author_user_id
             WHERE v.file_id = ? AND v.group_id = ?
             ORDER BY v.revision DESC
             LIMIT 50`
        ).bind(fileId, session.group_id).all();

        const versions = await Promise.all((rawVersions || []).map(async (v) => ({
            id: v.id,
            revision: v.revision,
            commit_note: v.commit_note,
            author_username: await resolveUsername(session.group_id, v.username, v.username_ciphertext, keysByVersion),
            created_at: v.created_at
        })));

        const collaborators = await getCollaborators(env, fileId, session.group_id, keysByVersion);

        return json({
            file: {
                id: file.id,
                filename: file.filename,
                language: file.language,
                content: await tryDecryptField(file.content_ciphertext, keysByVersion, aad, ''),
                revision: file.revision,
                created_by_username: await resolveUsername(session.group_id, file.created_by_username, file.created_by_ct, keysByVersion),
                last_edited_by_username: await resolveUsername(session.group_id, file.edited_by_username, file.edited_by_ct, keysByVersion),
                created_at: file.created_at,
                updated_at: file.updated_at
            },
            versions,
            collaborators
        });
    }

    const { results } = await env.DB.prepare(
        `SELECT f.id, f.filename, f.language, f.revision, f.created_at, f.updated_at,
                ue.username AS edited_by_username, ue.username_ciphertext AS edited_by_ct,
                (SELECT COUNT(*) FROM team_code_presence p
                 WHERE p.file_id = f.id AND p.group_id = f.group_id
                   AND p.last_seen_at >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-30 seconds')) AS active_editors,
                (SELECT COUNT(*) FROM team_code_versions v
                 WHERE v.file_id = f.id AND v.group_id = f.group_id) AS version_count
         FROM team_code_files f
         JOIN users ue ON ue.id = f.last_edited_by_user_id
         WHERE f.group_id = ?
         ORDER BY f.updated_at DESC, f.id DESC`
    ).bind(session.group_id).all();

    const files = await Promise.all((results || []).map(async (f) => ({
        id: f.id,
        filename: f.filename,
        language: f.language,
        revision: f.revision,
        version_count: Number(f.version_count || f.revision || 1),
        active_editors: Number(f.active_editors || 0),
        last_edited_by_username: await resolveUsername(session.group_id, f.edited_by_username, f.edited_by_ct, keysByVersion),
        created_at: f.created_at,
        updated_at: f.updated_at
    })));

    return json({ files });
}

async function handlePost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const action = String(parsed.data.action || 'create').trim();
    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    const aad = codeAad(session.group_id);

    if (action === 'heartbeat') {
        const fileId = Number(parsed.data.file_id);
        const cursorLine = Math.max(1, Math.min(100000, Math.floor(Number(parsed.data.cursor_line || 1))));
        if (!Number.isInteger(fileId) || fileId <= 0) return json({ error: 'Invalid file_id.' }, { status: 400 });

        const file = await env.DB.prepare(
            `SELECT id, revision, updated_at FROM team_code_files WHERE id = ? AND group_id = ?`
        ).bind(fileId, session.group_id).first();
        if (!file) return json({ error: 'File not found.' }, { status: 404 });

        await env.DB.prepare(
            `INSERT INTO team_code_presence (file_id, user_id, group_id, cursor_line, last_seen_at)
             VALUES (?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
             ON CONFLICT(file_id, user_id) DO UPDATE SET
                cursor_line = excluded.cursor_line,
                last_seen_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')`
        ).bind(fileId, session.user_id, session.group_id, cursorLine).run();

        const collaborators = await getCollaborators(env, fileId, session.group_id, keysByVersion);
        return json({ ok: true, revision: file.revision, updated_at: file.updated_at, collaborators });
    }

    if (action === 'restore') {
        const fileId = Number(parsed.data.file_id);
        const targetRev = Number(parsed.data.version);
        if (!Number.isInteger(fileId) || fileId <= 0 || !Number.isInteger(targetRev) || targetRev <= 0) {
            return json({ error: 'Invalid file_id or version.' }, { status: 400 });
        }
        const file = await env.DB.prepare(
            `SELECT id, revision FROM team_code_files WHERE id = ? AND group_id = ?`
        ).bind(fileId, session.group_id).first();
        if (!file) return json({ error: 'File not found.' }, { status: 404 });

        const oldVer = await env.DB.prepare(
            `SELECT content_ciphertext FROM team_code_versions WHERE file_id = ? AND group_id = ? AND revision = ?`
        ).bind(fileId, session.group_id, targetRev).first();
        if (!oldVer) return json({ error: 'Version not found.' }, { status: 404 });

        const plain = await tryDecryptField(oldVer.content_ciphertext, keysByVersion, aad, '');
        const newCt = await encryptField(plain, activeAesKey, { keyVersion: activeVersion, aad });
        const nextRev = Number(file.revision) + 1;
        const note = `Restored from v${targetRev}`;

        await env.DB.batch([
            env.DB.prepare(
                `UPDATE team_code_files
                 SET content_ciphertext = ?, revision = ?, last_edited_by_user_id = ?,
                     encryption_key_version = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
                 WHERE id = ? AND group_id = ?`
            ).bind(newCt, nextRev, session.user_id, activeVersion, fileId, session.group_id),
            env.DB.prepare(
                `INSERT INTO team_code_versions (file_id, group_id, revision, content_ciphertext, commit_note, author_user_id, encryption_key_version)
                 VALUES (?, ?, ?, ?, ?, ?, ?)`
            ).bind(fileId, session.group_id, nextRev, newCt, note, session.user_id, activeVersion)
        ]);

        return json({ ok: true, revision: nextRev, content: plain, commit_note: note });
    }

    // Default: create / upload a new code file
    const filename = cleanFilename(parsed.data.filename);
    if (!filename) return json({ error: 'Filename is required (e.g. TeleOpDrive.java).' }, { status: 400 });
    const language = inferLanguage(filename, parsed.data.language);
    const content = typeof parsed.data.content === 'string' ? parsed.data.content.replace(/\r\n/g, '\n') : '';
    if (content.length > MAX_CODE_CHARS) {
        return json({ error: `Code file exceeds maximum size (${MAX_CODE_CHARS.toLocaleString()} chars).` }, { status: 400 });
    }
    const commitNote = String(parsed.data.commit_note || 'Initial upload').trim().slice(0, 160);

    const existing = await env.DB.prepare(
        `SELECT id FROM team_code_files WHERE group_id = ? AND filename = ? COLLATE NOCASE`
    ).bind(session.group_id, filename).first();
    if (existing) {
        return json({ error: `A file named "${filename}" already exists. Open it to save a new version.` }, { status: 409 });
    }

    const ct = await encryptField(content, activeAesKey, { keyVersion: activeVersion, aad });
    const inserted = await env.DB.prepare(
        `INSERT INTO team_code_files (
            group_id, filename, language, content_ciphertext, revision,
            created_by_user_id, last_edited_by_user_id, encryption_key_version
         ) VALUES (?, ?, ?, ?, 1, ?, ?, ?)`
    ).bind(session.group_id, filename, language, ct, session.user_id, session.user_id, activeVersion).run();
    const fileId = Number(inserted.meta?.last_row_id);

    await env.DB.prepare(
        `INSERT INTO team_code_versions (file_id, group_id, revision, content_ciphertext, commit_note, author_user_id, encryption_key_version)
         VALUES (?, ?, 1, ?, ?, ?, ?)`
    ).bind(fileId, session.group_id, ct, commitNote, session.user_id, activeVersion).run();

    return json({
        ok: true,
        id: fileId,
        filename,
        language,
        revision: 1,
        commit_note: commitNote
    }, { status: 201 });
}

async function handlePut(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const fileId = Number(parsed.data.id);
    if (!Number.isInteger(fileId) || fileId <= 0) return json({ error: 'Invalid file id.' }, { status: 400 });

    const content = typeof parsed.data.content === 'string' ? parsed.data.content.replace(/\r\n/g, '\n') : null;
    if (content === null) return json({ error: 'Code content is required.' }, { status: 400 });
    if (content.length > MAX_CODE_CHARS) {
        return json({ error: `Code file exceeds maximum size (${MAX_CODE_CHARS.toLocaleString()} chars).` }, { status: 400 });
    }

    const expectedRevision = parsed.data.expected_revision !== undefined ? Number(parsed.data.expected_revision) : null;
    const commitNote = String(parsed.data.commit_note || 'Collaborative edit').trim().slice(0, 160);
    const force = Boolean(parsed.data.force);

    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    const aad = codeAad(session.group_id);

    const file = await env.DB.prepare(
        `SELECT f.*, u.username AS edited_by_username, u.username_ciphertext AS edited_by_ct
         FROM team_code_files f
         JOIN users u ON u.id = f.last_edited_by_user_id
         WHERE f.id = ? AND f.group_id = ?`
    ).bind(fileId, session.group_id).first();
    if (!file) return json({ error: 'File not found.' }, { status: 404 });

    if (!force && expectedRevision !== null && Number.isInteger(expectedRevision) && file.revision !== expectedRevision) {
        const latestContent = await tryDecryptField(file.content_ciphertext, keysByVersion, aad, '');
        const editor = await resolveUsername(session.group_id, file.edited_by_username, file.edited_by_ct, keysByVersion);
        return json({
            error: `Conflict: @${editor} saved revision v${file.revision} while you were editing v${expectedRevision}.`,
            conflict: true,
            latest_revision: file.revision,
            latest_content: latestContent,
            latest_editor: editor
        }, { status: 409 });
    }

    const nextRev = Number(file.revision) + 1;
    const language = parsed.data.language ? inferLanguage(file.filename, parsed.data.language) : file.language;
    const ct = await encryptField(content, activeAesKey, { keyVersion: activeVersion, aad });

    await env.DB.batch([
        env.DB.prepare(
            `UPDATE team_code_files
             SET content_ciphertext = ?, language = ?, revision = ?,
                 last_edited_by_user_id = ?, encryption_key_version = ?,
                 updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = ? AND group_id = ?`
        ).bind(ct, language, nextRev, session.user_id, activeVersion, fileId, session.group_id),
        env.DB.prepare(
            `INSERT INTO team_code_versions (file_id, group_id, revision, content_ciphertext, commit_note, author_user_id, encryption_key_version)
             VALUES (?, ?, ?, ?, ?, ?, ?)`
        ).bind(fileId, session.group_id, nextRev, ct, commitNote, session.user_id, activeVersion)
    ]);

    return json({ ok: true, id: fileId, revision: nextRev, language, commit_note: commitNote });
}

async function handleDelete(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const url = new URL(request.url);
    const fileId = Number(url.searchParams.get('id'));
    if (!Number.isInteger(fileId) || fileId <= 0) return json({ error: 'Invalid file id.' }, { status: 400 });

    const file = await env.DB.prepare(
        `SELECT id, created_by_user_id FROM team_code_files WHERE id = ? AND group_id = ?`
    ).bind(fileId, session.group_id).first();
    if (!file) return json({ error: 'File not found.' }, { status: 404 });

    const canDelete = file.created_by_user_id === session.user_id || session.role === 'ADMIN' || session.role === 'CAPTAIN';
    if (!canDelete) {
        return json({ error: 'Only the file author, a CAPTAIN, or an ADMIN can delete this file.' }, { status: 403 });
    }

    await env.DB.prepare(`DELETE FROM team_code_files WHERE id = ? AND group_id = ?`).bind(fileId, session.group_id).run();
    return json({ ok: true, deleted_id: fileId });
}

export async function onRequest({ request, env }) {
    if (!env?.DB || typeof env.DB.prepare !== 'function' || !env?.DATA_ENCRYPTION_KEY) {
        return json({ error: 'Server is not fully configured (missing DB or DATA_ENCRYPTION_KEY).' }, { status: 503 });
    }
    const method = request.method.toUpperCase();
    try {
        if (method === 'GET') return await handleGet(request, env);
        if (method === 'POST') return await handlePost(request, env);
        if (method === 'PUT') return await handlePut(request, env);
        if (method === 'DELETE') return await handleDelete(request, env);
        return json({ error: 'Method not allowed.' }, { status: 405, headers: { Allow: 'GET, POST, PUT, DELETE' } });
    } catch (err) {
        const msg = String(err?.message || err || '');
        if (msg.includes('no such table') || msg.includes('no such column')) {
            return json({ error: 'TeamCode tables are not ready. Apply schema.sql migration to D1.' }, { status: 503 });
        }
        console.error('TeamCode API error:', msg);
        return json({ error: 'TeamCode request failed.' }, { status: 500 });
    }
}
