// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/notebooks
// File: functions/api/notebooks.js
// Group-isolated, AES-256-GCM encrypted engineering notebook (shared daily
// documentation viewer/editor with optimistic concurrency via `revision`).
// ============================================================================

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const ALLOWED_CATEGORIES = new Set([
    'GENERAL',
    'BUILD',
    'CAD',
    'CODE',
    'OUTREACH',
    'STRATEGY',
    'TESTING'
]);
const DATE_REGEX = /^\d{4}-\d{2}-\d{2}$/;
const AES_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const ENVELOPE_REGEX = /^v\d+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/;

function json(body, init = {}) {
    const headers = new Headers(init.headers || {});
    if (!headers.has('Content-Type')) {
        headers.set('Content-Type', 'application/json; charset=utf-8');
    }
    if (!headers.has('Cache-Control')) {
        headers.set('Cache-Control', 'no-store');
    }
    return new Response(JSON.stringify(body), { ...init, headers });
}

function cleanString(value, maxLen = 500) {
    if (typeof value !== 'string') return '';
    return value.replace(/\r\n/g, '\n').trim().slice(0, maxLen);
}

function isValidIsoDate(value) {
    if (typeof value !== 'string' || !DATE_REGEX.test(value)) return false;
    const [y, m, d] = value.split('-').map(Number);
    const dt = new Date(Date.UTC(y, m - 1, d));
    return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d;
}

function normalizeTags(raw) {
    if (raw === undefined || raw === null) return [];
    const list = Array.isArray(raw)
        ? raw
        : typeof raw === 'string'
            ? raw.split(',')
            : [];
    const seen = new Set();
    const tags = [];
    for (const item of list) {
        const cleaned = String(item || '')
            .trim()
            .toLowerCase()
            .replace(/[^a-z0-9_-]/g, '')
            .slice(0, 24);
        if (cleaned && !seen.has(cleaned)) {
            seen.add(cleaned);
            tags.push(cleaned);
            if (tags.length >= 8) break;
        }
    }
    return tags;
}

function safeJsonArray(raw) {
    if (typeof raw !== 'string' || !raw.trim()) return [];
    try {
        const parsed = JSON.parse(raw);
        return Array.isArray(parsed) ? parsed.filter((t) => typeof t === 'string') : [];
    } catch {
        return [];
    }
}

async function readJson(request, maxBytes = 32_768) {
    const lenHeader = Number(request.headers.get('Content-Length') || 0);
    if (lenHeader > maxBytes) {
        return { ok: false, error: 'Request payload too large.' };
    }
    let text;
    try {
        text = await request.text();
    } catch {
        return { ok: false, error: 'Unable to read request body.' };
    }
    if (encoder.encode(text).byteLength > maxBytes) {
        return { ok: false, error: 'Request payload too large.' };
    }
    if (!text.trim()) {
        return { ok: false, error: 'Empty request body.' };
    }
    try {
        const data = JSON.parse(text);
        if (!data || typeof data !== 'object' || Array.isArray(data)) {
            return { ok: false, error: 'Expected a JSON object.' };
        }
        return { ok: true, data };
    } catch {
        return { ok: false, error: 'Invalid JSON payload.' };
    }
}

function bytesToBase64(bytes) {
    let binary = '';
    for (let i = 0; i < bytes.length; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
}

function base64ToBytes(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}

async function sha256Hex(text) {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(text)));
    let hex = '';
    for (const b of digest) hex += b.toString(16).padStart(2, '0');
    return hex;
}

async function importAesKey(base64Secret) {
    const clean = typeof base64Secret === 'string' ? base64Secret.trim() : '';
    if (!clean) throw new Error('Missing DATA_ENCRYPTION_KEY secret');
    const raw = base64ToBytes(clean);
    if (raw.byteLength !== 32) {
        throw new Error('DATA_ENCRYPTION_KEY must decode to exactly 32 bytes (256 bits)');
    }
    return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

async function getAesKeys(env) {
    const keysByVersion = {};
    if (env.DATA_ENCRYPTION_KEY) {
        keysByVersion[1] = await importAesKey(env.DATA_ENCRYPTION_KEY);
    }
    for (let v = 2; v <= 10; v++) {
        const secret = env[`DATA_ENCRYPTION_KEY_V${v}`];
        if (secret) keysByVersion[v] = await importAesKey(secret);
    }
    const activeVersion = Number(env.ACTIVE_KEY_VERSION || '1');
    if (!Number.isInteger(activeVersion) || activeVersion < 1 || activeVersion > 10 || !keysByVersion[activeVersion]) {
        throw new Error(`Missing DATA_ENCRYPTION_KEY for active version ${activeVersion}`);
    }
    return { activeVersion, activeAesKey: keysByVersion[activeVersion], keysByVersion };
}

function notebookAad(groupId, authorUserId) {
    return `nb:${groupId}:${authorUserId}`;
}

function isEncryptedEnvelope(value) {
    if (typeof value !== 'string' || !ENVELOPE_REGEX.test(value)) return false;
    const parts = value.split(':');
    try {
        return (
            base64ToBytes(parts[1]).byteLength === AES_IV_BYTES &&
            base64ToBytes(parts[2]).byteLength >= AES_GCM_TAG_BYTES
        );
    } catch {
        return false;
    }
}

async function encryptField(plaintext, aesKey, { keyVersion = 1, aad = '' } = {}) {
    const iv = crypto.getRandomValues(new Uint8Array(AES_IV_BYTES));
    const params = { name: 'AES-GCM', iv };
    if (aad) params.additionalData = encoder.encode(aad);
    const cipherBuf = await crypto.subtle.encrypt(params, aesKey, encoder.encode(plaintext));
    return `v${keyVersion}:${bytesToBase64(iv)}:${bytesToBase64(new Uint8Array(cipherBuf))}`;
}

async function tryDecryptField(stored, keysByVersion, aad, fallback) {
    if (!stored || !isEncryptedEnvelope(stored)) return fallback;
    const parts = stored.split(':');
    const version = Number(parts[0].slice(1));
    const aesKey = keysByVersion[version];
    if (!aesKey) return fallback;
    try {
        const params = { name: 'AES-GCM', iv: base64ToBytes(parts[1]) };
        if (aad) params.additionalData = encoder.encode(aad);
        const plainBuf = await crypto.subtle.decrypt(params, aesKey, base64ToBytes(parts[2]));
        return decoder.decode(plainBuf);
    } catch (err) {
        console.error('Notebook decrypt failed:', err?.message || err);
        return fallback;
    }
}

async function resolveUsername(groupId, rawUsername, usernameCt, keysByVersion) {
    if (usernameCt && isEncryptedEnvelope(usernameCt)) {
        return tryDecryptField(usernameCt, keysByVersion, `user:${groupId}:username`, String(rawUsername || 'operator'));
    }
    return String(rawUsername || '');
}

const ALLOWED_HTML_TAGS = new Set([
    'p', 'br', 'div', 'span', 'b', 'strong', 'i', 'em', 'u', 's', 'strike',
    'h1', 'h2', 'h3', 'ul', 'ol', 'li', 'blockquote', 'pre', 'code', 'hr', 'a'
]);

// Server-side allowlist sanitizer for Google Docs-like rich text.
// Strips scripts, iframes, event handlers, javascript: URLs, and unsafe CSS.
function sanitizeRichHtml(raw) {
    if (typeof raw !== 'string') return '';
    let html = raw
        .replace(/<\s*(script|style|iframe|object|embed|svg|math|form|input|button|textarea|select)[^>]*>[\s\S]*?<\s*\/\s*\1\s*>/gi, '')
        .replace(/<\s*(script|style|iframe|object|embed|svg|math|form|input|button|textarea|select)[^>]*\/?>/gi, '')
        .replace(/<!--[\s\S]*?-->/g, '');

    html = html.replace(/<\/?([a-zA-Z0-9-]+)([^>]*)>/g, (match, tagName, attrs) => {
        const tag = tagName.toLowerCase();
        if (!ALLOWED_HTML_TAGS.has(tag)) return '';
        if (match.startsWith('</')) return `</${tag}>`;
        if (tag === 'br' || tag === 'hr') return `<${tag}>`;

        const kept = [];
        if (tag === 'a') {
            const hrefMatch = attrs.match(/\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
            const href = (hrefMatch?.[1] ?? hrefMatch?.[2] ?? hrefMatch?.[3] ?? '').trim();
            if (/^https?:\/\//i.test(href) || /^mailto:/i.test(href)) {
                const safeHref = href.replace(/"/g, '&quot;');
                kept.push(`href="${safeHref}"`, 'target="_blank"', 'rel="noopener noreferrer"');
            }
        }
        const styleMatch = attrs.match(/\bstyle\s*=\s*(?:"([^"]*)"|'([^']*)')/i);
        if (styleMatch) {
            const rawStyle = styleMatch[1] ?? styleMatch[2] ?? '';
            const safeDecls = [];
            for (const part of rawStyle.split(';')) {
                const [k, v] = part.split(':').map((s) => (s || '').trim());
                if (!k || !v) continue;
                const prop = k.toLowerCase();
                if (prop === 'text-align' && /^(left|center|right|justify)$/i.test(v)) {
                    safeDecls.push(`text-align: ${v.toLowerCase()}`);
                } else if ((prop === 'color' || prop === 'background-color') && /^(#[0-9a-f]{3,8}|rgba?\([0-9.,\s%]+\)|[a-z]{3,20})$/i.test(v)) {
                    safeDecls.push(`${prop}: ${v}`);
                }
            }
            if (safeDecls.length) kept.push(`style="${safeDecls.join('; ')}"`);
        }
        return kept.length ? `<${tag} ${kept.join(' ')}>` : `<${tag}>`;
    });
    return html.slice(0, 24_000);
}

function htmlToPlainText(html) {
    return String(html || '')
        .replace(/<\s*(br|\/p|\/div|\/li|\/h[1-3]|\/blockquote|\/pre|hr)\s*\/?>/gi, '\n')
        .replace(/<[^>]+>/g, '')
        .replace(/&nbsp;/gi, ' ')
        .replace(/&amp;/gi, '&')
        .replace(/&lt;/gi, '<')
        .replace(/&gt;/gi, '>')
        .replace(/&quot;/gi, '"')
        .replace(/&#39;/gi, "'")
        .replace(/\n{3,}/g, '\n\n')
        .trim()
        .slice(0, 8000);
}

function encodeNotebookBody(plainBody, bodyHtml) {
    const cleanHtml = sanitizeRichHtml(bodyHtml);
    if (cleanHtml) {
        const text = plainBody || htmlToPlainText(cleanHtml);
        return `DOC_V2:${JSON.stringify({ format: 'html', html: cleanHtml, text })}`;
    }
    return plainBody;
}

function decodeNotebookBody(decrypted) {
    if (typeof decrypted === 'string' && decrypted.startsWith('DOC_V2:')) {
        try {
            const parsed = JSON.parse(decrypted.slice(7));
            if (parsed && typeof parsed.html === 'string') {
                return {
                    body: typeof parsed.text === 'string' ? parsed.text : htmlToPlainText(parsed.html),
                    body_html: sanitizeRichHtml(parsed.html),
                    body_format: 'html'
                };
            }
        } catch {
            // Fall through to plain text
        }
    }
    const text = String(decrypted || '');
    return { body: text, body_html: '', body_format: 'text' };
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
         WHERE s.token_hash = ?
           AND s.revoked_at IS NULL
           AND s.expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')`
    )
        .bind(tokenHash)
        .first();
    if (!user) {
        return { response: json({ error: 'Authentication required.' }, { status: 401 }) };
    }
    const { keysByVersion } = await getAesKeys(env);
    const username = await resolveUsername(user.group_id, user.username, user.username_ciphertext, keysByVersion);
    return { session: { user_id: user.id, group_id: user.group_id, username, role: user.role } };
}

function checkRuntimeConfig(env) {
    const missing = [];
    if (!env?.DB || typeof env.DB.prepare !== 'function') missing.push('D1 binding "DB"');
    const activeVersion = Number(env?.ACTIVE_KEY_VERSION || '1');
    const activeKeyName = activeVersion === 1 ? 'DATA_ENCRYPTION_KEY' : `DATA_ENCRYPTION_KEY_V${activeVersion}`;
    if (!env?.[activeKeyName]) missing.push(`secret "${activeKeyName}"`);
    return missing;
}

function mapDbError(err) {
    const msg = String(err?.message || err || '');
    if (msg.includes('no such table') || msg.includes('no such column')) {
        console.error('Notebooks schema mismatch:', msg);
        return json(
            { error: 'Notebooks table is not ready. Apply the latest schema.sql migration to D1.' },
            { status: 503 }
        );
    }
    console.error('Notebooks DB error:', msg);
    return json({ error: 'Database operation failed.' }, { status: 500 });
}

async function formatEntryRow(row, keysByVersion) {
    const aad = notebookAad(row.group_id, row.author_user_id);
    const [title, rawBody, authorUsername, lastEditedByUsername] = await Promise.all([
        tryDecryptField(row.title_ciphertext, keysByVersion, aad, '[Title unavailable]'),
        tryDecryptField(row.body_ciphertext, keysByVersion, aad, '[Entry unavailable]'),
        resolveUsername(row.group_id, row.author_username, row.author_username_ct, keysByVersion),
        resolveUsername(row.group_id, row.last_edited_by_username, row.last_edited_by_username_ct, keysByVersion)
    ]);
    const decoded = decodeNotebookBody(rawBody);
    return {
        id: row.id,
        group_id: row.group_id,
        entry_date: row.entry_date,
        category: row.category,
        title,
        body: decoded.body,
        body_html: decoded.body_html,
        body_format: decoded.body_format,
        tags: safeJsonArray(row.tags_json),
        is_pinned: Number(row.is_pinned) === 1,
        author_username: authorUsername,
        last_edited_by_username: lastEditedByUsername,
        revision: Number(row.revision) || 1,
        created_at: row.created_at,
        updated_at: row.updated_at
    };
}

async function fetchEntryById(env, id, groupId) {
    return env.DB.prepare(
        `SELECT n.id, n.group_id, n.entry_date, n.category,
                n.title_ciphertext, n.body_ciphertext, n.tags_json,
                n.is_pinned, n.author_user_id, n.last_edited_by_user_id,
                n.revision, n.created_at, n.updated_at,
                ua.username AS author_username, ua.username_ciphertext AS author_username_ct,
                ue.username AS last_edited_by_username, ue.username_ciphertext AS last_edited_by_username_ct
         FROM notebook_entries n
         JOIN users ua ON ua.id = n.author_user_id
         JOIN users ue ON ue.id = n.last_edited_by_user_id
         WHERE n.id = ? AND n.group_id = ?`
    )
        .bind(id, groupId)
        .first();
}

async function handleGet(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const categoryRaw = String(url.searchParams.get('category') || '').trim().toUpperCase();
    const dateFilter = String(url.searchParams.get('date') || '').trim();
    const searchQ = String(url.searchParams.get('q') || '').trim().toLowerCase().slice(0, 80);

    const clauses = ['n.group_id = ?'];
    const params = [session.group_id];

    if (categoryRaw && categoryRaw !== 'ALL') {
        if (!ALLOWED_CATEGORIES.has(categoryRaw)) {
            return json({ error: 'Invalid notebook category.' }, { status: 400 });
        }
        clauses.push('n.category = ?');
        params.push(categoryRaw);
    }

    if (dateFilter) {
        if (!isValidIsoDate(dateFilter)) {
            return json({ error: 'Invalid date filter (expected YYYY-MM-DD).' }, { status: 400 });
        }
        clauses.push('n.entry_date = ?');
        params.push(dateFilter);
    }

    const { results } = await env.DB.prepare(
        `SELECT n.id, n.group_id, n.entry_date, n.category,
                n.title_ciphertext, n.body_ciphertext, n.tags_json,
                n.is_pinned, n.author_user_id, n.last_edited_by_user_id,
                n.revision, n.created_at, n.updated_at,
                ua.username AS author_username, ua.username_ciphertext AS author_username_ct,
                ue.username AS last_edited_by_username, ue.username_ciphertext AS last_edited_by_username_ct
         FROM notebook_entries n
         JOIN users ua ON ua.id = n.author_user_id
         JOIN users ue ON ue.id = n.last_edited_by_user_id
         WHERE ${clauses.join(' AND ')}
         ORDER BY n.is_pinned DESC, n.entry_date DESC, n.id DESC
         LIMIT 200`
    )
        .bind(...params)
        .all();

    const { keysByVersion } = await getAesKeys(env);
    let entries = await Promise.all((results || []).map((row) => formatEntryRow(row, keysByVersion)));

    if (searchQ) {
        entries = entries.filter((e) => {
            const haystack = `${e.title}\n${e.body}\n${e.tags.join(' ')}\n${e.author_username}\n${e.entry_date}`.toLowerCase();
            return haystack.includes(searchQ);
        });
    }

    return json({ entries });
}

async function handlePost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, 65_536);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const d = parsed.data;
    const todayIso = new Date().toISOString().slice(0, 10);
    const entryDate = cleanString(d.entry_date || todayIso, 10);
    if (!isValidIsoDate(entryDate)) {
        return json({ error: 'entry_date must be a valid YYYY-MM-DD date.' }, { status: 400 });
    }

    const category = String(d.category || 'GENERAL').trim().toUpperCase();
    if (!ALLOWED_CATEGORIES.has(category)) {
        return json({ error: 'Invalid category.' }, { status: 400 });
    }

    const title = cleanString(d.title, 120);
    const rawHtml = typeof d.body_html === 'string' ? d.body_html : '';
    const body = cleanString(d.body || htmlToPlainText(rawHtml), 8000);
    if (!title) return json({ error: 'Entry title is required (1–120 characters).' }, { status: 400 });
    if (!body && !rawHtml.trim()) return json({ error: 'Entry body is required.' }, { status: 400 });

    const storedBodyPayload = encodeNotebookBody(body, rawHtml);
    const tags = normalizeTags(d.tags);
    const isPinned = ['CAPTAIN', 'ADMIN'].includes(session.role) && d.is_pinned === true ? 1 : 0;

    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    const aad = notebookAad(session.group_id, session.user_id);
    const [titleCt, bodyCt] = await Promise.all([
        encryptField(title, activeAesKey, { keyVersion: activeVersion, aad }),
        encryptField(storedBodyPayload, activeAesKey, { keyVersion: activeVersion, aad })
    ]);

    const result = await env.DB.prepare(
        `INSERT INTO notebook_entries (
            group_id, entry_date, category, title_ciphertext, body_ciphertext,
            tags_json, is_pinned, author_user_id, last_edited_by_user_id,
            revision, encryption_key_version
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`
    )
        .bind(
            session.group_id,
            entryDate,
            category,
            titleCt,
            bodyCt,
            JSON.stringify(tags),
            isPinned,
            session.user_id,
            session.user_id,
            activeVersion
        )
        .run();

    const newId = Number(result.meta?.last_row_id);
    const row = await fetchEntryById(env, newId, session.group_id);
    const entry = row ? await formatEntryRow(row, keysByVersion) : null;
    return json({ ok: true, id: newId, entry }, { status: 201 });
}

async function handleUpdate(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, 32_768);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const d = parsed.data;
    const id = Number(d.id);
    if (!Number.isInteger(id) || id <= 0) {
        return json({ error: 'Valid numeric entry id is required.' }, { status: 400 });
    }

    const existing = await fetchEntryById(env, id, session.group_id);
    if (!existing) {
        return json({ error: 'Notebook entry not found.' }, { status: 404 });
    }

    const expectedRev = d.expected_revision !== undefined ? Number(d.expected_revision) : null;
    if (expectedRev !== null && (!Number.isInteger(expectedRev) || expectedRev !== Number(existing.revision))) {
        return json(
            {
                error: 'This entry was edited by a teammate. Refresh to load the latest revision before saving.',
                current_revision: Number(existing.revision)
            },
            { status: 409 }
        );
    }

    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    const aad = notebookAad(existing.group_id, existing.author_user_id);

    const entryDate = d.entry_date !== undefined ? cleanString(d.entry_date, 10) : existing.entry_date;
    if (!isValidIsoDate(entryDate)) {
        return json({ error: 'entry_date must be a valid YYYY-MM-DD date.' }, { status: 400 });
    }

    const category = d.category !== undefined
        ? String(d.category).trim().toUpperCase()
        : existing.category;
    if (!ALLOWED_CATEGORIES.has(category)) {
        return json({ error: 'Invalid category.' }, { status: 400 });
    }

    const currentTitle = await tryDecryptField(existing.title_ciphertext, keysByVersion, aad, '');
    const currentRawBody = await tryDecryptField(existing.body_ciphertext, keysByVersion, aad, '');

    const nextTitle = d.title !== undefined ? cleanString(d.title, 120) : currentTitle;
    let storedBodyPayload = currentRawBody;
    if (d.body_html !== undefined || d.body !== undefined) {
        const rawHtml = typeof d.body_html === 'string' ? d.body_html : '';
        const plainBody = cleanString(d.body || htmlToPlainText(rawHtml), 8000);
        if (!plainBody && !rawHtml.trim()) {
            return json({ error: 'Entry body is required.' }, { status: 400 });
        }
        storedBodyPayload = encodeNotebookBody(plainBody, rawHtml);
    }
    if (!nextTitle) return json({ error: 'Entry title is required (1–120 characters).' }, { status: 400 });

    const nextTags = d.tags !== undefined ? normalizeTags(d.tags) : safeJsonArray(existing.tags_json);

    let nextPinned = Number(existing.is_pinned) === 1 ? 1 : 0;
    if (d.is_pinned !== undefined) {
        if (!['CAPTAIN', 'ADMIN'].includes(session.role)) {
            return json({ error: 'Only Team Captains and Admins can pin notebook entries.' }, { status: 403 });
        }
        nextPinned = d.is_pinned === true || d.is_pinned === 1 ? 1 : 0;
    }

    const [titleCt, bodyCt] = await Promise.all([
        encryptField(nextTitle, activeAesKey, { keyVersion: activeVersion, aad }),
        encryptField(storedBodyPayload, activeAesKey, { keyVersion: activeVersion, aad })
    ]);

    const upd = await env.DB.prepare(
        `UPDATE notebook_entries
         SET entry_date = ?, category = ?, title_ciphertext = ?, body_ciphertext = ?,
             tags_json = ?, is_pinned = ?, last_edited_by_user_id = ?,
             revision = revision + 1, encryption_key_version = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ? AND group_id = ? AND revision = ?`
    )
        .bind(
            entryDate,
            category,
            titleCt,
            bodyCt,
            JSON.stringify(nextTags),
            nextPinned,
            session.user_id,
            activeVersion,
            id,
            session.group_id,
            existing.revision
        )
        .run();

    if (!upd.meta?.changes) {
        return json(
            { error: 'Concurrent edit detected. Refresh and try saving again.' },
            { status: 409 }
        );
    }

    const refreshed = await fetchEntryById(env, id, session.group_id);
    const entry = refreshed ? await formatEntryRow(refreshed, keysByVersion) : null;
    return json({ ok: true, id, entry });
}

async function handleDelete(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const id = Number(url.searchParams.get('id'));
    if (!Number.isInteger(id) || id <= 0) {
        return json({ error: 'Invalid entry ID.' }, { status: 400 });
    }

    const existing = await fetchEntryById(env, id, session.group_id);
    if (!existing) {
        return json({ error: 'Notebook entry not found.' }, { status: 404 });
    }

    const isOwner = Number(existing.author_user_id) === Number(session.user_id);
    const isAdmin = session.role === 'ADMIN';
    if (!isOwner && !isAdmin) {
        return json({ error: 'Only the entry author or an Admin can delete this entry.' }, { status: 403 });
    }

    await env.DB.prepare(`DELETE FROM notebook_entries WHERE id = ? AND group_id = ?`)
        .bind(id, session.group_id)
        .run();

    return json({ ok: true, id });
}

export async function onRequest({ request, env }) {
    const missing = checkRuntimeConfig(env);
    if (missing.length > 0) {
        console.error('Notebooks missing config:', missing.join(', '));
        return json(
            { error: `Server is not fully configured. Missing ${missing.join(', ')}.` },
            { status: 503 }
        );
    }

    const url = new URL(request.url);
    const method = request.method.toUpperCase();

    try {
        if (method === 'GET') return await handleGet(request, env, url);
        if (method === 'POST') return await handlePost(request, env);
        if (method === 'PUT' || method === 'PATCH') return await handleUpdate(request, env);
        if (method === 'DELETE') return await handleDelete(request, env, url);
        return json(
            { error: 'Method not allowed.' },
            { status: 405, headers: { Allow: 'GET, POST, PUT, PATCH, DELETE' } }
        );
    } catch (err) {
        return mapDbError(err);
    }
}
