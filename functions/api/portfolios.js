// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/portfolios
// File: functions/api/portfolios.js
// Group-isolated, AES-256-GCM encrypted Google Slides-like presentation decks
// for FTC Engineering Portfolios (thumbnails, layouts, themes, speaker notes,
// fullscreen present mode, and optimistic concurrency via `revision`).
// ============================================================================

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const ALLOWED_LAYOUTS = new Set(['title', 'title-body', 'two-column', 'image-right', 'blank']);
const HEX_COLOR_REGEX = /^#[0-9a-fA-F]{3,8}$/;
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

function sanitizeImageUrl(raw) {
    const s = String(raw || '').trim();
    if (!s) return '';
    if (/^https:\/\//i.test(s) || /^data:image\/(png|jpeg|jpg|webp|gif);base64,/i.test(s)) {
        return s.slice(0, 6000);
    }
    return '';
}

const ALLOWED_ALIGNS = new Set(['left', 'center', 'right']);
const ALLOWED_SIZES = new Set(['compact', 'normal', 'large']);
const ALLOWED_TRANSITIONS = new Set(['none', 'fade', 'slide']);

function sanitizeSlides(rawSlides) {
    if (!Array.isArray(rawSlides) || rawSlides.length < 1 || rawSlides.length > 50) {
        return { error: 'A portfolio deck must contain between 1 and 50 slides.' };
    }
    const slides = [];
    for (let i = 0; i < rawSlides.length; i++) {
        const s = rawSlides[i];
        if (!s || typeof s !== 'object') {
            return { error: `Slide ${i + 1} is invalid.` };
        }
        const layout = ALLOWED_LAYOUTS.has(String(s.layout || '')) ? String(s.layout) : 'title-body';
        const bgColor = HEX_COLOR_REGEX.test(String(s.bgColor || '')) ? String(s.bgColor) : '#0b110f';
        const accentColor = HEX_COLOR_REGEX.test(String(s.accentColor || '')) ? String(s.accentColor) : '#34d399';
        const align = ALLOWED_ALIGNS.has(String(s.align || '')) ? String(s.align) : (layout === 'title' ? 'center' : 'left');
        const fontSize = ALLOWED_SIZES.has(String(s.fontSize || '')) ? String(s.fontSize) : 'normal';
        const transition = ALLOWED_TRANSITIONS.has(String(s.transition || '')) ? String(s.transition) : 'fade';
        const id = cleanString(String(s.id || `s_${i + 1}_${crypto.randomUUID().slice(0, 6)}`), 40);
        slides.push({
            id: id || `s_${i + 1}`,
            layout,
            title: cleanString(typeof s.title === 'string' ? s.title : '', 160),
            subtitle: cleanString(typeof s.subtitle === 'string' ? s.subtitle : '', 240),
            body: typeof s.body === 'string' ? s.body.replace(/\r\n/g, '\n').slice(0, 3000) : '',
            body2: typeof s.body2 === 'string' ? s.body2.replace(/\r\n/g, '\n').slice(0, 3000) : '',
            imageUrl: sanitizeImageUrl(s.imageUrl),
            bgColor,
            accentColor,
            align,
            fontSize,
            transition,
            footer: cleanString(typeof s.footer === 'string' ? s.footer : '', 100),
            speakerNotes: typeof s.speakerNotes === 'string' ? s.speakerNotes.replace(/\r\n/g, '\n').slice(0, 2000) : ''
        });
    }
    return { slides };
}

async function readJson(request, maxBytes = 196_608) {
    const lenHeader = Number(request.headers.get('Content-Length') || 0);
    if (lenHeader > maxBytes) {
        return { ok: false, error: 'Deck payload too large.' };
    }
    let text;
    try {
        text = await request.text();
    } catch {
        return { ok: false, error: 'Unable to read request body.' };
    }
    if (encoder.encode(text).byteLength > maxBytes) {
        return { ok: false, error: 'Deck payload too large.' };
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

function portfolioAad(groupId, authorUserId) {
    return `pf:${groupId}:${authorUserId}`;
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
        console.error('Portfolio decrypt failed:', err?.message || err);
        return fallback;
    }
}

async function resolveUsername(groupId, rawUsername, usernameCt, keysByVersion) {
    if (usernameCt && isEncryptedEnvelope(usernameCt)) {
        return tryDecryptField(usernameCt, keysByVersion, `user:${groupId}:username`, String(rawUsername || 'operator'));
    }
    return String(rawUsername || '');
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
        console.error('Portfolios schema mismatch:', msg);
        return json(
            { error: 'Portfolios table is not ready. Apply the latest schema.sql migration to D1.' },
            { status: 503 }
        );
    }
    console.error('Portfolios DB error:', msg);
    return json({ error: 'Database operation failed.' }, { status: 500 });
}

async function formatDeckRow(row, keysByVersion) {
    const aad = portfolioAad(row.group_id, row.author_user_id);
    const [title, slidesRaw, authorUsername, lastEditedByUsername] = await Promise.all([
        tryDecryptField(row.title_ciphertext, keysByVersion, aad, 'Untitled Portfolio'),
        tryDecryptField(row.slides_ciphertext, keysByVersion, aad, '[]'),
        resolveUsername(row.group_id, row.author_username, row.author_username_ct, keysByVersion),
        resolveUsername(row.group_id, row.last_edited_by_username, row.last_edited_by_username_ct, keysByVersion)
    ]);
    let slides = [];
    try {
        const parsed = JSON.parse(slidesRaw);
        if (Array.isArray(parsed)) slides = parsed;
    } catch {
        slides = [];
    }
    return {
        id: row.id,
        group_id: row.group_id,
        title,
        slides,
        slide_count: slides.length || Number(row.slide_count) || 1,
        author_username: authorUsername,
        last_edited_by_username: lastEditedByUsername,
        revision: Number(row.revision) || 1,
        created_at: row.created_at,
        updated_at: row.updated_at
    };
}

async function fetchDeckById(env, id, groupId) {
    return env.DB.prepare(
        `SELECT p.id, p.group_id, p.title_ciphertext, p.slides_ciphertext, p.slide_count,
                p.author_user_id, p.last_edited_by_user_id, p.revision, p.created_at, p.updated_at,
                ua.username AS author_username, ua.username_ciphertext AS author_username_ct,
                ue.username AS last_edited_by_username, ue.username_ciphertext AS last_edited_by_username_ct
         FROM portfolios p
         JOIN users ua ON ua.id = p.author_user_id
         JOIN users ue ON ue.id = p.last_edited_by_user_id
         WHERE p.id = ? AND p.group_id = ?`
    )
        .bind(id, groupId)
        .first();
}

async function handleGet(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const idParam = url.searchParams.get('id');
    const { keysByVersion } = await getAesKeys(env);

    if (idParam) {
        const id = Number(idParam);
        if (!Number.isInteger(id) || id <= 0) {
            return json({ error: 'Invalid portfolio deck ID.' }, { status: 400 });
        }
        const row = await fetchDeckById(env, id, session.group_id);
        if (!row) return json({ error: 'Portfolio deck not found.' }, { status: 404 });
        return json({ deck: await formatDeckRow(row, keysByVersion) });
    }

    const { results } = await env.DB.prepare(
        `SELECT p.id, p.group_id, p.title_ciphertext, p.slides_ciphertext, p.slide_count,
                p.author_user_id, p.last_edited_by_user_id, p.revision, p.created_at, p.updated_at,
                ua.username AS author_username, ua.username_ciphertext AS author_username_ct,
                ue.username AS last_edited_by_username, ue.username_ciphertext AS last_edited_by_username_ct
         FROM portfolios p
         JOIN users ua ON ua.id = p.author_user_id
         JOIN users ue ON ue.id = p.last_edited_by_user_id
         WHERE p.group_id = ?
         ORDER BY p.updated_at DESC, p.id DESC
         LIMIT 50`
    )
        .bind(session.group_id)
        .all();

    const decks = await Promise.all((results || []).map((row) => formatDeckRow(row, keysByVersion)));
    return json({ decks });
}

async function handlePost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const title = cleanString(parsed.data.title, 120) || 'Untitled Engineering Portfolio';
    const slideCheck = sanitizeSlides(parsed.data.slides);
    if (slideCheck.error) return json({ error: slideCheck.error }, { status: 400 });

    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    const aad = portfolioAad(session.group_id, session.user_id);
    const [titleCt, slidesCt] = await Promise.all([
        encryptField(title, activeAesKey, { keyVersion: activeVersion, aad }),
        encryptField(JSON.stringify(slideCheck.slides), activeAesKey, { keyVersion: activeVersion, aad })
    ]);

    const result = await env.DB.prepare(
        `INSERT INTO portfolios (
            group_id, title_ciphertext, slides_ciphertext, slide_count,
            author_user_id, last_edited_by_user_id, revision, encryption_key_version
         ) VALUES (?, ?, ?, ?, ?, ?, 1, ?)`
    )
        .bind(
            session.group_id,
            titleCt,
            slidesCt,
            slideCheck.slides.length,
            session.user_id,
            session.user_id,
            activeVersion
        )
        .run();

    const newId = Number(result.meta?.last_row_id);
    const row = await fetchDeckById(env, newId, session.group_id);
    return json({ ok: true, id: newId, deck: row ? await formatDeckRow(row, keysByVersion) : null }, { status: 201 });
}

async function handleUpdate(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const id = Number(parsed.data.id);
    if (!Number.isInteger(id) || id <= 0) {
        return json({ error: 'Valid numeric deck id is required.' }, { status: 400 });
    }

    const existing = await fetchDeckById(env, id, session.group_id);
    if (!existing) return json({ error: 'Portfolio deck not found.' }, { status: 404 });

    const expectedRev = parsed.data.expected_revision !== undefined ? Number(parsed.data.expected_revision) : null;
    if (expectedRev !== null && (!Number.isInteger(expectedRev) || expectedRev !== Number(existing.revision))) {
        return json(
            {
                error: 'This deck was edited by a teammate. Refresh to load the latest revision before saving.',
                current_revision: Number(existing.revision)
            },
            { status: 409 }
        );
    }

    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    const aad = portfolioAad(existing.group_id, existing.author_user_id);

    const currentTitle = await tryDecryptField(existing.title_ciphertext, keysByVersion, aad, 'Untitled Portfolio');
    const nextTitle = parsed.data.title !== undefined
        ? (cleanString(parsed.data.title, 120) || currentTitle)
        : currentTitle;

    let nextSlides;
    if (parsed.data.slides !== undefined) {
        const slideCheck = sanitizeSlides(parsed.data.slides);
        if (slideCheck.error) return json({ error: slideCheck.error }, { status: 400 });
        nextSlides = slideCheck.slides;
    } else {
        const raw = await tryDecryptField(existing.slides_ciphertext, keysByVersion, aad, '[]');
        try {
            nextSlides = JSON.parse(raw);
        } catch {
            nextSlides = [];
        }
    }

    const [titleCt, slidesCt] = await Promise.all([
        encryptField(nextTitle, activeAesKey, { keyVersion: activeVersion, aad }),
        encryptField(JSON.stringify(nextSlides), activeAesKey, { keyVersion: activeVersion, aad })
    ]);

    const upd = await env.DB.prepare(
        `UPDATE portfolios
         SET title_ciphertext = ?, slides_ciphertext = ?, slide_count = ?,
             last_edited_by_user_id = ?, revision = revision + 1,
             encryption_key_version = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ? AND group_id = ? AND revision = ?`
    )
        .bind(
            titleCt,
            slidesCt,
            nextSlides.length,
            session.user_id,
            activeVersion,
            id,
            session.group_id,
            existing.revision
        )
        .run();

    if (!upd.meta?.changes) {
        return json({ error: 'Concurrent edit detected. Refresh and try saving again.' }, { status: 409 });
    }

    const refreshed = await fetchDeckById(env, id, session.group_id);
    return json({ ok: true, id, deck: refreshed ? await formatDeckRow(refreshed, keysByVersion) : null });
}

async function handleDelete(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const id = Number(url.searchParams.get('id'));
    if (!Number.isInteger(id) || id <= 0) {
        return json({ error: 'Invalid portfolio deck ID.' }, { status: 400 });
    }

    const existing = await fetchDeckById(env, id, session.group_id);
    if (!existing) return json({ error: 'Portfolio deck not found.' }, { status: 404 });

    const isOwner = Number(existing.author_user_id) === Number(session.user_id);
    const isAdmin = session.role === 'ADMIN';
    if (!isOwner && !isAdmin) {
        return json({ error: 'Only the deck author or an Admin can delete this portfolio.' }, { status: 403 });
    }

    await env.DB.prepare(`DELETE FROM portfolios WHERE id = ? AND group_id = ?`)
        .bind(id, session.group_id)
        .run();

    return json({ ok: true, id });
}

export async function onRequest({ request, env }) {
    const missing = checkRuntimeConfig(env);
    if (missing.length > 0) {
        return json({ error: `Server is not fully configured. Missing ${missing.join(', ')}.` }, { status: 503 });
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
