// File: functions/api/[[route]].js
// Consolidated API backend: validation, crypto, auth, /api/me, /api/messages, /api/scouting.
// Updated for schema.sql v3 (DB-backed sessions storing only SHA-256 token hashes,
// random-IV AES-256-GCM for every encrypted column, strict scouting validation).
// Unmatched routes (e.g. /api/ftcscout) pass through cleanly to their own files via next().
//
// Required Cloudflare Pages secrets (Settings -> Variables and Secrets, type "Secret"):
//   DATA_ENCRYPTION_KEY   base64 of 32 random bytes  (openssl rand -base64 32)
//   EMAIL_HMAC_KEY        base64 of >= 32 random bytes (openssl rand -base64 32)
// Optional: DATA_ENCRYPTION_KEY_V2..V10 + ACTIVE_KEY_VERSION for key rotation,
//           DEBUG_ERRORS=true (Preview only) to include error detail in 500 responses.
// Required binding: D1 database bound as DB.

const encoder = new TextEncoder();
const decoder = new TextDecoder();

// ============================================================================
// 1. CONSTANTS, VALIDATION & RESPONSE HELPERS
// ============================================================================
const ALLOWED_SCOPES = new Set(['group', 'captain', 'public']);
const ALLOWED_REACTION_CODES = new Set(['CHECK', 'FIRE', 'WRENCH', 'BOLT', 'EYES']);
const ALLOWED_ALLIANCES = new Set(['RED 1', 'RED 2', 'BLUE 1', 'BLUE 2']);
const ALLOWED_OUTCOMES = new Set(['WIN', 'LOSS', 'TIE']);
const CLIENT_UUID_REGEX = /^[A-Za-z0-9_-]{8,64}$/;

// New accounts must use at least 8 characters; existing accounts created under the
// old 4-character rule can still sign in (login accepts LEGACY_MIN_PASSWORD_LEN).
const MIN_PASSWORD_LEN = 8;
const LEGACY_MIN_PASSWORD_LEN = 4;
const MAX_PASSWORD_LEN = 128;

const DEFAULT_CHANNELS = [
    { name: '#general', description: 'ALL TEAM' },
    { name: '#pit-crew', description: 'HARDWARE' },
    { name: '#drive-team', description: 'STRATEGY' },
    { name: '#programming', description: 'CODE & AUTO' },
    { name: '#cad-build', description: 'DESIGN' },
    { name: '#scouting-intel', description: 'MATCH DATA' }
];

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

function methodNotAllowed(allowHeader) {
    return json(
        { error: 'Method not allowed.' },
        { status: 405, headers: { Allow: allowHeader } }
    );
}

async function readJson(request, maxBytes = 16_384) {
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

function cleanString(value, maxLen = 500) {
    if (typeof value !== 'string') return '';
    return value.replace(/\r\n/g, '\n').trim().slice(0, maxLen);
}

function isValidTeamId(value) {
    return /^[A-Z0-9_-]{2,20}$/.test(String(value || ''));
}

function isValidUsername(value) {
    return /^[A-Za-z0-9_-]{3,24}$/.test(String(value || ''));
}

function normalizeChannelName(raw) {
    if (typeof raw !== 'string') return '';
    let cleaned = raw.trim().toLowerCase().replace(/[\s_]+/g, '-');
    if (!cleaned) return '';
    if (!cleaned.startsWith('#')) cleaned = '#' + cleaned;
    return /^#[a-z0-9][a-z0-9-]{0,28}$/.test(cleaned) ? cleaned : '';
}

function safeJsonParse(raw, fallback) {
    if (typeof raw !== 'string' || !raw.trim()) return fallback;
    try {
        return JSON.parse(raw);
    } catch {
        return fallback;
    }
}

function safeJsonObject(raw) {
    const parsed = safeJsonParse(raw, null);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
}

// Returns an integer in [min, max], `fallback` when the value is absent, or null when the
// value is present but invalid. Rejecting (instead of silently clamping) keeps garbage
// such as "abc", -5, 3.7 or 1e9 out of the database.
function strictInt(val, min, max, fallback = null) {
    if (val === undefined || val === null || val === '') return fallback;
    const n = typeof val === 'number' ? val : Number(String(val).trim());
    if (!Number.isInteger(n) || n < min || n > max) return null;
    return n;
}

// Returns 0/1, 0 when absent, or null when present but not a recognizable boolean.
function strictBit(val) {
    if (val === undefined || val === null || val === '') return 0;
    if (val === 1 || val === true || val === '1' || val === 'true') return 1;
    if (val === 0 || val === false || val === '0' || val === 'false') return 0;
    return null;
}

function mapDbError(err) {
    const msg = String(err?.message || err || '');
    if (msg.includes('UNIQUE constraint failed')) {
        return json({ error: 'That record already exists.' }, { status: 409 });
    }
    if (msg.includes('no such table') || msg.includes('no such column')) {
        console.error('Database schema mismatch:', msg);
        return json(
            { error: 'Database schema is out of date. Apply the latest schema.sql migration to D1.' },
            { status: 503 }
        );
    }
    console.error('Database error:', msg);
    return json({ error: 'Database operation failed.' }, { status: 500 });
}

// ============================================================================
// 2. CRYPTO & TOKEN HELPERS (PBKDF2, AES-256-GCM, HMAC)
// ============================================================================
const PBKDF2_ITERATIONS = 100_000;
const SALT_BYTES = 16;
const DERIVED_KEY_BITS = 256;
const AES_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const ENVELOPE_REGEX = /^v\d+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/;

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

function bytesToBase64Url(bytes) {
    return bytesToBase64(bytes).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}

function base64UrlToBytes(str) {
    const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4));
    return base64ToBytes(str.replaceAll('-', '+').replaceAll('_', '/') + pad);
}

function timingSafeEqual(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
        diff |= a[i] ^ b[i];
    }
    return diff === 0;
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

async function importAesKey(base64Secret) {
    const clean = typeof base64Secret === 'string' ? base64Secret.trim() : '';
    if (!clean) throw new Error('Missing DATA_ENCRYPTION_KEY secret');

    let raw;
    try {
        raw = base64ToBytes(clean);
    } catch {
        throw new Error('DATA_ENCRYPTION_KEY must be valid base64 (use: openssl rand -base64 32)');
    }
    if (raw.byteLength !== 32) {
        throw new Error('DATA_ENCRYPTION_KEY must decode to exactly 32 bytes (256 bits)');
    }
    return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

async function importHmacKey(base64Secret) {
    const clean = typeof base64Secret === 'string' ? base64Secret.trim() : '';
    if (!clean) throw new Error('Missing EMAIL_HMAC_KEY secret');

    let raw;
    try {
        raw = base64ToBytes(clean);
    } catch {
        throw new Error('EMAIL_HMAC_KEY must be valid base64 (use: openssl rand -base64 32)');
    }
    if (raw.byteLength < 32) {
        throw new Error('EMAIL_HMAC_KEY must decode to at least 32 bytes');
    }
    return crypto.subtle.importKey(
        'raw',
        raw,
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign', 'verify']
    );
}

async function hashPassword(password) {
    if (typeof password !== 'string' || password.length === 0) {
        throw new Error('Password must be a non-empty string');
    }
    const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
    const keyMaterial = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, [
        'deriveBits'
    ]);
    const bits = await crypto.subtle.deriveBits(
        { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: PBKDF2_ITERATIONS },
        keyMaterial,
        DERIVED_KEY_BITS
    );
    return `v1$pbkdf2-sha256$${PBKDF2_ITERATIONS}$${bytesToBase64(salt)}$${bytesToBase64(new Uint8Array(bits))}`;
}

async function verifyPassword(password, storedHash) {
    if (typeof password !== 'string' || typeof storedHash !== 'string') return false;
    const parts = storedHash.split('$');
    if (parts.length !== 5 || parts[0] !== 'v1' || parts[1] !== 'pbkdf2-sha256') return false;

    const iterations = Number(parts[2]);
    if (!Number.isInteger(iterations) || iterations < 10_000 || iterations > 100_000) return false;

    let salt;
    let expected;
    try {
        salt = base64ToBytes(parts[3]);
        expected = base64ToBytes(parts[4]);
    } catch {
        return false;
    }
    if (salt.byteLength < 8 || expected.byteLength !== 32) return false;

    const keyMaterial = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, [
        'deriveBits'
    ]);
    const derived = new Uint8Array(
        await crypto.subtle.deriveBits(
            { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
            keyMaterial,
            expected.byteLength * 8
        )
    );
    return timingSafeEqual(derived, expected);
}

// SHA-256 hex digest. Used to store session tokens: the DB only ever sees the hash, so a
// leaked dump cannot be replayed as a login.
async function sha256Hex(text) {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(text)));
    let hex = '';
    for (const b of digest) hex += b.toString(16).padStart(2, '0');
    return hex;
}

// NOTE: email ciphertext previously used an HMAC-derived (deterministic) IV. Lookups are
// served by email_blind_index, so determinism bought nothing and risked AES-GCM nonce
// reuse. Emails are now encrypted with encryptField() (fresh random 96-bit IV). Old
// ciphertexts remain decryptable because decryptField() reads the IV from the envelope.

async function computeEmailBlindIndex(email, hmacKey) {
    const normalized = String(email || '').trim().toLowerCase();
    const sigBuf = await crypto.subtle.sign('HMAC', hmacKey, encoder.encode(`email-idx:${normalized}`));
    return bytesToBase64Url(new Uint8Array(sigBuf));
}

async function computeUsernameBlindIndex(groupId, username, hmacKey) {
    const g = String(groupId || '').trim().toUpperCase();
    const u = String(username || '').trim().toLowerCase();
    const sigBuf = await crypto.subtle.sign('HMAC', hmacKey, encoder.encode(`username-idx:${g}:${u}`));
    return bytesToBase64Url(new Uint8Array(sigBuf));
}

async function computeJoinCodeBlindIndex(groupId, joinCode, hmacKey) {
    const g = String(groupId || '').trim().toUpperCase();
    const c = String(joinCode || '').trim().toLowerCase();
    const sigBuf = await crypto.subtle.sign('HMAC', hmacKey, encoder.encode(`join-code-idx:${g}:${c}`));
    return bytesToBase64Url(new Uint8Array(sigBuf));
}

async function encryptUsername(groupId, username, aesKey, hmacKey, keyVersion = 1) {
    const clean = String(username || '').trim();
    const [ciphertext, blindIndex] = await Promise.all([
        encryptField(clean, aesKey, { keyVersion, aad: `user:${groupId}:username` }),
        computeUsernameBlindIndex(groupId, clean, hmacKey)
    ]);
    return { ciphertext, blindIndex };
}

async function resolveUsername(groupId, rawUsername, usernameCiphertext, keysByVersion) {
    if (usernameCiphertext && isEncryptedEnvelope(usernameCiphertext)) {
        return tryDecryptField(usernameCiphertext, keysByVersion, `user:${groupId}:username`, String(rawUsername || 'operator'));
    }
    return String(rawUsername || '');
}

// One-time, zero-downtime migration helper: encrypts any legacy user row whose
// username_ciphertext is still NULL using the live runtime secrets, replacing
// users.username with an opaque placeholder (`enc_<id>`). Safe to call repeatedly.
async function backfillEncryptedUsernames(env) {
    const { results } = await env.DB.prepare(
        `SELECT id, group_id, username
         FROM users
         WHERE username_ciphertext IS NULL OR username_blind_index IS NULL
         LIMIT 50`
    ).all();
    if (!results || results.length === 0) return;

    const { activeVersion, activeAesKey, hmacKey } = await getCryptoKeys(env);
    for (const row of results) {
        if (!row.username || String(row.username).startsWith('enc_')) continue;
        const { ciphertext, blindIndex } = await encryptUsername(
            row.group_id,
            row.username,
            activeAesKey,
            hmacKey,
            activeVersion
        );
        const placeholder = `enc_${row.id}`;
        await env.DB.prepare(
            `UPDATE users
             SET username = ?,
                 username_ciphertext = ?,
                 username_blind_index = ?,
                 updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = ? AND username_ciphertext IS NULL`
        )
            .bind(placeholder, ciphertext, blindIndex, row.id)
            .run();
    }
}

async function encryptField(plaintext, aesKey, { keyVersion = 1, aad = '' } = {}) {
    if (typeof plaintext !== 'string') throw new Error('Plaintext must be a string');
    const iv = crypto.getRandomValues(new Uint8Array(AES_IV_BYTES));
    const params = { name: 'AES-GCM', iv };
    if (aad) params.additionalData = encoder.encode(aad);

    const cipherBuf = await crypto.subtle.encrypt(params, aesKey, encoder.encode(plaintext));
    return `v${keyVersion}:${bytesToBase64(iv)}:${bytesToBase64(new Uint8Array(cipherBuf))}`;
}

async function decryptField(stored, keysByVersion, aad = '') {
    if (typeof stored !== 'string') throw new Error('Ciphertext must be a string');
    const parts = stored.split(':');
    if (parts.length !== 3 || !parts[0].startsWith('v')) {
        throw new Error('Invalid ciphertext format');
    }

    const version = Number(parts[0].slice(1));
    const aesKey = keysByVersion[version];
    if (!aesKey) throw new Error(`Missing decryption key for version ${version}`);

    const params = { name: 'AES-GCM', iv: base64ToBytes(parts[1]) };
    if (aad) params.additionalData = encoder.encode(aad);

    const plainBuf = await crypto.subtle.decrypt(params, aesKey, base64ToBytes(parts[2]));
    return decoder.decode(plainBuf);
}

// Pass `fallback` to degrade safely per row instead of failing an entire feed
async function tryDecryptField(stored, keysByVersion, aad = '', fallback = null) {
    if (stored === null || stored === undefined || stored === '') return '';
    if (!isEncryptedEnvelope(stored)) return String(stored);
    try {
        return await decryptField(stored, keysByVersion, aad);
    } catch (err) {
        if (fallback !== null) {
            console.error('Field decryption failed:', err?.message || err);
            return fallback;
        }
        throw err;
    }
}

async function signToken(payload, hmacKey) {
    const payloadB64 = bytesToBase64Url(encoder.encode(JSON.stringify(payload)));
    const sigBuf = await crypto.subtle.sign('HMAC', hmacKey, encoder.encode(`ftc-token:${payloadB64}`));
    return `${payloadB64}.${bytesToBase64Url(new Uint8Array(sigBuf))}`;
}

async function verifyToken(token, hmacKey, expectedType) {
    if (typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 2) return null;

    const [payloadB64, sigB64] = parts;
    let givenSig;
    try {
        givenSig = base64UrlToBytes(sigB64);
    } catch {
        return null;
    }

    const expectedSig = new Uint8Array(
        await crypto.subtle.sign('HMAC', hmacKey, encoder.encode(`ftc-token:${payloadB64}`))
    );
    if (!timingSafeEqual(givenSig, expectedSig)) return null;

    try {
        const data = JSON.parse(decoder.decode(base64UrlToBytes(payloadB64)));
        if (
            !data ||
            data.typ !== expectedType ||
            !Number.isInteger(data.uid) ||
            data.uid <= 0 ||
            typeof data.gid !== 'string' ||
            !Number.isFinite(data.exp) ||
            data.exp <= Math.floor(Date.now() / 1000)
        ) {
            return null;
        }
        return data;
    } catch {
        return null;
    }
}

// ============================================================================
// 3. AUTH & SESSION HELPERS
// ============================================================================
const SESSION_TTL_SECONDS = 7 * 86_400; // 7 days
const CHALLENGE_TTL_SECONDS = 5 * 60; // 5 minutes

function messageAad(row) {
    return `msg:${row.group_id}:${row.scope}:${row.channel}:${row.author_username}`;
}

async function getCryptoKeys(env) {
    const keysByVersion = {};
    if (env.DATA_ENCRYPTION_KEY) {
        keysByVersion[1] = await importAesKey(env.DATA_ENCRYPTION_KEY);
    }
    for (let v = 2; v <= 10; v++) {
        const secret = env[`DATA_ENCRYPTION_KEY_V${v}`];
        if (secret) keysByVersion[v] = await importAesKey(secret);
    }

    const rawVersion = env.ACTIVE_KEY_VERSION || '1';
    const activeVersion = Number(rawVersion);
    if (!Number.isInteger(activeVersion) || activeVersion < 1 || activeVersion > 10) {
        throw new Error(`Invalid ACTIVE_KEY_VERSION: ${rawVersion}`);
    }

    const activeAesKey = keysByVersion[activeVersion];
    if (!activeAesKey) {
        throw new Error(`Missing DATA_ENCRYPTION_KEY for active version ${activeVersion}`);
    }

    const hmacKey = await importHmacKey(env.EMAIL_HMAC_KEY);
    return { activeVersion, activeAesKey, keysByVersion, hmacKey };
}

// Issues an opaque 256-bit random session token. Only its SHA-256 hash is stored in
// sessions.token_hash, so sessions can be revoked (logout) and a DB dump cannot be
// replayed. Replaces the old stateless HMAC token, which could never be revoked.
async function createSessionToken(env, user) {
    const token = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)));
    const tokenHash = await sha256Hex(token);

    // Opportunistic cleanup of expired/revoked sessions for this user.
    await env.DB.prepare(
        `DELETE FROM sessions
         WHERE user_id = ?
           AND (expires_at <= strftime('%Y-%m-%dT%H:%M:%SZ', 'now') OR revoked_at IS NOT NULL)`
    )
        .bind(user.id)
        .run();

    await env.DB.prepare(
        `INSERT INTO sessions (id, token_hash, user_id, group_id, expires_at)
         VALUES (?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?))`
    )
        .bind(crypto.randomUUID(), tokenHash, user.id, user.group_id, `+${SESSION_TTL_SECONDS} seconds`)
        .run();

    return token;
}

async function revokeSessionToken(env, token) {
    if (!token) return;
    const tokenHash = await sha256Hex(token);
    await env.DB.prepare(
        `UPDATE sessions SET revoked_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE token_hash = ? AND revoked_at IS NULL`
    )
        .bind(tokenHash)
        .run();
}

async function createChallengeToken(user, hmacKey) {
    return signToken(
        {
            typ: '2fa_challenge',
            uid: user.id,
            gid: user.group_id,
            enroll: !user.second_password_hash,
            exp: Math.floor(Date.now() / 1000) + CHALLENGE_TTL_SECONDS
        },
        hmacKey
    );
}

async function verifyChallengeToken(token, hmacKey) {
    return verifyToken(token, hmacKey, '2fa_challenge');
}

function readSessionHeader(request) {
    const direct = request.headers.get('X-Session-Token');
    if (direct && direct.trim()) return direct.trim();
    const auth = request.headers.get('Authorization') || '';
    if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
    return null;
}

async function getSession(request, env) {
    const token = readSessionHeader(request);
    // Opaque tokens are 43 base64url chars; reject anything else before touching D1.
    if (!token || !/^[A-Za-z0-9_-]{43}$/.test(token)) return null;

    const tokenHash = await sha256Hex(token);
    const user = await env.DB.prepare(
        `SELECT u.id, u.group_id, u.username, u.username_ciphertext, u.role, u.second_password_hash
         FROM sessions s
         JOIN users u ON u.id = s.user_id AND u.group_id = s.group_id
         WHERE s.token_hash = ?
           AND s.revoked_at IS NULL
           AND s.expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')`
    )
        .bind(tokenHash)
        .first();

    if (!user) return null;

    const { keysByVersion } = await getCryptoKeys(env);
    const username = await resolveUsername(user.group_id, user.username, user.username_ciphertext, keysByVersion);

    return {
        user_id: user.id,
        group_id: user.group_id,
        username,
        role: user.role,
        has_second_password: Boolean(user.second_password_hash)
    };
}

async function requireAuth(request, env) {
    const session = await getSession(request, env);
    if (!session) {
        return { response: json({ error: 'Authentication required.' }, { status: 401 }) };
    }
    return { session };
}

async function requireRole(request, env, allowedRoles) {
    const { session, response } = await requireAuth(request, env);
    if (response) return { response };
    if (!allowedRoles.includes(session.role)) {
        return { response: json({ error: 'Insufficient permissions.' }, { status: 403 }) };
    }
    return { session };
}

// ============================================================================
// 4. /api/me (2FA Auth, Registration, Session Check & Roster Roles)
// ============================================================================
const DUMMY_HASH =
    'v1$pbkdf2-sha256$100000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

async function fetchRoster(env, groupId) {
    const { results } = await env.DB.prepare(
        `SELECT username, username_ciphertext, role, created_at
         FROM users
         WHERE group_id = ?
         ORDER BY CASE role WHEN 'ADMIN' THEN 0 WHEN 'CAPTAIN' THEN 1 ELSE 2 END, id ASC`
    )
        .bind(groupId)
        .all();
    const { keysByVersion } = await getCryptoKeys(env);
    const rows = await Promise.all(
        (results || []).map(async (r) => ({
            username: await resolveUsername(groupId, r.username, r.username_ciphertext, keysByVersion),
            role: r.role,
            created_at: r.created_at
        }))
    );
    const roleRank = { ADMIN: 0, CAPTAIN: 1, MEMBER: 2 };
    rows.sort((a, b) => (roleRank[a.role] ?? 9) - (roleRank[b.role] ?? 9) || a.username.localeCompare(b.username));
    return rows;
}

function publicUser(user) {
    return {
        id: user.id ?? user.user_id,
        group_id: user.group_id,
        username: user.username,
        role: user.role,
        has_second_password: Boolean(user.has_second_password ?? user.second_password_hash)
    };
}

async function handleMeGet(request, env) {
    const session = await getSession(request, env);
    if (!session) {
        return json({ authenticated: false, registered: false });
    }

    const roster = await fetchRoster(env, session.group_id);
    return json({
        authenticated: true,
        registered: true,
        user: publicUser(session),
        roster
    });
}

async function handleMePost(request, env) {
    const parsed = await readJson(request, 8192);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const step = String(parsed.data.step || '').trim();

    if (step === 'register') {
        const groupId = String(parsed.data.groupId || '').trim().toUpperCase();
        const username = String(parsed.data.username || '').trim();
        const password = parsed.data.password;
        const secondPassword = parsed.data.secondPassword;

        if (!isValidTeamId(groupId)) {
            return json({ error: 'Group Code must be 2–20 letters, numbers, _, or -.' }, { status: 400 });
        }
        if (!isValidUsername(username)) {
            return json({ error: 'Username must be 3–24 letters, numbers, _, or -.' }, { status: 400 });
        }
        if (typeof password !== 'string' || password.length < MIN_PASSWORD_LEN || password.length > MAX_PASSWORD_LEN) {
            return json(
                { error: `Primary password must be ${MIN_PASSWORD_LEN}–${MAX_PASSWORD_LEN} characters.` },
                { status: 400 }
            );
        }
        if (
            typeof secondPassword !== 'string' ||
            secondPassword.length < MIN_PASSWORD_LEN ||
            secondPassword.length > MAX_PASSWORD_LEN
        ) {
            return json(
                { error: `2FA second password must be ${MIN_PASSWORD_LEN}–${MAX_PASSWORD_LEN} characters.` },
                { status: 400 }
            );
        }
        if (secondPassword === password) {
            return json({ error: '2FA second password must differ from your primary password.' }, { status: 400 });
        }

        const { activeVersion, activeAesKey, hmacKey } = await getCryptoKeys(env);
        const syntheticEmail = `${username.toLowerCase()}@${groupId.toLowerCase()}.local`;
        const encryptedEmail = await encryptField(syntheticEmail, activeAesKey, {
            keyVersion: activeVersion,
            aad: `user:${groupId}:email`
        });
        const emailBlindIndex = await computeEmailBlindIndex(syntheticEmail, hmacKey);
        const { ciphertext: encryptedUsername, blindIndex: usernameBlindIndex } = await encryptUsername(
            groupId,
            username,
            activeAesKey,
            hmacKey,
            activeVersion
        );

        const existing = await env.DB.prepare(
            `SELECT id FROM users
             WHERE email_blind_index = ?
                OR (group_id = ? AND username_blind_index = ?)`
        )
            .bind(emailBlindIndex, groupId, usernameBlindIndex)
            .first();
        if (existing) {
            return json({ error: 'That username is already registered in this group.' }, { status: 409 });
        }

        // First person to claim a group becomes ADMIN and sets an encrypted Group Join Code.
        const rawGroupCode = String(parsed.data.groupCode || '').trim();
        await env.DB.prepare(`INSERT OR IGNORE INTO teams (id, name) VALUES (?, ?)`)
            .bind(groupId, `Team ${groupId}`)
            .run();

        const countRow = await env.DB.prepare(`SELECT COUNT(*) AS count FROM users WHERE group_id = ?`)
            .bind(groupId)
            .first();
        const isFirstMember = (countRow?.count || 0) === 0;
        const role = isFirstMember ? 'ADMIN' : 'MEMBER';

        const teamRow = await env.DB.prepare(
            `SELECT join_code_blind_index FROM teams WHERE id = ?`
        ).bind(groupId).first();

        if (isFirstMember) {
            if (rawGroupCode.length < 4 || rawGroupCode.length > 40) {
                return json(
                    { error: 'As the first member claiming this group (ADMIN), set a Group Join Code (4–40 characters) for teammates to join.' },
                    { status: 400 }
                );
            }
            const joinCodeCt = await encryptField(rawGroupCode, activeAesKey, {
                keyVersion: activeVersion,
                aad: `team:${groupId}:join_code`
            });
            const joinCodeBidx = await computeJoinCodeBlindIndex(groupId, rawGroupCode, hmacKey);
            await env.DB.prepare(
                `UPDATE teams SET join_code_ciphertext = ?, join_code_blind_index = ? WHERE id = ?`
            ).bind(joinCodeCt, joinCodeBidx, groupId).run();
        } else if (teamRow?.join_code_blind_index) {
            if (!rawGroupCode) {
                return json(
                    { error: 'This group is protected. Enter the Group Join Code set by your team ADMIN.' },
                    { status: 403 }
                );
            }
            const suppliedBidx = await computeJoinCodeBlindIndex(groupId, rawGroupCode, hmacKey);
            if (!timingSafeEqual(suppliedBidx, String(teamRow.join_code_blind_index))) {
                return json({ error: 'Invalid Group Join Code for this group.' }, { status: 403 });
            }
        }

        const [passwordHash, secondPasswordHash] = await Promise.all([
            hashPassword(password),
            hashPassword(secondPassword)
        ]);

        // Store an opaque non-PII placeholder in users.username so plaintext never lands in D1.
        const opaquePlaceholder = `enc_${crypto.randomUUID().slice(0, 12)}`;

        try {
            const result = await env.DB.prepare(
                `INSERT INTO users (
                    group_id, email_ciphertext, email_blind_index,
                    username, username_ciphertext, username_blind_index,
                    password_hash, second_password_hash, role, encryption_key_version
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
            )
                .bind(
                    groupId,
                    encryptedEmail,
                    emailBlindIndex,
                    opaquePlaceholder,
                    encryptedUsername,
                    usernameBlindIndex,
                    passwordHash,
                    secondPasswordHash,
                    role,
                    activeVersion
                )
                .run();

            const userId = Number(result.meta?.last_row_id);
            if (!Number.isInteger(userId) || userId <= 0) {
                return json({ error: 'Account insert did not return a valid user ID.' }, { status: 500 });
            }

            const user = {
                id: userId,
                group_id: groupId,
                username,
                role,
                has_second_password: true
            };
            const token = await createSessionToken(env, user);
            return json({ authenticated: true, registered: true, token, user }, { status: 201 });
        } catch (err) {
            return mapDbError(err);
        }
    }

    if (step === 'login_step1') {
        const groupId = String(parsed.data.groupId || '').trim().toUpperCase();
        const username = String(parsed.data.username || '').trim();
        const password = parsed.data.password;

        if (
            !isValidTeamId(groupId) ||
            !isValidUsername(username) ||
            typeof password !== 'string' ||
            password.length < LEGACY_MIN_PASSWORD_LEN ||
            password.length > MAX_PASSWORD_LEN
        ) {
            return json({ error: 'Invalid Group Code, username, or password.' }, { status: 401 });
        }

        const { hmacKey, keysByVersion } = await getCryptoKeys(env);
        const usernameBlindIndex = await computeUsernameBlindIndex(groupId, username, hmacKey);

        const user = await env.DB.prepare(
            `SELECT id, group_id, username, username_ciphertext, role, password_hash, second_password_hash
             FROM users
             WHERE group_id = ? AND username_blind_index = ?`
        )
            .bind(groupId, usernameBlindIndex)
            .first();

        const valid = await verifyPassword(password, user ? user.password_hash : DUMMY_HASH);
        if (!user || !valid) {
            return json({ error: 'Invalid Group Code, username, or password.' }, { status: 401 });
        }

        const resolvedUsername = await resolveUsername(user.group_id, user.username, user.username_ciphertext, keysByVersion);
        const challengeToken = await createChallengeToken(user, hmacKey);

        return json({
            requires2FA: true,
            challengeToken,
            groupId: user.group_id,
            username: resolvedUsername,
            needs2FAEnrollment: !user.second_password_hash
        });
    }

    if (step === 'login_step2') {
        const challengeToken = parsed.data.challengeToken;
        const secondPassword = parsed.data.secondPassword;

        if (
            typeof secondPassword !== 'string' ||
            secondPassword.length < LEGACY_MIN_PASSWORD_LEN ||
            secondPassword.length > MAX_PASSWORD_LEN
        ) {
            return json({ error: 'Invalid 2FA security password.' }, { status: 400 });
        }

        const { hmacKey, keysByVersion } = await getCryptoKeys(env);
        const challenge = await verifyChallengeToken(challengeToken, hmacKey);
        if (!challenge) {
            return json({ error: '2FA session expired. Please sign in again.' }, { status: 401 });
        }

        const user = await env.DB.prepare(
            `SELECT id, group_id, username, username_ciphertext, role, password_hash, second_password_hash
             FROM users
             WHERE id = ? AND group_id = ?`
        )
            .bind(challenge.uid, challenge.gid)
            .first();

        if (!user) {
            return json({ error: 'Account no longer exists.' }, { status: 401 });
        }

        if (!user.second_password_hash) {
            // First-time enrollment: apply the current (stronger) password policy.
            if (secondPassword.length < MIN_PASSWORD_LEN) {
                return json(
                    { error: `2FA second password must be ${MIN_PASSWORD_LEN}–${MAX_PASSWORD_LEN} characters.` },
                    { status: 400 }
                );
            }
            const sameAsPrimary = await verifyPassword(secondPassword, user.password_hash);
            if (sameAsPrimary) {
                return json(
                    { error: '2FA second password must differ from your primary password.' },
                    { status: 400 }
                );
            }
            const newSecondHash = await hashPassword(secondPassword);
            // Guard against a concurrent enrollment overwriting an existing 2FA password.
            // Also accept '' so legacy v1 rows (DEFAULT '') can complete first-time enrollment.
            const upd = await env.DB.prepare(
                `UPDATE users
                 SET second_password_hash = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
                 WHERE id = ? AND (second_password_hash IS NULL OR second_password_hash = '')`
            )
                .bind(newSecondHash, user.id)
                .run();
            if (!upd.meta?.changes) {
                return json({ error: '2FA session expired. Please sign in again.' }, { status: 401 });
            }
        } else {
            const secondValid = await verifyPassword(secondPassword, user.second_password_hash);
            if (!secondValid) {
                return json({ error: 'Invalid 2FA security password.' }, { status: 401 });
            }
        }

        const resolvedUsername = await resolveUsername(user.group_id, user.username, user.username_ciphertext, keysByVersion);
        const token = await createSessionToken(env, user);
        return json({
            authenticated: true,
            registered: true,
            token,
            user: publicUser({ ...user, username: resolvedUsername, has_second_password: true })
        });
    }

    if (step === 'logout') {
        await revokeSessionToken(env, readSessionHeader(request));
        return json({ ok: true, authenticated: false });
    }

    if (step === 'set_role') {
        const { session, response } = await requireRole(request, env, ['ADMIN']);
        if (response) return response;

        const targetUsername = String(parsed.data.targetUsername || '').trim();
        const nextRole = String(parsed.data.role || '').trim().toUpperCase();

        if (!isValidUsername(targetUsername)) {
            return json({ error: 'Invalid target username.' }, { status: 400 });
        }
        if (!['ADMIN', 'CAPTAIN', 'MEMBER'].includes(nextRole)) {
            return json({ error: 'Role must be ADMIN, CAPTAIN, or MEMBER.' }, { status: 400 });
        }

        const { hmacKey } = await getCryptoKeys(env);
        const targetBidx = await computeUsernameBlindIndex(session.group_id, targetUsername, hmacKey);
        const target = await env.DB.prepare(
            `SELECT id, role FROM users WHERE group_id = ? AND username_blind_index = ?`
        )
            .bind(session.group_id, targetBidx)
            .first();

        if (!target) {
            return json({ error: 'Operator not found in your group.' }, { status: 404 });
        }
        if (target.id === session.user_id && nextRole !== 'ADMIN') {
            return json({ error: 'You cannot demote yourself from ADMIN.' }, { status: 403 });
        }
        if (target.role === 'ADMIN' && nextRole !== 'ADMIN') {
            const adminCount = await env.DB.prepare(
                `SELECT COUNT(*) AS count FROM users WHERE group_id = ? AND role = 'ADMIN'`
            ).bind(session.group_id).first();
            if ((adminCount?.count || 0) <= 1) {
                return json({ error: 'Cannot demote the last remaining ADMIN in the group.' }, { status: 403 });
            }
        }

        await env.DB.prepare(
            `UPDATE users
             SET role = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = ? AND group_id = ?`
        )
            .bind(nextRole, target.id, session.group_id)
            .run();

        const roster = await fetchRoster(env, session.group_id);
        return json({ ok: true, roster });
    }

    return json({ error: 'Unsupported auth action.' }, { status: 400 });
}

// ============================================================================
// 5. /api/messages (Channels, Chat, Polls, Reactions, Pins, Captain & Public)
// ============================================================================
async function fetchMergedChannels(env, groupId) {
    const { results } = await env.DB.prepare(
        `SELECT name, description FROM chat_channels WHERE group_id = ? ORDER BY name ASC`
    )
        .bind(groupId)
        .all();

    const byName = new Map();
    for (const ch of DEFAULT_CHANNELS) {
        byName.set(ch.name.toLowerCase(), ch);
    }
    for (const row of results || []) {
        const key = String(row.name || '').toLowerCase();
        if (key && !byName.has(key)) {
            byName.set(key, { name: row.name, description: row.description || 'SUBTEAM' });
        }
    }
    return Array.from(byName.values());
}

function sanitizePollInput(poll) {
    if (!poll) return null;
    if (typeof poll !== 'object') return { error: 'Invalid poll format.' };

    const question = cleanString(poll.question, 140);
    if (!question) return { error: 'Poll question is required.' };
    if (!Array.isArray(poll.options) || poll.options.length < 2 || poll.options.length > 6) {
        return { error: 'Poll must contain between 2 and 6 options.' };
    }

    const options = [];
    for (const opt of poll.options) {
        const label = cleanString(typeof opt === 'string' ? opt : opt?.label, 60);
        if (!label) return { error: 'Poll options cannot be empty.' };
        options.push({ label, voters: [] });
    }
    return { value: { question, options } };
}

function buildMemberKey(session) {
    return `${String(session.group_id).toUpperCase()}:${session.username.toLowerCase()}`;
}

// Re-validates decrypted poll JSON before it leaves the API. Corrupted or legacy rows
// are dropped ('') instead of shipping malformed data to the client renderer.
function normalizePollOutput(raw) {
    const poll = safeJsonParse(raw, null);
    if (!poll || typeof poll !== 'object' || typeof poll.question !== 'string' || !Array.isArray(poll.options)) {
        return '';
    }
    if (
        poll.options.length < 2 ||
        poll.options.length > 6 ||
        !poll.options.every((o) => o && typeof o.label === 'string')
    ) {
        return '';
    }
    // Keep option order intact: vote_poll addresses options by index.
    const options = poll.options.map((o) => ({
        label: o.label.slice(0, 60),
        voters: Array.isArray(o.voters) ? o.voters.filter((v) => typeof v === 'string') : []
    }));
    return JSON.stringify({ question: poll.question.slice(0, 140), options });
}

async function fetchAccessibleMessage(env, id, session) {
    const msg = await env.DB.prepare(
        `SELECT m.id, m.group_id, m.scope, m.channel, m.author_user_id,
                u.username AS author_username, u.username_ciphertext AS author_username_ct,
                u.role AS author_role,
                m.body_ciphertext AS body, m.is_pinned, m.reactions_json,
                m.poll_ciphertext AS poll_json
         FROM messages m
         JOIN users u ON u.id = m.author_user_id
         WHERE m.id = ?`
    )
        .bind(id)
        .first();

    if (!msg) return null;
    if (msg.scope !== 'public' && msg.group_id !== session.group_id) return null;
    const { keysByVersion } = await getCryptoKeys(env);
    msg.author_username = await resolveUsername(msg.group_id, msg.author_username, msg.author_username_ct, keysByVersion);
    return msg;
}

async function handleMessagesGet(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const scope = url.searchParams.get('scope') || 'group';
    if (!ALLOWED_SCOPES.has(scope)) {
        return json({ error: 'Invalid message scope.' }, { status: 400 });
    }

    const channels = await fetchMergedChannels(env, session.group_id);
    let rows;

    if (scope === 'group') {
        const channel = normalizeChannelName(url.searchParams.get('channel') || '#general');
        if (!channel) return json({ error: 'Invalid channel name.' }, { status: 400 });

        const res = await env.DB.prepare(
            `SELECT m.id, m.group_id, m.scope, m.channel,
                    u.username AS author_username, u.username_ciphertext AS author_username_ct,
                    u.role AS author_role,
                    m.body_ciphertext AS body, m.reply_to_id,
                    m.reply_preview_ciphertext AS reply_preview,
                    m.is_pinned, m.reactions_json,
                    m.poll_ciphertext AS poll_json, m.created_at
             FROM messages m
             JOIN users u ON u.id = m.author_user_id
             WHERE m.scope = 'group' AND m.group_id = ? AND m.channel = ?
             ORDER BY m.id DESC
             LIMIT 100`
        )
            .bind(session.group_id, channel)
            .all();
        rows = (res.results || []).reverse();
    } else if (scope === 'captain') {
        const res = await env.DB.prepare(
            `SELECT m.id, m.group_id, m.scope, m.channel,
                    u.username AS author_username, u.username_ciphertext AS author_username_ct,
                    u.role AS author_role,
                    m.body_ciphertext AS body, m.reply_to_id,
                    m.reply_preview_ciphertext AS reply_preview,
                    m.is_pinned, m.reactions_json,
                    m.poll_ciphertext AS poll_json, m.created_at
             FROM messages m
             JOIN users u ON u.id = m.author_user_id
             WHERE m.scope = 'captain' AND m.group_id = ?
             ORDER BY m.id DESC
             LIMIT 100`
        )
            .bind(session.group_id)
            .all();
        rows = res.results || [];
    } else {
        const res = await env.DB.prepare(
            `SELECT m.id, m.group_id, m.scope, m.channel,
                    u.username AS author_username, u.username_ciphertext AS author_username_ct,
                    u.role AS author_role,
                    m.body_ciphertext AS body, m.reply_to_id,
                    m.reply_preview_ciphertext AS reply_preview,
                    m.is_pinned, m.reactions_json,
                    m.poll_ciphertext AS poll_json, m.created_at
             FROM messages m
             JOIN users u ON u.id = m.author_user_id
             WHERE m.scope = 'public'
             ORDER BY m.id DESC
             LIMIT 100`
        ).all();
        rows = (res.results || []).reverse();
    }

    const { keysByVersion } = await getCryptoKeys(env);

    const messages = await Promise.all(
        rows.map(async (row) => {
            const authorUsername = await resolveUsername(
                row.group_id,
                row.author_username,
                row.author_username_ct,
                keysByVersion
            );
            const aad = messageAad({ ...row, author_username: authorUsername });
            const body = await tryDecryptField(row.body, keysByVersion, aad, '[Message unavailable]');
            const replyPreview = await tryDecryptField(row.reply_preview, keysByVersion, aad, '');
            const pollJson = await tryDecryptField(row.poll_json, keysByVersion, aad, '');

            return {
                id: row.id,
                group_id: row.group_id,
                scope: row.scope,
                channel: row.channel,
                author_username: authorUsername,
                author_role: row.author_role,
                body,
                reply_to_id: row.reply_to_id,
                reply_preview: replyPreview,
                is_pinned: Number(row.is_pinned) === 1 ? 1 : 0,
                reactions_json: JSON.stringify(safeJsonObject(row.reactions_json)),
                poll_json: normalizePollOutput(pollJson),
                created_at: row.created_at
            };
        })
    );

    return json({ channels, messages });
}

async function handleMessagesPost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, 16_384);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    // Default missing action to 'post_message' (used by Field Map playbook post)
    const action = String(parsed.data.action || 'post_message').trim();

    if (action === 'create_channel') {
        const name = normalizeChannelName(parsed.data.name);
        if (!name) {
            return json(
                { error: 'Channel name must be 1–29 letters, numbers, or hyphens after #.' },
                { status: 400 }
            );
        }
        const description = cleanString(parsed.data.description, 40) || 'SUBTEAM';

        try {
            await env.DB.prepare(
                `INSERT OR IGNORE INTO chat_channels (group_id, name, description, created_by_user_id)
                 VALUES (?, ?, ?, ?)`
            )
                .bind(session.group_id, name, description, session.user_id)
                .run();

            const channels = await fetchMergedChannels(env, session.group_id);
            return json({ ok: true, channel: name, channels }, { status: 201 });
        } catch (err) {
            return mapDbError(err);
        }
    }

    if (action === 'post_message') {
        const scope = String(parsed.data.scope || 'group');
        if (!ALLOWED_SCOPES.has(scope)) {
            return json({ error: 'Invalid message scope.' }, { status: 400 });
        }

        if (scope === 'captain' && !['CAPTAIN', 'ADMIN'].includes(session.role)) {
            return json({ error: 'Only Team Captains and Admins can post directives.' }, { status: 403 });
        }

        const defaultChannel =
            scope === 'captain'
                ? '#captain-directives'
                : scope === 'public'
                    ? '#public-feed'
                    : '#general';
        const channel = normalizeChannelName(parsed.data.channel || defaultChannel);
        if (!channel) return json({ error: 'Invalid channel name.' }, { status: 400 });

        const body = cleanString(parsed.data.body, 2000);
        const pollCheck = sanitizePollInput(parsed.data.poll);
        if (pollCheck?.error) return json({ error: pollCheck.error }, { status: 400 });
        if (!body && !pollCheck?.value) {
            return json({ error: 'Message body or poll is required.' }, { status: 400 });
        }

        const { activeVersion, activeAesKey, keysByVersion } = await getCryptoKeys(env);
        const newAad = messageAad({
            group_id: session.group_id,
            scope,
            channel,
            author_username: session.username
        });

        let validReplyToId = null;
        let replyPreviewPlain = '';
        if (parsed.data.reply_to_id !== undefined && parsed.data.reply_to_id !== null) {
            const replyId = Number(parsed.data.reply_to_id);
            if (!Number.isInteger(replyId) || replyId <= 0) {
                return json({ error: 'Invalid reply_to_id.' }, { status: 400 });
            }
            const target = await fetchAccessibleMessage(env, replyId, session);
            // Enforce same scope and channel so private/captain previews cannot leak
            if (target && target.scope === scope && target.channel === channel) {
                const targetBody = await tryDecryptField(
                    target.body,
                    keysByVersion,
                    messageAad(target),
                    ''
                );
                validReplyToId = target.id;
                replyPreviewPlain = `@${target.author_username}: ${targetBody.slice(0, 80)}`;
            }
        }

        const bodyEncrypted = await encryptField(body, activeAesKey, {
            keyVersion: activeVersion,
            aad: newAad
        });
        const replyPreviewEncrypted = replyPreviewPlain
            ? await encryptField(replyPreviewPlain, activeAesKey, {
                  keyVersion: activeVersion,
                  aad: newAad
              })
            : '';
        const pollPlain = pollCheck?.value ? JSON.stringify(pollCheck.value) : '';
        const pollEncrypted = pollPlain
            ? await encryptField(pollPlain, activeAesKey, {
                  keyVersion: activeVersion,
                  aad: newAad
              })
            : '';

        try {
            const result = await env.DB.prepare(
                `INSERT INTO messages (
                    group_id, scope, channel, author_user_id,
                    body_ciphertext, reply_to_id, reply_preview_ciphertext,
                    is_pinned, reactions_json, poll_ciphertext, encryption_key_version
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, '{}', ?, ?)`
            )
                .bind(
                    session.group_id,
                    scope,
                    channel,
                    session.user_id,
                    bodyEncrypted,
                    validReplyToId,
                    replyPreviewEncrypted || null,
                    pollEncrypted || null,
                    activeVersion
                )
                .run();

            const msgId = result.meta?.last_row_id ?? null;

            // @groq in-chat copilot (also triggers when replying directly to a [GROQ AI] message)
            let groqReply = null;
            let priorAssistantContext = '';
            let isReplyToGroq = false;
            if (validReplyToId && /^@?groq\b/i.test(String(replyPreviewPlain || '')) || (validReplyToId && String(replyPreviewPlain || '').includes('[GROQ AI]'))) {
                isReplyToGroq = true;
            }
            if (validReplyToId && !isReplyToGroq) {
                try {
                    const parentRow = await env.DB.prepare(
                        `SELECT m.id, m.group_id, m.scope, m.channel, m.body_ciphertext, u.username, u.username_ciphertext
                         FROM messages m
                         JOIN users u ON u.id = m.author_user_id
                         WHERE m.id = ? AND m.group_id = ?`
                    ).bind(validReplyToId, session.group_id).first();
                    if (parentRow?.body_ciphertext) {
                        const { keysByVersion } = await getCryptoKeys(env);
                        const parentUser = parentRow.username_ciphertext
                            ? await tryDecryptField(parentRow.username_ciphertext, keysByVersion, `user:${parentRow.group_id}:username`, parentRow.username)
                            : parentRow.username;
                        const parentAad = `msg:${parentRow.group_id}:${parentRow.scope}:${parentRow.channel}:${parentUser}`;
                        const parentPlain = await tryDecryptField(parentRow.body_ciphertext, keysByVersion, parentAad, '');
                        if (parentPlain.startsWith('[GROQ AI]')) {
                            isReplyToGroq = true;
                            priorAssistantContext = parentPlain.replace(/^\[GROQ AI\]\s*/, '').slice(0, 500);
                        }
                    }
                } catch {
                    // Ignore reply context lookup failure
                }
            }

            if (/^@groq\b/i.test(body) || isReplyToGroq) {
                const promptText = body.replace(/^@groq\b[\s,:]*/i, '').trim();
                let replyText = '';
                try {
                    let apiKey = String(env?.GROQ_API_KEY || '').trim();
                    const deprecatedMap = {
                        'llama-3.3-70b-versatile': 'openai/gpt-oss-120b',
                        'llama-3.1-8b-instant': 'openai/gpt-oss-20b',
                        'mixtral-8x7b-32768': 'qwen/qwen3.6-27b'
                    };
                    const normalizeChatModel = (m) => {
                        const clean = String(m || '').trim();
                        if (deprecatedMap[clean]) return deprecatedMap[clean];
                        return clean || 'openai/gpt-oss-120b';
                    };
                    let model = normalizeChatModel(env?.GROQ_MODEL || 'openai/gpt-oss-120b');
                    const { keysByVersion } = await getCryptoKeys(env);
                    try {
                        const sec = await env.DB.prepare(
                            `SELECT groq_api_key_ciphertext, preferred_model FROM team_secrets WHERE group_id = ?`
                        ).bind(session.group_id).first();
                        if (sec?.groq_api_key_ciphertext) {
                            const dec = await tryDecryptField(
                                sec.groq_api_key_ciphertext,
                                keysByVersion,
                                `secret:${session.group_id}:groq`,
                                ''
                            );
                            if (dec && dec.trim()) apiKey = dec.trim();
                            if (sec.preferred_model) model = normalizeChatModel(sec.preferred_model);
                        }
                    } catch {
                        // team_secrets may not exist on a freshly wiped DB
                    }

                    if (!apiKey) {
                        replyText = '[GROQ AI] No Groq API key is configured for your team yet. A team ADMIN can add one under Settings.';
                    } else if (!promptText) {
                        replyText = '[GROQ AI] Include a question after @groq (for example: @groq check our TeamCode or look up team 17034 on FTCScout).';
                    } else {
                        const groqTools = [
                            {
                                type: 'function',
                                function: {
                                    name: 'list_teamcode',
                                    description: 'List encrypted TeamCode files for this team, or read the latest decrypted content of a specific file by filename.',
                                    parameters: {
                                        type: 'object',
                                        properties: {
                                            filename: { type: 'string', description: 'Optional exact filename to read its decrypted content.' }
                                        }
                                    }
                                }
                            },
                            {
                                type: 'function',
                                function: {
                                    name: 'list_notebooks',
                                    description: 'List and search recent encrypted engineering notebook entries for this team.',
                                    parameters: {
                                        type: 'object',
                                        properties: {
                                            query: { type: 'string', description: 'Optional keyword filter.' }
                                        }
                                    }
                                }
                            },
                            {
                                type: 'function',
                                function: {
                                    name: 'get_pit_layout_and_scouting',
                                    description: 'Read recent FTC match scouting logs and pit strategy stats for this team.',
                                    parameters: {
                                        type: 'object',
                                        properties: {
                                            team_number: { type: 'string', description: 'Optional FTC team number filter.' }
                                        }
                                    }
                                }
                            },
                            {
                                type: 'function',
                                function: {
                                    name: 'list_portfolios',
                                    description: 'List recent encrypted Engineering Portfolio slide decks and their slide titles for this team.',
                                    parameters: { type: 'object', properties: {} }
                                }
                            },
                            {
                                type: 'function',
                                function: {
                                    name: 'lookup_ftcscout',
                                    description: 'Look up public FTC team profile, quick stats, and season W-L-T record from FTCScout.org.',
                                    parameters: {
                                        type: 'object',
                                        properties: {
                                            team_number: { type: 'string', description: 'Numeric FTC team number (e.g. 17034).' }
                                        },
                                        required: ['team_number']
                                    }
                                }
                            }
                        ];

                        const runTool = async (name, rawArgs) => {
                            let args = {};
                            try { args = JSON.parse(rawArgs || '{}') || {}; } catch {}
                            const gid = session.group_id;

                            try {
                                if (name === 'list_teamcode') {
                                    const fname = String(args.filename || '').trim();
                                    if (fname) {
                                        const f = await env.DB.prepare(
                                            `SELECT filename, language, revision, content_ciphertext, updated_at
                                             FROM team_code_files WHERE group_id = ? AND filename = ? COLLATE NOCASE`
                                        ).bind(gid, fname).first();
                                        if (!f) return { error: `No TeamCode file named "${fname}".` };
                                        const content = await tryDecryptField(f.content_ciphertext, keysByVersion, `tc:${gid}`, '');
                                        return { filename: f.filename, language: f.language, revision: f.revision, updated_at: f.updated_at, content: content.slice(0, 3500) };
                                    }
                                    const { results } = await env.DB.prepare(
                                        `SELECT filename, language, revision, updated_at FROM team_code_files WHERE group_id = ? ORDER BY updated_at DESC LIMIT 20`
                                    ).bind(gid).all();
                                    return { files: results || [] };
                                }

                                if (name === 'list_notebooks') {
                                    const q = String(args.query || '').trim().toLowerCase();
                                    const { results } = await env.DB.prepare(
                                        `SELECT id, entry_date, category, title_ciphertext, body_ciphertext, author_user_id, revision
                                         FROM notebook_entries WHERE group_id = ? ORDER BY entry_date DESC, id DESC LIMIT 12`
                                    ).bind(gid).all();
                                    const out = [];
                                    for (const n of (results || [])) {
                                        const aadNb = `nb:${gid}:${n.author_user_id}`;
                                        const title = await tryDecryptField(n.title_ciphertext, keysByVersion, aadNb, '');
                                        const bodyTxt = (await tryDecryptField(n.body_ciphertext, keysByVersion, aadNb, '')).replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
                                        if (!q || `${title} ${bodyTxt} ${n.category}`.toLowerCase().includes(q)) {
                                            out.push({ id: n.id, date: n.entry_date, category: n.category, title, snippet: bodyTxt.slice(0, 260) });
                                        }
                                    }
                                    return { notebooks: out.slice(0, 8) };
                                }

                                if (name === 'get_pit_layout_and_scouting') {
                                    const tn = String(args.team_number || '').replace(/[^\d]/g, '');
                                    const sql = tn
                                        ? `SELECT team_number, team_name, match_number, alliance, total_points, outcome, notes FROM scouting_logs WHERE group_id = ? AND team_number = ? ORDER BY id DESC LIMIT 15`
                                        : `SELECT team_number, team_name, match_number, alliance, total_points, outcome, notes FROM scouting_logs WHERE group_id = ? ORDER BY id DESC LIMIT 15`;
                                    const stmt = tn ? env.DB.prepare(sql).bind(gid, tn) : env.DB.prepare(sql).bind(gid);
                                    const { results } = await stmt.all();
                                    return { scouting_logs: results || [] };
                                }

                                if (name === 'list_portfolios') {
                                    const { results } = await env.DB.prepare(
                                        `SELECT id, title_ciphertext, slides_ciphertext, slide_count, author_user_id, updated_at
                                         FROM portfolios WHERE group_id = ? ORDER BY updated_at DESC LIMIT 10`
                                    ).bind(gid).all();
                                    const decks = [];
                                    for (const p of (results || [])) {
                                        const aadPf = `pf:${gid}:${p.author_user_id}`;
                                        const title = await tryDecryptField(p.title_ciphertext, keysByVersion, aadPf, '');
                                        const rawSlides = await tryDecryptField(p.slides_ciphertext, keysByVersion, aadPf, '[]');
                                        let slideTitles = [];
                                        try { slideTitles = JSON.parse(rawSlides).map(s => s.title).slice(0, 10); } catch {}
                                        decks.push({ id: p.id, title, slide_count: p.slide_count, slide_titles: slideTitles, updated_at: p.updated_at });
                                    }
                                    return { portfolios: decks };
                                }

                                if (name === 'lookup_ftcscout') {
                                    const teamNum = String(args.team_number || '').replace(/[^\d]/g, '').slice(0, 6);
                                    if (!teamNum) return { error: 'Valid numeric team_number required.' };
                                    const now = new Date();
                                    const season = now.getUTCMonth() >= 8 ? now.getUTCFullYear() : now.getUTCFullYear() - 1;
                                    const base = 'https://api.ftcscout.org/rest/v1';
                                    const [profRes, statRes] = await Promise.all([
                                        fetch(`${base}/teams/${encodeURIComponent(teamNum)}`, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(5000) }).catch(() => null),
                                        fetch(`${base}/teams/${encodeURIComponent(teamNum)}/quick-stats?season=${season}`, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(5000) }).catch(() => null)
                                    ]);
                                    const profile = profRes?.ok ? await profRes.json().catch(() => null) : null;
                                    const quickStats = statRes?.ok ? await statRes.json().catch(() => null) : null;
                                    if (!profile && !quickStats) return { error: `FTCScout lookup failed for team ${teamNum}.` };
                                    return {
                                        team_number: Number(teamNum),
                                        season,
                                        name: profile?.name,
                                        city: profile?.city,
                                        state: profile?.state,
                                        quick_stats: quickStats
                                    };
                                }

                                return { error: `Unknown tool: ${name}` };
                            } catch (err) {
                                return { error: `Tool ${name} error: ${String(err?.message || err).slice(0, 120)}` };
                            }
                        };

                        const chatMessages = [
                            {
                                role: 'system',
                                content: 'You are Infinity Net AI, a concise robotics team assistant responding inside a group chat channel. You have tools to inspect TeamCode, Notebooks, Pit/Scouting logs, Portfolios, and FTCScout. Use tools whenever helpful, and keep final replies under 420 characters.'
                            }
                        ];
                        if (priorAssistantContext) {
                            chatMessages.push({ role: 'assistant', content: priorAssistantContext });
                        } else if (isReplyToGroq && replyPreviewPlain) {
                            chatMessages.push({ role: 'assistant', content: String(replyPreviewPlain).replace(/^\[GROQ AI\]\s*/i, '').slice(0, 300) });
                        }
                        chatMessages.push({ role: 'user', content: promptText });

                        const callGroq = (useTools) => fetch('https://api.groq.com/openai/v1/chat/completions', {
                            method: 'POST',
                            headers: {
                                'Content-Type': 'application/json',
                                'Authorization': `Bearer ${apiKey}`
                            },
                            body: JSON.stringify({
                                model,
                                messages: chatMessages,
                                ...(useTools ? { tools: groqTools, tool_choice: 'auto' } : {}),
                                temperature: 0.3,
                                max_tokens: 300
                            }),
                            signal: AbortSignal.timeout(15_000)
                        });

                        let useTools = true;
                        let finalRaw = '';
                        for (let step = 0; step < 3; step++) {
                            let groqRes = await callGroq(useTools);
                            if (!groqRes.ok && useTools && groqRes.status === 400) {
                                // Model may not support tool calling; retry once cleanly without tools
                                useTools = false;
                                groqRes = await callGroq(false);
                            }
                            if (!groqRes.ok) {
                                let detail = '';
                                try {
                                    const errJson = await groqRes.json();
                                    detail = String(errJson?.error?.message || '').trim().slice(0, 180);
                                } catch {}
                                replyText = `[GROQ AI] HTTP ${groqRes.status} (${model})${detail ? `: ${detail}` : '. Check your Groq key/model in Settings.'}`;
                                break;
                            }
                            const gd = await groqRes.json();
                            const choiceMsg = gd?.choices?.[0]?.message;
                            if (choiceMsg?.tool_calls && Array.isArray(choiceMsg.tool_calls) && choiceMsg.tool_calls.length > 0 && useTools) {
                                chatMessages.push(choiceMsg);
                                for (const tc of choiceMsg.tool_calls.slice(0, 3)) {
                                    const toolResult = await runTool(tc.function?.name, tc.function?.arguments);
                                    chatMessages.push({
                                        role: 'tool',
                                        tool_call_id: tc.id,
                                        content: JSON.stringify(toolResult).slice(0, 4500)
                                    });
                                }
                                continue;
                            }
                            finalRaw = String(choiceMsg?.content || '').trim().slice(0, 480);
                            replyText = `[GROQ AI] ${finalRaw || 'Empty response.'}`;
                            break;
                        }
                        if (!replyText && !finalRaw) {
                            replyText = '[GROQ AI] Finished tool checks without a summary. Please try asking more specifically.';
                        }
                    }
                } catch (err) {
                    replyText = `[GROQ AI] Could not reach Groq: ${String(err?.message || 'timeout').slice(0, 120)}`;
                }

                if (replyText) {
                    const clippedReply = replyText.slice(0, 500);
                    const replyCt = await encryptField(clippedReply, activeAesKey, {
                        keyVersion: activeVersion,
                        aad: newAad
                    });
                    const replyPreviewCt = await encryptField(`@${session.username}: ${body.slice(0, 72)}`, activeAesKey, {
                        keyVersion: activeVersion,
                        aad: newAad
                    });
                    const rIns = await env.DB.prepare(
                        `INSERT INTO messages (
                            group_id, scope, channel, author_user_id,
                            body_ciphertext, reply_to_id, reply_preview_ciphertext,
                            is_pinned, reactions_json, poll_ciphertext, encryption_key_version
                         ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, '{}', NULL, ?)`
                    ).bind(
                        session.group_id, scope, channel, session.user_id,
                        replyCt, msgId, replyPreviewCt, activeVersion
                    ).run();
                    groqReply = {
                        id: rIns.meta?.last_row_id ?? null,
                        body: clippedReply
                    };
                }
            }

            return json(
                {
                    ok: true,
                    id: msgId,
                    groq_reply: groqReply,
                    message: {
                        id: msgId,
                        group_id: session.group_id,
                        scope,
                        channel,
                        author_username: session.username,
                        author_role: session.role,
                        body,
                        reply_to_id: validReplyToId,
                        reply_preview: replyPreviewPlain,
                        is_pinned: 0,
                        reactions_json: '{}',
                        poll_json: pollPlain
                    }
                },
                { status: 201 }
            );
        } catch (err) {
            return mapDbError(err);
        }
    }

    if (action === 'vote_poll') {
        const messageId = Number(parsed.data.messageId);
        const rawIdx = parsed.data.optionIndex;
        const optionIndex =
            typeof rawIdx === 'number' || (typeof rawIdx === 'string' && rawIdx.trim() !== '')
                ? Number(rawIdx)
                : NaN;

        if (!Number.isInteger(messageId) || messageId <= 0) {
            return json({ error: 'Invalid messageId.' }, { status: 400 });
        }
        if (!Number.isInteger(optionIndex) || optionIndex < 0) {
            return json({ error: 'Invalid poll option.' }, { status: 400 });
        }

        const msg = await fetchAccessibleMessage(env, messageId, session);
        if (!msg || !msg.poll_json) {
            return json({ error: 'Poll not found.' }, { status: 404 });
        }

        const { activeVersion, activeAesKey, keysByVersion } = await getCryptoKeys(env);
        const aad = messageAad(msg);

        let pollRaw;
        try {
            pollRaw = await tryDecryptField(msg.poll_json, keysByVersion, aad);
        } catch (err) {
            console.error('Poll decrypt failed:', msg.id, err?.message || err);
            return json({ error: 'Unable to decrypt poll data.' }, { status: 500 });
        }

        const poll = safeJsonParse(pollRaw, null);
        if (!poll || !Array.isArray(poll.options) || optionIndex >= poll.options.length) {
            return json({ error: 'Invalid poll option.' }, { status: 400 });
        }

        const voterKey = buildMemberKey(session);
        for (const opt of poll.options) {
            opt.voters = Array.isArray(opt.voters) ? opt.voters.filter((v) => v !== voterKey) : [];
        }
        poll.options[optionIndex].voters.push(voterKey);

        const updatedPlain = JSON.stringify(poll);
        const updatedEncrypted = await encryptField(updatedPlain, activeAesKey, {
            keyVersion: activeVersion,
            aad
        });

        await env.DB.prepare(`UPDATE messages SET poll_ciphertext = ? WHERE id = ?`)
            .bind(updatedEncrypted, messageId)
            .run();

        return json({ ok: true, id: messageId, poll_json: updatedPlain });
    }

    if (action === 'toggle_reaction') {
        const messageId = Number(parsed.data.messageId);
        const reaction = typeof parsed.data.reaction === 'string'
            ? parsed.data.reaction.trim().toUpperCase()
            : '';
        if (!Number.isInteger(messageId) || messageId <= 0) {
            return json({ error: 'Invalid messageId.' }, { status: 400 });
        }
        if (!ALLOWED_REACTION_CODES.has(reaction)) {
            return json({ error: 'Unsupported reaction code.' }, { status: 400 });
        }

        const msg = await fetchAccessibleMessage(env, messageId, session);
        if (!msg) return json({ error: 'Message not found.' }, { status: 404 });

        const reactions = safeJsonObject(msg.reactions_json);
        const reactorKey = buildMemberKey(session);
        const list = Array.isArray(reactions[reaction]) ? reactions[reaction] : [];
        const idx = list.indexOf(reactorKey);

        if (idx === -1) list.push(reactorKey);
        else list.splice(idx, 1);

        if (list.length === 0) delete reactions[reaction];
        else reactions[reaction] = list;

        const updatedJson = JSON.stringify(reactions);
        await env.DB.prepare(`UPDATE messages SET reactions_json = ? WHERE id = ?`)
            .bind(updatedJson, messageId)
            .run();

        return json({ ok: true, id: messageId, reactions_json: updatedJson });
    }

    if (action === 'toggle_pin') {
        const messageId = Number(parsed.data.messageId);
        if (!Number.isInteger(messageId) || messageId <= 0) {
            return json({ error: 'Invalid messageId.' }, { status: 400 });
        }

        const msg = await fetchAccessibleMessage(env, messageId, session);
        if (!msg) return json({ error: 'Message not found.' }, { status: 404 });

        if (msg.group_id !== session.group_id || !['CAPTAIN', 'ADMIN'].includes(session.role)) {
            return json({ error: 'Only Team Captains and Admins can pin messages.' }, { status: 403 });
        }

        const nextPinned = Number(msg.is_pinned) === 1 ? 0 : 1;
        await env.DB.prepare(`UPDATE messages SET is_pinned = ? WHERE id = ?`)
            .bind(nextPinned, messageId)
            .run();

        return json({ ok: true, id: messageId, is_pinned: nextPinned === 1 });
    }

    return json({ error: 'Unsupported action.' }, { status: 400 });
}

async function handleMessagesDelete(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const id = Number(url.searchParams.get('id'));
    if (!Number.isInteger(id) || id <= 0) {
        return json({ error: 'Invalid message ID.' }, { status: 400 });
    }

    const msg = await fetchAccessibleMessage(env, id, session);
    if (!msg) return json({ error: 'Message not found.' }, { status: 404 });

    const sameGroup = msg.group_id === session.group_id;
    const isOwner = sameGroup && msg.author_username.toLowerCase() === session.username.toLowerCase();
    const isAdmin = sameGroup && session.role === 'ADMIN';
    if (!isOwner && !isAdmin) {
        return json({ error: 'Insufficient permissions to delete this message.' }, { status: 403 });
    }

    await env.DB.prepare(`DELETE FROM messages WHERE id = ?`).bind(id).run();
    return json({ ok: true, id });
}

// ============================================================================
// 6. /api/scouting (Group Match Scouting Logs & Server-Side Point Calc)
// ============================================================================
async function handleScoutingGet(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const rawTeamFilter = String(url.searchParams.get('team') || '').replace(/[^\d]/g, '').slice(0, 6);
    const teamFilter = rawTeamFilter ? String(Number(rawTeamFilter)) : '';

    const stmt = teamFilter
        ? env.DB.prepare(
              `SELECT id, group_id, client_uuid, team_number, team_name, match_number, alliance,
                      auto_leave, auto_park, auto_hive_tips, auto_cells,
                      tele_hive_tips, tele_cells, tele_garden,
                      end_flowers, end_nectar, end_park,
                      outcome, total_points, notes, scouted_by, created_at
               FROM scouting_logs
               WHERE group_id = ? AND team_number = ?
               ORDER BY id DESC
               LIMIT 200`
          ).bind(session.group_id, teamFilter)
        : env.DB.prepare(
              `SELECT id, group_id, client_uuid, team_number, team_name, match_number, alliance,
                      auto_leave, auto_park, auto_hive_tips, auto_cells,
                      tele_hive_tips, tele_cells, tele_garden,
                      end_flowers, end_nectar, end_park,
                      outcome, total_points, notes, scouted_by, created_at
               FROM scouting_logs
               WHERE group_id = ?
               ORDER BY id DESC
               LIMIT 200`
          ).bind(session.group_id);

    const { results } = await stmt.all();
    return json({ logs: results || [] });
}

async function handleScoutingPost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, 8192);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const d = parsed.data;
    const bad = (msg) => json({ error: msg }, { status: 400 });

    const teamRaw = String(d.team_number ?? '').trim();
    if (!/^\d{1,6}$/.test(teamRaw) || Number(teamRaw) <= 0) {
        return bad('team_number must be a positive number with up to 6 digits.');
    }
    const teamNumber = String(Number(teamRaw)); // strip leading zeros so filters match

    let clientUuid = `srv_${Date.now()}_${crypto.randomUUID().slice(0, 8)}`;
    if (d.client_uuid !== undefined && d.client_uuid !== null && d.client_uuid !== '') {
        if (typeof d.client_uuid !== 'string' || !CLIENT_UUID_REGEX.test(d.client_uuid)) {
            return bad('client_uuid must be 8–64 letters, numbers, _ or -.');
        }
        clientUuid = d.client_uuid;
    }

    const teamName = cleanString(d.team_name, 64);
    const matchNumber = strictInt(d.match_number, 1, 999);
    if (matchNumber === null) return bad('match_number must be an integer from 1 to 999.');

    const alliance = String(d.alliance ?? '').trim().toUpperCase();
    if (!ALLOWED_ALLIANCES.has(alliance)) return bad('alliance must be RED 1, RED 2, BLUE 1 or BLUE 2.');

    const outcome = String(d.outcome ?? '').trim().toUpperCase();
    if (!ALLOWED_OUTCOMES.has(outcome)) return bad('outcome must be WIN, LOSS or TIE.');

    const bits = {
        auto_leave: strictBit(d.auto_leave),
        auto_park: strictBit(d.auto_park),
        end_park: strictBit(d.end_park)
    };
    for (const [key, val] of Object.entries(bits)) {
        if (val === null) return bad(`${key} must be 0/1 or true/false.`);
    }

    const counts = {};
    for (const key of [
        'auto_hive_tips',
        'auto_cells',
        'tele_hive_tips',
        'tele_cells',
        'tele_garden',
        'end_flowers',
        'end_nectar'
    ]) {
        const val = strictInt(d[key], 0, 99, 0);
        if (val === null) return bad(`${key} must be an integer from 0 to 99.`);
        counts[key] = val;
    }

    const autoLeave = bits.auto_leave;
    const autoPark = bits.auto_park;
    const endPark = bits.end_park;
    const autoHiveTips = counts.auto_hive_tips;
    const autoCells = counts.auto_cells;
    const teleHiveTips = counts.tele_hive_tips;
    const teleCells = counts.tele_cells;
    const teleGarden = counts.tele_garden;
    const endFlowers = counts.end_flowers;
    const endNectar = counts.end_nectar;
    const notes = cleanString(d.notes, 280);

    // Server is the source of truth for points; any client-sent total_points is ignored.
    const totalPoints =
        (autoLeave ? 3 : 0) +
        (autoPark ? 5 : 0) +
        autoHiveTips * 20 +
        autoCells * 2 +
        teleHiveTips * 20 +
        teleCells * 2 +
        teleGarden * 1 +
        endFlowers * 2 +
        endNectar * 5 +
        (endPark ? 5 : 0);

    try {
        // ON CONFLICT(client_uuid) only swallows duplicate offline-queue replays. Unlike
        // INSERT OR IGNORE it does NOT silently drop rows that violate CHECK / NOT NULL.
        const result = await env.DB.prepare(
            `INSERT INTO scouting_logs (
                group_id, client_uuid, team_number, team_name, match_number, alliance,
                auto_leave, auto_park, auto_hive_tips, auto_cells,
                tele_hive_tips, tele_cells, tele_garden,
                end_flowers, end_nectar, end_park,
                outcome, total_points, notes, scouted_by_user_id, scouted_by
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(client_uuid) DO NOTHING`
        )
            .bind(
                session.group_id,
                clientUuid,
                teamNumber,
                teamName,
                matchNumber,
                alliance,
                autoLeave,
                autoPark,
                autoHiveTips,
                autoCells,
                teleHiveTips,
                teleCells,
                teleGarden,
                endFlowers,
                endNectar,
                endPark,
                outcome,
                totalPoints,
                notes,
                session.user_id,
                session.username
            )
            .run();

        if (!result.meta?.changes) {
            // Already stored (offline queue replay). Report success so the client drops it,
            // but never echo a stale last_row_id as if a new row was created.
            const existing = await env.DB.prepare(
                `SELECT id, total_points FROM scouting_logs WHERE client_uuid = ? AND group_id = ?`
            )
                .bind(clientUuid, session.group_id)
                .first();
            if (!existing) {
                return json({ error: 'That record already exists.' }, { status: 409 });
            }
            return json({ ok: true, duplicate: true, id: existing.id, total_points: existing.total_points });
        }

        return json(
            { ok: true, id: result.meta?.last_row_id ?? null, total_points: totalPoints },
            { status: 201 }
        );
    } catch (err) {
        return mapDbError(err);
    }
}

// ============================================================================
// 7. CATCH-ALL DISPATCHER
// ============================================================================
function checkRuntimeConfig(env) {
    const missing = [];
    if (!env?.DB || typeof env.DB.prepare !== 'function') missing.push('D1 binding "DB"');
    const rawVersion = env?.ACTIVE_KEY_VERSION || '1';
    const activeVersion = Number(rawVersion);
    const activeKeyName = activeVersion === 1 ? 'DATA_ENCRYPTION_KEY' : `DATA_ENCRYPTION_KEY_V${activeVersion}`;
    if (!env?.[activeKeyName]) missing.push(`secret "${activeKeyName}"`);
    if (!env?.EMAIL_HMAC_KEY) missing.push('secret "EMAIL_HMAC_KEY"');
    return missing;
}

let _coreSchemaBootstrapped = false;
async function ensureCoreSchema(env) {
    if (_coreSchemaBootstrapped) return;
    const stmts = [
        `CREATE TABLE IF NOT EXISTS teams (
            id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 2 AND 20),
            name TEXT NOT NULL CHECK (length(trim(name)) > 0),
            join_code_ciphertext TEXT DEFAULT NULL CHECK (join_code_ciphertext IS NULL OR join_code_ciphertext GLOB 'v[0-9]*:*:*'),
            join_code_blind_index TEXT DEFAULT NULL,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`,
        `CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            email_ciphertext TEXT NOT NULL CHECK (email_ciphertext GLOB 'v[0-9]*:*:*'),
            email_blind_index TEXT NOT NULL UNIQUE CHECK (length(email_blind_index) >= 32),
            username TEXT NOT NULL COLLATE NOCASE CHECK (length(username) BETWEEN 3 AND 24),
            username_ciphertext TEXT DEFAULT NULL CHECK (username_ciphertext IS NULL OR username_ciphertext GLOB 'v[0-9]*:*:*'),
            username_blind_index TEXT DEFAULT NULL,
            password_hash TEXT NOT NULL CHECK (password_hash GLOB 'v1$pbkdf2-sha256$*' OR password_hash GLOB 'legacy-v1$*'),
            second_password_hash TEXT DEFAULT NULL CHECK (second_password_hash IS NULL OR second_password_hash GLOB 'v1$pbkdf2-sha256$*' OR second_password_hash GLOB 'legacy-v1$*'),
            totp_secret_ciphertext TEXT DEFAULT NULL CHECK (totp_secret_ciphertext IS NULL OR totp_secret_ciphertext GLOB 'v[0-9]*:*:*'),
            mfa_enabled INTEGER NOT NULL DEFAULT 0 CHECK (mfa_enabled IN (0, 1)),
            role TEXT NOT NULL DEFAULT 'MEMBER' CHECK (role IN ('ADMIN', 'CAPTAIN', 'MEMBER')),
            encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`,
        `CREATE TABLE IF NOT EXISTS sessions (
            id TEXT PRIMARY KEY CHECK (length(id) >= 8),
            token_hash TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
            expires_at TEXT NOT NULL,
            revoked_at TEXT DEFAULT NULL,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`,
        `CREATE TABLE IF NOT EXISTS chat_channels (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            name TEXT NOT NULL COLLATE NOCASE CHECK (name GLOB '#*' AND length(name) BETWEEN 2 AND 30),
            description TEXT NOT NULL DEFAULT 'SPECIALIZED' CHECK (length(description) <= 40),
            created_by_user_id INTEGER DEFAULT NULL REFERENCES users(id) ON DELETE SET NULL,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`,
        `CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            scope TEXT NOT NULL DEFAULT 'group' CHECK (scope IN ('group', 'captain', 'public')),
            channel TEXT NOT NULL DEFAULT '#general' CHECK (channel GLOB '#*' AND length(channel) BETWEEN 2 AND 30),
            author_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            body_ciphertext TEXT NOT NULL CHECK (body_ciphertext GLOB 'v[0-9]*:*:*'),
            reply_to_id INTEGER DEFAULT NULL REFERENCES messages(id) ON DELETE SET NULL,
            reply_preview_ciphertext TEXT DEFAULT NULL CHECK (reply_preview_ciphertext IS NULL OR reply_preview_ciphertext GLOB 'v[0-9]*:*:*'),
            is_pinned INTEGER NOT NULL DEFAULT 0 CHECK (is_pinned IN (0, 1)),
            reactions_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(reactions_json) AND json_type(reactions_json) = 'object'),
            poll_ciphertext TEXT DEFAULT NULL CHECK (poll_ciphertext IS NULL OR poll_ciphertext GLOB 'v[0-9]*:*:*'),
            encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`,
        `CREATE TABLE IF NOT EXISTS scouting_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            client_uuid TEXT UNIQUE CHECK (client_uuid IS NULL OR length(client_uuid) BETWEEN 8 AND 64),
            team_number TEXT NOT NULL,
            team_name TEXT NOT NULL DEFAULT '',
            match_number INTEGER NOT NULL,
            alliance TEXT NOT NULL DEFAULT 'RED 1',
            auto_leave INTEGER NOT NULL DEFAULT 0,
            auto_park INTEGER NOT NULL DEFAULT 0,
            auto_hive_tips INTEGER NOT NULL DEFAULT 0,
            auto_cells INTEGER NOT NULL DEFAULT 0,
            tele_hive_tips INTEGER NOT NULL DEFAULT 0,
            tele_cells INTEGER NOT NULL DEFAULT 0,
            tele_garden INTEGER NOT NULL DEFAULT 0,
            end_flowers INTEGER NOT NULL DEFAULT 0,
            end_nectar INTEGER NOT NULL DEFAULT 0,
            end_park INTEGER NOT NULL DEFAULT 0,
            outcome TEXT NOT NULL DEFAULT 'WIN',
            total_points INTEGER NOT NULL DEFAULT 0,
            notes TEXT NOT NULL DEFAULT '',
            scouted_by_user_id INTEGER DEFAULT NULL REFERENCES users(id) ON DELETE SET NULL,
            scouted_by TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`
    ];
    for (const sql of stmts) {
        try { await env.DB.prepare(sql).run(); } catch {}
    }
    try { await env.DB.prepare(`ALTER TABLE teams ADD COLUMN join_code_ciphertext TEXT DEFAULT NULL`).run(); } catch {}
    try { await env.DB.prepare(`ALTER TABLE teams ADD COLUMN join_code_blind_index TEXT DEFAULT NULL`).run(); } catch {}
    _coreSchemaBootstrapped = true;
}

export async function onRequest({ request, env, next }) {
    const url = new URL(request.url);
    const path = url.pathname.length > 1 && url.pathname.endsWith('/')
        ? url.pathname.slice(0, -1)
        : url.pathname;
    const method = request.method.toUpperCase();

    const isHandledApi = path === '/api/me' || path === '/api/messages' || path === '/api/scouting';
    if (!isHandledApi) return next();

    const missing = checkRuntimeConfig(env);
    if (missing.length > 0) {
        console.error('Missing Cloudflare Pages configuration:', missing.join(', '));
        return json(
            {
                error: `Server is not fully configured. Missing ${missing.join(', ')}. Configure these in Cloudflare Pages → Settings.`
            },
            { status: 503 }
        );
    }

    try {
        await ensureCoreSchema(env);
        if (path === '/api/me') {
            await backfillEncryptedUsernames(env);
            if (method === 'GET') return await handleMeGet(request, env);
            if (method === 'POST') return await handleMePost(request, env);
            return methodNotAllowed('GET, POST');
        }

        if (path === '/api/messages') {
            if (method === 'GET') return await handleMessagesGet(request, env, url);
            if (method === 'POST') return await handleMessagesPost(request, env);
            if (method === 'DELETE') return await handleMessagesDelete(request, env, url);
            return methodNotAllowed('GET, POST, DELETE');
        }

        if (path === '/api/scouting') {
            if (method === 'GET') return await handleScoutingGet(request, env, url);
            if (method === 'POST') return await handleScoutingPost(request, env);
            return methodNotAllowed('GET, POST');
        }
    } catch (err) {
        const msg = String(err?.message || err || '');
        if (msg.includes('no such table') || msg.includes('no such column')) {
            return mapDbError(err);
        }
        throw err;
    }

    return next();
}
