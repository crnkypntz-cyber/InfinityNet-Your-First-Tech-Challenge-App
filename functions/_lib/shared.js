// File: functions/_lib/shared.js
// Shared ES module for Cloudflare Pages Functions (internal helper only —
// exports zero onRequest* handlers so Cloudflare Pages never routes to it).
// Provides: HTTP/JSON helpers, validation, Web Crypto (AES-256-GCM, PBKDF2,
// HMAC-SHA256, SHA-256), DB-backed sessions, idempotent zero-data-loss schema
// migrations, legacy username backfill, notebook DOC_V2 decoding, and audit logging.

export const encoder = new TextEncoder();
export const decoder = new TextDecoder();

// ============================================================================
// 1. CONSTANTS
// ============================================================================
export const AES_IV_BYTES = 12;
export const AES_GCM_TAG_BYTES = 16;
export const PBKDF2_ITERATIONS = 100_000;
export const SALT_BYTES = 16;
export const DERIVED_KEY_BITS = 256;
export const ENVELOPE_REGEX = /^v\d+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/;

export const SESSION_TTL_SECONDS = 7 * 86_400; // 7 days
export const CHALLENGE_TTL_SECONDS = 10 * 60; // 10 minutes

export const MIN_PASSWORD_LEN = 8;
export const LEGACY_MIN_PASSWORD_LEN = 4;
export const MAX_PASSWORD_LEN = 128;

export const DEFAULT_GROQ_MODEL = 'openai/gpt-oss-120b';
export const ALLOWED_GROQ_MODELS = new Set([
    'openai/gpt-oss-120b',
    'openai/gpt-oss-20b',
    'qwen/qwen3.6-27b'
]);
export const DEPRECATED_MODEL_MAP = {
    'llama-3.3-70b-versatile': 'openai/gpt-oss-120b',
    'llama-3.1-8b-instant': 'openai/gpt-oss-20b',
    'mixtral-8x7b-32768': 'qwen/qwen3.6-27b'
};

export const DATE_REGEX = /^\d{4}-\d{2}-\d{2}$/;
export const HEX_COLOR_REGEX = /^#[0-9a-fA-F]{3,8}$/;
export const SESSION_TOKEN_REGEX = /^[A-Za-z0-9_-]{43}$/;

// ============================================================================
// 2. HTTP, JSON & ERROR HELPERS
// ============================================================================
export function json(body, init = {}) {
    const headers = new Headers(init.headers || {});
    if (!headers.has('Content-Type')) {
        headers.set('Content-Type', 'application/json; charset=utf-8');
    }
    if (!headers.has('Cache-Control')) {
        headers.set('Cache-Control', 'no-store');
    }
    return new Response(JSON.stringify(body), { ...init, headers });
}

export function methodNotAllowed(allowHeader) {
    return json(
        { error: 'Method not allowed.' },
        { status: 405, headers: { Allow: allowHeader } }
    );
}

export async function readJson(request, maxBytes = 65_536) {
    const lenHeader = Number(request.headers.get('Content-Length') || 0);
    if (Number.isFinite(lenHeader) && lenHeader > maxBytes) {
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

export function mapDbError(err, label = 'Database') {
    const msg = String(err?.message || err || '');
    if (msg.includes('UNIQUE constraint failed')) {
        return json({ error: 'That record already exists.' }, { status: 409 });
    }
    if (msg.includes('no such table') || msg.includes('no such column')) {
        console.error(`${label} schema mismatch:`, msg);
        return json(
            { error: 'Database schema is out of date. Apply the latest schema.sql migration to D1.' },
            { status: 503 }
        );
    }
    console.error(`${label} error:`, msg);
    return json({ error: `${label} operation failed.` }, { status: 500 });
}

// ============================================================================
// 3. VALIDATION & PARSING HELPERS
// ============================================================================
export function normalizeGroqModel(raw) {
    const m = String(raw || '').trim();
    if (DEPRECATED_MODEL_MAP[m]) return DEPRECATED_MODEL_MAP[m];
    return ALLOWED_GROQ_MODELS.has(m) ? m : DEFAULT_GROQ_MODEL;
}

export function cleanString(value, maxLen = 500) {
    if (typeof value !== 'string') return '';
    return value.replace(/\r\n/g, '\n').trim().slice(0, maxLen);
}

export function cleanFilename(raw) {
    const cleaned = String(raw || '')
        .trim()
        .replace(/[^\w.\-\/ ]+/g, '_')
        .replace(/\.{2,}/g, '.')
        .replace(/^\/+|\/+$/g, '')
        .replace(/\/{2,}/g, '/')
        .trim()
        .slice(0, 120);
    if (!cleaned || cleaned === '.' || cleaned === '..' || !/[A-Za-z0-9]/.test(cleaned)) {
        return '';
    }
    return cleaned;
}

export function isValidTeamId(value) {
    return /^[A-Z0-9_-]{2,20}$/.test(String(value || ''));
}

export function isValidUsername(value) {
    return /^[A-Za-z0-9_-]{3,24}$/.test(String(value || ''));
}

export function normalizeChannelName(raw) {
    if (typeof raw !== 'string') return '';
    let cleaned = raw.trim().toLowerCase().replace(/[\s_]+/g, '-');
    if (!cleaned) return '';
    if (!cleaned.startsWith('#')) cleaned = '#' + cleaned;
    return /^#[a-z0-9][a-z0-9-]{0,28}$/.test(cleaned) ? cleaned : '';
}

export function isValidIsoDate(value) {
    if (typeof value !== 'string' || !DATE_REGEX.test(value)) return false;
    const [y, m, d] = value.split('-').map(Number);
    const dt = new Date(Date.UTC(y, m - 1, d));
    return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d;
}

export function cleanTime24(raw) {
    const s = String(raw || '').trim().slice(0, 10);
    if (!s) return '';
    const m = /^(\d{2}):(\d{2})$/.exec(s);
    if (!m) return null;
    const hh = Number(m[1]);
    const mm = Number(m[2]);
    if (hh < 0 || hh > 23 || mm < 0 || mm > 59) return null;
    return `${m[1]}:${m[2]}`;
}

export function cleanColor(raw, fallback = '#10b981') {
    const s = String(raw || '').trim();
    return HEX_COLOR_REGEX.test(s) ? s : fallback;
}

export function sanitizeHttpUrl(raw, maxLen = 1000) {
    const s = String(raw || '').trim();
    if (!s) return '';
    return /^https?:\/\//i.test(s) ? s.slice(0, maxLen) : '';
}

export function strictInt(val, min, max, fallback = null) {
    if (val === undefined || val === null || val === '') return fallback;
    const n = typeof val === 'number' ? val : Number(String(val).trim());
    if (!Number.isInteger(n) || n < min || n > max) return null;
    return n;
}

export function strictBit(val) {
    if (val === undefined || val === null || val === '') return 0;
    if (val === 1 || val === true || val === '1' || val === 'true') return 1;
    if (val === 0 || val === false || val === '0' || val === 'false') return 0;
    return null;
}

export function safeJsonParse(raw, fallback = null) {
    if (typeof raw !== 'string' || !raw.trim()) return fallback;
    try {
        return JSON.parse(raw);
    } catch {
        return fallback;
    }
}

export function safeJsonObject(raw) {
    const parsed = safeJsonParse(raw, null);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
}

export function safeJsonArray(raw) {
    const parsed = safeJsonParse(raw, null);
    return Array.isArray(parsed) ? parsed : [];
}

export function todayIsoUtc() {
    return new Date().toISOString().slice(0, 10);
}

export function nowIsoUtc() {
    return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
}

// ============================================================================
// 4. SHARED RICH-TEXT NOTEBOOK DECODER (DOC_V2:)
// ============================================================================
const ALLOWED_HTML_TAGS = new Set([
    'p', 'br', 'div', 'span', 'b', 'strong', 'i', 'em', 'u', 's', 'strike',
    'h1', 'h2', 'h3', 'ul', 'ol', 'li', 'blockquote', 'pre', 'code', 'hr', 'a'
]);

export function sanitizeRichHtml(raw, maxLen = 32_000) {
    if (typeof raw !== 'string') return { html: '', tooLong: false };
    const stripOnce = (input) => {
        let out = input
            .replace(/<!--[\s\S]*?-->/g, '')
            .replace(/<\s*(script|style|iframe|object|embed|svg|math|form|input|button|textarea|select)(?:\s[^>]*)?>[\s\S]*?<\s*\/\s*\1\s*>/gi, '')
            .replace(/<\s*(script|style|iframe|object|embed|svg|math|form|input|button|textarea|select)(?:\s[^>]*)?\/?>/gi, '');

        const tagReplacer = (dropUnbalanced) => (match, tagName, attrs) => {
            const tag = tagName.toLowerCase();
            if (!ALLOWED_HTML_TAGS.has(tag)) return '';
            if (match.startsWith('</')) return `</${tag}>`;
            if (dropUnbalanced) {
                const dq = (attrs.match(/"/g) || []).length;
                const sq = (attrs.match(/'/g) || []).length;
                if (dq % 2 === 1 || sq % 2 === 1) return '';
            }
            if (tag === 'br' || tag === 'hr') return `<${tag}>`;

            const kept = [];
            if (tag === 'a') {
                const hrefMatch = attrs.match(/\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>]+))/i);
                const href = (hrefMatch?.[1] ?? hrefMatch?.[2] ?? hrefMatch?.[3] ?? '').trim();
                if (
                    (/^https?:\/\//i.test(href) || /^mailto:/i.test(href)) &&
                    !/[\s\x00-\x1F\x7F<>]/.test(href)
                ) {
                    const safeHref = href
                        .replace(/&(?!(?:amp|lt|gt|quot|#39);)/gi, '&amp;')
                        .replace(/"/g, '&quot;')
                        .replace(/'/g, '&#39;')
                        .replace(/</g, '&lt;')
                        .replace(/>/g, '&gt;');
                    kept.push(`href="${safeHref}"`, 'target="_blank"', 'rel="noopener noreferrer"');
                }
            }
            const styleMatch = attrs.match(/\bstyle\s*=\s*(?:"([^"]*)"|'([^']*)')/i);
            if (styleMatch) {
                const rawStyle = styleMatch[1] ?? styleMatch[2] ?? '';
                const safeDecls = [];
                for (const part of rawStyle.split(';')) {
                    const idx = part.indexOf(':');
                    if (idx === -1) continue;
                    const prop = part.slice(0, idx).trim().toLowerCase();
                    const v = part.slice(idx + 1).trim();
                    if (!prop || !v) continue;
                    if (prop === 'text-align' && /^(left|center|right|justify)$/i.test(v)) {
                        safeDecls.push(`text-align: ${v.toLowerCase()}`);
                    } else if (
                        (prop === 'color' || prop === 'background-color') &&
                        /^(#[0-9a-f]{3,8}|rgba?\([0-9.,\s%]+\)|[a-z]{3,20})$/i.test(v)
                    ) {
                        safeDecls.push(`${prop}: ${v}`);
                    }
                }
                if (safeDecls.length) kept.push(`style="${safeDecls.join('; ')}"`);
            }
            return kept.length ? `<${tag} ${kept.join(' ')}>` : `<${tag}>`;
        };

        out = out.replace(/<\/?([a-zA-Z0-9-]+)((?:"[^"]*"|'[^']*'|[^'">])*)>/g, tagReplacer(false));
        out = out.replace(/<\/?([a-zA-Z0-9-]+)([^>]*)>/g, tagReplacer(true));
        return out;
    };

    let html = raw;
    for (let pass = 0; pass < 3; pass++) {
        const next = stripOnce(html);
        if (next === html) break;
        html = next;
    }

    if (html.length > maxLen) {
        return { html: '', tooLong: true };
    }
    return { html, tooLong: false };
}

export function htmlToPlainText(html, maxLen = 16_000) {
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
        .slice(0, maxLen);
}

export function decodeNotebookBody(decrypted) {
    if (typeof decrypted === 'string' && decrypted.startsWith('DOC_V2:')) {
        try {
            const parsed = JSON.parse(decrypted.slice(7));
            if (parsed && typeof parsed.html === 'string') {
                const { html } = sanitizeRichHtml(parsed.html, 64_000);
                const safeHtml = html || parsed.html;
                return {
                    body: typeof parsed.text === 'string' ? parsed.text : htmlToPlainText(safeHtml),
                    body_html: html,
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

// ============================================================================
// 5. CRYPTO & TOKEN HELPERS (PRESERVES ALL EXISTING ENVELOPE FORMATS & AADs)
// ============================================================================
export function bytesToBase64(bytes) {
    let binary = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
        binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(binary);
}

export function base64ToBytes(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}

export function bytesToBase64Url(bytes) {
    return bytesToBase64(bytes).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}

export function base64UrlToBytes(str) {
    const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4));
    return base64ToBytes(str.replaceAll('-', '+').replaceAll('_', '/') + pad);
}

// Fixed: safely compares strings OR Uint8Arrays/ArrayBuffers using byte XOR.
export function timingSafeEqual(a, b) {
    const bytesA = typeof a === 'string'
        ? encoder.encode(a)
        : (a instanceof Uint8Array ? a : new Uint8Array(a));
    const bytesB = typeof b === 'string'
        ? encoder.encode(b)
        : (b instanceof Uint8Array ? b : new Uint8Array(b));
    if (bytesA.byteLength !== bytesB.byteLength) return false;
    let diff = 0;
    for (let i = 0; i < bytesA.byteLength; i++) {
        diff |= bytesA[i] ^ bytesB[i];
    }
    return diff === 0;
}

export function isEncryptedEnvelope(value) {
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

export async function sha256Hex(text) {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(text)));
    let hex = '';
    for (const b of digest) hex += b.toString(16).padStart(2, '0');
    return hex;
}

export async function importAesKey(base64Secret) {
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

export async function importHmacKey(base64Secret) {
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

export function checkRuntimeConfig(env, { requireHmac = false } = {}) {
    const missing = [];
    if (!env?.DB || typeof env.DB.prepare !== 'function') missing.push('D1 binding "DB"');
    const rawVersion = env?.ACTIVE_KEY_VERSION || '1';
    const activeVersion = Number(rawVersion);
    if (!Number.isInteger(activeVersion) || activeVersion < 1 || activeVersion > 10) {
        missing.push(`valid ACTIVE_KEY_VERSION (got "${rawVersion}")`);
    } else {
        const activeKeyName = activeVersion === 1 ? 'DATA_ENCRYPTION_KEY' : `DATA_ENCRYPTION_KEY_V${activeVersion}`;
        if (!env?.[activeKeyName]) missing.push(`secret "${activeKeyName}"`);
    }
    if (requireHmac && !env?.EMAIL_HMAC_KEY) {
        missing.push('secret "EMAIL_HMAC_KEY"');
    }
    return missing;
}

export async function getAesKeys(env) {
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
    return { activeVersion, activeAesKey, keysByVersion };
}

export async function getCryptoKeys(env) {
    const aes = await getAesKeys(env);
    const hmacKey = await importHmacKey(env.EMAIL_HMAC_KEY);
    return { ...aes, hmacKey };
}

export async function encryptField(plaintext, aesKey, { keyVersion = 1, aad = '' } = {}) {
    if (typeof plaintext !== 'string') throw new Error('Plaintext must be a string');
    const iv = crypto.getRandomValues(new Uint8Array(AES_IV_BYTES));
    const params = { name: 'AES-GCM', iv };
    if (aad) params.additionalData = encoder.encode(aad);
    const cipherBuf = await crypto.subtle.encrypt(params, aesKey, encoder.encode(plaintext));
    return `v${keyVersion}:${bytesToBase64(iv)}:${bytesToBase64(new Uint8Array(cipherBuf))}`;
}

export async function decryptField(stored, keysByVersion, aad = '') {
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

export async function tryDecryptField(
    stored,
    keysByVersion,
    aad = '',
    fallback = '',
    { passthroughPlaintext = true } = {}
) {
    if (stored === null || stored === undefined || stored === '') return '';
    if (!isEncryptedEnvelope(stored)) {
        return passthroughPlaintext ? String(stored) : (fallback ?? '');
    }
    try {
        return await decryptField(stored, keysByVersion, aad);
    } catch (err) {
        if (fallback !== null && fallback !== undefined) {
            console.error('Field decryption failed:', err?.message || err);
            return fallback;
        }
        throw err;
    }
}

export async function hashPassword(password) {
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

export async function verifyPassword(password, storedHash) {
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

export async function computeEmailBlindIndex(email, hmacKey) {
    const normalized = String(email || '').trim().toLowerCase();
    const sigBuf = await crypto.subtle.sign('HMAC', hmacKey, encoder.encode(`email-idx:${normalized}`));
    return bytesToBase64Url(new Uint8Array(sigBuf));
}

export async function computeUsernameBlindIndex(groupId, username, hmacKey) {
    const g = String(groupId || '').trim().toUpperCase();
    const u = String(username || '').trim().toLowerCase();
    const sigBuf = await crypto.subtle.sign('HMAC', hmacKey, encoder.encode(`username-idx:${g}:${u}`));
    return bytesToBase64Url(new Uint8Array(sigBuf));
}

export async function computeJoinCodeBlindIndex(groupId, joinCode, hmacKey) {
    const g = String(groupId || '').trim().toUpperCase();
    const c = String(joinCode || '').trim().toLowerCase();
    const sigBuf = await crypto.subtle.sign('HMAC', hmacKey, encoder.encode(`join-code-idx:${g}:${c}`));
    return bytesToBase64Url(new Uint8Array(sigBuf));
}

export async function encryptUsername(groupId, username, aesKey, hmacKey, keyVersion = 1) {
    const clean = String(username || '').trim();
    const [ciphertext, blindIndex] = await Promise.all([
        encryptField(clean, aesKey, { keyVersion, aad: `user:${groupId}:username` }),
        computeUsernameBlindIndex(groupId, clean, hmacKey)
    ]);
    return { ciphertext, blindIndex };
}

export async function resolveUsername(groupId, rawUsername, usernameCiphertext, keysByVersion) {
    if (usernameCiphertext && isEncryptedEnvelope(usernameCiphertext)) {
        return tryDecryptField(
            usernameCiphertext,
            keysByVersion,
            `user:${groupId}:username`,
            String(rawUsername || 'operator')
        );
    }
    return String(rawUsername || '');
}

export async function signToken(payload, hmacKey) {
    const payloadB64 = bytesToBase64Url(encoder.encode(JSON.stringify(payload)));
    const sigBuf = await crypto.subtle.sign('HMAC', hmacKey, encoder.encode(`ftc-token:${payloadB64}`));
    return `${payloadB64}.${bytesToBase64Url(new Uint8Array(sigBuf))}`;
}

export async function verifyToken(token, hmacKey, expectedType) {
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
// 6. IDEMPOTENT, ZERO-DATA-LOSS SCHEMA AUTO-MIGRATIONS (PER-DB WEAKSET)
// ============================================================================
const _coreBootstrapped = new WeakSet();
const _moduleBootstrapped = new WeakMap(); // db -> Set<string>
const _backfillDone = new WeakSet();

function getModuleSet(db) {
    let set = _moduleBootstrapped.get(db);
    if (!set) {
        set = new Set();
        _moduleBootstrapped.set(db, set);
    }
    return set;
}

export async function safeAddColumn(db, table, columnDef) {
    try {
        await db.prepare(`ALTER TABLE ${table} ADD COLUMN ${columnDef}`).run();
    } catch (err) {
        const msg = String(err?.message || err || '').toLowerCase();
        if (msg.includes('duplicate column name')) return;
        throw err;
    }
}

export async function safeCreateIndex(db, sql) {
    try {
        await db.prepare(sql).run();
    } catch (err) {
        const msg = String(err?.message || err || '').toLowerCase();
        // Existing legacy rows might temporarily block a new unique index; don't take down the app.
        if (msg.includes('unique constraint failed') || msg.includes('already exists')) {
            console.warn('Index creation deferred:', msg);
            return;
        }
        throw err;
    }
}

export async function ensureCoreSchema(env) {
    if (!env?.DB || _coreBootstrapped.has(env.DB)) return;
    const db = env.DB;

    const tableStmts = [
        `CREATE TABLE IF NOT EXISTS teams (
            id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 2 AND 20),
            name TEXT NOT NULL CHECK (length(trim(name)) > 0),
            join_code_ciphertext TEXT DEFAULT NULL CHECK (join_code_ciphertext IS NULL OR join_code_ciphertext GLOB 'v[0-9]*:*:*'),
            join_code_blind_index TEXT DEFAULT NULL,
            budget_cents INTEGER NOT NULL DEFAULT 0 CHECK (budget_cents >= 0),
            registration_locked INTEGER NOT NULL DEFAULT 0 CHECK (registration_locked IN (0, 1)),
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
            is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
            subteam TEXT NOT NULL DEFAULT '' CHECK (length(subteam) <= 40),
            title TEXT NOT NULL DEFAULT '' CHECK (length(title) <= 60),
            encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`,
        `CREATE TABLE IF NOT EXISTS sessions (
            id TEXT PRIMARY KEY CHECK (length(id) >= 8),
            token_hash TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
            device_label TEXT NOT NULL DEFAULT '',
            last_used_at TEXT DEFAULT NULL,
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
            edited_at TEXT DEFAULT NULL,
            is_ai_message INTEGER NOT NULL DEFAULT 0 CHECK (is_ai_message IN (0, 1)),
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
            updated_at TEXT DEFAULT NULL,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`
    ];

    for (const sql of tableStmts) {
        await db.prepare(sql).run();
    }

    // Strictly additive legacy column migrations (constant defaults only for SQLite ALTER TABLE)
    await safeAddColumn(db, 'teams', 'join_code_ciphertext TEXT DEFAULT NULL');
    await safeAddColumn(db, 'teams', 'join_code_blind_index TEXT DEFAULT NULL');
    await safeAddColumn(db, 'teams', 'budget_cents INTEGER NOT NULL DEFAULT 0');
    await safeAddColumn(db, 'teams', 'registration_locked INTEGER NOT NULL DEFAULT 0');

    await safeAddColumn(db, 'users', 'username_ciphertext TEXT DEFAULT NULL');
    await safeAddColumn(db, 'users', 'username_blind_index TEXT DEFAULT NULL');
    await safeAddColumn(db, 'users', 'second_password_hash TEXT DEFAULT NULL');
    await safeAddColumn(db, 'users', 'totp_secret_ciphertext TEXT DEFAULT NULL');
    await safeAddColumn(db, 'users', 'mfa_enabled INTEGER NOT NULL DEFAULT 0');
    await safeAddColumn(db, 'users', "role TEXT NOT NULL DEFAULT 'MEMBER'");
    await safeAddColumn(db, 'users', 'encryption_key_version INTEGER NOT NULL DEFAULT 1');
    await safeAddColumn(db, 'users', 'updated_at TEXT DEFAULT NULL');
    await safeAddColumn(db, 'users', 'is_active INTEGER NOT NULL DEFAULT 1');
    await safeAddColumn(db, 'users', "subteam TEXT NOT NULL DEFAULT ''");
    await safeAddColumn(db, 'users', "title TEXT NOT NULL DEFAULT ''");

    await safeAddColumn(db, 'sessions', "device_label TEXT NOT NULL DEFAULT ''");
    await safeAddColumn(db, 'sessions', 'last_used_at TEXT DEFAULT NULL');

    await safeAddColumn(db, 'messages', 'edited_at TEXT DEFAULT NULL');
    await safeAddColumn(db, 'messages', 'is_ai_message INTEGER NOT NULL DEFAULT 0');
    await safeAddColumn(db, 'scouting_logs', 'updated_at TEXT DEFAULT NULL');

    // Ensure all core indexes exist (including on legacy upgraded DBs)
    const indexStmts = [
        `CREATE UNIQUE INDEX IF NOT EXISTS idx_users_group_username ON users(group_id, username COLLATE NOCASE)`,
        `CREATE UNIQUE INDEX IF NOT EXISTS idx_users_group_username_bidx ON users(group_id, username_blind_index) WHERE username_blind_index IS NOT NULL`,
        `CREATE INDEX IF NOT EXISTS idx_users_group_role ON users(group_id, role)`,
        `CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)`,
        `CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at)`,
        `CREATE UNIQUE INDEX IF NOT EXISTS idx_chat_channels_group_name ON chat_channels(group_id, name COLLATE NOCASE)`,
        `CREATE INDEX IF NOT EXISTS idx_messages_scope_group_channel ON messages(scope, group_id, channel, id DESC)`,
        `CREATE INDEX IF NOT EXISTS idx_messages_author ON messages(author_user_id)`,
        `CREATE INDEX IF NOT EXISTS idx_scouting_group_team ON scouting_logs(group_id, team_number, match_number DESC)`
    ];
    for (const sql of indexStmts) {
        await safeCreateIndex(db, sql);
    }

    _coreBootstrapped.add(db);
}

const MODULE_DDL = {
    notebooks: [
        `CREATE TABLE IF NOT EXISTS notebook_entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            entry_date TEXT NOT NULL CHECK (length(entry_date) = 10 AND entry_date GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
            category TEXT NOT NULL DEFAULT 'GENERAL' CHECK (category IN ('GENERAL', 'BUILD', 'CAD', 'CODE', 'OUTREACH', 'STRATEGY', 'TESTING')),
            title_ciphertext TEXT NOT NULL CHECK (title_ciphertext GLOB 'v[0-9]*:*:*'),
            body_ciphertext TEXT NOT NULL CHECK (body_ciphertext GLOB 'v[0-9]*:*:*'),
            tags_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(tags_json) AND json_type(tags_json) = 'array'),
            is_pinned INTEGER NOT NULL DEFAULT 0 CHECK (is_pinned IN (0, 1)),
            author_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            last_edited_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
            encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`,
        `CREATE INDEX IF NOT EXISTS idx_notebooks_group_date ON notebook_entries(group_id, is_pinned DESC, entry_date DESC, id DESC)`
    ],
    portfolios: [
        `CREATE TABLE IF NOT EXISTS portfolios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            title_ciphertext TEXT NOT NULL CHECK (title_ciphertext GLOB 'v[0-9]*:*:*'),
            slides_ciphertext TEXT NOT NULL CHECK (slides_ciphertext GLOB 'v[0-9]*:*:*'),
            slide_count INTEGER NOT NULL DEFAULT 1 CHECK (slide_count BETWEEN 1 AND 50),
            author_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            last_edited_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
            encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`,
        `CREATE INDEX IF NOT EXISTS idx_portfolios_group_updated ON portfolios(group_id, updated_at DESC, id DESC)`
    ],
    requisitions: [
        `CREATE TABLE IF NOT EXISTS requisitions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            item_name TEXT NOT NULL CHECK (length(trim(item_name)) BETWEEN 1 AND 120),
            vendor TEXT NOT NULL DEFAULT '' CHECK (length(vendor) <= 80),
            sku TEXT NOT NULL DEFAULT '' CHECK (length(sku) <= 64),
            vendor_url_ciphertext TEXT DEFAULT NULL CHECK (vendor_url_ciphertext IS NULL OR vendor_url_ciphertext GLOB 'v[0-9]*:*:*'),
            subsystem TEXT NOT NULL DEFAULT 'GENERAL' CHECK (subsystem IN ('GENERAL', 'DRIVETRAIN', 'INTAKE', 'OUTTAKE', 'AUTO', 'ELECTRICAL', 'TOOLS', 'OUTREACH')),
            quantity INTEGER NOT NULL DEFAULT 1 CHECK (quantity BETWEEN 1 AND 10000),
            unit_price_cents INTEGER NOT NULL DEFAULT 0 CHECK (unit_price_cents >= 0 AND unit_price_cents <= 100000000),
            shipping_tax_cents INTEGER NOT NULL DEFAULT 0 CHECK (shipping_tax_cents >= 0 AND shipping_tax_cents <= 100000000),
            total_cents INTEGER NOT NULL DEFAULT 0 CHECK (total_cents >= 0),
            status TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'REQUESTED', 'APPROVED', 'REJECTED', 'RECEIVED')),
            receipt_ref_ciphertext TEXT DEFAULT NULL CHECK (receipt_ref_ciphertext IS NULL OR receipt_ref_ciphertext GLOB 'v[0-9]*:*:*'),
            notes_ciphertext TEXT DEFAULT NULL CHECK (notes_ciphertext IS NULL OR notes_ciphertext GLOB 'v[0-9]*:*:*'),
            requester_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            approved_by_user_id INTEGER DEFAULT NULL REFERENCES users(id) ON DELETE SET NULL,
            imported_to_inventory_at TEXT DEFAULT NULL,
            encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            CHECK (total_cents = quantity * unit_price_cents + shipping_tax_cents)
        )`,
        `CREATE INDEX IF NOT EXISTS idx_requisitions_group_status ON requisitions(group_id, status, updated_at DESC, id DESC)`
    ],
    agent: [
        `CREATE TABLE IF NOT EXISTS agent_tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            task_type TEXT NOT NULL CHECK (task_type IN ('notebook_summary', 'portfolio_outline', 'scouting_brief', 'requisition_audit', 'custom')),
            provider TEXT NOT NULL DEFAULT 'groq' CHECK (provider IN ('groq')),
            model TEXT NOT NULL DEFAULT 'openai/gpt-oss-120b' CHECK (length(model) BETWEEN 1 AND 80),
            status TEXT NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED', 'RUNNING', 'COMPLETED', 'FAILED')),
            prompt_ciphertext TEXT NOT NULL CHECK (prompt_ciphertext GLOB 'v[0-9]*:*:*'),
            result_ciphertext TEXT DEFAULT NULL CHECK (result_ciphertext IS NULL OR result_ciphertext GLOB 'v[0-9]*:*:*'),
            total_tokens INTEGER NOT NULL DEFAULT 0 CHECK (total_tokens >= 0),
            created_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`,
        `CREATE INDEX IF NOT EXISTS idx_agent_tasks_group_created ON agent_tasks(group_id, created_at DESC, id DESC)`
    ],
    secrets: [
        `CREATE TABLE IF NOT EXISTS team_secrets (
            group_id TEXT PRIMARY KEY REFERENCES teams(id) ON DELETE CASCADE,
            groq_api_key_ciphertext TEXT DEFAULT NULL CHECK (groq_api_key_ciphertext IS NULL OR groq_api_key_ciphertext GLOB 'v[0-9]*:*:*'),
            groq_key_hint TEXT NOT NULL DEFAULT '' CHECK (length(groq_key_hint) <= 24),
            preferred_model TEXT NOT NULL DEFAULT 'openai/gpt-oss-120b' CHECK (length(preferred_model) BETWEEN 1 AND 80),
            updated_by_user_id INTEGER DEFAULT NULL REFERENCES users(id) ON DELETE SET NULL,
            encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`
    ],
    teamcode: [
        `CREATE TABLE IF NOT EXISTS team_code_files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            filename TEXT NOT NULL CHECK (length(trim(filename)) BETWEEN 1 AND 120),
            language TEXT NOT NULL DEFAULT 'java' CHECK (language IN ('java', 'python', 'js', 'ts', 'html', 'css', 'json', 'cpp', 'md', 'text')),
            content_ciphertext TEXT NOT NULL CHECK (content_ciphertext GLOB 'v[0-9]*:*:*'),
            revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
            created_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            last_edited_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`,
        `CREATE UNIQUE INDEX IF NOT EXISTS idx_team_code_group_filename ON team_code_files(group_id, filename COLLATE NOCASE)`,
        `CREATE TABLE IF NOT EXISTS team_code_versions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_id INTEGER NOT NULL REFERENCES team_code_files(id) ON DELETE CASCADE,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            revision INTEGER NOT NULL CHECK (revision >= 1),
            content_ciphertext TEXT NOT NULL CHECK (content_ciphertext GLOB 'v[0-9]*:*:*'),
            commit_note TEXT NOT NULL DEFAULT '' CHECK (length(commit_note) <= 160),
            author_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`,
        `CREATE UNIQUE INDEX IF NOT EXISTS idx_team_code_versions_file_rev ON team_code_versions(file_id, revision)`,
        `CREATE TABLE IF NOT EXISTS team_code_presence (
            file_id INTEGER NOT NULL REFERENCES team_code_files(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
            cursor_line INTEGER NOT NULL DEFAULT 1 CHECK (cursor_line >= 1),
            last_seen_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            PRIMARY KEY (file_id, user_id)
        )`
    ],
    widgets: [
        `CREATE TABLE IF NOT EXISTS team_widgets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            title TEXT NOT NULL CHECK (length(trim(title)) BETWEEN 1 AND 80),
            description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 200),
            category TEXT NOT NULL DEFAULT 'TOOL' CHECK (category IN ('TOOL', 'TIMER', 'SCORE', 'CHECKLIST', 'CUSTOM')),
            accent TEXT NOT NULL DEFAULT '#10b981' CHECK (length(accent) BETWEEN 4 AND 20),
            html_ciphertext TEXT NOT NULL CHECK (html_ciphertext GLOB 'v[0-9]*:*:*'),
            author_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`,
        `CREATE INDEX IF NOT EXISTS idx_team_widgets_group_updated ON team_widgets(group_id, updated_at DESC, id DESC)`
    ],
    calendar: [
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
        )`,
        `CREATE INDEX IF NOT EXISTS idx_calendar_group_date ON team_calendar_events(group_id, event_date ASC, start_time ASC, id ASC)`
    ],
    appstore: [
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
        )`,
        `CREATE INDEX IF NOT EXISTS idx_appstore_installs ON app_store_listings(installs DESC, updated_at DESC, id DESC)`,
        `CREATE TABLE IF NOT EXISTS team_app_installs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            listing_id INTEGER NOT NULL,
            widget_id INTEGER NOT NULL,
            installed_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            UNIQUE(group_id, widget_id)
        )`,
        `CREATE INDEX IF NOT EXISTS idx_team_app_installs_group_listing ON team_app_installs(group_id, listing_id)`,
        `CREATE UNIQUE INDEX IF NOT EXISTS idx_team_app_installs_unique ON team_app_installs(group_id, listing_id)`
    ],
    frc_notes: [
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
        )`,
        `CREATE INDEX IF NOT EXISTS idx_frc_notes_group_team ON frc_notes(group_id, team_number, created_at DESC, id DESC)`,
        `CREATE UNIQUE INDEX IF NOT EXISTS idx_frc_notes_group_client ON frc_notes(group_id, client_id) WHERE client_id IS NOT NULL`
    ],
    frc_config: [
        `CREATE TABLE IF NOT EXISTS team_frc_config (
            group_id TEXT PRIMARY KEY REFERENCES teams(id) ON DELETE RESTRICT,
            tba_api_key_ciphertext TEXT DEFAULT NULL CHECK (tba_api_key_ciphertext IS NULL OR tba_api_key_ciphertext GLOB 'v[0-9]*:*:*'),
            tba_key_hint TEXT NOT NULL DEFAULT '' CHECK (length(tba_key_hint) <= 32),
            default_year INTEGER NOT NULL DEFAULT 2026 CHECK (default_year >= 2002 AND default_year <= 2100),
            updated_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`
    ],
    tasks: [
        `CREATE TABLE IF NOT EXISTS team_tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            title_ciphertext TEXT NOT NULL CHECK (title_ciphertext GLOB 'v[0-9]*:*:*'),
            description_ciphertext TEXT DEFAULT NULL CHECK (description_ciphertext IS NULL OR description_ciphertext GLOB 'v[0-9]*:*:*'),
            subsystem TEXT NOT NULL DEFAULT 'GENERAL' CHECK (subsystem IN ('GENERAL', 'DRIVETRAIN', 'INTAKE', 'OUTTAKE', 'AUTO', 'CAD', 'CODE', 'ELECTRICAL', 'STRATEGY', 'OUTREACH')),
            status TEXT NOT NULL DEFAULT 'TODO' CHECK (status IN ('TODO', 'IN_PROGRESS', 'REVIEW', 'DONE')),
            priority TEXT NOT NULL DEFAULT 'MEDIUM' CHECK (priority IN ('LOW', 'MEDIUM', 'HIGH', 'URGENT')),
            assignee_user_id INTEGER DEFAULT NULL REFERENCES users(id) ON DELETE SET NULL,
            due_date TEXT NOT NULL DEFAULT '' CHECK (due_date = '' OR (length(due_date) = 10 AND due_date GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]')),
            created_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            updated_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
            encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`,
        `CREATE INDEX IF NOT EXISTS idx_team_tasks_group_status ON team_tasks(group_id, status, due_date ASC, id DESC)`
    ],
    attendance: [
        `CREATE TABLE IF NOT EXISTS team_attendance (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            session_date TEXT NOT NULL CHECK (length(session_date) = 10 AND session_date GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
            minutes INTEGER NOT NULL DEFAULT 0 CHECK (minutes >= 0 AND minutes <= 1440),
            category TEXT NOT NULL DEFAULT 'BUILD' CHECK (category IN ('BUILD', 'OUTREACH', 'COMPETITION', 'MEETING', 'DESIGN', 'CODE', 'OTHER')),
            notes_ciphertext TEXT DEFAULT NULL CHECK (notes_ciphertext IS NULL OR notes_ciphertext GLOB 'v[0-9]*:*:*'),
            checked_in_at TEXT DEFAULT NULL,
            checked_out_at TEXT DEFAULT NULL,
            status TEXT NOT NULL DEFAULT 'COMPLETED' CHECK (status IN ('ACTIVE', 'COMPLETED')),
            logged_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`,
        `CREATE INDEX IF NOT EXISTS idx_team_attendance_group_date ON team_attendance(group_id, session_date DESC, id DESC)`,
        `CREATE UNIQUE INDEX IF NOT EXISTS idx_attendance_one_active ON team_attendance(group_id, user_id) WHERE status = 'ACTIVE'`
    ],
    inventory: [
        `CREATE TABLE IF NOT EXISTS team_inventory (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            item_name TEXT NOT NULL CHECK (length(trim(item_name)) BETWEEN 1 AND 120),
            category TEXT NOT NULL DEFAULT 'PART' CHECK (category IN ('PART', 'TOOL', 'BATTERY', 'ELECTRONICS', 'SAFETY', 'OTHER')),
            sku TEXT NOT NULL DEFAULT '' CHECK (length(sku) <= 64),
            location TEXT NOT NULL DEFAULT '' CHECK (length(location) <= 80),
            quantity INTEGER NOT NULL DEFAULT 1 CHECK (quantity >= 0 AND quantity <= 100000),
            min_quantity INTEGER NOT NULL DEFAULT 0 CHECK (min_quantity >= 0 AND min_quantity <= 100000),
            status TEXT NOT NULL DEFAULT 'AVAILABLE' CHECK (status IN ('AVAILABLE', 'CHECKED_OUT', 'CHARGING', 'LOW_STOCK', 'MAINTENANCE')),
            checked_out_by_user_id INTEGER DEFAULT NULL REFERENCES users(id) ON DELETE SET NULL,
            voltage_mv INTEGER DEFAULT NULL CHECK (voltage_mv IS NULL OR (voltage_mv >= 0 AND voltage_mv <= 50000)),
            notes_ciphertext TEXT DEFAULT NULL CHECK (notes_ciphertext IS NULL OR notes_ciphertext GLOB 'v[0-9]*:*:*'),
            updated_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`,
        `CREATE INDEX IF NOT EXISTS idx_team_inventory_group_cat ON team_inventory(group_id, category, item_name COLLATE NOCASE)`
    ],
    audit: [
        `CREATE TABLE IF NOT EXISTS team_audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            actor_user_id INTEGER DEFAULT NULL REFERENCES users(id) ON DELETE SET NULL,
            action TEXT NOT NULL CHECK (length(action) BETWEEN 1 AND 64),
            summary_ciphertext TEXT NOT NULL CHECK (summary_ciphertext GLOB 'v[0-9]*:*:*'),
            encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )`,
        `CREATE INDEX IF NOT EXISTS idx_team_audit_group_created ON team_audit_logs(group_id, id DESC)`
    ]
};

export async function ensureModuleTables(env, moduleKey) {
    if (!env?.DB) return;
    await ensureCoreSchema(env);
    const db = env.DB;
    const set = getModuleSet(db);
    if (set.has(moduleKey)) return;

    if (moduleKey === 'appstore' && !set.has('widgets')) {
        await ensureModuleTables(env, 'widgets');
    }

    const stmts = MODULE_DDL[moduleKey];
    if (!stmts) return;
    for (const sql of stmts) {
        if (sql.trimStart().toUpperCase().startsWith('CREATE INDEX') || sql.trimStart().toUpperCase().startsWith('CREATE UNIQUE INDEX')) {
            await safeCreateIndex(db, sql);
        } else {
            await db.prepare(sql).run();
        }
    }
    if (moduleKey === 'requisitions') {
        await safeAddColumn(db, 'requisitions', 'imported_to_inventory_at TEXT DEFAULT NULL');
    }
    set.add(moduleKey);
}

export async function ensureAllModuleTables(env) {
    await ensureCoreSchema(env);
    for (const key of Object.keys(MODULE_DDL)) {
        await ensureModuleTables(env, key);
    }
}

// ============================================================================
// 7. LEGACY USERNAME BACKFILL (HANDLES >50 USERS & BOTH MISSING-COLUMN CASES)
// ============================================================================
export async function backfillEncryptedUsernames(env) {
    if (!env?.DB || _backfillDone.has(env.DB)) return;
    const { results } = await env.DB.prepare(
        `SELECT id, group_id, username, username_ciphertext, username_blind_index
         FROM users
         WHERE username_ciphertext IS NULL OR username_blind_index IS NULL
         LIMIT 200`
    ).all();

    if (!results || results.length === 0) {
        _backfillDone.add(env.DB);
        return;
    }

    const { activeVersion, activeAesKey, keysByVersion, hmacKey } = await getCryptoKeys(env);
    let progressed = 0;

    for (const row of results) {
        try {
            if (!row.username_ciphertext) {
                // Case A: legacy plaintext username (do NOT skip usernames starting with enc_!)
                const plain = String(row.username || '').trim();
                if (!plain) continue;
                const { ciphertext, blindIndex } = await encryptUsername(
                    row.group_id,
                    plain,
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
                progressed++;
            } else if (!row.username_blind_index) {
                // Case B: ciphertext exists but blind index is NULL
                const plain = await resolveUsername(
                    row.group_id,
                    row.username,
                    row.username_ciphertext,
                    keysByVersion
                );
                if (!plain || /^enc_\d+$/i.test(plain)) continue;
                const blindIndex = await computeUsernameBlindIndex(row.group_id, plain, hmacKey);
                await env.DB.prepare(
                    `UPDATE users
                     SET username_blind_index = ?,
                         updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
                     WHERE id = ? AND username_blind_index IS NULL`
                )
                    .bind(blindIndex, row.id)
                    .run();
                progressed++;
            }
        } catch (err) {
            console.warn(`Legacy username backfill skipped for user ${row.id}:`, err?.message || err);
        }
    }

    if (results.length < 200 && progressed === results.length) {
        _backfillDone.add(env.DB);
    }
}

// ============================================================================
// 8. AUTH, SESSIONS & AUDIT LOGGING
// ============================================================================
export function readSessionHeader(request) {
    const direct = request.headers.get('X-Session-Token');
    if (direct && direct.trim()) return direct.trim();
    const auth = request.headers.get('Authorization') || '';
    if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
    return null;
}

export async function createSessionToken(env, user, deviceLabel = '') {
    await ensureCoreSchema(env);
    const token = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)));
    const tokenHash = await sha256Hex(token);
    const label = cleanString(deviceLabel, 60);

    await env.DB.batch([
        env.DB.prepare(
            `DELETE FROM sessions
             WHERE user_id = ?
               AND (expires_at <= strftime('%Y-%m-%dT%H:%M:%SZ', 'now') OR revoked_at IS NOT NULL)`
        ).bind(user.id),
        env.DB.prepare(
            `INSERT INTO sessions (id, token_hash, user_id, group_id, device_label, last_used_at, expires_at)
             VALUES (?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?))`
        ).bind(crypto.randomUUID(), tokenHash, user.id, user.group_id, label, `+${SESSION_TTL_SECONDS} seconds`)
    ]);

    return token;
}

export async function revokeSessionToken(env, token) {
    if (!token) return;
    await ensureCoreSchema(env);
    const tokenHash = await sha256Hex(token);
    await env.DB.prepare(
        `UPDATE sessions SET revoked_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE token_hash = ? AND revoked_at IS NULL`
    )
        .bind(tokenHash)
        .run();
}

export async function revokeUserSessions(env, userId, exceptSessionId = null) {
    await ensureCoreSchema(env);
    if (exceptSessionId) {
        await env.DB.prepare(
            `UPDATE sessions SET revoked_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE user_id = ? AND id != ? AND revoked_at IS NULL`
        )
            .bind(userId, exceptSessionId)
            .run();
    } else {
        await env.DB.prepare(
            `UPDATE sessions SET revoked_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE user_id = ? AND revoked_at IS NULL`
        )
            .bind(userId)
            .run();
    }
}

export async function getSession(request, env) {
    const token = readSessionHeader(request);
    if (!token || !SESSION_TOKEN_REGEX.test(token)) return null;

    await ensureCoreSchema(env);
    const tokenHash = await sha256Hex(token);
    const user = await env.DB.prepare(
        `SELECT s.id AS session_id, s.last_used_at, u.id, u.group_id, u.username, u.username_ciphertext,
                u.role, u.second_password_hash,
                COALESCE(u.is_active, 1) AS is_active,
                COALESCE(u.subteam, '') AS subteam,
                COALESCE(u.title, '') AS title
         FROM sessions s
         JOIN users u ON u.id = s.user_id AND u.group_id = s.group_id
         WHERE s.token_hash = ?
           AND s.revoked_at IS NULL
           AND s.expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
           AND COALESCE(u.is_active, 1) = 1`
    )
        .bind(tokenHash)
        .first();

    if (!user) return null;

    const lastUsedMs = user.last_used_at ? Date.parse(user.last_used_at) : 0;
    if (!Number.isFinite(lastUsedMs) || Date.now() - lastUsedMs > 15 * 60 * 1000) {
        try {
            await env.DB.prepare(
                `UPDATE sessions
                 SET last_used_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'),
                     expires_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?)
                 WHERE id = ?`
            ).bind(`+${SESSION_TTL_SECONDS} seconds`, user.session_id).run();
        } catch {
            // Non-fatal
        }
    }

    const { keysByVersion } = await getAesKeys(env);
    const username = await resolveUsername(user.group_id, user.username, user.username_ciphertext, keysByVersion);

    return {
        user_id: user.id,
        group_id: user.group_id,
        username,
        role: user.role,
        subteam: user.subteam || '',
        title: user.title || '',
        is_active: Number(user.is_active) === 1,
        has_second_password: Boolean(user.second_password_hash),
        session_id: user.session_id
    };
}

export async function requireAuth(request, env) {
    const session = await getSession(request, env);
    if (!session) {
        return { response: json({ error: 'Authentication required.' }, { status: 401 }) };
    }
    return { session };
}

export async function requireRole(request, env, allowedRoles) {
    const { session, response } = await requireAuth(request, env);
    if (response) return { response };
    if (!allowedRoles.includes(session.role)) {
        return { response: json({ error: 'Insufficient permissions.' }, { status: 403 }) };
    }
    return { session };
}

export async function writeAuditLog(env, session, action, summaryText) {
    if (!env?.DB || !session?.group_id) return;
    try {
        await ensureModuleTables(env, 'audit');
        const { activeVersion, activeAesKey } = await getAesKeys(env);
        const summary = cleanString(String(summaryText || ''), 400);
        const ct = await encryptField(summary, activeAesKey, {
            keyVersion: activeVersion,
            aad: `audit:${session.group_id}`
        });
        await env.DB.prepare(
            `INSERT INTO team_audit_logs (group_id, actor_user_id, action, summary_ciphertext, encryption_key_version)
             VALUES (?, ?, ?, ?, ?)`
        )
            .bind(session.group_id, session.user_id || null, cleanString(action, 64), ct, activeVersion)
            .run();
    } catch (err) {
        console.warn('Audit log write skipped:', err?.message || err);
    }
}
