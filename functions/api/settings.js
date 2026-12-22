// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/settings
// File: functions/api/settings.js
// Per-team encrypted Groq API key management, admin-only data export, and
// admin-only data deletion. All actions are strictly isolated by group_id.
// Plaintext API keys are NEVER returned to the client.
// ============================================================================

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const AES_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const ENVELOPE_REGEX = /^v\d+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/;
const DEFAULT_GROQ_MODEL = 'openai/gpt-oss-120b';
const ALLOWED_MODELS = new Set([
    'openai/gpt-oss-120b',
    'openai/gpt-oss-20b',
    'qwen/qwen3.6-27b'
]);
const DEPRECATED_MODEL_MAP = {
    'openai/gpt-oss-120b': 'openai/gpt-oss-120b',
    'llama-3.1-8b-instant': 'openai/gpt-oss-20b',
    'mixtral-8x7b-32768': 'qwen/qwen3.6-27b'
};
function normalizeGroqModel(raw) {
    const m = String(raw || '').trim();
    if (DEPRECATED_MODEL_MAP[m]) return DEPRECATED_MODEL_MAP[m];
    return ALLOWED_MODELS.has(m) ? m : DEFAULT_GROQ_MODEL;
}

const EXPORT_MODULES = [
    'scouting_logs',
    'notebook_entries',
    'portfolios',
    'requisitions',
    'team_code_files',
    'agent_tasks',
    'team_widgets',
    'messages'
];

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

function groqAad(groupId) {
    return `secret:${groupId}:groq`;
}

function maskApiKey(key) {
    const clean = String(key || '').trim();
    if (clean.length < 10) return '****';
    return `${clean.slice(0, 4)}...${clean.slice(-4)}`;
}

async function safeCount(db, table, groupId) {
    try {
        const row = await db.prepare(`SELECT COUNT(*) AS cnt FROM ${table} WHERE group_id = ?`).bind(groupId).first();
        return Number(row?.cnt || 0);
    } catch {
        return 0;
    }
}

async function safeAll(db, sql, bindValues) {
    try {
        const res = await db.prepare(sql).bind(...bindValues).all();
        return res?.results || [];
    } catch {
        return [];
    }
}

async function getTeamSecretInfo(env, groupId) {
    try {
        const row = await env.DB.prepare(
            `SELECT groq_api_key_ciphertext, groq_key_hint, preferred_model, updated_at
             FROM team_secrets WHERE group_id = ?`
        ).bind(groupId).first();
        const hasTeamKey = Boolean(row?.groq_api_key_ciphertext);
        const hasServerKey = Boolean(env?.GROQ_API_KEY && String(env.GROQ_API_KEY).trim());
        return {
            configured: hasTeamKey || hasServerKey,
            key_source: hasTeamKey ? 'team' : (hasServerKey ? 'server' : 'none'),
            key_hint: hasTeamKey ? (row.groq_key_hint || 'gsk_...****') : '',
            preferred_model: normalizeGroqModel(row?.preferred_model),
            updated_at: row?.updated_at || null
        };
    } catch {
        const hasServerKey = Boolean(env?.GROQ_API_KEY && String(env.GROQ_API_KEY).trim());
        return {
            configured: hasServerKey,
            key_source: hasServerKey ? 'server' : 'none',
            key_hint: '',
            preferred_model: 'openai/gpt-oss-120b',
            updated_at: null
        };
    }
}

async function handleExport(env, session) {
    if (session.role !== 'ADMIN') {
        return json({ error: 'Only team ADMINs can export team data.' }, { status: 403 });
    }
    const { keysByVersion } = await getAesKeys(env);
    const gid = session.group_id;

    const team = await env.DB.prepare(`SELECT id, name, created_at FROM teams WHERE id = ?`).bind(gid).first();
    const rawUsers = await safeAll(env.DB, `SELECT id, username, username_ciphertext, role, created_at FROM users WHERE group_id = ? ORDER BY id ASC`, [gid]);
    const users = await Promise.all(rawUsers.map(async (u) => ({
        id: u.id,
        username: await resolveUsername(gid, u.username, u.username_ciphertext, keysByVersion),
        role: u.role,
        created_at: u.created_at
    })));

    const scouting = await safeAll(env.DB, `SELECT * FROM scouting_logs WHERE group_id = ? ORDER BY id DESC`, [gid]);
    const rawNotebooks = await safeAll(env.DB, `SELECT * FROM notebook_entries WHERE group_id = ? ORDER BY id DESC`, [gid]);
    const notebooks = await Promise.all(rawNotebooks.map(async (n) => {
        const aad = `nb:${gid}:${n.author_user_id}`;
        return {
            id: n.id,
            entry_date: n.entry_date,
            category: n.category,
            title: await tryDecryptField(n.title_ciphertext, keysByVersion, aad, ''),
            body: await tryDecryptField(n.body_ciphertext, keysByVersion, aad, ''),
            tags: (() => { try { return JSON.parse(n.tags_json || '[]'); } catch { return []; } })(),
            is_pinned: Boolean(n.is_pinned),
            revision: n.revision,
            created_at: n.created_at,
            updated_at: n.updated_at
        };
    }));

    const rawPortfolios = await safeAll(env.DB, `SELECT * FROM portfolios WHERE group_id = ? ORDER BY id DESC`, [gid]);
    const portfolios = await Promise.all(rawPortfolios.map(async (p) => {
        const aad = `pf:${gid}:${p.author_user_id}`;
        const slidesStr = await tryDecryptField(p.slides_ciphertext, keysByVersion, aad, '[]');
        return {
            id: p.id,
            title: await tryDecryptField(p.title_ciphertext, keysByVersion, aad, ''),
            slides: (() => { try { return JSON.parse(slidesStr); } catch { return []; } })(),
            slide_count: p.slide_count,
            revision: p.revision,
            created_at: p.created_at,
            updated_at: p.updated_at
        };
    }));

    const rawReqs = await safeAll(env.DB, `SELECT * FROM requisitions WHERE group_id = ? ORDER BY id DESC`, [gid]);
    const requisitions = await Promise.all(rawReqs.map(async (r) => {
        const aad = `req:${gid}:${r.requester_user_id}`;
        return {
            id: r.id,
            item_name: r.item_name,
            vendor: r.vendor,
            sku: r.sku,
            vendor_url: await tryDecryptField(r.vendor_url_ciphertext, keysByVersion, aad, ''),
            subsystem: r.subsystem,
            quantity: r.quantity,
            unit_price_cents: r.unit_price_cents,
            shipping_tax_cents: r.shipping_tax_cents,
            total_cents: r.total_cents,
            status: r.status,
            receipt_ref: await tryDecryptField(r.receipt_ref_ciphertext, keysByVersion, aad, ''),
            notes: await tryDecryptField(r.notes_ciphertext, keysByVersion, aad, ''),
            created_at: r.created_at,
            updated_at: r.updated_at
        };
    }));

    const rawCodeFiles = await safeAll(env.DB, `SELECT * FROM team_code_files WHERE group_id = ? ORDER BY id DESC`, [gid]);
    const team_code_files = await Promise.all(rawCodeFiles.map(async (f) => ({
        id: f.id,
        filename: f.filename,
        language: f.language,
        revision: f.revision,
        content: await tryDecryptField(f.content_ciphertext, keysByVersion, `tc:${gid}`, ''),
        created_at: f.created_at,
        updated_at: f.updated_at
    })));

    const rawCodeVersions = await safeAll(env.DB, `SELECT * FROM team_code_versions WHERE group_id = ? ORDER BY file_id ASC, revision DESC`, [gid]);
    const team_code_versions = await Promise.all(rawCodeVersions.map(async (v) => ({
        id: v.id,
        file_id: v.file_id,
        revision: v.revision,
        commit_note: v.commit_note,
        content: await tryDecryptField(v.content_ciphertext, keysByVersion, `tc:${gid}`, ''),
        created_at: v.created_at
    })));

    const rawAgent = await safeAll(env.DB, `SELECT * FROM agent_tasks WHERE group_id = ? ORDER BY id DESC`, [gid]);
    const agent_tasks = await Promise.all(rawAgent.map(async (a) => {
        const aad = `ag:${gid}:${a.created_by_user_id}`;
        return {
            id: a.id,
            task_type: a.task_type,
            provider: a.provider,
            model: a.model,
            status: a.status,
            prompt: await tryDecryptField(a.prompt_ciphertext, keysByVersion, aad, ''),
            result: await tryDecryptField(a.result_ciphertext, keysByVersion, aad, ''),
            total_tokens: a.total_tokens,
            created_at: a.created_at
        };
    }));

    const rawWidgets = await safeAll(env.DB, `SELECT * FROM team_widgets WHERE group_id = ? ORDER BY id DESC`, [gid]);
    const team_widgets = await Promise.all(rawWidgets.map(async (w) => ({
        id: w.id,
        title: w.title,
        description: w.description,
        category: w.category,
        accent: w.accent,
        html: await tryDecryptField(w.html_ciphertext, keysByVersion, `wg:${gid}`, ''),
        created_at: w.created_at,
        updated_at: w.updated_at
    })));

    const chat_channels = await safeAll(env.DB, `SELECT id, name, description, created_at FROM chat_channels WHERE group_id = ? ORDER BY id ASC`, [gid]);

    const bundle = {
        exported_at: new Date().toISOString(),
        platform: 'Infinity Net',
        note: 'Secrets, password hashes, MFA secrets, and session tokens are excluded from exports.',
        team,
        roster: users,
        data: {
            scouting_logs: scouting,
            notebooks,
            portfolios,
            requisitions,
            team_code_files,
            team_code_versions,
            agent_tasks,
            team_widgets,
            chat_channels
        }
    };

    const filename = `infinitynet-team-${gid}-export-${new Date().toISOString().slice(0, 10)}.json`;
    return new Response(JSON.stringify(bundle, null, 2), {
        status: 200,
        headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Disposition': `attachment; filename="${filename}"`,
            'Cache-Control': 'no-store'
        }
    });
}

async function handleGet(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const url = new URL(request.url);
    if (url.searchParams.get('action') === 'export') {
        return handleExport(env, session);
    }

    const team = await env.DB.prepare(`SELECT id, name, created_at FROM teams WHERE id = ?`).bind(session.group_id).first();
    const groq = await getTeamSecretInfo(env, session.group_id);

    let counts = null;
    if (session.role === 'ADMIN') {
        counts = {};
        for (const tbl of EXPORT_MODULES) {
            counts[tbl] = await safeCount(env.DB, tbl, session.group_id);
        }
    }

    return json({
        team: team || { id: session.group_id, name: 'Infinity Net' },
        role: session.role,
        groq,
        counts,
        models: Array.from(ALLOWED_MODELS)
    });
}

async function handlePost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const action = String(parsed.data.action || '').trim();

    if (session.role !== 'ADMIN') {
        return json({ error: 'Admin privileges are required for this action.' }, { status: 403 });
    }

    if (action === 'save_groq_key') {
        const apiKey = String(parsed.data.api_key || '').trim();
        if (!apiKey || apiKey.length < 16 || apiKey.length > 220 || /\s/.test(apiKey)) {
            return json({ error: 'Enter a valid Groq API key (typically starts with gsk_).' }, { status: 400 });
        }
        const modelCandidate = String(parsed.data.preferred_model || 'openai/gpt-oss-120b').trim();
        const preferredModel = normalizeGroqModel(modelCandidate);
        const hint = maskApiKey(apiKey);

        const { activeVersion, activeAesKey } = await getAesKeys(env);
        const ct = await encryptField(apiKey, activeAesKey, {
            keyVersion: activeVersion,
            aad: groqAad(session.group_id)
        });

        await env.DB.prepare(
            `INSERT INTO team_secrets (
                group_id, groq_api_key_ciphertext, groq_key_hint, preferred_model,
                updated_by_user_id, encryption_key_version, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
             ON CONFLICT(group_id) DO UPDATE SET
                groq_api_key_ciphertext = excluded.groq_api_key_ciphertext,
                groq_key_hint = excluded.groq_key_hint,
                preferred_model = excluded.preferred_model,
                updated_by_user_id = excluded.updated_by_user_id,
                encryption_key_version = excluded.encryption_key_version,
                updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')`
        ).bind(session.group_id, ct, hint, preferredModel, session.user_id, activeVersion).run();

        const groq = await getTeamSecretInfo(env, session.group_id);
        return json({ ok: true, groq, message: 'Groq API key encrypted and saved for your team.' });
    }

    if (action === 'delete_groq_key') {
        await env.DB.prepare(`DELETE FROM team_secrets WHERE group_id = ?`).bind(session.group_id).run();
        const groq = await getTeamSecretInfo(env, session.group_id);
        return json({ ok: true, groq, message: 'Team Groq API key removed.' });
    }

    if (action === 'update_team_name') {
        const name = String(parsed.data.name || '').trim().slice(0, 60);
        if (name.length < 2) return json({ error: 'Team name must be at least 2 characters.' }, { status: 400 });
        await env.DB.prepare(`UPDATE teams SET name = ? WHERE id = ?`).bind(name, session.group_id).run();
        return json({ ok: true, team: { id: session.group_id, name } });
    }

    if (action === 'delete_data') {
        const expected = `DELETE ${session.group_id}`;
        const confirm = String(parsed.data.confirm || '').trim();
        if (confirm !== expected) {
            return json({ error: `Type exactly "${expected}" to confirm data deletion.` }, { status: 400 });
        }

        const scope = String(parsed.data.scope || '').trim();
        const deleted = {};

        if (scope === 'module') {
            const mod = String(parsed.data.module || '').trim();
            if (!EXPORT_MODULES.includes(mod)) {
                return json({ error: 'Invalid module selected for deletion.' }, { status: 400 });
            }
            const res = await env.DB.prepare(`DELETE FROM ${mod} WHERE group_id = ?`).bind(session.group_id).run();
            deleted[mod] = Number(res.meta?.changes || 0);
            if (mod === 'messages') {
                const cRes = await env.DB.prepare(`DELETE FROM chat_channels WHERE group_id = ?`).bind(session.group_id).run();
                deleted.chat_channels = Number(cRes.meta?.changes || 0);
            }
        } else if (scope === 'all_data') {
            for (const tbl of EXPORT_MODULES) {
                try {
                    const res = await env.DB.prepare(`DELETE FROM ${tbl} WHERE group_id = ?`).bind(session.group_id).run();
                    deleted[tbl] = Number(res.meta?.changes || 0);
                } catch {
                    deleted[tbl] = 0;
                }
            }
            try {
                const cRes = await env.DB.prepare(`DELETE FROM chat_channels WHERE group_id = ?`).bind(session.group_id).run();
                deleted.chat_channels = Number(cRes.meta?.changes || 0);
            } catch {
                deleted.chat_channels = 0;
            }
            for (const extraTbl of ['frc_notes', 'team_frc_config', 'team_app_installs']) {
                try {
                    const eRes = await env.DB.prepare(`DELETE FROM ${extraTbl} WHERE group_id = ?`).bind(session.group_id).run();
                    deleted[extraTbl] = Number(eRes.meta?.changes || 0);
                } catch {
                    deleted[extraTbl] = 0;
                }
            }
        } else {
            return json({ error: 'Invalid deletion scope. Use "module" or "all_data".' }, { status: 400 });
        }

        const counts = {};
        for (const tbl of EXPORT_MODULES) {
            counts[tbl] = await safeCount(env.DB, tbl, session.group_id);
        }
        return json({ ok: true, deleted, counts, message: 'Selected team data has been permanently deleted.' });
    }

    return json({ error: 'Unsupported settings action.' }, { status: 400 });
}

export async function onRequest({ request, env }) {
    if (!env?.DB || typeof env.DB.prepare !== 'function' || !env?.DATA_ENCRYPTION_KEY) {
        return json({ error: 'Server is not fully configured (missing DB or DATA_ENCRYPTION_KEY).' }, { status: 503 });
    }
    const method = request.method.toUpperCase();
    try {
        if (method === 'GET') return await handleGet(request, env);
        if (method === 'POST') return await handlePost(request, env);
        return json({ error: 'Method not allowed.' }, { status: 405, headers: { Allow: 'GET, POST' } });
    } catch (err) {
        const msg = String(err?.message || err || '');
        if (msg.includes('no such table') || msg.includes('no such column')) {
            return json({ error: 'Settings schema is not ready. Apply schema.sql migration to D1.' }, { status: 503 });
        }
        console.error('Settings API error:', msg);
        return json({ error: 'Settings request failed.' }, { status: 500 });
    }
}
