// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/agent
// File: functions/api/agent.js
// Groundwork for Groq-powered agentic tasks scoped strictly to each team's
// group_id. Calls Groq server-side ONLY (keeping client CSP strict and
// GROQ_API_KEY out of the browser).
//
// Optional Cloudflare Pages Secret:
//   GROQ_API_KEY   Groq API key (gsk_...)
// Optional Var:
//   GROQ_MODEL     Defaults to "llama-3.3-70b-versatile"
// ============================================================================

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const GROQ_ENDPOINT = 'https://api.groq.com/openai/v1/chat/completions';
const DEFAULT_GROQ_MODEL = 'openai/gpt-oss-120b';
const ALLOWED_MODELS = new Set([
    'openai/gpt-oss-120b',
    'openai/gpt-oss-20b',
    'qwen/qwen3.6-27b'
]);
const DEPRECATED_MODEL_MAP = {
    'llama-3.3-70b-versatile': 'openai/gpt-oss-120b',
    'llama-3.1-8b-instant': 'openai/gpt-oss-20b',
    'mixtral-8x7b-32768': 'qwen/qwen3.6-27b'
};
function normalizeGroqModel(raw) {
    const m = String(raw || '').trim();
    if (DEPRECATED_MODEL_MAP[m]) return DEPRECATED_MODEL_MAP[m];
    return ALLOWED_MODELS.has(m) ? m : DEFAULT_GROQ_MODEL;
}
const ALLOWED_TASK_TYPES = new Set([
    'notebook_summary',
    'portfolio_outline',
    'scouting_brief',
    'requisition_audit',
    'manage_action',
    'custom'
]);
const AES_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const ENVELOPE_REGEX = /^v\d+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/;

const TASK_SYSTEM_PROMPTS = {
    notebook_summary:
        'You are an FTC robotics engineering notebook assistant. Turn the team notes into concise, judge-ready bullet points covering Goal, Iteration, Test Metrics, and Next Steps.',
    portfolio_outline:
        'You are an FTC Engineering Portfolio coach. Produce a structured 5-slide outline with Slide Title, Key Bullets, and Speaker Note cues tailored to FIRST Tech Challenge judging criteria.',
    scouting_brief:
        'You are an FTC alliance strategy analyst. Summarize match observations into strengths, reliability notes, and alliance pairing recommendations.',
    requisition_audit:
        'You are an FTC team treasurer assistant. Review the part request details and highlight cost drivers, missing vendor/SKU info, and priority ordering.',
    custom:
        'You are a concise, practical FTC robotics engineering assistant helping a student team stay organized.',
    manage_action:
        'You are Infinity Net AI with permission to create workspace items. Return ONLY valid JSON (no markdown fences) matching one of: ' +
        '{"action":"create_requisition","summary":"...","payload":{"item_name":"...","vendor":"...","subsystem":"GENERAL","quantity":1,"unit_price_cents":0,"notes":"..."}} | ' +
        '{"action":"create_notebook","summary":"...","payload":{"title":"...","category":"GENERAL","body":"..."}} | ' +
        '{"action":"create_portfolio","summary":"...","payload":{"title":"...","slides":[{"title":"...","body":"...","notes":"..."}]}} | ' +
        '{"action":"create_teamcode","summary":"...","payload":{"filename":"Example.java","language":"java","content":"...","commit_note":"..."}} | ' +
        '{"action":"reply","summary":"..."}'
};

function json(body, init = {}) {
    const headers = new Headers(init.headers || {});
    if (!headers.has('Content-Type')) headers.set('Content-Type', 'application/json; charset=utf-8');
    if (!headers.has('Cache-Control')) headers.set('Cache-Control', 'no-store');
    return new Response(JSON.stringify(body), { ...init, headers });
}

function cleanString(value, maxLen = 500) {
    if (typeof value !== 'string') return '';
    return value.replace(/\r\n/g, '\n').trim().slice(0, maxLen);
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

function agentAad(groupId, userId) {
    return `ag:${groupId}:${userId}`;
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

function activeModel(env) {
    const candidate = String(env?.GROQ_MODEL || DEFAULT_GROQ_MODEL).trim();
    return ALLOWED_MODELS.has(candidate) ? candidate : DEFAULT_GROQ_MODEL;
}

function mapDbError(err) {
    const msg = String(err?.message || err || '');
    if (msg.includes('no such table') || msg.includes('no such column')) {
        return json({ error: 'agent_tasks table is not ready. Apply schema.sql migration to D1.' }, { status: 503 });
    }
    console.error('Agent DB error:', msg);
    return json({ error: 'Database operation failed.' }, { status: 500 });
}

async function resolveGroqConfig(env, groupId, keysByVersion) {
    try {
        const row = await env.DB.prepare(
            `SELECT groq_api_key_ciphertext, groq_key_hint, preferred_model
             FROM team_secrets WHERE group_id = ?`
        ).bind(groupId).first();
        if (row?.groq_api_key_ciphertext) {
            const decrypted = await tryDecryptField(row.groq_api_key_ciphertext, keysByVersion, `secret:${groupId}:groq`, '');
            if (decrypted && decrypted.trim()) {
                return {
                    apiKey: decrypted.trim(),
                    configured: true,
                    key_source: 'team',
                    key_hint: row.groq_key_hint || 'gsk_...****',
                    model: normalizeGroqModel(row.preferred_model || activeModel(env))
                };
            }
        }
    } catch {
        // Table may not exist yet on older databases; fall back to env key.
    }
    const envKey = String(env?.GROQ_API_KEY || '').trim();
    return {
        apiKey: envKey,
        configured: Boolean(envKey),
        key_source: envKey ? 'server' : 'none',
        key_hint: '',
        model: activeModel(env)
    };
}

async function handleGet(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const { keysByVersion } = await getAesKeys(env);
    const groqCfg = await resolveGroqConfig(env, session.group_id, keysByVersion);
    const { results } = await env.DB.prepare(
        `SELECT a.id, a.group_id, a.task_type, a.provider, a.model, a.status,
                a.prompt_ciphertext, a.result_ciphertext, a.total_tokens,
                a.created_by_user_id, a.created_at, a.updated_at,
                u.username AS author_username, u.username_ciphertext AS author_username_ct
         FROM agent_tasks a
         JOIN users u ON u.id = a.created_by_user_id
         WHERE a.group_id = ?
         ORDER BY a.id DESC
         LIMIT 25`
    ).bind(session.group_id).all();

    const tasks = await Promise.all((results || []).map(async (r) => {
        const aad = agentAad(r.group_id, r.created_by_user_id);
        return {
            id: r.id,
            task_type: r.task_type,
            provider: r.provider,
            model: r.model,
            status: r.status,
            prompt: await tryDecryptField(r.prompt_ciphertext, keysByVersion, aad, ''),
            result: await tryDecryptField(r.result_ciphertext, keysByVersion, aad, ''),
            total_tokens: Number(r.total_tokens || 0),
            author_username: await resolveUsername(r.group_id, r.author_username, r.author_username_ct, keysByVersion),
            created_at: r.created_at
        };
    }));

    return json({
        provider: 'groq',
        configured: groqCfg.configured,
        key_source: groqCfg.key_source,
        key_hint: groqCfg.key_hint,
        model: groqCfg.model,
        supported_tasks: Array.from(ALLOWED_TASK_TYPES),
        tasks
    });
}

async function handlePost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const taskType = String(parsed.data.task_type || 'custom').trim();
    if (!ALLOWED_TASK_TYPES.has(taskType)) {
        return json({ error: 'Unsupported agent task_type.' }, { status: 400 });
    }
    const prompt = cleanString(parsed.data.prompt, 4000);
    if (!prompt) return json({ error: 'Prompt is required (1–4,000 characters).' }, { status: 400 });

    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    const groqCfg = await resolveGroqConfig(env, session.group_id, keysByVersion);
    const requestedModel = String(parsed.data.model || '').trim();
    const model = requestedModel ? normalizeGroqModel(requestedModel) : groqCfg.model;
    const apiKey = groqCfg.apiKey;

    if (!apiKey) {
        return json(
            {
                error: 'No Groq API key is configured for your team yet. A team ADMIN can upload an encrypted Groq API key in Settings → AI Key.',
                configured: false,
                key_source: 'none',
                provider: 'groq',
                model
            },
            { status: 503 }
        );
    }

    const aad = agentAad(session.group_id, session.user_id);
    const isManageAction = taskType === 'manage_action';
    const dbTaskType = isManageAction ? 'custom' : taskType;
    const promptCt = await encryptField(prompt, activeAesKey, { keyVersion: activeVersion, aad });

    const inserted = await env.DB.prepare(
        `INSERT INTO agent_tasks (
            group_id, task_type, provider, model, status,
            prompt_ciphertext, created_by_user_id, encryption_key_version
         ) VALUES (?, ?, 'groq', ?, 'RUNNING', ?, ?, ?)`
    ).bind(session.group_id, dbTaskType, model, promptCt, session.user_id, activeVersion).run();
    const taskId = Number(inserted.meta?.last_row_id);

    try {
        const res = await fetch(GROQ_ENDPOINT, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${apiKey}`
            },
            body: JSON.stringify({
                model,
                messages: [
                    { role: 'system', content: TASK_SYSTEM_PROMPTS[isManageAction ? 'manage_action' : taskType] },
                    { role: 'user', content: prompt }
                ],
                temperature: isManageAction ? 0.2 : 0.3,
                max_tokens: 900
            }),
            signal: AbortSignal.timeout(20_000)
        });

        if (!res.ok) {
            let errDetail = ""; try { const ej = await res.json(); errDetail = String(ej?.error?.message || "").trim().slice(0, 180); } catch {}
            const errText = `Groq API error (HTTP ${res.status}, ${model})${errDetail ? ": " + errDetail : "."}`;
            const errCt = await encryptField(errText, activeAesKey, { keyVersion: activeVersion, aad });
            await env.DB.prepare(
                `UPDATE agent_tasks SET status = 'FAILED', result_ciphertext = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ?`
            ).bind(errCt, taskId).run();
            return json({ error: errText, id: taskId, status: 'FAILED' }, { status: 502 });
        }

        const data = await res.json();
        const rawContent = String(data?.choices?.[0]?.message?.content || '').trim();
        const totalTokens = Number(data?.usage?.total_tokens || 0);

        let finalContent = rawContent;
        let executedAction = null;

        if (isManageAction && rawContent) {
            try {
                const cleaned = rawContent.replace(/^```json\s*/i, '').replace(/```$/, '').trim();
                const parsedAction = JSON.parse(cleaned);
                const act = String(parsedAction?.action || 'reply');
                const p = parsedAction?.payload || {};
                const summary = String(parsedAction?.summary || '').trim();

                if (act === 'create_requisition' && p.item_name) {
                    const qty = Math.max(1, Math.min(10000, Math.floor(Number(p.quantity || 1))));
                    const unitCents = Math.max(0, Math.min(100000000, Math.floor(Number(p.unit_price_cents || 0))));
                    const totalCents = qty * unitCents;
                    const allowedSubs = new Set(['GENERAL', 'DRIVETRAIN', 'INTAKE', 'OUTTAKE', 'AUTO', 'ELECTRICAL', 'TOOLS', 'OUTREACH']);
                    const sub = allowedSubs.has(String(p.subsystem || '').toUpperCase()) ? String(p.subsystem).toUpperCase() : 'GENERAL';
                    const reqAad = `req:${session.group_id}:${session.user_id}`;
                    const notesCt = p.notes ? await encryptField(String(p.notes).slice(0, 600), activeAesKey, { keyVersion: activeVersion, aad: reqAad }) : null;
                    const r = await env.DB.prepare(
                        `INSERT INTO requisitions (group_id, item_name, vendor, subsystem, quantity, unit_price_cents, shipping_tax_cents, total_cents, status, notes_ciphertext, requester_user_id, encryption_key_version)
                         VALUES (?, ?, ?, ?, ?, ?, 0, ?, 'REQUESTED', ?, ?, ?)`
                    ).bind(session.group_id, String(p.item_name).slice(0, 120), String(p.vendor || '').slice(0, 80), sub, qty, unitCents, totalCents, notesCt, session.user_id, activeVersion).run();
                    executedAction = { type: 'requisition', id: Number(r.meta?.last_row_id), label: String(p.item_name).slice(0, 120) };
                    finalContent = `Created requisition: ${executedAction.label} (x${qty}). ${summary}`.trim();
                } else if (act === 'create_notebook' && p.title) {
                    const allowedCats = new Set(['GENERAL', 'BUILD', 'CAD', 'CODE', 'OUTREACH', 'STRATEGY', 'TESTING']);
                    const cat = allowedCats.has(String(p.category || '').toUpperCase()) ? String(p.category).toUpperCase() : 'GENERAL';
                    const nbAad = `nb:${session.group_id}:${session.user_id}`;
                    const tCt = await encryptField(String(p.title).slice(0, 140), activeAesKey, { keyVersion: activeVersion, aad: nbAad });
                    const bCt = await encryptField(String(p.body || '').slice(0, 20000), activeAesKey, { keyVersion: activeVersion, aad: nbAad });
                    const today = new Date().toISOString().slice(0, 10);
                    const r = await env.DB.prepare(
                        `INSERT INTO notebook_entries (group_id, entry_date, category, title_ciphertext, body_ciphertext, author_user_id, last_edited_by_user_id, encryption_key_version)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
                    ).bind(session.group_id, today, cat, tCt, bCt, session.user_id, session.user_id, activeVersion).run();
                    executedAction = { type: 'notebook', id: Number(r.meta?.last_row_id), label: String(p.title).slice(0, 140) };
                    finalContent = `Created notebook entry: ${executedAction.label}. ${summary}`.trim();
                } else if (act === 'create_portfolio' && p.title) {
                    const slides = Array.isArray(p.slides) && p.slides.length ? p.slides.slice(0, 20).map((sl, i) => ({
                        id: `s_${Date.now()}_${i}`,
                        title: String(sl.title || `Slide ${i + 1}`).slice(0, 120),
                        body: String(sl.body || '').slice(0, 2000),
                        notes: String(sl.notes || '').slice(0, 1000),
                        layout: 'title-body',
                        theme: 'emerald',
                        align: 'left',
                        fontSize: 'normal',
                        transition: 'fade',
                        footer: ''
                    })) : [{ id: `s_${Date.now()}`, title: String(p.title).slice(0, 120), body: '', notes: '', layout: 'title-body', theme: 'emerald', align: 'left', fontSize: 'normal', transition: 'fade', footer: '' }];
                    const pfAad = `pf:${session.group_id}:${session.user_id}`;
                    const tCt = await encryptField(String(p.title).slice(0, 120), activeAesKey, { keyVersion: activeVersion, aad: pfAad });
                    const sCt = await encryptField(JSON.stringify(slides), activeAesKey, { keyVersion: activeVersion, aad: pfAad });
                    const r = await env.DB.prepare(
                        `INSERT INTO portfolios (group_id, title_ciphertext, slides_ciphertext, slide_count, author_user_id, last_edited_by_user_id, encryption_key_version)
                         VALUES (?, ?, ?, ?, ?, ?, ?)`
                    ).bind(session.group_id, tCt, sCt, slides.length, session.user_id, session.user_id, activeVersion).run();
                    executedAction = { type: 'portfolio', id: Number(r.meta?.last_row_id), label: String(p.title).slice(0, 120) };
                    finalContent = `Created portfolio deck: ${executedAction.label} (${slides.length} slides). ${summary}`.trim();
                } else if (act === 'create_teamcode' && p.filename) {
                    const allowedLangs = new Set(['java', 'python', 'js', 'ts', 'html', 'css', 'json', 'cpp', 'md', 'text']);
                    const lang = allowedLangs.has(String(p.language || '').toLowerCase()) ? String(p.language).toLowerCase() : 'java';
                    const fname = String(p.filename).trim().replace(/[^\w.\-\/ ]+/g, '_').slice(0, 120);
                    const tcAad = `tc:${session.group_id}`;
                    const codeCt = await encryptField(String(p.content || '// Generated by Infinity Net AI\n').slice(0, 80000), activeAesKey, { keyVersion: activeVersion, aad: tcAad });
                    const r = await env.DB.prepare(
                        `INSERT INTO team_code_files (group_id, filename, language, content_ciphertext, revision, created_by_user_id, last_edited_by_user_id, encryption_key_version)
                         VALUES (?, ?, ?, ?, 1, ?, ?, ?)`
                    ).bind(session.group_id, fname, lang, codeCt, session.user_id, session.user_id, activeVersion).run();
                    const fileId = Number(r.meta?.last_row_id);
                    await env.DB.prepare(
                        `INSERT INTO team_code_versions (file_id, group_id, revision, content_ciphertext, commit_note, author_user_id, encryption_key_version)
                         VALUES (?, ?, 1, ?, ?, ?, ?)`
                    ).bind(fileId, session.group_id, codeCt, String(p.commit_note || 'Created by Groq AI').slice(0, 160), session.user_id, activeVersion).run();
                    executedAction = { type: 'teamcode', id: fileId, label: fname };
                    finalContent = `Created TeamCode file: ${fname}. ${summary}`.trim();
                } else if (summary) {
                    finalContent = summary;
                }
            } catch {
                // Keep raw response text if Groq returned prose instead of JSON.
            }
        }

        const resultCt = await encryptField(finalContent || '[Empty response]', activeAesKey, { keyVersion: activeVersion, aad });

        await env.DB.prepare(
            `UPDATE agent_tasks
             SET status = 'COMPLETED', result_ciphertext = ?, total_tokens = ?,
                 updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = ?`
        ).bind(resultCt, totalTokens, taskId).run();

        return json({
            ok: true,
            id: taskId,
            task_type: taskType,
            provider: 'groq',
            model,
            status: 'COMPLETED',
            result: finalContent,
            executed_action: executedAction,
            total_tokens: totalTokens
        }, { status: 201 });
    } catch (err) {
        const errMsg = `Agent execution failed: ${err?.message || 'timeout'}`;
        const errCt = await encryptField(errMsg, activeAesKey, { keyVersion: activeVersion, aad });
        await env.DB.prepare(
            `UPDATE agent_tasks SET status = 'FAILED', result_ciphertext = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ?`
        ).bind(errCt, taskId).run();
        return json({ error: 'Groq request timed out or failed.', id: taskId, status: 'FAILED' }, { status: 502 });
    }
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
        return mapDbError(err);
    }
}
