// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/agent
// File: functions/api/agent.js
// Auto-routing Groq AI agent with:
//   - 8 read tools scoped strictly to session.group_id
//   - 7 internal write actions (requisitions, notebooks, portfolios, teamcode
//     create/update, calendar events, HTML widgets)
//   - Mandatory human-in-the-loop REVIEW step before any DB write!
//   - All prompts, staged plans, and results encrypted with AES-256-GCM.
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
    'auto',
    'notebook_summary',
    'portfolio_outline',
    'scouting_brief',
    'requisition_audit',
    'manage_action',
    'custom'
]);

const ACTION_TARGET_TAB = {
    create_requisition: 'requisitions',
    create_notebook: 'notebooks',
    create_portfolio: 'portfolios',
    create_teamcode: 'teamcode',
    update_teamcode: 'teamcode',
    create_calendar_event: 'calendar',
    create_widget: 'widgets'
};

const AES_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const ENVELOPE_REGEX = /^v\d+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/;
const PENDING_PREFIX = '__PENDING_REVIEW__:';

const AUTO_SYSTEM_PROMPT =
    'You are Infinity Net AI, an intelligent FTC robotics team copilot. ' +
    'You have READ tools to inspect TeamCode, Notebooks, Portfolios, Requisitions, Calendar Events, HTML Widgets, Scouting Logs, and FTCScout. Use read tools whenever you need context from the team workspace before answering or creating something. ' +
    'When the user asks you to CREATE, DRAFT, ADD, LOG, SCHEDULE, UPDATE, or EDIT something inside an Infinity Net app, respond with ONLY valid JSON (no markdown fences) matching one of these exact schemas so the user can review it before saving:\n' +
    '1. {"action":"create_requisition","summary":"...","payload":{"item_name":"...","vendor":"...","subsystem":"GENERAL","quantity":1,"unit_price_cents":0,"notes":"..."}}\n' +
    '2. {"action":"create_notebook","summary":"...","payload":{"title":"...","category":"GENERAL","entry_date":"YYYY-MM-DD","body":"..."}}\n' +
    '3. {"action":"create_portfolio","summary":"...","payload":{"title":"...","slides":[{"title":"...","body":"...","notes":"..."}]}}\n' +
    '4. {"action":"create_teamcode","summary":"...","payload":{"filename":"Example.java","language":"java","content":"...","commit_note":"..."}}\n' +
    '5. {"action":"update_teamcode","summary":"...","payload":{"filename":"Existing.java","language":"java","content":"...","commit_note":"..."}}\n' +
    '6. {"action":"create_calendar_event","summary":"...","payload":{"title":"...","event_date":"YYYY-MM-DD","start_time":"16:00","end_time":"18:00","category":"BUILD","location":"...","notes":"..."}}\n' +
    '7. {"action":"create_widget","summary":"...","payload":{"title":"...","description":"...","category":"TOOL","accent":"#10b981","html":"<!DOCTYPE html>..."}}\n' +
    'Valid subsystems: GENERAL, DRIVETRAIN, INTAKE, OUTTAKE, AUTO, ELECTRICAL, TOOLS, OUTREACH. ' +
    'Valid notebook categories: GENERAL, BUILD, CAD, CODE, OUTREACH, STRATEGY, TESTING. ' +
    'Valid calendar categories: BUILD, COMPETITION, OUTREACH, DEADLINE, MEETING, OTHER. ' +
    'Valid languages: java, python, js, ts, html, css, json, cpp, md, text. ' +
    'If the user is only asking a question, summary, lookup, or audit (NOT asking to create/change a record), reply in clear, concise plain text instead of JSON.';

const TASK_SYSTEM_PROMPTS = {
    auto: AUTO_SYSTEM_PROMPT,
    manage_action: AUTO_SYSTEM_PROMPT,
    notebook_summary:
        'You are an FTC robotics engineering notebook assistant. Turn the team notes into concise, judge-ready bullet points covering Goal, Iteration, Test Metrics, and Next Steps.',
    portfolio_outline:
        'You are an FTC Engineering Portfolio coach. Produce a structured 5-slide outline with Slide Title, Key Bullets, and Speaker Note cues tailored to FIRST Tech Challenge judging criteria.',
    scouting_brief:
        'You are an FTC alliance strategy analyst. Summarize match observations into strengths, reliability notes, and alliance pairing recommendations.',
    requisition_audit:
        'You are an FTC team treasurer assistant. Review the part request details and highlight cost drivers, missing vendor/SKU info, and priority ordering.',
    custom: AUTO_SYSTEM_PROMPT
};

const READ_TOOLS = [
    {
        type: 'function',
        function: {
            name: 'list_teamcode',
            description: 'List encrypted TeamCode files for this team, or read the latest decrypted content of a specific file by filename.',
            parameters: {
                type: 'object',
                properties: {
                    filename: { type: 'string', description: 'Optional exact filename to read its decrypted source code.' }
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
            name: 'list_portfolios',
            description: 'List recent encrypted Engineering Portfolio slide decks and their slide titles.',
            parameters: { type: 'object', properties: {} }
        }
    },
    {
        type: 'function',
        function: {
            name: 'list_requisitions',
            description: 'List recent parts requisitions (item, vendor, qty, total, status).',
            parameters: {
                type: 'object',
                properties: {
                    status: { type: 'string', description: 'Optional status filter: DRAFT, REQUESTED, APPROVED, REJECTED, RECEIVED.' }
                }
            }
        }
    },
    {
        type: 'function',
        function: {
            name: 'list_calendar_events',
            description: 'List upcoming encrypted team calendar events.',
            parameters: { type: 'object', properties: {} }
        }
    },
    {
        type: 'function',
        function: {
            name: 'list_widgets',
            description: 'List shared HTML widgets installed for this team.',
            parameters: { type: 'object', properties: {} }
        }
    },
    {
        type: 'function',
        function: {
            name: 'get_scouting_logs',
            description: 'Read recent FTC match scouting logs and point totals for this team.',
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
            name: 'lookup_ftcscout',
            description: 'Look up public FTC team profile and quick stats from FTCScout.org.',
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

async function readJson(request, maxBytes = 24_576) {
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
    return normalizeGroqModel(env?.GROQ_MODEL || DEFAULT_GROQ_MODEL);
}

function mapDbError(err) {
    const msg = String(err?.message || err || '');
    if (msg.includes('no such table') || msg.includes('no such column')) {
        return json({ error: 'Required database table is not ready. Apply schema.sql migration to D1.' }, { status: 503 });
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

async function runReadTool(env, session, keysByVersion, name, rawArgs) {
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
                try { slideTitles = JSON.parse(rawSlides).map((s) => s.title).slice(0, 10); } catch {}
                decks.push({ id: p.id, title, slide_count: p.slide_count, slide_titles: slideTitles, updated_at: p.updated_at });
            }
            return { portfolios: decks };
        }

        if (name === 'list_requisitions') {
            const st = String(args.status || '').trim().toUpperCase();
            const sql = st
                ? `SELECT id, item_name, vendor, subsystem, quantity, unit_price_cents, total_cents, status FROM requisitions WHERE group_id = ? AND status = ? ORDER BY id DESC LIMIT 20`
                : `SELECT id, item_name, vendor, subsystem, quantity, unit_price_cents, total_cents, status FROM requisitions WHERE group_id = ? ORDER BY id DESC LIMIT 20`;
            const { results } = await (st ? env.DB.prepare(sql).bind(gid, st) : env.DB.prepare(sql).bind(gid)).all();
            return { requisitions: results || [] };
        }

        if (name === 'list_calendar_events') {
            const { results } = await env.DB.prepare(
                `SELECT id, event_date, start_time, end_time, category, title_ciphertext, location_ciphertext
                 FROM team_calendar_events WHERE group_id = ? ORDER BY event_date ASC, start_time ASC LIMIT 15`
            ).bind(gid).all();
            const out = [];
            for (const e of (results || [])) {
                out.push({
                    id: e.id,
                    event_date: e.event_date,
                    start_time: e.start_time,
                    end_time: e.end_time,
                    category: e.category,
                    title: await tryDecryptField(e.title_ciphertext, keysByVersion, `cal:${gid}`, ''),
                    location: await tryDecryptField(e.location_ciphertext, keysByVersion, `cal:${gid}`, '')
                });
            }
            return { events: out };
        }

        if (name === 'list_widgets') {
            const { results } = await env.DB.prepare(
                `SELECT id, title, description, category, updated_at FROM team_widgets WHERE group_id = ? ORDER BY updated_at DESC LIMIT 15`
            ).bind(gid).all();
            return { widgets: results || [] };
        }

        if (name === 'get_scouting_logs') {
            const tn = String(args.team_number || '').replace(/[^\d]/g, '');
            const sql = tn
                ? `SELECT team_number, team_name, match_number, alliance, total_points, outcome, notes FROM scouting_logs WHERE group_id = ? AND team_number = ? ORDER BY id DESC LIMIT 15`
                : `SELECT team_number, team_name, match_number, alliance, total_points, outcome, notes FROM scouting_logs WHERE group_id = ? ORDER BY id DESC LIMIT 15`;
            const { results } = await (tn ? env.DB.prepare(sql).bind(gid, tn) : env.DB.prepare(sql).bind(gid)).all();
            return { scouting_logs: results || [] };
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
}

function buildActionPreview(action, payload) {
    const p = payload || {};
    if (action === 'create_requisition') {
        const qty = Math.max(1, Math.floor(Number(p.quantity || 1)));
        const unit = Math.max(0, Math.floor(Number(p.unit_price_cents || 0)));
        const dollars = ((qty * unit) / 100).toFixed(2);
        return `Item: ${p.item_name || 'Untitled'}\nVendor: ${p.vendor || 'TBD'} | Subsystem: ${p.subsystem || 'GENERAL'}\nQty: ${qty} | Est. Total: $${dollars}${p.notes ? `\nNotes: ${p.notes}` : ''}`;
    }
    if (action === 'create_notebook') {
        return `Title: ${p.title || 'Untitled'}\nCategory: ${p.category || 'GENERAL'} | Date: ${p.entry_date || new Date().toISOString().slice(0, 10)}\n\n${String(p.body || '').slice(0, 900)}`;
    }
    if (action === 'create_portfolio') {
        const slides = Array.isArray(p.slides) ? p.slides : [];
        return `Deck: ${p.title || 'Untitled'} (${slides.length} slide${slides.length === 1 ? '' : 's'})\n` +
            slides.slice(0, 8).map((s, i) => `  ${i + 1}. ${s.title || 'Slide'}`).join('\n');
    }
    if (action === 'create_teamcode' || action === 'update_teamcode') {
        return `File: ${p.filename || 'Untitled.java'} (${p.language || 'java'})\nNote: ${p.commit_note || 'AI update'}\n\n${String(p.content || '').slice(0, 900)}`;
    }
    if (action === 'create_calendar_event') {
        return `Event: ${p.title || 'Untitled'}\nDate: ${p.event_date || 'TBD'}${p.start_time ? ` ${p.start_time}` : ''}${p.end_time ? `-${p.end_time}` : ''} | Category: ${p.category || 'BUILD'}${p.location ? `\nLocation: ${p.location}` : ''}${p.notes ? `\nNotes: ${p.notes}` : ''}`;
    }
    if (action === 'create_widget') {
        return `Widget: ${p.title || 'Untitled'} (${p.category || 'TOOL'})\nDescription: ${p.description || ''}\n\n${String(p.html || '').slice(0, 600)}`;
    }
    return JSON.stringify(p, null, 2).slice(0, 900);
}

function tryParseStagedAction(rawContent) {
    if (!rawContent || typeof rawContent !== 'string') return null;
    const cleaned = rawContent.replace(/^```json\s*/i, '').replace(/^```\s*/i, '').replace(/```\s*$/i, '').trim();
    if (!cleaned.startsWith('{') || !cleaned.endsWith('}')) return null;
    try {
        const parsed = JSON.parse(cleaned);
        const action = String(parsed?.action || '').trim();
        if (!ACTION_TARGET_TAB[action] || !parsed.payload || typeof parsed.payload !== 'object') return null;
        return {
            action,
            target_tab: ACTION_TARGET_TAB[action],
            summary: cleanString(String(parsed.summary || ''), 400),
            payload: parsed.payload,
            preview: buildActionPreview(action, parsed.payload)
        };
    } catch {
        return null;
    }
}

async function executeStagedAction(env, session, activeAesKey, activeVersion, staged) {
    const act = staged.action;
    const p = staged.payload || {};
    const summary = String(staged.summary || '').trim();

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
        const label = String(p.item_name).slice(0, 120);
        return { executed: { type: 'requisition', id: Number(r.meta?.last_row_id), label, target_tab: 'requisitions' }, message: `Created requisition: ${label} (x${qty}). ${summary}`.trim() };
    }

    if (act === 'create_notebook' && p.title) {
        const allowedCats = new Set(['GENERAL', 'BUILD', 'CAD', 'CODE', 'OUTREACH', 'STRATEGY', 'TESTING']);
        const cat = allowedCats.has(String(p.category || '').toUpperCase()) ? String(p.category).toUpperCase() : 'GENERAL';
        const nbAad = `nb:${session.group_id}:${session.user_id}`;
        const tCt = await encryptField(String(p.title).slice(0, 140), activeAesKey, { keyVersion: activeVersion, aad: nbAad });
        const bCt = await encryptField(String(p.body || '').slice(0, 20000), activeAesKey, { keyVersion: activeVersion, aad: nbAad });
        const dateVal = /^\d{4}-\d{2}-\d{2}$/.test(String(p.entry_date || '')) ? String(p.entry_date) : new Date().toISOString().slice(0, 10);
        const r = await env.DB.prepare(
            `INSERT INTO notebook_entries (group_id, entry_date, category, title_ciphertext, body_ciphertext, author_user_id, last_edited_by_user_id, encryption_key_version)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        ).bind(session.group_id, dateVal, cat, tCt, bCt, session.user_id, session.user_id, activeVersion).run();
        const label = String(p.title).slice(0, 140);
        return { executed: { type: 'notebook', id: Number(r.meta?.last_row_id), label, target_tab: 'notebooks' }, message: `Created notebook entry: ${label}. ${summary}`.trim() };
    }

    if (act === 'create_portfolio' && p.title) {
        const slides = Array.isArray(p.slides) && p.slides.length
            ? p.slides.slice(0, 20).map((sl, i) => ({
                id: `s_${Date.now()}_${i}`,
                title: String(sl.title || `Slide ${i + 1}`).slice(0, 120),
                body: String(sl.body || '').slice(0, 2000),
                notes: String(sl.notes || '').slice(0, 1000),
                layout: 'title-body', theme: 'emerald', align: 'left', fontSize: 'normal', transition: 'fade', footer: ''
            }))
            : [{ id: `s_${Date.now()}`, title: String(p.title).slice(0, 120), body: '', notes: '', layout: 'title-body', theme: 'emerald', align: 'left', fontSize: 'normal', transition: 'fade', footer: '' }];
        const pfAad = `pf:${session.group_id}:${session.user_id}`;
        const tCt = await encryptField(String(p.title).slice(0, 120), activeAesKey, { keyVersion: activeVersion, aad: pfAad });
        const sCt = await encryptField(JSON.stringify(slides), activeAesKey, { keyVersion: activeVersion, aad: pfAad });
        const r = await env.DB.prepare(
            `INSERT INTO portfolios (group_id, title_ciphertext, slides_ciphertext, slide_count, author_user_id, last_edited_by_user_id, encryption_key_version)
             VALUES (?, ?, ?, ?, ?, ?, ?)`
        ).bind(session.group_id, tCt, sCt, slides.length, session.user_id, session.user_id, activeVersion).run();
        const label = String(p.title).slice(0, 120);
        return { executed: { type: 'portfolio', id: Number(r.meta?.last_row_id), label, target_tab: 'portfolios' }, message: `Created portfolio deck: ${label} (${slides.length} slides). ${summary}`.trim() };
    }

    if ((act === 'create_teamcode' || act === 'update_teamcode') && p.filename) {
        const allowedLangs = new Set(['java', 'python', 'js', 'ts', 'html', 'css', 'json', 'cpp', 'md', 'text']);
        const lang = allowedLangs.has(String(p.language || '').toLowerCase()) ? String(p.language).toLowerCase() : 'java';
        const fname = String(p.filename).trim().replace(/[^\w.\-\/ ]+/g, '_').slice(0, 120);
        const tcAad = `tc:${session.group_id}`;
        const codeCt = await encryptField(String(p.content || '// Generated by Infinity Net AI\n').slice(0, 80000), activeAesKey, { keyVersion: activeVersion, aad: tcAad });
        const note = String(p.commit_note || 'Applied from AI Review').slice(0, 160);

        const existing = await env.DB.prepare(
            `SELECT id, revision FROM team_code_files WHERE group_id = ? AND filename = ? COLLATE NOCASE`
        ).bind(session.group_id, fname).first();

        if (existing) {
            const nextRev = Number(existing.revision) + 1;
            await env.DB.batch([
                env.DB.prepare(
                    `UPDATE team_code_files SET content_ciphertext = ?, language = ?, revision = ?, last_edited_by_user_id = ?, encryption_key_version = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
                     WHERE id = ? AND group_id = ?`
                ).bind(codeCt, lang, nextRev, session.user_id, activeVersion, existing.id, session.group_id),
                env.DB.prepare(
                    `INSERT INTO team_code_versions (file_id, group_id, revision, content_ciphertext, commit_note, author_user_id, encryption_key_version)
                     VALUES (?, ?, ?, ?, ?, ?, ?)`
                ).bind(existing.id, session.group_id, nextRev, codeCt, note, session.user_id, activeVersion)
            ]);
            return { executed: { type: 'teamcode', id: existing.id, label: `${fname} (v${nextRev})`, target_tab: 'teamcode' }, message: `Updated TeamCode file: ${fname} -> v${nextRev}. ${summary}`.trim() };
        } else {
            const r = await env.DB.prepare(
                `INSERT INTO team_code_files (group_id, filename, language, content_ciphertext, revision, created_by_user_id, last_edited_by_user_id, encryption_key_version)
                 VALUES (?, ?, ?, ?, 1, ?, ?, ?)`
            ).bind(session.group_id, fname, lang, codeCt, session.user_id, session.user_id, activeVersion).run();
            const fileId = Number(r.meta?.last_row_id);
            await env.DB.prepare(
                `INSERT INTO team_code_versions (file_id, group_id, revision, content_ciphertext, commit_note, author_user_id, encryption_key_version)
                 VALUES (?, ?, 1, ?, ?, ?, ?)`
            ).bind(fileId, session.group_id, codeCt, note, session.user_id, activeVersion).run();
            return { executed: { type: 'teamcode', id: fileId, label: fname, target_tab: 'teamcode' }, message: `Created TeamCode file: ${fname}. ${summary}`.trim() };
        }
    }

    if (act === 'create_calendar_event' && p.title) {
        const allowedCats = new Set(['BUILD', 'COMPETITION', 'OUTREACH', 'DEADLINE', 'MEETING', 'OTHER']);
        const cat = allowedCats.has(String(p.category || '').toUpperCase()) ? String(p.category).toUpperCase() : 'BUILD';
        const dateVal = /^\d{4}-\d{2}-\d{2}$/.test(String(p.event_date || '')) ? String(p.event_date) : new Date().toISOString().slice(0, 10);
        const startTime = /^\d{2}:\d{2}$/.test(String(p.start_time || '')) ? String(p.start_time) : '';
        const endTime = /^\d{2}:\d{2}$/.test(String(p.end_time || '')) ? String(p.end_time) : '';
        const calAad = `cal:${session.group_id}`;
        const tCt = await encryptField(String(p.title).slice(0, 120), activeAesKey, { keyVersion: activeVersion, aad: calAad });
        const lCt = p.location ? await encryptField(String(p.location).slice(0, 120), activeAesKey, { keyVersion: activeVersion, aad: calAad }) : null;
        const nCt = p.notes ? await encryptField(String(p.notes).slice(0, 1000), activeAesKey, { keyVersion: activeVersion, aad: calAad }) : null;
        const r = await env.DB.prepare(
            `INSERT INTO team_calendar_events (group_id, event_date, start_time, end_time, category, title_ciphertext, location_ciphertext, notes_ciphertext, created_by_user_id, updated_by_user_id, encryption_key_version)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).bind(session.group_id, dateVal, startTime, endTime, cat, tCt, lCt, nCt, session.user_id, session.user_id, activeVersion).run();
        const label = `${String(p.title).slice(0, 120)} (${dateVal})`;
        return { executed: { type: 'calendar', id: Number(r.meta?.last_row_id), label, target_tab: 'calendar' }, message: `Added calendar event: ${label}. ${summary}`.trim() };
    }

    if (act === 'create_widget' && p.title && p.html) {
        const allowedCats = new Set(['TOOL', 'TIMER', 'SCORE', 'CHECKLIST', 'CUSTOM']);
        const cat = allowedCats.has(String(p.category || '').toUpperCase()) ? String(p.category).toUpperCase() : 'TOOL';
        const accent = /^#[0-9a-fA-F]{3,8}$/.test(String(p.accent || '')) ? String(p.accent) : '#10b981';
        const htmlCt = await encryptField(String(p.html).slice(0, 60000), activeAesKey, { keyVersion: activeVersion, aad: `wg:${session.group_id}` });
        const r = await env.DB.prepare(
            `INSERT INTO team_widgets (group_id, title, description, category, accent, html_ciphertext, author_user_id, encryption_key_version)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        ).bind(session.group_id, String(p.title).slice(0, 80), String(p.description || '').slice(0, 200), cat, accent, htmlCt, session.user_id, activeVersion).run();
        const label = String(p.title).slice(0, 80);
        return { executed: { type: 'widget', id: Number(r.meta?.last_row_id), label, target_tab: 'widgets' }, message: `Created HTML widget: ${label}. ${summary}`.trim() };
    }

    throw new Error('Staged action payload was incomplete or unsupported.');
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
        const decResult = await tryDecryptField(r.result_ciphertext, keysByVersion, aad, '');
        let pendingAction = null;
        let displayStatus = r.status;
        let displayResult = decResult;
        if (r.status === 'QUEUED' && decResult.startsWith(PENDING_PREFIX)) {
            try {
                pendingAction = { id: r.id, ...JSON.parse(decResult.slice(PENDING_PREFIX.length)) };
                displayStatus = 'PENDING_REVIEW';
                displayResult = pendingAction.summary || 'Waiting for review & approval.';
            } catch {}
        }
        return {
            id: r.id,
            task_type: r.task_type,
            provider: r.provider,
            model: r.model,
            status: displayStatus,
            prompt: await tryDecryptField(r.prompt_ciphertext, keysByVersion, aad, ''),
            result: displayResult,
            pending_action: pendingAction,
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

    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    const controlAction = String(parsed.data.action || '').trim();

    // 1. APPROVE & APPLY staged review action
    if (controlAction === 'confirm_action') {
        const taskId = Number(parsed.data.task_id);
        if (!Number.isInteger(taskId) || taskId <= 0) return json({ error: 'Invalid task_id.' }, { status: 400 });
        const row = await env.DB.prepare(
            `SELECT id, group_id, created_by_user_id, status, result_ciphertext FROM agent_tasks WHERE id = ? AND group_id = ?`
        ).bind(taskId, session.group_id).first();
        if (!row) return json({ error: 'Pending AI action not found.' }, { status: 404 });
        if (row.status !== 'QUEUED') return json({ error: 'This AI action has already been processed.' }, { status: 409 });

        const aad = agentAad(row.group_id, row.created_by_user_id);
        const dec = await tryDecryptField(row.result_ciphertext, keysByVersion, aad, '');
        if (!dec.startsWith(PENDING_PREFIX)) return json({ error: 'No staged action found for this task.' }, { status: 400 });

        const staged = JSON.parse(dec.slice(PENDING_PREFIX.length));
        const { executed, message } = await executeStagedAction(env, session, activeAesKey, activeVersion, staged);
        const resultCt = await encryptField(message, activeAesKey, { keyVersion: activeVersion, aad });
        await env.DB.prepare(
            `UPDATE agent_tasks SET status = 'COMPLETED', result_ciphertext = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ? AND group_id = ?`
        ).bind(resultCt, taskId, session.group_id).run();

        return json({ ok: true, id: taskId, status: 'COMPLETED', executed_action: executed, result: message });
    }

    // 2. DISCARD staged review action (no changes made to any app table)
    if (controlAction === 'cancel_action') {
        const taskId = Number(parsed.data.task_id);
        if (!Number.isInteger(taskId) || taskId <= 0) return json({ error: 'Invalid task_id.' }, { status: 400 });
        const row = await env.DB.prepare(
            `SELECT id, group_id, created_by_user_id, status FROM agent_tasks WHERE id = ? AND group_id = ?`
        ).bind(taskId, session.group_id).first();
        if (!row) return json({ error: 'Pending AI action not found.' }, { status: 404 });
        if (row.status !== 'QUEUED') return json({ error: 'Already processed.' }, { status: 409 });

        const aad = agentAad(row.group_id, row.created_by_user_id);
        const msg = `Discarded by @${session.username} — no files or records were changed.`;
        const resultCt = await encryptField(msg, activeAesKey, { keyVersion: activeVersion, aad });
        await env.DB.prepare(
            `UPDATE agent_tasks SET status = 'COMPLETED', result_ciphertext = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ? AND group_id = ?`
        ).bind(resultCt, taskId, session.group_id).run();

        return json({ ok: true, id: taskId, status: 'CANCELLED', result: msg });
    }

    // 3. RUN NEW AUTO-ROUTED PROMPT
    const requestedType = String(parsed.data.task_type || 'auto').trim();
    const taskType = ALLOWED_TASK_TYPES.has(requestedType) ? requestedType : 'auto';
    const prompt = cleanString(parsed.data.prompt, 4000);
    if (!prompt) return json({ error: 'Prompt is required (1–4,000 characters).' }, { status: 400 });

    const groqCfg = await resolveGroqConfig(env, session.group_id, keysByVersion);
    const requestedModel = String(parsed.data.model || '').trim();
    const model = requestedModel ? normalizeGroqModel(requestedModel) : groqCfg.model;
    const apiKey = groqCfg.apiKey;

    if (!apiKey) {
        return json(
            {
                error: 'No Groq API key is configured for your team yet. A team ADMIN can upload an encrypted Groq API key in Settings.',
                configured: false,
                key_source: 'none',
                provider: 'groq',
                model
            },
            { status: 503 }
        );
    }

    const aad = agentAad(session.group_id, session.user_id);
    const dbTaskType = ['auto', 'manage_action'].includes(taskType) ? 'custom' : taskType;
    const useAutoTools = taskType === 'auto' || taskType === 'manage_action' || taskType === 'custom';
    const promptCt = await encryptField(prompt, activeAesKey, { keyVersion: activeVersion, aad });

    const inserted = await env.DB.prepare(
        `INSERT INTO agent_tasks (
            group_id, task_type, provider, model, status,
            prompt_ciphertext, created_by_user_id, encryption_key_version
         ) VALUES (?, ?, 'groq', ?, 'RUNNING', ?, ?, ?)`
    ).bind(session.group_id, dbTaskType, model, promptCt, session.user_id, activeVersion).run();
    const taskId = Number(inserted.meta?.last_row_id);

    try {
        const chatMessages = [
            { role: 'system', content: TASK_SYSTEM_PROMPTS[taskType] || AUTO_SYSTEM_PROMPT },
            { role: 'user', content: prompt }
        ];

        const callGroq = (withTools) => fetch(GROQ_ENDPOINT, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${apiKey}`
            },
            body: JSON.stringify({
                model,
                messages: chatMessages,
                ...(withTools ? { tools: READ_TOOLS, tool_choice: 'auto' } : {}),
                temperature: useAutoTools ? 0.2 : 0.3,
                max_tokens: 1100
            }),
            signal: AbortSignal.timeout(20_000)
        });

        let withTools = useAutoTools;
        let rawContent = '';
        let totalTokens = 0;

        for (let step = 0; step < 3; step++) {
            let res = await callGroq(withTools);
            if (!res.ok && withTools && res.status === 400) {
                withTools = false;
                res = await callGroq(false);
            }
            if (!res.ok) {
                let errDetail = '';
                try { const ej = await res.json(); errDetail = String(ej?.error?.message || '').trim().slice(0, 180); } catch {}
                const errText = `Groq API error (HTTP ${res.status}, ${model})${errDetail ? ': ' + errDetail : '.'}`;
                const errCt = await encryptField(errText, activeAesKey, { keyVersion: activeVersion, aad });
                await env.DB.prepare(
                    `UPDATE agent_tasks SET status = 'FAILED', result_ciphertext = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ?`
                ).bind(errCt, taskId).run();
                return json({ error: errText, id: taskId, status: 'FAILED' }, { status: 502 });
            }
            const data = await res.json();
            totalTokens += Number(data?.usage?.total_tokens || 0);
            const msg = data?.choices?.[0]?.message;
            if (msg?.tool_calls && Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0 && withTools) {
                chatMessages.push(msg);
                for (const tc of msg.tool_calls.slice(0, 3)) {
                    const toolOut = await runReadTool(env, session, keysByVersion, tc.function?.name, tc.function?.arguments);
                    chatMessages.push({
                        role: 'tool',
                        tool_call_id: tc.id,
                        content: JSON.stringify(toolOut).slice(0, 4500)
                    });
                }
                continue;
            }
            rawContent = String(msg?.content || '').trim();
            break;
        }

        // Check if AI proposed a write action — stage for human review BEFORE touching D1!
        const staged = useAutoTools ? tryParseStagedAction(rawContent) : null;
        if (staged) {
            const stagedCt = await encryptField(PENDING_PREFIX + JSON.stringify(staged), activeAesKey, { keyVersion: activeVersion, aad });
            await env.DB.prepare(
                `UPDATE agent_tasks SET status = 'QUEUED', result_ciphertext = ?, total_tokens = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ?`
            ).bind(stagedCt, totalTokens, taskId).run();
            return json({
                ok: true,
                id: taskId,
                task_type: taskType,
                provider: 'groq',
                model,
                status: 'PENDING_REVIEW',
                pending_action: { id: taskId, ...staged },
                result: staged.summary,
                total_tokens: totalTokens
            }, { status: 200 });
        }

        const resultCt = await encryptField(rawContent || '[Empty response]', activeAesKey, { keyVersion: activeVersion, aad });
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
            result: rawContent,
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
