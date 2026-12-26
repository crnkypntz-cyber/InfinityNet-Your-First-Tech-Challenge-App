// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/settings
// File: functions/api/settings.js
// Per-team encrypted Groq API key management, team name & budget controls,
// admin audit log viewer, full 13-module decrypted JSON export, additive JSON
// import/restore, and admin-only data deletion.
// Plaintext API keys are NEVER returned to the client.
// ============================================================================

import {
    json,
    methodNotAllowed,
    readJson,
    mapDbError,
    cleanString,
    cleanFilename,
    isValidIsoDate,
    cleanTime24,
    sanitizeRichHtml,
    todayIsoUtc,
    decodeNotebookBody,
    DEFAULT_GROQ_MODEL,
    ALLOWED_GROQ_MODELS,
    normalizeGroqModel,
    checkRuntimeConfig,
    getAesKeys,
    encryptField,
    tryDecryptField,
    resolveUsername,
    ensureModuleTables,
    ensureAllModuleTables,
    requireAuth,
    writeAuditLog
} from '../_lib/shared.js';

const EXPORT_MODULES = [
    'scouting_logs',
    'notebook_entries',
    'portfolios',
    'requisitions',
    'team_code_files',
    'agent_tasks',
    'team_widgets',
    'team_calendar_events',
    'frc_notes',
    'messages',
    'team_tasks',
    'team_attendance',
    'team_inventory'
];

const MAX_IMPORT_JSON_BYTES = 5_600_000; // 5 MB export + wrapper overhead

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
            preferred_model: DEFAULT_GROQ_MODEL,
            updated_at: null
        };
    }
}

async function handleExport(env, session) {
    if (session.role !== 'ADMIN') {
        return json({ error: 'Only team ADMINs can export team data.' }, { status: 403 });
    }
    await ensureAllModuleTables(env);
    const { keysByVersion } = await getAesKeys(env);
    const gid = session.group_id;

    const team = await env.DB.prepare(
        `SELECT id, name, COALESCE(budget_cents, 0) AS budget_cents, COALESCE(registration_locked, 0) AS registration_locked, created_at
         FROM teams WHERE id = ?`
    ).bind(gid).first();

    const rawUsers = await safeAll(
        env.DB,
        `SELECT id, username, username_ciphertext, role, COALESCE(subteam, '') AS subteam, COALESCE(title, '') AS title, COALESCE(is_active, 1) AS is_active, created_at
         FROM users WHERE group_id = ? ORDER BY id ASC`,
        [gid]
    );
    const users = await Promise.all(rawUsers.map(async (u) => ({
        id: u.id,
        username: await resolveUsername(gid, u.username, u.username_ciphertext, keysByVersion),
        role: u.role,
        subteam: u.subteam || '',
        title: u.title || '',
        is_active: Number(u.is_active) === 1,
        created_at: u.created_at
    })));

    const scouting = await safeAll(env.DB, `SELECT * FROM scouting_logs WHERE group_id = ? ORDER BY id DESC LIMIT 1000`, [gid]);

    const rawNotebooks = await safeAll(env.DB, `SELECT * FROM notebook_entries WHERE group_id = ? ORDER BY id DESC LIMIT 500`, [gid]);
    const notebooks = await Promise.all(rawNotebooks.map(async (n) => {
        const aad = `nb:${gid}:${n.author_user_id}`;
        const rawBody = await tryDecryptField(n.body_ciphertext, keysByVersion, aad, '');
        const decoded = decodeNotebookBody(rawBody);
        return {
            id: n.id,
            entry_date: n.entry_date,
            category: n.category,
            title: await tryDecryptField(n.title_ciphertext, keysByVersion, aad, ''),
            body: decoded.body,
            body_html: decoded.body_html,
            body_format: decoded.body_format,
            tags: (() => { try { return JSON.parse(n.tags_json || '[]'); } catch { return []; } })(),
            is_pinned: Boolean(n.is_pinned),
            revision: n.revision,
            created_at: n.created_at,
            updated_at: n.updated_at
        };
    }));

    const rawPortfolios = await safeAll(env.DB, `SELECT * FROM portfolios WHERE group_id = ? ORDER BY id DESC LIMIT 100`, [gid]);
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

    const rawReqs = await safeAll(env.DB, `SELECT * FROM requisitions WHERE group_id = ? ORDER BY id DESC LIMIT 1000`, [gid]);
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

    const rawCodeFiles = await safeAll(env.DB, `SELECT * FROM team_code_files WHERE group_id = ? ORDER BY id DESC LIMIT 200`, [gid]);
    const team_code_files = await Promise.all(rawCodeFiles.map(async (f) => ({
        id: f.id,
        filename: f.filename,
        language: f.language,
        revision: f.revision,
        content: await tryDecryptField(f.content_ciphertext, keysByVersion, `tc:${gid}`, ''),
        created_at: f.created_at,
        updated_at: f.updated_at
    })));

    const rawCodeVersions = await safeAll(env.DB, `SELECT * FROM team_code_versions WHERE group_id = ? ORDER BY file_id ASC, revision DESC LIMIT 500`, [gid]);
    const team_code_versions = await Promise.all(rawCodeVersions.map(async (v) => ({
        id: v.id,
        file_id: v.file_id,
        revision: v.revision,
        commit_note: v.commit_note,
        content: await tryDecryptField(v.content_ciphertext, keysByVersion, `tc:${gid}`, ''),
        created_at: v.created_at
    })));

    const rawAgent = await safeAll(env.DB, `SELECT * FROM agent_tasks WHERE group_id = ? ORDER BY id DESC LIMIT 200`, [gid]);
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

    const rawWidgets = await safeAll(env.DB, `SELECT * FROM team_widgets WHERE group_id = ? ORDER BY id DESC LIMIT 200`, [gid]);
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

    const rawCalendar = await safeAll(env.DB, `SELECT * FROM team_calendar_events WHERE group_id = ? ORDER BY event_date DESC LIMIT 500`, [gid]);
    const team_calendar_events = await Promise.all(rawCalendar.map(async (e) => ({
        id: e.id,
        event_date: e.event_date,
        start_time: e.start_time,
        end_time: e.end_time,
        category: e.category,
        title: await tryDecryptField(e.title_ciphertext, keysByVersion, `cal:${gid}`, ''),
        location: await tryDecryptField(e.location_ciphertext, keysByVersion, `cal:${gid}`, ''),
        notes: await tryDecryptField(e.notes_ciphertext, keysByVersion, `cal:${gid}`, ''),
        created_at: e.created_at,
        updated_at: e.updated_at
    })));

    const rawFrcNotes = await safeAll(env.DB, `SELECT * FROM frc_notes WHERE group_id = ? ORDER BY id DESC LIMIT 500`, [gid]);
    const frc_notes = await Promise.all(rawFrcNotes.map(async (n) => ({
        id: n.id,
        client_id: n.client_id || null,
        team_number: n.team_number,
        match_number: n.match_number,
        tags: (() => { try { return JSON.parse(n.tags_json || '[]'); } catch { return []; } })(),
        note: await tryDecryptField(n.note_ciphertext, keysByVersion, `frcnotes:${gid}`, ''),
        pinned: Boolean(n.pinned),
        created_at: n.created_at,
        updated_at: n.updated_at
    })));

    const rawMessages = await safeAll(
        env.DB,
        `SELECT m.*, u.username AS author_username, u.username_ciphertext AS author_ct
         FROM messages m
         JOIN users u ON u.id = m.author_user_id
         WHERE m.group_id = ?
         ORDER BY m.id DESC LIMIT 1000`,
        [gid]
    );
    const messages = await Promise.all(rawMessages.reverse().map(async (m) => {
        const author = await resolveUsername(m.group_id, m.author_username, m.author_ct, keysByVersion);
        const aad = `msg:${m.group_id}:${m.scope}:${m.channel}:${author}`;
        return {
            id: m.id,
            scope: m.scope,
            channel: m.channel,
            author_username: author,
            body: await tryDecryptField(m.body_ciphertext, keysByVersion, aad, ''),
            is_pinned: Boolean(m.is_pinned),
            created_at: m.created_at,
            edited_at: m.edited_at || null
        };
    }));

    const rawTasks = await safeAll(env.DB, `SELECT * FROM team_tasks WHERE group_id = ? ORDER BY id DESC LIMIT 500`, [gid]);
    const team_tasks = await Promise.all(rawTasks.map(async (t) => ({
        id: t.id,
        title: await tryDecryptField(t.title_ciphertext, keysByVersion, `task:${gid}`, ''),
        description: await tryDecryptField(t.description_ciphertext, keysByVersion, `task:${gid}`, ''),
        subsystem: t.subsystem,
        status: t.status,
        priority: t.priority,
        due_date: t.due_date,
        revision: t.revision,
        created_at: t.created_at,
        updated_at: t.updated_at
    })));

    const rawAttendance = await safeAll(
        env.DB,
        `SELECT a.*, u.username AS member_username, u.username_ciphertext AS member_ct
         FROM team_attendance a
         JOIN users u ON u.id = a.user_id
         WHERE a.group_id = ? ORDER BY a.id DESC LIMIT 500`,
        [gid]
    );
    const team_attendance = await Promise.all(rawAttendance.map(async (a) => ({
        id: a.id,
        username: await resolveUsername(gid, a.member_username, a.member_ct, keysByVersion),
        session_date: a.session_date,
        minutes: a.minutes,
        category: a.category,
        notes: await tryDecryptField(a.notes_ciphertext, keysByVersion, `att:${gid}`, ''),
        status: a.status,
        created_at: a.created_at
    })));

    const rawInventory = await safeAll(env.DB, `SELECT * FROM team_inventory WHERE group_id = ? ORDER BY id DESC LIMIT 500`, [gid]);
    const team_inventory = await Promise.all(rawInventory.map(async (i) => ({
        id: i.id,
        item_name: i.item_name,
        category: i.category,
        sku: i.sku,
        location: i.location,
        quantity: i.quantity,
        min_quantity: i.min_quantity,
        status: i.status,
        voltage_mv: i.voltage_mv,
        notes: await tryDecryptField(i.notes_ciphertext, keysByVersion, `inv:${gid}`, ''),
        created_at: i.created_at,
        updated_at: i.updated_at
    })));

    const chat_channels = await safeAll(
        env.DB,
        `SELECT id, name, description, created_at FROM chat_channels WHERE group_id = ? ORDER BY id ASC`,
        [gid]
    );

    const bundle = {
        exported_at: new Date().toISOString(),
        schema_version: 4,
        platform: 'Infinity Net',
        note: 'Secrets, API keys, password hashes, MFA secrets, and session tokens are excluded from exports.',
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
            team_calendar_events,
            frc_notes,
            messages,
            chat_channels,
            team_tasks,
            team_attendance,
            team_inventory
        }
    };

    await writeAuditLog(env, session, 'data_exported', `@${session.username} exported the full team JSON archive.`);

    const filename = `infinitynet-team-${gid}-export-${todayIsoUtc()}.json`;
    return new Response(JSON.stringify(bundle, null, 2), {
        status: 200,
        headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Disposition': `attachment; filename="${filename}"`,
            'Cache-Control': 'no-store'
        }
    });
}

async function handleAudit(env, session) {
    if (session.role !== 'ADMIN') {
        return json({ error: 'Only team ADMINs can view the security audit log.' }, { status: 403 });
    }
    await ensureModuleTables(env, 'audit');
    const { keysByVersion } = await getAesKeys(env);
    const { results } = await env.DB.prepare(
        `SELECT l.id, l.action, l.summary_ciphertext, l.created_at,
                u.username AS actor_username, u.username_ciphertext AS actor_ct
         FROM team_audit_logs l
         LEFT JOIN users u ON u.id = l.actor_user_id
         WHERE l.group_id = ?
         ORDER BY l.id DESC
         LIMIT 50`
    ).bind(session.group_id).all();

    const logs = await Promise.all((results || []).map(async (r) => ({
        id: r.id,
        action: r.action,
        summary: await tryDecryptField(r.summary_ciphertext, keysByVersion, `audit:${session.group_id}`, ''),
        actor_username: r.actor_username
            ? await resolveUsername(session.group_id, r.actor_username, r.actor_ct, keysByVersion)
            : 'system',
        created_at: r.created_at
    })));
    return json({ logs });
}

async function runBatched(db, stmts, chunkSize = 50) {
    let changes = 0;
    for (let i = 0; i < stmts.length; i += chunkSize) {
        const res = await db.batch(stmts.slice(i, i + chunkSize));
        for (const r of res || []) changes += Number(r?.meta?.changes || 0);
    }
    return changes;
}

function safeInt(v, min, max, fallback) {
    if (v === null || v === undefined || v === '') return fallback;
    const n = Number(v);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(min, Math.min(max, Math.floor(n)));
}

const ALLOWED_FRC_TAGS = new Set(['auto', 'teleop', 'endgame', 'defense', 'reliability', 'intake', 'shooter', 'drive', 'climb', 'notes']);

async function handleImport(env, session, payload) {
    await ensureAllModuleTables(env);
    const data = payload?.data && typeof payload.data === 'object' ? payload.data : payload;
    if (!data || typeof data !== 'object') {
        return json({ error: 'Invalid archive format. Expected an Infinity Net JSON export.' }, { status: 400 });
    }
    const { activeVersion, activeAesKey } = await getAesKeys(env);
    const gid = session.group_id;
    const imported = {
        notebooks: 0,
        team_calendar_events: 0,
        requisitions: 0,
        team_code_files: 0,
        frc_notes: 0,
        team_tasks: 0,
        team_inventory: 0
    };

    // Notebooks (additive, HTML sanitized before encryption)
    if (Array.isArray(data.notebooks)) {
        const nbAad = `nb:${gid}:${session.user_id}`;
        const allowedCats = new Set(['GENERAL', 'BUILD', 'CAD', 'CODE', 'OUTREACH', 'STRATEGY', 'TESTING']);
        const stmts = [];
        for (const n of data.notebooks.slice(0, 100)) {
            const title = cleanString(n?.title, 120);
            const rawBody = typeof n?.body === 'string' ? n.body : '';
            if (!title || !rawBody.trim()) continue;
            const entryDate = isValidIsoDate(n.entry_date) ? n.entry_date : todayIsoUtc();
            const cat = allowedCats.has(String(n.category || '').toUpperCase()) ? String(n.category).toUpperCase() : 'GENERAL';
            let bodyPayload = rawBody.slice(0, 16_000);
            if (typeof n.body_html === 'string' && n.body_html.trim()) {
                const { html: cleanHtml, tooLong } = sanitizeRichHtml(n.body_html, 64_000);
                if (!tooLong && cleanHtml.trim()) {
                    bodyPayload = `DOC_V2:${JSON.stringify({ format: 'html', html: cleanHtml, text: rawBody.slice(0, 16_000) })}`;
                }
            }
            const [tCt, bCt] = await Promise.all([
                encryptField(title, activeAesKey, { keyVersion: activeVersion, aad: nbAad }),
                encryptField(bodyPayload, activeAesKey, { keyVersion: activeVersion, aad: nbAad })
            ]);
            const tags = Array.isArray(n.tags) ? n.tags.slice(0, 8).map((t) => cleanString(String(t), 24)).filter(Boolean) : [];
            stmts.push(env.DB.prepare(
                `INSERT INTO notebook_entries (group_id, entry_date, category, title_ciphertext, body_ciphertext, tags_json, is_pinned, author_user_id, last_edited_by_user_id, revision, encryption_key_version)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`
            ).bind(gid, entryDate, cat, tCt, bCt, JSON.stringify(tags), n.is_pinned ? 1 : 0, session.user_id, session.user_id, activeVersion));
        }
        imported.notebooks = await runBatched(env.DB, stmts);
    }

    // Calendar events (additive)
    if (Array.isArray(data.team_calendar_events)) {
        const calAad = `cal:${gid}`;
        const allowedCats = new Set(['BUILD', 'COMPETITION', 'OUTREACH', 'DEADLINE', 'MEETING', 'OTHER']);
        const stmts = [];
        for (const e of data.team_calendar_events.slice(0, 200)) {
            const title = cleanString(e?.title, 120);
            if (!title || !isValidIsoDate(e.event_date)) continue;
            const cat = allowedCats.has(String(e.category || '').toUpperCase()) ? String(e.category).toUpperCase() : 'OTHER';
            const st = cleanTime24(e.start_time) || '';
            const et = cleanTime24(e.end_time) || '';
            const [tCt, lCt, nCt] = await Promise.all([
                encryptField(title, activeAesKey, { keyVersion: activeVersion, aad: calAad }),
                e.location ? encryptField(cleanString(e.location, 120), activeAesKey, { keyVersion: activeVersion, aad: calAad }) : null,
                e.notes ? encryptField(cleanString(e.notes, 1000), activeAesKey, { keyVersion: activeVersion, aad: calAad }) : null
            ]);
            stmts.push(env.DB.prepare(
                `INSERT INTO team_calendar_events (group_id, event_date, start_time, end_time, category, title_ciphertext, location_ciphertext, notes_ciphertext, created_by_user_id, updated_by_user_id, encryption_key_version)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
            ).bind(gid, e.event_date, st, et, cat, tCt, lCt, nCt, session.user_id, session.user_id, activeVersion));
        }
        imported.team_calendar_events = await runBatched(env.DB, stmts);
    }

    // Requisitions (additive, NaN-safe integer parsing)
    if (Array.isArray(data.requisitions)) {
        const reqAad = `req:${gid}:${session.user_id}`;
        const allowedSubs = new Set(['GENERAL', 'DRIVETRAIN', 'INTAKE', 'OUTTAKE', 'AUTO', 'ELECTRICAL', 'TOOLS', 'OUTREACH']);
        const allowedSt = new Set(['DRAFT', 'REQUESTED', 'APPROVED', 'REJECTED', 'RECEIVED']);
        const stmts = [];
        for (const r of data.requisitions.slice(0, 200)) {
            const itemName = cleanString(r?.item_name, 120);
            if (!itemName) continue;
            const qty = safeInt(r.quantity, 1, 10000, 1);
            const unit = safeInt(r.unit_price_cents, 0, 100000000, 0);
            const ship = safeInt(r.shipping_tax_cents, 0, 100000000, 0);
            const total = qty * unit + ship;
            const sub = allowedSubs.has(String(r.subsystem || '').toUpperCase()) ? String(r.subsystem).toUpperCase() : 'GENERAL';
            const status = allowedSt.has(String(r.status || '').toUpperCase()) ? String(r.status).toUpperCase() : 'DRAFT';
            const [uCt, recCt, nCt] = await Promise.all([
                r.vendor_url ? encryptField(cleanString(r.vendor_url, 1000), activeAesKey, { keyVersion: activeVersion, aad: reqAad }) : null,
                r.receipt_ref ? encryptField(cleanString(r.receipt_ref, 300), activeAesKey, { keyVersion: activeVersion, aad: reqAad }) : null,
                r.notes ? encryptField(cleanString(r.notes, 1000), activeAesKey, { keyVersion: activeVersion, aad: reqAad }) : null
            ]);
            stmts.push(env.DB.prepare(
                `INSERT INTO requisitions (group_id, item_name, vendor, sku, vendor_url_ciphertext, subsystem, quantity, unit_price_cents, shipping_tax_cents, total_cents, status, receipt_ref_ciphertext, notes_ciphertext, requester_user_id, approved_by_user_id, encryption_key_version)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
            ).bind(gid, itemName, cleanString(r.vendor, 80), cleanString(r.sku, 64), uCt, sub, qty, unit, ship, total, status, recCt, nCt, session.user_id, ['APPROVED', 'REJECTED', 'RECEIVED'].includes(status) ? session.user_id : null, activeVersion));
        }
        imported.requisitions = await runBatched(env.DB, stmts);
    }

    // TeamCode files (skips duplicate/traversal filenames)
    if (Array.isArray(data.team_code_files)) {
        const tcAad = `tc:${gid}`;
        const allowedLangs = new Set(['java', 'python', 'js', 'ts', 'html', 'css', 'json', 'cpp', 'md', 'text']);
        for (const f of data.team_code_files.slice(0, 100)) {
            const rawName = String(f?.filename || '');
            if (rawName.includes('..') || rawName.includes('\\') || rawName.startsWith('/')) continue;
            const filename = cleanFilename(rawName);
            if (!filename) continue;
            const exists = await env.DB.prepare(`SELECT id FROM team_code_files WHERE group_id = ? AND filename = ? COLLATE NOCASE`).bind(gid, filename).first();
            if (exists) continue;
            const lang = allowedLangs.has(String(f.language || '').toLowerCase()) ? String(f.language).toLowerCase() : 'text';
            const ct = await encryptField(String(f.content || ''), activeAesKey, { keyVersion: activeVersion, aad: tcAad });
            const ins = await env.DB.prepare(
                `INSERT INTO team_code_files (group_id, filename, language, content_ciphertext, revision, created_by_user_id, last_edited_by_user_id, encryption_key_version)
                 VALUES (?, ?, ?, ?, 1, ?, ?, ?)`
            ).bind(gid, filename, lang, ct, session.user_id, session.user_id, activeVersion).run();
            const fid = Number(ins.meta?.last_row_id);
            if (fid > 0) {
                await env.DB.prepare(
                    `INSERT INTO team_code_versions (file_id, group_id, revision, content_ciphertext, commit_note, author_user_id, encryption_key_version)
                     VALUES (?, ?, 1, ?, 'Imported from backup', ?, ?)`
                ).bind(fid, gid, ct, session.user_id, activeVersion).run();
                imported.team_code_files++;
            }
        }
    }

    // FRC Notes (dedupes by client_id, allowlists tags & bounds length)
    if (Array.isArray(data.frc_notes)) {
        const aad = `frcnotes:${gid}`;
        const stmts = [];
        for (const n of data.frc_notes.slice(0, 200)) {
            const teamNum = Number(n?.team_number);
            const noteText = cleanString(n?.note, 500);
            if (!Number.isInteger(teamNum) || teamNum <= 0 || teamNum > 99999 || !noteText) continue;
            const ct = await encryptField(noteText, activeAesKey, { keyVersion: activeVersion, aad });
            const clientId = typeof n.client_id === 'string' && /^[A-Za-z0-9_-]{6,80}$/.test(n.client_id) ? n.client_id : null;
            const tags = Array.isArray(n.tags)
                ? [...new Set(n.tags.map((t) => cleanString(String(t), 24).toLowerCase()).filter((t) => ALLOWED_FRC_TAGS.has(t)))].slice(0, 8)
                : [];
            let tagsJson = JSON.stringify(tags);
            if (tagsJson.length > 400) tagsJson = '[]';
            stmts.push(env.DB.prepare(
                `INSERT INTO frc_notes (group_id, team_number, match_number, tags_json, note_ciphertext, pinned, client_id, created_by_user_id, encryption_key_version)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT(group_id, client_id) WHERE client_id IS NOT NULL DO NOTHING`
            ).bind(gid, teamNum, cleanString(n.match_number, 24), tagsJson, ct, n.pinned ? 1 : 0, clientId, session.user_id, activeVersion));
        }
        imported.frc_notes = await runBatched(env.DB, stmts);
    }

    // Tasks (additive)
    if (Array.isArray(data.team_tasks)) {
        const taskAad = `task:${gid}`;
        const allowedSubs = new Set(['GENERAL', 'DRIVETRAIN', 'INTAKE', 'OUTTAKE', 'AUTO', 'CAD', 'CODE', 'ELECTRICAL', 'STRATEGY', 'OUTREACH']);
        const allowedSt = new Set(['TODO', 'IN_PROGRESS', 'REVIEW', 'DONE']);
        const allowedPr = new Set(['LOW', 'MEDIUM', 'HIGH', 'URGENT']);
        const stmts = [];
        for (const t of data.team_tasks.slice(0, 200)) {
            const title = cleanString(t?.title, 140);
            if (!title) continue;
            const [tCt, dCt] = await Promise.all([
                encryptField(title, activeAesKey, { keyVersion: activeVersion, aad: taskAad }),
                t.description ? encryptField(cleanString(t.description, 2000), activeAesKey, { keyVersion: activeVersion, aad: taskAad }) : null
            ]);
            const sub = allowedSubs.has(String(t.subsystem || '').toUpperCase()) ? String(t.subsystem).toUpperCase() : 'GENERAL';
            const st = allowedSt.has(String(t.status || '').toUpperCase()) ? String(t.status).toUpperCase() : 'TODO';
            const pr = allowedPr.has(String(t.priority || '').toUpperCase()) ? String(t.priority).toUpperCase() : 'MEDIUM';
            const due = isValidIsoDate(t.due_date) ? t.due_date : '';
            stmts.push(env.DB.prepare(
                `INSERT INTO team_tasks (group_id, title_ciphertext, description_ciphertext, subsystem, status, priority, due_date, created_by_user_id, updated_by_user_id, revision, encryption_key_version)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`
            ).bind(gid, tCt, dCt, sub, st, pr, due, session.user_id, session.user_id, activeVersion));
        }
        imported.team_tasks = await runBatched(env.DB, stmts);
    }

    // Inventory (additive, NaN-safe integer parsing)
    if (Array.isArray(data.team_inventory)) {
        const invAad = `inv:${gid}`;
        const allowedCat = new Set(['PART', 'TOOL', 'BATTERY', 'ELECTRONICS', 'SAFETY', 'OTHER']);
        const allowedSt = new Set(['AVAILABLE', 'CHECKED_OUT', 'CHARGING', 'LOW_STOCK', 'MAINTENANCE']);
        const stmts = [];
        for (const i of data.team_inventory.slice(0, 200)) {
            const itemName = cleanString(i?.item_name, 120);
            if (!itemName) continue;
            const cat = allowedCat.has(String(i.category || '').toUpperCase()) ? String(i.category).toUpperCase() : 'PART';
            const st = allowedSt.has(String(i.status || '').toUpperCase()) ? String(i.status).toUpperCase() : 'AVAILABLE';
            const qty = safeInt(i.quantity, 0, 100000, 0);
            const minQty = safeInt(i.min_quantity, 0, 100000, 0);
            const nCt = i.notes ? await encryptField(cleanString(i.notes, 600), activeAesKey, { keyVersion: activeVersion, aad: invAad }) : null;
            stmts.push(env.DB.prepare(
                `INSERT INTO team_inventory (group_id, item_name, category, sku, location, quantity, min_quantity, status, notes_ciphertext, updated_by_user_id, encryption_key_version)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
            ).bind(gid, itemName, cat, cleanString(i.sku, 64), cleanString(i.location, 80), qty, minQty, st, nCt, session.user_id, activeVersion));
        }
        imported.team_inventory = await runBatched(env.DB, stmts);
    }

    await writeAuditLog(env, session, 'data_imported', `@${session.username} imported backup (${Object.values(imported).reduce((a, b) => a + b, 0)} records).`);
    return json({ ok: true, imported, message: 'Archive imported additively (existing records preserved).' });
}

async function handleGet(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const action = url.searchParams.get('action');
    if (action === 'export') return handleExport(env, session);
    if (action === 'audit') return handleAudit(env, session);

    const team = await env.DB.prepare(
        `SELECT id, name, COALESCE(budget_cents, 0) AS budget_cents, COALESCE(registration_locked, 0) AS registration_locked, created_at
         FROM teams WHERE id = ?`
    ).bind(session.group_id).first();
    const groq = await getTeamSecretInfo(env, session.group_id);

    let counts = null;
    if (session.role === 'ADMIN') {
        await ensureAllModuleTables(env);
        counts = {};
        for (const tbl of EXPORT_MODULES) {
            counts[tbl] = await safeCount(env.DB, tbl, session.group_id);
        }
    }

    return json({
        team: team
            ? { ...team, budget_cents: Number(team.budget_cents || 0), registration_locked: Number(team.registration_locked) === 1 }
            : { id: session.group_id, name: 'Infinity Net', budget_cents: 0, registration_locked: false },
        role: session.role,
        groq,
        counts,
        models: Array.from(ALLOWED_GROQ_MODELS)
    });
}

async function handlePost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, MAX_IMPORT_JSON_BYTES);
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
        const preferredModel = normalizeGroqModel(parsed.data.preferred_model || DEFAULT_GROQ_MODEL);
        const hint = maskApiKey(apiKey);
        const { activeVersion, activeAesKey } = await getAesKeys(env);
        const ct = await encryptField(apiKey, activeAesKey, { keyVersion: activeVersion, aad: groqAad(session.group_id) });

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

        await writeAuditLog(env, session, 'groq_key_updated', `@${session.username} saved a team Groq API key (${preferredModel}).`);
        const groq = await getTeamSecretInfo(env, session.group_id);
        return json({ ok: true, groq, message: 'Groq API key encrypted and saved for your team.' });
    }

    if (action === 'update_groq_model') {
        const preferredModel = normalizeGroqModel(parsed.data.preferred_model || DEFAULT_GROQ_MODEL);
        const { activeVersion } = await getAesKeys(env);
        await env.DB.prepare(
            `INSERT INTO team_secrets (
                group_id, preferred_model, updated_by_user_id, encryption_key_version, updated_at
             ) VALUES (?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
             ON CONFLICT(group_id) DO UPDATE SET
                preferred_model = excluded.preferred_model,
                updated_by_user_id = excluded.updated_by_user_id,
                updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')`
        ).bind(session.group_id, preferredModel, session.user_id, activeVersion).run();

        await writeAuditLog(env, session, 'groq_model_updated', `@${session.username} set default Groq model to ${preferredModel}.`);
        const groq = await getTeamSecretInfo(env, session.group_id);
        return json({ ok: true, groq, message: `Default team Groq model updated to ${preferredModel}.` });
    }

    if (action === 'delete_groq_key') {
        await env.DB.prepare(`DELETE FROM team_secrets WHERE group_id = ?`).bind(session.group_id).run();
        await writeAuditLog(env, session, 'groq_key_deleted', `@${session.username} removed the team Groq API key.`);
        const groq = await getTeamSecretInfo(env, session.group_id);
        return json({ ok: true, groq, message: 'Team Groq API key removed.' });
    }

    if (action === 'update_team_name') {
        const name = String(parsed.data.name || '').trim().slice(0, 60);
        if (name.length < 2) return json({ error: 'Team name must be at least 2 characters.' }, { status: 400 });
        await env.DB.prepare(`UPDATE teams SET name = ? WHERE id = ?`).bind(name, session.group_id).run();
        await writeAuditLog(env, session, 'team_name_updated', `@${session.username} renamed team to "${name}".`);
        return json({ ok: true, team: { id: session.group_id, name } });
    }

    if (action === 'update_budget') {
        let budgetCents = null;
        if (parsed.data.budget_cents !== undefined && parsed.data.budget_cents !== '') {
            const n = Number(parsed.data.budget_cents);
            if (Number.isInteger(n) && n >= 0 && n <= 100_000_000) budgetCents = n;
        } else if (parsed.data.budget_dollars !== undefined && parsed.data.budget_dollars !== '') {
            const d = Number(String(parsed.data.budget_dollars).replace(/[$,\s]/g, ''));
            if (Number.isFinite(d) && d >= 0 && d <= 1_000_000) budgetCents = Math.round(d * 100);
        }
        if (budgetCents === null) return json({ error: 'Enter a valid non-negative budget amount.' }, { status: 400 });
        await env.DB.prepare(`UPDATE teams SET budget_cents = ? WHERE id = ?`).bind(budgetCents, session.group_id).run();
        await writeAuditLog(env, session, 'budget_updated', `@${session.username} updated season budget to $${(budgetCents / 100).toFixed(2)}.`);
        return json({ ok: true, budget_cents: budgetCents });
    }

    if (action === 'import_data') {
        return handleImport(env, session, parsed.data.archive ?? parsed.data);
    }

    if (action === 'delete_data') {
        const expected = `DELETE ${session.group_id}`;
        const confirm = String(parsed.data.confirm || '').trim();
        if (confirm !== expected) {
            return json({ error: `Type exactly "${expected}" to confirm data deletion.` }, { status: 400 });
        }

        await ensureAllModuleTables(env);
        const scope = String(parsed.data.scope || '').trim();
        const deleted = {};

        const cleanWidgetInstalls = async () => {
            try {
                const tracked = await env.DB.prepare(
                    `SELECT listing_id, COUNT(*) AS cnt FROM team_app_installs WHERE group_id = ? GROUP BY listing_id`
                ).bind(session.group_id).all();
                for (const row of tracked.results || []) {
                    const cnt = Number(row.cnt || 0);
                    if (cnt > 0) {
                        await env.DB.prepare(
                            `UPDATE app_store_listings SET installs = CASE WHEN installs > ? THEN installs - ? ELSE 0 END WHERE id = ?`
                        ).bind(cnt, cnt, row.listing_id).run();
                    }
                }
                const r = await env.DB.prepare(`DELETE FROM team_app_installs WHERE group_id = ?`).bind(session.group_id).run();
                deleted.team_app_installs = Number(r.meta?.changes || 0);
            } catch {
                deleted.team_app_installs = 0;
            }
        };

        if (scope === 'module') {
            const mod = String(parsed.data.module || '').trim();
            if (!EXPORT_MODULES.includes(mod)) {
                return json({ error: 'Invalid module selected for deletion.' }, { status: 400 });
            }
            if (mod === 'team_widgets') await cleanWidgetInstalls();
            const res = await env.DB.prepare(`DELETE FROM ${mod} WHERE group_id = ?`).bind(session.group_id).run();
            deleted[mod] = Number(res.meta?.changes || 0);
            if (mod === 'messages') {
                const cRes = await env.DB.prepare(`DELETE FROM chat_channels WHERE group_id = ?`).bind(session.group_id).run();
                deleted.chat_channels = Number(cRes.meta?.changes || 0);
            }
            await writeAuditLog(env, session, 'data_deleted_module', `@${session.username} deleted module "${mod}".`);
        } else if (scope === 'all_data') {
            await cleanWidgetInstalls();
            for (const tbl of EXPORT_MODULES) {
                try {
                    const res = await env.DB.prepare(`DELETE FROM ${tbl} WHERE group_id = ?`).bind(session.group_id).run();
                    deleted[tbl] = Number(res.meta?.changes || 0);
                } catch {
                    deleted[tbl] = 0;
                }
            }
            for (const extraTbl of ['chat_channels', 'team_frc_config']) {
                try {
                    const eRes = await env.DB.prepare(`DELETE FROM ${extraTbl} WHERE group_id = ?`).bind(session.group_id).run();
                    deleted[extraTbl] = Number(eRes.meta?.changes || 0);
                } catch {
                    deleted[extraTbl] = 0;
                }
            }
            await writeAuditLog(env, session, 'data_deleted_all', `@${session.username} permanently deleted all team module data.`);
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
    const missing = checkRuntimeConfig(env);
    if (missing.length > 0) {
        return json({ error: `Server is not fully configured. Missing ${missing.join(', ')}.` }, { status: 503 });
    }
    const url = new URL(request.url);
    const method = request.method.toUpperCase();
    try {
        await ensureModuleTables(env, 'secrets');
        if (method === 'GET') return await handleGet(request, env, url);
        if (method === 'POST') return await handlePost(request, env);
        return methodNotAllowed('GET, POST');
    } catch (err) {
        return mapDbError(err, 'Settings API');
    }
}
