// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/calendar
// File: functions/api/calendar.js
// Shared team calendar editable by any authenticated team member.
// Title, location, and notes are encrypted at rest with random-IV AES-256-GCM
// (AAD: cal:<group_id>).
// ============================================================================

import {
    json,
    methodNotAllowed,
    readJson,
    mapDbError,
    cleanString,
    isValidIsoDate,
    cleanTime24,
    checkRuntimeConfig,
    getAesKeys,
    encryptField,
    tryDecryptField,
    resolveUsername,
    ensureModuleTables,
    requireAuth
} from '../_lib/shared.js';

const ALLOWED_CATEGORIES = new Set(['BUILD', 'COMPETITION', 'OUTREACH', 'DEADLINE', 'MEETING', 'OTHER']);

async function handleGet(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const from = cleanString(url.searchParams.get('from') || '', 10);
    const to = cleanString(url.searchParams.get('to') || '', 10);
    const clauses = ['e.group_id = ?'];
    const params = [session.group_id];
    if (from && isValidIsoDate(from)) {
        clauses.push('e.event_date >= ?');
        params.push(from);
    }
    if (to && isValidIsoDate(to)) {
        clauses.push('e.event_date <= ?');
        params.push(to);
    }

    const { keysByVersion } = await getAesKeys(env);
    const aad = `cal:${session.group_id}`;
    // Order DESC with high limit then reverse so upcoming events are never crowded out by old history.
    const { results } = await env.DB.prepare(
        `SELECT e.*, u.username AS updated_by_username, u.username_ciphertext AS updated_by_ct
         FROM team_calendar_events e
         JOIN users u ON u.id = e.updated_by_user_id
         WHERE ${clauses.join(' AND ')}
         ORDER BY e.event_date DESC, e.start_time DESC, e.id DESC
         LIMIT 400`
    ).bind(...params).all();

    const rows = (results || []).reverse();
    const events = await Promise.all(rows.map(async (e) => ({
        id: e.id,
        event_date: e.event_date,
        start_time: e.start_time,
        end_time: e.end_time,
        category: e.category,
        title: await tryDecryptField(e.title_ciphertext, keysByVersion, aad, ''),
        location: await tryDecryptField(e.location_ciphertext, keysByVersion, aad, ''),
        notes: await tryDecryptField(e.notes_ciphertext, keysByVersion, aad, ''),
        created_by_user_id: e.created_by_user_id,
        updated_by: await resolveUsername(session.group_id, e.updated_by_username, e.updated_by_ct, keysByVersion),
        updated_at: e.updated_at
    })));

    return json({ events });
}

function parseEventFields(data) {
    const eventDate = cleanString(data.event_date, 10);
    if (!isValidIsoDate(eventDate)) return { error: 'Valid event_date (YYYY-MM-DD) is required.' };
    const title = cleanString(data.title, 120);
    if (!title) return { error: 'Event title is required.' };
    const cat = String(data.category || 'BUILD').trim().toUpperCase();
    const category = ALLOWED_CATEGORIES.has(cat) ? cat : 'OTHER';
    const startTime = cleanTime24(data.start_time);
    const endTime = cleanTime24(data.end_time);
    if (startTime === null || endTime === null) {
        return { error: 'Times must use valid 24-hour HH:MM format (00:00–23:59).' };
    }
    if (startTime && endTime && endTime < startTime) {
        return { error: 'End time must be after start time.' };
    }
    const location = cleanString(data.location, 120);
    const notes = cleanString(data.notes, 1000);
    return { eventDate, title, category, startTime, endTime, location, notes };
}

async function handlePost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, 16_384);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const f = parseEventFields(parsed.data);
    if (f.error) return json({ error: f.error }, { status: 400 });

    const { activeVersion, activeAesKey } = await getAesKeys(env);
    const aad = `cal:${session.group_id}`;
    const [titleCt, locCt, notesCt] = await Promise.all([
        encryptField(f.title, activeAesKey, { keyVersion: activeVersion, aad }),
        f.location ? encryptField(f.location, activeAesKey, { keyVersion: activeVersion, aad }) : null,
        f.notes ? encryptField(f.notes, activeAesKey, { keyVersion: activeVersion, aad }) : null
    ]);

    const ins = await env.DB.prepare(
        `INSERT INTO team_calendar_events (
            group_id, event_date, start_time, end_time, category,
            title_ciphertext, location_ciphertext, notes_ciphertext,
            created_by_user_id, updated_by_user_id, encryption_key_version
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(
        session.group_id, f.eventDate, f.startTime, f.endTime, f.category,
        titleCt, locCt, notesCt,
        session.user_id, session.user_id, activeVersion
    ).run();

    return json({ ok: true, id: Number(ins.meta?.last_row_id) }, { status: 201 });
}

async function handlePut(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, 16_384);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });
    const id = Number(parsed.data.id);
    if (!Number.isInteger(id) || id <= 0) return json({ error: 'Invalid event id.' }, { status: 400 });

    const existing = await env.DB.prepare(
        `SELECT id, created_by_user_id FROM team_calendar_events WHERE id = ? AND group_id = ?`
    ).bind(id, session.group_id).first();
    if (!existing) return json({ error: 'Event not found.' }, { status: 404 });

    const f = parseEventFields(parsed.data);
    if (f.error) return json({ error: f.error }, { status: 400 });

    const { activeVersion, activeAesKey } = await getAesKeys(env);
    const aad = `cal:${session.group_id}`;
    const [titleCt, locCt, notesCt] = await Promise.all([
        encryptField(f.title, activeAesKey, { keyVersion: activeVersion, aad }),
        f.location ? encryptField(f.location, activeAesKey, { keyVersion: activeVersion, aad }) : null,
        f.notes ? encryptField(f.notes, activeAesKey, { keyVersion: activeVersion, aad }) : null
    ]);

    await env.DB.prepare(
        `UPDATE team_calendar_events
         SET event_date = ?, start_time = ?, end_time = ?, category = ?,
             title_ciphertext = ?, location_ciphertext = ?, notes_ciphertext = ?,
             updated_by_user_id = ?, encryption_key_version = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ? AND group_id = ?`
    ).bind(
        f.eventDate, f.startTime, f.endTime, f.category,
        titleCt, locCt, notesCt, session.user_id, activeVersion, id, session.group_id
    ).run();

    return json({ ok: true, id });
}

async function handleDelete(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const id = Number(url.searchParams.get('id'));
    if (!Number.isInteger(id) || id <= 0) return json({ error: 'Invalid event id.' }, { status: 400 });

    const existing = await env.DB.prepare(
        `SELECT id, created_by_user_id FROM team_calendar_events WHERE id = ? AND group_id = ?`
    ).bind(id, session.group_id).first();
    if (!existing) return json({ error: 'Event not found.' }, { status: 404 });

    const canDelete = existing.created_by_user_id === null ||
        existing.created_by_user_id === undefined ||
        Number(existing.created_by_user_id) === Number(session.user_id) ||
        ['CAPTAIN', 'ADMIN'].includes(session.role);
    if (!canDelete) {
        return json({ error: 'Only the event creator, a CAPTAIN, or an ADMIN can delete this event.' }, { status: 403 });
    }

    const res = await env.DB.prepare(
        `DELETE FROM team_calendar_events WHERE id = ? AND group_id = ?`
    ).bind(id, session.group_id).run();
    if (!res.meta?.changes) return json({ error: 'Event not found.' }, { status: 404 });

    return json({ ok: true, deleted_id: id });
}

export async function onRequest({ request, env }) {
    const missing = checkRuntimeConfig(env);
    if (missing.length > 0) {
        return json({ error: `Server is not fully configured. Missing ${missing.join(', ')}.` }, { status: 503 });
    }
    const url = new URL(request.url);
    const method = request.method.toUpperCase();
    try {
        await ensureModuleTables(env, 'calendar');
        if (method === 'GET') return await handleGet(request, env, url);
        if (method === 'POST') return await handlePost(request, env);
        if (method === 'PUT' || method === 'PATCH') return await handlePut(request, env);
        if (method === 'DELETE') return await handleDelete(request, env, url);
        return methodNotAllowed('GET, POST, PUT, PATCH, DELETE');
    } catch (err) {
        return mapDbError(err, 'Calendar API');
    }
}
