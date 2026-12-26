// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/attendance
// File: functions/api/attendance.js
// Team build-season hours & meeting check-in/out tracker.
// Notes encrypted at rest (AAD: att:<group_id>).
// ============================================================================

import {
    json,
    methodNotAllowed,
    readJson,
    mapDbError,
    cleanString,
    isValidIsoDate,
    strictInt,
    todayIsoUtc,
    checkRuntimeConfig,
    getAesKeys,
    encryptField,
    tryDecryptField,
    resolveUsername,
    ensureModuleTables,
    requireAuth
} from '../_lib/shared.js';

const ALLOWED_CATEGORIES = new Set(['BUILD', 'OUTREACH', 'COMPETITION', 'MEETING', 'DESIGN', 'CODE', 'OTHER']);

function attAad(groupId) {
    return `att:${groupId}`;
}

async function handleGet(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const { keysByVersion } = await getAesKeys(env);
    const aad = attAad(session.group_id);

    const [{ results }, { results: activeRows }, { results: totalRows }] = await Promise.all([
        env.DB.prepare(
            `SELECT a.*,
                    u.username AS member_username, u.username_ciphertext AS member_ct, u.role AS member_role,
                    ul.username AS logger_username, ul.username_ciphertext AS logger_ct
             FROM team_attendance a
             JOIN users u ON u.id = a.user_id
             JOIN users ul ON ul.id = a.logged_by_user_id
             WHERE a.group_id = ?
             ORDER BY a.status ASC, a.session_date DESC, a.id DESC
             LIMIT 200`
        ).bind(session.group_id).all(),
        env.DB.prepare(
            `SELECT a.*,
                    u.username AS member_username, u.username_ciphertext AS member_ct
             FROM team_attendance a
             JOIN users u ON u.id = a.user_id
             WHERE a.group_id = ? AND a.status = 'ACTIVE'
             ORDER BY a.checked_in_at ASC`
        ).bind(session.group_id).all(),
        env.DB.prepare(
            `SELECT a.user_id, u.username AS member_username, u.username_ciphertext AS member_ct, u.role AS member_role,
                    SUM(CASE WHEN a.status = 'COMPLETED' THEN a.minutes ELSE 0 END) AS total_minutes,
                    COUNT(CASE WHEN a.status = 'COMPLETED' THEN 1 END) AS session_count
             FROM team_attendance a
             JOIN users u ON u.id = a.user_id
             WHERE a.group_id = ?
             GROUP BY a.user_id
             ORDER BY total_minutes DESC`
        ).bind(session.group_id).all()
    ]);

    const logs = await Promise.all((results || []).map(async (r) => ({
        id: r.id,
        user_id: r.user_id,
        username: await resolveUsername(session.group_id, r.member_username, r.member_ct, keysByVersion),
        role: r.member_role,
        session_date: r.session_date,
        minutes: Number(r.minutes || 0),
        category: r.category,
        notes: await tryDecryptField(r.notes_ciphertext, keysByVersion, aad, ''),
        checked_in_at: r.checked_in_at || null,
        checked_out_at: r.checked_out_at || null,
        status: r.status,
        logged_by: await resolveUsername(session.group_id, r.logger_username, r.logger_ct, keysByVersion),
        created_at: r.created_at
    })));

    const activeBuilders = await Promise.all((activeRows || []).map(async (r) => ({
        id: r.id,
        user_id: r.user_id,
        username: await resolveUsername(session.group_id, r.member_username, r.member_ct, keysByVersion),
        session_date: r.session_date,
        category: r.category,
        checked_in_at: r.checked_in_at
    })));

    const myActive = activeBuilders.find((b) => Number(b.user_id) === Number(session.user_id)) || null;

    const totalsByMember = await Promise.all((totalRows || []).map(async (r) => {
        const totalMinutes = Number(r.total_minutes || 0);
        return {
            user_id: r.user_id,
            username: await resolveUsername(session.group_id, r.member_username, r.member_ct, keysByVersion),
            role: r.member_role,
            total_minutes: totalMinutes,
            total_hours: Math.round((totalMinutes / 60) * 10) / 10,
            session_count: Number(r.session_count || 0)
        };
    }));

    const teamTotalMinutes = totalsByMember.reduce((acc, m) => acc + m.total_minutes, 0);

    return json({
        logs,
        active_builders: activeBuilders,
        my_active: myActive,
        totals_by_member: totalsByMember,
        team_total_minutes: teamTotalMinutes,
        team_total_hours: Math.round((teamTotalMinutes / 60) * 10) / 10
    });
}

async function handlePost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, 16_384);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });
    const d = parsed.data;
    const action = String(d.action || '').trim();
    const { activeVersion, activeAesKey } = await getAesKeys(env);
    const aad = attAad(session.group_id);

    if (action === 'check_in') {
        const existing = await env.DB.prepare(
            `SELECT id FROM team_attendance WHERE group_id = ? AND user_id = ? AND status = 'ACTIVE' LIMIT 1`
        ).bind(session.group_id, session.user_id).first();
        if (existing) {
            return json({ error: 'You are already clocked in. Clock out before starting a new session.' }, { status: 409 });
        }

        const cat = String(d.category || 'BUILD').trim().toUpperCase();
        const category = ALLOWED_CATEGORIES.has(cat) ? cat : 'BUILD';
        const sessionDate = d.session_date && isValidIsoDate(String(d.session_date).trim())
            ? String(d.session_date).trim()
            : todayIsoUtc();
        const notes = cleanString(d.notes, 400);
        const notesCt = notes ? await encryptField(notes, activeAesKey, { keyVersion: activeVersion, aad }) : null;

        let res;
        try {
            res = await env.DB.prepare(
                `INSERT INTO team_attendance (
                    group_id, user_id, session_date, minutes, category, notes_ciphertext,
                    checked_in_at, status, logged_by_user_id, encryption_key_version
                 ) VALUES (?, ?, ?, 0, ?, ?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), 'ACTIVE', ?, ?)`
            ).bind(session.group_id, session.user_id, sessionDate, category, notesCt, session.user_id, activeVersion).run();
        } catch (err) {
            if (String(err?.message || '').toLowerCase().includes('unique')) {
                return json({ error: 'You are already clocked in. Clock out first.' }, { status: 409 });
            }
            throw err;
        }

        return json({ ok: true, id: Number(res.meta?.last_row_id), status: 'ACTIVE' }, { status: 201 });
    }

    if (action === 'check_out') {
        const active = await env.DB.prepare(
            `SELECT * FROM team_attendance WHERE group_id = ? AND user_id = ? AND status = 'ACTIVE' ORDER BY id DESC LIMIT 1`
        ).bind(session.group_id, session.user_id).first();
        if (!active) {
            return json({ error: 'No active clock-in session found.' }, { status: 404 });
        }

        const nowMs = Date.now();
        const inMs = Date.parse(active.checked_in_at || '') || nowMs;
        const rawMinutes = Math.round((nowMs - inMs) / 60_000);
        const minutes = Math.max(1, Math.min(1440, Number.isFinite(rawMinutes) ? rawMinutes : 1));

        let notesCt = active.notes_ciphertext;
        let keyVer = active.encryption_key_version;
        if (typeof d.notes === 'string' && d.notes.trim()) {
            notesCt = await encryptField(cleanString(d.notes, 400), activeAesKey, { keyVersion: activeVersion, aad });
            keyVer = activeVersion;
        }

        const upd = await env.DB.prepare(
            `UPDATE team_attendance
             SET status = 'COMPLETED',
                 minutes = ?,
                 notes_ciphertext = ?,
                 encryption_key_version = ?,
                 checked_out_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = ? AND group_id = ? AND status = 'ACTIVE'`
        ).bind(minutes, notesCt, keyVer, active.id, session.group_id).run();

        if (!upd.meta?.changes) {
            return json({ error: 'Already clocked out.' }, { status: 409 });
        }
        return json({ ok: true, id: active.id, minutes, status: 'COMPLETED' });
    }

    if (action === 'log_manual') {
        let targetUserId = session.user_id;
        if (d.user_id !== undefined && d.user_id !== null && d.user_id !== '' && Number(d.user_id) !== Number(session.user_id)) {
            if (!['CAPTAIN', 'ADMIN'].includes(session.role)) {
                return json({ error: 'Only CAPTAINs and ADMINs can log manual hours for teammates.' }, { status: 403 });
            }
            const candidate = Number(d.user_id);
            if (!Number.isInteger(candidate) || candidate <= 0) {
                return json({ error: 'Invalid user_id.' }, { status: 400 });
            }
            const member = await env.DB.prepare(
                `SELECT id FROM users WHERE id = ? AND group_id = ?`
            ).bind(candidate, session.group_id).first();
            if (!member) return json({ error: 'Team member not found.' }, { status: 404 });
            targetUserId = member.id;
        }

        const sessionDate = cleanString(d.session_date || todayIsoUtc(), 10);
        if (!isValidIsoDate(sessionDate)) {
            return json({ error: 'session_date must be a valid YYYY-MM-DD date.' }, { status: 400 });
        }

        let minutes = null;
        if (d.minutes !== undefined && d.minutes !== null && d.minutes !== '') {
            minutes = strictInt(d.minutes, 1, 1440);
        } else if (d.hours !== undefined && d.hours !== null && d.hours !== '') {
            const hrs = Number(d.hours);
            if (Number.isFinite(hrs) && hrs > 0 && hrs <= 24) {
                minutes = Math.max(1, Math.min(1440, Math.round(hrs * 60)));
            }
        }
        if (minutes === null) {
            return json({ error: 'Provide valid duration (1–1440 minutes or 0.1–24 hours).' }, { status: 400 });
        }

        const cat = String(d.category || 'BUILD').trim().toUpperCase();
        const category = ALLOWED_CATEGORIES.has(cat) ? cat : 'BUILD';
        const notes = cleanString(d.notes, 400);
        const notesCt = notes ? await encryptField(notes, activeAesKey, { keyVersion: activeVersion, aad }) : null;

        const res = await env.DB.prepare(
            `INSERT INTO team_attendance (
                group_id, user_id, session_date, minutes, category, notes_ciphertext,
                status, logged_by_user_id, encryption_key_version
             ) VALUES (?, ?, ?, ?, ?, ?, 'COMPLETED', ?, ?)`
        ).bind(session.group_id, targetUserId, sessionDate, minutes, category, notesCt, session.user_id, activeVersion).run();

        return json({ ok: true, id: Number(res.meta?.last_row_id), minutes, status: 'COMPLETED' }, { status: 201 });
    }

    return json({ error: 'Unsupported action. Use check_in, check_out, or log_manual.' }, { status: 400 });
}

async function handleDelete(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const id = Number(url.searchParams.get('id'));
    if (!Number.isInteger(id) || id <= 0) return json({ error: 'Invalid attendance log id.' }, { status: 400 });

    const existing = await env.DB.prepare(
        `SELECT id, user_id FROM team_attendance WHERE id = ? AND group_id = ?`
    ).bind(id, session.group_id).first();
    if (!existing) return json({ error: 'Attendance record not found.' }, { status: 404 });

    const canDelete = Number(existing.user_id) === Number(session.user_id) || ['CAPTAIN', 'ADMIN'].includes(session.role);
    if (!canDelete) {
        return json({ error: 'Only the owner, a CAPTAIN, or an ADMIN can delete this record.' }, { status: 403 });
    }

    await env.DB.prepare(`DELETE FROM team_attendance WHERE id = ? AND group_id = ?`).bind(id, session.group_id).run();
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
        await ensureModuleTables(env, 'attendance');
        if (method === 'GET') return await handleGet(request, env);
        if (method === 'POST') return await handlePost(request, env);
        if (method === 'DELETE') return await handleDelete(request, env, url);
        return methodNotAllowed('GET, POST, DELETE');
    } catch (err) {
        return mapDbError(err, 'Attendance API');
    }
}
