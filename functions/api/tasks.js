// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/tasks
// File: functions/api/tasks.js
// Encrypted team Kanban / task board with subteam assignment, priority,
// due dates, and optimistic concurrency via `revision`.
// (AAD: task:<group_id>)
// ============================================================================

import {
    json,
    methodNotAllowed,
    readJson,
    mapDbError,
    cleanString,
    isValidIsoDate,
    checkRuntimeConfig,
    getAesKeys,
    encryptField,
    tryDecryptField,
    resolveUsername,
    ensureModuleTables,
    requireAuth
} from '../_lib/shared.js';

const ALLOWED_SUBSYSTEMS = new Set([
    'GENERAL', 'DRIVETRAIN', 'INTAKE', 'OUTTAKE', 'AUTO', 'CAD', 'CODE', 'ELECTRICAL', 'STRATEGY', 'OUTREACH'
]);
const ALLOWED_STATUSES = new Set(['TODO', 'IN_PROGRESS', 'REVIEW', 'DONE']);
const ALLOWED_PRIORITIES = new Set(['LOW', 'MEDIUM', 'HIGH', 'URGENT']);

function taskAad(groupId) {
    return `task:${groupId}`;
}

async function fetchTaskById(env, id, groupId) {
    return env.DB.prepare(
        `SELECT t.*,
                ua.username AS assignee_username, ua.username_ciphertext AS assignee_ct,
                uc.username AS creator_username, uc.username_ciphertext AS creator_ct,
                uu.username AS updater_username, uu.username_ciphertext AS updater_ct
         FROM team_tasks t
         LEFT JOIN users ua ON ua.id = t.assignee_user_id
         JOIN users uc ON uc.id = t.created_by_user_id
         JOIN users uu ON uu.id = t.updated_by_user_id
         WHERE t.id = ? AND t.group_id = ?`
    ).bind(id, groupId).first();
}

async function formatTaskRow(row, keysByVersion) {
    const aad = taskAad(row.group_id);
    const [title, description, assigneeUsername, creatorUsername, updaterUsername] = await Promise.all([
        tryDecryptField(row.title_ciphertext, keysByVersion, aad, '[Untitled task]'),
        tryDecryptField(row.description_ciphertext, keysByVersion, aad, ''),
        row.assignee_user_id
            ? resolveUsername(row.group_id, row.assignee_username, row.assignee_ct, keysByVersion)
            : Promise.resolve(''),
        resolveUsername(row.group_id, row.creator_username, row.creator_ct, keysByVersion),
        resolveUsername(row.group_id, row.updater_username, row.updater_ct, keysByVersion)
    ]);
    return {
        id: row.id,
        title,
        description,
        subsystem: row.subsystem,
        status: row.status,
        priority: row.priority,
        assignee_user_id: row.assignee_user_id || null,
        assignee_username: assigneeUsername,
        due_date: row.due_date || '',
        created_by_user_id: row.created_by_user_id,
        created_by_username: creatorUsername,
        updated_by_username: updaterUsername,
        revision: Number(row.revision) || 1,
        created_at: row.created_at,
        updated_at: row.updated_at
    };
}

async function resolveValidAssignee(env, groupId, rawAssigneeId) {
    if (rawAssigneeId === undefined || rawAssigneeId === null || rawAssigneeId === '') {
        return { ok: true, id: null };
    }
    const id = Number(rawAssigneeId);
    if (!Number.isInteger(id) || id <= 0) {
        return { ok: false, error: 'Invalid assignee_user_id.' };
    }
    const member = await env.DB.prepare(
        `SELECT id FROM users WHERE id = ? AND group_id = ? AND COALESCE(is_active, 1) = 1`
    ).bind(id, groupId).first();
    if (!member) {
        return { ok: false, error: 'Assignee not found or account is deactivated.' };
    }
    return { ok: true, id: member.id };
}

async function handleGet(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const statusFilter = String(url.searchParams.get('status') || '').trim().toUpperCase();
    const subsystemFilter = String(url.searchParams.get('subsystem') || '').trim().toUpperCase();
    const assigneeFilter = String(url.searchParams.get('assignee') || '').trim();
    const q = String(url.searchParams.get('q') || '').trim().toLowerCase().slice(0, 80);

    const { results } = await env.DB.prepare(
        `SELECT t.*,
                ua.username AS assignee_username, ua.username_ciphertext AS assignee_ct,
                uc.username AS creator_username, uc.username_ciphertext AS creator_ct,
                uu.username AS updater_username, uu.username_ciphertext AS updater_ct
         FROM team_tasks t
         LEFT JOIN users ua ON ua.id = t.assignee_user_id
         JOIN users uc ON uc.id = t.created_by_user_id
         JOIN users uu ON uu.id = t.updated_by_user_id
         WHERE t.group_id = ?
         ORDER BY
            CASE t.priority WHEN 'URGENT' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END,
            CASE WHEN t.due_date = '' THEN '9999-99-99' ELSE t.due_date END ASC,
            t.id DESC
         LIMIT 300`
    ).bind(session.group_id).all();

    const { keysByVersion } = await getAesKeys(env);
    const allTasks = await Promise.all((results || []).map((r) => formatTaskRow(r, keysByVersion)));

    const summary = { total: allTasks.length, TODO: 0, IN_PROGRESS: 0, REVIEW: 0, DONE: 0 };
    for (const t of allTasks) {
        if (summary[t.status] !== undefined) summary[t.status]++;
    }

    let tasks = allTasks;
    if (statusFilter && statusFilter !== 'ALL' && ALLOWED_STATUSES.has(statusFilter)) {
        tasks = tasks.filter((t) => t.status === statusFilter);
    }
    if (subsystemFilter && subsystemFilter !== 'ALL' && ALLOWED_SUBSYSTEMS.has(subsystemFilter)) {
        tasks = tasks.filter((t) => t.subsystem === subsystemFilter);
    }
    if (assigneeFilter === 'me') {
        tasks = tasks.filter((t) => Number(t.assignee_user_id) === Number(session.user_id));
    } else if (assigneeFilter === 'unassigned') {
        tasks = tasks.filter((t) => !t.assignee_user_id);
    } else if (/^\d+$/.test(assigneeFilter)) {
        tasks = tasks.filter((t) => Number(t.assignee_user_id) === Number(assigneeFilter));
    }
    if (q) {
        tasks = tasks.filter((t) =>
            `${t.title} ${t.description} ${t.subsystem} ${t.assignee_username} ${t.priority}`.toLowerCase().includes(q)
        );
    }

    return json({ tasks, summary });
}

async function handlePost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, 32_768);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });
    const d = parsed.data;

    const title = cleanString(d.title, 140);
    if (!title) return json({ error: 'Task title is required (1–140 chars).' }, { status: 400 });
    const description = cleanString(d.description, 2000);
    const subsystem = String(d.subsystem || 'GENERAL').trim().toUpperCase();
    if (!ALLOWED_SUBSYSTEMS.has(subsystem)) return json({ error: 'Invalid subsystem.' }, { status: 400 });
    const status = String(d.status || 'TODO').trim().toUpperCase();
    if (!ALLOWED_STATUSES.has(status)) return json({ error: 'Invalid task status.' }, { status: 400 });
    const priority = String(d.priority || 'MEDIUM').trim().toUpperCase();
    if (!ALLOWED_PRIORITIES.has(priority)) return json({ error: 'Invalid task priority.' }, { status: 400 });
    const dueDate = cleanString(d.due_date, 10);
    if (dueDate && !isValidIsoDate(dueDate)) {
        return json({ error: 'due_date must be a valid YYYY-MM-DD date.' }, { status: 400 });
    }

    const assigneeCheck = await resolveValidAssignee(env, session.group_id, d.assignee_user_id);
    if (!assigneeCheck.ok) return json({ error: assigneeCheck.error }, { status: 400 });

    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    const aad = taskAad(session.group_id);
    const [titleCt, descCt] = await Promise.all([
        encryptField(title, activeAesKey, { keyVersion: activeVersion, aad }),
        description ? encryptField(description, activeAesKey, { keyVersion: activeVersion, aad }) : Promise.resolve(null)
    ]);

    const res = await env.DB.prepare(
        `INSERT INTO team_tasks (
            group_id, title_ciphertext, description_ciphertext, subsystem,
            status, priority, assignee_user_id, due_date,
            created_by_user_id, updated_by_user_id, revision, encryption_key_version
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`
    ).bind(
        session.group_id, titleCt, descCt, subsystem,
        status, priority, assigneeCheck.id, dueDate,
        session.user_id, session.user_id, activeVersion
    ).run();

    const id = Number(res.meta?.last_row_id);
    const row = await fetchTaskById(env, id, session.group_id);
    return json({ ok: true, id, task: row ? await formatTaskRow(row, keysByVersion) : null }, { status: 201 });
}

async function handleUpdate(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, 32_768);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });
    const d = parsed.data;

    const id = Number(d.id);
    if (!Number.isInteger(id) || id <= 0) return json({ error: 'Valid numeric task id is required.' }, { status: 400 });

    const existing = await fetchTaskById(env, id, session.group_id);
    if (!existing) return json({ error: 'Task not found.' }, { status: 404 });

    if (d.expected_revision !== undefined && d.expected_revision !== null) {
        const expRev = Number(d.expected_revision);
        if (!Number.isInteger(expRev) || expRev !== Number(existing.revision)) {
            return json(
                { error: 'This task was updated by a teammate. Refresh before saving.', current_revision: Number(existing.revision) },
                { status: 409 }
            );
        }
    }

    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    const aad = taskAad(session.group_id);

    const curTitle = await tryDecryptField(existing.title_ciphertext, keysByVersion, aad, '');
    const curDesc = await tryDecryptField(existing.description_ciphertext, keysByVersion, aad, '');

    const title = d.title !== undefined ? cleanString(d.title, 140) : curTitle;
    if (!title) return json({ error: 'Task title is required.' }, { status: 400 });
    const description = d.description !== undefined ? cleanString(d.description, 2000) : curDesc;

    const subsystem = d.subsystem !== undefined ? String(d.subsystem).trim().toUpperCase() : existing.subsystem;
    if (!ALLOWED_SUBSYSTEMS.has(subsystem)) return json({ error: 'Invalid subsystem.' }, { status: 400 });
    const status = d.status !== undefined ? String(d.status).trim().toUpperCase() : existing.status;
    if (!ALLOWED_STATUSES.has(status)) return json({ error: 'Invalid task status.' }, { status: 400 });
    const priority = d.priority !== undefined ? String(d.priority).trim().toUpperCase() : existing.priority;
    if (!ALLOWED_PRIORITIES.has(priority)) return json({ error: 'Invalid task priority.' }, { status: 400 });
    const dueDate = d.due_date !== undefined ? cleanString(d.due_date, 10) : (existing.due_date || '');
    if (dueDate && !isValidIsoDate(dueDate)) {
        return json({ error: 'due_date must be a valid YYYY-MM-DD date.' }, { status: 400 });
    }

    let assigneeId = existing.assignee_user_id || null;
    if (d.assignee_user_id !== undefined) {
        const assigneeCheck = await resolveValidAssignee(env, session.group_id, d.assignee_user_id);
        if (!assigneeCheck.ok) return json({ error: assigneeCheck.error }, { status: 400 });
        assigneeId = assigneeCheck.id;
    }

    const [titleCt, descCt] = await Promise.all([
        encryptField(title, activeAesKey, { keyVersion: activeVersion, aad }),
        description ? encryptField(description, activeAesKey, { keyVersion: activeVersion, aad }) : Promise.resolve(null)
    ]);

    const upd = await env.DB.prepare(
        `UPDATE team_tasks
         SET title_ciphertext = ?, description_ciphertext = ?, subsystem = ?,
             status = ?, priority = ?, assignee_user_id = ?, due_date = ?,
             updated_by_user_id = ?, revision = revision + 1, encryption_key_version = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ? AND group_id = ? AND revision = ?`
    ).bind(
        titleCt, descCt, subsystem, status, priority, assigneeId, dueDate,
        session.user_id, activeVersion, id, session.group_id, existing.revision
    ).run();

    if (!upd.meta?.changes) {
        return json({ error: 'Concurrent edit detected. Refresh and try again.' }, { status: 409 });
    }

    const refreshed = await fetchTaskById(env, id, session.group_id);
    return json({ ok: true, id, task: refreshed ? await formatTaskRow(refreshed, keysByVersion) : null });
}

async function handleDelete(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const id = Number(url.searchParams.get('id'));
    if (!Number.isInteger(id) || id <= 0) return json({ error: 'Invalid task id.' }, { status: 400 });

    const existing = await env.DB.prepare(
        `SELECT id, created_by_user_id, assignee_user_id FROM team_tasks WHERE id = ? AND group_id = ?`
    ).bind(id, session.group_id).first();
    if (!existing) return json({ error: 'Task not found.' }, { status: 404 });

    const canDelete =
        Number(existing.created_by_user_id) === Number(session.user_id) ||
        Number(existing.assignee_user_id) === Number(session.user_id) ||
        session.role === 'CAPTAIN' ||
        session.role === 'ADMIN';
    if (!canDelete) {
        return json({ error: 'Only the creator, assignee, a CAPTAIN, or an ADMIN can delete this task.' }, { status: 403 });
    }

    await env.DB.prepare(`DELETE FROM team_tasks WHERE id = ? AND group_id = ?`).bind(id, session.group_id).run();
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
        await ensureModuleTables(env, 'tasks');
        if (method === 'GET') return await handleGet(request, env, url);
        if (method === 'POST') return await handlePost(request, env);
        if (method === 'PUT' || method === 'PATCH') return await handleUpdate(request, env);
        if (method === 'DELETE') return await handleDelete(request, env, url);
        return methodNotAllowed('GET, POST, PUT, PATCH, DELETE');
    } catch (err) {
        return mapDbError(err, 'Tasks API');
    }
}
