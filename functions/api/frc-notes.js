// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/frc-notes
// File: functions/api/frc-notes.js
// Quick FRC Team Scratchpad synced with D1.
// Note text is encrypted at rest with random-IV AES-256-GCM
// (AAD: frcnotes:<group_id>). Supports idempotent offline-queue sync via
// client_id.
// ============================================================================

import {
    json,
    methodNotAllowed,
    readJson,
    mapDbError,
    checkRuntimeConfig,
    getAesKeys,
    encryptField,
    tryDecryptField,
    resolveUsername,
    ensureModuleTables,
    requireAuth
} from '../_lib/shared.js';

const ALLOWED_TAGS = new Set([
    'Drivetrain',
    'Intake',
    'Shooter',
    'Climb',
    'Auto',
    'Defense',
    'Electrical',
    'Software',
    'Reliability',
    'Strategy'
]);

function sanitizeTags(rawTags) {
    if (!Array.isArray(rawTags)) return [];
    const seen = new Set();
    const out = [];
    for (const item of rawTags) {
        const tag = String(item || '').trim().slice(0, 24);
        if (tag && ALLOWED_TAGS.has(tag) && !seen.has(tag)) {
            seen.add(tag);
            out.push(tag);
        }
        if (out.length >= 10) break;
    }
    return out;
}

function parseTagsJson(raw) {
    try {
        const parsed = JSON.parse(raw || '[]');
        return Array.isArray(parsed) ? parsed.filter((t) => typeof t === 'string') : [];
    } catch {
        return [];
    }
}

function cleanClientId(raw) {
    const s = String(raw || '').trim();
    if (!s) return null;
    if (!/^[A-Za-z0-9_-]{6,80}$/.test(s)) return null;
    return s;
}

function parseTeamNumber(raw) {
    const s = String(raw ?? '').trim();
    if (!/^\d{1,5}$/.test(s)) return null;
    const n = Number(s);
    return Number.isInteger(n) && n > 0 && n <= 99999 ? n : null;
}

async function formatNoteRow(row, groupId, keysByVersion) {
    const aad = `frcnotes:${groupId}`;
    return {
        id: row.id,
        client_id: row.client_id || null,
        team_number: row.team_number,
        match_number: row.match_number || '',
        tags: parseTagsJson(row.tags_json),
        note: await tryDecryptField(row.note_ciphertext, keysByVersion, aad, ''),
        pinned: Boolean(row.pinned),
        created_by_user_id: row.created_by_user_id,
        author: await resolveUsername(groupId, row.author_username, row.author_ct, keysByVersion),
        created_at: row.created_at,
        updated_at: row.updated_at
    };
}

async function handleGet(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const rawTeam = String(url.searchParams.get('team') || '').trim();
    const teamFilter = rawTeam ? parseTeamNumber(rawTeam) : null;
    const tagFilter = String(url.searchParams.get('tag') || '').trim();
    const qFilter = String(url.searchParams.get('q') || '').trim().toLowerCase();

    if (tagFilter && !ALLOWED_TAGS.has(tagFilter)) {
        return json({ error: 'Invalid tag filter.' }, { status: 400 });
    }

    const { keysByVersion } = await getAesKeys(env);
    const stmt = teamFilter
        ? env.DB.prepare(
            `SELECT n.*, u.username AS author_username, u.username_ciphertext AS author_ct
             FROM frc_notes n
             JOIN users u ON u.id = n.created_by_user_id
             WHERE n.group_id = ? AND n.team_number = ?
             ORDER BY n.pinned DESC, n.created_at DESC, n.id DESC
             LIMIT 400`
        ).bind(session.group_id, teamFilter)
        : env.DB.prepare(
            `SELECT n.*, u.username AS author_username, u.username_ciphertext AS author_ct
             FROM frc_notes n
             JOIN users u ON u.id = n.created_by_user_id
             WHERE n.group_id = ?
             ORDER BY n.pinned DESC, n.created_at DESC, n.id DESC
             LIMIT 400`
        ).bind(session.group_id);

    const { results } = await stmt.all();
    let notes = await Promise.all((results || []).map((row) => formatNoteRow(row, session.group_id, keysByVersion)));

    if (tagFilter) {
        notes = notes.filter((n) => n.tags.includes(tagFilter));
    }
    if (qFilter) {
        notes = notes.filter((n) =>
            String(n.team_number).includes(qFilter) ||
            n.match_number.toLowerCase().includes(qFilter) ||
            n.note.toLowerCase().includes(qFilter) ||
            n.tags.some((t) => t.toLowerCase().includes(qFilter))
        );
    }

    return json({ notes });
}

async function handlePost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, 16_384);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const teamNumber = parseTeamNumber(parsed.data.team_number);
    if (!teamNumber) {
        return json({ error: 'Valid FRC team_number (1–99999) is required.' }, { status: 400 });
    }
    const matchNumber = String(parsed.data.match_number || '').trim().slice(0, 24);
    const tags = sanitizeTags(parsed.data.tags);
    const noteText = String(parsed.data.note || '').trim().slice(0, 500);
    if (!noteText) {
        return json({ error: 'Note text is required.' }, { status: 400 });
    }
    const pinned = parsed.data.pinned ? 1 : 0;
    const clientId = cleanClientId(parsed.data.client_id);

    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    const aad = `frcnotes:${session.group_id}`;
    const noteCt = await encryptField(noteText, activeAesKey, { keyVersion: activeVersion, aad });

    // Atomic idempotency using ON CONFLICT(group_id, client_id) DO NOTHING
    const ins = await env.DB.prepare(
        `INSERT INTO frc_notes (
            group_id, team_number, match_number, tags_json,
            note_ciphertext, pinned, client_id,
            created_by_user_id, encryption_key_version
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(group_id, client_id) WHERE client_id IS NOT NULL DO NOTHING`
    ).bind(
        session.group_id,
        teamNumber,
        matchNumber,
        JSON.stringify(tags),
        noteCt,
        pinned,
        clientId,
        session.user_id,
        activeVersion
    ).run();

    if (!ins.meta?.changes && clientId) {
        const existingRow = await env.DB.prepare(
            `SELECT n.*, u.username AS author_username, u.username_ciphertext AS author_ct
             FROM frc_notes n
             JOIN users u ON u.id = n.created_by_user_id
             WHERE n.group_id = ? AND n.client_id = ?`
        ).bind(session.group_id, clientId).first();
        if (existingRow) {
            return json({
                ok: true,
                duplicate: true,
                note: await formatNoteRow(existingRow, session.group_id, keysByVersion)
            }, { status: 200 });
        }
    }

    const insertedId = Number(ins.meta?.last_row_id);
    const storedRow = await env.DB.prepare(
        `SELECT n.*, u.username AS author_username, u.username_ciphertext AS author_ct
         FROM frc_notes n
         JOIN users u ON u.id = n.created_by_user_id
         WHERE n.id = ? AND n.group_id = ?`
    ).bind(insertedId, session.group_id).first();

    return json({
        ok: true,
        note: storedRow ? await formatNoteRow(storedRow, session.group_id, keysByVersion) : {
            id: insertedId,
            client_id: clientId,
            team_number: teamNumber,
            match_number: matchNumber,
            tags,
            note: noteText,
            pinned: Boolean(pinned),
            created_by_user_id: session.user_id,
            author: session.username,
            created_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
            updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z')
        }
    }, { status: 201 });
}

async function handlePatch(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, 16_384);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const id = Number(parsed.data.id);
    if (!Number.isInteger(id) || id <= 0) {
        return json({ error: 'Valid note id is required.' }, { status: 400 });
    }

    const existing = await env.DB.prepare(
        `SELECT * FROM frc_notes WHERE id = ? AND group_id = ?`
    ).bind(id, session.group_id).first();
    if (!existing) return json({ error: 'Note not found.' }, { status: 404 });

    const isLeader = ['CAPTAIN', 'ADMIN'].includes(session.role);
    const isAuthor = Number(existing.created_by_user_id) === Number(session.user_id);
    if (!isAuthor && !isLeader) {
        return json({ error: 'Only the note author, a CAPTAIN, or an ADMIN can edit this note.' }, { status: 403 });
    }
    const wantsPinChange = typeof parsed.data.pinned === 'boolean' && (parsed.data.pinned ? 1 : 0) !== Number(existing.pinned);
    if (wantsPinChange && !isLeader) {
        return json({ error: 'Only Team Captains and Admins can pin or unpin FRC notes.' }, { status: 403 });
    }

    const pinned = typeof parsed.data.pinned === 'boolean'
        ? (parsed.data.pinned ? 1 : 0)
        : existing.pinned;
    const matchNumber = typeof parsed.data.match_number === 'string'
        ? parsed.data.match_number.trim().slice(0, 24)
        : existing.match_number;
    const tagsJson = Array.isArray(parsed.data.tags)
        ? JSON.stringify(sanitizeTags(parsed.data.tags))
        : existing.tags_json;

    let noteCt = existing.note_ciphertext;
    let keyVersion = existing.encryption_key_version;
    if (typeof parsed.data.note === 'string') {
        const cleaned = parsed.data.note.trim().slice(0, 500);
        if (!cleaned) return json({ error: 'Note text cannot be empty.' }, { status: 400 });
        const { activeVersion, activeAesKey } = await getAesKeys(env);
        noteCt = await encryptField(cleaned, activeAesKey, {
            keyVersion: activeVersion,
            aad: `frcnotes:${session.group_id}`
        });
        keyVersion = activeVersion;
    }

    await env.DB.prepare(
        `UPDATE frc_notes
         SET pinned = ?, match_number = ?, tags_json = ?,
             note_ciphertext = ?, encryption_key_version = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ? AND group_id = ?`
    ).bind(pinned, matchNumber, tagsJson, noteCt, keyVersion, id, session.group_id).run();

    const { keysByVersion } = await getAesKeys(env);
    const updatedRow = await env.DB.prepare(
        `SELECT n.*, u.username AS author_username, u.username_ciphertext AS author_ct
         FROM frc_notes n
         JOIN users u ON u.id = n.created_by_user_id
         WHERE n.id = ? AND n.group_id = ?`
    ).bind(id, session.group_id).first();

    return json({
        ok: true,
        id,
        pinned: Boolean(pinned),
        note: updatedRow ? await formatNoteRow(updatedRow, session.group_id, keysByVersion) : null
    });
}

async function handleDelete(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const id = Number(url.searchParams.get('id'));
    if (!Number.isInteger(id) || id <= 0) {
        return json({ error: 'Valid note id is required.' }, { status: 400 });
    }

    const existing = await env.DB.prepare(
        `SELECT id, created_by_user_id FROM frc_notes WHERE id = ? AND group_id = ?`
    ).bind(id, session.group_id).first();
    if (!existing) return json({ error: 'Note not found.' }, { status: 404 });

    const canDelete =
        Number(existing.created_by_user_id) === Number(session.user_id) ||
        session.role === 'CAPTAIN' ||
        session.role === 'ADMIN';
    if (!canDelete) {
        return json({ error: 'Only the note author, a CAPTAIN, or an ADMIN can delete this note.' }, { status: 403 });
    }

    await env.DB.prepare(`DELETE FROM frc_notes WHERE id = ? AND group_id = ?`).bind(id, session.group_id).run();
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
        await ensureModuleTables(env, 'frc_notes');
        if (method === 'GET') return await handleGet(request, env, url);
        if (method === 'POST') return await handlePost(request, env);
        if (method === 'PATCH' || method === 'PUT') return await handlePatch(request, env);
        if (method === 'DELETE') return await handleDelete(request, env, url);
        return methodNotAllowed('GET, POST, PUT, PATCH, DELETE');
    } catch (err) {
        return mapDbError(err, 'FRC Notes API');
    }
}
