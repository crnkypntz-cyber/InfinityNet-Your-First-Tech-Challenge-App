// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/notebooks
// File: functions/api/notebooks.js
// Group-isolated, AES-256-GCM encrypted engineering notebook (shared daily
// documentation viewer/editor with optimistic concurrency via `revision`).
// ============================================================================

import {
    json,
    methodNotAllowed,
    readJson,
    mapDbError,
    cleanString,
    isValidIsoDate,
    safeJsonArray,
    todayIsoUtc,
    sanitizeRichHtml,
    htmlToPlainText,
    decodeNotebookBody,
    checkRuntimeConfig,
    getAesKeys,
    encryptField,
    tryDecryptField,
    resolveUsername,
    ensureModuleTables,
    requireAuth
} from '../_lib/shared.js';

const ALLOWED_CATEGORIES = new Set([
    'GENERAL',
    'BUILD',
    'CAD',
    'CODE',
    'OUTREACH',
    'STRATEGY',
    'TESTING'
]);
const MAX_NOTEBOOK_JSON_BYTES = 131_072; // 128 KB (consistent across POST & PUT/PATCH)
const MAX_SANITIZED_HTML_CHARS = 64_000;

function notebookAad(groupId, authorUserId) {
    return `nb:${groupId}:${authorUserId}`;
}

function normalizeTags(raw) {
    if (raw === undefined || raw === null) return [];
    const list = Array.isArray(raw)
        ? raw
        : typeof raw === 'string'
            ? raw.split(',')
            : [];
    const seen = new Set();
    const tags = [];
    for (const item of list) {
        const cleaned = String(item || '')
            .trim()
            .toLowerCase()
            .replace(/[^a-z0-9_-]/g, '')
            .slice(0, 24);
        if (cleaned && !seen.has(cleaned)) {
            seen.add(cleaned);
            tags.push(cleaned);
            if (tags.length >= 8) break;
        }
    }
    return tags;
}

function encodeNotebookBody(plainBody, rawHtml) {
    if (rawHtml) {
        const { html: cleanHtml, tooLong } = sanitizeRichHtml(rawHtml, MAX_SANITIZED_HTML_CHARS);
        if (tooLong) return { error: `Formatted document HTML exceeds ${MAX_SANITIZED_HTML_CHARS} characters. Split into another entry.` };
        const text = cleanString(plainBody || htmlToPlainText(cleanHtml, 16_000), 16_000);
        if (!cleanHtml.trim() && !text) {
            return { error: 'Entry body cannot be empty after removing disallowed markup.' };
        }
        if (cleanHtml.trim()) {
            return { payload: `DOC_V2:${JSON.stringify({ format: 'html', html: cleanHtml, text })}` };
        }
        return { payload: text };
    }
    const text = cleanString(plainBody, 16_000);
    if (!text) return { error: 'Entry body is required.' };
    return { payload: text };
}

async function formatEntryRow(row, keysByVersion) {
    const aad = notebookAad(row.group_id, row.author_user_id);
    const [title, rawBody, authorUsername, lastEditedByUsername] = await Promise.all([
        tryDecryptField(row.title_ciphertext, keysByVersion, aad, '[Title unavailable]'),
        tryDecryptField(row.body_ciphertext, keysByVersion, aad, '[Entry unavailable]'),
        resolveUsername(row.group_id, row.author_username, row.author_username_ct, keysByVersion),
        resolveUsername(row.group_id, row.last_edited_by_username, row.last_edited_by_username_ct, keysByVersion)
    ]);
    const decoded = decodeNotebookBody(rawBody);
    const tagsRaw = safeJsonArray(row.tags_json).filter((t) => typeof t === 'string');
    return {
        id: row.id,
        group_id: row.group_id,
        entry_date: row.entry_date,
        category: row.category,
        title,
        body: decoded.body,
        body_html: decoded.body_html,
        body_format: decoded.body_format,
        tags: tagsRaw,
        is_pinned: Number(row.is_pinned) === 1,
        author_user_id: row.author_user_id,
        author_username: authorUsername,
        last_edited_by_username: lastEditedByUsername,
        revision: Number(row.revision) || 1,
        created_at: row.created_at,
        updated_at: row.updated_at
    };
}

async function fetchEntryById(env, id, groupId) {
    return env.DB.prepare(
        `SELECT n.id, n.group_id, n.entry_date, n.category,
                n.title_ciphertext, n.body_ciphertext, n.tags_json,
                n.is_pinned, n.author_user_id, n.last_edited_by_user_id,
                n.revision, n.created_at, n.updated_at,
                ua.username AS author_username, ua.username_ciphertext AS author_username_ct,
                ue.username AS last_edited_by_username, ue.username_ciphertext AS last_edited_by_username_ct
         FROM notebook_entries n
         JOIN users ua ON ua.id = n.author_user_id
         JOIN users ue ON ue.id = n.last_edited_by_user_id
         WHERE n.id = ? AND n.group_id = ?`
    )
        .bind(id, groupId)
        .first();
}

async function handleGet(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const categoryRaw = String(url.searchParams.get('category') || '').trim().toUpperCase();
    const dateFilter = String(url.searchParams.get('date') || '').trim();
    const searchQ = String(url.searchParams.get('q') || '').trim().toLowerCase().slice(0, 80);

    const clauses = ['n.group_id = ?'];
    const params = [session.group_id];

    if (categoryRaw && categoryRaw !== 'ALL') {
        if (!ALLOWED_CATEGORIES.has(categoryRaw)) {
            return json({ error: 'Invalid notebook category.' }, { status: 400 });
        }
        clauses.push('n.category = ?');
        params.push(categoryRaw);
    }

    if (dateFilter) {
        if (!isValidIsoDate(dateFilter)) {
            return json({ error: 'Invalid date filter (expected YYYY-MM-DD).' }, { status: 400 });
        }
        clauses.push('n.entry_date = ?');
        params.push(dateFilter);
    }

    const { results } = await env.DB.prepare(
        `SELECT n.id, n.group_id, n.entry_date, n.category,
                n.title_ciphertext, n.body_ciphertext, n.tags_json,
                n.is_pinned, n.author_user_id, n.last_edited_by_user_id,
                n.revision, n.created_at, n.updated_at,
                ua.username AS author_username, ua.username_ciphertext AS author_username_ct,
                ue.username AS last_edited_by_username, ue.username_ciphertext AS last_edited_by_username_ct
         FROM notebook_entries n
         JOIN users ua ON ua.id = n.author_user_id
         JOIN users ue ON ue.id = n.last_edited_by_user_id
         WHERE ${clauses.join(' AND ')}
         ORDER BY n.is_pinned DESC, n.entry_date DESC, n.id DESC
         LIMIT 300`
    )
        .bind(...params)
        .all();

    const { keysByVersion } = await getAesKeys(env);
    let entries = await Promise.all((results || []).map((row) => formatEntryRow(row, keysByVersion)));

    if (searchQ) {
        entries = entries.filter((e) => {
            const haystack = `${e.title}\n${e.body}\n${e.tags.join(' ')}\n${e.author_username}\n${e.entry_date}`.toLowerCase();
            return haystack.includes(searchQ);
        });
    }

    return json({ entries });
}

async function handlePost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, MAX_NOTEBOOK_JSON_BYTES);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const d = parsed.data;
    const entryDate = cleanString(d.entry_date || todayIsoUtc(), 10);
    if (!isValidIsoDate(entryDate)) {
        return json({ error: 'entry_date must be a valid YYYY-MM-DD date.' }, { status: 400 });
    }

    const category = String(d.category || 'GENERAL').trim().toUpperCase();
    if (!ALLOWED_CATEGORIES.has(category)) {
        return json({ error: 'Invalid category.' }, { status: 400 });
    }

    const title = cleanString(d.title, 120);
    if (!title) return json({ error: 'Entry title is required (1–120 characters).' }, { status: 400 });

    const rawHtml = typeof d.body_html === 'string' ? d.body_html : '';
    const encoded = encodeNotebookBody(d.body, rawHtml);
    if (encoded.error) return json({ error: encoded.error }, { status: 400 });

    const tags = normalizeTags(d.tags);
    const isPinned = ['CAPTAIN', 'ADMIN'].includes(session.role) && d.is_pinned === true ? 1 : 0;

    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    const aad = notebookAad(session.group_id, session.user_id);
    const [titleCt, bodyCt] = await Promise.all([
        encryptField(title, activeAesKey, { keyVersion: activeVersion, aad }),
        encryptField(encoded.payload, activeAesKey, { keyVersion: activeVersion, aad })
    ]);

    const result = await env.DB.prepare(
        `INSERT INTO notebook_entries (
            group_id, entry_date, category, title_ciphertext, body_ciphertext,
            tags_json, is_pinned, author_user_id, last_edited_by_user_id,
            revision, encryption_key_version
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`
    )
        .bind(
            session.group_id,
            entryDate,
            category,
            titleCt,
            bodyCt,
            JSON.stringify(tags),
            isPinned,
            session.user_id,
            session.user_id,
            activeVersion
        )
        .run();

    const newId = Number(result.meta?.last_row_id);
    const row = await fetchEntryById(env, newId, session.group_id);
    const entry = row ? await formatEntryRow(row, keysByVersion) : null;
    return json({ ok: true, id: newId, entry }, { status: 201 });
}

async function handleUpdate(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, MAX_NOTEBOOK_JSON_BYTES);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const d = parsed.data;
    const id = Number(d.id);
    if (!Number.isInteger(id) || id <= 0) {
        return json({ error: 'Valid numeric entry id is required.' }, { status: 400 });
    }

    const existing = await fetchEntryById(env, id, session.group_id);
    if (!existing) {
        return json({ error: 'Notebook entry not found.' }, { status: 404 });
    }

    if (d.expected_revision !== undefined && d.expected_revision !== null) {
        const expectedRev = Number(d.expected_revision);
        if (!Number.isInteger(expectedRev) || expectedRev !== Number(existing.revision)) {
            return json(
                {
                    error: 'This entry was edited by a teammate. Refresh to load the latest revision before saving.',
                    current_revision: Number(existing.revision)
                },
                { status: 409 }
            );
        }
    }

    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    const aad = notebookAad(existing.group_id, existing.author_user_id);

    const entryDate = d.entry_date !== undefined ? cleanString(d.entry_date, 10) : existing.entry_date;
    if (!isValidIsoDate(entryDate)) {
        return json({ error: 'entry_date must be a valid YYYY-MM-DD date.' }, { status: 400 });
    }

    const category = d.category !== undefined
        ? String(d.category).trim().toUpperCase()
        : existing.category;
    if (!ALLOWED_CATEGORIES.has(category)) {
        return json({ error: 'Invalid category.' }, { status: 400 });
    }

    const currentTitle = await tryDecryptField(existing.title_ciphertext, keysByVersion, aad, '');
    const currentRawBody = await tryDecryptField(existing.body_ciphertext, keysByVersion, aad, '');

    const nextTitle = d.title !== undefined ? cleanString(d.title, 120) : currentTitle;
    if (!nextTitle) return json({ error: 'Entry title is required (1–120 characters).' }, { status: 400 });

    let storedBodyPayload = currentRawBody;
    if (d.body_html !== undefined) {
        const rawHtml = typeof d.body_html === 'string' ? d.body_html : '';
        const encoded = encodeNotebookBody(d.body, rawHtml);
        if (encoded.error) return json({ error: encoded.error }, { status: 400 });
        storedBodyPayload = encoded.payload;
    } else if (d.body !== undefined) {
        const text = cleanString(d.body, 16_000);
        if (!text) return json({ error: 'Entry body is required.' }, { status: 400 });
        storedBodyPayload = text;
    }

    const nextTags = d.tags !== undefined
        ? normalizeTags(d.tags)
        : safeJsonArray(existing.tags_json).filter((t) => typeof t === 'string');

    let nextPinned = Number(existing.is_pinned) === 1 ? 1 : 0;
    if (d.is_pinned !== undefined) {
        if (!['CAPTAIN', 'ADMIN'].includes(session.role)) {
            return json({ error: 'Only Team Captains and Admins can pin notebook entries.' }, { status: 403 });
        }
        nextPinned = d.is_pinned === true || d.is_pinned === 1 ? 1 : 0;
    }

    const [titleCt, bodyCt] = await Promise.all([
        encryptField(nextTitle, activeAesKey, { keyVersion: activeVersion, aad }),
        encryptField(storedBodyPayload, activeAesKey, { keyVersion: activeVersion, aad })
    ]);

    const upd = await env.DB.prepare(
        `UPDATE notebook_entries
         SET entry_date = ?, category = ?, title_ciphertext = ?, body_ciphertext = ?,
             tags_json = ?, is_pinned = ?, last_edited_by_user_id = ?,
             revision = revision + 1, encryption_key_version = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ? AND group_id = ? AND revision = ?`
    )
        .bind(
            entryDate,
            category,
            titleCt,
            bodyCt,
            JSON.stringify(nextTags),
            nextPinned,
            session.user_id,
            activeVersion,
            id,
            session.group_id,
            existing.revision
        )
        .run();

    if (!upd.meta?.changes) {
        return json(
            { error: 'Concurrent edit detected. Refresh and try saving again.' },
            { status: 409 }
        );
    }

    const refreshed = await fetchEntryById(env, id, session.group_id);
    const entry = refreshed ? await formatEntryRow(refreshed, keysByVersion) : null;
    return json({ ok: true, id, entry });
}

async function handleDelete(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const id = Number(url.searchParams.get('id'));
    if (!Number.isInteger(id) || id <= 0) {
        return json({ error: 'Invalid entry ID.' }, { status: 400 });
    }

    const existing = await fetchEntryById(env, id, session.group_id);
    if (!existing) {
        return json({ error: 'Notebook entry not found.' }, { status: 404 });
    }

    const isOwner = Number(existing.author_user_id) === Number(session.user_id);
    const isAdmin = session.role === 'ADMIN';
    if (!isOwner && !isAdmin) {
        return json({ error: 'Only the entry author or an Admin can delete this entry.' }, { status: 403 });
    }

    await env.DB.prepare(`DELETE FROM notebook_entries WHERE id = ? AND group_id = ?`)
        .bind(id, session.group_id)
        .run();

    return json({ ok: true, id });
}

export async function onRequest({ request, env }) {
    const missing = checkRuntimeConfig(env);
    if (missing.length > 0) {
        return json({ error: `Server is not fully configured. Missing ${missing.join(', ')}.` }, { status: 503 });
    }
    const url = new URL(request.url);
    const method = request.method.toUpperCase();
    try {
        await ensureModuleTables(env, 'notebooks');
        if (method === 'GET') return await handleGet(request, env, url);
        if (method === 'POST') return await handlePost(request, env);
        if (method === 'PUT' || method === 'PATCH') return await handleUpdate(request, env);
        if (method === 'DELETE') return await handleDelete(request, env, url);
        return methodNotAllowed('GET, POST, PUT, PATCH, DELETE');
    } catch (err) {
        return mapDbError(err, 'Notebooks API');
    }
}
