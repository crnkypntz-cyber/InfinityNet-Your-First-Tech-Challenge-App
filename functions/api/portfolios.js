// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/portfolios
// File: functions/api/portfolios.js
// Group-isolated, AES-256-GCM encrypted Google Slides-like presentation decks
// for FTC Engineering Portfolios (thumbnails, layouts, themes, speaker notes,
// fullscreen present mode, and optimistic concurrency via `revision`).
// ============================================================================

import {
    json,
    methodNotAllowed,
    readJson,
    mapDbError,
    cleanString,
    HEX_COLOR_REGEX,
    checkRuntimeConfig,
    getAesKeys,
    encryptField,
    tryDecryptField,
    resolveUsername,
    ensureModuleTables,
    requireAuth
} from '../_lib/shared.js';

const ALLOWED_LAYOUTS = new Set(['title', 'title-body', 'two-column', 'image-right', 'blank']);
const ALLOWED_ALIGNS = new Set(['left', 'center', 'right']);
const ALLOWED_SIZES = new Set(['compact', 'normal', 'large']);
const ALLOWED_TRANSITIONS = new Set(['none', 'fade', 'slide']);
const MAX_PORTFOLIO_JSON_BYTES = 524_288; // 512 KB
const MAX_DATA_IMAGE_CHARS = 120_000;

function sanitizeImageUrl(raw) {
    const s = String(raw || '').trim();
    if (!s) return '';
    if (/^https:\/\//i.test(s)) return s.slice(0, 2000);
    if (/^data:image\/(png|jpeg|jpg|webp|gif);base64,/i.test(s)) {
        return s.length <= MAX_DATA_IMAGE_CHARS ? s : '';
    }
    return '';
}

function normalizeSlide(s, i = 0) {
    const layout = ALLOWED_LAYOUTS.has(String(s.layout || '')) ? String(s.layout) : 'title-body';
    const bgColor = HEX_COLOR_REGEX.test(String(s.bgColor || '')) ? String(s.bgColor) : '#0b110f';
    const accentColor = HEX_COLOR_REGEX.test(String(s.accentColor || '')) ? String(s.accentColor) : '#34d399';
    const align = ALLOWED_ALIGNS.has(String(s.align || '')) ? String(s.align) : (layout === 'title' ? 'center' : 'left');
    const fontSize = ALLOWED_SIZES.has(String(s.fontSize || '')) ? String(s.fontSize) : 'normal';
    const transition = ALLOWED_TRANSITIONS.has(String(s.transition || '')) ? String(s.transition) : 'fade';
    const id = cleanString(String(s.id || `s_${i + 1}_${crypto.randomUUID().slice(0, 6)}`), 40);
    // Backward-compat: preserve older AI-created `s.notes` as `speakerNotes`
    const rawSpeaker = typeof s.speakerNotes === 'string'
        ? s.speakerNotes
        : (typeof s.notes === 'string' ? s.notes : '');
    return {
        id: id || `s_${i + 1}`,
        layout,
        title: cleanString(typeof s.title === 'string' ? s.title : '', 160),
        subtitle: cleanString(typeof s.subtitle === 'string' ? s.subtitle : '', 240),
        body: typeof s.body === 'string' ? s.body.replace(/\r\n/g, '\n').slice(0, 3000) : '',
        body2: typeof s.body2 === 'string' ? s.body2.replace(/\r\n/g, '\n').slice(0, 3000) : '',
        imageUrl: sanitizeImageUrl(s.imageUrl),
        bgColor,
        accentColor,
        align,
        fontSize,
        transition,
        footer: cleanString(typeof s.footer === 'string' ? s.footer : '', 100),
        speakerNotes: rawSpeaker.replace(/\r\n/g, '\n').slice(0, 2000)
    };
}

function sanitizeSlides(rawSlides) {
    if (!Array.isArray(rawSlides) || rawSlides.length < 1 || rawSlides.length > 50) {
        return { error: 'A portfolio deck must contain between 1 and 50 slides.' };
    }
    const slides = [];
    for (let i = 0; i < rawSlides.length; i++) {
        const s = rawSlides[i];
        if (!s || typeof s !== 'object') {
            return { error: `Slide ${i + 1} is invalid.` };
        }
        slides.push(normalizeSlide(s, i));
    }
    return { slides };
}

function portfolioAad(groupId, authorUserId) {
    return `pf:${groupId}:${authorUserId}`;
}

async function formatDeckRow(row, keysByVersion) {
    const aad = portfolioAad(row.group_id, row.author_user_id);
    const [title, slidesRaw, authorUsername, lastEditedByUsername] = await Promise.all([
        tryDecryptField(row.title_ciphertext, keysByVersion, aad, 'Untitled Portfolio'),
        tryDecryptField(row.slides_ciphertext, keysByVersion, aad, '[]'),
        resolveUsername(row.group_id, row.author_username, row.author_username_ct, keysByVersion),
        resolveUsername(row.group_id, row.last_edited_by_username, row.last_edited_by_username_ct, keysByVersion)
    ]);
    let slides = [];
    try {
        const parsed = JSON.parse(slidesRaw);
        if (Array.isArray(parsed)) slides = parsed.map((s, i) => (s && typeof s === 'object' ? normalizeSlide(s, i) : null)).filter(Boolean);
    } catch {
        slides = [];
    }
    return {
        id: row.id,
        group_id: row.group_id,
        title,
        slides,
        slide_count: slides.length || Number(row.slide_count) || 1,
        author_user_id: row.author_user_id,
        author_username: authorUsername,
        last_edited_by_username: lastEditedByUsername,
        revision: Number(row.revision) || 1,
        created_at: row.created_at,
        updated_at: row.updated_at
    };
}

async function fetchDeckById(env, id, groupId) {
    return env.DB.prepare(
        `SELECT p.id, p.group_id, p.title_ciphertext, p.slides_ciphertext, p.slide_count,
                p.author_user_id, p.last_edited_by_user_id, p.revision, p.created_at, p.updated_at,
                ua.username AS author_username, ua.username_ciphertext AS author_username_ct,
                ue.username AS last_edited_by_username, ue.username_ciphertext AS last_edited_by_username_ct
         FROM portfolios p
         JOIN users ua ON ua.id = p.author_user_id
         JOIN users ue ON ue.id = p.last_edited_by_user_id
         WHERE p.id = ? AND p.group_id = ?`
    )
        .bind(id, groupId)
        .first();
}

async function handleGet(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const idParam = url.searchParams.get('id');
    const { keysByVersion } = await getAesKeys(env);

    if (idParam) {
        const id = Number(idParam);
        if (!Number.isInteger(id) || id <= 0) {
            return json({ error: 'Invalid portfolio deck ID.' }, { status: 400 });
        }
        const row = await fetchDeckById(env, id, session.group_id);
        if (!row) return json({ error: 'Portfolio deck not found.' }, { status: 404 });
        return json({ deck: await formatDeckRow(row, keysByVersion) });
    }

    const { results } = await env.DB.prepare(
        `SELECT p.id, p.group_id, p.title_ciphertext, p.slides_ciphertext, p.slide_count,
                p.author_user_id, p.last_edited_by_user_id, p.revision, p.created_at, p.updated_at,
                ua.username AS author_username, ua.username_ciphertext AS author_username_ct,
                ue.username AS last_edited_by_username, ue.username_ciphertext AS last_edited_by_username_ct
         FROM portfolios p
         JOIN users ua ON ua.id = p.author_user_id
         JOIN users ue ON ue.id = p.last_edited_by_user_id
         WHERE p.group_id = ?
         ORDER BY p.updated_at DESC, p.id DESC
         LIMIT 50`
    )
        .bind(session.group_id)
        .all();

    const decks = await Promise.all((results || []).map((row) => formatDeckRow(row, keysByVersion)));
    return json({ decks });
}

async function handlePost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, MAX_PORTFOLIO_JSON_BYTES);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const title = cleanString(parsed.data.title, 120) || 'Untitled Engineering Portfolio';
    const slideCheck = sanitizeSlides(parsed.data.slides);
    if (slideCheck.error) return json({ error: slideCheck.error }, { status: 400 });

    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    const aad = portfolioAad(session.group_id, session.user_id);
    const [titleCt, slidesCt] = await Promise.all([
        encryptField(title, activeAesKey, { keyVersion: activeVersion, aad }),
        encryptField(JSON.stringify(slideCheck.slides), activeAesKey, { keyVersion: activeVersion, aad })
    ]);

    const result = await env.DB.prepare(
        `INSERT INTO portfolios (
            group_id, title_ciphertext, slides_ciphertext, slide_count,
            author_user_id, last_edited_by_user_id, revision, encryption_key_version
         ) VALUES (?, ?, ?, ?, ?, ?, 1, ?)`
    )
        .bind(
            session.group_id,
            titleCt,
            slidesCt,
            slideCheck.slides.length,
            session.user_id,
            session.user_id,
            activeVersion
        )
        .run();

    const newId = Number(result.meta?.last_row_id);
    const row = await fetchDeckById(env, newId, session.group_id);
    return json({ ok: true, id: newId, deck: row ? await formatDeckRow(row, keysByVersion) : null }, { status: 201 });
}

async function handleUpdate(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, MAX_PORTFOLIO_JSON_BYTES);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const id = Number(parsed.data.id);
    if (!Number.isInteger(id) || id <= 0) {
        return json({ error: 'Valid numeric deck id is required.' }, { status: 400 });
    }

    const existing = await fetchDeckById(env, id, session.group_id);
    if (!existing) return json({ error: 'Portfolio deck not found.' }, { status: 404 });

    if (parsed.data.expected_revision !== undefined && parsed.data.expected_revision !== null) {
        const expectedRev = Number(parsed.data.expected_revision);
        if (!Number.isInteger(expectedRev) || expectedRev !== Number(existing.revision)) {
            return json(
                {
                    error: 'This deck was edited by a teammate. Refresh to load the latest revision before saving.',
                    current_revision: Number(existing.revision)
                },
                { status: 409 }
            );
        }
    }

    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    const aad = portfolioAad(existing.group_id, existing.author_user_id);

    const currentTitle = await tryDecryptField(existing.title_ciphertext, keysByVersion, aad, 'Untitled Portfolio');
    const nextTitle = parsed.data.title !== undefined
        ? (cleanString(parsed.data.title, 120) || currentTitle)
        : currentTitle;

    let nextSlides;
    if (parsed.data.slides !== undefined) {
        const slideCheck = sanitizeSlides(parsed.data.slides);
        if (slideCheck.error) return json({ error: slideCheck.error }, { status: 400 });
        nextSlides = slideCheck.slides;
    } else {
        const raw = await tryDecryptField(existing.slides_ciphertext, keysByVersion, aad, '');
        if (!raw) {
            return json({ error: 'Unable to decrypt existing slides to update title safely.' }, { status: 500 });
        }
        try {
            const parsedSlides = JSON.parse(raw);
            nextSlides = Array.isArray(parsedSlides) ? parsedSlides.map((s, i) => normalizeSlide(s, i)) : [];
        } catch {
            nextSlides = [];
        }
        if (nextSlides.length < 1) {
            return json({ error: 'Existing slides data could not be preserved.' }, { status: 500 });
        }
    }

    const [titleCt, slidesCt] = await Promise.all([
        encryptField(nextTitle, activeAesKey, { keyVersion: activeVersion, aad }),
        encryptField(JSON.stringify(nextSlides), activeAesKey, { keyVersion: activeVersion, aad })
    ]);

    const upd = await env.DB.prepare(
        `UPDATE portfolios
         SET title_ciphertext = ?, slides_ciphertext = ?, slide_count = ?,
             last_edited_by_user_id = ?, revision = revision + 1,
             encryption_key_version = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ? AND group_id = ? AND revision = ?`
    )
        .bind(
            titleCt,
            slidesCt,
            nextSlides.length,
            session.user_id,
            activeVersion,
            id,
            session.group_id,
            existing.revision
        )
        .run();

    if (!upd.meta?.changes) {
        return json({ error: 'Concurrent edit detected. Refresh and try saving again.' }, { status: 409 });
    }

    const refreshed = await fetchDeckById(env, id, session.group_id);
    return json({ ok: true, id, deck: refreshed ? await formatDeckRow(refreshed, keysByVersion) : null });
}

async function handleDelete(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const id = Number(url.searchParams.get('id'));
    if (!Number.isInteger(id) || id <= 0) {
        return json({ error: 'Invalid portfolio deck ID.' }, { status: 400 });
    }

    const existing = await fetchDeckById(env, id, session.group_id);
    if (!existing) return json({ error: 'Portfolio deck not found.' }, { status: 404 });

    const isOwner = Number(existing.author_user_id) === Number(session.user_id);
    const isAdmin = session.role === 'ADMIN';
    if (!isOwner && !isAdmin) {
        return json({ error: 'Only the deck author or an Admin can delete this portfolio.' }, { status: 403 });
    }

    await env.DB.prepare(`DELETE FROM portfolios WHERE id = ? AND group_id = ?`)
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
        await ensureModuleTables(env, 'portfolios');
        if (method === 'GET') return await handleGet(request, env, url);
        if (method === 'POST') return await handlePost(request, env);
        if (method === 'PUT' || method === 'PATCH') return await handleUpdate(request, env);
        if (method === 'DELETE') return await handleDelete(request, env, url);
        return methodNotAllowed('GET, POST, PUT, PATCH, DELETE');
    } catch (err) {
        return mapDbError(err, 'Portfolios API');
    }
}
