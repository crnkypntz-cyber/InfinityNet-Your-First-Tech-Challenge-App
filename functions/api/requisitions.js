// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/requisitions
// File: functions/api/requisitions.js
// Group-isolated FTC Requisition Sheet & Budget Ledger with encrypted vendor
// links/receipts/notes, integer-cents cost math, automatic rollups, and
// role-gated approval lifecycle (DRAFT -> REQUESTED -> APPROVED/REJECTED -> RECEIVED).
// ============================================================================

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const ALLOWED_SUBSYSTEMS = new Set([
    'GENERAL', 'DRIVETRAIN', 'INTAKE', 'OUTTAKE', 'AUTO', 'ELECTRICAL', 'TOOLS', 'OUTREACH'
]);
const ALLOWED_STATUSES = new Set(['DRAFT', 'REQUESTED', 'APPROVED', 'REJECTED', 'RECEIVED']);
const LEADER_STATUSES = new Set(['APPROVED', 'REJECTED', 'RECEIVED']);
const AES_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const ENVELOPE_REGEX = /^v\d+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/;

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

function strictInt(value, min, max, fallback = null) {
    if (value === undefined || value === null || value === '') return fallback;
    const n = typeof value === 'number' ? value : Number(String(value).trim());
    if (!Number.isInteger(n) || n < min || n > max) return null;
    return n;
}

function parseDollarsToCents(val) {
    if (val === undefined || val === null || val === '') return 0;
    const n = typeof val === 'number' ? val : Number(String(val).replace(/[$,\s]/g, ''));
    if (!Number.isFinite(n) || n < 0 || n > 1_000_000) return null;
    return Math.round(n * 100);
}

function sanitizeHttpUrl(raw) {
    const s = String(raw || '').trim();
    if (!s) return '';
    return /^https?:\/\//i.test(s) ? s.slice(0, 1000) : '';
}

async function readJson(request, maxBytes = 16_384) {
    const lenHeader = Number(request.headers.get('Content-Length') || 0);
    if (lenHeader > maxBytes) return { ok: false, error: 'Request payload too large.' };
    let text;
    try { text = await request.text(); } catch { return { ok: false, error: 'Unable to read request body.' }; }
    if (encoder.encode(text).byteLength > maxBytes) return { ok: false, error: 'Request payload too large.' };
    if (!text.trim()) return { ok: false, error: 'Empty request body.' };
    try {
        const data = JSON.parse(text);
        if (!data || typeof data !== 'object' || Array.isArray(data)) {
            return { ok: false, error: 'Expected a JSON object.' };
        }
        return { ok: true, data };
    } catch {
        return { ok: false, error: 'Invalid JSON payload.' };
    }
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
    const clean = typeof base64Secret === 'string' ? base64Secret.trim() : '';
    if (!clean) throw new Error('Missing DATA_ENCRYPTION_KEY secret');
    const raw = base64ToBytes(clean);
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

function reqAad(groupId, requesterUserId) {
    return `req:${groupId}:${requesterUserId}`;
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
    } catch (err) {
        console.error('Requisition decrypt failed:', err?.message || err);
        return fallback;
    }
}

async function resolveUsername(groupId, rawUsername, usernameCt, keysByVersion) {
    if (usernameCt && isEncryptedEnvelope(usernameCt)) {
        return tryDecryptField(usernameCt, keysByVersion, `user:${groupId}:username`, String(rawUsername || 'operator'));
    }
    return String(rawUsername || '');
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

function checkRuntimeConfig(env) {
    const missing = [];
    if (!env?.DB || typeof env.DB.prepare !== 'function') missing.push('D1 binding "DB"');
    const v = Number(env?.ACTIVE_KEY_VERSION || '1');
    const keyName = v === 1 ? 'DATA_ENCRYPTION_KEY' : `DATA_ENCRYPTION_KEY_V${v}`;
    if (!env?.[keyName]) missing.push(`secret "${keyName}"`);
    return missing;
}

function mapDbError(err) {
    const msg = String(err?.message || err || '');
    if (msg.includes('no such table') || msg.includes('no such column')) {
        return json({ error: 'Requisitions table is not ready. Apply schema.sql migration to D1.' }, { status: 503 });
    }
    console.error('Requisitions DB error:', msg);
    return json({ error: 'Database operation failed.' }, { status: 500 });
}

async function formatRow(row, keysByVersion) {
    const aad = reqAad(row.group_id, row.requester_user_id);
    const [vendorUrl, receiptRef, notes, requesterUsername, approvedByUsername] = await Promise.all([
        tryDecryptField(row.vendor_url_ciphertext, keysByVersion, aad, ''),
        tryDecryptField(row.receipt_ref_ciphertext, keysByVersion, aad, ''),
        tryDecryptField(row.notes_ciphertext, keysByVersion, aad, ''),
        resolveUsername(row.group_id, row.requester_username, row.requester_username_ct, keysByVersion),
        row.approved_by_user_id
            ? resolveUsername(row.group_id, row.approver_username, row.approver_username_ct, keysByVersion)
            : Promise.resolve('')
    ]);
    return {
        id: row.id,
        group_id: row.group_id,
        item_name: row.item_name,
        vendor: row.vendor,
        sku: row.sku,
        vendor_url: vendorUrl,
        subsystem: row.subsystem,
        quantity: Number(row.quantity),
        unit_price_cents: Number(row.unit_price_cents),
        shipping_tax_cents: Number(row.shipping_tax_cents),
        total_cents: Number(row.total_cents),
        status: row.status,
        receipt_ref: receiptRef,
        notes,
        requester_username: requesterUsername,
        approved_by_username: approvedByUsername,
        created_at: row.created_at,
        updated_at: row.updated_at
    };
}

function computeSummary(items) {
    const summary = { draft_cents: 0, requested_cents: 0, approved_cents: 0, received_cents: 0, rejected_cents: 0, committed_cents: 0, count: items.length };
    for (const it of items) {
        if (it.status === 'DRAFT') summary.draft_cents += it.total_cents;
        else if (it.status === 'REQUESTED') summary.requested_cents += it.total_cents;
        else if (it.status === 'APPROVED') summary.approved_cents += it.total_cents;
        else if (it.status === 'RECEIVED') summary.received_cents += it.total_cents;
        else if (it.status === 'REJECTED') summary.rejected_cents += it.total_cents;
    }
    summary.committed_cents = summary.requested_cents + summary.approved_cents + summary.received_cents;
    return summary;
}

async function fetchById(env, id, groupId) {
    return env.DB.prepare(
        `SELECT r.*,
                ur.username AS requester_username, ur.username_ciphertext AS requester_username_ct,
                ua.username AS approver_username, ua.username_ciphertext AS approver_username_ct
         FROM requisitions r
         JOIN users ur ON ur.id = r.requester_user_id
         LEFT JOIN users ua ON ua.id = r.approved_by_user_id
         WHERE r.id = ? AND r.group_id = ?`
    ).bind(id, groupId).first();
}

async function handleGet(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const statusFilter = String(url.searchParams.get('status') || '').trim().toUpperCase();
    const { results } = await env.DB.prepare(
        `SELECT r.*,
                ur.username AS requester_username, ur.username_ciphertext AS requester_username_ct,
                ua.username AS approver_username, ua.username_ciphertext AS approver_username_ct
         FROM requisitions r
         JOIN users ur ON ur.id = r.requester_user_id
         LEFT JOIN users ua ON ua.id = r.approved_by_user_id
         WHERE r.group_id = ?
         ORDER BY r.updated_at DESC, r.id DESC
         LIMIT 300`
    ).bind(session.group_id).all();

    const { keysByVersion } = await getAesKeys(env);
    const allItems = await Promise.all((results || []).map((row) => formatRow(row, keysByVersion)));
    const summary = computeSummary(allItems);

    const items = statusFilter && statusFilter !== 'ALL' && ALLOWED_STATUSES.has(statusFilter)
        ? allItems.filter((it) => it.status === statusFilter)
        : allItems;

    return json({ items, summary });
}

async function handlePost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });
    const d = parsed.data;

    const itemName = cleanString(d.item_name, 120);
    if (!itemName) return json({ error: 'Item name is required.' }, { status: 400 });
    const vendor = cleanString(d.vendor, 80);
    const sku = cleanString(d.sku, 64);
    const subsystem = String(d.subsystem || 'GENERAL').trim().toUpperCase();
    if (!ALLOWED_SUBSYSTEMS.has(subsystem)) return json({ error: 'Invalid subsystem.' }, { status: 400 });

    const quantity = strictInt(d.quantity, 1, 10_000, 1);
    if (quantity === null) return json({ error: 'Quantity must be an integer from 1 to 10,000.' }, { status: 400 });

    const unitPriceCents = d.unit_price_cents !== undefined
        ? strictInt(d.unit_price_cents, 0, 100_000_000, 0)
        : parseDollarsToCents(d.unit_price);
    const shippingTaxCents = d.shipping_tax_cents !== undefined
        ? strictInt(d.shipping_tax_cents, 0, 100_000_000, 0)
        : parseDollarsToCents(d.shipping_tax);
    if (unitPriceCents === null || shippingTaxCents === null) {
        return json({ error: 'Prices must be valid non-negative amounts.' }, { status: 400 });
    }
    const totalCents = quantity * unitPriceCents + shippingTaxCents;

    let status = String(d.status || 'DRAFT').trim().toUpperCase();
    if (!ALLOWED_STATUSES.has(status)) return json({ error: 'Invalid status.' }, { status: 400 });
    if (LEADER_STATUSES.has(status) && !['CAPTAIN', 'ADMIN'].includes(session.role)) {
        status = 'REQUESTED';
    }
    const approvedByUserId = LEADER_STATUSES.has(status) ? session.user_id : null;

    const vendorUrl = sanitizeHttpUrl(d.vendor_url);
    const receiptRef = cleanString(d.receipt_ref, 300);
    const notes = cleanString(d.notes, 1000);

    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    const aad = reqAad(session.group_id, session.user_id);
    const [urlCt, receiptCt, notesCt] = await Promise.all([
        vendorUrl ? encryptField(vendorUrl, activeAesKey, { keyVersion: activeVersion, aad }) : null,
        receiptRef ? encryptField(receiptRef, activeAesKey, { keyVersion: activeVersion, aad }) : null,
        notes ? encryptField(notes, activeAesKey, { keyVersion: activeVersion, aad }) : null
    ]);

    const res = await env.DB.prepare(
        `INSERT INTO requisitions (
            group_id, item_name, vendor, sku, vendor_url_ciphertext, subsystem,
            quantity, unit_price_cents, shipping_tax_cents, total_cents, status,
            receipt_ref_ciphertext, notes_ciphertext, requester_user_id,
            approved_by_user_id, encryption_key_version
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(
        session.group_id, itemName, vendor, sku, urlCt, subsystem,
        quantity, unitPriceCents, shippingTaxCents, totalCents, status,
        receiptCt, notesCt, session.user_id, approvedByUserId, activeVersion
    ).run();

    const newId = Number(res.meta?.last_row_id);
    const row = await fetchById(env, newId, session.group_id);
    return json({ ok: true, id: newId, item: row ? await formatRow(row, keysByVersion) : null }, { status: 201 });
}

async function handleUpdate(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });
    const d = parsed.data;

    const id = Number(d.id);
    if (!Number.isInteger(id) || id <= 0) return json({ error: 'Valid numeric id is required.' }, { status: 400 });

    const existing = await fetchById(env, id, session.group_id);
    if (!existing) return json({ error: 'Requisition item not found.' }, { status: 404 });

    const isLeader = ['CAPTAIN', 'ADMIN'].includes(session.role);
    const isOwner = Number(existing.requester_user_id) === Number(session.user_id);

    const nextStatus = d.status !== undefined ? String(d.status).trim().toUpperCase() : existing.status;
    if (!ALLOWED_STATUSES.has(nextStatus)) return json({ error: 'Invalid status.' }, { status: 400 });

    if (nextStatus !== existing.status && LEADER_STATUSES.has(nextStatus) && !isLeader) {
        return json({ error: 'Only Team Captains and Admins can approve, reject, or mark orders received.' }, { status: 403 });
    }
    if (!isLeader && !isOwner && d.status === undefined) {
        return json({ error: 'Only the requester or a Captain/Admin can edit this item.' }, { status: 403 });
    }

    const itemName = d.item_name !== undefined ? cleanString(d.item_name, 120) : existing.item_name;
    if (!itemName) return json({ error: 'Item name is required.' }, { status: 400 });
    const vendor = d.vendor !== undefined ? cleanString(d.vendor, 80) : existing.vendor;
    const sku = d.sku !== undefined ? cleanString(d.sku, 64) : existing.sku;
    const subsystem = d.subsystem !== undefined ? String(d.subsystem).trim().toUpperCase() : existing.subsystem;
    if (!ALLOWED_SUBSYSTEMS.has(subsystem)) return json({ error: 'Invalid subsystem.' }, { status: 400 });

    const quantity = d.quantity !== undefined ? strictInt(d.quantity, 1, 10_000) : Number(existing.quantity);
    const unitPriceCents = d.unit_price_cents !== undefined
        ? strictInt(d.unit_price_cents, 0, 100_000_000)
        : (d.unit_price !== undefined ? parseDollarsToCents(d.unit_price) : Number(existing.unit_price_cents));
    const shippingTaxCents = d.shipping_tax_cents !== undefined
        ? strictInt(d.shipping_tax_cents, 0, 100_000_000)
        : (d.shipping_tax !== undefined ? parseDollarsToCents(d.shipping_tax) : Number(existing.shipping_tax_cents));
    if (quantity === null || unitPriceCents === null || shippingTaxCents === null) {
        return json({ error: 'Invalid quantity or price values.' }, { status: 400 });
    }
    const totalCents = quantity * unitPriceCents + shippingTaxCents;

    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    const aad = reqAad(existing.group_id, existing.requester_user_id);

    const urlCt = d.vendor_url !== undefined
        ? (sanitizeHttpUrl(d.vendor_url) ? await encryptField(sanitizeHttpUrl(d.vendor_url), activeAesKey, { keyVersion: activeVersion, aad }) : null)
        : existing.vendor_url_ciphertext;
    const receiptCt = d.receipt_ref !== undefined
        ? (cleanString(d.receipt_ref, 300) ? await encryptField(cleanString(d.receipt_ref, 300), activeAesKey, { keyVersion: activeVersion, aad }) : null)
        : existing.receipt_ref_ciphertext;
    const notesCt = d.notes !== undefined
        ? (cleanString(d.notes, 1000) ? await encryptField(cleanString(d.notes, 1000), activeAesKey, { keyVersion: activeVersion, aad }) : null)
        : existing.notes_ciphertext;

    const approvedByUserId = nextStatus !== existing.status && LEADER_STATUSES.has(nextStatus)
        ? session.user_id
        : (LEADER_STATUSES.has(nextStatus) ? existing.approved_by_user_id : null);

    await env.DB.prepare(
        `UPDATE requisitions
         SET item_name = ?, vendor = ?, sku = ?, vendor_url_ciphertext = ?, subsystem = ?,
             quantity = ?, unit_price_cents = ?, shipping_tax_cents = ?, total_cents = ?,
             status = ?, receipt_ref_ciphertext = ?, notes_ciphertext = ?,
             approved_by_user_id = ?, encryption_key_version = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ? AND group_id = ?`
    ).bind(
        itemName, vendor, sku, urlCt, subsystem,
        quantity, unitPriceCents, shippingTaxCents, totalCents,
        nextStatus, receiptCt, notesCt, approvedByUserId, activeVersion,
        id, session.group_id
    ).run();

    const refreshed = await fetchById(env, id, session.group_id);
    return json({ ok: true, id, item: refreshed ? await formatRow(refreshed, keysByVersion) : null });
}

async function handleDelete(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const id = Number(url.searchParams.get('id'));
    if (!Number.isInteger(id) || id <= 0) return json({ error: 'Invalid id.' }, { status: 400 });

    const existing = await fetchById(env, id, session.group_id);
    if (!existing) return json({ error: 'Requisition item not found.' }, { status: 404 });

    const isOwner = Number(existing.requester_user_id) === Number(session.user_id);
    const isAdmin = session.role === 'ADMIN';
    if (!isOwner && !isAdmin) {
        return json({ error: 'Only the requester or an Admin can delete this item.' }, { status: 403 });
    }

    await env.DB.prepare(`DELETE FROM requisitions WHERE id = ? AND group_id = ?`).bind(id, session.group_id).run();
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
        if (method === 'GET') return await handleGet(request, env, url);
        if (method === 'POST') return await handlePost(request, env);
        if (method === 'PUT' || method === 'PATCH') return await handleUpdate(request, env);
        if (method === 'DELETE') return await handleDelete(request, env, url);
        return json({ error: 'Method not allowed.' }, { status: 405, headers: { Allow: 'GET, POST, PUT, PATCH, DELETE' } });
    } catch (err) {
        return mapDbError(err);
    }
}
