// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/requisitions
// File: functions/api/requisitions.js
// Group-isolated FTC Requisition Sheet & Budget Ledger with encrypted vendor
// links/receipts/notes, integer-cents cost math, SQL rollups, team budget
// tracking, and strictly enforced role-gated approval lifecycle.
// ============================================================================

import {
    json,
    methodNotAllowed,
    readJson,
    mapDbError,
    cleanString,
    strictInt,
    sanitizeHttpUrl,
    checkRuntimeConfig,
    getAesKeys,
    encryptField,
    tryDecryptField,
    resolveUsername,
    ensureModuleTables,
    requireAuth,
    writeAuditLog
} from '../_lib/shared.js';

const ALLOWED_SUBSYSTEMS = new Set([
    'GENERAL', 'DRIVETRAIN', 'INTAKE', 'OUTTAKE', 'AUTO', 'ELECTRICAL', 'TOOLS', 'OUTREACH'
]);
const ALLOWED_STATUSES = new Set(['DRAFT', 'REQUESTED', 'APPROVED', 'REJECTED', 'RECEIVED']);
const LEADER_STATUSES = new Set(['APPROVED', 'REJECTED', 'RECEIVED']);
const EDITABLE_MEMBER_STATUSES = new Set(['DRAFT', 'REQUESTED']);

function parseDollarsToCents(val) {
    if (val === undefined || val === null || val === '') return 0;
    const n = typeof val === 'number' ? val : Number(String(val).replace(/[$,\s]/g, ''));
    if (!Number.isFinite(n) || n < 0 || n > 1_000_000) return null;
    return Math.round(n * 100);
}

function reqAad(groupId, requesterUserId) {
    return `req:${groupId}:${requesterUserId}`;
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
        requester_user_id: row.requester_user_id,
        requester_username: requesterUsername,
        approved_by_username: approvedByUsername,
        imported_to_inventory_at: row.imported_to_inventory_at || null,
        created_at: row.created_at,
        updated_at: row.updated_at
    };
}

async function computeSqlSummary(env, groupId) {
    const summary = {
        draft_cents: 0,
        requested_cents: 0,
        approved_cents: 0,
        received_cents: 0,
        rejected_cents: 0,
        committed_cents: 0,
        budget_cents: 0,
        remaining_cents: 0,
        count: 0
    };
    const [{ results }, teamRow] = await Promise.all([
        env.DB.prepare(
            `SELECT status, COUNT(*) AS cnt, COALESCE(SUM(total_cents), 0) AS total
             FROM requisitions WHERE group_id = ? GROUP BY status`
        ).bind(groupId).all(),
        env.DB.prepare(`SELECT COALESCE(budget_cents, 0) AS budget_cents FROM teams WHERE id = ?`).bind(groupId).first()
    ]);

    for (const r of results || []) {
        const total = Number(r.total || 0);
        summary.count += Number(r.cnt || 0);
        if (r.status === 'DRAFT') summary.draft_cents = total;
        else if (r.status === 'REQUESTED') summary.requested_cents = total;
        else if (r.status === 'APPROVED') summary.approved_cents = total;
        else if (r.status === 'RECEIVED') summary.received_cents = total;
        else if (r.status === 'REJECTED') summary.rejected_cents = total;
    }
    summary.committed_cents = summary.requested_cents + summary.approved_cents + summary.received_cents;
    summary.budget_cents = Number(teamRow?.budget_cents || 0);
    summary.remaining_cents = Math.max(0, summary.budget_cents - summary.committed_cents);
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
    const subsystemFilter = String(url.searchParams.get('subsystem') || '').trim().toUpperCase();
    const q = String(url.searchParams.get('q') || '').trim().toLowerCase().slice(0, 80);

    const clauses = ['r.group_id = ?'];
    const params = [session.group_id];
    if (statusFilter && statusFilter !== 'ALL' && ALLOWED_STATUSES.has(statusFilter)) {
        clauses.push('r.status = ?');
        params.push(statusFilter);
    }
    if (subsystemFilter && subsystemFilter !== 'ALL' && ALLOWED_SUBSYSTEMS.has(subsystemFilter)) {
        clauses.push('r.subsystem = ?');
        params.push(subsystemFilter);
    }

    const [{ results }, summary] = await Promise.all([
        env.DB.prepare(
            `SELECT r.*,
                    ur.username AS requester_username, ur.username_ciphertext AS requester_username_ct,
                    ua.username AS approver_username, ua.username_ciphertext AS approver_username_ct
             FROM requisitions r
             JOIN users ur ON ur.id = r.requester_user_id
             LEFT JOIN users ua ON ua.id = r.approved_by_user_id
             WHERE ${clauses.join(' AND ')}
             ORDER BY r.updated_at DESC, r.id DESC
             LIMIT 300`
        ).bind(...params).all(),
        computeSqlSummary(env, session.group_id)
    ]);

    const { keysByVersion } = await getAesKeys(env);
    let items = await Promise.all((results || []).map((row) => formatRow(row, keysByVersion)));
    if (q) {
        items = items.filter((it) =>
            `${it.item_name} ${it.vendor} ${it.sku} ${it.notes} ${it.requester_username} ${it.receipt_ref}`.toLowerCase().includes(q)
        );
    }

    return json({ items, summary });
}

async function handlePost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, 16_384);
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

    const status = String(d.status || 'DRAFT').trim().toUpperCase();
    if (!ALLOWED_STATUSES.has(status)) return json({ error: 'Invalid status.' }, { status: 400 });
    const isLeader = ['CAPTAIN', 'ADMIN'].includes(session.role);
    if (LEADER_STATUSES.has(status) && !isLeader) {
        return json({ error: 'Only Team Captains and Admins can create pre-approved, rejected, or received orders.' }, { status: 403 });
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

    const parsed = await readJson(request, 16_384);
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

    // Strict RBAC: non-leaders may ONLY edit their own DRAFT/REQUESTED requisitions
    // and can only keep/transition them between DRAFT and REQUESTED.
    if (!isLeader) {
        if (!isOwner) {
            return json({ error: 'Only the requester or a Captain/Admin can edit this requisition.' }, { status: 403 });
        }
        if (!EDITABLE_MEMBER_STATUSES.has(existing.status)) {
            return json({ error: 'Approved, rejected, or received requisitions are locked. Ask a Captain or Admin to update.' }, { status: 403 });
        }
        if (!EDITABLE_MEMBER_STATUSES.has(nextStatus)) {
            return json({ error: 'Only Team Captains and Admins can approve, reject, or mark orders received.' }, { status: 403 });
        }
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

    // Preserve existing encrypted columns and key version if untouched; re-encrypt changed fields cleanly
    let keyVersion = existing.encryption_key_version;
    let urlCt = existing.vendor_url_ciphertext;
    if (d.vendor_url !== undefined) {
        const cleanUrl = sanitizeHttpUrl(d.vendor_url);
        urlCt = cleanUrl ? await encryptField(cleanUrl, activeAesKey, { keyVersion: activeVersion, aad }) : null;
        if (urlCt) keyVersion = activeVersion;
    }
    let receiptCt = existing.receipt_ref_ciphertext;
    if (d.receipt_ref !== undefined) {
        const cleanRec = cleanString(d.receipt_ref, 300);
        receiptCt = cleanRec ? await encryptField(cleanRec, activeAesKey, { keyVersion: activeVersion, aad }) : null;
        if (receiptCt) keyVersion = activeVersion;
    }
    let notesCt = existing.notes_ciphertext;
    if (d.notes !== undefined) {
        const cleanNotes = cleanString(d.notes, 1000);
        notesCt = cleanNotes ? await encryptField(cleanNotes, activeAesKey, { keyVersion: activeVersion, aad }) : null;
        if (notesCt) keyVersion = activeVersion;
    }

    const costChanged = Number(quantity) !== Number(existing.quantity) ||
        Number(unitPriceCents) !== Number(existing.unit_price_cents) ||
        Number(shippingTaxCents) !== Number(existing.shipping_tax_cents);
    const leaderModifiedFinalized = LEADER_STATUSES.has(nextStatus) && (nextStatus !== existing.status || costChanged);
    const approvedByUserId = leaderModifiedFinalized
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
        nextStatus, receiptCt, notesCt, approvedByUserId, keyVersion,
        id, session.group_id
    ).run();

    if (leaderModifiedFinalized) {
        const auditAction = nextStatus !== existing.status ? `requisition_${nextStatus.toLowerCase()}` : 'requisition_adjusted';
        await writeAuditLog(
            env,
            session,
            auditAction,
            `@${session.username} updated requisition #${id} ("${itemName}") — ${nextStatus}, $${(totalCents / 100).toFixed(2)}.`
        );
    }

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
    if (!isAdmin) {
        if (!isOwner) {
            return json({ error: 'Only the requester or an Admin can delete this item.' }, { status: 403 });
        }
        if (!EDITABLE_MEMBER_STATUSES.has(existing.status)) {
            return json({ error: 'Only an Admin can delete approved, rejected, or received requisitions.' }, { status: 403 });
        }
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
        await ensureModuleTables(env, 'requisitions');
        if (method === 'GET') return await handleGet(request, env, url);
        if (method === 'POST') return await handlePost(request, env);
        if (method === 'PUT' || method === 'PATCH') return await handleUpdate(request, env);
        if (method === 'DELETE') return await handleDelete(request, env, url);
        return methodNotAllowed('GET, POST, PUT, PATCH, DELETE');
    } catch (err) {
        return mapDbError(err, 'Requisitions API');
    }
}
