// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/inventory
// File: functions/api/inventory.js
// Parts, tools & battery fleet tracking with low-stock indicators, tool
// checkout/check-in, and one-click receiving from approved Requisitions.
// Notes encrypted at rest (AAD: inv:<group_id>).
// ============================================================================

import {
    json,
    methodNotAllowed,
    readJson,
    mapDbError,
    cleanString,
    strictInt,
    checkRuntimeConfig,
    getAesKeys,
    encryptField,
    tryDecryptField,
    resolveUsername,
    ensureModuleTables,
    requireAuth
} from '../_lib/shared.js';

const ALLOWED_CATEGORIES = new Set(['PART', 'TOOL', 'BATTERY', 'ELECTRONICS', 'SAFETY', 'OTHER']);
const ALLOWED_STATUSES = new Set(['AVAILABLE', 'CHECKED_OUT', 'CHARGING', 'LOW_STOCK', 'MAINTENANCE']);

function invAad(groupId) {
    return `inv:${groupId}`;
}

async function fetchItemById(env, id, groupId) {
    return env.DB.prepare(
        `SELECT i.*,
                uc.username AS checkout_username, uc.username_ciphertext AS checkout_ct,
                uu.username AS updated_username, uu.username_ciphertext AS updated_ct
         FROM team_inventory i
         LEFT JOIN users uc ON uc.id = i.checked_out_by_user_id
         JOIN users uu ON uu.id = i.updated_by_user_id
         WHERE i.id = ? AND i.group_id = ?`
    ).bind(id, groupId).first();
}

async function formatItemRow(row, keysByVersion) {
    const aad = invAad(row.group_id);
    const [notes, checkedOutBy, updatedBy] = await Promise.all([
        tryDecryptField(row.notes_ciphertext, keysByVersion, aad, ''),
        row.checked_out_by_user_id
            ? resolveUsername(row.group_id, row.checkout_username, row.checkout_ct, keysByVersion)
            : Promise.resolve(''),
        resolveUsername(row.group_id, row.updated_username, row.updated_ct, keysByVersion)
    ]);
    const qty = Number(row.quantity || 0);
    const minQty = Number(row.min_quantity || 0);
    const isLowStock = minQty > 0 && qty <= minQty;
    return {
        id: row.id,
        item_name: row.item_name,
        category: row.category,
        sku: row.sku || '',
        location: row.location || '',
        quantity: qty,
        min_quantity: minQty,
        is_low_stock: isLowStock,
        status: row.status,
        checked_out_by_user_id: row.checked_out_by_user_id || null,
        checked_out_by_username: checkedOutBy,
        voltage_mv: row.voltage_mv === null || row.voltage_mv === undefined ? null : Number(row.voltage_mv),
        notes,
        updated_by_username: updatedBy,
        created_at: row.created_at,
        updated_at: row.updated_at
    };
}

async function handleGet(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const categoryFilter = String(url.searchParams.get('category') || '').trim().toUpperCase();
    const q = String(url.searchParams.get('q') || '').trim().toLowerCase().slice(0, 80);

    const { results } = await env.DB.prepare(
        `SELECT i.*,
                uc.username AS checkout_username, uc.username_ciphertext AS checkout_ct,
                uu.username AS updated_username, uu.username_ciphertext AS updated_ct
         FROM team_inventory i
         LEFT JOIN users uc ON uc.id = i.checked_out_by_user_id
         JOIN users uu ON uu.id = i.updated_by_user_id
         WHERE i.group_id = ?
         ORDER BY i.category ASC, i.item_name COLLATE NOCASE ASC
         LIMIT 400`
    ).bind(session.group_id).all();

    const { keysByVersion } = await getAesKeys(env);
    const allItems = await Promise.all((results || []).map((r) => formatItemRow(r, keysByVersion)));

    const summary = {
        total: allItems.length,
        low_stock: allItems.filter((i) => i.is_low_stock || i.status === 'LOW_STOCK').length,
        checked_out: allItems.filter((i) => i.status === 'CHECKED_OUT').length,
        charging: allItems.filter((i) => i.status === 'CHARGING').length,
        batteries: allItems.filter((i) => i.category === 'BATTERY').length
    };

    let items = allItems;
    if (categoryFilter && categoryFilter !== 'ALL' && ALLOWED_CATEGORIES.has(categoryFilter)) {
        items = items.filter((i) => i.category === categoryFilter);
    }
    if (q) {
        items = items.filter((i) =>
            `${i.item_name} ${i.sku} ${i.location} ${i.notes} ${i.checked_out_by_username}`.toLowerCase().includes(q)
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
    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    const aad = invAad(session.group_id);

    if (String(d.action || '').trim() === 'receive_from_requisition') {
        if (!['CAPTAIN', 'ADMIN'].includes(session.role)) {
            return json({ error: 'Only Team Captains and Admins can receive requisitions into inventory.' }, { status: 403 });
        }
        await ensureModuleTables(env, 'requisitions');
        const reqId = Number(d.requisition_id);
        if (!Number.isInteger(reqId) || reqId <= 0) {
            return json({ error: 'Valid requisition_id is required.' }, { status: 400 });
        }
        const reqRow = await env.DB.prepare(
            `SELECT * FROM requisitions WHERE id = ? AND group_id = ?`
        ).bind(reqId, session.group_id).first();
        if (!reqRow) return json({ error: 'Requisition not found.' }, { status: 404 });
        if (reqRow.status !== 'RECEIVED') {
            return json({ error: 'Only RECEIVED requisitions can be moved into inventory.' }, { status: 400 });
        }
        if (reqRow.imported_to_inventory_at) {
            return json({ error: 'This requisition has already been moved into inventory.' }, { status: 409 });
        }

        const claim = await env.DB.prepare(
            `UPDATE requisitions
             SET imported_to_inventory_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = ? AND group_id = ? AND status = 'RECEIVED' AND imported_to_inventory_at IS NULL`
        ).bind(reqId, session.group_id).run();
        if (!claim.meta?.changes) {
            return json({ error: 'This requisition has already been moved into inventory.' }, { status: 409 });
        }

        const cat = reqRow.subsystem === 'TOOLS'
            ? 'TOOL'
            : (reqRow.subsystem === 'ELECTRICAL' ? 'ELECTRONICS' : 'PART');
        const noteText = `Received from Requisition #${reqRow.id}${reqRow.vendor ? ` (${reqRow.vendor})` : ''}`;
        const notesCt = await encryptField(noteText, activeAesKey, { keyVersion: activeVersion, aad });

        let ins;
        try {
            ins = await env.DB.prepare(
                `INSERT INTO team_inventory (
                    group_id, item_name, category, sku, location, quantity, min_quantity,
                    status, notes_ciphertext, updated_by_user_id, encryption_key_version
                 ) VALUES (?, ?, ?, ?, ?, ?, 0, 'AVAILABLE', ?, ?, ?)`
            ).bind(
                session.group_id, reqRow.item_name.slice(0, 120), cat, (reqRow.sku || '').slice(0, 64),
                cleanString(d.location, 80), Number(reqRow.quantity || 1), notesCt, session.user_id, activeVersion
            ).run();
        } catch (err) {
            await env.DB.prepare(
                `UPDATE requisitions SET imported_to_inventory_at = NULL WHERE id = ? AND group_id = ?`
            ).bind(reqId, session.group_id).run().catch(() => {});
            throw err;
        }
        const id = Number(ins.meta?.last_row_id);
        const row = await fetchItemById(env, id, session.group_id);
        return json({ ok: true, id, item: row ? await formatItemRow(row, keysByVersion) : null }, { status: 201 });
    }

    const itemName = cleanString(d.item_name, 120);
    if (!itemName) return json({ error: 'Item name is required.' }, { status: 400 });
    const category = String(d.category || 'PART').trim().toUpperCase();
    if (!ALLOWED_CATEGORIES.has(category)) return json({ error: 'Invalid category.' }, { status: 400 });
    const sku = cleanString(d.sku, 64);
    const location = cleanString(d.location, 80);
    const quantity = strictInt(d.quantity, 0, 100_000, 1);
    const minQuantity = strictInt(d.min_quantity, 0, 100_000, 0);
    if (quantity === null || minQuantity === null) {
        return json({ error: 'Quantities must be non-negative integers.' }, { status: 400 });
    }
    const status = String(d.status || (minQuantity > 0 && quantity <= minQuantity ? 'LOW_STOCK' : 'AVAILABLE')).trim().toUpperCase();
    if (!ALLOWED_STATUSES.has(status)) return json({ error: 'Invalid status.' }, { status: 400 });

    let voltageMv = null;
    if (d.voltage_mv !== undefined && d.voltage_mv !== null && d.voltage_mv !== '') {
        voltageMv = strictInt(d.voltage_mv, 0, 50_000);
        if (voltageMv === null) return json({ error: 'voltage_mv must be 0–50000.' }, { status: 400 });
    } else if (d.voltage !== undefined && d.voltage !== null && d.voltage !== '') {
        const v = Number(d.voltage);
        if (!Number.isFinite(v) || v < 0 || v > 50) return json({ error: 'voltage must be 0–50 V.' }, { status: 400 });
        voltageMv = Math.round(v * 1000);
    }

    const notes = cleanString(d.notes, 600);
    const notesCt = notes ? await encryptField(notes, activeAesKey, { keyVersion: activeVersion, aad }) : null;
    const checkedOutBy = status === 'CHECKED_OUT' ? session.user_id : null;

    const ins = await env.DB.prepare(
        `INSERT INTO team_inventory (
            group_id, item_name, category, sku, location, quantity, min_quantity,
            status, checked_out_by_user_id, voltage_mv, notes_ciphertext,
            updated_by_user_id, encryption_key_version
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(
        session.group_id, itemName, category, sku, location, quantity, minQuantity,
        status, checkedOutBy, voltageMv, notesCt, session.user_id, activeVersion
    ).run();

    const id = Number(ins.meta?.last_row_id);
    const row = await fetchItemById(env, id, session.group_id);
    return json({ ok: true, id, item: row ? await formatItemRow(row, keysByVersion) : null }, { status: 201 });
}

async function handleUpdate(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, 16_384);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });
    const d = parsed.data;

    const id = Number(d.id);
    if (!Number.isInteger(id) || id <= 0) return json({ error: 'Valid item id is required.' }, { status: 400 });

    const existing = await fetchItemById(env, id, session.group_id);
    if (!existing) return json({ error: 'Inventory item not found.' }, { status: 404 });

    const action = String(d.action || '').trim();
    const { activeVersion, activeAesKey, keysByVersion } = await getAesKeys(env);
    const aad = invAad(session.group_id);

    let itemName = existing.item_name;
    let category = existing.category;
    let sku = existing.sku || '';
    let location = existing.location || '';
    let quantity = Number(existing.quantity || 0);
    let minQuantity = Number(existing.min_quantity || 0);
    let status = existing.status;
    let checkedOutBy = existing.checked_out_by_user_id || null;
    let voltageMv = existing.voltage_mv === null || existing.voltage_mv === undefined ? null : Number(existing.voltage_mv);
    let notesCt = existing.notes_ciphertext;
    let keyVer = existing.encryption_key_version;

    if (action === 'checkout') {
        if (
            existing.status === 'CHECKED_OUT' &&
            existing.checked_out_by_user_id &&
            Number(existing.checked_out_by_user_id) !== Number(session.user_id) &&
            !['CAPTAIN', 'ADMIN'].includes(session.role)
        ) {
            return json({ error: 'This item is already checked out by another teammate.' }, { status: 409 });
        }
        status = 'CHECKED_OUT';
        checkedOutBy = session.user_id;
    } else if (action === 'checkin') {
        status = minQuantity > 0 && quantity <= minQuantity ? 'LOW_STOCK' : 'AVAILABLE';
        checkedOutBy = null;
        if (d.voltage_mv !== undefined && d.voltage_mv !== null && d.voltage_mv !== '') {
            const vm = strictInt(d.voltage_mv, 0, 50_000);
            if (vm === null) return json({ error: 'voltage_mv must be 0–50000.' }, { status: 400 });
            voltageMv = vm;
        } else if (d.voltage !== undefined && d.voltage !== null && d.voltage !== '') {
            const v = Number(d.voltage);
            if (!Number.isFinite(v) || v < 0 || v > 50) {
                return json({ error: 'voltage must be 0–50 V.' }, { status: 400 });
            }
            voltageMv = Math.round(v * 1000);
        }
    } else if (d.delta !== undefined) {
        const delta = strictInt(d.delta, -10_000, 10_000);
        if (delta === null) return json({ error: 'Invalid quantity delta.' }, { status: 400 });
        await env.DB.prepare(
            `UPDATE team_inventory
             SET quantity = MAX(0, MIN(100000, quantity + ?)),
                 status = CASE
                     WHEN status = 'AVAILABLE' AND min_quantity > 0 AND MAX(0, MIN(100000, quantity + ?)) <= min_quantity THEN 'LOW_STOCK'
                     WHEN status = 'LOW_STOCK' AND (min_quantity = 0 OR MAX(0, MIN(100000, quantity + ?)) > min_quantity) THEN 'AVAILABLE'
                     ELSE status
                 END,
                 updated_by_user_id = ?,
                 updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = ? AND group_id = ?`
        ).bind(delta, delta, delta, session.user_id, id, session.group_id).run();
        const refreshed = await fetchItemById(env, id, session.group_id);
        return json({ ok: true, id, item: refreshed ? await formatItemRow(refreshed, keysByVersion) : null });
    } else {
        if (d.item_name !== undefined) {
            itemName = cleanString(d.item_name, 120);
            if (!itemName) return json({ error: 'Item name is required.' }, { status: 400 });
        }
        if (d.category !== undefined) {
            category = String(d.category).trim().toUpperCase();
            if (!ALLOWED_CATEGORIES.has(category)) return json({ error: 'Invalid category.' }, { status: 400 });
        }
        if (d.sku !== undefined) sku = cleanString(d.sku, 64);
        if (d.location !== undefined) location = cleanString(d.location, 80);
        if (d.quantity !== undefined) {
            const q = strictInt(d.quantity, 0, 100_000);
            if (q === null) return json({ error: 'Invalid quantity.' }, { status: 400 });
            quantity = q;
        }
        if (d.min_quantity !== undefined) {
            const mq = strictInt(d.min_quantity, 0, 100_000);
            if (mq === null) return json({ error: 'Invalid min_quantity.' }, { status: 400 });
            minQuantity = mq;
        }
        if (d.status !== undefined) {
            status = String(d.status).trim().toUpperCase();
            if (!ALLOWED_STATUSES.has(status)) return json({ error: 'Invalid status.' }, { status: 400 });
            if (status === 'CHECKED_OUT' && !checkedOutBy) checkedOutBy = session.user_id;
            if (status !== 'CHECKED_OUT') checkedOutBy = null;
        }
        if (d.voltage_mv !== undefined) {
            if (d.voltage_mv === null || d.voltage_mv === '') voltageMv = null;
            else {
                const vm = strictInt(d.voltage_mv, 0, 50_000);
                if (vm === null) return json({ error: 'voltage_mv must be 0–50000.' }, { status: 400 });
                voltageMv = vm;
            }
        } else if (d.voltage !== undefined) {
            if (d.voltage === null || d.voltage === '') voltageMv = null;
            else {
                const v = Number(d.voltage);
                if (!Number.isFinite(v) || v < 0 || v > 50) return json({ error: 'voltage must be 0–50 V.' }, { status: 400 });
                voltageMv = Math.round(v * 1000);
            }
        }
        if (d.notes !== undefined) {
            const cleanNotes = cleanString(d.notes, 600);
            notesCt = cleanNotes ? await encryptField(cleanNotes, activeAesKey, { keyVersion: activeVersion, aad }) : null;
            keyVer = activeVersion;
        }
    }

    await env.DB.prepare(
        `UPDATE team_inventory
         SET item_name = ?, category = ?, sku = ?, location = ?, quantity = ?, min_quantity = ?,
             status = ?, checked_out_by_user_id = ?, voltage_mv = ?, notes_ciphertext = ?,
             updated_by_user_id = ?, encryption_key_version = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ? AND group_id = ?`
    ).bind(
        itemName, category, sku, location, quantity, minQuantity,
        status, checkedOutBy, voltageMv, notesCt,
        session.user_id, keyVer, id, session.group_id
    ).run();

    const refreshed = await fetchItemById(env, id, session.group_id);
    return json({ ok: true, id, item: refreshed ? await formatItemRow(refreshed, keysByVersion) : null });
}

async function handleDelete(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;
    if (!['CAPTAIN', 'ADMIN'].includes(session.role)) {
        return json({ error: 'Only CAPTAINs and ADMINs can delete inventory items.' }, { status: 403 });
    }
    const id = Number(url.searchParams.get('id'));
    if (!Number.isInteger(id) || id <= 0) return json({ error: 'Invalid item id.' }, { status: 400 });

    const res = await env.DB.prepare(
        `DELETE FROM team_inventory WHERE id = ? AND group_id = ?`
    ).bind(id, session.group_id).run();
    if (!res.meta?.changes) return json({ error: 'Inventory item not found.' }, { status: 404 });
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
        await ensureModuleTables(env, 'inventory');
        if (method === 'GET') return await handleGet(request, env, url);
        if (method === 'POST') return await handlePost(request, env);
        if (method === 'PUT' || method === 'PATCH') return await handleUpdate(request, env);
        if (method === 'DELETE') return await handleDelete(request, env, url);
        return methodNotAllowed('GET, POST, PUT, PATCH, DELETE');
    } catch (err) {
        return mapDbError(err, 'Inventory API');
    }
}
