// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/frc-config
// File: functions/api/frc-config.js
// Per-team encrypted TBA API key & simple JSON config (no Cloudflare secrets
// file needed for TBA). Strictly isolated by group_id.
// Plaintext API keys are NEVER returned to the client.
// ============================================================================

import {
    json,
    methodNotAllowed,
    readJson,
    mapDbError,
    checkRuntimeConfig,
    getAesKeys,
    encryptField,
    ensureModuleTables,
    requireAuth,
    writeAuditLog
} from '../_lib/shared.js';

function maskKey(key) {
    const clean = String(key || '').trim();
    if (clean.length < 10) return '****';
    return `${clean.slice(0, 4)}...${clean.slice(-4)}`;
}

function buildConfigResponse(env, row, role) {
    const hasTeamKey = Boolean(row?.tba_api_key_ciphertext);
    const hasServerKey = Boolean(env?.TBA_API_KEY && String(env.TBA_API_KEY).trim());
    return {
        configured: hasTeamKey || hasServerKey,
        key_source: hasTeamKey ? 'team' : (hasServerKey ? 'server' : 'none'),
        key_hint: hasTeamKey ? (row.tba_key_hint || '****') : '',
        default_year: Number(row?.default_year || new Date().getUTCFullYear()),
        updated_at: row?.updated_at || null,
        is_admin: role === 'ADMIN'
    };
}

async function handleGet(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const row = await env.DB.prepare(
        `SELECT tba_api_key_ciphertext, tba_key_hint, default_year, updated_at
         FROM team_frc_config WHERE group_id = ?`
    ).bind(session.group_id).first();

    return json(buildConfigResponse(env, row, session.role));
}

async function handlePost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;
    if (session.role !== 'ADMIN') {
        return json({ error: 'Only team ADMINs can update the team FRC API config.' }, { status: 403 });
    }

    const parsed = await readJson(request, 16_384);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    let raw = parsed.data;
    if (typeof raw.json_config === 'string' && raw.json_config.trim()) {
        try {
            const inner = JSON.parse(raw.json_config);
            if (!inner || typeof inner !== 'object' || Array.isArray(inner)) {
                return json({ error: 'JSON config must be a JSON object.' }, { status: 400 });
            }
            raw = { ...raw, ...inner };
        } catch {
            return json({ error: 'Invalid JSON in simple JSON config.' }, { status: 400 });
        }
    }

    const tbaKey = String(raw.tba_api_key ?? raw.tbaKey ?? '').trim().slice(0, 200);
    const hasYearInput = raw.default_year !== undefined && raw.default_year !== '' || raw.year !== undefined && raw.year !== '';

    const existing = await env.DB.prepare(
        `SELECT tba_api_key_ciphertext, tba_key_hint, default_year, encryption_key_version
         FROM team_frc_config WHERE group_id = ?`
    ).bind(session.group_id).first();

    let defaultYear = Number(existing?.default_year || new Date().getUTCFullYear());
    if (hasYearInput) {
        const yearNum = Number(raw.default_year ?? raw.year);
        if (!Number.isInteger(yearNum) || yearNum < 2002 || yearNum > 2100) {
            return json({ error: 'default_year must be an integer between 2002 and 2100.' }, { status: 400 });
        }
        defaultYear = yearNum;
    }

    let keyCt = existing?.tba_api_key_ciphertext || null;
    let keyHint = existing?.tba_key_hint || '';
    let keyVersion = Number(existing?.encryption_key_version || 1);

    if (tbaKey) {
        if (tbaKey.length < 16) {
            return json({ error: 'TBA API key looks too short.' }, { status: 400 });
        }
        const { activeVersion, activeAesKey } = await getAesKeys(env);
        keyCt = await encryptField(tbaKey, activeAesKey, {
            keyVersion: activeVersion,
            aad: `frc_config:${session.group_id}`
        });
        keyHint = maskKey(tbaKey);
        keyVersion = activeVersion;
    }

    if (!keyCt && !hasYearInput) {
        return json({ error: 'Provide a TBA API key or valid default_year.' }, { status: 400 });
    }

    await env.DB.prepare(
        `INSERT INTO team_frc_config (
            group_id, tba_api_key_ciphertext, tba_key_hint, default_year,
            updated_by_user_id, encryption_key_version, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
         ON CONFLICT(group_id) DO UPDATE SET
            tba_api_key_ciphertext = excluded.tba_api_key_ciphertext,
            tba_key_hint = excluded.tba_key_hint,
            default_year = excluded.default_year,
            updated_by_user_id = excluded.updated_by_user_id,
            encryption_key_version = excluded.encryption_key_version,
            updated_at = excluded.updated_at`
    ).bind(session.group_id, keyCt, keyHint, defaultYear, session.user_id, keyVersion).run();

    await writeAuditLog(
        env,
        session,
        'frc_config_updated',
        `@${session.username} updated TBA config (year ${defaultYear}${tbaKey ? ', key rotated' : ''}).`
    );

    const updated = await env.DB.prepare(
        `SELECT tba_api_key_ciphertext, tba_key_hint, default_year, updated_at
         FROM team_frc_config WHERE group_id = ?`
    ).bind(session.group_id).first();

    return json({ ok: true, ...buildConfigResponse(env, updated, session.role) });
}

async function handleDelete(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;
    if (session.role !== 'ADMIN') {
        return json({ error: 'Only team ADMINs can remove the team FRC API config.' }, { status: 403 });
    }

    await env.DB.prepare(`DELETE FROM team_frc_config WHERE group_id = ?`).bind(session.group_id).run();
    await writeAuditLog(env, session, 'frc_config_deleted', `@${session.username} removed the team TBA API key.`);

    return json({ ok: true, ...buildConfigResponse(env, null, session.role) });
}

export async function onRequest({ request, env }) {
    const missing = checkRuntimeConfig(env);
    if (missing.length > 0) {
        return json({ error: `Server is not fully configured. Missing ${missing.join(', ')}.` }, { status: 503 });
    }
    const method = request.method.toUpperCase();
    try {
        await ensureModuleTables(env, 'frc_config');
        if (method === 'GET') return await handleGet(request, env);
        if (method === 'POST') return await handlePost(request, env);
        if (method === 'DELETE') return await handleDelete(request, env);
        return methodNotAllowed('GET, POST, DELETE');
    } catch (err) {
        return mapDbError(err, 'FRC Config API');
    }
}
