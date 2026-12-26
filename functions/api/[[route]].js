// File: functions/api/[[route]].js
// Consolidated API backend: /api/me, /api/messages, /api/scouting.
// Uses shared module ../_lib/shared.js for crypto, validation, DB-backed
// sessions, idempotent zero-data-loss migrations, and audit logging.
// Unmatched routes pass through cleanly to their own files via next().

import {
    json,
    methodNotAllowed,
    readJson,
    mapDbError,
    cleanString,
    isValidTeamId,
    isValidUsername,
    normalizeChannelName,
    strictInt,
    strictBit,
    safeJsonParse,
    safeJsonObject,
    normalizeGroqModel,
    decodeNotebookBody,
    MIN_PASSWORD_LEN,
    LEGACY_MIN_PASSWORD_LEN,
    MAX_PASSWORD_LEN,
    CHALLENGE_TTL_SECONDS,
    checkRuntimeConfig,
    getCryptoKeys,
    getAesKeys,
    hashPassword,
    verifyPassword,
    timingSafeEqual,
    computeEmailBlindIndex,
    computeUsernameBlindIndex,
    computeJoinCodeBlindIndex,
    encryptField,
    tryDecryptField,
    encryptUsername,
    resolveUsername,
    signToken,
    verifyToken,
    ensureCoreSchema,
    ensureModuleTables,
    backfillEncryptedUsernames,
    readSessionHeader,
    createSessionToken,
    revokeSessionToken,
    revokeUserSessions,
    getSession,
    requireAuth,
    requireRole,
    writeAuditLog
} from '../_lib/shared.js';

// ============================================================================
// 1. CONSTANTS
// ============================================================================
const ALLOWED_SCOPES = new Set(['group', 'captain', 'public']);
const ALLOWED_REACTION_CODES = new Set(['CHECK', 'FIRE', 'WRENCH', 'BOLT', 'EYES']);
const ALLOWED_ALLIANCES = new Set(['RED 1', 'RED 2', 'BLUE 1', 'BLUE 2']);
const ALLOWED_OUTCOMES = new Set(['WIN', 'LOSS', 'TIE']);
const CLIENT_UUID_REGEX = /^[A-Za-z0-9_-]{8,64}$/;

const DEFAULT_CHANNELS = [
    { name: '#general', description: 'ALL TEAM' },
    { name: '#pit-crew', description: 'HARDWARE' },
    { name: '#drive-team', description: 'STRATEGY' },
    { name: '#programming', description: 'CODE & AUTO' },
    { name: '#cad-build', description: 'DESIGN' },
    { name: '#scouting-intel', description: 'MATCH DATA' }
];
const DEFAULT_CHANNEL_NAMES = new Set(DEFAULT_CHANNELS.map((c) => c.name.toLowerCase()));

const DUMMY_HASH =
    'v1$pbkdf2-sha256$100000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

function messageAad(row) {
    return `msg:${row.group_id}:${row.scope}:${row.channel}:${row.author_username}`;
}

async function createChallengeToken(user, hmacKey) {
    return signToken(
        {
            typ: '2fa_challenge',
            uid: user.id,
            gid: user.group_id,
            enroll: !user.second_password_hash,
            exp: Math.floor(Date.now() / 1000) + CHALLENGE_TTL_SECONDS
        },
        hmacKey
    );
}

async function verifyChallengeToken(token, hmacKey) {
    return verifyToken(token, hmacKey, '2fa_challenge');
}

// ============================================================================
// 2. /api/me (2FA Auth, Registration, Profile, Passwords, Sessions & Roles)
// ============================================================================
async function fetchRoster(env, groupId) {
    const { results } = await env.DB.prepare(
        `SELECT id, username, username_ciphertext, role,
                COALESCE(subteam, '') AS subteam,
                COALESCE(title, '') AS title,
                COALESCE(is_active, 1) AS is_active,
                created_at
         FROM users
         WHERE group_id = ?
         ORDER BY COALESCE(is_active, 1) DESC,
                  CASE role WHEN 'ADMIN' THEN 0 WHEN 'CAPTAIN' THEN 1 ELSE 2 END,
                  id ASC`
    )
        .bind(groupId)
        .all();
    const { keysByVersion } = await getAesKeys(env);
    const rows = await Promise.all(
        (results || []).map(async (r) => ({
            id: r.id,
            username: await resolveUsername(groupId, r.username, r.username_ciphertext, keysByVersion),
            role: r.role,
            subteam: r.subteam || '',
            title: r.title || '',
            is_active: Number(r.is_active) === 1,
            created_at: r.created_at
        }))
    );
    const roleRank = { ADMIN: 0, CAPTAIN: 1, MEMBER: 2 };
    rows.sort((a, b) =>
        (b.is_active ? 1 : 0) - (a.is_active ? 1 : 0) ||
        (roleRank[a.role] ?? 9) - (roleRank[b.role] ?? 9) ||
        a.username.localeCompare(b.username)
    );
    return rows;
}

function publicUser(user) {
    return {
        id: user.id ?? user.user_id,
        group_id: user.group_id,
        username: user.username,
        role: user.role,
        subteam: user.subteam || '',
        title: user.title || '',
        is_active: user.is_active === undefined ? true : Boolean(user.is_active),
        has_second_password: Boolean(user.has_second_password ?? user.second_password_hash)
    };
}

async function fetchTeamSummary(env, groupId) {
    const teamRow = await env.DB.prepare(
        `SELECT id, name,
                COALESCE(budget_cents, 0) AS budget_cents,
                COALESCE(registration_locked, 0) AS registration_locked,
                (join_code_blind_index IS NOT NULL) AS has_join_code
         FROM teams WHERE id = ?`
    ).bind(groupId).first();

    return teamRow
        ? {
            id: teamRow.id,
            name: teamRow.name,
            budget_cents: Number(teamRow.budget_cents || 0),
            registration_locked: Number(teamRow.registration_locked) === 1,
            has_join_code: Boolean(teamRow.has_join_code)
        }
        : { id: groupId, name: `Team ${groupId}`, budget_cents: 0, registration_locked: false, has_join_code: false };
}

async function handleMeGet(request, env) {
    const session = await getSession(request, env);
    if (!session) {
        return json({ authenticated: false, registered: false });
    }

    const [roster, team, sessCountRow] = await Promise.all([
        fetchRoster(env, session.group_id),
        fetchTeamSummary(env, session.group_id),
        env.DB.prepare(
            `SELECT COUNT(*) AS cnt FROM sessions
             WHERE user_id = ? AND revoked_at IS NULL
               AND expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')`
        ).bind(session.user_id).first()
    ]);

    return json({
        authenticated: true,
        registered: true,
        user: publicUser(session),
        team,
        roster,
        active_sessions_count: Number(sessCountRow?.cnt || 1)
    });
}

async function findTargetMember(env, groupId, data, hmacKey) {
    if (data.targetUserId !== undefined && data.targetUserId !== null && data.targetUserId !== '') {
        const uid = Number(data.targetUserId);
        if (!Number.isInteger(uid) || uid <= 0) return null;
        return env.DB.prepare(
            `SELECT id, role, username, username_ciphertext, COALESCE(is_active, 1) AS is_active
             FROM users WHERE id = ? AND group_id = ?`
        ).bind(uid, groupId).first();
    }
    const targetUsername = String(data.targetUsername || '').trim();
    if (!isValidUsername(targetUsername)) return null;
    const targetBidx = await computeUsernameBlindIndex(groupId, targetUsername, hmacKey);
    let target = await env.DB.prepare(
        `SELECT id, role, username, username_ciphertext, COALESCE(is_active, 1) AS is_active
         FROM users WHERE group_id = ? AND username_blind_index = ?`
    ).bind(groupId, targetBidx).first();
    if (!target) {
        target = await env.DB.prepare(
            `SELECT id, role, username, username_ciphertext, COALESCE(is_active, 1) AS is_active
             FROM users WHERE group_id = ? AND username_blind_index IS NULL AND LOWER(username) = LOWER(?)`
        ).bind(groupId, targetUsername).first();
    }
    return target;
}

async function handleMePost(request, env) {
    const parsed = await readJson(request, 8192);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const step = String(parsed.data.step || '').trim();

    if (step === 'register') {
        const groupId = String(parsed.data.groupId || '').trim().toUpperCase();
        const username = String(parsed.data.username || '').trim();
        const password = parsed.data.password;
        const secondPassword = parsed.data.secondPassword;
        const rawGroupCode = String(parsed.data.groupCode || '').trim();
        const deviceLabel = cleanString(parsed.data.deviceLabel || '', 60);

        if (!isValidTeamId(groupId)) {
            return json({ error: 'Group Code must be 2–20 letters, numbers, _, or -.' }, { status: 400 });
        }
        if (!isValidUsername(username)) {
            return json({ error: 'Username must be 3–24 letters, numbers, _, or -.' }, { status: 400 });
        }
        if (typeof password !== 'string' || password.length < MIN_PASSWORD_LEN || password.length > MAX_PASSWORD_LEN) {
            return json(
                { error: `Primary password must be ${MIN_PASSWORD_LEN}–${MAX_PASSWORD_LEN} characters.` },
                { status: 400 }
            );
        }
        if (
            typeof secondPassword !== 'string' ||
            secondPassword.length < MIN_PASSWORD_LEN ||
            secondPassword.length > MAX_PASSWORD_LEN
        ) {
            return json(
                { error: `2FA second password must be ${MIN_PASSWORD_LEN}–${MAX_PASSWORD_LEN} characters.` },
                { status: 400 }
            );
        }
        if (secondPassword === password) {
            return json({ error: '2FA second password must differ from your primary password.' }, { status: 400 });
        }

        const { activeVersion, activeAesKey, hmacKey } = await getCryptoKeys(env);
        const syntheticEmail = `${username.toLowerCase()}@${groupId.toLowerCase()}.local`;
        const emailBlindIndex = await computeEmailBlindIndex(syntheticEmail, hmacKey);
        const usernameBlindIndex = await computeUsernameBlindIndex(groupId, username, hmacKey);

        const existing = await env.DB.prepare(
            `SELECT id FROM users
             WHERE email_blind_index = ?
                OR (group_id = ? AND username_blind_index = ?)
                OR (group_id = ? AND username_blind_index IS NULL AND LOWER(username) = LOWER(?))`
        )
            .bind(emailBlindIndex, groupId, usernameBlindIndex, groupId, username)
            .first();
        if (existing) {
            return json({ error: 'That username is already registered in this group.' }, { status: 409 });
        }

        const countRow = await env.DB.prepare(`SELECT COUNT(*) AS count FROM users WHERE group_id = ?`)
            .bind(groupId)
            .first();
        const isFirstMember = (countRow?.count || 0) === 0;

        // Validate Group Join Code BEFORE creating or modifying any team row (no orphan teams).
        let teamRow = await env.DB.prepare(
            `SELECT id, join_code_blind_index, COALESCE(registration_locked, 0) AS registration_locked
             FROM teams WHERE id = ?`
        ).bind(groupId).first();

        if (!isFirstMember && Number(teamRow?.registration_locked) === 1) {
            return json({ error: 'Registration for this team is currently paused by an ADMIN.' }, { status: 403 });
        }

        let newJoinCodeCt = null;
        let newJoinCodeBidx = null;
        if (isFirstMember) {
            if (rawGroupCode.length < 4 || rawGroupCode.length > 40) {
                return json(
                    { error: 'As the first member claiming this group (ADMIN), set a Group Join Code (4–40 characters) for teammates to join.' },
                    { status: 400 }
                );
            }
            newJoinCodeCt = await encryptField(rawGroupCode, activeAesKey, {
                keyVersion: activeVersion,
                aad: `team:${groupId}:join_code`
            });
            newJoinCodeBidx = await computeJoinCodeBlindIndex(groupId, rawGroupCode, hmacKey);
        } else if (teamRow?.join_code_blind_index) {
            if (!rawGroupCode) {
                return json(
                    { error: 'This group is protected. Enter the Group Join Code set by your team ADMIN.' },
                    { status: 403 }
                );
            }
            const suppliedBidx = await computeJoinCodeBlindIndex(groupId, rawGroupCode, hmacKey);
            if (!timingSafeEqual(suppliedBidx, String(teamRow.join_code_blind_index))) {
                return json({ error: 'Invalid Group Join Code for this group.' }, { status: 403 });
            }
        }

        if (!teamRow) {
            await env.DB.prepare(`INSERT OR IGNORE INTO teams (id, name) VALUES (?, ?)`)
                .bind(groupId, `Team ${groupId}`)
                .run();
        }
        if (isFirstMember && newJoinCodeCt && newJoinCodeBidx) {
            const claimRes = await env.DB.prepare(
                `UPDATE teams SET join_code_ciphertext = ?, join_code_blind_index = ?
                 WHERE id = ? AND join_code_blind_index IS NULL`
            ).bind(newJoinCodeCt, newJoinCodeBidx, groupId).run();
            if (Number(claimRes.meta?.changes || 0) === 0) {
                return json(
                    { error: 'This group was just claimed by another ADMIN. Refresh and register using the Group Join Code.' },
                    { status: 409 }
                );
            }
        }

        const encryptedEmail = await encryptField(syntheticEmail, activeAesKey, {
            keyVersion: activeVersion,
            aad: `user:${groupId}:email`
        });
        const { ciphertext: encryptedUsername } = await encryptUsername(
            groupId,
            username,
            activeAesKey,
            hmacKey,
            activeVersion
        );
        const [passwordHash, secondPasswordHash] = await Promise.all([
            hashPassword(password),
            hashPassword(secondPassword)
        ]);
        const opaquePlaceholder = `enc_${crypto.randomUUID().slice(0, 12)}`;
        let role = isFirstMember ? 'ADMIN' : 'MEMBER';

        try {
            const result = await env.DB.prepare(
                `INSERT INTO users (
                    group_id, email_ciphertext, email_blind_index,
                    username, username_ciphertext, username_blind_index,
                    password_hash, second_password_hash, role, is_active, encryption_key_version
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`
            )
                .bind(
                    groupId,
                    encryptedEmail,
                    emailBlindIndex,
                    opaquePlaceholder,
                    encryptedUsername,
                    usernameBlindIndex,
                    passwordHash,
                    secondPasswordHash,
                    role,
                    activeVersion
                )
                .run();

            const userId = Number(result.meta?.last_row_id);
            if (!Number.isInteger(userId) || userId <= 0) {
                return json({ error: 'Account insert did not return a valid user ID.' }, { status: 500 });
            }

            // Guard against concurrent first-member race: never let an unverified racer bypass the join code.
            if (isFirstMember) {
                const earlier = await env.DB.prepare(
                    `SELECT id FROM users WHERE group_id = ? AND id < ? LIMIT 1`
                ).bind(groupId, userId).first();
                if (earlier) {
                    await env.DB.prepare(`DELETE FROM users WHERE id = ? AND group_id = ?`)
                        .bind(userId, groupId)
                        .run();
                    return json(
                        { error: 'This group was just claimed by another ADMIN. Register again using the Group Join Code.' },
                        { status: 409 }
                    );
                }
            }

            const user = {
                id: userId,
                group_id: groupId,
                username,
                role,
                subteam: '',
                title: '',
                is_active: true,
                has_second_password: true
            };
            const [token, team, roster] = await Promise.all([
                createSessionToken(env, user, deviceLabel),
                fetchTeamSummary(env, user.group_id),
                fetchRoster(env, user.group_id)
            ]);
            return json({ authenticated: true, registered: true, token, user, team, roster }, { status: 201 });
        } catch (err) {
            return mapDbError(err, 'Registration');
        }
    }

    if (step === 'login_step1') {
        const groupId = String(parsed.data.groupId || '').trim().toUpperCase();
        const username = String(parsed.data.username || '').trim();
        const password = parsed.data.password;

        if (
            !isValidTeamId(groupId) ||
            !isValidUsername(username) ||
            typeof password !== 'string' ||
            password.length < LEGACY_MIN_PASSWORD_LEN ||
            password.length > MAX_PASSWORD_LEN
        ) {
            return json({ error: 'Invalid Group Code, username, or password.' }, { status: 401 });
        }

        const { activeVersion, activeAesKey, hmacKey, keysByVersion } = await getCryptoKeys(env);
        const usernameBlindIndex = await computeUsernameBlindIndex(groupId, username, hmacKey);

        let user = await env.DB.prepare(
            `SELECT id, group_id, username, username_ciphertext, username_blind_index,
                    role, password_hash, second_password_hash,
                    COALESCE(is_active, 1) AS is_active
             FROM users
             WHERE group_id = ? AND username_blind_index = ?`
        )
            .bind(groupId, usernameBlindIndex)
            .first();

        // Fallback for ANY legacy account whose username_blind_index hasn't been backfilled yet
        let matchedLegacyPlain = false;
        if (!user) {
            user = await env.DB.prepare(
                `SELECT id, group_id, username, username_ciphertext, username_blind_index,
                        role, password_hash, second_password_hash,
                        COALESCE(is_active, 1) AS is_active
                 FROM users
                 WHERE group_id = ? AND username_blind_index IS NULL AND LOWER(username) = LOWER(?)`
            )
                .bind(groupId, username)
                .first();
            if (user) matchedLegacyPlain = true;
        }

        const valid = await verifyPassword(password, user ? user.password_hash : DUMMY_HASH);
        if (!user || !valid) {
            return json({ error: 'Invalid Group Code, username, or password.' }, { status: 401 });
        }
        if (Number(user.is_active) !== 1) {
            return json({ error: 'Your account has been deactivated by a team ADMIN.' }, { status: 403 });
        }

        if (matchedLegacyPlain) {
            try {
                const { ciphertext, blindIndex } = await encryptUsername(groupId, user.username, activeAesKey, hmacKey, activeVersion);
                await env.DB.prepare(
                    `UPDATE users
                     SET username = ?, username_ciphertext = ?, username_blind_index = ?,
                         updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
                     WHERE id = ? AND username_blind_index IS NULL`
                ).bind(`enc_${user.id}`, ciphertext, blindIndex, user.id).run();
                user.username_ciphertext = ciphertext;
                user.username_blind_index = blindIndex;
            } catch {
                // Non-fatal; allow login to continue
            }
        }

        const resolvedUsername = await resolveUsername(user.group_id, user.username, user.username_ciphertext, keysByVersion);
        const challengeToken = await createChallengeToken(user, hmacKey);

        return json({
            requires2FA: true,
            challengeToken,
            groupId: user.group_id,
            username: resolvedUsername,
            needs2FAEnrollment: !user.second_password_hash
        });
    }

    if (step === 'login_step2') {
        const challengeToken = parsed.data.challengeToken;
        const secondPassword = parsed.data.secondPassword;
        const deviceLabel = cleanString(parsed.data.deviceLabel || '', 60);

        if (
            typeof secondPassword !== 'string' ||
            secondPassword.length < LEGACY_MIN_PASSWORD_LEN ||
            secondPassword.length > MAX_PASSWORD_LEN
        ) {
            return json({ error: 'Invalid 2FA security password.' }, { status: 400 });
        }

        const { hmacKey, keysByVersion } = await getCryptoKeys(env);
        const challenge = await verifyChallengeToken(challengeToken, hmacKey);
        if (!challenge) {
            return json({ error: '2FA session expired. Please sign in again.', code: 'CHALLENGE_EXPIRED' }, { status: 401 });
        }

        const user = await env.DB.prepare(
            `SELECT id, group_id, username, username_ciphertext, role,
                    COALESCE(subteam, '') AS subteam, COALESCE(title, '') AS title,
                    COALESCE(is_active, 1) AS is_active,
                    password_hash, second_password_hash
             FROM users
             WHERE id = ? AND group_id = ?`
        )
            .bind(challenge.uid, challenge.gid)
            .first();

        if (!user) {
            return json({ error: 'Account no longer exists.' }, { status: 401 });
        }
        if (Number(user.is_active) !== 1) {
            return json({ error: 'Your account has been deactivated by a team ADMIN.' }, { status: 403 });
        }

        if (!user.second_password_hash) {
            if (secondPassword.length < MIN_PASSWORD_LEN) {
                return json(
                    { error: `2FA second password must be ${MIN_PASSWORD_LEN}–${MAX_PASSWORD_LEN} characters.` },
                    { status: 400 }
                );
            }
            const sameAsPrimary = await verifyPassword(secondPassword, user.password_hash);
            if (sameAsPrimary) {
                return json(
                    { error: '2FA second password must differ from your primary password.' },
                    { status: 400 }
                );
            }
            const newSecondHash = await hashPassword(secondPassword);
            const upd = await env.DB.prepare(
                `UPDATE users
                 SET second_password_hash = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
                 WHERE id = ? AND (second_password_hash IS NULL OR second_password_hash = '')`
            )
                .bind(newSecondHash, user.id)
                .run();
            if (!upd.meta?.changes) {
                return json({ error: '2FA session expired. Please sign in again.', code: 'CHALLENGE_EXPIRED' }, { status: 401 });
            }
        } else {
            const secondValid = await verifyPassword(secondPassword, user.second_password_hash);
            if (!secondValid) {
                return json({ error: 'Invalid 2FA security password.' }, { status: 401 });
            }
        }

        const [resolvedUsername, token, team, roster] = await Promise.all([
            resolveUsername(user.group_id, user.username, user.username_ciphertext, keysByVersion),
            createSessionToken(env, user, deviceLabel),
            fetchTeamSummary(env, user.group_id),
            fetchRoster(env, user.group_id)
        ]);
        return json({
            authenticated: true,
            registered: true,
            token,
            user: publicUser({ ...user, username: resolvedUsername, has_second_password: true }),
            team,
            roster
        });
    }

    if (step === 'logout') {
        await revokeSessionToken(env, readSessionHeader(request));
        return json({ ok: true, authenticated: false });
    }

    if (step === 'update_profile') {
        const { session, response } = await requireAuth(request, env);
        if (response) return response;
        const subteam = cleanString(parsed.data.subteam ?? '', 40);
        const title = cleanString(parsed.data.title ?? '', 60);
        await env.DB.prepare(
            `UPDATE users SET subteam = ?, title = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = ? AND group_id = ?`
        ).bind(subteam, title, session.user_id, session.group_id).run();
        const roster = await fetchRoster(env, session.group_id);
        return json({ ok: true, user: publicUser({ ...session, subteam, title }), roster });
    }

    if (step === 'change_password') {
        const { session, response } = await requireAuth(request, env);
        if (response) return response;
        const currentPassword = parsed.data.currentPassword;
        const newPassword = parsed.data.newPassword;
        if (typeof currentPassword !== 'string' || currentPassword.length < LEGACY_MIN_PASSWORD_LEN) {
            return json({ error: 'Enter your current primary password.' }, { status: 400 });
        }
        if (typeof newPassword !== 'string' || newPassword.length < MIN_PASSWORD_LEN || newPassword.length > MAX_PASSWORD_LEN) {
            return json({ error: `New primary password must be ${MIN_PASSWORD_LEN}–${MAX_PASSWORD_LEN} characters.` }, { status: 400 });
        }
        const row = await env.DB.prepare(
            `SELECT password_hash, second_password_hash FROM users WHERE id = ? AND group_id = ?`
        ).bind(session.user_id, session.group_id).first();
        if (!row || !(await verifyPassword(currentPassword, row.password_hash))) {
            return json({ error: 'Current primary password is incorrect.' }, { status: 403 });
        }
        if (row.second_password_hash && await verifyPassword(newPassword, row.second_password_hash)) {
            return json({ error: 'New primary password must differ from your 2FA second password.' }, { status: 400 });
        }
        const newHash = await hashPassword(newPassword);
        await env.DB.prepare(
            `UPDATE users SET password_hash = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ? AND group_id = ?`
        ).bind(newHash, session.user_id, session.group_id).run();
        await revokeUserSessions(env, session.user_id, session.session_id);
        await writeAuditLog(env, session, 'password_changed', `@${session.username} updated their primary password and revoked other sessions.`);
        return json({ ok: true, message: 'Primary password updated. Other devices have been signed out.' });
    }

    if (step === 'change_2fa_password') {
        const { session, response } = await requireAuth(request, env);
        if (response) return response;
        const currentPassword = parsed.data.currentPassword;
        const currentSecondPassword = parsed.data.currentSecondPassword;
        const newSecondPassword = parsed.data.newSecondPassword;
        if (typeof currentPassword !== 'string' || currentPassword.length < LEGACY_MIN_PASSWORD_LEN) {
            return json({ error: 'Enter your current primary password.' }, { status: 400 });
        }
        if (typeof newSecondPassword !== 'string' || newSecondPassword.length < MIN_PASSWORD_LEN || newSecondPassword.length > MAX_PASSWORD_LEN) {
            return json({ error: `New 2FA password must be ${MIN_PASSWORD_LEN}–${MAX_PASSWORD_LEN} characters.` }, { status: 400 });
        }
        const row = await env.DB.prepare(
            `SELECT password_hash, second_password_hash FROM users WHERE id = ? AND group_id = ?`
        ).bind(session.user_id, session.group_id).first();
        if (!row || !(await verifyPassword(currentPassword, row.password_hash))) {
            return json({ error: 'Current primary password is incorrect.' }, { status: 403 });
        }
        if (row.second_password_hash && (typeof currentSecondPassword !== 'string' || !(await verifyPassword(currentSecondPassword, row.second_password_hash)))) {
            return json({ error: 'Current 2FA security password is incorrect.' }, { status: 403 });
        }
        if (await verifyPassword(newSecondPassword, row.password_hash)) {
            return json({ error: 'New 2FA password must differ from your primary password.' }, { status: 400 });
        }
        const newSecondHash = await hashPassword(newSecondPassword);
        await env.DB.prepare(
            `UPDATE users SET second_password_hash = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ? AND group_id = ?`
        ).bind(newSecondHash, session.user_id, session.group_id).run();
        await writeAuditLog(env, session, '2fa_password_changed', `@${session.username} updated their 2FA security password.`);
        return json({ ok: true, message: '2FA security password updated.' });
    }

    if (step === 'list_sessions') {
        const { session, response } = await requireAuth(request, env);
        if (response) return response;
        const { results } = await env.DB.prepare(
            `SELECT id, COALESCE(device_label, '') AS device_label, created_at, expires_at, COALESCE(last_used_at, created_at) AS last_used_at
             FROM sessions
             WHERE user_id = ? AND group_id = ? AND revoked_at IS NULL
               AND expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             ORDER BY created_at DESC`
        ).bind(session.user_id, session.group_id).all();
        const sessions = (results || []).map((s) => ({
            id: s.id,
            device_label: s.device_label || 'Browser session',
            created_at: s.created_at,
            last_used_at: s.last_used_at || s.created_at,
            expires_at: s.expires_at,
            is_current: s.id === session.session_id
        }));
        return json({ ok: true, sessions });
    }

    if (step === 'revoke_session') {
        const { session, response } = await requireAuth(request, env);
        if (response) return response;
        const sid = String(parsed.data.sessionId || '').trim();
        if (!sid) return json({ error: 'sessionId is required.' }, { status: 400 });
        await env.DB.prepare(
            `UPDATE sessions SET revoked_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = ? AND user_id = ? AND group_id = ? AND revoked_at IS NULL`
        ).bind(sid, session.user_id, session.group_id).run();
        return json({ ok: true, revoked_id: sid });
    }

    if (step === 'revoke_other_sessions') {
        const { session, response } = await requireAuth(request, env);
        if (response) return response;
        await revokeUserSessions(env, session.user_id, session.session_id);
        await writeAuditLog(env, session, 'sessions_revoked', `@${session.username} signed out all other devices.`);
        return json({ ok: true, message: 'All other active sessions have been signed out.' });
    }

    if (step === 'get_join_code') {
        const { session, response } = await requireRole(request, env, ['ADMIN']);
        if (response) return response;
        const team = await env.DB.prepare(
            `SELECT join_code_ciphertext, join_code_blind_index, COALESCE(registration_locked, 0) AS registration_locked
             FROM teams WHERE id = ?`
        ).bind(session.group_id).first();
        const { keysByVersion } = await getCryptoKeys(env);
        let joinCode = '';
        if (team?.join_code_ciphertext) {
            joinCode = await tryDecryptField(
                team.join_code_ciphertext,
                keysByVersion,
                `team:${session.group_id}:join_code`,
                '',
                { passthroughPlaintext: false }
            );
        }
        return json({
            ok: true,
            has_join_code: Boolean(team?.join_code_blind_index),
            join_code: joinCode,
            registration_locked: Number(team?.registration_locked) === 1
        });
    }

    if (step === 'set_join_code') {
        const { session, response } = await requireRole(request, env, ['ADMIN']);
        if (response) return response;
        const hasCode = parsed.data.joinCode !== undefined && String(parsed.data.joinCode).trim() !== '';
        const hasLock = typeof parsed.data.registration_locked === 'boolean';
        if (!hasCode && !hasLock) {
            return json({ error: 'Provide a new joinCode (4–40 chars) or registration_locked setting.' }, { status: 400 });
        }
        if (hasCode) {
            const rawCode = String(parsed.data.joinCode).trim();
            if (rawCode.length < 4 || rawCode.length > 40) {
                return json({ error: 'Group Join Code must be 4–40 characters.' }, { status: 400 });
            }
            const { activeVersion, activeAesKey, hmacKey } = await getCryptoKeys(env);
            const ct = await encryptField(rawCode, activeAesKey, {
                keyVersion: activeVersion,
                aad: `team:${session.group_id}:join_code`
            });
            const bidx = await computeJoinCodeBlindIndex(session.group_id, rawCode, hmacKey);
            await env.DB.prepare(
                `UPDATE teams SET join_code_ciphertext = ?, join_code_blind_index = ? WHERE id = ?`
            ).bind(ct, bidx, session.group_id).run();
            await writeAuditLog(env, session, 'join_code_rotated', `@${session.username} updated the team Group Join Code.`);
        }
        if (hasLock) {
            await env.DB.prepare(
                `UPDATE teams SET registration_locked = ? WHERE id = ?`
            ).bind(parsed.data.registration_locked ? 1 : 0, session.group_id).run();
            await writeAuditLog(
                env,
                session,
                'registration_lock_changed',
                `@${session.username} ${parsed.data.registration_locked ? 'paused' : 're-opened'} new member registration.`
            );
        }
        const team = await env.DB.prepare(
            `SELECT (join_code_blind_index IS NOT NULL) AS has_join_code, COALESCE(registration_locked, 0) AS registration_locked
             FROM teams WHERE id = ?`
        ).bind(session.group_id).first();
        return json({
            ok: true,
            has_join_code: Boolean(team?.has_join_code),
            registration_locked: Number(team?.registration_locked) === 1
        });
    }

    if (step === 'set_member_profile') {
        const { session, response } = await requireRole(request, env, ['ADMIN', 'CAPTAIN']);
        if (response) return response;
        const { hmacKey, keysByVersion } = await getCryptoKeys(env);
        const target = await findTargetMember(env, session.group_id, parsed.data, hmacKey);
        if (!target) return json({ error: 'Operator not found in your group.' }, { status: 404 });
        const subteam = cleanString(parsed.data.subteam ?? '', 40);
        const title = cleanString(parsed.data.title ?? '', 60);
        await env.DB.prepare(
            `UPDATE users SET subteam = ?, title = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = ? AND group_id = ?`
        ).bind(subteam, title, target.id, session.group_id).run();
        const tName = await resolveUsername(session.group_id, target.username, target.username_ciphertext, keysByVersion);
        await writeAuditLog(env, session, 'member_profile_updated', `@${session.username} updated @${tName}'s profile (${subteam || 'none'} / ${title || 'none'}).`);
        const roster = await fetchRoster(env, session.group_id);
        return json({ ok: true, roster });
    }

    if (step === 'set_role') {
        const { session, response } = await requireRole(request, env, ['ADMIN']);
        if (response) return response;
        const nextRole = String(parsed.data.role || '').trim().toUpperCase();
        if (!['ADMIN', 'CAPTAIN', 'MEMBER'].includes(nextRole)) {
            return json({ error: 'Role must be ADMIN, CAPTAIN, or MEMBER.' }, { status: 400 });
        }

        const { hmacKey, keysByVersion } = await getCryptoKeys(env);
        const target = await findTargetMember(env, session.group_id, parsed.data, hmacKey);
        if (!target) return json({ error: 'Operator not found in your group.' }, { status: 404 });

        if (target.role === 'ADMIN' && nextRole !== 'ADMIN') {
            const adminCount = await env.DB.prepare(
                `SELECT COUNT(*) AS count FROM users WHERE group_id = ? AND role = 'ADMIN' AND COALESCE(is_active, 1) = 1`
            ).bind(session.group_id).first();
            if ((adminCount?.count || 0) <= 1) {
                return json({ error: 'Cannot demote the last active ADMIN in the group.' }, { status: 403 });
            }
        }

        await env.DB.prepare(
            `UPDATE users SET role = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = ? AND group_id = ?`
        ).bind(nextRole, target.id, session.group_id).run();

        const tName = await resolveUsername(session.group_id, target.username, target.username_ciphertext, keysByVersion);
        await writeAuditLog(env, session, 'role_changed', `@${session.username} changed @${tName} from ${target.role} to ${nextRole}.`);

        const roster = await fetchRoster(env, session.group_id);
        return json({ ok: true, roster });
    }

    if (step === 'deactivate_member' || step === 'reactivate_member') {
        const { session, response } = await requireRole(request, env, ['ADMIN']);
        if (response) return response;
        const { hmacKey, keysByVersion } = await getCryptoKeys(env);
        const target = await findTargetMember(env, session.group_id, parsed.data, hmacKey);
        if (!target) return json({ error: 'Operator not found in your group.' }, { status: 404 });

        const deactivate = step === 'deactivate_member';
        if (deactivate) {
            if (Number(target.id) === Number(session.user_id)) {
                return json({ error: 'You cannot deactivate your own account.' }, { status: 403 });
            }
            if (target.role === 'ADMIN') {
                const adminCount = await env.DB.prepare(
                    `SELECT COUNT(*) AS count FROM users WHERE group_id = ? AND role = 'ADMIN' AND COALESCE(is_active, 1) = 1`
                ).bind(session.group_id).first();
                if ((adminCount?.count || 0) <= 1) {
                    return json({ error: 'Cannot deactivate the last active ADMIN.' }, { status: 403 });
                }
            }
        }

        await env.DB.prepare(
            `UPDATE users SET is_active = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = ? AND group_id = ?`
        ).bind(deactivate ? 0 : 1, target.id, session.group_id).run();

        if (deactivate) {
            await revokeUserSessions(env, target.id);
        }

        const tName = await resolveUsername(session.group_id, target.username, target.username_ciphertext, keysByVersion);
        await writeAuditLog(env, session, deactivate ? 'member_deactivated' : 'member_reactivated', `@${session.username} ${deactivate ? 'deactivated' : 'reactivated'} @${tName}.`);

        const roster = await fetchRoster(env, session.group_id);
        return json({ ok: true, roster });
    }

    if (step === 'reset_member_2fa') {
        const { session, response } = await requireRole(request, env, ['ADMIN']);
        if (response) return response;
        const { hmacKey, keysByVersion } = await getCryptoKeys(env);
        const target = await findTargetMember(env, session.group_id, parsed.data, hmacKey);
        if (!target) return json({ error: 'Operator not found in your group.' }, { status: 404 });
        if (Number(target.id) === Number(session.user_id)) {
            return json({ error: 'Use Change 2FA Password in Account Security to update your own 2FA.' }, { status: 400 });
        }

        await env.DB.prepare(
            `UPDATE users SET second_password_hash = NULL, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = ? AND group_id = ?`
        ).bind(target.id, session.group_id).run();
        await revokeUserSessions(env, target.id);

        const tName = await resolveUsername(session.group_id, target.username, target.username_ciphertext, keysByVersion);
        await writeAuditLog(env, session, 'member_2fa_reset', `@${session.username} reset 2FA for @${tName} (must re-enroll on next sign-in).`);
        return json({ ok: true, message: `2FA reset for @${tName}. They will enroll a new 2FA password on next login.` });
    }

    return json({ error: 'Unsupported auth action.' }, { status: 400 });
}

// ============================================================================
// 3. /api/messages (Channels, Chat, Edit, Polls, Reactions, Pins, @groq)
// ============================================================================
async function fetchMergedChannels(env, groupId) {
    const { results } = await env.DB.prepare(
        `SELECT name, description FROM chat_channels WHERE group_id = ? ORDER BY name ASC`
    )
        .bind(groupId)
        .all();

    const byName = new Map();
    for (const ch of DEFAULT_CHANNELS) {
        byName.set(ch.name.toLowerCase(), { ...ch, is_default: true });
    }
    for (const row of results || []) {
        const key = String(row.name || '').toLowerCase();
        if (key && !byName.has(key)) {
            byName.set(key, { name: row.name, description: row.description || 'SUBTEAM', is_default: false });
        }
    }
    return Array.from(byName.values());
}

function sanitizePollInput(poll) {
    if (!poll) return null;
    if (typeof poll !== 'object') return { error: 'Invalid poll format.' };
    const question = cleanString(poll.question, 140);
    if (!question) return { error: 'Poll question is required.' };
    if (!Array.isArray(poll.options) || poll.options.length < 2 || poll.options.length > 6) {
        return { error: 'Poll must contain between 2 and 6 options.' };
    }
    const options = [];
    for (const opt of poll.options) {
        const label = cleanString(typeof opt === 'string' ? opt : opt?.label, 60);
        if (!label) return { error: 'Poll options cannot be empty.' };
        options.push({ label, voters: [] });
    }
    return { value: { question, options } };
}

function buildMemberKey(session) {
    return `${String(session.group_id).toUpperCase()}:${session.username.toLowerCase()}`;
}

function normalizePollOutput(raw) {
    const poll = safeJsonParse(raw, null);
    if (!poll || typeof poll !== 'object' || typeof poll.question !== 'string' || !Array.isArray(poll.options)) {
        return '';
    }
    if (
        poll.options.length < 2 ||
        poll.options.length > 6 ||
        !poll.options.every((o) => o && typeof o.label === 'string')
    ) {
        return '';
    }
    const options = poll.options.map((o) => ({
        label: o.label.slice(0, 60),
        voters: Array.isArray(o.voters) ? o.voters.filter((v) => typeof v === 'string') : []
    }));
    return JSON.stringify({ question: poll.question.slice(0, 140), options });
}

async function fetchAccessibleMessage(env, id, session) {
    const msg = await env.DB.prepare(
        `SELECT m.id, m.group_id, m.scope, m.channel, m.author_user_id,
                u.username AS author_username, u.username_ciphertext AS author_username_ct,
                u.role AS author_role,
                m.body_ciphertext AS body, m.is_pinned, m.reactions_json,
                m.poll_ciphertext AS poll_json, m.edited_at, COALESCE(m.is_ai_message, 0) AS is_ai_message
         FROM messages m
         JOIN users u ON u.id = m.author_user_id
         WHERE m.id = ?`
    )
        .bind(id)
        .first();

    if (!msg) return null;
    if (msg.scope !== 'public' && msg.group_id !== session.group_id) return null;
    const { keysByVersion } = await getCryptoKeys(env);
    msg.author_username = await resolveUsername(msg.group_id, msg.author_username, msg.author_username_ct, keysByVersion);
    return msg;
}

async function handleMessagesGet(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const scope = url.searchParams.get('scope') || 'group';
    if (!ALLOWED_SCOPES.has(scope)) {
        return json({ error: 'Invalid message scope.' }, { status: 400 });
    }

    const channels = await fetchMergedChannels(env, session.group_id);
    let rows;

    if (scope === 'group') {
        const channel = normalizeChannelName(url.searchParams.get('channel') || '#general');
        if (!channel) return json({ error: 'Invalid channel name.' }, { status: 400 });

        const res = await env.DB.prepare(
            `SELECT m.id, m.group_id, m.scope, m.channel, m.author_user_id,
                    u.username AS author_username, u.username_ciphertext AS author_username_ct,
                    u.role AS author_role,
                    m.body_ciphertext AS body, m.reply_to_id,
                    m.reply_preview_ciphertext AS reply_preview,
                    m.is_pinned, m.reactions_json,
                    m.poll_ciphertext AS poll_json, m.edited_at, COALESCE(m.is_ai_message, 0) AS is_ai_message, m.created_at
             FROM messages m
             JOIN users u ON u.id = m.author_user_id
             WHERE m.scope = 'group' AND m.group_id = ? AND m.channel = ?
             ORDER BY m.id DESC
             LIMIT 100`
        )
            .bind(session.group_id, channel)
            .all();
        rows = (res.results || []).reverse();
    } else if (scope === 'captain') {
        const res = await env.DB.prepare(
            `SELECT m.id, m.group_id, m.scope, m.channel, m.author_user_id,
                    u.username AS author_username, u.username_ciphertext AS author_username_ct,
                    u.role AS author_role,
                    m.body_ciphertext AS body, m.reply_to_id,
                    m.reply_preview_ciphertext AS reply_preview,
                    m.is_pinned, m.reactions_json,
                    m.poll_ciphertext AS poll_json, m.edited_at, COALESCE(m.is_ai_message, 0) AS is_ai_message, m.created_at
             FROM messages m
             JOIN users u ON u.id = m.author_user_id
             WHERE m.scope = 'captain' AND m.group_id = ?
             ORDER BY m.id DESC
             LIMIT 100`
        )
            .bind(session.group_id)
            .all();
        rows = res.results || [];
    } else {
        const res = await env.DB.prepare(
            `SELECT m.id, m.group_id, m.scope, m.channel, m.author_user_id,
                    u.username AS author_username, u.username_ciphertext AS author_username_ct,
                    u.role AS author_role,
                    m.body_ciphertext AS body, m.reply_to_id,
                    m.reply_preview_ciphertext AS reply_preview,
                    m.is_pinned, m.reactions_json,
                    m.poll_ciphertext AS poll_json, m.edited_at, COALESCE(m.is_ai_message, 0) AS is_ai_message, m.created_at
             FROM messages m
             JOIN users u ON u.id = m.author_user_id
             WHERE m.scope = 'public'
             ORDER BY m.id DESC
             LIMIT 100`
        ).all();
        rows = (res.results || []).reverse();
    }

    const { keysByVersion } = await getCryptoKeys(env);
    const messages = await Promise.all(
        rows.map(async (row) => {
            const authorUsername = await resolveUsername(
                row.group_id,
                row.author_username,
                row.author_username_ct,
                keysByVersion
            );
            const aad = messageAad({ ...row, author_username: authorUsername });
            const body = await tryDecryptField(row.body, keysByVersion, aad, '[Message unavailable]');
            const replyPreview = await tryDecryptField(row.reply_preview, keysByVersion, aad, '');
            const pollJson = await tryDecryptField(row.poll_json, keysByVersion, aad, '');

            return {
                id: row.id,
                group_id: row.group_id,
                scope: row.scope,
                channel: row.channel,
                author_user_id: row.author_user_id,
                author_username: authorUsername,
                author_role: row.author_role,
                body,
                reply_to_id: row.reply_to_id,
                reply_preview: replyPreview,
                is_pinned: Number(row.is_pinned) === 1 ? 1 : 0,
                reactions_json: JSON.stringify(safeJsonObject(row.reactions_json)),
                poll_json: normalizePollOutput(pollJson),
                edited_at: row.edited_at || null,
                created_at: row.created_at
            };
        })
    );

    return json({ channels, messages });
}

async function handleMessagesPost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, 16_384);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const action = String(parsed.data.action || 'post_message').trim();

    if (action === 'create_channel') {
        const name = normalizeChannelName(parsed.data.name);
        if (!name) {
            return json(
                { error: 'Channel name must be 1–29 letters, numbers, or hyphens after #.' },
                { status: 400 }
            );
        }
        const description = cleanString(parsed.data.description, 40) || 'SUBTEAM';

        try {
            await env.DB.prepare(
                `INSERT OR IGNORE INTO chat_channels (group_id, name, description, created_by_user_id)
                 VALUES (?, ?, ?, ?)`
            )
                .bind(session.group_id, name, description, session.user_id)
                .run();

            const channels = await fetchMergedChannels(env, session.group_id);
            return json({ ok: true, channel: name, channels }, { status: 201 });
        } catch (err) {
            return mapDbError(err, 'Channels');
        }
    }

    if (action === 'delete_channel') {
        if (!['CAPTAIN', 'ADMIN'].includes(session.role)) {
            return json({ error: 'Only Team Captains and Admins can delete custom channels.' }, { status: 403 });
        }
        const name = normalizeChannelName(parsed.data.name);
        if (!name) return json({ error: 'Invalid channel name.' }, { status: 400 });
        if (DEFAULT_CHANNEL_NAMES.has(name.toLowerCase())) {
            return json({ error: 'Default channels cannot be deleted.' }, { status: 400 });
        }
        await env.DB.batch([
            env.DB.prepare(
                `DELETE FROM messages WHERE group_id = ? AND scope = 'group' AND channel = ? COLLATE NOCASE`
            ).bind(session.group_id, name),
            env.DB.prepare(
                `DELETE FROM chat_channels WHERE group_id = ? AND name = ? COLLATE NOCASE`
            ).bind(session.group_id, name)
        ]);
        const channels = await fetchMergedChannels(env, session.group_id);
        await writeAuditLog(env, session, 'channel_deleted', `@${session.username} deleted custom channel ${name}.`);
        return json({ ok: true, deleted_channel: name, channels });
    }

    if (action === 'edit_message') {
        const messageId = Number(parsed.data.messageId);
        if (!Number.isInteger(messageId) || messageId <= 0) {
            return json({ error: 'Invalid messageId.' }, { status: 400 });
        }
        const body = cleanString(parsed.data.body, 2000);
        if (!body) return json({ error: 'Message body cannot be empty.' }, { status: 400 });

        const msg = await fetchAccessibleMessage(env, messageId, session);
        if (!msg) return json({ error: 'Message not found.' }, { status: 404 });
        if (msg.group_id !== session.group_id || Number(msg.author_user_id) !== Number(session.user_id)) {
            return json({ error: 'You can only edit your own messages.' }, { status: 403 });
        }

        const { activeVersion, activeAesKey } = await getCryptoKeys(env);
        const ct = await encryptField(body, activeAesKey, { keyVersion: activeVersion, aad: messageAad(msg) });
        await env.DB.prepare(
            `UPDATE messages
             SET body_ciphertext = ?, encryption_key_version = ?, edited_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = ? AND group_id = ?`
        ).bind(ct, activeVersion, messageId, session.group_id).run();

        return json({ ok: true, id: messageId, body, edited_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z') });
    }

    if (action === 'post_message') {
        const scope = String(parsed.data.scope || 'group');
        if (!ALLOWED_SCOPES.has(scope)) {
            return json({ error: 'Invalid message scope.' }, { status: 400 });
        }
        if (scope === 'captain' && !['CAPTAIN', 'ADMIN'].includes(session.role)) {
            return json({ error: 'Only Team Captains and Admins can post directives.' }, { status: 403 });
        }

        const defaultChannel =
            scope === 'captain'
                ? '#captain-directives'
                : scope === 'public'
                    ? '#public-feed'
                    : '#general';
        const channel = normalizeChannelName(parsed.data.channel || defaultChannel);
        if (!channel) return json({ error: 'Invalid channel name.' }, { status: 400 });

        const body = cleanString(parsed.data.body, 2000);
        const pollCheck = sanitizePollInput(parsed.data.poll);
        if (pollCheck?.error) return json({ error: pollCheck.error }, { status: 400 });
        if (!body && !pollCheck?.value) {
            return json({ error: 'Message body or poll is required.' }, { status: 400 });
        }
        const skipAi = Boolean(parsed.data.skip_ai);

        const { activeVersion, activeAesKey, keysByVersion } = await getCryptoKeys(env);
        const newAad = messageAad({
            group_id: session.group_id,
            scope,
            channel,
            author_username: session.username
        });

        let validReplyToId = null;
        let replyPreviewPlain = '';
        let isReplyToGroq = false;
        let priorAssistantContext = '';

        if (parsed.data.reply_to_id !== undefined && parsed.data.reply_to_id !== null) {
            const replyId = Number(parsed.data.reply_to_id);
            if (!Number.isInteger(replyId) || replyId <= 0) {
                return json({ error: 'Invalid reply_to_id.' }, { status: 400 });
            }
            const target = await fetchAccessibleMessage(env, replyId, session);
            if (target && target.scope === scope && target.channel === channel) {
                const targetBody = await tryDecryptField(
                    target.body,
                    keysByVersion,
                    messageAad(target),
                    ''
                );
                validReplyToId = target.id;
                replyPreviewPlain = `@${target.author_username}: ${targetBody.slice(0, 80)}`;
                if (Number(target.is_ai_message) === 1) {
                    isReplyToGroq = true;
                    priorAssistantContext = targetBody.replace(/^\[GROQ AI\]\s*/, '').slice(0, 500);
                }
            }
        }

        const bodyEncrypted = await encryptField(body, activeAesKey, { keyVersion: activeVersion, aad: newAad });
        const replyPreviewEncrypted = replyPreviewPlain
            ? await encryptField(replyPreviewPlain, activeAesKey, { keyVersion: activeVersion, aad: newAad })
            : '';
        const pollPlain = pollCheck?.value ? JSON.stringify(pollCheck.value) : '';
        const pollEncrypted = pollPlain
            ? await encryptField(pollPlain, activeAesKey, { keyVersion: activeVersion, aad: newAad })
            : '';

        try {
            const result = await env.DB.prepare(
                `INSERT INTO messages (
                    group_id, scope, channel, author_user_id,
                    body_ciphertext, reply_to_id, reply_preview_ciphertext,
                    is_pinned, reactions_json, poll_ciphertext, encryption_key_version
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, '{}', ?, ?)`
            )
                .bind(
                    session.group_id,
                    scope,
                    channel,
                    session.user_id,
                    bodyEncrypted,
                    validReplyToId,
                    replyPreviewEncrypted || null,
                    pollEncrypted || null,
                    activeVersion
                )
                .run();

            const msgId = result.meta?.last_row_id ?? null;

            // @groq in-chat copilot (respects user skip_ai preference & isolates public feed!)
            let groqReply = null;
            if (!skipAi && (/^@groq\b/i.test(body) || isReplyToGroq)) {
                const promptText = body.replace(/^@groq\b[\s,:]*/i, '').trim();
                let replyText = '';
                try {
                    let apiKey = String(env?.GROQ_API_KEY || '').trim();
                    let model = normalizeGroqModel(env?.GROQ_MODEL);
                    try {
                        await ensureModuleTables(env, 'secrets');
                        const sec = await env.DB.prepare(
                            `SELECT groq_api_key_ciphertext, preferred_model FROM team_secrets WHERE group_id = ?`
                        ).bind(session.group_id).first();
                        if (sec?.groq_api_key_ciphertext) {
                            const dec = await tryDecryptField(
                                sec.groq_api_key_ciphertext,
                                keysByVersion,
                                `secret:${session.group_id}:groq`,
                                '',
                                { passthroughPlaintext: false }
                            );
                            if (dec && dec.trim()) apiKey = dec.trim();
                            if (sec.preferred_model) model = normalizeGroqModel(sec.preferred_model);
                        }
                    } catch {
                        // Fall back to server key
                    }

                    if (!apiKey) {
                        replyText = '[GROQ AI] No Groq API key is configured for your team yet. A team ADMIN can add one under Settings.';
                    } else if (!promptText) {
                        replyText = '[GROQ AI] Include a question after @groq (for example: @groq check our TeamCode or look up team 17034 on FTCScout).';
                    } else {
                        const publicTool = {
                            type: 'function',
                            function: {
                                name: 'lookup_ftcscout',
                                description: 'Look up public FTC team profile, quick stats, and season W-L-T record from FTCScout.org.',
                                parameters: {
                                    type: 'object',
                                    properties: {
                                        team_number: { type: 'string', description: 'Numeric FTC team number (e.g. 17034).' }
                                    },
                                    required: ['team_number']
                                }
                            }
                        };

                        // CRITICAL SECURITY: never attach private team tools in scope === 'public'!
                        const groqTools = scope === 'public'
                            ? [publicTool]
                            : [
                                {
                                    type: 'function',
                                    function: {
                                        name: 'list_teamcode',
                                        description: 'List encrypted TeamCode files for this team, or read the latest decrypted content of a specific file by filename.',
                                        parameters: {
                                            type: 'object',
                                            properties: {
                                                filename: { type: 'string', description: 'Optional exact filename to read its decrypted content.' }
                                            }
                                        }
                                    }
                                },
                                {
                                    type: 'function',
                                    function: {
                                        name: 'list_notebooks',
                                        description: 'List and search recent encrypted engineering notebook entries for this team.',
                                        parameters: {
                                            type: 'object',
                                            properties: {
                                                query: { type: 'string', description: 'Optional keyword filter.' }
                                            }
                                        }
                                    }
                                },
                                {
                                    type: 'function',
                                    function: {
                                        name: 'get_pit_layout_and_scouting',
                                        description: 'Read recent FTC match scouting logs and pit strategy stats for this team.',
                                        parameters: {
                                            type: 'object',
                                            properties: {
                                                team_number: { type: 'string', description: 'Optional FTC team number filter.' }
                                            }
                                        }
                                    }
                                },
                                {
                                    type: 'function',
                                    function: {
                                        name: 'list_portfolios',
                                        description: 'List recent encrypted Engineering Portfolio slide decks and their slide titles for this team.',
                                        parameters: { type: 'object', properties: {} }
                                    }
                                },
                                publicTool
                            ];

                        const allowedToolNames = new Set(groqTools.map((t) => t.function.name));

                        const runTool = async (name, rawArgs) => {
                            if (!allowedToolNames.has(name)) {
                                return { error: `Tool "${name}" is not allowed in this channel scope.` };
                            }
                            let args = {};
                            try { args = JSON.parse(rawArgs || '{}') || {}; } catch {}
                            const gid = session.group_id;

                            try {
                                if (name === 'list_teamcode') {
                                    await ensureModuleTables(env, 'teamcode');
                                    const fname = String(args.filename || '').trim();
                                    if (fname) {
                                        const f = await env.DB.prepare(
                                            `SELECT filename, language, revision, content_ciphertext, updated_at
                                             FROM team_code_files WHERE group_id = ? AND filename = ? COLLATE NOCASE`
                                        ).bind(gid, fname).first();
                                        if (!f) return { error: `No TeamCode file named "${fname}".` };
                                        const content = await tryDecryptField(f.content_ciphertext, keysByVersion, `tc:${gid}`, '');
                                        return { filename: f.filename, language: f.language, revision: f.revision, updated_at: f.updated_at, content: content.slice(0, 3500) };
                                    }
                                    const { results } = await env.DB.prepare(
                                        `SELECT filename, language, revision, updated_at FROM team_code_files WHERE group_id = ? ORDER BY updated_at DESC LIMIT 20`
                                    ).bind(gid).all();
                                    return { files: results || [] };
                                }

                                if (name === 'list_notebooks') {
                                    await ensureModuleTables(env, 'notebooks');
                                    const q = String(args.query || '').trim().toLowerCase();
                                    const { results } = await env.DB.prepare(
                                        `SELECT id, entry_date, category, title_ciphertext, body_ciphertext, author_user_id, revision
                                         FROM notebook_entries WHERE group_id = ? ORDER BY entry_date DESC, id DESC LIMIT 12`
                                    ).bind(gid).all();
                                    const out = [];
                                    for (const n of (results || [])) {
                                        const aadNb = `nb:${gid}:${n.author_user_id}`;
                                        const title = await tryDecryptField(n.title_ciphertext, keysByVersion, aadNb, '');
                                        const decoded = decodeNotebookBody(await tryDecryptField(n.body_ciphertext, keysByVersion, aadNb, ''));
                                        const bodyTxt = decoded.body.replace(/\s+/g, ' ').trim();
                                        if (!q || `${title} ${bodyTxt} ${n.category}`.toLowerCase().includes(q)) {
                                            out.push({ id: n.id, date: n.entry_date, category: n.category, title, snippet: bodyTxt.slice(0, 260) });
                                        }
                                    }
                                    return { notebooks: out.slice(0, 8) };
                                }

                                if (name === 'get_pit_layout_and_scouting') {
                                    const tn = String(args.team_number || '').replace(/[^\d]/g, '');
                                    const sql = tn
                                        ? `SELECT team_number, team_name, match_number, alliance, total_points, outcome, notes FROM scouting_logs WHERE group_id = ? AND team_number = ? ORDER BY id DESC LIMIT 15`
                                        : `SELECT team_number, team_name, match_number, alliance, total_points, outcome, notes FROM scouting_logs WHERE group_id = ? ORDER BY id DESC LIMIT 15`;
                                    const { results } = await (tn ? env.DB.prepare(sql).bind(gid, tn) : env.DB.prepare(sql).bind(gid)).all();
                                    return { scouting_logs: results || [] };
                                }

                                if (name === 'list_portfolios') {
                                    await ensureModuleTables(env, 'portfolios');
                                    const { results } = await env.DB.prepare(
                                        `SELECT id, title_ciphertext, slides_ciphertext, slide_count, author_user_id, updated_at
                                         FROM portfolios WHERE group_id = ? ORDER BY updated_at DESC LIMIT 10`
                                    ).bind(gid).all();
                                    const decks = [];
                                    for (const p of (results || [])) {
                                        const aadPf = `pf:${gid}:${p.author_user_id}`;
                                        const title = await tryDecryptField(p.title_ciphertext, keysByVersion, aadPf, '');
                                        const rawSlides = await tryDecryptField(p.slides_ciphertext, keysByVersion, aadPf, '[]');
                                        let slideTitles = [];
                                        try { slideTitles = JSON.parse(rawSlides).map((s) => s.title).slice(0, 10); } catch {}
                                        decks.push({ id: p.id, title, slide_count: p.slide_count, slide_titles: slideTitles, updated_at: p.updated_at });
                                    }
                                    return { portfolios: decks };
                                }

                                if (name === 'lookup_ftcscout') {
                                    const teamNum = String(args.team_number || '').replace(/[^\d]/g, '').slice(0, 6);
                                    if (!teamNum || Number(teamNum) <= 0) return { error: 'Valid numeric team_number required.' };
                                    const now = new Date();
                                    const season = now.getUTCMonth() >= 8 ? now.getUTCFullYear() : now.getUTCFullYear() - 1;
                                    const base = 'https://api.ftcscout.org/rest/v1';
                                    const [profRes, statRes] = await Promise.all([
                                        fetch(`${base}/teams/${encodeURIComponent(String(Number(teamNum)))}`, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(5000) }).catch(() => null),
                                        fetch(`${base}/teams/${encodeURIComponent(String(Number(teamNum)))}/quick-stats?season=${season}`, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(5000) }).catch(() => null)
                                    ]);
                                    const profile = profRes?.ok ? await profRes.json().catch(() => null) : null;
                                    const quickStats = statRes?.ok ? await statRes.json().catch(() => null) : null;
                                    if (!profile && !quickStats) return { error: `FTCScout lookup failed for team ${teamNum}.` };
                                    return { team_number: Number(teamNum), season, name: profile?.name, city: profile?.city, state: profile?.state, quick_stats: quickStats };
                                }

                                return { error: `Unknown tool: ${name}` };
                            } catch (err) {
                                return { error: `Tool ${name} error: ${String(err?.message || err).slice(0, 120)}` };
                            }
                        };

                        const chatMessages = [
                            {
                                role: 'system',
                                content: scope === 'public'
                                    ? 'You are Infinity Net AI responding in a PUBLIC cross-team feed. Only use public FTCScout lookups; never share private team data. Keep final replies under 420 characters.'
                                    : 'You are Infinity Net AI, a concise robotics team assistant responding inside a private group chat channel. Use tools whenever helpful, and keep final replies under 420 characters.'
                            }
                        ];
                        if (priorAssistantContext) {
                            chatMessages.push({ role: 'assistant', content: priorAssistantContext });
                        }
                        chatMessages.push({ role: 'user', content: promptText });

                        const callGroq = (useTools) => fetch('https://api.groq.com/openai/v1/chat/completions', {
                            method: 'POST',
                            headers: {
                                'Content-Type': 'application/json',
                                'Authorization': `Bearer ${apiKey}`
                            },
                            body: JSON.stringify({
                                model,
                                messages: chatMessages,
                                ...(useTools ? { tools: groqTools, tool_choice: 'auto' } : {}),
                                temperature: 0.3,
                                max_tokens: 300
                            }),
                            signal: AbortSignal.timeout(15_000)
                        });

                        let useTools = true;
                        let finalRaw = '';
                        for (let s = 0; s < 3; s++) {
                            let groqRes = await callGroq(useTools);
                            if (!groqRes.ok && useTools && groqRes.status === 400) {
                                useTools = false;
                                groqRes = await callGroq(false);
                            }
                            if (!groqRes.ok) {
                                let detail = '';
                                try {
                                    const errJson = await groqRes.json();
                                    detail = String(errJson?.error?.message || '').trim().slice(0, 180);
                                } catch {}
                                replyText = `[GROQ AI] HTTP ${groqRes.status} (${model})${detail ? `: ${detail}` : '. Check your Groq key/model in Settings.'}`;
                                break;
                            }
                            const gd = await groqRes.json();
                            const choiceMsg = gd?.choices?.[0]?.message;
                            if (choiceMsg?.tool_calls && Array.isArray(choiceMsg.tool_calls) && choiceMsg.tool_calls.length > 0 && useTools) {
                                const calls = choiceMsg.tool_calls.slice(0, 3);
                                chatMessages.push({ ...choiceMsg, tool_calls: calls });
                                for (const tc of calls) {
                                    const toolResult = await runTool(tc.function?.name, tc.function?.arguments);
                                    chatMessages.push({
                                        role: 'tool',
                                        tool_call_id: tc.id,
                                        content: JSON.stringify(toolResult).slice(0, 4500)
                                    });
                                }
                                continue;
                            }
                            finalRaw = String(choiceMsg?.content || '').trim().slice(0, 480);
                            replyText = `[GROQ AI] ${finalRaw || 'Empty response.'}`;
                            break;
                        }
                        if (!replyText && !finalRaw) {
                            replyText = '[GROQ AI] Finished tool checks without a summary. Please try asking more specifically.';
                        }
                    }
                } catch (err) {
                    replyText = `[GROQ AI] Could not reach Groq: ${String(err?.message || 'timeout').slice(0, 120)}`;
                }

                if (replyText) {
                    const clippedReply = replyText.slice(0, 500);
                    const replyCt = await encryptField(clippedReply, activeAesKey, { keyVersion: activeVersion, aad: newAad });
                    const replyPreviewCt = await encryptField(`@${session.username}: ${body.slice(0, 72)}`, activeAesKey, { keyVersion: activeVersion, aad: newAad });
                    const rIns = await env.DB.prepare(
                        `INSERT INTO messages (
                            group_id, scope, channel, author_user_id,
                            body_ciphertext, reply_to_id, reply_preview_ciphertext,
                            is_pinned, reactions_json, poll_ciphertext, is_ai_message, encryption_key_version
                         ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, '{}', NULL, 1, ?)`
                    ).bind(session.group_id, scope, channel, session.user_id, replyCt, msgId, replyPreviewCt, activeVersion).run();
                    groqReply = { id: rIns.meta?.last_row_id ?? null, body: clippedReply, is_ai_message: true };
                }
            }

            return json(
                {
                    ok: true,
                    id: msgId,
                    groq_reply: groqReply,
                    message: {
                        id: msgId,
                        group_id: session.group_id,
                        scope,
                        channel,
                        author_user_id: session.user_id,
                        author_username: session.username,
                        author_role: session.role,
                        body,
                        reply_to_id: validReplyToId,
                        reply_preview: replyPreviewPlain,
                        is_pinned: 0,
                        reactions_json: '{}',
                        poll_json: pollPlain,
                        edited_at: null
                    }
                },
                { status: 201 }
            );
        } catch (err) {
            return mapDbError(err, 'Messages');
        }
    }

    if (action === 'vote_poll') {
        const messageId = Number(parsed.data.messageId);
        const rawIdx = parsed.data.optionIndex;
        const optionIndex =
            typeof rawIdx === 'number' || (typeof rawIdx === 'string' && rawIdx.trim() !== '')
                ? Number(rawIdx)
                : NaN;

        if (!Number.isInteger(messageId) || messageId <= 0) return json({ error: 'Invalid messageId.' }, { status: 400 });
        if (!Number.isInteger(optionIndex) || optionIndex < 0) return json({ error: 'Invalid poll option.' }, { status: 400 });

        const msg = await fetchAccessibleMessage(env, messageId, session);
        if (!msg || !msg.poll_json) return json({ error: 'Poll not found.' }, { status: 404 });

        const { activeVersion, activeAesKey, keysByVersion } = await getCryptoKeys(env);
        const aad = messageAad(msg);
        let pollRaw;
        try {
            pollRaw = await tryDecryptField(msg.poll_json, keysByVersion, aad, null);
        } catch (err) {
            console.error('Poll decrypt failed:', msg.id, err?.message || err);
            return json({ error: 'Unable to decrypt poll data.' }, { status: 500 });
        }

        const poll = safeJsonParse(pollRaw, null);
        if (!poll || !Array.isArray(poll.options) || optionIndex >= poll.options.length) {
            return json({ error: 'Invalid poll option.' }, { status: 400 });
        }

        const voterKey = buildMemberKey(session);
        for (const opt of poll.options) {
            opt.voters = Array.isArray(opt.voters) ? opt.voters.filter((v) => v !== voterKey) : [];
        }
        poll.options[optionIndex].voters.push(voterKey);

        const updatedPlain = JSON.stringify(poll);
        const updatedEncrypted = await encryptField(updatedPlain, activeAesKey, { keyVersion: activeVersion, aad });

        await env.DB.prepare(
            `UPDATE messages SET poll_ciphertext = ?, encryption_key_version = ? WHERE id = ?`
        ).bind(updatedEncrypted, activeVersion, messageId).run();

        return json({ ok: true, id: messageId, poll_json: updatedPlain });
    }

    if (action === 'toggle_reaction') {
        const messageId = Number(parsed.data.messageId);
        const reaction = typeof parsed.data.reaction === 'string'
            ? parsed.data.reaction.trim().toUpperCase()
            : '';
        if (!Number.isInteger(messageId) || messageId <= 0) return json({ error: 'Invalid messageId.' }, { status: 400 });
        if (!ALLOWED_REACTION_CODES.has(reaction)) return json({ error: 'Unsupported reaction code.' }, { status: 400 });

        const msg = await fetchAccessibleMessage(env, messageId, session);
        if (!msg) return json({ error: 'Message not found.' }, { status: 404 });

        const reactions = safeJsonObject(msg.reactions_json);
        const reactorKey = buildMemberKey(session);
        const list = Array.isArray(reactions[reaction]) ? reactions[reaction] : [];
        const idx = list.indexOf(reactorKey);

        if (idx === -1) list.push(reactorKey);
        else list.splice(idx, 1);

        if (list.length === 0) delete reactions[reaction];
        else reactions[reaction] = list;

        const updatedJson = JSON.stringify(reactions);
        await env.DB.prepare(`UPDATE messages SET reactions_json = ? WHERE id = ?`).bind(updatedJson, messageId).run();
        return json({ ok: true, id: messageId, reactions_json: updatedJson });
    }

    if (action === 'toggle_pin') {
        const messageId = Number(parsed.data.messageId);
        if (!Number.isInteger(messageId) || messageId <= 0) return json({ error: 'Invalid messageId.' }, { status: 400 });

        const msg = await fetchAccessibleMessage(env, messageId, session);
        if (!msg) return json({ error: 'Message not found.' }, { status: 404 });
        if (msg.group_id !== session.group_id || !['CAPTAIN', 'ADMIN'].includes(session.role)) {
            return json({ error: 'Only Team Captains and Admins can pin messages.' }, { status: 403 });
        }

        const nextPinned = Number(msg.is_pinned) === 1 ? 0 : 1;
        await env.DB.prepare(`UPDATE messages SET is_pinned = ? WHERE id = ? AND group_id = ?`)
            .bind(nextPinned, messageId, session.group_id)
            .run();

        return json({ ok: true, id: messageId, is_pinned: nextPinned === 1 });
    }

    return json({ error: 'Unsupported action.' }, { status: 400 });
}

async function handleMessagesDelete(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const id = Number(url.searchParams.get('id'));
    if (!Number.isInteger(id) || id <= 0) return json({ error: 'Invalid message ID.' }, { status: 400 });

    const msg = await fetchAccessibleMessage(env, id, session);
    if (!msg) return json({ error: 'Message not found.' }, { status: 404 });

    const sameGroup = msg.group_id === session.group_id;
    const isOwner = sameGroup && Number(msg.author_user_id) === Number(session.user_id);
    const isAdmin = sameGroup && session.role === 'ADMIN';
    if (!isOwner && !isAdmin) {
        return json({ error: 'Insufficient permissions to delete this message.' }, { status: 403 });
    }

    await env.DB.prepare(`DELETE FROM messages WHERE id = ? AND group_id = ?`).bind(id, session.group_id).run();
    return json({ ok: true, id });
}

// ============================================================================
// 4. /api/scouting (Group Match Scouting CRUD & Server-Side Point Calc)
// ============================================================================
function parseScoutingPayload(d) {
    const teamRaw = String(d.team_number ?? '').trim();
    if (!/^\d{1,6}$/.test(teamRaw) || Number(teamRaw) <= 0) {
        return { error: 'team_number must be a positive number with up to 6 digits.' };
    }
    const teamNumber = String(Number(teamRaw));
    const teamName = cleanString(d.team_name, 64);
    const matchNumber = strictInt(d.match_number, 1, 999);
    if (matchNumber === null) return { error: 'match_number must be an integer from 1 to 999.' };

    const alliance = String(d.alliance ?? '').trim().toUpperCase();
    if (!ALLOWED_ALLIANCES.has(alliance)) return { error: 'alliance must be RED 1, RED 2, BLUE 1 or BLUE 2.' };
    const outcome = String(d.outcome ?? '').trim().toUpperCase();
    if (!ALLOWED_OUTCOMES.has(outcome)) return { error: 'outcome must be WIN, LOSS or TIE.' };

    const bits = {
        auto_leave: strictBit(d.auto_leave),
        auto_park: strictBit(d.auto_park),
        end_park: strictBit(d.end_park)
    };
    for (const [key, val] of Object.entries(bits)) {
        if (val === null) return { error: `${key} must be 0/1 or true/false.` };
    }

    const counts = {};
    for (const key of [
        'auto_hive_tips',
        'auto_cells',
        'tele_hive_tips',
        'tele_cells',
        'tele_garden',
        'end_flowers',
        'end_nectar'
    ]) {
        const val = strictInt(d[key], 0, 99, 0);
        if (val === null) return { error: `${key} must be an integer from 0 to 99.` };
        counts[key] = val;
    }

    const notes = cleanString(d.notes, 280);
    const totalPoints =
        (bits.auto_leave ? 3 : 0) +
        (bits.auto_park ? 5 : 0) +
        counts.auto_hive_tips * 20 +
        counts.auto_cells * 2 +
        counts.tele_hive_tips * 20 +
        counts.tele_cells * 2 +
        counts.tele_garden * 1 +
        counts.end_flowers * 2 +
        counts.end_nectar * 5 +
        (bits.end_park ? 5 : 0);

    return {
        teamNumber,
        teamName,
        matchNumber,
        alliance,
        outcome,
        ...bits,
        ...counts,
        notes,
        totalPoints
    };
}

async function handleScoutingGet(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const rawTeamFilter = String(url.searchParams.get('team') || '').replace(/[^\d]/g, '').slice(0, 6);
    const teamFilter = rawTeamFilter ? String(Number(rawTeamFilter)) : '';

    const stmt = teamFilter
        ? env.DB.prepare(
            `SELECT id, group_id, client_uuid, team_number, team_name, match_number, alliance,
                    auto_leave, auto_park, auto_hive_tips, auto_cells,
                    tele_hive_tips, tele_cells, tele_garden,
                    end_flowers, end_nectar, end_park,
                    outcome, total_points, notes, scouted_by_user_id, scouted_by,
                    updated_at, created_at
             FROM scouting_logs
             WHERE group_id = ? AND team_number = ?
             ORDER BY id DESC
             LIMIT 250`
        ).bind(session.group_id, teamFilter)
        : env.DB.prepare(
            `SELECT id, group_id, client_uuid, team_number, team_name, match_number, alliance,
                    auto_leave, auto_park, auto_hive_tips, auto_cells,
                    tele_hive_tips, tele_cells, tele_garden,
                    end_flowers, end_nectar, end_park,
                    outcome, total_points, notes, scouted_by_user_id, scouted_by,
                    updated_at, created_at
             FROM scouting_logs
             WHERE group_id = ?
             ORDER BY id DESC
             LIMIT 250`
        ).bind(session.group_id);

    const { results } = await stmt.all();
    return json({ logs: results || [] });
}

async function handleScoutingPost(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, 8192);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });

    const d = parsed.data;
    const s = parseScoutingPayload(d);
    if (s.error) return json({ error: s.error }, { status: 400 });

    let clientUuid = `srv_${Date.now()}_${crypto.randomUUID().slice(0, 8)}`;
    if (d.client_uuid !== undefined && d.client_uuid !== null && d.client_uuid !== '') {
        if (typeof d.client_uuid !== 'string' || !CLIENT_UUID_REGEX.test(d.client_uuid)) {
            return json({ error: 'client_uuid must be 8–64 letters, numbers, _ or -.' }, { status: 400 });
        }
        clientUuid = d.client_uuid;
    }

    try {
        const result = await env.DB.prepare(
            `INSERT INTO scouting_logs (
                group_id, client_uuid, team_number, team_name, match_number, alliance,
                auto_leave, auto_park, auto_hive_tips, auto_cells,
                tele_hive_tips, tele_cells, tele_garden,
                end_flowers, end_nectar, end_park,
                outcome, total_points, notes, scouted_by_user_id, scouted_by
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(client_uuid) DO NOTHING`
        )
            .bind(
                session.group_id, clientUuid, s.teamNumber, s.teamName, s.matchNumber, s.alliance,
                s.auto_leave, s.auto_park, s.auto_hive_tips, s.auto_cells,
                s.tele_hive_tips, s.tele_cells, s.tele_garden,
                s.end_flowers, s.end_nectar, s.end_park,
                s.outcome, s.totalPoints, s.notes, session.user_id, session.username
            )
            .run();

        if (!result.meta?.changes) {
            const existing = await env.DB.prepare(
                `SELECT id, total_points FROM scouting_logs WHERE client_uuid = ? AND group_id = ?`
            ).bind(clientUuid, session.group_id).first();
            if (!existing) return json({ error: 'That record already exists.' }, { status: 409 });
            return json({ ok: true, duplicate: true, id: existing.id, total_points: existing.total_points });
        }

        return json({ ok: true, id: result.meta?.last_row_id ?? null, total_points: s.totalPoints }, { status: 201 });
    } catch (err) {
        return mapDbError(err, 'Scouting');
    }
}

async function handleScoutingPut(request, env) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const parsed = await readJson(request, 8192);
    if (!parsed.ok) return json({ error: parsed.error }, { status: 400 });
    const d = parsed.data;
    const id = Number(d.id);
    if (!Number.isInteger(id) || id <= 0) return json({ error: 'Valid scouting log id is required.' }, { status: 400 });

    const existing = await env.DB.prepare(
        `SELECT * FROM scouting_logs WHERE id = ? AND group_id = ?`
    ).bind(id, session.group_id).first();
    if (!existing) return json({ error: 'Scouting log not found.' }, { status: 404 });

    const canEdit = Number(existing.scouted_by_user_id) === Number(session.user_id) ||
        ['CAPTAIN', 'ADMIN'].includes(session.role);
    if (!canEdit) {
        return json({ error: 'Only the scout, a CAPTAIN, or an ADMIN can edit this scouting log.' }, { status: 403 });
    }

    const s = parseScoutingPayload({ ...existing, ...d });
    if (s.error) return json({ error: s.error }, { status: 400 });

    await env.DB.prepare(
        `UPDATE scouting_logs
         SET team_number = ?, team_name = ?, match_number = ?, alliance = ?,
             auto_leave = ?, auto_park = ?, auto_hive_tips = ?, auto_cells = ?,
             tele_hive_tips = ?, tele_cells = ?, tele_garden = ?,
             end_flowers = ?, end_nectar = ?, end_park = ?,
             outcome = ?, total_points = ?, notes = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ? AND group_id = ?`
    ).bind(
        s.teamNumber, s.teamName, s.matchNumber, s.alliance,
        s.auto_leave, s.auto_park, s.auto_hive_tips, s.auto_cells,
        s.tele_hive_tips, s.tele_cells, s.tele_garden,
        s.end_flowers, s.end_nectar, s.end_park,
        s.outcome, s.totalPoints, s.notes, id, session.group_id
    ).run();

    return json({ ok: true, id, total_points: s.totalPoints });
}

async function handleScoutingDelete(request, env, url) {
    const { session, response } = await requireAuth(request, env);
    if (response) return response;

    const id = Number(url.searchParams.get('id'));
    if (!Number.isInteger(id) || id <= 0) return json({ error: 'Invalid scouting log id.' }, { status: 400 });

    const existing = await env.DB.prepare(
        `SELECT id, scouted_by_user_id FROM scouting_logs WHERE id = ? AND group_id = ?`
    ).bind(id, session.group_id).first();
    if (!existing) return json({ error: 'Scouting log not found.' }, { status: 404 });

    const canDelete = Number(existing.scouted_by_user_id) === Number(session.user_id) ||
        ['CAPTAIN', 'ADMIN'].includes(session.role);
    if (!canDelete) {
        return json({ error: 'Only the scout, a CAPTAIN, or an ADMIN can delete this scouting log.' }, { status: 403 });
    }

    await env.DB.prepare(`DELETE FROM scouting_logs WHERE id = ? AND group_id = ?`).bind(id, session.group_id).run();
    return json({ ok: true, deleted_id: id });
}

// ============================================================================
// 5. CATCH-ALL DISPATCHER
// ============================================================================
export async function onRequest({ request, env, next }) {
    const url = new URL(request.url);
    const path = url.pathname.length > 1 && url.pathname.endsWith('/')
        ? url.pathname.slice(0, -1)
        : url.pathname;
    const method = request.method.toUpperCase();

    const isHandledApi = path === '/api/me' || path === '/api/messages' || path === '/api/scouting';
    if (!isHandledApi) return next();

    const missing = checkRuntimeConfig(env, { requireHmac: true });
    if (missing.length > 0) {
        console.error('Missing Cloudflare Pages configuration:', missing.join(', '));
        return json(
            { error: `Server is not fully configured. Missing ${missing.join(', ')}. Configure these in Cloudflare Pages → Settings.` },
            { status: 503 }
        );
    }

    try {
        await ensureCoreSchema(env);
        if (path === '/api/me') {
            await backfillEncryptedUsernames(env);
            if (method === 'GET') return await handleMeGet(request, env);
            if (method === 'POST') return await handleMePost(request, env);
            return methodNotAllowed('GET, POST');
        }

        if (path === '/api/messages') {
            if (method === 'GET') return await handleMessagesGet(request, env, url);
            if (method === 'POST') return await handleMessagesPost(request, env);
            if (method === 'DELETE') return await handleMessagesDelete(request, env, url);
            return methodNotAllowed('GET, POST, DELETE');
        }

        if (path === '/api/scouting') {
            if (method === 'GET') return await handleScoutingGet(request, env, url);
            if (method === 'POST') return await handleScoutingPost(request, env);
            if (method === 'PUT' || method === 'PATCH') return await handleScoutingPut(request, env);
            if (method === 'DELETE') return await handleScoutingDelete(request, env, url);
            return methodNotAllowed('GET, POST, PUT, PATCH, DELETE');
        }
    } catch (err) {
        return mapDbError(err, 'API');
    }

    return next();
}
