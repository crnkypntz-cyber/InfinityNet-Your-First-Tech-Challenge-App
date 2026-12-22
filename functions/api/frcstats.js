// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/frcstats
// File: functions/api/frcstats.js
// Edge proxy for Statbotics v3 API (EPA, W-L-T, global/country ranks) and
// The Blue Alliance (TBA) v3 API (event ranks, statuses, and matches).
// Keeps strict CSP connect-src 'self' intact.
// Optional Pages Secret: TBA_API_KEY (X-TBA-Auth-Key header).
// ============================================================================

const UPSTREAM_TIMEOUT_MS = 8000;
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const AES_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const ENVELOPE_REGEX = /^v\d+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/;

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

function isEncryptedEnvelope(value) {
    if (typeof value !== 'string' || !ENVELOPE_REGEX.test(value)) return false;
    const parts = value.split(':');
    try {
        return base64ToBytes(parts[1]).byteLength === AES_IV_BYTES &&
               base64ToBytes(parts[2]).byteLength >= AES_GCM_TAG_BYTES;
    } catch {
        return false;
    }
}

async function importAesKey(base64Secret) {
    const raw = base64ToBytes(String(base64Secret || '').trim());
    if (raw.byteLength !== 32) return null;
    return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt']);
}

async function resolveTeamTbaKey(request, env) {
    // 1. Check authenticated team's encrypted key in D1 (no secrets file needed)
    try {
        const direct = request.headers.get('X-Session-Token');
        const auth = request.headers.get('Authorization') || '';
        const token = (direct && direct.trim())
            ? direct.trim()
            : (auth.startsWith('Bearer ') ? auth.slice(7).trim() : null);

        if (token && /^[A-Za-z0-9_-]{43}$/.test(token) && env?.DB && env?.DATA_ENCRYPTION_KEY) {
            const tokenHash = await sha256Hex(token);
            const user = await env.DB.prepare(
                `SELECT u.group_id
                 FROM sessions s
                 JOIN users u ON u.id = s.user_id AND u.group_id = s.group_id
                 WHERE s.token_hash = ? AND s.revoked_at IS NULL
                   AND s.expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')`
            ).bind(tokenHash).first();

            if (user?.group_id) {
                const row = await env.DB.prepare(
                    `SELECT tba_api_key_ciphertext FROM team_frc_config WHERE group_id = ?`
                ).bind(user.group_id).first().catch(() => null);

                if (row?.tba_api_key_ciphertext && isEncryptedEnvelope(row.tba_api_key_ciphertext)) {
                    const parts = row.tba_api_key_ciphertext.split(':');
                    const ver = Number(parts[0].slice(1));
                    const secret = ver === 1 ? env.DATA_ENCRYPTION_KEY : env[`DATA_ENCRYPTION_KEY_V${ver}`];
                    const aesKey = secret ? await importAesKey(secret) : null;
                    if (aesKey) {
                        const params = {
                            name: 'AES-GCM',
                            iv: base64ToBytes(parts[1]),
                            additionalData: encoder.encode(`frc_config:${user.group_id}`)
                        };
                        const pt = await crypto.subtle.decrypt(params, aesKey, base64ToBytes(parts[2]));
                        const decoded = decoder.decode(pt).trim();
                        if (decoded) return { key: decoded, source: 'team' };
                    }
                }
            }
        }
    } catch {
        // Fall through to optional env fallback
    }

    // 2. Optional server-level fallback if set
    const envKey = String(env?.TBA_API_KEY || '').trim();
    if (envKey) return { key: envKey, source: 'server' };
    return { key: '', source: 'none' };
}

function jsonResponse(payload, status = 200, maxAge = 120) {
    return new Response(JSON.stringify(payload), {
        status,
        headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': `public, max-age=${maxAge}`
        }
    });
}

async function fetchJsonSafe(url, extraHeaders = {}) {
    try {
        const res = await fetch(url, {
            headers: {
                'Accept': 'application/json',
                'User-Agent': 'InfinityNet-FRC-ScoutingHub/1.0',
                ...extraHeaders
            },
            signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS)
        });
        if (!res.ok) {
            return { ok: false, status: res.status, data: null };
        }
        const type = res.headers.get('Content-Type') || '';
        if (!type.includes('json')) {
            return { ok: false, status: 502, data: null, error: 'Upstream returned non-JSON' };
        }
        const data = await res.json();
        return { ok: true, status: res.status, data };
    } catch (err) {
        return { ok: false, status: 502, data: null, error: err?.message || String(err) };
    }
}

function summarizeStatboticsYear(teamYear) {
    if (!teamYear || typeof teamYear !== 'object') return null;
    const epa = teamYear.epa || {};
    const breakdown = epa.breakdown || {};
    const total = breakdown.total_points ?? epa.total_points?.mean ?? epa.unitless ?? null;
    const auto = breakdown.auto_points ?? null;
    const teleop = breakdown.teleop_points ?? null;
    const endgame = breakdown.endgame_points ?? null;
    const norm = epa.norm ?? null;
    const ranks = epa.ranks || {};
    const record = teamYear.record || {};
    const wins = Number(record.wins || 0);
    const losses = Number(record.losses || 0);
    const ties = Number(record.ties || 0);
    const count = Number(record.count || wins + losses + ties);
    const winrate = record.winrate != null
        ? Math.round(Number(record.winrate) * 1000) / 10
        : (count > 0 ? Math.round(((wins + ties * 0.5) / count) * 1000) / 10 : null);

    return {
        year: teamYear.year ?? null,
        name: teamYear.name || null,
        state: teamYear.state || null,
        country: teamYear.country || null,
        district: teamYear.district || null,
        epaTotal: total != null ? Math.round(Number(total) * 10) / 10 : null,
        epaAuto: auto != null ? Math.round(Number(auto) * 10) / 10 : null,
        epaTeleop: teleop != null ? Math.round(Number(teleop) * 10) / 10 : null,
        epaEndgame: endgame != null ? Math.round(Number(endgame) * 10) / 10 : null,
        epaNorm: norm != null ? Math.round(Number(norm)) : null,
        worldRank: ranks.total?.rank ?? null,
        worldTotal: ranks.total?.team_count ?? null,
        countryRank: ranks.country?.rank ?? null,
        countryTotal: ranks.country?.team_count ?? null,
        districtRank: ranks.district?.rank ?? null,
        record: { wins, losses, ties, count, winrate }
    };
}

function formatTbaMatchLabel(m) {
    const levelMap = { qm: 'Q', ef: 'EF', qf: 'QF', sf: 'SF', f: 'F' };
    const prefix = levelMap[m.comp_level] || String(m.comp_level || '').toUpperCase();
    if (m.comp_level === 'qm') return `${prefix}${m.match_number}`;
    return `${prefix}${m.set_number}-${m.match_number}`;
}

export async function onRequestGet(context) {
    const { request, env } = context;
    const url = new URL(request.url);
    const teamRaw = String(url.searchParams.get('team') || '').replace(/[^\d]/g, '').slice(0, 5);
    const currentYear = new Date().getUTCFullYear();
    const yearRaw = String(url.searchParams.get('year') || currentYear).replace(/[^\d]/g, '').slice(0, 4);

    if (!teamRaw || Number(teamRaw) <= 0) {
        return jsonResponse({ error: 'Valid numeric ?team= parameter is required.' }, 400, 0);
    }

    const teamNumber = Number(teamRaw);
    const yearNum = Number(yearRaw);
    const year = (yearNum >= 2002 && yearNum <= currentYear + 1) ? yearNum : currentYear;

    const statboticsBase = 'https://api.statbotics.io/v3';
    const requests = [
        fetchJsonSafe(`${statboticsBase}/team/${encodeURIComponent(teamNumber)}`),
        fetchJsonSafe(`${statboticsBase}/team_year/${encodeURIComponent(teamNumber)}/${encodeURIComponent(year)}`)
    ];

    const resolvedTba = await resolveTeamTbaKey(request, env);
    const tbaKey = resolvedTba.key;
    const tbaHeaders = tbaKey ? { 'X-TBA-Auth-Key': tbaKey } : null;
    if (tbaHeaders) {
        const tbaBase = 'https://www.thebluealliance.com/api/v3';
        requests.push(
            fetchJsonSafe(`${tbaBase}/team/frc${encodeURIComponent(teamNumber)}/events/${encodeURIComponent(year)}/simple`, tbaHeaders),
            fetchJsonSafe(`${tbaBase}/team/frc${encodeURIComponent(teamNumber)}/events/${encodeURIComponent(year)}/statuses`, tbaHeaders),
            fetchJsonSafe(`${tbaBase}/team/frc${encodeURIComponent(teamNumber)}/matches/${encodeURIComponent(year)}/simple`, tbaHeaders)
        );
    }

    const results = await Promise.all(requests);
    const sbTeamRes = results[0];
    const sbYearRes = results[1];

    const statboticsProfile = sbTeamRes.ok && sbTeamRes.data ? {
        team: sbTeamRes.data.team ?? teamNumber,
        name: sbTeamRes.data.name || null,
        city: sbTeamRes.data.city || null,
        state: sbTeamRes.data.state || null,
        country: sbTeamRes.data.country || null,
        rookieYear: sbTeamRes.data.rookie_year ?? null,
        active: Boolean(sbTeamRes.data.active)
    } : null;

    const statboticsYear = sbYearRes.ok ? summarizeStatboticsYear(sbYearRes.data) : null;

    let tbaEvents = [];
    let tbaMatches = [];
    let tbaBestRank = null;
    let tbaStatus = {
        configured: Boolean(tbaKey),
        source: resolvedTba.source,
        ok: false,
        message: tbaKey
            ? 'Unable to reach The Blue Alliance API right now.'
            : 'No team TBA API key set yet. Add it in Settings → Team TBA API Config (or paste a simple JSON config) to enable live TBA ranks and matches—no Cloudflare secrets file needed.'
    };

    if (tbaHeaders) {
        const tbaEventsRes = results[2];
        const tbaStatusesRes = results[3];
        const tbaMatchesRes = results[4];

        if (tbaEventsRes.ok || tbaStatusesRes.ok || tbaMatchesRes.ok) {
            tbaStatus = { configured: true, source: resolvedTba.source, ok: true, message: null };
            const eventsList = tbaEventsRes.ok && Array.isArray(tbaEventsRes.data) ? tbaEventsRes.data : [];
            const statusesMap = tbaStatusesRes.ok && tbaStatusesRes.data && typeof tbaStatusesRes.data === 'object'
                ? tbaStatusesRes.data
                : {};

            tbaEvents = eventsList.map((ev) => {
                const st = statusesMap[ev.key] || null;
                const rank = st?.qual?.ranking?.rank ?? null;
                const numTeams = st?.qual?.num_teams ?? null;
                const rec = st?.qual?.ranking?.record || null;
                if (rank && (tbaBestRank === null || rank < tbaBestRank)) {
                    tbaBestRank = rank;
                }
                return {
                    key: ev.key,
                    name: ev.name,
                    shortName: ev.short_name || ev.name,
                    startDate: ev.start_date || '',
                    city: ev.city || '',
                    stateProv: ev.state_prov || '',
                    rank,
                    numTeams,
                    record: rec ? { wins: rec.wins || 0, losses: rec.losses || 0, ties: rec.ties || 0 } : null,
                    allianceStatus: st?.alliance ? (st.alliance.name || 'Alliance Selected') : null,
                    playoffStatus: st?.playoff?.status || null
                };
            }).sort((a, b) => String(b.startDate).localeCompare(String(a.startDate)));

            const rawMatches = tbaMatchesRes.ok && Array.isArray(tbaMatchesRes.data) ? tbaMatchesRes.data : [];
            const teamKey = `frc${teamNumber}`;
            tbaMatches = rawMatches.map((m) => {
                const redKeys = m.alliances?.red?.team_keys || [];
                const blueKeys = m.alliances?.blue?.team_keys || [];
                const inRed = redKeys.includes(teamKey);
                const alliance = inRed ? 'red' : (blueKeys.includes(teamKey) ? 'blue' : null);
                const redScore = Number(m.alliances?.red?.score ?? -1);
                const blueScore = Number(m.alliances?.blue?.score ?? -1);
                const played = redScore >= 0 && blueScore >= 0;
                const winning = m.winning_alliance || '';
                let outcome = 'upcoming';
                if (played) {
                    if (!winning) outcome = 'tie';
                    else if (winning === alliance) outcome = 'win';
                    else outcome = 'loss';
                }
                return {
                    key: m.key,
                    eventKey: m.event_key || '',
                    label: formatTbaMatchLabel(m),
                    compLevel: m.comp_level || '',
                    matchNumber: m.match_number ?? 0,
                    time: m.predicted_time || m.time || m.actual_time || null,
                    actualTime: m.actual_time || null,
                    alliance,
                    redScore: played ? redScore : null,
                    blueScore: played ? blueScore : null,
                    outcome,
                    played
                };
            }).sort((a, b) => Number(b.time || 0) - Number(a.time || 0)).slice(0, 40);
        } else if (tbaEventsRes.status === 401 || tbaStatusesRes.status === 401) {
            tbaStatus = {
                configured: true,
                ok: false,
                message: 'TBA_API_KEY was rejected by The Blue Alliance (401).'
            };
        }
    }

    const statboticsOk = Boolean(statboticsProfile || statboticsYear);
    if (!statboticsOk && !tbaStatus.ok) {
        if (sbTeamRes.status === 404 && sbYearRes.status === 404) {
            return jsonResponse({ error: `FRC Team #${teamNumber} was not found on Statbotics.` }, 404, 60);
        }
        return jsonResponse({ error: 'Unable to reach Statbotics or TBA right now. Try again shortly.' }, 502, 0);
    }

    return jsonResponse({
        teamNumber,
        year,
        fetchedAt: new Date().toISOString(),
        statbotics: {
            ok: statboticsOk,
            profile: statboticsProfile,
            season: statboticsYear
        },
        tba: {
            ...tbaStatus,
            bestRank: tbaBestRank,
            events: tbaEvents,
            matches: tbaMatches
        }
    }, 200, resolvedTba.source === 'team' ? 0 : 120);
}
