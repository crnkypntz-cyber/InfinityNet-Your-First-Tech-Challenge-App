// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/frcstats
// File: functions/api/frcstats.js
// Edge proxy for Statbotics v3 API (EPA, W-L-T, global/country ranks) and
// The Blue Alliance (TBA) v3 API (event ranks, statuses, and matches).
// Keeps strict CSP connect-src 'self' intact.
// Optional Pages Secret: TBA_API_KEY (X-TBA-Auth-Key header).
// ============================================================================

const UPSTREAM_TIMEOUT_MS = 8000;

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

    const tbaKey = String(env?.TBA_API_KEY || '').trim();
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
        ok: false,
        message: tbaKey
            ? 'Unable to reach The Blue Alliance API right now.'
            : 'TBA_API_KEY is not configured. Add TBA_API_KEY in Cloudflare Pages Secrets to enable live TBA ranks and match schedules.'
    };

    if (tbaHeaders) {
        const tbaEventsRes = results[2];
        const tbaStatusesRes = results[3];
        const tbaMatchesRes = results[4];

        if (tbaEventsRes.ok || tbaStatusesRes.ok || tbaMatchesRes.ok) {
            tbaStatus = { configured: true, ok: true, message: null };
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
    });
}
