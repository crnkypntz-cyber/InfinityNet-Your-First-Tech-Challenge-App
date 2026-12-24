// ============================================================================
// CLOUDFLARE PAGES FUNCTION: /api/ftcscout
// File: functions/api/ftcscout.js
// Enhanced edge proxy for FTCScout.org REST API (supports 2026+ rankings,
// OPR percentiles, season W-L-T aggregation, and event participation).
// ============================================================================

import { methodNotAllowed } from '../_lib/shared.js';

function jsonResponse(payload, status = 200) {
    const cacheHeader = status === 200 ? 'public, max-age=120' : 'no-store';
    return new Response(JSON.stringify(payload), {
        status,
        headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': cacheHeader
        }
    });
}

const UPSTREAM_TIMEOUT_MS = 8000;

async function fetchJsonSafe(url) {
    try {
        const res = await fetch(url, {
            headers: {
                'Accept': 'application/json',
                'User-Agent': 'InfinityNet-17034-ScoutingHub/3.1'
            },
            signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS)
        });
        if (!res.ok) return { ok: false, status: res.status, data: null };
        const type = res.headers.get('Content-Type') || '';
        if (!type.includes('json')) {
            return { ok: false, status: 502, data: null, error: 'Upstream returned non-JSON' };
        }
        return { ok: true, status: res.status, data: await res.json() };
    } catch (err) {
        return { ok: false, status: 502, data: null, error: err?.message || String(err) };
    }
}

function currentFtcSeason(now = new Date()) {
    const year = now.getUTCFullYear();
    return now.getUTCMonth() >= 8 ? year : year - 1;
}

function safeNum(val) {
    const n = Number(val);
    return Number.isFinite(n) ? n : 0;
}

async function handleGet(request) {
    const url = new URL(request.url);
    const teamRaw = String(url.searchParams.get('team') || '').trim();
    if (!/^\d{1,6}$/.test(teamRaw) || Number(teamRaw) <= 0) {
        return jsonResponse({ error: 'Valid numeric ?team= parameter is required.' }, 400);
    }
    const teamNumber = Number(teamRaw);
    const teamLabel = String(teamNumber);

    const defaultSeason = String(currentFtcSeason());
    const seasonRaw = String(url.searchParams.get('season') || defaultSeason).replace(/[^\d]/g, '').slice(0, 4);

    const allowedSeasons = new Set();
    for (let y = Number(defaultSeason); y >= 2019; y--) allowedSeasons.add(String(y));
    const season = allowedSeasons.has(seasonRaw) ? seasonRaw : defaultSeason;
    const base = 'https://api.ftcscout.org/rest/v1';

    const encodedTeam = encodeURIComponent(teamLabel);
    const encodedSeason = encodeURIComponent(season);

    const [teamRes, statsRes, eventsRes] = await Promise.all([
        fetchJsonSafe(base + '/teams/' + encodedTeam),
        fetchJsonSafe(base + '/teams/' + encodedTeam + '/quick-stats?season=' + encodedSeason),
        fetchJsonSafe(base + '/teams/' + encodedTeam + '/events/' + encodedSeason)
    ]);

    if (!teamRes.ok && teamRes.status === 404) {
        return jsonResponse({ error: 'Team #' + teamLabel + ' was not found on FTCScout.' }, 404);
    }

    if (!teamRes.ok && !statsRes.ok && !eventsRes.ok) {
        return jsonResponse(
            { error: 'Unable to reach FTCScout API right now. Please try again shortly.' },
            502
        );
    }

    const events = eventsRes.ok && Array.isArray(eventsRes.data) ? eventsRes.data : [];
    let totalWins = 0;
    let totalLosses = 0;
    let totalTies = 0;
    let bestRank = null;
    let highScore = 0;

    for (const ev of events) {
        if (ev && ev.stats) {
            totalWins += safeNum(ev.stats.wins);
            totalLosses += safeNum(ev.stats.losses);
            totalTies += safeNum(ev.stats.ties);
            const r = safeNum(ev.stats.rank);
            if (r > 0 && (bestRank === null || r < bestRank)) {
                bestRank = r;
            }
            const hs = safeNum(ev.stats.highScore ?? ev.stats.maxScore);
            if (hs > highScore) highScore = hs;
        }
    }

    const totalGames = totalWins + totalLosses + totalTies;
    const winRate = totalGames > 0 ? Math.round(((totalWins + totalTies * 0.5) / totalGames) * 100) : null;

    return jsonResponse({
        teamNumber,
        season: Number(season),
        profile: teamRes.ok ? teamRes.data : null,
        quickStats: statsRes.ok ? statsRes.data : null,
        seasonSummary: {
            eventsPlayed: events.length,
            wins: totalWins,
            losses: totalLosses,
            ties: totalTies,
            winRate,
            bestRank,
            highScore
        },
        statsNotice: !statsRes.ok
            ? 'No official OPR rankings posted yet on FTCScout for Team #' + teamLabel + ' in the ' + season + ' season.'
            : null,
        events
    });
}

export async function onRequest({ request }) {
    if (request.method.toUpperCase() === 'GET') {
        return handleGet(request);
    }
    return methodNotAllowed('GET');
}
