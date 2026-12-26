// ============================================================================
// INFINITY NET — FRC UPGRADE MODULE
// File: robotics/frc-upgrade.js
//
// Features (100% CSP-safe: no inline onclick/handlers, no external CDNs):
//   1. Drag-and-Drop Pit Kiosk Board (Edit Layout toggle, HTML5 DnD + Up/Down
//      arrows for touch, per-team localStorage persistence, 5 core widgets).
//   2. Quick FRC Notes Scratchpad (Team #, optional Match #, tag pills, short
//      note, local search/filter, offline localStorage queue + D1 sync).
//   3. FRC Stats Lookup (Statbotics EPA/W-L-T + TBA rank/matches via
//      /api/frcstats edge proxy, cached locally with last-updated timestamp).
// ============================================================================

(function () {
    'use strict';

    // ------------------------------------------------------------------------
    // Constants & Storage Keys
    // ------------------------------------------------------------------------
    const KIOSK_LAYOUT_PREFIX = 'infinitynet_pit_kiosk_layout_v1';
    const KIOSK_CHECKLIST_PREFIX = 'infinitynet_pit_kiosk_checklist_v1';
    const KIOSK_LAST_TEAM_PREFIX = 'infinitynet_pit_kiosk_team_v1';

    const FRC_NOTES_CACHE_PREFIX = 'infinitynet_frc_notes_cache_v1';
    const FRC_NOTES_QUEUE_PREFIX = 'infinitynet_frc_notes_queue_v1';

    const FRC_STATS_CACHE_PREFIX = 'infinitynet_frc_stats_cache_v1';

    const FRC_TAGS = [
        'Drivetrain',
        'Intake',
        'Shooter',
        'Climb',
        'Auto',
        'Defense',
        'Electrical',
        'Software',
        'Reliability',
        'Strategy'
    ];

    const KIOSK_WIDGET_DEFS = [
        { id: 'team-header', label: 'Team Header', span: 'lg:col-span-12' },
        { id: 'next-match', label: 'Next Match', span: 'lg:col-span-6' },
        { id: 'live-stats', label: 'Live Stats', span: 'lg:col-span-6' },
        { id: 'pit-checklist', label: 'Pit Checklist', span: 'lg:col-span-6' },
        { id: 'pinned-notes', label: 'Pinned Notes', span: 'lg:col-span-6' }
    ];

    const DEFAULT_CHECKLIST = [
        { id: 'chk_bat', text: 'Fresh battery installed & voltage checked', done: false },
        { id: 'chk_bump', text: 'Bumpers secured & correct alliance color', done: false },
        { id: 'chk_radio', text: 'Radio & Driver Station link verified', done: false },
        { id: 'chk_auto', text: 'Auto routine selected & confirmed', done: false }
    ];

    // ------------------------------------------------------------------------
    // Module State
    // ------------------------------------------------------------------------
    const state = {
        kiosk: {
            team: '',
            editMode: false,
            layout: [],
            checklist: [],
            draggingId: null
        },
        notes: {
            items: [],
            queue: [],
            pendingDeletes: [],
            pendingPatches: [],
            editingId: null,
            selectedTags: new Set(),
            scope: 'all',
            syncing: false,
            loadedOnce: false
        },
        stats: {
            currentTeam: '254',
            currentYear: String(new Date().getUTCFullYear()),
            defaultYearApplied: false,
            currentPayload: null,
            fetchSeq: 0,
            abortController: null,
            showAllMatches: false
        }
    };

    // ------------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------------
    function esc(value) {
        return String(value ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function getGroupId() {
        try {
            if (typeof hubState !== 'undefined' && hubState?.user?.group_id) {
                return String(hubState.user.group_id);
            }
        } catch {
            // ignore
        }
        return 'default';
    }

    const FRC_NOTES_OPS_PREFIX = 'infinitynet_frc_notes_ops_v1';
    const FRC_STATS_CACHE_INDEX = 'infinitynet_frc_stats_lru_v1';
    const MAX_STATS_CACHE_ENTRIES = 50;

    function cleanTeamNum(raw) {
        const digits = String(raw || '').replace(/[^\d]/g, '').replace(/^0+/, '').slice(0, 5);
        return digits && Number(digits) > 0 ? digits : '';
    }

    function toast(msg, isError = false) {
        if (typeof showHubToast === 'function') {
            showHubToast(msg, isError ? 'error' : 'info');
        }
    }

    function authHeaders(includeJson = true) {
        if (typeof getAuthHeaders === 'function') {
            return getAuthHeaders(includeJson);
        }
        return includeJson ? { 'Content-Type': 'application/json' } : {};
    }

    async function apiFetch(url, options = {}) {
        if (typeof window.infinityApiFetch === 'function') {
            return window.infinityApiFetch(url, options);
        }
        const headers = Object.assign(authHeaders(Boolean(options.body)), options.headers || {});
        const res = await fetch(url, { ...options, headers, credentials: 'same-origin' });
        const ct = res.headers.get('content-type') || '';
        const data = ct.includes('application/json') ? await res.json().catch(() => ({})) : {};
        return { res, ok: res.ok, data };
    }

    function confirmModal(opts) {
        if (typeof window.openHubConfirmModal === 'function') {
            return window.openHubConfirmModal(opts);
        }
        return Promise.resolve(window.confirm(opts.message || 'Are you sure?'));
    }

    function readJsonStorage(key, fallback) {
        try {
            const raw = localStorage.getItem(key);
            if (!raw) return fallback;
            const parsed = JSON.parse(raw);
            return parsed ?? fallback;
        } catch {
            return fallback;
        }
    }

    function writeJsonStorage(key, value) {
        try {
            localStorage.setItem(key, JSON.stringify(value));
        } catch {
            // ignore quota errors
        }
    }

    function formatTimestamp(iso) {
        if (!iso) return 'Unknown';
        const d = new Date(iso);
        if (Number.isNaN(d.getTime())) return String(iso);
        return d.toLocaleString(undefined, {
            month: 'short',
            day: 'numeric',
            hour: 'numeric',
            minute: '2-digit'
        });
    }

    function makeClientId() {
        if (window.crypto && typeof window.crypto.randomUUID === 'function') {
            return 'fn_' + window.crypto.randomUUID().replace(/-/g, '');
        }
        return 'fn_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 10);
    }

    function getDefaultTeam() {
        const last = cleanTeamNum(localStorage.getItem(KIOSK_LAST_TEAM_PREFIX + '_' + getGroupId()));
        if (last) return last;
        const grpDigits = cleanTeamNum(getGroupId());
        if (grpDigits && grpDigits.length <= 5) return grpDigits;
        return '254';
    }

    // ------------------------------------------------------------------------
    // 1. DRAG-AND-DROP PIT KIOSK BOARD
    // ------------------------------------------------------------------------
    function kioskLayoutKey(team) {
        return `${KIOSK_LAYOUT_PREFIX}_${getGroupId()}_${team || 'default'}`;
    }

    function kioskChecklistKey(team) {
        return `${KIOSK_CHECKLIST_PREFIX}_${getGroupId()}_${team || 'default'}`;
    }

    function defaultKioskLayout() {
        return KIOSK_WIDGET_DEFS.map((w) => ({ id: w.id, visible: true }));
    }

    function normalizeKioskLayout(saved) {
        const validIds = new Set(KIOSK_WIDGET_DEFS.map((w) => w.id));
        const seen = new Set();
        const out = [];
        if (Array.isArray(saved)) {
            for (const item of saved) {
                if (item && validIds.has(item.id) && !seen.has(item.id)) {
                    seen.add(item.id);
                    out.push({ id: item.id, visible: item.visible !== false });
                }
            }
        }
        for (const def of KIOSK_WIDGET_DEFS) {
            if (!seen.has(def.id)) {
                out.push({ id: def.id, visible: true });
            }
        }
        return out;
    }

    function loadKioskState(team) {
        const cleaned = cleanTeamNum(team) || getDefaultTeam();
        state.kiosk.team = cleaned;
        if (getGroupId() !== 'default') {
            try {
                localStorage.setItem(KIOSK_LAST_TEAM_PREFIX + '_' + getGroupId(), cleaned);
            } catch {
                // ignore
            }
        }
        const teamInput = document.getElementById('pit-kiosk-team-input');
        if (teamInput && teamInput.value !== cleaned) {
            teamInput.value = cleaned;
        }
        const savedLayout = readJsonStorage(kioskLayoutKey(cleaned), null);
        state.kiosk.layout = normalizeKioskLayout(savedLayout);

        const savedChecklist = readJsonStorage(kioskChecklistKey(cleaned), null);
        state.kiosk.checklist = Array.isArray(savedChecklist)
            ? savedChecklist
            : DEFAULT_CHECKLIST.map((c) => ({ ...c }));
    }

    function saveKioskLayout() {
        writeJsonStorage(kioskLayoutKey(state.kiosk.team), state.kiosk.layout);
    }

    function saveKioskChecklist() {
        writeJsonStorage(kioskChecklistKey(state.kiosk.team), state.kiosk.checklist);
    }

    function getCachedStatsForTeam(team) {
        const yr = document.getElementById('frcstats-year-select')?.value || state.stats.currentYear;
        const primary = readJsonStorage(`${FRC_STATS_CACHE_PREFIX}_${team}_${yr}`, null);
        if (primary && primary.data) return primary;
        // Fallback: check any cached year for this team
        for (let y = Number(yr); y >= 2022; y--) {
            const alt = readJsonStorage(`${FRC_STATS_CACHE_PREFIX}_${team}_${y}`, null);
            if (alt && alt.data) return alt;
        }
        return null;
    }

    function getPinnedNotesForTeam(team) {
        const tNum = Number(team);
        const all = getMergedNotes();
        const teamPinned = all.filter((n) => Number(n.team_number) === tNum && n.pinned);
        if (teamPinned.length) return teamPinned.slice(0, 6);
        const teamRecent = all.filter((n) => Number(n.team_number) === tNum);
        if (teamRecent.length) return teamRecent.slice(0, 4);
        return all.filter((n) => n.pinned).slice(0, 4);
    }

    function renderKioskWidgetBody(id) {
        const team = state.kiosk.team || getDefaultTeam();
        const cached = getCachedStatsForTeam(team);
        const sb = cached?.data?.statbotics;
        const tba = cached?.data?.tba;

        if (id === 'team-header') {
            const name = sb?.profile?.name || sb?.season?.name || `FRC Team #${team}`;
            const locParts = [
                sb?.profile?.city || '',
                sb?.profile?.state || sb?.season?.state || '',
                sb?.profile?.country || sb?.season?.country || ''
            ].filter(Boolean);
            const rec = sb?.season?.record;
            const epa = sb?.season?.epaTotal;
            return (
                '<div class="flex flex-wrap items-center justify-between gap-3">' +
                    '<div>' +
                        '<div class="flex items-center gap-2.5">' +
                            '<span class="font-mono-tech text-2xl sm:text-3xl font-extrabold neon-text">#' + esc(team) + '</span>' +
                            '<span class="text-base sm:text-lg font-bold text-white">' + esc(name) + '</span>' +
                        '</div>' +
                        '<div class="font-mono-tech text-[11px] text-emerald-300/75 mt-0.5">' +
                            (locParts.length ? esc(locParts.join(', ')) : 'Load stats in FRC Stats tab for full team profile') +
                        '</div>' +
                    '</div>' +
                    '<div class="flex flex-wrap items-center gap-2 font-mono-tech text-xs">' +
                        (epa != null ? '<span class="glass-well px-3 py-1.5 text-emerald-200">EPA <strong class="neon-text">' + esc(epa) + '</strong></span>' : '') +
                        (rec ? '<span class="glass-well px-3 py-1.5 text-emerald-200">W-L-T <strong class="text-white">' + esc(`${rec.wins}-${rec.losses}-${rec.ties}`) + '</strong></span>' : '') +
                        (tba?.bestRank != null ? '<span class="glass-well px-3 py-1.5 text-cyan-200">Best Rank <strong class="text-white">#' + esc(tba.bestRank) + '</strong></span>' : '') +
                    '</div>' +
                '</div>'
            );
        }

        if (id === 'next-match') {
            const upcoming = Array.isArray(tba?.matches)
                ? tba.matches
                    .filter((m) => !m.played)
                    .slice()
                    .sort((a, b) => {
                        const at = Number(a.time || 0);
                        const bt = Number(b.time || 0);
                        if (at > 0 && bt > 0) return at - bt;
                        if (at > 0) return -1;
                        if (bt > 0) return 1;
                        return 0;
                    })[0]
                : null;
            if (upcoming) {
                const timeStr = upcoming.time ? formatTimestamp(upcoming.time * 1000) : 'TBD';
                const allianceColor = upcoming.alliance === 'red' ? 'text-rose-300 border-rose-400/40' : 'text-sky-300 border-sky-400/40';
                return (
                    '<div class="space-y-2.5 font-mono-tech">' +
                        '<div class="flex items-center justify-between gap-2">' +
                            '<span class="text-xl font-extrabold text-white">' + esc(upcoming.label) + '</span>' +
                            '<span class="px-2.5 py-0.5 rounded border text-[11px] uppercase ' + allianceColor + '">' + esc(upcoming.alliance || 'TBA') + ' ALLIANCE</span>' +
                        '</div>' +
                        '<div class="text-xs text-emerald-200/80">Scheduled / Predicted: <strong class="text-white">' + esc(timeStr) + '</strong></div>' +
                        '<div class="text-[11px] text-emerald-300/65">Event: ' + esc(upcoming.eventKey || 'N/A') + '</div>' +
                    '</div>'
                );
            }
            const lastPlayed = Array.isArray(tba?.matches) ? tba.matches.find((m) => m.played) : null;
            return (
                '<div class="space-y-2 font-mono-tech text-xs">' +
                    '<div class="glass-well p-3 text-emerald-200/80">' +
                        (lastPlayed
                            ? 'No upcoming TBA match. Last played: <strong class="text-white">' + esc(lastPlayed.label) + '</strong> (' + esc(lastPlayed.redScore) + '–' + esc(lastPlayed.blueScore) + ', ' + esc(String(lastPlayed.outcome || '').toUpperCase()) + ').'
                            : 'No upcoming match cached for Team #' + esc(team) + '. Lookup in <strong>FRC Stats</strong> with TBA configured.') +
                    '</div>' +
                    '<button type="button" data-kiosk-action="open-stats" class="btn-glass px-3 py-1.5 text-[11px]">Lookup FRC Stats &rarr;</button>' +
                '</div>'
            );
        }

        if (id === 'live-stats') {
            if (!cached?.data) {
                return (
                    '<div class="space-y-2 font-mono-tech text-xs">' +
                        '<div class="glass-well p-3 text-emerald-300/70">No cached stats for Team #' + esc(team) + ' yet.</div>' +
                        '<button type="button" data-kiosk-action="open-stats" class="btn-neon px-3 py-1.5 text-[11px]">Fetch Stats Now &rarr;</button>' +
                    '</div>'
                );
            }
            const s = sb?.season || {};
            const rec = s.record || { wins: 0, losses: 0, ties: 0, winrate: null };
            const rankText = tba?.bestRank != null ? '#' + tba.bestRank + ' (TBA)' : (s.worldRank != null ? '#' + s.worldRank + ' (World)' : '—');
            return (
                '<div class="space-y-2.5 font-mono-tech">' +
                    '<div class="grid grid-cols-2 sm:grid-cols-4 gap-2 text-center">' +
                        '<div class="glass-well p-2"><div class="text-[10px] text-emerald-300/70">TOTAL EPA</div><div class="text-base font-extrabold neon-text">' + esc(s.epaTotal ?? '—') + '</div></div>' +
                        '<div class="glass-well p-2"><div class="text-[10px] text-emerald-300/70">AUTO</div><div class="text-base font-extrabold text-white">' + esc(s.epaAuto ?? '—') + '</div></div>' +
                        '<div class="glass-well p-2"><div class="text-[10px] text-emerald-300/70">W-L-T</div><div class="text-sm font-extrabold text-white">' + esc(`${rec.wins}-${rec.losses}-${rec.ties}`) + '</div></div>' +
                        '<div class="glass-well p-2"><div class="text-[10px] text-emerald-300/70">RANK</div><div class="text-sm font-extrabold text-cyan-300">' + esc(rankText) + '</div></div>' +
                    '</div>' +
                    '<div class="flex items-center justify-between gap-2 text-[10px] text-emerald-300/65">' +
                        '<span>Last updated: ' + esc(formatTimestamp(cached.fetchedAt)) + '</span>' +
                        '<button type="button" data-kiosk-action="refresh-stats" class="underline hover:text-emerald-200">Refresh</button>' +
                    '</div>' +
                '</div>'
            );
        }

        if (id === 'pit-checklist') {
            const rows = state.kiosk.checklist.map((item, idx) =>
                '<div class="flex items-center gap-2">' +
                    '<button type="button" data-kiosk-check="' + idx + '" class="flex-1 text-left glass-well px-3 py-2 flex items-center gap-2.5 font-mono-tech text-xs">' +
                        '<span class="w-4 h-4 rounded border flex items-center justify-center flex-shrink-0 ' +
                            (item.done ? 'bg-emerald-500 border-emerald-300 text-black font-extrabold text-[10px]' : 'border-emerald-500/40') + '">' +
                            (item.done ? '✓' : '') +
                        '</span>' +
                        '<span class="' + (item.done ? 'line-through text-emerald-300/50' : 'text-emerald-50') + '">' + esc(item.text) + '</span>' +
                    '</button>' +
                    '<button type="button" data-kiosk-check-del="' + idx + '" class="btn-glass px-2 py-2 text-[10px] text-rose-300" title="Remove item">&times;</button>' +
                '</div>'
            ).join('');

            return (
                '<div class="space-y-2">' +
                    rows +
                    '<form data-kiosk-check-form="1" class="flex gap-2 pt-1">' +
                        '<input type="text" id="kiosk-new-check-input" maxlength="80" placeholder="Add checklist item..." class="input-glass h-8 px-2.5 text-xs flex-1">' +
                        '<button type="submit" class="btn-glass h-8 px-3 text-[11px]">Add</button>' +
                        '<button type="button" data-kiosk-action="reset-checklist" class="btn-glass h-8 px-2.5 text-[10px]">Reset</button>' +
                    '</form>' +
                '</div>'
            );
        }

        if (id === 'pinned-notes') {
            const notes = getPinnedNotesForTeam(team);
            const body = notes.length
                ? notes.map((n) =>
                    '<div class="glass-well p-2.5 space-y-1 font-mono-tech text-xs">' +
                        '<div class="flex items-center justify-between gap-2 text-[10px]">' +
                            '<span class="neon-text font-bold">#' + esc(n.team_number) + (n.match_number ? ' &bull; ' + esc(n.match_number) : '') + '</span>' +
                            '<span class="text-emerald-300/60">' + (n.pinned ? 'PINNED' : 'RECENT') + (n.queued ? ' &bull; QUEUED' : '') + '</span>' +
                        '</div>' +
                        '<div class="text-emerald-50 font-sans text-xs">' + esc(n.note) + '</div>' +
                    '</div>'
                ).join('')
                : '<div class="glass-well p-3 text-center font-mono-tech text-xs text-emerald-300/65">No pinned notes yet. Add one in Quick FRC Notes!</div>';

            return (
                '<div class="space-y-2">' +
                    body +
                    '<div class="flex justify-end pt-1">' +
                        '<button type="button" data-kiosk-action="open-notes" class="btn-glass px-3 py-1.5 text-[11px]">+ Add FRC Note</button>' +
                    '</div>' +
                '</div>'
            );
        }

        return '';
    }

    function renderKioskVisibilityBar() {
        const bar = document.getElementById('pit-kiosk-visibility-bar');
        if (!bar) return;
        bar.classList.toggle('hidden', !state.kiosk.editMode);
        if (!state.kiosk.editMode) return;

        const labelById = Object.fromEntries(KIOSK_WIDGET_DEFS.map((w) => [w.id, w.label]));
        bar.innerHTML =
            '<span class="text-emerald-300/80 mr-1">WIDGETS:</span>' +
            state.kiosk.layout.map((entry) =>
                '<button type="button" data-kiosk-toggle-vis="' + esc(entry.id) + '" class="' +
                    (entry.visible ? 'btn-neon' : 'btn-glass opacity-65') + ' px-2.5 py-1 text-[10px]">' +
                    (entry.visible ? '✓ ' : '+ ') + esc(labelById[entry.id] || entry.id) +
                '</button>'
            ).join('');
    }

    function renderPitKiosk() {
        const grid = document.getElementById('pit-kiosk-widgets-grid');
        if (!grid) return;

        const editBtn = document.getElementById('btn-pit-kiosk-edit-toggle');
        const resetBtn = document.getElementById('btn-pit-kiosk-reset');
        if (editBtn) {
            editBtn.setAttribute('aria-pressed', state.kiosk.editMode ? 'true' : 'false');
            editBtn.classList.toggle('btn-neon', state.kiosk.editMode);
            editBtn.classList.toggle('btn-glass', !state.kiosk.editMode);
            editBtn.textContent = state.kiosk.editMode ? 'Done Editing' : 'Edit Layout';
        }
        if (resetBtn) {
            resetBtn.classList.toggle('hidden', !state.kiosk.editMode);
        }

        renderKioskVisibilityBar();

        const defMap = Object.fromEntries(KIOSK_WIDGET_DEFS.map((w) => [w.id, w]));
        const visibleItems = state.kiosk.layout.filter((item) => item.visible);

        if (!visibleItems.length) {
            grid.innerHTML =
                '<div class="col-span-full glass-well p-6 text-center font-mono-tech text-xs text-emerald-300/70">' +
                    (state.kiosk.editMode
                        ? 'All widgets are hidden. Use the <strong>WIDGETS</strong> bar above to turn widgets back on.'
                        : 'All widgets are hidden. Click <strong>Edit Layout</strong> to turn widgets back on.') +
                '</div>';
            return;
        }

        const prevCheckInput = document.getElementById('kiosk-new-check-input');
        const hadCheckFocus = prevCheckInput && document.activeElement === prevCheckInput;
        const prevCheckDraft = prevCheckInput ? prevCheckInput.value : '';

        grid.innerHTML = visibleItems.map((entry, idx) => {
            const def = defMap[entry.id] || { id: entry.id, label: entry.id, span: 'lg:col-span-6' };
            const isFirst = idx === 0;
            const isLast = idx === visibleItems.length - 1;
            const editControls = state.kiosk.editMode
                ? '<div class="flex items-center gap-1 font-mono-tech text-[10px]">' +
                    '<span class="kiosk-drag-handle btn-glass px-2 py-1" title="Drag to reorder">&#8942;&#8942;</span>' +
                    '<button type="button" data-kiosk-move="' + esc(entry.id) + '" data-delta="-1" class="btn-glass px-2 py-1' + (isFirst ? ' opacity-40' : '') + '"' + (isFirst ? ' disabled' : '') + ' title="Move Up">&uarr;</button>' +
                    '<button type="button" data-kiosk-move="' + esc(entry.id) + '" data-delta="1" class="btn-glass px-2 py-1' + (isLast ? ' opacity-40' : '') + '"' + (isLast ? ' disabled' : '') + ' title="Move Down">&darr;</button>' +
                    '<button type="button" data-kiosk-toggle-vis="' + esc(entry.id) + '" class="btn-glass px-2 py-1 text-rose-300" title="Hide Widget">Hide</button>' +
                  '</div>'
                : '';

            return (
                '<div class="' + esc(def.span) + ' glass-well p-4 space-y-3 kiosk-widget-card' + (state.kiosk.editMode ? ' kiosk-edit-active' : '') + '" ' +
                    'data-kiosk-widget-id="' + esc(entry.id) + '" ' +
                    (state.kiosk.editMode ? 'draggable="true"' : 'draggable="false"') + '>' +
                    '<div class="flex items-center justify-between gap-2 border-b border-emerald-500/20 pb-2">' +
                        '<h3 class="font-mono-tech text-xs font-extrabold neon-text uppercase">' + esc(def.label) + '</h3>' +
                        editControls +
                    '</div>' +
                    renderKioskWidgetBody(entry.id) +
                '</div>'
            );
        }).join('');

        if (prevCheckDraft || hadCheckFocus) {
            const nextCheckInput = document.getElementById('kiosk-new-check-input');
            if (nextCheckInput) {
                if (prevCheckDraft) nextCheckInput.value = prevCheckDraft;
                if (hadCheckFocus) nextCheckInput.focus();
            }
        }
    }

    function moveKioskWidget(widgetId, delta) {
        const visibleIds = state.kiosk.layout.filter((i) => i.visible).map((i) => i.id);
        const curVisIdx = visibleIds.indexOf(widgetId);
        const targetVisIdx = curVisIdx + delta;
        if (curVisIdx < 0 || targetVisIdx < 0 || targetVisIdx >= visibleIds.length) return;
        const swapId = visibleIds[targetVisIdx];
        const idxA = state.kiosk.layout.findIndex((i) => i.id === widgetId);
        const idxB = state.kiosk.layout.findIndex((i) => i.id === swapId);
        if (idxA < 0 || idxB < 0) return;
        const tmp = state.kiosk.layout[idxA];
        state.kiosk.layout[idxA] = state.kiosk.layout[idxB];
        state.kiosk.layout[idxB] = tmp;
        saveKioskLayout();
        renderPitKiosk();
    }

    function reorderKioskWidgetBefore(sourceId, targetId) {
        if (!sourceId || !targetId || sourceId === targetId) return;
        const fromIdx = state.kiosk.layout.findIndex((i) => i.id === sourceId);
        const toIdx = state.kiosk.layout.findIndex((i) => i.id === targetId);
        if (fromIdx < 0 || toIdx < 0) return;
        const [moved] = state.kiosk.layout.splice(fromIdx, 1);
        state.kiosk.layout.splice(toIdx, 0, moved);
        saveKioskLayout();
        renderPitKiosk();
    }

    function toggleKioskWidgetVisibility(widgetId) {
        const entry = state.kiosk.layout.find((i) => i.id === widgetId);
        if (!entry) return;
        entry.visible = !entry.visible;
        saveKioskLayout();
        renderPitKiosk();
    }

    function bindPitKioskEvents() {
        const loadBtn = document.getElementById('btn-pit-kiosk-load-team');
        const teamInput = document.getElementById('pit-kiosk-team-input');
        const editBtn = document.getElementById('btn-pit-kiosk-edit-toggle');
        const resetBtn = document.getElementById('btn-pit-kiosk-reset');
        const visBar = document.getElementById('pit-kiosk-visibility-bar');
        const grid = document.getElementById('pit-kiosk-widgets-grid');

        if (loadBtn && teamInput) {
            loadBtn.addEventListener('click', () => {
                const t = cleanTeamNum(teamInput.value) || getDefaultTeam();
                loadKioskState(t);
                renderPitKiosk();
                toast(`Loaded Pit Kiosk layout for Team #${t}`);
            });
            teamInput.addEventListener('keydown', (e) => {
                if (e.key === 'Enter') {
                    e.preventDefault();
                    loadBtn.click();
                }
            });
        }

        if (editBtn) {
            editBtn.addEventListener('click', () => {
                state.kiosk.editMode = !state.kiosk.editMode;
                renderPitKiosk();
            });
        }

        if (resetBtn) {
            resetBtn.addEventListener('click', () => {
                state.kiosk.layout = defaultKioskLayout();
                saveKioskLayout();
                renderPitKiosk();
                toast(`Pit Kiosk layout reset for Team #${state.kiosk.team}`);
            });
        }

        if (visBar) {
            visBar.addEventListener('click', (e) => {
                const btn = e.target.closest('[data-kiosk-toggle-vis]');
                if (!btn) return;
                toggleKioskWidgetVisibility(btn.getAttribute('data-kiosk-toggle-vis'));
            });
        }

        if (!grid) return;

        grid.addEventListener('click', (e) => {
            const moveBtn = e.target.closest('[data-kiosk-move]');
            if (moveBtn) {
                moveKioskWidget(moveBtn.getAttribute('data-kiosk-move'), Number(moveBtn.getAttribute('data-delta')));
                return;
            }
            const visBtn = e.target.closest('[data-kiosk-toggle-vis]');
            if (visBtn) {
                toggleKioskWidgetVisibility(visBtn.getAttribute('data-kiosk-toggle-vis'));
                return;
            }
            const checkBtn = e.target.closest('[data-kiosk-check]');
            if (checkBtn) {
                const idx = Number(checkBtn.getAttribute('data-kiosk-check'));
                if (state.kiosk.checklist[idx]) {
                    state.kiosk.checklist[idx].done = !state.kiosk.checklist[idx].done;
                    saveKioskChecklist();
                    renderPitKiosk();
                }
                return;
            }
            const delBtn = e.target.closest('[data-kiosk-check-del]');
            if (delBtn) {
                const idx = Number(delBtn.getAttribute('data-kiosk-check-del'));
                state.kiosk.checklist.splice(idx, 1);
                saveKioskChecklist();
                renderPitKiosk();
                return;
            }
            const actionBtn = e.target.closest('[data-kiosk-action]');
            if (actionBtn) {
                const action = actionBtn.getAttribute('data-kiosk-action');
                if (action === 'reset-checklist') {
                    state.kiosk.checklist.forEach((c) => { c.done = false; });
                    saveKioskChecklist();
                    renderPitKiosk();
                } else if (action === 'open-stats') {
                    const statsInput = document.getElementById('frcstats-team-input');
                    if (statsInput) statsInput.value = state.kiosk.team;
                    if (typeof switchHubTab === 'function') switchHubTab('frcstats');
                    lookupFrcStats(state.kiosk.team, null, false);
                } else if (action === 'refresh-stats') {
                    lookupFrcStats(state.kiosk.team, null, true).then(() => renderPitKiosk());
                } else if (action === 'open-notes') {
                    const ntInput = document.getElementById('frcnotes-team-input');
                    if (ntInput) ntInput.value = state.kiosk.team;
                    if (typeof switchHubTab === 'function') switchHubTab('frcnotes');
                }
            }
        });

        grid.addEventListener('submit', (e) => {
            const form = e.target.closest('[data-kiosk-check-form]');
            if (!form) return;
            e.preventDefault();
            const input = document.getElementById('kiosk-new-check-input');
            const text = String(input?.value || '').trim().slice(0, 80);
            if (!text) return;
            state.kiosk.checklist.push({ id: makeClientId(), text, done: false });
            saveKioskChecklist();
            renderPitKiosk();
        });

        // Vanilla HTML5 Drag-and-Drop (restricted to .kiosk-drag-handle)
        let pointerOnHandle = false;
        grid.addEventListener('pointerdown', (e) => {
            pointerOnHandle = Boolean(e.target.closest('.kiosk-drag-handle'));
        });
        grid.addEventListener('dragstart', (e) => {
            if (!state.kiosk.editMode) { e.preventDefault(); return; }
            if (!pointerOnHandle && !e.target.closest('.kiosk-drag-handle')) {
                e.preventDefault();
                return;
            }
            const card = e.target.closest('[data-kiosk-widget-id]');
            if (!card) return;
            state.kiosk.draggingId = card.getAttribute('data-kiosk-widget-id');
            card.classList.add('kiosk-dragging');
            if (e.dataTransfer) {
                e.dataTransfer.effectAllowed = 'move';
                e.dataTransfer.setData('text/plain', state.kiosk.draggingId);
            }
        });

        grid.addEventListener('dragover', (e) => {
            if (!state.kiosk.editMode || !state.kiosk.draggingId) return;
            const card = e.target.closest('[data-kiosk-widget-id]');
            if (!card) return;
            e.preventDefault();
            if (e.dataTransfer) e.dataTransfer.dropEffect = 'move';
            grid.querySelectorAll('.kiosk-drop-target').forEach((el) => {
                if (el !== card) el.classList.remove('kiosk-drop-target');
            });
            if (card.getAttribute('data-kiosk-widget-id') !== state.kiosk.draggingId) {
                card.classList.add('kiosk-drop-target');
            }
        });

        grid.addEventListener('dragleave', (e) => {
            const card = e.target.closest('[data-kiosk-widget-id]');
            if (card && !card.contains(e.relatedTarget)) {
                card.classList.remove('kiosk-drop-target');
            }
        });

        grid.addEventListener('drop', (e) => {
            if (!state.kiosk.editMode) return;
            const card = e.target.closest('[data-kiosk-widget-id]');
            if (!card) return;
            e.preventDefault();
            const sourceId = state.kiosk.draggingId || e.dataTransfer?.getData('text/plain');
            const targetId = card.getAttribute('data-kiosk-widget-id');
            card.classList.remove('kiosk-drop-target');
            state.kiosk.draggingId = null;
            reorderKioskWidgetBefore(sourceId, targetId);
        });

        grid.addEventListener('dragend', () => {
            state.kiosk.draggingId = null;
            grid.querySelectorAll('.kiosk-dragging, .kiosk-drop-target').forEach((el) => {
                el.classList.remove('kiosk-dragging', 'kiosk-drop-target');
            });
        });
    }

    // ------------------------------------------------------------------------
    // 2. QUICK FRC NOTES (OFFLINE LOCALSTORAGE QUEUE + D1 SYNC)
    // ------------------------------------------------------------------------
    function notesCacheKey() {
        return `${FRC_NOTES_CACHE_PREFIX}_${getGroupId()}`;
    }

    function notesQueueKey() {
        return `${FRC_NOTES_QUEUE_PREFIX}_${getGroupId()}`;
    }

    function notesOpsKey() {
        return `${FRC_NOTES_OPS_PREFIX}_${getGroupId()}`;
    }

    function loadNotesFromStorage() {
        const cached = readJsonStorage(notesCacheKey(), []);
        const queued = readJsonStorage(notesQueueKey(), []);
        const ops = readJsonStorage(notesOpsKey(), {});
        state.notes.items = Array.isArray(cached) ? cached : [];
        state.notes.queue = Array.isArray(queued) ? queued : [];
        state.notes.pendingDeletes = Array.isArray(ops?.deletes) ? ops.deletes : [];
        state.notes.pendingPatches = Array.isArray(ops?.patches) ? ops.patches : [];
        updateNotesQueueBadge();
    }

    function saveNotesToStorage() {
        writeJsonStorage(notesCacheKey(), state.notes.items);
        writeJsonStorage(notesQueueKey(), state.notes.queue);
        writeJsonStorage(notesOpsKey(), {
            deletes: state.notes.pendingDeletes,
            patches: state.notes.pendingPatches
        });
        updateNotesQueueBadge();
    }

    function updateNotesQueueBadge() {
        const cnt = state.notes.queue.length + state.notes.pendingDeletes.length + state.notes.pendingPatches.length;
        const countEl = document.getElementById('frcnotes-queue-count');
        const syncBtn = document.getElementById('btn-frcnotes-sync');
        if (countEl) countEl.textContent = String(cnt);
        if (syncBtn) {
            syncBtn.classList.toggle('border-amber-400/60', cnt > 0);
            syncBtn.classList.toggle('text-amber-300', cnt > 0);
        }
    }

    function setNotesStatus(text) {
        const el = document.getElementById('frcnotes-sync-status');
        if (el) el.textContent = text;
    }

    function getMergedNotes() {
        const queuedIds = new Set(state.notes.queue.map((q) => q.client_id));
        const serverItems = state.notes.items.filter((i) => !queuedIds.has(i.client_id));
        return [...state.notes.queue.map((q) => ({ ...q, queued: true })), ...serverItems];
    }

    function renderNotesTagControls() {
        const container = document.getElementById('frcnotes-tag-pills');
        if (container) {
            container.innerHTML = FRC_TAGS.map((tag) =>
                '<button type="button" data-frc-tag-pill="' + esc(tag) + '" class="frc-tag-pill' +
                    (state.notes.selectedTags.has(tag) ? ' active' : '') + '">' + esc(tag) + '</button>'
            ).join('');
        }

        const filterSelect = document.getElementById('frcnotes-filter-tag');
        if (filterSelect && filterSelect.options.length <= 1) {
            FRC_TAGS.forEach((tag) => {
                const opt = document.createElement('option');
                opt.value = tag;
                opt.textContent = tag;
                filterSelect.appendChild(opt);
            });
        }
    }

    function renderFrcNotesList() {
        const listEl = document.getElementById('frcnotes-list');
        const countEl = document.getElementById('frcnotes-feed-count');
        if (!listEl) return;

        const search = String(document.getElementById('frcnotes-search-input')?.value || '').trim().toLowerCase();
        const teamFilter = cleanTeamNum(document.getElementById('frcnotes-filter-team')?.value || '');
        const tagFilter = String(document.getElementById('frcnotes-filter-tag')?.value || '').trim();

        let filtered = getMergedNotes();
        if (state.notes.scope === 'pinned') {
            filtered = filtered.filter((n) => n.pinned);
        } else if (state.notes.scope === 'queued') {
            filtered = filtered.filter((n) => n.queued);
        }
        if (teamFilter) {
            filtered = filtered.filter((n) => String(n.team_number) === teamFilter);
        }
        if (tagFilter) {
            filtered = filtered.filter((n) => Array.isArray(n.tags) && n.tags.includes(tagFilter));
        }
        if (search) {
            filtered = filtered.filter((n) =>
                String(n.team_number).includes(search) ||
                String(n.match_number || '').toLowerCase().includes(search) ||
                String(n.note || '').toLowerCase().includes(search) ||
                (Array.isArray(n.tags) && n.tags.some((t) => t.toLowerCase().includes(search)))
            );
        }

        if (countEl) countEl.textContent = String(filtered.length);

        if (!filtered.length) {
            listEl.innerHTML =
                '<div class="glass-well p-6 text-center font-mono-tech text-xs text-emerald-300/65">' +
                    'No matching FRC notes yet. Add a quick observation on the left!' +
                '</div>';
            return;
        }

        listEl.innerHTML = filtered.map((n) => {
            const tagsHtml = (Array.isArray(n.tags) ? n.tags : []).map((t) =>
                '<span class="px-2 py-0.5 rounded-full border border-emerald-500/35 bg-emerald-500/10 font-mono-tech text-[10px] text-emerald-200">' + esc(t) + '</span>'
            ).join('');
            const idAttr = n.queued ? '' : ' data-note-id="' + esc(n.id) + '"';
            const clientAttr = ' data-note-client-id="' + esc(n.client_id || '') + '"';
            return (
                '<article class="glass-well p-3 space-y-2">' +
                    '<div class="flex flex-wrap items-center justify-between gap-2">' +
                        '<div class="flex flex-wrap items-center gap-2 font-mono-tech text-xs">' +
                            '<button type="button" data-note-action="lookup-team" data-team="' + esc(n.team_number) + '" class="neon-text font-extrabold hover:underline" title="Open FRC Stats for #' + esc(n.team_number) + '">#' + esc(n.team_number) + '</button>' +
                            (n.match_number ? '<span class="px-2 py-0.5 rounded bg-white/10 text-white text-[10px]">' + esc(n.match_number) + '</span>' : '') +
                            (n.pinned ? '<span class="px-2 py-0.5 rounded border border-emerald-400/50 text-emerald-300 text-[10px]">PINNED</span>' : '') +
                            (n.queued ? '<span class="px-2 py-0.5 rounded border border-amber-400/50 text-amber-300 text-[10px]">OFFLINE QUEUED</span>' : '') +
                        '</div>' +
                        '<div class="flex items-center gap-1.5 font-mono-tech text-[10px]">' +
                            '<button type="button" data-note-action="edit"' + idAttr + clientAttr + ' class="btn-glass px-2 py-0.5">Edit</button>' +
                            '<button type="button" data-note-action="pin"' + idAttr + clientAttr + ' class="btn-glass px-2 py-0.5">' + (n.pinned ? 'Unpin' : 'Pin') + '</button>' +
                            '<button type="button" data-note-action="delete"' + idAttr + clientAttr + ' class="btn-glass px-2 py-0.5 text-rose-300">Del</button>' +
                        '</div>' +
                    '</div>' +
                    (state.notes.editingId && String(state.notes.editingId) === String(n.id || n.client_id)
                        ? '<div class="space-y-1.5">' +
                              '<textarea data-note-edit-text="1" rows="3" maxlength="500" class="input-glass p-2 text-xs w-full">' + esc(n.note) + '</textarea>' +
                              '<div class="flex justify-end gap-1.5">' +
                                  '<button type="button" data-note-action="cancel-edit" class="btn-glass px-2.5 py-1 text-[10px]">Cancel</button>' +
                                  '<button type="button" data-note-action="save-edit"' + idAttr + clientAttr + ' class="btn-neon px-2.5 py-1 text-[10px]">Save</button>' +
                              '</div>' +
                          '</div>'
                        : '<p class="text-xs sm:text-sm text-emerald-50 whitespace-pre-wrap break-words">' + esc(n.note) + '</p>') +
                    (tagsHtml ? '<div class="flex flex-wrap gap-1">' + tagsHtml + '</div>' : '') +
                    '<div class="font-mono-tech text-[10px] text-emerald-300/55">' +
                        esc(n.author || 'local') + ' &bull; ' + esc(formatTimestamp(n.created_at)) +
                    '</div>' +
                '</article>'
            );
        }).join('');
    }

    async function fetchFrcNotesFromServer(showFeedback = false) {
        if (typeof hubState === 'undefined' || !hubState?.user) {
            renderFrcNotesList();
            return;
        }
        try {
            const { ok, data } = await apiFetch('/api/frc-notes');
            if (!ok) {
                if (showFeedback) setNotesStatus('Offline or D1 unavailable — showing local cache.');
                return;
            }
            if (Array.isArray(data.notes)) {
                const pendingDelSet = new Set(state.notes.pendingDeletes.map(String));
                state.notes.items = data.notes.filter((n) => !pendingDelSet.has(String(n.id)));
                state.notes.loadedOnce = true;
                saveNotesToStorage();
                renderFrcNotesList();
                renderPitKiosk();
                if (showFeedback) setNotesStatus(`Synced ${state.notes.items.length} note(s) from D1.`);
            }
        } catch {
            if (showFeedback) setNotesStatus('Offline — showing locally cached notes.');
        }
    }

    async function flushFrcNotesQueue(showFeedback = false) {
        const hasPending = state.notes.queue.length || state.notes.pendingPatches.length || state.notes.pendingDeletes.length;
        if (state.notes.syncing || !hasPending) {
            if (showFeedback && !hasPending) {
                await fetchFrcNotesFromServer(true);
            }
            return;
        }
        if (typeof hubState === 'undefined' || !hubState?.user) {
            if (showFeedback) setNotesStatus('Sign in to sync queued notes to D1.');
            return;
        }
        if (!navigator.onLine) {
            if (showFeedback) setNotesStatus('Still offline — notes stay safely queued locally.');
            return;
        }

        state.notes.syncing = true;
        let syncedCount = 0;
        let droppedCount = 0;

        try {
            // Snapshot IDs so notes added mid-flush are NEVER wiped!
            const snapshot = state.notes.queue.slice();
            const removeClientIds = new Set();

            for (const item of snapshot) {
                try {
                    const { res } = await apiFetch('/api/frc-notes', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            client_id: item.client_id,
                            team_number: item.team_number,
                            match_number: item.match_number,
                            tags: item.tags,
                            note: item.note,
                            pinned: item.pinned
                        })
                    });
                    if (res.ok) {
                        syncedCount++;
                        removeClientIds.add(item.client_id);
                    } else if (res.status >= 400 && res.status < 500 && res.status !== 401 && res.status !== 429) {
                        droppedCount++;
                        removeClientIds.add(item.client_id);
                    }
                } catch {
                    // keep in queue for retry
                }
            }
            if (removeClientIds.size) {
                state.notes.queue = state.notes.queue.filter((q) => !removeClientIds.has(q.client_id));
            }

            // Flush offline PATCH queue
            const patchSnap = state.notes.pendingPatches.slice();
            const donePatchIds = new Set();
            for (const p of patchSnap) {
                try {
                    const { res } = await apiFetch('/api/frc-notes', {
                        method: 'PATCH',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify(p.payload)
                    });
                    if (res.ok || (res.status >= 400 && res.status < 500 && res.status !== 401 && res.status !== 429)) {
                        donePatchIds.add(p.opId);
                    }
                } catch { /* keep */ }
            }
            if (donePatchIds.size) {
                state.notes.pendingPatches = state.notes.pendingPatches.filter((p) => !donePatchIds.has(p.opId));
            }

            // Flush offline DELETE queue
            const delSnap = state.notes.pendingDeletes.slice();
            const doneDels = new Set();
            for (const delId of delSnap) {
                try {
                    const { res } = await apiFetch(`/api/frc-notes?id=${encodeURIComponent(delId)}`, { method: 'DELETE' });
                    if (res.ok || res.status === 404 || res.status === 403) {
                        doneDels.add(String(delId));
                    }
                } catch { /* keep */ }
            }
            if (doneDels.size) {
                state.notes.pendingDeletes = state.notes.pendingDeletes.filter((id) => !doneDels.has(String(id)));
            }

            saveNotesToStorage();
        } finally {
            state.notes.syncing = false;
        }

        if (droppedCount > 0) {
            toast(`${droppedCount} queued note(s) rejected by validation`, true);
        }
        if (syncedCount > 0) {
            setNotesStatus(`Synced ${syncedCount} queued note(s) to D1.`);
            toast(`Synced ${syncedCount} FRC note(s) to D1`);
            await fetchFrcNotesFromServer(false);
        } else if (state.notes.queue.length > 0 && showFeedback) {
            setNotesStatus(`${state.notes.queue.length} note(s) still queued — will retry when online.`);
        }
        renderFrcNotesList();
        renderPitKiosk();

        // Re-run if another note arrived while flushing
        if (state.notes.queue.length > 0 && navigator.onLine && syncedCount > 0) {
            flushFrcNotesQueue(false);
        }
    }

    async function handleFrcNoteSubmit(e) {
        e.preventDefault();
        const teamEl = document.getElementById('frcnotes-team-input');
        const matchEl = document.getElementById('frcnotes-match-input');
        const textEl = document.getElementById('frcnotes-text-input');
        const pinEl = document.getElementById('frcnotes-pin-input');

        const teamNumber = Number(cleanTeamNum(teamEl?.value));
        const matchNumber = String(matchEl?.value || '').trim().slice(0, 24);
        const noteText = String(textEl?.value || '').trim().slice(0, 500);
        const pinned = Boolean(pinEl?.checked);
        const tags = Array.from(state.notes.selectedTags);

        if (!teamNumber || teamNumber <= 0) {
            toast('Enter a valid FRC Team #', true);
            return;
        }
        if (!noteText) {
            toast('Enter a short note', true);
            return;
        }

        const localEntry = {
            id: null,
            client_id: makeClientId(),
            team_number: teamNumber,
            match_number: matchNumber,
            tags,
            note: noteText,
            pinned,
            author: (typeof hubState !== 'undefined' && hubState?.user?.username) ? hubState.user.username : 'local',
            created_at: new Date().toISOString()
        };

        // Queue locally first (offline-first UX)
        state.notes.queue.unshift(localEntry);
        saveNotesToStorage();

        // Clear text input while preserving Team # for rapid pit logging
        if (textEl) textEl.value = '';
        if (matchEl) matchEl.value = '';
        if (pinEl) pinEl.checked = false;
        const charEl = document.getElementById('frcnotes-char-count');
        if (charEl) charEl.textContent = '0/500';
        state.notes.selectedTags.clear();
        renderNotesTagControls();
        renderFrcNotesList();
        renderPitKiosk();

        if (navigator.onLine && typeof hubState !== 'undefined' && hubState?.user) {
            setNotesStatus('Syncing note to D1...');
            await flushFrcNotesQueue(false);
        } else {
            setNotesStatus('Saved offline to localStorage queue — will sync when online.');
            toast(`Saved FRC note for #${teamNumber} (offline queue)`);
        }
    }

    async function togglePinNote(noteId, clientId) {
        if (clientId) {
            const qItem = state.notes.queue.find((q) => q.client_id === clientId);
            if (qItem) {
                qItem.pinned = !qItem.pinned;
                saveNotesToStorage();
                renderFrcNotesList();
                renderPitKiosk();
                return;
            }
        }
        const localItem = state.notes.items.find((n) => String(n.id) === String(noteId));
        if (!localItem) return;
        const nextPinned = !localItem.pinned;
        localItem.pinned = nextPinned;
        saveNotesToStorage();
        renderFrcNotesList();
        renderPitKiosk();

        try {
            const { ok } = await apiFetch('/api/frc-notes', {
                method: 'PATCH',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ id: Number(noteId), pinned: nextPinned })
            });
            if (!ok) throw new Error('Patch failed');
        } catch {
            state.notes.pendingPatches.push({ opId: makeClientId(), payload: { id: Number(noteId), pinned: nextPinned } });
            saveNotesToStorage();
            toast('Pin queued offline — will sync when online', true);
        }
    }

    async function saveEditedNote(noteId, clientId, newText) {
        const cleaned = String(newText || '').trim().slice(0, 500);
        if (!cleaned) {
            toast('Note text cannot be empty', true);
            return;
        }
        state.notes.editingId = null;
        if (clientId && !noteId) {
            const qItem = state.notes.queue.find((q) => q.client_id === clientId);
            if (qItem) qItem.note = cleaned;
            saveNotesToStorage();
            renderFrcNotesList();
            renderPitKiosk();
            return;
        }
        const idNum = Number(noteId);
        const item = state.notes.items.find((n) => Number(n.id) === idNum);
        if (item) item.note = cleaned;
        saveNotesToStorage();
        renderFrcNotesList();
        renderPitKiosk();

        try {
            const { ok } = await apiFetch('/api/frc-notes', {
                method: 'PATCH',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ id: idNum, note: cleaned })
            });
            if (!ok) throw new Error('Patch failed');
            toast('Updated FRC note');
        } catch {
            state.notes.pendingPatches.push({ opId: makeClientId(), payload: { id: idNum, note: cleaned } });
            saveNotesToStorage();
            toast('Edit queued offline — will sync when online', true);
        }
    }

    async function deleteNote(noteId, clientId) {
        const okConfirm = await confirmModal({
            title: 'Delete FRC Note',
            message: 'Remove this FRC scouting note?',
            confirmLabel: 'Delete',
            danger: true
        });
        if (!okConfirm) return;
        if (clientId && !noteId) {
            state.notes.queue = state.notes.queue.filter((q) => q.client_id !== clientId);
            saveNotesToStorage();
            renderFrcNotesList();
            renderPitKiosk();
            toast('Removed queued note');
            return;
        }
        const idNum = Number(noteId);
        if (!idNum) return;
        state.notes.items = state.notes.items.filter((n) => Number(n.id) !== idNum);
        saveNotesToStorage();
        renderFrcNotesList();
        renderPitKiosk();

        try {
            const { res, ok, data } = await apiFetch(`/api/frc-notes?id=${encodeURIComponent(idNum)}`, { method: 'DELETE' });
            if (ok) {
                toast('Deleted FRC note');
            } else if (res.status === 403) {
                toast(data?.error || 'Not permitted to delete that note', true);
                fetchFrcNotesFromServer(false);
            } else {
                throw new Error('Retry later');
            }
        } catch {
            if (!state.notes.pendingDeletes.includes(idNum)) state.notes.pendingDeletes.push(idNum);
            saveNotesToStorage();
            toast('Delete queued offline', true);
        }
    }

    function bindFrcNotesEvents() {
        const form = document.getElementById('frcnotes-form');
        const pills = document.getElementById('frcnotes-tag-pills');
        const textEl = document.getElementById('frcnotes-text-input');
        const charEl = document.getElementById('frcnotes-char-count');
        const syncBtn = document.getElementById('btn-frcnotes-sync');
        const scopeBar = document.getElementById('frcnotes-view-filters');
        const searchEl = document.getElementById('frcnotes-search-input');
        const filterTeamEl = document.getElementById('frcnotes-filter-team');
        const filterTagEl = document.getElementById('frcnotes-filter-tag');
        const listEl = document.getElementById('frcnotes-list');

        if (form) {
            form.addEventListener('submit', handleFrcNoteSubmit);
            if (textEl) {
                textEl.addEventListener('keydown', (e) => {
                    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
                        e.preventDefault();
                        form.requestSubmit();
                    }
                });
            }
        }

        if (pills) {
            pills.addEventListener('click', (e) => {
                const btn = e.target.closest('[data-frc-tag-pill]');
                if (!btn) return;
                const tag = btn.getAttribute('data-frc-tag-pill');
                if (state.notes.selectedTags.has(tag)) {
                    state.notes.selectedTags.delete(tag);
                } else {
                    state.notes.selectedTags.add(tag);
                }
                renderNotesTagControls();
            });
        }

        if (textEl && charEl) {
            textEl.addEventListener('input', () => {
                charEl.textContent = `${textEl.value.length}/500`;
            });
        }

        if (syncBtn) {
            syncBtn.addEventListener('click', () => flushFrcNotesQueue(true));
        }

        if (scopeBar) {
            scopeBar.addEventListener('click', (e) => {
                const btn = e.target.closest('[data-notes-scope]');
                if (!btn) return;
                state.notes.scope = btn.getAttribute('data-notes-scope') || 'all';
                scopeBar.querySelectorAll('[data-notes-scope]').forEach((el) => {
                    const active = el.getAttribute('data-notes-scope') === state.notes.scope;
                    el.classList.toggle('btn-neon', active);
                    el.classList.toggle('btn-glass', !active);
                });
                renderFrcNotesList();
            });
        }

        [searchEl, filterTeamEl, filterTagEl].forEach((el) => {
            if (!el) return;
            el.addEventListener('input', renderFrcNotesList);
            el.addEventListener('change', renderFrcNotesList);
        });

        if (listEl) {
            listEl.addEventListener('click', (e) => {
                const btn = e.target.closest('[data-note-action]');
                if (!btn) return;
                const action = btn.getAttribute('data-note-action');
                const noteId = btn.getAttribute('data-note-id') || '';
                const clientId = btn.getAttribute('data-note-client-id') || '';
                if (action === 'pin') togglePinNote(noteId, clientId);
                else if (action === 'delete') deleteNote(noteId, clientId);
                else if (action === 'edit') { state.notes.editingId = noteId || clientId; renderFrcNotesList(); }
                else if (action === 'cancel-edit') { state.notes.editingId = null; renderFrcNotesList(); }
                else if (action === 'save-edit') {
                    const card = btn.closest('article');
                    const ta = card?.querySelector('[data-note-edit-text]');
                    saveEditedNote(noteId, clientId, ta?.value || '');
                } else if (action === 'lookup-team') {
                    const tm = cleanTeamNum(btn.getAttribute('data-team'));
                    if (tm) {
                        const input = document.getElementById('frcstats-team-input');
                        if (input) input.value = tm;
                        if (typeof switchHubTab === 'function') switchHubTab('frcstats');
                        lookupFrcStats(tm, null, false);
                    }
                }
            });
        }
    }

    // ------------------------------------------------------------------------
    // 3. FRC STATS LOOKUP (STATBOTICS + TBA, LOCAL CACHE + TIMESTAMP)
    // ------------------------------------------------------------------------
    function statsCacheKey(team, year) {
        return `${FRC_STATS_CACHE_PREFIX}_${team}_${year}`;
    }

    function writeStatsCache(key, entry) {
        writeJsonStorage(key, entry);
        let lru = readJsonStorage(FRC_STATS_CACHE_INDEX, []);
        if (!Array.isArray(lru)) lru = [];
        lru = [key, ...lru.filter((k) => k !== key)];
        while (lru.length > MAX_STATS_CACHE_ENTRIES) {
            const drop = lru.pop();
            try { localStorage.removeItem(drop); } catch { /* ignore */ }
        }
        writeJsonStorage(FRC_STATS_CACHE_INDEX, lru);
    }

    function clearAllStatsCache(silent = false) {
        const lru = readJsonStorage(FRC_STATS_CACHE_INDEX, []);
        const keysToRemove = new Set(Array.isArray(lru) ? lru : []);
        try {
            for (let i = 0; i < localStorage.length; i++) {
                const k = localStorage.key(i);
                if (k && k.startsWith(FRC_STATS_CACHE_PREFIX + '_')) keysToRemove.add(k);
            }
            keysToRemove.forEach((k) => localStorage.removeItem(k));
            localStorage.removeItem(FRC_STATS_CACHE_INDEX);
        } catch { /* ignore */ }
        state.stats.currentPayload = null;
        if (!silent) toast('Cleared cached FRC stats');
    }

    function updateStatsCacheBadge(text, isCached = false) {
        const badge = document.getElementById('frcstats-cache-badge');
        if (!badge) return;
        if (!text) {
            badge.classList.add('hidden');
            badge.textContent = '';
            return;
        }
        badge.textContent = text;
        badge.classList.remove('hidden');
        badge.classList.toggle('text-amber-300', isCached);
        badge.classList.toggle('text-emerald-300', !isCached);
    }

    function renderFrcStats(payload, fetchedAt, fromCache = false) {
        const container = document.getElementById('frcstats-results-container');
        if (!container) return;

        const sb = payload.statbotics || {};
        const tba = payload.tba || {};
        const prof = sb.profile || {};
        const season = sb.season || {};
        const rec = season.record || { wins: 0, losses: 0, ties: 0, winrate: null };
        const teamName = prof.name || season.name || `FRC Team #${payload.teamNumber}`;
        const loc = [prof.city, prof.state || season.state, prof.country || season.country].filter(Boolean).join(', ');

        updateStatsCacheBadge(
            (fromCache ? 'CACHED • ' : 'LIVE • ') + 'Last updated: ' + formatTimestamp(fetchedAt),
            fromCache
        );

        const eventsHtml = Array.isArray(tba.events) && tba.events.length
            ? '<div class="grid grid-cols-1 md:grid-cols-2 gap-3">' + tba.events.map((ev) =>
                '<div class="glass-well p-3 space-y-1 font-mono-tech text-xs">' +
                    '<div class="flex items-center justify-between gap-2">' +
                        '<span class="font-bold text-white truncate">' + esc(ev.name) + '</span>' +
                        (ev.rank != null ? '<span class="px-2 py-0.5 rounded border border-cyan-400/50 text-cyan-200 text-[10px] whitespace-nowrap">Rank #' + esc(ev.rank) + (ev.numTeams ? '/' + esc(ev.numTeams) : '') + '</span>' : '') +
                    '</div>' +
                    '<div class="text-[11px] text-emerald-300/70">' +
                        esc([ev.city, ev.stateProv].filter(Boolean).join(', ') || ev.startDate || ev.key) +
                        (ev.record ? ' &bull; ' + esc(`${ev.record.wins}-${ev.record.losses}-${ev.record.ties}`) : '') +
                        (ev.allianceStatus ? ' &bull; ' + esc(ev.allianceStatus) : '') +
                    '</div>' +
                '</div>'
            ).join('') + '</div>'
            : '<div class="glass-well p-4 font-mono-tech text-xs text-emerald-300/70">' +
                esc(tba.message || 'No TBA events recorded for this team and season yet.') +
              '</div>';

        const allMatches = Array.isArray(tba.matches) ? tba.matches : [];
        const visibleMatches = state.stats.showAllMatches ? allMatches : allMatches.slice(0, 20);
        const matchesHtml = allMatches.length
            ? '<div class="space-y-1.5 max-h-[340px] overflow-y-auto scroll-glass pr-1">' + visibleMatches.map((m) => {
                const badgeClass = m.outcome === 'win'
                    ? 'text-emerald-300 border-emerald-400/50'
                    : m.outcome === 'loss'
                        ? 'text-rose-300 border-rose-400/50'
                        : m.outcome === 'tie'
                            ? 'text-amber-300 border-amber-400/50'
                            : 'text-sky-300 border-sky-400/50';
                const scoreText = m.played ? `${m.redScore}–${m.blueScore}` : (m.time ? formatTimestamp(m.time * 1000) : 'TBD');
                return (
                    '<div class="glass-well px-3 py-2 flex flex-wrap items-center justify-between gap-2 font-mono-tech text-xs">' +
                        '<div class="flex items-center gap-2">' +
                            '<strong class="text-white">' + esc(m.label) + '</strong>' +
                            '<span class="text-emerald-300/60 text-[10px]">' + esc(m.eventKey) + '</span>' +
                            '<span class="text-[10px] uppercase ' + (m.alliance === 'red' ? 'text-rose-300' : 'text-sky-300') + '">' + esc(m.alliance || '') + '</span>' +
                        '</div>' +
                        '<div class="flex items-center gap-2">' +
                            '<span class="text-white">' + esc(scoreText) + '</span>' +
                            '<span class="px-2 py-0.5 rounded border text-[10px] uppercase ' + badgeClass + '">' + esc(m.outcome) + '</span>' +
                        '</div>' +
                    '</div>'
                );
            }).join('') + '</div>' +
              (allMatches.length > 20
                  ? '<button type="button" data-stats-action="toggle-all-matches" class="btn-glass w-full py-1.5 text-[11px] font-mono-tech mt-2">' +
                        (state.stats.showAllMatches ? 'Show fewer matches' : 'Show all (' + allMatches.length + ') matches') +
                    '</button>'
                  : '')
            : '<div class="glass-well p-4 font-mono-tech text-xs text-emerald-300/70 space-y-2">' +
                '<div>' + (tba.configured ? 'No TBA match data found for this season.' : 'No team TBA API key set yet. Save your key or simple JSON config in Settings (no Cloudflare secrets file needed).') + '</div>' +
                (!tba.configured ? '<button type="button" data-stats-action="open-settings" class="btn-glass px-3 py-1.5 text-[11px]">Configure TBA Key in Settings &rarr;</button>' : '') +
              '</div>';

        container.innerHTML =
            '<div class="liquid-glass p-4 sm:p-5 space-y-4">' +
                '<div class="flex flex-wrap items-center justify-between gap-3 border-b border-emerald-500/20 pb-3">' +
                    '<div>' +
                        '<div class="flex flex-wrap items-center gap-2.5">' +
                            '<span class="font-mono-tech text-2xl sm:text-3xl font-extrabold neon-text">#' + esc(payload.teamNumber) + '</span>' +
                            '<h3 class="text-lg sm:text-xl font-bold text-white">' + esc(teamName) + '</h3>' +
                        '</div>' +
                        '<div class="font-mono-tech text-[11px] text-emerald-300/75">' +
                            esc(loc || 'Location unavailable') +
                            (prof.rookieYear ? ' &bull; Rookie ' + esc(prof.rookieYear) : '') +
                            ' &bull; Season ' + esc(payload.year) +
                        '</div>' +
                    '</div>' +
                    '<div class="flex flex-wrap gap-2 font-mono-tech text-xs">' +
                        '<button type="button" data-stats-action="open-kiosk" data-team="' + esc(payload.teamNumber) + '" class="btn-glass px-3 py-2 text-xs">Open Pit Kiosk</button>' +
                        '<button type="button" data-stats-action="open-notes" data-team="' + esc(payload.teamNumber) + '" class="btn-neon px-3 py-2 text-xs">+ Add FRC Note</button>' +
                    '</div>' +
                '</div>' +

                '<div class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 font-mono-tech text-center">' +
                    '<div class="glass-well p-3"><div class="text-[10px] text-emerald-300/70">TOTAL EPA</div><div class="text-xl font-extrabold neon-text">' + esc(season.epaTotal ?? '—') + '</div></div>' +
                    '<div class="glass-well p-3"><div class="text-[10px] text-emerald-300/70">AUTO EPA</div><div class="text-xl font-extrabold text-white">' + esc(season.epaAuto ?? '—') + '</div></div>' +
                    '<div class="glass-well p-3"><div class="text-[10px] text-emerald-300/70">TELEOP EPA</div><div class="text-xl font-extrabold text-white">' + esc(season.epaTeleop ?? '—') + '</div></div>' +
                    '<div class="glass-well p-3"><div class="text-[10px] text-emerald-300/70">ENDGAME EPA</div><div class="text-xl font-extrabold text-white">' + esc(season.epaEndgame ?? '—') + '</div></div>' +
                    '<div class="glass-well p-3"><div class="text-[10px] text-emerald-300/70">SEASON W-L-T</div><div class="text-lg font-extrabold text-white">' + (sb.ok ? esc(`${rec.wins}-${rec.losses}-${rec.ties}`) : '—') + '</div></div>' +
                    '<div class="glass-well p-3"><div class="text-[10px] text-emerald-300/70">WIN RATE</div><div class="text-lg font-extrabold text-cyan-300">' + (rec.winrate != null ? esc(rec.winrate) + '%' : '—') + '</div></div>' +
                '</div>' +

                '<div class="flex flex-wrap items-center gap-2 font-mono-tech text-[11px] text-emerald-300/75">' +
                    '<span class="glass-well px-2.5 py-1">Statbotics: ' + (sb.ok ? 'OK' : 'Unavailable') + '</span>' +
                    '<span class="glass-well px-2.5 py-1">TBA: ' + (tba.ok ? 'OK' : (tba.configured ? 'Error' : 'No API Key')) + '</span>' +
                    (season.worldRank != null ? '<span class="glass-well px-2.5 py-1">World Rank: #' + esc(season.worldRank) + (season.worldTotal ? '/' + esc(season.worldTotal) : '') + '</span>' : '') +
                    (season.countryRank != null ? '<span class="glass-well px-2.5 py-1">Country Rank: #' + esc(season.countryRank) + '</span>' : '') +
                    '<span class="glass-well px-2.5 py-1">Updated: ' + esc(formatTimestamp(fetchedAt)) + '</span>' +
                '</div>' +
            '</div>' +

            '<div class="grid grid-cols-1 lg:grid-cols-12 gap-5">' +
                '<div class="lg:col-span-6 liquid-glass p-4 sm:p-5 space-y-3">' +
                    '<h4 class="font-mono-tech text-xs font-extrabold neon-text uppercase">// TBA EVENT RANKS &amp; STATUS</h4>' +
                    eventsHtml +
                '</div>' +
                '<div class="lg:col-span-6 liquid-glass p-4 sm:p-5 space-y-3">' +
                    '<h4 class="font-mono-tech text-xs font-extrabold neon-text uppercase">// TBA MATCHES</h4>' +
                    matchesHtml +
                '</div>' +
            '</div>';
    }

    async function lookupFrcStats(teamRaw, yearRaw, forceRefresh = false) {
        const team = cleanTeamNum(teamRaw || document.getElementById('frcstats-team-input')?.value);
        const year = String(yearRaw || document.getElementById('frcstats-year-select')?.value || state.stats.currentYear).replace(/[^\d]/g, '').slice(0, 4);
        const container = document.getElementById('frcstats-results-container');
        const btn = document.getElementById('btn-fetch-frcstats');

        if (!team || Number(team) <= 0) {
            toast('Enter a valid FRC team number', true);
            return;
        }

        state.stats.currentTeam = team;
        state.stats.currentYear = year;

        const key = statsCacheKey(team, year);
        const cached = readJsonStorage(key, null);
        state.stats.showAllMatches = false;

        if (cached?.data && !forceRefresh) {
            state.stats.currentPayload = { data: cached.data, fetchedAt: cached.fetchedAt, fromCache: true };
            renderFrcStats(cached.data, cached.fetchedAt, true);
            const ageMs = Date.now() - new Date(cached.fetchedAt || 0).getTime();
            if (ageMs < 5 * 60 * 1000 || !navigator.onLine) {
                return;
            }
        } else {
            updateStatsCacheBadge('', false);
            if (container) {
                container.innerHTML =
                    '<div class="liquid-glass p-6 text-center font-mono-tech text-xs text-emerald-300/80">' +
                        'Querying Statbotics &amp; TBA for FRC Team #' + esc(team) + ' (' + esc(year) + ')...' +
                    '</div>';
            }
        }

        if (state.stats.abortController) {
            try { state.stats.abortController.abort(); } catch { /* ignore */ }
        }
        const controller = typeof AbortController === 'function' ? new AbortController() : null;
        state.stats.abortController = controller;
        const seq = ++state.stats.fetchSeq;

        if (btn) btn.disabled = true;
        try {
            const { ok, data } = await apiFetch(
                `/api/frcstats?team=${encodeURIComponent(team)}&year=${encodeURIComponent(year)}`,
                { signal: controller?.signal }
            );
            if (seq !== state.stats.fetchSeq) return;
            if (!ok) {
                if (cached?.data) {
                    renderFrcStats(cached.data, cached.fetchedAt, true);
                    toast(data.error || 'Showing cached stats', true);
                } else {
                    updateStatsCacheBadge('', false);
                    if (container) {
                        container.innerHTML =
                            '<div class="liquid-glass p-6 text-center font-mono-tech text-xs text-rose-300">' +
                                esc(data.error || 'FRC stats lookup failed.') +
                            '</div>';
                    }
                }
                return;
            }

            const fetchedAt = data.fetchedAt || new Date().toISOString();
            writeStatsCache(key, { data, fetchedAt, team, year });
            state.stats.currentPayload = { data, fetchedAt, fromCache: false };
            renderFrcStats(data, fetchedAt, false);
            if (state.kiosk.team === team) {
                renderPitKiosk();
            }
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            if (seq !== state.stats.fetchSeq) return;
            if (cached?.data) {
                renderFrcStats(cached.data, cached.fetchedAt, true);
                toast('Offline — displaying cached FRC stats', true);
            } else {
                updateStatsCacheBadge('', false);
                if (container) {
                    container.innerHTML =
                        '<div class="liquid-glass p-6 text-center font-mono-tech text-xs text-rose-300">' +
                            'Network error while querying /api/frcstats.' +
                        '</div>';
                }
            }
        } finally {
            if (btn && seq === state.stats.fetchSeq) btn.disabled = false;
        }
    }

    function bindFrcStatsEvents() {
        const form = document.getElementById('frcstats-form');
        const refreshBtn = document.getElementById('btn-refresh-frcstats');
        const resultsEl = document.getElementById('frcstats-results-container');

        if (form) {
            form.addEventListener('submit', (e) => {
                e.preventDefault();
                lookupFrcStats(null, null, false);
            });
        }
        const clearCacheBtn = document.getElementById('btn-clear-frcstats-cache');
        if (refreshBtn) {
            refreshBtn.addEventListener('click', () => lookupFrcStats(null, null, true));
        }
        if (clearCacheBtn) {
            clearCacheBtn.addEventListener('click', () => clearAllStatsCache(false));
        }
        if (resultsEl) {
            resultsEl.addEventListener('click', (e) => {
                const btn = e.target.closest('[data-stats-action]');
                if (!btn) return;
                const action = btn.getAttribute('data-stats-action');
                const team = cleanTeamNum(btn.getAttribute('data-team'));
                if (action === 'open-kiosk' && team) {
                    loadKioskState(team);
                    renderPitKiosk();
                    if (typeof switchHubTab === 'function') switchHubTab('pitlayout');
                } else if (action === 'open-notes' && team) {
                    const input = document.getElementById('frcnotes-team-input');
                    if (input) input.value = team;
                    if (typeof switchHubTab === 'function') switchHubTab('frcnotes');
                } else if (action === 'open-settings') {
                    if (typeof switchHubTab === 'function') switchHubTab('settings');
                } else if (action === 'toggle-all-matches') {
                    state.stats.showAllMatches = !state.stats.showAllMatches;
                    if (state.stats.currentPayload?.data) {
                        renderFrcStats(state.stats.currentPayload.data, state.stats.currentPayload.fetchedAt, state.stats.currentPayload.fromCache);
                    }
                }
            });
        }
    }

    // ------------------------------------------------------------------------
    // 4. TEAM-WISE TBA API KEY & SIMPLE JSON CONFIG (/api/frc-config)
    // ------------------------------------------------------------------------
    function setTbaConfigStatus(text, isError = false) {
        const el = document.getElementById('settings-tba-status');
        if (!el) return;
        el.textContent = text;
        el.classList.toggle('text-rose-300', isError);
        el.classList.toggle('text-emerald-300/75', !isError);
    }

    function renderTeamTbaConfigState(data) {
        const badge = document.getElementById('settings-tba-badge');
        const hintRow = document.getElementById('settings-tba-hint-row');
        const hintText = document.getElementById('settings-tba-hint-text');
        const sourceText = document.getElementById('settings-tba-source-text');
        const yearInput = document.getElementById('settings-tba-year-input');
        const delBtn = document.getElementById('settings-tba-delete-btn');

        const configured = Boolean(data?.configured);
        if (badge) {
            badge.textContent = configured ? 'CONFIGURED' : 'NOT SET';
            badge.classList.toggle('text-emerald-300', configured);
            badge.classList.toggle('text-amber-300', !configured);
        }
        if (hintRow && hintText && sourceText) {
            hintRow.classList.toggle('hidden', !configured);
            hintText.textContent = data?.key_hint ? `Key: ${data.key_hint}` : 'Key: configured';
            sourceText.textContent = String(data?.key_source || 'none').toUpperCase();
        }
        if (yearInput && data?.default_year) {
            yearInput.value = String(data.default_year);
            const statsYr = document.getElementById('frcstats-year-select');
            if (statsYr && !state.stats.defaultYearApplied) {
                const targetYr = String(data.default_year);
                if (!Array.from(statsYr.options).some((o) => o.value === targetYr)) {
                    const opt = document.createElement('option');
                    opt.value = targetYr;
                    opt.textContent = targetYr;
                    statsYr.insertBefore(opt, statsYr.firstChild);
                }
                statsYr.value = targetYr;
                state.stats.currentYear = targetYr;
                state.stats.defaultYearApplied = true;
            }
        }
        if (delBtn) {
            const canDelete = data?.key_source === 'team' && data?.is_admin !== false;
            delBtn.disabled = !canDelete;
            delBtn.classList.toggle('opacity-50', !canDelete);
        }
        const isAdmin = data?.is_admin !== false;
        const saveBtn = document.getElementById('settings-tba-save-btn');
        const keyInput = document.getElementById('settings-tba-key-input');
        const jsonInput = document.getElementById('settings-tba-json-input');
        [saveBtn, keyInput, jsonInput, yearInput].forEach((el) => {
            if (!el) return;
            el.disabled = !isAdmin;
            el.classList.toggle('opacity-60', !isAdmin);
        });
    }

    async function loadTeamTbaConfig() {
        if (typeof hubState === 'undefined' || !hubState?.user) return;
        try {
            const res = await fetch('/api/frc-config', {
                headers: authHeaders(false),
                credentials: 'same-origin'
            });
            const data = (await res.json().catch(() => null)) || {};
            if (res.status === 401 && typeof logoutOperatorSession === 'function') {
                logoutOperatorSession(true);
                return;
            }
            if (!res.ok) {
                setTbaConfigStatus(data.error || 'Could not load team TBA config.', true);
                return;
            }
            renderTeamTbaConfigState(data);
            if (data.is_admin === false) {
                setTbaConfigStatus('Only a team ADMIN can update or remove the team TBA API key.');
            } else {
                setTbaConfigStatus(
                    data.configured
                        ? `Active source: ${String(data.key_source || 'team').toUpperCase()}. Default year: ${data.default_year}.`
                        : 'No TBA key configured yet. Paste a key or simple JSON config above.'
                );
            }
        } catch {
            setTbaConfigStatus('Offline — could not check team TBA config.', true);
        }
    }

    async function saveTeamTbaConfig(e) {
        e.preventDefault();
        const keyInput = document.getElementById('settings-tba-key-input');
        const yearInput = document.getElementById('settings-tba-year-input');
        const jsonInput = document.getElementById('settings-tba-json-input');

        const payload = {
            tba_api_key: String(keyInput?.value || '').trim(),
            default_year: Number(yearInput?.value || new Date().getUTCFullYear()),
            json_config: String(jsonInput?.value || '').trim()
        };

        try {
            const { ok, data } = await apiFetch('/api/frc-config', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            if (!ok) {
                setTbaConfigStatus(data.error || 'Failed to save TBA config.', true);
                toast(data.error || 'Failed to save TBA config', true);
                return;
            }
            if (keyInput) keyInput.value = '';
            if (jsonInput) jsonInput.value = '';
            state.stats.defaultYearApplied = false;
            clearAllStatsCache(true);
            renderTeamTbaConfigState(data);
            setTbaConfigStatus('Encrypted & saved to your team D1 config!');
            toast('Team TBA API config saved');
        } catch {
            setTbaConfigStatus('Network error while saving TBA config.', true);
        }
    }

    async function deleteTeamTbaConfig() {
        try {
            const { ok, data } = await apiFetch('/api/frc-config', { method: 'DELETE' });
            if (!ok) {
                setTbaConfigStatus(data.error || 'Failed to remove TBA config.', true);
                return;
            }
            clearAllStatsCache(true);
            renderTeamTbaConfigState(data);
            setTbaConfigStatus('Team TBA API key removed.');
            toast('Team TBA API key removed');
        } catch {
            setTbaConfigStatus('Network error while removing TBA config.', true);
        }
    }

    function bindTeamTbaConfigEvents() {
        const form = document.getElementById('settings-tba-form');
        const delBtn = document.getElementById('settings-tba-delete-btn');
        const openStatsBtn = document.getElementById('settings-tba-open-stats-btn');
        if (form) form.addEventListener('submit', saveTeamTbaConfig);
        if (delBtn) delBtn.addEventListener('click', deleteTeamTbaConfig);
        if (openStatsBtn) {
            openStatsBtn.addEventListener('click', () => {
                if (typeof switchHubTab === 'function') switchHubTab('frcstats');
            });
        }
    }

    // ------------------------------------------------------------------------
    // Nav & Lifecycle Wiring
    // ------------------------------------------------------------------------
    function bindNavButtons() {
        document.querySelectorAll('[data-frc-tab]').forEach((btn) => {
            btn.addEventListener('click', () => {
                const tab = btn.getAttribute('data-frc-tab');
                if (tab && typeof switchHubTab === 'function') {
                    switchHubTab(tab);
                }
            });
        });
    }

    function onTabSwitch(tab) {
        if (tab === 'pitlayout') {
            loadKioskState(state.kiosk.team || getDefaultTeam());
            renderPitKiosk();
        } else if (tab === 'frcnotes') {
            loadNotesFromStorage();
            renderNotesTagControls();
            renderFrcNotesList();
            flushFrcNotesQueue(false).then(() => {
                if (!state.notes.loadedOnce) fetchFrcNotesFromServer(false);
            });
        } else if (tab === 'frcstats') {
            const input = document.getElementById('frcstats-team-input');
            const team = cleanTeamNum(input?.value || state.stats.currentTeam);
            const yr = document.getElementById('frcstats-year-select')?.value || state.stats.currentYear;
            const cached = readJsonStorage(statsCacheKey(team, yr), null);
            if (cached?.data && !state.stats.currentPayload) {
                state.stats.currentPayload = { data: cached.data, fetchedAt: cached.fetchedAt, fromCache: true };
                renderFrcStats(cached.data, cached.fetchedAt, true);
            }
        } else if (tab === 'settings') {
            loadTeamTbaConfig();
        }
    }

    function onRefresh(tab) {
        if (tab === 'frcstats') {
            lookupFrcStats(null, null, true);
        } else if (tab === 'frcnotes') {
            flushFrcNotesQueue(true);
        } else if (tab === 'settings') {
            loadTeamTbaConfig();
        }
    }

    function ensureDynamicFrcYears() {
        const sel = document.getElementById('frcstats-year-select');
        if (!sel) return;
        const maxYr = Math.max(2027, new Date().getUTCFullYear() + 1);
        for (let y = maxYr; y >= 2022; y--) {
            const val = String(y);
            if (!Array.from(sel.options).some((o) => o.value === val)) {
                const opt = document.createElement('option');
                opt.value = val;
                opt.textContent = val;
                sel.insertBefore(opt, sel.firstChild);
            }
        }
    }

    function onAuthChange(user) {
        state.notes.loadedOnce = false;
        state.notes.editingId = null;
        state.notes.items = [];
        state.notes.queue = [];
        state.notes.pendingDeletes = [];
        state.notes.pendingPatches = [];
        state.stats.currentPayload = null;
        state.stats.defaultYearApplied = false;
        updateStatsCacheBadge('', false);
        if (!user) {
            state.kiosk.team = '';
            const results = document.getElementById('frcstats-results-container');
            if (results) {
                results.innerHTML = '<div class="liquid-glass p-6 text-center font-mono-tech text-xs text-emerald-300/65">Enter an FRC team number above and click <strong class="text-emerald-300">Lookup FRC Team</strong> to view Statbotics EPA/W-L-T and TBA ranks/matches.</div>';
            }
            const notesList = document.getElementById('frcnotes-list');
            if (notesList) notesList.innerHTML = '';
            return;
        }
        loadKioskState(getDefaultTeam());
        loadNotesFromStorage();
        renderNotesTagControls();
        renderFrcNotesList();
        renderPitKiosk();
        loadTeamTbaConfig();
    }

    function init() {
        ensureDynamicFrcYears();
        bindNavButtons();
        bindPitKioskEvents();
        bindFrcNotesEvents();
        bindFrcStatsEvents();
        bindTeamTbaConfigEvents();

        loadKioskState(getDefaultTeam());
        loadNotesFromStorage();
        renderNotesTagControls();
        renderFrcNotesList();
        renderPitKiosk();

        window.addEventListener('online', () => {
            flushFrcNotesQueue(false);
        });
    }

    window.frcUpgrade = {
        onTabSwitch,
        onRefresh,
        onAuthChange,
        renderPitKiosk,
        lookupFrcStats,
        flushFrcNotesQueue,
        loadTeamTbaConfig
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
