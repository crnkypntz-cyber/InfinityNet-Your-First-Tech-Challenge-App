// File: robotics/team-ops.js
// Complete team operations UI: Tasks Kanban, Build Hours/Attendance,
// Inventory & Battery Fleet, Dashboard Live Pulse, Account Security & Sessions,
// Team Admin (Name, Budget, Join Code, Registration Lock), Roster Profile/2FA/
// Deactivate controls, Additive JSON Import/Restore, and Admin Audit Log.
// Strict-CSP safe: zero inline event handlers, zero unsafe innerHTML with raw user data.
(function () {
    'use strict';

    const state = {
        user: null,
        team: null,
        roster: [],
        tasks: [],
        taskSummary: { total: 0, TODO: 0, IN_PROGRESS: 0, REVIEW: 0, DONE: 0 },
        taskFilterStatus: 'ALL',
        taskFilterSubsystem: 'ALL',
        taskFilterAssignee: 'ALL',
        taskSearch: '',
        editingTaskId: null,
        editingTaskRev: null,
        attendance: { logs: [], active_builders: [], my_active: null, totals_by_member: [], team_total_hours: 0 },
        inventory: [],
        invSummary: { total: 0, low_stock: 0, checked_out: 0, charging: 0, batteries: 0 },
        invFilterCat: 'ALL',
        invSearch: '',
        editingInvId: null,
        sessions: [],
        auditLogs: [],
        joinCodeVisible: false,
        joinCodeValue: '',
        hasJoinCode: false,
        registrationLocked: false,
        pulseLoaded: false
    };

    const $ = (id) => document.getElementById(id);

    function esc(str) {
        return String(str ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function notify(msg, tone) {
        if (typeof window.showHubToast === 'function') {
            window.showHubToast(msg, tone || 'info');
        }
    }

    function api(url, opts) {
        if (typeof window.infinityApiFetch === 'function') {
            return window.infinityApiFetch(url, opts);
        }
        return fetch(url, opts).then(async (res) => {
            const ct = res.headers.get('content-type') || '';
            const data = ct.includes('application/json') ? await res.json().catch(() => ({})) : {};
            return { res, ok: res.ok, data };
        });
    }

    function confirmModal(opts) {
        if (typeof window.openHubConfirmModal === 'function') {
            return window.openHubConfirmModal(opts);
        }
        return Promise.resolve(window.confirm(opts.message || 'Are you sure?'));
    }

    function localToday() {
        const d = new Date();
        const y = d.getFullYear();
        const m = String(d.getMonth() + 1).padStart(2, '0');
        const day = String(d.getDate()).padStart(2, '0');
        return `${y}-${m}-${day}`;
    }

    function fmtDate(iso) {
        if (!iso) return '';
        const d = new Date(iso);
        if (Number.isNaN(d.getTime())) return String(iso).slice(0, 16);
        return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    }

    function fmtDuration(minutes) {
        const m = Math.max(0, Number(minutes || 0));
        const h = Math.floor(m / 60);
        const r = m % 60;
        if (h === 0) return `${r}m`;
        if (r === 0) return `${h}h`;
        return `${h}h ${r}m`;
    }

    function getRole() {
        return state.user?.role || window.hubState?.user?.role || 'MEMBER';
    }

    function isLeader() {
        const r = getRole();
        return r === 'ADMIN' || r === 'CAPTAIN';
    }

    function isAdmin() {
        return getRole() === 'ADMIN';
    }

    // ------------------------------------------------------------------------
    // 1. DASHBOARD LIVE TEAM PULSE
    // ------------------------------------------------------------------------
    async function loadDashboardPulse() {
        const strip = $('dash-team-pulse-strip');
        if (!strip || !state.user) return;
        try {
            const [tRes, aRes, iRes] = await Promise.all([
                api('/api/tasks'),
                api('/api/attendance'),
                api('/api/inventory')
            ]);
            const openTasks = tRes.ok
                ? Number(tRes.data?.summary?.TODO || 0) + Number(tRes.data?.summary?.IN_PROGRESS || 0) + Number(tRes.data?.summary?.REVIEW || 0)
                : 0;
            const activeBuilders = aRes.ok ? (aRes.data?.active_builders || []).length : 0;
            const teamHours = aRes.ok ? Number(aRes.data?.team_total_hours || 0) : 0;
            const lowStock = iRes.ok ? Number(iRes.data?.summary?.low_stock || 0) : 0;
            const checkedOut = iRes.ok ? Number(iRes.data?.summary?.checked_out || 0) : 0;

            const setTxt = (id, v) => { const el = $(id); if (el) el.textContent = String(v); };
            setTxt('pulse-open-tasks', openTasks);
            setTxt('pulse-active-builders', activeBuilders);
            setTxt('pulse-team-hours', `${teamHours.toFixed(1)}h`);
            setTxt('pulse-low-stock', lowStock);
            setTxt('pulse-checked-out', checkedOut);
            strip.classList.remove('hidden');
            state.pulseLoaded = true;
        } catch {
            // Leave pulse strip unobtrusively hidden on network error
        }
    }

    // ------------------------------------------------------------------------
    // 2. TASKS KANBAN BOARD
    // ------------------------------------------------------------------------
    function populateTaskAssigneeDropdown() {
        const sel = $('task-assignee-input');
        const filterSel = $('task-filter-assignee');
        const roster = Array.isArray(window.hubState?.roster) && window.hubState.roster.length
            ? window.hubState.roster
            : state.roster;

        if (sel) {
            const cur = sel.value;
            sel.innerHTML = '<option value="">Unassigned</option>' +
                roster.filter((m) => m.is_active !== false).map((m) =>
                    `<option value="${Number(m.id)}">@${esc(m.username)}${m.subteam ? ` (${esc(m.subteam)})` : ''}</option>`
                ).join('');
            if (cur) sel.value = cur;
        }
        if (filterSel) {
            const cur = filterSel.value || 'ALL';
            filterSel.innerHTML = '<option value="ALL">All Assignees</option>' +
                '<option value="me">Assigned to Me</option>' +
                '<option value="unassigned">Unassigned</option>' +
                roster.map((m) =>
                    `<option value="${Number(m.id)}">@${esc(m.username)}</option>`
                ).join('');
            filterSel.value = cur;
        }
    }

    function openTaskForm(task) {
        const form = $('task-editor-form');
        const heading = $('task-editor-heading');
        const errBox = $('task-form-error');
        if (!form) return;
        populateTaskAssigneeDropdown();
        if (errBox) { errBox.classList.add('hidden'); errBox.textContent = ''; }

        if (task) {
            state.editingTaskId = task.id;
            state.editingTaskRev = task.revision;
            if (heading) heading.textContent = `// EDIT TASK #${task.id}`;
            $('task-title-input').value = task.title || '';
            $('task-desc-input').value = task.description || '';
            $('task-subsystem-input').value = task.subsystem || 'GENERAL';
            $('task-status-input').value = task.status || 'TODO';
            $('task-priority-input').value = task.priority || 'MEDIUM';
            $('task-due-input').value = task.due_date || '';
            $('task-assignee-input').value = task.assignee_user_id ? String(task.assignee_user_id) : '';
        } else {
            state.editingTaskId = null;
            state.editingTaskRev = null;
            if (heading) heading.textContent = '// NEW TEAM TASK';
            $('task-title-input').value = '';
            $('task-desc-input').value = '';
            $('task-subsystem-input').value = 'GENERAL';
            $('task-status-input').value = 'TODO';
            $('task-priority-input').value = 'MEDIUM';
            $('task-due-input').value = '';
            $('task-assignee-input').value = '';
        }
        form.classList.remove('hidden');
        $('task-title-input')?.focus();
    }

    function closeTaskForm() {
        $('task-editor-form')?.classList.add('hidden');
        state.editingTaskId = null;
        state.editingTaskRev = null;
    }

    async function loadTasks() {
        if (!state.user) return;
        const params = new URLSearchParams();
        if (state.taskFilterSubsystem && state.taskFilterSubsystem !== 'ALL') params.set('subsystem', state.taskFilterSubsystem);
        if (state.taskFilterAssignee && state.taskFilterAssignee !== 'ALL') params.set('assignee', state.taskFilterAssignee);
        if (state.taskSearch) params.set('q', state.taskSearch);
        const qs = params.toString() ? `?${params.toString()}` : '';
        const { ok, data } = await api(`/api/tasks${qs}`);
        if (!ok) {
            notify(data?.error || 'Could not load tasks.', 'error');
            return;
        }
        state.tasks = Array.isArray(data?.tasks) ? data.tasks : [];
        state.taskSummary = data?.summary || state.taskSummary;
        populateTaskAssigneeDropdown();
        renderTasks();
    }

    function priorityBadgeClass(p) {
        if (p === 'URGENT') return 'border-rose-400/50 bg-rose-500/20 text-rose-200';
        if (p === 'HIGH') return 'border-amber-400/50 bg-amber-500/20 text-amber-200';
        if (p === 'LOW') return 'border-slate-400/35 bg-slate-500/15 text-slate-300';
        return 'border-cyan-400/40 bg-cyan-500/15 text-cyan-200';
    }

    function renderTasks() {
        const s = state.taskSummary;
        const setTxt = (id, v) => { const el = $(id); if (el) el.textContent = String(v); };
        setTxt('task-sum-todo', s.TODO || 0);
        setTxt('task-sum-inprog', s.IN_PROGRESS || 0);
        setTxt('task-sum-review', s.REVIEW || 0);
        setTxt('task-sum-done', s.DONE || 0);

        const cols = {
            TODO: $('task-col-todo'),
            IN_PROGRESS: $('task-col-inprog'),
            REVIEW: $('task-col-review'),
            DONE: $('task-col-done')
        };
        const order = ['TODO', 'IN_PROGRESS', 'REVIEW', 'DONE'];
        const today = localToday();
        const myId = Number(state.user?.id || 0);

        for (const st of order) {
            const colEl = cols[st];
            if (!colEl) continue;
            const list = state.tasks.filter((t) => t.status === st);
            const cntEl = $(`task-col-count-${st.toLowerCase()}`);
            if (cntEl) cntEl.textContent = String(list.length);

            if (list.length === 0) {
                colEl.innerHTML = '<div class="glass-well p-3 text-center font-mono-tech text-[10px] text-slate-400">No tasks</div>';
                continue;
            }
            const idx = order.indexOf(st);
            colEl.innerHTML = list.map((t) => {
                const overdue = t.due_date && t.status !== 'DONE' && t.due_date < today;
                const canDel = isLeader() || Number(t.created_by_user_id) === myId || Number(t.assignee_user_id) === myId;
                return `
                    <article class="glass-well p-3 space-y-2 border-white/10" data-task-card="${Number(t.id)}">
                        <div class="flex flex-wrap items-center justify-between gap-1">
                            <span class="font-mono-tech text-[9px] px-1.5 py-0.5 rounded border ${priorityBadgeClass(t.priority)}">${esc(t.priority)}</span>
                            <span class="font-mono-tech text-[9px] text-emerald-300/80">${esc(t.subsystem)}</span>
                        </div>
                        <div class="text-xs font-bold text-white leading-snug break-words">${esc(t.title)}</div>
                        ${t.description ? `<p class="text-[11px] text-slate-300/80 leading-snug break-words line-clamp-3">${esc(t.description)}</p>` : ''}
                        <div class="flex flex-wrap items-center justify-between gap-1 font-mono-tech text-[10px] text-slate-400">
                            <span>${t.assignee_username ? `@${esc(t.assignee_username)}` : 'Unassigned'}</span>
                            ${t.due_date ? `<span class="${overdue ? 'text-rose-300 font-bold' : ''}">${overdue ? 'OVERDUE ' : ''}${esc(t.due_date)}</span>` : ''}
                        </div>
                        <div class="flex flex-wrap items-center gap-1 pt-1 border-t border-white/5">
                            ${idx > 0 ? `<button type="button" data-task-move="${Number(t.id)}" data-task-next="${order[idx - 1]}" class="btn-glass px-2 py-0.5 text-[10px]" title="Move left">&larr;</button>` : ''}
                            ${idx < order.length - 1 ? `<button type="button" data-task-move="${Number(t.id)}" data-task-next="${order[idx + 1]}" class="btn-glass px-2 py-0.5 text-[10px]" title="Move right">&rarr;</button>` : ''}
                            <button type="button" data-task-edit="${Number(t.id)}" class="btn-glass px-2 py-0.5 text-[10px] ml-auto">Edit</button>
                            ${canDel ? `<button type="button" data-task-del="${Number(t.id)}" class="btn-glass px-2 py-0.5 text-[10px] text-rose-300 border-rose-500/35">Del</button>` : ''}
                        </div>
                    </article>
                `;
            }).join('');
        }
    }

    async function saveTaskForm(ev) {
        ev.preventDefault();
        const errBox = $('task-form-error');
        const btn = $('task-save-btn');
        const payload = {
            title: $('task-title-input')?.value.trim() || '',
            description: $('task-desc-input')?.value.trim() || '',
            subsystem: $('task-subsystem-input')?.value || 'GENERAL',
            status: $('task-status-input')?.value || 'TODO',
            priority: $('task-priority-input')?.value || 'MEDIUM',
            due_date: $('task-due-input')?.value || '',
            assignee_user_id: $('task-assignee-input')?.value || null
        };
        if (!payload.title) {
            if (errBox) { errBox.textContent = 'Task title is required.'; errBox.classList.remove('hidden'); }
            return;
        }
        if (btn) btn.disabled = true;
        try {
            const isEdit = Boolean(state.editingTaskId);
            if (isEdit) {
                payload.id = state.editingTaskId;
                payload.expected_revision = state.editingTaskRev;
            }
            const { ok, data } = await api('/api/tasks', {
                method: isEdit ? 'PUT' : 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            if (!ok) {
                if (errBox) { errBox.textContent = data?.error || 'Could not save task.'; errBox.classList.remove('hidden'); }
                return;
            }
            closeTaskForm();
            notify(isEdit ? 'Task updated.' : 'Task created.', 'success');
            await loadTasks();
            loadDashboardPulse();
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    async function moveTask(id, nextStatus) {
        const task = state.tasks.find((t) => Number(t.id) === Number(id));
        if (!task) return;
        const { ok, data } = await api('/api/tasks', {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id: task.id, status: nextStatus, expected_revision: task.revision })
        });
        if (!ok) {
            notify(data?.error || 'Could not move task.', 'error');
            await loadTasks();
            return;
        }
        await loadTasks();
        loadDashboardPulse();
    }

    async function deleteTask(id) {
        const task = state.tasks.find((t) => Number(t.id) === Number(id));
        const confirmed = await confirmModal({
            title: 'Delete Task',
            message: `Permanently delete "${task?.title || `Task #${id}`}"?`,
            confirmLabel: 'Delete',
            danger: true
        });
        if (!confirmed) return;
        const { ok, data } = await api(`/api/tasks?id=${encodeURIComponent(id)}`, { method: 'DELETE' });
        if (!ok) {
            notify(data?.error || 'Could not delete task.', 'error');
            return;
        }
        notify('Task deleted.', 'info');
        await loadTasks();
        loadDashboardPulse();
    }

    // ------------------------------------------------------------------------
    // 3. BUILD HOURS & ATTENDANCE
    // ------------------------------------------------------------------------
    function populateAttendanceMemberDropdown() {
        const wrap = $('att-manual-member-wrap');
        const sel = $('att-manual-member');
        if (!wrap || !sel) return;
        if (!isLeader()) {
            wrap.classList.add('hidden');
            return;
        }
        wrap.classList.remove('hidden');
        const roster = Array.isArray(window.hubState?.roster) && window.hubState.roster.length
            ? window.hubState.roster
            : state.roster;
        const cur = sel.value;
        sel.innerHTML = `<option value="">Me (@${esc(state.user?.username || 'me')})</option>` +
            roster.map((m) => `<option value="${Number(m.id)}">@${esc(m.username)}</option>`).join('');
        if (cur) sel.value = cur;
    }

    async function loadAttendance() {
        if (!state.user) return;
        const { ok, data } = await api('/api/attendance');
        if (!ok) {
            notify(data?.error || 'Could not load build hours.', 'error');
            return;
        }
        state.attendance = {
            logs: Array.isArray(data?.logs) ? data.logs : [],
            active_builders: Array.isArray(data?.active_builders) ? data.active_builders : [],
            my_active: data?.my_active || null,
            totals_by_member: Array.isArray(data?.totals_by_member) ? data.totals_by_member : [],
            team_total_hours: Number(data?.team_total_hours || 0),
            team_total_minutes: Number(data?.team_total_minutes || 0)
        };
        populateAttendanceMemberDropdown();
        renderAttendance();
    }

    function renderAttendance() {
        const att = state.attendance;
        const dateEl = $('att-manual-date');
        if (dateEl && !dateEl.value) dateEl.value = localToday();

        const totalEl = $('att-team-total-hours');
        if (totalEl) totalEl.textContent = `${att.team_total_hours.toFixed(1)}h`;
        const activeCntEl = $('att-active-count');
        if (activeCntEl) activeCntEl.textContent = String(att.active_builders.length);

        const clockBtn = $('att-clock-btn');
        const clockStatus = $('att-clock-status');
        if (clockBtn && clockStatus) {
            if (att.my_active) {
                clockBtn.textContent = 'Clock Out & Log Session';
                clockBtn.className = 'btn-glass px-4 py-2.5 text-xs text-amber-200 border-amber-400/50 font-bold';
                clockStatus.textContent = `Clocked in (${att.my_active.category}) since ${fmtDate(att.my_active.checked_in_at)}`;
            } else {
                clockBtn.textContent = 'Clock In Now';
                clockBtn.className = 'btn-neon px-4 py-2.5 text-xs font-bold';
                clockStatus.textContent = 'Not currently clocked in.';
            }
        }

        const activeList = $('att-active-list');
        if (activeList) {
            activeList.innerHTML = att.active_builders.length === 0
                ? '<div class="text-xs text-slate-400 font-mono-tech">No builders currently clocked in.</div>'
                : att.active_builders.map((b) => `
                    <div class="glass-well px-3 py-2 flex items-center justify-between gap-2 text-xs">
                        <div>
                            <span class="status-dot mr-1.5"></span>
                            <span class="font-bold text-white">@${esc(b.username)}</span>
                            <span class="font-mono-tech text-[10px] text-emerald-300/80 ml-1.5">${esc(b.category)}</span>
                        </div>
                        <span class="font-mono-tech text-[10px] text-slate-400">${esc(fmtDate(b.checked_in_at))}</span>
                    </div>
                `).join('');
        }

        const lbEl = $('att-leaderboard-list');
        if (lbEl) {
            const maxMin = Math.max(60, ...att.totals_by_member.map((m) => Number(m.total_minutes || 0)));
            lbEl.innerHTML = att.totals_by_member.length === 0
                ? '<div class="text-xs text-slate-400 font-mono-tech">No completed hours logged yet.</div>'
                : att.totals_by_member.map((m) => {
                    const pct = Math.min(100, Math.round((Number(m.total_minutes || 0) / maxMin) * 100));
                    return `
                        <div class="space-y-1">
                            <div class="flex items-center justify-between font-mono-tech text-xs">
                                <span class="text-white font-bold">@${esc(m.username)}</span>
                                <span class="text-emerald-300">${Number(m.total_hours || 0).toFixed(1)}h <span class="text-[10px] text-slate-400">(${Number(m.session_count || 0)} sessions)</span></span>
                            </div>
                            <div class="h-1.5 rounded-full bg-white/10 overflow-hidden">
                                <div class="h-full bg-emerald-400/80 rounded-full" style="width:${pct}%"></div>
                            </div>
                        </div>
                    `;
                }).join('');
        }

        const logsBody = $('att-logs-tbody');
        if (logsBody) {
            const myId = Number(state.user?.id || 0);
            logsBody.innerHTML = att.logs.length === 0
                ? '<tr><td colspan="6" class="py-5 text-center font-mono-tech text-xs text-slate-400">No attendance logs yet.</td></tr>'
                : att.logs.map((r) => {
                    const canDel = isLeader() || Number(r.user_id) === myId;
                    return `
                        <tr>
                            <td class="py-2 pr-2 font-mono-tech text-[11px] text-slate-200 whitespace-nowrap">${esc(r.session_date)}</td>
                            <td class="py-2 px-2 text-xs text-white font-bold">@${esc(r.username)}</td>
                            <td class="py-2 px-2 font-mono-tech text-[10px] text-emerald-300">${esc(r.category)}</td>
                            <td class="py-2 px-2 font-mono-tech text-[11px] whitespace-nowrap">${r.status === 'ACTIVE' ? '<span class="text-amber-300">ACTIVE</span>' : esc(fmtDuration(r.minutes))}</td>
                            <td class="py-2 px-2 text-[11px] text-slate-300 break-words max-w-[220px]">${esc(r.notes || '—')}</td>
                            <td class="py-2 pl-2 text-right">${canDel ? `<button type="button" data-att-del="${Number(r.id)}" class="btn-glass px-2 py-0.5 text-[10px] text-rose-300 border-rose-500/35">Del</button>` : ''}</td>
                        </tr>
                    `;
                }).join('');
        }
    }

    async function handleClockToggle() {
        const btn = $('att-clock-btn');
        if (btn) btn.disabled = true;
        try {
            const action = state.attendance.my_active ? 'check_out' : 'check_in';
            const payload = {
                action,
                category: $('att-clock-category')?.value || 'BUILD',
                notes: $('att-clock-notes')?.value.trim() || ''
            };
            const { ok, data } = await api('/api/attendance', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            if (!ok) {
                notify(data?.error || 'Clock action failed.', 'error');
                return;
            }
            if ($('att-clock-notes')) $('att-clock-notes').value = '';
            notify(action === 'check_in' ? 'Clocked in! Have a great build session.' : `Clocked out (${fmtDuration(data?.minutes)} logged).`, 'success');
            await loadAttendance();
            loadDashboardPulse();
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    async function handleManualAttendance(ev) {
        ev.preventDefault();
        const btn = $('att-manual-btn');
        const payload = {
            action: 'log_manual',
            session_date: $('att-manual-date')?.value || localToday(),
            hours: Number($('att-manual-hours')?.value || 0),
            category: $('att-manual-category')?.value || 'BUILD',
            notes: $('att-manual-notes')?.value.trim() || ''
        };
        const memberId = $('att-manual-member')?.value;
        if (isLeader() && memberId) payload.user_id = Number(memberId);
        if (!Number.isFinite(payload.hours) || payload.hours <= 0 || payload.hours > 24) {
            notify('Enter valid hours between 0.1 and 24.', 'error');
            return;
        }
        if (btn) btn.disabled = true;
        try {
            const { ok, data } = await api('/api/attendance', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            if (!ok) {
                notify(data?.error || 'Could not log hours.', 'error');
                return;
            }
            if ($('att-manual-notes')) $('att-manual-notes').value = '';
            notify(`Logged ${fmtDuration(data?.minutes)}.`, 'success');
            await loadAttendance();
            loadDashboardPulse();
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    async function deleteAttendance(id) {
        const confirmed = await confirmModal({
            title: 'Delete Attendance Log',
            message: 'Remove this logged build session?',
            confirmLabel: 'Delete',
            danger: true
        });
        if (!confirmed) return;
        const { ok, data } = await api(`/api/attendance?id=${encodeURIComponent(id)}`, { method: 'DELETE' });
        if (!ok) {
            notify(data?.error || 'Could not delete log.', 'error');
            return;
        }
        await loadAttendance();
        loadDashboardPulse();
    }

    // ------------------------------------------------------------------------
    // 4. INVENTORY & BATTERY FLEET
    // ------------------------------------------------------------------------
    function openInvForm(item) {
        const form = $('inv-editor-form');
        const heading = $('inv-editor-heading');
        if (!form) return;
        if (item) {
            state.editingInvId = item.id;
            if (heading) heading.textContent = `// EDIT INVENTORY ITEM #${item.id}`;
            $('inv-name-input').value = item.item_name || '';
            $('inv-category-input').value = item.category || 'PART';
            $('inv-sku-input').value = item.sku || '';
            $('inv-location-input').value = item.location || '';
            $('inv-qty-input').value = String(item.quantity ?? 1);
            $('inv-min-input').value = String(item.min_quantity ?? 0);
            $('inv-status-input').value = item.status || 'AVAILABLE';
            $('inv-voltage-input').value = item.voltage_mv !== null && item.voltage_mv !== undefined ? (item.voltage_mv / 1000).toFixed(2) : '';
            $('inv-notes-input').value = item.notes || '';
        } else {
            state.editingInvId = null;
            if (heading) heading.textContent = '// ADD INVENTORY ITEM';
            $('inv-name-input').value = '';
            $('inv-category-input').value = 'PART';
            $('inv-sku-input').value = '';
            $('inv-location-input').value = '';
            $('inv-qty-input').value = '1';
            $('inv-min-input').value = '0';
            $('inv-status-input').value = 'AVAILABLE';
            $('inv-voltage-input').value = '';
            $('inv-notes-input').value = '';
        }
        form.classList.remove('hidden');
        $('inv-name-input')?.focus();
    }

    function closeInvForm() {
        $('inv-editor-form')?.classList.add('hidden');
        state.editingInvId = null;
    }

    async function loadInventory() {
        if (!state.user) return;
        const params = new URLSearchParams();
        if (state.invFilterCat && state.invFilterCat !== 'ALL') params.set('category', state.invFilterCat);
        if (state.invSearch) params.set('q', state.invSearch);
        const qs = params.toString() ? `?${params.toString()}` : '';
        const { ok, data } = await api(`/api/inventory${qs}`);
        if (!ok) {
            notify(data?.error || 'Could not load inventory.', 'error');
            return;
        }
        state.inventory = Array.isArray(data?.items) ? data.items : [];
        state.invSummary = data?.summary || state.invSummary;
        renderInventory();
    }

    function statusBadge(st, isLow) {
        if (st === 'CHECKED_OUT') return 'border-amber-400/50 bg-amber-500/20 text-amber-200';
        if (st === 'CHARGING') return 'border-cyan-400/50 bg-cyan-500/20 text-cyan-200';
        if (st === 'MAINTENANCE') return 'border-rose-400/50 bg-rose-500/20 text-rose-200';
        if (st === 'LOW_STOCK' || isLow) return 'border-rose-400/50 bg-rose-500/20 text-rose-200';
        return 'border-emerald-400/40 bg-emerald-500/15 text-emerald-200';
    }

    function renderInventory() {
        const s = state.invSummary;
        const setTxt = (id, v) => { const el = $(id); if (el) el.textContent = String(v); };
        setTxt('inv-sum-total', s.total || 0);
        setTxt('inv-sum-low', s.low_stock || 0);
        setTxt('inv-sum-out', s.checked_out || 0);
        setTxt('inv-sum-bat', s.batteries || 0);

        const body = $('inv-table-body');
        if (!body) return;
        if (state.inventory.length === 0) {
            body.innerHTML = '<tr><td colspan="6" class="py-6 text-center font-mono-tech text-xs text-slate-400">No matching inventory items. Click + Add Item or receive items from Requisitions.</td></tr>';
            return;
        }
        body.innerHTML = state.inventory.map((i) => {
            const voltage = i.voltage_mv !== null && i.voltage_mv !== undefined ? `${(i.voltage_mv / 1000).toFixed(2)}V` : '';
            return `
                <tr>
                    <td class="py-2.5 pr-2">
                        <div class="text-xs font-bold text-white">${esc(i.item_name)}</div>
                        <div class="font-mono-tech text-[10px] text-slate-400">${esc(i.sku || 'No SKU')}${i.notes ? ` · ${esc(i.notes)}` : ''}</div>
                    </td>
                    <td class="py-2.5 px-2 font-mono-tech text-[10px] text-emerald-300">${esc(i.category)}</td>
                    <td class="py-2.5 px-2 font-mono-tech text-[11px] text-slate-200">${esc(i.location || '—')}${voltage ? `<div class="text-cyan-300 text-[10px]">${esc(voltage)}</div>` : ''}</td>
                    <td class="py-2.5 px-2 font-mono-tech text-xs whitespace-nowrap">
                        <div class="inline-flex items-center gap-1">
                            <button type="button" data-inv-delta="${Number(i.id)}" data-delta="-1" class="btn-glass w-6 h-6 text-[11px]">&minus;</button>
                            <span class="px-1.5 font-bold ${i.is_low_stock ? 'text-rose-300' : 'text-white'}">${Number(i.quantity)}</span>
                            <button type="button" data-inv-delta="${Number(i.id)}" data-delta="1" class="btn-glass w-6 h-6 text-[11px]">+</button>
                        </div>
                        ${i.min_quantity > 0 ? `<div class="text-[9px] text-slate-400">min ${Number(i.min_quantity)}</div>` : ''}
                    </td>
                    <td class="py-2.5 px-2">
                        <span class="font-mono-tech text-[10px] px-2 py-0.5 rounded border whitespace-nowrap ${statusBadge(i.status, i.is_low_stock)}">${esc(i.status)}</span>
                        ${i.checked_out_by_username ? `<div class="font-mono-tech text-[9px] text-amber-200/80 mt-0.5">@${esc(i.checked_out_by_username)}</div>` : ''}
                    </td>
                    <td class="py-2.5 pl-2 text-right whitespace-nowrap space-x-1">
                        ${i.status === 'CHECKED_OUT'
                            ? `<button type="button" data-inv-checkin="${Number(i.id)}" class="btn-glass px-2 py-1 text-[10px] text-emerald-300">Return</button>`
                            : `<button type="button" data-inv-checkout="${Number(i.id)}" class="btn-glass px-2 py-1 text-[10px] text-amber-200">Check Out</button>`}
                        <button type="button" data-inv-edit="${Number(i.id)}" class="btn-glass px-2 py-1 text-[10px]">Edit</button>
                        ${isLeader() ? `<button type="button" data-inv-del="${Number(i.id)}" class="btn-glass px-2 py-1 text-[10px] text-rose-300 border-rose-500/35">Del</button>` : ''}
                    </td>
                </tr>
            `;
        }).join('');
    }

    async function saveInvForm(ev) {
        ev.preventDefault();
        const btn = $('inv-save-btn');
        const voltageRaw = $('inv-voltage-input')?.value.trim() || '';
        const payload = {
            item_name: $('inv-name-input')?.value.trim() || '',
            category: $('inv-category-input')?.value || 'PART',
            sku: $('inv-sku-input')?.value.trim() || '',
            location: $('inv-location-input')?.value.trim() || '',
            quantity: Number($('inv-qty-input')?.value || 0),
            min_quantity: Number($('inv-min-input')?.value || 0),
            status: $('inv-status-input')?.value || 'AVAILABLE',
            voltage: voltageRaw === '' ? null : Number(voltageRaw),
            notes: $('inv-notes-input')?.value.trim() || ''
        };
        if (!payload.item_name) {
            notify('Item name is required.', 'error');
            return;
        }
        if (btn) btn.disabled = true;
        try {
            const isEdit = Boolean(state.editingInvId);
            if (isEdit) payload.id = state.editingInvId;
            const { ok, data } = await api('/api/inventory', {
                method: isEdit ? 'PUT' : 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            if (!ok) {
                notify(data?.error || 'Could not save inventory item.', 'error');
                return;
            }
            closeInvForm();
            notify(isEdit ? 'Inventory item updated.' : 'Inventory item added.', 'success');
            await loadInventory();
            loadDashboardPulse();
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    async function mutateInv(payload, successMsg) {
        const { ok, data } = await api('/api/inventory', {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        if (!ok) {
            notify(data?.error || 'Inventory update failed.', 'error');
            return;
        }
        if (successMsg) notify(successMsg, 'success');
        await loadInventory();
        loadDashboardPulse();
    }

    async function deleteInv(id) {
        const item = state.inventory.find((i) => Number(i.id) === Number(id));
        const confirmed = await confirmModal({
            title: 'Delete Inventory Item',
            message: `Remove "${item?.item_name || `Item #${id}`}" from inventory?`,
            confirmLabel: 'Delete',
            danger: true
        });
        if (!confirmed) return;
        const { ok, data } = await api(`/api/inventory?id=${encodeURIComponent(id)}`, { method: 'DELETE' });
        if (!ok) {
            notify(data?.error || 'Could not delete item.', 'error');
            return;
        }
        await loadInventory();
        loadDashboardPulse();
    }

    async function receiveRequisitionToInventory(reqId) {
        const { ok, data } = await api('/api/inventory', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ action: 'receive_from_requisition', requisition_id: Number(reqId) })
        });
        if (!ok) {
            notify(data?.error || 'Could not move requisition into inventory.', 'error');
            return;
        }
        notify('Added received item to Inventory!', 'success');
        await loadInventory();
        if (typeof window.loadRequisitions === 'function') window.loadRequisitions(false);
        loadDashboardPulse();
    }

    // ------------------------------------------------------------------------
    // 5. SETTINGS: TEAM ADMIN, ACCOUNT SECURITY, SESSIONS, IMPORT, AUDIT
    // ------------------------------------------------------------------------
    async function loadSettingsExtras() {
        if (!state.user) return;
        const subEl = $('sec-profile-subteam');
        const titleEl = $('sec-profile-title');
        if (subEl) subEl.value = state.user.subteam || '';
        if (titleEl) titleEl.value = state.user.title || '';

        const teamAdminCard = $('settings-team-admin-card');
        const auditCard = $('settings-audit-card');
        const importWrap = $('settings-import-wrap');
        if (isAdmin()) {
            teamAdminCard?.classList.remove('hidden');
            auditCard?.classList.remove('hidden');
            importWrap?.classList.remove('hidden');
            const nameEl = $('admin-team-name-input');
            const budgetEl = $('admin-team-budget-input');
            const lockEl = $('admin-reg-lock-toggle');
            if (nameEl) nameEl.value = state.team?.name || window.hubState?.team?.name || '';
            if (budgetEl) {
                const cents = Number(state.team?.budget_cents ?? window.hubState?.team?.budget_cents ?? 0);
                budgetEl.value = cents > 0 ? (cents / 100).toFixed(2) : '0.00';
            }
            if (lockEl) lockEl.checked = Boolean(state.team?.registration_locked ?? window.hubState?.team?.registration_locked);
            loadAuditLog();
        } else {
            teamAdminCard?.classList.add('hidden');
            auditCard?.classList.add('hidden');
            importWrap?.classList.add('hidden');
        }
        loadSessions();
    }

    async function loadSessions() {
        const listEl = $('sec-sessions-list');
        if (!listEl || !state.user) return;
        const { ok, data } = await api('/api/me', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ step: 'list_sessions' })
        });
        if (!ok) {
            listEl.innerHTML = '<div class="text-[11px] text-slate-400">Unable to load sessions.</div>';
            return;
        }
        state.sessions = Array.isArray(data?.sessions) ? data.sessions : [];
        listEl.innerHTML = state.sessions.length === 0
            ? '<div class="text-[11px] text-slate-400">No active sessions found.</div>'
            : state.sessions.map((s) => `
                <div class="glass-well px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div class="min-w-0">
                        <div class="font-bold text-white truncate">${esc(s.device_label || 'Browser session')}${s.is_current ? ' <span class="text-emerald-300 font-mono-tech text-[9px]">(CURRENT)</span>' : ''}</div>
                        <div class="font-mono-tech text-[10px] text-slate-400">Created ${esc(fmtDate(s.created_at))}</div>
                    </div>
                    ${s.is_current ? '' : `<button type="button" data-revoke-session="${esc(s.id)}" class="btn-glass px-2.5 py-1 text-[10px] text-rose-300 border-rose-500/35">Revoke</button>`}
                </div>
            `).join('');
    }

    async function loadAuditLog() {
        const listEl = $('settings-audit-list');
        if (!listEl || !isAdmin()) return;
        const { ok, data } = await api('/api/settings?action=audit');
        if (!ok) {
            listEl.innerHTML = '<div class="text-xs text-slate-400">Could not load audit log.</div>';
            return;
        }
        state.auditLogs = Array.isArray(data?.logs) ? data.logs : [];
        listEl.innerHTML = state.auditLogs.length === 0
            ? '<div class="text-xs text-slate-400 font-mono-tech">No security or admin events recorded yet.</div>'
            : state.auditLogs.map((l) => `
                <div class="glass-well px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div class="min-w-0">
                        <span class="font-mono-tech text-[10px] text-amber-300 font-bold uppercase mr-2">${esc(l.action)}</span>
                        <span class="text-slate-200 break-words">${esc(l.summary)}</span>
                    </div>
                    <span class="font-mono-tech text-[10px] text-slate-400 whitespace-nowrap">${esc(fmtDate(l.created_at))}</span>
                </div>
            `).join('');
    }

    async function handleRevealJoinCode() {
        const out = $('admin-join-code-display');
        if (!out) return;
        if (state.joinCodeVisible) {
            state.joinCodeVisible = false;
            out.textContent = '••••••••';
            return;
        }
        const { ok, data } = await api('/api/me', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ step: 'get_join_code' })
        });
        if (!ok) {
            notify(data?.error || 'Could not retrieve join code.', 'error');
            return;
        }
        state.joinCodeValue = data?.join_code || '';
        state.hasJoinCode = Boolean(data?.has_join_code);
        state.registrationLocked = Boolean(data?.registration_locked);
        state.joinCodeVisible = true;
        out.textContent = state.joinCodeValue || (state.hasJoinCode ? '(Protected — rotate to set a new code)' : '(Not set — set a code below)');
        const lockEl = $('admin-reg-lock-toggle');
        if (lockEl) lockEl.checked = state.registrationLocked;
    }

    async function handleCopyJoinCode() {
        if (!state.joinCodeValue) {
            await handleRevealJoinCode();
        }
        if (!state.joinCodeValue) {
            notify('No join code available to copy.', 'error');
            return;
        }
        try {
            await navigator.clipboard.writeText(state.joinCodeValue);
            notify('Join code copied to clipboard.', 'success');
        } catch {
            notify('Could not copy automatically — reveal and copy manually.', 'error');
        }
    }

    async function handleSaveTeamAdmin(ev) {
        ev.preventDefault();
        const name = $('admin-team-name-input')?.value.trim() || '';
        const budgetStr = $('admin-team-budget-input')?.value.trim() ?? '';
        if (name && name.length < 2) {
            notify('Team name must be at least 2 characters.', 'error');
            return;
        }
        if (!name && budgetStr === '') {
            notify('Enter a team name or season budget to save.', 'error');
            return;
        }
        const btn = $('admin-team-save-btn');
        if (btn) btn.disabled = true;
        try {
            const savedParts = [];
            if (name.length >= 2) {
                const nRes = await api('/api/settings', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ action: 'update_team_name', name })
                });
                if (!nRes.ok) { notify(nRes.data?.error || 'Could not update team name.', 'error'); return; }
                if (state.team) state.team.name = name;
                if (window.hubState?.team) window.hubState.team.name = name;
                const pill = $('dash-team-pill');
                if (pill && state.user) pill.textContent = `${state.user.group_id} // ${name.toUpperCase()}`;
                savedParts.push('team name');
            }
            if (budgetStr !== '') {
                const bRes = await api('/api/settings', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ action: 'update_budget', budget_dollars: budgetStr })
                });
                if (!bRes.ok) { notify(bRes.data?.error || 'Could not update budget.', 'error'); return; }
                if (state.team) state.team.budget_cents = bRes.data?.budget_cents || 0;
                if (window.hubState?.team) window.hubState.team.budget_cents = bRes.data?.budget_cents || 0;
                savedParts.push('season budget');
            }
            notify(`Saved ${savedParts.join(' and ')}.`, 'success');
            loadAuditLog();
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    async function handleRotateJoinCode(ev) {
        ev.preventDefault();
        const joinCode = $('admin-join-code-new')?.value.trim() || '';
        const lock = Boolean($('admin-reg-lock-toggle')?.checked);
        if (joinCode && (joinCode.length < 4 || joinCode.length > 40)) {
            notify('Join code must be 4–40 characters.', 'error');
            return;
        }
        const payload = { step: 'set_join_code', registration_locked: lock };
        if (joinCode) payload.joinCode = joinCode;
        const { ok, data } = await api('/api/me', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        if (!ok) { notify(data?.error || 'Could not update join settings.', 'error'); return; }
        if (joinCode) {
            state.joinCodeValue = joinCode;
            state.joinCodeVisible = true;
            if ($('admin-join-code-display')) $('admin-join-code-display').textContent = joinCode;
            if ($('admin-join-code-new')) $('admin-join-code-new').value = '';
        }
        state.registrationLocked = Boolean(data?.registration_locked);
        if (state.team) state.team.registration_locked = state.registrationLocked;
        notify('Team registration settings updated.', 'success');
        loadAuditLog();
    }

    async function handleSaveOwnProfile(ev) {
        ev.preventDefault();
        const subteam = $('sec-profile-subteam')?.value.trim() || '';
        const title = $('sec-profile-title')?.value.trim() || '';
        const { ok, data } = await api('/api/me', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ step: 'update_profile', subteam, title })
        });
        if (!ok) { notify(data?.error || 'Could not update profile.', 'error'); return; }
        if (state.user) { state.user.subteam = subteam; state.user.title = title; }
        if (window.hubState?.user) { window.hubState.user.subteam = subteam; window.hubState.user.title = title; }
        if (Array.isArray(data?.roster)) {
            state.roster = data.roster;
            if (window.hubState) window.hubState.roster = data.roster;
            if (typeof window.renderGroupRoster === 'function') window.renderGroupRoster();
        }
        notify('Your subteam profile was saved.', 'success');
    }

    async function handleChangePassword(ev) {
        ev.preventDefault();
        const cur = $('sec-cur-pw')?.value || '';
        const next = $('sec-new-pw')?.value || '';
        const { ok, data } = await api('/api/me', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ step: 'change_password', currentPassword: cur, newPassword: next })
        });
        if (!ok) { notify(data?.error || 'Password change failed.', 'error'); return; }
        $('sec-cur-pw').value = '';
        $('sec-new-pw').value = '';
        notify(data?.message || 'Primary password updated.', 'success');
        loadSessions();
    }

    async function handleChange2FA(ev) {
        ev.preventDefault();
        const curPw = $('sec-2fa-cur-pw')?.value || '';
        const cur2fa = $('sec-2fa-cur-code')?.value || '';
        const next2fa = $('sec-2fa-new-code')?.value || '';
        const { ok, data } = await api('/api/me', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                step: 'change_2fa_password',
                currentPassword: curPw,
                currentSecondPassword: cur2fa,
                newSecondPassword: next2fa
            })
        });
        if (!ok) { notify(data?.error || '2FA update failed.', 'error'); return; }
        $('sec-2fa-cur-pw').value = '';
        $('sec-2fa-cur-code').value = '';
        $('sec-2fa-new-code').value = '';
        notify(data?.message || '2FA security password updated.', 'success');
    }

    async function handleImportArchive(ev) {
        const file = ev.target?.files?.[0];
        if (!file) return;
        ev.target.value = '';
        if (file.size > 5_000_000) {
            notify('Archive must be 5 MB or smaller.', 'error');
            return;
        }
        let archive;
        try {
            archive = JSON.parse(await file.text());
        } catch {
            notify('Invalid JSON file.', 'error');
            return;
        }
        const confirmed = await confirmModal({
            title: 'Additive JSON Import',
            message: `Import records from "${file.name}"? Existing data will NOT be deleted or overwritten.`,
            confirmLabel: 'Import Additively'
        });
        if (!confirmed) return;

        const { ok, data } = await api('/api/settings', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ action: 'import_data', archive })
        });
        if (!ok) {
            notify(data?.error || 'Import failed.', 'error');
            return;
        }
        const counts = data?.imported || {};
        const total = Object.values(counts).reduce((a, b) => a + Number(b || 0), 0);
        notify(`Imported ${total} records additively!`, 'success');
        if (typeof window.loadTeamSettings === 'function') window.loadTeamSettings(true);
        loadAuditLog();
        loadDashboardPulse();
    }

    // ------------------------------------------------------------------------
    // 6. EVENT BINDING & PUBLIC API
    // ------------------------------------------------------------------------
    function bindEvents() {
        $('btn-new-task')?.addEventListener('click', () => openTaskForm(null));
        $('btn-refresh-tasks')?.addEventListener('click', () => loadTasks());
        $('task-cancel-btn')?.addEventListener('click', closeTaskForm);
        $('task-editor-form')?.addEventListener('submit', saveTaskForm);
        $('task-filter-subsystem')?.addEventListener('change', (e) => { state.taskFilterSubsystem = e.target.value; loadTasks(); });
        $('task-filter-assignee')?.addEventListener('change', (e) => { state.taskFilterAssignee = e.target.value; loadTasks(); });
        let taskSearchTimer = null;
        $('task-search-input')?.addEventListener('input', (e) => {
            window.clearTimeout(taskSearchTimer);
            taskSearchTimer = window.setTimeout(() => { state.taskSearch = e.target.value.trim(); loadTasks(); }, 200);
        });

        $('hub-view-tasks')?.addEventListener('click', (e) => {
            const moveBtn = e.target.closest('[data-task-move]');
            if (moveBtn) { moveTask(moveBtn.getAttribute('data-task-move'), moveBtn.getAttribute('data-task-next')); return; }
            const editBtn = e.target.closest('[data-task-edit]');
            if (editBtn) {
                const task = state.tasks.find((t) => Number(t.id) === Number(editBtn.getAttribute('data-task-edit')));
                if (task) openTaskForm(task);
                return;
            }
            const delBtn = e.target.closest('[data-task-del]');
            if (delBtn) deleteTask(delBtn.getAttribute('data-task-del'));
        });

        $('att-clock-btn')?.addEventListener('click', handleClockToggle);
        $('btn-refresh-att')?.addEventListener('click', () => loadAttendance());
        $('att-manual-form')?.addEventListener('submit', handleManualAttendance);
        $('hub-view-attendance')?.addEventListener('click', (e) => {
            const delBtn = e.target.closest('[data-att-del]');
            if (delBtn) deleteAttendance(delBtn.getAttribute('data-att-del'));
        });

        $('btn-new-inv')?.addEventListener('click', () => openInvForm(null));
        $('btn-refresh-inv')?.addEventListener('click', () => loadInventory());
        $('inv-cancel-btn')?.addEventListener('click', closeInvForm);
        $('inv-editor-form')?.addEventListener('submit', saveInvForm);
        $('inv-filter-cat')?.addEventListener('change', (e) => { state.invFilterCat = e.target.value; loadInventory(); });
        let invSearchTimer = null;
        $('inv-search-input')?.addEventListener('input', (e) => {
            window.clearTimeout(invSearchTimer);
            invSearchTimer = window.setTimeout(() => { state.invSearch = e.target.value.trim(); loadInventory(); }, 200);
        });
        $('hub-view-inventory')?.addEventListener('click', (e) => {
            const dBtn = e.target.closest('[data-inv-delta]');
            if (dBtn) { mutateInv({ id: Number(dBtn.getAttribute('data-inv-delta')), delta: Number(dBtn.getAttribute('data-delta')) }); return; }
            const coBtn = e.target.closest('[data-inv-checkout]');
            if (coBtn) { mutateInv({ id: Number(coBtn.getAttribute('data-inv-checkout')), action: 'checkout' }, 'Checked out.'); return; }
            const ciBtn = e.target.closest('[data-inv-checkin]');
            if (ciBtn) { mutateInv({ id: Number(ciBtn.getAttribute('data-inv-checkin')), action: 'checkin' }, 'Returned to bay.'); return; }
            const editBtn = e.target.closest('[data-inv-edit]');
            if (editBtn) {
                const item = state.inventory.find((i) => Number(i.id) === Number(editBtn.getAttribute('data-inv-edit')));
                if (item) openInvForm(item);
                return;
            }
            const delBtn = e.target.closest('[data-inv-del]');
            if (delBtn) deleteInv(delBtn.getAttribute('data-inv-del'));
        });

        $('admin-join-reveal-btn')?.addEventListener('click', handleRevealJoinCode);
        $('admin-join-copy-btn')?.addEventListener('click', handleCopyJoinCode);
        $('admin-team-form')?.addEventListener('submit', handleSaveTeamAdmin);
        $('admin-join-form')?.addEventListener('submit', handleRotateJoinCode);
        $('sec-profile-form')?.addEventListener('submit', handleSaveOwnProfile);
        $('sec-pw-form')?.addEventListener('submit', handleChangePassword);
        $('sec-2fa-form')?.addEventListener('submit', handleChange2FA);
        $('sec-revoke-others-btn')?.addEventListener('click', async () => {
            const { ok, data } = await api('/api/me', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ step: 'revoke_other_sessions' })
            });
            if (!ok) { notify(data?.error || 'Could not revoke sessions.', 'error'); return; }
            notify(data?.message || 'Other sessions signed out.', 'success');
            loadSessions();
        });
        $('sec-sessions-list')?.addEventListener('click', async (e) => {
            const btn = e.target.closest('[data-revoke-session]');
            if (!btn) return;
            const sid = btn.getAttribute('data-revoke-session');
            const { ok } = await api('/api/me', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ step: 'revoke_session', sessionId: sid })
            });
            if (ok) { notify('Session revoked.', 'info'); loadSessions(); }
        });
        $('settings-audit-refresh-btn')?.addEventListener('click', loadAuditLog);
        $('settings-import-input')?.addEventListener('change', handleImportArchive);
    }

    function onAuthChange(user, team, roster) {
        state.user = user || null;
        state.team = team || null;
        state.roster = Array.isArray(roster) ? roster : [];
        state.tasks = [];
        state.inventory = [];
        state.attendance = { logs: [], active_builders: [], my_active: null, totals_by_member: [], team_total_hours: 0 };
        state.sessions = [];
        state.auditLogs = [];
        state.joinCodeVisible = false;
        state.joinCodeValue = '';
        state.pulseLoaded = false;

        if (!user) {
            $('dash-team-pulse-strip')?.classList.add('hidden');
            if ($('admin-join-code-display')) $('admin-join-code-display').textContent = '••••••••';
            if ($('task-col-todo')) $('task-col-todo').innerHTML = '';
            if ($('task-col-inprog')) $('task-col-inprog').innerHTML = '';
            if ($('task-col-review')) $('task-col-review').innerHTML = '';
            if ($('task-col-done')) $('task-col-done').innerHTML = '';
            if ($('inv-table-body')) $('inv-table-body').innerHTML = '';
            if ($('att-logs-tbody')) $('att-logs-tbody').innerHTML = '';
            return;
        }
        loadDashboardPulse();
    }

    function onTabSwitch(tab) {
        if (!state.user) return;
        if (tab === 'dashboard') loadDashboardPulse();
        else if (tab === 'tasks') loadTasks();
        else if (tab === 'attendance') loadAttendance();
        else if (tab === 'inventory') loadInventory();
        else if (tab === 'settings') loadSettingsExtras();
    }

    function onRefresh(tab) {
        onTabSwitch(tab);
    }

    window.teamOps = {
        onAuthChange,
        onTabSwitch,
        onRefresh,
        receiveRequisitionToInventory,
        loadSettingsExtras,
        loadDashboardPulse
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', bindEvents);
    } else {
        bindEvents();
    }
})();
