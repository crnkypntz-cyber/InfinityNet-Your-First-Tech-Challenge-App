// File: robotics/sidebar-nav.js
// Manages the collapsible left sidebar sub-menus, active breadcrumb title,
// and mobile slide-over drawer. Strict-CSP safe (no inline handlers).
(function () {
    'use strict';

    const STORAGE_KEY = 'infinitynet_sidebar_groups_v1';

    function loadGroupState() {
        try {
            const raw = localStorage.getItem(STORAGE_KEY);
            if (!raw) return {};
            const parsed = JSON.parse(raw);
            return parsed && typeof parsed === 'object' ? parsed : {};
        } catch {
            return {};
        }
    }

    function saveGroupState(state) {
        try {
            localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
        } catch {
            // Ignore storage errors (private browsing / quota).
        }
    }

    function setGroupExpanded(groupId, expanded, state) {
        const toggleBtn = document.querySelector('[data-nav-group-toggle="' + groupId + '"]');
        const panel = document.getElementById('hub-nav-panel-' + groupId);
        if (!toggleBtn || !panel) return;
        toggleBtn.setAttribute('aria-expanded', expanded ? 'true' : 'false');
        panel.classList.toggle('is-collapsed', !expanded);
        if (state) {
            state[groupId] = expanded;
            saveGroupState(state);
        }
    }

    function syncTopbarTitle() {
        const titleEl = document.getElementById('hub-topbar-title');
        if (!titleEl) return;
        const activeBtn = document.querySelector('.hub-sidebar-link.btn-neon');
        if (!activeBtn) return;
        const label = activeBtn.getAttribute('data-nav-label') || activeBtn.textContent.trim();
        if (label) titleEl.textContent = label;
    }

    function expandActiveTabGroup(state) {
        const activeBtn = document.querySelector('.hub-sidebar-link.btn-neon');
        if (!activeBtn) return;
        const groupEl = activeBtn.closest('[data-nav-group]');
        if (!groupEl) return;
        const groupId = groupEl.getAttribute('data-nav-group');
        if (groupId) setGroupExpanded(groupId, true, state);
    }

    function setDrawerOpen(open) {
        const sidebar = document.getElementById('hub-sidebar');
        const backdrop = document.getElementById('hub-sidebar-backdrop');
        const openBtn = document.getElementById('hub-sidebar-open-btn');
        if (!sidebar || !backdrop) return;
        sidebar.classList.toggle('is-open', open);
        backdrop.classList.toggle('is-open', open);
        if (openBtn) openBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
    }

    function initSidebarNav() {
        const state = loadGroupState();

        // Restore persisted accordion state
        document.querySelectorAll('[data-nav-group-toggle]').forEach((btn) => {
            const groupId = btn.getAttribute('data-nav-group-toggle');
            if (!groupId) return;
            if (Object.prototype.hasOwnProperty.call(state, groupId)) {
                setGroupExpanded(groupId, Boolean(state[groupId]), null);
            }
            btn.addEventListener('click', () => {
                const currentlyExpanded = btn.getAttribute('aria-expanded') === 'true';
                setGroupExpanded(groupId, !currentlyExpanded, state);
            });
        });

        // Mobile drawer controls
        const openBtn = document.getElementById('hub-sidebar-open-btn');
        const closeBtn = document.getElementById('hub-sidebar-close-btn');
        const backdrop = document.getElementById('hub-sidebar-backdrop');
        if (openBtn) openBtn.addEventListener('click', () => setDrawerOpen(true));
        if (closeBtn) closeBtn.addEventListener('click', () => setDrawerOpen(false));
        if (backdrop) backdrop.addEventListener('click', () => setDrawerOpen(false));

        document.addEventListener('keydown', (ev) => {
            if (ev.key === 'Escape') setDrawerOpen(false);
        });

        // Close mobile drawer when a nav item is chosen & sync header title
        document.querySelectorAll('.hub-sidebar-link').forEach((link) => {
            link.addEventListener('click', () => {
                if (window.innerWidth < 1024) setDrawerOpen(false);
                // Allow switchHubTab to update active classes first
                window.setTimeout(() => {
                    syncTopbarTitle();
                    expandActiveTabGroup(state);
                }, 0);
            });
        });

        // Delegate clicks for data-teamops-tab buttons (strict-CSP safe)
        document.querySelectorAll('[data-teamops-tab]').forEach((btn) => {
            btn.addEventListener('click', () => {
                const tab = btn.getAttribute('data-teamops-tab');
                if (tab && typeof window.switchHubTab === 'function') {
                    window.switchHubTab(tab);
                }
            });
        });

        // Wrap switchHubTab so programmatic tab switches (dashboard chips, FRC links, team-ops, AI) also update sidebar state
        if (typeof window.switchHubTab === 'function' && !window.switchHubTab._sidebarWrapped) {
            const orig = window.switchHubTab;
            const wrapped = function (tab) {
                const res = orig.apply(this, arguments);
                syncTopbarTitle();
                expandActiveTabGroup(state);
                if (window.innerWidth < 1024) setDrawerOpen(false);
                return res;
            };
            wrapped._sidebarWrapped = true;
            window.switchHubTab = wrapped;
        }

        window.infinitySidebarNav = {
            setDrawerOpen,
            syncTopbarTitle,
            expandActiveTabGroup: () => expandActiveTabGroup(state)
        };

        expandActiveTabGroup(state);
        syncTopbarTitle();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initSidebarNav);
    } else {
        initSidebarNav();
    }
})();
