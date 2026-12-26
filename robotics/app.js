// ============================================================================
// ROBOTICS HUB CLIENT LOGIC (2FA, FIELD MAP, FTCSCOUT 2026, CHAT POLLS,
// CAPTAIN/PUBLIC FEEDS, AND CUSTOM PIT WIDGET LAYOUT MAKER)
// File: robotics/app.js
// ============================================================================

const OFFLINE_QUEUE_KEY = 'ftc_17034_d1_scouting_queue_v3';
const SESSION_TOKEN_KEY = 'ftc_17034_session_token_v3';
const LAST_GROUP_KEY = 'infinitynet_last_group_id_v1';
const LAST_USER_KEY = 'infinitynet_last_username_v1';
const PIT_LAYOUT_KEY_PREFIX = 'ftc_17034_pit_layout_v1';
const PIT_STATE_KEY_PREFIX = 'ftc_17034_pit_state_v1';

const ALL_HUB_TABS = ['dashboard', 'scouting', 'fieldmap', 'ftcscout', 'frcstats', 'frcnotes', 'tasks', 'attendance', 'chat', 'feeds', 'pitlayout', 'notebooks', 'portfolios', 'requisitions', 'inventory', 'teamcode', 'widgets', 'agent', 'calendar', 'appstore', 'settings'];

const REACTION_DEFS = [
    { code: 'CHECK', label: 'ACK' },
    { code: 'FIRE', label: 'HYP' },
    { code: 'WRENCH', label: 'PIT' },
    { code: 'BOLT', label: 'PWR' },
    { code: 'EYES', label: 'SPY' }
];

// Pit menu starts blank so each team builds their own layout from scratch.
const DEFAULT_PIT_WIDGETS = [];

const DEFAULT_PIT_BATTERIES = [
    { id: 'BAT-01', volts: '13.4V', status: 'CHARGED' },
    { id: 'BAT-02', volts: '13.1V', status: 'READY' },
    { id: 'BAT-03', volts: '12.9V', status: 'IN ROBOT' },
    { id: 'BAT-04', volts: '12.5V', status: 'CHARGING' }
];

const DEFAULT_PIT_CHECKLIST = [
    { text: 'Main battery >= 13.0V & strapped securely', done: false },
    { text: 'Auto OpMode & alliance side verified', done: false },
    { text: 'Fasteners, belts, and bumpers inspected', done: false },
    { text: 'Driver Station paired & gamepads tested', done: false }
];

const hubState = {
    user: null,
    team: null,
    roster: [],
    editingScoutId: null,
    chatLoadSeq: 0,
    lastChatSignature: '',
    editingChatMsgId: null,
    pinnedDrawerOpen: false,
    editingWidgetLocalId: null,
    nbSearchSeq: 0,
    isFlushingScoutingQueue: false,
    authMode: 'login',
    authEpoch: 0,
    authSubmitting: false,
    isLoggingOut: false,
    pendingChallengeToken: null,
    activeTab: 'dashboard',
    activeChannel: '#general',
    channels: [],
    cachedMessages: [],
    cachedCaptainFeed: [],
    cachedPublicFeed: [],
    cachedScoutingLogs: [],
    replyTarget: null,
    chatPollTimer: null,
    pendingDeleteMsgId: null,
    scout: {
        autoLeave: false,
        autoPark: false,
        autoHiveTips: 0,
        autoCells: 0,
        teleHiveTips: 0,
        teleCells: 0,
        teleGarden: 0,
        endFlowers: 0,
        endNectar: 0,
        endPark: false,
        outcome: 'WIN'
    },
    field: {
        tool: 'auto',
        flipped: false,
        strokes: [],
        waypoints: [],
        activeStroke: null,
        initialized: false
    },
    pit: {
        kiosk: false,
        widgets: [],
        timerSeconds: 150,
        timerRunning: false,
        timerInterval: null,
        batteries: [],
        checklist: []
    },
    notebooks: {
        entries: [],
        selectedId: null,
        editingId: null,
        editingRevision: null,
        category: 'ALL',
        search: '',
        searchTimer: null
    },
    portfolios: {
        decks: [],
        activeDeckId: null,
        activeSlideIdx: 0,
        presenterOpen: false,
        presenterStartedAt: 0,
        presenterTimer: null,
        undoStack: [],
        redoStack: [],
        dirty: false
    },
    requisitions: {
        items: [],
        summary: { committed_cents: 0, requested_cents: 0, approved_cents: 0, received_cents: 0, draft_cents: 0 },
        statusFilter: 'ALL',
        editingId: null
    },
    agent: {
        configured: false,
        model: 'openai/gpt-oss-120b',
        tasks: []
    }
};
window.hubState = hubState;

function escapeHtml(str) {
    return String(str ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function formatLocalTime(rawTimestamp) {
    if (!rawTimestamp) return '';
    const str = String(rawTimestamp).trim();
    const iso = str.includes('T') ? str : (str.replace(' ', 'T') + 'Z');
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return '';
    return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function showHubToast(message, isWarning = false) {
    const container = document.getElementById('hub-toast-container');
    if (!container) return;

    const el = document.createElement('div');
    el.className = 'liquid-glass px-4 py-2.5 font-mono-tech text-xs font-bold pointer-events-auto flex items-center gap-2 ' +
        (isWarning ? 'border-amber-400/70 text-amber-200' : 'border-emerald-400/70 text-emerald-100');
    el.innerHTML = '<span>' + (isWarning ? '!' : 'OK') + '</span><span>' + escapeHtml(message) + '</span>';
    container.appendChild(el);

    setTimeout(() => {
        el.style.opacity = '0';
        el.style.transition = 'opacity 240ms ease';
        setTimeout(() => el.remove(), 250);
    }, 3200);
}

async function safeParseJson(res) {
    try {
        return await res.json();
    } catch {
        return null;
    }
}

function handleMaybe401(res, reqEpoch = null) {
    if (res && res.status === 401 && hubState.user && (reqEpoch === null || reqEpoch === hubState.authEpoch)) {
        logoutOperatorSession(true);
        return true;
    }
    return false;
}

function safeHexColor(raw, fallback = '#10b981') {
    const s = String(raw || '').trim();
    return /^#[0-9a-f]{3,8}$/i.test(s) ? s : fallback;
}

function csvCell(val) {
    let s = String(val ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
}

function downloadBlobFile(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    setTimeout(() => {
        a.remove();
        URL.revokeObjectURL(url);
    }, 1000);
}

function togglePasswordVisibility(inputId, btn) {
    const inp = document.getElementById(inputId);
    if (!inp) return;
    const isPw = inp.type === 'password';
    inp.type = isPw ? 'text' : 'password';
    if (btn) btn.textContent = isPw ? 'HIDE' : 'SHOW';
}

function openHubConfirmModal({ title = 'Confirm Action', message = '', confirmLabel = 'Confirm', danger = false } = {}) {
    const modal = document.getElementById('hub-confirm-modal');
    if (!modal) return Promise.resolve(window.confirm(message || title));
    return new Promise((resolve) => {
        const titleEl = document.getElementById('hub-confirm-title');
        const msgEl = document.getElementById('hub-confirm-message');
        const inpEl = document.getElementById('hub-confirm-input');
        const okBtn = document.getElementById('hub-confirm-ok');
        const cancelBtn = document.getElementById('hub-confirm-cancel');
        if (titleEl) titleEl.textContent = title;
        if (msgEl) msgEl.textContent = message;
        if (inpEl) inpEl.classList.add('hidden');
        if (okBtn) {
            okBtn.textContent = confirmLabel;
            okBtn.className = danger ? 'btn-glass px-4 py-2 text-xs text-rose-200 border-rose-400/60 bg-rose-500/20' : 'btn-neon px-4 py-2 text-xs';
        }
        modal.classList.remove('hidden');
        const cleanup = (result) => {
            modal.classList.add('hidden');
            okBtn?.removeEventListener('click', onOk);
            cancelBtn?.removeEventListener('click', onCancel);
            modal.removeEventListener('click', onBackdrop);
            document.removeEventListener('keydown', onKey);
            resolve(result);
        };
        const onOk = () => cleanup(true);
        const onCancel = () => cleanup(false);
        const onBackdrop = (ev) => { if (ev.target === modal) cleanup(false); };
        const onKey = (ev) => { if (ev.key === 'Escape') cleanup(false); };
        okBtn?.addEventListener('click', onOk);
        cancelBtn?.addEventListener('click', onCancel);
        modal.addEventListener('click', onBackdrop);
        document.addEventListener('keydown', onKey);
        okBtn?.focus();
    });
}

function openHubPromptModal({ title = 'Enter Value', message = '', defaultValue = '', placeholder = '', confirmLabel = 'OK' } = {}) {
    const modal = document.getElementById('hub-confirm-modal');
    if (!modal) return Promise.resolve(window.prompt(message || title, defaultValue));
    return new Promise((resolve) => {
        const titleEl = document.getElementById('hub-confirm-title');
        const msgEl = document.getElementById('hub-confirm-message');
        const inpEl = document.getElementById('hub-confirm-input');
        const okBtn = document.getElementById('hub-confirm-ok');
        const cancelBtn = document.getElementById('hub-confirm-cancel');
        if (titleEl) titleEl.textContent = title;
        if (msgEl) msgEl.textContent = message;
        if (inpEl) {
            inpEl.classList.remove('hidden');
            inpEl.value = defaultValue;
            inpEl.placeholder = placeholder;
        }
        if (okBtn) {
            okBtn.textContent = confirmLabel;
            okBtn.className = 'btn-neon px-4 py-2 text-xs';
        }
        modal.classList.remove('hidden');
        const cleanup = (val) => {
            modal.classList.add('hidden');
            okBtn?.removeEventListener('click', onOk);
            cancelBtn?.removeEventListener('click', onCancel);
            inpEl?.removeEventListener('keydown', onInpKey);
            modal.removeEventListener('click', onBackdrop);
            document.removeEventListener('keydown', onKey);
            resolve(val);
        };
        const onOk = () => cleanup(inpEl ? inpEl.value : '');
        const onCancel = () => cleanup(null);
        const onInpKey = (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); onOk(); } };
        const onBackdrop = (ev) => { if (ev.target === modal) cleanup(null); };
        const onKey = (ev) => { if (ev.key === 'Escape') cleanup(null); };
        okBtn?.addEventListener('click', onOk);
        cancelBtn?.addEventListener('click', onCancel);
        inpEl?.addEventListener('keydown', onInpKey);
        modal.addEventListener('click', onBackdrop);
        document.addEventListener('keydown', onKey);
        setTimeout(() => inpEl?.focus(), 0);
    });
}
window.openHubConfirmModal = openHubConfirmModal;
window.openHubPromptModal = openHubPromptModal;

function getStoredSessionToken() {
    try {
        return sessionStorage.getItem(SESSION_TOKEN_KEY) || localStorage.getItem(SESSION_TOKEN_KEY) || '';
    } catch {
        return '';
    }
}

function saveSessionToken(token, remember = true) {
    try {
        sessionStorage.setItem(SESSION_TOKEN_KEY, token);
        if (remember) localStorage.setItem(SESSION_TOKEN_KEY, token);
        else localStorage.removeItem(SESSION_TOKEN_KEY);
    } catch { /* ignore */ }
}

function clearSessionToken() {
    try {
        sessionStorage.removeItem(SESSION_TOKEN_KEY);
        localStorage.removeItem(SESSION_TOKEN_KEY);
    } catch { /* ignore */ }
}

function getAuthHeaders(includeJson = false) {
    const headers = {};
    if (includeJson) headers['Content-Type'] = 'application/json';
    const token = getStoredSessionToken();
    if (token) headers['X-Session-Token'] = token;
    if (hubState.user && hubState.user.group_id) {
        headers['X-Group-Id'] = String(hubState.user.group_id).trim().toUpperCase();
    }
    return headers;
}

async function infinityApiFetch(url, options = {}) {
    const reqEpoch = hubState.authEpoch;
    const includeJson = Boolean(options.body && typeof options.body === 'string');
    const headers = Object.assign(getAuthHeaders(includeJson), options.headers || {});
    const res = await fetch(url, { ...options, headers, credentials: 'same-origin' });
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? ((await safeParseJson(res)) || {}) : {};
    if (res.status === 401 && !String(url).includes('/api/me')) {
        if (reqEpoch === hubState.authEpoch && hubState.user) {
            logoutOperatorSession(true);
        }
    }
    return { res, ok: res.ok, data };
}
window.infinityApiFetch = infinityApiFetch;

function setAuthScreenState(state) {
    const next = state === 'authenticated' || state === 'checking' ? state : 'unauthenticated';
    document.documentElement.dataset.authState = next;
    const modal = document.getElementById('onboarding-modal');
    const boot = document.getElementById('auth-boot-screen');
    if (modal) modal.classList.toggle('hidden', next !== 'unauthenticated');
    if (boot) boot.classList.toggle('hidden', next !== 'checking');
}

function resetAuthPasswordVisibility() {
    [
        'onboarding-password-input',
        'onboarding-2fa-password-input',
        'onboarding-register-second-password',
        'onboarding-group-code-input'
    ].forEach((id) => {
        const inp = document.getElementById(id);
        if (!inp) return;
        inp.type = 'password';
        const btn = inp.parentElement?.querySelector('button');
        if (btn && (btn.textContent === 'HIDE' || btn.textContent === 'SHOW')) {
            btn.textContent = 'SHOW';
        }
    });
}

function buildDeviceLabel() {
    try {
        const ua = String(navigator.userAgent || '');
        let browser = 'Browser';
        if (/Edg\//i.test(ua)) browser = 'Edge';
        else if (/OPR\//i.test(ua)) browser = 'Opera';
        else if (/Chrome\//i.test(ua) && !/Chromium/i.test(ua)) browser = 'Chrome';
        else if (/Firefox\//i.test(ua)) browser = 'Firefox';
        else if (/Safari\//i.test(ua) && !/Chrome\//i.test(ua)) browser = 'Safari';

        let os = 'Device';
        if (/iPhone/i.test(ua)) os = 'iPhone';
        else if (/iPad/i.test(ua)) os = 'iPad';
        else if (/Android/i.test(ua)) os = 'Android';
        else if (/Windows/i.test(ua)) os = 'Windows';
        else if (/Mac OS X|Macintosh/i.test(ua)) os = 'macOS';
        else if (/CrOS/i.test(ua)) os = 'ChromeOS';
        else if (/Linux/i.test(ua)) os = 'Linux';

        return `${browser} on ${os}`.slice(0, 60);
    } catch {
        return 'Browser session';
    }
}

function saveLastLoginIdentity(groupId, username) {
    try {
        if (groupId) localStorage.setItem(LAST_GROUP_KEY, String(groupId).trim().toUpperCase());
        if (username) localStorage.setItem(LAST_USER_KEY, String(username).trim());
    } catch { /* ignore */ }
}

function prefillLastLoginIdentity() {
    const groupInput = document.getElementById('onboarding-group-input');
    const userInput = document.getElementById('onboarding-username-input');
    let savedGroup = '';
    let savedUser = '';
    try {
        savedGroup = localStorage.getItem(LAST_GROUP_KEY) || '';
        savedUser = localStorage.getItem(LAST_USER_KEY) || '';
    } catch { /* ignore */ }
    if (groupInput && !String(groupInput.value || '').trim()) {
        groupInput.value = savedGroup || '17034';
    }
    if (userInput && !String(userInput.value || '').trim() && savedUser) {
        userInput.value = savedUser;
    }
}

function showAuthError(message, { isNotice = false, showRetry = false } = {}) {
    const errBox = document.getElementById('onboarding-error');
    const retryWrap = document.getElementById('onboarding-retry-wrap');
    if (errBox) {
        errBox.textContent = String(message || '');
        errBox.classList.toggle('text-rose-300', !isNotice);
        errBox.classList.toggle('border-rose-500/40', !isNotice);
        errBox.classList.toggle('text-amber-200', Boolean(isNotice));
        errBox.classList.toggle('border-amber-400/50', Boolean(isNotice));
        errBox.classList.toggle('hidden', !message);
    }
    if (retryWrap) {
        retryWrap.classList.toggle('hidden', !showRetry);
    }
}

function clearAuthError() {
    showAuthError('', { isNotice: false, showRetry: false });
}

function focusAuthStep1Input() {
    const groupInput = document.getElementById('onboarding-group-input');
    const userInput = document.getElementById('onboarding-username-input');
    const passInput = document.getElementById('onboarding-password-input');
    setTimeout(() => {
        if (groupInput && !groupInput.value.trim()) groupInput.focus();
        else if (userInput && !userInput.value.trim()) userInput.focus();
        else if (passInput) passInput.focus();
    }, 0);
}

function resetTabPanelsToDashboardDom() {
    hubState.activeTab = 'dashboard';
    ALL_HUB_TABS.forEach((key) => {
        const active = key === 'dashboard';
        const viewEl = document.getElementById('hub-view-' + key);
        const btnEl = document.getElementById('tab-btn-' + key);
        if (viewEl) viewEl.classList.toggle('hidden', !active);
        setButtonActiveNeon(btnEl, active);
    });
}

function openAuthModalForSignIn(message = '', isNotice = false) {
    setAuthModalMode('login');
    prefillLastLoginIdentity();
    if (message) showAuthError(message, { isNotice });
    setAuthScreenState('unauthenticated');
    focusAuthStep1Input();
}

function retrySessionCheck() {
    clearAuthError();
    return initOperatorAuth();
}
window.retrySessionCheck = retrySessionCheck;

function updateUserHeaderBadges() {
    const subEl = document.getElementById('auth-user-subtitle');
    const badgeEl = document.getElementById('user-badge-pill');
    const groupTagEl = document.getElementById('chat-group-tag');

    if (hubState.user) {
        const summary = 'GRP ' + hubState.user.group_id + ' // @' + hubState.user.username + ' (' + hubState.user.role + ')';
        if (subEl) subEl.textContent = summary;
        if (badgeEl) badgeEl.textContent = summary;
        if (groupTagEl) groupTagEl.textContent = 'GRP ' + hubState.user.group_id;
    } else {
        if (subEl) subEl.textContent = '2FA Operator sign-in required';
        if (badgeEl) badgeEl.textContent = 'NOT SIGNED IN';
        if (groupTagEl) groupTagEl.textContent = 'GRP';
    }
}

// ----------------------------------------------------------------------------
// 1. 2FA OPERATOR LOGIN & GROUP-ISOLATED REGISTRATION
// ----------------------------------------------------------------------------
function setAuthModalMode(mode) {
    hubState.authMode = mode === 'register' ? 'register' : 'login';
    hubState.pendingChallengeToken = null;
    resetAuthPasswordVisibility();

    const titleEl = document.getElementById('auth-modal-title');
    const subEl = document.getElementById('auth-modal-subtitle');
    const submitBtn = document.getElementById('btn-complete-onboarding');
    const loginTab = document.getElementById('auth-mode-login');
    const regTab = document.getElementById('auth-mode-register');
    const secondWrap = document.getElementById('register-second-password-wrap');
    const secondInput = document.getElementById('onboarding-register-second-password');
    const step1Form = document.getElementById('auth-step1-form');
    const step2Form = document.getElementById('auth-step2-form');
    const modeTabs = document.getElementById('auth-mode-tabs');

    clearAuthError();
    if (modeTabs) modeTabs.classList.remove('hidden');
    if (step1Form) step1Form.classList.remove('hidden');
    if (step2Form) step2Form.classList.add('hidden');

    const pwInput = document.getElementById('onboarding-password-input');
    const pass2Hint = document.getElementById('onboarding-2fa-hint');
    if (pass2Hint) { pass2Hint.classList.add('hidden'); pass2Hint.textContent = ''; }
    if (hubState.authMode === 'register') {
        if (titleEl) titleEl.textContent = 'Create 2FA Account';
        if (subEl) subEl.textContent = 'Register inside your Group/Team Code with a Primary Password and a separate 2FA Second Security Password.';
        if (submitBtn) submitBtn.textContent = 'Create 2FA Account & Enter Hub ->';
        if (secondWrap) secondWrap.classList.remove('hidden');
        if (secondInput) secondInput.required = true;
        if (pwInput) { pwInput.minLength = 8; pwInput.setAttribute('autocomplete', 'new-password'); }
        setButtonActiveNeon(regTab, true);
        setButtonActiveNeon(loginTab, false);
    } else {
        if (titleEl) titleEl.textContent = 'Sign In (Step 1 of 2)';
        if (subEl) subEl.textContent = 'Enter your Group Code, Username, and Primary Password. Step 2 verifies your 2FA Security Password.';
        if (submitBtn) submitBtn.textContent = 'Continue to 2FA Verification ->';
        if (secondWrap) secondWrap.classList.add('hidden');
        if (secondInput) secondInput.required = false;
        if (pwInput) { pwInput.minLength = 4; pwInput.setAttribute('autocomplete', 'current-password'); }
        setButtonActiveNeon(loginTab, true);
        setButtonActiveNeon(regTab, false);
    }
}

function cancel2FAStep() {
    hubState.pendingChallengeToken = null;
    const pass2 = document.getElementById('onboarding-2fa-password-input');
    if (pass2) pass2.value = '';
    setAuthModalMode('login');
}

async function initOperatorAuth() {
    const myEpoch = hubState.authEpoch;
    const storedToken = getStoredSessionToken();

    // Fast path: no stored session token — skip /api/me and show sign-in immediately with zero flash
    if (!storedToken) {
        updateUserHeaderBadges();
        setAuthModalMode('login');
        prefillLastLoginIdentity();
        clearAuthError();
        setAuthScreenState('unauthenticated');
        focusAuthStep1Input();
        return;
    }

    setAuthScreenState('checking');
    const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timeoutId = controller ? setTimeout(() => controller.abort(), 12_000) : null;

    try {
        const res = await fetch('/api/me', {
            headers: getAuthHeaders(false),
            credentials: 'same-origin',
            signal: controller ? controller.signal : undefined
        });
        if (myEpoch !== hubState.authEpoch) return;

        const contentType = res.headers.get('Content-Type') || '';
        const data = contentType.includes('application/json') ? ((await safeParseJson(res)) || {}) : null;
        if (myEpoch !== hubState.authEpoch) return;

        if (res.ok && data && data.authenticated && data.registered && data.user) {
            hubState.user = data.user;
            hubState.team = data.team || null;
            hubState.roster = Array.isArray(data.roster) ? data.roster : [];
            saveLastLoginIdentity(data.user.group_id, data.user.username);
            applySavedUiPrefs();
            updateUserHeaderBadges();
            updateOfflineQueueBadge();
            renderDashboardHome();
            loadPitLayoutState();
            renderGroupRoster();
            renderPinnedSidebarApps();
            setAuthScreenState('authenticated');

            window.frcUpgrade?.onAuthChange?.(hubState.user);
            window.teamOps?.onAuthChange?.(hubState.user, hubState.team, hubState.roster);
            await Promise.allSettled([
                loadScoutingLogs(),
                loadChannelMessages(false),
                loadCaptainAndPublicFeeds(false),
                loadDashboardInstalledApps()
            ]);
            if (myEpoch !== hubState.authEpoch) return;
            renderPitWidgets();
            await flushOfflineQueue(true);
            if (myEpoch !== hubState.authEpoch) return;
            startChatPolling();
            return;
        }

        if (res.ok && data && !data.authenticated) {
            clearSessionToken();
            updateUserHeaderBadges();
            setAuthModalMode('login');
            prefillLastLoginIdentity();
            setAuthScreenState('unauthenticated');
            showAuthError('Your previous session expired — please sign in again.', { isNotice: true });
            focusAuthStep1Input();
            return;
        }

        const msg = !res.ok
            ? (data?.error || `Auth API unavailable (HTTP ${res.status}). Check Cloudflare Pages Functions, D1 binding "DB", and secrets.`)
            : 'Auth API returned non-JSON. Make sure /api/me is handled by Cloudflare Pages Functions.';
        updateNetworkStatusUI(false);
        updateUserHeaderBadges();
        hubState.authSubmitting = false;
        ['btn-complete-onboarding', 'btn-verify-2fa', 'auth-mode-login', 'auth-mode-register'].forEach((id) => {
            const b = document.getElementById(id);
            if (b) b.disabled = false;
        });
        setAuthModalMode('login');
        prefillLastLoginIdentity();
        setAuthScreenState('unauthenticated');
        showAuthError(msg, { showRetry: true });
    } catch (err) {
        if (myEpoch !== hubState.authEpoch) return;
        const isTimeout = err?.name === 'AbortError';
        const subEl = document.getElementById('auth-user-subtitle');
        if (subEl) subEl.textContent = isTimeout ? 'Session check timed out' : 'Offline mode: Unable to reach /api/me';
        updateNetworkStatusUI(false);
        updateUserHeaderBadges();
        setAuthModalMode('login');
        prefillLastLoginIdentity();
        setAuthScreenState('unauthenticated');
        showAuthError(
            isTimeout
                ? 'Session verification timed out. You can retry your saved session or sign in again.'
                : 'Offline mode: Unable to reach /api/me. Verify your connection and retry.',
            { showRetry: true }
        );
    } finally {
        if (timeoutId) clearTimeout(timeoutId);
    }
}

function logoutOperatorSession(expired = false) {
    if (hubState.isLoggingOut) return;
    if (expired && !hubState.user && !getStoredSessionToken()) return;

    hubState.isLoggingOut = true;
    hubState.authEpoch++;
    try {
        const existingToken = getStoredSessionToken();
        clearSessionToken();
        if (existingToken) {
            fetch('/api/me', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-Session-Token': existingToken },
                credentials: 'same-origin',
                body: JSON.stringify({ step: 'logout' })
            }).catch(() => {});
        }
        hubState.user = null;
        hubState.team = null;
        hubState.roster = [];
        hubState.cachedMessages = [];
        hubState.cachedCaptainFeed = [];
        hubState.cachedPublicFeed = [];
        hubState.cachedScoutingLogs = [];
        hubState.lastChatSignature = '';
        hubState.pendingChallengeToken = null;
        hubState.activeChannel = '#general';
        hubState.replyTarget = null;
        hubState.editingChatMsgId = null;
        hubState.editingScoutId = null;
        hubState.notebooks.entries = [];
        hubState.notebooks.selectedId = null;
        hubState.notebooks.editingId = null;
        hubState.portfolios.decks = [];
        hubState.portfolios.activeDeckId = null;
        hubState.portfolios.undoStack = [];
        hubState.portfolios.redoStack = [];
        hubState.portfolios.dirty = false;
        hubState.requisitions.items = [];
        hubState.agent.tasks = [];
        hubState.channels = [];
        hubState.pit.widgets = [];
        if (hubState.notebooks.searchTimer) { clearTimeout(hubState.notebooks.searchTimer); hubState.notebooks.searchTimer = null; }
        if (typeof savedDocRange !== 'undefined') savedDocRange = null;
        teamCodeState.files = [];
        teamCodeState.activeFile = null;
        teamCodeState.versions = [];
        teamCodeState.collaborators = [];
        teamCodeState.conflict = null;
        teamCodeState.previewingRev = null;
        calState.events = [];
        appStoreCache.listings = [];
        appStoreCache.isAdmin = false;
        appStoreCache.canUninstall = false;
        appStoreJustInstalledWidgetIds.clear();
        appStoreLastInstalledListingId = null;
        installedWidgetsCache.clear();
        if (hubState.chatPollTimer) { clearInterval(hubState.chatPollTimer); hubState.chatPollTimer = null; }
        if (hubState.pit.timerInterval) { clearInterval(hubState.pit.timerInterval); hubState.pit.timerInterval = null; hubState.pit.timerRunning = false; }
        hubState.pit.kiosk = false;
        document.body.classList.remove('pit-kiosk-active');
        document.getElementById('pit-kiosk-exit-bar')?.classList.add('hidden');
        closeAppFullscreen();
        closePortfolioPresenter();
        window.infinitySidebarNav?.setDrawerOpen?.(false);
        resetTabPanelsToDashboardDom();

        ['dash-installed-apps-grid', 'dash-roster-list', 'chat-messages-feed', 'captain-feed-list', 'public-feed-list', 'scouting-logs-list', 'notebook-list', 'req-table-body', 'teamcode-files-list', 'teamcode-versions-list', 'agent-tasks-list', 'appstore-grid', 'dash-ai-response-area'].forEach((id) => {
            const el = document.getElementById(id);
            if (el) el.innerHTML = '';
        });
        renderPinnedSidebarApps();
        updateUserHeaderBadges();
        updateOfflineQueueBadge();
        window.frcUpgrade?.onAuthChange?.(null);
        window.teamOps?.onAuthChange?.(null, null, []);

        const pass1 = document.getElementById('onboarding-password-input');
        const pass2 = document.getElementById('onboarding-2fa-password-input');
        const regPass2 = document.getElementById('onboarding-register-second-password');
        const grpCode = document.getElementById('onboarding-group-code-input');
        if (pass1) pass1.value = '';
        if (pass2) pass2.value = '';
        if (regPass2) regPass2.value = '';
        if (grpCode) grpCode.value = '';
        resetAuthPasswordVisibility();

        setAuthModalMode('login');
        prefillLastLoginIdentity();
        setAuthScreenState('unauthenticated');
        if (expired) {
            showAuthError('Session expired — please sign in again.', { isNotice: true });
            showHubToast('Session expired — please sign in again', true);
        } else {
            clearAuthError();
        }
        focusAuthStep1Input();
    } finally {
        hubState.isLoggingOut = false;
    }
}

async function submitOperatorAuthStep1(event) {
    event.preventDefault();
    if (hubState.authSubmitting) return;

    const groupInput = document.getElementById('onboarding-group-input');
    const userInput = document.getElementById('onboarding-username-input');
    const passInput = document.getElementById('onboarding-password-input');
    const regSecondInput = document.getElementById('onboarding-register-second-password');
    const groupCodeInput = document.getElementById('onboarding-group-code-input');
    const loginTab = document.getElementById('auth-mode-login');
    const regTab = document.getElementById('auth-mode-register');
    const btn = document.getElementById('btn-complete-onboarding');

    const groupId = String(groupInput?.value || '').trim().toUpperCase();
    const username = String(userInput?.value || '').trim();
    const password = String(passInput?.value || '');
    const secondPassword = String(regSecondInput?.value || '');
    const groupCode = String(groupCodeInput?.value || '').trim();

    if (groupInput) groupInput.value = groupId;
    if (userInput) userInput.value = username;
    if (groupCodeInput && groupCode) groupCodeInput.value = groupCode;

    if (!/^[A-Za-z0-9_-]{2,20}$/.test(groupId)) {
        showAuthError('Group Code must be 2–20 letters, numbers, _, or -.');
        groupInput?.focus();
        return;
    }
    if (!/^[A-Za-z0-9_-]{3,24}$/.test(username)) {
        showAuthError('Username must be 3–24 letters, numbers, _, or -.');
        userInput?.focus();
        return;
    }
    const isRegister = hubState.authMode === 'register';
    const minPrimary = isRegister ? 8 : 4;
    if (password.length < minPrimary || password.length > 128) {
        showAuthError(`Primary password must be ${minPrimary}–128 characters.`);
        passInput?.focus();
        return;
    }
    if (isRegister) {
        if (secondPassword.length < 8 || secondPassword.length > 128) {
            showAuthError('2FA second password must be 8–128 characters.');
            regSecondInput?.focus();
            return;
        }
        if (secondPassword === password) {
            showAuthError('2FA second password must differ from your primary password.');
            regSecondInput?.focus();
            return;
        }
        if (groupCode && (groupCode.length < 4 || groupCode.length > 40)) {
            showAuthError('Group Join Code must be 4–40 characters.');
            groupCodeInput?.focus();
            return;
        }
    }

    const origBtnText = btn ? btn.textContent : '';
    hubState.authSubmitting = true;
    clearAuthError();
    if (btn) {
        btn.disabled = true;
        btn.textContent = isRegister ? 'Creating 2FA Account...' : 'Verifying Credentials...';
    }
    if (loginTab) loginTab.disabled = true;
    if (regTab) regTab.disabled = true;

    try {
        const payload = isRegister
            ? { step: 'register', groupId, username, password, secondPassword, groupCode, deviceLabel: buildDeviceLabel() }
            : { step: 'login_step1', groupId, username, password };

        const res = await fetch('/api/me', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'same-origin',
            body: JSON.stringify(payload)
        });
        const contentType = res.headers.get('Content-Type') || '';
        const data = contentType.includes('application/json') ? ((await safeParseJson(res)) || {}) : null;

        if (!res.ok) {
            showAuthError(data?.error || `Authentication failed (HTTP ${res.status}).`);
            return;
        }
        if (!data) {
            showAuthError('Auth API returned a non-JSON response. Check Cloudflare Pages Functions.');
            return;
        }

        if (data.authenticated && data.token && data.user) {
            finalizeAuthenticatedSession(data, '2FA Account created! Welcome @' + data.user.username).catch(() => {});
            return;
        }

        if (data.requires2FA && data.challengeToken) {
            hubState.pendingChallengeToken = data.challengeToken;
            saveLastLoginIdentity(data.groupId || groupId, data.username || username);
            resetAuthPasswordVisibility();
            document.getElementById('auth-mode-tabs')?.classList.add('hidden');
            document.getElementById('auth-step1-form')?.classList.add('hidden');
            document.getElementById('auth-step2-form')?.classList.remove('hidden');

            const titleEl = document.getElementById('auth-modal-title');
            const subEl = document.getElementById('auth-modal-subtitle');
            const bannerEl = document.getElementById('auth-2fa-identity-banner');
            const labelEl = document.getElementById('onboarding-2fa-label');

            if (titleEl) titleEl.textContent = '2FA Verify (Step 2 of 2)';
            if (bannerEl) bannerEl.textContent = 'Group ' + data.groupId + ' // @' + data.username;

            const pass2Input = document.getElementById('onboarding-2fa-password-input');
            const pass2Hint = document.getElementById('onboarding-2fa-hint');
            if (data.needs2FAEnrollment) {
                if (subEl) subEl.textContent = 'Set a new 2FA Second Security Password to upgrade your account security.';
                if (labelEl) labelEl.textContent = 'CREATE YOUR 2FA SECOND SECURITY PASSWORD (MIN 8 CHARS)';
                if (pass2Input) { pass2Input.minLength = 8; pass2Input.setAttribute('autocomplete', 'new-password'); }
                if (pass2Hint) {
                    pass2Hint.textContent = 'Choose a new 8+ character password different from your primary password. Your old data stays intact.';
                    pass2Hint.classList.remove('hidden');
                }
            } else {
                if (subEl) subEl.textContent = 'Enter your 2FA Second Security Password to unlock your Group Hub.';
                if (labelEl) labelEl.textContent = '2FA SECOND SECURITY PASSWORD';
                if (pass2Input) { pass2Input.minLength = 4; pass2Input.setAttribute('autocomplete', 'current-password'); }
                if (pass2Hint) { pass2Hint.classList.add('hidden'); pass2Hint.textContent = ''; }
            }

            if (pass2Input) {
                pass2Input.value = '';
                pass2Input.focus();
            }
        } else {
            showAuthError('Unexpected auth response. Please retry.');
        }
    } catch {
        showAuthError('Network error while connecting to D1.');
    } finally {
        hubState.authSubmitting = false;
        if (loginTab) loginTab.disabled = false;
        if (regTab) regTab.disabled = false;
        if (btn) {
            btn.disabled = false;
            btn.textContent = hubState.authMode === 'register' ? 'Create 2FA Account & Enter Hub ->' : 'Continue to 2FA Verification ->';
        }
    }
}

async function submitOperatorAuthStep2(event) {
    event.preventDefault();
    if (hubState.authSubmitting) return;

    const pass2Input = document.getElementById('onboarding-2fa-password-input');
    const btn = document.getElementById('btn-verify-2fa');

    const secondPassword = String(pass2Input?.value || '');
    if (!hubState.pendingChallengeToken) {
        cancel2FAStep();
        showAuthError('2FA session expired — please enter your primary password again.', { isNotice: true });
        document.getElementById('onboarding-password-input')?.focus();
        return;
    }
    const minLen = Number(pass2Input?.minLength) || 4;
    if (secondPassword.length < minLen || secondPassword.length > 128) {
        showAuthError(`2FA security password must be ${minLen}–128 characters.`);
        pass2Input?.focus();
        return;
    }

    const origBtnText = btn ? btn.textContent : '';
    hubState.authSubmitting = true;
    clearAuthError();
    if (btn) {
        btn.disabled = true;
        btn.textContent = 'Verifying 2FA & Unlocking...';
    }

    try {
        const res = await fetch('/api/me', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'same-origin',
            body: JSON.stringify({
                step: 'login_step2',
                challengeToken: hubState.pendingChallengeToken,
                secondPassword,
                deviceLabel: buildDeviceLabel()
            })
        });
        const contentType = res.headers.get('Content-Type') || '';
        const data = contentType.includes('application/json') ? ((await safeParseJson(res)) || {}) : null;

        if (!res.ok) {
            const errMsg = data?.error || `2FA verification failed (HTTP ${res.status}).`;
            const challengeExpired = data?.code === 'CHALLENGE_EXPIRED' || (res.status === 401 && /expired/i.test(errMsg));
            if (challengeExpired) {
                cancel2FAStep();
                showAuthError('2FA session expired — please enter your primary password again.', { isNotice: true });
                document.getElementById('onboarding-password-input')?.focus();
                return;
            }
            if (pass2Input) {
                pass2Input.value = '';
                pass2Input.focus();
            }
            showAuthError(errMsg);
            return;
        }
        if (!data) {
            showAuthError('Auth API returned a non-JSON response. Check Cloudflare Pages Functions.');
            return;
        }

        if (data.authenticated && data.token && data.user) {
            hubState.pendingChallengeToken = null;
            finalizeAuthenticatedSession(
                data,
                '2FA Verified // Group ' + data.user.group_id + ' (@' + data.user.username + ')'
            ).catch(() => {});
        } else {
            showAuthError(data?.error || 'Unexpected auth response. Please retry.');
        }
    } catch {
        showAuthError('Network error during 2FA verification.');
    } finally {
        hubState.authSubmitting = false;
        if (btn) {
            btn.disabled = false;
            btn.textContent = origBtnText || 'Verify 2FA & Enter Infinity Net ->';
        }
    }
}

async function finalizeAuthenticatedSession(authData, toastMessage) {
    hubState.authEpoch++;
    const myEpoch = hubState.authEpoch;

    const user = authData.user;
    const token = authData.token;
    hubState.user = user;
    hubState.team = authData.team || null;
    hubState.roster = Array.isArray(authData.roster) ? authData.roster : [];
    hubState.activeChannel = '#general';
    hubState.replyTarget = null;
    hubState.lastChatSignature = '';

    const remember = document.getElementById('onboarding-remember-me')?.checked !== false;
    saveSessionToken(token, remember);
    saveLastLoginIdentity(user.group_id, user.username);

    ['onboarding-password-input', 'onboarding-2fa-password-input', 'onboarding-register-second-password', 'onboarding-group-code-input'].forEach((id) => {
        const el = document.getElementById(id);
        if (el) el.value = '';
    });
    resetAuthPasswordVisibility();
    clearAuthError();

    resetTabPanelsToDashboardDom();
    applySavedUiPrefs();
    updateUserHeaderBadges();
    updateOfflineQueueBadge();
    renderDashboardHome();
    loadPitLayoutState();
    renderGroupRoster();
    renderPinnedSidebarApps();
    setAuthScreenState('authenticated');
    showHubToast(toastMessage);

    if (!authData.team || !Array.isArray(authData.roster)) {
        await refreshGroupRoster();
        if (myEpoch !== hubState.authEpoch) return;
    }

    window.frcUpgrade?.onAuthChange?.(hubState.user);
    window.teamOps?.onAuthChange?.(hubState.user, hubState.team, hubState.roster);
    await Promise.allSettled([
        loadScoutingLogs(),
        loadChannelMessages(false),
        loadCaptainAndPublicFeeds(false),
        loadDashboardInstalledApps()
    ]);
    if (myEpoch !== hubState.authEpoch) return;
    renderPitWidgets();
    await flushOfflineQueue(true);
    if (myEpoch !== hubState.authEpoch) return;
    startChatPolling();
}

// ----------------------------------------------------------------------------
// 2. TAB NAVIGATION & NETWORK STATUS
// ----------------------------------------------------------------------------
function setButtonActiveNeon(btn, isActive) {
    if (!btn) return;
    btn.classList.remove('btn-neon', 'btn-glass');
    btn.classList.add(isActive ? 'btn-neon' : 'btn-glass');
}

function switchHubTab(tab) {
    if (!ALL_HUB_TABS.includes(tab)) return;
    if (tab === 'agent' && typeof getAiMode === 'function' && getAiMode() !== 'ai') {
        tab = getAiMode() === 'messaging' ? 'chat' : 'dashboard';
    }
    hubState.activeTab = tab;
    if (tab !== 'pitlayout' && hubState.pit.kiosk) {
        hubState.pit.kiosk = false;
        document.body.classList.remove('pit-kiosk-active');
        document.getElementById('pit-kiosk-exit-bar')?.classList.add('hidden');
    }

    ALL_HUB_TABS.forEach((key) => {
        const active = key === tab;
        const viewEl = document.getElementById('hub-view-' + key);
        const btnEl = document.getElementById('tab-btn-' + key);
        if (viewEl) viewEl.classList.toggle('hidden', !active);
        setButtonActiveNeon(btnEl, active);
    });

    if (tab === 'dashboard') {
        document.getElementById('tab-btn-dashboard')?.classList.remove('has-new-app-cue');
        renderDashboardHome();
        refreshGroupRoster();
        loadDashboardInstalledApps();
    } else if (tab === 'chat') {
        renderChatMembersPanel();
        loadChannelMessages(false);
    } else if (tab === 'scouting') {
        loadScoutingLogs();
    } else if (tab === 'fieldmap') {
        initFieldCanvas();
    } else if (tab === 'feeds') {
        refreshGroupRoster();
        loadCaptainAndPublicFeeds(false);
    } else if (tab === 'pitlayout') {
        renderPitWidgets();
    } else if (tab === 'notebooks') {
        loadNotebookEntries(false);
    } else if (tab === 'portfolios') {
        loadPortfolioDecks(false);
    } else if (tab === 'requisitions') {
        loadRequisitions(false);
    } else if (tab === 'teamcode') {
        loadTeamCodeFiles(false);
    } else if (tab === 'widgets') {
        renderWidgetsGrid();
        if (hubState.user) syncSharedTeamWidgets(false);
    } else if (tab === 'agent') {
        loadAgentStatus(false);
    } else if (tab === 'calendar') {
        loadCalendarEvents(false);
    } else if (tab === 'appstore') {
        loadAppStoreListings(false);
    } else if (tab === 'settings') {
        loadTeamSettings(false);
    }
    if (window.frcUpgrade && typeof window.frcUpgrade.onTabSwitch === 'function') {
        window.frcUpgrade.onTabSwitch(tab);
    }
    if (window.teamOps && typeof window.teamOps.onTabSwitch === 'function') {
        window.teamOps.onTabSwitch(tab);
    }
}

function refreshActiveTabData() {
    if (hubState.activeTab === 'dashboard') {
        renderDashboardHome();
        refreshGroupRoster();
        loadDashboardInstalledApps();
    } else if (hubState.activeTab === 'chat') loadChannelMessages(true);
    else if (hubState.activeTab === 'ftcscout') fetchFtcScoutData();
    else if (hubState.activeTab === 'frcstats' || hubState.activeTab === 'frcnotes') {
        if (window.frcUpgrade && typeof window.frcUpgrade.onRefresh === 'function') {
            window.frcUpgrade.onRefresh(hubState.activeTab);
        }
    }
    else if (hubState.activeTab === 'feeds') {
        refreshGroupRoster();
        loadCaptainAndPublicFeeds(true);
    } else if (hubState.activeTab === 'pitlayout') {
        Promise.all([loadScoutingLogs(), loadCaptainAndPublicFeeds(false)]).then(() => {
            renderPitWidgets();
            showHubToast('Pit layout telemetry synced');
        });
    } else if (hubState.activeTab === 'notebooks') {
        loadNotebookEntries(true);
    } else if (hubState.activeTab === 'portfolios') {
        loadPortfolioDecks(true);
    } else if (hubState.activeTab === 'requisitions') {
        loadRequisitions(true);
    } else if (hubState.activeTab === 'teamcode') {
        loadTeamCodeFiles(true);
    } else if (hubState.activeTab === 'widgets') {
        syncSharedTeamWidgets(true);
    } else if (hubState.activeTab === 'agent') {
        loadAgentStatus(true);
    } else if (hubState.activeTab === 'calendar') {
        loadCalendarEvents(true);
    } else if (hubState.activeTab === 'appstore') {
        loadAppStoreListings(true);
    } else if (hubState.activeTab === 'settings') {
        loadTeamSettings(true);
        window.frcUpgrade?.onRefresh?.('settings');
        window.teamOps?.onRefresh?.('settings');
    } else if (hubState.activeTab === 'tasks' || hubState.activeTab === 'attendance' || hubState.activeTab === 'inventory') {
        window.teamOps?.onRefresh?.(hubState.activeTab);
    } else {
        loadScoutingLogs();
    }
    flushOfflineQueue(true);
}

function updateNetworkStatusUI(isOnline) {
    const dot = document.getElementById('net-status-dot');
    const txt = document.getElementById('net-status-text');
    if (dot) {
        dot.style.background = isOnline ? 'var(--neon-emerald)' : 'var(--warn-amber)';
        dot.style.boxShadow = isOnline ? '0 0 10px var(--neon-emerald)' : '0 0 10px var(--warn-amber)';
    }
    if (txt) {
        txt.textContent = isOnline
            ? 'D1 CLOUD SYNC ONLINE'
            : 'OFFLINE OR UNREACHABLE // CHECK CONNECTION';
        txt.className = isOnline ? 'text-emerald-200 font-semibold text-[11px] sm:text-xs' : 'text-amber-300 font-semibold text-[11px] sm:text-xs';
    }
}

// ----------------------------------------------------------------------------
// 3. SCOUTING CALCULATOR, D1 SUBMISSION & OFFLINE LOCALSTORAGE QUEUE
// ----------------------------------------------------------------------------
function calculateScoutScores() {
    const s = hubState.scout;
    const auto = (s.autoLeave ? 3 : 0) + (s.autoPark ? 5 : 0) + (s.autoHiveTips * 20) + (s.autoCells * 2);
    const tele = (s.teleHiveTips * 20) + (s.teleCells * 2) + (s.teleGarden * 1);
    const end = (s.endFlowers * 2) + (s.endNectar * 5) + (s.endPark ? 5 : 0);
    return { auto, tele, end, total: auto + tele + end };
}

function renderScoutControls() {
    const s = hubState.scout;

    ['autoLeave', 'autoPark', 'endPark'].forEach((flag) => {
        const el = document.getElementById('flag-' + flag);
        if (el) el.classList.toggle('btn-glass-active', Boolean(s[flag]));
    });

    ['autoHiveTips', 'autoCells', 'teleHiveTips', 'teleCells', 'teleGarden', 'endFlowers', 'endNectar'].forEach((key) => {
        const el = document.getElementById('cnt-' + key);
        if (el) el.textContent = String(s[key] || 0);
    });

    ['WIN', 'LOSS', 'TIE'].forEach((out) => {
        const el = document.getElementById('out-' + out);
        if (el) el.classList.toggle('btn-glass-active', s.outcome === out);
    });

    const scores = calculateScoutScores();
    const aEl = document.getElementById('scout-auto-sub');
    const tEl = document.getElementById('scout-tele-sub');
    const eEl = document.getElementById('scout-end-sub');
    const totEl = document.getElementById('scout-live-total');
    if (aEl) aEl.textContent = String(scores.auto);
    if (tEl) tEl.textContent = String(scores.tele);
    if (eEl) eEl.textContent = String(scores.end);
    if (totEl) totEl.textContent = String(scores.total);
}

function toggleScoutFlag(flag) {
    hubState.scout[flag] = !hubState.scout[flag];
    renderScoutControls();
}

function stepScoutCount(key, delta) {
    const next = Math.max(0, Math.min(99, (hubState.scout[key] || 0) + delta));
    hubState.scout[key] = next;
    renderScoutControls();
}

function setScoutOutcome(outcome) {
    hubState.scout.outcome = outcome;
    renderScoutControls();
}

function resetScoutForm() {
    hubState.editingScoutId = null;
    document.getElementById('scout-edit-banner')?.classList.add('hidden');
    const sBtn = document.getElementById('btn-submit-scout');
    if (sBtn) sBtn.textContent = 'Transmit Match to D1 →';
    hubState.scout = {
        autoLeave: false,
        autoPark: false,
        autoHiveTips: 0,
        autoCells: 0,
        teleHiveTips: 0,
        teleCells: 0,
        teleGarden: 0,
        endFlowers: 0,
        endNectar: 0,
        endPark: false,
        outcome: 'WIN'
    };
    const notesEl = document.getElementById('scout-notes');
    if (notesEl) notesEl.value = '';
    renderScoutControls();
}

function getOfflineQueueKey() {
    const grp = hubState.user && hubState.user.group_id
        ? String(hubState.user.group_id).trim().toUpperCase()
        : 'DEFAULT';
    return OFFLINE_QUEUE_KEY + '_' + grp;
}

function getOfflineQueue() {
    try {
        const raw = localStorage.getItem(getOfflineQueueKey());
        const parsed = raw ? JSON.parse(raw) : [];
        return Array.isArray(parsed) ? parsed : [];
    } catch {
        return [];
    }
}

function saveOfflineQueue(items) {
    try {
        localStorage.setItem(getOfflineQueueKey(), JSON.stringify(items));
    } catch {
        // Ignore storage quota errors
    }
    updateOfflineQueueBadge();
}

function updateOfflineQueueBadge() {
    const queue = getOfflineQueue();
    const pairs = [
        ['offline-queue-btn', 'offline-queue-count'],
        ['offline-queue-btn-mobile', 'offline-queue-count-mobile']
    ];
    pairs.forEach(([btnId, cntId]) => {
        const btn = document.getElementById(btnId);
        const cnt = document.getElementById(cntId);
        if (cnt) cnt.textContent = String(queue.length);
        if (btn) btn.classList.toggle('hidden', queue.length === 0);
    });
}

function enqueueOfflineScoutEntry(payload) {
    const queue = getOfflineQueue();
    queue.push(payload);
    saveOfflineQueue(queue);
    updateNetworkStatusUI(false);
}

async function flushOfflineQueue(silent = false) {
    if (hubState.isFlushingScoutingQueue) return;
    const queue = getOfflineQueue();
    if (!queue.length) {
        updateOfflineQueueBadge();
        return;
    }
    hubState.isFlushingScoutingQueue = true;
    const removeUuids = new Set();
    let syncedCount = 0;
    let droppedCount = 0;
    try {
        for (const item of queue) {
            try {
                const res = await fetch('/api/scouting', {
                    method: 'POST',
                    headers: getAuthHeaders(true),
                    credentials: 'same-origin',
                    body: JSON.stringify(item)
                });
                if (res.ok) {
                    syncedCount++;
                    removeUuids.add(item.client_uuid);
                } else if (res.status >= 400 && res.status < 500 && res.status !== 401 && res.status !== 429) {
                    droppedCount++;
                    removeUuids.add(item.client_uuid);
                }
            } catch { /* retry later */ }
        }
    } finally {
        hubState.isFlushingScoutingQueue = false;
    }
    const latest = getOfflineQueue().filter((q) => !removeUuids.has(q.client_uuid));
    saveOfflineQueue(latest);
    if (droppedCount > 0) showHubToast(droppedCount + ' invalid queued match(es) were dropped.', true);
    if (syncedCount > 0) {
        updateNetworkStatusUI(true);
        if (!silent) showHubToast('Flushed ' + syncedCount + ' queued match(es) to D1!');
        await loadScoutingLogs();
    }
}

async function submitScoutingLog() {
    if (!hubState.user) {
        openAuthModalForSignIn();
        showHubToast('Please sign in first', true);
        return;
    }

    const teamRaw = String(document.getElementById('scout-team-number')?.value || '').replace(/[^\d]/g, '');
    const matchNum = parseInt(document.getElementById('scout-match-number')?.value || '1', 10);

    if (!teamRaw) {
        showHubToast('Enter a valid numeric Team # first', true);
        return;
    }

    const scores = calculateScoutScores();
    const payload = {
        client_uuid: 'uuid_' + Date.now() + '_' + Math.random().toString(36).slice(2, 8),
        team_number: teamRaw,
        team_name: String(document.getElementById('scout-team-name')?.value || '').trim().slice(0, 64),
        match_number: Number.isFinite(matchNum) && matchNum > 0 ? matchNum : 1,
        alliance: document.getElementById('scout-alliance')?.value || 'RED 1',
        auto_leave: hubState.scout.autoLeave ? 1 : 0,
        auto_park: hubState.scout.autoPark ? 1 : 0,
        auto_hive_tips: hubState.scout.autoHiveTips,
        auto_cells: hubState.scout.autoCells,
        tele_hive_tips: hubState.scout.teleHiveTips,
        tele_cells: hubState.scout.teleCells,
        tele_garden: hubState.scout.teleGarden,
        end_flowers: hubState.scout.endFlowers,
        end_nectar: hubState.scout.endNectar,
        end_park: hubState.scout.endPark ? 1 : 0,
        outcome: hubState.scout.outcome,
        total_points: scores.total,
        notes: String(document.getElementById('scout-notes')?.value || '').trim().slice(0, 280)
    };

    const btn = document.getElementById('btn-submit-scout');
    if (btn) btn.disabled = true;
    const isEdit = Boolean(hubState.editingScoutId);
    if (isEdit) payload.id = hubState.editingScoutId;

    try {
        const res = await fetch('/api/scouting', {
            method: isEdit ? 'PUT' : 'POST',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify(payload)
        });

        if (res.status === 401) {
            logoutOperatorSession(true);
            return;
        }
        const ct = res.headers.get('content-type') || '';
        const data = ct.includes('application/json') ? ((await safeParseJson(res)) || {}) : {};

        if (res.status >= 400 && res.status < 500) {
            showHubToast(data.error || ('Validation error (HTTP ' + res.status + ')'), true);
            return;
        }
        if (!res.ok) {
            throw new Error('HTTP ' + res.status);
        }

        updateNetworkStatusUI(true);
        showHubToast(isEdit
            ? ('Updated Match #' + payload.match_number + ' (Team ' + payload.team_number + ')')
            : ('Match #' + payload.match_number + ' (Team ' + payload.team_number + ') saved to Group D1'));

        if (!isEdit) {
            const matchInput = document.getElementById('scout-match-number');
            if (matchInput) matchInput.value = String(payload.match_number + 1);
        }
        resetScoutForm();
        await loadScoutingLogs();
    } catch {
        if (isEdit) {
            showHubToast('Network error updating scouting log. Try again online.', true);
            return;
        }
        enqueueOfflineScoutEntry(payload);
        const matchInput = document.getElementById('scout-match-number');
        if (matchInput) matchInput.value = String(payload.match_number + 1);
        resetScoutForm();
        showHubToast('Offline: Match #' + payload.match_number + ' queued in localStorage', true);
    } finally {
        if (btn) btn.disabled = false;
    }
}

function clearTeamFilter() {
    const inp = document.getElementById('filter-scout-team');
    if (inp) inp.value = '';
    loadScoutingLogs();
}

async function loadScoutingLogs() {
    const listEl = document.getElementById('scouting-logs-list');
    const countEl = document.getElementById('scouting-feed-count');
    if (!listEl) return;

    const teamFilter = String(document.getElementById('filter-scout-team')?.value || '').replace(/[^\d]/g, '');
    const qs = teamFilter ? ('?team=' + encodeURIComponent(teamFilter)) : '';

    try {
        const res = await fetch('/api/scouting' + qs, {
            headers: getAuthHeaders(false),
            credentials: 'same-origin'
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Failed to load scouting logs');

        updateNetworkStatusUI(true);
        const logs = Array.isArray(data.logs) ? data.logs : [];
        hubState.cachedScoutingLogs = logs;
        if (countEl) countEl.textContent = String(logs.length);

        if (!logs.length) {
            listEl.innerHTML = '<div class="glass-well p-4 text-center font-mono-tech text-xs text-emerald-300/60">' +
                'No scouting records found in your Group D1' + (teamFilter ? (' for Team #' + escapeHtml(teamFilter)) : '') + '.' +
                '</div>';
            return;
        }

        const lbEl = document.getElementById('scout-leaderboard-bar');
        if (lbEl) {
            const byTeam = new Map();
            for (const r of logs) {
                const k = String(r.team_number);
                const cur = byTeam.get(k) || { team: k, sum: 0, count: 0, wins: 0 };
                cur.sum += Number(r.total_points || 0);
                cur.count++;
                if (r.outcome === 'WIN') cur.wins++;
                byTeam.set(k, cur);
            }
            const top = Array.from(byTeam.values()).sort((a, b) => (b.sum / b.count) - (a.sum / a.count)).slice(0, 3);
            if (top.length) {
                lbEl.innerHTML = '<div class="text-[10px] text-emerald-300/75 uppercase">Top Avg Score</div><div class="flex flex-wrap gap-2">' +
                    top.map((t, i) => '<span class="px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-400/35 text-white">#' + (i + 1) + ' Team ' + escapeHtml(t.team) + ': <strong class="neon-text">' + (t.sum / t.count).toFixed(1) + '</strong> avg (' + t.wins + 'W/' + t.count + ')</span>').join('') +
                    '</div>';
                lbEl.classList.remove('hidden');
            } else {
                lbEl.classList.add('hidden');
            }
        }

        const isLeader = hubState.user && ['CAPTAIN', 'ADMIN'].includes(hubState.user.role);
        const myId = Number(hubState.user?.id || 0);

        listEl.innerHTML = logs.map((row) => {
            const outcomeColor = row.outcome === 'WIN'
                ? 'text-emerald-400'
                : row.outcome === 'LOSS'
                    ? 'text-rose-400'
                    : 'text-amber-300';
            const totalTips = Number(row.auto_hive_tips || 0) + Number(row.tele_hive_tips || 0);
            const canMod = isLeader || (row.scouted_by_user_id && Number(row.scouted_by_user_id) === myId) ||
                String(row.scouted_by || '').toLowerCase() === String(hubState.user?.username || '').toLowerCase();
            return '<div class="glass-well p-3 space-y-1.5 font-mono-tech text-xs">' +
                '<div class="flex items-center justify-between gap-2">' +
                    '<div class="truncate">' +
                        '<span class="font-extrabold text-white">M' + escapeHtml(row.match_number) + '</span>' +
                        '<span class="text-emerald-400/50 mx-1">&bull;</span>' +
                        '<span class="neon-text font-bold">#' + escapeHtml(row.team_number) + '</span>' +
                        '<span class="text-[10px] text-emerald-200/70 ml-1">' + escapeHtml(row.alliance) + '</span>' +
                    '</div>' +
                    '<div class="flex items-center gap-2 flex-shrink-0">' +
                        '<span class="text-[10px] font-bold ' + outcomeColor + '">' + escapeHtml(row.outcome) + '</span>' +
                        '<span class="font-extrabold text-white">' + escapeHtml(row.total_points) + ' PTS</span>' +
                    '</div>' +
                '</div>' +
                '<div class="flex items-center justify-between gap-2 text-[10px] text-emerald-300/65">' +
                    '<span>Tips: ' + totalTips + ' &bull; @' + escapeHtml(row.scouted_by) + '</span>' +
                    '<div class="flex items-center gap-1.5">' +
                        (row.notes ? '<span class="truncate max-w-[110px]">' + escapeHtml(row.notes) + '</span>' : '') +
                        (canMod ? '<button type="button" onclick="editScoutingLog(' + Number(row.id) + ')" class="btn-glass px-1.5 py-0.5 text-[9px]">Edit</button><button type="button" onclick="deleteScoutingLog(' + Number(row.id) + ')" class="btn-glass px-1.5 py-0.5 text-[9px] text-rose-300">Del</button>' : '') +
                    '</div>' +
                '</div>' +
            '</div>';
        }).join('');
    } catch {
        updateNetworkStatusUI(false);
    }
}

function editScoutingLog(id) {
    const row = (hubState.cachedScoutingLogs || []).find((r) => Number(r.id) === Number(id));
    if (!row) return;
    hubState.editingScoutId = row.id;
    document.getElementById('scout-team-number').value = String(row.team_number || '');
    document.getElementById('scout-team-name').value = row.team_name || '';
    document.getElementById('scout-match-number').value = String(row.match_number || 1);
    document.getElementById('scout-alliance').value = row.alliance || 'RED 1';
    document.getElementById('scout-notes').value = row.notes || '';
    hubState.scout = {
        autoLeave: Boolean(row.auto_leave),
        autoPark: Boolean(row.auto_park),
        autoHiveTips: Number(row.auto_hive_tips || 0),
        autoCells: Number(row.auto_cells || 0),
        teleHiveTips: Number(row.tele_hive_tips || 0),
        teleCells: Number(row.tele_cells || 0),
        teleGarden: Number(row.tele_garden || 0),
        endFlowers: Number(row.end_flowers || 0),
        endNectar: Number(row.end_nectar || 0),
        endPark: Boolean(row.end_park),
        outcome: row.outcome || 'WIN'
    };
    const banner = document.getElementById('scout-edit-banner');
    const lbl = document.getElementById('scout-edit-label');
    if (lbl) lbl.textContent = 'Editing Match #' + row.match_number + ' (Team #' + row.team_number + ')';
    banner?.classList.remove('hidden');
    const sBtn = document.getElementById('btn-submit-scout');
    if (sBtn) sBtn.textContent = 'Update Match Log →';
    renderScoutControls();
    document.getElementById('scout-team-number')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
}

async function deleteScoutingLog(id) {
    const okConfirm = await openHubConfirmModal({
        title: 'Delete Scouting Log',
        message: 'Permanently remove this match scouting record?',
        confirmLabel: 'Delete',
        danger: true
    });
    if (!okConfirm) return;
    const { ok, data } = await infinityApiFetch('/api/scouting?id=' + encodeURIComponent(id), { method: 'DELETE' });
    if (!ok) {
        showHubToast(data?.error || 'Could not delete scouting log', true);
        return;
    }
    showHubToast('Scouting log deleted');
    await loadScoutingLogs();
}

function exportScoutingCsv() {
    const logs = hubState.cachedScoutingLogs || [];
    if (!logs.length) { showHubToast('No scouting logs to export.', true); return; }
    const rows = [['ID', 'Team #', 'Team Name', 'Match', 'Alliance', 'Auto Leave', 'Auto Park', 'Auto Hive', 'Auto Cells', 'Tele Hive', 'Tele Cells', 'Tele Garden', 'End Flowers', 'End Nectar', 'End Park', 'Outcome', 'Total Pts', 'Scouted By', 'Notes'].map(csvCell).join(',')];
    for (const r of logs) {
        rows.push([r.id, r.team_number, r.team_name, r.match_number, r.alliance, r.auto_leave, r.auto_park, r.auto_hive_tips, r.auto_cells, r.tele_hive_tips, r.tele_cells, r.tele_garden, r.end_flowers, r.end_nectar, r.end_park, r.outcome, r.total_points, r.scouted_by, r.notes].map(csvCell).join(','));
    }
    downloadBlobFile(new Blob([rows.join('\n')], { type: 'text/csv;charset=utf-8;' }), 'scouting-' + (hubState.user?.group_id || 'team') + '.csv');
}

// ----------------------------------------------------------------------------
// 4. INTERACTIVE FTC TACTICAL FIELD MAP & PATH PLANNER
// ----------------------------------------------------------------------------
function initFieldCanvas() {
    const canvas = document.getElementById('field-strategy-canvas');
    const wrapper = document.getElementById('field-canvas-wrapper');
    if (!canvas || !wrapper) return;

    const size = Math.max(280, Math.floor(wrapper.clientWidth || 500));
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = size * dpr;
    canvas.height = size * dpr;
    canvas.style.width = '100%';
    canvas.style.height = '100%';

    if (!hubState.field.initialized) {
        hubState.field.initialized = true;

        const getNormCoords = (clientX, clientY) => {
            const rect = canvas.getBoundingClientRect();
            const nx = Math.max(0.02, Math.min(0.98, (clientX - rect.left) / rect.width));
            const ny = Math.max(0.02, Math.min(0.98, (clientY - rect.top) / rect.height));
            return hubState.field.flipped ? { x: 1 - nx, y: 1 - ny } : { x: nx, y: ny };
        };

        canvas.addEventListener('pointerdown', (e) => {
            e.preventDefault();
            try { canvas.setPointerCapture(e.pointerId); } catch {}
            const pt = getNormCoords(e.clientX, e.clientY);
            if (hubState.field.tool === 'pin') {
                hubState.field.waypoints.push({ x: pt.x, y: pt.y });
                renderFieldCanvas();
                return;
            }
            hubState.field.activeStroke = {
                tool: hubState.field.tool,
                points: [pt]
            };
            renderFieldCanvas();
        });

        canvas.addEventListener('pointermove', (e) => {
            if (!hubState.field.activeStroke) return;
            e.preventDefault();
            const pt = getNormCoords(e.clientX, e.clientY);
            const pts = hubState.field.activeStroke.points;
            const last = pts[pts.length - 1];
            const dist = Math.hypot(pt.x - last.x, pt.y - last.y);
            if (dist >= 0.008) {
                pts.push(pt);
                renderFieldCanvas();
            }
        });

        const finishStroke = () => {
            if (hubState.field.activeStroke && hubState.field.activeStroke.points.length > 0) {
                hubState.field.strokes.push(hubState.field.activeStroke);
            }
            hubState.field.activeStroke = null;
            renderFieldCanvas();
        };

        canvas.addEventListener('pointerup', finishStroke);
        canvas.addEventListener('pointercancel', finishStroke);
    }

    renderFieldCanvas();
}

function setFieldTool(tool) {
    hubState.field.tool = tool;
    ['auto', 'teleop', 'defense', 'pin'].forEach((t) => {
        const el = document.getElementById('ftool-' + t);
        if (el) el.classList.toggle('btn-glass-active', t === tool);
    });
}

function toggleFieldOrientation() {
    hubState.field.flipped = !hubState.field.flipped;
    renderFieldCanvas();
    showHubToast(hubState.field.flipped ? 'Field orientation flipped (180 deg)' : 'Standard field orientation');
}

function undoFieldStroke() {
    if (hubState.field.waypoints.length > 0 && hubState.field.tool === 'pin') {
        hubState.field.waypoints.pop();
    } else if (hubState.field.strokes.length > 0) {
        hubState.field.strokes.pop();
    } else if (hubState.field.waypoints.length > 0) {
        hubState.field.waypoints.pop();
    }
    renderFieldCanvas();
}

function clearFieldCanvas() {
    hubState.field.strokes = [];
    hubState.field.waypoints = [];
    hubState.field.activeStroke = null;
    renderFieldCanvas();
}

function downloadFieldMapPng() {
    const canvas = document.getElementById('field-strategy-canvas');
    if (!canvas) return;
    canvas.toBlob((blob) => {
        if (blob) downloadBlobFile(blob, 'field-playbook-' + (hubState.user?.group_id || 'team') + '.png');
    }, 'image/png');
}

function loadFieldPreset(presetName) {
    clearFieldCanvas();
    const noteEl = document.getElementById('field-strategy-note');

    if (presetName === 'red_high_auto') {
        hubState.field.strokes.push({
            tool: 'auto',
            points: [
                { x: 0.14, y: 0.25 },
                { x: 0.34, y: 0.22 },
                { x: 0.45, y: 0.34 },
                { x: 0.30, y: 0.20 },
                { x: 0.14, y: 0.12 }
            ]
        });
        hubState.field.waypoints.push({ x: 0.14, y: 0.25 }, { x: 0.45, y: 0.34 }, { x: 0.14, y: 0.12 });
        if (noteEl) noteEl.value = 'RED AUTO: Start Tile B2 -> Score preload + 2 spike cells at Red Hive -> Park Red Observation Zone before 0:28.';
    } else if (presetName === 'blue_cycle_auto') {
        hubState.field.strokes.push({
            tool: 'auto',
            points: [
                { x: 0.86, y: 0.75 },
                { x: 0.62, y: 0.68 },
                { x: 0.54, y: 0.52 },
                { x: 0.72, y: 0.64 },
                { x: 0.86, y: 0.86 }
            ]
        });
        hubState.field.waypoints.push({ x: 0.86, y: 0.75 }, { x: 0.54, y: 0.52 }, { x: 0.86, y: 0.86 });
        if (noteEl) noteEl.value = 'BLUE CYCLE: Submersible pickup loop -> Rapid top-cell deposit -> Endgame park Blue Corner.';
    } else if (presetName === 'midfield_defense') {
        hubState.field.strokes.push({
            tool: 'defense',
            points: [
                { x: 0.50, y: 0.22 },
                { x: 0.50, y: 0.78 }
            ]
        });
        hubState.field.waypoints.push({ x: 0.50, y: 0.35 }, { x: 0.50, y: 0.65 });
        if (noteEl) noteEl.value = 'DEFENSE: Hold center truss lane during final 0:35 without entering protected opponent zone.';
    }

    renderFieldCanvas();
    showHubToast('Loaded tactical field preset');
}

function renderFieldCanvas() {
    const canvas = document.getElementById('field-strategy-canvas');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const w = canvas.width;
    const h = canvas.height;
    const pad = w * 0.04;
    const fw = w - pad * 2;
    const fh = h - pad * 2;

    ctx.clearRect(0, 0, w, h);

    // 1. Dark Obsidian Field Mat
    ctx.fillStyle = '#040c08';
    ctx.fillRect(0, 0, w, h);

    // 2. 6x6 FTC Foam Tile Grid
    const tileW = fw / 6;
    const tileH = fh / 6;
    for (let r = 0; r < 6; r++) {
        for (let c = 0; c < 6; c++) {
            ctx.fillStyle = (r + c) % 2 === 0 ? 'rgba(16, 44, 28, 0.36)' : 'rgba(8, 24, 15, 0.45)';
            ctx.fillRect(pad + c * tileW, pad + r * tileH, tileW, tileH);
            ctx.strokeStyle = 'rgba(74, 222, 128, 0.16)';
            ctx.lineWidth = Math.max(1, w * 0.002);
            ctx.strokeRect(pad + c * tileW, pad + r * tileH, tileW, tileH);
        }
    }

    // 3. Outer Perimeter Wall
    ctx.strokeStyle = 'rgba(74, 222, 128, 0.65)';
    ctx.lineWidth = Math.max(2, w * 0.005);
    ctx.strokeRect(pad, pad, fw, fh);

    // 4. Alliance Observation Zones (Corners) & Center Submersible Structure
    const redLeft = !hubState.field.flipped;
    const leftColor = redLeft ? 'rgba(244, 63, 94, 0.22)' : 'rgba(56, 189, 248, 0.22)';
    const leftBorder = redLeft ? '#fb7185' : '#38bdf8';
    const rightColor = redLeft ? 'rgba(56, 189, 248, 0.22)' : 'rgba(244, 63, 94, 0.22)';
    const rightBorder = redLeft ? '#38bdf8' : '#fb7185';

    // Top-Left & Bottom-Left Alliance Zones
    ctx.fillStyle = leftColor;
    ctx.fillRect(pad, pad, tileW * 1.15, tileH * 1.15);
    ctx.fillRect(pad, pad + fh - tileH * 1.15, tileW * 1.15, tileH * 1.15);
    ctx.strokeStyle = leftBorder;
    ctx.lineWidth = Math.max(1.5, w * 0.0035);
    ctx.strokeRect(pad, pad, tileW * 1.15, tileH * 1.15);
    ctx.strokeRect(pad, pad + fh - tileH * 1.15, tileW * 1.15, tileH * 1.15);

    // Top-Right & Bottom-Right Alliance Zones
    ctx.fillStyle = rightColor;
    ctx.fillRect(pad + fw - tileW * 1.15, pad, tileW * 1.15, tileH * 1.15);
    ctx.fillRect(pad + fw - tileW * 1.15, pad + fh - tileH * 1.15, tileW * 1.15, tileH * 1.15);
    ctx.strokeStyle = rightBorder;
    ctx.strokeRect(pad + fw - tileW * 1.15, pad, tileW * 1.15, tileH * 1.15);
    ctx.strokeRect(pad + fw - tileW * 1.15, pad + fh - tileH * 1.15, tileW * 1.15, tileH * 1.15);

    // Center Field Hub / Submersible Structure
    const centerW = tileW * 1.7;
    const centerH = tileH * 1.7;
    const cx = pad + fw / 2 - centerW / 2;
    const cy = pad + fh / 2 - centerH / 2;
    ctx.fillStyle = 'rgba(34, 197, 94, 0.14)';
    ctx.fillRect(cx, cy, centerW, centerH);
    ctx.strokeStyle = 'rgba(134, 239, 172, 0.55)';
    ctx.lineWidth = Math.max(1.5, w * 0.003);
    ctx.strokeRect(cx, cy, centerW, centerH);

    // Labels
    ctx.font = '700 ' + Math.max(10, Math.round(w * 0.022)) + 'px "JetBrains Mono", monospace';
    ctx.fillStyle = leftBorder;
    ctx.fillText(redLeft ? 'RED ALLIANCE' : 'BLUE ALLIANCE', pad + 8, pad + tileH * 0.6);
    ctx.fillStyle = rightBorder;
    const rightLabel = redLeft ? 'BLUE ALLIANCE' : 'RED ALLIANCE';
    const textW = ctx.measureText(rightLabel).width;
    ctx.fillText(rightLabel, pad + fw - textW - 8, pad + fh - tileH * 0.45);

    ctx.fillStyle = 'rgba(167, 243, 208, 0.75)';
    const hubText = 'CENTER HUB';
    ctx.fillText(hubText, pad + fw / 2 - ctx.measureText(hubText).width / 2, pad + fh / 2 + 4);

    // 5. Render Drawn Strokes
    const toCanvasPt = (pt) => {
        const nx = hubState.field.flipped ? (1 - pt.x) : pt.x;
        const ny = hubState.field.flipped ? (1 - pt.y) : pt.y;
        return {
            x: pad + nx * fw,
            y: pad + ny * fh
        };
    };

    const toolColors = {
        auto: '#4ade80',
        teleop: '#38bdf8',
        defense: '#fb7185'
    };

    const allStrokes = hubState.field.activeStroke
        ? hubState.field.strokes.concat([hubState.field.activeStroke])
        : hubState.field.strokes;

    allStrokes.forEach((stroke) => {
        if (!stroke || !stroke.points || stroke.points.length < 1) return;
        const color = toolColors[stroke.tool] || '#4ade80';
        ctx.save();
        ctx.strokeStyle = color;
        ctx.fillStyle = color;
        ctx.lineWidth = Math.max(3, w * 0.0075);
        ctx.lineCap = 'round';
        ctx.lineJoin = 'round';
        if (stroke.tool === 'teleop') {
            ctx.setLineDash([w * 0.02, w * 0.015]);
        }

        ctx.beginPath();
        const p0 = toCanvasPt(stroke.points[0]);
        ctx.moveTo(p0.x, p0.y);
        for (let i = 1; i < stroke.points.length; i++) {
            const pi = toCanvasPt(stroke.points[i]);
            ctx.lineTo(pi.x, pi.y);
        }
        ctx.stroke();

        // Draw directional arrow head at end of stroke
        if (stroke.points.length >= 2) {
            const pPrev = toCanvasPt(stroke.points[stroke.points.length - 2]);
            const pLast = toCanvasPt(stroke.points[stroke.points.length - 1]);
            const angle = Math.atan2(pLast.y - pPrev.y, pLast.x - pPrev.x);
            const headLen = Math.max(9, w * 0.022);
            ctx.setLineDash([]);
            ctx.beginPath();
            ctx.moveTo(pLast.x, pLast.y);
            ctx.lineTo(pLast.x - headLen * Math.cos(angle - Math.PI / 6), pLast.y - headLen * Math.sin(angle - Math.PI / 6));
            ctx.lineTo(pLast.x - headLen * Math.cos(angle + Math.PI / 6), pLast.y - headLen * Math.sin(angle + Math.PI / 6));
            ctx.closePath();
            ctx.fill();
        }
        ctx.restore();
    });

    // 6. Render Numbered Waypoints (W1, W2...)
    hubState.field.waypoints.forEach((wp, idx) => {
        const pt = toCanvasPt(wp);
        const radius = Math.max(12, w * 0.026);
        ctx.save();
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, radius, 0, Math.PI * 2);
        ctx.fillStyle = '#fbbf24';
        ctx.fill();
        ctx.lineWidth = 2;
        ctx.strokeStyle = '#030705';
        ctx.stroke();

        ctx.fillStyle = '#030705';
        ctx.font = '800 ' + Math.max(10, Math.round(w * 0.02)) + 'px "JetBrains Mono", monospace';
        const lbl = 'W' + (idx + 1);
        ctx.fillText(lbl, pt.x - ctx.measureText(lbl).width / 2, pt.y + 4);
        ctx.restore();
    });
}

async function postFieldStrategyToChat() {
    if (!hubState.user) {
        openAuthModalForSignIn();
        showHubToast('Sign in first to broadcast strategy', true);
        return;
    }

    const noteEl = document.getElementById('field-strategy-note');
    const customNote = String(noteEl?.value || '').trim();
    const wpSummary = hubState.field.waypoints.length
        ? (' [' + hubState.field.waypoints.length + ' Waypoints, ' + hubState.field.strokes.length + ' Paths]')
        : (' [' + hubState.field.strokes.length + ' Tactical Paths]');

    const messageBody = '[FIELD PLAYBOOK]' + wpSummary + ' ' +
        (customNote || 'Updated tactical field trajectory on Field Map.');

    try {
        const res = await fetch('/api/messages', {
            method: 'POST',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify({
                group_id: hubState.user.group_id,
                scope: 'group',
                channel: '#drive-team',
                body: messageBody.slice(0, 500)
            })
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) {
            showHubToast(data.error || 'Could not send play note', true);
            return;
        }
        showHubToast('Playbook note sent to #drive-team!');
        selectChatChannel('#drive-team');
        switchHubTab('chat');
    } catch {
        showHubToast('Network error sending play note', true);
    }
}

// ----------------------------------------------------------------------------
// 5. FTCSCOUT LIVE API LOOKUP (ENHANCED 2026 ANALYTICS & PERCENTILE BARS)
// ----------------------------------------------------------------------------
function lookupTeamInFtcScoutFromForm() {
    const teamVal = String(document.getElementById('scout-team-number')?.value || '').replace(/[^\d]/g, '');
    const ftcInput = document.getElementById('ftcscout-team-input');
    if (ftcInput && teamVal) ftcInput.value = teamVal;
    switchHubTab('ftcscout');
    fetchFtcScoutData();
}

function applyFtcScoutTeamToScoutingForm(teamNumber, teamName) {
    const numEl = document.getElementById('scout-team-number');
    const nameEl = document.getElementById('scout-team-name');
    if (numEl) numEl.value = String(teamNumber || '');
    if (nameEl && teamName) nameEl.value = String(teamName).slice(0, 64);
    switchHubTab('scouting');
    showHubToast('Loaded Team #' + teamNumber + ' into Scouting Form');
}

function renderOprBarCard(label, metricObj, maxRef, accentClass) {
    const hasVal = metricObj && typeof metricObj.value === 'number';
    const valStr = hasVal ? metricObj.value.toFixed(1) : 'N/A';
    const rankStr = hasVal && metricObj.rank ? ('Rank #' + metricObj.rank) : 'Unranked';
    const pct = hasVal ? Math.max(6, Math.min(100, Math.round((metricObj.value / maxRef) * 100))) : 0;

    return '<div class="glass-well p-3 space-y-2">' +
        '<div class="flex items-center justify-between text-[10px] text-emerald-300/70">' +
            '<span>' + escapeHtml(label) + '</span>' +
            '<span class="text-emerald-200 font-bold">' + escapeHtml(rankStr) + '</span>' +
        '</div>' +
        '<div class="text-lg font-extrabold ' + accentClass + '">' + escapeHtml(valStr) + '</div>' +
        '<div class="w-full h-1.5 rounded-full bg-black/70 overflow-hidden">' +
            '<div class="h-full rounded-full bg-emerald-400" style="width: ' + pct + '%"></div>' +
        '</div>' +
    '</div>';
}

async function fetchFtcScoutData(event) {
    if (event) event.preventDefault();
    const teamInput = document.getElementById('ftcscout-team-input');
    const seasonSelect = document.getElementById('ftcscout-season-select');
    const container = document.getElementById('ftcscout-results-container');
    const btn = document.getElementById('btn-fetch-ftcscout');

    const team = String(teamInput?.value || '').replace(/[^\d]/g, '');
    const season = String(seasonSelect?.value || '2026');

    if (!team || !container) {
        showHubToast('Enter a valid FTC Team #', true);
        return;
    }

    if (btn) btn.disabled = true;
    container.innerHTML = '<div class="lg:col-span-12 liquid-glass p-6 text-center font-mono-tech text-xs neon-text">' +
        'Querying FTCScout.org API for Team #' + escapeHtml(team) + ' (' + escapeHtml(season) + ' season)...' +
        '</div>';

    try {
        const res = await fetch('/api/ftcscout?team=' + encodeURIComponent(team) + '&season=' + encodeURIComponent(season));
        const data = ((await safeParseJson(res)) || {});

        if (!res.ok) {
            container.innerHTML = '<div class="lg:col-span-12 liquid-glass p-6 text-center font-mono-tech text-xs text-rose-300 border-rose-500/40">' +
                escapeHtml(data.error || 'FTCScout lookup failed.') +
                '</div>';
            return;
        }

        const profile = data.profile || {};
        const stats = data.quickStats || {};
        const summary = data.seasonSummary || {};
        const events = Array.isArray(data.events) ? data.events : [];

        const teamName = profile.name || ('Team #' + data.teamNumber);
        const locationParts = [profile.city, profile.state, profile.country].filter(Boolean);
        const locationStr = locationParts.length ? locationParts.join(', ') : 'Location N/A';
        const safeNameAttr = escapeHtml(teamName).replace(/'/g, '&#39;');

        const statsBannerHtml = data.statsNotice
            ? '<div class="glass-well p-2.5 font-mono-tech text-[11px] text-amber-300 border-amber-400/40">' +
                escapeHtml(data.statsNotice) +
              '</div>'
            : '';

        const wltRecord = (summary.wins ?? 0) + 'W-' + (summary.losses ?? 0) + 'L-' + (summary.ties ?? 0) + 'T';
        const winPctStr = summary.winRate !== null && summary.winRate !== undefined ? (summary.winRate + '%') : 'N/A';
        const bestRankStr = summary.bestRank ? ('#' + summary.bestRank) : 'N/A';
        const highScoreStr = summary.highScore ? String(summary.highScore) : 'N/A';

        const eventsHtml = events.length
            ? events.map((ev) => {
                const evName = ev.event?.name || ev.eventCode || 'FTC Event';
                const evCode = ev.eventCode || ev.event?.code || '';
                const rank = ev.stats?.rank ? ('Rank #' + ev.stats.rank) : 'Unranked';
                const record = ev.stats
                    ? ((ev.stats.wins ?? 0) + 'W-' + (ev.stats.losses ?? 0) + 'L-' + (ev.stats.ties ?? 0) + 'T')
                    : '';
                const qualAvg = ev.stats && typeof ev.stats.qualAverage === 'number'
                    ? ('Avg ' + ev.stats.qualAverage.toFixed(1))
                    : '';
                return '<div class="glass-well p-3 flex items-center justify-between gap-2 font-mono-tech text-xs">' +
                    '<div class="min-w-0">' +
                        '<div class="font-bold text-emerald-100 truncate">' + escapeHtml(evName) + '</div>' +
                        '<div class="text-[10px] text-emerald-300/60">' + escapeHtml(evCode) + (qualAvg ? (' &bull; ' + escapeHtml(qualAvg)) : '') + '</div>' +
                    '</div>' +
                    '<div class="text-right flex-shrink-0">' +
                        '<div class="neon-text font-bold">' + escapeHtml(rank) + '</div>' +
                        '<div class="text-[10px] text-emerald-200/75">' + escapeHtml(record) + '</div>' +
                    '</div>' +
                '</div>';
            }).join('')
            : '<div class="glass-well p-4 text-center font-mono-tech text-xs text-emerald-300/60">' +
                'No played events recorded on FTCScout for the ' + escapeHtml(season) + ' season yet.' +
              '</div>';

        const rookiePart = profile.rookieYear ? (' &bull; Rookie ' + escapeHtml(profile.rookieYear)) : '';

        container.innerHTML =
            '<div class="lg:col-span-7 liquid-glass p-4 sm:p-5 space-y-4">' +
                '<div class="flex flex-wrap items-start justify-between gap-3 border-b border-emerald-500/20 pb-3">' +
                    '<div>' +
                        '<div class="font-mono-tech text-xs neon-text font-bold">FTC TEAM #' + escapeHtml(data.teamNumber) + ' // ' + escapeHtml(season) + '</div>' +
                        '<h3 class="text-base sm:text-lg font-extrabold text-white">' + escapeHtml(teamName) + '</h3>' +
                        '<div class="font-mono-tech text-[11px] text-emerald-300/70">' +
                            escapeHtml(locationStr) + rookiePart +
                        '</div>' +
                    '</div>' +
                    '<button type="button" data-scout-team-num="' + escapeHtml(data.teamNumber) + '" data-scout-team-name="' + escapeHtml(teamName) + '" class="btn-neon px-3 py-2 text-xs ftcscout-scout-btn">' +
                        'Scout Team &rarr;' +
                    '</button>' +
                '</div>' +
                statsBannerHtml +
                '<div class="grid grid-cols-2 sm:grid-cols-4 gap-2.5 font-mono-tech text-xs">' +
                    '<div class="glass-well p-2.5">' +
                        '<div class="text-[10px] text-emerald-300/60">SEASON W-L-T</div>' +
                        '<div class="text-sm font-extrabold text-white mt-0.5">' + escapeHtml(wltRecord) + '</div>' +
                    '</div>' +
                    '<div class="glass-well p-2.5">' +
                        '<div class="text-[10px] text-emerald-300/60">WIN RATE</div>' +
                        '<div class="text-sm font-extrabold neon-text mt-0.5">' + escapeHtml(winPctStr) + '</div>' +
                    '</div>' +
                    '<div class="glass-well p-2.5">' +
                        '<div class="text-[10px] text-emerald-300/60">BEST RANK</div>' +
                        '<div class="text-sm font-extrabold text-white mt-0.5">' + escapeHtml(bestRankStr) + '</div>' +
                    '</div>' +
                    '<div class="glass-well p-2.5">' +
                        '<div class="text-[10px] text-emerald-300/60">HIGH SCORE</div>' +
                        '<div class="text-sm font-extrabold text-amber-300 mt-0.5">' + escapeHtml(highScoreStr) + '</div>' +
                    '</div>' +
                '</div>' +
                '<div class="grid grid-cols-2 gap-3 font-mono-tech text-xs">' +
                    renderOprBarCard('TOTAL OPR', stats.tot, 220, 'neon-text') +
                    renderOprBarCard('AUTO OPR', stats.auto, 80, 'text-white') +
                    renderOprBarCard('TELEOP OPR', stats.dc, 120, 'text-white') +
                    renderOprBarCard('ENDGAME OPR', stats.eg, 50, 'text-white') +
                '</div>' +
            '</div>' +
            '<div class="lg:col-span-5 liquid-glass p-4 sm:p-5 space-y-3">' +
                '<div class="font-mono-tech text-xs font-bold neon-text border-b border-emerald-500/20 pb-2">' +
                    '// ' + escapeHtml(season) + ' SEASON EVENTS (' + events.length + ')' +
                '</div>' +
                '<div class="space-y-2 max-h-[360px] overflow-y-auto scroll-glass pr-1">' +
                    eventsHtml +
                '</div>' +
            '</div>';
    } catch {
        container.innerHTML = '<div class="lg:col-span-12 liquid-glass p-6 text-center font-mono-tech text-xs text-rose-300 border-rose-500/40">' +
            'Network error while querying /api/ftcscout.' +
            '</div>';
    } finally {
        if (btn) btn.disabled = false;
    }
}

document.addEventListener('click', (ev) => {
    const btn = ev.target.closest?.('.ftcscout-scout-btn');
    if (!btn) return;
    applyFtcScoutTeamToScoutingForm(btn.getAttribute('data-scout-team-num') || '', btn.getAttribute('data-scout-team-name') || '');
});

// ----------------------------------------------------------------------------
// 6. SPECIALIZED GROUP CHAT (POLLS, REPLIES, PINS, REACTIONS, SEARCH, DELETE)
// ----------------------------------------------------------------------------
function renderChannelSidebar(channels) {
    const listEl = document.getElementById('chat-channels-list');
    if (!listEl || !Array.isArray(channels) || !channels.length) return;

    hubState.channels = channels;
    const isLeader = hubState.user && ['CAPTAIN', 'ADMIN'].includes(hubState.user.role);
    listEl.innerHTML = channels.map((ch) => {
        const active = ch.name === hubState.activeChannel;
        const safeCh = escapeHtml(ch.name);
        const delBtn = isLeader && ch.is_default === false
            ? '<button type="button" data-del-channel="' + safeCh + '" onclick="event.stopPropagation(); deleteCustomChannel(this.getAttribute(\'data-del-channel\'))" class="text-rose-300/80 hover:text-rose-200 px-1 text-xs" title="Delete custom channel">&times;</button>'
            : '';
        return '<div class="flex items-center gap-1 lg:w-full">' +
            '<button type="button" data-channel="' + safeCh + '" onclick="selectChatChannel(this.getAttribute(\'data-channel\'))" class="channel-btn btn-glass flex-1 min-w-0 ' + (active ? 'btn-glass-active ' : '') + 'whitespace-nowrap justify-between px-3 py-2 text-xs">' +
                '<span class="truncate">' + safeCh + '</span>' +
                '<span class="text-[10px] text-emerald-300/70 flex-shrink-0 ml-2">' + escapeHtml(ch.description || 'GROUP') + '</span>' +
            '</button>' + delBtn +
        '</div>';
    }).join('');
    if (typeof syncDashboardMsgChannels === 'function') syncDashboardMsgChannels(channels);
}

async function deleteCustomChannel(channelName) {
    const okConfirm = await openHubConfirmModal({
        title: 'Delete Channel',
        message: 'Delete custom channel ' + channelName + ' and its messages?',
        confirmLabel: 'Delete',
        danger: true
    });
    if (!okConfirm) return;
    const { ok, data } = await infinityApiFetch('/api/messages', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'delete_channel', name: channelName })
    });
    if (!ok) { showHubToast(data?.error || 'Could not delete channel', true); return; }
    if (hubState.activeChannel === channelName) hubState.activeChannel = '#general';
    showHubToast('Deleted channel ' + channelName);
    await loadChannelMessages(false);
}

function selectChatChannel(channel) {
    hubState.activeChannel = channel;
    hubState.replyTarget = null;
    updateReplyBannerUI();

    const titleEl = document.getElementById('active-channel-title');
    if (titleEl) titleEl.textContent = channel;
    if (typeof syncChatComposerPlaceholder === 'function') syncChatComposerPlaceholder();

    document.querySelectorAll('.channel-btn').forEach((btn) => {
        const active = btn.getAttribute('data-channel') === channel;
        btn.classList.toggle('btn-glass-active', active);
    });

    loadChannelMessages(false);
}

async function createSpecializedChannel(event) {
    event.preventDefault();
    if (!hubState.user) return;

    const input = document.getElementById('new-channel-name-input');
    const btn = document.getElementById('btn-create-channel');
    const rawName = String(input?.value || '').trim();
    if (!rawName) return;

    if (btn) btn.disabled = true;
    try {
        const res = await fetch('/api/messages', {
            method: 'POST',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify({
                action: 'create_channel',
                name: rawName,
                description: 'SUBTEAM'
            })
        });
        const data = ((await safeParseJson(res)) || {});

        if (!res.ok) {
            showHubToast(data.error || 'Could not create channel', true);
            return;
        }

        if (input) input.value = '';
        if (Array.isArray(data.channels)) {
            renderChannelSidebar(data.channels);
        }
        if (data.channel) {
            selectChatChannel(data.channel);
            showHubToast('Created ' + data.channel + ' for Group ' + hubState.user.group_id);
        }
    } catch {
        showHubToast('Network error creating channel', true);
    } finally {
        if (btn) btn.disabled = false;
    }
}

function togglePollComposer() {
    const drawer = document.getElementById('chat-poll-composer');
    const btn = document.getElementById('btn-toggle-poll');
    if (!drawer) return;
    const willShow = drawer.classList.contains('hidden');
    drawer.classList.toggle('hidden', !willShow);
    if (btn) btn.classList.toggle('btn-glass-active', willShow);
}

async function submitChatPoll() {
    if (!hubState.user) return;
    const qInput = document.getElementById('poll-question-input');
    const optInputs = ['poll-opt-1', 'poll-opt-2', 'poll-opt-3', 'poll-opt-4']
        .map((id) => document.getElementById(id));
    const btn = document.getElementById('btn-submit-poll');

    const question = String(qInput?.value || '').trim();
    const options = optInputs.map((el) => String(el?.value || '').trim()).filter(Boolean);

    if (!question || options.length < 2) {
        showHubToast('Enter a poll question and at least 2 options', true);
        return;
    }

    if (btn) btn.disabled = true;
    try {
        const res = await fetch('/api/messages', {
            method: 'POST',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify({
                action: 'post_message',
                group_id: hubState.user.group_id,
                scope: 'group',
                channel: hubState.activeChannel,
                body: '[POLL] ' + question,
                poll: { question, options }
            })
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) {
            showHubToast(data.error || 'Could not launch poll', true);
            return;
        }

        if (qInput) qInput.value = '';
        optInputs.forEach((el) => { if (el) el.value = ''; });
        togglePollComposer();
        await loadChannelMessages(false);
        showHubToast('Poll launched in ' + hubState.activeChannel);
    } catch {
        showHubToast('Network error launching poll', true);
    } finally {
        if (btn) btn.disabled = false;
    }
}

async function voteChatPoll(messageId, optionIndex) {
    if (!hubState.user) return;
    try {
        const { ok, data } = await infinityApiFetch('/api/messages', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ action: 'vote_poll', messageId, optionIndex })
        });
        if (!ok) { showHubToast(data?.error || 'Could not record vote', true); return; }
        await loadChannelMessages(false);
    } catch {
        showHubToast('Could not record vote', true);
    }
}

async function toggleChatReaction(messageId, reactionCode) {
    if (!hubState.user) return;
    try {
        const { ok, data } = await infinityApiFetch('/api/messages', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ action: 'toggle_reaction', messageId, reaction: reactionCode })
        });
        if (!ok) { showHubToast(data?.error || 'Could not update reaction', true); return; }
        if (hubState.activeTab === 'feeds') await loadCaptainAndPublicFeeds(false);
        else await loadChannelMessages(false);
    } catch {
        showHubToast('Network error updating reaction', true);
    }
}

function toggleChatPinnedDrawer() {
    hubState.pinnedDrawerOpen = !hubState.pinnedDrawerOpen;
    const drawer = document.getElementById('chat-pinned-drawer');
    if (drawer) drawer.classList.toggle('hidden', !hubState.pinnedDrawerOpen);
    renderChatPinnedDrawer();
}

function renderChatPinnedDrawer() {
    const drawer = document.getElementById('chat-pinned-drawer');
    if (!drawer || !hubState.pinnedDrawerOpen) return;
    const pinned = (hubState.cachedMessages || []).filter((m) => Number(m.is_pinned) === 1);
    drawer.innerHTML = pinned.length
        ? pinned.map((m) => '<div class="border-b border-white/10 last:border-0 pb-1.5 last:pb-0 text-xs"><strong class="text-amber-300">@' + escapeHtml(m.author_username) + ':</strong> <span class="text-slate-200">' + escapeHtml(m.body) + '</span></div>').join('')
        : '<div class="text-xs text-slate-400">No pinned messages.</div>';
}

async function toggleChatPin(messageId) {
    if (!hubState.user) return;
    try {
        const res = await fetch('/api/messages', {
            method: 'POST',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify({
                action: 'toggle_pin',
                messageId
            })
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) {
            showHubToast(data.error || 'Could not pin message', true);
            return;
        }
        await loadChannelMessages(false);
        showHubToast(data.is_pinned ? 'Message pinned to channel' : 'Message unpinned');
    } catch {
        showHubToast('Network error pinning message', true);
    }
}

function updateReplyBannerUI() {
    const banner = document.getElementById('chat-reply-banner');
    const txt = document.getElementById('chat-reply-preview-text');
    if (!banner || !txt) return;
    if (!hubState.replyTarget) {
        banner.classList.add('hidden');
        return;
    }
    if (hubState.replyTarget.isGroq) {
        txt.textContent = 'Replying to Groq AI (continues AI chat): "' + hubState.replyTarget.preview + '"';
    } else {
        txt.textContent = 'Replying to @' + hubState.replyTarget.author + ': "' + hubState.replyTarget.preview + '"';
    }
    banner.classList.remove('hidden');
}

function replyToChatMessage(messageId) {
    const target = hubState.cachedMessages.find((m) => Number(m.id) === Number(messageId));
    if (!target) return;
    const rawBody = String(target.body || '');
    const isGroq = /^\[GROQ AI\]/i.test(rawBody);
    hubState.replyTarget = {
        id: Number(target.id),
        author: isGroq ? 'groq' : target.author_username,
        preview: rawBody.slice(0, 80),
        isGroq
    };
    updateReplyBannerUI();
    document.getElementById('chat-message-input')?.focus();
}

function clearChatReply() {
    hubState.replyTarget = null;
    updateReplyBannerUI();
}

function renderPollCardHtml(messageId, pollJson) {
    if (!pollJson) return '';
    let poll;
    try {
        poll = JSON.parse(pollJson);
    } catch {
        return '';
    }
    if (!poll || !Array.isArray(poll.options)) return '';

    const voterKey = hubState.user
        ? (String(hubState.user.group_id).toUpperCase() + ':' + hubState.user.username.toLowerCase())
        : '';
    const totalVotes = poll.options.reduce((sum, opt) => sum + (Array.isArray(opt.voters) ? opt.voters.length : 0), 0);

    const optionsHtml = poll.options.map((opt, idx) => {
        const voters = Array.isArray(opt.voters) ? opt.voters : [];
        const count = voters.length;
        const pct = totalVotes > 0 ? Math.round((count / totalVotes) * 100) : 0;
        const voted = voterKey && voters.includes(voterKey);

        return '<button type="button" onclick="voteChatPoll(' + Number(messageId) + ', ' + idx + ')" class="w-full text-left p-2 rounded-lg border ' +
            (voted ? 'border-emerald-400 bg-emerald-500/20' : 'border-emerald-500/25 bg-black/50 hover:border-emerald-400/60') +
            ' space-y-1 transition-colors">' +
            '<div class="flex items-center justify-between font-mono-tech text-xs">' +
                '<span class="font-bold ' + (voted ? 'neon-text' : 'text-emerald-100') + '">' +
                    (voted ? 'OK ' : '') + escapeHtml(opt.label) +
                '</span>' +
                '<span class="text-[11px] text-emerald-300/80">' + count + ' (' + pct + '%)</span>' +
            '</div>' +
            '<div class="w-full h-1.5 rounded-full bg-black/70 overflow-hidden">' +
                '<div class="h-full rounded-full bg-emerald-400" style="width: ' + pct + '%"></div>' +
            '</div>' +
        '</button>';
    }).join('');

    return '<div class="glass-well p-3 mt-1.5 space-y-2 border-emerald-400/35">' +
        '<div class="flex items-center justify-between font-mono-tech text-[11px]">' +
            '<span class="font-extrabold neon-text">LIVE POLL // ' + escapeHtml(poll.question) + '</span>' +
            '<span class="text-emerald-300/65">' + totalVotes + ' vote(s)</span>' +
        '</div>' +
        '<div class="space-y-1.5">' + optionsHtml + '</div>' +
    '</div>';
}

function renderReactionsRowHtml(messageId, reactionsJson) {
    let reactions = {};
    try {
        reactions = reactionsJson ? JSON.parse(reactionsJson) : {};
    } catch {
        reactions = {};
    }

    const reactorKey = hubState.user
        ? (String(hubState.user.group_id).toUpperCase() + ':' + hubState.user.username.toLowerCase())
        : '';

    const pills = REACTION_DEFS.map((r) => {
        const list = Array.isArray(reactions[r.code]) ? reactions[r.code] : [];
        const active = reactorKey && list.includes(reactorKey);
        return '<button type="button" onclick="toggleChatReaction(' + Number(messageId) + ', \'' + r.code + '\')" class="px-1.5 py-0.5 rounded font-mono-tech text-[10px] border ' +
            (active
                ? 'bg-emerald-500/25 border-emerald-400 text-emerald-100 font-bold'
                : 'bg-black/40 border-emerald-500/20 text-emerald-300/65 hover:border-emerald-400/50') +
            '">' + r.label + (list.length ? (' ' + list.length) : '') + '</button>';
    }).join('');

    return '<div class="flex flex-wrap items-center gap-1 pt-1">' + pills + '</div>';
}

function renderCachedChatMessages() {
    const feed = document.getElementById('chat-messages-feed');
    const pinnedBar = document.getElementById('chat-pinned-bar');
    const pinnedText = document.getElementById('chat-pinned-text');
    if (!feed) return;

    if (!hubState.user) {
        feed.innerHTML = '<div class="text-center font-mono-tech text-xs text-amber-300 py-12">' +
            'Sign in with your 2FA Group account to view and send messages.' +
            '</div>';
        return;
    }

    const allMessages = hubState.cachedMessages;
    const pinnedMsgs = allMessages.filter((m) => Number(m.is_pinned) === 1);
    if (pinnedBar && pinnedText) {
        if (pinnedMsgs.length > 0) {
            const latestPinned = pinnedMsgs[pinnedMsgs.length - 1];
            pinnedText.textContent = '@' + latestPinned.author_username + ': ' + latestPinned.body;
            pinnedBar.classList.remove('hidden');
        } else {
            pinnedBar.classList.add('hidden');
        }
    }

    const query = String(document.getElementById('chat-search-input')?.value || '').trim().toLowerCase();
    const filtered = query
        ? allMessages.filter((m) =>
            String(m.body || '').toLowerCase().includes(query) ||
            String(m.author_username || '').toLowerCase().includes(query)
        )
        : allMessages;

    if (!filtered.length) {
        feed.innerHTML = '<div class="text-center font-mono-tech text-xs text-emerald-300/55 py-12">' +
            (query
                ? ('No messages matching "' + escapeHtml(query) + '".')
                : ('No transmissions in ' + escapeHtml(hubState.activeChannel) + ' (Group ' + escapeHtml(hubState.user.group_id) + ') yet.')) +
            '</div>';
        return;
    }

    const canPin = hubState.user.role === 'ADMIN' || hubState.user.role === 'CAPTAIN';
    const wasNearBottom = feed.scrollHeight - feed.scrollTop - feed.clientHeight < 95;

    feed.innerHTML = filtered.map((m) => {
        const isSelf = hubState.user && m.author_username.toLowerCase() === hubState.user.username.toLowerCase();
        const canDelete = isSelf || (hubState.user && hubState.user.role === 'ADMIN');
        const timeStr = formatLocalTime(m.created_at);
        const msgId = Number(m.id);
        const isConfirming = hubState.pendingDeleteMsgId === msgId;
        const isPinned = Number(m.is_pinned) === 1;

        const isAiMsg = /^\[GROQ AI\]/i.test(String(m.body || ''));
        const roleTag = isAiMsg
            ? '<span class="px-1.5 py-0.2 rounded bg-cyan-500/20 border border-cyan-400/45 text-[9px] text-cyan-200 ml-1">AI</span>'
            : ((m.author_role === 'ADMIN' || m.author_role === 'CAPTAIN')
                ? '<span class="px-1.5 py-0.2 rounded bg-emerald-500/20 border border-emerald-400/40 text-[9px] text-emerald-300 ml-1">' + escapeHtml(m.author_role) + '</span>'
                : '');

        const editBtn = (isSelf && !m.poll_json && !isAiMsg)
            ? '<button type="button" onclick="editChatMessagePrompt(' + msgId + ')" class="px-1.5 py-0.5 rounded bg-white/5 border border-white/15 text-slate-200 hover:bg-white/15 text-[10px]">Edit</button>'
            : '';

        const pinBtn = canPin
            ? '<button type="button" onclick="toggleChatPin(' + msgId + ')" class="px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-400/35 text-amber-300 hover:bg-amber-500/30 text-[10px]">' +
                (isPinned ? 'Unpin' : 'Pin') + '</button>'
            : '';

        const replyBtn = '<button type="button" onclick="replyToChatMessage(' + msgId + ')" class="px-1.5 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-200 hover:bg-emerald-500/25 text-[10px]">Reply</button>';

        const delBtn = canDelete
            ? (isConfirming
                ? '<button type="button" onclick="confirmDeleteChatMessage(' + msgId + ')" class="px-2 py-0.5 rounded bg-rose-600 border border-rose-300 text-white font-bold text-[10px]">Confirm?</button>' +
                  '<button type="button" onclick="cancelDeleteChatMessage()" class="px-1.5 py-0.5 rounded bg-black/50 border border-emerald-500/30 text-emerald-200 text-[10px]">Cancel</button>'
                : '<button type="button" onclick="requestDeleteChatMessage(' + msgId + ')" class="px-1.5 py-0.5 rounded bg-rose-500/15 border border-rose-400/35 text-rose-300 hover:bg-rose-500/30 text-[10px]">Delete</button>')
            : '';

        const replyQuoteHtml = m.reply_preview
            ? '<div class="border-l-2 border-emerald-400/70 pl-2 py-0.5 text-[11px] font-mono-tech text-emerald-200/75 bg-black/35 rounded-r">' +
                '&#8618; ' + escapeHtml(m.reply_preview) +
              '</div>'
            : '';

        const pollHtml = renderPollCardHtml(msgId, m.poll_json);
        const bodyHtml = m.poll_json
            ? ''
            : '<p class="text-xs sm:text-sm text-emerald-50 break-words leading-relaxed">' + escapeHtml(m.body) + (m.edited_at ? ' <span class="text-[9px] text-slate-400 font-mono-tech">(edited)</span>' : '') + '</p>';

        return '<div id="msg-row-' + msgId + '" class="p-3 rounded-xl border ' +
            (isPinned ? 'border-amber-400/60 bg-amber-500/10 ' : (isSelf ? 'bg-emerald-500/15 border-emerald-400/40 sm:ml-6 ' : 'bg-black/45 border-emerald-500/20 sm:mr-6 ')) +
            'space-y-1.5">' +
            '<div class="flex flex-wrap items-center justify-between gap-2 font-mono-tech text-[11px]">' +
                '<div class="flex items-center">' +
                    '<span class="font-bold ' + (isSelf ? 'neon-text' : 'text-emerald-300') + '">@' + escapeHtml(m.author_username) + '</span>' +
                    roleTag +
                '</div>' +
                '<div class="flex flex-wrap items-center gap-1.5">' +
                    '<span class="text-emerald-300/50 text-[10px]">' + escapeHtml(timeStr) + '</span>' +
                    replyBtn +
                    editBtn +
                    pinBtn +
                    delBtn +
                '</div>' +
            '</div>' +
            replyQuoteHtml +
            bodyHtml +
            pollHtml +
            renderReactionsRowHtml(msgId, m.reactions_json) +
        '</div>';
    }).join('');

    if (wasNearBottom && !query) {
        feed.scrollTop = feed.scrollHeight;
    }
}

async function editChatMessagePrompt(messageId) {
    const msg = (hubState.cachedMessages || []).find((m) => Number(m.id) === Number(messageId));
    if (!msg) return;
    const next = await openHubPromptModal({
        title: 'Edit Message',
        message: 'Update your message (max 500 characters):',
        defaultValue: msg.body || '',
        confirmLabel: 'Save'
    });
    if (next === null) return;
    const cleaned = String(next).trim();
    if (!cleaned) { showHubToast('Message cannot be empty', true); return; }
    const { ok, data } = await infinityApiFetch('/api/messages', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'edit_message', messageId: Number(messageId), body: cleaned })
    });
    if (!ok) { showHubToast(data?.error || 'Could not edit message', true); return; }
    hubState.lastChatSignature = '';
    await loadChannelMessages(false);
    showHubToast('Message updated');
}

async function loadChannelMessages(showFeedback = false) {
    const errBanner = document.getElementById('chat-error-banner');
    if (!hubState.user) {
        renderCachedChatMessages();
        return;
    }
    const seq = ++hubState.chatLoadSeq;
    const targetCh = hubState.activeChannel;

    try {
        const res = await fetch('/api/messages?scope=group&channel=' + encodeURIComponent(targetCh), {
            headers: getAuthHeaders(false),
            credentials: 'same-origin'
        });
        const data = ((await safeParseJson(res)) || {});
        if (seq !== hubState.chatLoadSeq || targetCh !== hubState.activeChannel) return;

        if (res.status === 401) {
            logoutOperatorSession(true);
            return;
        }
        if (!res.ok) {
            throw new Error(data.error || data.detail || 'Failed to load messages');
        }

        if (errBanner) errBanner.classList.add('hidden');
        updateNetworkStatusUI(true);

        if (Array.isArray(data.channels)) {
            renderChannelSidebar(data.channels);
        }

        const nextMsgs = Array.isArray(data.messages) ? data.messages : [];
        const sig = targetCh + ':' + nextMsgs.map((m) => [m.id, m.edited_at || '', m.is_pinned, m.reactions_json, m.poll_json].join('.')).join('|');
        hubState.cachedMessages = nextMsgs;
        if (showFeedback) showHubToast('Synced ' + nextMsgs.length + ' message(s)');
        if (sig !== hubState.lastChatSignature || showFeedback) {
            hubState.lastChatSignature = sig;
            renderCachedChatMessages();
            renderChatPinnedDrawer();
        }
    } catch (err) {
        updateNetworkStatusUI(false);
        if (errBanner) {
            errBanner.textContent = 'Chat Sync Error: ' + err.message;
            errBanner.classList.remove('hidden');
        }
    }
}

async function sendChatMessage(event) {
    event.preventDefault();
    if (!hubState.user) {
        openAuthModalForSignIn();
        showHubToast('Please sign in first', true);
        return;
    }

    const input = document.getElementById('chat-message-input');
    const btn = document.getElementById('btn-send-chat');
    const errBanner = document.getElementById('chat-error-banner');
    const body = String(input?.value || '').trim();
    if (!body) return;

    const payload = {
        action: 'post_message',
        group_id: hubState.user.group_id,
        scope: 'group',
        channel: hubState.activeChannel,
        body,
        skip_ai: getAiMode() !== 'ai'
    };

    if (hubState.replyTarget) {
        payload.reply_to_id = hubState.replyTarget.id;
        payload.reply_preview = '@' + hubState.replyTarget.author + ': ' + hubState.replyTarget.preview;
    }

    if (btn) btn.disabled = true;
    try {
        const res = await fetch('/api/messages', {
            method: 'POST',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify(payload)
        });
        const data = ((await safeParseJson(res)) || {});

        if (res.status === 401) {
            logoutOperatorSession(true);
            return;
        }

        if (!res.ok) {
            const msg = data.error || data.detail || 'Failed to send message';
            if (errBanner) {
                errBanner.textContent = 'Send Error: ' + msg;
                errBanner.classList.remove('hidden');
            }
            showHubToast(msg, true);
            return;
        }

        if (errBanner) errBanner.classList.add('hidden');
        if (input) input.value = '';
        clearChatReply();
        await loadChannelMessages(false);
        const feed = document.getElementById('chat-messages-feed');
        if (feed) feed.scrollTop = feed.scrollHeight;
    } catch {
        showHubToast('Offline: Cannot send chat message right now', true);
    } finally {
        if (btn) btn.disabled = false;
    }
}

function requestDeleteChatMessage(messageId) {
    hubState.pendingDeleteMsgId = Number(messageId);
    renderCachedChatMessages();
}

function cancelDeleteChatMessage() {
    hubState.pendingDeleteMsgId = null;
    renderCachedChatMessages();
}

async function confirmDeleteChatMessage(messageId) {
    if (!messageId || !hubState.user) return;
    hubState.pendingDeleteMsgId = null;

    try {
        const res = await fetch('/api/messages?id=' + encodeURIComponent(messageId), {
            method: 'DELETE',
            headers: getAuthHeaders(false),
            credentials: 'same-origin'
        });
        const data = ((await safeParseJson(res)) || {});

        if (!res.ok) {
            showHubToast(data.error || 'Could not delete message', true);
            return;
        }

        await Promise.all([loadChannelMessages(false), loadCaptainAndPublicFeeds(false)]);
        showHubToast('Entry deleted');
    } catch {
        showHubToast('Unable to delete message', true);
    }
}

// ----------------------------------------------------------------------------
// 7. TEAM CAPTAINS, ROSTER ROLE ASSIGNMENT & CROSS-TEAM PUBLIC FEED
// ----------------------------------------------------------------------------
async function refreshGroupRoster() {
    if (!hubState.user) return;
    try {
        const res = await fetch('/api/me', {
            headers: getAuthHeaders(false),
            credentials: 'same-origin'
        });
        const data = ((await safeParseJson(res)) || {});
        if (res.ok && Array.isArray(data.roster)) {
            hubState.roster = data.roster;
            if (data.team) hubState.team = data.team;
            if (data.user && hubState.user) {
                hubState.user.role = data.user.role;
                hubState.user.subteam = data.user.subteam || '';
                hubState.user.title = data.user.title || '';
                updateUserHeaderBadges();
            }
            renderGroupRoster();
        }
    } catch {
        // Ignore
    }
}

function renderGroupRoster() {
    renderDashboardHome();
    renderChatMembersPanel();

    const dashList = document.getElementById('dash-roster-list');
    const dashCount = document.getElementById('dash-roster-count');
    if (dashCount) {
        const n = hubState.roster.length;
        dashCount.textContent = n ? `${n} member${n === 1 ? '' : 's'} in team` : 'No members loaded';
    }
    if (dashList) {
        if (!hubState.roster.length) {
            dashList.innerHTML = '<div class="glass-well p-3 text-center text-xs text-slate-400">Sign in to view your team roster.</div>';
        } else {
            dashList.innerHTML = hubState.roster.map((m) => {
                const bg = avatarColorForUser(m.username);
                const initials = String(m.username || 'OP').slice(0, 2).toUpperCase();
                const isInactive = m.is_active === false;
                const badgeClass = m.role === 'ADMIN'
                    ? 'text-amber-300 border-amber-400/40 bg-amber-500/15'
                    : m.role === 'CAPTAIN'
                        ? 'text-emerald-300 border-emerald-400/40 bg-emerald-500/15'
                        : 'text-slate-300 border-white/15 bg-black/30';
                const pills = [
                    m.subteam ? `<span class="px-1.5 py-0.5 rounded border border-cyan-400/35 bg-cyan-500/10 text-cyan-200 font-mono-tech text-[9px]">${escapeHtml(m.subteam)}</span>` : '',
                    m.title ? `<span class="px-1.5 py-0.5 rounded border border-violet-400/35 bg-violet-500/10 text-violet-200 font-mono-tech text-[9px]">${escapeHtml(m.title)}</span>` : '',
                    isInactive ? '<span class="px-1.5 py-0.5 rounded border border-rose-400/45 bg-rose-500/15 text-rose-200 font-mono-tech text-[9px] font-bold">INACTIVE</span>' : ''
                ].filter(Boolean).join('');
                return `<div class="glass-well px-3 py-2 flex items-center justify-between gap-2 ${isInactive ? 'opacity-60' : ''}">
                    <div class="flex items-center gap-2.5 min-w-0">
                        <span class="discord-avatar flex-shrink-0" style="background:${bg};width:30px;height:30px;font-size:0.65rem">${escapeHtml(initials)}</span>
                        <div class="min-w-0">
                            <div class="font-mono-tech text-xs font-bold text-white truncate">@${escapeHtml(m.username)}</div>
                            ${pills ? `<div class="flex flex-wrap gap-1 mt-0.5">${pills}</div>` : ''}
                        </div>
                    </div>
                    <span class="px-2 py-0.5 rounded border font-mono-tech text-[10px] font-bold flex-shrink-0 ${badgeClass}">${escapeHtml(m.role)}</span>
                </div>`;
            }).join('');
        }
    }

    const listEl = document.getElementById('group-roster-list');
    if (!listEl) return;

    const isAdmin = hubState.user && hubState.user.role === 'ADMIN';
    const isCaptain = hubState.user && hubState.user.role === 'CAPTAIN';
    if (!hubState.roster.length) {
        listEl.innerHTML = '<div class="glass-well p-3 text-center font-mono-tech text-xs text-emerald-300/60">' +
            'No operators found in your group roster.' +
            '</div>';
        return;
    }

    listEl.innerHTML = hubState.roster.map((member) => {
        const isInactive = member.is_active === false;
        const isSelf = Number(member.id) === Number(hubState.user?.id) || member.username === hubState.user?.username;
        const roleBadgeClass = member.role === 'ADMIN'
            ? 'text-amber-300 border-amber-400/50 bg-amber-500/15'
            : member.role === 'CAPTAIN'
                ? 'neon-text border-emerald-400/50 bg-emerald-500/20'
                : 'text-emerald-200/75 border-emerald-500/25 bg-black/40';
        const subPill = member.subteam ? '<span class="px-1.5 py-0.5 rounded border border-cyan-400/35 bg-cyan-500/10 text-cyan-200 text-[9px]">' + escapeHtml(member.subteam) + '</span>' : '';
        const titlePill = member.title ? '<span class="px-1.5 py-0.5 rounded border border-violet-400/35 bg-violet-500/10 text-violet-200 text-[9px]">' + escapeHtml(member.title) + '</span>' : '';
        const inactivePill = isInactive ? '<span class="px-1.5 py-0.5 rounded border border-rose-400/45 bg-rose-500/15 text-rose-200 text-[9px] font-bold">INACTIVE</span>' : '';

        const btns = [];
        if (isAdmin || isCaptain) {
            btns.push('<button type="button" onclick="editMemberProfile(' + Number(member.id) + ')" class="btn-glass px-2 py-1 text-[10px] text-cyan-200 border-cyan-400/35">Profile</button>');
        }
        if (isAdmin && !isSelf) {
            const safeUser = escapeHtml(member.username).replace(/'/g, '&#39;');
            if (!isInactive) {
                if (member.role === 'ADMIN') {
                    btns.push('<button type="button" onclick="promoteOrDemoteOperator(\'' + safeUser + '\', \'MEMBER\')" class="btn-glass px-2 py-1 text-[10px] text-rose-300 border-rose-400/40">Demote</button>');
                } else if (member.role === 'CAPTAIN') {
                    btns.push('<button type="button" onclick="promoteOrDemoteOperator(\'' + safeUser + '\', \'ADMIN\')" class="btn-glass px-2 py-1 text-[10px] text-amber-300 border-amber-400/40">Make Admin</button>');
                    btns.push('<button type="button" onclick="promoteOrDemoteOperator(\'' + safeUser + '\', \'MEMBER\')" class="btn-glass px-2 py-1 text-[10px] text-rose-300 border-rose-400/40">Demote</button>');
                } else {
                    btns.push('<button type="button" onclick="promoteOrDemoteOperator(\'' + safeUser + '\', \'CAPTAIN\')" class="btn-neon px-2 py-1 text-[10px]">Make Captain</button>');
                    btns.push('<button type="button" onclick="promoteOrDemoteOperator(\'' + safeUser + '\', \'ADMIN\')" class="btn-glass px-2 py-1 text-[10px] text-amber-300 border-amber-400/40">Make Admin</button>');
                }
            }
            btns.push('<button type="button" onclick="resetMember2FA(' + Number(member.id) + ')" class="btn-glass px-2 py-1 text-[10px] text-amber-200 border-amber-400/35">Reset 2FA</button>');
            if (isInactive) {
                btns.push('<button type="button" onclick="toggleMemberActive(' + Number(member.id) + ', true)" class="btn-neon px-2 py-1 text-[10px]">Reactivate</button>');
            } else {
                btns.push('<button type="button" onclick="toggleMemberActive(' + Number(member.id) + ', false)" class="btn-glass px-2 py-1 text-[10px] text-rose-300 border-rose-500/40">Deactivate</button>');
            }
        }

        const actionBtn = btns.length ? '<div class="flex flex-wrap justify-end gap-1.5">' + btns.join('') + '</div>' : '';

        return '<div class="glass-well px-3 py-2 flex flex-wrap items-center justify-between gap-2 font-mono-tech text-xs ' + (isInactive ? 'opacity-65' : '') + '">' +
            '<div class="flex flex-wrap items-center gap-1.5 min-w-0">' +
                '<span class="font-bold text-white truncate">@' + escapeHtml(member.username) + '</span>' +
                '<span class="px-2 py-0.5 rounded border text-[10px] font-bold ' + roleBadgeClass + '">' + escapeHtml(member.role) + '</span>' +
                subPill + titlePill + inactivePill +
            '</div>' +
            actionBtn +
        '</div>';
    }).join('');
}

async function promoteOrDemoteOperator(targetUsername, newRole) {
    if (!hubState.user || hubState.user.role !== 'ADMIN') return;
    const okConfirm = await openHubConfirmModal({
        title: 'Change Operator Role',
        message: 'Update @' + targetUsername + ' to ' + newRole + '?',
        confirmLabel: 'Update Role',
        danger: newRole === 'MEMBER'
    });
    if (!okConfirm) return;
    try {
        const res = await fetch('/api/me', {
            method: 'POST',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify({
                step: 'set_role',
                targetUsername,
                role: newRole
            })
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) {
            showHubToast(data.error || 'Could not update role', true);
            return;
        }
        if (Array.isArray(data.roster)) {
            hubState.roster = data.roster;
            renderGroupRoster();
        }
        showHubToast('Updated @' + targetUsername + ' to ' + newRole);
    } catch {
        showHubToast('Network error updating operator role', true);
    }
}

async function editMemberProfile(memberId) {
    const member = hubState.roster.find((m) => Number(m.id) === Number(memberId));
    if (!member) return;
    const subteam = await openHubPromptModal({
        title: 'Edit Subteam — @' + member.username,
        message: 'Assign subteam (leave blank to clear):',
        defaultValue: member.subteam || '',
        placeholder: 'Mechanical, Programming, Drive, Outreach...',
        confirmLabel: 'Next'
    });
    if (subteam === null) return;
    const title = await openHubPromptModal({
        title: 'Edit Title — @' + member.username,
        message: 'Assign role title or badge (leave blank to clear):',
        defaultValue: member.title || '',
        placeholder: 'Lead Programmer, Pit Boss, Scout Lead...',
        confirmLabel: 'Save Profile'
    });
    if (title === null) return;
    const { ok, data } = await infinityApiFetch('/api/me', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            step: 'set_member_profile',
            targetUserId: Number(memberId),
            subteam: subteam.trim(),
            title: title.trim()
        })
    });
    if (!ok) {
        showHubToast(data?.error || 'Could not update member profile', true);
        return;
    }
    if (Array.isArray(data?.roster)) {
        hubState.roster = data.roster;
        renderGroupRoster();
    }
    showHubToast('Updated profile for @' + member.username);
}

async function resetMember2FA(memberId) {
    const member = hubState.roster.find((m) => Number(m.id) === Number(memberId));
    if (!member) return;
    const okConfirm = await openHubConfirmModal({
        title: 'Reset Member 2FA',
        message: 'Clear 2FA and revoke active sessions for @' + member.username + '? They will be prompted to enroll a new 2FA password on next sign-in.',
        confirmLabel: 'Reset 2FA',
        danger: true
    });
    if (!okConfirm) return;
    const { ok, data } = await infinityApiFetch('/api/me', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ step: 'reset_member_2fa', targetUserId: Number(memberId) })
    });
    if (!ok) {
        showHubToast(data?.error || 'Could not reset member 2FA', true);
        return;
    }
    showHubToast(data?.message || ('Reset 2FA for @' + member.username));
}

async function toggleMemberActive(memberId, reactivate) {
    const member = hubState.roster.find((m) => Number(m.id) === Number(memberId));
    if (!member) return;
    const okConfirm = await openHubConfirmModal({
        title: reactivate ? 'Reactivate Member' : 'Deactivate Member',
        message: reactivate
            ? 'Allow @' + member.username + ' to sign in again?'
            : 'Deactivate @' + member.username + ' and revoke their active sessions? Their past messages and logs stay preserved.',
        confirmLabel: reactivate ? 'Reactivate' : 'Deactivate',
        danger: !reactivate
    });
    if (!okConfirm) return;
    const { ok, data } = await infinityApiFetch('/api/me', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            step: reactivate ? 'reactivate_member' : 'deactivate_member',
            targetUserId: Number(memberId)
        })
    });
    if (!ok) {
        showHubToast(data?.error || 'Could not update member status', true);
        return;
    }
    if (Array.isArray(data?.roster)) {
        hubState.roster = data.roster;
        renderGroupRoster();
    }
    showHubToast((reactivate ? 'Reactivated @' : 'Deactivated @') + member.username);
}
window.editMemberProfile = editMemberProfile;
window.resetMember2FA = resetMember2FA;
window.toggleMemberActive = toggleMemberActive;

async function loadCaptainAndPublicFeeds(showFeedback = false) {
    if (!hubState.user) return;

    const captainForm = document.getElementById('captain-post-form');
    const readonlyNotice = document.getElementById('captain-readonly-notice');
    const canPostCaptain = hubState.user.role === 'ADMIN' || hubState.user.role === 'CAPTAIN';

    if (captainForm) captainForm.classList.toggle('hidden', !canPostCaptain);
    if (readonlyNotice) readonlyNotice.classList.toggle('hidden', canPostCaptain);

    try {
        const [capRes, pubRes] = await Promise.all([
            fetch('/api/messages?scope=captain', { headers: getAuthHeaders(false), credentials: 'same-origin' }),
            fetch('/api/messages?scope=public', { headers: getAuthHeaders(false), credentials: 'same-origin' })
        ]);

        if (capRes.ok) {
            const capData = ((await safeParseJson(capRes)) || {});
            hubState.cachedCaptainFeed = Array.isArray(capData.messages) ? capData.messages : [];
            renderCaptainFeedList();
        }

        if (pubRes.ok) {
            const pubData = ((await safeParseJson(pubRes)) || {});
            hubState.cachedPublicFeed = Array.isArray(pubData.messages) ? pubData.messages : [];
            renderPublicFeedList();
        }

        if (showFeedback) showHubToast('Synced Captain & Public feeds');
    } catch {
        // Ignore transient offline error
    }
}

function renderCaptainFeedList() {
    const listEl = document.getElementById('captain-feed-list');
    if (!listEl) return;

    if (!hubState.cachedCaptainFeed.length) {
        listEl.innerHTML = '<div class="glass-well p-4 text-center font-mono-tech text-xs text-emerald-300/60">' +
            'No Team Captain directives issued for Group ' + escapeHtml(hubState.user?.group_id || '') + ' yet.' +
            '</div>';
        return;
    }

    listEl.innerHTML = hubState.cachedCaptainFeed.map((m) => {
        const msgId = Number(m.id);
        const canDelete = (hubState.user && hubState.user.role === 'ADMIN') ||
            (hubState.user && m.author_username.toLowerCase() === hubState.user.username.toLowerCase());
        const delBtn = canDelete
            ? '<button type="button" onclick="confirmDeleteChatMessage(' + msgId + ')" class="text-[10px] text-rose-300 hover:underline">Delete</button>'
            : '';

        return '<div class="glass-well p-3 border-emerald-400/35 space-y-1.5">' +
            '<div class="flex items-center justify-between gap-2 font-mono-tech text-[11px]">' +
                '<div>' +
                    '<span class="px-1.5 py-0.5 rounded bg-emerald-500/20 border border-emerald-400/50 text-[9px] font-bold neon-text mr-1.5">' + escapeHtml(m.author_role || 'CAPTAIN') + '</span>' +
                    '<span class="font-bold text-white">@' + escapeHtml(m.author_username) + '</span>' +
                '</div>' +
                '<div class="flex items-center gap-2">' +
                    '<span class="text-[10px] text-emerald-300/55">' + escapeHtml(formatLocalTime(m.created_at)) + '</span>' +
                    delBtn +
                '</div>' +
            '</div>' +
            '<p class="text-xs text-emerald-50 leading-relaxed break-words">' + escapeHtml(m.body) + '</p>' +
        '</div>';
    }).join('');
}

function renderPublicFeedList() {
    const listEl = document.getElementById('public-feed-list');
    if (!listEl) return;

    if (!hubState.cachedPublicFeed.length) {
        listEl.innerHTML = '<div class="glass-well p-6 text-center font-mono-tech text-xs text-emerald-300/60">' +
            'No public alliance broadcasts yet. Share your pit location or alliance status!' +
            '</div>';
        return;
    }

    const ordered = hubState.cachedPublicFeed.slice().reverse();
    listEl.innerHTML = ordered.map((m) => {
        const msgId = Number(m.id);
        const isOwnGroup = hubState.user && String(m.group_id).toUpperCase() === String(hubState.user.group_id).toUpperCase();
        const canDelete = isOwnGroup && (
            hubState.user.role === 'ADMIN' ||
            m.author_username.toLowerCase() === hubState.user.username.toLowerCase()
        );
        const delBtn = canDelete
            ? '<button type="button" onclick="confirmDeleteChatMessage(' + msgId + ')" class="text-[10px] text-rose-300 hover:underline">Delete</button>'
            : '';

        return '<div class="glass-well p-3 space-y-1.5">' +
            '<div class="flex items-center justify-between gap-2 font-mono-tech text-[11px]">' +
                '<div class="flex items-center gap-1.5 min-w-0">' +
                    '<span class="px-2 py-0.5 rounded bg-sky-500/20 border border-sky-400/40 text-sky-300 font-bold text-[10px]">TEAM ' + escapeHtml(m.group_id) + '</span>' +
                    '<span class="font-bold text-emerald-200 truncate">@' + escapeHtml(m.author_username) + '</span>' +
                '</div>' +
                '<div class="flex items-center gap-2 flex-shrink-0">' +
                    '<span class="text-[10px] text-emerald-300/55">' + escapeHtml(formatLocalTime(m.created_at)) + '</span>' +
                    delBtn +
                '</div>' +
            '</div>' +
            '<p class="text-xs sm:text-sm text-emerald-50 leading-relaxed break-words">' + escapeHtml(m.body) + '</p>' +
            renderReactionsRowHtml(msgId, m.reactions_json) +
        '</div>';
    }).join('');
}

async function postCaptainDirective(event) {
    event.preventDefault();
    if (!hubState.user) return;
    const input = document.getElementById('captain-directive-input');
    const btn = document.getElementById('btn-post-captain');
    const body = String(input?.value || '').trim();
    if (!body) return;

    if (btn) btn.disabled = true;
    try {
        const res = await fetch('/api/messages', {
            method: 'POST',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify({
                action: 'post_message',
                group_id: hubState.user.group_id,
                scope: 'captain',
                body
            })
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) {
            showHubToast(data.error || 'Could not post Captain directive', true);
            return;
        }
        if (input) input.value = '';
        await loadCaptainAndPublicFeeds(false);
        renderPitWidgets();
        showHubToast('Captain directive broadcasted');
    } catch {
        showHubToast('Network error posting directive', true);
    } finally {
        if (btn) btn.disabled = false;
    }
}

async function postPublicFeedUpdate(event) {
    event.preventDefault();
    if (!hubState.user) return;
    const input = document.getElementById('public-feed-input');
    const btn = document.getElementById('btn-post-public');
    const body = String(input?.value || '').trim();
    if (!body) return;

    if (btn) btn.disabled = true;
    try {
        const res = await fetch('/api/messages', {
            method: 'POST',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify({
                action: 'post_message',
                group_id: hubState.user.group_id,
                scope: 'public',
                body
            })
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) {
            showHubToast(data.error || 'Could not post to Public Feed', true);
            return;
        }
        if (input) input.value = '';
        await loadCaptainAndPublicFeeds(false);
        showHubToast('Posted to Public Alliance Feed');
    } catch {
        showHubToast('Network error posting to Public Feed', true);
    } finally {
        if (btn) btn.disabled = false;
    }
}

// ----------------------------------------------------------------------------
// 8. CUSTOM PIT AREA WIDGET LAYOUT MAKER & KIOSK DISPLAY
// ----------------------------------------------------------------------------
function getPitLayoutStorageKey() {
    const grp = hubState.user?.group_id || '17034';
    return PIT_LAYOUT_KEY_PREFIX + '_' + grp;
}

function getPitStateStorageKey() {
    const grp = hubState.user?.group_id || '17034';
    return PIT_STATE_KEY_PREFIX + '_' + grp;
}

function loadPitLayoutState() {
    try {
        const rawLayout = localStorage.getItem(getPitLayoutStorageKey());
        const parsedLayout = rawLayout ? JSON.parse(rawLayout) : null;
        hubState.pit.widgets = Array.isArray(parsedLayout) && parsedLayout.length
            ? parsedLayout
            : JSON.parse(JSON.stringify(DEFAULT_PIT_WIDGETS));
    } catch {
        hubState.pit.widgets = JSON.parse(JSON.stringify(DEFAULT_PIT_WIDGETS));
    }

    try {
        const rawState = localStorage.getItem(getPitStateStorageKey());
        const parsedState = rawState ? JSON.parse(rawState) : null;
        hubState.pit.batteries = Array.isArray(parsedState?.batteries)
            ? parsedState.batteries
            : JSON.parse(JSON.stringify(DEFAULT_PIT_BATTERIES));
        hubState.pit.checklist = Array.isArray(parsedState?.checklist)
            ? parsedState.checklist
            : JSON.parse(JSON.stringify(DEFAULT_PIT_CHECKLIST));
    } catch {
        hubState.pit.batteries = JSON.parse(JSON.stringify(DEFAULT_PIT_BATTERIES));
        hubState.pit.checklist = JSON.parse(JSON.stringify(DEFAULT_PIT_CHECKLIST));
    }
}

function savePitLayoutState() {
    try {
        localStorage.setItem(getPitLayoutStorageKey(), JSON.stringify(hubState.pit.widgets));
        localStorage.setItem(getPitStateStorageKey(), JSON.stringify({
            batteries: hubState.pit.batteries,
            checklist: hubState.pit.checklist
        }));
    } catch {
        // Ignore storage errors
    }
}

function addPitWidget(type) {
    const allowed = new Set(['timer', 'batteries', 'checklist', 'captains', 'scouting', 'chat']);
    if (!allowed.has(type)) return;
    hubState.pit.widgets.push({
        id: 'w_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6),
        type,
        span: 6
    });
    savePitLayoutState();
    renderPitWidgets();
    showHubToast('Added ' + type.toUpperCase() + ' widget to Pit Layout');
}

function movePitWidget(index, delta) {
    const target = index + delta;
    if (target < 0 || target >= hubState.pit.widgets.length) return;
    const temp = hubState.pit.widgets[index];
    hubState.pit.widgets[index] = hubState.pit.widgets[target];
    hubState.pit.widgets[target] = temp;
    savePitLayoutState();
    renderPitWidgets();
}

function togglePitWidgetSpan(index) {
    const w = hubState.pit.widgets[index];
    if (!w) return;
    w.span = w.span === 12 ? 6 : 12;
    savePitLayoutState();
    renderPitWidgets();
}

function removePitWidget(index) {
    hubState.pit.widgets.splice(index, 1);
    savePitLayoutState();
    renderPitWidgets();
}

function resetPitLayoutDefault() {
    hubState.pit.widgets = JSON.parse(JSON.stringify(DEFAULT_PIT_WIDGETS));
    savePitLayoutState();
    renderPitWidgets();
    showHubToast('Pit Layout reset to default');
}

function togglePitKioskMode() {
    hubState.pit.kiosk = !hubState.pit.kiosk;
    document.body.classList.toggle('pit-kiosk-active', hubState.pit.kiosk);
    const exitBar = document.getElementById('pit-kiosk-exit-bar');
    if (exitBar) exitBar.classList.toggle('hidden', !hubState.pit.kiosk);
    renderPitWidgets();
}

function formatCountdownMMSS(totalSec) {
    const s = Math.max(0, Math.floor(totalSec));
    const mins = Math.floor(s / 60);
    const secs = s % 60;
    return String(mins).padStart(2, '0') + ':' + String(secs).padStart(2, '0');
}

function pitTimerAction(action) {
    if (action === 'start') {
        if (hubState.pit.timerRunning) return;
        hubState.pit.timerRunning = true;
        hubState.pit.timerInterval = setInterval(() => {
            if (hubState.pit.timerSeconds > 0) {
                hubState.pit.timerSeconds--;
                document.querySelectorAll('.pit-timer-display').forEach((disp) => { disp.textContent = formatCountdownMMSS(hubState.pit.timerSeconds); });
            } else {
                pitTimerAction('pause');
                showHubToast('MATCH TIME EXPIRED // QUEUE UP!', true);
            }
        }, 1000);
    } else if (action === 'pause') {
        hubState.pit.timerRunning = false;
        if (hubState.pit.timerInterval) clearInterval(hubState.pit.timerInterval);
    } else if (action === 'reset_match') {
        pitTimerAction('pause');
        hubState.pit.timerSeconds = 150;
    } else if (action === 'reset_turnaround') {
        pitTimerAction('pause');
        hubState.pit.timerSeconds = 300;
    }
    renderPitWidgets();
}

function cycleBatteryStatus(idx) {
    const bat = hubState.pit.batteries[idx];
    if (!bat) return;
    const order = [
        { status: 'CHARGED', volts: '13.4V' },
        { status: 'READY', volts: '13.1V' },
        { status: 'IN ROBOT', volts: '12.9V' },
        { status: 'CHARGING', volts: '12.5V' },
        { status: 'COOLING', volts: '12.1V' }
    ];
    const curIdx = order.findIndex((o) => o.status === bat.status);
    const next = order[(curIdx + 1) % order.length];
    bat.status = next.status;
    bat.volts = next.volts;
    savePitLayoutState();
    renderPitWidgets();
}

function togglePitCheckItem(idx) {
    const item = hubState.pit.checklist[idx];
    if (!item) return;
    item.done = !item.done;
    savePitLayoutState();
    renderPitWidgets();
}

function resetPitChecklist() {
    hubState.pit.checklist.forEach((item) => { item.done = false; });
    savePitLayoutState();
    renderPitWidgets();
}

async function addPitBattery() {
    const nextNum = String(hubState.pit.batteries.length + 1).padStart(2, '0');
    const id = await openHubPromptModal({
        title: 'Add Battery Pack',
        message: 'Enter battery label:',
        defaultValue: 'BAT-' + nextNum,
        placeholder: 'BAT-05',
        confirmLabel: 'Add Battery'
    });
    if (!id || !id.trim()) return;
    hubState.pit.batteries.push({ id: id.trim().slice(0, 20), volts: '13.4V', status: 'CHARGED' });
    savePitLayoutState();
    renderPitWidgets();
    showHubToast('Added battery ' + id.trim());
}

async function addPitCheckItem() {
    const text = await openHubPromptModal({
        title: 'Add Pre-Match Check',
        message: 'Describe the inspection item:',
        placeholder: 'Check intake belts and sensor cable...',
        confirmLabel: 'Add Check'
    });
    if (!text || !text.trim()) return;
    hubState.pit.checklist.push({ text: text.trim().slice(0, 120), done: false });
    savePitLayoutState();
    renderPitWidgets();
    showHubToast('Added checklist item');
}
window.addPitBattery = addPitBattery;
window.addPitCheckItem = addPitCheckItem;

function renderPitWidgetBody(type) {
    if (type === 'timer') {
        return '<div class="space-y-3 text-center font-mono-tech">' +
            '<div class="pit-timer-display text-4xl sm:text-5xl font-extrabold neon-text tracking-wider py-2">' +
                formatCountdownMMSS(hubState.pit.timerSeconds) +
            '</div>' +
            '<div class="flex flex-wrap items-center justify-center gap-2 text-xs">' +
                '<button type="button" onclick="pitTimerAction(\'start\')" class="btn-neon px-3 py-2">Start</button>' +
                '<button type="button" onclick="pitTimerAction(\'pause\')" class="btn-glass px-3 py-2">Pause</button>' +
                '<button type="button" onclick="pitTimerAction(\'reset_match\')" class="btn-glass px-3 py-2">2:30 Match</button>' +
                '<button type="button" onclick="pitTimerAction(\'reset_turnaround\')" class="btn-glass px-3 py-2">5:00 Pit Turn</button>' +
            '</div>' +
        '</div>';
    }

    if (type === 'batteries') {
        const rows = hubState.pit.batteries.map((b, idx) => {
            const color = b.status === 'CHARGED' || b.status === 'READY'
                ? 'text-emerald-300 border-emerald-400/40'
                : b.status === 'IN ROBOT'
                    ? 'text-sky-300 border-sky-400/40'
                    : 'text-amber-300 border-amber-400/40';
            return '<button type="button" onclick="cycleBatteryStatus(' + idx + ')" class="glass-well p-3 flex items-center justify-between font-mono-tech text-xs hover:border-emerald-400/60 transition-colors">' +
                '<span class="font-extrabold text-white">' + escapeHtml(b.id) + '</span>' +
                '<span class="text-emerald-200/80">' + escapeHtml(b.volts) + '</span>' +
                '<span class="px-2 py-0.5 rounded border text-[10px] font-bold ' + color + '">' + escapeHtml(b.status) + '</span>' +
            '</button>';
        }).join('');
        return '<div class="grid grid-cols-1 sm:grid-cols-2 gap-2">' + rows + '</div>' +
            '<div class="flex flex-wrap items-center justify-between gap-2 pt-1">' +
                '<span class="font-mono-tech text-[10px] text-emerald-300/60">Tap any battery pack to cycle pit charge status.</span>' +
                '<button type="button" onclick="addPitBattery()" class="btn-glass px-2.5 py-1 text-[10px]">+ Battery</button>' +
            '</div>';
    }

    if (type === 'checklist') {
        const itemsHtml = hubState.pit.checklist.map((item, idx) => {
            return '<button type="button" onclick="togglePitCheckItem(' + idx + ')" class="w-full text-left glass-well px-3 py-2 flex items-center gap-2.5 font-mono-tech text-xs">' +
                '<span class="w-4 h-4 rounded border flex items-center justify-center flex-shrink-0 ' +
                    (item.done ? 'bg-emerald-500 border-emerald-300 text-black font-extrabold' : 'border-emerald-500/40') + '">' +
                    (item.done ? 'OK' : '') +
                '</span>' +
                '<span class="' + (item.done ? 'line-through text-emerald-300/50' : 'text-emerald-50') + '">' + escapeHtml(item.text) + '</span>' +
            '</button>';
        }).join('');
        return '<div class="space-y-2">' + itemsHtml + '</div>' +
            '<div class="flex justify-end gap-1.5 pt-1">' +
                '<button type="button" onclick="addPitCheckItem()" class="btn-glass px-2.5 py-1 text-[10px]">+ Check</button>' +
                '<button type="button" onclick="resetPitChecklist()" class="btn-glass px-2.5 py-1 text-[10px]">Reset Checklist</button>' +
            '</div>';
    }

    if (type === 'captains') {
        const directives = hubState.cachedCaptainFeed.slice(0, 4);
        if (!directives.length) {
            return '<div class="glass-well p-4 text-center font-mono-tech text-xs text-emerald-300/60">No Captain directives posted yet.</div>';
        }
        return '<div class="space-y-2">' + directives.map((d) =>
            '<div class="glass-well p-2.5 font-mono-tech text-xs space-y-1">' +
                '<div class="text-[10px] neon-text font-bold">@' + escapeHtml(d.author_username) + ' (' + escapeHtml(d.author_role) + ')</div>' +
                '<div class="text-emerald-50">' + escapeHtml(d.body) + '</div>' +
            '</div>'
        ).join('') + '</div>';
    }

    if (type === 'scouting') {
        const recent = hubState.cachedScoutingLogs.slice(0, 4);
        if (!recent.length) {
            return '<div class="glass-well p-4 text-center font-mono-tech text-xs text-emerald-300/60">No match scouting logs recorded yet.</div>';
        }
        return '<div class="space-y-2">' + recent.map((r) =>
            '<div class="glass-well p-2.5 flex items-center justify-between font-mono-tech text-xs">' +
                '<span><strong class="text-white">M' + escapeHtml(r.match_number) + '</strong> &bull; <span class="neon-text">#' + escapeHtml(r.team_number) + '</span> (' + escapeHtml(r.alliance) + ')</span>' +
                '<span class="font-extrabold text-white">' + escapeHtml(r.total_points) + ' PTS</span>' +
            '</div>'
        ).join('') + '</div>';
    }

    // type === 'chat'
    const recentChat = hubState.cachedMessages.slice(-4);
    if (!recentChat.length) {
        return '<div class="glass-well p-4 text-center font-mono-tech text-xs text-emerald-300/60">No messages in ' + escapeHtml(hubState.activeChannel) + ' yet.</div>';
    }
    return '<div class="space-y-2">' + recentChat.map((m) =>
        '<div class="glass-well p-2.5 font-mono-tech text-xs">' +
            '<span class="neon-text font-bold">@' + escapeHtml(m.author_username) + ':</span> ' +
            '<span class="text-emerald-50">' + escapeHtml(m.body) + '</span>' +
        '</div>'
    ).join('') + '</div>';
}

function renderPitWidgets() {
    const grid = document.getElementById('pit-widgets-grid');
    if (!grid) return;

    const titles = {
        timer: '// MATCH & PIT TURNAROUND TIMER',
        batteries: '// BATTERY VOLTAGE & QUEUE BAY',
        checklist: '// PRE-MATCH ROBOT INSPECTION',
        captains: '// CAPTAIN STRATEGY ORDERS',
        scouting: '// LIVE MATCH SCOUTING FEED',
        chat: '// LIVE GROUP CHANNEL FEED (' + hubState.activeChannel + ')'
    };

    if (!hubState.pit.widgets.length) {
        grid.innerHTML = '<div class="col-span-full liquid-glass p-8 text-center font-mono-tech text-xs text-emerald-300/70">' +
            'No widgets on your Pit Layout. Click any <strong class="text-emerald-300">+ ADD WIDGET</strong> button above to build your pit display.' +
            '</div>';
        return;
    }

    grid.innerHTML = hubState.pit.widgets.map((w, idx) => {
        const spanClass = w.span === 12 ? 'md:col-span-2 lg:col-span-12' : 'md:col-span-1 lg:col-span-6';
        const controlsHtml = hubState.pit.kiosk
            ? ''
            : '<div class="flex items-center gap-1 font-mono-tech text-[10px]">' +
                '<button type="button" onclick="movePitWidget(' + idx + ', -1)" class="btn-glass px-2 py-1" title="Move Up/Left">&uarr;</button>' +
                '<button type="button" onclick="movePitWidget(' + idx + ', 1)" class="btn-glass px-2 py-1" title="Move Down/Right">&darr;</button>' +
                '<button type="button" onclick="togglePitWidgetSpan(' + idx + ')" class="btn-glass px-2 py-1" title="Toggle Half/Full Width">' + (w.span === 12 ? '1/2' : 'FULL') + '</button>' +
                '<button type="button" onclick="removePitWidget(' + idx + ')" class="btn-glass px-2 py-1 text-rose-300 border-rose-400/40" title="Remove Widget">&times;</button>' +
              '</div>';

        return '<div class="' + spanClass + ' liquid-glass p-4 sm:p-5 space-y-3">' +
            '<div class="flex items-center justify-between gap-2 border-b border-emerald-500/20 pb-2.5">' +
                '<h3 class="font-mono-tech text-xs sm:text-sm font-extrabold neon-text">' + escapeHtml(titles[w.type] || w.type.toUpperCase()) + '</h3>' +
                controlsHtml +
            '</div>' +
            renderPitWidgetBody(w.type) +
        '</div>';
    }).join('');
}

// ----------------------------------------------------------------------------
// 9. SHARED ENGINEERING NOTEBOOKS (DAILY WORK DOC VIEWER & EDITOR)
// ----------------------------------------------------------------------------
function todayIsoLocal() {
    const d = new Date();
    const y = d.getFullYear();
    const m = String(d.getMonth() + 1).padStart(2, '0');
    const day = String(d.getDate()).padStart(2, '0');
    return `${y}-${m}-${day}`;
}

async function loadNotebookEntries(showToast = false) {
    if (!hubState.user) {
        renderNotebooksList();
        return;
    }

    const params = new URLSearchParams();
    if (hubState.notebooks.category && hubState.notebooks.category !== 'ALL') {
        params.set('category', hubState.notebooks.category);
    }
    if (hubState.notebooks.search) {
        params.set('q', hubState.notebooks.search);
    }
    const qs = params.toString() ? `?${params.toString()}` : '';

    try {
        const res = await fetch('/api/notebooks' + qs, {
            headers: getAuthHeaders(false),
            credentials: 'same-origin'
        });
        if (res.status === 401) {
            logoutOperatorSession(true);
            return;
        }
        const contentType = res.headers.get('Content-Type') || '';
        const data = contentType.includes('application/json') ? ((await safeParseJson(res)) || {}) : null;
        if (!res.ok || !data) {
            showHubToast(data?.error || `Unable to load notebooks (HTTP ${res.status})`, true);
            return;
        }

        hubState.notebooks.entries = Array.isArray(data.entries) ? data.entries : [];
        if (hubState.notebooks.selectedId) {
            const stillExists = hubState.notebooks.entries.some((e) => e.id === hubState.notebooks.selectedId);
            if (!stillExists) hubState.notebooks.selectedId = hubState.notebooks.entries[0]?.id ?? null;
        } else if (hubState.notebooks.entries.length > 0) {
            hubState.notebooks.selectedId = hubState.notebooks.entries[0].id;
        }

        renderNotebooksList();
        if (hubState.notebooks.editingId === null && document.getElementById('notebook-editor-form')?.classList.contains('hidden')) {
            renderNotebookViewer();
        }
        if (showToast) showHubToast('Notebooks synced from D1');
    } catch {
        showHubToast('Offline: unable to reach /api/notebooks', true);
    }
}

function filterNotebooksByCategory(category) {
    hubState.notebooks.category = category || 'ALL';
    document.querySelectorAll('#notebook-category-filters [data-nb-cat]').forEach((btn) => {
        setButtonActiveNeon(btn, btn.getAttribute('data-nb-cat') === hubState.notebooks.category);
    });
    loadNotebookEntries(false);
}

function onNotebookSearchInput(value) {
    hubState.notebooks.search = String(value || '').trim();
    if (hubState.notebooks.searchTimer) clearTimeout(hubState.notebooks.searchTimer);
    hubState.notebooks.searchTimer = setTimeout(() => {
        loadNotebookEntries(false);
    }, 240);
}

function selectNotebookEntry(id) {
    hubState.notebooks.selectedId = Number(id);
    hubState.notebooks.editingId = null;
    hubState.notebooks.editingRevision = null;
    document.getElementById('notebook-editor-form')?.classList.add('hidden');
    document.getElementById('notebook-viewer-pane')?.classList.remove('hidden');
    renderNotebooksList();
    renderNotebookViewer();
}

function renderNotebooksList() {
    const listEl = document.getElementById('notebook-list');
    if (!listEl) return;

    if (!hubState.user) {
        listEl.innerHTML = '<div class="glass-well p-4 text-center font-mono-tech text-xs text-emerald-300/60">Sign in to view team notebook entries.</div>';
        return;
    }

    const entries = hubState.notebooks.entries || [];
    if (!entries.length) {
        listEl.innerHTML = '<div class="glass-well p-4 text-center font-mono-tech text-xs text-emerald-300/60">No entries match this filter. Click + New Entry to log today\'s work.</div>';
        return;
    }

    listEl.innerHTML = entries.map((e) => {
        const isSelected = Number(e.id) === Number(hubState.notebooks.selectedId);
        const borderCls = isSelected ? 'border-emerald-400/70 bg-emerald-500/10' : 'border-white/10 hover:border-emerald-400/35';
        const pinBadge = e.is_pinned
            ? '<span class="px-1.5 py-0.5 rounded bg-emerald-500/20 border border-emerald-400/50 text-[9px] font-bold neon-text">PIN</span>'
            : '';
        return '<button type="button" onclick="selectNotebookEntry(' + Number(e.id) + ')" class="w-full text-left glass-well p-3 border transition ' + borderCls + ' space-y-1">' +
            '<div class="flex items-center justify-between gap-2 font-mono-tech text-[10px] text-emerald-300/75">' +
                '<div class="flex items-center gap-1.5">' + pinBadge + '<span>' + escapeHtml(e.entry_date) + '</span><span>&bull;</span><span>' + escapeHtml(e.category) + '</span></div>' +
                '<span>r' + Number(e.revision || 1) + '</span>' +
            '</div>' +
            '<div class="text-xs sm:text-sm font-bold text-white truncate">' + escapeHtml(e.title) + '</div>' +
            '<div class="font-mono-tech text-[10px] text-emerald-200/60 truncate">By @' + escapeHtml(e.author_username) +
                (e.last_edited_by_username && e.last_edited_by_username !== e.author_username
                    ? ' &bull; edited by @' + escapeHtml(e.last_edited_by_username)
                    : '') +
            '</div>' +
        '</button>';
    }).join('');
}

function renderNotebookViewer() {
    const pane = document.getElementById('notebook-viewer-pane');
    if (!pane) return;

    const entry = (hubState.notebooks.entries || []).find((e) => Number(e.id) === Number(hubState.notebooks.selectedId));
    if (!entry) {
        pane.innerHTML = '<div class="glass-well p-8 text-center space-y-2">' +
            '<div class="font-mono-tech text-xs neon-text font-bold">// NO ENTRY SELECTED</div>' +
            '<p class="text-xs text-emerald-100/70">Select a notebook entry on the left to read it, or click <strong class="text-white">+ New Entry</strong> to record today\'s work.</p>' +
            '</div>';
        return;
    }

    const canPin = hubState.user && ['CAPTAIN', 'ADMIN'].includes(hubState.user.role);
    const canDelete = hubState.user && (hubState.user.role === 'ADMIN' ||
        String(entry.author_username || '').toLowerCase() === String(hubState.user.username || '').toLowerCase());

    const tagsHtml = Array.isArray(entry.tags) && entry.tags.length
        ? '<div class="flex flex-wrap gap-1.5">' + entry.tags.map((t) =>
            '<span class="px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-400/35 font-mono-tech text-[10px] text-emerald-200">#' + escapeHtml(t) + '</span>'
          ).join('') + '</div>'
        : '';

    pane.innerHTML = '<div class="space-y-4">' +
        '<div class="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3 border-b border-emerald-500/20 pb-3">' +
            '<div class="space-y-1.5 min-w-0">' +
                '<div class="flex flex-wrap items-center gap-2 font-mono-tech text-[11px] text-emerald-300/80">' +
                    (entry.is_pinned ? '<span class="px-1.5 py-0.5 rounded bg-emerald-500/20 border border-emerald-400/50 text-[9px] font-bold neon-text">PINNED</span>' : '') +
                    '<span>' + escapeHtml(entry.entry_date) + '</span>' +
                    '<span class="px-2 py-0.5 rounded bg-white/5 border border-white/10 text-[10px] text-white">' + escapeHtml(entry.category) + '</span>' +
                    '<span>Rev ' + Number(entry.revision || 1) + '</span>' +
                '</div>' +
                '<h3 class="text-lg sm:text-xl font-extrabold text-white break-words">' + escapeHtml(entry.title) + '</h3>' +
                '<div class="font-mono-tech text-[11px] text-emerald-200/65">Created by @' + escapeHtml(entry.author_username) +
                    ' &bull; Last edited by @' + escapeHtml(entry.last_edited_by_username) +
                    ' (' + escapeHtml(formatLocalTime(entry.updated_at)) + ')</div>' +
            '</div>' +
            '<div class="flex flex-wrap items-center gap-1.5 flex-shrink-0">' +
                '<button type="button" onclick="printCurrentNotebookDoc()" class="btn-glass px-3 py-1.5 text-xs">Print</button>' +
                '<button type="button" onclick="startEditNotebookEntry(' + Number(entry.id) + ')" class="btn-neon px-3 py-1.5 text-xs">Edit</button>' +
                (canPin ? '<button type="button" onclick="togglePinNotebookEntry(' + Number(entry.id) + ')" class="btn-glass px-3 py-1.5 text-xs">' + (entry.is_pinned ? 'Unpin' : 'Pin') + '</button>' : '') +
                (canDelete ? '<button type="button" onclick="deleteNotebookEntry(' + Number(entry.id) + ')" class="btn-glass px-3 py-1.5 text-xs text-rose-300 border-rose-400/40">Delete</button>' : '') +
            '</div>' +
        '</div>' +
        tagsHtml +
        '<div class="nb-doc-surface p-5 sm:p-7 rounded-xl border border-emerald-400/20 bg-[#0b110f] text-sm text-emerald-50/95 leading-relaxed break-words">' +
            (entry.body_format === 'html' && entry.body_html
                ? sanitizeDocHtmlClient(entry.body_html)
                : '<p class="whitespace-pre-wrap">' + escapeHtml(entry.body) + '</p>') +
        '</div>' +
    '</div>';
}

function sanitizeDocHtmlClient(rawHtml) {
    const parser = new DOMParser();
    const doc = parser.parseFromString(String(rawHtml || ''), 'text/html');
    const allowedTags = new Set(['P', 'BR', 'DIV', 'SPAN', 'B', 'STRONG', 'I', 'EM', 'U', 'S', 'STRIKE', 'H1', 'H2', 'H3', 'UL', 'OL', 'LI', 'BLOCKQUOTE', 'PRE', 'CODE', 'HR', 'A']);
    const walk = (node) => {
        Array.from(node.childNodes).forEach((child) => {
            if (child.nodeType === 1) {
                if (!allowedTags.has(child.tagName)) {
                    const text = doc.createTextNode(child.textContent || '');
                    child.replaceWith(text);
                    return;
                }
                Array.from(child.attributes).forEach((attr) => {
                    const name = attr.name.toLowerCase();
                    if (child.tagName === 'A' && name === 'href') {
                        if (!/^https?:\/\//i.test(attr.value) && !/^mailto:/i.test(attr.value)) {
                            child.removeAttribute('href');
                        } else {
                            child.setAttribute('target', '_blank');
                            child.setAttribute('rel', 'noopener noreferrer');
                        }
                    } else if (name === 'style') {
                        const safeDecls = [];
                        for (const part of attr.value.split(';')) {
                            const idx = part.indexOf(':');
                            if (idx === -1) continue;
                            const prop = part.slice(0, idx).trim().toLowerCase();
                            const val = part.slice(idx + 1).trim();
                            if (prop === 'text-align' && /^(left|center|right|justify)$/i.test(val)) {
                                safeDecls.push('text-align: ' + val.toLowerCase());
                            } else if ((prop === 'color' || prop === 'background-color') && /^(#[0-9a-f]{3,8}|rgba?\([0-9.,\s%]+\)|[a-z]{3,20})$/i.test(val)) {
                                safeDecls.push(prop + ': ' + val);
                            }
                        }
                        if (safeDecls.length) child.setAttribute('style', safeDecls.join('; '));
                        else child.removeAttribute('style');
                    } else if (child.tagName === 'A' && (name === 'target' || name === 'rel')) {
                        // Allowed only on anchor elements
                    } else {
                        child.removeAttribute(attr.name);
                    }
                });
                walk(child);
            } else if (child.nodeType === 8) {
                child.remove();
            }
        });
    };
    walk(doc.body);
    return doc.body.innerHTML;
}

function execDocCmd(cmd, value = null) {
    const editor = document.getElementById('notebook-doc-editor');
    if (!editor) return;
    editor.focus();
    try {
        document.execCommand(cmd, false, value);
    } catch {
        // Ignore unsupported browser commands
    }
    updateNotebookDocStats();
}

let savedDocRange = null;
document.addEventListener('selectionchange', () => {
    const ed = document.getElementById('notebook-doc-editor');
    const sel = window.getSelection?.();
    if (ed && sel && sel.rangeCount > 0 && ed.contains(sel.anchorNode)) {
        savedDocRange = sel.getRangeAt(0).cloneRange();
    }
});

function restoreDocSelection() {
    const ed = document.getElementById('notebook-doc-editor');
    if (!ed) return;
    ed.focus();
    if (savedDocRange) {
        const sel = window.getSelection?.();
        try { sel?.removeAllRanges(); sel?.addRange(savedDocRange); } catch {}
    }
}

function execDocBlock(tag) {
    restoreDocSelection();
    execDocCmd('formatBlock', tag);
}

async function insertDocLink() {
    const url = await openHubPromptModal({
        title: 'Insert Link',
        message: 'Enter a valid http:// or https:// URL:',
        placeholder: 'https://...',
        confirmLabel: 'Insert'
    });
    if (!url || !/^https?:\/\//i.test(url.trim())) {
        if (url) showHubToast('Links must start with http:// or https://', true);
        return;
    }
    restoreDocSelection();
    execDocCmd('createLink', url.trim());
}

function updateNotebookDocStats() {
    const editor = document.getElementById('notebook-doc-editor');
    const el = document.getElementById('notebook-doc-stats');
    if (!editor || !el) return;
    const text = (editor.innerText || '').trim();
    const words = text ? text.split(/\s+/).length : 0;
    el.textContent = words + (words === 1 ? ' word' : ' words') + ' · ' + text.length + ' chars';
}

function printCurrentNotebookDoc() {
    window.print();
}

function startNewNotebookEntry() {
    if (!hubState.user) {
        openAuthModalForSignIn();
        showHubToast('Please sign in first', true);
        return;
    }
    hubState.notebooks.editingId = null;
    hubState.notebooks.editingRevision = null;

    document.getElementById('notebook-editor-eyebrow').textContent = '// NEW GOOGLE-DOCS STYLE ENTRY';
    document.getElementById('notebook-editor-heading').textContent = 'Record Daily Work';
    document.getElementById('notebook-entry-date').value = todayIsoLocal();
    document.getElementById('notebook-entry-category').value =
        hubState.notebooks.category && hubState.notebooks.category !== 'ALL' ? hubState.notebooks.category : 'BUILD';
    document.getElementById('notebook-entry-title').value = '';
    document.getElementById('notebook-entry-tags').value = '';
    const docEditor = document.getElementById('notebook-doc-editor');
    if (docEditor) docEditor.innerHTML = '';
    updateNotebookDocStats();
    document.getElementById('notebook-editor-error')?.classList.add('hidden');

    document.getElementById('notebook-viewer-pane')?.classList.add('hidden');
    document.getElementById('notebook-editor-form')?.classList.remove('hidden');
    document.getElementById('notebook-entry-title')?.focus();
}

function startEditNotebookEntry(id) {
    const entry = (hubState.notebooks.entries || []).find((e) => Number(e.id) === Number(id));
    if (!entry) return;

    hubState.notebooks.editingId = entry.id;
    hubState.notebooks.editingRevision = Number(entry.revision || 1);

    document.getElementById('notebook-editor-eyebrow').textContent = '// EDITING DOC (REV ' + hubState.notebooks.editingRevision + ')';
    document.getElementById('notebook-editor-heading').textContent = entry.title;
    document.getElementById('notebook-entry-date').value = entry.entry_date;
    document.getElementById('notebook-entry-category').value = entry.category;
    document.getElementById('notebook-entry-title').value = entry.title;
    document.getElementById('notebook-entry-tags').value = Array.isArray(entry.tags) ? entry.tags.join(', ') : '';
    const docEditor = document.getElementById('notebook-doc-editor');
    if (docEditor) {
        docEditor.innerHTML = entry.body_format === 'html' && entry.body_html
            ? sanitizeDocHtmlClient(entry.body_html)
            : '<p>' + escapeHtml(entry.body || '').replace(/\n/g, '<br>') + '</p>';
    }
    updateNotebookDocStats();
    document.getElementById('notebook-editor-error')?.classList.add('hidden');

    document.getElementById('notebook-viewer-pane')?.classList.add('hidden');
    document.getElementById('notebook-editor-form')?.classList.remove('hidden');
    docEditor?.focus();
}

function cancelNotebookEdit() {
    hubState.notebooks.editingId = null;
    hubState.notebooks.editingRevision = null;
    document.getElementById('notebook-editor-form')?.classList.add('hidden');
    document.getElementById('notebook-viewer-pane')?.classList.remove('hidden');
    renderNotebookViewer();
}

async function saveNotebookEntry(event) {
    event.preventDefault();
    const errBox = document.getElementById('notebook-editor-error');
    const btn = document.getElementById('btn-save-notebook');
    if (errBox) errBox.classList.add('hidden');

    const docEditor = document.getElementById('notebook-doc-editor');
    const bodyHtml = docEditor ? docEditor.innerHTML.trim() : '';
    const bodyText = docEditor ? (docEditor.innerText || '').trim() : '';

    if (!bodyText) {
        if (errBox) {
            errBox.textContent = 'Document body cannot be empty.';
            errBox.classList.remove('hidden');
        }
        return;
    }

    const isEdit = hubState.notebooks.editingId !== null;
    const payload = {
        entry_date: document.getElementById('notebook-entry-date')?.value || todayIsoLocal(),
        category: document.getElementById('notebook-entry-category')?.value || 'GENERAL',
        title: String(document.getElementById('notebook-entry-title')?.value || '').trim(),
        tags: String(document.getElementById('notebook-entry-tags')?.value || '').trim(),
        body: bodyText,
        body_html: bodyHtml
    };
    if (isEdit) {
        payload.id = hubState.notebooks.editingId;
        payload.expected_revision = hubState.notebooks.editingRevision;
    }

    if (btn) btn.disabled = true;
    try {
        const res = await fetch('/api/notebooks', {
            method: isEdit ? 'PUT' : 'POST',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify(payload)
        });
        if (res.status === 401) {
            logoutOperatorSession(true);
            return;
        }
        const contentType = res.headers.get('Content-Type') || '';
        const data = contentType.includes('application/json') ? ((await safeParseJson(res)) || {}) : null;
        if (!res.ok) {
            if (errBox) {
                errBox.textContent = data?.error || `Failed to save entry (HTTP ${res.status}).`;
                errBox.classList.remove('hidden');
            }
            return;
        }

        hubState.notebooks.selectedId = data?.entry?.id ?? data?.id ?? hubState.notebooks.selectedId;
        hubState.notebooks.editingId = null;
        hubState.notebooks.editingRevision = null;
        document.getElementById('notebook-editor-form')?.classList.add('hidden');
        document.getElementById('notebook-viewer-pane')?.classList.remove('hidden');

        showHubToast(isEdit ? 'Notebook entry updated!' : 'Notebook entry saved!');
        await loadNotebookEntries(false);
    } catch {
        if (errBox) {
            errBox.textContent = 'Network error while saving entry.';
            errBox.classList.remove('hidden');
        }
    } finally {
        if (btn) btn.disabled = false;
    }
}

async function togglePinNotebookEntry(id) {
    const entry = (hubState.notebooks.entries || []).find((e) => Number(e.id) === Number(id));
    if (!entry) return;
    try {
        const res = await fetch('/api/notebooks', {
            method: 'PATCH',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify({ id: entry.id, is_pinned: !entry.is_pinned, expected_revision: entry.revision })
        });
        const data = (res.headers.get('Content-Type') || '').includes('application/json') ? ((await safeParseJson(res)) || {}) : null;
        if (!res.ok) {
            showHubToast(data?.error || 'Unable to update pin state.', true);
            return;
        }
        showHubToast(entry.is_pinned ? 'Entry unpinned' : 'Entry pinned');
        await loadNotebookEntries(false);
    } catch {
        showHubToast('Network error while pinning entry.', true);
    }
}

async function deleteNotebookEntry(id) {
    const okConfirm = await openHubConfirmModal({
        title: 'Delete Notebook Entry',
        message: 'Delete this notebook entry permanently?',
        confirmLabel: 'Delete',
        danger: true
    });
    if (!okConfirm) return;
    try {
        const res = await fetch('/api/notebooks?id=' + encodeURIComponent(id), {
            method: 'DELETE',
            headers: getAuthHeaders(false),
            credentials: 'same-origin'
        });
        const data = (res.headers.get('Content-Type') || '').includes('application/json') ? ((await safeParseJson(res)) || {}) : null;
        if (!res.ok) {
            showHubToast(data?.error || 'Unable to delete entry.', true);
            return;
        }
        if (Number(hubState.notebooks.selectedId) === Number(id)) {
            hubState.notebooks.selectedId = null;
        }
        showHubToast('Notebook entry deleted');
        await loadNotebookEntries(false);
    } catch {
        showHubToast('Network error while deleting entry.', true);
    }
}

// ----------------------------------------------------------------------------
// 10. PORTFOLIOS (GOOGLE SLIDES-LIKE DECK EDITOR & PRESENTER)
// ----------------------------------------------------------------------------
function defaultPortfolioSlide(layout = 'title-body') {
    return {
        id: 's_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6),
        layout,
        title: layout === 'title' ? 'FTC Engineering Portfolio' : 'New Slide',
        subtitle: layout === 'title' ? 'Team ' + (hubState.user?.group_id || '17034') + ' · 2026–2027 Season' : '',
        body: layout === 'title' ? '' : 'Highlight key design decision\nShare test metric or outcome',
        body2: '',
        imageUrl: '',
        bgColor: '#0b110f',
        accentColor: '#34d399',
        speakerNotes: ''
    };
}

function getActivePortfolioDeck() {
    return (hubState.portfolios.decks || []).find((d) => Number(d.id) === Number(hubState.portfolios.activeDeckId)) || null;
}

function getActivePortfolioSlide() {
    const deck = getActivePortfolioDeck();
    if (!deck || !Array.isArray(deck.slides) || !deck.slides.length) return null;
    const idx = Math.max(0, Math.min(deck.slides.length - 1, hubState.portfolios.activeSlideIdx));
    hubState.portfolios.activeSlideIdx = idx;
    return deck.slides[idx];
}

function isLightHex(hex) {
    const clean = String(hex || '').replace('#', '');
    if (clean.length !== 6) return false;
    const r = parseInt(clean.slice(0, 2), 16);
    const g = parseInt(clean.slice(2, 4), 16);
    const b = parseInt(clean.slice(4, 6), 16);
    return (r * 299 + g * 587 + b * 114) / 1000 > 160;
}

function renderBulletsHtml(raw, color) {
    const lines = String(raw || '').split('\n').map((l) => l.trim()).filter(Boolean);
    if (!lines.length) return '';
    return '<ul class="space-y-1.5 list-disc pl-5 text-left" style="color:' + color + ';">' +
        lines.map((l) => '<li>' + escapeHtml(l) + '</li>').join('') + '</ul>';
}

function renderSlideMarkup(slide, isThumb = false) {
    if (!slide) return '';
    const light = isLightHex(slide.bgColor);
    const fg = light ? '#0b110f' : '#f4f7f6';
    const subFg = light ? '#334155' : 'rgba(209,250,229,0.78)';
    const accent = slide.accentColor || '#34d399';
    const align = slide.align === 'center' ? 'text-center' : slide.align === 'right' ? 'text-right' : 'text-left';
    const sizeScale = slide.fontSize === 'compact' ? '0.88' : slide.fontSize === 'large' ? '1.16' : '1';
    const tSize = isThumb ? 'text-[8px]' : 'text-xl sm:text-3xl';
    const sSize = isThumb ? 'text-[6px]' : 'text-xs sm:text-sm';
    const bSize = isThumb ? 'text-[6px] leading-tight' : 'text-xs sm:text-base leading-relaxed';
    const footerHtml = !isThumb && slide.footer
        ? '<div class="mt-auto pt-2 font-mono-tech text-[10px] opacity-60 truncate" style="color:' + subFg + ';">' + escapeHtml(slide.footer) + '</div>'
        : '';
    const wrapStyle = isThumb ? '' : 'font-size:' + sizeScale + 'em;';

    if (slide.layout === 'title') {
        return '<div class="w-full h-full flex flex-col items-center justify-center ' + align + ' gap-2 sm:gap-3" style="' + wrapStyle + '">' +
            '<div class="w-12 sm:w-20 h-1 rounded-full" style="background:' + escapeHtml(accent) + ';"></div>' +
            '<h3 class="' + tSize + ' font-extrabold tracking-tight" style="color:' + fg + ';">' + escapeHtml(slide.title || 'Untitled Slide') + '</h3>' +
            (slide.subtitle ? '<p class="' + sSize + ' font-mono-tech" style="color:' + subFg + ';">' + escapeHtml(slide.subtitle) + '</p>' : '') +
            (slide.body ? '<div class="' + bSize + ' mt-1" style="color:' + subFg + ';">' + escapeHtml(slide.body) + '</div>' : '') +
            footerHtml +
        '</div>';
    }

    if (slide.layout === 'two-column') {
        return '<div class="w-full h-full flex flex-col gap-2 sm:gap-4 ' + align + '" style="' + wrapStyle + '">' +
            '<div>' +
                (slide.subtitle ? '<div class="' + sSize + ' font-mono-tech font-bold uppercase" style="color:' + escapeHtml(accent) + ';">' + escapeHtml(slide.subtitle) + '</div>' : '') +
                '<h3 class="' + (isThumb ? 'text-[7px]' : 'text-lg sm:text-2xl') + ' font-extrabold" style="color:' + fg + ';">' + escapeHtml(slide.title || '') + '</h3>' +
            '</div>' +
            '<div class="grid grid-cols-2 gap-3 sm:gap-6 flex-1 ' + bSize + '">' +
                '<div>' + renderBulletsHtml(slide.body, fg) + '</div>' +
                '<div class="border-l pl-3 sm:pl-5" style="border-color:' + escapeHtml(accent) + '44;">' + renderBulletsHtml(slide.body2, fg) + '</div>' +
            '</div>' +
            footerHtml +
        '</div>';
    }

    if (slide.layout === 'image-right') {
        const safeImg = /^https:\/\//i.test(slide.imageUrl || '') || /^data:image\/(png|jpeg|jpg|webp|gif);base64,/i.test(slide.imageUrl || '')
            ? slide.imageUrl : '';
        return '<div class="w-full h-full flex flex-col" style="' + wrapStyle + '">' +
            '<div class="grid grid-cols-12 gap-3 sm:gap-6 items-center flex-1">' +
                '<div class="col-span-7 flex flex-col gap-2 ' + align + '">' +
                    (slide.subtitle ? '<div class="' + sSize + ' font-mono-tech font-bold uppercase" style="color:' + escapeHtml(accent) + ';">' + escapeHtml(slide.subtitle) + '</div>' : '') +
                    '<h3 class="' + (isThumb ? 'text-[7px]' : 'text-lg sm:text-2xl') + ' font-extrabold" style="color:' + fg + ';">' + escapeHtml(slide.title || '') + '</h3>' +
                    '<div class="' + bSize + '">' + renderBulletsHtml(slide.body, fg) + '</div>' +
                '</div>' +
                '<div class="col-span-5 h-full flex items-center justify-center">' +
                    (safeImg
                        ? '<img src="' + escapeHtml(safeImg) + '" alt="Slide visual" class="max-h-full max-w-full rounded-lg object-contain border border-white/15">'
                        : '<div class="w-full aspect-square rounded-lg border border-dashed flex items-center justify-center font-mono-tech ' + (isThumb ? 'text-[5px]' : 'text-[11px]') + '" style="border-color:' + escapeHtml(accent) + '66;color:' + subFg + ';">Image URL</div>') +
                '</div>' +
            '</div>' +
            footerHtml +
        '</div>';
    }

    if (slide.layout === 'blank') {
        return '<div class="w-full h-full flex flex-col justify-center ' + align + ' ' + bSize + '" style="color:' + fg + ';' + wrapStyle + '">' +
            (slide.title ? '<h3 class="' + (isThumb ? 'text-[7px]' : 'text-lg sm:text-2xl') + ' font-extrabold mb-2">' + escapeHtml(slide.title) + '</h3>' : '') +
            '<div class="whitespace-pre-wrap">' + escapeHtml(slide.body || '') + '</div>' +
            footerHtml +
        '</div>';
    }

    // Default: title-body
    return '<div class="w-full h-full flex flex-col gap-2 sm:gap-4 ' + align + '" style="' + wrapStyle + '">' +
        '<div class="border-l-2 sm:border-l-4 pl-2 sm:pl-4" style="border-color:' + escapeHtml(accent) + ';">' +
            (slide.subtitle ? '<div class="' + sSize + ' font-mono-tech font-bold uppercase" style="color:' + escapeHtml(accent) + ';">' + escapeHtml(slide.subtitle) + '</div>' : '') +
            '<h3 class="' + (isThumb ? 'text-[7px]' : 'text-lg sm:text-2xl') + ' font-extrabold" style="color:' + fg + ';">' + escapeHtml(slide.title || '') + '</h3>' +
        '</div>' +
        '<div class="flex-1 ' + bSize + '">' + renderBulletsHtml(slide.body, fg) + '</div>' +
        footerHtml +
    '</div>';
}

async function loadPortfolioDecks(showToast = false) {
    if (!hubState.user) return;
    try {
        const res = await fetch('/api/portfolios', {
            headers: getAuthHeaders(false),
            credentials: 'same-origin'
        });
        if (res.status === 401) {
            logoutOperatorSession(true);
            return;
        }
        const data = (res.headers.get('Content-Type') || '').includes('application/json') ? ((await safeParseJson(res)) || {}) : null;
        if (!res.ok || !data) {
            showHubToast(data?.error || `Unable to load portfolios (HTTP ${res.status})`, true);
            return;
        }
        hubState.portfolios.decks = Array.isArray(data.decks) ? data.decks : [];
        if (hubState.portfolios.decks.length) {
            const exists = hubState.portfolios.decks.some((d) => Number(d.id) === Number(hubState.portfolios.activeDeckId));
            if (!exists) {
                hubState.portfolios.activeDeckId = hubState.portfolios.decks[0].id;
                hubState.portfolios.activeSlideIdx = 0;
            }
        } else {
            hubState.portfolios.activeDeckId = null;
            hubState.portfolios.activeSlideIdx = 0;
        }
        hubState.portfolios.dirty = false;
        renderPortfolioStudio();
        if (showToast) showHubToast('Portfolios synced from D1');
    } catch {
        showHubToast('Offline: unable to reach /api/portfolios', true);
    }
}

async function createNewPortfolioDeck() {
    if (!hubState.user) {
        openAuthModalForSignIn();
        showHubToast('Please sign in first', true);
        return;
    }
    const slides = [
        defaultPortfolioSlide('title'),
        {
            ...defaultPortfolioSlide('title-body'),
            title: 'Engineering Summary',
            subtitle: 'Design & Iterations',
            body: 'Goal: Fast, repeatable autonomous & TeleOp scoring\nApproach: Iterative CAD + weekly cycle testing'
        }
    ];
    try {
        const res = await fetch('/api/portfolios', {
            method: 'POST',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify({ title: 'Team ' + hubState.user.group_id + ' Portfolio', slides })
        });
        const data = (res.headers.get('Content-Type') || '').includes('application/json') ? ((await safeParseJson(res)) || {}) : null;
        if (!res.ok || !data?.deck) {
            showHubToast(data?.error || 'Could not create portfolio deck.', true);
            return;
        }
        hubState.portfolios.decks.unshift(data.deck);
        hubState.portfolios.activeDeckId = data.deck.id;
        hubState.portfolios.activeSlideIdx = 0;
        hubState.portfolios.dirty = false;
        renderPortfolioStudio();
        showHubToast('New portfolio deck created!');
    } catch {
        showHubToast('Network error creating deck.', true);
    }
}

async function selectPortfolioDeck(deckId) {
    if (!deckId) return;
    if (hubState.portfolios.dirty && Number(deckId) !== Number(hubState.portfolios.activeDeckId)) {
        const okSwitch = await openHubConfirmModal({
            title: 'Unsaved Changes',
            message: 'Discard unsaved changes to the current slide deck?',
            confirmLabel: 'Discard & Switch',
            danger: true
        });
        if (!okSwitch) {
            const sel = document.getElementById('portfolio-deck-select');
            if (sel) sel.value = String(hubState.portfolios.activeDeckId || '');
            return;
        }
    }
    hubState.portfolios.activeDeckId = Number(deckId);
    hubState.portfolios.activeSlideIdx = 0;
    hubState.portfolios.undoStack = [];
    hubState.portfolios.redoStack = [];
    hubState.portfolios.dirty = false;
    renderPortfolioStudio();
}

function onPortfolioTitleInput(value) {
    const deck = getActivePortfolioDeck();
    if (!deck) return;
    deck.title = String(value || '').slice(0, 120);
    hubState.portfolios.dirty = true;
    const revEl = document.getElementById('portfolio-deck-rev');
    if (revEl) revEl.textContent = 'Rev ' + (deck.revision || 1) + ' • Unsaved';
}

function selectPortfolioSlide(idx) {
    const deck = getActivePortfolioDeck();
    if (!deck) return;
    hubState.portfolios.activeSlideIdx = Math.max(0, Math.min(deck.slides.length - 1, idx));
    renderPortfolioStudio();
}

function addPortfolioSlide() {
    const deck = getActivePortfolioDeck();
    if (!deck) { createNewPortfolioDeck(); return; }
    if (deck.slides.length >= 50) { showHubToast('Maximum 50 slides per deck.', true); return; }
    pushPortfolioUndo();
    const next = defaultPortfolioSlide('title-body');
    deck.slides.splice(hubState.portfolios.activeSlideIdx + 1, 0, next);
    hubState.portfolios.activeSlideIdx++;
    hubState.portfolios.dirty = true;
    renderPortfolioStudio();
}

function duplicatePortfolioSlide() {
    const deck = getActivePortfolioDeck();
    const slide = getActivePortfolioSlide();
    if (!deck || !slide || deck.slides.length >= 50) return;
    pushPortfolioUndo();
    const copy = { ...slide, id: 's_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6) };
    deck.slides.splice(hubState.portfolios.activeSlideIdx + 1, 0, copy);
    hubState.portfolios.activeSlideIdx++;
    hubState.portfolios.dirty = true;
    renderPortfolioStudio();
}

function movePortfolioSlide(delta) {
    const deck = getActivePortfolioDeck();
    if (!deck) return;
    const i = hubState.portfolios.activeSlideIdx;
    const j = i + delta;
    if (j < 0 || j >= deck.slides.length) return;
    pushPortfolioUndo();
    [deck.slides[i], deck.slides[j]] = [deck.slides[j], deck.slides[i]];
    hubState.portfolios.activeSlideIdx = j;
    hubState.portfolios.dirty = true;
    renderPortfolioStudio();
}

function deletePortfolioSlide() {
    const deck = getActivePortfolioDeck();
    if (!deck) return;
    if (deck.slides.length <= 1) { showHubToast('A deck needs at least 1 slide.', true); return; }
    pushPortfolioUndo();
    deck.slides.splice(hubState.portfolios.activeSlideIdx, 1);
    hubState.portfolios.activeSlideIdx = Math.max(0, hubState.portfolios.activeSlideIdx - 1);
    hubState.portfolios.dirty = true;
    renderPortfolioStudio();
}

function updateActiveSlideField(field, value) {
    const slide = getActivePortfolioSlide();
    if (!slide) return;
    slide[field] = value;
    hubState.portfolios.dirty = true;

    const canvas = document.getElementById('portfolio-canvas');
    if (canvas) {
        canvas.style.background = slide.bgColor || '#0b110f';
        canvas.innerHTML = renderSlideMarkup(slide, false);
    }
    const deck = getActivePortfolioDeck();
    const revEl = document.getElementById('portfolio-deck-rev');
    if (revEl && deck) revEl.textContent = 'Rev ' + (deck.revision || 1) + ' • Unsaved';

    // Update active thumbnail & conditional inspector fields
    document.getElementById('slide-body2-wrap')?.classList.toggle('hidden', slide.layout !== 'two-column');
    document.getElementById('slide-image-wrap')?.classList.toggle('hidden', slide.layout !== 'image-right');
    renderPortfolioFilmstrip();
}

function renderPortfolioFilmstrip() {
    const strip = document.getElementById('portfolio-filmstrip');
    const deck = getActivePortfolioDeck();
    const countEl = document.getElementById('portfolio-slide-count');
    if (countEl) countEl.textContent = String(deck ? deck.slides.length : 0);
    if (!strip) return;
    if (!deck || !deck.slides.length) {
        strip.innerHTML = '<div class="glass-well p-3 text-center font-mono-tech text-[10px] text-emerald-300/60">No slides</div>';
        return;
    }
    strip.innerHTML = deck.slides.map((s, idx) => {
        const active = idx === hubState.portfolios.activeSlideIdx;
        const ring = active ? 'border-emerald-400 ring-1 ring-emerald-400/60' : 'border-white/15 hover:border-emerald-400/40';
        return '<button type="button" onclick="selectPortfolioSlide(' + idx + ')" class="flex-shrink-0 w-28 lg:w-full text-left group">' +
            '<div class="aspect-video w-full rounded-md overflow-hidden border ' + ring + ' p-1.5 relative" style="background:' + escapeHtml(s.bgColor || '#0b110f') + ';">' +
                '<span class="absolute top-0.5 left-1 font-mono-tech text-[8px] opacity-60" style="color:' + (isLightHex(s.bgColor) ? '#0b110f' : '#fff') + ';">' + (idx + 1) + '</span>' +
                renderSlideMarkup(s, true) +
            '</div>' +
        '</button>';
    }).join('');
}

function renderPortfolioStudio() {
    const select = document.getElementById('portfolio-deck-select');
    const decks = hubState.portfolios.decks || [];
    if (select) {
        select.innerHTML = decks.length
            ? decks.map((d) => '<option value="' + Number(d.id) + '"' + (Number(d.id) === Number(hubState.portfolios.activeDeckId) ? ' selected' : '') + '>' + escapeHtml(d.title) + ' (' + (d.slides?.length || 0) + ')</option>').join('')
            : '<option value="">No decks yet</option>';
    }

    const deck = getActivePortfolioDeck();
    const slide = getActivePortfolioSlide();
    const titleInput = document.getElementById('portfolio-deck-title');
    const revEl = document.getElementById('portfolio-deck-rev');
    if (titleInput) titleInput.value = deck ? deck.title : '';
    if (revEl) revEl.textContent = deck ? ('Rev ' + (deck.revision || 1) + (hubState.portfolios.dirty ? ' • Unsaved' : ' • Saved')) : '';

    renderPortfolioFilmstrip();

    const canvas = document.getElementById('portfolio-canvas');
    if (canvas) {
        if (slide) {
            canvas.style.background = slide.bgColor || '#0b110f';
            canvas.innerHTML = renderSlideMarkup(slide, false);
        } else {
            canvas.style.background = '#0b110f';
            canvas.innerHTML = '<div class="text-center font-mono-tech text-xs text-emerald-300/70">Click <strong>+ New Deck</strong> to start your engineering portfolio slideshow.</div>';
        }
    }

    document.getElementById('slide-layout-select').value = slide ? slide.layout : 'title-body';
    document.getElementById('slide-accent-input').value = slide ? (slide.accentColor || '#34d399') : '#34d399';
    document.getElementById('slide-title-input').value = slide ? (slide.title || '') : '';
    document.getElementById('slide-subtitle-input').value = slide ? (slide.subtitle || '') : '';
    document.getElementById('slide-body-input').value = slide ? (slide.body || '') : '';
    document.getElementById('slide-body2-input').value = slide ? (slide.body2 || '') : '';
    document.getElementById('slide-image-input').value = slide ? (slide.imageUrl || '') : '';
    document.getElementById('portfolio-speaker-notes').value = slide ? (slide.speakerNotes || '') : '';

    document.getElementById('slide-body2-wrap')?.classList.toggle('hidden', !slide || slide.layout !== 'two-column');
    document.getElementById('slide-image-wrap')?.classList.toggle('hidden', !slide || slide.layout !== 'image-right');
    const al = document.getElementById('slide-align-select'); if (al) al.value = slide ? (slide.align || (slide.layout === 'title' ? 'center' : 'left')) : 'left';
    const sz = document.getElementById('slide-size-select'); if (sz) sz.value = slide ? (slide.fontSize || 'normal') : 'normal';
    const tr = document.getElementById('slide-transition-select'); if (tr) tr.value = slide ? (slide.transition || 'fade') : 'fade';
    const ft = document.getElementById('slide-footer-input'); if (ft) ft.value = slide ? (slide.footer || '') : '';
}

function pushPortfolioUndo() {
    const deck = getActivePortfolioDeck();
    if (!deck) return;
    hubState.portfolios.undoStack.push(JSON.stringify(deck.slides));
    if (hubState.portfolios.undoStack.length > 30) hubState.portfolios.undoStack.shift();
    hubState.portfolios.redoStack = [];
}

function portfolioUndo() {
    const deck = getActivePortfolioDeck();
    if (!deck || !hubState.portfolios.undoStack.length) { showHubToast('Nothing to undo.', true); return; }
    hubState.portfolios.redoStack.push(JSON.stringify(deck.slides));
    deck.slides = JSON.parse(hubState.portfolios.undoStack.pop());
    hubState.portfolios.activeSlideIdx = Math.min(hubState.portfolios.activeSlideIdx, deck.slides.length - 1);
    hubState.portfolios.dirty = true;
    renderPortfolioStudio();
}

function portfolioRedo() {
    const deck = getActivePortfolioDeck();
    if (!deck || !hubState.portfolios.redoStack.length) { showHubToast('Nothing to redo.', true); return; }
    hubState.portfolios.undoStack.push(JSON.stringify(deck.slides));
    deck.slides = JSON.parse(hubState.portfolios.redoStack.pop());
    hubState.portfolios.activeSlideIdx = Math.min(hubState.portfolios.activeSlideIdx, deck.slides.length - 1);
    hubState.portfolios.dirty = true;
    renderPortfolioStudio();
}

function addPortfolioTemplateSlide(template) {
    if (!template) return;
    const deck = getActivePortfolioDeck();
    if (!deck) { createNewPortfolioDeck(); return; }
    if (deck.slides.length >= 50) { showHubToast('Maximum 50 slides per deck.', true); return; }
    pushPortfolioUndo();
    const map = {
        cover: { ...defaultPortfolioSlide('title'), title: 'Team ' + (hubState.user?.group_id || '17034'), subtitle: 'FTC Engineering Portfolio · 2026–2027', bgColor: '#052e1c', align: 'center' },
        'problem-solution': { ...defaultPortfolioSlide('two-column'), title: 'Problem → Solution', subtitle: 'Engineering Iteration', body: 'Problem: Cycle time averaged 8.2s\nJamming occurred on angled pickup\nHigh driver workload', body2: 'Solution: Dual compliant roller intake\nReduced cycle time to 3.4s\nAdded auto-centering guides' },
        'design-matrix': { ...defaultPortfolioSlide('two-column'), title: 'Design Decision Matrix', subtitle: 'Trade-off Analysis', body: 'Option A: Claw (6/10)\nLight weight\nSlower alignment required', body2: 'Option B: Roller Intake (9/10)\nTouch-and-go pickup\nFaster cycle speed', bgColor: '#0f172a' },
        metrics: { ...defaultPortfolioSlide('title-body'), title: 'Season Metrics & Testing', subtitle: 'Verified Performance', body: 'Autonomous Consistency: 92% (11/12 runs)\nAverage TeleOp Score: 96 pts\nFastest Pit Battery Swap: 18 sec', bgColor: '#18181b', fontSize: 'large' },
        outreach: { ...defaultPortfolioSlide('image-right'), title: 'Community & Outreach', subtitle: 'Connect / Inspire Award', body: 'Hosted 3 STEM workshops (140+ students)\nPublished open-source scouting hub\nMentored 2 rookie FTC teams', bgColor: '#1e1b4b' },
        blank: defaultPortfolioSlide('blank')
    };
    const next = map[template] || defaultPortfolioSlide('title-body');
    deck.slides.splice(hubState.portfolios.activeSlideIdx + 1, 0, next);
    hubState.portfolios.activeSlideIdx++;
    hubState.portfolios.dirty = true;
    renderPortfolioStudio();
    showHubToast('Added template slide: ' + template);
}

async function handlePortfolioImageUpload(file) {
    if (!file || !getActivePortfolioSlide()) return;
    if (!file.type.startsWith('image/')) { showHubToast('Select an image file.', true); return; }
    try {
        const imgUrl = URL.createObjectURL(file);
        const img = new Image();
        await new Promise((res, rej) => { img.onload = res; img.onerror = rej; img.src = imgUrl; });
        const maxW = 960;
        const scale = Math.min(1, maxW / Math.max(1, img.width));
        const canvas = document.createElement('canvas');
        canvas.width = Math.max(1, Math.round(img.width * scale));
        canvas.height = Math.max(1, Math.round(img.height * scale));
        canvas.getContext('2d').drawImage(img, 0, 0, canvas.width, canvas.height);
        URL.revokeObjectURL(imgUrl);
        let dataUrl = canvas.toDataURL('image/jpeg', 0.8);
        if (dataUrl.length > 115000) dataUrl = canvas.toDataURL('image/jpeg', 0.55);
        if (dataUrl.length > 119000) { showHubToast('Image is still too large after compression — use a smaller image or HTTPS link.', true); return; }
        pushPortfolioUndo();
        const inp = document.getElementById('slide-image-input');
        if (inp) inp.value = dataUrl;
        updateActiveSlideField('imageUrl', dataUrl);
        showHubToast('Slide image embedded!');
    } catch {
        showHubToast('Could not process image file.', true);
    }
}

function exportPortfolioJson() {
    const deck = getActivePortfolioDeck();
    if (!deck) { showHubToast('No active deck to export.', true); return; }
    const blob = new Blob([JSON.stringify({ title: deck.title, slides: deck.slides }, null, 2)], { type: 'application/json' });
    downloadBlobFile(blob, String(deck.title || 'portfolio').toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 40) + '.json');
}

async function importPortfolioJson(file) {
    if (!file || !hubState.user) return;
    try {
        const parsed = JSON.parse(await file.text());
        if (!parsed || !Array.isArray(parsed.slides) || !parsed.slides.length) {
            showHubToast('Invalid portfolio JSON file.', true);
            return;
        }
        const res = await fetch('/api/portfolios', {
            method: 'POST',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify({ title: String(parsed.title || file.name).slice(0, 120), slides: parsed.slides.slice(0, 50) })
        });
        const data = (res.headers.get('Content-Type') || '').includes('application/json') ? ((await safeParseJson(res)) || {}) : null;
        if (!res.ok || !data?.deck) { showHubToast(data?.error || 'Import failed.', true); return; }
        hubState.portfolios.decks.unshift(data.deck);
        hubState.portfolios.activeDeckId = data.deck.id;
        hubState.portfolios.activeSlideIdx = 0;
        renderPortfolioStudio();
        showHubToast('Portfolio imported!');
    } catch {
        showHubToast('Could not parse portfolio JSON.', true);
    }
}

async function saveCurrentPortfolioDeck() {
    const deck = getActivePortfolioDeck();
    if (!deck) return;
    const btn = document.getElementById('btn-save-portfolio');
    if (btn) btn.disabled = true;
    try {
        const res = await fetch('/api/portfolios', {
            method: 'PUT',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify({
                id: deck.id,
                title: deck.title,
                slides: deck.slides,
                expected_revision: deck.revision
            })
        });
        const data = (res.headers.get('Content-Type') || '').includes('application/json') ? ((await safeParseJson(res)) || {}) : null;
        if (!res.ok || !data?.deck) {
            showHubToast(data?.error || `Save failed (HTTP ${res.status})`, true);
            return;
        }
        const idx = hubState.portfolios.decks.findIndex((d) => Number(d.id) === Number(deck.id));
        if (idx !== -1) hubState.portfolios.decks[idx] = data.deck;
        hubState.portfolios.dirty = false;
        renderPortfolioStudio();
        showHubToast('Portfolio saved (Rev ' + data.deck.revision + ')');
    } catch {
        showHubToast('Network error saving portfolio.', true);
    } finally {
        if (btn) btn.disabled = false;
    }
}

async function deleteCurrentPortfolioDeck() {
    const deck = getActivePortfolioDeck();
    if (!deck) return;
    const okConfirm = await openHubConfirmModal({
        title: 'Delete Portfolio Deck',
        message: 'Delete portfolio deck "' + deck.title + '" permanently?',
        confirmLabel: 'Delete',
        danger: true
    });
    if (!okConfirm) return;
    try {
        const res = await fetch('/api/portfolios?id=' + encodeURIComponent(deck.id), {
            method: 'DELETE',
            headers: getAuthHeaders(false),
            credentials: 'same-origin'
        });
        const data = (res.headers.get('Content-Type') || '').includes('application/json') ? ((await safeParseJson(res)) || {}) : null;
        if (!res.ok) {
            showHubToast(data?.error || 'Could not delete deck.', true);
            return;
        }
        showHubToast('Portfolio deck deleted');
        await loadPortfolioDecks(false);
    } catch {
        showHubToast('Network error deleting deck.', true);
    }
}

function openPortfolioPresenter() {
    const deck = getActivePortfolioDeck();
    if (!deck || !deck.slides.length) return;
    hubState.portfolios.presenterOpen = true;
    hubState.portfolios.presenterStartedAt = Date.now();
    if (hubState.portfolios.presenterTimer) clearInterval(hubState.portfolios.presenterTimer);
    hubState.portfolios.presenterTimer = setInterval(() => {
        const el = document.getElementById('portfolio-presenter-timer');
        if (!el) return;
        const sec = Math.floor((Date.now() - hubState.portfolios.presenterStartedAt) / 1000);
        el.textContent = String(Math.floor(sec / 60)).padStart(2, '0') + ':' + String(sec % 60).padStart(2, '0');
    }, 1000);
    document.getElementById('portfolio-presenter-modal')?.classList.remove('hidden');
    renderPresenterSlide();
}

function closePortfolioPresenter() {
    hubState.portfolios.presenterOpen = false;
    if (hubState.portfolios.presenterTimer) clearInterval(hubState.portfolios.presenterTimer);
    hubState.portfolios.presenterTimer = null;
    if (document.fullscreenElement) document.exitFullscreen?.().catch(() => {});
    document.getElementById('portfolio-presenter-modal')?.classList.add('hidden');
    renderPortfolioStudio();
}

function togglePresenterFullscreen() {
    const el = document.getElementById('portfolio-presenter-modal');
    if (!el) return;
    if (document.fullscreenElement) document.exitFullscreen?.().catch(() => {});
    else el.requestFullscreen?.().catch(() => {});
}

function stepPresenterSlide(delta) {
    const deck = getActivePortfolioDeck();
    if (!deck) return;
    const next = hubState.portfolios.activeSlideIdx + delta;
    if (next >= 0 && next < deck.slides.length) {
        hubState.portfolios.activeSlideIdx = next;
        renderPresenterSlide();
    }
}

function renderPresenterSlide() {
    const deck = getActivePortfolioDeck();
    const slide = getActivePortfolioSlide();
    if (!deck || !slide) return;
    const stage = document.getElementById('portfolio-presenter-stage');
    if (stage) {
        stage.style.background = slide.bgColor || '#0b110f';
        stage.classList.remove('slide-transition-fade', 'slide-transition-slide');
        void stage.offsetWidth;
        if (slide.transition === 'fade') stage.classList.add('slide-transition-fade');
        else if (slide.transition === 'slide') stage.classList.add('slide-transition-slide');
        stage.innerHTML = renderSlideMarkup(slide, false);
    }
    const counter = document.getElementById('portfolio-presenter-counter');
    if (counter) counter.textContent = (hubState.portfolios.activeSlideIdx + 1) + ' / ' + deck.slides.length;
    const notes = document.getElementById('portfolio-presenter-notes');
    if (notes) notes.textContent = slide.speakerNotes || '';
}

document.addEventListener('keydown', (e) => {
    const tag = (document.activeElement?.tagName || '').toLowerCase();
    const isTyping = tag === 'input' || tag === 'textarea' || tag === 'select' || document.activeElement?.isContentEditable;
    if (hubState.portfolios.presenterOpen) {
        if (e.key === 'ArrowRight' || e.key === ' ') { e.preventDefault(); stepPresenterSlide(1); }
        else if (e.key === 'ArrowLeft') { e.preventDefault(); stepPresenterSlide(-1); }
        else if (e.key === 'Escape') closePortfolioPresenter();
        return;
    }
    if (hubState.activeTab === 'portfolios' && (e.ctrlKey || e.metaKey)) {
        if (e.key.toLowerCase() === 's') { e.preventDefault(); saveCurrentPortfolioDeck(); }
        else if (!isTyping && e.key.toLowerCase() === 'd') { e.preventDefault(); duplicatePortfolioSlide(); }
        else if (!isTyping && e.key.toLowerCase() === 'z') { e.preventDefault(); e.shiftKey ? portfolioRedo() : portfolioUndo(); }
    }
});

function exportPortfolioPdf() {
    const deck = getActivePortfolioDeck();
    if (!deck || !Array.isArray(deck.slides) || !deck.slides.length) {
        showHubToast('Create or select a portfolio deck first.', true);
        return;
    }

    const slidesHtml = deck.slides.map((s, idx) => {
        const bg = /^#[0-9a-f]{3,8}$/i.test(s.bgColor || '') ? s.bgColor : '#0b110f';
        const light = isLightHex(bg);
        const fg = light ? '#0b110f' : '#f4f7f6';
        return '<section class="slide" style="background:' + bg + ';color:' + fg + ';">' +
            '<div class="slide-inner">' + renderSlideMarkup(s, false) + '</div>' +
            '<div class="slide-num">' + (idx + 1) + ' / ' + deck.slides.length + '</div>' +
        '</section>';
    }).join('');

    const html = '<!DOCTYPE html><html><head><meta charset="UTF-8"><title>' + escapeHtml(deck.title) + '</title>' +
        '<style>' +
        '@page { size: 13.333in 7.5in landscape; margin: 0; }' +
        '* { box-sizing: border-box; -webkit-print-color-adjust: exact !important; print-color-adjust: exact !important; }' +
        'html, body { margin: 0; padding: 0; background: #000; font-family: Inter, system-ui, -apple-system, sans-serif; }' +
        '.slide { position: relative; width: 13.333in; height: 7.5in; padding: 0.75in 0.9in; display: flex; flex-direction: column; justify-content: center; page-break-after: always; break-after: page; overflow: hidden; }' +
        '.slide:last-child { page-break-after: auto; break-after: auto; }' +
        '.slide-inner { width: 100%; height: 100%; display: flex; flex-direction: column; justify-content: center; }' +
        '.slide-inner h3 { font-size: 2.3rem; font-weight: 800; margin: 0 0 0.5rem; }' +
        '.slide-inner p { font-size: 1.15rem; margin: 0.25rem 0; }' +
        '.slide-inner ul { font-size: 1.2rem; line-height: 1.65; margin: 0.5rem 0; padding-left: 1.5rem; }' +
        '.slide-inner .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 2rem; }' +
        '.slide-inner img { max-height: 4.5in; max-width: 100%; border-radius: 10px; object-fit: contain; }' +
        '.slide-num { position: absolute; bottom: 0.3in; right: 0.5in; font-family: monospace; font-size: 0.85rem; opacity: 0.6; }' +
        '.flex { display: flex; } .flex-col { flex-direction: column; } .items-center { align-items: center; } .justify-center { justify-content: center; } .text-center { text-align: center; } .gap-2 { gap: 0.5rem; } .gap-3 { gap: 0.75rem; } .gap-4 { gap: 1rem; } .flex-1 { flex: 1; } .w-full { width: 100%; } .h-full { height: 100%; } .border-l { border-left: 2px solid rgba(255,255,255,0.2); } .border-l-4 { border-left: 5px solid #34d399; } .pl-4 { padding-left: 1rem; } .pl-5 { padding-left: 1.25rem; } .uppercase { text-transform: uppercase; } .font-bold { font-weight: 700; } .font-extrabold { font-weight: 800; } .font-mono-tech { font-family: ui-monospace, Menlo, monospace; } .whitespace-pre-wrap { white-space: pre-wrap; }' +
        '</style></head><body>' + slidesHtml +
        '<script>window.addEventListener("load", function(){ setTimeout(function(){ window.print(); }, 250); });<\/script>' +
        '</body></html>';

    const win = window.open('', '_blank', 'width=1100,height=680');
    if (!win) {
        showHubToast('Allow pop-ups to export the portfolio PDF.', true);
        return;
    }
    win.document.open();
    win.document.write(html);
    win.document.close();
}

// ----------------------------------------------------------------------------
// 11. REQUISITION SHEET & BUDGET LEDGER
// ----------------------------------------------------------------------------
function formatUsd(cents) {
    const n = Number(cents || 0) / 100;
    return '$' + n.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

function updateReqPreviewTotal() {
    const qty = Math.max(1, parseInt(document.getElementById('req-qty')?.value || '1', 10) || 1);
    const unit = Math.max(0, Number(document.getElementById('req-unit-price')?.value || 0) || 0);
    const ship = Math.max(0, Number(document.getElementById('req-shipping')?.value || 0) || 0);
    const el = document.getElementById('req-preview-total');
    if (el) el.textContent = formatUsd(qty * Math.round(unit * 100) + Math.round(ship * 100));
}

async function loadRequisitions(showToast = false) {
    if (!hubState.user) return;
    const st = hubState.requisitions.statusFilter || 'ALL';
    const qs = st !== 'ALL' ? '?status=' + encodeURIComponent(st) : '';
    try {
        const res = await fetch('/api/requisitions' + qs, {
            headers: getAuthHeaders(false),
            credentials: 'same-origin'
        });
        if (res.status === 401) { logoutOperatorSession(true); return; }
        const data = (res.headers.get('Content-Type') || '').includes('application/json') ? ((await safeParseJson(res)) || {}) : null;
        if (!res.ok || !data) {
            showHubToast(data?.error || `Unable to load requisitions (HTTP ${res.status})`, true);
            return;
        }
        hubState.requisitions.items = Array.isArray(data.items) ? data.items : [];
        hubState.requisitions.summary = data.summary || {};
        renderRequisitionsUI();
        if (showToast) showHubToast('Requisitions synced from D1');
    } catch {
        showHubToast('Offline: unable to reach /api/requisitions', true);
    }
}

function filterRequisitions(status) {
    hubState.requisitions.statusFilter = status || 'ALL';
    document.querySelectorAll('#req-status-filters [data-req-st]').forEach((btn) => {
        setButtonActiveNeon(btn, btn.getAttribute('data-req-st') === hubState.requisitions.statusFilter);
    });
    loadRequisitions(false);
}

function openNewRequisitionForm() {
    if (!hubState.user) {
        openAuthModalForSignIn();
        showHubToast('Please sign in first', true);
        return;
    }
    hubState.requisitions.editingId = null;
    document.getElementById('req-form-title').textContent = '// NEW PART REQUEST';
    document.getElementById('req-form-error')?.classList.add('hidden');
    document.getElementById('req-item-name').value = '';
    document.getElementById('req-vendor').value = '';
    document.getElementById('req-sku').value = '';
    document.getElementById('req-vendor-url').value = '';
    document.getElementById('req-subsystem').value = 'GENERAL';
    const _newStSel = document.getElementById('req-status-select');
    const _isLead = hubState.user && ['CAPTAIN', 'ADMIN'].includes(hubState.user.role);
    if (_newStSel) {
        _newStSel.value = 'REQUESTED';
        Array.from(_newStSel.options).forEach((o) => {
            o.disabled = !_isLead && !['DRAFT', 'REQUESTED'].includes(o.value);
        });
    }
    document.getElementById('req-qty').value = '1';
    document.getElementById('req-unit-price').value = '0.00';
    document.getElementById('req-shipping').value = '0.00';
    document.getElementById('req-receipt').value = '';
    document.getElementById('req-notes').value = '';
    updateReqPreviewTotal();
    document.getElementById('requisition-form')?.classList.remove('hidden');
    document.getElementById('req-item-name')?.focus();
}

function editRequisitionItem(id) {
    const it = (hubState.requisitions.items || []).find((x) => Number(x.id) === Number(id));
    if (!it) return;
    hubState.requisitions.editingId = it.id;
    document.getElementById('req-form-title').textContent = '// EDIT REQUEST #' + it.id;
    document.getElementById('req-form-error')?.classList.add('hidden');
    document.getElementById('req-item-name').value = it.item_name || '';
    document.getElementById('req-vendor').value = it.vendor || '';
    document.getElementById('req-sku').value = it.sku || '';
    document.getElementById('req-vendor-url').value = it.vendor_url || '';
    document.getElementById('req-subsystem').value = it.subsystem || 'GENERAL';
    const stSel = document.getElementById('req-status-select');
    const isLeader = hubState.user && ['CAPTAIN', 'ADMIN'].includes(hubState.user.role);
    if (stSel) {
        stSel.value = it.status || 'REQUESTED';
        Array.from(stSel.options).forEach((o) => {
            o.disabled = !isLeader && !['DRAFT', 'REQUESTED'].includes(o.value);
        });
    }
    document.getElementById('req-qty').value = String(it.quantity || 1);
    document.getElementById('req-unit-price').value = (Number(it.unit_price_cents || 0) / 100).toFixed(2);
    document.getElementById('req-shipping').value = (Number(it.shipping_tax_cents || 0) / 100).toFixed(2);
    document.getElementById('req-receipt').value = it.receipt_ref || '';
    document.getElementById('req-notes').value = it.notes || '';
    updateReqPreviewTotal();
    document.getElementById('requisition-form')?.classList.remove('hidden');
    document.getElementById('req-item-name')?.focus();
}

function closeRequisitionForm() {
    hubState.requisitions.editingId = null;
    document.getElementById('requisition-form')?.classList.add('hidden');
}

async function saveRequisitionItem(event) {
    event.preventDefault();
    const errBox = document.getElementById('req-form-error');
    const btn = document.getElementById('btn-save-req');
    if (errBox) errBox.classList.add('hidden');

    const isEdit = hubState.requisitions.editingId !== null;
    const payload = {
        item_name: String(document.getElementById('req-item-name')?.value || '').trim(),
        vendor: String(document.getElementById('req-vendor')?.value || '').trim(),
        sku: String(document.getElementById('req-sku')?.value || '').trim(),
        vendor_url: String(document.getElementById('req-vendor-url')?.value || '').trim(),
        subsystem: document.getElementById('req-subsystem')?.value || 'GENERAL',
        status: document.getElementById('req-status-select')?.value || 'REQUESTED',
        quantity: parseInt(document.getElementById('req-qty')?.value || '1', 10),
        unit_price: document.getElementById('req-unit-price')?.value || '0',
        shipping_tax: document.getElementById('req-shipping')?.value || '0',
        receipt_ref: String(document.getElementById('req-receipt')?.value || '').trim(),
        notes: String(document.getElementById('req-notes')?.value || '').trim()
    };
    if (isEdit) payload.id = hubState.requisitions.editingId;

    if (btn) btn.disabled = true;
    try {
        const res = await fetch('/api/requisitions', {
            method: isEdit ? 'PUT' : 'POST',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify(payload)
        });
        const data = (res.headers.get('Content-Type') || '').includes('application/json') ? ((await safeParseJson(res)) || {}) : null;
        if (!res.ok) {
            if (errBox) {
                errBox.textContent = data?.error || `Failed to save request (HTTP ${res.status}).`;
                errBox.classList.remove('hidden');
            }
            return;
        }
        closeRequisitionForm();
        showHubToast(isEdit ? 'Requisition updated!' : 'Part request added!');
        await loadRequisitions(false);
    } catch {
        if (errBox) { errBox.textContent = 'Network error saving request.'; errBox.classList.remove('hidden'); }
    } finally {
        if (btn) btn.disabled = false;
    }
}

async function setRequisitionStatus(id, status) {
    try {
        const res = await fetch('/api/requisitions', {
            method: 'PATCH',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify({ id, status })
        });
        const data = (res.headers.get('Content-Type') || '').includes('application/json') ? ((await safeParseJson(res)) || {}) : null;
        if (!res.ok) {
            showHubToast(data?.error || 'Could not update status.', true);
            return;
        }
        showHubToast('Status updated to ' + status);
        await loadRequisitions(false);
    } catch {
        showHubToast('Network error updating status.', true);
    }
}

async function deleteRequisitionItem(id) {
    const okConfirm = await openHubConfirmModal({
        title: 'Delete Requisition',
        message: 'Delete this requisition item permanently?',
        confirmLabel: 'Delete',
        danger: true
    });
    if (!okConfirm) return;
    try {
        const res = await fetch('/api/requisitions?id=' + encodeURIComponent(id), {
            method: 'DELETE',
            headers: getAuthHeaders(false),
            credentials: 'same-origin'
        });
        const data = (res.headers.get('Content-Type') || '').includes('application/json') ? ((await safeParseJson(res)) || {}) : null;
        if (!res.ok) {
            showHubToast(data?.error || 'Could not delete item.', true);
            return;
        }
        showHubToast('Requisition deleted');
        await loadRequisitions(false);
    } catch {
        showHubToast('Network error deleting item.', true);
    }
}

function exportRequisitionsCsv() {
    const items = hubState.requisitions.items || [];
    if (!items.length) { showHubToast('No requisitions to export.', true); return; }
    const rows = [
        ['ID', 'Item', 'Vendor', 'SKU', 'Subsystem', 'Qty', 'Unit Price', 'Shipping/Tax', 'Total', 'Status', 'Requester', 'Approved By', 'Receipt', 'Notes'].map(csvCell).join(',')
    ];
    for (const it of items) {
        rows.push([
            it.id, it.item_name, it.vendor, it.sku, it.subsystem, it.quantity,
            (it.unit_price_cents / 100).toFixed(2), (it.shipping_tax_cents / 100).toFixed(2),
            (it.total_cents / 100).toFixed(2), it.status, it.requester_username,
            it.approved_by_username, it.receipt_ref, it.notes
        ].map(csvCell).join(','));
    }
    downloadBlobFile(new Blob([rows.join('\n')], { type: 'text/csv;charset=utf-8;' }), 'requisitions-' + (hubState.user?.group_id || 'team') + '.csv');
}

function renderRequisitionsTable() { renderRequisitionsUI(); }

function renderRequisitionsUI() {
    const s = hubState.requisitions.summary || {};
    const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = formatUsd(v); };
    set('req-sum-committed', s.committed_cents);
    set('req-sum-requested', s.requested_cents);
    set('req-sum-approved', s.approved_cents);
    set('req-sum-received', s.received_cents);

    const budgetBar = document.getElementById('req-budget-bar');
    const budgetCents = Number(s.budget_cents || hubState.team?.budget_cents || 0);
    if (budgetBar) {
        if (budgetCents > 0) {
            const committed = Number(s.committed_cents || 0);
            const pct = Math.min(100, Math.round((committed / budgetCents) * 100));
            const rem = budgetCents - committed;
            const fill = document.getElementById('req-budget-fill');
            if (fill) {
                fill.style.width = pct + '%';
                fill.className = 'h-full rounded-full transition-all ' + (rem < 0 ? 'bg-rose-400' : (pct >= 80 ? 'bg-amber-400' : 'bg-emerald-400'));
            }
            const bt = document.getElementById('req-budget-text');
            if (bt) bt.textContent = formatUsd(committed) + ' / ' + formatUsd(budgetCents) + ' (' + pct + '%)';
            const br = document.getElementById('req-budget-remaining');
            if (br) br.textContent = rem >= 0 ? (formatUsd(rem) + ' remaining') : (formatUsd(-rem) + ' over budget');
            budgetBar.classList.remove('hidden');
        } else {
            budgetBar.classList.add('hidden');
        }
    }

    const tbody = document.getElementById('req-table-body');
    if (!tbody) return;
    const subFilter = document.getElementById('req-subsystem-filter')?.value || 'ALL';
    const q = String(document.getElementById('req-search-input')?.value || '').trim().toLowerCase();
    const items = (hubState.requisitions.items || []).filter((it) => {
        if (subFilter !== 'ALL' && it.subsystem !== subFilter) return false;
        if (q && !(String(it.item_name || '') + ' ' + String(it.sku || '') + ' ' + String(it.vendor || '') + ' ' + String(it.notes || '')).toLowerCase().includes(q)) return false;
        return true;
    });
    if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="7" class="py-6 text-center font-mono-tech text-xs text-emerald-300/60">No matching requisition items.</td></tr>';
        return;
    }

    const isLeader = hubState.user && ['CAPTAIN', 'ADMIN'].includes(hubState.user.role);
    const badgeCls = {
        DRAFT: 'bg-white/10 text-emerald-100/80 border-white/15',
        REQUESTED: 'bg-amber-500/20 text-amber-300 border-amber-400/40',
        APPROVED: 'bg-emerald-500/20 text-emerald-300 border-emerald-400/50',
        RECEIVED: 'bg-cyan-500/20 text-cyan-300 border-cyan-400/40',
        REJECTED: 'bg-rose-500/20 text-rose-300 border-rose-400/40'
    };

    tbody.innerHTML = items.map((it) => {
        const canDelete = hubState.user && (hubState.user.role === 'ADMIN' ||
            String(it.requester_username || '').toLowerCase() === String(hubState.user.username || '').toLowerCase());
        const nameHtml = it.vendor_url && /^https?:\/\//i.test(it.vendor_url)
            ? '<a href="' + escapeHtml(it.vendor_url) + '" target="_blank" rel="noopener noreferrer" class="font-bold text-white hover:text-emerald-300 underline">' + escapeHtml(it.item_name) + '</a>'
            : '<span class="font-bold text-white">' + escapeHtml(it.item_name) + '</span>';

        const rowId = Number(it.id);
        const isOwner = hubState.user && Number(it.requester_user_id) === Number(hubState.user.id);
        const canEditRow = isLeader || (isOwner && ['DRAFT', 'REQUESTED'].includes(it.status));
        const actions = [];
        if (it.status === 'DRAFT' && (isOwner || isLeader)) actions.push('<button type="button" onclick="setRequisitionStatus(' + rowId + ',\'REQUESTED\')" class="btn-glass px-2 py-1 text-[10px]">Submit</button>');
        if (isLeader && it.status === 'REQUESTED') {
            actions.push('<button type="button" onclick="setRequisitionStatus(' + rowId + ',\'APPROVED\')" class="btn-neon px-2 py-1 text-[10px]">Approve</button>');
            actions.push('<button type="button" onclick="setRequisitionStatus(' + rowId + ',\'REJECTED\')" class="btn-glass px-2 py-1 text-[10px] text-rose-300">Reject</button>');
        }
        if (isLeader && it.status === 'APPROVED') actions.push('<button type="button" onclick="setRequisitionStatus(' + rowId + ',\'RECEIVED\')" class="btn-glass px-2 py-1 text-[10px] text-cyan-300">Received</button>');
        if (isLeader && it.status === 'RECEIVED') {
            if (it.imported_to_inventory_at) {
                actions.push('<span class="px-2 py-1 rounded border border-emerald-500/35 bg-emerald-500/10 font-mono-tech text-[10px] text-emerald-300">In Inv</span>');
            } else {
                actions.push('<button type="button" onclick="window.teamOps?.receiveRequisitionToInventory(' + rowId + ')" class="btn-glass px-2 py-1 text-[10px] text-emerald-300" title="Add to Team Inventory">&rarr; Inv</button>');
            }
        }
        if (canEditRow) actions.push('<button type="button" onclick="editRequisitionItem(' + rowId + ')" class="btn-glass px-2 py-1 text-[10px]">Edit</button>');
        if (canDelete) actions.push('<button type="button" onclick="deleteRequisitionItem(' + rowId + ')" class="btn-glass px-2 py-1 text-[10px] text-rose-300">&times;</button>');

        return '<tr class="hover:bg-white/5">' +
            '<td class="py-2.5 pr-3">' + nameHtml +
                '<div class="font-mono-tech text-[10px] text-emerald-300/60">' + escapeHtml([it.vendor, it.sku].filter(Boolean).join(' · ') || '—') + '</div>' +
                (it.receipt_ref ? '<div class="font-mono-tech text-[10px] text-cyan-300/75">PO/Receipt: ' + escapeHtml(it.receipt_ref) + '</div>' : '') +
                (it.notes ? '<div class="text-[10px] text-slate-300/75">' + escapeHtml(it.notes) + '</div>' : '') +
            '</td>' +
            '<td class="py-2.5 px-2 font-mono-tech text-[10px] text-emerald-200">' + escapeHtml(it.subsystem) + '</td>' +
            '<td class="py-2.5 px-2 font-mono-tech">' + Number(it.quantity) + '</td>' +
            '<td class="py-2.5 px-2 font-mono-tech font-bold text-white">' + formatUsd(it.total_cents) + '</td>' +
            '<td class="py-2.5 px-2"><span class="px-1.5 py-0.5 rounded border font-mono-tech text-[10px] ' + (badgeCls[it.status] || '') + '">' + escapeHtml(it.status) + '</span></td>' +
            '<td class="py-2.5 px-2 font-mono-tech text-[10px] text-emerald-200/80">@' + escapeHtml(it.requester_username) +
                (it.approved_by_username ? '<div class="text-emerald-300/60">by @' + escapeHtml(it.approved_by_username) + '</div>' : '') +
            '</td>' +
            '<td class="py-2.5 pl-2 text-right whitespace-nowrap"><div class="inline-flex gap-1">' + actions.join('') + '</div></td>' +
        '</tr>';
    }).join('');
}

// ----------------------------------------------------------------------------
// 12. GROQ AGENTIC ASSISTANT (GROUNDWORK)
// ----------------------------------------------------------------------------
async function loadAgentStatus(showToast = false) {
    if (!hubState.user) return;
    const badge = document.getElementById('agent-status-badge');
    try {
        const res = await fetch('/api/agent', { headers: getAuthHeaders(false), credentials: 'same-origin' });
        if (res.status === 401) { logoutOperatorSession(true); return; }
        const data = (res.headers.get('Content-Type') || '').includes('application/json') ? ((await safeParseJson(res)) || {}) : null;
        if (!res.ok || !data) {
            if (badge) badge.textContent = 'Unavailable';
            showHubToast(data?.error || `Agent status error (HTTP ${res.status})`, true);
            return;
        }
        hubState.agent.configured = Boolean(data.configured);
        hubState.agent.model = data.model || 'openai/gpt-oss-120b';
        hubState.agent.tasks = Array.isArray(data.tasks) ? data.tasks : [];
        const modelSel = document.getElementById('agent-model-select');
        if (modelSel && Array.from(modelSel.options).some((o) => o.value === hubState.agent.model)) modelSel.value = hubState.agent.model;

        if (badge) {
            badge.textContent = data.configured ? ('Groq Ready · ' + hubState.agent.model) : 'Setup Required (add GROQ_API_KEY)';
            badge.className = 'px-2 py-0.5 rounded-full border font-mono-tech text-[10px] ' +
                (data.configured
                    ? 'border-emerald-400/50 bg-emerald-500/20 text-emerald-200'
                    : 'border-amber-400/40 bg-amber-500/15 text-amber-300');
        }
        renderAgentTasks();
        if (showToast) showHubToast(data.configured ? 'Groq agent ready' : 'Add GROQ_API_KEY secret to activate');
    } catch {
        if (badge) badge.textContent = 'Offline';
    }
}

async function runAgentTask(event) {
    if (event && typeof event.preventDefault === 'function') event.preventDefault();
    const errBox = document.getElementById('agent-form-error');
    const btn = document.getElementById('btn-run-agent');
    if (errBox) errBox.classList.add('hidden');
    const payload = {
        task_type: document.getElementById('agent-task-type')?.value || 'auto',
        model: document.getElementById('agent-model-select')?.value || 'openai/gpt-oss-120b',
        prompt: String(document.getElementById('agent-prompt-input')?.value || '').trim()
    };
    if (!payload.prompt) return;
    if (btn) btn.disabled = true;
    try {
        const res = await fetch('/api/agent', {
            method: 'POST',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify(payload)
        });
        const data = (res.headers.get('Content-Type') || '').includes('application/json') ? ((await safeParseJson(res)) || {}) : null;
        if (!res.ok) {
            if (errBox) {
                errBox.textContent = data?.error || `Agent request failed (HTTP ${res.status}).`;
                errBox.classList.remove('hidden');
            }
            return;
        }
        document.getElementById('agent-prompt-input').value = '';
        if (data?.status === 'PENDING_REVIEW') {
            showHubToast('Review proposed AI change before applying');
        } else {
            showHubToast('Agent task completed!');
        }
        await loadAgentStatus(false);
    } catch {
        if (errBox) { errBox.textContent = 'Network error running agent task.'; errBox.classList.remove('hidden'); }
    } finally {
        if (btn) btn.disabled = false;
    }
}

function buildPendingReviewCardHtml(pa, scope = 'agent') {
    const tab = escapeHtml(pa.target_tab || 'dashboard');
    const label = escapeHtml(String(pa.action || 'action').replace(/_/g, ' ').toUpperCase());
    const id = Number(pa.id);
    return `<div class="rounded-xl border border-amber-400/50 bg-amber-500/10 p-3.5 space-y-2.5">
        <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex items-center gap-2 font-mono-tech text-[10px]">
                <span class="px-2 py-0.5 rounded-full bg-amber-500/20 border border-amber-400/40 text-amber-200 font-bold">REVIEW REQUIRED</span>
                <span class="text-white font-bold">${label}</span>
            </div>
            <span class="font-mono-tech text-[10px] text-emerald-300">Target: ${tab}</span>
        </div>
        ${pa.summary ? `<div class="text-xs text-amber-50/90">${escapeHtml(pa.summary)}</div>` : ''}
        <pre class="p-2.5 rounded-lg bg-black/50 border border-white/10 text-[11px] text-emerald-100 whitespace-pre-wrap font-mono-tech max-h-56 overflow-y-auto scroll-glass">${escapeHtml(pa.preview || '')}</pre>
        <div class="flex flex-wrap items-center justify-end gap-2">
            <button type="button" onclick="cancelPendingAgentAction(${id}, '${scope}', this)" class="btn-glass px-3 py-1.5 text-xs text-rose-300 border-rose-500/40">Discard</button>
            <button type="button" onclick="confirmPendingAgentAction(${id}, '${scope}', this)" class="btn-neon px-4 py-1.5 text-xs font-bold">Approve &amp; Apply to ${tab}</button>
        </div>
    </div>`;
}

async function confirmPendingAgentAction(taskId, scope = 'agent', btnEl = null) {
    const dashArea = document.getElementById('dash-ai-response-area');
    const actionBtns = btnEl?.parentElement ? Array.from(btnEl.parentElement.querySelectorAll('button')) : [];
    actionBtns.forEach((b) => { b.disabled = true; });
    try {
        const res = await fetch('/api/agent', {
            method: 'POST',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify({ action: 'confirm_action', task_id: Number(taskId) })
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Could not apply AI action');
        const targetTab = data.executed_action?.target_tab || 'dashboard';
        showHubToast(data.result || 'Changes applied!');
        if (scope === 'dashboard' && dashArea) {
            dashArea.innerHTML = `<div class="liquid-glass p-4 border-emerald-400/45 space-y-2.5">
                <div class="flex items-center justify-between gap-2">
                    <span class="font-mono-tech text-[10px] font-bold text-emerald-300 uppercase">APPLIED &amp; SAVED ENCRYPTED</span>
                    <button type="button" onclick="document.getElementById('dash-ai-response-area').classList.add('hidden')" class="text-xs text-slate-400 hover:text-white">&times;</button>
                </div>
                <div class="text-xs sm:text-sm text-white">${escapeHtml(data.result || 'Done.')}</div>
                <div class="flex justify-end">
                    <button type="button" onclick="switchHubTab('${escapeHtml(targetTab)}')" class="btn-neon px-4 py-1.5 text-xs">Open ${escapeHtml(targetTab)} &rarr;</button>
                </div>
            </div>`;
            dashArea.classList.remove('hidden');
        }
        await loadAgentStatus(false);
    } catch (err) {
        actionBtns.forEach((b) => { b.disabled = false; });
        showHubToast(err.message || 'Apply failed', true);
    }
}

async function cancelPendingAgentAction(taskId, scope = 'agent', btnEl = null) {
    const dashArea = document.getElementById('dash-ai-response-area');
    const actionBtns = btnEl?.parentElement ? Array.from(btnEl.parentElement.querySelectorAll('button')) : [];
    actionBtns.forEach((b) => { b.disabled = true; });
    try {
        const res = await fetch('/api/agent', {
            method: 'POST',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify({ action: 'cancel_action', task_id: Number(taskId) })
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Could not discard action');
        showHubToast('Discarded — no changes made');
        if (scope === 'dashboard' && dashArea) {
            dashArea.classList.add('hidden');
            dashArea.innerHTML = '';
        }
        await loadAgentStatus(false);
    } catch (err) {
        actionBtns.forEach((b) => { b.disabled = false; });
        showHubToast(err.message || 'Discard failed', true);
    }
}

function renderAgentTasks() {
    const list = document.getElementById('agent-tasks-list');
    if (!list) return;
    const tasks = hubState.agent.tasks || [];
    if (!tasks.length) {
        list.innerHTML = '<div class="glass-well p-4 text-center font-mono-tech text-xs text-emerald-300/60">No agent tasks logged yet.</div>';
        return;
    }
    list.innerHTML = tasks.map((t) => {
        const stCls = t.status === 'COMPLETED' ? 'text-emerald-300' : t.status === 'FAILED' ? 'text-rose-300' : 'text-amber-300';
        const bodyHtml = t.status === 'PENDING_REVIEW' && t.pending_action
            ? buildPendingReviewCardHtml(t.pending_action, 'agent')
            : (t.result ? '<div class="p-2 rounded bg-black/40 border border-white/10 text-xs text-emerald-50/90 whitespace-pre-wrap font-mono-tech">' + escapeHtml(t.result) + '</div>' : '');
        return '<div class="glass-well p-3 space-y-1.5">' +
            '<div class="flex flex-wrap items-center justify-between gap-2 font-mono-tech text-[10px]">' +
                '<span class="neon-text font-bold">' + escapeHtml(t.task_type) + ' · ' + escapeHtml(t.model) + '</span>' +
                '<div class="flex items-center gap-1.5">' +
                    '<span class="' + stCls + '">' + escapeHtml(t.status) + (t.total_tokens ? ' · ' + t.total_tokens + ' tok' : '') + '</span>' +
                    (t.result ? '<button type="button" onclick="copyAgentTaskResult(' + Number(t.id) + ')" class="btn-glass px-1.5 py-0.5 text-[9px]">Copy</button>' : '') +
                    '<button type="button" onclick="deleteAgentTask(' + Number(t.id) + ')" class="btn-glass px-1.5 py-0.5 text-[9px] text-rose-300">Del</button>' +
                '</div>' +
            '</div>' +
            '<div class="text-[11px] text-emerald-100/70 truncate">Prompt: ' + escapeHtml(t.prompt) + '</div>' +
            bodyHtml +
        '</div>';
    }).join('');
}

async function copyAgentTaskResult(taskId) {
    const t = (hubState.agent.tasks || []).find((x) => Number(x.id) === Number(taskId));
    if (!t?.result) return;
    try { await navigator.clipboard.writeText(t.result); showHubToast('Result copied'); }
    catch { showHubToast('Could not copy automatically', true); }
}

async function deleteAgentTask(taskId) {
    const { ok, data } = await infinityApiFetch('/api/agent?id=' + encodeURIComponent(taskId), { method: 'DELETE' });
    if (!ok) { showHubToast(data?.error || 'Could not delete task', true); return; }
    showHubToast('Task deleted');
    await loadAgentStatus(false);
}

// ----------------------------------------------------------------------------
// 13. INFINITY NET — CUSTOMIZATION, DASHBOARD, DISCORD HELPERS, TEAMCODE,
//     SANDBOXED HTML WIDGETS & ADMIN SETTINGS (GROQ KEY, EXPORT, DELETE)
// ----------------------------------------------------------------------------
const UI_PREFS_KEY = 'infinitynet_ui_prefs_v1';
const WIDGETS_STORE_PREFIX = 'infinitynet_widgets_v1_';

const teamCodeState = {
    files: [],
    activeFile: null,
    versions: [],
    collaborators: [],
    conflict: null
};

function getUiPrefsKey() {
    if (hubState.user?.group_id && hubState.user?.username) {
        return UI_PREFS_KEY + '_' + String(hubState.user.group_id).toUpperCase() + '_' + String(hubState.user.username).toLowerCase();
    }
    return UI_PREFS_KEY;
}

function readUiPrefs() {
    try {
        const key = getUiPrefsKey();
        const raw = localStorage.getItem(key);
        if (raw) return JSON.parse(raw) || {};
        if (key !== UI_PREFS_KEY) {
            const legacy = localStorage.getItem(UI_PREFS_KEY);
            if (legacy) return JSON.parse(legacy) || {};
        }
        return {};
    } catch {
        return {};
    }
}

function writeUiPrefs(next) {
    try { localStorage.setItem(getUiPrefsKey(), JSON.stringify(next)); } catch {}
}

let aiModeControlsBound = false;

function getAiMode() {
    const raw = readUiPrefs().aiMode;
    return (raw === 'messaging' || raw === 'none') ? raw : 'ai';
}

function syncChatComposerPlaceholder() {
    const input = document.getElementById('chat-message-input');
    if (!input) return;
    const ch = hubState.activeChannel || '#general';
    input.placeholder = getAiMode() === 'ai'
        ? `Message ${ch} or type @groq <question>...`
        : `Message ${ch}...`;
}

function syncDashboardMsgChannels(channels) {
    const sel = document.getElementById('dash-msg-channel');
    if (!sel || !Array.isArray(channels) || !channels.length) return;
    const prev = sel.value || hubState.activeChannel || '#general';
    sel.innerHTML = '';
    channels.forEach((ch) => {
        const name = String(ch?.name || '').trim();
        if (!name) return;
        const opt = document.createElement('option');
        opt.value = name;
        opt.textContent = name;
        sel.appendChild(opt);
    });
    if ([...sel.options].some((o) => o.value === prev)) {
        sel.value = prev;
    }
    const msgInput = document.getElementById('dash-msg-input');
    if (msgInput && sel.value) {
        msgInput.placeholder = `Send a quick message to ${sel.value}...`;
    }
}

function bindAiModeControls() {
    if (aiModeControlsBound) return;
    aiModeControlsBound = true;

    document.querySelectorAll('[data-ai-mode-choice]').forEach((btn) => {
        btn.addEventListener('click', () => {
            const choice = btn.getAttribute('data-ai-mode-choice');
            setAiMode(choice);
        });
    });

    const msgForm = document.getElementById('dash-msg-prompt-form');
    if (msgForm) {
        msgForm.addEventListener('submit', submitDashboardQuickMessage);
    }

    const msgSel = document.getElementById('dash-msg-channel');
    if (msgSel) {
        msgSel.addEventListener('change', () => {
            const msgInput = document.getElementById('dash-msg-input');
            if (msgInput) msgInput.placeholder = `Send a quick message to ${msgSel.value || '#general'}...`;
        });
    }
}

function applyAiModeUI(mode) {
    const root = document.documentElement;
    const aiDisabled = mode !== 'ai';
    if (aiDisabled) root.setAttribute('data-ai-mode', mode);
    else root.removeAttribute('data-ai-mode');

    const toolsLabel = document.getElementById('hub-nav-tools-label');
    if (toolsLabel) toolsLabel.textContent = aiDisabled ? 'Code & Tools' : 'Code & AI';
    const toolsCount = document.getElementById('hub-nav-tools-count');
    if (toolsCount) toolsCount.textContent = aiDisabled ? '2' : '3';

    const chipLabel = document.getElementById('dash-chip-settings-label');
    if (chipLabel) chipLabel.textContent = aiDisabled ? 'Settings & Theme' : 'Admin & AI Key';

    const cardTitle = document.getElementById('dash-card-settings-title');
    if (cardTitle) cardTitle.textContent = aiDisabled ? 'Settings, Theme & Export' : 'AI Key, Export & Design';
    const cardDesc = document.getElementById('dash-card-settings-desc');
    if (cardDesc) {
        cardDesc.textContent = aiDisabled
            ? 'Customize workspace preferences, accent colors, TBA config, or export/delete data.'
            : 'Upload an encrypted team Groq key, customize accent colors, or export/delete data.';
    }

    const settingsTitle = document.getElementById('settings-page-title');
    if (settingsTitle) settingsTitle.textContent = aiDisabled ? 'Team Settings & Preferences' : 'Team Settings & AI Key';
    const settingsDesc = document.getElementById('settings-page-desc');
    if (settingsDesc) {
        settingsDesc.textContent = aiDisabled
            ? 'Customize Infinity Net for your account, configure team TBA stats access, and manage admin data export or deletion.'
            : "Manage your team's encrypted Groq API key, customize Infinity Net's look, and handle admin-only data export or deletion.";
    }

    document.querySelectorAll('[data-ai-mode-choice]').forEach((btn) => {
        const active = btn.getAttribute('data-ai-mode-choice') === mode;
        btn.classList.toggle('is-active', active);
        btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });

    const noteEl = document.getElementById('settings-ai-mode-note');
    if (noteEl) {
        if (mode === 'messaging') {
            noteEl.textContent = 'AI is completely hidden for you and replaced with a quick Team Messaging bar on your Dashboard. Available for every permission (Member, Captain, Admin).';
        } else if (mode === 'none') {
            noteEl.textContent = 'All AI prompts, sidebar entries, chat @groq triggers, and AI cards are completely hidden for you. Available for every permission (Member, Captain, Admin).';
        } else {
            noteEl.textContent = 'AI tools are enabled. Switch to Replace with Messaging or Hide Completely anytime — works for every permission (Member, Captain, Admin).';
        }
    }

    syncChatComposerPlaceholder();

    if (aiDisabled && hubState.activeTab === 'agent') {
        switchHubTab(mode === 'messaging' ? 'chat' : 'dashboard');
    }
}

function setAiMode(mode) {
    const clean = (mode === 'messaging' || mode === 'none') ? mode : 'ai';
    const prefs = readUiPrefs();
    prefs.aiMode = clean;
    writeUiPrefs(prefs);
    applyAiModeUI(clean);
    const label = clean === 'messaging'
        ? 'AI replaced with Team Messaging'
        : clean === 'none'
            ? 'All AI features hidden'
            : 'AI features enabled';
    showHubToast(label);
}

async function submitDashboardQuickMessage(e) {
    e.preventDefault();
    if (!hubState.user) {
        openAuthModalForSignIn();
        showHubToast('Please sign in first', true);
        return;
    }
    const sel = document.getElementById('dash-msg-channel');
    const input = document.getElementById('dash-msg-input');
    const btn = document.getElementById('dash-msg-submit-btn');
    const statusEl = document.getElementById('dash-msg-status');
    const channel = (sel?.value || hubState.activeChannel || '#general').trim();
    const body = String(input?.value || '').trim();
    if (!body) return;

    if (btn) btn.disabled = true;
    try {
        const res = await fetch('/api/messages', {
            method: 'POST',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify({
                action: 'post_message',
                group_id: hubState.user.group_id,
                scope: 'group',
                channel,
                body,
                skip_ai: getAiMode() !== 'ai'
            })
        });
        const data = ((await safeParseJson(res)) || {});
        if (res.status === 401) {
            logoutOperatorSession(true);
            return;
        }
        if (!res.ok) throw new Error(data.error || 'Failed to send message');

        if (input) input.value = '';
        hubState.activeChannel = channel;
        showHubToast(`Sent to ${channel}`);
        if (statusEl) {
            statusEl.innerHTML = '';
            const textSpan = document.createElement('span');
            textSpan.textContent = `Sent to ${channel} · `;
            const openBtn = document.createElement('button');
            openBtn.type = 'button';
            openBtn.className = 'underline text-emerald-200 hover:text-white';
            openBtn.textContent = `Open ${channel} →`;
            openBtn.addEventListener('click', () => {
                statusEl.classList.add('hidden');
                selectChatChannel(channel);
                switchHubTab('chat');
            });
            statusEl.appendChild(textSpan);
            statusEl.appendChild(openBtn);
            statusEl.classList.remove('hidden');
        }
    } catch (err) {
        showHubToast(err.message || 'Could not send message', true);
    } finally {
        if (btn) btn.disabled = false;
    }
}

function applySavedUiPrefs() {
    bindAiModeControls();
    const prefs = readUiPrefs();
    const root = document.documentElement;
    const accent = prefs.accent || 'emerald';
    const density = prefs.density || 'comfortable';
    const surface = prefs.surface || 'glass';
    const fontScale = prefs.fontScale || 'md';
    const radius = prefs.radius || 'rounded';
    const glow = prefs.glow || 'on';
    const aiMode = getAiMode();

    if (accent === 'emerald') root.removeAttribute('data-accent');
    else root.setAttribute('data-accent', accent);
    if (density === 'compact') root.setAttribute('data-density', 'compact');
    else root.removeAttribute('data-density');
    if (surface === 'glass') root.removeAttribute('data-surface');
    else root.setAttribute('data-surface', surface);
    if (fontScale === 'md') root.removeAttribute('data-font-scale');
    else root.setAttribute('data-font-scale', fontScale);
    if (radius === 'rounded') root.removeAttribute('data-radius');
    else root.setAttribute('data-radius', radius);
    if (glow === 'on') root.removeAttribute('data-glow');
    else root.setAttribute('data-glow', 'off');

    applyAiModeUI(aiMode);

    const currentVals = { accent, density, surface, fontScale, radius, glow };
    document.querySelectorAll('[data-theme-pref]').forEach((btn) => {
        const k = btn.getAttribute('data-theme-pref');
        const v = btn.getAttribute('data-theme-val');
        const isAct = currentVals[k] === v;
        btn.classList.toggle('is-active', isAct);
        btn.setAttribute('aria-pressed', isAct ? 'true' : 'false');
    });

    const tagEl = document.getElementById('dash-tagline');
    const tagInput = document.getElementById('settings-tagline-input');
    if (prefs.tagline) {
        if (tagEl) tagEl.textContent = prefs.tagline;
        if (tagInput) tagInput.value = prefs.tagline;
    } else {
        if (tagEl) tagEl.textContent = 'Your Team management tool — where should we build today?';
        if (tagInput) tagInput.value = '';
    }
}

function setUiPref(key, value) {
    const prefs = readUiPrefs();
    prefs[key] = value;
    writeUiPrefs(prefs);
    applySavedUiPrefs();
    showHubToast(`Updated ${key} to ${value}`);
}

function resetUiPrefs() {
    try {
        localStorage.removeItem(getUiPrefsKey());
        localStorage.removeItem(UI_PREFS_KEY);
    } catch {}
    applySavedUiPrefs();
    showHubToast('Theme reset to defaults');
}

function setUiAccent(accent) {
    setUiPref('accent', accent);
}

function setUiDensity(density) {
    setUiPref('density', density);
}

function saveCustomTagline() {
    const input = document.getElementById('settings-tagline-input');
    const val = (input?.value || '').trim().slice(0, 100);
    const prefs = readUiPrefs();
    if (val) prefs.tagline = val;
    else delete prefs.tagline;
    writeUiPrefs(prefs);
    const tagEl = document.getElementById('dash-tagline');
    if (tagEl) tagEl.textContent = val || 'Your Team management tool — where should we build today?';
    showHubToast('Dashboard tagline updated');
}

// Gemini-style Dashboard helpers
function renderDashboardHome() {
    const greetEl = document.getElementById('dash-greeting-name');
    const pillEl = document.getElementById('dash-team-pill');
    if (greetEl) greetEl.textContent = hubState.user?.username || 'Operator';
    if (pillEl) {
        if (hubState.user) {
            const teamName = hubState.team?.name && hubState.team.name !== `Team ${hubState.user.group_id}`
                ? `${hubState.team.name} (#${hubState.user.group_id})`
                : `GROUP ${hubState.user.group_id}`;
            pillEl.textContent = `INFINITY NET // ${teamName} (${hubState.user.role})`;
        } else {
            pillEl.textContent = 'INFINITY NET // TEAM WORKSPACE';
        }
    }
}

async function submitDashboardPrompt(e) {
    e.preventDefault();
    if (getAiMode() !== 'ai') return;
    if (!hubState.user) {
        openAuthModalForSignIn();
        showHubToast('Please sign in first', true);
        return;
    }
    const input = document.getElementById('dash-agent-prompt');
    const btn = document.getElementById('dash-agent-submit-btn');
    const area = document.getElementById('dash-ai-response-area');
    const prompt = (input?.value || '').trim();
    if (!prompt || !area) return;

    area.classList.remove('hidden');
    area.innerHTML = `<div class="glass-well p-3.5 text-xs font-mono-tech text-emerald-200 flex items-center gap-2">
        <span class="status-dot"></span>
        <span>Analyzing prompt &amp; selecting the right Infinity Net tool...</span>
    </div>`;
    if (btn) btn.disabled = true;

    try {
        const res = await fetch('/api/agent', {
            method: 'POST',
            headers: getAuthHeaders(true),
            credentials: 'same-origin',
            body: JSON.stringify({ task_type: 'auto', prompt })
        });
        const data = (res.headers.get('Content-Type') || '').includes('application/json') ? ((await safeParseJson(res)) || {}) : null;
        if (!res.ok) {
            area.innerHTML = `<div class="glass-well p-3.5 border-rose-500/40 text-xs text-rose-300 flex items-center justify-between gap-2">
                <span>${escapeHtml(data?.error || `AI request failed (HTTP ${res.status})`)}</span>
                <button type="button" onclick="document.getElementById('dash-ai-response-area').classList.add('hidden')" class="text-slate-400 hover:text-white">&times;</button>
            </div>`;
            return;
        }
        if (input) input.value = '';
        if (data?.status === 'PENDING_REVIEW' && data.pending_action) {
            area.innerHTML = buildPendingReviewCardHtml(data.pending_action, 'dashboard');
            showHubToast('Review AI proposal before applying');
        } else {
            area.innerHTML = `<div class="liquid-glass p-4 border-emerald-400/35 space-y-2">
                <div class="flex items-center justify-between gap-2">
                    <span class="font-mono-tech text-[10px] font-bold text-emerald-300 uppercase">INFINITY NET AI · ${escapeHtml(data?.model || 'groq')}</span>
                    <button type="button" onclick="document.getElementById('dash-ai-response-area').classList.add('hidden')" class="text-xs text-slate-400 hover:text-white">&times;</button>
                </div>
                <div class="text-xs sm:text-sm text-emerald-50/95 whitespace-pre-wrap leading-relaxed">${escapeHtml(data?.result || 'Done.')}</div>
            </div>`;
        }
    } catch {
        area.innerHTML = `<div class="glass-well p-3.5 border-rose-500/40 text-xs text-rose-300">Network error contacting Infinity Net AI.</div>`;
    } finally {
        if (btn) btn.disabled = false;
    }
}

// Discord-style chat helpers
function avatarColorForUser(name) {
    const palette = ['#34d399', '#22d3ee', '#a78bfa', '#fbbf24', '#fb7185', '#38bdf8', '#4ade80'];
    let hash = 0;
    const s = String(name || 'op');
    for (let i = 0; i < s.length; i++) hash = ((hash << 5) - hash + s.charCodeAt(i)) | 0;
    return palette[Math.abs(hash) % palette.length];
}

function renderChatMembersPanel() {
    const el = document.getElementById('chat-members-list');
    if (!el) return;
    if (!hubState.roster.length) {
        el.innerHTML = '<div class="text-[11px] text-slate-500 px-1">No members</div>';
        return;
    }
    el.innerHTML = hubState.roster.map((m) => {
        const bg = avatarColorForUser(m.username);
        const initials = String(m.username || 'OP').slice(0, 2).toUpperCase();
        const isInactive = m.is_active === false;
        const roleColor = m.role === 'ADMIN' ? 'text-amber-300' : m.role === 'CAPTAIN' ? 'text-emerald-300' : 'text-slate-300';
        const metaParts = [m.role];
        if (m.subteam) metaParts.push(m.subteam);
        if (m.title) metaParts.push(m.title);
        if (isInactive) metaParts.push('INACTIVE');
        return `<div class="flex items-center gap-2 px-1.5 py-1 rounded hover:bg-white/5 ${isInactive ? 'opacity-55' : ''}">
            <span class="discord-avatar flex-shrink-0" style="background:${bg};width:26px;height:26px;font-size:0.6rem">${escapeHtml(initials)}</span>
            <div class="min-w-0">
                <div class="text-[11px] font-bold truncate ${roleColor}">${escapeHtml(m.username)}</div>
                <div class="text-[9px] font-mono-tech truncate ${isInactive ? 'text-rose-300' : 'text-slate-500'}">${escapeHtml(metaParts.join(' · '))}</div>
            </div>
        </div>`;
    }).join('');
}

function toggleChatMembersPanel() {
    const panel = document.getElementById('chat-members-panel');
    if (!panel) return;
    if (window.innerWidth < 1024) {
        panel.classList.toggle('chat-members-mobile-open');
    } else {
        panel.classList.toggle('chat-members-collapsed');
    }
}

function appendChatEmoji(emoji) {
    const input = document.getElementById('chat-message-input');
    if (!input) return;
    input.value = `${input.value}${emoji}`;
    input.focus();
}

function insertAtGroq() {
    if (getAiMode() !== 'ai') return;
    const input = document.getElementById('chat-message-input');
    if (!input) return;
    if (!/^@groq\b/i.test(input.value)) {
        input.value = `@groq ${input.value}`.trimStart();
    }
    input.focus();
}

// ----------------------------------------------------------------------------
// TEAMCODE (Encrypted Collaborative Code + Version History + Presence)
// ----------------------------------------------------------------------------
async function loadTeamCodeFiles(showToast = false) {
    try {
        const res = await fetch('/api/teamcode', { headers: getAuthHeaders() });
        if (handleMaybe401(res)) return;
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Failed to load TeamCode');
        teamCodeState.files = data.files || [];
        renderTeamCodeFileList();
        if (showToast) showHubToast('TeamCode synced');
        if (teamCodeState.activeFile) {
            const stillExists = teamCodeState.files.find(f => f.id === teamCodeState.activeFile.id);
            if (!stillExists) {
                teamCodeState.activeFile = null;
                teamCodeState.versions = [];
                renderTeamCodeVersions();
            }
        }
    } catch (err) {
        showHubToast(err.message || 'TeamCode unavailable', true);
    }
}

function renderTeamCodeFileList() {
    const list = document.getElementById('teamcode-files-list');
    const count = document.getElementById('teamcode-file-count');
    if (count) count.textContent = `${teamCodeState.files.length} file${teamCodeState.files.length === 1 ? '' : 's'}`;
    if (!list) return;
    if (!teamCodeState.files.length) {
        list.innerHTML = '<div class="glass-well p-3 text-center text-xs text-slate-400">No code files yet. Click + New File or Upload File.</div>';
        return;
    }
    list.innerHTML = teamCodeState.files.map((f) => {
        const active = teamCodeState.activeFile && teamCodeState.activeFile.id === f.id;
        return `<button type="button" onclick="openTeamCodeFile(${f.id})" class="w-full text-left px-3 py-2 rounded-lg border transition ${active ? 'border-emerald-400/60 bg-emerald-500/15' : 'border-white/10 bg-black/25 hover:border-emerald-400/35'}">
            <div class="flex items-center justify-between gap-2">
                <span class="font-mono-tech text-xs font-bold text-white truncate">${escapeHtml(f.filename)}</span>
                <span class="font-mono-tech text-[10px] text-emerald-300">v${f.revision}</span>
            </div>
            <div class="flex items-center justify-between text-[10px] text-slate-400 mt-0.5 font-mono-tech">
                <span>${escapeHtml(f.language.toUpperCase())}</span>
                <span>${f.active_editors > 0 ? `<span class="text-emerald-300">${f.active_editors} online</span>` : `@${escapeHtml(f.last_edited_by_username || 'op')}`}</span>
            </div>
        </button>`;
    }).join('');
}

async function openTeamCodeFile(fileId) {
    try {
        const res = await fetch(`/api/teamcode?id=${encodeURIComponent(fileId)}`, { headers: getAuthHeaders() });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Failed to open file');
        teamCodeState.activeFile = data.file;
        teamCodeState.versions = data.versions || [];
        teamCodeState.collaborators = data.collaborators || [];
        teamCodeState.conflict = null;
        teamCodeState.previewingRev = null;
        const _ed = document.getElementById('teamcode-editor');
        if (_ed) _ed.readOnly = false;
        const _sb = document.getElementById('teamcode-save-btn');
        if (_sb) _sb.disabled = false;
        document.getElementById('teamcode-preview-banner')?.classList.add('hidden');

        const _delBtn = document.getElementById('teamcode-delete-btn');
        if (_delBtn) {
            const canDel = !hubState.user || hubState.user.role === 'ADMIN' || hubState.user.role === 'CAPTAIN' || Number(data.file.created_by_user_id) === Number(hubState.user.id);
            _delBtn.classList.toggle('hidden', !canDel);
        }
        document.getElementById('teamcode-active-filename').textContent = data.file.filename;
        document.getElementById('teamcode-active-meta').textContent = `v${data.file.revision} · last saved by @${data.file.last_edited_by_username} · AES-256-GCM`;
        document.getElementById('teamcode-language-select').value = data.file.language || 'java';
        document.getElementById('teamcode-editor').value = data.file.content || '';
        document.getElementById('teamcode-conflict-banner').classList.add('hidden');
        renderTeamCodeFileList();
        renderTeamCodeVersions();
        renderTeamCodeCollaborators();
        sendTeamCodeHeartbeat();
    } catch (err) {
        showHubToast(err.message || 'Could not open file', true);
    }
}

async function openNewTeamCodePrompt() {
    const filename = await openHubPromptModal({
        title: 'New TeamCode File',
        message: 'Enter new code filename (e.g. TeleOpDrive.java or auto.py):',
        placeholder: 'TeleOpDrive.java',
        confirmLabel: 'Create File'
    });
    if (!filename || !filename.trim()) return;
    try {
        const starter = `// ${filename.trim()} — Infinity Net TeamCode\n`;
        const res = await fetch('/api/teamcode', {
            method: 'POST',
            headers: getAuthHeaders(true),
            body: JSON.stringify({ filename: filename.trim(), content: starter, commit_note: 'Created file' })
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Create failed');
        await loadTeamCodeFiles(false);
        await openTeamCodeFile(data.id);
        showHubToast(`Created ${data.filename}`);
    } catch (err) {
        showHubToast(err.message || 'Failed to create file', true);
    }
}

async function uploadTeamCodeFile(event) {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    try {
        const content = await file.text();
        const existing = teamCodeState.files.find((f) => String(f.filename || '').toLowerCase() === file.name.toLowerCase());
        const res = await fetch('/api/teamcode', {
            method: 'POST',
            headers: getAuthHeaders(true),
            body: JSON.stringify({ filename: file.name, content, commit_note: `Uploaded ${file.name}` })
        });
        const data = ((await safeParseJson(res)) || {});
        if (res.status === 409 || (existing && !res.ok)) {
            const target = existing || teamCodeState.files.find((f) => String(f.filename || '').toLowerCase() === file.name.toLowerCase());
            if (target) {
                const okRev = await openHubConfirmModal({
                    title: 'Upload New Revision?',
                    message: `"${file.name}" already exists (v${target.revision}). Upload this file as a new revision?`,
                    confirmLabel: 'Upload Revision'
                });
                if (!okRev) return;
                const putRes = await fetch('/api/teamcode', {
                    method: 'PUT',
                    headers: getAuthHeaders(true),
                    body: JSON.stringify({
                        id: target.id,
                        content,
                        expected_revision: target.revision,
                        commit_note: `Uploaded revision of ${file.name}`,
                        force: true
                    })
                });
                const putData = ((await safeParseJson(putRes)) || {});
                if (!putRes.ok) throw new Error(putData.error || 'Revision upload failed');
                await loadTeamCodeFiles(false);
                await openTeamCodeFile(target.id);
                showHubToast(`Uploaded ${file.name} as v${putData.revision}`);
                return;
            }
        }
        if (!res.ok) throw new Error(data.error || 'Upload failed');
        await loadTeamCodeFiles(false);
        await openTeamCodeFile(data.id);
        showHubToast(`Encrypted & uploaded ${file.name}`);
    } catch (err) {
        showHubToast(err.message || 'Upload failed', true);
    }
}

async function saveActiveTeamCode(force = false) {
    if (!teamCodeState.activeFile) {
        showHubToast('Select or create a file first', true);
        return;
    }
    const content = document.getElementById('teamcode-editor').value;
    const language = document.getElementById('teamcode-language-select').value;
    const noteEl = document.getElementById('teamcode-commit-note');
    const commitNote = (noteEl?.value || '').trim() || 'Collaborative edit';

    try {
        const res = await fetch('/api/teamcode', {
            method: 'PUT',
            headers: getAuthHeaders(true),
            body: JSON.stringify({
                id: teamCodeState.activeFile.id,
                content,
                language,
                expected_revision: teamCodeState.activeFile.revision,
                commit_note: commitNote,
                force
            })
        });
        const data = ((await safeParseJson(res)) || {});
        if (res.status === 409 && data.conflict) {
            teamCodeState.conflict = data;
            document.getElementById('teamcode-conflict-msg').textContent = data.error;
            document.getElementById('teamcode-conflict-banner').classList.remove('hidden');
            showHubToast('Edit conflict detected — choose how to resolve', true);
            return;
        }
        if (!res.ok) throw new Error(data.error || 'Save failed');
        if (noteEl) noteEl.value = '';
        document.getElementById('teamcode-conflict-banner').classList.add('hidden');
        teamCodeState.conflict = null;
        await openTeamCodeFile(teamCodeState.activeFile.id);
        await loadTeamCodeFiles(false);
        showHubToast(`Saved encrypted revision v${data.revision}`);
    } catch (err) {
        showHubToast(err.message || 'Save failed', true);
    }
}

async function resolveTeamCodeConflict(mode) {
    if (mode === 'reload' && teamCodeState.activeFile) {
        await openTeamCodeFile(teamCodeState.activeFile.id);
        showHubToast('Loaded latest teammate revision');
    } else if (mode === 'overwrite') {
        await saveActiveTeamCode(true);
    }
}

function renderTeamCodeVersions() {
    const list = document.getElementById('teamcode-versions-list');
    const count = document.getElementById('teamcode-version-count');
    if (count) count.textContent = String(teamCodeState.versions.length);
    if (!list) return;
    if (!teamCodeState.versions.length) {
        list.innerHTML = '<div class="text-xs text-slate-400">No versions yet.</div>';
        return;
    }
    list.innerHTML = teamCodeState.versions.map((v) => {
        const current = teamCodeState.activeFile && v.revision === teamCodeState.activeFile.revision;
        return `<div class="glass-well p-2.5 space-y-1.5 border ${current ? 'border-emerald-400/50' : 'border-white/10'}">
            <div class="flex items-center justify-between font-mono-tech text-[11px]">
                <span class="font-bold ${current ? 'text-emerald-300' : 'text-white'}">v${v.revision}${current ? ' (latest)' : ''}</span>
                <span class="text-slate-400">@${escapeHtml(v.author_username)}</span>
            </div>
            <div class="text-[11px] text-slate-300 truncate">${escapeHtml(v.commit_note || 'Saved edit')}</div>
            <div class="flex gap-1.5 pt-0.5">
                <button type="button" onclick="previewTeamCodeVersion(${v.revision})" class="btn-glass px-2 py-0.5 text-[10px]">View</button>
                ${current ? '' : `<button type="button" onclick="restoreTeamCodeVersion(${v.revision})" class="btn-neon px-2 py-0.5 text-[10px]">Restore</button>`}
            </div>
        </div>`;
    }).join('');
}

async function previewTeamCodeVersion(rev) {
    if (!teamCodeState.activeFile) return;
    try {
        const res = await fetch(`/api/teamcode?id=${teamCodeState.activeFile.id}&version=${rev}`, { headers: getAuthHeaders() });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Could not load version');
        const ed = document.getElementById('teamcode-editor');
        if (ed) { ed.value = data.version.content || ''; ed.readOnly = true; }
        teamCodeState.previewingRev = rev;
        const saveBtn = document.getElementById('teamcode-save-btn');
        if (saveBtn) saveBtn.disabled = true;
        const msg = document.getElementById('teamcode-preview-msg');
        if (msg) msg.textContent = `Previewing read-only v${rev} (latest is v${teamCodeState.activeFile.revision})`;
        document.getElementById('teamcode-preview-banner')?.classList.remove('hidden');
    } catch (err) {
        showHubToast(err.message || 'Preview failed', true);
    }
}

async function restorePreviewedTeamCode() {
    if (teamCodeState.previewingRev) {
        const rev = teamCodeState.previewingRev;
        exitTeamCodePreview();
        await restoreTeamCodeVersion(rev);
    }
}

function exitTeamCodePreview() {
    teamCodeState.previewingRev = null;
    const ed = document.getElementById('teamcode-editor');
    if (ed) {
        ed.readOnly = false;
        if (teamCodeState.activeFile) ed.value = teamCodeState.activeFile.content || '';
    }
    const saveBtn = document.getElementById('teamcode-save-btn');
    if (saveBtn) saveBtn.disabled = false;
    document.getElementById('teamcode-preview-banner')?.classList.add('hidden');
}

async function renameActiveTeamCode() {
    if (!teamCodeState.activeFile) return;
    const next = await openHubPromptModal({
        title: 'Rename Code File',
        message: 'Enter new filename:',
        defaultValue: teamCodeState.activeFile.filename,
        confirmLabel: 'Rename'
    });
    if (!next || !next.trim() || next.trim() === teamCodeState.activeFile.filename) return;
    const { ok, data } = await infinityApiFetch('/api/teamcode', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'rename', file_id: teamCodeState.activeFile.id, filename: next.trim() })
    });
    if (!ok) { showHubToast(data?.error || 'Rename failed', true); return; }
    teamCodeState.activeFile.filename = data.filename || next.trim();
    document.getElementById('teamcode-active-filename').textContent = teamCodeState.activeFile.filename;
    await loadTeamCodeFiles(false);
    showHubToast('Renamed to ' + teamCodeState.activeFile.filename);
}

async function restoreTeamCodeVersion(rev) {
    if (!teamCodeState.activeFile) return;
    try {
        const res = await fetch('/api/teamcode', {
            method: 'POST',
            headers: getAuthHeaders(true),
            body: JSON.stringify({ action: 'restore', file_id: teamCodeState.activeFile.id, version: rev })
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Restore failed');
        await openTeamCodeFile(teamCodeState.activeFile.id);
        await loadTeamCodeFiles(false);
        showHubToast(`Restored v${rev} as new revision v${data.revision}`);
    } catch (err) {
        showHubToast(err.message || 'Restore failed', true);
    }
}

function downloadActiveTeamCode() {
    if (!teamCodeState.activeFile) return;
    downloadBlobFile(new Blob([document.getElementById('teamcode-editor').value], { type: 'text/plain;charset=utf-8' }), teamCodeState.activeFile.filename);
}

async function deleteActiveTeamCode() {
    if (!teamCodeState.activeFile) return;
    const okConfirm = await openHubConfirmModal({
        title: 'Delete Code File',
        message: `Delete ${teamCodeState.activeFile.filename} and all its versions?`,
        confirmLabel: 'Delete',
        danger: true
    });
    if (!okConfirm) return;
    try {
        const res = await fetch(`/api/teamcode?id=${teamCodeState.activeFile.id}`, {
            method: 'DELETE',
            headers: getAuthHeaders()
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Delete failed');
        teamCodeState.activeFile = null;
        teamCodeState.versions = [];
        document.getElementById('teamcode-active-filename').textContent = 'Select or create a file';
        document.getElementById('teamcode-editor').value = '';
        await loadTeamCodeFiles(false);
        renderTeamCodeVersions();
        showHubToast('Code file deleted');
    } catch (err) {
        showHubToast(err.message || 'Delete failed', true);
    }
}

function renderTeamCodeCollaborators() {
    const el = document.getElementById('teamcode-collab-text');
    if (!el) return;
    if (!teamCodeState.activeFile) {
        el.textContent = 'Open a file to start collaborating';
        return;
    }
    const names = teamCodeState.collaborators.map(c => `@${c.username} (L${c.cursor_line || 1})`);
    el.textContent = names.length
        ? `Live now: ${names.join(', ')} · auto-checking revisions every 5s`
        : 'You are editing solo · auto-checking revisions every 5s';
}

async function sendTeamCodeHeartbeat() {
    if (!teamCodeState.activeFile || hubState.activeTab !== 'teamcode' || !hubState.user) return;
    try {
        const editor = document.getElementById('teamcode-editor');
        const cursorLine = editor ? editor.value.slice(0, editor.selectionStart || 0).split('\n').length : 1;
        const res = await fetch('/api/teamcode', {
            method: 'POST',
            headers: getAuthHeaders(true),
            body: JSON.stringify({ action: 'heartbeat', file_id: teamCodeState.activeFile.id, cursor_line: cursorLine })
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) return;
        teamCodeState.collaborators = data.collaborators || [];
        renderTeamCodeCollaborators();
        if (data.revision && data.revision > teamCodeState.activeFile.revision) {
            document.getElementById('teamcode-conflict-msg').textContent = `A teammate just saved revision v${data.revision}. Load it to stay in sync.`;
            document.getElementById('teamcode-conflict-banner').classList.remove('hidden');
        }
    } catch {
        // Ignore transient heartbeat errors
    }
}

// ----------------------------------------------------------------------------
// HTML WIDGETS (localStorage-first + encrypted team share + sandboxed iframe)
// ----------------------------------------------------------------------------
function widgetsStorageKey() {
    return `${WIDGETS_STORE_PREFIX}${hubState.user?.group_id || '17034'}`;
}

function readLocalWidgets() {
    try {
        const raw = JSON.parse(localStorage.getItem(widgetsStorageKey()) || '[]');
        return Array.isArray(raw) ? raw : [];
    } catch {
        return [];
    }
}

function writeLocalWidgets(list) {
    try { localStorage.setItem(widgetsStorageKey(), JSON.stringify(list)); } catch {}
}

function toggleWidgetBuilder(show, editLocalId = null) {
    const card = document.getElementById('widget-builder-card');
    if (!card) return;
    card.classList.toggle('hidden', !show);
    const heading = card.querySelector('h3');
    if (!show) {
        hubState.editingWidgetLocalId = null;
        if (heading) heading.textContent = '// CREATE OR SHARE HTML WIDGET';
        return;
    }
    hubState.editingWidgetLocalId = editLocalId || null;
    if (heading) {
        heading.textContent = editLocalId ? '// EDIT HTML WIDGET' : '// CREATE OR SHARE HTML WIDGET';
    }
}

function editHtmlWidget(localId) {
    const target = readLocalWidgets().find((w) => w.local_id === localId);
    if (!target) return;
    document.getElementById('widget-title-input').value = target.title || '';
    document.getElementById('widget-desc-input').value = target.description || '';
    document.getElementById('widget-category-input').value = target.category || 'CUSTOM';
    document.getElementById('widget-accent-input').value = safeHexColor(target.accent, '#10b981');
    document.getElementById('widget-html-input').value = target.html || '';
    const toggle = document.getElementById('widget-share-team-toggle');
    if (toggle) toggle.checked = Boolean(target.remote_id);
    toggleWidgetBuilder(true, localId);
    document.getElementById('widget-builder-card')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}
window.editHtmlWidget = editHtmlWidget;

function loadWidgetTemplate(kind) {
    const titleEl = document.getElementById('widget-title-input');
    const descEl = document.getElementById('widget-desc-input');
    const catEl = document.getElementById('widget-category-input');
    const htmlEl = document.getElementById('widget-html-input');
    if (kind === 'timer') {
        titleEl.value = 'FTC Match Timer';
        descEl.value = 'Quick 2:30 match countdown timer';
        catEl.value = 'TIMER';
        htmlEl.value = `<!DOCTYPE html><html><body style="margin:0;padding:18px;background:#09110e;color:#e2f8f0;font-family:system-ui;text-align:center">
<div id="t" style="font-size:48px;font-weight:800;letter-spacing:2px;margin:10px 0">02:30</div>
<button onclick="start()" style="padding:8px 16px;border-radius:8px;border:0;background:#10b981;color:#04100b;font-weight:700;cursor:pointer">Start</button>
<button onclick="reset()" style="padding:8px 16px;border-radius:8px;border:1px solid #334155;background:#111827;color:#fff;cursor:pointer;margin-left:6px">Reset</button>
<script>let s=150,i=null;function draw(){document.getElementById('t').textContent=String(Math.floor(s/60)).padStart(2,'0')+':'+String(s%60).padStart(2,'0')}function start(){if(i)return;i=setInterval(()=>{if(s>0){s--;draw()}else{clearInterval(i);i=null}},1000)}function reset(){clearInterval(i);i=null;s=150;draw()}</script></body></html>`;
    } else if (kind === 'counter') {
        titleEl.value = 'Alliance Score Counter';
        descEl.value = 'Live tap-to-score counter for practice';
        catEl.value = 'SCORE';
        htmlEl.value = `<!DOCTYPE html><html><body style="margin:0;padding:18px;background:#09110e;color:#e2f8f0;font-family:system-ui;text-align:center">
<div id="n" style="font-size:52px;font-weight:800;margin:8px 0">0</div>
<button onclick="add(2)" style="padding:10px 14px;border-radius:8px;border:0;background:#10b981;color:#04100b;font-weight:700">+2</button>
<button onclick="add(5)" style="padding:10px 14px;border-radius:8px;border:0;background:#22d3ee;color:#04100b;font-weight:700;margin-left:6px">+5</button>
<button onclick="add(20)" style="padding:10px 14px;border-radius:8px;border:0;background:#a78bfa;color:#04100b;font-weight:700;margin-left:6px">+20</button>
<button onclick="n=0;draw()" style="padding:10px 14px;border-radius:8px;border:1px solid #334155;background:#111827;color:#fff;margin-left:6px">Reset</button>
<script>let n=0;function draw(){document.getElementById('n').textContent=n}function add(x){n+=x;draw()}</script></body></html>`;
    } else {
        titleEl.value = 'Pre-Match Checklist';
        descEl.value = 'Fast pit verification widget';
        catEl.value = 'CHECKLIST';
        htmlEl.value = `<!DOCTYPE html><html><body style="margin:0;padding:16px;background:#09110e;color:#e2f8f0;font-family:system-ui;font-size:14px">
<div style="font-weight:800;margin-bottom:10px;color:#34d399">PRE-MATCH CHECK</div>
<label style="display:block;margin:6px 0"><input type="checkbox"> Battery >= 13.0V & strapped</label>
<label style="display:block;margin:6px 0"><input type="checkbox"> Auto OpMode selected</label>
<label style="display:block;margin:6px 0"><input type="checkbox"> Alliance marker set</label>
<label style="display:block;margin:6px 0"><input type="checkbox"> Bumpers & fasteners checked</label>
</body></html>`;
    }
}

async function saveHtmlWidget() {
    const title = (document.getElementById('widget-title-input')?.value || '').trim();
    const description = (document.getElementById('widget-desc-input')?.value || '').trim();
    const category = document.getElementById('widget-category-input')?.value || 'CUSTOM';
    const accent = document.getElementById('widget-accent-input')?.value || '#10b981';
    const html = document.getElementById('widget-html-input')?.value || '';
    const shareTeam = Boolean(document.getElementById('widget-share-team-toggle')?.checked);
    if (!title || !html.trim()) {
        showHubToast('Widget title and HTML code are required', true);
        return;
    }

    const local = readLocalWidgets();
    const editId = hubState.editingWidgetLocalId;
    const existingIdx = editId ? local.findIndex((w) => w.local_id === editId) : -1;
    const existing = existingIdx >= 0 ? local[existingIdx] : null;
    const entry = existing
        ? {
            ...existing,
            title,
            description,
            category,
            accent,
            html,
            updated_at: new Date().toISOString()
        }
        : {
            local_id: `w_${Date.now()}`,
            remote_id: null,
            title,
            description,
            category,
            accent,
            html,
            author_username: hubState.user?.username || 'local',
            updated_at: new Date().toISOString()
        };

    let syncErrorMsg = '';
    if (shareTeam && hubState.user) {
        try {
            const method = entry.remote_id ? 'PUT' : 'POST';
            const body = entry.remote_id
                ? { id: entry.remote_id, title, description, category, accent, html }
                : { title, description, category, accent, html };
            const res = await fetch('/api/widgets', {
                method,
                headers: getAuthHeaders(true),
                body: JSON.stringify(body)
            });
            const data = ((await safeParseJson(res)) || {});
            if (res.ok && data.widget) {
                entry.remote_id = data.widget.id;
                entry.updated_at = data.widget.updated_at || entry.updated_at;
            } else {
                syncErrorMsg = data?.error || `HTTP ${res.status}`;
            }
        } catch {
            syncErrorMsg = 'network error';
        }
    }

    if (existingIdx >= 0) {
        local[existingIdx] = entry;
    } else {
        local.unshift(entry);
    }
    writeLocalWidgets(local);
    renderWidgetsGrid();
    toggleWidgetBuilder(false);
    document.getElementById('widget-title-input').value = '';
    document.getElementById('widget-desc-input').value = '';
    document.getElementById('widget-html-input').value = '';
    if (syncErrorMsg) {
        showHubToast(`Saved locally; team share failed: ${syncErrorMsg}`, true);
    } else if (existingIdx >= 0) {
        showHubToast(entry.remote_id && shareTeam ? 'Widget updated & synced with team' : 'Widget updated locally');
    } else {
        showHubToast(entry.remote_id ? 'Widget saved locally & shared with team' : 'Widget saved in local storage');
    }
}

async function syncSharedTeamWidgets(showToast = false) {
    try {
        const res = await fetch('/api/widgets', { headers: getAuthHeaders() });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Sync failed');
        const remoteList = Array.isArray(data.widgets) ? data.widgets : [];
        const remoteMap = new Map(remoteList.map((rw) => [Number(rw.id), rw]));
        const prevLocal = readLocalWidgets();
        const kept = [];
        let pruned = 0;
        for (const lw of prevLocal) {
            if (lw.remote_id) {
                const rw = remoteMap.get(Number(lw.remote_id));
                if (!rw) {
                    pruned++;
                    continue;
                }
                kept.push({
                    ...lw,
                    title: rw.title,
                    description: rw.description,
                    category: rw.category,
                    accent: rw.accent,
                    html: rw.html,
                    author_username: rw.author_username,
                    updated_at: rw.updated_at
                });
                remoteMap.delete(Number(lw.remote_id));
            } else {
                kept.push(lw);
            }
        }
        let added = 0;
        for (const rw of remoteMap.values()) {
            kept.unshift({
                local_id: `wr_${rw.id}`,
                remote_id: rw.id,
                title: rw.title,
                description: rw.description,
                category: rw.category,
                accent: rw.accent,
                html: rw.html,
                author_username: rw.author_username,
                updated_at: rw.updated_at
            });
            added++;
        }
        writeLocalWidgets(kept);
        renderWidgetsGrid();
        if (showToast) {
            const parts = [];
            if (added) parts.push(`added ${added}`);
            if (pruned) parts.push(`pruned ${pruned}`);
            showHubToast(parts.length ? `Synced team widgets (${parts.join(', ')})` : 'Team widgets up to date');
        }
    } catch (err) {
        if (showToast) showHubToast(err.message || 'Widget sync failed', true);
    }
}

async function deleteHtmlWidget(localId) {
    const local = readLocalWidgets();
    const target = local.find(w => w.local_id === localId);
    if (!target) return;
    if (target.remote_id) {
        const delRemote = await openHubConfirmModal({
            title: 'Delete Shared Widget Copy?',
            message: `"${target.title}" is shared with your team. Also delete the shared database copy for everyone?`,
            confirmLabel: 'Delete Shared Copy',
            danger: true
        });
        if (delRemote) {
            try {
                const res = await fetch(`/api/widgets?id=${target.remote_id}`, { method: 'DELETE', headers: getAuthHeaders() });
                if (!res.ok) {
                    const errData = ((await safeParseJson(res)) || {});
                    showHubToast(errData?.error || 'Could not delete shared team copy', true);
                    return;
                }
            } catch {
                showHubToast('Network error deleting shared team copy', true);
                return;
            }
        }
    }
    writeLocalWidgets(local.filter(w => w.local_id !== localId));
    renderWidgetsGrid();
    showHubToast('Widget removed');
}

function exportLocalWidgetsJson() {
    downloadBlobFile(new Blob([JSON.stringify(readLocalWidgets(), null, 2)], { type: 'application/json' }), `infinitynet-widgets-${hubState.user?.group_id || 'team'}.json`);
}

async function importLocalWidgetsJson(event) {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    try {
        const items = JSON.parse(await file.text());
        if (!Array.isArray(items)) throw new Error('Expected a JSON array of widgets');
        const local = readLocalWidgets();
        for (const it of items) {
            if (it && it.title && it.html) {
                local.unshift({
                    local_id: `wi_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
                    remote_id: null,
                    title: String(it.title).slice(0, 80),
                    description: String(it.description || '').slice(0, 200),
                    category: String(it.category || 'CUSTOM').toUpperCase(),
                    accent: safeHexColor(it.accent, '#10b981'),
                    html: String(it.html),
                    author_username: hubState.user?.username || 'import',
                    updated_at: new Date().toISOString()
                });
            }
        }
        writeLocalWidgets(local);
        renderWidgetsGrid();
        showHubToast('Widgets imported to local storage');
    } catch (err) {
        showHubToast(err.message || 'Invalid widget JSON', true);
    }
}

function renderWidgetsGrid() {
    const grid = document.getElementById('widgets-grid');
    if (!grid) return;
    const widgets = readLocalWidgets();
    if (!widgets.length) {
        grid.innerHTML = '<div class="md:col-span-2 liquid-glass p-6 text-center text-sm text-slate-400">No HTML widgets yet. Click <strong>+ Add Widget</strong> or <strong>Sync Team Widgets</strong> to pull shared apps into your local storage.</div>';
        return;
    }
    grid.innerHTML = '';
    widgets.forEach((w) => {
        const card = document.createElement('div');
        const safeAccent = safeHexColor(w.accent, '#10b981');
        card.className = 'liquid-glass p-4 space-y-2.5';
        card.style.borderColor = `${safeAccent}44`;

        const header = document.createElement('div');
        header.className = 'flex items-start justify-between gap-2';
        header.innerHTML = `<div class="min-w-0">
            <div class="font-mono-tech text-[10px]" style="color:${safeAccent}">${escapeHtml(w.category || 'TOOL')} ${w.remote_id ? '· SHARED' : '· LOCAL'}</div>
            <div class="font-bold text-white truncate">${escapeHtml(w.title)}</div>
            <div class="text-xs text-slate-400 truncate">${escapeHtml(w.description || `By @${w.author_username || 'local'}`)}</div>
        </div>`;

        const btnGroup = document.createElement('div');
        btnGroup.className = 'flex flex-wrap justify-end gap-1.5 flex-shrink-0';
        const fsBtn = document.createElement('button');
        fsBtn.type = 'button';
        fsBtn.className = 'btn-glass px-2 py-1 text-[11px]';
        fsBtn.textContent = 'Fullscreen';
        fsBtn.onclick = () => openAppFullscreen({
            widgetId: w.remote_id ? Number(w.remote_id) : null,
            title: w.title,
            category: w.category || 'TOOL',
            accent: safeHexColor(w.accent, '#10b981'),
            subtitle: `${w.remote_id ? 'Shared Team Widget' : 'Local Widget'} · by @${w.author_username || 'local'}`,
            html: String(w.html || '')
        });
        const editBtn = document.createElement('button');
        editBtn.type = 'button';
        editBtn.className = 'btn-glass px-2 py-1 text-[11px] text-cyan-200 border-cyan-400/35';
        editBtn.textContent = 'Edit';
        editBtn.onclick = () => editHtmlWidget(w.local_id);
        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'btn-glass px-2 py-1 text-[11px] text-rose-300 border-rose-500/35';
        delBtn.textContent = 'Remove';
        delBtn.onclick = () => deleteHtmlWidget(w.local_id);
        btnGroup.appendChild(fsBtn);
        btnGroup.appendChild(editBtn);
        btnGroup.appendChild(delBtn);
        header.appendChild(btnGroup);

        const iframe = document.createElement('iframe');
        iframe.className = 'widget-iframe';
        iframe.setAttribute('sandbox', 'allow-scripts');
        iframe.setAttribute('title', w.title);
        assignSandboxedAppSrcdoc(iframe, String(w.html || ''));

        card.appendChild(header);
        card.appendChild(iframe);
        grid.appendChild(card);
    });
}

// ----------------------------------------------------------------------------
// ADMIN SETTINGS (Encrypted Team Groq Key + Data Export & Deletion)
// ----------------------------------------------------------------------------
async function loadTeamSettings(showToast = false) {
    try {
        const res = await fetch('/api/settings', { headers: getAuthHeaders() });
        if (handleMaybe401(res)) return;
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Could not load settings');

        const isAdmin = data.role === 'ADMIN';
        const badge = document.getElementById('settings-groq-badge');
        const hintRow = document.getElementById('settings-groq-hint-row');
        const hintTxt = document.getElementById('settings-groq-hint-text');
        const srcTxt = document.getElementById('settings-groq-source-text');
        const form = document.getElementById('settings-groq-form');
        const adminNote = document.getElementById('settings-admin-only-note');
        const exportBtn = document.getElementById('settings-export-btn');
        const deletePanel = document.getElementById('settings-delete-panel');
        const confirmInput = document.getElementById('settings-delete-confirm');

        if (badge) {
            badge.textContent = data.groq?.configured ? `ACTIVE (${String(data.groq.key_source || 'TEAM').toUpperCase()})` : 'NOT CONFIGURED';
            badge.className = `glass-well px-2.5 py-0.5 font-mono-tech text-[10px] ${data.groq?.configured ? 'text-emerald-300' : 'text-amber-300'}`;
        }
        if (hintRow && data.groq?.configured) {
            hintRow.classList.remove('hidden');
            if (hintTxt) hintTxt.textContent = data.groq.key_hint ? `Saved key: ${data.groq.key_hint}` : 'Using server-level GROQ_API_KEY';
            if (srcTxt) srcTxt.textContent = data.groq.key_source || 'team';
        } else if (hintRow) {
            hintRow.classList.add('hidden');
        }
        const modelSel = document.getElementById('settings-groq-model-select');
        if (modelSel && data.groq?.preferred_model) modelSel.value = data.groq.preferred_model;

        if (form) form.classList.toggle('hidden', !isAdmin);
        if (adminNote) adminNote.classList.toggle('hidden', isAdmin);
        if (exportBtn) exportBtn.disabled = !isAdmin;
        if (deletePanel) deletePanel.classList.toggle('hidden', !isAdmin);
        if (confirmInput && data.team?.id) confirmInput.placeholder = `Type DELETE ${data.team.id} to confirm`;

        const countsEl = document.getElementById('settings-data-counts');
        if (countsEl) {
            if (isAdmin && data.counts) {
                countsEl.innerHTML = Object.entries(data.counts).map(([k, v]) =>
                    `<div class="glass-well px-3 py-2 flex items-center justify-between">
                        <span class="text-slate-400 truncate">${escapeHtml(k.replace(/_/g, ' '))}</span>
                        <span class="text-emerald-300 font-bold">${Number(v || 0)}</span>
                    </div>`
                ).join('');
            } else {
                countsEl.innerHTML = '<div class="col-span-full text-xs text-slate-400">Data export and deletion controls are restricted to team ADMINs.</div>';
            }
        }
        if (showToast) showHubToast('Settings synced');
    } catch (err) {
        showHubToast(err.message || 'Settings unavailable', true);
    }
}

async function saveTeamGroqKey(e) {
    e.preventDefault();
    const apiKey = (document.getElementById('settings-groq-key-input')?.value || '').trim();
    const preferredModel = document.getElementById('settings-groq-model-select')?.value || 'openai/gpt-oss-120b';
    if (!apiKey) {
        showHubToast('Paste your Groq API key first', true);
        return;
    }
    try {
        const res = await fetch('/api/settings', {
            method: 'POST',
            headers: getAuthHeaders(true),
            body: JSON.stringify({ action: 'save_groq_key', api_key: apiKey, preferred_model: preferredModel })
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Failed to save key');
        document.getElementById('settings-groq-key-input').value = '';
        showHubToast(data.message || 'Groq API key encrypted & saved');
        await loadTeamSettings(false);
    } catch (err) {
        showHubToast(err.message || 'Key save failed', true);
    }
}

async function deleteTeamGroqKey() {
    const okConfirm = await openHubConfirmModal({
        title: 'Remove Groq API Key',
        message: "Remove your team's encrypted Groq API key?",
        confirmLabel: 'Remove Key',
        danger: true
    });
    if (!okConfirm) return;
    try {
        const res = await fetch('/api/settings', {
            method: 'POST',
            headers: getAuthHeaders(true),
            body: JSON.stringify({ action: 'delete_groq_key' })
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Failed to remove key');
        showHubToast(data.message || 'Groq key removed');
        await loadTeamSettings(false);
    } catch (err) {
        showHubToast(err.message || 'Remove failed', true);
    }
}

async function saveTeamGroqModelOnly() {
    const preferredModel = document.getElementById('settings-groq-model-select')?.value || 'openai/gpt-oss-120b';
    const { ok, data } = await infinityApiFetch('/api/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'update_groq_model', preferred_model: preferredModel })
    });
    if (!ok) { showHubToast(data?.error || 'Could not update model', true); return; }
    showHubToast(data?.message || ('Model set to ' + preferredModel));
    await loadTeamSettings(false);
}

async function exportTeamDataArchive() {
    try {
        const res = await fetch('/api/settings?action=export', { headers: getAuthHeaders() });
        if (!res.ok) {
            const d = ((await safeParseJson(res)) || {});
            throw new Error(d.error || 'Export failed');
        }
        const blob = await res.blob();
        downloadBlobFile(blob, `infinitynet-team-${hubState.user?.group_id || 'export'}.json`);
        showHubToast('Team data archive exported');
    } catch (err) {
        showHubToast(err.message || 'Export failed', true);
    }
}

async function deleteTeamData() {
    const mod = document.getElementById('settings-delete-scope')?.value || '';
    const confirmText = (document.getElementById('settings-delete-confirm')?.value || '').trim();
    const scope = mod === 'all_data' ? 'all_data' : 'module';
    try {
        const res = await fetch('/api/settings', {
            method: 'POST',
            headers: getAuthHeaders(true),
            body: JSON.stringify({ action: 'delete_data', scope, module: mod, confirm: confirmText })
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Deletion failed');
        document.getElementById('settings-delete-confirm').value = '';
        showHubToast(data.message || 'Data deleted');
        await loadTeamSettings(false);
    } catch (err) {
        showHubToast(err.message || 'Deletion failed', true);
    }
}

// ----------------------------------------------------------------------------
// DASHBOARD INSTALLED APPS (from team_widgets / App Store installs)
// ----------------------------------------------------------------------------
const appStoreJustInstalledWidgetIds = new Set();
let appStoreLastInstalledListingId = null;
const installedWidgetsCache = new Map();
let activeFullscreenApp = null;
let fullscreenListenersBound = false;

function getPinnedSidebarAppsKey() {
    const gid = hubState.user?.group_id || 'default';
    return `infinitynet_sidebar_pinned_apps_v1_${gid}`;
}

function loadPinnedSidebarApps() {
    try {
        const raw = localStorage.getItem(getPinnedSidebarAppsKey());
        if (!raw) return [];
        const parsed = JSON.parse(raw);
        return Array.isArray(parsed)
            ? parsed.filter((x) => x && Number.isInteger(Number(x.widgetId)) && Number(x.widgetId) > 0)
            : [];
    } catch {
        return [];
    }
}

function savePinnedSidebarApps(list) {
    try {
        localStorage.setItem(getPinnedSidebarAppsKey(), JSON.stringify(list));
    } catch {
        // Ignore storage errors (private mode / quota).
    }
}

function isAppPinnedToSidebar(widgetId) {
    const target = Number(widgetId);
    if (!target) return false;
    return loadPinnedSidebarApps().some((x) => Number(x.widgetId) === target);
}

function unpinWidgetFromSidebar(widgetId) {
    const target = Number(widgetId);
    if (!target) return;
    const current = loadPinnedSidebarApps();
    const next = current.filter((x) => Number(x.widgetId) !== target);
    if (next.length !== current.length) {
        savePinnedSidebarApps(next);
        renderPinnedSidebarApps();
    }
}

function togglePinAppToSidebar(appInfo) {
    const wid = Number(appInfo?.widgetId || 0);
    if (!wid) return false;
    const current = loadPinnedSidebarApps();
    const exists = current.some((x) => Number(x.widgetId) === wid);
    let next;
    if (exists) {
        next = current.filter((x) => Number(x.widgetId) !== wid);
        showHubToast(`Unpinned "${appInfo.title || 'App'}" from sidebar`);
    } else {
        next = [...current, {
            widgetId: wid,
            title: String(appInfo.title || 'App').slice(0, 80),
            category: String(appInfo.category || 'TOOL').slice(0, 20),
            accent: String(appInfo.accent || '#10b981').slice(0, 20)
        }];
        showHubToast(`Pinned "${appInfo.title || 'App'}" to sidebar`);
    }
    savePinnedSidebarApps(next);
    renderPinnedSidebarApps();
    syncFullscreenPinButton();
    return !exists;
}

function renderPinnedSidebarApps() {
    const group = document.getElementById('hub-nav-group-pinnedapps');
    const panel = document.getElementById('hub-nav-panel-pinnedapps');
    const countEl = document.getElementById('hub-nav-pinned-count');
    if (!group || !panel) return;

    const pinned = loadPinnedSidebarApps();
    if (countEl) countEl.textContent = String(pinned.length);
    if (!pinned.length) {
        group.classList.add('hidden');
        panel.innerHTML = '';
        return;
    }

    group.classList.remove('hidden');
    panel.innerHTML = '';
    pinned.forEach((item) => {
        const row = document.createElement('div');
        row.className = 'hub-pinned-app-row';

        const launchBtn = document.createElement('button');
        launchBtn.type = 'button';
        launchBtn.className = 'hub-sidebar-link btn-glass';
        launchBtn.title = `Open ${item.title} full screen`;

        const dot = document.createElement('span');
        dot.className = 'hub-pinned-app-dot';
        dot.style.color = item.accent || '#10b981';
        dot.style.background = item.accent || '#10b981';

        const label = document.createElement('span');
        label.className = 'hub-nav-text';
        label.textContent = item.title || 'Pinned App';

        launchBtn.appendChild(dot);
        launchBtn.appendChild(label);
        launchBtn.addEventListener('click', () => {
            if (window.innerWidth < 1024) {
                document.getElementById('hub-sidebar')?.classList.remove('is-open');
                document.getElementById('hub-sidebar-backdrop')?.classList.remove('is-open');
            }
            launchPinnedSidebarApp(item);
        });

        const unpinBtn = document.createElement('button');
        unpinBtn.type = 'button';
        unpinBtn.className = 'hub-pinned-unpin-btn';
        unpinBtn.title = `Unpin ${item.title} from sidebar`;
        unpinBtn.setAttribute('aria-label', `Unpin ${item.title} from sidebar`);
        unpinBtn.textContent = '×';
        unpinBtn.addEventListener('click', (ev) => {
            ev.stopPropagation();
            unpinWidgetFromSidebar(item.widgetId);
            if (hubState.activeTab === 'dashboard') loadDashboardInstalledApps();
            if (hubState.activeTab === 'appstore') loadAppStoreListings(false);
        });

        row.appendChild(launchBtn);
        row.appendChild(unpinBtn);
        panel.appendChild(row);
    });
}

async function launchPinnedSidebarApp(pinnedItem) {
    const wid = Number(pinnedItem.widgetId);
    let cached = installedWidgetsCache.get(wid);
    if (!cached) {
        try {
            const res = await fetch('/api/widgets', { headers: getAuthHeaders() });
            const data = ((await safeParseJson(res)) || {});
            if (res.ok && Array.isArray(data.widgets)) {
                data.widgets.forEach((w) => installedWidgetsCache.set(Number(w.id), w));
                cached = installedWidgetsCache.get(wid);
            }
        } catch {
            // Fall through to error toast
        }
    }
    if (!cached) {
        unpinWidgetFromSidebar(wid);
        showHubToast('This app is no longer installed on your team.', true);
        return;
    }
    openAppFullscreen({
        widgetId: Number(cached.id),
        title: cached.title || pinnedItem.title,
        category: cached.category || pinnedItem.category,
        accent: cached.accent || pinnedItem.accent,
        subtitle: 'Installed Team App · Sandboxed',
        html: cached.html || ''
    });
}

function createExpandIconSvg() {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('class', 'app-title-expand-icon');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    const path = document.createElementNS(ns, 'path');
    path.setAttribute('d', 'M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7');
    svg.appendChild(path);
    return svg;
}

function syncFullscreenPinButton() {
    const pinBtn = document.getElementById('app-fullscreen-pin-btn');
    if (!pinBtn) return;
    if (!activeFullscreenApp || !activeFullscreenApp.widgetId) {
        pinBtn.classList.add('hidden');
        return;
    }
    const pinned = isAppPinnedToSidebar(activeFullscreenApp.widgetId);
    pinBtn.classList.remove('hidden');
    pinBtn.classList.toggle('is-pinned', pinned);
    pinBtn.textContent = pinned ? 'Pinned in Sidebar' : 'Pin to Sidebar';
}

const APP_IFRAME_RAF60_SHIM = `<script>(function(){if(window.__infinityNetRaf60Patched)return;window.__infinityNetRaf60Patched=true;var nRAF=window.requestAnimationFrame&&window.requestAnimationFrame.bind(window);var nCAF=window.cancelAnimationFrame&&window.cancelAnimationFrame.bind(window);if(!nRAF)return;var STEP=1000/60,TOL=1.25,nextId=1,queue=new Map(),rafId=0,last=null,acc=0;function tick(now){rafId=0;if(queue.size===0){last=null;acc=0;return;}if(last===null){last=now;acc=STEP;}else{var dt=now-last;last=now;if(dt<0||dt>100)dt=STEP;acc+=dt;}if(acc+TOL>=STEP){acc-=STEP;if(acc>STEP)acc=0;if(acc<-TOL)acc=-TOL;var batch=Array.from(queue.values());queue.clear();for(var i=0;i<batch.length;i++){try{batch[i](now);}catch(e){setTimeout(function(err){throw err;},0,e);}}}if(queue.size>0&&!rafId){rafId=nRAF(tick);}}function pRAF(cb){if(typeof cb!=='function')return 0;var id=nextId++;queue.set(id,cb);if(!rafId){rafId=nRAF(tick);}return id;}function pCAF(id){queue.delete(id);if(queue.size===0&&rafId){if(nCAF)nCAF(rafId);rafId=0;last=null;acc=0;}}window.requestAnimationFrame=pRAF;window.cancelAnimationFrame=pCAF;if('webkitRequestAnimationFrame' in window)window.webkitRequestAnimationFrame=pRAF;if('webkitCancelAnimationFrame' in window)window.webkitCancelAnimationFrame=pCAF;})();<\\/script>`.replace('<\\/script>', '</' + 'script>');

function wrapSandboxedAppHtml(rawHtml, { lock60Fps = true } = {}) {
    const html = String(rawHtml || '');
    if (!lock60Fps || !html.trim()) return html;
    if (html.includes('__infinityNetRaf60Patched')) return html;
    if (/<head(?:\s[^>]*)?>/i.test(html)) {
        return html.replace(/<head(?:\s[^>]*)?>/i, (m) => m + APP_IFRAME_RAF60_SHIM);
    }
    if (/<html(?:\s[^>]*)?>/i.test(html)) {
        return html.replace(/<html(?:\s[^>]*)?>/i, (m) => m + '<head>' + APP_IFRAME_RAF60_SHIM + '</head>');
    }
    if (/^\s*<!doctype[^>]*>/i.test(html)) {
        return html.replace(/^\s*<!doctype[^>]*>/i, (m) => m + APP_IFRAME_RAF60_SHIM);
    }
    return APP_IFRAME_RAF60_SHIM + html;
}

function assignSandboxedAppSrcdoc(iframe, rawHtml, { lock60Fps = true } = {}) {
    if (!iframe) return;
    const wrapped = wrapSandboxedAppHtml(rawHtml, { lock60Fps });
    if (iframe.classList.contains('widget-iframe') && document.body.classList.contains('app-fullscreen-open')) {
        iframe.dataset.suspendedSrcdoc = wrapped;
        iframe.srcdoc = '';
        return;
    }
    delete iframe.dataset.suspendedSrcdoc;
    iframe.srcdoc = wrapped;
}

function suspendBackgroundAppIframes() {
    document.querySelectorAll('iframe.widget-iframe').forEach((f) => {
        f.style.visibility = 'hidden';
    });
}

function resumeBackgroundAppIframes() {
    document.querySelectorAll('iframe.widget-iframe').forEach((f) => {
        f.style.visibility = '';
        if (f.dataset.suspendedSrcdoc != null) {
            f.srcdoc = f.dataset.suspendedSrcdoc;
            delete f.dataset.suspendedSrcdoc;
        }
    });
}

function syncFullscreenFpsButton() {
    const fpsBtn = document.getElementById('app-fullscreen-fps-btn');
    if (!fpsBtn || !activeFullscreenApp) return;
    const locked = activeFullscreenApp.lock60Fps !== false;
    fpsBtn.classList.toggle('is-pinned', locked);
    fpsBtn.textContent = locked ? '60 FPS Lock' : 'Native Hz';
    fpsBtn.title = locked
        ? '60 FPS lock active (prevents 1.5-2x speed on 90Hz/120Hz/144Hz screens). Click for Native Hz.'
        : 'Running at native display refresh rate. Click to lock at 60 FPS.';
}

function bindFullscreenModalListeners() {
    if (fullscreenListenersBound) return;
    fullscreenListenersBound = true;
    const closeBtn = document.getElementById('app-fullscreen-close-btn');
    const pinBtn = document.getElementById('app-fullscreen-pin-btn');
    const fpsBtn = document.getElementById('app-fullscreen-fps-btn');
    if (closeBtn) closeBtn.addEventListener('click', closeAppFullscreen);
    if (pinBtn) {
        pinBtn.addEventListener('click', () => {
            if (!activeFullscreenApp || !activeFullscreenApp.widgetId) return;
            togglePinAppToSidebar(activeFullscreenApp);
            if (hubState.activeTab === 'dashboard') loadDashboardInstalledApps();
            if (hubState.activeTab === 'appstore') loadAppStoreListings(false);
        });
    }
    if (fpsBtn) {
        fpsBtn.addEventListener('click', () => {
            if (!activeFullscreenApp) return;
            activeFullscreenApp.lock60Fps = !activeFullscreenApp.lock60Fps;
            syncFullscreenFpsButton();
            const iframe = document.getElementById('app-fullscreen-iframe');
            if (iframe) {
                assignSandboxedAppSrcdoc(iframe, activeFullscreenApp.html || '', { lock60Fps: activeFullscreenApp.lock60Fps });
            }
            showHubToast(activeFullscreenApp.lock60Fps ? '60 FPS lock enabled (1x speed)' : 'Switched to native display refresh rate');
        });
    }
    document.addEventListener('keydown', (ev) => {
        if (ev.key === 'Escape') {
            const modal = document.getElementById('app-fullscreen-modal');
            if (modal && !modal.classList.contains('hidden')) {
                closeAppFullscreen();
            }
        }
    });
}

function openAppFullscreen(appInfo) {
    bindFullscreenModalListeners();
    const modal = document.getElementById('app-fullscreen-modal');
    const titleEl = document.getElementById('app-fullscreen-title');
    const catEl = document.getElementById('app-fullscreen-category');
    const subEl = document.getElementById('app-fullscreen-subtitle');
    const iframe = document.getElementById('app-fullscreen-iframe');
    if (!modal || !iframe) return;

    activeFullscreenApp = {
        widgetId: appInfo.widgetId ? Number(appInfo.widgetId) : null,
        title: String(appInfo.title || 'App'),
        category: String(appInfo.category || 'TOOL'),
        accent: String(appInfo.accent || '#10b981'),
        html: String(appInfo.html || ''),
        lock60Fps: true
    };

    document.body.classList.add('app-fullscreen-open');
    suspendBackgroundAppIframes();

    if (titleEl) titleEl.textContent = activeFullscreenApp.title;
    if (catEl) {
        catEl.textContent = activeFullscreenApp.category;
        catEl.style.color = activeFullscreenApp.accent;
        catEl.style.borderColor = `${activeFullscreenApp.accent}66`;
        catEl.style.background = `${activeFullscreenApp.accent}1f`;
    }
    if (subEl) subEl.textContent = appInfo.subtitle || 'Sandboxed HTML App';
    iframe.setAttribute('title', activeFullscreenApp.title);
    assignSandboxedAppSrcdoc(iframe, activeFullscreenApp.html, { lock60Fps: activeFullscreenApp.lock60Fps });

    syncFullscreenPinButton();
    syncFullscreenFpsButton();
    modal.classList.remove('hidden');
}

function closeAppFullscreen() {
    const modal = document.getElementById('app-fullscreen-modal');
    const iframe = document.getElementById('app-fullscreen-iframe');
    if (modal) modal.classList.add('hidden');
    if (iframe) iframe.srcdoc = '';
    activeFullscreenApp = null;
    document.body.classList.remove('app-fullscreen-open');
    resumeBackgroundAppIframes();
}

function setDashboardNewAppCue(active) {
    const dashBtn = document.getElementById('tab-btn-dashboard');
    if (dashBtn) dashBtn.classList.toggle('has-new-app-cue', Boolean(active));
}

async function loadDashboardInstalledApps() {
    const grid = document.getElementById('dash-installed-apps-grid');
    if (!hubState.user) return;
    try {
        const res = await fetch('/api/widgets', { headers: getAuthHeaders() });
        const data = ((await safeParseJson(res)) || {});
        const items = res.ok && Array.isArray(data.widgets) ? data.widgets : [];

        // Refresh widget cache and prune any unlinked sidebar pins
        installedWidgetsCache.clear();
        const validIds = new Set();
        items.forEach((w) => {
            const wid = Number(w.id);
            installedWidgetsCache.set(wid, w);
            validIds.add(wid);
        });
        const existingPins = loadPinnedSidebarApps();
        const reconciledPins = existingPins
            .filter((p) => validIds.has(Number(p.widgetId)))
            .map((p) => {
                const w = installedWidgetsCache.get(Number(p.widgetId));
                return {
                    widgetId: Number(w.id),
                    title: String(w.title || p.title).slice(0, 80),
                    category: String(w.category || p.category).slice(0, 20),
                    accent: String(w.accent || p.accent).slice(0, 20)
                };
            });
        if (JSON.stringify(reconciledPins) !== JSON.stringify(existingPins)) {
            savePinnedSidebarApps(reconciledPins);
        }
        renderPinnedSidebarApps();

        if (!grid) return;
        if (!items.length) {
            grid.innerHTML = '<div class="md:col-span-2 glass-well p-4 text-center text-xs text-slate-400">No apps installed yet. Team ADMINs can install sandboxed HTML tools from the <strong>App Store</strong> onto this dashboard.</div>';
            return;
        }
        const role = String(hubState.user.role || '').toUpperCase();
        const uid = Number(hubState.user.id || 0);
        grid.innerHTML = '';
        items.forEach((w) => {
            const isJustInstalled = appStoreJustInstalledWidgetIds.has(Number(w.id));
            const isPinned = isAppPinnedToSidebar(w.id);
            const card = document.createElement('div');
            card.className = 'glass-well p-3 space-y-2' + (isJustInstalled ? ' appstore-just-installed' : '');
            card.style.borderColor = `${w.accent || '#10b981'}44`;

            const top = document.createElement('div');
            top.className = 'flex items-center justify-between gap-2';

            const meta = document.createElement('div');
            meta.className = 'min-w-0 flex-1';
            const catRow = document.createElement('div');
            catRow.className = 'flex items-center gap-1.5 font-mono-tech text-[10px]';
            catRow.style.color = w.accent || '#10b981';
            catRow.textContent = w.category || 'TOOL';
            if (isJustInstalled) {
                const newPill = document.createElement('span');
                newPill.className = 'appstore-new-badge';
                newPill.textContent = 'NEW';
                catRow.appendChild(newPill);
            }
            const titleBtn = document.createElement('button');
            titleBtn.type = 'button';
            titleBtn.className = 'app-title-launch-btn text-sm';
            titleBtn.title = `Click to open "${w.title || 'Installed App'}" full screen`;
            const titleSpan = document.createElement('span');
            titleSpan.className = 'app-title-text';
            titleSpan.textContent = w.title || 'Installed App';
            titleBtn.appendChild(titleSpan);
            titleBtn.appendChild(createExpandIconSvg());
            titleBtn.addEventListener('click', () => openAppFullscreen({
                widgetId: Number(w.id),
                title: w.title || 'Installed App',
                category: w.category || 'TOOL',
                accent: w.accent || '#10b981',
                subtitle: 'Installed Team App · Sandboxed',
                html: w.html || ''
            }));
            meta.appendChild(catRow);
            meta.appendChild(titleBtn);
            top.appendChild(meta);

            const actions = document.createElement('div');
            actions.className = 'flex items-center gap-1.5 flex-shrink-0';
            const pinBtn = document.createElement('button');
            pinBtn.type = 'button';
            pinBtn.className = 'btn-glass appstore-pin-btn px-2 py-1 text-[11px]' + (isPinned ? ' is-pinned' : '');
            pinBtn.title = isPinned ? 'Remove from left sidebar' : 'Put in left sidebar';
            pinBtn.textContent = isPinned ? 'Pinned' : 'Pin';
            pinBtn.addEventListener('click', () => {
                const nowPinned = togglePinAppToSidebar({
                    widgetId: Number(w.id),
                    title: w.title || 'Installed App',
                    category: w.category || 'TOOL',
                    accent: w.accent || '#10b981'
                });
                pinBtn.classList.toggle('is-pinned', nowPinned);
                pinBtn.textContent = nowPinned ? 'Pinned' : 'Pin';
                pinBtn.title = nowPinned ? 'Remove from left sidebar' : 'Put in left sidebar';
            });
            actions.appendChild(pinBtn);

            const canUninstall = role === 'ADMIN' || role === 'CAPTAIN' || (uid > 0 && Number(w.author_user_id) === uid);
            if (canUninstall) {
                const unBtn = document.createElement('button');
                unBtn.type = 'button';
                unBtn.className = 'btn-glass px-2.5 py-1 text-[11px] text-rose-300 border-rose-500/35';
                unBtn.textContent = 'Uninstall';
                unBtn.addEventListener('click', () => uninstallDashboardApp(w.id, w.title || 'App', card, unBtn));
                actions.appendChild(unBtn);
            }
            top.appendChild(actions);

            const iframe = document.createElement('iframe');
            iframe.className = 'widget-iframe';
            iframe.style.height = '220px';
            iframe.setAttribute('sandbox', 'allow-scripts');
            iframe.setAttribute('title', w.title || 'Installed App');
            assignSandboxedAppSrcdoc(iframe, String(w.html || ''));

            card.appendChild(top);
            card.appendChild(iframe);
            grid.appendChild(card);
        });
    } catch {
        if (grid) {
            grid.innerHTML = '<div class="md:col-span-2 glass-well p-4 text-center text-xs text-slate-400">Could not load installed apps right now.</div>';
        }
    }
}

async function uninstallDashboardApp(widgetId, title, cardEl, btnEl) {
    const okConfirm = await openHubConfirmModal({
        title: 'Uninstall App',
        message: `Uninstall "${title}" from your team Dashboard?`,
        confirmLabel: 'Uninstall',
        danger: true
    });
    if (!okConfirm) return;
    if (btnEl) {
        btnEl.disabled = true;
        btnEl.textContent = 'Removing...';
    }
    try {
        const res = await fetch(`/api/widgets?id=${encodeURIComponent(widgetId)}`, {
            method: 'DELETE',
            headers: getAuthHeaders()
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Uninstall failed');
        appStoreJustInstalledWidgetIds.delete(Number(widgetId));
        installedWidgetsCache.delete(Number(widgetId));
        unpinWidgetFromSidebar(Number(widgetId));
        if (cardEl) cardEl.classList.add('appstore-card-removing');
        showHubToast(`Uninstalled "${title}" from your team Dashboard`);
        window.setTimeout(async () => {
            await loadDashboardInstalledApps();
            if (hubState.activeTab === 'appstore') await loadAppStoreListings(false);
        }, 200);
    } catch (err) {
        if (btnEl) {
            btnEl.disabled = false;
            btnEl.textContent = 'Uninstall';
        }
        showHubToast(err.message || 'Uninstall failed', true);
    }
}


// ----------------------------------------------------------------------------
// SHARED TEAM CALENDAR (encrypted D1, editable by any team member)
// ----------------------------------------------------------------------------
const calState = {
    year: new Date().getFullYear(),
    month: new Date().getMonth(), // 0-indexed local
    filter: 'upcoming',
    events: []
};

function setCalendarFilter(filter) {
    calState.filter = filter || 'upcoming';
    document.querySelectorAll('#cal-list-filters [data-cal-filter]').forEach((b) => {
        setButtonActiveNeon(b, b.getAttribute('data-cal-filter') === calState.filter);
    });
    renderCalendarMonth();
}

function exportCalendarIcs() {
    if (!calState.events.length) { showHubToast('No calendar events to export.', true); return; }
    const escIcs = (s) => String(s || '').replace(/\\/g, '\\\\').replace(/;/g, '\\;').replace(/,/g, '\\,').replace(/\n/g, '\\n');
    const lines = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Infinity Net//Team Calendar//EN'];
    for (const ev of calState.events) {
        const day = String(ev.event_date || '').replace(/-/g, '');
        if (day.length !== 8) continue;
        lines.push('BEGIN:VEVENT', 'UID:infinitynet-' + ev.id + '@local', 'SUMMARY:' + escIcs(ev.title));
        if (ev.start_time) {
            const st = String(ev.start_time).replace(':', '') + '00';
            lines.push('DTSTART:' + day + 'T' + st);
            if (ev.end_time) lines.push('DTEND:' + day + 'T' + String(ev.end_time).replace(':', '') + '00');
        } else {
            lines.push('DTSTART;VALUE=DATE:' + day);
        }
        if (ev.location) lines.push('LOCATION:' + escIcs(ev.location));
        if (ev.notes) lines.push('DESCRIPTION:' + escIcs(ev.notes));
        lines.push('END:VEVENT');
    }
    lines.push('END:VCALENDAR');
    downloadBlobFile(new Blob([lines.join('\r\n')], { type: 'text/calendar;charset=utf-8' }), 'team-calendar-' + (hubState.user?.group_id || 'team') + '.ics');
}

async function loadCalendarEvents(showToast = false) {
    try {
        const res = await fetch('/api/calendar', { headers: getAuthHeaders() });
        if (handleMaybe401(res)) return;
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Could not load calendar');
        calState.events = data.events || [];
        renderCalendarMonth();
        if (showToast) showHubToast('Calendar synced');
    } catch (err) {
        showHubToast(err.message || 'Calendar unavailable', true);
    }
}

function shiftCalendarMonth(delta) {
    const d = new Date(Date.UTC(calState.year, calState.month + delta, 1));
    calState.year = d.getUTCFullYear();
    calState.month = d.getUTCMonth();
    renderCalendarMonth();
}

function renderCalendarMonth() {
    const label = document.getElementById('cal-month-label');
    const grid = document.getElementById('cal-month-grid');
    const upcoming = document.getElementById('cal-upcoming-list');
    if (label) {
        label.textContent = new Date(Date.UTC(calState.year, calState.month, 1)).toLocaleString('en-US', { month: 'long', year: 'numeric', timeZone: 'UTC' });
    }
    if (grid) {
        const firstDay = new Date(Date.UTC(calState.year, calState.month, 1)).getUTCDay();
        const daysInMonth = new Date(Date.UTC(calState.year, calState.month + 1, 0)).getUTCDate();
        const todayStr = todayIsoLocal();
        const cells = [];
        for (let i = 0; i < firstDay; i++) cells.push('<div class="cal-day-cell opacity-25"></div>');
        for (let d = 1; d <= daysInMonth; d++) {
            const iso = `${calState.year}-${String(calState.month + 1).padStart(2, '0')}-${String(d).padStart(2, '0')}`;
            const dayEvents = calState.events.filter(ev => ev.event_date === iso);
            const badges = dayEvents.slice(0, 2).map(ev =>
                `<div role="button" tabindex="0" onclick="event.stopPropagation(); openCalendarEditor('${iso}', ${Number(ev.id)})" class="truncate text-[9px] font-mono-tech px-1 py-0.5 rounded bg-emerald-500/20 hover:bg-emerald-500/35 text-emerald-200 mt-0.5">${escapeHtml(ev.title)}</div>`
            ).join('');
            const more = dayEvents.length > 2 ? `<div class="text-[9px] text-slate-400">+${dayEvents.length - 2} more</div>` : '';
            cells.push(`<button type="button" onclick="openCalendarEditor('${iso}')" class="cal-day-cell ${iso === todayStr ? 'cal-day-today' : ''}">
                <div class="font-mono-tech text-[10px] font-bold ${iso === todayStr ? 'text-emerald-300' : 'text-slate-300'}">${d}</div>
                ${badges}${more}
            </button>`);
        }
        grid.innerHTML = cells.join('');
    }
    if (upcoming) {
        const todayStr = todayIsoLocal();
        const filteredEvs = calState.events.filter((ev) => {
            if (calState.filter === 'upcoming') return ev.event_date >= todayStr;
            if (calState.filter === 'past') return ev.event_date < todayStr;
            return true;
        });
        if (!filteredEvs.length) {
            upcoming.innerHTML = '<div class="text-xs text-slate-400">No events in this view. Click + Add Event or switch filter.</div>';
        } else {
            upcoming.innerHTML = filteredEvs.map(ev =>
                `<button type="button" onclick="openCalendarEditor('${escapeHtml(String(ev.event_date || ''))}', ${Number(ev.id)})" class="w-full text-left glass-well p-2.5 space-y-0.5 hover:border-emerald-400/50 transition">
                    <div class="flex items-center justify-between font-mono-tech text-[10px]">
                        <span class="text-emerald-300 font-bold">${escapeHtml(ev.event_date)}${ev.start_time ? ' · ' + escapeHtml(ev.start_time) : ''}</span>
                        <span class="text-slate-400">${escapeHtml(ev.category)}</span>
                    </div>
                    <div class="text-xs font-bold text-white truncate">${escapeHtml(ev.title)}</div>
                    ${ev.location ? `<div class="text-[11px] text-slate-400 truncate">${escapeHtml(ev.location)}</div>` : ''}
                </button>`
            ).join('');
        }
    }
}

function openCalendarEditor(dateStr = '', eventId = null) {
    const form = document.getElementById('cal-editor-form');
    if (!form) return;
    form.classList.remove('hidden');
    const existing = eventId ? calState.events.find(e => e.id === eventId) : null;
    document.getElementById('cal-event-id').value = existing ? String(existing.id) : '';
    document.getElementById('cal-editor-heading').textContent = existing ? '// EDIT TEAM EVENT' : '// NEW TEAM EVENT';
    document.getElementById('cal-title-input').value = existing?.title || '';
    document.getElementById('cal-date-input').value = existing?.event_date || dateStr || todayIsoLocal();
    document.getElementById('cal-start-input').value = existing?.start_time || '';
    document.getElementById('cal-end-input').value = existing?.end_time || '';
    document.getElementById('cal-category-input').value = existing?.category || 'BUILD';
    document.getElementById('cal-location-input').value = existing?.location || '';
    document.getElementById('cal-notes-input').value = existing?.notes || '';
    document.getElementById('cal-delete-btn').classList.toggle('hidden', !existing);
    form.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function closeCalendarEditor() {
    document.getElementById('cal-editor-form')?.classList.add('hidden');
}

async function saveCalendarEvent(e) {
    e.preventDefault();
    const id = document.getElementById('cal-event-id').value;
    const payload = {
        ...(id ? { id: Number(id) } : {}),
        title: document.getElementById('cal-title-input').value.trim(),
        event_date: document.getElementById('cal-date-input').value,
        start_time: document.getElementById('cal-start-input').value,
        end_time: document.getElementById('cal-end-input').value,
        category: document.getElementById('cal-category-input').value,
        location: document.getElementById('cal-location-input').value.trim(),
        notes: document.getElementById('cal-notes-input').value.trim()
    };
    if (payload.start_time && payload.end_time && payload.end_time < payload.start_time) {
        showHubToast('End time must be after start time.', true);
        return;
    }
    const saveBtn = document.getElementById('cal-save-btn');
    if (saveBtn) saveBtn.disabled = true;
    try {
        const res = await fetch('/api/calendar', {
            method: id ? 'PUT' : 'POST',
            headers: getAuthHeaders(true),
            body: JSON.stringify(payload)
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Could not save event');
        closeCalendarEditor();
        await loadCalendarEvents(false);
        showHubToast(id ? 'Event updated' : 'Encrypted event added');
    } catch (err) {
        showHubToast(err.message || 'Save failed', true);
    } finally {
        if (saveBtn) saveBtn.disabled = false;
    }
}

async function deleteCalendarEvent() {
    const id = document.getElementById('cal-event-id').value;
    if (!id) return;
    const okConfirm = await openHubConfirmModal({
        title: 'Delete Calendar Event',
        message: 'Delete this team calendar event?',
        confirmLabel: 'Delete',
        danger: true
    });
    if (!okConfirm) return;
    try {
        const res = await fetch(`/api/calendar?id=${encodeURIComponent(id)}`, { method: 'DELETE', headers: getAuthHeaders() });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Delete failed');
        closeCalendarEditor();
        await loadCalendarEvents(false);
        showHubToast('Event deleted');
    } catch (err) {
        showHubToast(err.message || 'Delete failed', true);
    }
}

// ----------------------------------------------------------------------------
// HTML TOOL APP STORE (publish encrypted, ADMIN install to dashboard)
// ----------------------------------------------------------------------------
function toggleAppStorePublisher(show) {
    document.getElementById('appstore-publish-form')?.classList.toggle('hidden', !show);
}

function showAppStoreInstallBanner(title) {
    const banner = document.getElementById('appstore-install-banner');
    if (!banner) return;
    banner.innerHTML = '';

    const msgWrap = document.createElement('div');
    msgWrap.className = 'flex items-center gap-2.5 text-xs sm:text-sm min-w-0';
    const dot = document.createElement('span');
    dot.className = 'status-dot flex-shrink-0';
    const txt = document.createElement('span');
    txt.innerHTML = `<strong class="text-emerald-200">Installed!</strong> &ldquo;${escapeHtml(title)}&rdquo; is now live on your team Dashboard.`;
    msgWrap.appendChild(dot);
    msgWrap.appendChild(txt);

    const actions = document.createElement('div');
    actions.className = 'flex items-center gap-2 flex-shrink-0';
    const viewBtn = document.createElement('button');
    viewBtn.type = 'button';
    viewBtn.className = 'btn-neon px-3 py-1 text-[11px]';
    viewBtn.textContent = 'View on Dashboard →';
    viewBtn.addEventListener('click', () => {
        banner.classList.add('hidden');
        switchHubTab('dashboard');
    });
    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'btn-glass px-2 py-1 text-[11px]';
    closeBtn.setAttribute('aria-label', 'Dismiss install notice');
    closeBtn.textContent = '×';
    closeBtn.addEventListener('click', () => banner.classList.add('hidden'));
    actions.appendChild(viewBtn);
    actions.appendChild(closeBtn);

    banner.appendChild(msgWrap);
    banner.appendChild(actions);
    banner.classList.remove('hidden');
}

const appStoreCache = { listings: [], isAdmin: false, canUninstall: false };

async function loadAppStoreListings(showToast = false) {
    const grid = document.getElementById('appstore-grid');
    if (!grid) return;
    try {
        const res = await fetch('/api/appstore', { headers: getAuthHeaders() });
        if (handleMaybe401(res)) return;
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Could not load App Store');
        appStoreCache.listings = data.listings || [];
        appStoreCache.isAdmin = Boolean(data.is_admin);
        appStoreCache.canUninstall = Boolean(data.can_uninstall || data.is_admin);
        renderAppStoreGrid();
        if (showToast) showHubToast('App Store refreshed');
    } catch (err) {
        showHubToast(err.message || 'App Store unavailable', true);
    }
}

function renderAppStoreGrid() {
    const grid = document.getElementById('appstore-grid');
    if (!grid) return;
    const isAdmin = appStoreCache.isAdmin;
    const canUninstall = appStoreCache.canUninstall;
    const q = String(document.getElementById('appstore-search-input')?.value || '').trim().toLowerCase();
    const cat = document.getElementById('appstore-category-filter')?.value || 'ALL';
    const listings = appStoreCache.listings.filter((item) => {
        if (cat !== 'ALL' && item.category !== cat) return false;
        if (q && !(String(item.title || '') + ' ' + String(item.description || '') + ' ' + String(item.publisher_team || '')).toLowerCase().includes(q)) return false;
        return true;
    });
    if (!listings.length) {
        grid.innerHTML = '<div class="md:col-span-2 liquid-glass p-6 text-center text-sm text-slate-400">No matching App Store tools found.</div>';
        return;
    }
    grid.innerHTML = '';
    const flashId = appStoreLastInstalledListingId;
    appStoreLastInstalledListingId = null;

    listings.forEach((item) => {
            const isInstalled = Boolean(item.is_installed);
            const justFlashed = flashId !== null && Number(item.id) === Number(flashId);
            const card = document.createElement('div');
            card.className = 'liquid-glass p-4 space-y-2.5'
                + (isInstalled ? ' appstore-card-installed' : '')
                + (justFlashed ? ' appstore-card-installed-flash' : '');
            card.style.borderColor = isInstalled ? '' : `${item.accent || '#22d3ee'}44`;

            const header = document.createElement('div');
            header.className = 'flex items-start justify-between gap-2';

            const info = document.createElement('div');
            info.className = 'min-w-0 flex-1';
            const metaLine = document.createElement('div');
            metaLine.className = 'flex flex-wrap items-center gap-1.5 font-mono-tech text-[10px]';
            metaLine.style.color = item.accent || '#22d3ee';
            metaLine.textContent = `${item.category} · ${item.installs} install${item.installs === 1 ? '' : 's'}`;
            if (isInstalled) {
                const badge = document.createElement('span');
                badge.className = 'appstore-installed-badge';
                badge.textContent = '✓ Installed';
                metaLine.appendChild(badge);
            }
            const installedWidgetId = Array.isArray(item.installed_widget_ids) && item.installed_widget_ids.length
                ? Number(item.installed_widget_ids[0])
                : null;
            const titleBtn = document.createElement('button');
            titleBtn.type = 'button';
            titleBtn.className = 'app-title-launch-btn text-base';
            titleBtn.title = `Click to open "${item.title}" full screen`;
            const titleSpan = document.createElement('span');
            titleSpan.className = 'app-title-text';
            titleSpan.textContent = item.title;
            titleBtn.appendChild(titleSpan);
            titleBtn.appendChild(createExpandIconSvg());
            titleBtn.addEventListener('click', () => openAppFullscreen({
                widgetId: installedWidgetId,
                title: item.title,
                category: item.category,
                accent: item.accent || '#22d3ee',
                subtitle: `${isInstalled ? 'Installed Team App' : 'App Store Preview'} · by ${item.publisher_team || item.publisher_group_id}`,
                html: item.html || ''
            }));
            const descEl = document.createElement('div');
            descEl.className = 'text-xs text-slate-400 truncate';
            descEl.textContent = `${item.description || ''} · by ${item.publisher_team || item.publisher_group_id}`;
            info.appendChild(metaLine);
            info.appendChild(titleBtn);
            info.appendChild(descEl);
            header.appendChild(info);

            const actions = document.createElement('div');
            actions.className = 'flex flex-wrap justify-end gap-1.5 flex-shrink-0';
            if (isInstalled && installedWidgetId) {
                const pinned = isAppPinnedToSidebar(installedWidgetId);
                const pinBtn = document.createElement('button');
                pinBtn.type = 'button';
                pinBtn.className = 'btn-glass appstore-pin-btn px-2.5 py-1 text-[11px]' + (pinned ? ' is-pinned' : '');
                pinBtn.title = pinned ? 'Remove from left sidebar' : 'Put in left sidebar';
                pinBtn.textContent = pinned ? 'Pinned' : 'Pin';
                pinBtn.addEventListener('click', () => {
                    const nowPinned = togglePinAppToSidebar({
                        widgetId: installedWidgetId,
                        title: item.title,
                        category: item.category,
                        accent: item.accent || '#22d3ee'
                    });
                    pinBtn.classList.toggle('is-pinned', nowPinned);
                    pinBtn.textContent = nowPinned ? 'Pinned' : 'Pin';
                    pinBtn.title = nowPinned ? 'Remove from left sidebar' : 'Put in left sidebar';
                });
                actions.appendChild(pinBtn);
            }
            if (isInstalled && canUninstall) {
                const unBtn = document.createElement('button');
                unBtn.type = 'button';
                unBtn.className = 'btn-glass px-2.5 py-1 text-[11px] text-rose-300 border-rose-500/40';
                unBtn.textContent = 'Uninstall';
                unBtn.addEventListener('click', () => uninstallAppStoreListing(item.id, item.title, unBtn, card));
                actions.appendChild(unBtn);
            } else if (isAdmin && !isInstalled) {
                const instBtn = document.createElement('button');
                instBtn.type = 'button';
                instBtn.className = 'btn-neon px-3 py-1 text-[11px]';
                instBtn.textContent = 'Install';
                instBtn.addEventListener('click', () => installAppStoreListing(item.id, instBtn));
                actions.appendChild(instBtn);
            }
            if (item.can_unpublish || (item.is_owner && isAdmin)) {
                const delBtn = document.createElement('button');
                delBtn.type = 'button';
                delBtn.className = 'btn-glass px-2.5 py-1 text-[11px] text-slate-300 border-white/15';
                delBtn.textContent = 'Unpublish';
                delBtn.title = 'Unpublish from global App Store';
                delBtn.addEventListener('click', () => deleteAppStoreListing(item.id));
                actions.appendChild(delBtn);
            }
            header.appendChild(actions);

            const previewSlot = document.createElement('div');
            previewSlot.className = 'glass-well h-32 flex flex-col items-center justify-center gap-2 text-center p-3';
            const previewBtn = document.createElement('button');
            previewBtn.type = 'button';
            previewBtn.className = 'btn-glass px-3 py-1.5 text-xs';
            previewBtn.textContent = 'Load Sandboxed Preview';
            previewBtn.addEventListener('click', () => {
                const iframe = document.createElement('iframe');
                iframe.className = 'widget-iframe';
                iframe.setAttribute('sandbox', 'allow-scripts');
                iframe.setAttribute('title', item.title);
                assignSandboxedAppSrcdoc(iframe, String(item.html || ''));
                previewSlot.replaceWith(iframe);
            });
            const previewHint = document.createElement('span');
            previewHint.className = 'text-[10px] text-slate-400 font-mono-tech';
            previewHint.textContent = 'Click title above to open fullscreen';
            previewSlot.appendChild(previewBtn);
            previewSlot.appendChild(previewHint);

            card.appendChild(header);
            card.appendChild(previewSlot);
            grid.appendChild(card);
        });
}

async function publishToAppStore(e) {
    e.preventDefault();
    const btn = document.getElementById('btn-publish-appstore');
    if (btn) btn.disabled = true;
    const payload = {
        action: 'publish',
        title: document.getElementById('store-title-input').value.trim(),
        description: document.getElementById('store-desc-input').value.trim(),
        category: document.getElementById('store-category-input').value,
        accent: document.getElementById('store-accent-input').value,
        html: document.getElementById('store-html-input').value
    };
    try {
        const res = await fetch('/api/appstore', {
            method: 'POST',
            headers: getAuthHeaders(true),
            body: JSON.stringify(payload)
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Publish failed');
        document.getElementById('appstore-publish-form').reset();
        toggleAppStorePublisher(false);
        await loadAppStoreListings(false);
        showHubToast('Encrypted tool published to App Store!');
    } catch (err) {
        showHubToast(err.message || 'Publish failed', true);
    } finally {
        if (btn) btn.disabled = false;
    }
}

async function installAppStoreListing(listingId, btnEl) {
    if (btnEl) {
        btnEl.disabled = true;
        btnEl.innerHTML = '<span class="appstore-btn-spinner" aria-hidden="true"></span>Installing...';
    }
    try {
        const res = await fetch('/api/appstore', {
            method: 'POST',
            headers: getAuthHeaders(true),
            body: JSON.stringify({ action: 'install', listing_id: listingId })
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Install failed');
        const appTitle = data.widget?.title || 'App';
        appStoreLastInstalledListingId = Number(listingId);
        if (data.widget?.id) appStoreJustInstalledWidgetIds.add(Number(data.widget.id));
        setDashboardNewAppCue(true);
        showAppStoreInstallBanner(appTitle);
        showHubToast(`✓ Installed "${appTitle}" onto your team Dashboard!`);
        await loadAppStoreListings(false);
        await loadDashboardInstalledApps();
    } catch (err) {
        if (btnEl) {
            btnEl.disabled = false;
            btnEl.textContent = 'Install';
        }
        showHubToast(err.message || 'Install failed', true);
    }
}

async function uninstallAppStoreListing(listingId, title, btnEl, cardEl) {
    const okConfirm = await openHubConfirmModal({
        title: 'Uninstall App',
        message: `Uninstall "${title}" from your team Dashboard?`,
        confirmLabel: 'Uninstall',
        danger: true
    });
    if (!okConfirm) return;
    if (btnEl) {
        btnEl.disabled = true;
        btnEl.textContent = 'Removing...';
    }
    try {
        const res = await fetch('/api/appstore', {
            method: 'POST',
            headers: getAuthHeaders(true),
            body: JSON.stringify({ action: 'uninstall', listing_id: listingId })
        });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Uninstall failed');
        (data.removed_widget_ids || []).forEach((wid) => {
            appStoreJustInstalledWidgetIds.delete(Number(wid));
            installedWidgetsCache.delete(Number(wid));
            unpinWidgetFromSidebar(Number(wid));
        });
        if (cardEl) cardEl.classList.remove('appstore-card-installed', 'appstore-card-installed-flash');
        const banner = document.getElementById('appstore-install-banner');
        if (banner && !banner.classList.contains('hidden')) banner.classList.add('hidden');
        showHubToast(`Uninstalled "${title}" from your team Dashboard`);
        await loadAppStoreListings(false);
        await loadDashboardInstalledApps();
    } catch (err) {
        if (btnEl) {
            btnEl.disabled = false;
            btnEl.textContent = 'Uninstall';
        }
        showHubToast(err.message || 'Uninstall failed', true);
    }
}

async function deleteAppStoreListing(listingId) {
    const okConfirm = await openHubConfirmModal({
        title: 'Unpublish Tool',
        message: 'Remove this tool from the global App Store? Teams that already installed it will keep their copy.',
        confirmLabel: 'Unpublish',
        danger: true
    });
    if (!okConfirm) return;
    try {
        const res = await fetch(`/api/appstore?id=${encodeURIComponent(listingId)}`, { method: 'DELETE', headers: getAuthHeaders() });
        const data = ((await safeParseJson(res)) || {});
        if (!res.ok) throw new Error(data.error || 'Delete failed');
        await loadAppStoreListings(false);
        showHubToast('Unpublished from App Store');
    } catch (err) {
        showHubToast(err.message || 'Delete failed', true);
    }
}

// ----------------------------------------------------------------------------
// 14. POLLING & LIFECYCLE HOOKS
// ----------------------------------------------------------------------------
function startChatPolling() {
    if (hubState.chatPollTimer) clearInterval(hubState.chatPollTimer);
    hubState.chatPollTimer = setInterval(() => {
        if (document.hidden || !hubState.user) return;
        if (hubState.activeTab === 'chat') {
            loadChannelMessages(false);
        } else if (hubState.activeTab === 'feeds') {
            loadCaptainAndPublicFeeds(false);
        } else if (hubState.activeTab === 'pitlayout') {
            Promise.all([loadScoutingLogs(), loadCaptainAndPublicFeeds(false), loadChannelMessages(false)])
                .then(() => renderPitWidgets());
        } else if (hubState.activeTab === 'teamcode') {
            sendTeamCodeHeartbeat();
        }
    }, 4500);
}

window.addEventListener('resize', () => {
    if (hubState.activeTab === 'fieldmap') {
        initFieldCanvas();
    }
});

window.addEventListener('online', () => {
    updateNetworkStatusUI(true);
    flushOfflineQueue(false);
});

window.addEventListener('offline', () => {
    updateNetworkStatusUI(false);
});

window.addEventListener('storage', (ev) => {
    if (ev.key !== SESSION_TOKEN_KEY) return;
    if (!ev.newValue && hubState.user) {
        logoutOperatorSession(false);
    } else if (ev.newValue && !hubState.user) {
        initOperatorAuth();
    }
});

window.addEventListener('DOMContentLoaded', () => {
    applySavedUiPrefs();
    renderScoutControls();
    updateOfflineQueueBadge();
    const tcEditor = document.getElementById('teamcode-editor');
    if (tcEditor) {
        tcEditor.addEventListener('keydown', (e) => {
            if (e.key === 'Tab' && !tcEditor.readOnly) {
                e.preventDefault();
                const start = tcEditor.selectionStart;
                const end = tcEditor.selectionEnd;
                tcEditor.value = tcEditor.value.slice(0, start) + '    ' + tcEditor.value.slice(end);
                tcEditor.selectionStart = tcEditor.selectionEnd = start + 4;
            }
        });
    }
    initOperatorAuth();
});

