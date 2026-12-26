-- ============================================================================
-- CLOUDFLARE D1 (SQLITE) — HARDENED & ENCRYPTED SCHEMA (v3)
-- File: schema.sql
--
-- Encrypt/hash in Cloudflare Pages Functions (Web Crypto API) BEFORE inserting:
--   - users.password_hash               -> PBKDF2-HMAC-SHA256 (salted, one-way)
--   - users.second_password_hash        -> PBKDF2-HMAC-SHA256 (salted, one-way)
--   - users.email_ciphertext            -> AES-256-GCM, random 96-bit IV (AAD: user:<group_id>:email)
--   - users.email_blind_index           -> HMAC-SHA256(email-idx:<lowercase email>, EMAIL_HMAC_KEY)
--   - users.username_ciphertext         -> AES-256-GCM, random 96-bit IV (AAD: user:<group_id>:username)
--   - users.username_blind_index        -> HMAC-SHA256(username-idx:<group_id>:<lowercase username>, EMAIL_HMAC_KEY)
--   - users.totp_secret_ciphertext      -> AES-256-GCM, random 96-bit IV (reserved for future TOTP MFA)
--   - messages.body_ciphertext          -> AES-256-GCM, random 96-bit IV (AAD: msg:<group_id>:<scope>:<channel>:<author_username>)
--   - messages.reply_preview_ciphertext -> AES-256-GCM, random 96-bit IV (same AAD pattern)
--   - messages.poll_ciphertext          -> AES-256-GCM, random 96-bit IV (same AAD pattern)
--   - notebook_entries.*_ciphertext     -> AES-256-GCM, random 96-bit IV (AAD: nb:<group_id>:<author_user_id>)
--   - portfolios.*_ciphertext           -> AES-256-GCM, random 96-bit IV (AAD: pf:<group_id>:<author_user_id>)
--   - sessions.token_hash               -> SHA-256 hex (raw 256-bit random session token)
--
-- Note: Cloudflare D1 enforces foreign keys automatically on every query.
--       `PRAGMA foreign_keys = ON;` is kept here for local SQLite compatibility.
-- ============================================================================

PRAGMA foreign_keys = ON;

-- ----------------------------------------------------------------------------
-- 0. TEAMS TABLE
-- Explicit tenant anchor so group_id values cannot float or typo silently.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS teams (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 2 AND 20),
    name TEXT NOT NULL CHECK (length(trim(name)) > 0),
    join_code_ciphertext TEXT DEFAULT NULL CHECK (join_code_ciphertext IS NULL OR join_code_ciphertext GLOB 'v[0-9]*:*:*'),
    join_code_blind_index TEXT DEFAULT NULL,
    budget_cents INTEGER NOT NULL DEFAULT 0 CHECK (budget_cents >= 0),
    registration_locked INTEGER NOT NULL DEFAULT 0 CHECK (registration_locked IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- Seed your team before creating users on a fresh database:
INSERT OR IGNORE INTO teams (id, name) VALUES ('17034', 'Infinity Net');

-- ----------------------------------------------------------------------------
-- 1. USERS TABLE
-- Never store plaintext emails, usernames, passwords, or raw MFA secrets.
-- `username` holds an opaque placeholder (`enc_<id>`) once encrypted.
-- Roles: 'ADMIN', 'CAPTAIN', 'MEMBER'.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    email_ciphertext TEXT NOT NULL CHECK (email_ciphertext GLOB 'v[0-9]*:*:*'),
    email_blind_index TEXT NOT NULL UNIQUE CHECK (length(email_blind_index) >= 32),
    username TEXT NOT NULL COLLATE NOCASE CHECK (length(username) BETWEEN 3 AND 24),
    username_ciphertext TEXT DEFAULT NULL CHECK (username_ciphertext IS NULL OR username_ciphertext GLOB 'v[0-9]*:*:*'),
    username_blind_index TEXT DEFAULT NULL,
    password_hash TEXT NOT NULL CHECK (password_hash GLOB 'v1$pbkdf2-sha256$*' OR password_hash GLOB 'legacy-v1$*'),
    second_password_hash TEXT DEFAULT NULL CHECK (second_password_hash IS NULL OR second_password_hash GLOB 'v1$pbkdf2-sha256$*' OR second_password_hash GLOB 'legacy-v1$*'),
    totp_secret_ciphertext TEXT DEFAULT NULL CHECK (totp_secret_ciphertext IS NULL OR totp_secret_ciphertext GLOB 'v[0-9]*:*:*'),
    mfa_enabled INTEGER NOT NULL DEFAULT 0 CHECK (mfa_enabled IN (0, 1)),
    role TEXT NOT NULL DEFAULT 'MEMBER' CHECK (role IN ('ADMIN', 'CAPTAIN', 'MEMBER')),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    subteam TEXT NOT NULL DEFAULT '' CHECK (length(subteam) <= 40),
    title TEXT NOT NULL DEFAULT '' CHECK (length(title) <= 60),
    encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_group_username
    ON users(group_id, username COLLATE NOCASE);

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_group_username_bidx
    ON users(group_id, username_blind_index)
    WHERE username_blind_index IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_users_group_role
    ON users(group_id, role);

-- ----------------------------------------------------------------------------
-- 2. SESSIONS TABLE
-- Store only the SHA-256 hex hash of a high-entropy random token so a
-- database dump cannot be replayed to hijack active logins.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY CHECK (length(id) >= 8),
    token_hash TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    device_label TEXT NOT NULL DEFAULT '',
    last_used_at TEXT DEFAULT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT DEFAULT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

-- ----------------------------------------------------------------------------
-- 3. CHAT CHANNELS TABLE
-- Custom specialized group channels isolated by group_id.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS chat_channels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    name TEXT NOT NULL COLLATE NOCASE CHECK (name GLOB '#*' AND length(name) BETWEEN 2 AND 30),
    description TEXT NOT NULL DEFAULT 'SPECIALIZED' CHECK (length(description) <= 40),
    created_by_user_id INTEGER DEFAULT NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_chat_channels_group_name
    ON chat_channels(group_id, name COLLATE NOCASE);

-- ----------------------------------------------------------------------------
-- 4. MESSAGES & FEEDS TABLE
-- Plaintext author_email removed; join users(id) when displaying callsign/role.
-- Scope: 'group' (team-private), 'captain' (leadership), 'public' (alliance).
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    scope TEXT NOT NULL DEFAULT 'group' CHECK (scope IN ('group', 'captain', 'public')),
    channel TEXT NOT NULL DEFAULT '#general' CHECK (channel GLOB '#*' AND length(channel) BETWEEN 2 AND 30),
    author_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    body_ciphertext TEXT NOT NULL CHECK (body_ciphertext GLOB 'v[0-9]*:*:*'),
    reply_to_id INTEGER DEFAULT NULL REFERENCES messages(id) ON DELETE SET NULL,
    reply_preview_ciphertext TEXT DEFAULT NULL CHECK (reply_preview_ciphertext IS NULL OR reply_preview_ciphertext GLOB 'v[0-9]*:*:*'),
    is_pinned INTEGER NOT NULL DEFAULT 0 CHECK (is_pinned IN (0, 1)),
    reactions_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(reactions_json) AND json_type(reactions_json) = 'object'),
    poll_ciphertext TEXT DEFAULT NULL CHECK (poll_ciphertext IS NULL OR poll_ciphertext GLOB 'v[0-9]*:*:*'),
    edited_at TEXT DEFAULT NULL,
    is_ai_message INTEGER NOT NULL DEFAULT 0 CHECK (is_ai_message IN (0, 1)),
    encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_messages_scope_group_channel
    ON messages(scope, group_id, channel, id DESC);

CREATE INDEX IF NOT EXISTS idx_messages_author
    ON messages(author_user_id);

-- ----------------------------------------------------------------------------
-- 5. SCOUTING_LOGS TABLE
-- Preserves all FTC BIOBUZZ columns; adds team FK, strict 0/1 flag guards,
-- numeric team_number validation, counter bounds, and exact total_points check
-- so bad or mismatched scoring rows cannot be inserted into D1.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS scouting_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    client_uuid TEXT UNIQUE CHECK (client_uuid IS NULL OR length(client_uuid) BETWEEN 8 AND 64),
    team_number TEXT NOT NULL CHECK (
        length(team_number) BETWEEN 1 AND 6
        AND team_number NOT GLOB '*[^0-9]*'
        AND CAST(team_number AS INTEGER) > 0
    ),
    team_name TEXT NOT NULL DEFAULT '' CHECK (length(team_name) <= 64),
    match_number INTEGER NOT NULL CHECK (match_number BETWEEN 1 AND 999),
    alliance TEXT NOT NULL DEFAULT 'RED 1' CHECK (alliance IN ('RED 1', 'RED 2', 'BLUE 1', 'BLUE 2')),

    -- Autonomous Phase (0:30)
    auto_leave INTEGER NOT NULL DEFAULT 0 CHECK (auto_leave IN (0, 1)),
    auto_park INTEGER NOT NULL DEFAULT 0 CHECK (auto_park IN (0, 1)),
    auto_hive_tips INTEGER NOT NULL DEFAULT 0 CHECK (auto_hive_tips BETWEEN 0 AND 99),
    auto_cells INTEGER NOT NULL DEFAULT 0 CHECK (auto_cells BETWEEN 0 AND 99),

    -- TeleOp Phase (2:00)
    tele_hive_tips INTEGER NOT NULL DEFAULT 0 CHECK (tele_hive_tips BETWEEN 0 AND 99),
    tele_cells INTEGER NOT NULL DEFAULT 0 CHECK (tele_cells BETWEEN 0 AND 99),
    tele_garden INTEGER NOT NULL DEFAULT 0 CHECK (tele_garden BETWEEN 0 AND 99),

    -- Endgame Phase (Last 1:00)
    end_flowers INTEGER NOT NULL DEFAULT 0 CHECK (end_flowers BETWEEN 0 AND 99),
    end_nectar INTEGER NOT NULL DEFAULT 0 CHECK (end_nectar BETWEEN 0 AND 99),
    end_park INTEGER NOT NULL DEFAULT 0 CHECK (end_park IN (0, 1)),

    -- Match Summary & Audit Metadata
    outcome TEXT NOT NULL DEFAULT 'WIN' CHECK (outcome IN ('WIN', 'LOSS', 'TIE')),
    total_points INTEGER NOT NULL DEFAULT 0 CHECK (total_points >= 0),
    notes TEXT NOT NULL DEFAULT '' CHECK (length(notes) <= 280),
    scouted_by_user_id INTEGER DEFAULT NULL REFERENCES users(id) ON DELETE SET NULL,
    scouted_by TEXT NOT NULL CHECK (length(trim(scouted_by)) > 0),
    updated_at TEXT DEFAULT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),

    CHECK (
        total_points = (
            auto_leave * 3 +
            auto_park * 5 +
            auto_hive_tips * 20 +
            auto_cells * 2 +
            tele_hive_tips * 20 +
            tele_cells * 2 +
            tele_garden * 1 +
            end_flowers * 2 +
            end_nectar * 5 +
            end_park * 5
        )
    )
);

CREATE INDEX IF NOT EXISTS idx_scouting_group_team
    ON scouting_logs(group_id, team_number, match_number DESC);

-- ----------------------------------------------------------------------------
-- 6. NOTEBOOK_ENTRIES TABLE
-- Shared team engineering notebook (daily work logs). Titles and bodies are
-- encrypted at rest with random-IV AES-256-GCM (AAD: nb:<group_id>:<author_user_id>).
-- Revision column supports optimistic concurrency so concurrent edits don't
-- silently overwrite each other.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS notebook_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    entry_date TEXT NOT NULL CHECK (
        length(entry_date) = 10
        AND entry_date GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'
    ),
    category TEXT NOT NULL DEFAULT 'GENERAL' CHECK (
        category IN ('GENERAL', 'BUILD', 'CAD', 'CODE', 'OUTREACH', 'STRATEGY', 'TESTING')
    ),
    title_ciphertext TEXT NOT NULL CHECK (title_ciphertext GLOB 'v[0-9]*:*:*'),
    body_ciphertext TEXT NOT NULL CHECK (body_ciphertext GLOB 'v[0-9]*:*:*'),
    tags_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(tags_json) AND json_type(tags_json) = 'array'),
    is_pinned INTEGER NOT NULL DEFAULT 0 CHECK (is_pinned IN (0, 1)),
    author_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    last_edited_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
    encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_notebooks_group_date
    ON notebook_entries(group_id, is_pinned DESC, entry_date DESC, id DESC);

-- ----------------------------------------------------------------------------
-- 7. PORTFOLIOS TABLE
-- Shared Google Slides-like engineering portfolio decks. Deck title and slides
-- JSON array are encrypted at rest with random-IV AES-256-GCM
-- (AAD: pf:<group_id>:<author_user_id>).
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS portfolios (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    title_ciphertext TEXT NOT NULL CHECK (title_ciphertext GLOB 'v[0-9]*:*:*'),
    slides_ciphertext TEXT NOT NULL CHECK (slides_ciphertext GLOB 'v[0-9]*:*:*'),
    slide_count INTEGER NOT NULL DEFAULT 1 CHECK (slide_count BETWEEN 1 AND 50),
    author_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    last_edited_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
    encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_portfolios_group_updated
    ON portfolios(group_id, updated_at DESC, id DESC);

-- ----------------------------------------------------------------------------
-- 8. REQUISITIONS TABLE
-- Auditable FTC parts purchasing ledger with role-gated approvals and exact
-- integer-cents totals. Sensitive notes/links/receipt refs are AES-256-GCM
-- encrypted at rest (AAD: req:<group_id>:<requester_user_id>).
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS requisitions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    item_name TEXT NOT NULL CHECK (length(trim(item_name)) BETWEEN 1 AND 120),
    vendor TEXT NOT NULL DEFAULT '' CHECK (length(vendor) <= 80),
    sku TEXT NOT NULL DEFAULT '' CHECK (length(sku) <= 64),
    vendor_url_ciphertext TEXT DEFAULT NULL CHECK (vendor_url_ciphertext IS NULL OR vendor_url_ciphertext GLOB 'v[0-9]*:*:*'),
    subsystem TEXT NOT NULL DEFAULT 'GENERAL' CHECK (
        subsystem IN ('GENERAL', 'DRIVETRAIN', 'INTAKE', 'OUTTAKE', 'AUTO', 'ELECTRICAL', 'TOOLS', 'OUTREACH')
    ),
    quantity INTEGER NOT NULL DEFAULT 1 CHECK (quantity BETWEEN 1 AND 10000),
    unit_price_cents INTEGER NOT NULL DEFAULT 0 CHECK (unit_price_cents >= 0 AND unit_price_cents <= 100000000),
    shipping_tax_cents INTEGER NOT NULL DEFAULT 0 CHECK (shipping_tax_cents >= 0 AND shipping_tax_cents <= 100000000),
    total_cents INTEGER NOT NULL DEFAULT 0 CHECK (total_cents >= 0),
    status TEXT NOT NULL DEFAULT 'DRAFT' CHECK (
        status IN ('DRAFT', 'REQUESTED', 'APPROVED', 'REJECTED', 'RECEIVED')
    ),
    receipt_ref_ciphertext TEXT DEFAULT NULL CHECK (receipt_ref_ciphertext IS NULL OR receipt_ref_ciphertext GLOB 'v[0-9]*:*:*'),
    notes_ciphertext TEXT DEFAULT NULL CHECK (notes_ciphertext IS NULL OR notes_ciphertext GLOB 'v[0-9]*:*:*'),
    requester_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    approved_by_user_id INTEGER DEFAULT NULL REFERENCES users(id) ON DELETE SET NULL,
    imported_to_inventory_at TEXT DEFAULT NULL,
    encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    CHECK (total_cents = quantity * unit_price_cents + shipping_tax_cents)
);

CREATE INDEX IF NOT EXISTS idx_requisitions_group_status
    ON requisitions(group_id, status, updated_at DESC, id DESC);

-- ----------------------------------------------------------------------------
-- 9. AGENT_TASKS TABLE (GROQ AGENTIC SUPPORT GROUNDWORK)
-- Group-isolated log of AI agentic tasks (notebook summaries, portfolio
-- outlines, scouting briefs, requisition audits). Prompts and results are
-- encrypted at rest with random-IV AES-256-GCM (AAD: ag:<group_id>:<user_id>).
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent_tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    task_type TEXT NOT NULL CHECK (
        task_type IN ('notebook_summary', 'portfolio_outline', 'scouting_brief', 'requisition_audit', 'custom')
    ),
    provider TEXT NOT NULL DEFAULT 'groq' CHECK (provider IN ('groq')),
    model TEXT NOT NULL DEFAULT 'openai/gpt-oss-120b' CHECK (length(model) BETWEEN 1 AND 80),
    status TEXT NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED', 'RUNNING', 'COMPLETED', 'FAILED')),
    prompt_ciphertext TEXT NOT NULL CHECK (prompt_ciphertext GLOB 'v[0-9]*:*:*'),
    result_ciphertext TEXT DEFAULT NULL CHECK (result_ciphertext IS NULL OR result_ciphertext GLOB 'v[0-9]*:*:*'),
    total_tokens INTEGER NOT NULL DEFAULT 0 CHECK (total_tokens >= 0),
    created_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_agent_tasks_group_created
    ON agent_tasks(group_id, created_at DESC, id DESC);

-- ----------------------------------------------------------------------------
-- 10. TEAM_SECRETS TABLE
-- Stores per-team encrypted provider API keys (e.g. Groq). Plaintext keys are
-- never returned to browsers; only masked hints are exposed.
-- (AAD: secret:<group_id>:groq)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS team_secrets (
    group_id TEXT PRIMARY KEY REFERENCES teams(id) ON DELETE CASCADE,
    groq_api_key_ciphertext TEXT DEFAULT NULL CHECK (groq_api_key_ciphertext IS NULL OR groq_api_key_ciphertext GLOB 'v[0-9]*:*:*'),
    groq_key_hint TEXT NOT NULL DEFAULT '' CHECK (length(groq_key_hint) <= 24),
    preferred_model TEXT NOT NULL DEFAULT 'openai/gpt-oss-120b' CHECK (length(preferred_model) BETWEEN 1 AND 80),
    updated_by_user_id INTEGER DEFAULT NULL REFERENCES users(id) ON DELETE SET NULL,
    encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- ----------------------------------------------------------------------------
-- 11. TEAMCODE TABLES (ENCRYPTED COLLABORATIVE CODE + VERSION HISTORY)
-- All source code is encrypted at rest with random-IV AES-256-GCM
-- (AAD: tc:<group_id>). Revisions support optimistic concurrency and rollback.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS team_code_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    filename TEXT NOT NULL CHECK (length(trim(filename)) BETWEEN 1 AND 120),
    language TEXT NOT NULL DEFAULT 'java' CHECK (
        language IN ('java', 'python', 'js', 'ts', 'html', 'css', 'json', 'cpp', 'md', 'text')
    ),
    content_ciphertext TEXT NOT NULL CHECK (content_ciphertext GLOB 'v[0-9]*:*:*'),
    revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
    created_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    last_edited_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_team_code_group_filename
    ON team_code_files(group_id, filename COLLATE NOCASE);

CREATE TABLE IF NOT EXISTS team_code_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id INTEGER NOT NULL REFERENCES team_code_files(id) ON DELETE CASCADE,
    group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    revision INTEGER NOT NULL CHECK (revision >= 1),
    content_ciphertext TEXT NOT NULL CHECK (content_ciphertext GLOB 'v[0-9]*:*:*'),
    commit_note TEXT NOT NULL DEFAULT '' CHECK (length(commit_note) <= 160),
    author_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_team_code_versions_file_rev
    ON team_code_versions(file_id, revision);

CREATE TABLE IF NOT EXISTS team_code_presence (
    file_id INTEGER NOT NULL REFERENCES team_code_files(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    cursor_line INTEGER NOT NULL DEFAULT 1 CHECK (cursor_line >= 1),
    last_seen_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    PRIMARY KEY (file_id, user_id)
);

-- ----------------------------------------------------------------------------
-- 12. TEAM_WIDGETS TABLE (SHARED SANDBOXED HTML WIDGETS)
-- Backs the localStorage-first HTML Widgets app library so teams can share
-- widgets across devices. Always rendered inside a sandboxed iframe.
-- (AAD: wg:<group_id>)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS team_widgets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    title TEXT NOT NULL CHECK (length(trim(title)) BETWEEN 1 AND 80),
    description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 200),
    category TEXT NOT NULL DEFAULT 'TOOL' CHECK (category IN ('TOOL', 'TIMER', 'SCORE', 'CHECKLIST', 'CUSTOM')),
    accent TEXT NOT NULL DEFAULT '#10b981' CHECK (length(accent) BETWEEN 4 AND 20),
    html_ciphertext TEXT NOT NULL CHECK (html_ciphertext GLOB 'v[0-9]*:*:*'),
    author_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_team_widgets_group_updated
    ON team_widgets(group_id, updated_at DESC, id DESC);

-- ----------------------------------------------------------------------------
-- 13. TEAM_CALENDAR_EVENTS TABLE (ALL FIELDS ENCRYPTED AT REST)
-- Shared team calendar editable by every team member (MEMBER/CAPTAIN/ADMIN).
-- Title, location, and notes are encrypted with random-IV AES-256-GCM
-- (AAD: cal:<group_id>).
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS team_calendar_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    event_date TEXT NOT NULL CHECK (
        length(event_date) = 10
        AND event_date GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'
    ),
    start_time TEXT NOT NULL DEFAULT '' CHECK (length(start_time) <= 10),
    end_time TEXT NOT NULL DEFAULT '' CHECK (length(end_time) <= 10),
    category TEXT NOT NULL DEFAULT 'BUILD' CHECK (
        category IN ('BUILD', 'COMPETITION', 'OUTREACH', 'DEADLINE', 'MEETING', 'OTHER')
    ),
    title_ciphertext TEXT NOT NULL CHECK (title_ciphertext GLOB 'v[0-9]*:*:*'),
    location_ciphertext TEXT DEFAULT NULL CHECK (location_ciphertext IS NULL OR location_ciphertext GLOB 'v[0-9]*:*:*'),
    notes_ciphertext TEXT DEFAULT NULL CHECK (notes_ciphertext IS NULL OR notes_ciphertext GLOB 'v[0-9]*:*:*'),
    created_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    updated_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_calendar_group_date
    ON team_calendar_events(group_id, event_date ASC, start_time ASC, id ASC);

-- ----------------------------------------------------------------------------
-- 14. APP_STORE_LISTINGS TABLE (CROSS-TEAM HTML TOOL MARKETPLACE)
-- Teams publish sandboxed HTML tools encrypted at rest (AAD: appstore:global).
-- Team ADMINs install listings directly into their team's dashboard widgets.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS app_store_listings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    publisher_group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    publisher_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    title_ciphertext TEXT NOT NULL CHECK (title_ciphertext GLOB 'v[0-9]*:*:*'),
    description_ciphertext TEXT NOT NULL CHECK (description_ciphertext GLOB 'v[0-9]*:*:*'),
    html_ciphertext TEXT NOT NULL CHECK (html_ciphertext GLOB 'v[0-9]*:*:*'),
    category TEXT NOT NULL DEFAULT 'TOOL' CHECK (category IN ('TOOL', 'TIMER', 'SCORE', 'CHECKLIST', 'FRC', 'FTC', 'CUSTOM')),
    accent TEXT NOT NULL DEFAULT '#10b981' CHECK (length(accent) BETWEEN 4 AND 20),
    installs INTEGER NOT NULL DEFAULT 0 CHECK (installs >= 0),
    encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_appstore_installs
    ON app_store_listings(installs DESC, updated_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS team_app_installs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    listing_id INTEGER NOT NULL,
    widget_id INTEGER NOT NULL,
    installed_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    UNIQUE(group_id, widget_id)
);

CREATE INDEX IF NOT EXISTS idx_team_app_installs_group_listing
    ON team_app_installs(group_id, listing_id);

CREATE UNIQUE INDEX IF NOT EXISTS idx_team_app_installs_unique
    ON team_app_installs(group_id, listing_id);

-- ----------------------------------------------------------------------------
-- 15. FRC_NOTES TABLE (QUICK FRC TEAM SCRATCHPAD, ENCRYPTED AT REST)
-- Fast team scratchpad synced from offline localStorage queue.
-- Note body is encrypted with random-IV AES-256-GCM (AAD: frcnotes:<group_id>).
-- client_id ensures idempotent retries when flushing the offline queue.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS frc_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    team_number INTEGER NOT NULL CHECK (team_number > 0 AND team_number <= 99999),
    match_number TEXT NOT NULL DEFAULT '' CHECK (length(match_number) <= 24),
    tags_json TEXT NOT NULL DEFAULT '[]' CHECK (length(tags_json) <= 400),
    note_ciphertext TEXT NOT NULL CHECK (note_ciphertext GLOB 'v[0-9]*:*:*'),
    pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
    client_id TEXT DEFAULT NULL CHECK (client_id IS NULL OR length(client_id) <= 80),
    created_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_frc_notes_group_team
    ON frc_notes(group_id, team_number, created_at DESC, id DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_frc_notes_group_client
    ON frc_notes(group_id, client_id)
    WHERE client_id IS NOT NULL;

-- ----------------------------------------------------------------------------
-- 16. TEAM_FRC_CONFIG TABLE (TEAM-WISE ENCRYPTED TBA API KEY & JSON CONFIG)
-- Lets each team configure their own The Blue Alliance API key (or paste a
-- simple JSON config) in Settings without needing Cloudflare Pages secrets.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS team_frc_config (
    group_id TEXT PRIMARY KEY REFERENCES teams(id) ON DELETE RESTRICT,
    tba_api_key_ciphertext TEXT DEFAULT NULL CHECK (tba_api_key_ciphertext IS NULL OR tba_api_key_ciphertext GLOB 'v[0-9]*:*:*'),
    tba_key_hint TEXT NOT NULL DEFAULT '' CHECK (length(tba_key_hint) <= 32),
    default_year INTEGER NOT NULL DEFAULT 2026 CHECK (default_year >= 2002 AND default_year <= 2100),
    updated_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- ----------------------------------------------------------------------------
-- 17. TEAM_TASKS TABLE (ENCRYPTED KANBAN & SUBTEAM ASSIGNMENTS)
-- Titles and descriptions encrypted at rest (AAD: task:<group_id>).
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS team_tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    title_ciphertext TEXT NOT NULL CHECK (title_ciphertext GLOB 'v[0-9]*:*:*'),
    description_ciphertext TEXT DEFAULT NULL CHECK (description_ciphertext IS NULL OR description_ciphertext GLOB 'v[0-9]*:*:*'),
    subsystem TEXT NOT NULL DEFAULT 'GENERAL' CHECK (
        subsystem IN ('GENERAL', 'DRIVETRAIN', 'INTAKE', 'OUTTAKE', 'AUTO', 'CAD', 'CODE', 'ELECTRICAL', 'STRATEGY', 'OUTREACH')
    ),
    status TEXT NOT NULL DEFAULT 'TODO' CHECK (status IN ('TODO', 'IN_PROGRESS', 'REVIEW', 'DONE')),
    priority TEXT NOT NULL DEFAULT 'MEDIUM' CHECK (priority IN ('LOW', 'MEDIUM', 'HIGH', 'URGENT')),
    assignee_user_id INTEGER DEFAULT NULL REFERENCES users(id) ON DELETE SET NULL,
    due_date TEXT NOT NULL DEFAULT '' CHECK (
        due_date = '' OR (length(due_date) = 10 AND due_date GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]')
    ),
    created_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    updated_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
    encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_team_tasks_group_status
    ON team_tasks(group_id, status, due_date ASC, id DESC);

-- ----------------------------------------------------------------------------
-- 18. TEAM_ATTENDANCE TABLE (BUILD-SEASON HOURS & CHECK-IN/OUT)
-- Notes encrypted at rest (AAD: att:<group_id>).
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS team_attendance (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    session_date TEXT NOT NULL CHECK (
        length(session_date) = 10 AND session_date GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'
    ),
    minutes INTEGER NOT NULL DEFAULT 0 CHECK (minutes >= 0 AND minutes <= 1440),
    category TEXT NOT NULL DEFAULT 'BUILD' CHECK (
        category IN ('BUILD', 'OUTREACH', 'COMPETITION', 'MEETING', 'DESIGN', 'CODE', 'OTHER')
    ),
    notes_ciphertext TEXT DEFAULT NULL CHECK (notes_ciphertext IS NULL OR notes_ciphertext GLOB 'v[0-9]*:*:*'),
    checked_in_at TEXT DEFAULT NULL,
    checked_out_at TEXT DEFAULT NULL,
    status TEXT NOT NULL DEFAULT 'COMPLETED' CHECK (status IN ('ACTIVE', 'COMPLETED')),
    logged_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_team_attendance_group_date
    ON team_attendance(group_id, session_date DESC, id DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_attendance_one_active
    ON team_attendance(group_id, user_id) WHERE status = 'ACTIVE';

-- ----------------------------------------------------------------------------
-- 19. TEAM_INVENTORY TABLE (PARTS, TOOLS & BATTERY FLEET TRACKING)
-- Notes encrypted at rest (AAD: inv:<group_id>).
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS team_inventory (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    item_name TEXT NOT NULL CHECK (length(trim(item_name)) BETWEEN 1 AND 120),
    category TEXT NOT NULL DEFAULT 'PART' CHECK (
        category IN ('PART', 'TOOL', 'BATTERY', 'ELECTRONICS', 'SAFETY', 'OTHER')
    ),
    sku TEXT NOT NULL DEFAULT '' CHECK (length(sku) <= 64),
    location TEXT NOT NULL DEFAULT '' CHECK (length(location) <= 80),
    quantity INTEGER NOT NULL DEFAULT 1 CHECK (quantity >= 0 AND quantity <= 100000),
    min_quantity INTEGER NOT NULL DEFAULT 0 CHECK (min_quantity >= 0 AND min_quantity <= 100000),
    status TEXT NOT NULL DEFAULT 'AVAILABLE' CHECK (
        status IN ('AVAILABLE', 'CHECKED_OUT', 'CHARGING', 'LOW_STOCK', 'MAINTENANCE')
    ),
    checked_out_by_user_id INTEGER DEFAULT NULL REFERENCES users(id) ON DELETE SET NULL,
    voltage_mv INTEGER DEFAULT NULL CHECK (voltage_mv IS NULL OR (voltage_mv >= 0 AND voltage_mv <= 50000)),
    notes_ciphertext TEXT DEFAULT NULL CHECK (notes_ciphertext IS NULL OR notes_ciphertext GLOB 'v[0-9]*:*:*'),
    updated_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_team_inventory_group_cat
    ON team_inventory(group_id, category, item_name COLLATE NOCASE);

-- ----------------------------------------------------------------------------
-- 20. TEAM_AUDIT_LOGS TABLE (ENCRYPTED SECURITY & ADMIN AUDIT TRAIL)
-- Summary encrypted at rest (AAD: audit:<group_id>).
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS team_audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    actor_user_id INTEGER DEFAULT NULL REFERENCES users(id) ON DELETE SET NULL,
    action TEXT NOT NULL CHECK (length(action) BETWEEN 1 AND 64),
    summary_ciphertext TEXT NOT NULL CHECK (summary_ciphertext GLOB 'v[0-9]*:*:*'),
    encryption_key_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_team_audit_group_created
    ON team_audit_logs(group_id, id DESC);
