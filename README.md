# Infinity Net

**Your FIRST Tech Challenge & FIRST Robotics Competition Team Management Tool**

Infinity Net is an open-source, self-hostable team operations platform built on **Cloudflare Pages** and **Cloudflare D1 (SQLite)**. It brings match scouting, Discord-style encrypted chat, collaborative code storage, tasks kanban, build hours & attendance tracking, inventory & battery fleet management, engineering notebooks, slide portfolios, parts requisitions, a shared team calendar, sandboxed HTML widgets, an App Store, and team-owned Groq AI agents into one secure workspace.

---

## Core Features (21 Workspace Views · 17 API Endpoints)

- **Gemini-Style Dashboard, Live Pulse & Team Roster**: Clean command home with an elevated AI prompt bar, Live Pulse strip (open tasks, clocked-in members, low-stock items, battery alerts), quick module launchers, installed dashboard apps, and a live role/subteam-badged team roster.
- **2FA Group Isolation & First-Claim Admin**: The first member to claim a group name becomes its **ADMIN** and can set or rotate an encrypted **Group Join Code** and toggle **Registration Lock**. Admins can promote/demote roles, edit member profiles (subteam/title), reset a member's 2FA, or deactivate/reactivate accounts while preserving historical messages and logs.
- **Account Security & Active Sessions**: Update your own subteam & title, change your primary password (automatically revoking other sessions), update your 2FA password, choose session remember-me persistence, and inspect or revoke active device sessions.
- **Team Admin Controls & Audit Log**: Manage team display name, team budget cap (with live requisition spend bar), join code reveal/copy/rotate, registration lock, and review the paginated admin **Audit Log** for security and roster events.
- **Tasks Kanban Board (`/api/tasks`)**: Encrypted team task cards across workflow columns (`Todo`, `In Progress`, `Blocked`, `Done`) with priorities, assignees, subteams, due dates, and one-click moves.
- **Build Hours & Attendance (`/api/attendance`)**: Live clock-in / clock-out tracking, manual build-session logging, member hour totals, and season attendance visibility.
- **Inventory & Battery Fleet (`/api/inventory`)**: Track parts, tools, and robot batteries with quantity deltas, low-stock thresholds, checkout/check-in status, battery voltage checks, and direct `→ Inv` intake from received requisitions.
- **TeamCode (Encrypted Collaborative Code)**: Upload or create source files encrypted at rest in D1 with full revision history, read-only version preview, rename, Tab indentation, overwrite-as-revision uploads, creator/lead delete controls, live collaborator presence heartbeats, and optimistic conflict detection (`409 Conflict`).
- **Discord-Style Encrypted Chat + `@groq` Copilot**: Categorized channels, message grouping, inline message editing (`edited_at`), custom channel deletion, replies, pins drawer, reactions, polls, and a collapsible/mobile member roster. Mention `@groq <question>`—or reply directly to any `[GROQ AI]` message—for server-side AI assistance with tool access to **TeamCode**, **Notebooks**, **Scouting / Pit Logs**, **Portfolios**, and **FTCScout**.
- **AI Agent (Groq)**: Teams upload their own encrypted Groq API key (and can update the preferred model without re-entering the key) in **Settings** (`openai/gpt-oss-120b`, `openai/gpt-oss-20b`, `qwen/qwen3.6-27b`). Proposals show a review card with double-submit protection before writing to the database.
- **Engineering Notebooks**: Shared daily work logs with a rich Google Docs-style editor, subsystem categories, tags, pinning, print support, Selection-safe toolbar actions, and revision-tracked edits.
- **Engineering Portfolios**: Google Slides-style 3-pane deck builder with FTC templates, resized local image uploads, undo/redo, dirty-state protection, alignment/font/transition/footer controls, JSON export/import, presenter timer & fullscreen mode (`role="dialog"`), and PDF export.
- **Parts Requisitions**: Auditable purchasing ledger with team budget bar, vendor/SKU tracking, receipt references, integer-cents totals, subsystem/search filters, role-gated approval workflow (`Draft -> Requested -> Approved -> Received`), inventory handoff (`→ Inv`), and formula-safe CSV export.
- **Shared Team Calendar**: Month grid and filterable upcoming/past/all events list editable by any team member, clickable day event badges, encrypted titles/locations/notes, and `.ics` calendar export.
- **FTC Match Scouting, Field Map & FTCScout**: Offline-first match scouting queue with edit/delete/leaderboard/CSV export, pointer-capture field map canvas with PNG export, customizable pit layout with battery/checklist starters, and live FTCScout team analytics proxy.
- **Drag-and-Drop Pit Kiosk Board**: Toggle **Edit Layout** inside **Pit Layout** to drag-and-drop (or use touch-friendly Up/Down arrows) and show/hide widgets (`Team Header`, `Next Match`, `Pit Checklist`, `Pinned Notes`, `Live Stats`). Saved per team in `localStorage`.
- **Quick FRC Notes (Offline Queue + D1 Sync)**: Fast team scratchpad with Team #, optional Match #, tag pills, short note, inline edit/delete, pinning to the Pit Kiosk, local search/filter, offline `localStorage` queue (create/patch/delete), and encrypted D1 sync.
- **FRC Stats Lookup (Statbotics + TBA)**: Search any FRC team # for EPA and W-L-T from **Statbotics v3** plus event ranks and matches from **The Blue Alliance v3**—proxied through `/api/frcstats` to keep strict CSP intact, dynamic season years including `2027`, 50-entry LRU local cache with Clear Cache, and `Show all (N)` match toggle.
- **HTML Widgets & App Store**: Build/edit custom HTML/JS mini-apps stored in `localStorage`, fullscreen view, delete-sync pruning, and share encrypted with your team. Publish tools to the searchable **App Store** with lazy sandboxed previews so team **ADMIN**s can install them directly onto their team's dashboard inside isolated `<iframe sandbox="allow-scripts">` containers.
- **Theme & Layout Customization**: Accent colors, surface styles (Liquid Glass, OLED Midnight, Matte Dark, Soft Slate), corner radius, text size, glow toggle, compact layout density, and custom dashboard tagline—saved per user in `localStorage` with legacy preference fallback.
- **Admin Data Portability (Export & Additive Import)**: Admin-only decrypted 13-module JSON export (excluding password hashes, MFA secrets, raw API keys, and session tokens), non-destructive **Additive JSON Import / Restore**, and scoped/full data deletion with typed confirmation.
- **Accessible, Zero-JS Public Pages & Mobile Support**: Strict zero-JS landing/privacy/terms pages, CSP-safe client modules, accessible in-app confirmation/prompt modals (no native browser dialogs), sticky headers, responsive safe-area layouts (`viewport-fit=cover`), `100dvh` modals, iOS auto-zoom prevention, narrow cover-screen rules, and dual-screen viewport-segment media queries.

---

## Zero-Downtime Upgrade & Legacy Account Compatibility

Redeploying this version onto an existing production D1 database keeps **all old accounts and team data intact**:

- **Additive, Idempotent Migrations**: `schema.sql` and runtime `ensureCoreSchema` / `ensureModuleTables` helpers use only `CREATE TABLE IF NOT EXISTS`, `ALTER TABLE ... ADD COLUMN`, and `CREATE INDEX IF NOT EXISTS`—never `DROP TABLE` or `TRUNCATE`.
- **Old Accounts Work Seamlessly**:
  - Accounts created before `username_ciphertext` / `username_blind_index` or team `join_code_*` columns existed automatically migrate and backfill encrypted usernames in batches of 200 (including legacy `enc_*` placeholders).
  - Existing 4+ character legacy passwords continue to authenticate cleanly.
  - Accounts with missing or empty `second_password_hash` smoothly prompt in-app 2FA enrollment (`needs2FAEnrollment`) right after login instead of locking users out.
  - Legacy `localStorage` session tokens and `infinitynet_ui_prefs_v1` preferences continue to be read transparently.
- **Immutable Encryption AADs & Key Rotation**: Existing encrypted column formats and record-scoped AADs remain unchanged so historical chat messages, scouting logs, notebooks, portfolios, and TeamCode files decrypt cleanly. Optional key rotation is supported via `DATA_ENCRYPTION_KEY_V2`..`V10` and `ACTIVE_KEY_VERSION` while keeping older keys configured for reads.

---

## Security Architecture

- **Encryption at Rest (AES-256-GCM)**: Usernames, group join codes, chat messages, notebooks, portfolios, requisitions notes/links/receipts, TeamCode files and versions, calendar events, tasks, attendance notes, inventory notes, widget HTML, App Store listings, AI task logs, Quick FRC Notes, and team-owned Groq & TBA API keys are encrypted with random 96-bit IVs and record-scoped Additional Authenticated Data (AAD).
- **Passwords & Sessions**: Primary and secondary 2FA passwords are hashed with PBKDF2-HMAC-SHA256. Session tokens are stored only as SHA-256 hashes, tracked with device labels and last-used timestamps, and revocable per session or across all devices. Deactivated users (`is_active = 0`) are immediately blocked from authenticating while keeping historical data intact.
- **Blind Indexes**: Deterministic HMAC-SHA256 blind indexes allow unique lookup of encrypted emails, usernames, and group join codes without storing plaintext.
- **Strict Headers & Sandboxing**: Middleware blocks direct access to `/_lib/*` (`404 JSON`), enforces zero-JS `STATIC_CSP` (`script-src 'none'; style-src 'self'`) on public pages, and enforces strict `CSP` (`connect-src 'self'`), HSTS, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Permissions-Policy` on `/robotics*`. All custom HTML widgets and App Store apps render inside `<iframe sandbox="allow-scripts">` without same-origin access.

> **App Store Disclaimer**: Apps published to the Infinity Net App Store are created by users and could be harmful, broken, or untrusted. Use wisely and never enter passwords or API keys into third-party tools.

---

## Repository Structure

```text
InfinityNet-Your-First-Tech-Challenge-App/
├── index.html                  # Zero-JS public landing page
├── privacy.html                # Zero-JS Privacy Policy
├── terms.html                  # Zero-JS Terms of Service & App Store Disclaimer
├── styles.css                  # Shared responsive liquid-glass stylesheet & themes
├── favicon.png                 # 32x32 pixel-art tab icon
├── schema.sql                  # Additive, idempotent Cloudflare D1 (SQLite) schema
├── LICENSE                     # MIT License
├── README.md                   # Project overview & setup guide
├── robotics/
│   ├── index.html              # Authenticated Infinity Net Workspace UI (21 views)
│   ├── app.js                  # Core client application logic
│   ├── frc-upgrade.js          # Pit Kiosk DnD, Quick FRC Notes & FRC Stats Lookup (CSP-safe)
│   ├── sidebar-nav.js          # Responsive collapsible sidebar navigation (CSP-safe)
│   └── team-ops.js             # Tasks, Attendance, Inventory, Admin & Account Security (CSP-safe)
└── functions/
    ├── _middleware.js          # Blocks /_lib/*, CSP/STATIC_CSP, HSTS & security headers
    ├── _lib/
    │   └── shared.js           # Shared crypto, validation, schema migration, auth & audit helpers
    └── api/
        ├── [[route]].js        # /api/me, /api/messages (@groq + tools), /api/scouting
        ├── agent.js            # /api/agent (Groq task runner & workspace actions)
        ├── appstore.js         # /api/appstore (encrypted HTML tool marketplace)
        ├── attendance.js       # /api/attendance (clock-in/out & build hours ledger)
        ├── calendar.js         # /api/calendar (shared encrypted team calendar)
        ├── frc-config.js       # /api/frc-config (team-wise encrypted TBA key & JSON config)
        ├── frc-notes.js        # /api/frc-notes (encrypted Quick FRC Notes + offline sync)
        ├── frcstats.js         # /api/frcstats (Statbotics v3 + TBA v3 edge proxy)
        ├── ftcscout.js         # /api/ftcscout (FTCScout REST proxy)
        ├── inventory.js        # /api/inventory (parts/tools & battery fleet tracker)
        ├── notebooks.js        # /api/notebooks (encrypted engineering notebooks)
        ├── portfolios.js       # /api/portfolios (encrypted slide decks)
        ├── requisitions.js     # /api/requisitions (parts purchasing ledger)
        ├── settings.js         # /api/settings (team Groq key, budget, export/import, audit & delete)
        ├── tasks.js            # /api/tasks (encrypted Kanban board)
        ├── teamcode.js         # /api/teamcode (collaborative encrypted code + versions)
        └── widgets.js          # /api/widgets (shared encrypted HTML widgets)
```

---

## Self-Hosting on Cloudflare Pages + D1

1. **Fork or clone** this repository and connect it to a **Cloudflare Pages** project.
2. **Create a D1 database**, bind it to your Pages project under the binding name **`DB`** (for both Production and Preview), and run `schema.sql` against it. *(All core and module tables and additive columns also auto-bootstrap on first request.)*
3. **Set Cloudflare Pages Secrets** under **Settings -> Variables and Secrets**:
   - `DATA_ENCRYPTION_KEY`: 32-byte random key, base64-encoded (AES-256-GCM).
   - `EMAIL_HMAC_KEY`: 32-byte random key, base64-encoded (HMAC-SHA256 blind indexes).
   - `DATA_ENCRYPTION_KEY_V2`..`V10` & `ACTIVE_KEY_VERSION` *(optional)*: Rotate encryption keys without losing access to older ciphertext.
   - `GROQ_API_KEY` *(optional fallback)*: Server-level Groq API key if teams do not upload their own encrypted key in **Settings**.
   - `TBA_API_KEY` *(optional fallback — **not required**)*: Teams can configure their own TBA API key directly in the app (**Settings → Team TBA API Config**).
4. **Configure The Blue Alliance (No Secrets File Needed)**:
   - Sign in as a team **ADMIN** and open **Settings → Team TBA API Config**.
   - Paste your team's TBA Read API key directly, **or** paste a simple JSON config:
     ```json
     {"tba_api_key": "YOUR_TBA_READ_KEY", "default_year": 2027}
     ```
   - The key is AES-256-GCM encrypted in D1 for your team only and never sent back to browsers. Statbotics EPA and W-L-T work immediately with zero configuration.
5. **Deploy**: Every push to `main` builds and deploys automatically to Production; feature branches deploy to Preview environments.

```bash
# Example: generate 32-byte base64 keys locally
openssl rand -base64 32
```

Please Star my project if you like it and good luck in your FTC/FRC adventures.
Also feel free to fork and copy my project for your own team!

---

## Legal

- [Privacy Policy](./privacy.html)
- [Terms of Service & App Store Disclaimer](./terms.html)
- Licensed under the [MIT License](./LICENSE).
