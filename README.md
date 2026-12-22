# Infinity Net

**Your FIRST Tech Challenge Team Management Tool**

Infinity Net is an open-source, self-hostable team operations platform built on **Cloudflare Pages** and **Cloudflare D1 (SQLite)**. It brings match scouting, Discord-style encrypted chat, collaborative code storage, engineering notebooks, slide portfolios, parts requisitions, a shared team calendar, sandboxed HTML widgets, an App Store, and team-owned Groq AI agents into one secure workspace.

---

## Core Features

- **Gemini-Style Dashboard & Team Roster**: Clean command home with an elevated AI prompt bar, quick module launchers, installed dashboard apps, and a live role-badged team roster.
- **2FA Group Isolation & First-Claim Admin**: The first member to claim a group name becomes its **ADMIN** and sets an encrypted **Group Join Code**. Subsequent teammates must supply that join code to register. Admins can recruit additional admins, captains, or manage roles from the roster.
- **TeamCode (Encrypted Collaborative Code)**: Upload or create source files encrypted at rest in D1 with full revision history, one-click restore, live collaborator presence heartbeats, and optimistic conflict detection (`409 Conflict`).
- **Discord-Style Encrypted Chat + `@groq` Copilot**: Categorized channels, message grouping, replies, pins, reactions, polls, and a collapsible member roster. Mention `@groq <question>`—or reply directly to any `[GROQ AI]` message—for server-side AI assistance with tool access to **TeamCode**, **Notebooks**, **Scouting / Pit Logs**, **Portfolios**, and **FTCScout**.
- **AI Agent (Groq)**: Teams upload their own encrypted Groq API key in **Settings** (`openai/gpt-oss-120b`, `openai/gpt-oss-20b`, `qwen/qwen3.6-27b`). The agent can summarize notes, draft slide outlines, audit requisitions, scout teams, or create workspace items directly (`manage_action`).
- **Engineering Notebooks**: Shared daily work logs with a rich Google Docs-style editor, subsystem categories, tags, pinning, and revision-tracked edits.
- **Engineering Portfolios**: Google Slides-style 3-pane deck builder with FTC templates, undo/redo, alignment/font/transition/footer controls, JSON export/import, presenter timer & fullscreen mode, and PDF export.
- **Parts Requisitions**: Auditable purchasing ledger with vendor/SKU tracking, receipt references, integer-cents totals, role-gated approval workflow (`Draft -> Requested -> Approved -> Received`), and CSV export.
- **Shared Team Calendar**: Month grid and upcoming events list editable by any team member, with encrypted titles, locations, and notes.
- **FTC Match Scouting, Field Map & FTCScout**: Offline-first match scouting queue, interactive field map canvas, blank-start customizable pit layout, and live FTCScout team analytics proxy.
- **Drag-and-Drop Pit Kiosk Board**: Toggle **Edit Layout** inside **Pit Layout** to drag-and-drop (or use touch-friendly Up/Down arrows) and show/hide widgets (`Team Header`, `Next Match`, `Pit Checklist`, `Pinned Notes`, `Live Stats`). Saved per team in `localStorage`.
- **Quick FRC Notes (Offline Queue + D1 Sync)**: Fast team scratchpad with Team #, optional Match #, tag pills, short note, pinning to the Pit Kiosk, local search/filter, offline `localStorage` queue, and encrypted D1 sync.
- **FRC Stats Lookup (Statbotics + TBA)**: Search any FRC team # for EPA and W-L-T from **Statbotics v3** plus event ranks and matches from **The Blue Alliance v3**—proxied through `/api/frcstats` to keep strict CSP intact and cached locally with a last-updated timestamp.
- **HTML Widgets & App Store**: Build custom HTML/JS mini-apps stored in `localStorage` and share them encrypted with your team. Publish tools to the **App Store** so team **ADMIN**s can install them directly onto their team's dashboard inside isolated `<iframe sandbox="allow-scripts">` containers.
- **Theme & Layout Customization**: Accent colors, surface styles (Liquid Glass, OLED Midnight, Matte Dark, Soft Slate), corner radius, text size, glow toggle, layout density, and custom dashboard tagline—all saved in `localStorage`.
- **Admin Data Portability**: Admin-only decrypted JSON export (excluding password hashes, MFA secrets, raw API keys, and session tokens) and scoped/full data deletion with typed confirmation.
- **Mobile & Foldable Support**: Responsive layouts with safe-area insets (`viewport-fit=cover`), `100dvh` modals, iOS auto-zoom prevention, narrow cover-screen rules, and dual-screen viewport-segment media queries.

---

## Security Architecture

- **Encryption at Rest (AES-256-GCM)**: Usernames, group join codes, chat messages, notebooks, portfolios, requisitions notes/links/receipts, TeamCode files and versions, calendar events, widget HTML, App Store listings, AI task logs, Quick FRC Notes, and team-owned Groq & TBA API keys are encrypted with random 96-bit IVs and record-scoped Additional Authenticated Data (AAD).
- **Passwords & Sessions**: Primary and secondary 2FA passwords are hashed with PBKDF2-HMAC-SHA256. Session tokens are stored only as SHA-256 hashes and can be revoked server-side.
- **Blind Indexes**: Deterministic HMAC-SHA256 blind indexes allow unique lookup of encrypted emails, usernames, and group join codes without storing plaintext.
- **Strict Headers & Sandboxing**: Middleware enforces CSP (`connect-src 'self'`), HSTS, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Permissions-Policy`. All custom HTML widgets and App Store apps render inside `<iframe sandbox="allow-scripts">` without same-origin access.

> **App Store Disclaimer**: Apps published to the Infinity Net App Store are created by users and could be harmful, broken, or untrusted. Use wisely and never enter passwords or API keys into third-party tools.

---

## Repository Structure

```text
InfinityNet-Your-First-Tech-Challenge-App/
├── index.html                  # Public landing page
├── privacy.html                # Privacy Policy
├── terms.html                  # Terms of Service & App Store Disclaimer
├── styles.css                  # Shared responsive liquid-glass stylesheet & themes
├── favicon.png                 # 32x32 pixel-art tab icon
├── schema.sql                  # Hardened Cloudflare D1 (SQLite) schema
├── LICENSE                     # MIT License
├── README.md                   # Project overview & setup guide
├── robotics/
│   ├── index.html              # Authenticated Infinity Net Workspace UI
│   ├── app.js                  # Client application logic
│   └── frc-upgrade.js          # Pit Kiosk DnD, Quick FRC Notes & FRC Stats Lookup (CSP-safe)
└── functions/
    ├── _middleware.js          # CSP, HSTS, security headers & error handling
    └── api/
        ├── [[route]].js        # /api/me (2FA, group codes, roles), /api/messages (@groq + tools), /api/scouting
        ├── agent.js            # /api/agent (Groq task runner & workspace actions)
        ├── appstore.js         # /api/appstore (encrypted HTML tool marketplace)
        ├── calendar.js         # /api/calendar (shared encrypted team calendar)
        ├── frc-config.js       # /api/frc-config (team-wise encrypted TBA key & JSON config)
        ├── frc-notes.js        # /api/frc-notes (encrypted Quick FRC Notes + offline sync)
        ├── frcstats.js         # /api/frcstats (Statbotics v3 + TBA v3 edge proxy)
        ├── ftcscout.js         # /api/ftcscout (FTCScout REST proxy)
        ├── notebooks.js        # /api/notebooks (encrypted engineering notebooks)
        ├── portfolios.js       # /api/portfolios (encrypted slide decks)
        ├── requisitions.js     # /api/requisitions (parts purchasing ledger)
        ├── settings.js         # /api/settings (encrypted team Groq key, export & delete)
        ├── teamcode.js         # /api/teamcode (collaborative encrypted code + versions)
        └── widgets.js          # /api/widgets (shared encrypted HTML widgets)
```

---

## Self-Hosting on Cloudflare Pages + D1

1. **Fork or clone** this repository and connect it to a **Cloudflare Pages** project.
2. **Create a D1 database**, bind it to your Pages project under the binding name **`DB`** (for both Production and Preview), and run `schema.sql` against it. *(Core tables, including `frc_notes` and `team_frc_config`, also auto-bootstrap on first request.)*
3. **Set Cloudflare Pages Secrets** under **Settings -> Variables and Secrets**:
   - `DATA_ENCRYPTION_KEY`: 32-byte random key, base64-encoded (AES-256-GCM).
   - `EMAIL_HMAC_KEY`: 32-byte random key, base64-encoded (HMAC-SHA256 blind indexes).
   - `GROQ_API_KEY` *(optional fallback)*: Server-level Groq API key if teams do not upload their own encrypted key in **Settings**.
   - `TBA_API_KEY` *(optional fallback — **not required**)*: Teams can configure their own TBA API key directly in the app (**Settings → Team TBA API Config**).
4. **Configure The Blue Alliance (No Secrets File Needed)**:
   - Sign in as a team **ADMIN** and open **Settings → Team TBA API Config**.
   - Paste your team's TBA Read API key directly, **or** paste a simple JSON config:
     ```json
     {"tba_api_key": "YOUR_TBA_READ_KEY", "default_year": 2026}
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
