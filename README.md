# Robotics-Website-Project-2026-2027



**17034 // Infinity Net — Robotics Telemetry, Scouting & HTML5 Coding Vault**



> Discord-style pit comms, FTCScout analytics, and offline-resilient match scouting—all in one **Cloudflare-hosted hub**, paired with a **Steam-style HTML5 Vault** showcasing my custom programming language, software utilities, and browser games.



## Core Modules



| Route | Module | Overview |

| :--- | :--- | :--- |

| **`/`** | **Public Root Portal** | Team overview, auto-indexing PNG hardware gallery (`/images/`), and hub navigation. |

| **`/robotics/`** | **FTC BIOBUZZ Hub** | Live match scouting, multi-channel pit chat, D1 SQLite storage & offline sync queue. |

| **`/Projects/Coding/`** | **Steam Coding Vault** | Interactive client-side launcher for my coding language REPL, CS tools & HTML5 games. |



## Repository Structure



> **Update Legend:** `️ [EDITED]` = Modified existing file • ` [NEW]` = Newly added file

>

> **Backend Note:** `functions/api/` is **completely untouched** and continues powering `/robotics/` and `/api/*`.

>

> **Path Case:** Keep `Projects/Coding/` capitalized with no space after the slash for Linux/Cloudflare Pages routing.



```text

Robotics-Website-Project-2026-2027/

├── index.html                    # ️ [EDITED] Public homepage ("View My Other Projects" tab + animations)

├── styles.css                    # ️ [EDITED] Shared liquid-glass theme + smooth keyframe animations

├── README.md                     #  [NEW]    Project overview, file map & deployment guide

├── gallery-loader.js             #           Sequential PNG loader for /images/1.png, 2.png...

├── schema.sql                    #           Cloudflare D1 relational database schema

├── LICENSE                       #           Public domain license

│

├── functions/api/                #           Untouched — Cloudflare Pages Functions for /robotics/

├── images/                       #           Untouched — Sequential hardware & robot PNG assets

├── robotics/                     #           Untouched — Main FTC BIOBUZZ Scouting & Comms Hub

│

└── Projects/                     #  [NEW]

    └── Coding/                   #  [NEW]    Steam-style Language, Software & Games Library

        ├── index.html            #  [NEW]    Library UI, category filters & built-in Theater modal

        ├── games-library.js      #  [NEW]    Project catalog, file verifier & local playtime tracker

        ├── my-language-repl.html #  [NEW]    Live Web REPL & syntax docs for my coding language

        ├── algo-visualizer.html  #  [NEW]    Non-gaming CS sorting & telemetry visualizer

        ├── cyber-snake.html      #  [NEW]    Playable HTML5 Canvas arcade game

        └── covers/               #  [NEW]    Optional 16:9 PNG banners (<project-id>.png)

```



## Adding Projects to `/Projects/Coding/`



1. Drop your `.html` file inside **`Projects/Coding/`** (e.g., `Projects/Coding/my-app.html`).

2. Register it in **`Projects/Coding/games-library.js`** inside `DEFAULT_GAMES_CATALOG`:



```javascript

{

    id: 'my-project',

    type: 'LANGUAGE', // 'LANGUAGE' | 'SOFTWARE' | 'GAME'

    title: 'MY PROJECT TITLE',

    file: 'my-project.html',

    category: 'LANGUAGE', // 'LANGUAGE' | 'SOFTWARE' | 'ARCADE' | 'ACTION' | 'PUZZLE'

    tags: ['HTML5', 'CUSTOM'],

    version: 'v1.0',

    description: 'Short description of your language, software utility, or game.',

    controls: [{ key: 'STACK', action: 'HTML5 / Vanilla JS' }]

},

```



## Deploy to Cloudflare Pages



```bash

git add README.md index.html styles.css Projects/Coding/

git commit -m "Add Steam-style coding vault and update README"

git push origin main

```
