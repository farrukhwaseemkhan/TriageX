# TriageX — Prompt Pack Progress (`PROGRESS.md`)

Tagline: **Signal in. Containment out.**  

Tracks every ID from `AegisDesk_Prompt_Pack_EN_33e02d85.pdf` (67 items). Statuses: `DONE`, `PARTIAL`, `MISSING`, `NEEDS_APPROVAL`.

## Priority Wave (Completed in this pass)

| ID | Status | Attempts | Evidence |
| :--- | :--- | :---: | :--- |
| **S10** | DONE | 1 | `.gitignore` updated to ignore `data/`, `storage/`, `*.db`, `*.db-shm`, `*.db-wal`, `*.bak*`, `.session_secret`, `public/assets/aistudio/`; `.dockerignore:1-18` already excludes them. `git ls-files` confirmed zero tracked secrets/DBs. |
| **P6** | DONE | 1 | No files, tables, or rows deleted in this pass. Live backup exists at `data/backups/cims.db.bak.promptpack.20261224080704`. |
| **P1** | DONE | 1 | Created `/STACK.md` citing real files/lines and documenting 6 mismatches against `docs/TECH_STACK.md`. |
| **S13** | DONE | 1 | Added sensitive-path blocker middleware in `server.ts:101-123` returning HTTP `404` (empty body) before static/Vite/SPA fallback. Covered by `server/__tests__/promptpack_en_checks.test.ts`. |
| **S14** | PARTIAL | 1 | Admin routes enforce server-side role checks and audit logs (`server/routes.ts`, `server/__tests__/rbac_matrix.test.ts`). Added clean `/robots.txt` in `server.ts:126-128` (does not disclose admin paths). MFA enforcement for admins is configurable/supported. |
| **S15** | DONE | 1 | Tightened default JSON body limit in `server.ts:130-148` to `1mb` on non-upload routes (`15mb` only on `/evidence` and `/avatar` routes, `128kb` on `/api/v1/ingest/`). Magic-byte, double-extension, and UUID filename checks verified in `server/security.ts:251-364` & `server/hardening.ts:250-350`. |
| **S16** | DONE | 1 | Captured `req.rawBody` for `/api/v1/ingest/*` in `server.ts:131-136` and updated `server/routes.ts:3987,4036-4051` to verify HMAC on raw bytes and return HTTP `409` on duplicate event replay. Covered by regression test. |
| **U4** | PARTIAL | 1 | Added `/public/favicon.svg` and `<link rel="icon">` in `index.html:6`. Per-screen titles & custom SPA 404 screen remain to be finalized. |

## Planning & Process (`P2`–`P7`)

| ID | Status | Attempts | Notes / Evidence |
| :--- | :--- | :---: | :--- |
| P2 | DONE | 2 | Applied the teal cyber-operations palette via Tailwind v4 `@theme` in `src/index.css` (`#0F766E` buttons, `#24B4B4` / `#54E4E4` accents, `#3CB484` success, `#FCCC6C`/`#E7B24B` warning, `#E45454` danger, zero blue/purple, pure `#FFFFFF` QR backgrounds, original fonts preserved). Light mode is now the default (`:root` `#F4F7F7`/`#FFFFFF`/`#D5E0DE`/`#0E1A19`, `index.html` without forced `.dark`, `src/lib/theme.ts` defaulting to `'light'`), while the existing Light/Dark toggle switches cleanly to the P2 dark obsidian-teal mode (`.dark` `#070C0C`/`#121515`/`#1E2121`/`#8A9896`/`#F2F5F5`/`#54E4E4`). Chart accents tuned for legibility in both modes (`RoleDashboards.tsx`, `IncidentTimelineChart.tsx`, `ThreatMapWidget.tsx`). |
| P3 | PARTIAL | 0 | Package versions recorded in `/STACK.md`; live doc link audit across every dependency still pending. |
| P4 | DONE | 1 | Scope, limits, and non-destructive boundaries stated before applying edits. |
| P5 | DONE | 1 | Storage map documented in `/STACK.md` (Cloud SQL PostgreSQL via Drizzle + local SQLite `node:sqlite` + client Firebase Auth/Firestore). No unapproved schema changes made. |
| P7 | DONE | 1 | `node:test` suite runs cleanly (`npm test` -> 70+ passing including new `promptpack_en_checks.test.ts`). Production uptime/latency alerting proposal still optional. |

## Security (`S1`–`S17`)

| ID | Status | Attempts | Notes / Evidence |
| :--- | :--- | :---: | :--- |
| S1 | PARTIAL | 0 | Dual login paths exist (`POST /api/auth/login`, `POST /api/auth/firebase` in `server/routes.ts`). Provider change requires approval. |
| S2 | PARTIAL | 0 | `CryptoService` uses `scrypt` `N=16384, r=8, p=1` (`server/security.ts:79-91`). Increasing cost / adding versioned format awaits approval. |
| S3 | PARTIAL | 1 | Login rate limiting enforced at `server/routes.ts:812-819` (`5/15m` per IP+email, `25/15m` per IP, plus `login_acct_fail` per-account bucket). CAPTCHA provider proposal awaits approval. |
| S4 | PARTIAL | 1 | `POST /api/auth/login` returns generic `401 Invalid email or password.` for unknown email, inactive account, and missing/wrong password (`server/routes.ts:835-865`); timing equalization across missing vs real users can be tightened. |
| S5 | PARTIAL | 0 | Zod schemas exist in `src/shared/validation.ts`; full route-by-route coverage audit still pending. |
| S6 | DONE | 1 | Full 9-role API RBAC matrix verified by `server/__tests__/rbac_matrix.test.ts`. |
| S7 | PARTIAL | 1 | Wing/case ownership and evidence access checks verified in `server/access_control.ts` and `rbac_matrix.test.ts`. `firestore.rules` full review pending. |
| S8 | PARTIAL | 0 | Queries use prepared placeholders across `server/routes.ts` and Drizzle ORM in `src/db/sync.ts`; full injection audit/regression sweep pending. |
| S9 | PARTIAL | 1 | Zero `dangerouslySetInnerHTML`/`innerHTML`/`outerHTML`/`document.write` matches found across `src/`. Email/PDF escaping check pending. |
| S11 | PARTIAL | 1 | CSP `frame-ancestors`, HSTS (HTTPS), `nosniff`, `COOP`, `CORP`, `Referrer-Policy`, `Permissions-Policy` set in `server.ts:63-95`. Cookie uses `HttpOnly; Secure; SameSite=None` for AI Studio iframe preview (`server/routes.ts:335`). |
| S12 | PARTIAL | 1 | `ENABLE_DEMO_OUTBOX` disabled in production (`server/routes.ts:401`); stack traces suppressed (`server.ts:171-188`). `npm audit` cannot run without a `package-lock.json` (`ENOLOCK`). |
| S17 | NEEDS_APPROVAL | 0 | External ZAP staging scan & WAF choice require user hosting/staging approval. |

## Speed (`N1.1`–`N1.7`)

| ID | Status | Attempts | Notes / Evidence |
| :--- | :--- | :---: | :--- |
| N1.1 | NEEDS_APPROVAL | 0 | Do not add Redis without measured need & approval. |
| N1.2 | PARTIAL | 0 | Incident list already paginates server-side (50/page); other list endpoints need audit. |
| N1.3 | PARTIAL | 1 | API gzip compression (`>=1KB`) active in `server.ts:151-181`. Static asset Brotli/gzip requires library or proxy config approval. |
| N1.4 | MISSING | 0 | Below-the-fold image lazy/width/height pass pending. |
| N1.5 | MISSING | 0 | N+1 query profiling pass pending. |
| N1.6 | PARTIAL | 1 | Verified 3 JPGs in `src/assets/images/` (`621K`, `668K`, `728K`). Converting to WebP requires approval before deleting originals. |
| N1.7 | MISSING | 0 | Debounced search (`300ms` + `AbortController`) sweep pending. |

## Secure (`N2.8`–`N2.13`)

| ID | Status | Attempts | Notes / Evidence |
| :--- | :--- | :---: | :--- |
| N2.8 | PARTIAL | 1 | Verified zero `AIza`/`sk-`/`ghp_` literals in `src/` or `server/`. Will scan `dist/` after build. |
| N2.9 | PARTIAL | 0 | Rate limits exist on login/avatar/ingest; verify limits on AI/PDF/email routes. |
| N2.10 | NEEDS_APPROVAL | 0 | Decision between tuned `scrypt` vs `Argon2id` awaits approval alongside S2. |
| N2.11 | PARTIAL | 1 | Logout revokes sessions server-side (`server/routes.ts`). Cookie flag inventory documented in S11. |
| N2.12 | MISSING | 0 | Dedicated CI SQL injection regression test file pending. |
| N2.13 | MISSING | 0 | Automated route-auth-declaration test pending. |

## Reliability (`N3.14`–`N3.20`) & Scale (`N4.27`–`N4.32`, `N5`)

| ID | Status | Attempts | Notes / Evidence |
| :--- | :--- | :---: | :--- |
| N3.14 | NEEDS_APPROVAL | 0 | Automated rollback depends on hosting/deploy target config. |
| N3.15–N3.20 | MISSING / NEEDS_APPROVAL | 0 | `N3.18` (OpenTelemetry) requires package approval; `N3.15`/`N3.16`/`N3.17`/`N3.19`/`N3.20` scheduled for next wave. |
| N4.27–N4.32, N5 | NEEDS_APPROVAL / PARTIAL | 0 | `N4.30` circuit breaker already exists on Gemini (`server/gemini.ts`); Cloud SQL PostgreSQL now replaces single-disk user/role/policy state (`src/db/sync.ts`). Remaining scaling plans require measurement/approval. |

## UI & Content (`U1.21`–`U1.26`, `U2`–`U6`) & Legal (`L1`–`L5`)

| ID | Status | Attempts | Notes / Evidence |
| :--- | :--- | :---: | :--- |
| U1.21–U1.26, U2, U3, U5, U6 | MISSING / PARTIAL | 0 | Scheduled for dedicated browser/UX pass (responsive 360/768/1440px, skeletons, empty states, optimistic rollback, CLS, dead links, keyboard/contrast). |
| L1 | NEEDS_APPROVAL | 0 | Privacy, Terms & Contact pages require real business name, address, and users' country (never invent legal details). |
| L2 | MISSING | 0 | Consent checkboxes / cookie consent pending confirmation of legal scope from L1. |
| L3 | PARTIAL | 0 | Personal field inventory (note: phone numbers already removed across backend/frontend/DB). |
| L4 | NEEDS_APPROVAL | 0 | Grievance officer name/contact details must come from the user. |
| L5 | MISSING | 0 | Full claims/assets verification sweep pending. |

## System Study Pack (`X1`–`X7`) — See `/SYSTEM_STUDY.md`

| ID | Status | Attempts | Notes / Evidence |
| :--- | :--- | :---: | :--- |
| **X1** | NEEDS_APPROVAL | 1 | Diagnosed root `package.json:49` (`esbuild ^0.25.0`) vs `vite 8.4.4` peer (`^0.27.0 \|\| ^0.28.0`) and `bun.lock` vs CI `npm install`. Awaits user choice of `npm` vs `bun` before changing lockfile/devDependency. |
| **X2** | DONE | 1 | Lazy-loaded 6 remaining views/modals in `src/App.tsx` and added Vite 8 Rolldown `codeSplitting.groups` in `vite.config.ts`. Main chunk dropped from `2,159.52 kB` (`595.90 kB` gzip) to **`242.77 kB` (`46.09 kB` gzip)**; every chunk `< 500 kB`; build time `1.39s` with zero warnings. |
| **X3** | DONE | 1 | Added static gzip compression (`Content-Encoding: gzip`, `Vary: Accept-Encoding`), immutable long-term caching on hashed `/assets/*`, and `no-cache, no-store, must-revalidate` on `index.html`/SPA fallback in `server.ts:264-336`. Covered by `system_study_checks.test.ts`. |
| **X4** | DONE | 1 | Sensitive paths return `404` empty body (`server.ts:101-123`); real `/robots.txt`, `/favicon.svg`, and `/favicon.ico` route (`server.ts:125-140`) added. |
| **X5** | DONE (Reviewed) | 1 | Documented in `/SYSTEM_STUDY.md`: 4 moderate audit items come from `drizzle-kit 0.31.11` nested `esbuild ^0.25.4` (dev/migration CLI only, never loaded in Express runtime). No `--force` applied. |
| **X6** | PARTIAL (Planned) | 0 | Exact domain split plan for `server/routes.ts` (`6,901` lines) recorded in `/docs/ARCHITECTURE_AND_CLOUDFLARE.md` (`SD4`). Extract one domain per pass. |
| **X7** | DONE | 1 | Before/after table with real build/test/header numbers recorded in `/SYSTEM_STUDY.md`; staging load & Playwright E2E marked `NOT VERIFIED`. |

## System Design, Cloudflare, Services & Industry Pack — See `/docs/ARCHITECTURE_AND_CLOUDFLARE.md`

| Group | Status | Evidence / Summary |
| :--- | :--- | :--- |
| **CF1–CF10** | DONE (`CF3`, `CF8`, `CF9`) · Ready/Planned (rest) | `CF8` (`Cache-Control: private, no-store` on `/api/*`), `CF9` (SSE `no-transform` + `X-Accel-Buffering: no` + `25s` ping verified), `CF3` (`TRUST_PROXY` opt-in safe). Domain/Tunnel/WAF/Access/Turnstile/R2 steps documented for user dashboard setup/approval. |
| **SD1–SD10** | DONE (Blueprint) | Current & target Mermaid diagrams, STRIDE model, API contract, `routes.ts` split plan, SQLite vs PG assessment, `email_outbox` review, proposed SLOs, monitoring plan, `backup_drills` DR runbook, CI/CD separation. |
| **F1–F12** | DONE (Mapped) | Honest repo gap matrix citing real tables (`soc_alerts`, `response_actions`, `forensics_indicators`, `post_incident_reviews`, `attack_tactic`) and NIST SP 800-61r3 / CSF 2.0 mapping (no compliance claims). |
| **T1–T8** | DONE (Decisions) | Zod in use, CDN/caching origin-ready (`T3`), Redis deferred (`T4`), SMTP outbox kept (`T8`), Cloudinary/Sentry/Pino/Playwright marked optional/needs approval before installing packages. |

