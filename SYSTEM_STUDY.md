# TriageX — System Study, Measurements & Fix Report (`SYSTEM_STUDY.md`)

Tagline: **Signal in. Containment out.**  

Date: 2026-12-26 (verified against live workspace code)  
Scope: Real codebase audit, build/bundle optimization (`X2`), static compression & caching (`X3`), sensitive path blocking + icons (`X4`), dependency & audit review (`X1`, `X5`), large-file decomposition plan (`X6`), and before/after measurements (`X7`).

---

## Phase 1 — System Map

| Layer | Real Implementation | Proof File(s) |
| :--- | :--- | :--- |
| **Frontend** | React `19.0.1`, Vite `8.4.4` (Rolldown), TypeScript `7.0.2`, Tailwind CSS `v4.3.3`, Recharts `3.11.3`, Motion `15.0.3`, Lucide icons, Zod `4.6.7`. Supports light mode (default) and obsidian-teal dark mode via toggle. | `package.json:15-54`, `vite.config.ts`, `src/index.css`, `src/lib/theme.ts` |
| **Backend** | Express `4.21.2` + `tsx` (`server.ts` host class `CimsHttpServer`). `158` total route declarations across `server/routes.ts` (`6,901` lines), `server/securityoperations/routes.ts` (`986` lines), and `server/accessgovernance/actions.ts` (`601` lines). | `server.ts:21-287`, `server/routes.ts`, `server/securityoperations/routes.ts`, `server/accessgovernance/actions.ts` |
| **Databases** | Local SQLite (`node:sqlite`, `89` live tables reported by `/api/health`; `113` `CREATE TABLE` statements across schema modules including optional/test tables), Cloud SQL PostgreSQL via Drizzle ORM (`9` mirrored tables in `src/db/schema.ts`), and Firebase Auth/Firestore client SDK (`firebase 13.5.1`). | `server/db.ts`, `src/db/schema.ts`, `src/db/sync.ts`, `src/lib/firebase.ts` |
| **External Services** | Gemini API gateway with circuit breaker & quota tracker, SMTP mailer with `email_outbox` retries (`max_attempts = 5`), HMAC-signed ingest webhook (`/api/v1/ingest/:connector`), SSE live stream (`server/realtime.ts`). | `server/gemini.ts`, `server/mailer.ts:269-415`, `server/routes.ts:3977-4096`, `server/realtime.ts:40-131` |
| **Roles (9 Primary Actors)** | `system_admin`, `security_analyst`, `incident_response`, `employee`, `security_manager`, `it_admin`, `executive`, `auditor`, `external_reporter` (5 security wings are sub-units under CISO, not primary roles; HR/Finance/Operations removed). | `src/shared/types.ts`, `server/promptpack_migration.ts` |
| **CI Pipeline** | GitHub Actions workflow running install, `npm run lint`, `npm test`, `npm run build`, `npm audit --audit-level=high`, and regex secret check. | `.github/workflows/ci.yml:1-54` |

---

## Phase 2 — Critical Request Flows (`UI → API → Permission → DB → Log`)

| Flow | Path & Controls | Proof |
| :--- | :--- | :--- |
| **Login** | `AuthView.tsx` → `POST /api/auth/login` → rate limit (`5/15m` IP+email, `25/15m` IP, per-account bucket) → generic `401` on unknown/wrong/inactive → `scrypt` verify → session cookie (`HttpOnly; Secure; SameSite=None`) → audit/login history. | `server/routes.ts:805-944`, `server/security.ts:79-91` |
| **Report Incident** | `ReportIncidentModal.tsx` (lazy-loaded) → `POST /api/incidents` → Zod validation & auth check → `incidents` insert → real-time SSE metadata broadcast (excludes pure `system_admin`) → audit log. | `src/App.tsx:77-79`, `server/routes.ts:1990-2413`, `server/realtime.ts:97-118` |
| **Assign & Transition** | `IncidentDetailView.tsx` (lazy-loaded) → `POST /api/incidents/:id/triage|assign|transition|close|reopen` → server role & lifecycle state machine check → DB transaction → audit hash chain append → SSE broadcast. | `server/routes.ts:2523-3278` |
| **Evidence Upload / View** | `POST /api/incidents/:id/evidence` (`15mb` route-specific limit only; default API is `1mb`) → magic-byte + double-extension check + UUID filename → SHA-256 hash → private storage → `GET /api/evidence/:id/download|view` with per-case access grant & access log. | `server.ts:149-166`, `server/routes.ts:3411-3632`, `server/security.ts:251-364` |
| **Access Request (Dual Control)** | `RequestRoleView.tsx` → `server/accessgovernance/actions.ts` → Separation of Duties (`3` distinct actors, no `CISO+SysAdmin`, max `3` attempts, `30`-day cooling-off, hash-bound `7`-day grants). | `server/accessgovernance/service.ts`, `server/accessgovernance/actions.ts` |

---

## Phase 3 & 4 — Real Measurements & Before/After (`X7`)

| Check | Before (Baseline) | After (This Pass) | Target / Status |
| :--- | :--- | :--- | :--- |
| **Type check (`npm run lint`)** | Passed (`tsc --noEmit`) | Passed (`tsc --noEmit`) | Keep passing |
| **Automated tests (`npm test`)** | `70/70` passed (study sandbox) / `74/74` passed | Verified with new `system_study_checks.test.ts` (see bottom of report / run output) | Keep passing |
| **Fresh `npm install` (`X1`)** | `ERESOLVE`: root `esbuild ^0.25.0` conflicts with `vite 8.4.4` peer `^0.27.0 \|\| ^0.28.0` | **Diagnosed (not auto-mutated):** `vite 8.4.4` requires `esbuild ^0.27.0 \|\| ^0.28.0`, `tsx 4.23.16` uses `~0.28.0`, `drizzle-kit 0.31.11` nests `^0.25.4`. Repo ships `bun.lock` (no `package-lock.json`). | Choose `npm` vs `bun` & bump root `devDependencies.esbuild` to `^0.28.0` |
| **Main production JS chunk (`X2`)** | `2,159.52 kB` (`595.90 kB` gzip) — build warned `> 500 kB` | **`242.77 kB` (`46.09 kB` gzip)** — **89% smaller raw / 92% smaller gzip** | Under `500 kB` per chunk — **PASS (0 warnings)** |
| **Largest vendor chunk (`X2`)** | Bundled inside main `2.16 MB` chunk | `vendor-firebase-firestore`: `495.27 kB` (`150.10 kB` gzip); `vendor-recharts`: `474.87 kB`; `vendor-react`: `430.48 kB` | Every chunk `< 500 kB` — **PASS** |
| **Production build time** | `2.28s` (with chunk + `__dirname` warnings) | `1.66s` (switched to `import.meta.dirname`) | Clean fast build — **PASS** |
| **Static asset compression & caching (`X3` / `T3`)** | Uncompressed, `Cache-Control: max-age=0` | `gzip` (`Content-Encoding: gzip`, `Vary: Accept-Encoding`) for `.js/.css/.svg/.json/.txt/.html` >= 1 KB; hashed `/assets/*` cached `public, max-age=31536000, immutable`; `index.html` & SPA fallback `no-cache, no-store, must-revalidate` | **PASS** (`server.ts:264-336`) |
| **API proxy leak prevention (`CF8`)** | No explicit `Cache-Control` on `/api/*` | `Cache-Control: private, no-store` and `Pragma: no-cache` on every `/api/*` response | **PASS** (`server.ts:142-147`) |
| **Blocked probes (`X4` / `S13`)** | `/.env`, `/.git/config`, `/data/cims.db`, `/backup` returned `200` SPA page | HTTP `404` empty body before static/SPA fallback | **PASS** (`server.ts:101-123`) |
| **`robots.txt` & favicon (`X4` / `U4`)** | Returned SPA fallback | Real `/robots.txt` (`Disallow: /api/`), `/favicon.svg`, and `/favicon.ico` route serving SVG icon (`max-age=86400`) | **PASS** (`server.ts:125-140`, `public/favicon.svg`) |
| **SSE headers (`CF9`)** | `server/realtime.ts` headers checked | `text/event-stream`, `Cache-Control: no-cache, no-transform`, `Connection: keep-alive`, `X-Accel-Buffering: no`, `25s` heartbeat | **PASS** (`server/realtime.ts:56-70`) |
| **Not yet measured** | Logged-in p50/p95 with large seeded dataset; Playwright browser E2E at `360px`/`768px`/`1440px`; staging load test | **NOT VERIFIED** — requires dedicated staging dataset & browser runner approval (`T7`). | Pending staging |

---

## Phase 5 — Required Behaviour Verification

| Area | Should | Should Not | Status Now & Proof |
| :--- | :--- | :--- | :--- |
| **Login** | Generic wrong-credential message; rate limit | Leak email existence; unlimited tries | **OK (partial timing)**: `401 Invalid email or password.` + `5/15m` IP+email & `25/15m` IP limits (`server/routes.ts:805-865`). |
| **Permissions** | Server-side role & ownership check | Trust hidden UI buttons or ID changes | **OK**: `rbac_matrix.test.ts` verifies all 9 primary roles across private APIs and anti-enumeration `404`s. |
| **Incidents** | Allowed lifecycle steps & history log | Skip steps or lose history | **OK**: enforced server-side (`server/routes.ts:2523-3278`) + audit hash chain. |
| **Evidence** | SHA-256 hash, access log, restricted downloads | Overwrite, open link, unapproved delete | **OK**: UUID storage names, SHA-256 digest, magic-byte validation, access grants (`server/security.ts:251-364`). |
| **Errors** | Plain message + reference ID | Stack traces, SQL, secrets | **OK**: `referenceId` 500 handler (`server.ts:230-235`); safe 400/413 parsing (`server.ts:219-229`). |
| **Speed** | Lazy screens, code splitting, compression, pagination | One huge bundle; unlimited lists | **IMPROVED (`X2`/`X3`)**: main chunk `242.77 kB`, all chunks `< 500 kB`, static gzip + immutable cache. Remaining list endpoint pagination audit tracked under `N1.2`. |
| **Live updates** | Reconnect & show Live/Offline honestly | Show stale data as live | **OK**: `server/realtime.ts` (`25s` heartbeat, `no-transform`, `X-Accel-Buffering: no`). |
| **AI assistant** | Suggest; human decides; label output | Take autonomous actions or leak secrets | **OK**: `server/gemini.ts` gateway with circuit breaker & quota tracker; read-only suggestions. |
| **Data** | Backups, restore drill, test/live separation | Commit DBs/secrets; test on live data | **OK**: `.gitignore` excludes `data/`, `storage/`, `*.db*`, `*.bak*`; `NODE_TEST_CONTEXT` guards live Cloud SQL in `src/db/index.ts`; `backup_drills` table exists (`server/db.ts:385`). |

---

## Phase 6 — Audit & Risk Register (`X5` + Ranked Risks)

| ID / Rank | Finding | Severity | Details / Action |
| :--- | :--- | :---: | :--- |
| **X1 (High)** | `npm install` peer conflict | High | Root `package.json:49` pins `"esbuild": "^0.25.0"` while `vite 8.4.4` requires `^0.27.0 \|\| ^0.28.0` and `tsx 4.23.16` uses `~0.28.0`. Repo uses `bun.lock` while `.github/workflows/ci.yml` uses `npm install`. **Fix (needs user choice of npm vs bun):** update root `devDependencies.esbuild` to `"^0.28.0"` and commit a single lockfile (`package-lock.json` or `bun.lock`). |
| **X5 (Moderate)** | 4 moderate `npm audit` findings (`drizzle-kit` chain) | Moderate (Dev-only) | `drizzle-kit 0.31.11` depends on `esbuild ^0.25.4`. This is a CLI schema migration tool, **never imported by Express runtime routes** (`server.ts` / `server/routes.ts`). Root workspace lacks `package-lock.json`, so `npm audit` reports `ENOLOCK` locally. Upgrading awaits a newer `drizzle-kit` release without `--force`. |
| **X6 (Medium)** | Large source files | Medium | `server/routes.ts` (`6,901` lines), `server/db.ts` (`1,910` lines), `ProfilePrivacyCenter.tsx` (`1,588` lines), `IncidentDetailView.tsx` (`1,560` lines), `AdminConsoleView.tsx` (`1,343` lines). See domain extraction plan in `/docs/ARCHITECTURE_AND_CLOUDFLARE.md` (`SD4`). Do not rewrite in one batch. |
| **S2 / N2.10 (Medium)** | Password hashing cost | Medium | `scrypt` uses `N=16384, r=8, p=1` (`server/security.ts:79-91`). Increasing cost or migrating to Argon2id awaits user approval. |
| **CF6 (Medium)** | No CAPTCHA / Turnstile on public forms | Medium | Rate limiting protects login (`server/routes.ts:805-819`), but public signup/reset/report forms do not yet verify Cloudflare Turnstile. |

---

## Phase 7 — Ordered Smallest-Safe Next Plan

1. **X1**: Pick `npm` (`package-lock.json`) or `bun` (`bun.lock`) and bump root `esbuild` from `^0.25.0` to `^0.28.0` so clean installs work with zero flags.
2. **X6 / SD4**: Extract `server/routes.ts` one domain at a time (e.g. `authRoutes.ts` → `directoryRoutes.ts` → `incidentRoutes.ts` → `adminRoutes.ts`), running `npm test` after each single move.
3. **N1.2 / N1.7**: Audit remaining list endpoints for pagination caps and add `300ms` debounce + `AbortController` to search inputs.
4. **T7**: Add Playwright smoke tests (login, report incident, RBAC check, `360px` mobile check) on a temporary test DB once package installation is approved.
5. **CF1–CF7**: Once a custom domain & host are selected, put Cloudflare DNS/TLS Full (strict), Tunnel (`cloudflared`), WAF, edge rate limit, and Turnstile in front of Express.
