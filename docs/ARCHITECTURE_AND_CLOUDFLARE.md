# TriageX — Architecture, Cloudflare, Services & Industry Feature Blueprint

Tagline: **Signal in. Containment out.**  

Date: 2026-12-26  
Source: `AegisDesk_SystemDesign_Cloudflare_Pack__1__4902bd6d.pdf` (40 items: `CF1–CF10`, `SD1–SD10`, `F1–F12`, `T1–T8`).  
Rule: Every box and table maps strictly to **real code in this repository** or is explicitly marked **PLANNED / NEEDS APPROVAL**. Zero unapproved paid services, DNS changes, or schema migrations have been made.

---

## Part B — System Design (`SD1`–`SD10`)

### SD1 — Current & Target Architecture (Mermaid)

#### Current Architecture (Real Code Today)
```mermaid
flowchart LR
  subgraph Client["Untrusted Browser Boundary"]
    UI["React 19 + Tailwind v4 SPA<br/>(dist/assets/* split < 500 kB)"]
  end

  subgraph Server["Express Origin Boundary (Port 3000)"]
    SEC["Security Headers, S13 Blocklist,<br/>1mb/15mb Limits, gzip, Cache-Control<br/>(server.ts)"]
    API["158 Route Handlers<br/>routes.ts + securityoperations + accessgovernance"]
    SSE["SSE Realtime Hub<br/>server/realtime.ts (25s ping)"]
    AUTH["scrypt + Cookie Session + MFA<br/>+ Dual-Control RBAC (9 primary roles)"]
  end

  subgraph Data["Persistence & Files"]
    SQLITE[("SQLite (node:sqlite)<br/>89 live tables in data/cims.db")]
    PG[("Cloud SQL PostgreSQL<br/>9 mirrored tables (src/db/schema.ts)")]
    FILES[("Private local evidence/avatar files<br/>UUID names + SHA-256")]
  end

  subgraph External["External Services"]
    FB["Firebase Auth / Firestore<br/>(client SDK + admin init)"]
    GEM["Gemini API Gateway<br/>(circuit breaker + quota)"]
    SMTP["SMTP Mailer + email_outbox<br/>(max_attempts = 5)"]
    HOOK["SIEM Webhook<br/>POST /api/v1/ingest/:connector<br/>(HMAC rawBody + replay 409)"]
  end

  UI -- "HTTPS / Cookies" --> SEC
  SEC --> API
  SEC --> SSE
  API --> AUTH
  API --> SQLITE
  SQLITE -. "src/db/sync.ts" .-> PG
  API --> FILES
  UI -- "Public web config" --> FB
  API --> GEM
  API --> SMTP
  HOOK --> SEC
```

#### Target Architecture (With Cloudflare Edge — Planned)
```mermaid
flowchart LR
  USER["Users & Browsers"] --> CF["Cloudflare Edge<br/>DNS · Full(strict) TLS · WAF · Rate Limit · Turnstile · Access"]
  CF --> TUN["Cloudflare Tunnel (cloudflared)<br/>No open inbound origin ports"]
  TUN --> APP["Express App (server.ts)<br/>TRUST_PROXY scoped strictly to tunnel"]
  APP --> DB[("Primary DB<br/>SQLite now / PostgreSQL scale path")]
  APP --> R2[("Cloudflare R2 (Proposed)<br/>Private evidence & encrypted backups")]
  APP --> EXT["email_outbox · Gemini · Firebase"]
  APP --> OBS["Structured Logs · Health · Alerts (Planned)"]
```

### SD2 — STRIDE Threat Model (Key Assets)

| Asset / Flow | Threat (STRIDE) | Existing Control (Proof) | Remaining Gap / Test |
| :--- | :--- | :--- | :--- |
| **Login / Auth** | Spoofing, Brute Force | `scrypt` (`server/security.ts:79-91`), generic `401`, `5/15m` IP+email & `25/15m` IP rate limits, optional TOTP MFA, session cookies `HttpOnly; Secure; SameSite=None`. | Add Turnstile (`CF6`) on public auth/report forms; evaluate `scrypt` cost bump (`S2`). |
| **Incidents & Notes** | Tampering, Elevation of Privilege | 9-role RBAC (`rbac_matrix.test.ts`), lifecycle state checks (`server/routes.ts:2523-3278`), anti-enumeration `404`. | Add automated new-route auth guard test (`N2.13`). |
| **Evidence Files** | Information Disclosure, Tampering | Magic-byte check, double-extension block, UUID filenames, SHA-256 integrity, per-case grants (`server/security.ts:251-364`). | Move off local disk to private R2 (`CF10`) before horizontal scaling. |
| **Admin & Dual Control** | Repudiation, Elevation | Separation of Duties (`3` distinct actors, max `3` tries, `30d` cool-off, hash-bound `7d` grants in `server/accessgovernance/`), append-only audit chain. | Put Cloudflare Access in front of admin/staging (`CF7`). |
| **Signed Webhook** | Spoofing, Replay | `req.rawBody` HMAC verification (`server.ts:149-155`, `server/routes.ts:3977-4096`), timestamp check, HTTP `409` replay rejection. | Add scoped/revocable API key UI (`F10`) if adding multiple external SIEM connectors. |

### SD3 — API Design & Conventions
- **Existing routes**: `158` handlers (`server/routes.ts`, `server/securityoperations/routes.ts`, `server/accessgovernance/actions.ts`).
- **Versioning**: External ingest webhook is already versioned at `/api/v1/ingest/:connector`. Internal SPA endpoints live under `/api/*`.
- **Error contract**: Consistent JSON `{ error, referenceId? }` with `400` validation, `401` unauthenticated, `403` forbidden, `404` missing/anti-enumeration, `409` replay/conflict, `413` payload too large, `429` rate limited, `500` plain error + hex `referenceId` (`server.ts:219-235`).
- **Pagination**: Incident queue paginates server-side (`50/page`). Remaining list endpoints should be capped during `N1.2`.
- **Caching**: Every `/api/*` route sends `Cache-Control: private, no-store` (`server.ts:142-147`).

### SD4 — `server/routes.ts` Domain Split Plan (No Behavior Change)
`server/routes.ts` is currently `6,901` lines. Extract **one router module per PR/pass**, running `npm test` (74+ tests) after each move:
1. `server/routes/authRoutes.ts` (`lines 606–1898`: login, MFA, OTP, sessions, profile, Firebase link)
2. `server/routes/incidentRoutes.ts` (`lines 1899–3976`: CRUD, triage, assign, close, evidence, PDF, threat intel)
3. `server/routes/ingestAndFeedRoutes.ts` (`lines 3977–5203`: webhooks, connectors, notifications, SSE, dashboard, threat map/feed)
4. `server/routes/adminRoutes.ts` (`lines 5204–6197`: audit, exports, user admin, password requests, policies, backups)
5. `server/routes/aiAndDirectoryRoutes.ts` (`lines 6198–6901`: Gemini assistant, support handoff, directory, wings, departments)

### SD5 — Database Plan (SQLite vs Cloud SQL PostgreSQL)
- **Today**: Local SQLite (`node:sqlite`, `89` live tables, single-writer WAL) handles full CIMS state; Cloud SQL PostgreSQL (`ai-studio-8f9f2ae9`, `us-west1`) mirrors `9` core governance/identity tables via Drizzle ORM (`src/db/schema.ts`, `src/db/sync.ts`) so admin/user/role/department/policy changes survive container restarts.
- **Assessment**: Keep SQLite for single-instance deployment while Cloud SQL backs persistent user/role state. Full migration of all `89` tables to PostgreSQL is **only required before running multiple concurrent Express replicas (`N4.28`)**.
- **Rollback**: Pre-migration SQLite snapshots stay in `data/backups/`. Never migrate schema without explicit approval (`P5`/`P6`).

### SD6 — Background Jobs & Outbox Review
- `email_outbox` (`server/mailer.ts:269-415`) already supports persistent queueing, `attempts`, `max_attempts = 5`, `next_attempt_at` scheduling, indexed polling (`idx_email_outbox_status_next`), body scrubbing after completion/failure, and admin inspection (`GET /api/admin/outbox/status`).
- **Recommendation**: Current DB-backed outbox is sufficient for current traffic. Do **not** add Redis/BullMQ until measured queue latency or multi-replica workers justify the operational cost.

### SD7 — Proposed Availability Targets (Choose Before Production)
| Metric | Proposed Starter Target | Mechanism |
| :--- | :--- | :--- |
| Uptime | `99.5%` (single node) / `99.9%` (multi-replica) | `/api/health` uptime monitor + Cloud SQL managed PG |
| API Latency (p95) | `< 250 ms` read, `< 600 ms` write | Bundle split, gzip, pagination, DB indexes |
| RPO (Data loss) | `<= 24 h` (nightly backup) or `<= 1 h` | Scheduled WAL-safe backup to off-server storage (`CF10`) |
| RTO (Restore time) | `<= 60 min` | Tested `backup_drills` runbook (`SD9`) |

### SD8 — Monitoring & Alerting Plan
- **Health endpoint**: `GET /api/health` returns `{ status, db, tables, assistant, time }` (no secrets or model names).
- **Recommended next additions (require approval)**: Structured JSON logger with request IDs (`Pino` / `T6`), error tracking with PII scrubbing (`Sentry` / `T5`), external uptime check on `/api/health`, and alert on `5xx` spike or DB `degraded`.

### SD9 — Disaster Recovery Runbook (`backup_drills`)
- `backup_drills` table exists (`server/db.ts:385`), wired to `GET /api/admin/backup-status` and `POST /api/admin/backup-restore-drill` (`server/routes.ts:6139-6197`).
- **Standard restore procedure**:
  1. Stop or drain app writes; verify latest timestamped backup in `data/backups/` or Cloud SQL snapshot.
  2. Restore copy into an isolated temporary directory (`CIMS_DATA_DIR=/tmp/restore-test`).
  3. Verify row counts on `users`, `user_roles`, `incidents`, `audit_logs`, and `departments`.
  4. Verify `GET /api/health` returns `"status":"ok"` and `"db":"connected"` before switching traffic.
  5. Record drill outcome, duration (`duration_ms`), and record count in `backup_drills`.

### SD10 — Environments & CI/CD
- `.github/workflows/ci.yml` already runs typecheck (`npm run lint`), `npm test`, `npm run build`, `npm audit --audit-level=high`, and regex secret scanning on `main` pushes and PRs.
- **Recommended separation**: Distinct `development`, `staging`, and `production` env secrets (`CIMS_DATA_DIR`, `CIMS_SESSION_SECRET`, `ADMIN_SETUP_SECRET`, `TRUST_PROXY`, Cloud SQL DB IDs). Never test against live `data/cims.db`.

---

## Part A — Cloudflare Edge Checklist (`CF1`–`CF10`)

| ID | Status | App Code Status / Proof | Manual Cloudflare Dashboard / Infra Step Needed |
| :--- | :--- | :--- | :--- |
| **CF1** Domain, DNS & TLS | NEEDS_USER_SETUP | HSTS emitted on HTTPS (`server.ts:70-72`). | Point custom domain DNS to Cloudflare (Proxied), set SSL/TLS mode to **Full (strict)** with valid origin cert, enable **Always Use HTTPS**. Never use Flexible mode. |
| **CF2** Cloudflare Tunnel | NEEDS_USER_SETUP | Express binds port `3000` (`server.ts:286`). | Run `cloudflared` next to Express, route hostname to `http://127.0.0.1:3000`, close public inbound port `3000`. |
| **CF3** Real Client IP & `TRUST_PROXY` | DONE (Opt-in) | `server.ts:40-52` defaults `trust proxy` to `false` (ignores spoofed headers). `getClientIpHash` (`server/routes.ts:158-161`) hashes `req.ip` safely. | Once behind `cloudflared`, set `TRUST_PROXY=1` (or tunnel CIDR) so `req.ip` resolves the real client IP while blocking direct spoofed headers. |
| **CF4** WAF Rules | PARTIAL (Origin Ready) | Origin returns `404` empty body for `/.env*`, `/.git*`, `/data`, `/storage`, `/backup`, `*.db*`, `*.bak*` (`server.ts:101-123`). | Enable Cloudflare Managed Ruleset + custom block rules for `/wp-*`, `/.env`, `/.git`. Exempt `/api/v1/ingest/*` narrowly (HMAC-signed). |
| **CF5** Edge Rate Limiting | PARTIAL (Origin Ready) | App enforces login rate limits (`5/15m` IP+email, `25/15m` IP). | Add Cloudflare edge burst limits on `/api/auth/*` and `/api/v1/ingest/*`; keep app-side per-account limits. |
| **CF6** Turnstile on Public Forms | NEEDS_APPROVAL | CSP ready to extend (`server.ts:76-90`). No CAPTCHA installed yet. | Approve adding Turnstile site/secret keys to env vars, add widget to login/signup/reset/external report, verify with Cloudflare Siteverify server-side (fail closed), and allow `challenges.cloudflare.com` in CSP. |
| **CF7** Cloudflare Access | NEEDS_USER_SETUP | App enforces 9-role RBAC server-side (`rbac_matrix.test.ts`). | Put Cloudflare Access policy in front of staging hostname and `/api/admin/*` routes, verifying Access JWT at origin if desired. |
| **CF8** Caching Without Leaks | **DONE (This Pass)** | `server.ts:142-147` sends `Cache-Control: private, no-store` on all `/api/*`; `server.ts:287-293` caches hashed `/assets/*` as `public, max-age=31536000, immutable` and `index.html` as `no-cache, no-store, must-revalidate`. | In Cloudflare Cache Rules: cache only `/assets/*`, **Bypass Cache** on `/api/*` and `/index.html`. |
| **CF9** Live Updates (SSE) | **DONE (Verified)** | `server/realtime.ts:56-70` sets `text/event-stream; charset=utf-8`, `Cache-Control: no-cache, no-transform`, `Connection: keep-alive`, `X-Accel-Buffering: no`, and `25s` heartbeat (`: ping\n\n`). | Confirm Cloudflare response buffering/compression transforms stay disabled for `/api/events/stream`. |
| **CF10** R2 Evidence & Backups | NEEDS_APPROVAL | Private local storage + SHA-256 verification exist. | Create private R2 bucket (zero public URLs), approve S3-compatible client package, migrate with SHA-256 parity check while keeping originals. |

---

## Part C — Industry Features & NIST SP 800-61r3 Mapping (`F1`–`F12`)

| ID | Feature | Current Repo Status | Real Code / Table Proof |
| :--- | :--- | :--- | :--- |
| **F1** | Alert Triage Queue | **PARTIAL** | `soc_alerts` table + correlation/fingerprint/priority (`server/securityoperations/schema.ts:157-182`, `routes.ts:334-378`). Next: verify one-click escalate-to-incident dedupe window. |
| **F2** | Case Templates & Playbooks | **MISSING** | No playbook/case-template table exists yet. Needs schema approval before adding `incident_templates`. |
| **F3** | Case Tasks | **PARTIAL** | `response_actions` table covers trackable containment/approval actions (`server/db.ts:193`). Next: extend due-date/owner UI if needed. |
| **F4** | Indicators (IOCs) | **PARTIAL** | `forensics_indicators` table with defanged values (`server/securityoperations/schema.ts:321`, `routes.ts:560-615`). Next: add TLP label & cross-case permitted search. |
| **F5** | Unified Timeline | **PARTIAL** | Incident status history and forensic timeline exist separately (`src/components/IncidentTimelineChart.tsx`, `server/securityoperations/`). Next: merge filtered view + export. |
| **F6** | MITRE ATT&CK Mapping | **PARTIAL** | `attack_tactic` / `attack_technique` columns already exist on `soc_detection_rules` & `soc_alerts` (`server/securityoperations/schema.ts:141,169`). Next: validate IDs against official versioned list. |
| **F7** | SLA Rules & Metrics | **PARTIAL** | Overdue triage/review KPIs exist in dashboard (`server/routes.ts:4276+`, `RoleDashboards.tsx:44-47`). Next: unify MTTA/MTTC/MTTR computation & breach warnings. |
| **F8** | Post-Incident Review | **PARTIAL** | `post_incident_reviews` table exists (`server/db.ts:259`), wired to `POST /api/incidents/:id/review` (`server/routes.ts:3279`). Next: enforce mandatory closure gate by severity. |
| **F9** | Evidence Chain of Custody | **DONE / PARTIAL** | SHA-256 upload hash, append-only access logs, legal hold support, tamper check (`server/security.ts`, `server/securityoperations/`). |
| **F10** | Integrations & API Keys | **PARTIAL** | Signed ingest webhook (`POST /api/v1/ingest/:connector`) + connector status endpoints (`server/routes.ts:3977-4223`). Next: hashed revocable per-connector key UI. |
| **F11** | NIST SP 800-61r3 / CSF 2.0 Map | **DOCUMENTED** | **Govern:** Dual-control access governance + policies (`server/accessgovernance/`). **Identify:** Directory/wings + vulnerability tracking (`server/securityoperations/`). **Protect:** `scrypt`, MFA, CSP, S13 blocklist, RBAC. **Detect:** `soc_alerts`, `soc_detection_rules`, threat feed/map. **Respond:** Incident queue, triage, containment actions, SSE. **Recover:** Recovery verification, `post_incident_reviews`, `backup_drills`. *(Capability mapping only — not a formal compliance certification.)* |
| **F12** | Major Incident Workspace | **MISSING** | Can reuse existing `IncidentDetailView` notes/collaborators/escalations once approved. |

---

## Part D — Essential Services Decision Table (`T1`–`T8`)

| ID | Service | Decision | Status / Notes |
| :--- | :--- | :--- | :--- |
| **T1** | Zod validation | **In Use** | `zod ^4.6.7` (`src/shared/validation.ts`). Complete remaining route-by-route coverage audit (`S5`). |
| **T2** | Cloudinary (images) | **Optional / Deferred** | Avatars work privately on app disk today; never send incident evidence to external image CDNs. Requires approval before adding. |
| **T3** | CDN & Caching | **Origin Ready** | **Implemented in `server.ts` (this pass):** immutable hashed `/assets/*`, gzip compression, uncached HTML, `private, no-store` API. Pair with Cloudflare edge (`CF8`). |
| **T4** | Redis (cache/limits) | **Not Needed Yet** | Single-node SQLite + in-memory rate limits suffice today; add only if running multiple replicas (`N4.28`). |
| **T5** | Sentry (errors) | **Recommended (Needs Approval)** | Requires DSN & user approval before installing `@sentry/*`. Must scrub PII/tokens/incident text. |
| **T6** | Pino (structured logs) | **Recommended (Needs Approval)** | Requires approval before adding package; redact secrets/cookies/emails. |
| **T7** | Playwright (browser tests) | **Recommended (Needs Approval)** | Requires approval before adding devDependency & Chromium binary download. |
| **T8** | Email Delivery Provider | **Keep SMTP (`email_outbox`)** | `server/mailer.ts` already handles SMTP with retries & outbox. Pick transactional provider (e.g., Resend/Postmark/SES) + configure SPF/DKIM/DMARC when going live. |
