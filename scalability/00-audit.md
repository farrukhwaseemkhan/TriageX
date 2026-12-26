# Prompt 00 — Application Architecture Audit (TriageX)

**Mode**: READ-ONLY. No source code, config, schema, database records, or infrastructure were modified.
**Date**: 2026-12-26
**Scope**: Map current architecture, verified stack, user journeys, local 5-user baseline, and ranked bottlenecks between 5 and 5,000 concurrent users.

> **Database snapshot note**: `data/cims.db` was freshly recreated at `2026-12-26 09:23 UTC` and `data/backups/` is currently empty (previous `.bak` files were deleted outside this session). All row counts and baseline numbers below reflect the live database present at audit time (`12 users`, `42 incidents`, `78 status history`, `5 evidence`, `3 audit_log`, `0 sessions`, `3 soc_alerts`, `4 notifications`, `0 rate_limits`, `0 email_outbox`).

---

## 1. Architecture Diagram

```mermaid
flowchart LR
  subgraph Client["Browser Client (React 19 + Vite 8)"]
    Public["Public Pages (/ , /services, /how-it-works, /roles, /about)"]
    App["Workspace (/app) + Lazy Screens + Recharts + Motion"]
    FBClient["Firebase Client SDK (Auth + Firestore notes/prefs)"]
  end

  subgraph Edge["Single Node.js Process (server.ts :3000)"]
    Express["Express 4.21 + Security Headers + S13 Path Block"]
    Gzip["API gzip >= 1KB + Prod static gzip (fs.readFileSync)"]
    Routes["REST API Router (server/routes.ts, ~7k LOC)"]
    SSE["In-Memory SSE Hub (server/realtime.ts Map)"]
    RL["SqliteRateLimiter (BEGIN IMMEDIATE per call)"]
    CB["Gemini CircuitBreaker (in-memory)"]
    Outbox["SMTP Mailer / Outbox (server/mailer.ts)"]
  end

  subgraph LocalDisk["Local Container Disk (SINGLE-INSTANCE BLOCKER)"]
    SQLite[("SQLite WAL, synchronous=FULL\ndata/cims.db (89 tables)")]
    Files["Local Files\ndata/avatars, storage/evidence,\ndata/backups, data/.session_secret"]
  end

  subgraph External["External / Optional Services"]
    Firebase["Firebase Auth & Firestore"]
    CloudSQL["Cloud SQL PostgreSQL (src/db/)\n9 tables only (Drizzle + pg max:10)"]
    Gemini["Google Gemini API (@google/genai)"]
    SMTP["Optional SMTP Server"]
  end

  Public --> Express
  App --> Express
  App --> SSE
  FBClient --> Firebase
  Express --> Gzip --> Routes
  Routes --> RL --> SQLite
  Routes --> SQLite
  Routes --> Files
  Routes --> CB --> Gemini
  Routes --> Outbox --> SMTP
  Routes -. optional / partial sync .-> CloudSQL
```

---

## 2. Verified Stack Inventory

All versions and components verified directly from `package.json`, `Dockerfile`, `.github/workflows/ci.yml`, `.env.example`, and server source files:

| Layer | Verified Component | Source Citation |
|---|---|---|
| **Runtime** | Node.js 22 (`node:22-alpine` in Docker), TypeScript `^7.0.2`, started via `tsx server.ts` | `Dockerfile:3,16,42`, `package.json:7-8,52` |
| **Frontend** | React `^19.0.1`, Vite `^8.3.0` (Rolldown), Tailwind CSS `^4.3.3`, `lucide-react`, `motion`, `recharts` | `package.json:18,32-41` |
| **Backend** | Express `^4.21.2`, `cookie-parser`, `zod ^4.6.7`, `pdfkit ^0.21.0`, `qrcode ^1.5.4` | `package.json:24,29,34,36,42` |
| **Primary DB (live)** | `node:sqlite` (`DatabaseSync`), file `data/cims.db`, `foreign_keys = ON`, `journal_mode = WAL`, `synchronous = FULL`, **89 tables**, **31 `CREATE INDEX` statements** across server files | `server/db.ts:4,24-29` |
| **Secondary DB (partial)** | Cloud SQL PostgreSQL via `drizzle-orm ^0.45.4` + `pg ^8.23.1`, pool `max: 10`, `connectionTimeoutMillis: 15000`; **9 tables defined** (`users`, `user_roles`, `departments`, `response_teams`, `wing_memberships`, `incidents`, `security_policies`, `audit_logs`, `app_state_snapshots`) | `src/db/index.ts:1-30`, `src/db/schema.ts:10-119` |
| **Auth / Cloud** | Custom server sessions (SQLite + HMAC cookie) + optional Firebase Auth / Firestore (`firebase ^13.5.1`, `firebase-admin ^14.7.0`) | `package.json:30-31`, `firestore.rules:1-196` |
| **Cache** | **None (distributed)**. No Redis / Memcached configured. | Verified in `package.json`, `.env.example` |
| **Queues / Jobs** | SQLite `email_outbox` table + manual tick endpoint for `RequestReminderScheduler` (no separate worker process or distributed queue) | `server/mailer.ts:284`, `server/accessgovernance/actions.ts:550-557` |
| **Realtime** | Server-Sent Events (SSE) using in-memory `Map<string, StreamClient>` with 25 s heartbeat | `server/realtime.ts:41,44,64-70` |
| **Rate Limiter** | `SqliteRateLimiter` (`BEGIN IMMEDIATE; ... COMMIT;` + delete prune every 200 checks) wired as `checkRateLimit` in `routes.ts`. Also an unused/secondary in-memory `Map` limiter in `server/security.ts:221`. | `server/routes.ts:71`, `server/db.ts:1842-1892` |
| **External APIs** | Google Gemini (`@google/genai ^2.4.0`, in-memory `CircuitBreaker` 4 failures / 60 s cooldown), optional SMTP (`server/mailer.ts`) | `server/gemini.ts:1-90` |
| **Hosting / CI** | Single-container `Dockerfile` (`EXPOSE 3000`, `HEALTHCHECK` on `/api/health`), GitHub Actions CI (`lint`, `test`, `build`, `npm audit --audit-level=high`, secret grep) | `Dockerfile:1-43`, `.github/workflows/ci.yml:1-54` |
| **Env Var Names** (values omitted) | `GEMINI_API_KEY`, `APP_URL`, `CIMS_DATA_DIR`, `CIMS_SESSION_SECRET`, `CIMS_ADMIN_EMAIL`, `CIMS_ADMIN_PASSCODE`, `ADMIN_SETUP_SECRET`, `SQL_HOST`, `SQL_DB_NAME`, `SQL_USER`, `SQL_PASSWORD`, `SQL_ADMIN_USER`, `SQL_ADMIN_PASSWORD`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` | `.env.example:1-41` |

---

## 3. Main User Journeys Traced

| Journey | Client → API → Auth/RBAC → DB → Response | Key Hotspots |
|---|---|---|
| **Public Home & Live Counts** | `HomePage` → `PublicStatsBar` → `GET /api/public/stats` → `checkPersistentRateLimit` (SQLite write txn!) → `SELECT status, COUNT(*) FROM incidents GROUP BY status` → JSON (5 fields) | **Confirmed hotspot**: every read triggers a `BEGIN IMMEDIATE` write transaction on SQLite (`server/routes.ts:622`, `server/db.ts:1865`) |
| **Sign-In & Session Check** | `AuthView` → `POST /api/auth/login` → 2–3 `checkRateLimit` SQLite write txns (`login`, `login_ip`, `login_acct_fail`) → password verify → create `sessions` row → `GET /api/auth/me` | Repeated SQLite write txns + password hashing CPU under login bursts (`server/routes.ts:842-900`) |
| **Incident Queue** | `IncidentQueueView` → `GET /api/incidents?page=1&pageSize=50` → `requireAuth` → **loads ALL incidents JOIN `users`×2 + `incidents`** → JS access & text filter → JS slice → JSON | **Unbounded full-table scan** before filtering/paging (`server/routes.ts:1970-2017`) |
| **Role Dashboard** | `RoleDashboards` → `GET /api/dashboard` → `requireAuth` → for non-admin/non-reporter roles, **loads ALL `incidents` + ALL `incident_status_history` grouped by `incident_id`** → JS aggregation | **Unbounded full-table scan** on every refresh / SSE ping (`server/routes.ts:4390-4405`) |
| **Audit Ledger** | `AuditReportsView` → `GET /api/audit` → `requireAuth` + `audit_trail` perm → `LIMIT 200` → JS filter → **`verifyAuditHashChain()` scans ENTIRE `audit_log` sequentially** | **O(N) CPU + full-table read** on every `GET /api/audit` (`server/routes.ts:5318-5334`, `server/db.ts:528-560`) |
| **Live Updates (SSE)** | Workspace → `GET /api/events/stream` → `requireAuth` → `defaultRealtimeHub.attach()` stores `res` in process-local `Map` with 25 s `setInterval` | Single-process `Map`, 1 open socket + timer per tab (`server/realtime.ts:41-74`) |
| **Report Incident + Evidence** | `ReportIncidentModal` → `POST /api/incidents` (1 MB default; 15 MB on upload routes) → SQLite write → `fs.writeFileSync` to `storage/evidence` → SSE broadcast | Synchronous disk write + local-disk evidence storage (`server.ts:160-171`, `server/db.ts:1331`) |
| **AI Triage / Assistant** | `SupportAssistantWidget` → `POST /api/...` → `checkRateLimit` → Gemini API with in-memory `CircuitBreaker` | Per-process circuit breaker & daily budget; upstream latency/quotas (`server/gemini.ts:9,67-90`) |

---

## 4. Proposed Workload Model (5 to 5,000 Concurrent Users)

> **Hypothesis / Planning Model** (to be confirmed by you before Prompt 04):

- Typical active security/enterprise user performs **~3–6 actions per minute** (~0.05–0.10 RPS per user) with think time between clicks.
- **Estimated read/write mix**: **85% reads** (Home stats, dashboard, queue, detail, notifications, profile, audit) / **15% writes** (login, report incident, triage/transition, notes, evidence upload, MFA/profile updates).
- **Resulting steady-state request rates** (excluding persistent SSE connections):

| Concurrent Users | Est. Actions/User/Min | Est. Total RPS | Est. Read RPS | Est. Write RPS | Open SSE Connections |
|---:|---:|---:|---:|---:|---:|
| 5 | 4 | ~0.3–0.5 RPS | ~0.3 | ~0.1 | ~5 |
| 50 | 4 | ~3.3 RPS | ~2.8 | ~0.5 | ~50 |
| 100 | 4 | ~6.7 RPS | ~5.7 | ~1.0 | ~100 |
| 500 | 4 | ~33 RPS | ~28 | ~5 | ~500 |
| 1,000 | 4 | ~67 RPS | ~57 | ~10 | ~1,000 |
| 2,500 | 4 | ~167 RPS | ~142 | ~25 | ~2,500 |
| 5,000 | 4 | ~333 RPS | ~283 | ~50 | ~5,000 |

*(Note: Burst spikes such as shift changes or phishing drills can easily double login/report RPS for 1–5 minutes.)*

---

## 5. Measured 5-User Local Baseline

Measured **read-only** against the running preview server (`http://127.0.0.1:3000`, Node.js dev middleware mode, fresh `data/cims.db` with 42 incidents and 12 users). Existing automated test suite last passed **83/83 tests across 21 suites** (`npm test`, no code changes since).

| Endpoint | Requests | Concurrency | OK / Fail | Throughput | Avg | p50 | p95 | p99 | Max |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `GET /` (HTML) | 50 | 5 | 50 / 0 | 296.8 RPS | 16.4 ms | 11.0 ms | 43.0 ms | 46.5 ms | 46.5 ms |
| `GET /api/health` | 100 | 5 | 100 / 0 | 912.4 RPS | 5.4 ms | 3.7 ms | 6.4 ms | 40.3 ms | 40.9 ms |
| **`GET /api/public/stats`** | **100** | **5** | **100 / 0** | **39.2 RPS** | **127.2 ms** | **6.1 ms** | **36.2 ms** | **2,396.9 ms** | **2,397.8 ms** |
| `GET /api/auth/bootstrap-status` | 100 | 5 | 100 / 0 | 609.7 RPS | 8.0 ms | 6.0 ms | 14.9 ms | 39.3 ms | 39.6 ms |
| `GET /api/incidents` (unauth `401`) | 50 | 5 | 0 / 50 (expected 401) | 863.0 RPS | 5.6 ms | 5.0 ms | 14.0 ms | 16.1 ms | 16.1 ms |

- **Authenticated baseline (`POST /api/auth/login`, `GET /api/incidents` auth, `GET /api/dashboard`, `GET /api/audit`, SSE fan-out)**: **`NOT VERIFIED`** — `data/cims.db` currently has 0 active sessions and Prompt 00 is strictly read-only (no logins, writes, or test-account mutations performed).
- **Production-mode (`NODE_ENV=production node`) baseline**: **`NOT VERIFIED`** — preview server runs Vite dev middleware mode.

---

## 6. Ranked Risks (Severity × Likelihood)

| Rank | Risk | Severity | Likelihood | Type | Evidence (File & Line) | Impact Between 5 → 5,000 Users |
|---:|---|---|---|---|---|---|
| **1** | **SQLite rate-limiter write-lock on read routes** (`BEGIN IMMEDIATE` + `synchronous=FULL` on every `GET /api/public/stats` and auth call) | **Critical** | **Certain** | **FACT** (measured) | `server/routes.ts:71,622`, `server/db.ts:29,1865-1885` | Already hits **2,396.9 ms p99 at just 5 concurrent users**; collapses read throughput long before 500 users. |
| **2** | **Single-file local SQLite database (`data/cims.db`)** blocks multi-instance horizontal scaling and serializes all writes | **Critical** | **Certain** | **FACT** | `server/db.ts:24-29`, `src/db/schema.ts` (only 9/89 tables mapped to PG) | Cannot run >1 app instance safely; single writer lock caps sustained write RPS and creates single point of failure. |
| **3** | **Local-disk persistent state** (`data/avatars`, `storage/evidence`, `data/backups`, `.session_secret`) | **Critical** | **High** | **FACT** | `server/security.ts:8-29`, `server/db.ts:1331`, `server/hardening.ts:344` | Breaks horizontal scaling and causes data loss if a container restarts without shared object storage / persistent volumes. |
| **4** | **Unbounded full-table scans in `GET /incidents` & `GET /dashboard`** (all rows loaded to JS heap, filtered/sorted/paged in memory) | **High** | **Certain** | **FACT** | `server/routes.ts:1970-2017`, `server/routes.ts:4390-4405` | Memory & latency scale linearly with total incidents × concurrent requests; stalls event loop as data grows past a few thousand incidents. |
| **5** | **SSE hub is in-memory & leaks metadata to non-admin reporter roles** (`broadcastThreatUpdate` skips only pure `system_admin`, not `employee`/`external_reporter`) | **High** | **High** | **FACT** | `server/realtime.ts:41,109-117` | Horizontal replicas miss live updates; **privacy defect**: connected reporter accounts may receive `displayId`/`status`/`severity` events for cases they do not own. |
| **6** | **Full `audit_log` hash-chain verification on every `GET /audit`** + post-`LIMIT 200` JS filtering | **High** | **High** | **FACT** | `server/routes.ts:5318-5334`, `server/db.ts:528-560` | O(N) CPU scan on every read; filters miss matching rows older than newest 200. |
| **7** | **Synchronous file reads (`fs.readFileSync`) in production static handler** | **Medium** | **High** | **FACT** | `server.ts:305` | Blocks event loop during concurrent static downloads and buffers full files in RAM before gzip. |
| **8** | **Production container runs `tsx server.ts`** instead of compiled JS | **Medium** | **Medium** | **FACT** | `package.json:7-8`, `Dockerfile:42` | Higher startup time and RAM overhead per replica under autoscaling. |
| **9** | **In-memory Gemini `CircuitBreaker` & daily budget not shared across replicas** | **Medium** | **Medium** | **FACT** | `server/gemini.ts:9,67-90` | Multi-instance deploys multiply per-budget AI spend and trip circuit breakers independently. |
| **10** | **PostgreSQL pool `max: 10` sizing** (`instances × 10 + workers`) once Cloud SQL is primary | **Medium** | **Medium** | **HYPOTHESIS** (untested at scale) | `src/db/index.ts:28` | Needs sizing against the Cloud SQL tier's max connections once scaling horizontally. |
| **11** | **Empty `data/backups/`** after external snapshot deletion | **Medium** | **Medium** | **FACT** | `ls data/backups/` (0 files) | No local restore point currently present in the workspace. |

---

## 6. Open Questions (Please Answer Before Prompt 01)

1. **Expected traffic pattern**: Steady daytime office usage, global 24/7 SOC usage, or spiky incident-drill bursts?
2. **Primary audience region(s)**: Single region (e.g., South Asia / `asia-southeast1` / US) or multi-region?
3. **Monthly infrastructure budget**: Stay on free/minimal tier for now, or budget available for managed PostgreSQL (Cloud SQL), Redis/cache, and private object storage (GCS/R2)?
4. **Target hosting**: Stay on AI Studio / Cloud Run containers, or move to your own VPS/cloud with Cloudflare in front?
5. **Critical features & SLA priority**: Which flows matter most under load (e.g., incident reporting & queue vs. live SSE updates vs. audit exports vs. AI triage)?

---

## 7. Proposed Sequential Plan (Awaiting Your Approval)

1. **Prompt 01 — Database Indexing & Optimization**: Fix unbounded queries (`GET /incidents`, `GET /dashboard`, `GET /audit` filtering + incremental chain check), decouple rate limiting from hot SQLite write locks on public read routes, verify indexes & query plans on synthetic volume (no destructive changes), and map out full PostgreSQL migration path if approved.
2. **Prompt 02 — Caching Architecture**: Add safe, toggleable caching with stampede coalescing for `GET /api/public/stats` (short TTL, e.g. 5–15 s) and strict per-user/role isolation rules for private endpoints.
3. **Prompt 03 — Backend Performance & Multi-Instance Safety**: Fix SSE role/ownership filtering in `server/realtime.ts`, replace `fs.readFileSync` with streaming/cached responses, precompile server JS for production, and design shared-state adapters (sessions, rate limits, uploads, SSE pub/sub).
4. **Prompt 04 — Load Testing (5 to 5,000 Users)**: Script staging load tests (k6 or Autocannon/Node) ramping 5 → 50 → 100 → 500 → 1,000 → 2,500 → 5,000 with synthetic data and abort thresholds.
5. **Prompt 05 — Hosting & Infrastructure Scaling**: Size Cloud Run / DB / cache / object storage options with monthly costs and backup/restore drills.
6. **Prompt 06 — Security & Reliability Audit**: Re-verify auth, RBAC, rate limits, SSE isolation, uploads, and outage drills at scale.
7. **Prompt 07 — Production Deployment Readiness**: CI/CD gates, zero-downtime migrations, monitoring, alerts, and runbooks.
8. **Prompt 08 — Final End-to-End Validation**: Sign-off report (`PASS` / `FAIL` / `INCONCLUSIVE`) tied to one build.

---

## Verification Checklist (Prompt 00)

- [x] Stack verified from files (`package.json`, `Dockerfile`, `.github/workflows/ci.yml`, `.env.example`, `server/*.ts`, `src/db/*.ts`)
- [x] Main journeys traced (public stats, auth, queue, dashboard, audit, SSE, uploads, AI)
- [x] Baseline recorded (5-user local public endpoints) and unverified auth/prod items explicitly marked `NOT VERIFIED`
- [x] Risks ranked by severity and likelihood with file/line evidence; Facts vs. Hypotheses separated
- [x] Stopped and asked for authorization before making any code, config, schema, or infrastructure changes
