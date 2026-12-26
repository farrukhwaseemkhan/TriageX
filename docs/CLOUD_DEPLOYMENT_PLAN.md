# Cloud Deployment, Storage & Scaling Plan

> **Important:** Nothing in this document has been provisioned yet. Confirm your preferred option before adding paid dependencies or enabling services that can bill.

## 1. Database Evaluation (Replacing Local `node:sqlite`)
Current state: `data/cims.db` lives on container-local disk and uses Node's built-in `node:sqlite` (`DatabaseSync`). Container redeploys or multiple instances lose local changes.

| Option | Fit for AegisDesk | Free Tier / Cost Estimate (confirm current pricing) | Migration Effort |
| --- | --- | --- | --- |
| **Turso (`@libsql/client`)** | Closest match (SQLite dialect, minimal SQL rewrite). | Generous free tier; low pay-as-you-go beyond limits. | **Low–Medium**: refactor synchronous `db.prepare().get()` calls to async `client.execute()`. |
| **Cloud SQL (PostgreSQL)** | Strongest relational guarantees, IAM auth, automated backups, multi-instance ready. | Small/Developer tier ~$0–$15/mo for low traffic. | **Medium–High**: translate SQLite SQL/triggers (`PRAGMA`, `datetime`, `INSERT OR IGNORE`) to Postgres. |
| **Firestore (already connected)** | Zero new database vendor; built-in realtime listeners. | Free tier for low reads/writes; pay-as-you-go after. | **High**: redesign 80+ relational tables, joins, and audit hash chains into document collections. |

**Recommendation:** If you want the smallest safe move off ephemeral SQLite, evaluate **Turso (`libsql`)**; if you expect heavy enterprise reporting/governance on GCP, choose **Cloud SQL (PostgreSQL)**. In either case:
1. Back up `data/cims.db` and verify `PRAGMA integrity_check = ok`.
2. Export schema migrations and import every table row while preserving user IDs (including `ranafarrukh2842@gmail.com`).
3. Verify row counts per table AND verify audit log hash-chain integrity before cutover.
4. Keep a read-only SQLite snapshot for rollback until verified.

## 2. File Storage (Avatars & Evidence)
Move `data/avatars/` and `storage/evidence/` out of container disk into private object storage:
- **Cloudflare R2 (private bucket)**: S3-compatible, zero egress fees, generous free tier (check current official limits).
- **Alternative: Google Cloud Storage (private bucket)**: Best if hosting on Cloud Run with Workload Identity.

Security rules on migration:
- Keep buckets **private** (never public-read).
- Validate extension, declared MIME, and magic bytes before upload; store under random UUID keys.
- Store SHA-256 digest and owner/incident ACL in the database.
- Enforce authorization on download and return short-lived signed URLs (`<= 5 min`) with `Content-Disposition: attachment` for evidence files.

## 3. Cloud Run Deployment Topology
- **Environments**: `staging` (auto-deploy from `main` after CI passes) and `production` (manual approval gate).
- **Container**: Use the non-root multi-stage `/Dockerfile` (`USER node`, port `3000`, `/api/health` readiness check).
- **Secrets**: Inject `CIMS_SESSION_SECRET`, `GEMINI_API_KEY`, and database/storage credentials via **Secret Manager** (never bake into images or `.env` files).
- **Identity**: Attach a least-privilege service account (Workload Identity / IAM) with access only to its own secrets, DB, and bucket.
- **Scaling constraint**: Keep **`max-instances = 1`** until rate limits, SSE events, timers, and the mail outbox move out of process memory.
- **Rollback**: Route 100% traffic back to the previous healthy Cloud Run revision if `/api/health` or error-rate checks fail.

## 4. Moving Shared State Out of Process Memory (Before Multi-Instance)
Before raising `max-instances > 1`:
1. **Rate limits**: Store counters in Redis/Upstash or DB table with atomic expiry so restarts and multiple instances don't reset limits.
2. **Realtime SSE hub (`server/realtime.ts`)**: Fan out incident/threat events through Redis Pub/Sub, Postgres `LISTEN/NOTIFY`, or a managed realtime bus.
3. **Timers & reminders**: Move `RequestReminderScheduler` to Cloud Scheduler / cron calling a signed internal endpoint.
4. **Email outbox**: Persist outbound messages in a durable queue table with retry/backoff, delivery status (no plaintext OTP bodies/codes), and startup SMTP check.
5. **Load test**: Rehearse two concurrent instances once shared state is externalized.

## 5. Monitoring, Logging & Budget Guardrails
- Emit structured JSON logs with timestamp, severity, route template, status code, duration, and reference ID — **no emails, phones, IPs (hash only), passwords, OTP codes, or tokens**.
- Alert on: uptime check failure (`/api/health`), elevated `5xx` rate, repeated `401`/`403` auth failures, audit hash-chain mismatch, AI quota exhaustion, and monthly cloud billing budgets (e.g., 50% / 80% / 100%).
