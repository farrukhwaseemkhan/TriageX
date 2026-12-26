# First-Run Setup & Role Management Runbook

This guide explains how AegisDesk CIMS initializes safely and how to move from an empty installation to a working System Administrator, Security Manager (CISO), Security Analyst, and Employee under dual control.

## 1. Environment Preparation

1. Copy `.env.example` to `.env` and fill in values privately (never commit `.env` or paste secrets into chat):
   - `NODE_ENV=production` (or `development` for local preview)
   - `CIMS_SESSION_SECRET` — at least 32 random characters
   - `CIMS_JOB_ENVELOPE_SECRET` — at least 32 random characters
   - `GEMINI_API_KEY` — optional, enables the automated assistant (kept server-side only)
   - `GEMINI_PRIMARY_MODEL` / `GEMINI_FALLBACK_MODEL` / `GEMINI_DAILY_BUDGET` — optional overrides
2. Startup validates environment values via `EnvironmentConfigValidator` without printing secret values.
3. Database schema migrations apply automatically and forward-only at server startup:
   - `20261219_001_access_governance`
   - `20261219_002_security_operations`
   - `20261219_003_security_hardening`

## 2. Database & Stack Note

- This build stores records in local SQLite (`data/cims.db`, WAL mode, foreign keys and triggers enabled) rather than an external Postgres/Supabase project.
- Profile photos are stored in a dedicated `data/avatars/` directory, completely separate from incident evidence in `storage/evidence/`.
- Existing accounts in the workspace preview database are preserved across restarts; migrations are strictly additive/forward-only.

## 3. From Empty Database to Working Roles

1. **First System Administrator**:
   - Sign in using the environment-configured bootstrap credentials (or promote the first account via the controlled server bootstrap path when no System Administrator exists).
   - Immediately change the password to a strong unique passphrase (12–128 characters, upper/lower/number/symbol) and enroll an authenticator app in **Profile & Privacy Center**.
   - Save the 10 single-use recovery codes offline.
2. **First Security Manager / CISO**:
   - Never assign both `system_admin` and `security_manager` to the same person — database rules and server checks enforce separation of duties.
   - Create the CISO account through **Administration → Users** with their real name, contact email, and department.
   - Require the CISO to sign in, choose their own password, and enroll two-step verification.
3. **Ongoing Account & Role Changes (Dual Control)**:
   - An **Employee** signs up with their own valid email address (or is created by the System Administrator) and requests an internal role via **Role Requests**.
   - The **Security Manager / CISO** reviews the request in **Access Governance**, performs a fresh step-up verification, and approves, rejects, or suggests an alternative role with a written reason.
   - The **System Administrator** executes the approved grant. The requester, approver, and executor cannot be the same account, and changes cannot alter the request after approval.
4. **Password Changes & Resets**:
   - Users can change their own password in **Profile & Privacy Center**.
   - When an administrator initiates a password change or reset after a request, the action is audited and existing sessions are revoked as configured.
   - Use **Disable** rather than deleting accounts so audit history stays intact. The last active System Administrator and last active CISO cannot be disabled or demoted.

## 4. Health Verification Checklist

- `GET /api/health` returns `200` with service status (and does **not** expose `X-Powered-By`, internal model names, or secrets).
- Unauthenticated calls to protected endpoints (`/api/auth/profile/avatar`, `/api/admin/assistant-status`, `/api/support/extract-report`, `/api/incidents/:id/receipt.pdf`) return `401`.
- Non-admin requests to `/api/admin/users` are audited and return a generic `Not found.` response.
- Each incident page provides **Download report receipt**, returning a real PDF generated strictly from saved database fields (`Not provided` for empty fields) with a matching `X-Receipt-SHA256` header.

## 5. Limitations & Honest Labels

- In the preview workspace, sample connectors and scanning adapters operate in simulated/lab mode so no external targets are contacted without authorization.
- Seeded preview accounts may start without two-step verification enrolled; enable it before any production rollout.
- This runbook does not claim formal security certification or regulatory compliance.
