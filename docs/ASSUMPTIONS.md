# Architectural & Policy Assumptions (`accessgovernance`)

> All integrations, emails, and datasets in this workspace are synthetic/simulated. Printable decision records are **not** legally binding electronic signatures.

## 1. Stack Adaptation
- The specification references Next.js App Router, Supabase Postgres (RLS + security-definer functions), and shadcn/ui.
- The existing repository is a **React 19 + Vite + Express + SQLite (`node:sqlite`, WAL mode) + Tailwind v4 + Motion + Zod** application (with Firebase Auth/Firestore reserved solely for optional non-PII user preferences and owner-scoped notes).
- Per project instructions to follow the existing codebase conventions and document assumptions here, `accessgovernance` is implemented natively in:
  - Backend module: `server/accessgovernance/` (`domain.ts`, `schema.ts`, `repository.ts`, `policy.ts`, `service.ts`, `actions.ts`)
  - Migration ID: `20261219_001_access_governance` tracked in `schema_migrations`
  - Frontend views: `src/components/accessgovernance/` using Tailwind v4 and Motion animations
- Postgres Row Level Security and security-definer triggers are mapped to **server-side deny-by-default authorization guards** plus **SQLite `BEFORE INSERT`/`BEFORE UPDATE`/`BEFORE DELETE` abort triggers**, `CHECK` constraints, and partial `UNIQUE` indexes (`idx_role_requests_one_open`).

## 2. System Administrator Dual Control
- This extends the existing System Administrator account, role, connector, and policy management (FR-26) by placing every sensitive write under **Security Manager / CISO dual-control approval** bound by SHA-256 content/payload hash.
- Read-only screens (e.g., system health, dashboard metrics, queues) require no prior approval.
- Direct legacy routes (`POST /api/admin/users`, `PATCH /api/admin/users/:id`, `PATCH /api/admin/policies`, `PATCH /api/connectors/:name`) return `409 APPROVAL_REQUIRED` while `gov_dual_control_enforced = true`.
- The **only** exception allowing immediate action without prior approval is `emergency_suspend` for a suspected compromised account (suspend only, never delete or change roles, reversible, immediate CISO notification, mandatory 24-hour CISO review, switchable off via `gov_emergency_suspend_enabled`).

## 3. Activation Invitations & Request-Gated Admin Password Changes
- Bulk administrator-assigned passwords remain **retired** (`POST /api/admin/users/assign-missing-passwords` returns `409 ADMIN_PASSWORD_RETIRED`), and new account creation / credential issuance continues to use a **single-use, 24-hour activation invitation** (SHA-256 hashed token stored in `credential_invitations`) delivered to the user's verified email (simulated inbox in this demo), where the user chooses their own password and enrolls two-step verification (TOTP) when required by their role.
- This supersedes the strict blanket ban on individual admin password resets for users who explicitly request help: a System Administrator may change an existing user's password via `POST /api/admin/users/:id/password` **only** when the user has an active, unexpired (24-hour TTL), single-use `password_change_requests` row submitted from Profile & Privacy (`409 PASSWORD_REQUEST_REQUIRED` if absent).
- Every request-gated password change enforces step-up verification (≤5 minutes), separation of duties (no self-reset or self-rejection), `scrypt` hashing, atomic single-use request fulfillment, revocation of existing sessions (by default), user notification/email without ever logging the password, and an append-only audit entry (`admin_password_changed_on_user_request`).

## 4. Approval Evidence & Optional Signed Approval Document
- The authoritative approval evidence is the CISO/Executive's authenticated, step-up-verified decision stored in the append-only `role_request_decisions` table and mirrored to the hash-chained `audit_log`, rendered on a printable decision view.
- The printable view explicitly states that it is an **internal audit record and is not a legally binding electronic signature**.
- Optional upload of a signed approval document through the existing file guard (`validateEvidenceUpload` / `EVIDENCE_DIR`) is supported but **disabled by default** via policy setting `gov_signed_approval_doc_enabled = false`.

## 5. Separation of Duties & Conflict of Interest
- Requester, approver, and executor must be **three distinct user accounts** for every role grant (`role_request_decisions`, `role_grants`, and `admin_action_approvals` triggers + `DualControlGuard`).
- No account may hold both `security_manager` (CISO) and `system_admin` simultaneously (enforced by DB triggers `trg_no_ciso_and_sysadmin_insert` and `trg_no_ciso_and_sysadmin_update`).
- The seeded dual-role administrator (`system_admin` + `it_admin`) can never approve any request or action they initiated.
- If a CISO requests a role change, it routes to the `executive` role instead.
- `system_admin` retains zero access to incident content.

## 6. Attempts, Cooling-Off, and Incident Severity Levels
- Each role request chain permits at most **3 attempts** (`attempt_number CHECK (1..3)`). Resubmitting after a rejection requires a written response addressing the CISO's reason (≥20 chars).
- After the 3rd rejection, the chain is marked `exhausted`, a configurable cooling-off period begins (default **30 days**, `gov_cooling_off_days`), and the CISO decides at their discretion (with ≥20-char reason) whether to offer an alternative internal role or leave the user unchanged.
- Incident Response team memberships live in `team_members` with `level` (`junior` or `senior`). Default `severity_level_policy` allows `junior` on `low`/`medium` and `senior` on `low`/`medium`/`high`/`critical`, enforced server-side in `POST /api/incidents/:id/assign`.

## 7. Reminders, Escalation, and Expiry (Never Auto-Approve)
- `RequestReminderScheduler` checks pending items against policy thresholds:
  - **3 business days**: reminder sent to CISO (`gov_reminder_business_days`)
  - **7 days**: escalation sent to Executive (`gov_escalate_days`)
  - **14 days**: expired (`gov_expire_days`) — requests **never auto-approve**
  - **24 hours**: overdue emergency suspension review escalated to Executive
- Approved CISO grants expire after **7 days** (`gov_approval_validity_days`) and are single-use (`UNIQUE(approval_id)` on `role_grants`).

## 8. Support Assistant Boundary
- The support assistant receives only a **read-only status summary** for the signed-in requester's own role requests. It can never approve, reject, modify, or execute any request or grant.

## 9. Permissions & Session Freshness
- Roles and permissions are loaded live from SQLite `user_roles` on every authenticated API request (`loadUserProfile`), never trusted from a client token.
- Executing a role grant immediately touches `sessions.last_active_at` to refresh active sessions and notifies the requester, CISO, and System Administrator (including a role-changed security alert).
