# Security Verification Checklist

> Note: Informed by OWASP ASVS Level 1 and NIST SP 800-61 guidance. Makes no claim of compliance or certification.

| Item | Requirement ID | Implementation | Verification | Status |
|---|---|---|---|---|
| IDOR defense (UUID keys, 404 when hidden) | FR-16, NFR-01, NFR-02 | `server/routes.ts` (`GET /api/incidents/:id`) | Non-authorized UUID requests return 404 | PASS |
| Reject client-controlled severity/status/role | NFR-01, BR-08 | `src/shared/validation.ts` (`.strict()`), `server/routes.ts` | Server derives `id`, `status`, `severity`, `reporter_id` | PASS |
| Idempotency key on report submission | NFR-11 | `server/db.ts` (`idempotency_key UNIQUE`), `server/routes.ts` | Duplicate key returns existing record cleanly | PASS |
| Mass assignment blocked on signup | NFR-04 | `src/shared/validation.ts` (`registerSchema.strict()`) | Extra fields rejected with 400 | PASS |
| Rate limiting on login, OTP, AI, and ingest | NFR-21, NFR-25 | `server/security.ts` (`checkRateLimit`) | Sliding-window per-IP/account limits | PASS |
| Prompt injection & AI data redaction | DC-03, Prompt 9/11 | `server/security.ts` (`redactTextForAi`), `server/gemini.ts` | Untrusted XML delimiters + strict Zod output | PASS |
| Evidence magic bytes, double-ext, private storage | FR-11, NFR-05, NFR-22 | `server/security.ts` (`validateEvidenceUpload`, `resolveEvidencePath`) | Stored outside `public/` under UUID; SHA-256 verified | PASS |
| Parameterized SQL queries only | NFR-04 | `server/db.ts`, `server/routes.ts` (`db.prepare(...).get/all/run`) | Zero string-concatenated SQL | PASS |
| Duplicate email anti-enumeration & uniqueness | Prompt 4 §3 | `users.email UNIQUE COLLATE NOCASE`, `POST /api/auth/register` | Generic registration message + normalized email | PASS |
| Password hashing (`scrypt` + timing-safe verify) | NFR-03 | `server/security.ts` (`hashPassword`, `verifyPassword`) | No default or plaintext passwords | PASS |
| Step-up re-auth for approvals/closure/exports/admin | Prompt 3 §D | `server/routes.ts` (`requireStepUp`, `POST /api/auth/step-up`) | 5-min step-up expiry enforced | PASS |
| Append-only triggers & audit hash chain | FR-20, NFR-06 | `server/db.ts` (`trg_*_no_update/delete`, `verifyAuditHashChain`) | SQLite triggers abort UPDATE/DELETE | PASS |
| Data minimization (CNIC & Luhn card rejection) | BR-26, NFR-09 | `src/shared/validation.ts` (`containsSensitiveIdentifier`) | Rejects CNIC & card patterns in text fields | PASS |
| Forbidden self-request roles (`system_admin`, `security_manager`) | FR-31 | `server/accessgovernance/schema.ts`, `server/routes.ts` | Rejected at API, Zod, and DB CHECK constraint | PASS |
| DB triggers enforce hash-bound single-use grants & block direct `user_roles`/`team_members` writes | FR-34 | `server/accessgovernance/schema.ts` (`trg_user_roles_require_grant_*`, `trg_team_members_require_grant_*`) | Verified by automated test suite | PASS |
| Separation of duties (3 distinct actors + no CISO+SysAdmin) | FR-38 | `DualControlGuard`, `trg_no_ciso_and_sysadmin_*`, `trg_*_sod` | Verified by automated test suite | PASS |
| New account credentials via 24h single-use invitations; bulk admin password assign retired | FR-37 | `CredentialInvitationService`, `/admin/users/assign-missing-passwords` (`409`) | Hashed token, single-use, 24h TTL | PASS |
| Admin password change gated on active 24h user request (`PASSWORD_REQUEST_REQUIRED`) | FR-41 | `password_change_requests`, `POST /api/admin/users/:id/password` | Partial UNIQUE index, step-up ≤5m, no self-reset, atomic single-use fulfillment, session revocation | PASS |
| Emergency suspension limited, reversible & 24h CISO-reviewed | FR-36 | `AccessRequestService.emergencySuspend` | Policy toggle + CISO review + escalation | PASS |
| Dual-control gate on sensitive admin routes | FR-35 | `server/routes.ts` (`409 APPROVAL_REQUIRED`) | Direct mutation endpoints blocked | PASS |
| Printable decision evidence disclaimer (not legally binding e-sig) | FR-40 | `PrintableDecisionModal`, `getPrintableDecisionRecord` | Banner shown on every printable record | PASS |
