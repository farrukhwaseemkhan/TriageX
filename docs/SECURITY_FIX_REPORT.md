# Security Hardening & Architecture Verification Report

This report documents the threat model, implemented safeguards across Fixes 1–14, the OOP class refactor, automated test coverage, and items that remain deferred or simulated on this stack. It does not claim formal certification or legal compliance.

## 1. Threat Model & Trust Boundaries

| Boundary | Assets Protected | Primary Risks Addressed |
| :--- | :--- | :--- |
| Browser → Express API | Sessions, credentials, role permissions, incident data | Broken access control, vertical/horizontal escalation, CSRF, XSS, open redirects, replay attacks |
| Express API → SQLite (`data/cims.db`) | Users, grants, incidents, evidence metadata, audit ledger | Duplicate accounts, SoD violations, missing role checks, parameter tampering, unauthorized incident access by System Admin |
| Express API → File Storage (`data/avatars/` vs `storage/evidence/`) | Profile photos vs. restricted incident evidence | Executable uploads, polyglot/SVG script injection, path traversal, double extensions, cross-purpose mixing |
| Express API → Automated Assistant (`@google/genai`) | API key, incident confidentiality, quota budget | Prompt injection, PII leakage, runaway usage, cascading timeouts, leaking model names to end users |
| Browser Speech & Guided Reporting | Draft incident data, approvals | Accidental auto-submission, voice-triggered destructive/approval actions, fabricated threat indicators |

## 2. Safeguards Implemented (Fixes 1–14)

| Area | Safeguard Implemented | Primary Code Location |
| :--- | :--- | :--- |
| **Fix 1** — Admin lock-down & TOTP anti-replay | Server-side role checks on `/api/admin/*`; unauthorized attempts audited (`admin_unauthorized_access_attempt`); `/api/admin/users` returns generic `Not found.` on `403`; single-use 30-second TOTP step tracking (`users.last_totp_step`); rate limiting (`5 / 10m`) on `POST /api/auth/step-up` | `server/hardening.ts` (`TotpReplayGuard`), `server/routes.ts` |
| **Fix 2** — Dual-control admin powers & last-CISO guard | Last active `system_admin` and last active `security_manager` (CISO) cannot be deactivated or demoted; existing dual-control governance pipeline retained | `server/routes.ts`, `server/accessgovernance/` |
| **Fix 3** — Clean sign-in & email prompts | Removed hardcoded demo admin email state and `name@indusgrid-demo.example` placeholders from sign-in screens; kept normalized lowercase email checks and disposable-domain blocking | `src/components/AuthView.tsx`, `src/shared/validation.ts` |
| **Fix 4** — Plain-language interface | Scrubbed `(Firebase Auth)`, `(Firestore)`, `UID`, and internal model names from UI labels, step-up messages, error handlers, and `/api/health`; added reference-ID error responses | `src/components/AuthView.tsx`, `src/components/UiPrimitives.tsx`, `src/components/ProfilePrivacyCenter.tsx`, `server.ts` |
| **Fix 5** — Shared validation, regex & HTTP hardening | `InputValidator` class with anchored non-backtracking regexes (`sha512`, `cveId`, `cweId`, `usernameOrStaffId`, `e164Phone`), `hasUnsafeChars`, `isSafeReturnPath`, SSRF-hardened `validateSafeHttpUrl`, `X-Powered-By` disabled, `HSTS` (on HTTPS), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, `CORP`, production `CSP` (preserving preview iframe compatibility) | `src/shared/validation.ts`, `server.ts` |
| **Fix 6** — Separate photo storage | `AvatarStorageService` stores profile photos in `data/avatars/` separate from `storage/evidence/`, checks DB `allowed_file_types` (PNG/JPG/WebP only; no SVG/HTML/videos/executables), verifies magic bytes, rejects double extensions/polyglots/traversal, writes UUID filenames, removes replaced avatars | `server/hardening.ts`, `src/components/ProfilePrivacyCenter.tsx` |
| **Fix 7** — Duplicate prevention | Forward-only migration `20261219_003_security_hardening` adds `allowed_file_types`, `idx_users_email_norm_unique`, partial `idx_users_phone_unique`, and `trg_users_email_norm_insert` / `trg_users_email_norm_update` triggers | `server/hardening.ts` (`SecurityHardeningMigration`), `server/db.ts` |
| **Fix 8** — Audit & automated regression tests | Comprehensive test suite verifying TOTP replay blocking, duplicate-email triggers, file guard rejections, SSRF/ReDoS validation, circuit breaker/quota, PDF receipt integrity, PII redaction, and banned-term UI scan | `server/__tests__/security_fixes.test.ts` |
| **Fix 9** — Tech stack policy & OOP adapters | Single library per job documented in `docs/TECH_STACK.md`; `EnvironmentConfigValidator`, `CimsServiceContainer`, `ApiClient` (timeout, `X-Request-Id`, jittered retry for safe GET/HEAD) | `docs/TECH_STACK.md`, `server/services/AppServices.ts`, `src/lib/api.ts` |
| **Fix 10** — Site-wide assistant with voice | `GeminiAssistantGateway` with `CircuitBreaker`, `DailyQuotaTracker`, `PiiRedactor`, prompt-injection guard, env-configured models, `GET /api/admin/assistant-status`; `VoiceAssistantController` (EN/UR feature detection; voice never auto-confirms approvals/closures/deletions) | `server/gemini.ts`, `src/lib/voice.ts`, `src/components/SupportAssistantWidget.tsx` |
| **Fix 11** — Guided reporting & real PDF receipt | `POST /api/support/extract-report` returns review drafts strictly from user text (`neverAutoSubmitted: true`, missing fields marked `'Not provided'`); `GET /api/incidents/:id/receipt.pdf` builds real DB-backed PDF receipts with `X-Receipt-SHA256` and confidential masking | `server/gemini.ts`, `server/receiptPdf.ts`, `server/routes.ts`, `src/components/IncidentDetailView.tsx` |
| **Fix 12** — First-run & manageable role flow | Documented clean bootstrap and dual-control role lifecycle without modifying existing preview accounts | `docs/FIRST_RUN.md` |
| **Fixes 13–14** — Tech stack doc & schema verification | `docs/TECH_STACK.md` and automatic forward-only SQLite migrations verified live | `docs/TECH_STACK.md`, `server/db.ts` |

## 3. Verification Checklist

| Check | Status | Proof |
| :--- | :--- | :--- |
| TOTP code accepted once and exact replay rejected | PASS | `server/__tests__/security_fixes.test.ts` |
| Duplicate normalized email (case/whitespace) blocked by DB trigger & index | PASS | `server/__tests__/security_fixes.test.ts` |
| Partial unique phone index enforced | PASS | `server/__tests__/security_fixes.test.ts` |
| `allowed_file_types` excludes `svg`, `html`, `mp4`, `exe` | PASS | `server/__tests__/security_fixes.test.ts` |
| Avatar upload blocks renamed executable, SVG script, double extension, path traversal, >2 MB; accepts PNG & cleans up old file | PASS | `server/__tests__/security_fixes.test.ts` |
| SSRF-safe URL validation blocks loopback, metadata, RFC1918, credentials, `javascript:` | PASS | `server/__tests__/security_fixes.test.ts` |
| ReDoS timing on hostile 50k inputs stays under 20 ms | PASS | `server/__tests__/security_fixes.test.ts` |
| Unsafe control/null/bidi characters detected | PASS | `server/__tests__/security_fixes.test.ts` |
| `CircuitBreaker` opens on threshold and `DailyQuotaTracker` enforces limit | PASS | `server/__tests__/security_fixes.test.ts` |
| Guided incident extraction marks missing fields `'Not provided'` and `neverAutoSubmitted: true` | PASS | `server/__tests__/security_fixes.test.ts` |
| `AcknowledgementReceiptPdfBuilder` generates valid `%PDF-` buffer with SHA-256 and masks confidential reporter | PASS | `server/__tests__/security_fixes.test.ts` |
| `RateLimiter` and `PiiRedactor` enforce thresholds and strip sensitive strings | PASS | `server/__tests__/security_fixes.test.ts` |
| Banned technical wording scan across updated user-facing UI components | PASS | `server/__tests__/security_fixes.test.ts` |
| Access governance & security operations existing suites | PASS | `accessgovernance.test.ts`, `securityoperations.test.ts` |
| `X-Powered-By` absent & security headers present on live server | PASS | Live `/api/health` smoke check |
| Preview iframe compatibility (`frame-ancestors` omitted) | PASS | `server.ts` |

## 4. Honest Deferred / Simulated Items

- **Database & Hosting Adaptation**: This workspace runs on local SQLite (`data/cims.db`), Express, and Vite rather than Supabase Postgres + Next.js + Cloudinary. External cloud bucket signed URLs and Postgres RLS policies are enforced in the server layer + SQLite triggers/constraints instead.
- **Image Re-encoding**: Avatar magic-byte validation, dimension-agnostic size limits (2 MB), and header polyglot checks are active; full server-side pixel re-encoding (e.g., via `sharp` to strip EXIF metadata from photos) is deferred to avoid adding a native binary dependency in this container.
- **Seeded Preview Admin MFA**: Seeded accounts in `data/cims.db` start with `mfa_enabled: 0` so preview testing remains accessible; require authenticator enrollment before any real deployment.
- **Simulated Security Adapters**: External scanning binaries (Nmap), RFC 3161 timestamp authority, SMS/email delivery providers, and external SIEM feeds run in labeled simulated/local mode.
- **Preview Iframe Header**: `X-Frame-Options: DENY` and `frame-ancestors 'none'` are intentionally omitted so the app remains usable inside the AI Studio preview frame.
