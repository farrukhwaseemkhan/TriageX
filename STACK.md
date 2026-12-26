# AegisDesk CIMS — Verified Stack Record (`STACK.md`)

Generated from real project files (Requirement **P1**). Every entry cites the file that proves it.

## 1. Runtime & Framework

| Layer | Technology / Package | Installed Spec | Proof File & Line |
| :--- | :--- | :--- | :--- |
| Frontend UI | `react`, `react-dom` | `^19.0.1` | `package.json:33-34` |
| Bundler & Dev Server | `vite`, `@vitejs/plugin-react` | `^8.3.0` / `^6.1.1` | `package.json:22,37`, `server.ts:8` |
| Language & Runner | `typescript`, `tsx` | `^7.0.2` / `^4.21.0` | `package.json:7-8,47-48` |
| Styling | `tailwindcss`, `@tailwindcss/vite`, `autoprefixer` | `^4.3.3` / `^4.3.3` / `^10.4.21` | `package.json:18,44,46` |
| Icons, Motion, Charts | `lucide-react`, `motion`, `recharts`, `react-is` | `^0.546.0` / `^15.0.3` / `^3.11.3` / `^19.3.1` | `package.json:29-30,35-36` |
| HTTP Server | `express`, `cookie-parser`, `dotenv` | `^4.21.2` / `^1.4.7` / `^17.2.3` | `package.json:23-24,26`, `server.ts:1,3-4` |
| Validation | `zod` | `^4.6.7` | `package.json:38`, `src/shared/validation.ts` |
| PDF & QR | `pdfkit`, `qrcode` | `^0.21.0` / `^1.5.4` | `package.json:31-32`, `server/receiptPdf.ts`, `server/pdfReport.ts` |
| AI SDK (Server-only) | `@google/genai` | `^2.4.0` | `package.json:17`, `server/gemini.ts` |
| Automated Tests | Node built-in `node:test` + `node:assert/strict` | Node runtime | `package.json:13` |

## 2. Databases & Persistence

| Store | Technology / Package | Purpose | Proof File & Line |
| :--- | :--- | :--- | :--- |
| Primary Hosted SQL | Cloud SQL PostgreSQL via `drizzle-orm`, `drizzle-kit`, `pg` | Permanent storage for `users`, `user_roles`, `departments`, `response_teams`, `wing_memberships`, `incidents`, `security_policies`, `audit_logs`, `app_state_snapshots` | `src/db/schema.ts`, `src/db/index.ts`, `src/db/drizzle.config.ts`, `src/db/sync.ts` |
| Local Operational SQL | Node built-in `node:sqlite` (`DatabaseSync`, WAL, `synchronous=FULL`) | Fast single-process operational engine (89 tables) with lazy hydration from Cloud SQL PostgreSQL on first API request | `server/db.ts`, `server/hardening.ts`, `server/promptpack_migration.ts` |
| Client Auth & Auxiliary Store | `firebase` (`^13.5.1`), `firebase-admin` (`^14.7.0`) | Optional Google sign-in, token verification, and non-PII client notes/theme stubs | `package.json:27-28`, `firebase-applet-config.json`, `src/lib/firebase.ts`, `src/lib/firebase-admin.ts` |

## 3. Authentication, Security & Files

- **Password hashing**: `node:crypto` `scryptSync` (`N=16384, r=8, p=1`, 64-byte key, 16-byte random salt) — `server/security.ts:79-91`
- **Two-step verification**: RFC 6238 TOTP (6 digits, 30s period) with replay guard (`last_totp_step`) — `server/security.ts:119-195`, `server/hardening.ts:218-243`
- **Headers & frame protection**: CSP `frame-ancestors`, HSTS on HTTPS, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, `CORP` — `server.ts:63-95`
- **Sensitive path blocking**: HTTP `404` for `/.env*`, `/.git*`, `/.session_secret`, `/data*`, `/storage*`, `/backup*`, `/assets/aistudio*`, `*.db*`, `*.bak*` — `server.ts:101-123`
- **Webhooks**: Raw-body HMAC-SHA256 verification, 5-minute timestamp window, and `idempotency_key` replay deduplication — `server.ts:131-148`, `server/routes.ts:3977-4078`
- **File storage**: Isolated `data/avatars/` (`AvatarStorageService`) and `storage/evidence/` (`FileGuard`) with magic-byte validation and UUID filenames — `server/security.ts:251-364`, `server/hardening.ts:250-470`
- **Scripts (`package.json:6-14`)**: `dev`, `start` (`tsx server.ts`), `build` (`vite build`), `lint` (`tsc --noEmit`), `test` (`node --import tsx --test ...`)

## 4. Mismatches Found vs. `docs/TECH_STACK.md`

1. **`docs/TECH_STACK.md:16`** claims only SQLite is used — outdated: **Cloud SQL PostgreSQL (`drizzle-orm`, `drizzle-kit`, `pg`)** is now installed and wired (`src/db/`).
2. **`docs/TECH_STACK.md:15-25`** omits `drizzle-orm`, `drizzle-kit`, `pg`, `@types/pg`, `react-is`, and `eslint`/`@firebase/eslint-plugin-security-rules`.
3. **`docs/TECH_STACK.md:23`** mentions `EN/UR fallback` — outdated: Urdu localization was removed (plain English only).
4. **`docs/TECH_STACK.md:43`** mentions `normalized unique email/phone indexes` — outdated: phone number fields and indexes were removed (`server/hardening.ts:118-210`).
5. **`docs/TECH_STACK.md:69-74`** omits `SQL_*`, `CIMS_ADMIN_EMAIL`, `CIMS_ADMIN_PASSCODE`, `ADMIN_SETUP_SECRET`, `TRUST_PROXY`, `FRAME_ANCESTORS`, and `SMTP_*` (documented in `.env.example`).
6. **`package.json` lockfile**: no `package-lock.json` is currently present in the workspace, so `npm audit` returns `ENOLOCK`.
