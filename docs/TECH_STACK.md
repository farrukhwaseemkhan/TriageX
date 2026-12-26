# Technology Stack & OOP Class Architecture

This document records the single approved library per job in AegisDesk CIMS, why it was chosen, and the object-oriented class map that organizes the codebase. No dependency should be added when an existing library or Node/browser built-in already handles the job.

## 1. Approved Libraries (One Library Per Job)

| Job | Library / Runtime | Version (`package.json`) | Why Chosen | Simpler / Alternative Note |
| :--- | :--- | :--- | :--- | :--- |
| Frontend framework & bundling | `react`, `react-dom`, `vite`, `@vitejs/plugin-react` | `^19.0.1` / `^8.3.0` | Existing AI Studio SPA stack; fast local dev and static build | Next.js App Router was specified in the PDF pack, but keeping React + Vite avoids rewriting a working system |
| Language & type safety | `typescript`, `tsx` | `^7.0.2` / `^4.21.0` | Strict static typing shared across client and server | — |
| Styling & tokens | `tailwindcss`, `@tailwindcss/vite`, `autoprefixer` | `^4.3.3` | Utility styling with CSS design tokens, zero runtime CSS overhead | — |
| Icons | `lucide-react` | `^0.546.0` | Consistent accessible SVG icon set | — |
| Animations | `motion` | `^15.0.3` | Respects reduced-motion settings and smooth layout transitions | — |
| Charts | `recharts` | `^3.11.3` | Accessible SVG charts for dashboards and executive views | — |
| Server HTTP framework | `express`, `cookie-parser`, `dotenv` | `^4.21.2` / `^1.4.7` / `^17.2.3` | Mature single-process server powering REST routes and Vite middleware | — |
| Database | Node built-in `node:sqlite` (`DatabaseSync`, WAL mode) | Node `v22.x` built-in | Zero-dependency persistent relational storage with foreign keys, triggers, and transactions | Supabase Postgres is noted in the PDF pack; migrating would require external hosting and credentials |
| Schema & input validation | `zod` | `^4.6.7` | Single validation schema shared by client forms and server routes | — |
| Cryptography, TOTP & hashing | Node built-in `node:crypto` | Node `v22.x` built-in | Standard scrypt password hashing, HMAC, AES-256-GCM, SHA-256, CSPRNG | Avoids unnecessary third-party crypto packages |
| QR codes (2-step setup) | `qrcode` | `^1.5.4` | Local offline QR rendering for authenticator-app enrolment | — |
| Automated assistant SDK | `@google/genai` | `^2.4.0` | Official server-side Google AI SDK using Interactions API | Key stays strictly server-side behind `GeminiAssistantGateway` |
| PDF acknowledgement receipts | `pdfkit` | `^0.21.0` | Server-side real PDF generation with SHA-256 digest and zero external calls | Picked one PDF library (`pdfkit`) instead of installing duplicates |
| HTTP client (browser) | Native `fetch` wrapped in `ApiClient` | Browser built-in | Zero extra bundle weight; handles timeout, request IDs, and bounded retry with jitter | Replaces Axios with a typed, single-instance OOP wrapper |
| Voice commands (browser) | Web Speech API wrapped in `VoiceAssistantController` | Browser built-in | Zero external voice vendor cost; feature-detected EN/UR fallback | Graceful text-only mode when unsupported |
| Optional Google Sign-In | `firebase` / `firebase-admin` | `^13.5.1` / `^14.7.0` | Retained strictly for optional Google sign-in and private notes sync | Brand/technology names are kept out of end-user interface copy |
| Testing | Node built-in `node:test` + `node:assert/strict` | Node `v22.x` built-in | Fast deterministic unit, security, and integration tests without extra test runners | — |

## 2. Adaptation Notes vs. Prompt Pack Assumptions

- The PDF prompt packs referenced Next.js App Router, Supabase Postgres, pgTAP, Cloudinary, Axios, and Upstash.
- AegisDesk runs natively on **React 19 + Vite + Express + SQLite (`node:sqlite`)** inside AI Studio's single-port (`3000`) preview environment.
- Every safeguard (dual control, append-only audit ledger, TOTP anti-replay, isolated avatar storage, magic-byte file guard, input validation, circuit breaker, daily quota budget, PDF receipts, security headers, and plain-language UI copy) is implemented directly on this stack without pulling in unconfigured external services.

## 3. OOP Class Architecture

### Core Backend (`server/`)
| File | Class | Responsibility |
| :--- | :--- | :--- |
| `server/security.ts` | `CryptoService` | Scrypt hashing, constant-time compare, CSPRNG IDs/tokens, AES-256-GCM sealing |
| `server/security.ts` | `TotpAuthenticator` | Base32 secret generation, 6-digit TOTP generation/verification, OTP-auth URI |
| `server/security.ts` | `PiiRedactor` | Strips emails, phones, CNICs, cards, and internal IPs before outbound AI/log calls |
| `server/security.ts` | `RateLimiter` | Windowed per-key rate limiting with retry-after calculation |
| `server/security.ts` | `FileGuard` | Magic-byte checks, extension validation, double-extension/polyglot blocking |
| `server/hardening.ts` | `SecurityHardeningMigration` | Forward-only migration `20261219_003_security_hardening` (`last_totp_step`, `allowed_file_types`, normalized unique email/phone indexes and triggers) |
| `server/hardening.ts` | `TotpReplayGuard` | Single-use 30-second TOTP step consumption to prevent code replay |
| `server/hardening.ts` | `AvatarStorageService` | Isolated `data/avatars/` storage (separate from `storage/evidence/`), UUID filenames, magic-byte checks, orphan cleanup, Express router |
| `server/gemini.ts` | `CircuitBreaker` | Failure threshold and cooldown circuit breaker for upstream AI calls |
| `server/gemini.ts` | `DailyQuotaTracker` | UTC-day quota counter preventing runaway API usage |
| `server/gemini.ts` | `GeminiAssistantGateway` | Server-only gateway for triage suggestions, summaries, Nadia chat, and guided report extraction (`extractGuidedReportDeterministic` fallback) |
| `server/receiptPdf.ts` | `AcknowledgementReceiptPdfBuilder` | Generates DB-backed PDF receipts with SHA-256 digest and confidential reporter masking |
| `server/services/AppServices.ts` | `EnvironmentConfigValidator` | Startup validation of runtime environment variables without logging secrets |
| `server/services/AppServices.ts` | `CimsPermissions` | Facade over role permissions and confidential-reporter visibility checks |
| `server/services/AppServices.ts` | `IncidentLifecyclePolicy` | Facade over lifecycle transitions, SoD rules, SLA timing, and duplicate detection |
| `server/services/AppServices.ts` | `CimsServiceContainer` | Central dependency container wiring all core backend services |
| `server.ts` | `CimsHttpServer` | Express server lifecycle, security headers, safe error handler with reference ID, `/api/health`, Vite/static serving |

### Existing Domain Modules (already OOP)
- `server/accessgovernance/` — Role request workflow, dual-control grant approvals, execution guards, and cooling-off rules.
- `server/securityoperations/` — Job pipeline (`ScopeGuard`, `JobRiskClassifier`, `SignedJobEnvelope`, `WorkerNode`, `ServiceKillSwitch`), SOC, vulnerability management, forensics, and pentest submodules.

### Shared & Client (`src/`)
| File | Class | Responsibility |
| :--- | :--- | :--- |
| `src/shared/validation.ts` | `InputValidator` | Shared validation facade over Zod schemas, anchored regex library (`RX`), SSRF-safe URL checks, Luhn/CNIC minimization, and bidirectional/null-byte rejection |
| `src/lib/api.ts` | `ApiClient` | Memory-only Bearer token handling, `X-Request-Id`, timeout, bounded jittered retry for safe `GET`/`HEAD` requests, PDF blob download |
| `src/lib/voice.ts` | `VoiceAssistantController` | Feature-detected English browser speech recognition and speech synthesis with graceful fallback |

## 4. Environment Variables

All required keys belong in `.env` (never committed). See `.env.example` for placeholder names:
- `NODE_ENV` (`development` | `production` | `test`)
- `CIMS_SESSION_SECRET` (recommended strong random secret in production)
- `CIMS_JOB_ENVELOPE_SECRET` (signing secret for isolated security job envelopes)
- `GEMINI_API_KEY` (server-side only; never exposed to browser)
- `GEMINI_PRIMARY_MODEL` / `GEMINI_FALLBACK_MODEL` / `GEMINI_DAILY_BUDGET` (optional tuning)
