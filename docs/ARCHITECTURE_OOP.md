# CIMS Object-Oriented Architecture & Release Gate Mapping

This document maps every class and test from the December 22, 2026 Architecture Specification (`CIMS_Architecture_and_Prompts.pdf`) to its actual TypeScript implementation in AegisDesk CIMS.

## 1. Platform Adaptation Note

- The specification PDF targets Next.js App Router + Supabase Postgres + pgTAP.
- Per the rule *"Do not create a second database and never drop data"*, this repository keeps its existing **React 19 + Vite + Express + SQLite (`node:sqlite`, WAL mode)** stack and existing `data/cims.db` database intact.
- React UI views remain functional components, while all server domain logic is modeled in strict TypeScript classes under `server/domain/`, `server/services/`, `server/hardening.ts`, `server/gemini.ts`, `server/security.ts`, `server/accessgovernance/`, and `server/securityoperations/`.

## 2. Class-to-File Map

### 8.1 Users (`server/domain/users.ts`)
- Abstract base class: `User`
- 9 concrete subclasses: `SystemAdministrator`, `SecurityManager`, `SecurityAnalyst`, `IncidentResponder`, `ITAdministrator`, `Executive`, `Auditor`, `Employee`, `ExternalReporter`
- Factory: `ActorFactory`

### 8.2 Identity & Accounts (`server/domain/users.ts`, `server/hardening.ts`, `server/security.ts`)
- `RoleGrant`, `UserAccount`, `Session` (15-min admin idle limit, rotation, 5-min step-up check)
- `ResponseTeam`, `TimedMembership`, `ForensicExaminer`, `AuthorizedTester`
- `AccessPolicy` (server-side deny-by-default guard)
- `BootstrapService` (refuses second run, creates 2 `INVITED` admins with hashed 24h tokens, single-use first-CISO approval)
- `TotpAuthenticator` & `TotpReplayGuard` (single-use 30-second step verification)
- `RateLimiter`, `CryptoService`, `PiiRedactor`

### 8.3 Incidents & Response (`server/domain/incidents.ts`)
- `IncidentReport` (validates length & non-future discovery time)
- Abstract `IncidentState` + 7 concrete state classes: `ReportedState`, `TriageState`, `AssignedState`, `InvestigatingState`, `ContainedState`, `ResolvedState`, `ClosedState`
- Aggregate: `Incident` (7-state lifecycle, preconditions, rejection kept as field not 8th status, `reporterFor(viewer)` confidential masking)
- Records: `StatusChange`, `Assignment`, `InvestigationNote`, `Classification`, `Rejection`, `DuplicateLink`, `ClosureRecord`, `PostIncidentReview`, `CustodyEntry`, `Evidence`, `Escalation`, `LegalReferral`
- Abstract `ResponseAction` + `ContainmentAction`, `RemediationAction`, `RecoveryAction`, `ActionApproval`, `RecoveryVerification`

### 8.4 Governance, Audit & Documents (`server/domain/governance.ts`, `server/receiptPdf.ts`)
- Abstract `ApprovalRequest` + 4 concrete subclasses: `RoleRequest`, `AccountChangeRequest`, `PolicyChangeRequest`, `ExportRequest` (SHA-256 content-hash bound, 7-day expiry, single use, 3 distinct actors)
- `AuditEntry`, `AuditLedger` (append-only SHA-256 hash chain with `verifyChain()`)
- `Document`, `DocumentVersion` (append-only versioning, legal hold blocks removal)
- `MalwareScanner` interface + `UnavailableMalwareScanner` adapter (exposed via `GET /api/documents/scanner-status`)
- `DocumentService` (category allow-list, magic bytes, blocks executables, scripts, macro Office files, archives, HTML, SVG)
- `ApprovalFormService` (real PDF approval form via `GET /api/admin/approval-form/:requestId.pdf`; uploading a signed PDF **never** grants a role)
- `AcknowledgementReceiptPdfBuilder` (real PDF report receipt via `GET /api/incidents/:id/receipt.pdf`)

### 8.5 External Systems (`server/domain/externalAndAi.ts`)
- Abstract `ExternalSystem` (HMAC authentication, timeout, explicit `simulated` flag)
- 6 concrete connectors: `SiemSystem`, `FirewallSystem`, `EmailGateway`, `ThreatIntelService`, `NotificationService`, `BackupSystem`

### 8.6 AI Assistant (`server/domain/externalAndAi.ts`, `server/gemini.ts`, `src/lib/voice.ts`)
- `AiProvider` interface + `GeminiProvider` adapter wrapping `GeminiAssistantGateway`
- `ContextBuilder`, `PromptGuard`, `QuotaGuard`, `ProposedAction` (confirmation required), `ChatMessage`, `ChatSession`, `AiAssistant`
- `CircuitBreaker`, `DailyQuotaTracker`, `VoiceAssistantController` (client-side EN/UR speech with graceful fallback)

### 8.7 Later Security Services (`server/securityoperations/`)
- Existing OOP modules covering asset inventory, authorized scanning pipeline (`ScopeGuard`, `JobRiskClassifier`, `SignedJobEnvelope`, `WorkerNode`, `ServiceKillSwitch`), SOC, forensics, pentest tracking, metrics, and tamper-evident anchoring.

## 3. Release Gate Test Matrix (Section 11 — T01 to T20)

All 20 checks are covered automatically in `server/__tests__/architecture_release_gate.test.ts` alongside `accessgovernance.test.ts`, `securityoperations.test.ts`, and `security_fixes.test.ts`:

| ID | Rule Verified | Proof |
| :--- | :--- | :--- |
| T01 | Non-admin denied admin actions (`Not found.` / 404) & audited | `architecture_release_gate.test.ts` |
| T02 | Wrong-user and replayed TOTP codes rejected identically | `architecture_release_gate.test.ts` & `security_fixes.test.ts` |
| T03 | Setup command refuses a second run once any admin exists | `architecture_release_gate.test.ts` |
| T04 | Requester cannot approve own request; approval cannot be used twice | `architecture_release_gate.test.ts` |
| T05 | Edited-after-approval and expired (>7d) approvals refused | `architecture_release_gate.test.ts` |
| T06 | One person cannot hold both CISO and System Administrator | `architecture_release_gate.test.ts` & `accessgovernance.test.ts` |
| T07 | Last active admin or CISO cannot be disabled/demoted | `routes.ts` guard + `architecture_release_gate.test.ts` |
| T08 | System Administrator cannot read incidents or audit trail | `architecture_release_gate.test.ts` |
| T09 | Skipping incident lifecycle steps refused | `architecture_release_gate.test.ts` |
| T10 | Moving to Contained without a containment action refused | `architecture_release_gate.test.ts` |
| T11 | Duplicate submission with same idempotency key produces one record | `architecture_release_gate.test.ts` |
| T12 | Employee cannot access another reporter's incident (`Not found.`) | `architecture_release_gate.test.ts` |
| T13 | Confidential reporter identity masked from unauthorized viewers | `architecture_release_gate.test.ts` & `security_fixes.test.ts` |
| T14 | Renamed executable, SVG script, macro file, archive, and >10 MB refused | `architecture_release_gate.test.ts` |
| T15 | Tampering with stored audit entry detected by `verifyChain()` | `architecture_release_gate.test.ts` |
| T16 | Prompt injection & unauthorized request refused by `AiAssistant` | `architecture_release_gate.test.ts` |
| T17 | Assistant outage falls back gracefully with plain message | `architecture_release_gate.test.ts` |
| T18 | Accounts differing only by case/spaces deduplicated cleanly | `security_fixes.test.ts` & `architecture_release_gate.test.ts` |
| T19 | Parallel approval / grant execution yields exactly one result | `accessgovernance.test.ts` |
| T20 | 25 concurrent reads over 1,000 incidents complete under 2 seconds | `architecture_release_gate.test.ts` |

## 4. Honest Deferred / Simulated Items

- **Malware Scanner**: `UnavailableMalwareScanner` honestly reports no external antivirus binary in this container; type allow-lists, size limits, and magic-byte checks remain active.
- **Image Pixel Re-encoding**: Native re-encoding binaries (e.g., `sharp`) are not installed; header/magic-byte and polyglot verification are active.
- **External Connectors**: All 6 `ExternalSystem` connector classes run with `simulated: true` in this environment.
- **Database Engine**: Local SQLite (`data/cims.db`) serves all relational tables with triggers and constraints rather than an external Postgres instance.
