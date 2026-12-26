# Database Working Guide & ER Overview

```mermaid
erDiagram
  users ||--o{ user_roles : holds
  users ||--o{ role_requests : submits
  role_requests ||--o{ role_request_decisions : reviewed_by
  role_request_decisions ||--o| role_grants : authorizes
  users ||--o{ password_change_requests : requests
  secops_assets ||--o{ secops_authorized_targets : scoped_by
  secops_assets ||--o{ vuln_findings : has
  secops_assets ||--o{ pentest_scope_items : in_scope
  soc_detection_rules ||--o{ soc_alerts : triggers
  incidents ||--o{ forensics_cases : investigated_in
  forensics_cases ||--o{ forensics_acquisitions : records
  forensics_cases ||--o{ forensics_timeline_events : merges
  pentest_engagements ||--o{ pentest_findings : reports
  pentest_findings ||--o{ pentest_retests : verifies
  risk_register ||--o{ risk_reviews : tracks
  audit_log ||--o{ audit_anchors : anchored_by
```

## Core Transactional Flows
1. **Role Request & Dual Control**: Requester creates `role_requests` → CISO/Executive records step-up verified decision in `role_request_decisions` → System Administrator executes exact hash-bound grant in `role_grants` → trigger permits `user_roles`/`team_members` update → audit entry appended.
2. **Request-Gated Admin Password Change**: User submits active 24h `password_change_requests` row → System Admin verifies step-up (≤5m) and updates password (`scrypt`), atomically marking request `fulfilled`, revoking other sessions, notifying user, and appending `audit_log`.
3. **Lab Scan Pipeline (Prompt 20)**: Analyst requests `secops_service_jobs` → `JobRiskClassifier` refuses prohibited types → `ScopeGuard` checks inventory, authorization, forbidden ranges, and shell metacharacters → CISO approves → `SignedJobEnvelope` signs with HMAC-SHA256 + unique nonce + 5m expiry → simulated adapter writes hashed output to `secops_job_results`.
4. **SOC Correlation & Triage (Prompt 21)**: Events deduplicate via SHA-256 fingerprint → priority score (0–100) computed → planned-activity tags deconflict authorized lab scans → analysts triage TP/FP/benign feeding rule health metrics.
5. **Audit Anchoring & Verification (Prompt 26)**: Auditor/CISO creates append-only `audit_anchors` Merkle root over sequential `audit_log.entry_hash` values. Any direct modification or deletion causes `verifyAnchors()` to return `valid: false` with the exact range mismatch.
6. **Isolated Exercise Mode (Prompt 27)**: Tabletop drills write strictly to `exercise_runs` / `exercise_events` (`CHECK (is_exercise = 1)`), never touch `incidents`, never appear in live dashboards, and trigger no real external notifications.
