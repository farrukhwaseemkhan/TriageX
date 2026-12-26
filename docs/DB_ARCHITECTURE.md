# Database Architecture & Conventions

> Runtime note: This workspace runs **SQLite (`node:sqlite`, WAL mode, foreign keys ON)** via Express server code rather than Supabase PostgreSQL. All domain schemas, constraints, triggers, and access-control boundaries from Database Prompts 1–22 are mapped cleanly onto logical table prefixes inside `data/cims.db` and documented honestly alongside the target Postgres schema names.

## 1. Logical Domains (Mapped to Table Prefixes)
| Target Schema | SQLite Table Prefix / Tables | Responsibility |
|---|---|---|
| `identity` | `users`, `user_roles`, `sessions`, `otp_challenges`, `recovery_codes`, `login_history`, `teams`, `team_members` | Users, 9 RBAC roles, sessions, TOTP/MFA metadata, teams |
| `incidents` | `incidents`, `incident_assignments`, `incident_notes`, `incident_participants`, `incident_status_changes` | Incident lifecycle, masked reporters, append-only history |
| `evidence` | `evidence_items`, `chain_of_custody` | Metadata, SHA-256 integrity, private storage keys |
| `comms` | `notifications`, `escalations`, `handoff_tickets` | Notifications, retries, escalation timers |
| `audit` | `audit_log`, `audit_anchors` | Hash-chained append-only ledger & Merkle root anchors |
| `config` | `policy_settings`, `connectors` | Typed runtime thresholds, kill switches, simulated connectors |
| `governance` | `role_requests`, `role_request_decisions`, `role_grants`, `admin_action_requests`, `admin_action_approvals`, `credential_invitations`, `emergency_suspensions`, `password_change_requests` | Dual-control approval engine, grant enforcement, request-gated admin password changes |
| `secops` | `secops_assets`, `secops_authorized_targets`, `secops_scan_profiles`, `secops_service_jobs`, `secops_job_envelopes`, `secops_job_results`, `secops_kill_switch_events` | Lab-mode authorized target pipeline |
| `soc` | `soc_events`, `soc_detection_rules`, `soc_alerts`, `soc_suppressions`, `soc_on_call_roster`, `soc_shift_handovers` | Detection rules, deduplicated alerts, correlation, handovers |
| `vuln` | `vuln_service_observations`, `vuln_catalog`, `vuln_findings`, `vuln_finding_history` | Observations, CVE/EPSS/KEV risk scoring, append-only history |
| `forensics` | `forensics_cases`, `forensics_acquisitions`, `forensics_timeline_events`, `forensics_indicators`, `forensics_reports` | Working-copy rules, normalized UTC timeline, defanged IOCs |
| `pentest` | `pentest_engagements`, `pentest_scope_items`, `pentest_findings`, `pentest_retests` | Engagement approvals, encrypted repro details, retest gate |
| `analytics` | `risk_register`, `risk_reviews`, `metric_snapshots` | Living risk register & immutable reproducible snapshots |
| `crypto` | `crypto_key_metadata`, `break_glass_events`, `data_subject_requests` | Key metadata only (zero plaintext key material in DB) |
| `exercise` | `exercise_runs`, `exercise_events` | Isolated tabletop training mode (`CHECK (is_exercise = 1)`) |

## 2. Access Pattern & Security Rules
- The browser **never** accesses the database directly; all writes and reads flow through Express routes (`/api/*`) using server-side deny-by-default RBAC (`requireAuth`, `hasPermission`, `requireStepUp`).
- Append-only tables (`audit_log`, `audit_anchors`, `vuln_finding_history`, `risk_reviews`, `forensics_acquisitions`, `metric_snapshots`, `role_request_decisions`) enforce immutability via SQLite `BEFORE UPDATE` and `BEFORE DELETE` abort triggers.
- Role writes on `user_roles` and `team_members` are guarded by SQLite triggers requiring a hash-matched, unexpired, unused CISO grant.
- Dual-role restriction prevents any account from holding both `security_manager` and `system_admin`.
- Field-level sensitive payloads (e.g., `pentest_findings.repro_encrypted_json`) use AES-256-GCM envelope encryption with unique 96-bit nonces and associated-data binding (`table:row:column`).

## 3. Time, ID & Error Conventions
- All timestamps are stored as ISO-8601 UTC strings and displayed in `Asia/Karachi` where formatted for staff.
- Primary keys use UUIDv4 text; incidents additionally expose human-readable `INC-YYYY-NNNNNN` identifiers; forensic cases expose `DF-YYYY-NNNN`.
- Custom machine-readable error codes (`STEP_UP_REQUIRED`, `APPROVAL_REQUIRED`, `PASSWORD_REQUEST_REQUIRED`, `ADMIN_PASSWORD_RETIRED`) map cleanly to user-safe messages.
