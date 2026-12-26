# CIMS Data Dictionary (Generated from Live SQLite Schema)

Generated automatically from `data/cims.db` after migrations run.

> **Adaptation note:** This workspace runs on SQLite (`node:sqlite`, WAL mode) with Express API routes enforcing RBAC, step-up authentication, SoD, and hash-chained auditing, rather than Supabase PostgreSQL with RLS. Triggers, CHECK constraints, unique partial indexes, and append-only protections are enforced directly inside SQLite.

- **Tables:** 82
- **Triggers:** 45
- **Explicit Indexes:** 27
- **Applied Migrations:** `20261219_001_access_governance`, `20261219_002_security_operations`

## Table Index

| Table | Columns | Foreign Keys | Triggers |
| --- | ---: | ---: | ---: |
| `_gov_config` | 2 | 0 | 0 |
| `admin_action_approvals` | 9 | 2 | 3 |
| `admin_action_executions` | 7 | 3 | 3 |
| `admin_action_requests` | 16 | 2 | 0 |
| `ai_inference_logs` | 7 | 0 | 0 |
| `audit_anchors` | 8 | 1 | 2 |
| `audit_log` | 12 | 0 | 2 |
| `backup_drills` | 6 | 1 | 0 |
| `break_glass_events` | 11 | 3 | 0 |
| `closures` | 7 | 2 | 2 |
| `connectors` | 8 | 0 | 0 |
| `credential_invitations` | 10 | 3 | 0 |
| `crypto_key_metadata` | 6 | 0 | 0 |
| `data_subject_requests` | 7 | 1 | 0 |
| `escalations` | 7 | 2 | 0 |
| `evidence` | 10 | 2 | 0 |
| `evidence_access_log` | 6 | 2 | 2 |
| `exercise_events` | 7 | 2 | 0 |
| `exercise_runs` | 9 | 1 | 0 |
| `forensics_acquisitions` | 13 | 2 | 2 |
| `forensics_cases` | 11 | 2 | 1 |
| `forensics_indicators` | 7 | 1 | 0 |
| `forensics_reports` | 12 | 3 | 0 |
| `forensics_timeline_events` | 12 | 1 | 0 |
| `handoff_tickets` | 8 | 1 | 0 |
| `incident_assignments` | 7 | 3 | 2 |
| `incident_notes` | 7 | 3 | 2 |
| `incident_status_history` | 7 | 2 | 2 |
| `incidents` | 28 | 3 | 0 |
| `legal_notification_decisions` | 6 | 2 | 0 |
| `login_history` | 7 | 1 | 0 |
| `metric_snapshots` | 7 | 1 | 2 |
| `notifications` | 11 | 2 | 0 |
| `otp_challenges` | 10 | 1 | 0 |
| `password_change_requests` | 9 | 2 | 0 |
| `pentest_engagements` | 20 | 3 | 0 |
| `pentest_findings` | 19 | 4 | 1 |
| `pentest_retests` | 6 | 2 | 0 |
| `pentest_scope_items` | 4 | 2 | 0 |
| `policy_settings` | 4 | 0 | 0 |
| `post_incident_reviews` | 6 | 2 | 0 |
| `recovery_codes` | 5 | 1 | 0 |
| `recovery_results` | 8 | 2 | 0 |
| `reopens` | 5 | 2 | 2 |
| `response_actions` | 12 | 3 | 0 |
| `response_teams` | 5 | 0 | 0 |
| `risk_register` | 19 | 2 | 0 |
| `risk_reviews` | 7 | 2 | 2 |
| `role_cooling_off` | 6 | 1 | 0 |
| `role_grants` | 12 | 5 | 3 |
| `role_request_attachments` | 10 | 2 | 0 |
| `role_request_decisions` | 14 | 4 | 3 |
| `role_requests` | 19 | 2 | 1 |
| `schema_migrations` | 2 | 0 | 0 |
| `secops_assets` | 15 | 1 | 0 |
| `secops_authorized_targets` | 10 | 2 | 0 |
| `secops_job_envelopes` | 8 | 1 | 0 |
| `secops_job_results` | 10 | 1 | 0 |
| `secops_kill_switch_events` | 8 | 1 | 0 |
| `secops_scan_profiles` | 10 | 0 | 0 |
| `secops_service_jobs` | 17 | 3 | 0 |
| `sessions` | 12 | 1 | 0 |
| `severity_level_policy` | 4 | 0 | 0 |
| `sharing_approvals` | 6 | 2 | 0 |
| `simulated_emails` | 6 | 0 | 0 |
| `soc_alerts` | 22 | 3 | 0 |
| `soc_detection_rules` | 18 | 2 | 0 |
| `soc_events` | 16 | 0 | 0 |
| `soc_on_call_roster` | 6 | 1 | 0 |
| `soc_shift_handovers` | 6 | 1 | 0 |
| `soc_suppressions` | 6 | 1 | 0 |
| `support_messages` | 8 | 0 | 0 |
| `team_members` | 6 | 4 | 2 |
| `threat_feed_events` | 10 | 1 | 0 |
| `threat_lookups` | 8 | 1 | 0 |
| `threat_vectors` | 18 | 1 | 0 |
| `user_roles` | 4 | 1 | 4 |
| `users` | 22 | 0 | 0 |
| `vuln_catalog` | 7 | 0 | 0 |
| `vuln_finding_history` | 7 | 2 | 2 |
| `vuln_findings` | 18 | 6 | 0 |
| `vuln_service_observations` | 14 | 2 | 0 |

## Detailed Table Definitions

### `_gov_config`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `key` | `TEXT` | YES | — | YES |
| `value` | `TEXT` | NO | — | NO |

### `admin_action_approvals`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `request_id` | `TEXT` | NO | — | NO |
| `decider_id` | `TEXT` | NO | — | NO |
| `decision` | `TEXT` | NO | — | NO |
| `reason` | `TEXT` | NO | — | NO |
| `step_up_verified_at` | `TEXT` | NO | — | NO |
| `content_hash` | `TEXT` | NO | — | NO |
| `expires_at` | `TEXT` | NO | — | NO |
| `decided_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `decider_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `request_id` -> `admin_action_requests.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Indexes:** `idx_admin_action_appr_req`

**Triggers:** `trg_admin_action_approvals_no_del`, `trg_admin_action_approvals_no_upd`, `trg_admin_action_approvals_sod`

### `admin_action_executions`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `request_id` | `TEXT` | NO | — | NO |
| `approval_id` | `TEXT` | NO | — | NO |
| `executed_by` | `TEXT` | NO | — | NO |
| `executed_at` | `TEXT` | NO | — | NO |
| `payload_hash` | `TEXT` | NO | — | NO |
| `outcome` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `executed_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `approval_id` -> `admin_action_approvals.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `request_id` -> `admin_action_requests.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Triggers:** `trg_admin_action_executions_no_del`, `trg_admin_action_executions_no_upd`, `trg_admin_action_executions_validate`

### `admin_action_requests`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `requester_id` | `TEXT` | NO | — | NO |
| `action_type` | `TEXT` | NO | — | NO |
| `target_user_id` | `TEXT` | YES | — | NO |
| `target_key` | `TEXT` | YES | — | NO |
| `payload_json` | `TEXT` | NO | — | NO |
| `payload_hash` | `TEXT` | NO | — | NO |
| `reason` | `TEXT` | NO | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `is_emergency_exception` | `INTEGER` | NO | `0` | NO |
| `review_due_at` | `TEXT` | YES | — | NO |
| `reminded_at` | `TEXT` | YES | — | NO |
| `escalated_at` | `TEXT` | YES | — | NO |
| `expires_at` | `TEXT` | YES | — | NO |
| `created_at` | `TEXT` | NO | — | NO |
| `updated_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `target_user_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `requester_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Indexes:** `idx_admin_action_req_status`

### `ai_inference_logs`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `feature` | `TEXT` | NO | — | NO |
| `provider` | `TEXT` | NO | — | NO |
| `model` | `TEXT` | NO | — | NO |
| `outcome` | `TEXT` | NO | — | NO |
| `latency_ms` | `INTEGER` | NO | `0` | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Indexes:** `idx_ai_inference_created`

### `audit_anchors`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `range_from_id` | `INTEGER` | NO | — | NO |
| `range_to_id` | `INTEGER` | NO | — | NO |
| `entry_count` | `INTEGER` | NO | — | NO |
| `merkle_root` | `TEXT` | NO | — | NO |
| `external_ref` | `TEXT` | NO | — | NO |
| `anchored_by` | `TEXT` | YES | — | NO |
| `anchored_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `anchored_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Triggers:** `trg_audit_anchors_no_delete`, `trg_audit_anchors_no_update`

### `audit_log`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `INTEGER` | YES | — | YES |
| `at` | `TEXT` | NO | — | NO |
| `actor_id` | `TEXT` | YES | — | NO |
| `actor_type` | `TEXT` | NO | — | NO |
| `action` | `TEXT` | NO | — | NO |
| `target_type` | `TEXT` | NO | — | NO |
| `target_id` | `TEXT` | NO | — | NO |
| `outcome` | `TEXT` | NO | — | NO |
| `reason` | `TEXT` | YES | — | NO |
| `ip_hash` | `TEXT` | YES | — | NO |
| `prev_hash` | `TEXT` | NO | — | NO |
| `entry_hash` | `TEXT` | NO | — | NO |

**Indexes:** `idx_audit_at`

**Triggers:** `trg_audit_log_no_delete`, `trg_audit_log_no_update`

### `backup_drills`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `initiated_by` | `TEXT` | NO | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `duration_ms` | `INTEGER` | NO | — | NO |
| `record_count` | `INTEGER` | NO | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `initiated_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `break_glass_events`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `target_table` | `TEXT` | NO | — | NO |
| `target_row_id` | `TEXT` | NO | — | NO |
| `target_column` | `TEXT` | NO | — | NO |
| `reason` | `TEXT` | NO | — | NO |
| `requested_by` | `TEXT` | NO | — | NO |
| `approver_one_id` | `TEXT` | YES | — | NO |
| `approver_two_id` | `TEXT` | YES | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `expires_at` | `TEXT` | NO | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `approver_two_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `approver_one_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `requested_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `closures`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `incident_id` | `TEXT` | NO | — | NO |
| `summary` | `TEXT` | NO | — | NO |
| `root_cause` | `TEXT` | NO | — | NO |
| `verification_result` | `TEXT` | NO | — | NO |
| `closed_by` | `TEXT` | NO | — | NO |
| `closed_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `closed_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `incident_id` -> `incidents.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Triggers:** `trg_closures_no_delete`, `trg_closures_no_update`

### `connectors`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `name` | `TEXT` | YES | — | YES |
| `label` | `TEXT` | NO | — | NO |
| `direction` | `TEXT` | NO | — | NO |
| `enabled` | `INTEGER` | NO | `1` | NO |
| `secret_hash` | `TEXT` | NO | — | NO |
| `last_seen_at` | `TEXT` | YES | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `simulated` | `INTEGER` | NO | `1` | NO |

### `credential_invitations`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `user_id` | `TEXT` | NO | — | NO |
| `email` | `TEXT` | NO | — | NO |
| `token_hash` | `TEXT` | NO | — | NO |
| `issued_by` | `TEXT` | NO | — | NO |
| `approval_id` | `TEXT` | YES | — | NO |
| `requires_mfa` | `INTEGER` | NO | `0` | NO |
| `expires_at` | `TEXT` | NO | — | NO |
| `consumed_at` | `TEXT` | YES | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `approval_id` -> `admin_action_approvals.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `issued_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `user_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Indexes:** `idx_cred_invites_user`

### `crypto_key_metadata`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `key_id` | `TEXT` | YES | — | YES |
| `purpose` | `TEXT` | NO | — | NO |
| `version` | `INTEGER` | NO | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `rotated_at` | `TEXT` | YES | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

### `data_subject_requests`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `user_id` | `TEXT` | NO | — | NO |
| `request_type` | `TEXT` | NO | — | NO |
| `reason` | `TEXT` | NO | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `created_at` | `TEXT` | NO | — | NO |
| `handled_at` | `TEXT` | YES | — | NO |

**Foreign Keys:**
- `user_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `escalations`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `incident_id` | `TEXT` | NO | — | NO |
| `level` | `TEXT` | NO | — | NO |
| `due_at` | `TEXT` | NO | — | NO |
| `acknowledged_at` | `TEXT` | YES | — | NO |
| `acknowledged_by` | `TEXT` | YES | — | NO |
| `escalated_at` | `TEXT` | YES | — | NO |

**Foreign Keys:**
- `acknowledged_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `incident_id` -> `incidents.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `evidence`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `incident_id` | `TEXT` | NO | — | NO |
| `storage_name` | `TEXT` | NO | — | NO |
| `original_name` | `TEXT` | NO | — | NO |
| `mime` | `TEXT` | NO | — | NO |
| `size_bytes` | `INTEGER` | NO | — | NO |
| `sha256` | `TEXT` | NO | — | NO |
| `uploader_id` | `TEXT` | NO | — | NO |
| `uploaded_at` | `TEXT` | NO | — | NO |
| `restricted` | `INTEGER` | NO | `0` | NO |

**Foreign Keys:**
- `uploader_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `incident_id` -> `incidents.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `evidence_access_log`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `evidence_id` | `TEXT` | NO | — | NO |
| `user_id` | `TEXT` | NO | — | NO |
| `action` | `TEXT` | NO | — | NO |
| `at` | `TEXT` | NO | — | NO |
| `hash_verified` | `INTEGER` | NO | `1` | NO |

**Foreign Keys:**
- `user_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `evidence_id` -> `evidence.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Triggers:** `trg_evidence_access_log_no_delete`, `trg_evidence_access_log_no_update`

### `exercise_events`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `run_id` | `TEXT` | NO | — | NO |
| `actor_id` | `TEXT` | NO | — | NO |
| `action` | `TEXT` | NO | — | NO |
| `note` | `TEXT` | NO | — | NO |
| `created_at` | `TEXT` | NO | — | NO |
| `is_exercise` | `INTEGER` | NO | `1` | NO |

**Foreign Keys:**
- `actor_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `run_id` -> `exercise_runs.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `exercise_runs`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `title` | `TEXT` | NO | — | NO |
| `scenario_type` | `TEXT` | NO | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `started_by` | `TEXT` | NO | — | NO |
| `started_at` | `TEXT` | NO | — | NO |
| `ended_at` | `TEXT` | YES | — | NO |
| `lessons_learned` | `TEXT` | YES | — | NO |
| `is_exercise` | `INTEGER` | NO | `1` | NO |

**Foreign Keys:**
- `started_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `forensics_acquisitions`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `case_id` | `TEXT` | NO | — | NO |
| `source_description` | `TEXT` | NO | — | NO |
| `method` | `TEXT` | NO | — | NO |
| `tool_name` | `TEXT` | NO | — | NO |
| `tool_version` | `TEXT` | NO | — | NO |
| `acquired_by` | `TEXT` | NO | — | NO |
| `acquired_at` | `TEXT` | NO | — | NO |
| `hash_before` | `TEXT` | NO | — | NO |
| `hash_after` | `TEXT` | NO | — | NO |
| `write_blocker_used` | `INTEGER` | NO | `1` | NO |
| `integrity_status` | `TEXT` | NO | `'verified'` | NO |
| `notes` | `TEXT` | YES | — | NO |

**Foreign Keys:**
- `acquired_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `case_id` -> `forensics_cases.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Triggers:** `trg_forensics_acq_no_delete`, `trg_forensics_acq_no_update`

### `forensics_cases`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `case_code` | `TEXT` | NO | — | NO |
| `incident_id` | `TEXT` | YES | — | NO |
| `title` | `TEXT` | NO | — | NO |
| `scope` | `TEXT` | NO | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `legal_hold` | `INTEGER` | NO | `0` | NO |
| `lead_examiner_id` | `TEXT` | NO | — | NO |
| `opened_at` | `TEXT` | NO | — | NO |
| `closed_at` | `TEXT` | YES | — | NO |
| `is_sample` | `INTEGER` | NO | `0` | NO |

**Foreign Keys:**
- `lead_examiner_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `incident_id` -> `incidents.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Triggers:** `trg_forensics_case_legal_hold_no_delete`

### `forensics_indicators`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `case_id` | `TEXT` | NO | — | NO |
| `indicator_type` | `TEXT` | NO | — | NO |
| `defanged_value` | `TEXT` | NO | — | NO |
| `first_seen` | `TEXT` | NO | — | NO |
| `reputation_note` | `TEXT` | YES | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `case_id` -> `forensics_cases.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `forensics_reports`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `case_id` | `TEXT` | NO | — | NO |
| `version` | `INTEGER` | NO | `1` | NO |
| `manifest_json` | `TEXT` | NO | — | NO |
| `manifest_sha256` | `TEXT` | NO | — | NO |
| `summary` | `TEXT` | NO | — | NO |
| `signed_by` | `TEXT` | YES | — | NO |
| `signed_at` | `TEXT` | YES | — | NO |
| `reviewed_by` | `TEXT` | YES | — | NO |
| `reviewed_at` | `TEXT` | YES | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `reviewed_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `signed_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `case_id` -> `forensics_cases.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `forensics_timeline_events`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `case_id` | `TEXT` | NO | — | NO |
| `event_time_utc` | `TEXT` | NO | — | NO |
| `source_timezone` | `TEXT` | NO | — | NO |
| `clock_offset_seconds` | `INTEGER` | NO | `0` | NO |
| `sort_key` | `TEXT` | NO | — | NO |
| `source_type` | `TEXT` | NO | — | NO |
| `host` | `TEXT` | YES | — | NO |
| `actor` | `TEXT` | YES | — | NO |
| `summary` | `TEXT` | NO | — | NO |
| `attack_technique` | `TEXT` | YES | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `case_id` -> `forensics_cases.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Indexes:** `ix_forensics_tl_case_sort`

### `handoff_tickets`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `user_id` | `TEXT` | YES | — | NO |
| `user_email` | `TEXT` | YES | — | NO |
| `summary` | `TEXT` | NO | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `admin_reply` | `TEXT` | YES | — | NO |
| `created_at` | `TEXT` | NO | — | NO |
| `resolved_at` | `TEXT` | YES | — | NO |

**Foreign Keys:**
- `user_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `incident_assignments`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `incident_id` | `TEXT` | NO | — | NO |
| `assignee_user_id` | `TEXT` | YES | — | NO |
| `assignee_team` | `TEXT` | YES | — | NO |
| `assigned_by` | `TEXT` | NO | — | NO |
| `reason` | `TEXT` | NO | — | NO |
| `at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `assigned_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `assignee_user_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `incident_id` -> `incidents.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Triggers:** `trg_incident_assignments_no_delete`, `trg_incident_assignments_no_update`

### `incident_notes`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `incident_id` | `TEXT` | NO | — | NO |
| `author_id` | `TEXT` | NO | — | NO |
| `kind` | `TEXT` | NO | — | NO |
| `body` | `TEXT` | NO | — | NO |
| `corrects_id` | `TEXT` | YES | — | NO |
| `at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `corrects_id` -> `incident_notes.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `author_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `incident_id` -> `incidents.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Triggers:** `trg_incident_notes_no_delete`, `trg_incident_notes_no_update`

### `incident_status_history`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `incident_id` | `TEXT` | NO | — | NO |
| `from_status` | `TEXT` | YES | — | NO |
| `to_status` | `TEXT` | NO | — | NO |
| `actor_id` | `TEXT` | NO | — | NO |
| `reason` | `TEXT` | NO | — | NO |
| `at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `actor_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `incident_id` -> `incidents.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Triggers:** `trg_incident_status_history_no_delete`, `trg_incident_status_history_no_update`

### `incidents`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `display_id` | `TEXT` | NO | — | NO |
| `title` | `TEXT` | NO | — | NO |
| `description` | `TEXT` | NO | — | NO |
| `category` | `TEXT` | NO | — | NO |
| `severity` | `TEXT` | YES | — | NO |
| `suggested_severity` | `TEXT` | YES | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `affected_asset` | `TEXT` | NO | — | NO |
| `discovery_time` | `TEXT` | NO | — | NO |
| `contact_info` | `TEXT` | YES | — | NO |
| `source_type` | `TEXT` | NO | — | NO |
| `external_ref` | `TEXT` | YES | — | NO |
| `source_timestamp` | `TEXT` | YES | — | NO |
| `reporter_id` | `TEXT` | NO | — | NO |
| `is_confidential` | `INTEGER` | NO | `0` | NO |
| `owner_id` | `TEXT` | YES | — | NO |
| `owner_team` | `TEXT` | YES | — | NO |
| `triage_due_at` | `TEXT` | NO | — | NO |
| `triaged_at` | `TEXT` | YES | — | NO |
| `closed_at` | `TEXT` | YES | — | NO |
| `involves_regulated_data` | `INTEGER` | NO | `0` | NO |
| `legal_impact` | `INTEGER` | NO | `0` | NO |
| `duplicate_of` | `TEXT` | YES | — | NO |
| `rejection_reason` | `TEXT` | YES | — | NO |
| `idempotency_key` | `TEXT` | YES | — | NO |
| `row_version` | `INTEGER` | NO | `1` | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `duplicate_of` -> `incidents.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `owner_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `reporter_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Indexes:** `idx_incidents_dup`, `idx_incidents_owner`, `idx_incidents_reporter`, `idx_incidents_status_sev_created`

### `legal_notification_decisions`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `incident_id` | `TEXT` | NO | — | NO |
| `notification_needed` | `INTEGER` | NO | — | NO |
| `decided_by` | `TEXT` | NO | — | NO |
| `decided_at` | `TEXT` | NO | — | NO |
| `note` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `decided_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `incident_id` -> `incidents.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `login_history`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `user_id` | `TEXT` | NO | — | NO |
| `method` | `TEXT` | NO | — | NO |
| `ip_hash` | `TEXT` | NO | — | NO |
| `device_label` | `TEXT` | NO | — | NO |
| `outcome` | `TEXT` | NO | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `user_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `metric_snapshots`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `period_label` | `TEXT` | NO | — | NO |
| `payload_json` | `TEXT` | NO | — | NO |
| `sample_size` | `INTEGER` | NO | — | NO |
| `is_sample` | `INTEGER` | NO | `0` | NO |
| `created_by` | `TEXT` | YES | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `created_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Triggers:** `trg_metric_snapshots_no_delete`, `trg_metric_snapshots_no_update`

### `notifications`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `incident_id` | `TEXT` | YES | — | NO |
| `recipient_id` | `TEXT` | NO | — | NO |
| `event` | `TEXT` | NO | — | NO |
| `message` | `TEXT` | NO | — | NO |
| `channel` | `TEXT` | NO | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `attempts` | `INTEGER` | NO | `1` | NO |
| `last_error_safe` | `TEXT` | YES | — | NO |
| `read_at` | `TEXT` | YES | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `recipient_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `incident_id` -> `incidents.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Indexes:** `idx_notif_recipient`

### `otp_challenges`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `user_id` | `TEXT` | YES | — | NO |
| `email` | `TEXT` | NO | — | NO |
| `purpose` | `TEXT` | NO | — | NO |
| `code_hash` | `TEXT` | NO | — | NO |
| `salt` | `TEXT` | NO | — | NO |
| `attempts` | `INTEGER` | NO | `0` | NO |
| `expires_at` | `TEXT` | NO | — | NO |
| `consumed_at` | `TEXT` | YES | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `user_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `password_change_requests`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `user_id` | `TEXT` | NO | — | NO |
| `reason` | `TEXT` | NO | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `requested_at` | `TEXT` | NO | — | NO |
| `expires_at` | `TEXT` | NO | — | NO |
| `handled_by` | `TEXT` | YES | — | NO |
| `handled_at` | `TEXT` | YES | — | NO |
| `admin_note` | `TEXT` | YES | — | NO |

**Foreign Keys:**
- `handled_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `user_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Indexes:** `idx_password_req_one_open`

### `pentest_engagements`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `name` | `TEXT` | NO | — | NO |
| `engagement_type` | `TEXT` | NO | — | NO |
| `purpose` | `TEXT` | NO | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `window_start` | `TEXT` | NO | — | NO |
| `window_end` | `TEXT` | NO | — | NO |
| `allowed_techniques` | `TEXT` | NO | — | NO |
| `forbidden_techniques` | `TEXT` | NO | — | NO |
| `emergency_stop_contact` | `TEXT` | NO | — | NO |
| `source_ips_json` | `TEXT` | NO | `'[]'` | NO |
| `created_by` | `TEXT` | NO | — | NO |
| `approved_by` | `TEXT` | YES | — | NO |
| `approved_at` | `TEXT` | YES | — | NO |
| `emergency_stopped_by` | `TEXT` | YES | — | NO |
| `emergency_stop_reason` | `TEXT` | YES | — | NO |
| `emergency_stopped_at` | `TEXT` | YES | — | NO |
| `is_sample` | `INTEGER` | NO | `0` | NO |
| `created_at` | `TEXT` | NO | — | NO |
| `updated_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `emergency_stopped_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `approved_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `created_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `pentest_findings`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `engagement_id` | `TEXT` | NO | — | NO |
| `asset_id` | `TEXT` | NO | — | NO |
| `title` | `TEXT` | NO | — | NO |
| `cwe_ref` | `TEXT` | NO | — | NO |
| `cvss_vector` | `TEXT` | NO | — | NO |
| `cvss_score` | `REAL` | NO | — | NO |
| `severity` | `TEXT` | NO | — | NO |
| `description` | `TEXT` | NO | — | NO |
| `recommendation` | `TEXT` | NO | — | NO |
| `repro_encrypted_json` | `TEXT` | NO | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `retest_passed` | `INTEGER` | NO | `0` | NO |
| `risk_accept_expires_at` | `TEXT` | YES | — | NO |
| `risk_approved_by` | `TEXT` | YES | — | NO |
| `created_by` | `TEXT` | NO | — | NO |
| `is_sample` | `INTEGER` | NO | `0` | NO |
| `created_at` | `TEXT` | NO | — | NO |
| `updated_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `created_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `risk_approved_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `asset_id` -> `secops_assets.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `engagement_id` -> `pentest_engagements.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Triggers:** `trg_pentest_no_retest_bypass`

### `pentest_retests`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `finding_id` | `TEXT` | NO | — | NO |
| `tester_id` | `TEXT` | NO | — | NO |
| `result` | `TEXT` | NO | — | NO |
| `notes` | `TEXT` | NO | — | NO |
| `tested_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `tester_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `finding_id` -> `pentest_findings.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `pentest_scope_items`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `engagement_id` | `TEXT` | NO | — | NO |
| `asset_id` | `TEXT` | NO | — | NO |
| `notes` | `TEXT` | YES | — | NO |

**Foreign Keys:**
- `asset_id` -> `secops_assets.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `engagement_id` -> `pentest_engagements.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `policy_settings`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `key` | `TEXT` | YES | — | YES |
| `value_json` | `TEXT` | NO | — | NO |
| `updated_by` | `TEXT` | YES | — | NO |
| `updated_at` | `TEXT` | NO | — | NO |

### `post_incident_reviews`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `incident_id` | `TEXT` | NO | — | NO |
| `due_at` | `TEXT` | NO | — | NO |
| `completed_at` | `TEXT` | YES | — | NO |
| `body` | `TEXT` | YES | — | NO |
| `author_id` | `TEXT` | YES | — | NO |

**Foreign Keys:**
- `author_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `incident_id` -> `incidents.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `recovery_codes`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `user_id` | `TEXT` | NO | — | NO |
| `code_hash` | `TEXT` | NO | — | NO |
| `used_at` | `TEXT` | YES | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `user_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `recovery_results`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `incident_id` | `TEXT` | NO | — | NO |
| `source` | `TEXT` | NO | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `system_name` | `TEXT` | NO | — | NO |
| `entered_by` | `TEXT` | NO | — | NO |
| `notes` | `TEXT` | YES | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `entered_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `incident_id` -> `incidents.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `reopens`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `incident_id` | `TEXT` | NO | — | NO |
| `reason` | `TEXT` | NO | — | NO |
| `reopened_by` | `TEXT` | NO | — | NO |
| `reopened_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `reopened_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `incident_id` -> `incidents.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Triggers:** `trg_reopens_no_delete`, `trg_reopens_no_update`

### `response_actions`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `incident_id` | `TEXT` | NO | — | NO |
| `type` | `TEXT` | NO | — | NO |
| `description` | `TEXT` | NO | — | NO |
| `affects_live_system` | `INTEGER` | NO | `0` | NO |
| `requested_by` | `TEXT` | NO | — | NO |
| `approval_status` | `TEXT` | NO | — | NO |
| `approved_by` | `TEXT` | YES | — | NO |
| `approved_at` | `TEXT` | YES | — | NO |
| `outcome` | `TEXT` | YES | — | NO |
| `simulated` | `INTEGER` | NO | `1` | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `approved_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `requested_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `incident_id` -> `incidents.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `response_teams`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `name` | `TEXT` | NO | — | NO |
| `specialty` | `TEXT` | NO | — | NO |
| `is_active` | `INTEGER` | NO | `1` | NO |
| `created_at` | `TEXT` | NO | — | NO |

### `risk_register`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `statement` | `TEXT` | NO | — | NO |
| `affected_assets` | `TEXT` | NO | — | NO |
| `threat` | `TEXT` | NO | — | NO |
| `vulnerability` | `TEXT` | NO | — | NO |
| `likelihood` | `INTEGER` | NO | — | NO |
| `impact` | `INTEGER` | NO | — | NO |
| `inherent_score` | `INTEGER` | NO | — | NO |
| `residual_score` | `INTEGER` | NO | — | NO |
| `treatment` | `TEXT` | NO | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `owner_id` | `TEXT` | YES | — | NO |
| `review_date` | `TEXT` | NO | — | NO |
| `accepted_until` | `TEXT` | YES | — | NO |
| `approved_by` | `TEXT` | YES | — | NO |
| `nist_function` | `TEXT` | YES | — | NO |
| `is_sample` | `INTEGER` | NO | `0` | NO |
| `created_at` | `TEXT` | NO | — | NO |
| `updated_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `approved_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `owner_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `risk_reviews`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `risk_id` | `TEXT` | NO | — | NO |
| `reviewer_id` | `TEXT` | NO | — | NO |
| `note` | `TEXT` | NO | — | NO |
| `previous_residual` | `INTEGER` | NO | — | NO |
| `new_residual` | `INTEGER` | NO | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `reviewer_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `risk_id` -> `risk_register.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Triggers:** `trg_risk_reviews_no_delete`, `trg_risk_reviews_no_update`

### `role_cooling_off`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `user_id` | `TEXT` | NO | — | NO |
| `role` | `TEXT` | NO | — | NO |
| `chain_id` | `TEXT` | NO | — | NO |
| `until_at` | `TEXT` | NO | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `user_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Indexes:** `idx_cooling_off_user`

### `role_grants`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `request_id` | `TEXT` | NO | — | NO |
| `user_id` | `TEXT` | NO | — | NO |
| `role` | `TEXT` | NO | — | NO |
| `team_id` | `TEXT` | YES | — | NO |
| `level` | `TEXT` | YES | — | NO |
| `approval_id` | `TEXT` | NO | — | NO |
| `executed_by` | `TEXT` | NO | — | NO |
| `executed_at` | `TEXT` | NO | — | NO |
| `consumed` | `INTEGER` | NO | — | NO |
| `expires_at` | `TEXT` | NO | — | NO |
| `content_hash` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `executed_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `approval_id` -> `role_request_decisions.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `team_id` -> `response_teams.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `user_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `request_id` -> `role_requests.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Indexes:** `idx_role_grants_user`

**Triggers:** `trg_role_grants_no_del`, `trg_role_grants_no_upd`, `trg_role_grants_validate_insert`

### `role_request_attachments`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `request_id` | `TEXT` | YES | — | NO |
| `uploader_id` | `TEXT` | NO | — | NO |
| `purpose` | `TEXT` | NO | — | NO |
| `original_name` | `TEXT` | NO | — | NO |
| `storage_name` | `TEXT` | NO | — | NO |
| `mime` | `TEXT` | NO | — | NO |
| `size_bytes` | `INTEGER` | NO | — | NO |
| `sha256` | `TEXT` | NO | — | NO |
| `uploaded_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `uploader_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `request_id` -> `role_requests.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `role_request_decisions`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `request_id` | `TEXT` | NO | — | NO |
| `decider_id` | `TEXT` | NO | — | NO |
| `decision` | `TEXT` | NO | — | NO |
| `reason` | `TEXT` | NO | — | NO |
| `approved_role` | `TEXT` | YES | — | NO |
| `approved_team_id` | `TEXT` | YES | — | NO |
| `approved_level` | `TEXT` | YES | — | NO |
| `alternative_role` | `TEXT` | YES | — | NO |
| `decided_at` | `TEXT` | NO | — | NO |
| `step_up_verified_at` | `TEXT` | NO | — | NO |
| `content_hash` | `TEXT` | NO | — | NO |
| `approval_doc_attachment_id` | `TEXT` | YES | — | NO |
| `expires_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `approval_doc_attachment_id` -> `role_request_attachments.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `approved_team_id` -> `response_teams.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `decider_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `request_id` -> `role_requests.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Indexes:** `idx_role_decisions_request`

**Triggers:** `trg_role_request_decisions_no_del`, `trg_role_request_decisions_no_upd`, `trg_role_request_decisions_sod`

### `role_requests`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `requester_id` | `TEXT` | NO | — | NO |
| `requested_role` | `TEXT` | NO | — | NO |
| `requested_team_id` | `TEXT` | YES | — | NO |
| `requested_level` | `TEXT` | YES | — | NO |
| `justification` | `TEXT` | NO | — | NO |
| `supervisor` | `TEXT` | NO | — | NO |
| `department` | `TEXT` | NO | — | NO |
| `chain_id` | `TEXT` | NO | — | NO |
| `attempt_number` | `INTEGER` | NO | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `previous_rejection_response` | `TEXT` | YES | — | NO |
| `risk_flags_json` | `TEXT` | NO | `'[]'` | NO |
| `cooling_off_until` | `TEXT` | YES | — | NO |
| `reminded_at` | `TEXT` | YES | — | NO |
| `escalated_at` | `TEXT` | YES | — | NO |
| `expires_at` | `TEXT` | YES | — | NO |
| `created_at` | `TEXT` | NO | — | NO |
| `updated_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `requested_team_id` -> `response_teams.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `requester_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Indexes:** `idx_role_requests_chain`, `idx_role_requests_one_open`, `idx_role_requests_status`

**Triggers:** `trg_role_requests_ir_fields`

### `schema_migrations`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `name` | `TEXT` | YES | — | YES |
| `applied_at` | `TEXT` | NO | — | NO |

### `secops_assets`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `name` | `TEXT` | NO | — | NO |
| `asset_type` | `TEXT` | NO | — | NO |
| `hostname` | `TEXT` | NO | — | NO |
| `ip_address` | `TEXT` | NO | — | NO |
| `owner_id` | `TEXT` | YES | — | NO |
| `environment` | `TEXT` | NO | — | NO |
| `criticality` | `INTEGER` | NO | — | NO |
| `data_sensitivity` | `TEXT` | NO | — | NO |
| `exposure` | `TEXT` | NO | — | NO |
| `tags_json` | `TEXT` | NO | `'[]'` | NO |
| `status` | `TEXT` | NO | `'active'` | NO |
| `is_sample` | `INTEGER` | NO | `0` | NO |
| `created_at` | `TEXT` | NO | — | NO |
| `updated_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `owner_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `secops_authorized_targets`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `asset_id` | `TEXT` | NO | — | NO |
| `ownership_proof_type` | `TEXT` | NO | — | NO |
| `ownership_proof_ref` | `TEXT` | NO | — | NO |
| `authorized_by` | `TEXT` | NO | — | NO |
| `valid_from` | `TEXT` | NO | — | NO |
| `valid_to` | `TEXT` | NO | — | NO |
| `allowed_profiles_json` | `TEXT` | NO | `'[]'` | NO |
| `revoked_at` | `TEXT` | YES | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `authorized_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `asset_id` -> `secops_assets.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `secops_job_envelopes`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `job_id` | `TEXT` | NO | — | NO |
| `nonce` | `TEXT` | NO | — | NO |
| `signature_hash` | `TEXT` | NO | — | NO |
| `payload_json` | `TEXT` | NO | — | NO |
| `expires_at` | `TEXT` | NO | — | NO |
| `used_at` | `TEXT` | YES | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `job_id` -> `secops_service_jobs.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `secops_job_results`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `job_id` | `TEXT` | NO | — | NO |
| `tool_name` | `TEXT` | NO | — | NO |
| `tool_version` | `TEXT` | NO | — | NO |
| `raw_output_hash` | `TEXT` | NO | — | NO |
| `parsed_summary_json` | `TEXT` | NO | — | NO |
| `observation_count` | `INTEGER` | NO | `0` | NO |
| `exit_status` | `TEXT` | NO | — | NO |
| `simulated` | `INTEGER` | NO | `1` | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `job_id` -> `secops_service_jobs.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `secops_kill_switch_events`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `scope` | `TEXT` | NO | — | NO |
| `target_ref` | `TEXT` | NO | — | NO |
| `action` | `TEXT` | NO | — | NO |
| `actor_id` | `TEXT` | NO | — | NO |
| `reason` | `TEXT` | NO | — | NO |
| `approval_ref` | `TEXT` | YES | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `actor_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `secops_scan_profiles`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `name` | `TEXT` | NO | — | NO |
| `tool_name` | `TEXT` | NO | — | NO |
| `risk_class` | `TEXT` | NO | — | NO |
| `allowed_args_json` | `TEXT` | NO | — | NO |
| `description` | `TEXT` | NO | — | NO |
| `rate_limit_per_min` | `INTEGER` | NO | `10` | NO |
| `timeout_sec` | `INTEGER` | NO | `60` | NO |
| `is_active` | `INTEGER` | NO | `1` | NO |
| `created_at` | `TEXT` | NO | — | NO |

### `secops_service_jobs`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `job_type` | `TEXT` | NO | — | NO |
| `risk_class` | `TEXT` | NO | — | NO |
| `profile_id` | `TEXT` | NO | — | NO |
| `target_asset_ids_json` | `TEXT` | NO | — | NO |
| `reason` | `TEXT` | NO | — | NO |
| `window_start` | `TEXT` | NO | — | NO |
| `window_end` | `TEXT` | NO | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `requested_by` | `TEXT` | NO | — | NO |
| `approved_by` | `TEXT` | YES | — | NO |
| `approved_at` | `TEXT` | YES | — | NO |
| `refusal_reason` | `TEXT` | YES | — | NO |
| `retry_count` | `INTEGER` | NO | `0` | NO |
| `is_sample` | `INTEGER` | NO | `0` | NO |
| `created_at` | `TEXT` | NO | — | NO |
| `updated_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `approved_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `requested_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `profile_id` -> `secops_scan_profiles.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `sessions`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `token_hash` | `TEXT` | NO | — | NO |
| `user_id` | `TEXT` | NO | — | NO |
| `ip_hash` | `TEXT` | NO | — | NO |
| `user_agent` | `TEXT` | NO | — | NO |
| `device_label` | `TEXT` | NO | — | NO |
| `mfa_verified` | `INTEGER` | NO | `0` | NO |
| `step_up_until` | `TEXT` | YES | — | NO |
| `last_active_at` | `TEXT` | NO | — | NO |
| `expires_at` | `TEXT` | NO | — | NO |
| `revoked_at` | `TEXT` | YES | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `user_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `severity_level_policy`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `level` | `TEXT` | YES | — | YES |
| `allowed_severities_json` | `TEXT` | NO | — | NO |
| `updated_by` | `TEXT` | YES | — | NO |
| `updated_at` | `TEXT` | NO | — | NO |

### `sharing_approvals`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `incident_id` | `TEXT` | YES | — | NO |
| `approved_by` | `TEXT` | NO | — | NO |
| `sharing_level` | `TEXT` | NO | — | NO |
| `recipient_label` | `TEXT` | NO | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `approved_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `incident_id` -> `incidents.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `simulated_emails`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `to_email` | `TEXT` | NO | — | NO |
| `subject` | `TEXT` | NO | — | NO |
| `body_preview` | `TEXT` | NO | — | NO |
| `otp_demo_hint` | `TEXT` | YES | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

### `soc_alerts`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `rule_id` | `TEXT` | YES | — | NO |
| `title` | `TEXT` | NO | — | NO |
| `fingerprint` | `TEXT` | NO | — | NO |
| `correlation_group_id` | `TEXT` | YES | — | NO |
| `priority` | `INTEGER` | NO | — | NO |
| `severity` | `TEXT` | NO | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `host` | `TEXT` | YES | — | NO |
| `user_name` | `TEXT` | YES | — | NO |
| `indicator` | `TEXT` | YES | — | NO |
| `attack_tactic` | `TEXT` | YES | — | NO |
| `occurrence_count` | `INTEGER` | NO | `1` | NO |
| `planned_activity` | `INTEGER` | NO | `0` | NO |
| `planned_ref` | `TEXT` | YES | — | NO |
| `incident_id` | `TEXT` | YES | — | NO |
| `triage_reason` | `TEXT` | YES | — | NO |
| `triaged_by` | `TEXT` | YES | — | NO |
| `triaged_at` | `TEXT` | YES | — | NO |
| `first_seen` | `TEXT` | NO | — | NO |
| `last_seen` | `TEXT` | NO | — | NO |
| `is_sample` | `INTEGER` | NO | `0` | NO |

**Foreign Keys:**
- `triaged_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `incident_id` -> `incidents.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `rule_id` -> `soc_detection_rules.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Indexes:** `ix_soc_alerts_priority`, `ix_soc_alerts_status`

### `soc_detection_rules`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `rule_key` | `TEXT` | NO | — | NO |
| `name` | `TEXT` | NO | — | NO |
| `version` | `INTEGER` | NO | `1` | NO |
| `attack_tactic` | `TEXT` | NO | — | NO |
| `attack_technique` | `TEXT` | NO | — | NO |
| `severity` | `TEXT` | NO | — | NO |
| `confidence` | `REAL` | NO | — | NO |
| `definition_json` | `TEXT` | NO | — | NO |
| `test_cases_json` | `TEXT` | NO | — | NO |
| `last_test_passed` | `INTEGER` | NO | `0` | NO |
| `status` | `TEXT` | NO | — | NO |
| `owner_id` | `TEXT` | YES | — | NO |
| `approved_by` | `TEXT` | YES | — | NO |
| `true_positive_count` | `INTEGER` | NO | `0` | NO |
| `false_positive_count` | `INTEGER` | NO | `0` | NO |
| `created_at` | `TEXT` | NO | — | NO |
| `updated_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `approved_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `owner_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `soc_events`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `event_time` | `TEXT` | NO | — | NO |
| `received_at` | `TEXT` | NO | — | NO |
| `source` | `TEXT` | NO | — | NO |
| `event_type` | `TEXT` | NO | — | NO |
| `host` | `TEXT` | NO | — | NO |
| `user_name` | `TEXT` | YES | — | NO |
| `src_ip` | `TEXT` | YES | — | NO |
| `dst_ip` | `TEXT` | YES | — | NO |
| `rule_ref` | `TEXT` | YES | — | NO |
| `outcome` | `TEXT` | NO | — | NO |
| `fingerprint` | `TEXT` | NO | — | NO |
| `occurrence_count` | `INTEGER` | NO | `1` | NO |
| `planned_activity` | `INTEGER` | NO | `0` | NO |
| `is_sample` | `INTEGER` | NO | `0` | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Indexes:** `ix_soc_events_fingerprint`, `ix_soc_events_time`

### `soc_on_call_roster`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `analyst_id` | `TEXT` | NO | — | NO |
| `shift_label` | `TEXT` | NO | — | NO |
| `starts_at` | `TEXT` | NO | — | NO |
| `ends_at` | `TEXT` | NO | — | NO |
| `is_primary` | `INTEGER` | NO | `1` | NO |

**Foreign Keys:**
- `analyst_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `soc_shift_handovers`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `author_id` | `TEXT` | NO | — | NO |
| `shift_label` | `TEXT` | NO | — | NO |
| `summary` | `TEXT` | NO | — | NO |
| `open_critical_count` | `INTEGER` | NO | `0` | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `author_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `soc_suppressions`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `fingerprint_pattern` | `TEXT` | NO | — | NO |
| `reason` | `TEXT` | NO | — | NO |
| `owner_id` | `TEXT` | NO | — | NO |
| `expires_at` | `TEXT` | NO | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `owner_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `support_messages`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `user_id` | `TEXT` | YES | — | NO |
| `visitor_key` | `TEXT` | NO | — | NO |
| `role` | `TEXT` | NO | — | NO |
| `body` | `TEXT` | NO | — | NO |
| `tool_action` | `TEXT` | YES | — | NO |
| `helpful` | `INTEGER` | YES | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

### `team_members`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `user_id` | `TEXT` | NO | — | YES |
| `team_id` | `TEXT` | NO | — | YES |
| `level` | `TEXT` | NO | — | NO |
| `approval_id` | `TEXT` | NO | — | NO |
| `assigned_by` | `TEXT` | NO | — | NO |
| `assigned_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `assigned_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `approval_id` -> `role_request_decisions.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `team_id` -> `response_teams.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `user_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Triggers:** `trg_team_members_require_grant_ins`, `trg_team_members_require_grant_upd`

### `threat_feed_events`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `incident_id` | `TEXT` | YES | — | NO |
| `indicator` | `TEXT` | NO | — | NO |
| `indicator_type` | `TEXT` | NO | — | NO |
| `reputation` | `TEXT` | NO | — | NO |
| `confidence` | `INTEGER` | NO | `85` | NO |
| `severity` | `TEXT` | NO | `'medium'` | NO |
| `category` | `TEXT` | NO | — | NO |
| `source` | `TEXT` | NO | — | NO |
| `observed_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `incident_id` -> `incidents.id` (ON DELETE SET NULL, ON UPDATE NO ACTION)

**Indexes:** `idx_threat_feed_observed`

### `threat_lookups`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `incident_id` | `TEXT` | NO | — | NO |
| `indicator` | `TEXT` | NO | — | NO |
| `indicator_type` | `TEXT` | NO | — | NO |
| `reputation` | `TEXT` | NO | — | NO |
| `category` | `TEXT` | NO | — | NO |
| `source` | `TEXT` | NO | — | NO |
| `retrieved_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `incident_id` -> `incidents.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

### `threat_vectors`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `incident_id` | `TEXT` | YES | — | NO |
| `origin_city` | `TEXT` | NO | — | NO |
| `origin_country` | `TEXT` | NO | — | NO |
| `origin_code` | `TEXT` | NO | — | NO |
| `origin_lat` | `REAL` | NO | — | NO |
| `origin_lon` | `REAL` | NO | — | NO |
| `target_site` | `TEXT` | NO | — | NO |
| `target_lat` | `REAL` | NO | — | NO |
| `target_lon` | `REAL` | NO | — | NO |
| `attack_vector` | `TEXT` | NO | — | NO |
| `category` | `TEXT` | NO | — | NO |
| `severity` | `TEXT` | NO | — | NO |
| `protocol` | `TEXT` | NO | — | NO |
| `event_count` | `INTEGER` | NO | `1` | NO |
| `blocked_rate` | `INTEGER` | NO | `90` | NO |
| `source_ip` | `TEXT` | NO | — | NO |
| `observed_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `incident_id` -> `incidents.id` (ON DELETE SET NULL, ON UPDATE NO ACTION)

**Indexes:** `idx_threat_vectors_observed`

### `user_roles`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `user_id` | `TEXT` | NO | — | YES |
| `role` | `TEXT` | NO | — | YES |
| `assigned_by` | `TEXT` | YES | — | NO |
| `assigned_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `user_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Triggers:** `trg_no_ciso_and_sysadmin_insert`, `trg_no_ciso_and_sysadmin_update`, `trg_user_roles_require_grant_ins`, `trg_user_roles_require_grant_upd`

### `users`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `email` | `TEXT` | NO | — | NO |
| `password_hash` | `TEXT` | YES | — | NO |
| `full_name` | `TEXT` | NO | — | NO |
| `display_name` | `TEXT` | NO | — | NO |
| `phone` | `TEXT` | YES | — | NO |
| `department` | `TEXT` | NO | `'General'` | NO |
| `job_title` | `TEXT` | NO | `'Staff'` | NO |
| `avatar_url` | `TEXT` | YES | — | NO |
| `theme_pref` | `TEXT` | NO | `'system'` | NO |
| `notification_pref` | `TEXT` | NO | `'{"email":true,"inApp":true,"sms":false}'` | NO |
| `privacy_prefs` | `TEXT` | NO | `'{"profileVisibility":"everyone","hideEmailFromDirectory":true,"hidePhoneFromDirectory":true,"hideOnlineStatus":true,"readReceipts":true,"chatRetentionDays":30,"appLockMinutes":15}'` | NO |
| `is_active` | `INTEGER` | NO | `1` | NO |
| `email_verified` | `INTEGER` | NO | `1` | NO |
| `is_verified_external` | `INTEGER` | NO | `0` | NO |
| `mfa_enabled` | `INTEGER` | NO | `0` | NO |
| `totp_secret` | `TEXT` | YES | — | NO |
| `failed_login_attempts` | `INTEGER` | NO | `0` | NO |
| `locked_until` | `TEXT` | YES | — | NO |
| `requested_role` | `TEXT` | YES | — | NO |
| `created_at` | `TEXT` | NO | — | NO |
| `firebase_uid` | `TEXT` | YES | — | NO |

**Indexes:** `idx_users_firebase_uid`

### `vuln_catalog`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `cve_id` | `TEXT` | YES | — | YES |
| `title` | `TEXT` | NO | — | NO |
| `cvss_score` | `REAL` | NO | — | NO |
| `epss_score` | `REAL` | NO | — | NO |
| `known_exploited` | `INTEGER` | NO | `0` | NO |
| `affected_product` | `TEXT` | NO | — | NO |
| `source` | `TEXT` | NO | `'sample_nvd_kev'` | NO |

### `vuln_finding_history`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `finding_id` | `TEXT` | NO | — | NO |
| `actor_id` | `TEXT` | NO | — | NO |
| `from_status` | `TEXT` | YES | — | NO |
| `to_status` | `TEXT` | NO | — | NO |
| `reason` | `TEXT` | NO | — | NO |
| `created_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `actor_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `finding_id` -> `vuln_findings.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Triggers:** `trg_vuln_history_no_delete`, `trg_vuln_history_no_update`

### `vuln_findings`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `asset_id` | `TEXT` | NO | — | NO |
| `port` | `INTEGER` | NO | — | NO |
| `cve_id` | `TEXT` | NO | — | NO |
| `confidence` | `TEXT` | NO | — | NO |
| `status` | `TEXT` | NO | — | NO |
| `risk_score` | `INTEGER` | NO | — | NO |
| `compensating_control_note` | `TEXT` | YES | — | NO |
| `owner_id` | `TEXT` | YES | — | NO |
| `incident_id` | `TEXT` | YES | — | NO |
| `due_at` | `TEXT` | NO | — | NO |
| `risk_accept_reason` | `TEXT` | YES | — | NO |
| `risk_accept_expires_at` | `TEXT` | YES | — | NO |
| `risk_approved_by` | `TEXT` | YES | — | NO |
| `verification_job_id` | `TEXT` | YES | — | NO |
| `is_sample` | `INTEGER` | NO | `0` | NO |
| `created_at` | `TEXT` | NO | — | NO |
| `updated_at` | `TEXT` | NO | — | NO |

**Foreign Keys:**
- `verification_job_id` -> `secops_service_jobs.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `risk_approved_by` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `incident_id` -> `incidents.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `owner_id` -> `users.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `cve_id` -> `vuln_catalog.cve_id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `asset_id` -> `secops_assets.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Indexes:** `uq_vuln_finding_dedup`

### `vuln_service_observations`

| Column | Type | Null | Default | PK |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | YES | — | YES |
| `asset_id` | `TEXT` | NO | — | NO |
| `port` | `INTEGER` | NO | — | NO |
| `protocol` | `TEXT` | NO | — | NO |
| `state` | `TEXT` | NO | — | NO |
| `service_name` | `TEXT` | NO | — | NO |
| `product` | `TEXT` | YES | — | NO |
| `version` | `TEXT` | YES | — | NO |
| `tls_status` | `TEXT` | YES | — | NO |
| `change_type` | `TEXT` | NO | `'baseline'` | NO |
| `job_id` | `TEXT` | YES | — | NO |
| `first_seen` | `TEXT` | NO | — | NO |
| `last_seen` | `TEXT` | NO | — | NO |
| `is_sample` | `INTEGER` | NO | `0` | NO |

**Foreign Keys:**
- `job_id` -> `secops_service_jobs.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)
- `asset_id` -> `secops_assets.id` (ON DELETE RESTRICT, ON UPDATE NO ACTION)

**Indexes:** `uq_vuln_obs_asset_port`

## Database Triggers

| Trigger | Table |
| --- | --- |
| `trg_admin_action_approvals_no_del` | `admin_action_approvals` |
| `trg_admin_action_approvals_no_upd` | `admin_action_approvals` |
| `trg_admin_action_approvals_sod` | `admin_action_approvals` |
| `trg_admin_action_executions_no_del` | `admin_action_executions` |
| `trg_admin_action_executions_no_upd` | `admin_action_executions` |
| `trg_admin_action_executions_validate` | `admin_action_executions` |
| `trg_audit_anchors_no_delete` | `audit_anchors` |
| `trg_audit_anchors_no_update` | `audit_anchors` |
| `trg_audit_log_no_delete` | `audit_log` |
| `trg_audit_log_no_update` | `audit_log` |
| `trg_closures_no_delete` | `closures` |
| `trg_closures_no_update` | `closures` |
| `trg_evidence_access_log_no_delete` | `evidence_access_log` |
| `trg_evidence_access_log_no_update` | `evidence_access_log` |
| `trg_forensics_acq_no_delete` | `forensics_acquisitions` |
| `trg_forensics_acq_no_update` | `forensics_acquisitions` |
| `trg_forensics_case_legal_hold_no_delete` | `forensics_cases` |
| `trg_incident_assignments_no_delete` | `incident_assignments` |
| `trg_incident_assignments_no_update` | `incident_assignments` |
| `trg_incident_notes_no_delete` | `incident_notes` |
| `trg_incident_notes_no_update` | `incident_notes` |
| `trg_incident_status_history_no_delete` | `incident_status_history` |
| `trg_incident_status_history_no_update` | `incident_status_history` |
| `trg_metric_snapshots_no_delete` | `metric_snapshots` |
| `trg_metric_snapshots_no_update` | `metric_snapshots` |
| `trg_pentest_no_retest_bypass` | `pentest_findings` |
| `trg_reopens_no_delete` | `reopens` |
| `trg_reopens_no_update` | `reopens` |
| `trg_risk_reviews_no_delete` | `risk_reviews` |
| `trg_risk_reviews_no_update` | `risk_reviews` |
| `trg_role_grants_no_del` | `role_grants` |
| `trg_role_grants_no_upd` | `role_grants` |
| `trg_role_grants_validate_insert` | `role_grants` |
| `trg_role_request_decisions_no_del` | `role_request_decisions` |
| `trg_role_request_decisions_no_upd` | `role_request_decisions` |
| `trg_role_request_decisions_sod` | `role_request_decisions` |
| `trg_role_requests_ir_fields` | `role_requests` |
| `trg_team_members_require_grant_ins` | `team_members` |
| `trg_team_members_require_grant_upd` | `team_members` |
| `trg_no_ciso_and_sysadmin_insert` | `user_roles` |
| `trg_no_ciso_and_sysadmin_update` | `user_roles` |
| `trg_user_roles_require_grant_ins` | `user_roles` |
| `trg_user_roles_require_grant_upd` | `user_roles` |
| `trg_vuln_history_no_delete` | `vuln_finding_history` |
| `trg_vuln_history_no_update` | `vuln_finding_history` |
