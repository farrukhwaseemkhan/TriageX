import type { DatabaseSync } from 'node:sqlite';

export const SECOPS_MIGRATION_NAME = '20261219_002_security_operations';

export function initSecurityOperationsSchema(db: DatabaseSync): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      name TEXT PRIMARY KEY,
      applied_at TEXT NOT NULL
    );

    -- PROMPT 20: Asset inventory, authorized targets, scan profiles, service jobs, signed envelopes & kill switch
    CREATE TABLE IF NOT EXISTS secops_assets (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL CHECK (length(name) BETWEEN 2 AND 120),
      asset_type TEXT NOT NULL CHECK (asset_type IN ('server','web_app','database','network_device','workstation','cloud_service','container','other')),
      hostname TEXT NOT NULL CHECK (length(hostname) BETWEEN 2 AND 255),
      ip_address TEXT NOT NULL CHECK (length(ip_address) BETWEEN 3 AND 64),
      owner_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
      environment TEXT NOT NULL CHECK (environment IN ('lab','development','staging','production')),
      criticality INTEGER NOT NULL CHECK (criticality BETWEEN 1 AND 5),
      data_sensitivity TEXT NOT NULL CHECK (data_sensitivity IN ('public','internal','confidential','restricted')),
      exposure TEXT NOT NULL CHECK (exposure IN ('internal','internet_facing')),
      tags_json TEXT NOT NULL DEFAULT '[]',
      status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','decommissioned','quarantined')),
      is_sample INTEGER NOT NULL DEFAULT 0 CHECK (is_sample IN (0,1)),
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS secops_authorized_targets (
      id TEXT PRIMARY KEY,
      asset_id TEXT NOT NULL REFERENCES secops_assets(id) ON DELETE RESTRICT,
      ownership_proof_type TEXT NOT NULL CHECK (ownership_proof_type IN ('written_authorization','lab_local','dns_txt','signed_roe')),
      ownership_proof_ref TEXT NOT NULL CHECK (length(ownership_proof_ref) BETWEEN 4 AND 300),
      authorized_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      valid_from TEXT NOT NULL,
      valid_to TEXT NOT NULL,
      allowed_profiles_json TEXT NOT NULL DEFAULT '[]',
      revoked_at TEXT,
      created_at TEXT NOT NULL,
      CHECK (valid_to > valid_from)
    );

    CREATE TABLE IF NOT EXISTS secops_scan_profiles (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 3 AND 80),
      tool_name TEXT NOT NULL CHECK (tool_name IN ('nmap_safe','tls_cert','dns_lookup','http_headers','file_hash','yara_static')),
      risk_class TEXT NOT NULL CHECK (risk_class IN ('passive','low','medium')),
      allowed_args_json TEXT NOT NULL,
      description TEXT NOT NULL,
      rate_limit_per_min INTEGER NOT NULL DEFAULT 10 CHECK (rate_limit_per_min BETWEEN 1 AND 120),
      timeout_sec INTEGER NOT NULL DEFAULT 60 CHECK (timeout_sec BETWEEN 5 AND 600),
      is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1)),
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS secops_service_jobs (
      id TEXT PRIMARY KEY,
      job_type TEXT NOT NULL CHECK (job_type IN ('log_analysis','hash_check','yara_static','reachability','tls_check','http_headers','dns_lookup','port_service_discovery')),
      risk_class TEXT NOT NULL CHECK (risk_class IN ('passive','low','medium')),
      profile_id TEXT NOT NULL REFERENCES secops_scan_profiles(id) ON DELETE RESTRICT,
      target_asset_ids_json TEXT NOT NULL,
      reason TEXT NOT NULL CHECK (length(reason) BETWEEN 10 AND 500),
      window_start TEXT NOT NULL,
      window_end TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('requested','approved','queued','running','succeeded','failed','refused','cancelled')),
      requested_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      approved_by TEXT REFERENCES users(id) ON DELETE RESTRICT,
      approved_at TEXT,
      refusal_reason TEXT,
      retry_count INTEGER NOT NULL DEFAULT 0 CHECK (retry_count BETWEEN 0 AND 2),
      is_sample INTEGER NOT NULL DEFAULT 0 CHECK (is_sample IN (0,1)),
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      CHECK (window_end > window_start)
    );

    CREATE TABLE IF NOT EXISTS secops_job_envelopes (
      id TEXT PRIMARY KEY,
      job_id TEXT NOT NULL REFERENCES secops_service_jobs(id) ON DELETE RESTRICT,
      nonce TEXT NOT NULL UNIQUE,
      signature_hash TEXT NOT NULL CHECK (length(signature_hash) = 64),
      payload_json TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      used_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS secops_job_results (
      id TEXT PRIMARY KEY,
      job_id TEXT NOT NULL REFERENCES secops_service_jobs(id) ON DELETE RESTRICT,
      tool_name TEXT NOT NULL,
      tool_version TEXT NOT NULL,
      raw_output_hash TEXT NOT NULL CHECK (length(raw_output_hash) = 64),
      parsed_summary_json TEXT NOT NULL,
      observation_count INTEGER NOT NULL DEFAULT 0 CHECK (observation_count >= 0),
      exit_status TEXT NOT NULL CHECK (exit_status IN ('ok','timeout','error','refused')),
      simulated INTEGER NOT NULL DEFAULT 1 CHECK (simulated IN (0,1)),
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS secops_kill_switch_events (
      id TEXT PRIMARY KEY,
      scope TEXT NOT NULL CHECK (scope IN ('job','service','all')),
      target_ref TEXT NOT NULL,
      action TEXT NOT NULL CHECK (action IN ('stop','resume')),
      actor_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      reason TEXT NOT NULL CHECK (length(reason) BETWEEN 10 AND 500),
      approval_ref TEXT,
      created_at TEXT NOT NULL
    );

    -- PROMPT 21: SOC Events, Detection Rules, Alerts, Suppressions, On-call & Handovers
    CREATE TABLE IF NOT EXISTS soc_events (
      id TEXT PRIMARY KEY,
      event_time TEXT NOT NULL,
      received_at TEXT NOT NULL,
      source TEXT NOT NULL CHECK (source IN ('siem','firewall','email_gateway','auth','endpoint','simulated')),
      event_type TEXT NOT NULL,
      host TEXT NOT NULL,
      user_name TEXT,
      src_ip TEXT,
      dst_ip TEXT,
      rule_ref TEXT,
      outcome TEXT NOT NULL,
      fingerprint TEXT NOT NULL,
      occurrence_count INTEGER NOT NULL DEFAULT 1 CHECK (occurrence_count >= 1),
      planned_activity INTEGER NOT NULL DEFAULT 0 CHECK (planned_activity IN (0,1)),
      is_sample INTEGER NOT NULL DEFAULT 0 CHECK (is_sample IN (0,1)),
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS ix_soc_events_fingerprint ON soc_events(fingerprint);
    CREATE INDEX IF NOT EXISTS ix_soc_events_time ON soc_events(event_time);

    CREATE TABLE IF NOT EXISTS soc_detection_rules (
      id TEXT PRIMARY KEY,
      rule_key TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL CHECK (length(name) BETWEEN 3 AND 120),
      version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
      attack_tactic TEXT NOT NULL,
      attack_technique TEXT NOT NULL,
      severity TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical')),
      confidence REAL NOT NULL CHECK (confidence BETWEEN 0 AND 1),
      definition_json TEXT NOT NULL,
      test_cases_json TEXT NOT NULL,
      last_test_passed INTEGER NOT NULL DEFAULT 0 CHECK (last_test_passed IN (0,1)),
      status TEXT NOT NULL CHECK (status IN ('draft','tested','approved','active','retired')),
      owner_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
      approved_by TEXT REFERENCES users(id) ON DELETE RESTRICT,
      true_positive_count INTEGER NOT NULL DEFAULT 0,
      false_positive_count INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS soc_alerts (
      id TEXT PRIMARY KEY,
      rule_id TEXT REFERENCES soc_detection_rules(id) ON DELETE RESTRICT,
      title TEXT NOT NULL CHECK (length(title) BETWEEN 5 AND 160),
      fingerprint TEXT NOT NULL,
      correlation_group_id TEXT,
      priority INTEGER NOT NULL CHECK (priority BETWEEN 0 AND 100),
      severity TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical')),
      status TEXT NOT NULL CHECK (status IN ('new','triaged','true_positive','false_positive','benign','suppressed','closed')),
      host TEXT,
      user_name TEXT,
      indicator TEXT,
      attack_tactic TEXT,
      occurrence_count INTEGER NOT NULL DEFAULT 1 CHECK (occurrence_count >= 1),
      planned_activity INTEGER NOT NULL DEFAULT 0 CHECK (planned_activity IN (0,1)),
      planned_ref TEXT,
      incident_id TEXT REFERENCES incidents(id) ON DELETE RESTRICT,
      triage_reason TEXT,
      triaged_by TEXT REFERENCES users(id) ON DELETE RESTRICT,
      triaged_at TEXT,
      first_seen TEXT NOT NULL,
      last_seen TEXT NOT NULL,
      is_sample INTEGER NOT NULL DEFAULT 0 CHECK (is_sample IN (0,1))
    );
    CREATE INDEX IF NOT EXISTS ix_soc_alerts_priority ON soc_alerts(priority DESC, last_seen DESC);
    CREATE INDEX IF NOT EXISTS ix_soc_alerts_status ON soc_alerts(status);

    CREATE TABLE IF NOT EXISTS soc_suppressions (
      id TEXT PRIMARY KEY,
      fingerprint_pattern TEXT NOT NULL,
      reason TEXT NOT NULL CHECK (length(reason) BETWEEN 10 AND 500),
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      CHECK (expires_at > created_at)
    );

    CREATE TABLE IF NOT EXISTS soc_on_call_roster (
      id TEXT PRIMARY KEY,
      analyst_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      shift_label TEXT NOT NULL,
      starts_at TEXT NOT NULL,
      ends_at TEXT NOT NULL,
      is_primary INTEGER NOT NULL DEFAULT 1 CHECK (is_primary IN (0,1)),
      CHECK (ends_at > starts_at)
    );

    CREATE TABLE IF NOT EXISTS soc_shift_handovers (
      id TEXT PRIMARY KEY,
      author_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      shift_label TEXT NOT NULL,
      summary TEXT NOT NULL CHECK (length(summary) BETWEEN 10 AND 2000),
      open_critical_count INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    -- PROMPT 22: Service Observations, Vulnerabilities, Findings & Append-Only History
    CREATE TABLE IF NOT EXISTS vuln_service_observations (
      id TEXT PRIMARY KEY,
      asset_id TEXT NOT NULL REFERENCES secops_assets(id) ON DELETE RESTRICT,
      port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
      protocol TEXT NOT NULL CHECK (protocol IN ('tcp','udp')),
      state TEXT NOT NULL CHECK (state IN ('open','closed','filtered')),
      service_name TEXT NOT NULL,
      product TEXT,
      version TEXT,
      tls_status TEXT,
      change_type TEXT NOT NULL DEFAULT 'baseline' CHECK (change_type IN ('baseline','new_port','closed_port','version_change','weak_tls','new_host')),
      job_id TEXT REFERENCES secops_service_jobs(id) ON DELETE RESTRICT,
      first_seen TEXT NOT NULL,
      last_seen TEXT NOT NULL,
      is_sample INTEGER NOT NULL DEFAULT 0 CHECK (is_sample IN (0,1))
    );
    CREATE UNIQUE INDEX IF NOT EXISTS uq_vuln_obs_asset_port ON vuln_service_observations(asset_id, port, protocol);

    CREATE TABLE IF NOT EXISTS vuln_catalog (
      cve_id TEXT PRIMARY KEY CHECK (cve_id GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9]*'),
      title TEXT NOT NULL,
      cvss_score REAL NOT NULL CHECK (cvss_score BETWEEN 0 AND 10),
      epss_score REAL NOT NULL CHECK (epss_score BETWEEN 0 AND 1),
      known_exploited INTEGER NOT NULL DEFAULT 0 CHECK (known_exploited IN (0,1)),
      affected_product TEXT NOT NULL,
      source TEXT NOT NULL DEFAULT 'sample_nvd_kev'
    );

    CREATE TABLE IF NOT EXISTS vuln_findings (
      id TEXT PRIMARY KEY,
      asset_id TEXT NOT NULL REFERENCES secops_assets(id) ON DELETE RESTRICT,
      port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
      cve_id TEXT NOT NULL REFERENCES vuln_catalog(cve_id) ON DELETE RESTRICT,
      confidence TEXT NOT NULL CHECK (confidence IN ('low','medium','high')),
      status TEXT NOT NULL CHECK (status IN ('open','confirmed','in_remediation','fixed_pending_verification','verified_fixed','reopened','risk_accepted')),
      risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
      compensating_control_note TEXT,
      owner_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
      incident_id TEXT REFERENCES incidents(id) ON DELETE RESTRICT,
      due_at TEXT NOT NULL,
      risk_accept_reason TEXT,
      risk_accept_expires_at TEXT,
      risk_approved_by TEXT REFERENCES users(id) ON DELETE RESTRICT,
      verification_job_id TEXT REFERENCES secops_service_jobs(id) ON DELETE RESTRICT,
      is_sample INTEGER NOT NULL DEFAULT 0 CHECK (is_sample IN (0,1)),
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE UNIQUE INDEX IF NOT EXISTS uq_vuln_finding_dedup ON vuln_findings(asset_id, port, cve_id);

    CREATE TABLE IF NOT EXISTS vuln_finding_history (
      id TEXT PRIMARY KEY,
      finding_id TEXT NOT NULL REFERENCES vuln_findings(id) ON DELETE RESTRICT,
      actor_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      from_status TEXT,
      to_status TEXT NOT NULL,
      reason TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    -- PROMPT 23: Digital Forensics Support
    CREATE TABLE IF NOT EXISTS forensics_cases (
      id TEXT PRIMARY KEY,
      case_code TEXT NOT NULL UNIQUE,
      incident_id TEXT REFERENCES incidents(id) ON DELETE RESTRICT,
      title TEXT NOT NULL CHECK (length(title) BETWEEN 5 AND 160),
      scope TEXT NOT NULL CHECK (length(scope) BETWEEN 10 AND 1000),
      status TEXT NOT NULL CHECK (status IN ('open','analysing','reporting','closed')),
      legal_hold INTEGER NOT NULL DEFAULT 0 CHECK (legal_hold IN (0,1)),
      lead_examiner_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      opened_at TEXT NOT NULL,
      closed_at TEXT,
      is_sample INTEGER NOT NULL DEFAULT 0 CHECK (is_sample IN (0,1))
    );

    CREATE TABLE IF NOT EXISTS forensics_acquisitions (
      id TEXT PRIMARY KEY,
      case_id TEXT NOT NULL REFERENCES forensics_cases(id) ON DELETE RESTRICT,
      source_description TEXT NOT NULL,
      method TEXT NOT NULL,
      tool_name TEXT NOT NULL,
      tool_version TEXT NOT NULL,
      acquired_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      acquired_at TEXT NOT NULL,
      hash_before TEXT NOT NULL CHECK (length(hash_before) = 64 OR length(hash_before) = 128),
      hash_after TEXT NOT NULL CHECK (length(hash_after) = 64 OR length(hash_after) = 128),
      write_blocker_used INTEGER NOT NULL DEFAULT 1 CHECK (write_blocker_used IN (0,1)),
      integrity_status TEXT NOT NULL DEFAULT 'verified' CHECK (integrity_status IN ('verified','mismatch')),
      notes TEXT
    );

    CREATE TABLE IF NOT EXISTS forensics_timeline_events (
      id TEXT PRIMARY KEY,
      case_id TEXT NOT NULL REFERENCES forensics_cases(id) ON DELETE RESTRICT,
      event_time_utc TEXT NOT NULL,
      source_timezone TEXT NOT NULL,
      clock_offset_seconds INTEGER NOT NULL DEFAULT 0,
      sort_key TEXT NOT NULL,
      source_type TEXT NOT NULL,
      host TEXT,
      actor TEXT,
      summary TEXT NOT NULL,
      attack_technique TEXT,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS ix_forensics_tl_case_sort ON forensics_timeline_events(case_id, sort_key);

    CREATE TABLE IF NOT EXISTS forensics_indicators (
      id TEXT PRIMARY KEY,
      case_id TEXT NOT NULL REFERENCES forensics_cases(id) ON DELETE RESTRICT,
      indicator_type TEXT NOT NULL CHECK (indicator_type IN ('ipv4','domain','url','sha256','email')),
      defanged_value TEXT NOT NULL,
      first_seen TEXT NOT NULL,
      reputation_note TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS forensics_reports (
      id TEXT PRIMARY KEY,
      case_id TEXT NOT NULL REFERENCES forensics_cases(id) ON DELETE RESTRICT,
      version INTEGER NOT NULL DEFAULT 1,
      manifest_json TEXT NOT NULL,
      manifest_sha256 TEXT NOT NULL CHECK (length(manifest_sha256) = 64),
      summary TEXT NOT NULL,
      signed_by TEXT REFERENCES users(id) ON DELETE RESTRICT,
      signed_at TEXT,
      reviewed_by TEXT REFERENCES users(id) ON DELETE RESTRICT,
      reviewed_at TEXT,
      status TEXT NOT NULL CHECK (status IN ('draft','signed','reviewed')),
      created_at TEXT NOT NULL
    );

    -- PROMPT 24: Penetration-Test Engagement Management
    CREATE TABLE IF NOT EXISTS pentest_engagements (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL CHECK (length(name) BETWEEN 5 AND 140),
      engagement_type TEXT NOT NULL CHECK (engagement_type IN ('internal','vendor')),
      purpose TEXT NOT NULL CHECK (length(purpose) BETWEEN 10 AND 500),
      status TEXT NOT NULL CHECK (status IN ('planned','approved','in_progress','reporting','retest','closed')),
      window_start TEXT NOT NULL,
      window_end TEXT NOT NULL,
      allowed_techniques TEXT NOT NULL,
      forbidden_techniques TEXT NOT NULL,
      emergency_stop_contact TEXT NOT NULL,
      source_ips_json TEXT NOT NULL DEFAULT '[]',
      created_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      approved_by TEXT REFERENCES users(id) ON DELETE RESTRICT,
      approved_at TEXT,
      emergency_stopped_by TEXT REFERENCES users(id) ON DELETE RESTRICT,
      emergency_stop_reason TEXT,
      emergency_stopped_at TEXT,
      is_sample INTEGER NOT NULL DEFAULT 0 CHECK (is_sample IN (0,1)),
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      CHECK (window_end > window_start)
    );

    CREATE TABLE IF NOT EXISTS pentest_scope_items (
      id TEXT PRIMARY KEY,
      engagement_id TEXT NOT NULL REFERENCES pentest_engagements(id) ON DELETE RESTRICT,
      asset_id TEXT NOT NULL REFERENCES secops_assets(id) ON DELETE RESTRICT,
      notes TEXT,
      UNIQUE (engagement_id, asset_id)
    );

    CREATE TABLE IF NOT EXISTS pentest_findings (
      id TEXT PRIMARY KEY,
      engagement_id TEXT NOT NULL REFERENCES pentest_engagements(id) ON DELETE RESTRICT,
      asset_id TEXT NOT NULL REFERENCES secops_assets(id) ON DELETE RESTRICT,
      title TEXT NOT NULL CHECK (length(title) BETWEEN 5 AND 160),
      cwe_ref TEXT NOT NULL CHECK (cwe_ref GLOB 'CWE-[0-9]*'),
      cvss_vector TEXT NOT NULL,
      cvss_score REAL NOT NULL CHECK (cvss_score BETWEEN 0 AND 10),
      severity TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical')),
      description TEXT NOT NULL,
      recommendation TEXT NOT NULL,
      repro_encrypted_json TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('open','validated','in_remediation','retest_requested','closed','risk_accepted')),
      retest_passed INTEGER NOT NULL DEFAULT 0 CHECK (retest_passed IN (0,1)),
      risk_accept_expires_at TEXT,
      risk_approved_by TEXT REFERENCES users(id) ON DELETE RESTRICT,
      created_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      is_sample INTEGER NOT NULL DEFAULT 0 CHECK (is_sample IN (0,1)),
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS pentest_retests (
      id TEXT PRIMARY KEY,
      finding_id TEXT NOT NULL REFERENCES pentest_findings(id) ON DELETE RESTRICT,
      tester_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      result TEXT NOT NULL CHECK (result IN ('passed','failed')),
      notes TEXT NOT NULL,
      tested_at TEXT NOT NULL
    );

    -- PROMPT 25: Risk Register & Metric Snapshots
    CREATE TABLE IF NOT EXISTS risk_register (
      id TEXT PRIMARY KEY,
      statement TEXT NOT NULL CHECK (length(statement) BETWEEN 10 AND 400),
      affected_assets TEXT NOT NULL,
      threat TEXT NOT NULL,
      vulnerability TEXT NOT NULL,
      likelihood INTEGER NOT NULL CHECK (likelihood BETWEEN 1 AND 5),
      impact INTEGER NOT NULL CHECK (impact BETWEEN 1 AND 5),
      inherent_score INTEGER NOT NULL CHECK (inherent_score BETWEEN 1 AND 25),
      residual_score INTEGER NOT NULL CHECK (residual_score BETWEEN 1 AND 25),
      treatment TEXT NOT NULL CHECK (treatment IN ('accept','reduce','transfer','avoid')),
      status TEXT NOT NULL CHECK (status IN ('open','monitoring','mitigated','accepted')),
      owner_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
      review_date TEXT NOT NULL,
      accepted_until TEXT,
      approved_by TEXT REFERENCES users(id) ON DELETE RESTRICT,
      nist_function TEXT CHECK (nist_function IN ('Govern','Identify','Protect','Detect','Respond','Recover')),
      is_sample INTEGER NOT NULL DEFAULT 0 CHECK (is_sample IN (0,1)),
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS risk_reviews (
      id TEXT PRIMARY KEY,
      risk_id TEXT NOT NULL REFERENCES risk_register(id) ON DELETE RESTRICT,
      reviewer_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      note TEXT NOT NULL CHECK (length(note) BETWEEN 5 AND 1000),
      previous_residual INTEGER NOT NULL,
      new_residual INTEGER NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS metric_snapshots (
      id TEXT PRIMARY KEY,
      period_label TEXT NOT NULL,
      payload_json TEXT NOT NULL,
      sample_size INTEGER NOT NULL,
      is_sample INTEGER NOT NULL DEFAULT 0 CHECK (is_sample IN (0,1)),
      created_by TEXT REFERENCES users(id) ON DELETE RESTRICT,
      created_at TEXT NOT NULL
    );

    -- PROMPT 26: Audit Anchors, Key Metadata, Break-Glass & Data Requests
    CREATE TABLE IF NOT EXISTS audit_anchors (
      id TEXT PRIMARY KEY,
      range_from_id INTEGER NOT NULL,
      range_to_id INTEGER NOT NULL,
      entry_count INTEGER NOT NULL CHECK (entry_count >= 0),
      merkle_root TEXT NOT NULL CHECK (length(merkle_root) = 64),
      external_ref TEXT NOT NULL,
      anchored_by TEXT REFERENCES users(id) ON DELETE RESTRICT,
      anchored_at TEXT NOT NULL,
      CHECK (range_to_id >= range_from_id)
    );

    CREATE TABLE IF NOT EXISTS crypto_key_metadata (
      key_id TEXT PRIMARY KEY,
      purpose TEXT NOT NULL,
      version INTEGER NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('active','rotated','revoked')),
      rotated_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS break_glass_events (
      id TEXT PRIMARY KEY,
      target_table TEXT NOT NULL,
      target_row_id TEXT NOT NULL,
      target_column TEXT NOT NULL,
      reason TEXT NOT NULL CHECK (length(reason) BETWEEN 15 AND 500),
      requested_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      approver_one_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
      approver_two_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
      status TEXT NOT NULL CHECK (status IN ('pending','approved','expired','rejected')),
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      CHECK (approver_one_id IS NULL OR approver_two_id IS NULL OR approver_one_id != approver_two_id)
    );

    CREATE TABLE IF NOT EXISTS data_subject_requests (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      request_type TEXT NOT NULL CHECK (request_type IN ('export','deactivation')),
      reason TEXT NOT NULL CHECK (length(reason) BETWEEN 5 AND 500),
      status TEXT NOT NULL CHECK (status IN ('open','fulfilled','rejected','cancelled')),
      created_at TEXT NOT NULL,
      handled_at TEXT
    );

    -- PROMPT 27: Exercise / Tabletop Training Mode (strictly isolated from live incidents!)
    CREATE TABLE IF NOT EXISTS exercise_runs (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL CHECK (length(title) BETWEEN 5 AND 140),
      scenario_type TEXT NOT NULL CHECK (scenario_type IN ('phishing_campaign','ransomware_tabletop','siem_outage','credential_leak','ddos_spike')),
      status TEXT NOT NULL CHECK (status IN ('active','completed','cancelled')),
      started_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      started_at TEXT NOT NULL,
      ended_at TEXT,
      lessons_learned TEXT,
      is_exercise INTEGER NOT NULL DEFAULT 1 CHECK (is_exercise = 1)
    );

    CREATE TABLE IF NOT EXISTS exercise_events (
      id TEXT PRIMARY KEY,
      run_id TEXT NOT NULL REFERENCES exercise_runs(id) ON DELETE RESTRICT,
      actor_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      action TEXT NOT NULL,
      note TEXT NOT NULL,
      created_at TEXT NOT NULL,
      is_exercise INTEGER NOT NULL DEFAULT 1 CHECK (is_exercise = 1)
    );

    -- Append-only protections
    CREATE TRIGGER IF NOT EXISTS trg_audit_anchors_no_update
      BEFORE UPDATE ON audit_anchors BEGIN
        SELECT RAISE(ABORT, 'audit_anchors is append-only');
      END;
    CREATE TRIGGER IF NOT EXISTS trg_audit_anchors_no_delete
      BEFORE DELETE ON audit_anchors BEGIN
        SELECT RAISE(ABORT, 'audit_anchors is append-only');
      END;

    CREATE TRIGGER IF NOT EXISTS trg_vuln_history_no_update
      BEFORE UPDATE ON vuln_finding_history BEGIN
        SELECT RAISE(ABORT, 'vuln_finding_history is append-only');
      END;
    CREATE TRIGGER IF NOT EXISTS trg_vuln_history_no_delete
      BEFORE DELETE ON vuln_finding_history BEGIN
        SELECT RAISE(ABORT, 'vuln_finding_history is append-only');
      END;

    CREATE TRIGGER IF NOT EXISTS trg_risk_reviews_no_update
      BEFORE UPDATE ON risk_reviews BEGIN
        SELECT RAISE(ABORT, 'risk_reviews is append-only');
      END;
    CREATE TRIGGER IF NOT EXISTS trg_risk_reviews_no_delete
      BEFORE DELETE ON risk_reviews BEGIN
        SELECT RAISE(ABORT, 'risk_reviews is append-only');
      END;

    CREATE TRIGGER IF NOT EXISTS trg_forensics_acq_no_update
      BEFORE UPDATE ON forensics_acquisitions BEGIN
        SELECT RAISE(ABORT, 'forensics_acquisitions is append-only');
      END;
    CREATE TRIGGER IF NOT EXISTS trg_forensics_acq_no_delete
      BEFORE DELETE ON forensics_acquisitions BEGIN
        SELECT RAISE(ABORT, 'forensics_acquisitions is append-only');
      END;

    CREATE TRIGGER IF NOT EXISTS trg_metric_snapshots_no_update
      BEFORE UPDATE ON metric_snapshots BEGIN
        SELECT RAISE(ABORT, 'metric_snapshots is immutable');
      END;
    CREATE TRIGGER IF NOT EXISTS trg_metric_snapshots_no_delete
      BEFORE DELETE ON metric_snapshots BEGIN
        SELECT RAISE(ABORT, 'metric_snapshots is immutable');
      END;

    CREATE TRIGGER IF NOT EXISTS trg_forensics_case_legal_hold_no_delete
      BEFORE DELETE ON forensics_cases BEGIN
        SELECT RAISE(ABORT, 'forensics_cases cannot be deleted');
      END;

    CREATE TRIGGER IF NOT EXISTS trg_pentest_no_retest_bypass
      BEFORE UPDATE OF status ON pentest_findings
      WHEN NEW.status = 'closed' AND NEW.retest_passed != 1 BEGIN
        SELECT RAISE(ABORT, 'Cannot close pentest finding without a passing retest');
      END;
  `);

  // Default policy settings for SecOps & Resilience
  const defaults: Array<[string, unknown]> = [
    ['secops_exercise_mode_active', false],
    ['secops_max_targets_per_job', 16],
    ['secops_alert_incident_threshold', 65],
    ['secops_kill_switch_all', false],
    ['secops_lab_mode_only', true],
  ];
  const policyStmt = db.prepare(
    'INSERT OR IGNORE INTO policy_settings (key, value_json, updated_at) VALUES (?, ?, ?)'
  );
  const nowIso = new Date().toISOString();
  for (const [k, v] of defaults) {
    policyStmt.run(k, JSON.stringify(v), nowIso);
  }

  db.prepare('INSERT OR IGNORE INTO schema_migrations (name, applied_at) VALUES (?, ?)').run(
    SECOPS_MIGRATION_NAME,
    nowIso
  );
}
