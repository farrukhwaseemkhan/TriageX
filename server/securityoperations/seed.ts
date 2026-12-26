import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { encryptField, getActiveKeyId } from './crypto.ts';
import { ForensicsEngine, PentestEngine, SocPipeline, VulnerabilityEngine } from './service.ts';

export function seedSecurityOperationsIfEmpty(db: DatabaseSync): void {
  const isProduction = process.env.NODE_ENV === 'production';
  const now = new Date();
  const isoOffset = (mins: number) => new Date(now.getTime() + mins * 60_000).toISOString();

  // Key metadata & safe allow-listed scan profiles (reference data, zero sample records)
  db.prepare(
    `INSERT OR IGNORE INTO crypto_key_metadata (key_id, purpose, version, status, created_at)
     VALUES (?, 'field_envelope_kek', 1, 'active', ?)`
  ).run(getActiveKeyId(), isoOffset(-43200));

  const referenceProfiles = [
    ['prof-safe-headers', 'HTTP Security Headers Check', 'http_headers', 'low', '["--head-only","--timeout=10"]', 'Checks HSTS, CSP, and framing headers without active fuzzing.'],
    ['prof-safe-tls', 'TLS Certificate & Cipher Check', 'tls_cert', 'low', '["--verify-chain","--timeout=10"]', 'Validates certificate expiry and negotiated TLS version.'],
    ['prof-safe-connect', 'Safe Connect Port & Service Discovery', 'nmap_safe', 'medium', '["-sT","-sV","--top-ports=100","--script=default,safe"]', 'Allow-listed TCP connect scan with safe version detection only.'],
    ['prof-yara-static', 'Static YARA Metadata Triage', 'yara_static', 'passive', '["--static-only","--no-exec"]', 'Passive metadata and YARA matching; never executes artefacts.'],
  ] as const;
  const refProfStmt = db.prepare(
    `INSERT OR IGNORE INTO secops_scan_profiles (id, name, tool_name, risk_class, allowed_args_json, description, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  );
  for (const p of referenceProfiles) {
    refProfStmt.run(p[0], p[1], p[2], p[3], p[4], p[5], isoOffset(-10000));
  }

  if (isProduction) return;

  const existing = Number((db.prepare('SELECT COUNT(*) as c FROM secops_assets').get() as { c: number }).c);
  if (existing > 0) return;

  const users = db.prepare('SELECT id, email FROM users').all() as Array<{ id: string; email: string }>;
  const byEmail = (prefix: string) => users.find((u) => u.email.startsWith(prefix))?.id ?? users[0]?.id;
  const cisoId = byEmail('tariq.mahmood') ?? users[0]?.id;
  const analystId = byEmail('ayesha.tariq') ?? users[0]?.id;
  const irId = byEmail('bilal.ahmed') ?? users[0]?.id;
  const itId = byEmail('kamran.qureshi') ?? users[0]?.id;
  const firstInc = db.prepare('SELECT id FROM incidents ORDER BY created_at DESC LIMIT 1').get() as { id: string } | undefined;

  if (!cisoId || !analystId) return;

  // Sample authorized lab assets
  const assets = [
    ['asset-gw-01', 'Lab Edge Gateway', 'network_device', 'gw-lab.indusgrid-demo.example', '192.0.2.10', itId, 'lab', 5, 'internal', 'internet_facing'],
    ['asset-portal-01', 'Staff Portal (Lab Mirror)', 'web_app', 'portal-lab.indusgrid-demo.example', '198.51.100.20', itId, 'lab', 4, 'confidential', 'internet_facing'],
    ['asset-siem-01', 'SOC Collector Node', 'server', 'collector-lab.indusgrid-demo.example', '127.0.0.1', analystId, 'lab', 5, 'restricted', 'internal'],
    ['asset-db-01', 'Telemetry Archive DB', 'database', 'archive-db-lab.indusgrid-demo.example', '203.0.113.45', itId, 'staging', 4, 'confidential', 'internal'],
  ] as const;

  const assetStmt = db.prepare(
    `INSERT INTO secops_assets (id, name, asset_type, hostname, ip_address, owner_id, environment, criticality, data_sensitivity, exposure, tags_json, status, is_sample, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '["sample","lab"]', 'active', 1, ?, ?)`
  );
  const authStmt = db.prepare(
    `INSERT INTO secops_authorized_targets (id, asset_id, ownership_proof_type, ownership_proof_ref, authorized_by, valid_from, valid_to, allowed_profiles_json, created_at)
     VALUES (?, ?, 'lab_local', 'ROE-LAB-2026-001 (Synthetic Lab)', ?, ?, ?, '["prof-safe-headers","prof-safe-tls","prof-safe-connect"]', ?)`
  );
  for (const a of assets) {
    assetStmt.run(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], isoOffset(-10000), isoOffset(-100));
    authStmt.run(`auth-${a[0]}`, a[0], cisoId, isoOffset(-10000), isoOffset(129600), isoOffset(-10000));
  }

  // Safe allow-listed scan profiles
  const profiles = [
    ['prof-safe-headers', 'HTTP Security Headers Check', 'http_headers', 'low', '["--head-only","--timeout=10"]', 'Checks HSTS, CSP, and framing headers without active fuzzing.'],
    ['prof-safe-tls', 'TLS Certificate & Cipher Check', 'tls_cert', 'low', '["--verify-chain","--timeout=10"]', 'Validates certificate expiry and negotiated TLS version.'],
    ['prof-safe-connect', 'Safe Connect Port & Service Discovery', 'nmap_safe', 'medium', '["-sT","-sV","--top-ports=100","--script=default,safe"]', 'Allow-listed TCP connect scan with safe version detection only.'],
    ['prof-yara-static', 'Static YARA Metadata Triage', 'yara_static', 'passive', '["--static-only","--no-exec"]', 'Passive metadata and YARA matching; never executes artefacts.'],
  ] as const;
  const profStmt = db.prepare(
    `INSERT OR IGNORE INTO secops_scan_profiles (id, name, tool_name, risk_class, allowed_args_json, description, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  );
  for (const p of profiles) {
    profStmt.run(p[0], p[1], p[2], p[3], p[4], p[5], isoOffset(-10000));
  }

  // Sample detection rules
  const ruleStmt = db.prepare(
    `INSERT OR IGNORE INTO soc_detection_rules (id, rule_key, name, version, attack_tactic, attack_technique, severity, confidence, definition_json, test_cases_json, last_test_passed, status, owner_id, approved_by, true_positive_count, false_positive_count, created_at, updated_at)
     VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?, 1, 'active', ?, ?, ?, ?, ?, ?)`
  );
  ruleStmt.run(
    'rule-brute-vpn',
    'SOC-001',
    'Repeated VPN Auth Failures',
    'Credential Access',
    'T1110',
    'high',
    0.85,
    JSON.stringify({ matchEventType: 'vpn_auth_failed', threshold: 5, windowMinutes: 10 }),
    JSON.stringify({ mustMatch: [{ eventType: 'vpn_auth_failed', host: 'gw-lab' }], mustNotMatch: [{ eventType: 'vpn_auth_ok', host: 'gw-lab' }] }),
    analystId,
    cisoId,
    14,
    2,
    isoOffset(-8000),
    isoOffset(-200)
  );
  ruleStmt.run(
    'rule-impossible-travel',
    'SOC-002',
    'Impossible Travel Sign-In Pattern',
    'Initial Access',
    'T1078',
    'critical',
    0.78,
    JSON.stringify({ matchEventType: 'impossible_travel', windowMinutes: 30 }),
    JSON.stringify({ mustMatch: [{ eventType: 'impossible_travel', host: 'portal-lab' }], mustNotMatch: [{ eventType: 'vpn_auth_ok', host: 'portal-lab' }] }),
    analystId,
    cisoId,
    6,
    1,
    isoOffset(-8000),
    isoOffset(-200)
  );
  ruleStmt.run(
    'rule-port-probe',
    'SOC-003',
    'Inbound Service Probe Burst',
    'Reconnaissance',
    'T1595',
    'medium',
    0.7,
    JSON.stringify({ matchEventType: 'port_probe', threshold: 10 }),
    JSON.stringify({ mustMatch: [{ eventType: 'port_probe', host: 'gw-lab' }], mustNotMatch: [{ eventType: 'dns_ok', host: 'gw-lab' }] }),
    analystId,
    cisoId,
    3,
    4,
    isoOffset(-8000),
    isoOffset(-200)
  );

  // Sample SOC alerts
  const alertStmt = db.prepare(
    `INSERT OR IGNORE INTO soc_alerts (id, rule_id, title, fingerprint, correlation_group_id, priority, severity, status, host, user_name, indicator, attack_tactic, occurrence_count, planned_activity, planned_ref, incident_id, first_seen, last_seen, is_sample)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`
  );
  alertStmt.run(
    'alert-001',
    'rule-impossible-travel',
    'Impossible travel detected on portal-lab (sample)',
    SocPipeline.buildFingerprint('auth', 'impossible_travel', 'portal-lab', '198.51.100.77'),
    'corr-auth-01',
    SocPipeline.computeAlertPriority({ severity: 'critical', assetCriticality: 4, intelBoost: 12, confidence: 0.85, ageHours: 1 }),
    'critical',
    'new',
    'portal-lab.indusgrid-demo.example',
    'zoya.malik',
    '198.51.100.77',
    'Initial Access',
    3,
    0,
    null,
    firstInc?.id ?? null,
    isoOffset(-95),
    isoOffset(-22)
  );
  alertStmt.run(
    'alert-002',
    'rule-brute-vpn',
    'Repeated VPN authentication failures from RFC 5737 test IP',
    SocPipeline.buildFingerprint('firewall', 'vpn_auth_failed', 'gw-lab', '203.0.113.90'),
    'corr-auth-01',
    SocPipeline.computeAlertPriority({ severity: 'high', assetCriticality: 5, intelBoost: 8, confidence: 0.85, ageHours: 2 }),
    'high',
    'triaged',
    'gw-lab.indusgrid-demo.example',
    'unknown',
    '203.0.113.90',
    'Credential Access',
    18,
    0,
    null,
    null,
    isoOffset(-180),
    isoOffset(-40)
  );
  alertStmt.run(
    'alert-003',
    'rule-port-probe',
    'Authorized lab scan traffic flagged (planned test)',
    SocPipeline.buildFingerprint('siem', 'port_probe', 'gw-lab', '192.0.2.10'),
    null,
    SocPipeline.computeAlertPriority({ severity: 'medium', assetCriticality: 5, intelBoost: 0, confidence: 0.7, ageHours: 4 }),
    'medium',
    'benign',
    'gw-lab.indusgrid-demo.example',
    null,
    '192.0.2.10',
    'Reconnaissance',
    12,
    1,
    'PT-LAB-2026-01',
    null,
    isoOffset(-240),
    isoOffset(-120)
  );

  // Sample on-call roster & handover
  db.prepare(
    `INSERT OR IGNORE INTO soc_on_call_roster (id, analyst_id, shift_label, starts_at, ends_at, is_primary)
     VALUES ('oncall-01', ?, 'Day Shift (PKT)', ?, ?, 1)`
  ).run(analystId, isoOffset(-240), isoOffset(240));
  db.prepare(
    `INSERT OR IGNORE INTO soc_shift_handovers (id, author_id, shift_label, summary, open_critical_count, created_at)
     VALUES ('handover-01', ?, 'Previous Night Shift', 'Monitoring impossible travel alert on portal-lab mirror and verifying lab scan deconfliction tag.', 1, ?)`
  ).run(irId ?? analystId, isoOffset(-240));

  // Sample vulnerability catalog, observations & findings
  db.prepare(
    `INSERT OR IGNORE INTO vuln_catalog (cve_id, title, cvss_score, epss_score, known_exploited, affected_product, source)
     VALUES
       ('CVE-2024-0001', 'Outdated TLS Cipher Suite Negotiation (Sample)', 7.5, 0.34, 0, 'OpenSSL 3.0.x (Sample)', 'sample_nvd_kev'),
       ('CVE-2024-0042', 'Reverse Proxy Path Traversal Exposure (Sample)', 9.1, 0.82, 1, 'EdgeGateway 2.4 (Sample)', 'sample_nvd_kev')`
  ).run();

  db.prepare(
    `INSERT OR IGNORE INTO vuln_service_observations (id, asset_id, port, protocol, state, service_name, product, version, tls_status, change_type, first_seen, last_seen, is_sample)
     VALUES
       ('obs-01', 'asset-gw-01', 443, 'tcp', 'open', 'https', 'EdgeGateway', '2.4.1', 'tls1.2_legacy_cipher', 'version_change', ?, ?, 1),
       ('obs-02', 'asset-portal-01', 443, 'tcp', 'open', 'https', 'OpenSSL', '3.0.7', 'ok', 'baseline', ?, ?, 1)`
  ).run(isoOffset(-5000), isoOffset(-60), isoOffset(-5000), isoOffset(-60));

  const r1 = VulnerabilityEngine.computeRiskScore({
    cvssScore: 9.1,
    epssScore: 0.82,
    knownExploited: true,
    assetCriticality: 5,
    internetFacing: true,
    hasCompensatingControl: false,
  });
  const r2 = VulnerabilityEngine.computeRiskScore({
    cvssScore: 7.5,
    epssScore: 0.34,
    knownExploited: false,
    assetCriticality: 4,
    internetFacing: true,
    hasCompensatingControl: true,
  });
  db.prepare(
    `INSERT OR IGNORE INTO vuln_findings (id, asset_id, port, cve_id, confidence, status, risk_score, compensating_control_note, owner_id, due_at, is_sample, created_at, updated_at)
     VALUES
       ('vf-01', 'asset-gw-01', 443, 'CVE-2024-0042', 'high', 'in_remediation', ?, NULL, ?, ?, 1, ?, ?),
       ('vf-02', 'asset-portal-01', 443, 'CVE-2024-0001', 'medium', 'confirmed', ?, 'WAF blocks legacy renegotiation', ?, ?, 1, ?, ?)`
  ).run(r1, itId, isoOffset(7 * 1440), isoOffset(-3000), isoOffset(-120), r2, itId, isoOffset(30 * 1440), isoOffset(-2000), isoOffset(-120));

  // Sample Digital Forensics Case
  db.prepare(
    `INSERT OR IGNORE INTO forensics_cases (id, case_code, incident_id, title, scope, status, legal_hold, lead_examiner_id, opened_at, is_sample)
     VALUES ('fc-01', 'DF-2026-0001', ?, 'Suspicious Portal Auth Log Review (Sample)', 'Timeline reconstruction of synthetic portal authentication logs and email headers.', 'analysing', 1, ?, ?, 1)`
  ).run(firstInc?.id ?? null, irId ?? analystId, isoOffset(-1440));
  const sampleHash = 'a'.repeat(64);
  db.prepare(
    `INSERT OR IGNORE INTO forensics_acquisitions (id, case_id, source_description, method, tool_name, tool_version, acquired_by, acquired_at, hash_before, hash_after, write_blocker_used, integrity_status, notes)
     VALUES ('facq-01', 'fc-01', 'portal-lab auth log export (synthetic)', 'logical_export', 'LogSnapshot', '1.2', ?, ?, ?, ?, 1, 'verified', 'Read-only working copy created.')`
  ).run(irId ?? analystId, isoOffset(-1400), sampleHash, sampleHash);
  db.prepare(
    `INSERT OR IGNORE INTO forensics_timeline_events (id, case_id, event_time_utc, source_timezone, clock_offset_seconds, sort_key, source_type, host, actor, summary, attack_technique, created_at)
     VALUES
       ('ftl-01', 'fc-01', ?, 'Asia/Karachi', 0, ?, 'auth', 'portal-lab', 'zoya.malik', 'Synthetic failed MFA prompt logged from test range.', 'T1078', ?),
       ('ftl-02', 'fc-01', ?, 'UTC', -12, ?, 'email_header', 'mail-gw-lab', 'external', 'Suspicious sign-in lure email header observed (defanged).', 'T1566', ?)`
  ).run(
    isoOffset(-120),
    ForensicsEngine.buildTimelineSortKey(isoOffset(-120), 0, 'ftl-01'),
    isoOffset(-115),
    isoOffset(-135),
    ForensicsEngine.buildTimelineSortKey(isoOffset(-135), -12, 'ftl-02'),
    isoOffset(-115)
  );
  for (const ind of ForensicsEngine.extractIndicators('Check 198.51.100.77 and https://phish-demo.example/login plus hash ' + 'b'.repeat(64))) {
    db.prepare(
      `INSERT INTO forensics_indicators (id, case_id, indicator_type, defanged_value, first_seen, reputation_note, created_at)
       VALUES (?, 'fc-01', ?, ?, ?, 'Synthetic sample indicator', ?)`
    ).run(crypto.randomUUID(), ind.type, ind.defanged, isoOffset(-120), isoOffset(-115));
  }

  // Sample Penetration-Test Engagement
  const ptId = 'pt-01';
  db.prepare(
    `INSERT OR IGNORE INTO pentest_engagements (id, name, engagement_type, purpose, status, window_start, window_end, allowed_techniques, forbidden_techniques, emergency_stop_contact, source_ips_json, created_by, approved_by, approved_at, is_sample, created_at, updated_at)
     VALUES (?, 'Q4 Lab Portal Authorization Review (Sample)', 'internal', 'Verify authentication controls and header hardening on the synthetic lab mirror.', 'in_progress', ?, ?, 'Manual auth testing, header checks, non-destructive validation', 'No DoS, no exploitation payloads, no phishing, no production hosts', 'CISO On-Call (Simulated)', '["192.0.2.10"]', ?, ?, ?, 1, ?, ?)`
  ).run(ptId, isoOffset(-720), isoOffset(2880), analystId, cisoId, isoOffset(-800), isoOffset(-1500), isoOffset(-700));
  db.prepare(
    `INSERT OR IGNORE INTO pentest_scope_items (id, engagement_id, asset_id, notes) VALUES ('pts-01', ?, 'asset-portal-01', 'Lab mirror only')`
  ).run(ptId);
  const cvss = PentestEngine.scoreFromCvssVector('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N');
  const pfId = 'pf-01';
  const encRepro = encryptField(
    'Synthetic note: reproduction steps stored encrypted with row-bound associated data.',
    { table: 'pentest_findings', rowId: pfId, column: 'repro_encrypted_json' }
  );
  db.prepare(
    `INSERT OR IGNORE INTO pentest_findings (id, engagement_id, asset_id, title, cwe_ref, cvss_vector, cvss_score, severity, description, recommendation, repro_encrypted_json, status, retest_passed, created_by, is_sample, created_at, updated_at)
     VALUES (?, ?, 'asset-portal-01', 'Missing Strict CSP Header on Legacy Endpoint (Sample)', 'CWE-693', 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N', ?, ?, 'Legacy preview route omits Content-Security-Policy directive.', 'Apply centralized CSP middleware with nonce support.', ?, 'in_remediation', 0, ?, 1, ?, ?)`
  ).run(pfId, ptId, cvss.score, cvss.severity, JSON.stringify(encRepro), analystId, isoOffset(-500), isoOffset(-200));

  // Sample Risk Register
  const riskStmt = db.prepare(
    `INSERT OR IGNORE INTO risk_register (id, statement, affected_assets, threat, vulnerability, likelihood, impact, inherent_score, residual_score, treatment, status, owner_id, review_date, nist_function, is_sample, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`
  );
  riskStmt.run('risk-01', 'Unpatched edge gateway firmware could allow unauthorized ingress (Sample)', 'Lab Edge Gateway', 'External attacker', 'CVE-2024-0042', 4, 5, 20, 12, 'reduce', 'open', itId, isoOffset(14 * 1440), 'Protect', isoOffset(-5000), isoOffset(-200));
  riskStmt.run('risk-02', 'Credential stuffing against staff portal mirror without step-up MFA (Sample)', 'Staff Portal (Lab Mirror)', 'Automated credential spray', 'Weak password reuse', 3, 4, 12, 6, 'reduce', 'monitoring', cisoId, isoOffset(30 * 1440), 'Protect', isoOffset(-5000), isoOffset(-200));
  riskStmt.run('risk-03', 'Audit log tampering risk mitigated via Merkle anchoring (Sample)', 'Central Ledger', 'Insider modification', 'Unanchored database rows', 2, 5, 10, 4, 'reduce', 'mitigated', cisoId, isoOffset(60 * 1440), 'Detect', isoOffset(-5000), isoOffset(-200));
}
