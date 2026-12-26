import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { describe, it } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { initSecurityOperationsSchema } from '../schema.ts';
import {
  computeMerkleRoot,
  decryptField,
  encryptField,
  registerMasterKey,
  resetKeyRingForTests,
  rotateFieldEnvelope,
} from '../crypto.ts';
import {
  AuditAnchoringService,
  ForensicsEngine,
  JobRiskClassifier,
  MetricsAndRiskService,
  PentestEngine,
  ScopeGuard,
  SignedJobEnvelope,
  SocPipeline,
  VulnerabilityEngine,
} from '../service.ts';

function makeDb() {
  const db = new DatabaseSync(':memory:');
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec(`
    CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT UNIQUE, full_name TEXT, is_active INTEGER DEFAULT 1);
    CREATE TABLE incidents (id TEXT PRIMARY KEY, severity TEXT, status TEXT, created_at TEXT, discovery_time TEXT, triaged_at TEXT, triage_due_at TEXT, closed_at TEXT);
    CREATE TABLE policy_settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_at TEXT, updated_by TEXT);
    CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, actor_id TEXT, actor_type TEXT, action TEXT, target_type TEXT, target_id TEXT, outcome TEXT, reason TEXT, ip_hash TEXT, prev_hash TEXT, entry_hash TEXT);
  `);
  initSecurityOperationsSchema(db);
  db.prepare("INSERT INTO users VALUES ('u1','analyst@indusgrid-demo.example','Analyst',1),('u2','ciso@indusgrid-demo.example','CISO',1)").run();
  return db;
}

describe('securityoperations core engine & security invariants (Prompts 20-27)', () => {
  it('1. Prompt 20: classifies prohibited jobs, enforces ScopeGuard, shell metacharacter ban, and SignedJobEnvelope integrity/replay/expiry', () => {
    const db = makeDb();
    assert.equal(JobRiskClassifier.classify('exploit'), 'prohibited');
    assert.equal(JobRiskClassifier.classify('brute_force'), 'prohibited');
    assert.equal(JobRiskClassifier.classify('log_analysis'), 'passive');
    assert.equal(JobRiskClassifier.classify('tls_check'), 'low');
    assert.equal(JobRiskClassifier.classify('port_service_discovery'), 'medium');

    db.prepare(
      "INSERT INTO secops_scan_profiles (id,name,tool_name,risk_class,allowed_args_json,description,created_at) VALUES ('p1','Safe Headers','http_headers','low','[]','safe','2026-01-01T00:00:00Z')"
    ).run();
    db.prepare(
      "INSERT INTO secops_assets (id,name,asset_type,hostname,ip_address,owner_id,environment,criticality,data_sensitivity,exposure,status,created_at,updated_at) VALUES ('a-ok','Lab App','web_app','lab.example','192.0.2.10','u1','lab',3,'internal','internal','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')"
    ).run();
    db.prepare(
      "INSERT INTO secops_assets (id,name,asset_type,hostname,ip_address,owner_id,environment,criticality,data_sensitivity,exposure,status,created_at,updated_at) VALUES ('a-meta','Cloud Meta','server','meta.example','169.254.169.254','u1','lab',3,'internal','internal','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')"
    ).run();
    db.prepare(
      "INSERT INTO secops_assets (id,name,asset_type,hostname,ip_address,owner_id,environment,criticality,data_sensitivity,exposure,status,created_at,updated_at) VALUES ('a-shell','Bad Host','server','host;rm -rf /','192.0.2.11','u1','lab',3,'internal','internal','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')"
    ).run();
    db.prepare(
      "INSERT INTO secops_authorized_targets (id,asset_id,ownership_proof_type,ownership_proof_ref,authorized_by,valid_from,valid_to,allowed_profiles_json,created_at) VALUES ('t1','a-ok','lab_local','ROE-1','u2','2026-01-01T00:00:00Z','2027-01-01T00:00:00Z','[\"p1\"]','2026-01-01T00:00:00Z')"
    ).run();

    const guard = new ScopeGuard(db);
    assert.equal(guard.validateTarget({ assetId: 'missing', profileId: 'p1', nowIso: '2026-06-01T00:00:00Z' }).ok, false);
    assert.equal(guard.validateTarget({ assetId: 'a-meta', profileId: 'p1', nowIso: '2026-06-01T00:00:00Z' }).ok, false);
    assert.equal(guard.validateTarget({ assetId: 'a-shell', profileId: 'p1', nowIso: '2026-06-01T00:00:00Z' }).ok, false);
    assert.equal(guard.validateTarget({ assetId: 'a-ok', profileId: 'p1', nowIso: '2026-06-01T00:00:00Z' }).ok, true);

    const signer = new SignedJobEnvelope('test-secret-32-bytes-minimum-key!');
    const env = signer.sign({
      jobId: 'j1',
      profileId: 'p1',
      targetAssetIds: ['a-ok'],
      allowedArgs: ['--head-only'],
      expiresAt: '2026-06-01T01:00:00Z',
    });
    assert.equal(signer.verify({ canonicalPayload: env.canonicalPayload, signature: env.signature, expectedSignatureHash: env.signatureHash, nowIso: '2026-06-01T00:30:00Z', usedAt: null }).ok, true);
    // Altered payload rejected
    assert.equal(signer.verify({ canonicalPayload: env.canonicalPayload.replace('a-ok', 'a-evil'), signature: env.signature, expectedSignatureHash: env.signatureHash, nowIso: '2026-06-01T00:30:00Z', usedAt: null }).ok, false);
    // Replayed envelope rejected
    assert.equal(signer.verify({ canonicalPayload: env.canonicalPayload, signature: env.signature, expectedSignatureHash: env.signatureHash, nowIso: '2026-06-01T00:30:00Z', usedAt: '2026-06-01T00:31:00Z' }).ok, false);
    // Expired envelope rejected
    assert.equal(signer.verify({ canonicalPayload: env.canonicalPayload, signature: env.signature, expectedSignatureHash: env.signatureHash, nowIso: '2026-06-01T02:00:00Z', usedAt: null }).ok, false);
  });

  it('2. Prompt 21 & 22: SOC priority/fingerprinting/rule test & vulnerability risk score formula', () => {
    const pCrit = SocPipeline.computeAlertPriority({ severity: 'critical', assetCriticality: 5, intelBoost: 15, confidence: 1, ageHours: 0 });
    const pLow = SocPipeline.computeAlertPriority({ severity: 'low', assetCriticality: 1, intelBoost: 0, confidence: 0.5, ageHours: 48 });
    assert.ok(pCrit > pLow && pCrit <= 100 && pLow >= 0);

    const ruleRes = SocPipeline.testRule({
      definition: { matchEventType: 'vpn_auth_failed' },
      mustMatch: [{ eventType: 'vpn_auth_failed', host: 'gw' }],
      mustNotMatch: [{ eventType: 'vpn_auth_ok', host: 'gw' }],
    });
    assert.equal(ruleRes.passed, true);

    const scoreHigh = VulnerabilityEngine.computeRiskScore({ cvssScore: 9.8, epssScore: 0.9, knownExploited: true, assetCriticality: 5, internetFacing: true, hasCompensatingControl: false });
    const scoreMitigated = VulnerabilityEngine.computeRiskScore({ cvssScore: 7.0, epssScore: 0.1, knownExploited: false, assetCriticality: 2, internetFacing: false, hasCompensatingControl: true });
    assert.equal(scoreHigh, 100);
    assert.ok(scoreMitigated < 50);
    assert.equal(VulnerabilityEngine.slaDaysForRisk(scoreHigh), 7);
  });

  it('3. Prompt 23 & 24: Forensics defanging/timeline offset/legal hold & Pentest CVSS/retest trigger', () => {
    const db = makeDb();
    const extracted = ForensicsEngine.extractIndicators('Hit https://evil.example/a from 198.51.100.7 with ' + 'c'.repeat(64));
    assert.ok(extracted.some((e) => e.defanged.startsWith('hxxps://')));
    assert.ok(extracted.some((e) => e.defanged === '198[.]51[.]100[.]7'));

    const k1 = ForensicsEngine.buildTimelineSortKey('2026-01-01T10:00:00Z', 0, 'b');
    const k2 = ForensicsEngine.buildTimelineSortKey('2026-01-01T10:00:05Z', -10, 'a');
    assert.ok(k2 < k1);

    db.prepare("INSERT INTO forensics_cases VALUES ('fc1','DF-1',NULL,'Test Case','Scope details here','open',1,'u1','2026-01-01T00:00:00Z',NULL,1)").run();
    assert.throws(() => db.prepare("DELETE FROM forensics_cases WHERE id='fc1'").run());

    assert.equal(PentestEngine.canTransition('planned', 'in_progress'), false);
    assert.equal(PentestEngine.canTransition('approved', 'in_progress'), true);
    assert.equal(PentestEngine.scoreFromCvssVector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H').severity, 'critical');

    db.prepare("INSERT INTO secops_assets (id,name,asset_type,hostname,ip_address,owner_id,environment,criticality,data_sensitivity,exposure,status,created_at,updated_at) VALUES ('pa1','Target','web_app','t.example','192.0.2.5','u1','lab',3,'internal','internal','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')").run();
    db.prepare("INSERT INTO pentest_engagements (id,name,engagement_type,purpose,status,window_start,window_end,allowed_techniques,forbidden_techniques,emergency_stop_contact,created_by,created_at,updated_at) VALUES ('pe1','Eng 1','internal','Verify auth controls','in_progress','2026-01-01T00:00:00Z','2026-01-02T00:00:00Z','manual','no dos','CISO','u1','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')").run();
    db.prepare("INSERT INTO pentest_findings (id,engagement_id,asset_id,title,cwe_ref,cvss_vector,cvss_score,severity,description,recommendation,repro_encrypted_json,status,retest_passed,created_by,created_at,updated_at) VALUES ('pf1','pe1','pa1','Test Finding','CWE-79','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N',7.5,'high','desc','fix','{}','open',0,'u1','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')").run();
    assert.throws(() => db.prepare("UPDATE pentest_findings SET status='closed' WHERE id='pf1'").run());
  });

  it('4. Prompt 26: Field-level AES-256-GCM AAD binding, tamper detection, key rotation & Merkle anchor tamper detection', () => {
    resetKeyRingForTests('k1', crypto.randomBytes(32));
    const env = encryptField('Confidential reproduction steps', { table: 'pentest_findings', rowId: 'row-1', column: 'repro' });
    assert.equal(decryptField(env, { table: 'pentest_findings', rowId: 'row-1', column: 'repro' }), 'Confidential reproduction steps');
    // Wrong row binding fails
    assert.throws(() => decryptField(env, { table: 'pentest_findings', rowId: 'row-2', column: 'repro' }));
    // Tampered ciphertext fails
    assert.throws(() => decryptField({ ...env, ciphertext: Buffer.from('tampered').toString('base64') }, { table: 'pentest_findings', rowId: 'row-1', column: 'repro' }));
    // Key rotation re-wraps without losing plaintext
    registerMasterKey('k2', crypto.randomBytes(32));
    const rotated = rotateFieldEnvelope(env, { table: 'pentest_findings', rowId: 'row-1', column: 'repro' }, 'k2');
    assert.equal(rotated.keyId, 'k2');
    assert.equal(decryptField(rotated, { table: 'pentest_findings', rowId: 'row-1', column: 'repro' }), 'Confidential reproduction steps');

    const db = makeDb();
    const h1 = '1'.repeat(64);
    const h2 = '2'.repeat(64);
    db.prepare("INSERT INTO audit_log (at,actor_id,actor_type,action,target_type,target_id,outcome,prev_hash,entry_hash) VALUES ('2026-01-01T00:00:00Z','u1','user','test','t','1','success','0000',?)").run(h1);
    db.prepare("INSERT INTO audit_log (at,actor_id,actor_type,action,target_type,target_id,outcome,prev_hash,entry_hash) VALUES ('2026-01-01T00:01:00Z','u1','user','test','t','2','success',?,?)").run(h1, h2);
    const svc = new AuditAnchoringService(db);
    const anchor = svc.createAnchor('u1');
    assert.equal(anchor.merkleRoot, computeMerkleRoot([h1, h2]));
    assert.equal(svc.verifyAnchors().valid, true);
    // Append-only anchor table blocks delete/update
    assert.throws(() => db.prepare('DELETE FROM audit_anchors').run());
    // Direct tamper of audit_log detected by anchor verification
    db.prepare('UPDATE audit_log SET entry_hash = ? WHERE id = 2').run('9'.repeat(64));
    assert.equal(svc.verifyAnchors().valid, false);
  });

  it('5. Prompt 25 & 27: Metrics percentile calculation & Exercise Mode strictly isolated from live tables', () => {
    const db = makeDb();
    assert.equal(MetricsAndRiskService.percentile([10, 20, 30, 40, 100], 50), 30);
    assert.equal(MetricsAndRiskService.percentile([10, 20, 30, 40, 100], 90), 100);
    assert.equal(MetricsAndRiskService.percentile([], 50), null);

    db.prepare("INSERT INTO exercise_runs VALUES ('ex1','Tabletop Phish Drill','phishing_campaign','active','u2','2026-01-01T00:00:00Z',NULL,NULL,1)").run();
    assert.throws(() => db.prepare("INSERT INTO exercise_runs VALUES ('ex2','Bad Non-Exercise','phishing_campaign','active','u2','2026-01-01T00:00:00Z',NULL,NULL,0)").run());
    const snap = new MetricsAndRiskService(db).computeSnapshot();
    assert.equal(snap.sampleSizes.incidents, 0);
  });
});
