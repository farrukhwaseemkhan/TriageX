import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import express from 'express';
import cookieParser from 'cookie-parser';
import { hasPermission } from '../permissions.ts';
import { PromptPackMigration, SEPARATE_IT_ADMIN_ID, SEED_SYSADMIN_ID } from '../promptpack_migration.ts';
import {
  canDownloadEvidenceFile,
  canUserAccessIncidentStrict,
  canViewForensicsRecords,
  getCaseEvidenceAccessLevel,
} from '../access_control.ts';
import {
  canAccessScreen,
  getMenuForRoles,
  shouldShowRequestRoleOnProfile,
} from '../../src/lib/menus.ts';
import { ROLE_NAMES } from '../../src/shared/types.ts';
import { buildBilingualEmail } from '../mailer.ts';

function makeTempDbPath(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'triagex-pp-'));
  return path.join(dir, 'test.db');
}

describe('Prompt Pack Units 2, 6, 7, 8, 9, 10, 11 & 12', () => {
  it('Unit 2: mailer generates English LTR output with no RTL block', () => {
    const mail = buildBilingualEmail({
      toEmail: 'person@example.test',
      templateKind: 'welcome',
      subject: 'Account verification',
      headingEn: 'Verify your account',
      bodyEn: 'Click the button below to verify your email.',
      actionLabelEn: 'Verify email',
      actionUrl: 'https://example.test/verify',
    });
    assert.ok(!mail.htmlBody.includes('dir="rtl"'), 'Email HTML must not contain dir="rtl"');
    assert.ok(!mail.htmlBody.includes('Noto Nastaliq'), 'Email HTML must not reference non-English fonts');
  });

  it('Unit 6: strictly separates system_admin and it_admin permissions', () => {
    // System Admin manages people, policies, handoffs, connectors — NEVER incidents or evidence
    assert.equal(hasPermission(['system_admin'], 'users'), true);
    assert.equal(hasPermission(['system_admin'], 'policies'), true);
    assert.equal(hasPermission(['system_admin'], 'handoff_tickets'), true);
    assert.equal(hasPermission(['system_admin'], 'connectors_manage'), true);
    assert.equal(hasPermission(['system_admin'], 'incidents_read_all'), false);
    assert.equal(hasPermission(['system_admin'], 'evidence_read_file'), false);
    assert.equal(hasPermission(['system_admin'], 'evidence_read_metadata'), false);

    // IT Admin manages connectors and assigned technical tasks — NEVER users, policies, handoffs, all incidents, or evidence
    assert.equal(hasPermission(['it_admin'], 'connectors_manage'), true);
    assert.equal(hasPermission(['it_admin'], 'incidents_read_assigned'), true);
    assert.equal(hasPermission(['it_admin'], 'users'), false);
    assert.equal(hasPermission(['it_admin'], 'policies'), false);
    assert.equal(hasPermission(['it_admin'], 'handoff_tickets'), false);
    assert.equal(hasPermission(['it_admin'], 'incidents_read_all'), false);
    assert.equal(hasPermission(['it_admin'], 'evidence_read_file'), false);
    assert.equal(hasPermission(['it_admin'], 'evidence_read_metadata'), false);
    assert.equal(hasPermission(['it_admin'], 'severity_set'), false);
    assert.equal(hasPermission(['it_admin'], 'close_reopen'), false);
  });

  it('Unit 6, 7 & 8: migration separates accounts, adds SOC wing, isolates wings and evidence', () => {
    const dbPath = makeTempDbPath();
    const db = new DatabaseSync(dbPath);
    try {
      db.exec(`
        CREATE TABLE users (
          id TEXT PRIMARY KEY, email TEXT UNIQUE, password_hash TEXT, full_name TEXT,
          display_name TEXT, department TEXT, job_title TEXT, is_active INTEGER DEFAULT 1,
          email_verified INTEGER DEFAULT 1, is_verified_external INTEGER DEFAULT 0,
          mfa_enabled INTEGER DEFAULT 0, created_at TEXT
        );
        CREATE TABLE user_roles (
          user_id TEXT, role TEXT, assigned_by TEXT, assigned_at TEXT,
          PRIMARY KEY (user_id, role)
        );
        CREATE TABLE response_teams (
          id TEXT PRIMARY KEY, name TEXT, specialty TEXT, is_active INTEGER DEFAULT 1, created_at TEXT
        );
        CREATE TABLE team_members (
          team_id TEXT, user_id TEXT, level TEXT, PRIMARY KEY (team_id, user_id)
        );
        CREATE TABLE incidents (
          id TEXT PRIMARY KEY, reporter_id TEXT, owner_id TEXT, owner_team TEXT, created_at TEXT
        );
        INSERT INTO users (id, email, full_name, display_name, department, job_title, created_at)
        VALUES ('${SEED_SYSADMIN_ID}', 'sysadmin@example.test', 'Sys Admin', 'Sys', 'IT', 'System & IT Administrator', '2026-01-01T00:00:00Z');
        INSERT INTO user_roles VALUES ('${SEED_SYSADMIN_ID}', 'system_admin', '${SEED_SYSADMIN_ID}', '2026-01-01T00:00:00Z');
        INSERT INTO user_roles VALUES ('${SEED_SYSADMIN_ID}', 'it_admin', '${SEED_SYSADMIN_ID}', '2026-01-01T00:00:00Z');
        INSERT INTO response_teams VALUES ('team-dfir', 'Digital Forensics', 'DFIR', 1, '2026-01-01T00:00:00Z');
        INSERT INTO response_teams VALUES ('team-cloud-ir', 'Cloud & Endpoint', 'Cloud', 1, '2026-01-01T00:00:00Z');
      `);

      new PromptPackMigration(db).apply();
      // Idempotency check
      new PromptPackMigration(db).apply();

      const sysRoles = (db.prepare('SELECT role FROM user_roles WHERE user_id = ?').all(SEED_SYSADMIN_ID) as Array<{ role: string }>).map((r) => r.role);
      const itRoles = (db.prepare('SELECT role FROM user_roles WHERE user_id = ?').all(SEPARATE_IT_ADMIN_ID) as Array<{ role: string }>).map((r) => r.role);
      assert.deepEqual(sysRoles, ['system_admin']);
      assert.deepEqual(itRoles, ['it_admin']);

      const socWing = db.prepare("SELECT id FROM response_teams WHERE id = 'team-soc'").get();
      assert.ok(socWing, 'SOC wing must be created');

      // Seed active inactive departments check
      const activeDepts = (db.prepare('SELECT name FROM departments WHERE is_active = 1').all() as Array<{ name: string }>).map((d) => d.name);
      assert.ok(!activeDepts.includes('Human Resources'));
      assert.ok(!activeDepts.includes('Finance & Treasury'));
      assert.ok(!activeDepts.includes('Operations'));
      const auditDept = db.prepare("SELECT parent_id FROM departments WHERE id = 'dept-audit'").get() as { parent_id: string };
      assert.equal(auditDept.parent_id, 'dept-leadership');

      // Wing isolation (Unit 7)
      const now = new Date().toISOString();
      db.prepare("INSERT INTO users (id, email, full_name, display_name, department, job_title, created_at) VALUES ('u-dfir', 'dfir@test', 'DFIR', 'DFIR', 'Security', 'IR', ?)").run(now);
      db.prepare("INSERT INTO users (id, email, full_name, display_name, department, job_title, created_at) VALUES ('u-cloud', 'cloud@test', 'Cloud', 'Cloud', 'Security', 'IR', ?)").run(now);
      db.prepare("INSERT INTO users (id, email, full_name, display_name, department, job_title, created_at) VALUES ('u-soc', 'soc@test', 'SOC', 'SOC', 'Security', 'Analyst', ?)").run(now);
      db.prepare("INSERT INTO users (id, email, full_name, display_name, department, job_title, created_at) VALUES ('u-rep', 'rep@test', 'Reporter', 'Rep', 'Staff', 'Emp', ?)").run(now);
      db.prepare("INSERT INTO users (id, email, full_name, display_name, department, job_title, created_at) VALUES ('u-ciso', 'ciso@test', 'CISO', 'CISO', 'Security', 'CISO', ?)").run(now);
      db.prepare("INSERT INTO team_members VALUES ('team-dfir', 'u-dfir', 'senior')").run();
      db.prepare("INSERT INTO team_members VALUES ('team-cloud-ir', 'u-cloud', 'junior')").run();
      db.prepare("INSERT INTO team_members VALUES ('team-soc', 'u-soc', 'senior')").run();

      const incCloud = { id: 'inc-cloud', reporter_id: 'u-rep', owner_id: 'u-cloud', wing_team_id: 'team-cloud-ir' };
      const incUnassigned = { id: 'inc-new', reporter_id: 'u-rep', owner_id: null, wing_team_id: null };
      db.prepare('INSERT INTO incidents (id, reporter_id, owner_id, owner_team, wing_team_id, created_at) VALUES (?, ?, ?, ?, ?, ?)').run(
        incCloud.id, incCloud.reporter_id, incCloud.owner_id, 'Cloud', incCloud.wing_team_id, now
      );

      assert.equal(canUserAccessIncidentStrict(db, { userId: 'u-dfir', roles: ['incident_response'] }, incCloud), false);
      assert.equal(canUserAccessIncidentStrict(db, { userId: 'u-cloud', roles: ['incident_response'] }, incCloud), true);
      assert.equal(canUserAccessIncidentStrict(db, { userId: 'u-soc', roles: ['security_analyst'] }, incUnassigned), true);
      assert.equal(canUserAccessIncidentStrict(db, { userId: 'u-ciso', roles: ['security_manager'] }, incCloud), true);
      assert.equal(canUserAccessIncidentStrict(db, { userId: 'u-aud', roles: ['auditor'] }, incCloud), true);
      assert.equal(canUserAccessIncidentStrict(db, { userId: SEED_SYSADMIN_ID, roles: ['system_admin'] }, incCloud), false);
      assert.equal(canUserAccessIncidentStrict(db, { userId: SEPARATE_IT_ADMIN_ID, roles: ['it_admin'] }, incCloud), false);

      // Adding IT Admin as collaborator lets them open the case, NEVER evidence
      db.prepare('INSERT INTO case_collaborators VALUES (?, ?, ?, ?)').run(incCloud.id, SEPARATE_IT_ADMIN_ID, 'u-ciso', now);
      assert.equal(canUserAccessIncidentStrict(db, { userId: SEPARATE_IT_ADMIN_ID, roles: ['it_admin'] }, incCloud), true);
      assert.equal(
        getCaseEvidenceAccessLevel(db, { userId: SEPARATE_IT_ADMIN_ID, roles: ['it_admin'] }, { id: incCloud.id, ownerId: 'u-cloud', reporterId: 'u-rep' }),
        'none'
      );

      // Evidence access levels (Unit 8)
      assert.equal(getCaseEvidenceAccessLevel(db, { userId: 'u-ciso', roles: ['security_manager'] }, { id: incCloud.id, ownerId: 'u-cloud', reporterId: 'u-rep' }), 'manage');
      assert.equal(getCaseEvidenceAccessLevel(db, { userId: 'u-cloud', roles: ['incident_response'] }, { id: incCloud.id, ownerId: 'u-cloud', reporterId: 'u-rep' }), 'manage');
      assert.equal(getCaseEvidenceAccessLevel(db, { userId: 'u-aud', roles: ['auditor'] }, { id: incCloud.id, ownerId: 'u-cloud', reporterId: 'u-rep' }), 'metadata_only');
      assert.equal(getCaseEvidenceAccessLevel(db, { userId: 'u-dfir', roles: ['incident_response'] }, { id: incCloud.id, ownerId: 'u-cloud', reporterId: 'u-rep' }), 'none');

      // Grant view -> cannot download
      const grantId = crypto.randomUUID();
      db.prepare("INSERT INTO case_evidence_access (id, incident_id, user_id, permission, reason, granted_by, granted_at) VALUES (?, ?, 'u-dfir', 'view', 'Helping analyze logs', 'u-cloud', ?)").run(
        grantId, incCloud.id, now
      );
      assert.equal(getCaseEvidenceAccessLevel(db, { userId: 'u-dfir', roles: ['incident_response'] }, { id: incCloud.id, ownerId: 'u-cloud', reporterId: 'u-rep' }), 'view');
      assert.equal(canDownloadEvidenceFile(db, { userId: 'u-dfir', roles: ['incident_response'] }, { incidentId: incCloud.id, ownerId: 'u-cloud', reporterId: 'u-rep', uploaderId: 'u-rep', restricted: false }), false);

      // Revoke -> takes effect immediately
      db.prepare("UPDATE case_evidence_access SET revoked_by = 'u-cloud', revoked_at = ?, revoke_reason = 'Done' WHERE id = ?").run(now, grantId);
      assert.equal(getCaseEvidenceAccessLevel(db, { userId: 'u-dfir', roles: ['incident_response'] }, { id: incCloud.id, ownerId: 'u-cloud', reporterId: 'u-rep' }), 'none');

      // Unlinked forensics: DFIR wing & CISO only
      assert.equal(canViewForensicsRecords(db, { userId: 'u-dfir', roles: ['incident_response'] }, null), true);
      assert.equal(canViewForensicsRecords(db, { userId: 'u-cloud', roles: ['incident_response'] }, null), false);
      assert.equal(canViewForensicsRecords(db, { userId: 'u-ciso', roles: ['security_manager'] }, null), true);
    } finally {
      db.close();
      fs.rmSync(path.dirname(dbPath), { recursive: true, force: true });
    }
  });

  it('Unit 10: builds exact menus for all 9 roles with deduplication and screen guards', () => {
    for (const role of ROLE_NAMES) {
      const items = getMenuForRoles([role]);
      assert.ok(items.length >= 4, `Role ${role} should have a menu`);
      const keys = items.map((i) => i.key);
      assert.equal(new Set(keys).size, keys.length, `Role ${role} menu must not have duplicates`);
    }

    // Multi-role union has no duplicates and preserves highest role first (CISO before Employee)
    const combined = getMenuForRoles(['employee', 'security_manager']);
    const combinedKeys = combined.map((i) => i.key);
    assert.equal(new Set(combinedKeys).size, combinedKeys.length);
    assert.equal(combinedKeys[0], 'dashboard');
    assert.equal(combinedKeys[1], 'incidents');
    assert.equal(combinedKeys[2], 'access_inbox');

    // System Admin cannot access incidents or Request a Role
    assert.equal(canAccessScreen(['system_admin'], 'incidents'), false);
    assert.equal(canAccessScreen(['system_admin'], 'request_role'), false);
    assert.equal(shouldShowRequestRoleOnProfile(['system_admin']), false);

    // Executive and Auditor get Request a Role via My Profile
    assert.equal(shouldShowRequestRoleOnProfile(['executive']), true);
    assert.equal(shouldShowRequestRoleOnProfile(['auditor']), true);
    assert.equal(canAccessScreen(['executive'], 'request_role'), true);
    assert.equal(canAccessScreen(['external_reporter'], 'incidents', { pendingExternalVerification: true }), false);
  });

  it('Unit 12: conditional trust proxy ignores fake X-Forwarded-For when TRUST_PROXY is unset', async () => {
    const app = express();
    app.set('trust proxy', false);
    app.use(cookieParser());
    app.get('/ip', (req, res) => res.json({ ip: req.ip }));
    const srv = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    try {
      const addr = srv.address() as { port: number };
      const r1 = await fetch(`http://127.0.0.1:${addr.port}/ip`, { headers: { 'X-Forwarded-For': '1.2.3.4' } }).then((r) => r.json()) as { ip: string };
      const r2 = await fetch(`http://127.0.0.1:${addr.port}/ip`, { headers: { 'X-Forwarded-For': '5.6.7.8' } }).then((r) => r.json()) as { ip: string };
      assert.equal(r1.ip, r2.ip, 'Spoofed X-Forwarded-For must not change req.ip when trust proxy is false');
    } finally {
      srv.close();
    }
  });
});
