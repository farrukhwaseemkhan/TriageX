import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { PROJECT_ROOT } from '../security.ts';

const HARNESS = `
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import cookieParser from 'cookie-parser';
import express from 'express';
const { db, flushDatabaseWal } = await import(${JSON.stringify(path.join(PROJECT_ROOT, 'server', 'db.ts'))});
const { createApiRouter } = await import(${JSON.stringify(path.join(PROJECT_ROOT, 'server', 'routes.ts'))});
const { EVIDENCE_DIR, hashPassword, sha256Hex } = await import(${JSON.stringify(path.join(PROJECT_ROOT, 'server', 'security.ts'))});

if (process.env.SEED_FIXTURES === '1') {
  const now = new Date().toISOString();
  const future = new Date(Date.now() + 86_400_000).toISOString();
  const stepUp = new Date(Date.now() + 30 * 60_000).toISOString();

  // Disable strict grant enforcement temporarily for test fixtures only
  db.prepare("UPDATE _gov_config SET value = '0' WHERE key = 'enforce_grants'").run();

  const makeSession = (userId) => {
    const token = 'tok_' + crypto.randomBytes(24).toString('hex');
    db.prepare(
      'INSERT INTO sessions (id, token_hash, user_id, ip_hash, user_agent, device_label, mfa_verified, step_up_until, last_active_at, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)'
    ).run(crypto.randomUUID(), sha256Hex(token), userId, 'testip', 'test-agent', 'test', stepUp, now, future, now);
    return token;
  };

  // Seed roles users (reuse seeded demo IDs where present, plus DFIR responder & Cloud responder)
  const ensureUser = (id, email, fullName, roles, opts = {}) => {
    const existing = db.prepare('SELECT id FROM users WHERE id = ?').get(id);
    if (!existing) {
      db.prepare(
        'INSERT INTO users (id, email, password_hash, full_name, display_name, department, job_title, is_active, email_verified, is_verified_external, mfa_enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, ?, 0, ?)'
      ).run(
        id,
        email,
        opts.password ? hashPassword(opts.password) : null,
        fullName,
        fullName,
        opts.department || 'Security',
        opts.jobTitle || 'Staff',
        opts.verifiedExternal ? 1 : 0,
        now
      );
      for (const r of roles) {
        db.prepare('INSERT OR IGNORE INTO user_roles (user_id, role, assigned_by, assigned_at) VALUES (?, ?, ?, ?)').run(id, r, id, now);
      }
    }
    return makeSession(id);
  };

  const tokens = {
    system_admin: ensureUser('11111111-1111-4111-8111-111111111101', 'sysadmin@indusgrid-demo.example', 'Sys Admin', ['system_admin']),
    it_admin: ensureUser('11111111-1111-4111-8111-111111111112', 'itadmin@indusgrid-demo.example', 'IT Admin', ['it_admin']),
    security_manager: ensureUser('11111111-1111-4111-8111-111111111105', 'tariq.mahmood@indusgrid-demo.example', 'CISO', ['security_manager']),
    security_analyst: ensureUser('11111111-1111-4111-8111-111111111102', 'ayesha.tariq@indusgrid-demo.example', 'Analyst', ['security_analyst']),
    ir_cloud: ensureUser('22222222-2222-4222-8222-222222222201', 'cloud.ir@rbac.test', 'Cloud IR', ['incident_response'], { department: 'Information Security Governance' }),
    ir_dfir: ensureUser('22222222-2222-4222-8222-222222222202', 'dfir.ir@rbac.test', 'DFIR IR', ['incident_response'], { department: 'Information Security Governance' }),
    employee: ensureUser('11111111-1111-4111-8111-111111111108', 'hamza.siddiqui@indusgrid-demo.example', 'Employee', ['employee']),
    ext_verified: ensureUser('11111111-1111-4111-8111-111111111110', 'usman.raza@vendor-partner.example', 'Verified Ext', ['external_reporter'], { verifiedExternal: true }),
    ext_unverified: ensureUser('11111111-1111-4111-8111-111111111111', 'mehreen.abbas@supplier-demo.example', 'Unverified Ext', ['external_reporter'], { verifiedExternal: false }),
    auditor: ensureUser('11111111-1111-4111-8111-111111111107', 'nadia.rehman@indusgrid-demo.example', 'Auditor', ['auditor']),
    executive: ensureUser('11111111-1111-4111-8111-111111111106', 'kamran.qureshi@indusgrid-demo.example', 'Executive', ['executive']),
  };

  // Wing memberships (keeps governance team_members triggers intact)
  db.prepare("DELETE FROM wing_memberships WHERE user_id IN ('22222222-2222-4222-8222-222222222201','22222222-2222-4222-8222-222222222202')").run();
  db.prepare("INSERT INTO wing_memberships (user_id, team_id, level, assigned_by, assigned_at) VALUES ('22222222-2222-4222-8222-222222222201', 'team-cloud-ir', 'senior', '11111111-1111-4111-8111-111111111105', ?)").run(now);
  db.prepare("INSERT INTO wing_memberships (user_id, team_id, level, assigned_by, assigned_at) VALUES ('22222222-2222-4222-8222-222222222202', 'team-dfir', 'senior', '11111111-1111-4111-8111-111111111105', ?)").run(now);

  // Seed a Cloud-wing incident owned by ir_cloud (Case Lead) with confidential flag + evidence file
  const incidentId = '33333333-3333-4333-8333-333333333301';
  const evidenceId = '44444444-4444-4444-8444-444444444401';
  const fileBytes = Buffer.from('Top secret cloud forensic packet capture text for RBAC test.');
  const storageName = '44444444-4444-4444-8444-444444444401.txt';
  fs.mkdirSync(EVIDENCE_DIR, { recursive: true });
  fs.writeFileSync(path.join(EVIDENCE_DIR, storageName), fileBytes);

  db.prepare(
    \`INSERT INTO incidents (
      id, display_id, title, description, category, severity, status, affected_asset,
      discovery_time, source_type, reporter_id, is_confidential, owner_id, owner_team,
      wing_team_id, triage_due_at, triaged_at, row_version, created_at
    ) VALUES (?, 'INC-RBAC-0001', 'Cloud bastion intrusion sample case', 'Unauthorized key usage detected on cloud bastion host during scheduled review.', 'unauthorized_access', 'high', 'investigating', 'CLOUD-BASTION-01', ?, 'siem', '11111111-1111-4111-8111-111111111108', 1, '22222222-2222-4222-8222-222222222201', 'Cloud & Endpoint', 'team-cloud-ir', ?, ?, 1, ?)\`
  ).run(incidentId, now, future, now, now);

  db.prepare(
    \`INSERT INTO evidence (id, incident_id, storage_name, original_name, mime, size_bytes, sha256, uploader_id, uploaded_at, restricted)
     VALUES (?, ?, ?, 'cloud-bastion-log.txt', 'text/plain', ?, ?, '11111111-1111-4111-8111-111111111108', ?, 0)\`
  ).run(evidenceId, incidentId, storageName, fileBytes.length, sha256Hex(fileBytes), now);

  // Seed one linked and one unlinked forensics case
  const linkedCaseId = '55555555-5555-4555-8555-555555555501';
  const unlinkedCaseId = '55555555-5555-4555-8555-555555555502';
  db.prepare(
    \`INSERT INTO forensics_cases (id, case_code, incident_id, title, scope, status, legal_hold, lead_examiner_id, opened_at, is_sample)
     VALUES (?, 'DFIR-LINKED-01', ?, 'Linked cloud forensics', 'Attached to Cloud bastion incident', 'open', 0, '22222222-2222-4222-8222-222222222201', ?, 0)\`
  ).run(linkedCaseId, incidentId, now);
  db.prepare(
    \`INSERT INTO forensics_cases (id, case_code, incident_id, title, scope, status, legal_hold, lead_examiner_id, opened_at, is_sample)
     VALUES (?, 'DFIR-UNLINKED-01', NULL, 'Unlinked standalone forensics', 'DFIR wing and CISO only investigation', 'open', 0, '22222222-2222-4222-8222-222222222202', ?, 0)\`
  ).run(unlinkedCaseId, now);

  // Re-enable strict grant enforcement
  db.prepare("UPDATE _gov_config SET value = '1' WHERE key = 'enforce_grants'").run();
  flushDatabaseWal();

  globalThis.__RBAC_META__ = { tokens, incidentId, evidenceId, linkedCaseId, unlinkedCaseId };
}

const app = express();
app.use(cookieParser());
app.use(express.json({ limit: '1mb' }));
app.use('/api', createApiRouter());

const srv = app.listen(0, '127.0.0.1', () => {
  process.stdout.write(JSON.stringify({ port: srv.address().port, meta: globalThis.__RBAC_META__ || null }) + '\\n');
});
process.on('SIGTERM', () => srv.close(() => { db.close(); process.exit(0); }));
`;

async function boot(tmpRoot: string, seed: boolean, extraEnv: Record<string, string> = {}) {
  const child: ChildProcess = spawn(
    process.execPath,
    ['--import', 'tsx', '--input-type=module', '-e', HARNESS],
    {
      cwd: PROJECT_ROOT,
      env: {
        ...process.env,
        CIMS_DATA_DIR: path.join(tmpRoot, 'data'),
        CIMS_EVIDENCE_DIR: path.join(tmpRoot, 'evidence'),
        NODE_ENV: 'test',
        ENABLE_DEMO_OUTBOX: 'false',
        SEED_FIXTURES: seed ? '1' : '0',
        ADMIN_SETUP_SECRET: 'rbac-setup-secret',
        ...extraEnv,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    }
  );

  const ready = await new Promise<{ port: number; meta: any }>((resolve, reject) => {
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`Timeout starting RBAC server: ${stderr}`));
    }, 15_000);
    child.stdout?.on('data', (chunk: Buffer) => {
      for (const line of chunk.toString('utf8').split('\n')) {
        if (!line.trim()) continue;
        try {
          const parsed = JSON.parse(line);
          if (typeof parsed.port === 'number') {
            clearTimeout(timer);
            resolve(parsed);
            return;
          }
        } catch {
          // ignore non-JSON output
        }
      }
    });
    child.stderr?.on('data', (c: Buffer) => { stderr += c.toString('utf8'); });
    child.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`RBAC server exited (${code}): ${stderr}`));
    });
  });

  return {
    baseUrl: `http://127.0.0.1:${ready.port}`,
    meta: ready.meta,
    stop: async () => {
      if (child.exitCode === null) {
        await new Promise<void>((resolve) => {
          child.once('exit', () => resolve());
          child.kill('SIGTERM');
          setTimeout(() => {
            if (child.exitCode === null) child.kill('SIGKILL');
            resolve();
          }, 3000).unref();
        });
      }
    },
  };
}

function req(baseUrl: string, token: string, method: string, urlPath: string, body?: unknown) {
  return fetch(`${baseUrl}${urlPath}`, {
    method,
    headers: {
      cookie: `cims_session=${token}`,
      ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
}

describe('Full role-by-role API RBAC matrix & persistence across restart', () => {
  it('enforces directory, wing/dept controls, wing isolation, evidence access, admin routes, forensics, assurance, and search across all 9 roles', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cims-rbac-matrix-'));
    let srv = await boot(tmpRoot, true, { CIMS_ADMIN_EMAIL: 'runtime-admin@example.org' });
    try {
      const { tokens, incidentId, evidenceId, unlinkedCaseId } = srv.meta;

      // 1. GET /api/directory — strictly System Admin, IT Admin, CISO, Executive
      const dirAllowed = ['system_admin', 'it_admin', 'security_manager', 'executive'] as const;
      const dirDenied = ['security_analyst', 'ir_cloud', 'ir_dfir', 'employee', 'ext_verified', 'ext_unverified', 'auditor'] as const;
      for (const role of dirAllowed) {
        const res = await req(srv.baseUrl, tokens[role], 'GET', '/api/directory');
        assert.equal(res.status, 200, `Expected 200 for ${role} on GET /api/directory`);
        const json = (await res.json()) as { manageWings?: boolean; manageDepartments?: boolean; readOnly?: boolean };
        assert.equal(Boolean(json.manageWings), role === 'security_manager', `${role} manageWings`);
        assert.equal(Boolean(json.manageDepartments), role === 'system_admin', `${role} manageDepartments`);
        if (role === 'it_admin') assert.equal(json.readOnly, true);
      }
      for (const role of dirDenied) {
        const res = await req(srv.baseUrl, tokens[role], 'GET', '/api/directory');
        assert.equal(res.status, 403, `Expected 403 for ${role} on GET /api/directory`);
      }

      // 2. Wing management — CISO only
      assert.equal(
        (await req(srv.baseUrl, tokens.system_admin, 'POST', '/api/directory/wings/team-soc/members', { userId: '11111111-1111-4111-8111-111111111102', level: 'senior' })).status,
        403
      );
      assert.equal(
        (await req(srv.baseUrl, tokens.it_admin, 'POST', '/api/directory/wings/team-soc/members', { userId: '11111111-1111-4111-8111-111111111102', level: 'senior' })).status,
        403
      );
      assert.equal(
        (await req(srv.baseUrl, tokens.security_manager, 'POST', '/api/directory/wings/team-soc/members', { userId: '11111111-1111-4111-8111-111111111102', level: 'senior' })).status,
        200
      );
      assert.equal(
        (await req(srv.baseUrl, tokens.security_manager, 'DELETE', '/api/directory/wings/team-soc/members/11111111-1111-4111-8111-111111111102')).status,
        200
      );

      // 3. Excluded departments (HR, Finance & Treasury, Operations) are not in the system; core departments cannot be disabled
      assert.equal(
        (await req(srv.baseUrl, tokens.security_manager, 'PATCH', '/api/directory/departments/dept-hr', { isActive: true })).status,
        403
      );
      assert.equal(
        (await req(srv.baseUrl, tokens.it_admin, 'PATCH', '/api/directory/departments/dept-hr', { isActive: true })).status,
        403
      );
      assert.equal(
        (await req(srv.baseUrl, tokens.system_admin, 'PATCH', '/api/directory/departments/dept-ciso', { isActive: false })).status,
        400,
        'Core departments must not be disabled'
      );
      for (const removedDept of ['dept-hr', 'dept-finance', 'dept-ops']) {
        assert.equal(
          (await req(srv.baseUrl, tokens.system_admin, 'PATCH', `/api/directory/departments/${removedDept}`, { isActive: true })).status,
          404,
          `${removedDept} must not exist in the system`
        );
      }

      // 4. Incident access & wing isolation
      assert.equal((await req(srv.baseUrl, tokens.ir_cloud, 'GET', `/api/incidents/${incidentId}`)).status, 200);
      assert.equal((await req(srv.baseUrl, tokens.security_manager, 'GET', `/api/incidents/${incidentId}`)).status, 200);
      assert.equal((await req(srv.baseUrl, tokens.auditor, 'GET', `/api/incidents/${incidentId}`)).status, 200);
      for (const denied of ['ir_dfir', 'system_admin', 'it_admin'] as const) {
        const res = await req(srv.baseUrl, tokens[denied], 'GET', `/api/incidents/${incidentId}`);
        assert.ok(res.status === 403 || res.status === 404, `Expected 403/404 for ${denied} on GET /api/incidents/:id, got ${res.status}`);
      }
      assert.equal((await req(srv.baseUrl, tokens.system_admin, 'GET', '/api/incidents')).status, 403);
      const extUnvRes = await req(srv.baseUrl, tokens.ext_unverified, 'GET', '/api/incidents');
      assert.equal(extUnvRes.status, 200);
      const extUnvBody = (await extUnvRes.json()) as { incidents: unknown[]; pendingExternalVerification?: boolean };
      assert.equal(extUnvBody.incidents.length, 0);
      assert.equal(extUnvBody.pendingExternalVerification, true);

      // Search RBAC isolation (before any cross-wing collaborator grant)
      const sysSearch = (await (await req(srv.baseUrl, tokens.system_admin, 'GET', '/api/secops/search?q=bastion')).json()) as { incidents: unknown[] };
      const dfirSearch = (await (await req(srv.baseUrl, tokens.ir_dfir, 'GET', '/api/secops/search?q=bastion')).json()) as { incidents: unknown[] };
      const cloudSearch = (await (await req(srv.baseUrl, tokens.ir_cloud, 'GET', '/api/secops/search?q=bastion')).json()) as { incidents: unknown[] };
      assert.equal(sysSearch.incidents.length, 0, 'System Admin search must not return incidents');
      assert.equal(dfirSearch.incidents.length, 0, 'DFIR search must not return Cloud wing incident');
      assert.ok(cloudSearch.incidents.length >= 1, 'Cloud IR search finds its own incident');

      // 5. Evidence view/download, grant/revoke, and plain-English denial message
      assert.equal((await req(srv.baseUrl, tokens.ir_cloud, 'GET', `/api/evidence/${evidenceId}/view`)).status, 200);
      assert.equal((await req(srv.baseUrl, tokens.security_manager, 'GET', `/api/evidence/${evidenceId}/download`)).status, 200);
      for (const denied of ['auditor', 'system_admin', 'it_admin', 'ir_dfir'] as const) {
        const res = await req(srv.baseUrl, tokens[denied], 'GET', `/api/evidence/${evidenceId}/download`);
        assert.equal(res.status, 403, `Expected 403 for ${denied} on evidence download`);
        const body = (await res.json()) as { error?: string };
        assert.match(String(body.error), /do not have access to this evidence/i);
      }

      // CISO grants view to DFIR -> can view, cannot download; revoke takes effect immediately
      assert.equal(
        (await req(srv.baseUrl, tokens.ir_dfir, 'POST', `/api/incidents/${incidentId}/evidence-access`, {
          userId: '22222222-2222-4222-8222-222222222202',
          permission: 'view',
          reason: 'Self grant attempt',
        })).status,
        403
      );
      assert.equal(
        (await req(srv.baseUrl, tokens.security_manager, 'POST', `/api/incidents/${incidentId}/evidence-access`, {
          userId: '22222222-2222-4222-8222-222222222202',
          permission: 'view',
          reason: 'Assisting with timeline correlation',
        })).status,
        201
      );
      assert.equal((await req(srv.baseUrl, tokens.ir_dfir, 'GET', `/api/evidence/${evidenceId}/view`)).status, 200);
      assert.equal((await req(srv.baseUrl, tokens.ir_dfir, 'GET', `/api/evidence/${evidenceId}/download`)).status, 403);

      // Cannot grant evidence access to IT Admin or System Admin
      assert.equal(
        (await req(srv.baseUrl, tokens.security_manager, 'POST', `/api/incidents/${incidentId}/evidence-access`, {
          userId: '11111111-1111-4111-8111-111111111112',
          permission: 'view',
          reason: 'Should be blocked for IT admin',
        })).status,
        403
      );

      // Fetch grant ID and revoke
      const accessRes = await req(srv.baseUrl, tokens.security_manager, 'GET', `/api/incidents/${incidentId}/access`);
      assert.equal(accessRes.status, 200);
      const accessJson = (await accessRes.json()) as { grants: Array<{ id: string; userId: string }> };
      const grantId = accessJson.grants.find((g) => g.userId === '22222222-2222-4222-8222-222222222202')?.id;
      assert.ok(grantId);
      assert.equal(
        (await req(srv.baseUrl, tokens.security_manager, 'DELETE', `/api/incidents/${incidentId}/evidence-access/${grantId}`, {
          reason: 'Review complete',
        })).status,
        200
      );
      assert.equal((await req(srv.baseUrl, tokens.ir_dfir, 'GET', `/api/evidence/${evidenceId}/view`)).status, 403);

      // 6. Case Lead assignment — CISO only
      assert.equal(
        (await req(srv.baseUrl, tokens.security_analyst, 'POST', `/api/incidents/${incidentId}/case-lead`, {
          userId: '11111111-1111-4111-8111-111111111102',
          reason: 'Unauthorized reassignment',
        })).status,
        403
      );
      assert.equal(
        (await req(srv.baseUrl, tokens.security_manager, 'POST', `/api/incidents/${incidentId}/case-lead`, {
          userId: '22222222-2222-4222-8222-222222222201',
          reason: 'Confirmed Cloud IR lead',
        })).status,
        200
      );

      // 7. Admin routes — IT Admin refused on all; CISO can view policies read-only but cannot write policies or access users/handoffs
      for (const adminPath of ['/api/admin/users', '/api/admin/policies', '/api/admin/handoff-tickets']) {
        assert.equal((await req(srv.baseUrl, tokens.system_admin, 'GET', adminPath)).status, 200, adminPath);
        assert.equal((await req(srv.baseUrl, tokens.it_admin, 'GET', adminPath)).status, 403, `IT Admin must get 403 on ${adminPath}`);
      }
      assert.equal((await req(srv.baseUrl, tokens.security_manager, 'GET', '/api/admin/users')).status, 403);
      assert.equal((await req(srv.baseUrl, tokens.security_manager, 'GET', '/api/admin/handoff-tickets')).status, 403);
      assert.equal((await req(srv.baseUrl, tokens.security_manager, 'PATCH', '/api/admin/policies', { settings: { retention_days: 30 }, reason: 'Unauthorized' })).status, 403);

      // 8. Forensics — unlinked case visible ONLY to DFIR wing & CISO
      const dfirForensics = (await (await req(srv.baseUrl, tokens.ir_dfir, 'GET', '/api/secops/forensics')).json()) as { cases: Array<{ id: string }> };
      const cisoForensics = (await (await req(srv.baseUrl, tokens.security_manager, 'GET', '/api/secops/forensics')).json()) as { cases: Array<{ id: string }> };
      const cloudForensics = (await (await req(srv.baseUrl, tokens.ir_cloud, 'GET', '/api/secops/forensics')).json()) as { cases: Array<{ id: string }> };
      assert.ok(dfirForensics.cases.some((c) => c.id === unlinkedCaseId), 'DFIR sees unlinked forensics case');
      assert.ok(cisoForensics.cases.some((c) => c.id === unlinkedCaseId), 'CISO sees unlinked forensics case');
      assert.ok(!cloudForensics.cases.some((c) => c.id === unlinkedCaseId), 'Cloud wing must NOT see unlinked forensics case');

      // 9. Assurance — Auditor & CISO only
      assert.equal((await req(srv.baseUrl, tokens.auditor, 'GET', '/api/secops/assurance')).status, 200);
      assert.equal((await req(srv.baseUrl, tokens.security_manager, 'GET', '/api/secops/assurance')).status, 200);
      assert.equal((await req(srv.baseUrl, tokens.system_admin, 'GET', '/api/secops/assurance')).status, 403);
      assert.equal((await req(srv.baseUrl, tokens.it_admin, 'GET', '/api/secops/assurance')).status, 403);

      // 11. Runtime password update & WAL durability across server restart
      const newPass = 'Cedar_Lantern_Harbor_2026!';
      const pwChange = await req(srv.baseUrl, tokens.system_admin, 'POST', '/api/profile/change-password', {
        currentPassword: '',
        newPassword: newPass,
      });
      assert.equal(pwChange.status, 200);

      // Shut down and restart server against the SAME data dir (simulating shutdown/reboot)
      await srv.stop();
      srv = await boot(tmpRoot, false);

      const loginAfterRestart = await fetch(`${srv.baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'runtime-admin@example.org', password: newPass }),
      });
      assert.equal(loginAfterRestart.status, 200, 'Runtime password change and CIMS_ADMIN_EMAIL must survive server restart');
      const secretFile = path.join(tmpRoot, 'data', '.session_secret');
      assert.ok(fs.existsSync(secretFile), 'Persistent .session_secret must exist in DATA_DIR');
    } finally {
      await srv.stop();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
