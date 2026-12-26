import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { createAccessGovernanceBundle } from '../actions.ts';
import { computeAdminActionHash, computeRoleDecisionHash } from '../domain.ts';
import { canAssignIncidentSeverityToResponder } from '../policy.ts';
import {
  createRoleRequestSchema,
  enableStrictGrantEnforcement,
  initAccessGovernanceSchema,
} from '../schema.ts';

function setupIsolatedEnv() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegisdesk-gov-test-'));
  const dbPath = path.join(tmpDir, 'test.db');
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA foreign_keys = ON;');

  db.exec(`
    CREATE TABLE users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      password_hash TEXT,
      full_name TEXT NOT NULL,
      display_name TEXT NOT NULL,
      avatar_url TEXT,
      department TEXT NOT NULL,
      job_title TEXT NOT NULL,
      is_active INTEGER NOT NULL DEFAULT 1,
      email_verified INTEGER NOT NULL DEFAULT 1,
      is_verified_external INTEGER NOT NULL DEFAULT 0,
      mfa_enabled INTEGER NOT NULL DEFAULT 0,
      totp_secret TEXT,
      failed_login_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT,
      requested_role TEXT,
      created_at TEXT NOT NULL
    );
    CREATE TABLE user_roles (
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      role TEXT NOT NULL,
      assigned_by TEXT,
      assigned_at TEXT NOT NULL,
      PRIMARY KEY (user_id, role)
    );
    CREATE TABLE policy_settings (
      key TEXT PRIMARY KEY,
      value_json TEXT NOT NULL,
      updated_by TEXT,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE connectors (
      name TEXT PRIMARY KEY,
      enabled INTEGER NOT NULL DEFAULT 1,
      status TEXT NOT NULL DEFAULT 'ok',
      secret_ref TEXT,
      last_seen_at TEXT
    );
    CREATE TABLE sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      revoked_at TEXT,
      last_active_at TEXT
    );
  `);

  db.prepare("INSERT INTO connectors (name, enabled, status, secret_ref) VALUES ('siem', 1, 'ok', 'ref-1')").run();

  const ids = {
    sysadmin: crypto.randomUUID(),
    ciso: crypto.randomUUID(),
    exec: crypto.randomUUID(),
    employee: crypto.randomUUID(),
    dualAdmin: crypto.randomUUID(),
    otherUser: crypto.randomUUID(),
  };

  const oldDate = '2025-01-01T00:00:00.000Z';
  const insUser = db.prepare(
    `INSERT INTO users (id, email, password_hash, full_name, display_name, department, job_title, is_active, email_verified, created_at)
     VALUES (?, ?, 'hash', ?, ?, ?, ?, 1, 1, ?)`
  );
  insUser.run(ids.sysadmin, 'sysadmin@test.example', 'Sys Admin', 'Sys', 'IT', 'System Administrator', oldDate);
  insUser.run(ids.ciso, 'ciso@test.example', 'Chief Sec', 'CISO', 'Security', 'Security Manager', oldDate);
  insUser.run(ids.exec, 'exec@test.example', 'Exec Officer', 'Exec', 'Executive', 'Executive', oldDate);
  insUser.run(ids.employee, 'emp@test.example', 'Emp User', 'Emp', 'Operations', 'Employee', oldDate);
  insUser.run(ids.dualAdmin, 'dual@test.example', 'Dual Admin', 'Dual', 'IT', 'System + IT Admin', oldDate);
  insUser.run(ids.otherUser, 'other@test.example', 'Other User', 'Other', 'Operations', 'Employee', oldDate);

  // Initialize governance BEFORE strict trigger enforcement to seed roles
  initAccessGovernanceSchema(db, { enforceGrantsNow: false });

  const insRole = db.prepare('INSERT INTO user_roles (user_id, role, assigned_by, assigned_at) VALUES (?, ?, ?, ?)');
  insRole.run(ids.sysadmin, 'system_admin', ids.sysadmin, oldDate);
  insRole.run(ids.ciso, 'security_manager', ids.sysadmin, oldDate);
  insRole.run(ids.exec, 'executive', ids.sysadmin, oldDate);
  insRole.run(ids.employee, 'employee', ids.sysadmin, oldDate);
  insRole.run(ids.dualAdmin, 'system_admin', ids.sysadmin, oldDate);
  insRole.run(ids.dualAdmin, 'it_admin', ids.sysadmin, oldDate);
  insRole.run(ids.otherUser, 'employee', ids.sysadmin, oldDate);

  enableStrictGrantEnforcement(db);

  const audits: Array<{ action: string; targetType: string; targetId: string; actorId: string | null }> = [];
  const notifications: Array<{ recipientId: string; event: string; message: string; email?: string; tokenHint?: string | null }> = [];
  let refreshedUsers: string[] = [];

  const bundle = createAccessGovernanceBundle({
    db,
    fx: {
      audit: (entry) => audits.push(entry),
      notify: (n) => notifications.push(n),
      onSessionsRefresh: (uid) => refreshedUsers.push(uid),
    },
  });

  const cleanup = () => {
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  };

  return { db, ids, bundle, audits, notifications, refreshedUsers, cleanup };
}

const VALID_JUSTIFICATION =
  'I am joining the Security Operations team this quarter and need triage access to handle incoming phishing alerts under supervisor oversight.';

describe('accessgovernance dual-control & security invariants', () => {
  it('1. Blocks self-requesting system_admin or security_manager and blocks direct DB role writes without grant', () => {
    const env = setupIsolatedEnv();
    try {
      const badSys = createRoleRequestSchema.safeParse({
        requestedRole: 'system_admin',
        justification: VALID_JUSTIFICATION,
        supervisor: 'Lead Manager',
        department: 'IT',
      });
      assert.equal(badSys.success, false, 'system_admin must never be requestable');

      const badCiso = createRoleRequestSchema.safeParse({
        requestedRole: 'security_manager',
        justification: VALID_JUSTIFICATION,
        supervisor: 'Lead Manager',
        department: 'Security',
      });
      assert.equal(badCiso.success, false, 'security_manager must never be requestable');

      assert.throws(() => {
        env.db
          .prepare('INSERT INTO user_roles (user_id, role, assigned_by, assigned_at) VALUES (?, ?, ?, ?)')
          .run(env.ids.employee, 'security_analyst', env.ids.sysadmin, new Date().toISOString());
      }, /hash-verified CISO role_grant/i);
    } finally {
      env.cleanup();
    }
  });

  it('2. Blocks rejection without ≥20 char reason, enforces max 3 attempts, marks exhausted, and starts 30-day cooling-off', () => {
    const env = setupIsolatedEnv();
    try {
      const now = new Date('2026-12-01T10:00:00.000Z');
      const r1 = env.bundle.service.submitRoleRequest({
        requesterId: env.ids.employee,
        requestedRole: 'security_analyst',
        justification: VALID_JUSTIFICATION,
        supervisor: 'Ayesha',
        department: 'SOC',
        nowIso: now.toISOString(),
      });

      // Short rejection reason refused
      assert.throws(() => {
        env.bundle.service.decideRoleRequest({
          requestId: r1.id,
          actorId: env.ids.ciso,
          actorRoles: ['security_manager'],
          decision: 'rejected',
          reason: 'Too short',
          stepUpVerifiedAt: now.toISOString(),
          nowIso: now.toISOString(),
        });
      }, /20/);

      // Attempt 1 rejected
      env.bundle.service.decideRoleRequest({
        requestId: r1.id,
        actorId: env.ids.ciso,
        actorRoles: ['security_manager'],
        decision: 'rejected',
        reason: 'Missing mandatory SOC onboarding certificate proof for analyst access.',
        stepUpVerifiedAt: now.toISOString(),
        nowIso: now.toISOString(),
      });

      // Attempt 2 resubmitted without response refused
      assert.throws(() => {
        env.bundle.service.submitRoleRequest({
          requesterId: env.ids.employee,
          requestedRole: 'security_analyst',
          justification: VALID_JUSTIFICATION,
          supervisor: 'Ayesha',
          department: 'SOC',
          responseToRejection: 'short',
          nowIso: now.toISOString(),
        });
      }, /20|response/i);

      const r2 = env.bundle.service.submitRoleRequest({
        requesterId: env.ids.employee,
        requestedRole: 'security_analyst',
        justification: VALID_JUSTIFICATION,
        supervisor: 'Ayesha',
        department: 'SOC',
        responseToRejection: 'Completed part one of onboarding and attached supervisor sign-off note.',
        nowIso: now.toISOString(),
      });
      assert.equal(r2.attemptNumber, 2);

      env.bundle.service.decideRoleRequest({
        requestId: r2.id,
        actorId: env.ids.ciso,
        actorRoles: ['security_manager'],
        decision: 'rejected',
        reason: 'Still waiting for final lab assessment score before approving tier one.',
        stepUpVerifiedAt: now.toISOString(),
        nowIso: now.toISOString(),
      });

      const r3 = env.bundle.service.submitRoleRequest({
        requesterId: env.ids.employee,
        requestedRole: 'security_analyst',
        justification: VALID_JUSTIFICATION,
        supervisor: 'Ayesha',
        department: 'SOC',
        responseToRejection: 'Attached completed lab score and updated training transcript reference.',
        nowIso: now.toISOString(),
      });
      assert.equal(r3.attemptNumber, 3);

      const res3 = env.bundle.service.decideRoleRequest({
        requestId: r3.id,
        actorId: env.ids.ciso,
        actorRoles: ['security_manager'],
        decision: 'rejected',
        reason: 'Third attempt declined; please complete supervised rotation before reapplying.',
        stepUpVerifiedAt: now.toISOString(),
        nowIso: now.toISOString(),
      });
      assert.equal(res3.request.status, 'exhausted');

      // 4th attempt refused by cooling-off / attempt cap
      assert.throws(() => {
        env.bundle.service.submitRoleRequest({
          requesterId: env.ids.employee,
          requestedRole: 'security_analyst',
          justification: VALID_JUSTIFICATION,
          supervisor: 'Ayesha',
          department: 'SOC',
          responseToRejection: 'Trying a fourth attempt even though chain exhausted.',
          nowIso: now.toISOString(),
        });
      });

      // Cooling-off blocks requesting same role in a new chain too
      const cooling = env.bundle.repo.listCoolingOffForUser(env.ids.employee, now.toISOString());
      assert.equal(cooling.length, 1);
      assert.equal(cooling[0].role, 'security_analyst');

      // CISO discretionary decision on exhausted chain
      const exh = env.bundle.service.decideExhaustedChain({
        requestId: r3.id,
        actorId: env.ids.ciso,
        actorRoles: ['security_manager'],
        decision: 'exhausted_alternative',
        alternativeRole: 'auditor',
        reason: 'Offering read-only auditor role during cooling-off so employee can learn logs.',
        stepUpVerifiedAt: now.toISOString(),
        nowIso: now.toISOString(),
      });
      assert.equal(exh.request.status, 'approved');
      assert.equal(exh.decision.approvedRole, 'auditor');
    } finally {
      env.cleanup();
    }
  });

  it('3. Enforces exact hash-bound grant, blocks tampering, reuse, and expiry (7 days), refreshes sessions & notifies', () => {
    const env = setupIsolatedEnv();
    try {
      const now = new Date('2026-12-01T10:00:00.000Z');
      const team = env.bundle.repo.listTeams()[0];
      const req = env.bundle.service.submitRoleRequest({
        requesterId: env.ids.employee,
        requestedRole: 'incident_response',
        requestedTeamId: team.id,
        requestedLevel: 'junior',
        justification: VALID_JUSTIFICATION,
        supervisor: 'Bilal',
        department: 'Incident Response',
        nowIso: now.toISOString(),
      });

      const { decision } = env.bundle.service.decideRoleRequest({
        requestId: req.id,
        actorId: env.ids.ciso,
        actorRoles: ['security_manager'],
        decision: 'approved',
        reason: 'Approved for junior incident response team rotation starting next sprint.',
        stepUpVerifiedAt: now.toISOString(),
        nowIso: now.toISOString(),
      });

      // Tampering level junior -> senior blocked
      assert.throws(() => {
        env.bundle.service.executeGrant({
          requestId: req.id,
          approvalId: decision.id,
          actorId: env.ids.sysadmin,
          actorRoles: ['system_admin'],
          requestedPayload: { role: 'incident_response', teamId: team.id, level: 'senior' },
          nowIso: now.toISOString(),
        });
      });

      // Expired approval (>7 days) blocked
      const day8 = new Date(now.getTime() + 8 * 86400_000).toISOString();
      assert.throws(() => {
        env.bundle.service.executeGrant({
          requestId: req.id,
          approvalId: decision.id,
          actorId: env.ids.sysadmin,
          actorRoles: ['system_admin'],
          requestedPayload: { role: 'incident_response', teamId: team.id, level: 'junior' },
          nowIso: day8,
        });
      }, /expired/i);

      // Valid execution succeeds
      const exec = env.bundle.service.executeGrant({
        requestId: req.id,
        approvalId: decision.id,
        actorId: env.ids.sysadmin,
        actorRoles: ['system_admin'],
        requestedPayload: { role: 'incident_response', teamId: team.id, level: 'junior' },
        nowIso: now.toISOString(),
      });
      assert.equal(exec.request.status, 'completed');
      assert.ok(env.refreshedUsers.includes(env.ids.employee));
      assert.ok(env.notifications.some((n) => n.recipientId === env.ids.employee && n.event === 'role_changed_alert'));
      assert.ok(env.audits.some((a) => a.action === 'role_grant_executed'));

      // Junior responder severity policy enforced!
      assert.equal(canAssignIncidentSeverityToResponder(env.db, env.ids.employee, 'low').allowed, true);
      assert.equal(canAssignIncidentSeverityToResponder(env.db, env.ids.employee, 'critical').allowed, false);

      // Reuse / double execution blocked
      assert.throws(() => {
        env.bundle.service.executeGrant({
          requestId: req.id,
          approvalId: decision.id,
          actorId: env.ids.sysadmin,
          actorRoles: ['system_admin'],
          requestedPayload: { role: 'incident_response', teamId: team.id, level: 'junior' },
          nowIso: now.toISOString(),
        });
      });

      // Hash check sanity
      const recomputed = computeRoleDecisionHash({
        requestId: req.id,
        userId: env.ids.employee,
        decision: decision.decision,
        role: 'incident_response',
        teamId: team.id,
        level: 'junior',
        deciderId: env.ids.ciso,
        expiresAt: decision.expiresAt,
      });
      assert.equal(recomputed, decision.contentHash);
    } finally {
      env.cleanup();
    }
  });

  it('4. Enforces Separation of Duties: 3 distinct actors, no CISO+SysAdmin, step-up required, CISO request routed to Executive', () => {
    const env = setupIsolatedEnv();
    try {
      const now = new Date('2026-12-01T10:00:00.000Z');
      // DB trigger blocks holding both security_manager and system_admin (even if strict grant check were disabled)
      env.db.prepare("UPDATE _gov_config SET value = '0' WHERE key = 'enforce_grants'").run();
      assert.throws(() => {
        env.db
          .prepare('INSERT INTO user_roles (user_id, role, assigned_by, assigned_at) VALUES (?, ?, ?, ?)')
          .run(env.ids.ciso, 'system_admin', env.ids.sysadmin, now.toISOString());
      }, /cannot hold both/i);
      env.db.prepare("UPDATE _gov_config SET value = '1' WHERE key = 'enforce_grants'").run();

      // Stale step-up (>5 minutes) rejected
      const r = env.bundle.service.submitRoleRequest({
        requesterId: env.ids.employee,
        requestedRole: 'auditor',
        justification: VALID_JUSTIFICATION,
        supervisor: 'Nadia',
        department: 'Audit',
        nowIso: now.toISOString(),
      });
      const stale = new Date(now.getTime() - 10 * 60_000).toISOString();
      assert.throws(() => {
        env.bundle.service.decideRoleRequest({
          requestId: r.id,
          actorId: env.ids.ciso,
          actorRoles: ['security_manager'],
          decision: 'approved',
          reason: 'Testing stale step-up verification check rejection behavior.',
          stepUpVerifiedAt: stale,
          nowIso: now.toISOString(),
        });
      }, /step-up/i);

      // Self-approve blocked
      assert.throws(() => {
        env.bundle.service.decideRoleRequest({
          requestId: r.id,
          actorId: env.ids.employee,
          actorRoles: ['security_manager'],
          decision: 'approved',
          reason: 'Attempting to self-approve my own submitted role request.',
          stepUpVerifiedAt: now.toISOString(),
          nowIso: now.toISOString(),
        });
      });

      // Approver cannot execute own approval
      const { decision } = env.bundle.service.decideRoleRequest({
        requestId: r.id,
        actorId: env.ids.ciso,
        actorRoles: ['security_manager'],
        decision: 'approved',
        reason: 'Approved auditor access for quarterly internal compliance inspection.',
        stepUpVerifiedAt: now.toISOString(),
        nowIso: now.toISOString(),
      });
      assert.throws(() => {
        env.bundle.service.executeGrant({
          requestId: r.id,
          approvalId: decision.id,
          actorId: env.ids.ciso,
          actorRoles: ['system_admin'],
          requestedPayload: { role: 'auditor', teamId: null, level: null },
          nowIso: now.toISOString(),
        });
      });

      // CISO-initiated request goes to Executive instead
      const cisoReq = env.bundle.service.submitRoleRequest({
        requesterId: env.ids.ciso,
        requestedRole: 'executive',
        justification: VALID_JUSTIFICATION,
        supervisor: 'Board Chair',
        department: 'Executive',
        nowIso: now.toISOString(),
      });
      const execDec = env.bundle.service.decideRoleRequest({
        requestId: cisoReq.id,
        actorId: env.ids.exec,
        actorRoles: ['executive'],
        decision: 'approved',
        reason: 'Executive oversight approval for CISO role transition request.',
        stepUpVerifiedAt: now.toISOString(),
        nowIso: now.toISOString(),
      });
      assert.equal(execDec.decision.deciderId, env.ids.exec);
    } finally {
      env.cleanup();
    }
  });

  it('5. Dual control for AdminActionRequest, dual-role admin self-approve blocked, and single-use 24h invitations', () => {
    const env = setupIsolatedEnv();
    try {
      const now = new Date('2026-12-01T10:00:00.000Z');
      // Dual-role admin (system_admin + it_admin) proposes create_account
      const act = env.bundle.service.proposeAdminAction({
        requesterId: env.ids.dualAdmin,
        requesterRoles: ['system_admin', 'it_admin'],
        actionType: 'create_account',
        targetKey: 'new.hire@test.example',
        payload: {
          email: 'new.hire@test.example',
          fullName: 'New Hire',
          department: 'Operations',
          role: 'employee',
        },
        reason: 'Onboarding new operations engineer with standard employee account.',
        nowIso: now.toISOString(),
      });

      // Cannot execute before approval
      assert.throws(() => {
        env.bundle.service.executeAdminAction({
          requestId: act.id,
          approvalId: crypto.randomUUID(),
          actorId: env.ids.sysadmin,
          actorRoles: ['system_admin'],
          nowIso: now.toISOString(),
        });
      });

      // Dual-role admin cannot self-approve
      assert.throws(() => {
        env.bundle.service.decideAdminAction({
          requestId: act.id,
          actorId: env.ids.dualAdmin,
          actorRoles: ['security_manager'],
          decision: 'approved',
          reason: 'Attempting self-approval of my own admin action request.',
          stepUpVerifiedAt: now.toISOString(),
          nowIso: now.toISOString(),
        });
      });

      const hashCheck = computeAdminActionHash({
        actionType: 'create_account',
        requesterId: env.ids.dualAdmin,
        targetUserId: null,
        targetKey: 'new.hire@test.example',
        payload: act.props.payload,
      });
      assert.equal(hashCheck, act.payloadHash);

      const { approval } = env.bundle.service.decideAdminAction({
        requestId: act.id,
        actorId: env.ids.ciso,
        actorRoles: ['security_manager'],
        decision: 'approved',
        reason: 'Verified onboarding ticket and authorized single-use activation invite.',
        stepUpVerifiedAt: now.toISOString(),
        nowIso: now.toISOString(),
      });

      const execRes = env.bundle.service.executeAdminAction({
        requestId: act.id,
        approvalId: approval.id,
        actorId: env.ids.sysadmin,
        actorRoles: ['system_admin'],
        nowIso: now.toISOString(),
      });
      assert.ok(execRes.invitation?.id);
      // Admin never receives raw token; token goes strictly to the user's verified email notification
      assert.equal('rawToken' in execRes.invitation!, false);
      const emailNotif = env.notifications.find((n) => n.event === 'credential_invitation_issued' && n.tokenHint);
      assert.ok(emailNotif?.tokenHint);
      const rawToken = emailNotif!.tokenHint!;

      // Expired invitation (>24h) refused
      const after25h = new Date(now.getTime() + 25 * 3600_000).toISOString();
      assert.throws(() => {
        env.bundle.invites.inspectInvitation(rawToken, after25h);
      }, /expired/i);

      // Valid acceptance works once
      const accepted = env.bundle.invites.acceptInvitation({
        token: rawToken,
        password: 'Strong#Password2026!',
        nowIso: now.toISOString(),
      });
      assert.equal(accepted.ok, true);

      // Second use blocked
      assert.throws(() => {
        env.bundle.invites.acceptInvitation({
          token: rawToken,
          password: 'Another#Password2026!',
          nowIso: now.toISOString(),
        });
      }, /used/i);
    } finally {
      env.cleanup();
    }
  });

  it('6. Emergency suspension is immediate, reversible, 24h CISO-reviewed, and blocked when policy off', () => {
    const env = setupIsolatedEnv();
    try {
      const now = new Date('2026-12-01T10:00:00.000Z');
      const em = env.bundle.service.emergencySuspend({
        targetUserId: env.ids.otherUser,
        actorId: env.ids.sysadmin,
        actorRoles: ['system_admin'],
        reason: 'Suspected credential compromise observed in unusual overnight sign-in spike.',
        nowIso: now.toISOString(),
      });
      assert.equal(em.isEmergencyException, true);
      assert.equal(em.status, 'emergency_pending_review');
      const userAfter = env.db.prepare('SELECT is_active FROM users WHERE id = ?').get(env.ids.otherUser) as { is_active: number };
      assert.equal(userAfter.is_active, 0);

      // Overdue review triggers escalation
      const after25h = new Date(now.getTime() + 25 * 3600_000).toISOString();
      const tick = env.bundle.scheduler.runTick(after25h);
      assert.equal(tick.emergencyOverdue, 1);

      // CISO restores account
      const reviewed = env.bundle.service.reviewEmergencySuspension({
        requestId: em.id,
        actorId: env.ids.ciso,
        actorRoles: ['security_manager'],
        decision: 'restored_exception',
        reason: 'False alarm confirmed after identity verification with line manager.',
        stepUpVerifiedAt: after25h,
        nowIso: after25h,
      });
      assert.equal(reviewed.status, 'emergency_restored');
      const userRestored = env.db.prepare('SELECT is_active FROM users WHERE id = ?').get(env.ids.otherUser) as { is_active: number };
      assert.equal(userRestored.is_active, 1);

      // Policy switched off blocks emergency suspension
      env.db
        .prepare("UPDATE policy_settings SET value_json = 'false', updated_by = ?, updated_at = ? WHERE key = 'gov_emergency_suspend_enabled'")
        .run(env.ids.sysadmin, after25h);
      assert.throws(() => {
        env.bundle.service.emergencySuspend({
          targetUserId: env.ids.otherUser,
          actorId: env.ids.sysadmin,
          actorRoles: ['system_admin'],
          reason: 'Attempt emergency suspend while disabled in policy settings.',
          nowIso: after25h,
        });
      }, /disabled/i);
    } finally {
      env.cleanup();
    }
  });

  it('7. RequestReminderScheduler reminds at 3 business days, escalates at 7d, expires at 14d (never auto-approves)', () => {
    const env = setupIsolatedEnv();
    try {
      const start = new Date('2026-12-01T10:00:00.000Z'); // Tuesday
      const req = env.bundle.service.submitRoleRequest({
        requesterId: env.ids.employee,
        requestedRole: 'security_analyst',
        justification: VALID_JUSTIFICATION,
        supervisor: 'Ayesha',
        department: 'SOC',
        nowIso: start.toISOString(),
      });

      const day4 = new Date(start.getTime() + 4 * 86400_000).toISOString();
      assert.equal(env.bundle.scheduler.runTick(day4).reminded, 1);

      const day8 = new Date(start.getTime() + 8 * 86400_000).toISOString();
      assert.equal(env.bundle.scheduler.runTick(day8).escalated, 1);

      const day15 = new Date(start.getTime() + 15 * 86400_000).toISOString();
      assert.equal(env.bundle.scheduler.runTick(day15).expired, 1);

      const finalReq = env.bundle.repo.getRoleRequestById(req.id)!;
      assert.equal(finalReq.status, 'expired');
      // Never auto-approved! Role remains employee
      const roles = (env.db.prepare('SELECT role FROM user_roles WHERE user_id = ?').all(env.ids.employee) as Array<{ role: string }>).map(
        (r) => r.role
      );
      assert.deepEqual(roles, ['employee']);
    } finally {
      env.cleanup();
    }
  });

  it('8. Parallel approval / grant execution yields exactly one decision / grant', async () => {
    const env = setupIsolatedEnv();
    try {
      const now = new Date('2026-12-01T10:00:00.000Z');
      const req = env.bundle.service.submitRoleRequest({
        requesterId: env.ids.employee,
        requestedRole: 'auditor',
        justification: VALID_JUSTIFICATION,
        supervisor: 'Nadia',
        department: 'Audit',
        nowIso: now.toISOString(),
      });

      const approveResults = await Promise.allSettled([
        Promise.resolve().then(() =>
          env.bundle.service.decideRoleRequest({
            requestId: req.id,
            actorId: env.ids.ciso,
            actorRoles: ['security_manager'],
            decision: 'approved',
            reason: 'Parallel approval attempt number one for auditor role.',
            stepUpVerifiedAt: now.toISOString(),
            nowIso: now.toISOString(),
          })
        ),
        Promise.resolve().then(() =>
          env.bundle.service.decideRoleRequest({
            requestId: req.id,
            actorId: env.ids.exec,
            actorRoles: ['executive'],
            decision: 'approved',
            reason: 'Parallel approval attempt number two for auditor role.',
            stepUpVerifiedAt: now.toISOString(),
            nowIso: now.toISOString(),
          })
        ),
      ]);
      const fulfilledApprovals = approveResults.filter((r) => r.status === 'fulfilled');
      assert.equal(fulfilledApprovals.length, 1);
      const decisionId = (fulfilledApprovals[0] as PromiseFulfilledResult<{ decision: { id: string } }>).value.decision.id;

      const execResults = await Promise.allSettled([
        Promise.resolve().then(() =>
          env.bundle.service.executeGrant({
            requestId: req.id,
            approvalId: decisionId,
            actorId: env.ids.sysadmin,
            actorRoles: ['system_admin'],
            requestedPayload: { role: 'auditor', teamId: null, level: null },
            nowIso: now.toISOString(),
          })
        ),
        Promise.resolve().then(() =>
          env.bundle.service.executeGrant({
            requestId: req.id,
            approvalId: decisionId,
            actorId: env.ids.sysadmin,
            actorRoles: ['system_admin'],
            requestedPayload: { role: 'auditor', teamId: null, level: null },
            nowIso: now.toISOString(),
          })
        ),
      ]);
      assert.equal(execResults.filter((r) => r.status === 'fulfilled').length, 1);
      assert.equal(env.bundle.repo.listGrants().length, 1);
    } finally {
      env.cleanup();
    }
  });
});
