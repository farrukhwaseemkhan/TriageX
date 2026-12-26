import type { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import { containsSensitiveIdentifier, stripUnsafeChars } from '../../src/shared/validation.ts';
import {
  ADMIN_ACTION_TYPES,
  REQUESTABLE_ROLES,
  TEAM_LEVELS,
} from './domain.ts';

export const ACCESS_GOVERNANCE_MIGRATION = '20261219_001_access_governance';

const safeLine = (min: number, max: number) =>
  z
    .string()
    .transform((v) => stripUnsafeChars(v, false))
    .pipe(z.string().min(min).max(max));

const safeBlock = (min: number, max: number) =>
  z
    .string()
    .transform((v) => stripUnsafeChars(v, true))
    .pipe(z.string().min(min).max(max))
    .superRefine((val, ctx) => {
      const violation = containsSensitiveIdentifier(val);
      if (violation) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, message: violation });
      }
    });

export const createRoleRequestSchema = z
  .object({
    requestedRole: z.enum(REQUESTABLE_ROLES),
    requestedTeamId: safeLine(2, 80).nullable().optional(),
    requestedLevel: z.enum(TEAM_LEVELS).nullable().optional(),
    justification: safeBlock(50, 1500),
    supervisor: safeLine(2, 100),
    department: safeLine(2, 100),
    responseToRejection: safeBlock(20, 1000).optional(),
    attachmentIds: z.array(z.string().uuid()).max(5).optional(),
  })
  .strict()
  .superRefine((val, ctx) => {
    if (val.requestedRole === 'incident_response') {
      if (!val.requestedTeamId) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: 'Select a response team when requesting the Incident Response Team role.',
          path: ['requestedTeamId'],
        });
      }
      if (!val.requestedLevel) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: 'Select a responder level (junior or senior) for Incident Response Team requests.',
          path: ['requestedLevel'],
        });
      }
    }
  });

export const cisoRoleDecisionSchema = z
  .object({
    decision: z.enum(['approved', 'rejected', 'approved_alternative']),
    reason: safeBlock(5, 1000),
    alternativeRole: z.enum(['employee', ...REQUESTABLE_ROLES]).optional(),
    approvedTeamId: safeLine(2, 80).nullable().optional(),
    approvedLevel: z.enum(TEAM_LEVELS).nullable().optional(),
    approvalDocAttachmentId: z.string().uuid().nullable().optional(),
  })
  .strict()
  .superRefine((val, ctx) => {
    if ((val.decision === 'rejected' || val.decision === 'approved_alternative') && val.reason.trim().length < 20) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'A written reason of at least 20 characters is mandatory for rejections or alternative role approvals.',
        path: ['reason'],
      });
    }
    if (val.decision === 'approved_alternative' && !val.alternativeRole) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'Specify the alternative role when approving a different role.',
        path: ['alternativeRole'],
      });
    }
    if (val.decision === 'approved_alternative' && val.alternativeRole === 'incident_response') {
      if (!val.approvedTeamId || !val.approvedLevel) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: 'Specify team and level when approving Incident Response Team as an alternative role.',
        });
      }
    }
  });

export const exhaustedChainDecisionSchema = z
  .object({
    decision: z.enum(['exhausted_alternative', 'exhausted_no_change']),
    reason: safeBlock(20, 1000),
    alternativeRole: z.enum(['employee', 'security_analyst', 'auditor', 'incident_response', 'external_reporter']).optional(),
    approvedTeamId: safeLine(2, 80).nullable().optional(),
    approvedLevel: z.enum(TEAM_LEVELS).nullable().optional(),
  })
  .strict()
  .superRefine((val, ctx) => {
    if (val.decision === 'exhausted_alternative' && !val.alternativeRole) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'Select the alternative internal role to grant.',
        path: ['alternativeRole'],
      });
    }
  });

export const adminExecuteGrantSchema = z
  .object({
    approvalId: z.string().uuid(),
    role: z.string().min(2).max(40).optional(),
    teamId: z.string().max(80).nullable().optional(),
    level: z.enum(TEAM_LEVELS).nullable().optional(),
    note: safeBlock(5, 500).optional(),
  })
  .strict();

export const adminSendBackSchema = z
  .object({
    reason: safeBlock(20, 1000),
  })
  .strict();

export const createAdminActionRequestSchema = z
  .object({
    actionType: z.enum(ADMIN_ACTION_TYPES).refine((v) => v !== 'emergency_suspend', {
      message: 'Use the emergency suspend endpoint for urgent account suspensions.',
    }),
    targetUserId: z.string().uuid().nullable().optional(),
    targetKey: safeLine(1, 120).nullable().optional(),
    payload: z.record(z.string(), z.unknown()),
    reason: safeBlock(10, 1000),
  })
  .strict();

export const cisoAdminActionDecisionSchema = z
  .object({
    decision: z.enum(['approved', 'denied']),
    reason: safeBlock(5, 1000),
  })
  .strict()
  .superRefine((val, ctx) => {
    if (val.decision === 'denied' && val.reason.trim().length < 20) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'A written reason of at least 20 characters is mandatory when denying an admin action.',
        path: ['reason'],
      });
    }
  });

export const emergencySuspendSchema = z
  .object({
    targetUserId: z.string().uuid(),
    reason: safeBlock(20, 1000),
  })
  .strict();

export const emergencyReviewSchema = z
  .object({
    decision: z.enum(['confirmed_exception', 'restored_exception']),
    reason: safeBlock(20, 1000),
  })
  .strict();

export const acceptInvitationSchema = z
  .object({
    token: z.string().min(20).max(256),
    password: z.string().min(12).max(128),
    enableMfa: z.boolean().optional(),
    totpSecret: z.string().min(16).max(128).optional(),
    totpCode: z.string().regex(/^\d{6}$/).optional(),
  })
  .strict();

export function initAccessGovernanceSchema(db: DatabaseSync, options?: { enforceGrantsNow?: boolean }): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      name TEXT PRIMARY KEY,
      applied_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS _gov_config (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS response_teams (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL UNIQUE,
      specialty TEXT NOT NULL,
      is_active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS severity_level_policy (
      level TEXT PRIMARY KEY CHECK (level IN ('junior','senior')),
      allowed_severities_json TEXT NOT NULL,
      updated_by TEXT,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS role_requests (
      id TEXT PRIMARY KEY,
      requester_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      requested_role TEXT NOT NULL CHECK (requested_role IN ('external_reporter','incident_response','security_analyst','it_admin','executive','auditor')),
      requested_team_id TEXT REFERENCES response_teams(id) ON DELETE RESTRICT,
      requested_level TEXT CHECK (requested_level IS NULL OR requested_level IN ('junior','senior')),
      justification TEXT NOT NULL CHECK (length(trim(justification)) >= 50 AND length(justification) <= 1500),
      supervisor TEXT NOT NULL CHECK (length(trim(supervisor)) >= 2),
      department TEXT NOT NULL CHECK (length(trim(department)) >= 2),
      chain_id TEXT NOT NULL,
      attempt_number INTEGER NOT NULL CHECK (attempt_number BETWEEN 1 AND 3),
      status TEXT NOT NULL CHECK (status IN ('submitted','with_ciso','approved','executing','completed','rejected','exhausted','expired','cancelled','sent_back')),
      previous_rejection_response TEXT,
      risk_flags_json TEXT NOT NULL DEFAULT '[]',
      cooling_off_until TEXT,
      reminded_at TEXT,
      escalated_at TEXT,
      expires_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    -- Enforce at most ONE open role request per person at the database level
    CREATE UNIQUE INDEX IF NOT EXISTS idx_role_requests_one_open
      ON role_requests(requester_id)
      WHERE status IN ('submitted','with_ciso','approved','executing','sent_back');

    CREATE INDEX IF NOT EXISTS idx_role_requests_chain ON role_requests(chain_id, attempt_number DESC);
    CREATE INDEX IF NOT EXISTS idx_role_requests_status ON role_requests(status, created_at DESC);

    CREATE TABLE IF NOT EXISTS role_request_attachments (
      id TEXT PRIMARY KEY,
      request_id TEXT REFERENCES role_requests(id) ON DELETE RESTRICT,
      uploader_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      purpose TEXT NOT NULL CHECK (purpose IN ('justification','signed_approval_doc')),
      original_name TEXT NOT NULL,
      storage_name TEXT NOT NULL UNIQUE,
      mime TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      sha256 TEXT NOT NULL,
      uploaded_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS role_request_decisions (
      id TEXT PRIMARY KEY,
      request_id TEXT NOT NULL REFERENCES role_requests(id) ON DELETE RESTRICT,
      decider_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      decision TEXT NOT NULL CHECK (decision IN ('approved','rejected','approved_alternative','exhausted_alternative','exhausted_no_change','sent_back','cancelled','expired','escalated')),
      reason TEXT NOT NULL,
      approved_role TEXT CHECK (approved_role IS NULL OR approved_role IN ('system_admin','security_analyst','incident_response','employee','security_manager','it_admin','executive','auditor','external_reporter')),
      approved_team_id TEXT REFERENCES response_teams(id) ON DELETE RESTRICT,
      approved_level TEXT CHECK (approved_level IS NULL OR approved_level IN ('junior','senior')),
      alternative_role TEXT CHECK (alternative_role IS NULL OR alternative_role IN ('system_admin','security_analyst','incident_response','employee','security_manager','it_admin','executive','auditor','external_reporter')),
      decided_at TEXT NOT NULL,
      step_up_verified_at TEXT NOT NULL,
      content_hash TEXT NOT NULL,
      approval_doc_attachment_id TEXT REFERENCES role_request_attachments(id) ON DELETE RESTRICT,
      expires_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_role_decisions_request ON role_request_decisions(request_id, decided_at DESC);

    CREATE TABLE IF NOT EXISTS role_grants (
      id TEXT PRIMARY KEY,
      request_id TEXT NOT NULL REFERENCES role_requests(id) ON DELETE RESTRICT,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      role TEXT NOT NULL CHECK (role IN ('system_admin','security_analyst','incident_response','employee','security_manager','it_admin','executive','auditor','external_reporter')),
      team_id TEXT REFERENCES response_teams(id) ON DELETE RESTRICT,
      level TEXT CHECK (level IS NULL OR level IN ('junior','senior')),
      approval_id TEXT NOT NULL UNIQUE REFERENCES role_request_decisions(id) ON DELETE RESTRICT,
      executed_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      executed_at TEXT NOT NULL,
      consumed INTEGER NOT NULL CHECK (consumed = 1),
      expires_at TEXT NOT NULL,
      content_hash TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_role_grants_user ON role_grants(user_id, executed_at DESC);

    CREATE TABLE IF NOT EXISTS team_members (
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      team_id TEXT NOT NULL REFERENCES response_teams(id) ON DELETE RESTRICT,
      level TEXT NOT NULL CHECK (level IN ('junior','senior')),
      approval_id TEXT NOT NULL REFERENCES role_request_decisions(id) ON DELETE RESTRICT,
      assigned_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      assigned_at TEXT NOT NULL,
      PRIMARY KEY (user_id, team_id)
    );

    CREATE TABLE IF NOT EXISTS role_cooling_off (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      role TEXT NOT NULL,
      chain_id TEXT NOT NULL UNIQUE,
      until_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_cooling_off_user ON role_cooling_off(user_id, role, until_at DESC);

    CREATE TABLE IF NOT EXISTS admin_action_requests (
      id TEXT PRIMARY KEY,
      requester_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      action_type TEXT NOT NULL CHECK (action_type IN ('create_account','issue_credentials','set_account_enabled','change_role_team','verify_external_reporter','change_policy','toggle_connector','rotate_connector_secret','emergency_suspend')),
      target_user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
      target_key TEXT,
      payload_json TEXT NOT NULL,
      payload_hash TEXT NOT NULL,
      reason TEXT NOT NULL CHECK (length(trim(reason)) >= 10),
      status TEXT NOT NULL CHECK (status IN ('pending_ciso','approved','denied','executed','expired','cancelled','emergency_pending_review','emergency_confirmed','emergency_restored')),
      is_emergency_exception INTEGER NOT NULL DEFAULT 0,
      review_due_at TEXT,
      reminded_at TEXT,
      escalated_at TEXT,
      expires_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_admin_action_req_status ON admin_action_requests(status, created_at DESC);

    CREATE TABLE IF NOT EXISTS admin_action_approvals (
      id TEXT PRIMARY KEY,
      request_id TEXT NOT NULL REFERENCES admin_action_requests(id) ON DELETE RESTRICT,
      decider_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      decision TEXT NOT NULL CHECK (decision IN ('approved','denied','confirmed_exception','restored_exception')),
      reason TEXT NOT NULL,
      step_up_verified_at TEXT NOT NULL,
      content_hash TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      decided_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_admin_action_appr_req ON admin_action_approvals(request_id, decided_at DESC);

    CREATE TABLE IF NOT EXISTS admin_action_executions (
      id TEXT PRIMARY KEY,
      request_id TEXT NOT NULL REFERENCES admin_action_requests(id) ON DELETE RESTRICT,
      approval_id TEXT NOT NULL UNIQUE REFERENCES admin_action_approvals(id) ON DELETE RESTRICT,
      executed_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      executed_at TEXT NOT NULL,
      payload_hash TEXT NOT NULL,
      outcome TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS credential_invitations (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      email TEXT NOT NULL COLLATE NOCASE,
      token_hash TEXT NOT NULL UNIQUE,
      issued_by TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      approval_id TEXT REFERENCES admin_action_approvals(id) ON DELETE RESTRICT,
      requires_mfa INTEGER NOT NULL DEFAULT 0,
      expires_at TEXT NOT NULL,
      consumed_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_cred_invites_user ON credential_invitations(user_id, created_at DESC);

    -- Request-gated System Administrator password changes (one open request per user, 24h TTL, single-use)
    CREATE TABLE IF NOT EXISTS password_change_requests (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      reason TEXT NOT NULL CHECK (length(trim(reason)) >= 10),
      status TEXT NOT NULL CHECK (status IN ('pending','fulfilled','rejected','cancelled','expired')),
      requested_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      handled_by TEXT REFERENCES users(id) ON DELETE RESTRICT,
      handled_at TEXT,
      admin_note TEXT
    );

    CREATE UNIQUE INDEX IF NOT EXISTS idx_password_req_one_open
      ON password_change_requests(user_id) WHERE status = 'pending';

    -- Enforce Incident Response Team requests always include team and level
    CREATE TRIGGER IF NOT EXISTS trg_role_requests_ir_fields
    BEFORE INSERT ON role_requests
    BEGIN
      SELECT CASE
        WHEN NEW.requested_role = 'incident_response' AND (NEW.requested_team_id IS NULL OR NEW.requested_level IS NULL)
        THEN RAISE(ABORT, 'Incident Response requests require both team and level.')
      END;
    END;

    -- Enforce Separation of Duties: no user may hold BOTH CISO and System Administrator
    CREATE TRIGGER IF NOT EXISTS trg_no_ciso_and_sysadmin_insert
    BEFORE INSERT ON user_roles
    BEGIN
      SELECT CASE
        WHEN NEW.role = 'system_admin' AND EXISTS (
          SELECT 1 FROM user_roles WHERE user_id = NEW.user_id AND role = 'security_manager'
        ) THEN RAISE(ABORT, 'Separation of duties: a user cannot hold both Security Manager/CISO and System Administrator roles.')
        WHEN NEW.role = 'security_manager' AND EXISTS (
          SELECT 1 FROM user_roles WHERE user_id = NEW.user_id AND role = 'system_admin'
        ) THEN RAISE(ABORT, 'Separation of duties: a user cannot hold both Security Manager/CISO and System Administrator roles.')
      END;
    END;

    CREATE TRIGGER IF NOT EXISTS trg_no_ciso_and_sysadmin_update
    BEFORE UPDATE OF role, user_id ON user_roles
    BEGIN
      SELECT CASE
        WHEN NEW.role = 'system_admin' AND EXISTS (
          SELECT 1 FROM user_roles WHERE user_id = NEW.user_id AND role = 'security_manager'
        ) THEN RAISE(ABORT, 'Separation of duties: a user cannot hold both Security Manager/CISO and System Administrator roles.')
        WHEN NEW.role = 'security_manager' AND EXISTS (
          SELECT 1 FROM user_roles WHERE user_id = NEW.user_id AND role = 'system_admin'
        ) THEN RAISE(ABORT, 'Separation of duties: a user cannot hold both Security Manager/CISO and System Administrator roles.')
      END;
    END;

    -- Enforce decision Separation of Duties & mandatory reason >= 20 chars for rejections/changes
    CREATE TRIGGER IF NOT EXISTS trg_role_request_decisions_sod
    BEFORE INSERT ON role_request_decisions
    BEGIN
      SELECT CASE
        WHEN NEW.decision NOT IN ('cancelled','expired','escalated')
             AND NEW.decider_id = (SELECT requester_id FROM role_requests WHERE id = NEW.request_id)
        THEN RAISE(ABORT, 'Separation of duties: requester cannot decide their own role request.')
        WHEN NEW.decision IN ('rejected','approved_alternative','exhausted_alternative','exhausted_no_change','sent_back')
             AND length(trim(NEW.reason)) < 20
        THEN RAISE(ABORT, 'Reason of at least 20 characters is mandatory for rejections or changes.')
      END;
    END;

    -- Strictly append-only decision ledger
    CREATE TRIGGER IF NOT EXISTS trg_role_request_decisions_no_upd
    BEFORE UPDATE ON role_request_decisions
    BEGIN
      SELECT RAISE(ABORT, 'role_request_decisions is append-only.');
    END;
    CREATE TRIGGER IF NOT EXISTS trg_role_request_decisions_no_del
    BEFORE DELETE ON role_request_decisions
    BEGIN
      SELECT RAISE(ABORT, 'role_request_decisions is append-only.');
    END;

    -- Validate EVERY role_grants row against an approved, unexpired, unused, hash-matched CISO decision
    CREATE TRIGGER IF NOT EXISTS trg_role_grants_validate_insert
    BEFORE INSERT ON role_grants
    BEGIN
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM role_request_decisions d
          JOIN role_requests r ON r.id = d.request_id
          WHERE d.id = NEW.approval_id
            AND d.request_id = NEW.request_id
            AND d.decision IN ('approved','approved_alternative','exhausted_alternative')
            AND r.requester_id = NEW.user_id
            AND d.content_hash = NEW.content_hash
            AND d.expires_at >= NEW.executed_at
            AND COALESCE(d.approved_role, d.alternative_role) = NEW.role
            AND COALESCE(d.approved_team_id, '') = COALESCE(NEW.team_id, '')
            AND COALESCE(d.approved_level, '') = COALESCE(NEW.level, '')
            AND NEW.executed_by != d.decider_id
            AND NEW.executed_by != r.requester_id
        )
        THEN RAISE(ABORT, 'Grant rejected by database: missing matching approved, unexpired CISO decision or 3-party SoD violated.')
      END;
    END;

    CREATE TRIGGER IF NOT EXISTS trg_role_grants_no_upd
    BEFORE UPDATE ON role_grants
    BEGIN
      SELECT RAISE(ABORT, 'role_grants is append-only.');
    END;
    CREATE TRIGGER IF NOT EXISTS trg_role_grants_no_del
    BEFORE DELETE ON role_grants
    BEGIN
      SELECT RAISE(ABORT, 'role_grants is append-only.');
    END;

    -- Block direct/unauthorized writes into user_roles for privileged roles once governance enforcement is enabled
    CREATE TRIGGER IF NOT EXISTS trg_user_roles_require_grant_ins
    BEFORE INSERT ON user_roles
    WHEN (SELECT value FROM _gov_config WHERE key = 'enforce_grants') = '1'
      AND NEW.role NOT IN ('employee','external_reporter')
    BEGIN
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM role_grants g
          JOIN role_request_decisions d ON d.id = g.approval_id
          WHERE g.user_id = NEW.user_id
            AND g.role = NEW.role
            AND g.consumed = 1
            AND g.content_hash = d.content_hash
            AND d.decision IN ('approved','approved_alternative','exhausted_alternative')
            AND g.executed_at <= d.expires_at
        )
        THEN RAISE(ABORT, 'Database policy violation: cannot write privileged role into user_roles without an approved, unexpired, hash-verified CISO role_grant.')
      END;
    END;

    CREATE TRIGGER IF NOT EXISTS trg_user_roles_require_grant_upd
    BEFORE UPDATE OF role, user_id ON user_roles
    WHEN (SELECT value FROM _gov_config WHERE key = 'enforce_grants') = '1'
      AND NEW.role NOT IN ('employee','external_reporter')
    BEGIN
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM role_grants g
          JOIN role_request_decisions d ON d.id = g.approval_id
          WHERE g.user_id = NEW.user_id
            AND g.role = NEW.role
            AND g.consumed = 1
            AND g.content_hash = d.content_hash
            AND d.decision IN ('approved','approved_alternative','exhausted_alternative')
            AND g.executed_at <= d.expires_at
        )
        THEN RAISE(ABORT, 'Database policy violation: cannot update privileged role without an approved, unexpired, hash-verified CISO role_grant.')
      END;
    END;

    -- Block direct writes into team_members without an approved, hash-verified role_grant matching user, team, and level
    CREATE TRIGGER IF NOT EXISTS trg_team_members_require_grant_ins
    BEFORE INSERT ON team_members
    BEGIN
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM role_grants g
          JOIN role_request_decisions d ON d.id = g.approval_id
          WHERE g.approval_id = NEW.approval_id
            AND g.user_id = NEW.user_id
            AND g.team_id = NEW.team_id
            AND g.level = NEW.level
            AND g.content_hash = d.content_hash
            AND d.decision IN ('approved','approved_alternative','exhausted_alternative')
        )
        THEN RAISE(ABORT, 'Database policy violation: team membership requires a matching approved CISO role_grant.')
      END;
    END;

    CREATE TRIGGER IF NOT EXISTS trg_team_members_require_grant_upd
    BEFORE UPDATE OF team_id, level, user_id, approval_id ON team_members
    BEGIN
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM role_grants g
          JOIN role_request_decisions d ON d.id = g.approval_id
          WHERE g.approval_id = NEW.approval_id
            AND g.user_id = NEW.user_id
            AND g.team_id = NEW.team_id
            AND g.level = NEW.level
            AND g.content_hash = d.content_hash
            AND d.decision IN ('approved','approved_alternative','exhausted_alternative')
        )
        THEN RAISE(ABORT, 'Database policy violation: team membership update requires a matching approved CISO role_grant.')
      END;
    END;

    -- Admin action approvals SoD + append-only
    CREATE TRIGGER IF NOT EXISTS trg_admin_action_approvals_sod
    BEFORE INSERT ON admin_action_approvals
    BEGIN
      SELECT CASE
        WHEN NEW.decider_id = (SELECT requester_id FROM admin_action_requests WHERE id = NEW.request_id)
        THEN RAISE(ABORT, 'Separation of duties: requester cannot approve their own administrative action.')
        WHEN NEW.decision IN ('denied','restored_exception') AND length(trim(NEW.reason)) < 20
        THEN RAISE(ABORT, 'Reason of at least 20 characters is mandatory for denied actions or restored exceptions.')
      END;
    END;

    CREATE TRIGGER IF NOT EXISTS trg_admin_action_approvals_no_upd
    BEFORE UPDATE ON admin_action_approvals
    BEGIN
      SELECT RAISE(ABORT, 'admin_action_approvals is append-only.');
    END;
    CREATE TRIGGER IF NOT EXISTS trg_admin_action_approvals_no_del
    BEFORE DELETE ON admin_action_approvals
    BEGIN
      SELECT RAISE(ABORT, 'admin_action_approvals is append-only.');
    END;

    -- Validate admin action execution matches an approved, unexpired, unused, hash-verified approval
    CREATE TRIGGER IF NOT EXISTS trg_admin_action_executions_validate
    BEFORE INSERT ON admin_action_executions
    BEGIN
      SELECT CASE
        WHEN NOT EXISTS (
          SELECT 1 FROM admin_action_approvals a
          JOIN admin_action_requests r ON r.id = a.request_id
          WHERE a.id = NEW.approval_id
            AND a.request_id = NEW.request_id
            AND a.decision = 'approved'
            AND r.payload_hash = NEW.payload_hash
            AND a.expires_at >= NEW.executed_at
            AND NEW.executed_by != a.decider_id
        )
        THEN RAISE(ABORT, 'Database policy violation: admin action execution requires an approved, unexpired, hash-verified CISO approval.')
      END;
    END;

    CREATE TRIGGER IF NOT EXISTS trg_admin_action_executions_no_upd
    BEFORE UPDATE ON admin_action_executions
    BEGIN
      SELECT RAISE(ABORT, 'admin_action_executions is append-only.');
    END;
    CREATE TRIGGER IF NOT EXISTS trg_admin_action_executions_no_del
    BEFORE DELETE ON admin_action_executions
    BEGIN
      SELECT RAISE(ABORT, 'admin_action_executions is append-only.');
    END;
  `);

  // Seed default teams idempotently
  const now = new Date().toISOString();
  const teamCount = (db.prepare('SELECT COUNT(*) as c FROM response_teams').get() as { c: number }).c;
  if (teamCount === 0) {
    const insTeam = db.prepare(
      'INSERT OR IGNORE INTO response_teams (id, name, specialty, is_active, created_at) VALUES (?, ?, ?, 1, ?)'
    );
    insTeam.run('team-soc', 'Security Operations Center (SOC)', 'Alert monitoring, first review, and case routing', now);
    insTeam.run('team-soc-csirt', 'CSIRT / Core Response', 'Enterprise intrusion triage & containment', now);
    insTeam.run('team-cloud-ir', 'Cloud & Endpoint IR', 'Cloud identities, SaaS, and endpoint response', now);
    insTeam.run('team-ot-grid', 'OT / Grid Defense', 'Industrial control and substation security', now);
    insTeam.run('team-dfir', 'Digital Forensics (DFIR)', 'Memory, disk, and malware forensics', now);
  }

  // Seed default responder level -> assignable severity policy idempotently
  const sevCount = (db.prepare('SELECT COUNT(*) as c FROM severity_level_policy').get() as { c: number }).c;
  if (sevCount === 0) {
    const insSev = db.prepare(
      'INSERT OR IGNORE INTO severity_level_policy (level, allowed_severities_json, updated_by, updated_at) VALUES (?, ?, NULL, ?)'
    );
    insSev.run('junior', JSON.stringify(['low', 'medium']), now);
    insSev.run('senior', JSON.stringify(['low', 'medium', 'high', 'critical']), now);
  }

  // Seed governance policy thresholds idempotently
  const govPolicies: Array<[string, unknown]> = [
    ['gov_cooling_off_days', 30],
    ['gov_approval_validity_days', 7],
    ['gov_reminder_business_days', 3],
    ['gov_escalate_days', 7],
    ['gov_expire_days', 14],
    ['gov_emergency_suspend_enabled', true],
    ['gov_signed_approval_doc_enabled', true],
    ['gov_dual_control_enforced', true],
  ];
  const insPol = db.prepare(
    'INSERT OR IGNORE INTO policy_settings (key, value_json, updated_by, updated_at) VALUES (?, ?, NULL, ?)'
  );
  for (const [k, v] of govPolicies) {
    insPol.run(k, JSON.stringify(v), now);
  }

  // Record named migration
  db.prepare('INSERT OR IGNORE INTO schema_migrations (name, applied_at) VALUES (?, ?)').run(
    ACCESS_GOVERNANCE_MIGRATION,
    now
  );

  // Enable grant enforcement trigger only after existing seed users are populated
  if (options?.enforceGrantsNow !== false) {
    const existingUsers = (db.prepare('SELECT COUNT(*) as c FROM users').get() as { c: number }).c;
    if (existingUsers > 0) {
      db.prepare("INSERT OR REPLACE INTO _gov_config (key, value) VALUES ('enforce_grants', '1')").run();
    }
  }
}

export function enableStrictGrantEnforcement(db: DatabaseSync): void {
  db.prepare("INSERT OR REPLACE INTO _gov_config (key, value) VALUES ('enforce_grants', '1')").run();
}
