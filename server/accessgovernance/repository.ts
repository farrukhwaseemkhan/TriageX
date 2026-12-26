import type { DatabaseSync } from 'node:sqlite';
import type { RoleName } from '../../src/shared/types.ts';
import {
  AdminActionApproval,
  AdminActionRequest,
  RoleGrant,
  RoleRequest,
  RoleRequestDecision,
  type AdminActionStatus,
  type AdminActionType,
  type AdminApprovalDecision,
  type RequestableRole,
  type RoleDecisionType,
  type RoleRequestStatus,
  type TeamLevel,
} from './domain.ts';

export class AccessGovernanceRepository {
  constructor(private readonly db: DatabaseSync) {}

  getPolicyValue<T>(key: string, fallback: T): T {
    const row = this.db.prepare('SELECT value_json FROM policy_settings WHERE key = ?').get(key) as
      | { value_json: string }
      | undefined;
    if (!row) return fallback;
    try {
      return JSON.parse(row.value_json) as T;
    } catch {
      return fallback;
    }
  }

  listTeams() {
    return this.db
      .prepare('SELECT id, name, specialty, is_active as isActive FROM response_teams WHERE is_active = 1 ORDER BY name ASC')
      .all() as Array<{ id: string; name: string; specialty: string; isActive: number }>;
  }

  getTeamById(teamId: string) {
    return this.db
      .prepare('SELECT id, name, specialty, is_active as isActive FROM response_teams WHERE id = ?')
      .get(teamId) as { id: string; name: string; specialty: string; isActive: number } | undefined;
  }

  listSeverityLevelPolicy() {
    const rows = this.db
      .prepare('SELECT level, allowed_severities_json, updated_at FROM severity_level_policy ORDER BY level ASC')
      .all() as Array<{ level: TeamLevel; allowed_severities_json: string; updated_at: string }>;
    return rows.map((r) => ({
      level: r.level,
      allowedSeverities: JSON.parse(r.allowed_severities_json) as string[],
      updatedAt: r.updated_at,
    }));
  }

  getUserSummary(userId: string) {
    const row = this.db
      .prepare(
        `SELECT u.id, u.email, u.full_name, u.display_name, u.department, u.job_title,
                u.is_active, u.email_verified, u.is_verified_external, u.mfa_enabled, u.created_at,
                (SELECT GROUP_CONCAT(ur.role) FROM user_roles ur WHERE ur.user_id = u.id) as roles_csv
         FROM users u WHERE u.id = ?`
      )
      .get(userId) as Record<string, unknown> | undefined;
    if (!row) return null;
    const rolesCsv = String(row.roles_csv ?? '');
    return {
      id: String(row.id),
      email: String(row.email),
      fullName: String(row.full_name),
      displayName: String(row.display_name),
      department: String(row.department),
      jobTitle: String(row.job_title),
      isActive: Number(row.is_active) === 1,
      emailVerified: Number(row.email_verified) === 1,
      isVerifiedExternal: Number(row.is_verified_external) === 1,
      mfaEnabled: Number(row.mfa_enabled) === 1,
      createdAt: String(row.created_at),
      roles: rolesCsv ? (rolesCsv.split(',').filter(Boolean) as RoleName[]) : [],
    };
  }

  listUsersByRole(roles: RoleName[]): Array<{ id: string; email: string; fullName: string }> {
    if (roles.length === 0) return [];
    const ph = roles.map(() => '?').join(',');
    return this.db
      .prepare(
        `SELECT DISTINCT u.id, u.email, u.full_name as fullName
         FROM users u JOIN user_roles ur ON ur.user_id = u.id
         WHERE u.is_active = 1 AND ur.role IN (${ph})`
      )
      .all(...roles) as Array<{ id: string; email: string; fullName: string }>;
  }

  getActiveCoolingOff(userId: string, role: string, nowIso: string) {
    return this.db
      .prepare(
        `SELECT id, user_id, role, chain_id, until_at, created_at
         FROM role_cooling_off
         WHERE user_id = ? AND role = ? AND until_at > ?
         ORDER BY until_at DESC LIMIT 1`
      )
      .get(userId, role, nowIso) as
      | { id: string; user_id: string; role: string; chain_id: string; until_at: string; created_at: string }
      | undefined;
  }

  listCoolingOffForUser(userId: string, nowIso: string) {
    return this.db
      .prepare(
        `SELECT role, until_at as untilAt, chain_id as chainId
         FROM role_cooling_off
         WHERE user_id = ? AND until_at > ?
         ORDER BY until_at DESC`
      )
      .all(userId, nowIso) as Array<{ role: string; untilAt: string; chainId: string }>;
  }

  getOpenRoleRequestForUser(userId: string): RoleRequest | null {
    const rows = this.queryRoleRequests(
      `WHERE rr.requester_id = ? AND rr.status IN ('submitted','with_ciso','approved','executing','sent_back') LIMIT 1`,
      [userId]
    );
    return rows[0] ?? null;
  }

  getLatestRequestInChain(chainId: string): RoleRequest | null {
    const rows = this.queryRoleRequests('WHERE rr.chain_id = ? ORDER BY rr.attempt_number DESC LIMIT 1', [chainId]);
    return rows[0] ?? null;
  }

  getRoleRequestById(id: string): RoleRequest | null {
    const rows = this.queryRoleRequests('WHERE rr.id = ? LIMIT 1', [id]);
    return rows[0] ?? null;
  }

  queryRoleRequests(whereOrderClause = '', params: Array<string | number> = []): RoleRequest[] {
    const rows = this.db
      .prepare(
        `SELECT rr.*,
                u.full_name as requester_name,
                u.email as requester_email,
                u.email_verified as requester_email_verified,
                u.is_active as requester_is_active,
                u.created_at as requester_created_at,
                (SELECT GROUP_CONCAT(ur.role) FROM user_roles ur WHERE ur.user_id = rr.requester_id) as requester_roles_csv,
                t.name as requested_team_name
         FROM role_requests rr
         JOIN users u ON u.id = rr.requester_id
         LEFT JOIN response_teams t ON t.id = rr.requested_team_id
         ${whereOrderClause}`
      )
      .all(...params) as Array<Record<string, unknown>>;

    return rows.map(
      (r) =>
        new RoleRequest({
          id: String(r.id),
          requesterId: String(r.requester_id),
          requesterName: String(r.requester_name),
          requesterEmail: String(r.requester_email),
          requesterEmailVerified: Number(r.requester_email_verified) === 1,
          requesterIsActive: Number(r.requester_is_active) === 1,
          requesterCreatedAt: String(r.requester_created_at),
          requesterRoles: String(r.requester_roles_csv ?? '')
            .split(',')
            .filter(Boolean) as RoleName[],
          requestedRole: r.requested_role as RequestableRole,
          requestedTeamId: r.requested_team_id ? String(r.requested_team_id) : null,
          requestedTeamName: r.requested_team_name ? String(r.requested_team_name) : null,
          requestedLevel: r.requested_level ? (r.requested_level as TeamLevel) : null,
          justification: String(r.justification),
          supervisor: String(r.supervisor),
          department: String(r.department),
          chainId: String(r.chain_id),
          attemptNumber: Number(r.attempt_number),
          status: r.status as RoleRequestStatus,
          previousRejectionResponse: r.previous_rejection_response ? String(r.previous_rejection_response) : null,
          riskFlags: JSON.parse(String(r.risk_flags_json ?? '[]')) as string[],
          coolingOffUntil: r.cooling_off_until ? String(r.cooling_off_until) : null,
          remindedAt: r.reminded_at ? String(r.reminded_at) : null,
          escalatedAt: r.escalated_at ? String(r.escalated_at) : null,
          expiresAt: r.expires_at ? String(r.expires_at) : null,
          createdAt: String(r.created_at),
          updatedAt: String(r.updated_at),
        })
    );
  }

  listDecisionsForRequest(requestId: string): RoleRequestDecision[] {
    const rows = this.db
      .prepare(
        `SELECT d.*, u.full_name as decider_name,
                EXISTS(SELECT 1 FROM role_grants g WHERE g.approval_id = d.id) as is_consumed
         FROM role_request_decisions d
         JOIN users u ON u.id = d.decider_id
         WHERE d.request_id = ?
         ORDER BY d.decided_at DESC`
      )
      .all(requestId) as Array<Record<string, unknown>>;

    return rows.map(
      (r) =>
        new RoleRequestDecision({
          id: String(r.id),
          requestId: String(r.request_id),
          deciderId: String(r.decider_id),
          deciderName: String(r.decider_name),
          decision: r.decision as RoleDecisionType,
          reason: String(r.reason),
          approvedRole: r.approved_role ? (r.approved_role as RoleName) : null,
          approvedTeamId: r.approved_team_id ? String(r.approved_team_id) : null,
          approvedLevel: r.approved_level ? (r.approved_level as TeamLevel) : null,
          alternativeRole: r.alternative_role ? (r.alternative_role as RoleName) : null,
          decidedAt: String(r.decided_at),
          stepUpVerifiedAt: String(r.step_up_verified_at),
          contentHash: String(r.content_hash),
          approvalDocAttachmentId: r.approval_doc_attachment_id ? String(r.approval_doc_attachment_id) : null,
          expiresAt: String(r.expires_at),
          consumed: Number(r.is_consumed) === 1,
        })
    );
  }

  getDecisionById(approvalId: string): RoleRequestDecision | null {
    const rows = this.db
      .prepare(
        `SELECT d.*, u.full_name as decider_name,
                EXISTS(SELECT 1 FROM role_grants g WHERE g.approval_id = d.id) as is_consumed
         FROM role_request_decisions d
         JOIN users u ON u.id = d.decider_id
         WHERE d.id = ? LIMIT 1`
      )
      .all(approvalId) as Array<Record<string, unknown>>;
    const r = rows[0];
    if (!r) return null;
    return new RoleRequestDecision({
      id: String(r.id),
      requestId: String(r.request_id),
      deciderId: String(r.decider_id),
      deciderName: String(r.decider_name),
      decision: r.decision as RoleDecisionType,
      reason: String(r.reason),
      approvedRole: r.approved_role ? (r.approved_role as RoleName) : null,
      approvedTeamId: r.approved_team_id ? String(r.approved_team_id) : null,
      approvedLevel: r.approved_level ? (r.approved_level as TeamLevel) : null,
      alternativeRole: r.alternative_role ? (r.alternative_role as RoleName) : null,
      decidedAt: String(r.decided_at),
      stepUpVerifiedAt: String(r.step_up_verified_at),
      contentHash: String(r.content_hash),
      approvalDocAttachmentId: r.approval_doc_attachment_id ? String(r.approval_doc_attachment_id) : null,
      expiresAt: String(r.expires_at),
      consumed: Number(r.is_consumed) === 1,
    });
  }

  listGrants(): RoleGrant[] {
    const rows = this.db
      .prepare(
        `SELECT g.*, u.full_name as user_name, u.email as user_email,
                ex.full_name as executed_by_name, t.name as team_name
         FROM role_grants g
         JOIN users u ON u.id = g.user_id
         JOIN users ex ON ex.id = g.executed_by
         LEFT JOIN response_teams t ON t.id = g.team_id
         ORDER BY g.executed_at DESC`
      )
      .all() as Array<Record<string, unknown>>;

    return rows.map(
      (r) =>
        new RoleGrant({
          id: String(r.id),
          requestId: String(r.request_id),
          userId: String(r.user_id),
          userName: String(r.user_name),
          userEmail: String(r.user_email),
          role: r.role as RoleName,
          teamId: r.team_id ? String(r.team_id) : null,
          teamName: r.team_name ? String(r.team_name) : null,
          level: r.level ? (r.level as TeamLevel) : null,
          approvalId: String(r.approval_id),
          executedBy: String(r.executed_by),
          executedByName: String(r.executed_by_name),
          executedAt: String(r.executed_at),
          consumed: Number(r.consumed) === 1,
          expiresAt: String(r.expires_at),
          contentHash: String(r.content_hash),
        })
    );
  }

  listAttachmentsForRequest(requestId: string) {
    return this.db
      .prepare(
        `SELECT id, purpose, original_name as originalName, mime, size_bytes as sizeBytes, sha256, uploaded_at as uploadedAt
         FROM role_request_attachments WHERE request_id = ? ORDER BY uploaded_at DESC`
      )
      .all(requestId) as Array<{
      id: string;
      purpose: string;
      originalName: string;
      mime: string;
      sizeBytes: number;
      sha256: string;
      uploadedAt: string;
    }>;
  }

  getAdminActionRequestById(id: string): AdminActionRequest | null {
    const rows = this.queryAdminActionRequests('WHERE r.id = ? LIMIT 1', [id]);
    return rows[0] ?? null;
  }

  queryAdminActionRequests(whereOrderClause = '', params: Array<string | number> = []): AdminActionRequest[] {
    const rows = this.db
      .prepare(
        `SELECT r.*, req.full_name as requester_name, tgt.full_name as target_user_name
         FROM admin_action_requests r
         JOIN users req ON req.id = r.requester_id
         LEFT JOIN users tgt ON tgt.id = r.target_user_id
         ${whereOrderClause}`
      )
      .all(...params) as Array<Record<string, unknown>>;

    return rows.map(
      (r) =>
        new AdminActionRequest({
          id: String(r.id),
          requesterId: String(r.requester_id),
          requesterName: String(r.requester_name),
          actionType: r.action_type as AdminActionType,
          targetUserId: r.target_user_id ? String(r.target_user_id) : null,
          targetUserName: r.target_user_name ? String(r.target_user_name) : null,
          targetKey: r.target_key ? String(r.target_key) : null,
          payload: JSON.parse(String(r.payload_json ?? '{}')) as Record<string, unknown>,
          payloadHash: String(r.payload_hash),
          reason: String(r.reason),
          status: r.status as AdminActionStatus,
          isEmergencyException: Number(r.is_emergency_exception) === 1,
          reviewDueAt: r.review_due_at ? String(r.review_due_at) : null,
          remindedAt: r.reminded_at ? String(r.reminded_at) : null,
          escalatedAt: r.escalated_at ? String(r.escalated_at) : null,
          expiresAt: r.expires_at ? String(r.expires_at) : null,
          createdAt: String(r.created_at),
          updatedAt: String(r.updated_at),
        })
    );
  }

  listApprovalsForAdminAction(requestId: string): AdminActionApproval[] {
    const rows = this.db
      .prepare(
        `SELECT a.*, u.full_name as decider_name
         FROM admin_action_approvals a
         JOIN users u ON u.id = a.decider_id
         WHERE a.request_id = ?
         ORDER BY a.decided_at DESC`
      )
      .all(requestId) as Array<Record<string, unknown>>;

    return rows.map(
      (r) =>
        new AdminActionApproval({
          id: String(r.id),
          requestId: String(r.request_id),
          deciderId: String(r.decider_id),
          deciderName: String(r.decider_name),
          decision: r.decision as AdminApprovalDecision,
          reason: String(r.reason),
          stepUpVerifiedAt: String(r.step_up_verified_at),
          contentHash: String(r.content_hash),
          expiresAt: String(r.expires_at),
          decidedAt: String(r.decided_at),
        })
    );
  }

  hasAdminActionExecution(approvalId: string): boolean {
    const row = this.db
      .prepare('SELECT id FROM admin_action_executions WHERE approval_id = ? LIMIT 1')
      .get(approvalId);
    return Boolean(row);
  }

  listTeamMembers() {
    return this.db
      .prepare(
        `SELECT tm.user_id as userId, u.full_name as userName, tm.team_id as teamId, t.name as teamName,
                tm.level, tm.approval_id as approvalId, tm.assigned_by as assignedBy, tm.assigned_at as assignedAt
         FROM team_members tm
         JOIN users u ON u.id = tm.user_id
         JOIN response_teams t ON t.id = tm.team_id
         ORDER BY t.name ASC, tm.level DESC, u.full_name ASC`
      )
      .all() as Array<{
      userId: string;
      userName: string;
      teamId: string;
      teamName: string;
      level: TeamLevel;
      approvalId: string;
      assignedBy: string;
      assignedAt: string;
    }>;
  }
}
