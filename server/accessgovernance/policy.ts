import type { DatabaseSync } from 'node:sqlite';
import type { RoleName, SeverityLevel } from '../../src/shared/types.ts';
import { isDisposableEmail } from '../../src/shared/validation.ts';
import {
  FORBIDDEN_SELF_REQUEST_ROLES,
  PRIVILEGED_ROLES,
  type AdminActionApproval,
  type AdminActionRequest,
  type RequestableRole,
  type RoleRequest,
  type RoleRequestDecision,
  type TeamLevel,
} from './domain.ts';
import { AccessGovernanceRepository } from './repository.ts';

export class GovernanceError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string
  ) {
    super(message);
    this.name = 'GovernanceError';
  }
}

export class DualControlGuard {
  constructor(private readonly repo: AccessGovernanceRepository) {}

  computeRiskFlags(params: {
    email: string;
    accountCreatedAt: string;
    requestedRole: RequestableRole;
    department: string;
    requestedTeamName?: string | null;
    nowIso?: string;
  }): string[] {
    const flags: string[] = [];
    const nowMs = params.nowIso ? Date.parse(params.nowIso) : Date.now();
    const ageDays = (nowMs - Date.parse(params.accountCreatedAt)) / 86400_000;
    if (ageDays < 7) {
      flags.push('new_account');
    }
    if (isDisposableEmail(params.email)) {
      flags.push('disposable_email');
    }
    if (PRIVILEGED_ROLES.has(params.requestedRole)) {
      flags.push('privileged_role');
    }
    if (params.requestedRole === 'incident_response') {
      const dept = params.department.toLowerCase();
      const unusualDept = !/(csirt|cert|soc|security|cyber|it|infra|incident|ops|operations)/.test(dept);
      const isOtTeam = Boolean(params.requestedTeamName && /ot|grid/i.test(params.requestedTeamName));
      if (unusualDept || (isOtTeam && !/(ot|grid|scada|substation|industrial|security)/.test(dept))) {
        flags.push('unusual_team');
      }
    }
    return flags;
  }

  assertStepUpRecent(stepUpVerifiedAt: string | null | undefined, nowIso = new Date().toISOString()): void {
    if (!stepUpVerifiedAt) {
      throw new GovernanceError(
        403,
        'STEP_UP_REQUIRED',
        'Step-up verification (password or authenticator code within the last 5 minutes) is required for this decision.'
      );
    }
    const diffMs = Date.parse(nowIso) - Date.parse(stepUpVerifiedAt);
    if (Number.isNaN(diffMs) || diffMs > 5 * 60_000 || diffMs < -60_000) {
      throw new GovernanceError(
        403,
        'STEP_UP_REQUIRED',
        'Your step-up verification has expired. Re-confirm with your password or authenticator code.'
      );
    }
  }

  assertCanRequestRole(params: {
    userId: string;
    requestedRole: RoleName;
    requestedTeamId?: string | null;
    requestedLevel?: TeamLevel | null;
    nowIso?: string;
  }): void {
    const nowIso = params.nowIso ?? new Date().toISOString();
    const user = this.repo.getUserSummary(params.userId);
    if (!user) {
      throw new GovernanceError(404, 'USER_NOT_FOUND', 'Account not found.');
    }
    if (!user.isActive) {
      throw new GovernanceError(403, 'ACCOUNT_INACTIVE', 'Suspended or inactive accounts cannot request new roles.');
    }
    if (!user.emailVerified) {
      throw new GovernanceError(403, 'EMAIL_UNVERIFIED', 'Verify your email address before requesting a role.');
    }
    if (FORBIDDEN_SELF_REQUEST_ROLES.has(params.requestedRole)) {
      throw new GovernanceError(
        403,
        'ROLE_NOT_REQUESTABLE',
        'System Administrator and Security Manager / CISO roles can never be requested through this form.'
      );
    }
    const open = this.repo.getOpenRoleRequestForUser(params.userId);
    if (open) {
      throw new GovernanceError(
        409,
        'OPEN_REQUEST_EXISTS',
        'You already have an open role request. Cancel or wait for it to finish before submitting another.'
      );
    }
    const cool = this.repo.getActiveCoolingOff(params.userId, params.requestedRole, nowIso);
    if (cool) {
      throw new GovernanceError(
        403,
        'COOLING_OFF_ACTIVE',
        `This role cannot be requested again until ${cool.until_at.slice(0, 10)} due to the cooling-off period after 3 rejections.`
      );
    }
    if (params.requestedRole === 'incident_response') {
      if (!params.requestedTeamId || !params.requestedLevel) {
        throw new GovernanceError(
          400,
          'TEAM_LEVEL_REQUIRED',
          'Incident Response Team requests require both a team and a level (junior or senior).'
        );
      }
      const team = this.repo.getTeamById(params.requestedTeamId);
      if (!team || team.isActive !== 1) {
        throw new GovernanceError(400, 'INVALID_TEAM', 'Selected response team does not exist or is inactive.');
      }
    }
  }

  assertCanDecideRoleRequest(params: {
    actorId: string;
    actorRoles: RoleName[];
    request: RoleRequest;
    stepUpVerifiedAt: string | null | undefined;
    nowIso?: string;
  }): void {
    const { actorId, actorRoles, request } = params;
    const isRequesterCiso = (request.props.requesterRoles ?? []).includes('security_manager');

    if (request.requesterId === actorId) {
      throw new GovernanceError(403, 'SOD_SELF_DECISION', 'You cannot approve or reject your own role request.');
    }

    if (isRequesterCiso) {
      if (!actorRoles.includes('executive')) {
        throw new GovernanceError(
          403,
          'EXECUTIVE_REQUIRED',
          'Role requests submitted by a Security Manager / CISO must be decided by Management / Executive.'
        );
      }
    } else if (request.props.escalatedAt) {
      if (!actorRoles.includes('security_manager') && !actorRoles.includes('executive')) {
        throw new GovernanceError(
          403,
          'APPROVER_ROLE_REQUIRED',
          'Only Security Manager / CISO or Management / Executive can decide an escalated request.'
        );
      }
    } else {
      if (!actorRoles.includes('security_manager')) {
        throw new GovernanceError(
          403,
          'CISO_REQUIRED',
          'Only Security Manager / CISO can decide this role request.'
        );
      }
    }

    // Conflict of interest: a user who holds system_admin cannot decide as approver
    if (actorRoles.includes('system_admin')) {
      throw new GovernanceError(
        403,
        'SOD_CONFLICT_OF_INTEREST',
        'Conflict of interest: a System Administrator cannot approve role requests.'
      );
    }

    this.assertStepUpRecent(params.stepUpVerifiedAt, params.nowIso);
  }

  assertCanExecuteGrant(params: {
    actorId: string;
    actorRoles: RoleName[];
    request: RoleRequest;
    decision: RoleRequestDecision;
    requestedPayload?: { role?: string; teamId?: string | null; level?: string | null };
    expectedHash: string;
    nowIso?: string;
  }): void {
    const nowIso = params.nowIso ?? new Date().toISOString();
    const { actorId, actorRoles, request, decision } = params;

    if (!actorRoles.includes('system_admin')) {
      throw new GovernanceError(403, 'SYSADMIN_REQUIRED', 'Only a System Administrator can execute an approved grant.');
    }
    if (actorId === request.requesterId) {
      throw new GovernanceError(403, 'SOD_SELF_EXECUTE', 'You cannot execute your own role request.');
    }
    if (actorId === decision.deciderId) {
      throw new GovernanceError(403, 'SOD_SAME_APPROVER_EXECUTOR', 'The approver and executor must be different people.');
    }
    if (!decision.isApproval()) {
      throw new GovernanceError(409, 'NOT_APPROVED', 'This decision is not an executable approval.');
    }
    if (decision.props.consumed) {
      throw new GovernanceError(409, 'APPROVAL_ALREADY_USED', 'This approval has already been executed and consumed.');
    }
    if (decision.isExpired(nowIso)) {
      throw new GovernanceError(409, 'APPROVAL_EXPIRED', 'This approval validity window (7 days) has expired.');
    }
    if (decision.contentHash !== params.expectedHash) {
      throw new GovernanceError(409, 'HASH_MISMATCH', 'Approval content hash mismatch. Grant cannot be executed.');
    }

    const approvedRole = decision.approvedRole;
    if (params.requestedPayload?.role && params.requestedPayload.role !== approvedRole) {
      throw new GovernanceError(
        409,
        'GRANT_TAMPER_BLOCKED',
        `System Administrator cannot change the approved role (${approvedRole}).`
      );
    }
    if (
      params.requestedPayload?.teamId !== undefined &&
      (params.requestedPayload.teamId ?? null) !== (decision.props.approvedTeamId ?? null)
    ) {
      throw new GovernanceError(
        409,
        'GRANT_TAMPER_BLOCKED',
        'System Administrator cannot change the approved team.'
      );
    }
    if (
      params.requestedPayload?.level !== undefined &&
      (params.requestedPayload.level ?? null) !== (decision.props.approvedLevel ?? null)
    ) {
      throw new GovernanceError(
        409,
        'GRANT_TAMPER_BLOCKED',
        'System Administrator cannot change the approved responder level.'
      );
    }

    const target = this.repo.getUserSummary(request.requesterId);
    if (!target || !target.isActive || !target.emailVerified) {
      throw new GovernanceError(
        409,
        'ACCOUNT_NOT_ELIGIBLE',
        'The target account is inactive or unverified. Send the request back to the CISO with a reason.'
      );
    }
  }

  assertCanApproveAdminAction(params: {
    actorId: string;
    actorRoles: RoleName[];
    request: AdminActionRequest;
    stepUpVerifiedAt: string | null | undefined;
    nowIso?: string;
  }): void {
    if (params.request.props.requesterId === params.actorId) {
      throw new GovernanceError(
        403,
        'SOD_SELF_APPROVAL',
        'Separation of duties: you cannot approve an administrative action that you requested.'
      );
    }
    if (!params.actorRoles.includes('security_manager')) {
      throw new GovernanceError(
        403,
        'CISO_REQUIRED',
        'Only Security Manager / CISO can approve sensitive System Administrator actions.'
      );
    }
    if (params.actorRoles.includes('system_admin')) {
      throw new GovernanceError(
        403,
        'SOD_CONFLICT_OF_INTEREST',
        'A user holding System Administrator cannot approve administrative actions.'
      );
    }
    this.assertStepUpRecent(params.stepUpVerifiedAt, params.nowIso);
  }

  assertCanExecuteAdminAction(params: {
    actorId: string;
    actorRoles: RoleName[];
    request: AdminActionRequest;
    approval: AdminActionApproval;
    recomputedPayloadHash: string;
    nowIso?: string;
  }): void {
    const nowIso = params.nowIso ?? new Date().toISOString();
    if (!params.actorRoles.includes('system_admin')) {
      throw new GovernanceError(403, 'SYSADMIN_REQUIRED', 'System Administrator permission required to execute.');
    }
    if (params.actorId === params.approval.deciderId) {
      throw new GovernanceError(403, 'SOD_SAME_APPROVER_EXECUTOR', 'Approver and executor must be different people.');
    }
    if (params.approval.decision !== 'approved') {
      throw new GovernanceError(409, 'NOT_APPROVED', 'This administrative action is not approved.');
    }
    if (new Date(params.approval.expiresAt).getTime() < new Date(nowIso).getTime()) {
      throw new GovernanceError(409, 'APPROVAL_EXPIRED', 'This approval has expired.');
    }
    if (params.request.payloadHash !== params.recomputedPayloadHash) {
      throw new GovernanceError(409, 'HASH_MISMATCH', 'Action payload no longer matches the approved hash.');
    }
  }
}

export function canAssignIncidentSeverityToResponder(
  db: DatabaseSync,
  responderId: string,
  severity: SeverityLevel
): { allowed: boolean; reason?: string } {
  const member = db
    .prepare('SELECT level FROM team_members WHERE user_id = ? ORDER BY CASE level WHEN \'senior\' THEN 1 ELSE 2 END LIMIT 1')
    .get(responderId) as { level: TeamLevel } | undefined;
  if (!member) {
    // Allow legacy seeded responders only if they have no explicit team_members row yet; once enrolled, strictly enforce policy.
    return { allowed: true };
  }
  const policy = db
    .prepare('SELECT allowed_severities_json FROM severity_level_policy WHERE level = ?')
    .get(member.level) as { allowed_severities_json: string } | undefined;
  if (!policy) return { allowed: true };
  const allowed = JSON.parse(policy.allowed_severities_json) as string[];
  if (!allowed.includes(severity)) {
    return {
      allowed: false,
      reason: `Responder level "${member.level}" may only be assigned ${allowed.join(', ')} incidents (cannot assign ${severity}).`,
    };
  }
  return { allowed: true };
}
