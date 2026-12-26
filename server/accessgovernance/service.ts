import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { ROLE_LABELS, type RoleName } from '../../src/shared/types.ts';
import { hashPassword, sha256Hex, verifyTotpCode } from '../security.ts';
import { validatePasswordStrength } from '../../src/shared/validation.ts';
import {
  computeAdminActionHash,
  computeAdminApprovalHash,
  computeRoleDecisionHash,
  maskEmailForAuditor,
  type AdminActionType,
  type RequestableRole,
  type TeamLevel,
} from './domain.ts';
import { DualControlGuard, GovernanceError } from './policy.ts';
import { AccessGovernanceRepository } from './repository.ts';

export interface GovernanceSideEffects {
  audit: (entry: {
    actorId: string | null;
    actorType: 'user' | 'system' | 'external';
    action: string;
    targetType: string;
    targetId: string;
    outcome: 'success' | 'denied' | 'failed';
    reason?: string | null;
    ipHash?: string | null;
    at?: string;
  }) => void;
  notify: (params: {
    recipientId: string;
    event: string;
    message: string;
    email?: string;
    emailSubject?: string;
    tokenHint?: string | null;
  }) => void;
  onSessionsRefresh?: (userId: string) => void;
}

function addDaysIso(baseIso: string, days: number): string {
  return new Date(Date.parse(baseIso) + days * 86400_000).toISOString();
}

function addHoursIso(baseIso: string, hours: number): string {
  return new Date(Date.parse(baseIso) + hours * 3600_000).toISOString();
}

function addBusinessDaysMs(startMs: number, businessDays: number): number {
  let cursor = startMs;
  let added = 0;
  while (added < businessDays) {
    cursor += 86400_000;
    const dow = new Date(cursor).getUTCDay();
    if (dow !== 0 && dow !== 6) added += 1;
  }
  return cursor;
}

export class CredentialInvitationService {
  constructor(
    private readonly db: DatabaseSync,
    private readonly repo: AccessGovernanceRepository,
    private readonly fx: GovernanceSideEffects
  ) {}

  issueInvitation(params: {
    userId: string;
    issuedBy: string;
    approvalId: string | null;
    requiresMfa?: boolean;
    nowIso?: string;
  }): { id: string; rawToken: string; expiresAt: string } {
    const nowIso = params.nowIso ?? new Date().toISOString();
    const user = this.repo.getUserSummary(params.userId);
    if (!user) throw new GovernanceError(404, 'USER_NOT_FOUND', 'Target user not found.');
    if (!user.emailVerified) {
      throw new GovernanceError(409, 'EMAIL_UNVERIFIED', 'Activation invitations can only be sent to verified emails.');
    }

    // Invalidate any prior unused invitation for the same user
    this.db
      .prepare('UPDATE credential_invitations SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL')
      .run(nowIso, user.id);

    const rawToken = crypto.randomBytes(32).toString('base64url');
    const tokenHash = sha256Hex(rawToken);
    const id = crypto.randomUUID();
    const expiresAt = addHoursIso(nowIso, 24);
    const needsMfa =
      params.requiresMfa ??
      user.roles.some((r) => ['security_manager', 'security_analyst', 'system_admin', 'it_admin', 'auditor', 'executive'].includes(r));

    this.db
      .prepare(
        `INSERT INTO credential_invitations (id, user_id, email, token_hash, issued_by, approval_id, requires_mfa, expires_at, consumed_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`
      )
      .run(id, user.id, user.email, tokenHash, params.issuedBy, params.approvalId, needsMfa ? 1 : 0, expiresAt, nowIso);

    this.fx.notify({
      recipientId: user.id,
      event: 'credential_invitation_issued',
      message: 'Your single-use account activation invitation is ready (valid for 24 hours). Set your own password to activate access.',
      email: user.email,
      emailSubject: 'TriageX Account Activation Invitation (24h)',
      tokenHint: rawToken,
    });
    this.fx.audit({
      actorId: params.issuedBy,
      actorType: 'user',
      action: 'credential_invitation_issued',
      targetType: 'credential_invitation',
      targetId: id,
      outcome: 'success',
      reason: `Single-use 24h invitation issued for user=${user.id}; requiresMfa=${needsMfa}.`,
      at: nowIso,
    });

    return { id, rawToken, expiresAt };
  }

  inspectInvitation(rawToken: string, nowIso = new Date().toISOString()) {
    const tokenHash = sha256Hex(rawToken);
    const row = this.db
      .prepare(
        `SELECT ci.*, u.full_name as fullName
         FROM credential_invitations ci
         JOIN users u ON u.id = ci.user_id
         WHERE ci.token_hash = ? LIMIT 1`
      )
      .get(tokenHash) as
      | { id: string; user_id: string; email: string; fullName: string; requires_mfa: number; expires_at: string; consumed_at: string | null }
      | undefined;

    if (!row) throw new GovernanceError(404, 'INVALID_INVITATION', 'Activation invitation link is invalid.');
    if (row.consumed_at) throw new GovernanceError(409, 'INVITATION_USED', 'This activation invitation has already been used.');
    if (Date.parse(row.expires_at) < Date.parse(nowIso)) {
      throw new GovernanceError(410, 'INVITATION_EXPIRED', 'This activation invitation has expired (24-hour limit).');
    }
    return {
      id: row.id,
      userId: row.user_id,
      email: row.email,
      fullName: row.fullName,
      requiresMfa: row.requires_mfa === 1,
      expiresAt: row.expires_at,
    };
  }

  acceptInvitation(params: {
    token: string;
    password: string;
    totpSecret?: string;
    totpCode?: string;
    nowIso?: string;
  }) {
    const nowIso = params.nowIso ?? new Date().toISOString();
    const info = this.inspectInvitation(params.token, nowIso);
    const strengthErr = validatePasswordStrength(params.password, info.email);
    if (strengthErr) {
      throw new GovernanceError(400, 'WEAK_PASSWORD', strengthErr);
    }

    if (info.requiresMfa) {
      if (!params.totpSecret || !params.totpCode || !verifyTotpCode(params.totpSecret, params.totpCode, Date.parse(nowIso))) {
        throw new GovernanceError(
          400,
          'MFA_ENROLLMENT_REQUIRED',
          'This role requires enrolling two-step verification (enter a valid 6-digit authenticator code).'
        );
      }
    }

    // Atomic single-use consumption
    const updateRes = this.db
      .prepare('UPDATE credential_invitations SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL')
      .run(nowIso, info.id);
    if (Number(updateRes.changes) !== 1) {
      throw new GovernanceError(409, 'INVITATION_USED', 'This activation invitation has already been used.');
    }

    const pwHash = hashPassword(params.password);
    if (info.requiresMfa && params.totpSecret) {
      this.db
        .prepare('UPDATE users SET password_hash = ?, mfa_enabled = 1, totp_secret = ?, failed_login_attempts = 0, locked_until = NULL WHERE id = ?')
        .run(pwHash, params.totpSecret, info.userId);
    } else {
      this.db
        .prepare('UPDATE users SET password_hash = ?, failed_login_attempts = 0, locked_until = NULL WHERE id = ?')
        .run(pwHash, info.userId);
    }

    this.fx.audit({
      actorId: info.userId,
      actorType: 'user',
      action: 'credential_invitation_accepted',
      targetType: 'credential_invitation',
      targetId: info.id,
      outcome: 'success',
      reason: `User set their own password via single-use invitation (MFA enrolled=${info.requiresMfa}).`,
      at: nowIso,
    });
    this.fx.notify({
      recipientId: info.userId,
      event: 'account_activated',
      message: 'Your password has been configured and your account is ready to use.',
      email: info.email,
      emailSubject: 'Your TriageX account is active',
    });

    return { ok: true, userId: info.userId, mfaEnabled: info.requiresMfa };
  }
}

export class AccessRequestService {
  public readonly guard: DualControlGuard;

  constructor(
    private readonly db: DatabaseSync,
    public readonly repo: AccessGovernanceRepository,
    private readonly fx: GovernanceSideEffects,
    private readonly invites: CredentialInvitationService
  ) {
    this.guard = new DualControlGuard(repo);
  }

  submitRoleRequest(params: {
    requesterId: string;
    requestedRole: RequestableRole;
    requestedTeamId?: string | null;
    requestedLevel?: TeamLevel | null;
    justification: string;
    supervisor: string;
    department: string;
    responseToRejection?: string;
    attachmentIds?: string[];
    ipHash?: string | null;
    nowIso?: string;
  }) {
    const nowIso = params.nowIso ?? new Date().toISOString();
    this.guard.assertCanRequestRole({
      userId: params.requesterId,
      requestedRole: params.requestedRole,
      requestedTeamId: params.requestedTeamId,
      requestedLevel: params.requestedLevel,
      nowIso,
    });

    const user = this.repo.getUserSummary(params.requesterId)!;

    // Determine whether this continues an existing non-exhausted rejected chain for the same role
    const latestPrev = this.repo.queryRoleRequests(
      `WHERE rr.requester_id = ? AND rr.requested_role = ? AND rr.status IN ('rejected','exhausted','sent_back')
       ORDER BY rr.attempt_number DESC, rr.created_at DESC LIMIT 1`,
      [params.requesterId, params.requestedRole]
    )[0];

    let chainId: string = crypto.randomUUID();
    let attemptNumber = 1;
    let previousRejectionResponse: string | null = null;

    if (latestPrev && latestPrev.status === 'rejected' && latestPrev.attemptNumber < 3) {
      if (!params.responseToRejection || params.responseToRejection.trim().length < 20) {
        throw new GovernanceError(
          400,
          'REJECTION_RESPONSE_REQUIRED',
          'Address the previous CISO rejection reason (at least 20 characters) before resubmitting.'
        );
      }
      chainId = latestPrev.chainId;
      attemptNumber = latestPrev.attemptNumber + 1;
      previousRejectionResponse = params.responseToRejection.trim();
    }

    const team = params.requestedTeamId ? this.repo.getTeamById(params.requestedTeamId) : undefined;
    const riskFlags = this.guard.computeRiskFlags({
      email: user.email,
      accountCreatedAt: user.createdAt,
      requestedRole: params.requestedRole,
      department: params.department,
      requestedTeamName: team?.name ?? null,
      nowIso,
    });

    const expireDays = this.repo.getPolicyValue<number>('gov_expire_days', 14);
    const id = crypto.randomUUID();
    const expiresAt = addDaysIso(nowIso, expireDays);

    this.db
      .prepare(
        `INSERT INTO role_requests (
           id, requester_id, requested_role, requested_team_id, requested_level,
           justification, supervisor, department, chain_id, attempt_number,
           status, previous_rejection_response, risk_flags_json,
           cooling_off_until, reminded_at, escalated_at, expires_at, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'with_ciso', ?, ?, NULL, NULL, NULL, ?, ?, ?)`
      )
      .run(
        id,
        params.requesterId,
        params.requestedRole,
        params.requestedRole === 'incident_response' ? params.requestedTeamId ?? null : null,
        params.requestedRole === 'incident_response' ? params.requestedLevel ?? null : null,
        params.justification.trim(),
        params.supervisor.trim(),
        params.department.trim(),
        chainId,
        attemptNumber,
        previousRejectionResponse,
        JSON.stringify(riskFlags),
        expiresAt,
        nowIso,
        nowIso
      );

    if (params.attachmentIds && params.attachmentIds.length > 0) {
      const attach = this.db.prepare(
        `UPDATE role_request_attachments SET request_id = ?
         WHERE id = ? AND uploader_id = ? AND request_id IS NULL AND purpose = 'justification'`
      );
      for (const attId of params.attachmentIds) {
        attach.run(id, attId, params.requesterId);
      }
    }

    const isCisoRequester = user.roles.includes('security_manager');
    const reviewers = this.repo.listUsersByRole(isCisoRequester ? ['executive'] : ['security_manager']);
    for (const rev of reviewers) {
      this.fx.notify({
        recipientId: rev.id,
        event: 'role_request_submitted',
        message: `${user.fullName} requested ${ROLE_LABELS[params.requestedRole]} (attempt ${attemptNumber} of 3).`,
        email: rev.email,
        emailSubject: 'New role access request awaiting decision',
      });
    }

    this.fx.notify({
      recipientId: user.id,
      event: 'role_request_submitted',
      message: `Your request for ${ROLE_LABELS[params.requestedRole]} (attempt ${attemptNumber} of 3) is with the ${isCisoRequester ? 'Executive' : 'CISO'}.`,
      email: user.email,
      emailSubject: 'Role request submitted',
    });

    this.fx.audit({
      actorId: user.id,
      actorType: 'user',
      action: attemptNumber > 1 ? 'role_request_resubmitted' : 'role_request_submitted',
      targetType: 'role_request',
      targetId: id,
      outcome: 'success',
      reason: `role=${params.requestedRole}, attempt=${attemptNumber}/3, chain=${chainId}, flags=${riskFlags.join(',') || 'none'}.`,
      ipHash: params.ipHash ?? null,
      at: nowIso,
    });

    return this.repo.getRoleRequestById(id)!;
  }

  cancelRoleRequest(params: { requestId: string; actorId: string; nowIso?: string }) {
    const nowIso = params.nowIso ?? new Date().toISOString();
    const request = this.repo.getRoleRequestById(params.requestId);
    if (!request) throw new GovernanceError(404, 'NOT_FOUND', 'Role request not found.');
    if (request.requesterId !== params.actorId) {
      throw new GovernanceError(403, 'FORBIDDEN', 'Only the requester can cancel their own open request.');
    }
    if (!request.isOpen()) {
      throw new GovernanceError(409, 'NOT_OPEN', 'Only open role requests can be cancelled.');
    }

    this.db.prepare("UPDATE role_requests SET status = 'cancelled', updated_at = ? WHERE id = ?").run(nowIso, request.id);
    this.fx.audit({
      actorId: params.actorId,
      actorType: 'user',
      action: 'role_request_cancelled',
      targetType: 'role_request',
      targetId: request.id,
      outcome: 'success',
      reason: 'Cancelled by requester.',
      at: nowIso,
    });
    return this.repo.getRoleRequestById(request.id)!;
  }

  decideRoleRequest(params: {
    requestId: string;
    actorId: string;
    actorRoles: RoleName[];
    decision: 'approved' | 'rejected' | 'approved_alternative';
    reason: string;
    alternativeRole?: RoleName;
    approvedTeamId?: string | null;
    approvedLevel?: TeamLevel | null;
    approvalDocAttachmentId?: string | null;
    stepUpVerifiedAt: string | null | undefined;
    ipHash?: string | null;
    nowIso?: string;
  }) {
    const nowIso = params.nowIso ?? new Date().toISOString();
    const request = this.repo.getRoleRequestById(params.requestId);
    if (!request) throw new GovernanceError(404, 'NOT_FOUND', 'Role request not found.');
    if (request.status !== 'with_ciso' && request.status !== 'submitted' && request.status !== 'sent_back') {
      throw new GovernanceError(409, 'INVALID_STATUS', `Request cannot be decided from status "${request.status}".`);
    }

    this.guard.assertCanDecideRoleRequest({
      actorId: params.actorId,
      actorRoles: params.actorRoles,
      request,
      stepUpVerifiedAt: params.stepUpVerifiedAt,
      nowIso,
    });

    if (params.approvalDocAttachmentId) {
      const enabled = this.repo.getPolicyValue<boolean>('gov_signed_approval_doc_enabled', true);
      if (!enabled) {
        throw new GovernanceError(
          400,
          'SIGNED_DOC_DISABLED',
          'Optional signed approval document uploads are currently switched off in policy settings.'
        );
      }
    }

    if (params.decision === 'rejected' && params.reason.trim().length < 20) {
      throw new GovernanceError(400, 'REASON_TOO_SHORT', 'A written rejection reason of at least 20 characters is mandatory.');
    }

    const validityDays = this.repo.getPolicyValue<number>('gov_approval_validity_days', 7);
    const expiresAt = addDaysIso(nowIso, validityDays);

    let approvedRole: RoleName | null = null;
    let approvedTeamId: string | null = null;
    let approvedLevel: TeamLevel | null = null;
    let altRole: RoleName | null = null;

    if (params.decision === 'approved') {
      approvedRole = request.requestedRole;
      approvedTeamId = request.requestedTeamId;
      approvedLevel = request.requestedLevel;
    } else if (params.decision === 'approved_alternative') {
      if (!params.alternativeRole || params.alternativeRole === 'system_admin' || params.alternativeRole === 'security_manager') {
        throw new GovernanceError(400, 'INVALID_ALT_ROLE', 'Alternative role must be a valid non-CISO/non-SysAdmin role.');
      }
      if (params.reason.trim().length < 20) {
        throw new GovernanceError(400, 'REASON_TOO_SHORT', 'Provide at least 20 characters explaining the alternative role.');
      }
      altRole = params.alternativeRole;
      approvedTeamId = params.alternativeRole === 'incident_response' ? params.approvedTeamId ?? null : null;
      approvedLevel = params.alternativeRole === 'incident_response' ? params.approvedLevel ?? null : null;
    }

    const contentHash = computeRoleDecisionHash({
      requestId: request.id,
      userId: request.requesterId,
      decision: params.decision,
      role: approvedRole ?? altRole,
      teamId: approvedTeamId,
      level: approvedLevel,
      deciderId: params.actorId,
      expiresAt,
    });

    const decisionId = crypto.randomUUID();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      // Re-check status inside write lock so parallel approvals cannot create duplicate decisions
      const curStatus = (this.db.prepare('SELECT status FROM role_requests WHERE id = ?').get(request.id) as { status: string }).status;
      if (curStatus !== 'with_ciso' && curStatus !== 'submitted' && curStatus !== 'sent_back') {
        throw new GovernanceError(409, 'ALREADY_DECIDED', 'This request was already decided by another reviewer.');
      }

      this.db
        .prepare(
          `INSERT INTO role_request_decisions (
             id, request_id, decider_id, decision, reason, approved_role, approved_team_id,
             approved_level, alternative_role, decided_at, step_up_verified_at, content_hash,
             approval_doc_attachment_id, expires_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          decisionId,
          request.id,
          params.actorId,
          params.decision,
          params.reason.trim(),
          approvedRole,
          approvedTeamId,
          approvedLevel,
          altRole,
          nowIso,
          params.stepUpVerifiedAt!,
          contentHash,
          params.approvalDocAttachmentId ?? null,
          expiresAt
        );

      let nextStatus = 'approved';
      let coolingOffUntil: string | null = null;
      if (params.decision === 'rejected') {
        if (request.attemptNumber >= 3) {
          nextStatus = 'exhausted';
          const coolDays = this.repo.getPolicyValue<number>('gov_cooling_off_days', 30);
          coolingOffUntil = addDaysIso(nowIso, coolDays);
          this.db
            .prepare(
              `INSERT OR REPLACE INTO role_cooling_off (id, user_id, role, chain_id, until_at, created_at)
               VALUES (?, ?, ?, ?, ?, ?)`
            )
            .run(crypto.randomUUID(), request.requesterId, request.requestedRole, request.chainId, coolingOffUntil, nowIso);
        } else {
          nextStatus = 'rejected';
        }
      }

      this.db
        .prepare('UPDATE role_requests SET status = ?, cooling_off_until = COALESCE(?, cooling_off_until), updated_at = ? WHERE id = ?')
        .run(nextStatus, coolingOffUntil, nowIso, request.id);

      this.db.exec('COMMIT');
    } catch (err) {
      try { this.db.exec('ROLLBACK'); } catch { /* ignore */ }
      throw err;
    }

    const reqUser = this.repo.getUserSummary(request.requesterId)!;
    if (params.decision === 'rejected') {
      const exhausted = request.attemptNumber >= 3;
      this.fx.notify({
        recipientId: reqUser.id,
        event: exhausted ? 'role_request_exhausted' : 'role_request_rejected',
        message: exhausted
          ? `Attempt 3 of 3 for ${ROLE_LABELS[request.requestedRole]} was rejected. Cooling-off period active. Reason: ${params.reason.trim()}`
          : `Your role request (attempt ${request.attemptNumber} of 3) was rejected. Reason: ${params.reason.trim()}`,
        email: reqUser.email,
        emailSubject: exhausted ? 'Role request chain exhausted' : 'Role request rejected — response required to resubmit',
      });
    } else {
      const targetRoleLabel = ROLE_LABELS[(approvedRole ?? altRole)!];
      this.fx.notify({
        recipientId: reqUser.id,
        event: 'role_request_approved',
        message: `CISO approved ${targetRoleLabel}. Waiting for System Administrator to execute setup.`,
        email: reqUser.email,
        emailSubject: 'Role request approved — pending setup',
      });
      for (const adm of this.repo.listUsersByRole(['system_admin'])) {
        this.fx.notify({
          recipientId: adm.id,
          event: 'role_grant_ready',
          message: `Approved grant ready to execute: ${reqUser.fullName} → ${targetRoleLabel} (valid 7 days).`,
          email: adm.email,
          emailSubject: 'Approved role grant ready to execute',
        });
      }
    }

    this.fx.audit({
      actorId: params.actorId,
      actorType: 'user',
      action: `role_request_${params.decision}`,
      targetType: 'role_request',
      targetId: request.id,
      outcome: 'success',
      reason: params.reason.trim(),
      ipHash: params.ipHash ?? null,
      at: nowIso,
    });

    return {
      request: this.repo.getRoleRequestById(request.id)!,
      decision: this.repo.getDecisionById(decisionId)!,
    };
  }

  decideExhaustedChain(params: {
    requestId: string;
    actorId: string;
    actorRoles: RoleName[];
    decision: 'exhausted_alternative' | 'exhausted_no_change';
    reason: string;
    alternativeRole?: RoleName;
    approvedTeamId?: string | null;
    approvedLevel?: TeamLevel | null;
    stepUpVerifiedAt: string | null | undefined;
    ipHash?: string | null;
    nowIso?: string;
  }) {
    const nowIso = params.nowIso ?? new Date().toISOString();
    const request = this.repo.getRoleRequestById(params.requestId);
    if (!request) throw new GovernanceError(404, 'NOT_FOUND', 'Role request not found.');
    if (request.status !== 'exhausted') {
      throw new GovernanceError(409, 'NOT_EXHAUSTED', 'Only exhausted chains (3 rejections) require this decision.');
    }

    this.guard.assertCanDecideRoleRequest({
      actorId: params.actorId,
      actorRoles: params.actorRoles,
      request,
      stepUpVerifiedAt: params.stepUpVerifiedAt,
      nowIso,
    });

    const validityDays = this.repo.getPolicyValue<number>('gov_approval_validity_days', 7);
    const expiresAt = addDaysIso(nowIso, validityDays);
    const altRole = params.decision === 'exhausted_alternative' ? (params.alternativeRole ?? 'employee') : null;
    const teamId = altRole === 'incident_response' ? params.approvedTeamId ?? null : null;
    const level = altRole === 'incident_response' ? params.approvedLevel ?? null : null;

    const contentHash = computeRoleDecisionHash({
      requestId: request.id,
      userId: request.requesterId,
      decision: params.decision,
      role: altRole,
      teamId,
      level,
      deciderId: params.actorId,
      expiresAt,
    });

    const decisionId = crypto.randomUUID();
    this.db
      .prepare(
        `INSERT INTO role_request_decisions (
           id, request_id, decider_id, decision, reason, approved_role, approved_team_id,
           approved_level, alternative_role, decided_at, step_up_verified_at, content_hash,
           approval_doc_attachment_id, expires_at
         ) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, NULL, ?)`
      )
      .run(decisionId, request.id, params.actorId, params.decision, params.reason.trim(), teamId, level, altRole, nowIso, params.stepUpVerifiedAt!, contentHash, expiresAt);

    if (params.decision === 'exhausted_alternative') {
      this.db.prepare("UPDATE role_requests SET status = 'approved', updated_at = ? WHERE id = ?").run(nowIso, request.id);
    }

    const reqUser = this.repo.getUserSummary(request.requesterId)!;
    this.fx.notify({
      recipientId: reqUser.id,
      event: params.decision,
      message:
        params.decision === 'exhausted_alternative' && altRole
          ? `After 3 rejections, CISO offered an alternative role: ${ROLE_LABELS[altRole]}. Waiting for System Admin setup.`
          : `After 3 rejections, CISO kept your current access unchanged. Reason: ${params.reason.trim()}`,
      email: reqUser.email,
      emailSubject: 'Final decision on exhausted role request',
    });

    this.fx.audit({
      actorId: params.actorId,
      actorType: 'user',
      action: `role_request_${params.decision}`,
      targetType: 'role_request',
      targetId: request.id,
      outcome: 'success',
      reason: params.reason.trim(),
      ipHash: params.ipHash ?? null,
      at: nowIso,
    });

    return {
      request: this.repo.getRoleRequestById(request.id)!,
      decision: this.repo.getDecisionById(decisionId)!,
    };
  }

  executeGrant(params: {
    requestId: string;
    approvalId: string;
    actorId: string;
    actorRoles: RoleName[];
    requestedPayload?: { role?: string; teamId?: string | null; level?: string | null };
    ipHash?: string | null;
    nowIso?: string;
  }) {
    const nowIso = params.nowIso ?? new Date().toISOString();
    const request = this.repo.getRoleRequestById(params.requestId);
    if (!request) throw new GovernanceError(404, 'NOT_FOUND', 'Role request not found.');
    const decision = this.repo.getDecisionById(params.approvalId);
    if (!decision || decision.requestId !== request.id) {
      throw new GovernanceError(404, 'APPROVAL_NOT_FOUND', 'Approval decision not found for this request.');
    }

    const expectedHash = computeRoleDecisionHash({
      requestId: request.id,
      userId: request.requesterId,
      decision: decision.decision,
      role: decision.approvedRole,
      teamId: decision.props.approvedTeamId,
      level: decision.props.approvedLevel,
      deciderId: decision.deciderId,
      expiresAt: decision.expiresAt,
    });

    this.guard.assertCanExecuteGrant({
      actorId: params.actorId,
      actorRoles: params.actorRoles,
      request,
      decision,
      requestedPayload: params.requestedPayload,
      expectedHash,
      nowIso,
    });

    const roleToGrant = decision.approvedRole!;
    const grantId = crypto.randomUUID();

    this.db.exec('BEGIN IMMEDIATE');
    try {
      // Atomic insert; UNIQUE(approval_id) prevents parallel double-execution!
      this.db
        .prepare(
          `INSERT INTO role_grants (
             id, request_id, user_id, role, team_id, level,
             approval_id, executed_by, executed_at, consumed, expires_at, content_hash
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`
        )
        .run(
          grantId,
          request.id,
          request.requesterId,
          roleToGrant,
          decision.props.approvedTeamId,
          decision.props.approvedLevel,
          decision.id,
          params.actorId,
          nowIso,
          decision.expiresAt,
          decision.contentHash
        );

      // Update user_roles inside the same transaction (trigger verifies matching role_grants row!)
      this.db.prepare('DELETE FROM user_roles WHERE user_id = ?').run(request.requesterId);
      this.db
        .prepare('INSERT INTO user_roles (user_id, role, assigned_by, assigned_at) VALUES (?, ?, ?, ?)')
        .run(request.requesterId, roleToGrant, params.actorId, nowIso);

      if (roleToGrant === 'external_reporter') {
        this.db.prepare('UPDATE users SET is_verified_external = 1, job_title = ? WHERE id = ?').run(
          'Verified External Reporter',
          request.requesterId
        );
      } else {
        this.db.prepare('UPDATE users SET department = ?, job_title = ? WHERE id = ?').run(
          request.props.department,
          ROLE_LABELS[roleToGrant],
          request.requesterId
        );
      }

      if (roleToGrant === 'incident_response' && decision.props.approvedTeamId && decision.props.approvedLevel) {
        this.db
          .prepare(
            `INSERT INTO team_members (user_id, team_id, level, approval_id, assigned_by, assigned_at)
             VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT(user_id, team_id) DO UPDATE SET
               level = excluded.level,
               approval_id = excluded.approval_id,
               assigned_by = excluded.assigned_by,
               assigned_at = excluded.assigned_at`
          )
          .run(
            request.requesterId,
            decision.props.approvedTeamId,
            decision.props.approvedLevel,
            decision.id,
            params.actorId,
            nowIso
          );
      }

      this.db.prepare("UPDATE role_requests SET status = 'completed', updated_at = ? WHERE id = ?").run(nowIso, request.id);
      this.db.exec('COMMIT');
    } catch (err) {
      try { this.db.exec('ROLLBACK'); } catch { /* ignore */ }
      if (err instanceof Error && err.message.includes('UNIQUE constraint failed: role_grants.approval_id')) {
        throw new GovernanceError(409, 'APPROVAL_ALREADY_USED', 'This approval was already executed.');
      }
      throw err;
    }

    // Permissions take effect immediately & sessions refreshed
    this.fx.onSessionsRefresh?.(request.requesterId);

    const targetUser = this.repo.getUserSummary(request.requesterId)!;
    const roleLabel = ROLE_LABELS[roleToGrant];
    // Role-changed alert + notifications to person, CISO, and System Admin
    this.fx.notify({
      recipientId: targetUser.id,
      event: 'role_changed_alert',
      message: `Security alert: your account role has changed to ${roleLabel}. If unexpected, contact the CISO immediately.`,
      email: targetUser.email,
      emailSubject: `Security Alert: Your role changed to ${roleLabel}`,
    });
    this.fx.notify({
      recipientId: decision.deciderId,
      event: 'role_grant_executed',
      message: `Approved grant executed: ${targetUser.fullName} now holds ${roleLabel}.`,
    });
    this.fx.notify({
      recipientId: params.actorId,
      event: 'role_grant_executed',
      message: `Executed approved role grant for ${targetUser.fullName} (${roleLabel}).`,
    });

    this.fx.audit({
      actorId: params.actorId,
      actorType: 'user',
      action: 'role_grant_executed',
      targetType: 'role_grant',
      targetId: grantId,
      outcome: 'success',
      reason: `Executed approval=${decision.id} for user=${request.requesterId} role=${roleToGrant} team=${decision.props.approvedTeamId ?? 'none'} level=${decision.props.approvedLevel ?? 'none'}.`,
      ipHash: params.ipHash ?? null,
      at: nowIso,
    });

    return {
      grant: this.repo.listGrants().find((g) => g.id === grantId)!,
      request: this.repo.getRoleRequestById(request.id)!,
    };
  }

  sendBackToCiso(params: {
    requestId: string;
    actorId: string;
    actorRoles: RoleName[];
    reason: string;
    ipHash?: string | null;
    nowIso?: string;
  }) {
    const nowIso = params.nowIso ?? new Date().toISOString();
    if (!params.actorRoles.includes('system_admin')) {
      throw new GovernanceError(403, 'SYSADMIN_REQUIRED', 'Only a System Administrator can send a grant back.');
    }
    const request = this.repo.getRoleRequestById(params.requestId);
    if (!request) throw new GovernanceError(404, 'NOT_FOUND', 'Role request not found.');
    if (request.status !== 'approved') {
      throw new GovernanceError(409, 'INVALID_STATUS', 'Only approved requests can be sent back to the CISO.');
    }
    if (params.reason.trim().length < 20) {
      throw new GovernanceError(400, 'REASON_TOO_SHORT', 'Provide at least 20 characters explaining why it is sent back.');
    }

    this.db
      .prepare(
        `INSERT INTO role_request_decisions (
           id, request_id, decider_id, decision, reason, approved_role, approved_team_id,
           approved_level, alternative_role, decided_at, step_up_verified_at, content_hash,
           approval_doc_attachment_id, expires_at
         ) VALUES (?, ?, ?, 'sent_back', ?, NULL, NULL, NULL, NULL, ?, ?, ?, NULL, ?)`
      )
      .run(
        crypto.randomUUID(),
        request.id,
        params.actorId,
        params.reason.trim(),
        nowIso,
        nowIso,
        sha256Hex(`sent_back:${request.id}:${nowIso}`),
        nowIso
      );

    this.db.prepare("UPDATE role_requests SET status = 'sent_back', updated_at = ? WHERE id = ?").run(nowIso, request.id);

    for (const ciso of this.repo.listUsersByRole(['security_manager'])) {
      this.fx.notify({
        recipientId: ciso.id,
        event: 'role_request_sent_back',
        message: `System Admin sent back role request for ${request.props.requesterName}: ${params.reason.trim()}`,
      });
    }
    this.fx.audit({
      actorId: params.actorId,
      actorType: 'user',
      action: 'role_request_sent_back',
      targetType: 'role_request',
      targetId: request.id,
      outcome: 'success',
      reason: params.reason.trim(),
      ipHash: params.ipHash ?? null,
      at: nowIso,
    });
    return this.repo.getRoleRequestById(request.id)!;
  }

  // Generic AdminActionRequest / AdminActionApproval mechanism
  proposeAdminAction(params: {
    requesterId: string;
    requesterRoles: RoleName[];
    actionType: AdminActionType;
    targetUserId?: string | null;
    targetKey?: string | null;
    payload: Record<string, unknown>;
    reason: string;
    ipHash?: string | null;
    nowIso?: string;
  }) {
    if (!params.requesterRoles.includes('system_admin')) {
      throw new GovernanceError(403, 'SYSADMIN_REQUIRED', 'System Administrator role required.');
    }
    const nowIso = params.nowIso ?? new Date().toISOString();
    const payloadHash = computeAdminActionHash({
      actionType: params.actionType,
      requesterId: params.requesterId,
      targetUserId: params.targetUserId ?? null,
      targetKey: params.targetKey ?? null,
      payload: params.payload,
    });
    const id = crypto.randomUUID();
    const expireDays = this.repo.getPolicyValue<number>('gov_expire_days', 14);
    const expiresAt = addDaysIso(nowIso, expireDays);

    this.db
      .prepare(
        `INSERT INTO admin_action_requests (
           id, requester_id, action_type, target_user_id, target_key, payload_json,
           payload_hash, reason, status, is_emergency_exception, review_due_at,
           reminded_at, escalated_at, expires_at, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending_ciso', 0, NULL, NULL, NULL, ?, ?, ?)`
      )
      .run(
        id,
        params.requesterId,
        params.actionType,
        params.targetUserId ?? null,
        params.targetKey ?? null,
        JSON.stringify(params.payload),
        payloadHash,
        params.reason.trim(),
        expiresAt,
        nowIso,
        nowIso
      );

    for (const ciso of this.repo.listUsersByRole(['security_manager'])) {
      this.fx.notify({
        recipientId: ciso.id,
        event: 'admin_action_requested',
        message: `Admin approval needed: ${params.actionType.replace(/_/g, ' ')} requested by administrator.`,
      });
    }
    this.fx.audit({
      actorId: params.requesterId,
      actorType: 'user',
      action: 'admin_action_requested',
      targetType: 'admin_action_request',
      targetId: id,
      outcome: 'success',
      reason: `${params.actionType}: ${params.reason.trim()}`,
      ipHash: params.ipHash ?? null,
      at: nowIso,
    });
    return this.repo.getAdminActionRequestById(id)!;
  }

  decideAdminAction(params: {
    requestId: string;
    actorId: string;
    actorRoles: RoleName[];
    decision: 'approved' | 'denied';
    reason: string;
    stepUpVerifiedAt: string | null | undefined;
    ipHash?: string | null;
    nowIso?: string;
  }) {
    const nowIso = params.nowIso ?? new Date().toISOString();
    const request = this.repo.getAdminActionRequestById(params.requestId);
    if (!request) throw new GovernanceError(404, 'NOT_FOUND', 'Admin action request not found.');
    if (request.status !== 'pending_ciso') {
      throw new GovernanceError(409, 'INVALID_STATUS', 'This admin action is no longer pending CISO approval.');
    }

    this.guard.assertCanApproveAdminAction({
      actorId: params.actorId,
      actorRoles: params.actorRoles,
      request,
      stepUpVerifiedAt: params.stepUpVerifiedAt,
      nowIso,
    });

    const validityDays = this.repo.getPolicyValue<number>('gov_approval_validity_days', 7);
    const expiresAt = addDaysIso(nowIso, validityDays);
    const contentHash = computeAdminApprovalHash({
      requestId: request.id,
      deciderId: params.actorId,
      decision: params.decision,
      payloadHash: request.payloadHash,
      expiresAt,
    });
    const approvalId = crypto.randomUUID();

    this.db
      .prepare(
        `INSERT INTO admin_action_approvals (
           id, request_id, decider_id, decision, reason, step_up_verified_at, content_hash, expires_at, decided_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(approvalId, request.id, params.actorId, params.decision, params.reason.trim(), params.stepUpVerifiedAt!, contentHash, expiresAt, nowIso);

    this.db
      .prepare('UPDATE admin_action_requests SET status = ?, updated_at = ? WHERE id = ?')
      .run(params.decision === 'approved' ? 'approved' : 'denied', nowIso, request.id);

    this.fx.notify({
      recipientId: request.props.requesterId,
      event: `admin_action_${params.decision}`,
      message: `CISO ${params.decision} your ${request.actionType.replace(/_/g, ' ')} request.`,
    });
    this.fx.audit({
      actorId: params.actorId,
      actorType: 'user',
      action: `admin_action_${params.decision}`,
      targetType: 'admin_action_request',
      targetId: request.id,
      outcome: 'success',
      reason: params.reason.trim(),
      ipHash: params.ipHash ?? null,
      at: nowIso,
    });
    return {
      request: this.repo.getAdminActionRequestById(request.id)!,
      approval: this.repo.listApprovalsForAdminAction(request.id)[0]!,
    };
  }

  executeAdminAction(params: {
    requestId: string;
    approvalId: string;
    actorId: string;
    actorRoles: RoleName[];
    ipHash?: string | null;
    nowIso?: string;
  }) {
    const nowIso = params.nowIso ?? new Date().toISOString();
    const request = this.repo.getAdminActionRequestById(params.requestId);
    if (!request) throw new GovernanceError(404, 'NOT_FOUND', 'Admin action request not found.');
    const approval = this.repo.listApprovalsForAdminAction(request.id).find((a) => a.id === params.approvalId);
    if (!approval) throw new GovernanceError(404, 'APPROVAL_NOT_FOUND', 'Approval not found.');
    if (this.repo.hasAdminActionExecution(approval.id)) {
      throw new GovernanceError(409, 'APPROVAL_ALREADY_USED', 'This admin approval has already been executed.');
    }

    const recomputedPayloadHash = computeAdminActionHash({
      actionType: request.actionType,
      requesterId: request.props.requesterId,
      targetUserId: request.props.targetUserId,
      targetKey: request.props.targetKey,
      payload: request.props.payload,
    });

    this.guard.assertCanExecuteAdminAction({
      actorId: params.actorId,
      actorRoles: params.actorRoles,
      request,
      approval,
      recomputedPayloadHash,
      nowIso,
    });

    const p = request.props.payload;
    let outcome = 'Executed successfully.';
    let invitationInfo: { id: string; expiresAt: string } | null = null;

    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db
        .prepare(
          `INSERT INTO admin_action_executions (id, request_id, approval_id, executed_by, executed_at, payload_hash, outcome)
           VALUES (?, ?, ?, ?, ?, ?, ?)`
        )
        .run(crypto.randomUUID(), request.id, approval.id, params.actorId, nowIso, recomputedPayloadHash, 'executed');

      switch (request.actionType) {
        case 'create_account': {
          const email = String(p.email ?? '').trim().toLowerCase();
          const fullName = String(p.fullName ?? '').trim();
          const department = String(p.department ?? 'Operations').trim();
          const jobTitle = String(p.jobTitle ?? 'Employee').trim();
          const accountRole: RoleName = p.accountType === 'external_reporter' ? 'external_reporter' : 'employee';
          const userId = crypto.randomUUID();
          // NO admin-known password! Account starts with password_hash = NULL and receives a 24h single-use activation invitation.
          this.db
            .prepare(
              `INSERT INTO users (id, email, password_hash, full_name, display_name, department, job_title, is_active, email_verified, is_verified_external, mfa_enabled, created_at)
               VALUES (?, ?, NULL, ?, ?, ?, ?, 1, 1, 0, 0, ?)`
            )
            .run(userId, email, fullName, fullName.split(' ')[0] || fullName, department, jobTitle, nowIso);
          this.db
            .prepare('INSERT INTO user_roles (user_id, role, assigned_by, assigned_at) VALUES (?, ?, ?, ?)')
            .run(userId, accountRole, params.actorId, nowIso);
          const inv = this.invites.issueInvitation({ userId, issuedBy: params.actorId, approvalId: approval.id, nowIso });
          invitationInfo = { id: inv.id, expiresAt: inv.expiresAt };
          outcome = `Created account ${email} (${accountRole}) and sent 24h activation invitation (no admin-known password).`;
          break;
        }
        case 'issue_credentials': {
          const targetId = request.props.targetUserId;
          if (!targetId) throw new GovernanceError(400, 'TARGET_REQUIRED', 'Target user required.');
          const inv = this.invites.issueInvitation({ userId: targetId, issuedBy: params.actorId, approvalId: approval.id, nowIso });
          invitationInfo = { id: inv.id, expiresAt: inv.expiresAt };
          outcome = 'Issued single-use 24h activation invitation (no password set by administrator).';
          break;
        }
        case 'set_account_enabled': {
          const targetId = request.props.targetUserId;
          if (!targetId) throw new GovernanceError(400, 'TARGET_REQUIRED', 'Target user required.');
          const enabled = Boolean(p.isActive);
          this.db.prepare('UPDATE users SET is_active = ? WHERE id = ?').run(enabled ? 1 : 0, targetId);
          if (!enabled) {
            this.db.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL').run(nowIso, targetId);
          }
          outcome = `Account ${enabled ? 'enabled' : 'disabled'}.`;
          break;
        }
        case 'verify_external_reporter': {
          const targetId = request.props.targetUserId;
          if (!targetId) throw new GovernanceError(400, 'TARGET_REQUIRED', 'Target user required.');
          this.db.prepare('UPDATE users SET is_verified_external = 1 WHERE id = ?').run(targetId);
          outcome = 'External Reporter verified.';
          break;
        }
        case 'change_policy': {
          const key = request.props.targetKey ?? String(p.key ?? '');
          if (!key) throw new GovernanceError(400, 'POLICY_KEY_REQUIRED', 'Policy key required.');
          this.db
            .prepare(
              `INSERT INTO policy_settings (key, value_json, updated_by, updated_at)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_by = excluded.updated_by, updated_at = excluded.updated_at`
            )
            .run(key, JSON.stringify(p.value), params.actorId, nowIso);
          outcome = `Policy setting "${key}" updated.`;
          break;
        }
        case 'toggle_connector': {
          const name = request.props.targetKey ?? String(p.name ?? '');
          const enabled = Boolean(p.enabled);
          this.db
            .prepare('UPDATE connectors SET enabled = ?, status = ? WHERE name = ?')
            .run(enabled ? 1 : 0, enabled ? 'ok' : 'unavailable', name);
          outcome = `Connector "${name}" switched ${enabled ? 'ON' : 'OFF'}.`;
          break;
        }
        case 'rotate_connector_secret': {
          const name = request.props.targetKey ?? String(p.name ?? '');
          const simulatedSecretRef = `SIM-ROT-${crypto.randomBytes(6).toString('hex').toUpperCase()}`;
          this.db.prepare('UPDATE connectors SET last_seen_at = ? WHERE name = ?').run(nowIso, name);
          outcome = `Connector "${name}" secret rotated (simulated ref: ${simulatedSecretRef}).`;
          break;
        }
        case 'change_role_team': {
          throw new GovernanceError(
            409,
            'USE_ROLE_GRANT_FLOW',
            'Role, team, and level changes must be executed via an approved RoleRequest / RoleGrant so database triggers verify the content hash.'
          );
        }
        default:
          throw new GovernanceError(400, 'UNSUPPORTED_ACTION', 'Unsupported action type.');
      }

      this.db.prepare("UPDATE admin_action_requests SET status = 'executed', updated_at = ? WHERE id = ?").run(nowIso, request.id);
      this.db.exec('COMMIT');
    } catch (err) {
      try { this.db.exec('ROLLBACK'); } catch { /* ignore */ }
      throw err;
    }

    this.fx.audit({
      actorId: params.actorId,
      actorType: 'user',
      action: 'admin_action_executed',
      targetType: 'admin_action_request',
      targetId: request.id,
      outcome: 'success',
      reason: outcome,
      ipHash: params.ipHash ?? null,
      at: nowIso,
    });

    return {
      request: this.repo.getAdminActionRequestById(request.id)!,
      outcome,
      invitation: invitationInfo,
    };
  }

  emergencySuspend(params: {
    targetUserId: string;
    actorId: string;
    actorRoles: RoleName[];
    reason: string;
    ipHash?: string | null;
    nowIso?: string;
  }) {
    if (!params.actorRoles.includes('system_admin')) {
      throw new GovernanceError(403, 'SYSADMIN_REQUIRED', 'Only a System Administrator can trigger an emergency suspension.');
    }
    const enabled = this.repo.getPolicyValue<boolean>('gov_emergency_suspend_enabled', true);
    if (!enabled) {
      throw new GovernanceError(
        403,
        'EMERGENCY_SUSPEND_DISABLED',
        'Emergency suspension exception is disabled by policy. Request CISO approval first.'
      );
    }
    if (params.targetUserId === params.actorId) {
      throw new GovernanceError(400, 'CANNOT_SUSPEND_SELF', 'You cannot emergency-suspend your own account.');
    }
    const target = this.repo.getUserSummary(params.targetUserId);
    if (!target) throw new GovernanceError(404, 'USER_NOT_FOUND', 'Account not found.');

    const nowIso = params.nowIso ?? new Date().toISOString();
    const reviewDueAt = addHoursIso(nowIso, 24);
    const payload = { targetUserId: target.id, suspendOnly: true, reversible: true };
    const payloadHash = computeAdminActionHash({
      actionType: 'emergency_suspend',
      requesterId: params.actorId,
      targetUserId: target.id,
      targetKey: null,
      payload,
    });
    const reqId = crypto.randomUUID();

    // Suspend ONLY — never delete or alter roles!
    this.db.prepare('UPDATE users SET is_active = 0 WHERE id = ?').run(target.id);
    this.db.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL').run(nowIso, target.id);

    this.db
      .prepare(
        `INSERT INTO admin_action_requests (
           id, requester_id, action_type, target_user_id, target_key, payload_json,
           payload_hash, reason, status, is_emergency_exception, review_due_at,
           reminded_at, escalated_at, expires_at, created_at, updated_at
         ) VALUES (?, ?, 'emergency_suspend', ?, NULL, ?, ?, ?, 'emergency_pending_review', 1, ?, NULL, NULL, ?, ?, ?)`
      )
      .run(reqId, params.actorId, target.id, JSON.stringify(payload), payloadHash, params.reason.trim(), reviewDueAt, reviewDueAt, nowIso, nowIso);

    for (const ciso of this.repo.listUsersByRole(['security_manager'])) {
      this.fx.notify({
        recipientId: ciso.id,
        event: 'emergency_suspend_alert',
        message: `EXCEPTION: Emergency suspension applied to ${target.fullName}. Review required within 24 hours. Reason: ${params.reason.trim()}`,
        email: ciso.email,
        emailSubject: 'Urgent CISO Review: Emergency Account Suspension Exception',
      });
    }

    this.fx.audit({
      actorId: params.actorId,
      actorType: 'user',
      action: 'emergency_suspend_exception',
      targetType: 'user',
      targetId: target.id,
      outcome: 'success',
      reason: `EXCEPTION (reversible suspend only, CISO review due ${reviewDueAt}): ${params.reason.trim()}`,
      ipHash: params.ipHash ?? null,
      at: nowIso,
    });

    return this.repo.getAdminActionRequestById(reqId)!;
  }

  reviewEmergencySuspension(params: {
    requestId: string;
    actorId: string;
    actorRoles: RoleName[];
    decision: 'confirmed_exception' | 'restored_exception';
    reason: string;
    stepUpVerifiedAt: string | null | undefined;
    ipHash?: string | null;
    nowIso?: string;
  }) {
    const nowIso = params.nowIso ?? new Date().toISOString();
    const request = this.repo.getAdminActionRequestById(params.requestId);
    if (!request || request.actionType !== 'emergency_suspend') {
      throw new GovernanceError(404, 'NOT_FOUND', 'Emergency suspension record not found.');
    }
    if (request.status !== 'emergency_pending_review') {
      throw new GovernanceError(409, 'ALREADY_REVIEWED', 'This emergency suspension has already been reviewed.');
    }

    this.guard.assertCanApproveAdminAction({
      actorId: params.actorId,
      actorRoles: params.actorRoles,
      request,
      stepUpVerifiedAt: params.stepUpVerifiedAt,
      nowIso,
    });

    const approvalHash = computeAdminApprovalHash({
      requestId: request.id,
      deciderId: params.actorId,
      decision: params.decision,
      payloadHash: request.payloadHash,
      expiresAt: nowIso,
    });

    this.db
      .prepare(
        `INSERT INTO admin_action_approvals (
           id, request_id, decider_id, decision, reason, step_up_verified_at, content_hash, expires_at, decided_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(crypto.randomUUID(), request.id, params.actorId, params.decision, params.reason.trim(), params.stepUpVerifiedAt!, approvalHash, nowIso, nowIso);

    if (params.decision === 'restored_exception' && request.props.targetUserId) {
      this.db.prepare('UPDATE users SET is_active = 1 WHERE id = ?').run(request.props.targetUserId);
      this.db.prepare("UPDATE admin_action_requests SET status = 'emergency_restored', updated_at = ? WHERE id = ?").run(nowIso, request.id);
    } else {
      this.db.prepare("UPDATE admin_action_requests SET status = 'emergency_confirmed', updated_at = ? WHERE id = ?").run(nowIso, request.id);
    }

    this.fx.audit({
      actorId: params.actorId,
      actorType: 'user',
      action: `emergency_suspend_${params.decision}`,
      targetType: 'admin_action_request',
      targetId: request.id,
      outcome: 'success',
      reason: params.reason.trim(),
      ipHash: params.ipHash ?? null,
      at: nowIso,
    });

    return this.repo.getAdminActionRequestById(request.id)!;
  }

  getAuditorHistory() {
    const requests = this.repo.queryRoleRequests('ORDER BY rr.created_at DESC LIMIT 200').map((r) => ({
      ...r.toJSON(),
      requesterEmail: maskEmailForAuditor(r.props.requesterEmail ?? ''),
      decisions: this.repo.listDecisionsForRequest(r.id).map((d) => d.toJSON()),
    }));
    const grants = this.repo.listGrants().map((g) => ({
      ...g.toJSON(),
      userEmail: maskEmailForAuditor(g.props.userEmail ?? ''),
    }));
    const adminActions = this.repo.queryAdminActionRequests('ORDER BY r.created_at DESC LIMIT 200').map((a) => ({
      ...a.toJSON(),
      approvals: this.repo.listApprovalsForAdminAction(a.id).map((ap) => ap.toJSON()),
    }));
    return { requests, grants, adminActions };
  }

  getPrintableDecisionRecord(requestId: string) {
    const request = this.repo.getRoleRequestById(requestId);
    if (!request) throw new GovernanceError(404, 'NOT_FOUND', 'Role request not found.');
    const decisions = this.repo.listDecisionsForRequest(requestId).map((d) => d.toJSON());
    const grant = this.repo.listGrants().find((g) => g.props.requestId === requestId)?.toJSON() ?? null;
    const attachments = this.repo.listAttachmentsForRequest(requestId);
    return {
      disclaimer:
        'This printable record documents an authenticated, step-up-verified decision stored in the append-only audit ledger. It is NOT a legally binding electronic signature.',
      request: request.toJSON(),
      decisions,
      grant,
      attachments,
    };
  }

  getRequesterStatusSummaryForAssistant(userId: string): string {
    const open = this.repo.getOpenRoleRequestForUser(userId);
    if (open) {
      return `Open role request: ${ROLE_LABELS[open.requestedRole]} (attempt ${open.attemptNumber} of 3), status=${open.status}.`;
    }
    const latest = this.repo.queryRoleRequests('WHERE rr.requester_id = ? ORDER BY rr.created_at DESC LIMIT 1', [userId])[0];
    if (!latest) return 'No role requests submitted yet.';
    return `Latest role request: ${ROLE_LABELS[latest.requestedRole]} (attempt ${latest.attemptNumber} of 3), status=${latest.status}.`;
  }
}

export class RequestReminderScheduler {
  constructor(
    private readonly db: DatabaseSync,
    private readonly repo: AccessGovernanceRepository,
    private readonly fx: GovernanceSideEffects
  ) {}

  runTick(nowIso = new Date().toISOString()): { reminded: number; escalated: number; expired: number; emergencyOverdue: number } {
    const nowMs = Date.parse(nowIso);
    const remindBizDays = this.repo.getPolicyValue<number>('gov_reminder_business_days', 3);
    const escalateDays = this.repo.getPolicyValue<number>('gov_escalate_days', 7);
    const expireDays = this.repo.getPolicyValue<number>('gov_expire_days', 14);

    let reminded = 0;
    let escalated = 0;
    let expired = 0;
    let emergencyOverdue = 0;

    const pending = this.repo.queryRoleRequests("WHERE rr.status IN ('submitted','with_ciso','sent_back')");
    const cisos = this.repo.listUsersByRole(['security_manager']);
    const execs = this.repo.listUsersByRole(['executive']);

    for (const req of pending) {
      const createdMs = Date.parse(req.props.createdAt);
      const remindAtMs = addBusinessDaysMs(createdMs, remindBizDays);
      const escalateAtMs = createdMs + escalateDays * 86400_000;
      const expireAtMs = createdMs + expireDays * 86400_000;

      // 14-day expiry (NEVER auto-approve!)
      if (nowMs >= expireAtMs) {
        this.db.prepare("UPDATE role_requests SET status = 'expired', updated_at = ? WHERE id = ?").run(nowIso, req.id);
        this.fx.notify({
          recipientId: req.requesterId,
          event: 'role_request_expired',
          message: `Your request for ${ROLE_LABELS[req.requestedRole]} expired after ${expireDays} days without a decision (never auto-approved).`,
        });
        this.fx.audit({
          actorId: null,
          actorType: 'system',
          action: 'role_request_expired',
          targetType: 'role_request',
          targetId: req.id,
          outcome: 'success',
          reason: `Untouched for ${expireDays} days; expired without approval.`,
          at: nowIso,
        });
        expired += 1;
        continue;
      }

      // 7-day escalation to Executive
      if (nowMs >= escalateAtMs && !req.props.escalatedAt) {
        this.db.prepare('UPDATE role_requests SET escalated_at = ?, updated_at = ? WHERE id = ?').run(nowIso, nowIso, req.id);
        for (const ex of execs) {
          this.fx.notify({
            recipientId: ex.id,
            event: 'role_request_escalated',
            message: `Escalated role request (${req.props.requesterName} → ${ROLE_LABELS[req.requestedRole]}) has been pending ${escalateDays}+ days.`,
          });
        }
        this.fx.audit({
          actorId: null,
          actorType: 'system',
          action: 'role_request_escalated',
          targetType: 'role_request',
          targetId: req.id,
          outcome: 'success',
          reason: `Pending ${escalateDays}+ days; escalated to Executive.`,
          at: nowIso,
        });
        escalated += 1;
        continue;
      }

      // 3-business-day reminder to CISO
      if (nowMs >= remindAtMs && !req.props.remindedAt) {
        this.db.prepare('UPDATE role_requests SET reminded_at = ?, updated_at = ? WHERE id = ?').run(nowIso, nowIso, req.id);
        for (const c of cisos) {
          this.fx.notify({
            recipientId: c.id,
            event: 'role_request_reminder',
            message: `Reminder: role request for ${req.props.requesterName} (${ROLE_LABELS[req.requestedRole]}) has been waiting ${remindBizDays}+ business days.`,
          });
        }
        reminded += 1;
      }
    }

    // 24h emergency suspension review overdue escalation
    const overdueEmerg = this.repo.queryAdminActionRequests(
      "WHERE r.status = 'emergency_pending_review' AND r.review_due_at < ? AND r.escalated_at IS NULL",
      [nowIso]
    );
    for (const em of overdueEmerg) {
      this.db.prepare('UPDATE admin_action_requests SET escalated_at = ?, updated_at = ? WHERE id = ?').run(nowIso, nowIso, em.id);
      for (const ex of [...execs, ...cisos]) {
        this.fx.notify({
          recipientId: ex.id,
          event: 'emergency_review_overdue',
          message: `OVERDUE: Emergency suspension review (${em.props.targetUserName ?? em.id}) exceeded 24 hours.`,
        });
      }
      escalated += 1;
      emergencyOverdue += 1;
    }

    return { reminded, escalated, expired, emergencyOverdue };
  }
}
