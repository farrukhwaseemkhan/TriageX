import crypto from 'node:crypto';
import type { RoleName } from '../../src/shared/types.ts';

export const REQUESTABLE_ROLES = [
  'external_reporter',
  'incident_response',
  'security_analyst',
  'it_admin',
  'executive',
  'auditor',
] as const;

export type RequestableRole = (typeof REQUESTABLE_ROLES)[number];

export const FORBIDDEN_SELF_REQUEST_ROLES: ReadonlySet<RoleName> = new Set([
  'system_admin',
  'security_manager',
]);

export const PRIVILEGED_ROLES: ReadonlySet<RoleName> = new Set([
  'system_admin',
  'security_manager',
  'security_analyst',
  'incident_response',
  'it_admin',
  'executive',
  'auditor',
]);

export const TEAM_LEVELS = ['junior', 'senior'] as const;
export type TeamLevel = (typeof TEAM_LEVELS)[number];

export const ROLE_REQUEST_STATUSES = [
  'submitted',
  'with_ciso',
  'approved',
  'executing',
  'completed',
  'rejected',
  'exhausted',
  'expired',
  'cancelled',
  'sent_back',
] as const;
export type RoleRequestStatus = (typeof ROLE_REQUEST_STATUSES)[number];

export const OPEN_ROLE_REQUEST_STATUSES: ReadonlySet<RoleRequestStatus> = new Set([
  'submitted',
  'with_ciso',
  'approved',
  'executing',
  'sent_back',
]);

export const ROLE_DECISION_TYPES = [
  'approved',
  'rejected',
  'approved_alternative',
  'exhausted_alternative',
  'exhausted_no_change',
  'sent_back',
  'cancelled',
  'expired',
  'escalated',
] as const;
export type RoleDecisionType = (typeof ROLE_DECISION_TYPES)[number];

export const ADMIN_ACTION_TYPES = [
  'create_account',
  'issue_credentials',
  'set_account_enabled',
  'change_role_team',
  'verify_external_reporter',
  'change_policy',
  'toggle_connector',
  'rotate_connector_secret',
  'emergency_suspend',
] as const;
export type AdminActionType = (typeof ADMIN_ACTION_TYPES)[number];

export const ADMIN_ACTION_STATUSES = [
  'pending_ciso',
  'approved',
  'denied',
  'executed',
  'expired',
  'cancelled',
  'emergency_pending_review',
  'emergency_confirmed',
  'emergency_restored',
] as const;
export type AdminActionStatus = (typeof ADMIN_ACTION_STATUSES)[number];

export const ADMIN_APPROVAL_DECISIONS = [
  'approved',
  'denied',
  'confirmed_exception',
  'restored_exception',
] as const;
export type AdminApprovalDecision = (typeof ADMIN_APPROVAL_DECISIONS)[number];

export function stableStringify(obj: Record<string, unknown>): string {
  const keys = Object.keys(obj).sort();
  const normalized: Record<string, unknown> = {};
  for (const k of keys) {
    normalized[k] = obj[k] === undefined ? null : obj[k];
  }
  return JSON.stringify(normalized);
}

export function computeRoleDecisionHash(params: {
  requestId: string;
  userId: string;
  decision: RoleDecisionType;
  role: RoleName | null;
  teamId: string | null;
  level: TeamLevel | null;
  deciderId: string;
  expiresAt: string;
}): string {
  return crypto
    .createHash('sha256')
    .update(
      stableStringify({
        requestId: params.requestId,
        userId: params.userId,
        decision: params.decision,
        role: params.role,
        teamId: params.teamId,
        level: params.level,
        deciderId: params.deciderId,
        expiresAt: params.expiresAt,
      })
    )
    .digest('hex');
}

export function computeAdminActionHash(params: {
  actionType: AdminActionType;
  requesterId: string;
  targetUserId: string | null;
  targetKey: string | null;
  payload: Record<string, unknown>;
}): string {
  return crypto
    .createHash('sha256')
    .update(
      stableStringify({
        actionType: params.actionType,
        requesterId: params.requesterId,
        targetUserId: params.targetUserId,
        targetKey: params.targetKey,
        payloadJson: stableStringify(params.payload),
      })
    )
    .digest('hex');
}

export function computeAdminApprovalHash(params: {
  requestId: string;
  deciderId: string;
  decision: AdminApprovalDecision;
  payloadHash: string;
  expiresAt: string;
}): string {
  return crypto
    .createHash('sha256')
    .update(
      stableStringify({
        requestId: params.requestId,
        deciderId: params.deciderId,
        decision: params.decision,
        payloadHash: params.payloadHash,
        expiresAt: params.expiresAt,
      })
    )
    .digest('hex');
}

export function maskEmailForAuditor(email: string): string {
  const [local, domain] = email.split('@');
  if (!local || !domain) return '***';
  const visible = local.length <= 2 ? local[0] : local.slice(0, 2);
  return `${visible}***@${domain}`;
}

export interface RoleRequestProps {
  id: string;
  requesterId: string;
  requesterName?: string;
  requesterEmail?: string;
  requesterEmailVerified?: boolean;
  requesterIsActive?: boolean;
  requesterCreatedAt?: string;
  requesterRoles?: RoleName[];
  requestedRole: RequestableRole;
  requestedTeamId: string | null;
  requestedTeamName?: string | null;
  requestedLevel: TeamLevel | null;
  justification: string;
  supervisor: string;
  department: string;
  chainId: string;
  attemptNumber: number;
  status: RoleRequestStatus;
  previousRejectionResponse: string | null;
  riskFlags: string[];
  coolingOffUntil: string | null;
  remindedAt: string | null;
  escalatedAt: string | null;
  expiresAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export class RoleRequest {
  public readonly props: RoleRequestProps;
  constructor(props: RoleRequestProps) {
    this.props = props;
  }
  get id() { return this.props.id; }
  get requesterId() { return this.props.requesterId; }
  get requestedRole() { return this.props.requestedRole; }
  get requestedTeamId() { return this.props.requestedTeamId; }
  get requestedLevel() { return this.props.requestedLevel; }
  get chainId() { return this.props.chainId; }
  get attemptNumber() { return this.props.attemptNumber; }
  get status() { return this.props.status; }
  isOpen(): boolean {
    return OPEN_ROLE_REQUEST_STATUSES.has(this.props.status);
  }
  isExhausted(): boolean {
    return this.props.status === 'exhausted' || this.props.attemptNumber >= 3 && this.props.status === 'rejected';
  }
  toJSON(): RoleRequestProps {
    return { ...this.props };
  }
}

export interface RoleRequestDecisionProps {
  id: string;
  requestId: string;
  deciderId: string;
  deciderName?: string;
  decision: RoleDecisionType;
  reason: string;
  approvedRole: RoleName | null;
  approvedTeamId: string | null;
  approvedLevel: TeamLevel | null;
  alternativeRole: RoleName | null;
  decidedAt: string;
  stepUpVerifiedAt: string;
  contentHash: string;
  approvalDocAttachmentId: string | null;
  expiresAt: string;
  consumed?: boolean;
}

export class RoleRequestDecision {
  public readonly props: RoleRequestDecisionProps;
  constructor(props: RoleRequestDecisionProps) {
    this.props = props;
  }
  get id() { return this.props.id; }
  get requestId() { return this.props.requestId; }
  get deciderId() { return this.props.deciderId; }
  get decision() { return this.props.decision; }
  get approvedRole() { return this.props.approvedRole ?? this.props.alternativeRole; }
  get contentHash() { return this.props.contentHash; }
  get expiresAt() { return this.props.expiresAt; }
  isApproval(): boolean {
    return (
      this.props.decision === 'approved' ||
      this.props.decision === 'approved_alternative' ||
      this.props.decision === 'exhausted_alternative'
    );
  }
  isExpired(nowIso = new Date().toISOString()): boolean {
    return new Date(this.props.expiresAt).getTime() < new Date(nowIso).getTime();
  }
  toJSON(): RoleRequestDecisionProps {
    return { ...this.props };
  }
}

export interface RoleGrantProps {
  id: string;
  requestId: string;
  userId: string;
  userName?: string;
  userEmail?: string;
  role: RoleName;
  teamId: string | null;
  teamName?: string | null;
  level: TeamLevel | null;
  approvalId: string;
  executedBy: string;
  executedByName?: string;
  executedAt: string;
  consumed: boolean;
  expiresAt: string;
  contentHash: string;
}

export class RoleGrant {
  public readonly props: RoleGrantProps;
  constructor(props: RoleGrantProps) {
    this.props = props;
  }
  get id() { return this.props.id; }
  get userId() { return this.props.userId; }
  get role() { return this.props.role; }
  get approvalId() { return this.props.approvalId; }
  toJSON(): RoleGrantProps {
    return { ...this.props };
  }
}

export interface TeamEnrollmentProps {
  userId: string;
  userName?: string;
  teamId: string;
  teamName?: string;
  level: TeamLevel;
  approvalId: string;
  assignedBy: string;
  assignedAt: string;
}

export class TeamEnrollment {
  public readonly props: TeamEnrollmentProps;
  constructor(props: TeamEnrollmentProps) {
    this.props = props;
  }
  toJSON(): TeamEnrollmentProps {
    return { ...this.props };
  }
}

export interface AdminActionRequestProps {
  id: string;
  requesterId: string;
  requesterName?: string;
  actionType: AdminActionType;
  targetUserId: string | null;
  targetUserName?: string | null;
  targetKey: string | null;
  payload: Record<string, unknown>;
  payloadHash: string;
  reason: string;
  status: AdminActionStatus;
  isEmergencyException: boolean;
  reviewDueAt: string | null;
  remindedAt: string | null;
  escalatedAt: string | null;
  expiresAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export class AdminActionRequest {
  public readonly props: AdminActionRequestProps;
  constructor(props: AdminActionRequestProps) {
    this.props = props;
  }
  get id() { return this.props.id; }
  get actionType() { return this.props.actionType; }
  get payloadHash() { return this.props.payloadHash; }
  get status() { return this.props.status; }
  get isEmergencyException() { return this.props.isEmergencyException; }
  toJSON(): AdminActionRequestProps {
    return { ...this.props };
  }
}

export interface AdminActionApprovalProps {
  id: string;
  requestId: string;
  deciderId: string;
  deciderName?: string;
  decision: AdminApprovalDecision;
  reason: string;
  stepUpVerifiedAt: string;
  contentHash: string;
  expiresAt: string;
  decidedAt: string;
}

export class AdminActionApproval {
  public readonly props: AdminActionApprovalProps;
  constructor(props: AdminActionApprovalProps) {
    this.props = props;
  }
  get id() { return this.props.id; }
  get deciderId() { return this.props.deciderId; }
  get decision() { return this.props.decision; }
  get contentHash() { return this.props.contentHash; }
  get expiresAt() { return this.props.expiresAt; }
  toJSON(): AdminActionApprovalProps {
    return { ...this.props };
  }
}
