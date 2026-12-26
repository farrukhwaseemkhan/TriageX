import type {
  IncidentCategory,
  IncidentStatus,
  RoleName,
  RuleResult,
  SeverityLevel,
} from '../src/shared/types.ts';

const VALID_TRANSITIONS: Record<IncidentStatus, IncidentStatus[]> = {
  reported: ['triage', 'rejected'],
  triage: ['assigned', 'rejected'],
  assigned: ['investigating'],
  investigating: ['contained'],
  contained: ['resolved'],
  resolved: ['closed'],
  closed: ['investigating'], // Reopen only by Security Manager/CISO
  rejected: [],
};

export function canTriage(params: {
  actorId: string;
  actorRoles: RoleName[];
  reporterId: string;
  currentStatus: IncidentStatus;
}): RuleResult {
  if (!params.actorRoles.includes('security_analyst') && !params.actorRoles.includes('security_manager')) {
    return { ok: false, code: 'BR-08', message: 'Only Security Analysts or Security Manager / CISO can triage incidents.' };
  }
  if (params.actorId === params.reporterId) {
    return { ok: false, code: 'BR-11', message: 'Conflict of interest: you cannot triage an incident you reported.' };
  }
  if (params.currentStatus !== 'reported' && params.currentStatus !== 'triage') {
    return { ok: false, code: 'BR-14', message: 'Incident is past the triage stage.' };
  }
  return { ok: true, code: 'OK', message: 'Triage permitted.' };
}

export function canSetSeverity(params: {
  actorRoles: RoleName[];
  reason: string;
}): RuleResult {
  if (!params.actorRoles.includes('security_analyst') && !params.actorRoles.includes('security_manager')) {
    return { ok: false, code: 'BR-08', message: 'Only Security Analysts or Security Manager / CISO can set severity.' };
  }
  if (params.reason.trim().length < 5) {
    return { ok: false, code: 'BR-08', message: 'A documented reason is required when setting or changing severity.' };
  }
  return { ok: true, code: 'OK', message: 'Severity update permitted.' };
}

export function canAssign(params: {
  actorId: string;
  actorRoles: RoleName[];
  reporterId: string;
  targetRoles: RoleName[];
  targetActive: boolean;
  reason: string;
}): RuleResult {
  if (!params.actorRoles.includes('security_analyst') && !params.actorRoles.includes('security_manager')) {
    return { ok: false, code: 'BR-10', message: 'Only Security Analysts or Security Manager / CISO can assign incidents.' };
  }
  if (params.actorId === params.reporterId) {
    return { ok: false, code: 'BR-11', message: 'Conflict of interest: you cannot assign an incident you reported.' };
  }
  if (!params.targetActive || !params.targetRoles.includes('incident_response')) {
    return { ok: false, code: 'BR-11', message: 'Assignee must be an active user with the Incident Response role.' };
  }
  if (params.reason.trim().length < 5) {
    return { ok: false, code: 'BR-15', message: 'Assignment requires a reason.' };
  }
  return { ok: true, code: 'OK', message: 'Assignment permitted.' };
}

export function canTransition(params: {
  actorRoles: RoleName[];
  fromStatus: IncidentStatus;
  toStatus: IncidentStatus;
  hasOwner: boolean;
  containmentCount: number;
  remediationCount: number;
  hasVerifiedRecovery: boolean;
  reason: string;
}): RuleResult {
  if (params.fromStatus === 'closed') {
    return { ok: false, code: 'BR-20', message: 'Closed incidents are read-only. Use Reopen as Security Manager / CISO.' };
  }
  const allowedNext = VALID_TRANSITIONS[params.fromStatus] ?? [];
  if (!allowedNext.includes(params.toStatus)) {
    return {
      ok: false,
      code: 'BR-14',
      message: `Cannot move directly from ${params.fromStatus} to ${params.toStatus}. Lifecycle steps cannot be skipped.`,
    };
  }
  if (params.reason.trim().length < 5) {
    return { ok: false, code: 'BR-15', message: 'Every status transition requires a recorded reason.' };
  }
  if (params.toStatus === 'assigned' && !params.hasOwner) {
    return { ok: false, code: 'BR-10', message: 'An accountable Incident Response owner is required from Assigned onward.' };
  }
  if (params.toStatus === 'contained' && params.containmentCount < 1) {
    return {
      ok: false,
      code: 'BR-17',
      message: 'Incident cannot move to Contained until at least one containment action is recorded.',
    };
  }
  if (params.toStatus === 'resolved') {
    if (params.remediationCount < 1 || !params.hasVerifiedRecovery) {
      return {
        ok: false,
        code: 'BR-17',
        message: 'Resolved requires both a recorded remediation action and a verified recovery result.',
      };
    }
  }
  if (
    ['investigating', 'contained', 'resolved'].includes(params.toStatus) &&
    !params.actorRoles.includes('incident_response') &&
    !params.actorRoles.includes('security_manager')
  ) {
    return { ok: false, code: 'FR-02', message: 'Only Incident Response or Security Manager can advance response status.' };
  }
  return { ok: true, code: 'OK', message: 'Transition permitted.' };
}

export function canApproveAction(params: {
  actorId: string;
  actorRoles: RoleName[];
  requestedById: string;
  reporterId: string;
  currentApprovalStatus: string;
}): RuleResult {
  if (!params.actorRoles.includes('security_manager')) {
    return { ok: false, code: 'BR-18', message: 'Only Security Manager / CISO can approve live-system actions.' };
  }
  if (params.actorId === params.requestedById) {
    return { ok: false, code: 'SOD-01', message: 'Separation of duties: you cannot approve a live-system action you requested.' };
  }
  if (params.actorId === params.reporterId) {
    return { ok: false, code: 'BR-11', message: 'Conflict of interest: reporter cannot approve actions on their own incident.' };
  }
  if (params.currentApprovalStatus !== 'pending') {
    return { ok: false, code: 'BR-18', message: 'Action has already been decided.' };
  }
  return { ok: true, code: 'OK', message: 'Approval permitted.' };
}

export function canClose(params: {
  actorId: string;
  actorRoles: RoleName[];
  reporterId: string;
  ownerId: string | null;
  currentStatus: IncidentStatus;
  summary: string;
  rootCause: string;
  verificationResult: string;
}): RuleResult {
  if (!params.actorRoles.includes('security_manager')) {
    return { ok: false, code: 'BR-19', message: 'Only Security Manager / CISO may close an incident.' };
  }
  if (params.actorId === params.reporterId || params.actorId === params.ownerId) {
    return { ok: false, code: 'BR-11', message: 'Conflict of interest: you cannot close an incident you reported or own.' };
  }
  if (params.currentStatus !== 'resolved') {
    return { ok: false, code: 'BR-19', message: 'Incidents can only be closed from Resolved status.' };
  }
  if (
    params.summary.trim().length < 15 ||
    params.rootCause.trim().length < 10 ||
    params.verificationResult.trim().length < 5
  ) {
    return { ok: false, code: 'BR-19', message: 'Closure summary, root cause, and verification result are all required.' };
  }
  return { ok: true, code: 'OK', message: 'Closure permitted.' };
}

export function canReopen(params: {
  actorRoles: RoleName[];
  currentStatus: IncidentStatus;
  reason: string;
}): RuleResult {
  if (!params.actorRoles.includes('security_manager')) {
    return { ok: false, code: 'BR-20', message: 'Only Security Manager / CISO can reopen a closed incident.' };
  }
  if (params.currentStatus !== 'closed') {
    return { ok: false, code: 'BR-20', message: 'Only Closed incidents can be reopened.' };
  }
  if (params.reason.trim().length < 10) {
    return { ok: false, code: 'BR-20', message: 'Reopening requires a clear documented reason.' };
  }
  return { ok: true, code: 'OK', message: 'Reopen permitted.' };
}

export function isDuplicateCandidate(params: {
  assetA: string;
  categoryA: IncidentCategory;
  discoveryA: string;
  assetB: string;
  categoryB: IncidentCategory;
  discoveryB: string;
  windowMinutes: number;
}): boolean {
  if (params.categoryA !== params.categoryB) return false;
  if (params.assetA.trim().toLowerCase() !== params.assetB.trim().toLowerCase()) return false;
  const tA = new Date(params.discoveryA).getTime();
  const tB = new Date(params.discoveryB).getTime();
  if (Number.isNaN(tA) || Number.isNaN(tB)) return false;
  return Math.abs(tA - tB) <= params.windowMinutes * 60_000;
}

export function canShareExternally(params: {
  actorRoles: RoleName[];
  hasManagerApproval: boolean;
  sharingLevel?: string;
}): RuleResult {
  if (!params.actorRoles.includes('security_manager') && !params.hasManagerApproval) {
    return {
      ok: false,
      code: 'BR-25',
      message: 'External export or sharing requires Security Manager / CISO approval and a recorded sharing level.',
    };
  }
  if (!params.sharingLevel) {
    return { ok: false, code: 'BR-25', message: 'A recorded sharing level is required.' };
  }
  return { ok: true, code: 'OK', message: 'Sharing permitted.' };
}

export function maskReporter(params: {
  isConfidential: boolean;
  canView: boolean;
  fullName: string;
  email: string;
}): { reporterName: string; reporterEmail: string | null } {
  if (params.isConfidential && !params.canView) {
    return { reporterName: 'Confidential Reporter (Identity Protected)', reporterEmail: null };
  }
  return { reporterName: params.fullName, reporterEmail: params.email };
}

export function computeTriageDueAt(severity: SeverityLevel | null | undefined, highMin: number, otherMin: number, fromMs = Date.now()): string {
  const minutes = severity === 'critical' || severity === 'high' ? highMin : otherMin;
  return new Date(fromMs + minutes * 60_000).toISOString();
}
