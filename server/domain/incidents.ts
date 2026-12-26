import crypto from 'node:crypto';
import type { IncidentCategory, IncidentStatus, SeverityLevel, SourceType } from '../../src/shared/types.ts';
import { DomainRuleError, type User } from './users.ts';

export class IncidentReport {
  public readonly title: string;
  public readonly description: string;
  public readonly category: IncidentCategory;
  public readonly affectedAsset: string;
  public readonly discoveredAt: Date;
  public readonly source: SourceType;
  public readonly suggestedSeverity: SeverityLevel | null;
  public readonly confidential: boolean;
  public readonly idempotencyKey: string | null;

  constructor(input: {
    title: string;
    description: string;
    category: IncidentCategory;
    affectedAsset: string;
    discoveredAt: Date;
    source?: SourceType;
    suggestedSeverity?: SeverityLevel | null;
    confidential?: boolean;
    idempotencyKey?: string | null;
  }) {
    this.title = input.title.trim();
    this.description = input.description.trim();
    this.category = input.category;
    this.affectedAsset = input.affectedAsset.trim();
    this.discoveredAt = input.discoveredAt;
    this.source = input.source ?? 'user';
    this.suggestedSeverity = input.suggestedSeverity ?? null;
    this.confidential = Boolean(input.confidential);
    this.idempotencyKey = input.idempotencyKey ?? null;
    this.validate();
  }

  public validate(): void {
    if (this.title.length < 5 || this.title.length > 120) {
      throw new DomainRuleError('INVALID_TITLE', 'Incident title must be between 5 and 120 characters.');
    }
    if (this.description.length < 20 || this.description.length > 5000) {
      throw new DomainRuleError('INVALID_DESCRIPTION', 'Description must be between 20 and 5000 characters.');
    }
    if (this.discoveredAt.getTime() > Date.now() + 60_000) {
      throw new DomainRuleError('FUTURE_TIME', 'Discovery time cannot be in the future.');
    }
  }
}

export abstract class IncidentState {
  public abstract readonly status: IncidentStatus;
  public abstract allowedNext(): readonly IncidentStatus[];

  public assertCanLeave(incident: Incident, to: IncidentStatus): void {
    if (!this.allowedNext().includes(to)) {
      throw new DomainRuleError('INVALID_TRANSITION', `Cannot move an incident from ${incident.getStatus()} to ${to}.`, 409);
    }
  }
}

export class ReportedState extends IncidentState {
  public readonly status: IncidentStatus = 'reported';
  public allowedNext(): readonly IncidentStatus[] {
    return ['triage'];
  }
}

export class TriageState extends IncidentState {
  public readonly status: IncidentStatus = 'triage';
  public allowedNext(): readonly IncidentStatus[] {
    return ['assigned'];
  }
}

export class AssignedState extends IncidentState {
  public readonly status: IncidentStatus = 'assigned';
  public allowedNext(): readonly IncidentStatus[] {
    return ['investigating'];
  }
}

export class InvestigatingState extends IncidentState {
  public readonly status: IncidentStatus = 'investigating';
  public allowedNext(): readonly IncidentStatus[] {
    return ['contained'];
  }
}

export class ContainedState extends IncidentState {
  public readonly status: IncidentStatus = 'contained';
  public allowedNext(): readonly IncidentStatus[] {
    return ['resolved'];
  }
}

export class ResolvedState extends IncidentState {
  public readonly status: IncidentStatus = 'resolved';
  public allowedNext(): readonly IncidentStatus[] {
    return ['closed'];
  }
}

export class ClosedState extends IncidentState {
  public readonly status: IncidentStatus = 'closed';
  public allowedNext(): readonly IncidentStatus[] {
    return ['investigating'];
  }
}

export function createIncidentState(status: IncidentStatus): IncidentState {
  switch (status) {
    case 'reported':
      return new ReportedState();
    case 'triage':
      return new TriageState();
    case 'assigned':
      return new AssignedState();
    case 'investigating':
      return new InvestigatingState();
    case 'contained':
      return new ContainedState();
    case 'resolved':
      return new ResolvedState();
    case 'closed':
      return new ClosedState();
    default:
      throw new DomainRuleError('INVALID_STATUS', 'Unsupported incident status.');
  }
}

export class StatusChange {
  public readonly fromStatus: IncidentStatus;
  public readonly toStatus: IncidentStatus;
  public readonly byUserId: string;
  public readonly reason: string;
  public readonly at: Date;

  constructor(fromStatus: IncidentStatus, toStatus: IncidentStatus, byUserId: string, reason: string, at = new Date()) {
    this.fromStatus = fromStatus;
    this.toStatus = toStatus;
    this.byUserId = byUserId;
    this.reason = reason.trim();
    this.at = at;
    Object.freeze(this);
  }
}

export class Assignment {
  public readonly ownerId: string;
  public readonly byUserId: string;
  public readonly reason: string;
  public readonly at: Date;

  constructor(ownerId: string, byUserId: string, reason: string, at = new Date()) {
    this.ownerId = ownerId;
    this.byUserId = byUserId;
    this.reason = reason.trim();
    this.at = at;
    Object.freeze(this);
  }
}

export class InvestigationNote {
  public readonly byUserId: string;
  public readonly text: string;
  public readonly at: Date;

  constructor(byUserId: string, text: string, at = new Date()) {
    this.byUserId = byUserId;
    this.text = text.trim();
    this.at = at;
    Object.freeze(this);
  }
}

export class Classification {
  public readonly category: IncidentCategory;
  public readonly severity: SeverityLevel;
  public readonly priority: number;

  constructor(category: IncidentCategory, severity: SeverityLevel, priority: number) {
    this.category = category;
    this.severity = severity;
    this.priority = priority;
    Object.freeze(this);
  }
}

export class Rejection {
  public readonly reason: string;
  public readonly byUserId: string;
  public readonly at: Date;

  constructor(reason: string, byUserId: string, at = new Date()) {
    if (reason.trim().length < 10) {
      throw new DomainRuleError('REASON_REQUIRED', 'Rejection requires a reason of at least 10 characters.');
    }
    this.reason = reason.trim();
    this.byUserId = byUserId;
    this.at = at;
    Object.freeze(this);
  }
}

export class DuplicateLink {
  public readonly duplicateId: string;
  public readonly originalId: string;
  public readonly linkedBy: string;
  public readonly at: Date;

  constructor(duplicateId: string, originalId: string, linkedBy: string, at = new Date()) {
    if (duplicateId === originalId) {
      throw new DomainRuleError('SELF_DUPLICATE', 'An incident cannot be marked as a duplicate of itself.');
    }
    this.duplicateId = duplicateId;
    this.originalId = originalId;
    this.linkedBy = linkedBy;
    this.at = at;
    Object.freeze(this);
  }
}

export class ClosureRecord {
  public readonly summary: string;
  public readonly rootCause: string;
  public readonly verificationResult: string;
  public readonly closedBy: string;
  public readonly closedAt: Date;

  constructor(summary: string, rootCause: string, verificationResult: string, closedBy: string, closedAt = new Date()) {
    if (summary.trim().length < 15 || rootCause.trim().length < 10 || verificationResult.trim().length < 5) {
      throw new DomainRuleError('INCOMPLETE_CLOSURE', 'Summary, root cause, and verification result are required to close an incident.');
    }
    this.summary = summary.trim();
    this.rootCause = rootCause.trim();
    this.verificationResult = verificationResult.trim();
    this.closedBy = closedBy;
    this.closedAt = closedAt;
    Object.freeze(this);
  }
}

export class PostIncidentReview {
  public readonly incidentId: string;
  public readonly dueAt: Date;
  public readonly findings: string | null;

  constructor(incidentId: string, closedAt: Date, findings: string | null = null) {
    this.incidentId = incidentId;
    this.dueAt = new Date(closedAt.getTime() + 14 * 24 * 60 * 60_000);
    this.findings = findings;
  }

  public isOverdue(now = new Date()): boolean {
    return !this.findings && now.getTime() > this.dueAt.getTime();
  }
}

export class CustodyEntry {
  public readonly userId: string;
  public readonly action: string;
  public readonly at: Date;

  constructor(userId: string, action: string, at = new Date()) {
    this.userId = userId;
    this.action = action;
    this.at = at;
    Object.freeze(this);
  }
}

export class Evidence {
  public readonly id: string;
  public readonly incidentId: string;
  public readonly documentId: string;
  public readonly sha256: string;
  public readonly uploaderId: string;
  public readonly legalHold: boolean;
  private readonly custody: CustodyEntry[] = [];

  constructor(meta: { id: string; incidentId: string; documentId: string; sha256: string; uploaderId: string; legalHold?: boolean }) {
    if (!/^[a-f0-9]{64}$/i.test(meta.sha256)) {
      throw new DomainRuleError('INVALID_HASH', 'Evidence hash must be a valid 64-character SHA-256 hex digest.');
    }
    this.id = meta.id;
    this.incidentId = meta.incidentId;
    this.documentId = meta.documentId;
    this.sha256 = meta.sha256.toLowerCase();
    this.uploaderId = meta.uploaderId;
    this.legalHold = Boolean(meta.legalHold);
    this.custody.push(new CustodyEntry(meta.uploaderId, 'uploaded'));
  }

  public verifyHash(bytes: Buffer): boolean {
    const actual = crypto.createHash('sha256').update(bytes).digest('hex');
    return actual === this.sha256;
  }

  public recordAccess(viewerId: string, action = 'viewed'): void {
    this.custody.push(new CustodyEntry(viewerId, action));
  }

  public getCustodyLog(): readonly CustodyEntry[] {
    return Object.freeze([...this.custody]);
  }
}

export class ActionApproval {
  public readonly approverId: string;
  public readonly approve: boolean;
  public readonly reason: string;
  public readonly stepUpAt: Date;

  constructor(approverId: string, approve: boolean, reason: string, stepUpAt = new Date()) {
    if (reason.trim().length < 5) {
      throw new DomainRuleError('REASON_REQUIRED', 'A decision reason is required.');
    }
    this.approverId = approverId;
    this.approve = approve;
    this.reason = reason.trim();
    this.stepUpAt = stepUpAt;
    Object.freeze(this);
  }
}

export class RecoveryVerification {
  public readonly result: 'verified_success' | 'failed';
  public readonly source: 'manual' | 'backup_system';
  public readonly at: Date;

  constructor(result: 'verified_success' | 'failed', source: 'manual' | 'backup_system' = 'manual', at = new Date()) {
    this.result = result;
    this.source = source;
    this.at = at;
    Object.freeze(this);
  }

  public passed(): boolean {
    return this.result === 'verified_success';
  }
}

export abstract class ResponseAction {
  public readonly id: string;
  public readonly incidentId: string;
  public readonly target: string;
  public readonly affectsLiveSystem: boolean;
  public readonly requestedBy: string;
  protected status: 'requested' | 'approved' | 'denied' | 'executed' = 'requested';
  protected approval: ActionApproval | null = null;

  protected constructor(id: string, incidentId: string, target: string, affectsLiveSystem: boolean, requestedBy: string) {
    this.id = id;
    this.incidentId = incidentId;
    this.target = target;
    this.affectsLiveSystem = affectsLiveSystem;
    this.requestedBy = requestedBy;
  }

  public getStatus(): string {
    return this.status;
  }

  public attachApproval(approval: ActionApproval): void {
    if (approval.approverId === this.requestedBy) {
      throw new DomainRuleError('SELF_APPROVAL_FORBIDDEN', 'You cannot approve your own action request.', 403);
    }
    this.approval = approval;
    this.status = approval.approve ? 'approved' : 'denied';
  }

  public execute(): { simulated: boolean; performed: string } {
    if (this.affectsLiveSystem && (!this.approval || !this.approval.approve)) {
      throw new DomainRuleError('APPROVAL_REQUIRED', 'Live-system actions require second-person approval before execution.', 409);
    }
    this.status = 'executed';
    return this.perform();
  }

  protected abstract perform(): { simulated: boolean; performed: string };
}

export class ContainmentAction extends ResponseAction {
  public readonly containmentType: string;

  constructor(id: string, incidentId: string, target: string, affectsLiveSystem: boolean, requestedBy: string, containmentType: string) {
    super(id, incidentId, target, affectsLiveSystem, requestedBy);
    this.containmentType = containmentType;
  }

  protected perform(): { simulated: boolean; performed: string } {
    return { simulated: true, performed: `containment:${this.containmentType}:${this.target}` };
  }
}

export class RemediationAction extends ResponseAction {
  public readonly steps: string;

  constructor(id: string, incidentId: string, target: string, affectsLiveSystem: boolean, requestedBy: string, steps: string) {
    super(id, incidentId, target, affectsLiveSystem, requestedBy);
    this.steps = steps;
  }

  protected perform(): { simulated: boolean; performed: string } {
    return { simulated: true, performed: `remediation:${this.target}` };
  }
}

export class RecoveryAction extends ResponseAction {
  public readonly verification: RecoveryVerification | null;

  constructor(
    id: string,
    incidentId: string,
    target: string,
    affectsLiveSystem: boolean,
    requestedBy: string,
    verification: RecoveryVerification | null = null
  ) {
    super(id, incidentId, target, affectsLiveSystem, requestedBy);
    this.verification = verification;
  }

  protected perform(): { simulated: boolean; performed: string } {
    return { simulated: true, performed: `recovery:${this.target}` };
  }
}

export class Escalation {
  public readonly incidentId: string;
  public readonly level: 'high' | 'critical';
  public readonly raisedAt: Date;
  public readonly dueAt: Date;
  private acknowledgedBy: string | null = null;

  constructor(incidentId: string, level: 'high' | 'critical', targetMinutes: number, raisedAt = new Date()) {
    this.incidentId = incidentId;
    this.level = level;
    this.raisedAt = raisedAt;
    this.dueAt = new Date(raisedAt.getTime() + targetMinutes * 60_000);
  }

  public acknowledge(byUserId: string): void {
    this.acknowledgedBy = byUserId;
  }

  public isDue(now = new Date()): boolean {
    return !this.acknowledgedBy && now.getTime() > this.dueAt.getTime();
  }
}

export class LegalReferral {
  public readonly incidentId: string;
  public readonly dataTypes: readonly string[];
  private decision: 'notify' | 'no_notify' | null = null;
  private basis: string | null = null;
  private decidedBy: string | null = null;

  constructor(incidentId: string, dataTypes: string[]) {
    this.incidentId = incidentId;
    this.dataTypes = Object.freeze([...dataTypes]);
  }

  public decide(byUserId: string, decision: 'notify' | 'no_notify', basis: string): void {
    if (basis.trim().length < 10) {
      throw new DomainRuleError('BASIS_REQUIRED', 'A written legal basis is required.');
    }
    this.decidedBy = byUserId;
    this.decision = decision;
    this.basis = basis.trim();
  }

  public getDecision() {
    return { decision: this.decision, basis: this.basis, decidedBy: this.decidedBy };
  }
}

/**
 * Core Incident domain aggregate enforcing the 7-state lifecycle, preconditions,
 * rejection as a field (not an 8th status), and confidential-reporter masking.
 */
export class Incident {
  public readonly id: string;
  private readonly reporterId: string;
  private readonly reporterDisplayName: string;
  public readonly report: IncidentReport;
  private state: IncidentState;
  private severity: SeverityLevel | null = null;
  private priority = 0;
  private ownerId: string | null = null;
  private readonly history: StatusChange[] = [];
  private readonly assignments: Assignment[] = [];
  private readonly notes: InvestigationNote[] = [];
  private readonly actions: ResponseAction[] = [];
  private readonly verifications: RecoveryVerification[] = [];
  private rejection: Rejection | null = null;
  private closure: ClosureRecord | null = null;
  private version = 1;

  constructor(id: string, reporterId: string, reporterDisplayName: string, report: IncidentReport, initialStatus: IncidentStatus = 'reported') {
    this.id = id;
    this.reporterId = reporterId;
    this.reporterDisplayName = reporterDisplayName;
    this.report = report;
    this.state = createIncidentState(initialStatus);
  }

  public getStatus(): IncidentStatus {
    return this.state.status;
  }

  public getOwnerId(): string | null {
    return this.ownerId;
  }

  public getSeverity(): SeverityLevel | null {
    return this.severity;
  }

  public getPriority(): number {
    return this.priority;
  }

  public getVersion(): number {
    return this.version;
  }

  public getRejection(): Rejection | null {
    return this.rejection;
  }

  public getClosure(): ClosureRecord | null {
    return this.closure;
  }

  public getHistory(): readonly StatusChange[] {
    return Object.freeze([...this.history]);
  }

  public nextSteps(): readonly IncidentStatus[] {
    return this.state.allowedNext();
  }

  public classify(classification: Classification, by: User): void {
    by.assertCan('severity_set');
    this.assertOpen();
    if (by.getId() === this.reporterId) {
      throw new DomainRuleError('CONFLICT_OF_INTEREST', 'You cannot triage your own report.', 403);
    }
    this.severity = classification.severity;
    this.priority = classification.priority;
    if (this.state.status === 'reported') {
      this.recordTransition('triage', by.getId(), 'Initial triage completed.');
    }
  }

  public assignTo(ownerId: string, by: User, reason: string): void {
    by.assertCan('assignment');
    this.assertOpen();
    if (this.state.status === 'reported') {
      throw new DomainRuleError('INVALID_TRANSITION', 'Triage the incident before assigning an owner.', 409);
    }
    this.ownerId = ownerId;
    this.assignments.push(new Assignment(ownerId, by.getId(), reason));
    if (this.state.status === 'triage') {
      this.recordTransition('assigned', by.getId(), reason);
    }
  }

  public addAction(action: ResponseAction): void {
    this.assertOpen();
    this.actions.push(action);
  }

  public addVerification(verification: RecoveryVerification): void {
    this.assertOpen();
    this.verifications.push(verification);
  }

  public addNote(note: InvestigationNote): void {
    this.notes.push(note);
  }

  public advance(to: IncidentStatus, by: User, reason: string): void {
    this.state.assertCanLeave(this, to);
    if (to === 'contained' && !this.actions.some((a) => a instanceof ContainmentAction)) {
      throw new DomainRuleError('PRECONDITION_FAILED', 'At least one containment action is required before marking Contained.', 409);
    }
    if (to === 'resolved') {
      const hasRemediation = this.actions.some((a) => a instanceof RemediationAction);
      const hasVerifiedRecovery = this.verifications.some((v) => v.passed());
      if (!hasRemediation || !hasVerifiedRecovery) {
        throw new DomainRuleError(
          'PRECONDITION_FAILED',
          'At least one remediation action and a verified recovery check are required before marking Resolved.',
          409
        );
      }
    }
    this.recordTransition(to, by.getId(), reason);
  }

  public reject(reason: string, by: User): void {
    by.assertCan('severity_set');
    this.assertOpen();
    // Kept as a rejection field on Incident, not an 8th lifecycle status (FR-13).
    this.rejection = new Rejection(reason, by.getId());
    this.version += 1;
  }

  public close(record: ClosureRecord, by: User): void {
    by.assertCan('close_reopen');
    if (by.getId() === this.reporterId || by.getId() === this.ownerId) {
      throw new DomainRuleError('CONFLICT_OF_INTEREST', 'The reporter or owner cannot close this incident.', 403);
    }
    this.state.assertCanLeave(this, 'closed');
    this.closure = record;
    this.recordTransition('closed', by.getId(), 'Incident formally closed.');
  }

  public reopen(by: User, reason: string): void {
    by.assertCan('close_reopen');
    if (reason.trim().length < 10) {
      throw new DomainRuleError('REASON_REQUIRED', 'Reopening a closed incident requires a clear reason.');
    }
    this.state.assertCanLeave(this, 'investigating');
    this.recordTransition('investigating', by.getId(), reason);
  }

  /**
   * Returns reporter identity strictly masked for confidential incidents (T13).
   */
  public reporterFor(viewer: User): string {
    if (!this.report.confidential) return this.reporterDisplayName;
    if (viewer.getId() === this.reporterId) return this.reporterDisplayName;
    if (viewer.getRole() === 'security_manager') return this.reporterDisplayName;
    if (viewer.getRole() === 'security_analyst' && this.ownerId !== null) return this.reporterDisplayName;
    return 'Confidential';
  }

  public isOverdue(now: Date, triageLimitMin: number): boolean {
    if (this.state.status !== 'reported') return false;
    return now.getTime() - this.report.discoveredAt.getTime() > triageLimitMin * 60_000;
  }

  private assertOpen(): void {
    if (this.state.status === 'closed') {
      throw new DomainRuleError('INCIDENT_CLOSED', 'Closed incidents cannot be modified without reopening.', 409);
    }
  }

  private recordTransition(to: IncidentStatus, byUserId: string, reason: string): void {
    const from = this.state.status;
    this.state = createIncidentState(to);
    this.history.push(new StatusChange(from, to, byUserId, reason));
    this.version += 1;
  }
}
