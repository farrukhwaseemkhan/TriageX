import crypto from 'node:crypto';
import type { RoleName } from '../../src/shared/types.ts';
import type { Resource } from '../permissions.ts';
import { hasPermission } from '../permissions.ts';

export type AccountStatus = 'INVITED' | 'ACTIVE' | 'DISABLED';

export class DomainRuleError extends Error {
  public readonly code: string;
  public readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = 'DomainRuleError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface UserProfileData {
  userId: string;
  fullName: string;
  email: string;
  status: AccountStatus;
  department?: string;
  organization?: string;
  verified?: boolean;
  teamIds?: string[];
  managedSystems?: string[];
  position?: string;
  lastSignInAt?: Date | null;
  lastStepUpAt?: Date | null;
  lastReviewAt?: Date | null;
}

/**
 * Abstract base class for all nine human roles (Architecture Spec §8.1).
 * Mutations and privileged checks happen strictly through validated methods.
 */
export abstract class User {
  protected readonly userId: string;
  protected readonly fullName: string;
  protected readonly email: string;
  protected readonly status: AccountStatus;
  private readonly sessionId: string;

  protected constructor(profile: UserProfileData, sessionId: string) {
    if (!profile.userId || !profile.fullName || !profile.email) {
      throw new DomainRuleError('INVALID_PROFILE', 'User profile requires id, name, and email.');
    }
    this.userId = profile.userId;
    this.fullName = profile.fullName;
    this.email = profile.email.trim().toLowerCase();
    this.status = profile.status;
    this.sessionId = sessionId;
  }

  public getId(): string {
    return this.userId;
  }

  public getDisplayName(): string {
    return this.fullName;
  }

  public getEmail(): string {
    return this.email;
  }

  public getStatus(): AccountStatus {
    return this.status;
  }

  public getSessionId(): string {
    return this.sessionId;
  }

  public abstract getRole(): RoleName;
  public abstract permissions(): Set<Resource>;

  public can(permission: Resource): boolean {
    if (this.status !== 'ACTIVE') return false;
    return this.permissions().has(permission);
  }

  public assertActive(): void {
    if (this.status !== 'ACTIVE') {
      throw new DomainRuleError('ACCOUNT_NOT_ACTIVE', 'This account is not active.', 403);
    }
  }

  public assertCan(permission: Resource): void {
    this.assertActive();
    if (!this.can(permission)) {
      throw new DomainRuleError('FORBIDDEN', 'You do not have permission to perform this action.', 403);
    }
  }
}

export class SystemAdministrator extends User {
  private readonly lastSignInAt: Date | null;

  constructor(profile: UserProfileData, sessionId: string) {
    super(profile, sessionId);
    this.lastSignInAt = profile.lastSignInAt ?? null;
  }

  public getRole(): RoleName {
    return 'system_admin';
  }

  public getLastSignInAt(): Date | null {
    return this.lastSignInAt;
  }

  public permissions(): Set<Resource> {
    // Never grants incident reading, evidence access, reporter identity, or audit trail access.
    return new Set(['users', 'policies', 'handoff_tickets', 'connectors_manage']);
  }

  public describePendingAdminAction(action: 'account' | 'role' | 'disable' | 'password_reset' | 'policy', reason: string): {
    action: string;
    requestedBy: string;
    reason: string;
    requiresCisoApproval: true;
  } {
    this.assertCan('users');
    if (reason.trim().length < 10) {
      throw new DomainRuleError('REASON_REQUIRED', 'A clear reason of at least 10 characters is required.');
    }
    return { action, requestedBy: this.userId, reason: reason.trim(), requiresCisoApproval: true };
  }
}

export class SecurityManager extends User {
  private readonly lastStepUpAt: Date | null;

  constructor(profile: UserProfileData, sessionId: string) {
    super(profile, sessionId);
    this.lastStepUpAt = profile.lastStepUpAt ?? null;
  }

  public getRole(): RoleName {
    return 'security_manager';
  }

  public getLastStepUpAt(): Date | null {
    return this.lastStepUpAt;
  }

  public permissions(): Set<Resource> {
    return new Set([
      'policies',
      'incidents_create',
      'incidents_read_all',
      'severity_set',
      'assignment',
      'notes_actions',
      'evidence_read_file',
      'evidence_read_metadata',
      'live_action_approve',
      'close_reopen',
      'audit_trail',
      'reports_export',
      'reports_approve_sharing',
      'legal_decision',
      'post_incident_review',
      'threat_intel_lookup',
    ]);
  }

  public hasRecentStepUp(now = new Date(), maxAgeMs = 5 * 60_000): boolean {
    if (!this.lastStepUpAt) return false;
    return now.getTime() - this.lastStepUpAt.getTime() <= maxAgeMs;
  }
}

export class SecurityAnalyst extends User {
  constructor(profile: UserProfileData, sessionId: string) {
    super(profile, sessionId);
  }

  public getRole(): RoleName {
    return 'security_analyst';
  }

  public permissions(): Set<Resource> {
    return new Set([
      'incidents_create',
      'incidents_read_all',
      'severity_set',
      'assignment',
      'notes_actions',
      'evidence_upload',
      'evidence_read_file',
      'evidence_read_metadata',
      'threat_intel_lookup',
      'reports_export',
    ]);
  }
}

export class IncidentResponder extends User {
  private readonly teamIds: readonly string[];

  constructor(profile: UserProfileData, sessionId: string) {
    super(profile, sessionId);
    this.teamIds = Object.freeze([...(profile.teamIds ?? [])]);
  }

  public getRole(): RoleName {
    return 'incident_response';
  }

  public getTeamIds(): readonly string[] {
    return this.teamIds;
  }

  public permissions(): Set<Resource> {
    return new Set([
      'incidents_read_assigned',
      'notes_actions',
      'evidence_upload',
      'evidence_read_file',
      'evidence_read_metadata',
      'live_action_request',
    ]);
  }
}

export class ITAdministrator extends User {
  private readonly managedSystems: readonly string[];

  constructor(profile: UserProfileData, sessionId: string) {
    super(profile, sessionId);
    this.managedSystems = Object.freeze([...(profile.managedSystems ?? [])]);
  }

  public getRole(): RoleName {
    return 'it_admin';
  }

  public getManagedSystems(): readonly string[] {
    return this.managedSystems;
  }

  public permissions(): Set<Resource> {
    return new Set([
      'users',
      'policies',
      'handoff_tickets',
      'connectors_manage',
      'incidents_create',
      'incidents_read_all',
      'severity_set',
      'assignment',
      'notes_actions',
      'evidence_read_metadata',
      'evidence_read_file',
      'live_action_approve',
      'close_reopen',
      'threat_intel_lookup',
      'audit_trail',
      'reports_export',
      'reports_approve_sharing',
      'legal_decision',
      'post_incident_review',
    ]);
  }
}

export class Executive extends User {
  private readonly position: string;

  constructor(profile: UserProfileData, sessionId: string) {
    super(profile, sessionId);
    this.position = profile.position ?? 'Executive';
  }

  public getRole(): RoleName {
    return 'executive';
  }

  public getPosition(): string {
    return this.position;
  }

  public permissions(): Set<Resource> {
    return new Set(['incidents_read_aggregates', 'reports_export', 'legal_decision']);
  }
}

export class Auditor extends User {
  private readonly lastReviewAt: Date | null;

  constructor(profile: UserProfileData, sessionId: string) {
    super(profile, sessionId);
    this.lastReviewAt = profile.lastReviewAt ?? null;
  }

  public getRole(): RoleName {
    return 'auditor';
  }

  public getLastReviewAt(): Date | null {
    return this.lastReviewAt;
  }

  public permissions(): Set<Resource> {
    return new Set(['incidents_read_all', 'evidence_read_metadata', 'audit_trail', 'reports_export']);
  }
}

export class Employee extends User {
  private readonly department: string;

  constructor(profile: UserProfileData, sessionId: string) {
    super(profile, sessionId);
    this.department = profile.department ?? 'General';
  }

  public getRole(): RoleName {
    return 'employee';
  }

  public getDepartment(): string {
    return this.department;
  }

  public permissions(): Set<Resource> {
    return new Set(['incidents_create', 'incidents_read_own', 'evidence_upload']);
  }
}

export class ExternalReporter extends User {
  private readonly organization: string;
  private readonly verified: boolean;

  constructor(profile: UserProfileData, sessionId: string) {
    super(profile, sessionId);
    this.organization = profile.organization ?? 'External';
    this.verified = Boolean(profile.verified);
  }

  public getRole(): RoleName {
    return 'external_reporter';
  }

  public getOrganization(): string {
    return this.organization;
  }

  public isVerified(): boolean {
    return this.verified;
  }

  public permissions(): Set<Resource> {
    return new Set(['incidents_create', 'incidents_read_own', 'evidence_upload']);
  }
}

/**
 * Immutable proof that a role was granted via an approved governance decision.
 */
export class RoleGrant {
  public readonly role: RoleName;
  public readonly approvalId: string;
  public readonly grantedBy: string;
  public readonly executedBy: string;
  public readonly grantedAt: Date;

  constructor(role: RoleName, approvalId: string, grantedBy: string, executedBy: string, grantedAt = new Date()) {
    if (!approvalId) {
      throw new DomainRuleError('APPROVAL_REQUIRED', 'A role grant requires an approval reference.');
    }
    if (grantedBy === executedBy) {
      throw new DomainRuleError('SOD_VIOLATION', 'The approver and executor must be different people.', 403);
    }
    this.role = role;
    this.approvalId = approvalId;
    this.grantedBy = grantedBy;
    this.executedBy = executedBy;
    this.grantedAt = grantedAt;
  }
}

/**
 * Domain aggregate for an account and its granted roles (Architecture Spec §8.2).
 */
export class UserAccount {
  public readonly accountId: string;
  private email: string;
  public readonly username: string | null;
  public readonly fullName: string;
  private status: AccountStatus;
  private readonly grants: RoleGrant[];
  private version: number;

  constructor(data: {
    accountId: string;
    email: string;
    fullName: string;
    username?: string | null;
    status?: AccountStatus;
    grants?: RoleGrant[];
    version?: number;
  }) {
    this.accountId = data.accountId;
    this.email = UserAccount.normalizeEmail(data.email);
    this.fullName = data.fullName.trim();
    this.username = data.username?.trim().toLowerCase() ?? null;
    this.status = data.status ?? 'INVITED';
    this.grants = [...(data.grants ?? [])];
    this.version = data.version ?? 1;
    this.assertNoCisoAndAdminConflict();
  }

  public static normalizeEmail(raw: string): string {
    return raw.normalize('NFKC').trim().toLowerCase();
  }

  public getEmail(): string {
    return this.email;
  }

  public getStatus(): AccountStatus {
    return this.status;
  }

  public getVersion(): number {
    return this.version;
  }

  public getRoles(): RoleName[] {
    return Array.from(new Set(this.grants.map((g) => g.role)));
  }

  public hasRole(role: RoleName): boolean {
    return this.grants.some((g) => g.role === role);
  }

  public activate(): void {
    this.status = 'ACTIVE';
    this.version += 1;
  }

  public disable(reason: string): void {
    if (reason.trim().length < 5) {
      throw new DomainRuleError('REASON_REQUIRED', 'A reason is required to disable an account.');
    }
    this.status = 'DISABLED';
    this.version += 1;
  }

  public addGrant(grant: RoleGrant): void {
    const nextRoles = new Set([...this.getRoles(), grant.role]);
    if (nextRoles.has('security_manager') && nextRoles.has('system_admin')) {
      throw new DomainRuleError(
        'SOD_CISO_ADMIN_CONFLICT',
        'A single account cannot hold both Security Manager (CISO) and System Administrator roles.',
        409
      );
    }
    if (!this.hasRole(grant.role)) {
      this.grants.push(grant);
      this.version += 1;
    }
  }

  private assertNoCisoAndAdminConflict(): void {
    const roles = new Set(this.getRoles());
    if (roles.has('security_manager') && roles.has('system_admin')) {
      throw new DomainRuleError(
        'SOD_CISO_ADMIN_CONFLICT',
        'A single account cannot hold both Security Manager (CISO) and System Administrator roles.',
        409
      );
    }
  }
}

/**
 * Tracks session lifetime, admin 15-minute idle limit, rotation, and 5-minute step-up freshness.
 */
export class Session {
  public id: string;
  public readonly userId: string;
  public readonly activeRole: RoleName;
  public readonly createdAt: Date;
  private lastSeenAt: Date;
  private stepUpAt: Date | null;
  private ended = false;

  constructor(userId: string, activeRole: RoleName, now = new Date(), id = crypto.randomUUID()) {
    this.id = id;
    this.userId = userId;
    this.activeRole = activeRole;
    this.createdAt = now;
    this.lastSeenAt = now;
    this.stepUpAt = null;
  }

  public isExpired(now = new Date()): boolean {
    if (this.ended) return true;
    const idleLimitMs = this.activeRole === 'system_admin' ? 15 * 60_000 : 8 * 60 * 60_000;
    return now.getTime() - this.lastSeenAt.getTime() > idleLimitMs;
  }

  public touch(now = new Date()): void {
    if (this.isExpired(now)) {
      throw new DomainRuleError('SESSION_ENDED', 'Your session has ended, please sign in again.', 401);
    }
    this.lastSeenAt = now;
  }

  public recordStepUp(now = new Date()): void {
    this.stepUpAt = now;
  }

  public hasRecentStepUp(now = new Date(), windowMs = 5 * 60_000): boolean {
    if (this.ended || !this.stepUpAt) return false;
    return now.getTime() - this.stepUpAt.getTime() <= windowMs;
  }

  public rotate(): string {
    this.id = crypto.randomUUID();
    return this.id;
  }

  public end(): void {
    this.ended = true;
  }
}

export class ResponseTeam {
  public readonly teamId: string;
  public readonly name: string;
  private readonly members = new Map<string, IncidentResponder>();

  constructor(teamId: string, name: string) {
    this.teamId = teamId;
    this.name = name;
  }

  public addMember(responder: IncidentResponder): void {
    this.members.set(responder.getId(), responder);
  }

  public removeMember(userId: string): void {
    this.members.delete(userId);
  }

  public has(userId: string): boolean {
    return this.members.has(userId);
  }
}

export class TimedMembership {
  protected readonly userId: string;
  protected readonly scopeId: string;
  protected readonly startsAt: Date;
  protected readonly endsAt: Date;
  private revoked = false;

  constructor(userId: string, scopeId: string, startsAt: Date, endsAt: Date) {
    if (endsAt.getTime() <= startsAt.getTime()) {
      throw new DomainRuleError('INVALID_WINDOW', 'Membership end time must be after start time.');
    }
    this.userId = userId;
    this.scopeId = scopeId;
    this.startsAt = startsAt;
    this.endsAt = endsAt;
  }

  public isValid(now = new Date()): boolean {
    return !this.revoked && now.getTime() >= this.startsAt.getTime() && now.getTime() <= this.endsAt.getTime();
  }

  public revoke(): void {
    this.revoked = true;
  }
}

export class ForensicExaminer extends TimedMembership {}
export class AuthorizedTester extends TimedMembership {}

/**
 * Central server-side policy guard checking role permissions, ownership, and conflicts of interest.
 */
export class AccessPolicy {
  public assert(actor: User, permission: Resource, context?: { isOwner?: boolean; isAssigned?: boolean; isConflicted?: boolean }): void {
    actor.assertActive();
    if (context?.isConflicted) {
      throw new DomainRuleError('CONFLICT_OF_INTEREST', 'You cannot perform this action on a record you are involved in.', 403);
    }
    if (!hasPermission([actor.getRole()], permission)) {
      // Security: return generic Not Found wording for admin boundary probes where routes choose to hide existence.
      throw new DomainRuleError('NOT_FOUND', 'Not found.', 404);
    }
    if (permission === 'incidents_read_own' && context?.isOwner === false) {
      throw new DomainRuleError('NOT_FOUND', 'Not found.', 404);
    }
    if (permission === 'incidents_read_assigned' && context?.isAssigned === false) {
      throw new DomainRuleError('NOT_FOUND', 'Not found.', 404);
    }
  }

  public isAssigned(actor: User, ownerId: string | null): boolean {
    return ownerId !== null && ownerId === actor.getId();
  }

  public isConflicted(actor: User, participantIds: string[]): boolean {
    return participantIds.includes(actor.getId());
  }
}

/**
 * Instantiates the correct concrete User subclass from a persisted role name.
 */
export class ActorFactory {
  public create(role: RoleName, profile: UserProfileData, sessionId: string): User {
    switch (role) {
      case 'system_admin':
        return new SystemAdministrator(profile, sessionId);
      case 'security_manager':
        return new SecurityManager(profile, sessionId);
      case 'security_analyst':
        return new SecurityAnalyst(profile, sessionId);
      case 'incident_response':
        return new IncidentResponder(profile, sessionId);
      case 'it_admin':
        return new ITAdministrator(profile, sessionId);
      case 'executive':
        return new Executive(profile, sessionId);
      case 'auditor':
        return new Auditor(profile, sessionId);
      case 'employee':
        return new Employee(profile, sessionId);
      case 'external_reporter':
        return new ExternalReporter(profile, sessionId);
      default:
        throw new DomainRuleError('UNKNOWN_ROLE', 'Unrecognized account role.', 403);
    }
  }
}

/**
 * One-time bootstrap orchestrator (Architecture Spec §4 Figure 4).
 * Refuses to run once any System Administrator exists and disables first-CISO
 * bootstrap approval immediately after its single use.
 */
export class BootstrapService {
  private firstCisoBootstrapUsed = false;
  private readonly existingAccounts = new Map<string, UserAccount>();

  constructor(existingAccounts: UserAccount[] = []) {
    for (const acc of existingAccounts) {
      this.existingAccounts.set(acc.getEmail(), acc);
    }
  }

  private assertEmpty(): void {
    for (const acc of this.existingAccounts.values()) {
      if (acc.hasRole('system_admin')) {
        throw new DomainRuleError('BOOTSTRAP_ALREADY_DONE', 'Initial setup has already been completed.', 409);
      }
    }
  }

  public createFirstAdmins(
    adminA: { fullName: string; email: string },
    adminB: { fullName: string; email: string }
  ): Array<{ account: UserAccount; setupTokenHash: string; expiresAt: Date }> {
    this.assertEmpty();
    const normA = UserAccount.normalizeEmail(adminA.email);
    const normB = UserAccount.normalizeEmail(adminB.email);
    if (normA === normB) {
      throw new DomainRuleError('DUPLICATE_EMAIL', 'The two initial administrator accounts must use different email addresses.');
    }

    const now = new Date();
    const expiresAt = new Date(now.getTime() + 24 * 60 * 60_000);
    const result = [adminA, adminB].map((entry) => {
      const token = crypto.randomBytes(32).toString('base64url');
      const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
      const account = new UserAccount({
        accountId: crypto.randomUUID(),
        email: entry.email,
        fullName: entry.fullName,
        status: 'INVITED',
        grants: [new RoleGrant('system_admin', 'bootstrap-init', 'bootstrap-owner', 'bootstrap-system', now)],
      });
      this.existingAccounts.set(account.getEmail(), account);
      return { account, setupTokenHash: tokenHash, expiresAt };
    });

    return result;
  }

  public approveFirstCiso(requestedByAdminId: string, ciso: { fullName: string; email: string }): UserAccount {
    if (this.firstCisoBootstrapUsed) {
      throw new DomainRuleError('BOOTSTRAP_APPROVAL_DISABLED', 'One-time first CISO approval has already been used.', 409);
    }
    const norm = UserAccount.normalizeEmail(ciso.email);
    if (this.existingAccounts.has(norm)) {
      throw new DomainRuleError('DUPLICATE_EMAIL', 'An account with this email address already exists.', 409);
    }
    this.firstCisoBootstrapUsed = true;
    const account = new UserAccount({
      accountId: crypto.randomUUID(),
      email: norm,
      fullName: ciso.fullName,
      status: 'INVITED',
      grants: [new RoleGrant('security_manager', 'bootstrap-first-ciso', requestedByAdminId, 'bootstrap-system')],
    });
    this.existingAccounts.set(norm, account);
    return account;
  }
}
