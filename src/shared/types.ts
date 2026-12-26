export const ROLE_NAMES = [
  'system_admin',
  'security_analyst',
  'incident_response',
  'employee',
  'security_manager',
  'it_admin',
  'executive',
  'auditor',
  'external_reporter',
] as const;

export type RoleName = (typeof ROLE_NAMES)[number];

export const ROLE_LABELS: Record<RoleName, string> = {
  system_admin: 'System Administrator',
  security_analyst: 'Security Analyst',
  incident_response: 'Incident Response Team',
  employee: 'Employee',
  security_manager: 'Security Manager / CISO',
  it_admin: 'IT / ID Administrator',
  executive: 'Management / Executive',
  auditor: 'Auditor',
  external_reporter: 'External Reporter',
};

export const INCIDENT_STATUSES = [
  'reported',
  'triage',
  'assigned',
  'investigating',
  'contained',
  'resolved',
  'closed',
  'rejected',
] as const;

export type IncidentStatus = (typeof INCIDENT_STATUSES)[number];

export const STATUS_LABELS: Record<IncidentStatus, string> = {
  reported: 'Reported',
  triage: 'First Review',
  assigned: 'Assigned',
  investigating: 'Investigating',
  contained: 'Spread Stopped',
  resolved: 'Resolved',
  closed: 'Closed',
  rejected: 'Rejected',
};

export const SEVERITY_LEVELS = ['critical', 'high', 'medium', 'low'] as const;
export type SeverityLevel = (typeof SEVERITY_LEVELS)[number];

export const SEVERITY_LABELS: Record<SeverityLevel, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
};

export const INCIDENT_CATEGORIES = [
  'phishing',
  'malware',
  'unauthorized_access',
  'data_breach',
  'denial_of_service',
  'policy_violation',
  'other',
] as const;

export type IncidentCategory = (typeof INCIDENT_CATEGORIES)[number];

export const CATEGORY_LABELS: Record<IncidentCategory, string> = {
  phishing: 'Phishing & Social Engineering',
  malware: 'Malware & Ransomware',
  unauthorized_access: 'Unauthorized Access',
  data_breach: 'Data Exposure / Breach',
  denial_of_service: 'Denial of Service',
  policy_violation: 'Policy Violation / Misuse',
  other: 'Other Security Event',
};

export const SOURCE_TYPES = ['user', 'siem', 'firewall', 'email_gateway'] as const;
export type SourceType = (typeof SOURCE_TYPES)[number];

export const ACTION_TYPES = ['containment', 'remediation', 'recovery', 'investigation'] as const;
export type ActionType = (typeof ACTION_TYPES)[number];

export const APPROVAL_STATUSES = [
  'pending',
  'approved',
  'denied',
  'simulated_executed',
  'failed',
] as const;
export type ApprovalStatus = (typeof APPROVAL_STATUSES)[number];

export type ThemePref = 'light' | 'dark' | 'system';

export interface PrivacyPrefs {
  profileVisibility: 'everyone' | 'team' | 'nobody';
  hideEmailFromDirectory: boolean;
  hideOnlineStatus: boolean;
  readReceipts: boolean;
  chatRetentionDays: 7 | 30 | 90 | 365;
  appLockMinutes: 0 | 5 | 15 | 30;
}

export interface NotificationPrefs {
  email: boolean;
  inApp: boolean;
}

export interface UserProfile {
  id: string;
  email: string;
  fullName: string;
  displayName: string;
  department: string;
  jobTitle: string;
  avatarUrl: string | null;
  themePref: ThemePref;
  notificationPref: NotificationPrefs;
  privacyPrefs: PrivacyPrefs;
  isActive: boolean;
  emailVerified: boolean;
  isVerifiedExternal: boolean;
  mfaEnabled: boolean;
  mfaEnrollmentRequired?: boolean;
  hasPassword: boolean;
  hasPlaceholderEmail?: boolean;
  requestedRole?: RoleName | null;
  roles: RoleName[];
  createdAt: string;
}

export interface AdminUserRecord extends UserProfile {
  failedLoginAttempts: number;
  lockedUntil: string | null;
  activeSessionCount: number;
}

export interface IncidentSummary {
  id: string;
  displayId: string;
  title: string;
  description: string;
  category: IncidentCategory;
  severity: SeverityLevel | null;
  suggestedSeverity: SeverityLevel | null;
  status: IncidentStatus;
  affectedAsset: string;
  discoveryTime: string;
  sourceType: SourceType;
  externalRef: string | null;
  reporterId: string;
  reporterName: string;
  reporterEmail: string | null;
  isConfidential: boolean;
  ownerId: string | null;
  ownerName: string | null;
  ownerTeam: string | null;
  wingTeamId?: string | null;
  triageDueAt: string;
  triagedAt: string | null;
  closedAt: string | null;
  involvesRegulatedData: boolean;
  legalImpact: boolean;
  duplicateOf: string | null;
  duplicateOfDisplayId: string | null;
  rejectionReason: string | null;
  rowVersion: number;
  createdAt: string;
  triageOverdue: boolean;
  probableDuplicateCount: number;
  escalationPending: boolean;
}

export interface IncidentDetail extends IncidentSummary {
  contactInfo: string | null;
  sourceTimestamp: string | null;
  statusHistory: Array<{
    id: string;
    fromStatus: IncidentStatus | null;
    toStatus: IncidentStatus;
    actorName: string;
    reason: string;
    at: string;
  }>;
  assignments: Array<{
    id: string;
    assigneeName: string | null;
    assigneeTeam: string | null;
    assignedByName: string;
    reason: string;
    at: string;
  }>;
  notes: Array<{
    id: string;
    authorName: string;
    kind: ActionType;
    body: string;
    correctsId: string | null;
    at: string;
  }>;
  actions: Array<{
    id: string;
    type: ActionType;
    description: string;
    affectsLiveSystem: boolean;
    requestedById: string;
    requestedByName: string;
    approvalStatus: ApprovalStatus;
    approvedByName: string | null;
    approvedAt: string | null;
    outcome: string | null;
    simulated: boolean;
    createdAt: string;
  }>;
  recoveryResults: Array<{
    id: string;
    source: 'manual' | 'backup_system';
    status: 'verified_success' | 'failed';
    systemName: string;
    enteredByName: string;
    notes: string | null;
    createdAt: string;
  }>;
  evidence: Array<{
    id: string;
    originalName: string;
    mime: string;
    sizeBytes: number;
    sha256: string;
    uploaderName: string;
    uploadedAt: string;
    restricted: boolean;
    integrityOk?: boolean;
  }>;
  evidenceAccessLogs: Array<{
    id: string;
    evidenceId: string;
    originalName: string;
    userName: string;
    action: string;
    hashVerified: boolean;
    at: string;
  }>;
  closures: Array<{
    id: string;
    summary: string;
    rootCause: string;
    verificationResult: string;
    closedByName: string;
    closedAt: string;
  }>;
  reopens: Array<{
    id: string;
    reason: string;
    reopenedByName: string;
    reopenedAt: string;
  }>;
  postIncidentReview: {
    id: string;
    dueAt: string;
    completedAt: string | null;
    body: string | null;
    authorName: string | null;
    overdue: boolean;
  } | null;
  legalDecision: {
    id: string;
    notificationNeeded: boolean;
    decidedByName: string;
    decidedAt: string;
    note: string;
  } | null;
  sharingApprovals: Array<{
    id: string;
    approvedByName: string;
    sharingLevel: 'internal_restricted' | 'regulator_only' | 'external_partner';
    recipientLabel: string;
    createdAt: string;
  }>;
  escalations: Array<{
    id: string;
    level: 'high' | 'critical';
    dueAt: string;
    acknowledgedAt: string | null;
    acknowledgedByName: string | null;
    escalatedAt: string | null;
  }>;
  threatLookups: Array<{
    id: string;
    indicator: string;
    indicatorType: 'ip' | 'domain' | 'url' | 'sha256';
    reputation: 'malicious' | 'suspicious' | 'clean' | 'unknown';
    category: string;
    source: string;
    retrievedAt: string;
  }>;
  evidenceAccessLevel?: 'manage' | 'download' | 'view' | 'metadata_only' | 'none';
  canManageAccess?: boolean;
  evidenceAccessGrants?: Array<{
    id: string;
    userId: string;
    userName: string;
    userEmail: string;
    permission: 'view' | 'download';
    reason: string;
    grantedByName: string;
    grantedAt: string;
    revokedAt: string | null;
    revokedByName: string | null;
    revokeReason: string | null;
  }>;
  collaborators?: Array<{
    userId: string;
    userName: string;
    userEmail: string;
    roles: RoleName[];
    addedByName: string;
    addedAt: string;
  }>;
}

export interface AuditEntry {
  id: number;
  at: string;
  actorId: string | null;
  actorName: string | null;
  actorType: 'user' | 'system' | 'external';
  action: string;
  targetType: string;
  targetId: string;
  outcome: 'success' | 'denied' | 'failed';
  reason: string | null;
  prevHash: string;
  entryHash: string;
}

export interface NotificationItem {
  id: string;
  incidentId: string | null;
  incidentDisplayId: string | null;
  event: string;
  message: string;
  channel: 'in_app' | 'email';
  status: 'queued' | 'sent' | 'delivered' | 'failed' | 'retried';
  attempts: number;
  lastErrorSafe: string | null;
  readAt: string | null;
  createdAt: string;
}

export interface ConnectorInfo {
  name: 'siem' | 'firewall' | 'email_gateway' | 'threat_intel' | 'notifier' | 'backup_recovery';
  label: string;
  direction: string;
  enabled: boolean;
  status: 'ok' | 'unavailable';
  lastSeenAt: string | null;
  simulated: boolean;
}

export interface SupportMessage {
  id: string;
  role: 'user' | 'assistant' | 'system';
  body: string;
  helpful: boolean | null;
  toolAction?: string | null;
  createdAt: string;
}

export interface HandoffTicket {
  id: string;
  userId: string | null;
  userEmail: string | null;
  summary: string;
  status: 'open' | 'in_progress' | 'resolved';
  adminReply: string | null;
  createdAt: string;
  resolvedAt: string | null;
}

export interface RuleResult {
  ok: boolean;
  code: string;
  message: string;
}

export type IndicatorType = 'ip' | 'domain' | 'url' | 'sha256';
export type IndicatorReputation = 'malicious' | 'suspicious' | 'clean' | 'unknown';

export interface ThreatFeedItem {
  id: string;
  indicator: string;
  indicatorType: IndicatorType;
  reputation: IndicatorReputation;
  confidence: number;
  severity: SeverityLevel;
  category: string;
  source: string;
  observedAt: string;
  incidentId: string | null;
  incidentDisplayId: string | null;
  simulated: boolean;
}

export interface ThreatFeedResponse {
  items: ThreatFeedItem[];
  connectorAvailable: boolean;
  simulated: boolean;
  lastUpdatedAt: string;
  stats: {
    total: number;
    malicious: number;
    suspicious: number;
    clean: number;
  };
}

export interface ThreatVectorItem {
  id: string;
  originCity: string;
  originCountry: string;
  originCode: string;
  originLat: number;
  originLon: number;
  targetSite: string;
  targetLat: number;
  targetLon: number;
  attackVector: string;
  category: IncidentCategory;
  severity: SeverityLevel;
  protocol: string;
  eventCount: number;
  blockedRate: number;
  sourceIp: string;
  observedAt: string;
  incidentId: string | null;
  incidentDisplayId: string | null;
  simulated: boolean;
}

export interface ThreatMapResponse {
  vectors: ThreatVectorItem[];
  connectorAvailable: boolean;
  simulated: boolean;
  lastUpdatedAt: string;
  summary: {
    activeVectors: number;
    blockedEvents: number;
    topOriginRegion: string;
  };
}

export interface DirectoryPerson {
  id: string;
  fullName: string;
  email: string;
  department: string;
  roles: RoleName[];
  roleLabels: string[];
  avatarUrl: string | null;
  level: 'head' | 'senior' | 'junior' | 'member';
  wingId?: string | null;
}

export interface DirectoryWing {
  id: string;
  name: string;
  specialty: string;
  members: DirectoryPerson[];
}

export interface DirectoryDepartment {
  id: string;
  name: string;
  parentId: string | null;
  kind: 'leadership' | 'security_office' | 'it' | 'audit' | 'business';
  members: DirectoryPerson[];
}

export interface DirectoryResponse {
  departments: DirectoryDepartment[];
  wings: DirectoryWing[];
  defaultView: 'wings' | 'leadership';
  readOnly: boolean;
  manageWings?: boolean;
  manageDepartments?: boolean;
  eligibleWingUsers?: Array<{
    id: string;
    fullName: string;
    email: string;
    roleLabels: string[];
  }>;
  allDepartments?: Array<{
    id: string;
    name: string;
    kind: 'leadership' | 'security_office' | 'it' | 'audit' | 'business';
    isActive: boolean;
  }>;
}

