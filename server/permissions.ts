import type { RoleName } from '../src/shared/types.ts';

export type Resource =
  | 'users'
  | 'policies'
  | 'incidents_create'
  | 'incidents_read_all'
  | 'incidents_read_assigned'
  | 'incidents_read_own'
  | 'incidents_read_action_summary'
  | 'incidents_read_aggregates'
  | 'severity_set'
  | 'assignment'
  | 'notes_actions'
  | 'evidence_upload'
  | 'evidence_read_file'
  | 'evidence_read_metadata'
  | 'live_action_request'
  | 'live_action_approve'
  | 'close_reopen'
  | 'audit_trail'
  | 'reports_export'
  | 'reports_approve_sharing'
  | 'connectors_manage'
  | 'threat_intel_lookup'
  | 'legal_decision'
  | 'post_incident_review'
  | 'handoff_tickets';

const ROLE_PERMISSIONS: Record<RoleName, Set<Resource>> = {
  // Unit 6: System Administrator manages people, access, settings, help requests, connected services & backups — NEVER incidents or evidence.
  system_admin: new Set([
    'users',
    'policies',
    'handoff_tickets',
    'connectors_manage',
  ]),
  security_analyst: new Set([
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
  ]),
  incident_response: new Set([
    'incidents_read_assigned',
    'notes_actions',
    'evidence_upload',
    'evidence_read_file',
    'evidence_read_metadata',
    'live_action_request',
  ]),
  employee: new Set([
    'incidents_create',
    'incidents_read_own',
    'evidence_upload',
  ]),
  security_manager: new Set([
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
  ]),
  // Unit 6: IT / ID Administrator looks after machines, connected services, and technical fixes — NEVER user management, policies, help requests, full incident queue, or evidence.
  it_admin: new Set([
    'connectors_manage',
    'incidents_create',
    'incidents_read_assigned',
    'notes_actions',
    'threat_intel_lookup',
    'reports_export',
  ]),
  executive: new Set([
    'incidents_read_aggregates',
    'reports_export',
    'legal_decision',
  ]),
  auditor: new Set([
    'incidents_read_all',
    'evidence_read_metadata',
    'audit_trail',
    'reports_export',
  ]),
  external_reporter: new Set([
    'incidents_create',
    'incidents_read_own',
    'evidence_upload',
  ]),
};

export function hasPermission(roles: RoleName[], resource: Resource): boolean {
  return roles.some((role) => ROLE_PERMISSIONS[role]?.has(resource) ?? false);
}

export function isStrictlyAuditor(roles: RoleName[]): boolean {
  return roles.length > 0 && roles.every((r) => r === 'auditor');
}

export function canSeeConfidentialReporter(
  roles: RoleName[],
  userId: string,
  incident: { isConfidential: boolean; reporterId: string; ownerId: string | null }
): boolean {
  if (!incident.isConfidential) return true;
  if (incident.reporterId === userId) return true;
  if (roles.includes('security_manager')) return true;
  if (roles.includes('security_analyst') && incident.ownerId !== null) return true;
  return false;
}

export function getRoleCapabilitiesSummary(roles: RoleName[]): string[] {
  const perms = new Set<Resource>();
  for (const r of roles) {
    for (const p of ROLE_PERMISSIONS[r] ?? []) {
      perms.add(p);
    }
  }
  return Array.from(perms);
}
