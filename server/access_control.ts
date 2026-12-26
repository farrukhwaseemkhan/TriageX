import type { DatabaseSync } from 'node:sqlite';
import type { RoleName } from '../src/shared/types.ts';

export interface AccessViewer {
  userId: string;
  roles: RoleName[];
  isVerifiedExternal?: boolean;
}

export type EvidenceAccessLevel = 'manage' | 'download' | 'view' | 'metadata_only' | 'none';

export function getUserWingIds(db: DatabaseSync, userId: string): string[] {
  const ids = new Set<string>();
  const hasTeamMembers = db
    .prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='team_members'")
    .get();
  if (hasTeamMembers) {
    const rows = db
      .prepare('SELECT team_id FROM team_members WHERE user_id = ?')
      .all(userId) as Array<{ team_id: string }>;
    for (const r of rows) ids.add(r.team_id);
  }
  const hasWingMemberships = db
    .prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='wing_memberships'")
    .get();
  if (hasWingMemberships) {
    const rows = db
      .prepare('SELECT team_id FROM wing_memberships WHERE user_id = ?')
      .all(userId) as Array<{ team_id: string }>;
    for (const r of rows) ids.add(r.team_id);
  }
  return Array.from(ids);
}

export function isCaseCollaborator(db: DatabaseSync, incidentId: string, userId: string): boolean {
  const hasTable = db
    .prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='case_collaborators'")
    .get();
  if (!hasTable) return false;
  const row = db
    .prepare('SELECT 1 FROM case_collaborators WHERE incident_id = ? AND user_id = ?')
    .get(incidentId, userId);
  return Boolean(row);
}

export function getActiveEvidenceGrant(
  db: DatabaseSync,
  incidentId: string,
  userId: string
): 'view' | 'download' | null {
  const hasTable = db
    .prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='case_evidence_access'")
    .get();
  if (!hasTable) return null;
  const row = db
    .prepare(
      `SELECT permission FROM case_evidence_access
       WHERE incident_id = ? AND user_id = ? AND revoked_at IS NULL
       ORDER BY CASE permission WHEN 'download' THEN 1 ELSE 2 END LIMIT 1`
    )
    .get(incidentId, userId) as { permission: 'view' | 'download' } | undefined;
  return row?.permission ?? null;
}

/**
 * Unit 6 & 7: Strict case access check.
 * - CISO (security_manager) and Auditor see all cases.
 * - System Administrator NEVER sees incidents.
 * - IT Administrator ONLY sees cases they are explicitly added to (or own/reported).
 * - Analysts and Responders see their own wing's cases plus cases they own or are added to.
 * - Security Analysts also see new cases that have no wing assigned yet.
 * - Employees and verified External Reporters see only their own reported cases.
 */
export function canUserAccessIncidentStrict(
  db: DatabaseSync,
  viewer: AccessViewer,
  raw: Record<string, unknown>
): boolean {
  const roles = viewer.roles;
  if (roles.includes('security_manager') || roles.includes('auditor')) {
    return true;
  }

  const incidentId = String(raw.id ?? '');
  const reporterId = String(raw.reporter_id ?? '');
  const ownerId = raw.owner_id ? String(raw.owner_id) : null;
  const wingTeamId = raw.wing_team_id ? String(raw.wing_team_id) : null;

  if (ownerId && ownerId === viewer.userId && (roles.includes('incident_response') || roles.includes('security_analyst') || roles.includes('it_admin'))) {
    return true;
  }

  if (incidentId && (roles.includes('incident_response') || roles.includes('security_analyst') || roles.includes('it_admin'))) {
    if (isCaseCollaborator(db, incidentId, viewer.userId)) {
      return true;
    }
  }

  if (roles.includes('security_analyst') || roles.includes('incident_response')) {
    if (wingTeamId) {
      const wings = getUserWingIds(db, viewer.userId);
      if (wings.includes(wingTeamId)) return true;
    } else if (roles.includes('security_analyst')) {
      // Unassigned/new cases with no wing yet are visible to Security Analysts for first review & routing
      return true;
    }
  }

  if (
    (roles.includes('employee') ||
      roles.includes('security_analyst') ||
      (roles.includes('external_reporter') && viewer.isVerifiedExternal)) &&
    reporterId === viewer.userId
  ) {
    return true;
  }

  return false;
}

/**
 * Unit 8: Determines whether a user can manage, download, view, see metadata only,
 * or has NO access to evidence on a case.
 * Notice: IT Admin and System Admin NEVER get implicit evidence access.
 */
export function getCaseEvidenceAccessLevel(
  db: DatabaseSync,
  viewer: AccessViewer,
  incident: { id: string; ownerId: string | null; reporterId: string }
): EvidenceAccessLevel {
  if (viewer.roles.includes('security_manager')) {
    return 'manage';
  }
  const isCaseLead =
    incident.ownerId === viewer.userId &&
    (viewer.roles.includes('security_analyst') || viewer.roles.includes('incident_response'));
  if (isCaseLead) {
    return 'manage';
  }

  const grant = getActiveEvidenceGrant(db, incident.id, viewer.userId);
  if (grant === 'download') return 'download';
  if (grant === 'view') return 'view';

  if (viewer.roles.includes('auditor')) {
    return 'metadata_only';
  }

  return 'none';
}

export function canManageEvidenceAccess(
  viewer: AccessViewer,
  incident: { ownerId: string | null }
): boolean {
  if (viewer.roles.includes('security_manager')) return true;
  return (
    incident.ownerId === viewer.userId &&
    (viewer.roles.includes('security_analyst') || viewer.roles.includes('incident_response'))
  );
}

export function canDownloadEvidenceFile(
  db: DatabaseSync,
  viewer: AccessViewer,
  params: {
    incidentId: string;
    ownerId: string | null;
    reporterId: string;
    uploaderId: string;
    restricted: boolean;
  }
): boolean {
  const level = getCaseEvidenceAccessLevel(db, viewer, {
    id: params.incidentId,
    ownerId: params.ownerId,
    reporterId: params.reporterId,
  });
  if (level === 'manage' || level === 'download') return true;
  // Reporters can download only non-restricted files they uploaded themselves
  if (
    params.reporterId === viewer.userId &&
    params.uploaderId === viewer.userId &&
    !params.restricted &&
    (viewer.roles.includes('employee') || (viewer.roles.includes('external_reporter') && viewer.isVerifiedExternal))
  ) {
    return true;
  }
  return false;
}

export function canViewForensicsRecords(
  db: DatabaseSync,
  viewer: AccessViewer,
  incident?: { id: string; ownerId: string | null; reporterId: string } | null
): boolean {
  if (viewer.roles.includes('security_manager')) return true;
  if (incident) {
    const level = getCaseEvidenceAccessLevel(db, viewer, incident);
    return level === 'manage' || level === 'download' || level === 'view' || level === 'metadata_only';
  }
  // Unlinked forensic records: Digital Forensics (DFIR) wing and CISO only
  const wings = getUserWingIds(db, viewer.userId);
  return wings.includes('team-dfir');
}
