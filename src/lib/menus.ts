import type { RoleName } from '../shared/types';

export type ScreenKey =
  | 'dashboard'
  | 'incidents'
  | 'report'
  | 'secops:soc'
  | 'secops:assets'
  | 'secops:forensics'
  | 'secops:pentest'
  | 'secops:metrics'
  | 'secops:assurance'
  | 'secops:resilience'
  | 'admin:users'
  | 'admin:policies'
  | 'admin:handoffs'
  | 'admin:connectors'
  | 'governance'
  | 'access_inbox'
  | 'audit'
  | 'access_audit'
  | 'request_role'
  | 'directory'
  | 'profile';

export type MenuGroup = 'Main' | 'Incidents' | 'Security Work' | 'Administration' | 'Reports' | 'Account';

export interface MenuItemDef {
  key: ScreenKey;
  label: string;
  group?: MenuGroup;
}

/**
 * Highest-privilege role priority order (Unit 10).
 * When a user has multiple roles, items are ordered by highest role first
 * with duplicate screen keys removed.
 */
export const ROLE_PRIORITY: RoleName[] = [
  'security_manager',
  'system_admin',
  'it_admin',
  'auditor',
  'executive',
  'security_analyst',
  'incident_response',
  'employee',
  'external_reporter',
];

export const ROLE_MENUS: Record<RoleName, MenuItemDef[]> = {
  employee: [
    { key: 'dashboard', label: 'Home' },
    { key: 'report', label: 'Report a Problem' },
    { key: 'incidents', label: 'My Reports' },
    { key: 'request_role', label: 'Request a Role' },
    { key: 'profile', label: 'My Profile' },
  ],
  external_reporter: [
    { key: 'dashboard', label: 'Home' },
    { key: 'report', label: 'Report a Problem' },
    { key: 'incidents', label: 'My Reports' },
    { key: 'profile', label: 'My Profile' },
  ],
  security_analyst: [
    { key: 'dashboard', label: 'Home', group: 'Main' },
    { key: 'incidents', label: 'All Incidents', group: 'Incidents' },
    { key: 'report', label: 'New Incident', group: 'Incidents' },
    { key: 'secops:soc', label: 'Security Alerts', group: 'Security Work' },
    { key: 'secops:assets', label: 'Devices & Weak Points', group: 'Security Work' },
    { key: 'secops:forensics', label: 'Evidence Investigation', group: 'Security Work' },
    { key: 'secops:pentest', label: 'Security Testing', group: 'Security Work' },
    { key: 'secops:metrics', label: 'Risks & Performance', group: 'Security Work' },
    { key: 'audit', label: 'Summary Reports', group: 'Reports' },
    { key: 'profile', label: 'My Profile', group: 'Account' },
  ],
  incident_response: [
    { key: 'dashboard', label: 'Home' },
    { key: 'incidents', label: 'My Assigned Incidents' },
    { key: 'secops:soc', label: 'Security Alerts' },
    { key: 'secops:assets', label: 'Affected Devices' },
    { key: 'secops:forensics', label: 'Evidence' },
    { key: 'profile', label: 'My Profile' },
  ],
  security_manager: [
    { key: 'dashboard', label: 'Home', group: 'Main' },
    { key: 'incidents', label: 'All Incidents', group: 'Incidents' },
    { key: 'access_inbox', label: 'Approvals', group: 'Incidents' },
    { key: 'secops:soc', label: 'Security Alerts', group: 'Security Work' },
    { key: 'secops:assets', label: 'Devices & Weak Points', group: 'Security Work' },
    { key: 'secops:forensics', label: 'Evidence Investigation', group: 'Security Work' },
    { key: 'secops:pentest', label: 'Security Testing', group: 'Security Work' },
    { key: 'secops:metrics', label: 'Risks & Performance', group: 'Security Work' },
    { key: 'audit', label: 'Reports & Activity Log', group: 'Reports' },
    { key: 'secops:assurance', label: 'Record Protection', group: 'Reports' },
    { key: 'secops:resilience', label: 'Emergency Controls & Backup', group: 'Reports' },
    { key: 'directory', label: 'Teams & People', group: 'Reports' },
    { key: 'profile', label: 'My Profile', group: 'Account' },
  ],
  it_admin: [
    { key: 'dashboard', label: 'Home' },
    { key: 'incidents', label: 'My Technical Tasks' },
    { key: 'secops:assets', label: 'Devices & Weak Points' },
    { key: 'secops:pentest', label: 'Security Testing' },
    { key: 'governance', label: 'Access Change Requests' },
    { key: 'admin:connectors', label: 'Connected Services' },
    { key: 'secops:resilience', label: 'Backup & Practice Drills' },
    { key: 'directory', label: 'Teams & People' },
    { key: 'profile', label: 'My Profile' },
  ],
  system_admin: [
    { key: 'dashboard', label: 'Home' },
    { key: 'admin:users', label: 'User Accounts' },
    { key: 'governance', label: 'Access Changes' },
    { key: 'admin:policies', label: 'Security Settings' },
    { key: 'admin:handoffs', label: 'Help Requests' },
    { key: 'admin:connectors', label: 'Connected Services' },
    { key: 'secops:resilience', label: 'Backup & Practice Drills' },
    { key: 'directory', label: 'Teams & People' },
    { key: 'profile', label: 'My Profile' },
  ],
  executive: [
    { key: 'dashboard', label: 'Home' },
    { key: 'access_inbox', label: 'Approvals' },
    { key: 'secops:metrics', label: 'Business Risks' },
    { key: 'audit', label: 'Download Reports' },
    { key: 'directory', label: 'Teams & People' },
    { key: 'profile', label: 'My Profile' },
  ],
  auditor: [
    { key: 'dashboard', label: 'Home', group: 'Main' },
    { key: 'incidents', label: 'Incidents (View Only)', group: 'Incidents' },
    { key: 'audit', label: 'Activity Log & Reports', group: 'Reports' },
    { key: 'access_audit', label: 'Access History', group: 'Reports' },
    { key: 'secops:assurance', label: 'Record Protection', group: 'Reports' },
    { key: 'secops:soc', label: 'Security Alerts', group: 'Security Work' },
    { key: 'secops:assets', label: 'Devices & Weak Points', group: 'Security Work' },
    { key: 'secops:forensics', label: 'Evidence Records', group: 'Security Work' },
    { key: 'secops:pentest', label: 'Security Testing', group: 'Security Work' },
    { key: 'secops:metrics', label: 'Risks & Performance', group: 'Security Work' },
    { key: 'profile', label: 'My Profile', group: 'Account' },
  ],
};

export interface BuildMenuOptions {
  pendingExternalVerification?: boolean;
}

export function getMenuForRoles(roles: RoleName[], options: BuildMenuOptions = {}): MenuItemDef[] {
  const orderedRoles = ROLE_PRIORITY.filter((r) => roles.includes(r));
  const seen = new Set<ScreenKey>();
  const items: MenuItemDef[] = [];

  for (const role of orderedRoles) {
    for (const def of ROLE_MENUS[role]) {
      if (seen.has(def.key)) continue;
      if (options.pendingExternalVerification && (def.key === 'incidents' || def.key === 'report')) {
        continue;
      }
      seen.add(def.key);
      items.push(def);
    }
  }

  if (items.length === 0) {
    return [
      { key: 'dashboard', label: 'Home' },
      { key: 'profile', label: 'My Profile' },
    ];
  }

  // Only show group headings when menu is long (>= 9 items)
  const useGroups = items.length >= 9;
  return items.map((item) => ({
    ...item,
    group: useGroups ? (item.group ?? inferGroup(item.key)) : undefined,
  }));
}

function inferGroup(key: ScreenKey): MenuGroup {
  if (key === 'dashboard') return 'Main';
  if (key === 'incidents' || key === 'report' || key === 'access_inbox') return 'Incidents';
  if (key.startsWith('secops:')) {
    if (key === 'secops:assurance' || key === 'secops:resilience') return 'Reports';
    return 'Security Work';
  }
  if (key.startsWith('admin:') || key === 'governance') return 'Administration';
  if (key === 'audit' || key === 'access_audit' || key === 'directory') return 'Reports';
  return 'Account';
}

export function shouldShowRequestRoleOnProfile(roles: RoleName[]): boolean {
  if (roles.includes('system_admin')) return false;
  if (roles.length === 1 && roles[0] === 'external_reporter') return false;
  if (roles.includes('external_reporter') && !roles.some((r) => r !== 'external_reporter')) return false;
  const menu = getMenuForRoles(roles);
  return !menu.some((m) => m.key === 'request_role');
}

export function canAccessScreen(
  roles: RoleName[],
  screenKey: string,
  options: BuildMenuOptions = {}
): boolean {
  const menu = getMenuForRoles(roles, options);
  if (menu.some((m) => m.key === screenKey)) return true;
  // Unit 10: Staff (except System Admin) can reach Request a Role from My Profile
  if (screenKey === 'request_role' && shouldShowRequestRoleOnProfile(roles)) {
    return true;
  }
  return false;
}

export function getScreenLabel(roles: RoleName[], screenKey: string, options: BuildMenuOptions = {}): string {
  const menu = getMenuForRoles(roles, options);
  const found = menu.find((m) => m.key === screenKey);
  if (found) return found.label;
  if (screenKey === 'request_role') return 'Request a Role';
  if (screenKey === 'directory') return 'Teams & People';
  if (screenKey === 'profile') return 'My Profile';
  return 'Home';
}

export function parseSecOpsTab(screenKey: string): string | undefined {
  if (!screenKey.startsWith('secops:')) return undefined;
  return screenKey.slice('secops:'.length);
}

export function parseAdminTab(screenKey: string): string | undefined {
  if (!screenKey.startsWith('admin:')) return undefined;
  return screenKey.slice('admin:'.length);
}
