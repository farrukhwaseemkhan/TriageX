const DICT: Record<string, string> = {
  brand: 'TriageX',
  tagline: 'Signal in. Containment out.',
  overview: 'Home',
  incidents: 'Incidents',
  secops: 'Security Work',
  audit: 'Activity Log & Reports',
  summaryExports: 'Summary Reports',
  governance: 'Access Changes',
  admin: 'Administration',
  accessInbox: 'Approvals',
  accessAudit: 'Access History',
  requestRole: 'Request a Role',
  profile: 'My Profile',
  signOut: 'Sign out',
  searchPlaceholder: 'Search incidents, devices, alerts... (Ctrl+K)',
  demoWorkspace: 'Demo workspace · Sample data',
  exerciseBanner: 'Practice Mode active — practice drill records stay separate and no real notifications are sent.',
  maintenanceBanner: 'Read-only maintenance mode is active — new changes are temporarily paused.',
  killSwitchBanner: 'Emergency Stop is engaged — new automated jobs are stopped.',
  notifications: 'Notifications',
  close: 'Close',
  shortcuts: 'Keyboard Shortcuts',
  skipToContent: 'Skip to main content',
  menu: 'More',
  motionLabel: 'Motion preference',
  motionFull: 'Full',
  motionReduced: 'Reduced',
  motionCalm: 'Calm',
};

export function t(key: string): string {
  return DICT[key] ?? key;
}

export function enforceEnglishLtr(): void {
  if (typeof document !== 'undefined') {
    document.documentElement.lang = 'en';
    document.documentElement.dir = 'ltr';
  }
  try {
    localStorage.removeItem('aegisdesk_locale');
  } catch {
    // ignore
  }
}
