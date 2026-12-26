export type PublicRoute = '/' | '/services' | '/how-it-works' | '/roles' | '/about';

export interface PublicNavItem {
  label: string;
  href: PublicRoute;
}

export interface ServiceItem {
  id: string;
  title: string;
  description: string;
  featuredOnHome?: boolean;
}

export interface ProcessStepItem {
  number: string;
  title: string;
  description: string;
}

export interface RoleSummaryItem {
  id: string;
  title: string;
  description: string;
}

export interface PrivateOverviewPillar {
  label: string;
  title: string;
  description: string;
}

export const PUBLIC_BRAND = {
  name: 'TriageX',
  tagline: 'Signal in. Containment out.',
  footerSummary:
    'Cybersecurity incident management for reporting, triage, containment, and review.',
  copyright: '© 2026 TriageX',
} as const;

export const PUBLIC_NAV_ITEMS: PublicNavItem[] = [
  { label: 'Home', href: '/' },
  { label: 'Services', href: '/services' },
  { label: 'How It Works', href: '/how-it-works' },
  { label: 'Roles', href: '/roles' },
  { label: 'About', href: '/about' },
];

export const HOME_CONTENT = {
  heading: 'Report, triage and contain security incidents in one place',
  subline:
    'TriageX helps your team record problems, decide what matters first, and follow each case to the end.',
  primaryCta: { label: 'Sign in', href: '/login' },
  secondaryCta: { label: 'See how it works', href: '/how-it-works' },
  servicesHeading: 'Core capabilities',
  servicesLinkLabel: 'View all services',
  processHeading: 'From first report to lessons learned',
  processLinkLabel: 'Explore the process',
  previewHeading: 'Private workspace',
  previewDisclaimer:
    'Case references, summaries, severities, statuses, owners, and timelines are kept private and are only visible after sign-in.',
  privatePillars: [
    {
      label: '01',
      title: 'Private reporting',
      description: 'Submitted reports are stored securely and shared only with authorized roles.',
    },
    {
      label: '02',
      title: 'Role-isolated views',
      description: 'Reporters see their own submissions; operational records stay inside the signed-in workspace.',
    },
    {
      label: '03',
      title: 'Protected review',
      description: 'Case details, updates, and handling records are never exposed on public pages.',
    },
  ] satisfies PrivateOverviewPillar[],
  processSteps: [
    {
      number: '01',
      title: 'Report',
      description: 'Someone records what happened.',
    },
    {
      number: '02',
      title: 'Triage',
      description: 'The security team rates it and assigns an owner.',
    },
    {
      number: '03',
      title: 'Review',
      description: 'Authorized team members review case details after sign-in.',
    },
    {
      number: '04',
      title: 'Contain',
      description: 'The team acts to limit the damage.',
    },
    {
      number: '05',
      title: 'Learn',
      description: 'The case is reviewed so it is less likely to happen again.',
    },
  ] satisfies ProcessStepItem[],
} as const;

export const SERVICES_CONTENT = {
  heading: 'What TriageX does',
  intro: 'Connected workflows that keep incident records clear and private from intake through review.',
  items: [
    {
      id: 'incident-reporting',
      title: 'Incident reporting',
      description: 'Describe a problem in a guided form and follow your report.',
      featuredOnHome: true,
    },
    {
      id: 'triage-queue',
      title: 'Triage queue',
      description: 'Prioritize incoming reports privately inside the signed-in workspace.',
      featuredOnHome: true,
    },
    {
      id: 'security-operations',
      title: 'Security operations',
      description: 'Coordinate operational checks and responses with role-based access.',
    },
    {
      id: 'access-governance',
      title: 'Access governance',
      description: 'Request roles and review access changes.',
    },
    {
      id: 'reports-and-audit',
      title: 'Reports and audit',
      description: 'Review activity and download summary reports.',
      featuredOnHome: true,
    },
  ] satisfies ServiceItem[],
} as const;

export const HOW_IT_WORKS_CONTENT = {
  heading: 'From first report to lessons learned',
  intro: 'Every incident follows five clear stages, with case details kept private after sign-in.',
  steps: [
    {
      number: '01',
      title: 'Report',
      description: 'Someone records what happened.',
    },
    {
      number: '02',
      title: 'Triage',
      description: 'The security team rates it and assigns an owner.',
    },
    {
      number: '03',
      title: 'Review',
      description: 'Authorized team members review case details privately after sign-in.',
    },
    {
      number: '04',
      title: 'Contain',
      description: 'The team acts to limit the damage.',
    },
    {
      number: '05',
      title: 'Learn',
      description: 'The case is reviewed so it is less likely to happen again.',
    },
  ] satisfies ProcessStepItem[],
} as const;

export const ROLES_CONTENT = {
  heading: 'A workspace for each role',
  intro: 'Each signed-in user sees only the screens and actions their role permits, enforced on the server.',
  roles: [
    {
      id: 'employee',
      title: 'Employee',
      description: 'Report a problem and track your reports.',
    },
    {
      id: 'external-reporter',
      title: 'External Reporter',
      description: 'Report a problem from outside the organisation.',
    },
    {
      id: 'security-analyst',
      title: 'Security Analyst',
      description: 'Review incidents and security alerts.',
    },
    {
      id: 'incident-response',
      title: 'Incident Response Team',
      description: 'Work on assigned incidents and evidence.',
    },
    {
      id: 'security-manager',
      title: 'Security Manager / CISO',
      description: 'Oversee incidents, approvals and risk.',
    },
    {
      id: 'it-admin',
      title: 'IT / ID Administrator',
      description: 'Handle technical tasks, devices and access requests.',
    },
    {
      id: 'system-admin',
      title: 'System Administrator',
      description: 'Manage accounts and security settings.',
    },
    {
      id: 'executive',
      title: 'Management / Executive',
      description: 'Review business risks, approvals and reports.',
    },
    {
      id: 'auditor',
      title: 'Auditor',
      description: 'Check records and history with view-only incident access.',
    },
  ] satisfies RoleSummaryItem[],
} as const;

export const ABOUT_CONTENT = {
  heading: 'About TriageX',
  description:
    'TriageX is a cybersecurity incident management system. It gives reporters, responders and managers one shared record of each incident, from the first report to the final review.',
  secondaryCta: { label: 'See services', href: '/services' as const },
} as const;

export const CTA_BANNER_CONTENT = {
  heading: 'Seen something suspicious? Report it.',
  subline: 'Sign in to submit a report, track an open case, or manage your team workspace.',
  buttonLabel: 'Sign in',
  href: '/login',
} as const;

export const NOT_FOUND_CONTENT = {
  heading: 'Page not found',
  description: 'The page you requested does not exist or may have moved.',
  buttonLabel: 'Back to Home',
  href: '/' as const,
} as const;
