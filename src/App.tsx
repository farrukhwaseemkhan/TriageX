import React, { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Bell,
  Building2,
  ClipboardCheck,
  Database,
  FilePlus2,
  FileSpreadsheet,
  FolderSearch,
  Headphones,
  Home,
  KeyRound,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Plug,
  Radar,
  RefreshCw,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  Target,
  User as UserIcon,
  UserPlus,
  Users,
  X,
} from 'lucide-react';
import { apiFetch, setMemorySessionToken } from './lib/api.ts';
import {
  formatRealtimeEventLabel,
  RealtimeStreamClient,
  type RealtimeConnectionState,
} from './lib/realtime.ts';
import { signOutFirebase, subscribeToFirebaseAuth, testConnection } from './lib/firebase.ts';
import type { IncidentSummary, NotificationItem, ThemePref, UserProfile } from './shared/types.ts';
import { ROLE_LABELS } from './shared/types.ts';
import { formatRelativeTime } from './shared/format.ts';
import { AuthView } from './components/AuthView.tsx';
import { BrandLogo, BrandWordmark, StepUpModal } from './components/UiPrimitives.tsx';
import { RoleDashboards, type DashboardPayload } from './components/RoleDashboards.tsx';
import type { IncidentQueueFilters } from './components/IncidentQueueView.tsx';
import { MotionProvider, FadeThrough } from './components/MotionPrimitives.tsx';
import { CommandPalette, ShortcutsOverlay } from './components/CommandPalette.tsx';
import { enforceEnglishLtr } from './lib/i18n.ts';
import { applyThemeImmediately, getSavedTheme, resolveIsDark, switchThemeFast } from './lib/theme.ts';
import {
  canAccessScreen,
  getMenuForRoles,
  getScreenLabel,
  parseAdminTab,
  parseSecOpsTab,
  shouldShowRequestRoleOnProfile,
  type MenuGroup,
  type ScreenKey,
} from './lib/menus.ts';
import { PublicLayout } from './layouts/PublicLayout.tsx';
import { HomePage } from './pages/public/HomePage.tsx';
import { ServicesPage } from './pages/public/ServicesPage.tsx';
import { HowItWorksPage } from './pages/public/HowItWorksPage.tsx';
import { RolesPage } from './pages/public/RolesPage.tsx';
import { AboutPage } from './pages/public/AboutPage.tsx';
import { NotFoundPage } from './pages/public/NotFoundPage.tsx';

function normalizeRoutePath(raw: string): string {
  if (!raw || raw === '/') return '/';
  const cleaned = raw.replace(/\/+$/, '');
  return cleaned === '' ? '/' : cleaned;
}

const PUBLIC_ALL_ROUTES = new Set(['/', '/services', '/how-it-works', '/roles', '/about']);

const ROUTE_TITLES: Record<string, string> = {
  '/': 'TriageX — Signal in. Containment out.',
  '/services': 'Services — TriageX',
  '/how-it-works': 'How It Works — TriageX',
  '/roles': 'Roles — TriageX',
  '/about': 'About — TriageX',
  '/login': 'Sign in — TriageX',
  '/app': 'Workspace — TriageX',
};

// Unit 11 & X2: Lazy-load large screens, modals & charts only when opened
const IncidentQueueView = lazy(() =>
  import('./components/IncidentQueueView.tsx').then((m) => ({ default: m.IncidentQueueView }))
);
const IncidentDetailView = lazy(() =>
  import('./components/IncidentDetailView.tsx').then((m) => ({ default: m.IncidentDetailView }))
);
const ReportIncidentModal = lazy(() =>
  import('./components/ReportIncidentModal.tsx').then((m) => ({ default: m.ReportIncidentModal }))
);
const ProfilePrivacyCenter = lazy(() =>
  import('./components/ProfilePrivacyCenter.tsx').then((m) => ({ default: m.ProfilePrivacyCenter }))
);
const SupportAssistantWidget = lazy(() =>
  import('./components/SupportAssistantWidget.tsx').then((m) => ({ default: m.SupportAssistantWidget }))
);
const ActivationInviteView = lazy(() =>
  import('./components/accessgovernance/ActivationInviteView.tsx').then((m) => ({ default: m.ActivationInviteView }))
);
const SecurityOpsHubView = lazy(() =>
  import('./components/securityoperations/SecurityOpsHubView.tsx').then((m) => ({ default: m.SecurityOpsHubView }))
);
const AuditReportsView = lazy(() =>
  import('./components/AuditReportsView.tsx').then((m) => ({ default: m.AuditReportsView }))
);
const AdminConsoleView = lazy(() =>
  import('./components/AdminConsoleView.tsx').then((m) => ({ default: m.AdminConsoleView }))
);
const TeamsDirectoryView = lazy(() =>
  import('./components/TeamsDirectoryView.tsx').then((m) => ({ default: m.TeamsDirectoryView }))
);
const RequestRoleView = lazy(() =>
  import('./components/accessgovernance/RequestRoleView.tsx').then((m) => ({ default: m.RequestRoleView }))
);
const CisoAccessInboxView = lazy(() =>
  import('./components/accessgovernance/CisoAccessInboxView.tsx').then((m) => ({ default: m.CisoAccessInboxView }))
);
const AdminGovernanceView = lazy(() =>
  import('./components/accessgovernance/AdminGovernanceView.tsx').then((m) => ({ default: m.AdminGovernanceView }))
);
const AuditorGovernanceView = lazy(() =>
  import('./components/accessgovernance/AuditorGovernanceView.tsx').then((m) => ({ default: m.AuditorGovernanceView }))
);

function getMenuIcon(key: ScreenKey): React.ReactNode {
  const cls = 'w-4 h-4 shrink-0';
  switch (key) {
    case 'dashboard':
      return <LayoutDashboard className={cls} />;
    case 'report':
      return <FilePlus2 className={cls} />;
    case 'incidents':
      return <FolderSearch className={cls} />;
    case 'secops:soc':
      return <Activity className={cls} />;
    case 'secops:assets':
      return <Radar className={cls} />;
    case 'secops:forensics':
      return <Database className={cls} />;
    case 'secops:pentest':
      return <Target className={cls} />;
    case 'secops:metrics':
      return <ShieldAlert className={cls} />;
    case 'secops:assurance':
      return <Lock className={cls} />;
    case 'secops:resilience':
      return <ShieldCheck className={cls} />;
    case 'admin:users':
      return <Users className={cls} />;
    case 'admin:policies':
      return <SlidersHorizontal className={cls} />;
    case 'admin:handoffs':
      return <Headphones className={cls} />;
    case 'admin:connectors':
      return <Plug className={cls} />;
    case 'governance':
      return <Settings className={cls} />;
    case 'access_inbox':
      return <UserPlus className={cls} />;
    case 'audit':
      return <FileSpreadsheet className={cls} />;
    case 'access_audit':
      return <ClipboardCheck className={cls} />;
    case 'request_role':
      return <KeyRound className={cls} />;
    case 'directory':
      return <Building2 className={cls} />;
    case 'profile':
      return <UserIcon className={cls} />;
    default:
      return <LayoutDashboard className={cls} />;
  }
}

export default function App() {
  const [theme, setTheme] = useState<ThemePref>(() => getSavedTheme());
  const [user, setUser] = useState<UserProfile | null>(null);
  const [authChecked, setAuthChecked] = useState(false);

  const [activeScreen, setActiveScreen] = useState<ScreenKey>('dashboard');
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [reportModalOpen, setReportModalOpen] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [pathname, setPathname] = useState<string>(() =>
    typeof window === 'undefined' ? '/' : normalizeRoutePath(window.location.pathname)
  );
  const [inviteToken, setInviteToken] = useState<string | null>(() => {
    const params = new URLSearchParams(window.location.search);
    return params.get('invite');
  });

  const navigatePath = useCallback((nextRaw: string, replace = false) => {
    const next = normalizeRoutePath(nextRaw);
    if (typeof window !== 'undefined') {
      const current = normalizeRoutePath(window.location.pathname);
      if (current !== next) {
        if (replace) {
          window.history.replaceState({}, '', next);
        } else {
          window.history.pushState({}, '', next);
        }
      }
      window.scrollTo({ top: 0 });
    }
    setPathname(next);
  }, []);

  useEffect(() => {
    const onPopState = () => {
      setPathname(normalizeRoutePath(window.location.pathname));
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    if (typeof document === 'undefined') return;
    if (pathname.startsWith('/app')) {
      document.title = ROUTE_TITLES['/app'];
    } else {
      document.title = ROUTE_TITLES[pathname] ?? 'Page not found — TriageX';
    }
  }, [pathname]);

  const [dashboard, setDashboard] = useState<DashboardPayload | null>(null);
  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [incidentsMeta, setIncidentsMeta] = useState<IncidentQueueFilters>({
    page: 1,
    pageSize: 50,
    total: 0,
    totalPages: 1,
  });
  const [pendingExternalVerification, setPendingExternalVerification] = useState(false);
  const [responders, setResponders] = useState<Array<{ id: string; fullName: string; department: string }>>([]);

  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [notifOpen, setNotifOpen] = useState(false);
  const notifRef = useRef<HTMLDivElement | null>(null);
  const [globalQuery] = useState('');

  const [stepUpOpen, setStepUpOpen] = useState(false);
  const [stepUpRetry, setStepUpRetry] = useState<(() => void) | null>(null);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [secopsStatus, setSecopsStatus] = useState<{
    exerciseActive: boolean;
    killSwitchAll: boolean;
    maintenanceReadOnly: boolean;
  }>({ exerciseActive: false, killSwitchAll: false, maintenanceReadOnly: false });
  const [liveState, setLiveState] = useState<RealtimeConnectionState>('offline');
  const [lastLiveNotice, setLastLiveNotice] = useState<string | null>(null);

  // Unit 2: Enforce English LTR on mount
  useEffect(() => {
    enforceEnglishLtr();
  }, []);

  // Unit 1: Apply saved theme immediately without lag
  useEffect(() => {
    applyThemeImmediately(theme);
  }, [theme]);

  // Unit 4: Close notification popover on outside click
  useEffect(() => {
    if (!notifOpen) return;
    const onMouseDown = (e: MouseEvent) => {
      if (notifRef.current && !notifRef.current.contains(e.target as Node)) {
        setNotifOpen(false);
      }
    };
    document.addEventListener('mousedown', onMouseDown);
    return () => document.removeEventListener('mousedown', onMouseDown);
  }, [notifOpen]);

  const navigateTo = useCallback(
    (rawKey: string) => {
      if (!user) return;
      // Map legacy shortcut/tab keys safely to the user's real menu screens
      let key = rawKey;
      if (rawKey === 'secops') key = 'secops:soc';
      if (rawKey === 'admin') key = 'admin:users';

      if (key === 'report') {
        if (canAccessScreen(user.roles, 'report', { pendingExternalVerification })) {
          setReportModalOpen(true);
        }
        return;
      }

      if (!canAccessScreen(user.roles, key, { pendingExternalVerification })) {
        return;
      }
      setActiveScreen(key as ScreenKey);
      setSelectedIncidentId(null);
      setMobileMenuOpen(false);
    },
    [user, pendingExternalVerification]
  );

  useEffect(() => {
    let pendingG = false;
    let gTimer: ReturnType<typeof setTimeout> | null = null;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
        return;
      }
      if (e.key === 'Escape') {
        setPaletteOpen(false);
        setShortcutsOpen(false);
        setNotifOpen(false);
        return;
      }
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (e.target as HTMLElement | null)?.isContentEditable) {
        return;
      }
      if (e.key === '?') {
        e.preventDefault();
        setShortcutsOpen((v) => !v);
      } else if (e.key.toLowerCase() === 'g') {
        pendingG = true;
        if (gTimer) clearTimeout(gTimer);
        gTimer = setTimeout(() => {
          pendingG = false;
        }, 1000);
      } else if (pendingG) {
        pendingG = false;
        const k = e.key.toLowerCase();
        if (k === 'o') navigateTo('dashboard');
        else if (k === 'i') navigateTo('incidents');
        else if (k === 's') navigateTo('secops:soc');
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      if (gTimer) clearTimeout(gTimer);
    };
  }, [navigateTo]);

  // Validate Firebase connection & Auth readiness gate, then check existing cookie session on mount
  useEffect(() => {
    void testConnection();
    const unsubscribe = subscribeToFirebaseAuth(() => {});
    apiFetch<{ user: UserProfile }>('/api/auth/me')
      .then((res) => {
        setUser(res.user);
        if (res.user.themePref) {
          setTheme(res.user.themePref);
          applyThemeImmediately(res.user.themePref);
        }
      })
      .catch(() => setUser(null))
      .finally(() => setAuthChecked(true));
    return unsubscribe;
  }, []);

  // Keep /login and /app redirects in sync once auth state resolves (signed-in users may still visit / and public pages)
  useEffect(() => {
    if (!authChecked || inviteToken) return;
    if (user) {
      if (pathname === '/login') {
        navigatePath('/app', true);
      }
    } else if (pathname === '/app' || pathname.startsWith('/app/')) {
      navigatePath('/login', true);
    }
  }, [authChecked, user, pathname, inviteToken, navigatePath]);

  async function refreshWorkspaceData(currentUser: UserProfile | null) {
    if (!currentUser) return;
    try {
      const dashPromise = apiFetch<DashboardPayload & { responders?: typeof responders }>('/api/dashboard');
      const notifPromise = apiFetch<{ notifications: NotificationItem[] }>('/api/notifications');

      const isPureSysAdmin = currentUser.roles.every((r) => r === 'system_admin');
      const isExecutiveOnly = currentUser.roles.every((r) => r === 'executive');

      const incPromise =
        isPureSysAdmin || isExecutiveOnly
          ? Promise.resolve({
              incidents: [] as IncidentSummary[],
              pendingExternalVerification: false,
              page: 1,
              pageSize: 50,
              total: 0,
              totalPages: 1,
            })
          : apiFetch<{
              incidents: IncidentSummary[];
              pendingExternalVerification?: boolean;
              page?: number;
              pageSize?: number;
              total?: number;
              totalPages?: number;
            }>('/api/incidents?page=1&pageSize=50');

      const [dashRes, incRes, notifRes, secStatus] = await Promise.all([
        dashPromise,
        incPromise,
        notifPromise,
        apiFetch<typeof secopsStatus>('/api/secops/status').catch(() => secopsStatus),
      ]);
      setDashboard(dashRes);
      if (dashRes.responders) setResponders(dashRes.responders);
      setIncidents(incRes.incidents);
      setIncidentsMeta({
        page: incRes.page ?? 1,
        pageSize: incRes.pageSize ?? 50,
        total: incRes.total ?? incRes.incidents.length,
        totalPages: incRes.totalPages ?? 1,
      });
      setPendingExternalVerification(Boolean(incRes.pendingExternalVerification));
      setNotifications(notifRes.notifications);
      setSecopsStatus(secStatus);
    } catch {
      // ignore transient refresh failure
    }
  }

  useEffect(() => {
    if (!user) {
      setLiveState('offline');
      setLastLiveNotice(null);
      return;
    }

    refreshWorkspaceData(user);

    let debounceTimer: ReturnType<typeof setTimeout> | null = null;
    let noticeTimer: ReturnType<typeof setTimeout> | null = null;

    const scheduleRefresh = () => {
      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => {
        void refreshWorkspaceData(user);
      }, 150);
    };

    const stream = new RealtimeStreamClient({
      onStateChange: (state) => setLiveState(state),
      onThreatEvent: (event) => {
        setLastLiveNotice(formatRealtimeEventLabel(event));
        if (noticeTimer) clearTimeout(noticeTimer);
        noticeTimer = setTimeout(() => setLastLiveNotice(null), 5000);
        scheduleRefresh();
      },
      onReconnect: () => {
        scheduleRefresh();
      },
    });
    stream.start();

    return () => {
      stream.stop();
      if (debounceTimer) clearTimeout(debounceTimer);
      if (noticeTimer) clearTimeout(noticeTimer);
    };
  }, [user?.id]);

  // Unit 10: Single role-based menu config
  const menuItems = useMemo(() => {
    if (!user) return [];
    return getMenuForRoles(user.roles, { pendingExternalVerification }).map((item) => ({
      ...item,
      id: item.key,
      icon: getMenuIcon(item.key),
    }));
  }, [user, pendingExternalVerification]);

  // Group items preserving exact order for long menus
  const groupedMenu = useMemo(() => {
    const groups: Array<{ group?: MenuGroup; items: typeof menuItems }> = [];
    for (const item of menuItems) {
      const last = groups[groups.length - 1];
      if (!last || last.group !== item.group) {
        groups.push({ group: item.group, items: [item] });
      } else {
        last.items.push(item);
      }
    }
    return groups;
  }, [menuItems]);

  async function handleLogout() {
    await Promise.allSettled([
      apiFetch('/api/auth/logout', { method: 'POST' }),
      signOutFirebase(),
    ]);
    setMemorySessionToken(null);
    setUser(null);
    setSelectedIncidentId(null);
    setActiveScreen('dashboard');
    navigatePath('/', true);
  }

  async function handleRetryNotification(id: string) {
    try {
      await apiFetch(`/api/notifications/${id}/retry`, {
        method: 'POST',
        body: JSON.stringify({ channel: 'in_app' }),
      });
      if (user) await refreshWorkspaceData(user);
    } catch {
      // ignore
    }
  }

  async function handleMarkRead(id: string) {
    try {
      await apiFetch(`/api/notifications/${id}/read`, { method: 'POST' });
      setNotifications((prev) => prev.map((n) => (n.id === id ? { ...n, readAt: new Date().toISOString() } : n)));
    } catch {
      // ignore
    }
  }

  function handleRequireStepUp(retryFn: () => void) {
    setStepUpRetry(() => retryFn);
    setStepUpOpen(true);
  }

  // Unit 1: Fast serialized theme toggle (last click wins)
  function handleThemeChange(next: ThemePref) {
    setTheme(next);
    switchThemeFast(next, Boolean(user));
  }

  function toggleTheme() {
    handleThemeChange(resolveIsDark(theme) ? 'light' : 'dark');
  }

  if (inviteToken) {
    return (
      <Suspense fallback={null}>
        <ActivationInviteView
          token={inviteToken}
          onDone={() => {
            const url = new URL(window.location.href);
            url.searchParams.delete('invite');
            window.history.replaceState({}, '', url.toString());
            setInviteToken(null);
          }}
        />
      </Suspense>
    );
  }

  const renderPublicPage = (routePath: string) => {
    let page: React.ReactNode;
    switch (routePath) {
      case '/':
        page = <HomePage onNavigate={navigatePath} />;
        break;
      case '/services':
        page = <ServicesPage onNavigate={navigatePath} />;
        break;
      case '/how-it-works':
        page = <HowItWorksPage onNavigate={navigatePath} />;
        break;
      case '/roles':
        page = <RolesPage onNavigate={navigatePath} />;
        break;
      case '/about':
        page = <AboutPage onNavigate={navigatePath} />;
        break;
      default:
        page = <NotFoundPage onNavigate={navigatePath} />;
        break;
    }

    return (
      <PublicLayout
        currentPath={routePath}
        theme={theme}
        user={user}
        onToggleTheme={toggleTheme}
        onNavigate={navigatePath}
      >
        {page}
      </PublicLayout>
    );
  };

  if (PUBLIC_ALL_ROUTES.has(pathname)) {
    return renderPublicPage(pathname);
  }

  if (!user) {
    if (pathname === '/login' || pathname === '/app' || pathname.startsWith('/app/')) {
      return (
        <>
          <AuthView
            theme={theme}
            onToggleTheme={toggleTheme}
            checkingSession={!authChecked}
            onNavigateHome={() => navigatePath('/')}
            onAuthenticated={(u) => {
              setUser(u);
              if (u.themePref) {
                setTheme(u.themePref);
                applyThemeImmediately(u.themePref);
              }
              setActiveScreen('dashboard');
              navigatePath('/app', true);
            }}
          />
          {authChecked && (
            <Suspense fallback={null}>
              <SupportAssistantWidget currentScreen="Sign In" isAuthenticated={false} />
            </Suspense>
          )}
        </>
      );
    }
    return renderPublicPage(pathname);
  }

  if (!PUBLIC_ALL_ROUTES.has(pathname) && pathname !== '/login' && pathname !== '/app' && !pathname.startsWith('/app/')) {
    return renderPublicPage(pathname);
  }

  const unreadNotifCount = notifications.filter((n) => !n.readAt).length;
  const failedNotifCount = notifications.filter((n) => n.status === 'failed').length;
  const activeSecOpsTab = parseSecOpsTab(activeScreen);
  const activeAdminTab = parseAdminTab(activeScreen);
  const currentBreadcrumb = selectedIncidentId
    ? 'Case Detail'
    : getScreenLabel(user.roles, activeScreen, { pendingExternalVerification });

  const canRequestRoleOnProfile = shouldShowRequestRoleOnProfile(user.roles);
  const screenFallback = (
    <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">Loading screen...</div>
  );

  return (
    <MotionProvider>
      <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex relative overflow-x-clip">
        <div className="aurora-backdrop" aria-hidden="true" />
        <a
          href="#main-workspace"
          className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:start-3 focus:z-50 focus:px-4 focus:py-2 focus:rounded-lg focus:bg-blue-700 focus:text-white"
        >
          Skip to main content
        </a>

        {/* Desktop Collapsible Sidebar */}
        <aside
          className={`relative z-10 hidden md:flex ${sidebarCollapsed ? 'md:w-20' : 'md:w-64'} md:flex-col glass-bar border-e transition-[width] duration-150 shrink-0`}
        >
          {sidebarCollapsed ? (
            <div className="px-2 py-4 border-b border-slate-200/80 dark:border-slate-800/80 flex items-center justify-center">
              <BrandLogo className="w-8 h-8 shrink-0" />
            </div>
          ) : (
            <div className="px-4 py-4 border-b border-slate-200/80 dark:border-slate-800/80 flex items-center">
              <div className="min-w-0 flex items-center">
                <BrandWordmark heightClass="h-6" />
              </div>
            </div>
          )}

          <nav className="flex-1 p-3 space-y-1 overflow-y-auto" aria-label="Workspace navigation">
            {groupedMenu.map((section, idx) => (
              <div key={section.group ?? `grp-${idx}`} className={idx > 0 ? 'pt-3 space-y-1' : 'space-y-1'}>
                {!sidebarCollapsed && section.group && (
                  <p className="px-3.5 pb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">
                    {section.group}
                  </p>
                )}
                {section.items.map((item) => {
                  const active = item.key !== 'report' && activeScreen === item.key && !selectedIncidentId;
                  return (
                    <button
                      key={item.key}
                      type="button"
                      aria-current={active ? 'page' : undefined}
                      title={sidebarCollapsed ? item.label : undefined}
                      onClick={() => navigateTo(item.key)}
                      className={`w-full flex items-center ${sidebarCollapsed ? 'justify-center px-2' : 'gap-3 px-3.5'} py-2.5 rounded-xl text-sm font-medium transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 ${
                        active
                          ? 'bg-blue-700 text-white shadow-sm'
                          : 'text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/70'
                      }`}
                    >
                      {item.icon}
                      {!sidebarCollapsed && <span className="truncate">{item.label}</span>}
                    </button>
                  );
                })}
              </div>
            ))}
          </nav>

          {/* Unit 5: Collapsed bottom user area shows avatar + sign-out icon with tooltip & aria-label */}
          <div className={`p-3 border-t border-slate-200/80 dark:border-slate-800/80 text-xs ${sidebarCollapsed ? 'flex flex-col items-center gap-2.5' : 'space-y-3 p-4'}`}>
            {sidebarCollapsed ? (
              <>
                {user.avatarUrl ? (
                  <img
                    src={user.avatarUrl}
                    alt={user.fullName}
                    title={user.fullName}
                    referrerPolicy="no-referrer"
                    className="w-9 h-9 rounded-full object-cover border border-slate-200 dark:border-slate-700 shrink-0"
                  />
                ) : (
                  <div
                    title={user.fullName}
                    className="w-9 h-9 rounded-full bg-slate-800 dark:bg-slate-700 text-white flex items-center justify-center font-semibold shrink-0"
                  >
                    {user.fullName.slice(0, 2).toUpperCase()}
                  </div>
                )}
                <button
                  type="button"
                  onClick={handleLogout}
                  title="Sign out"
                  aria-label="Sign out"
                  className="p-2 rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <LogOut className="w-4 h-4" />
                </button>
              </>
            ) : (
              <>
                <div className="flex items-center gap-3">
                  {user.avatarUrl ? (
                    <img
                      src={user.avatarUrl}
                      alt={user.fullName}
                      referrerPolicy="no-referrer"
                      className="w-9 h-9 rounded-full object-cover border border-slate-200 dark:border-slate-700 shrink-0"
                    />
                  ) : (
                    <div className="w-9 h-9 rounded-full bg-slate-800 dark:bg-slate-700 text-white flex items-center justify-center font-semibold shrink-0">
                      {user.fullName.slice(0, 2).toUpperCase()}
                    </div>
                  )}
                  <div className="min-w-0">
                    <p className="font-medium text-slate-900 dark:text-slate-100 truncate">{user.fullName}</p>
                    <p className="text-[11px] text-slate-500 truncate">
                      {user.roles.map((r) => ROLE_LABELS[r]).join(' + ')}
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleLogout}
                  className="w-full inline-flex items-center justify-center gap-2 rounded-lg border border-slate-300 dark:border-slate-700 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <LogOut className="w-3.5 h-3.5" />
                  <span>Sign out</span>
                </button>
              </>
            )}
          </div>
        </aside>

        {/* Mobile Drawer */}
        {mobileMenuOpen && (
          <div className="fixed inset-0 z-50 md:hidden flex">
            <div className="fixed inset-0 bg-slate-950/60" onClick={() => setMobileMenuOpen(false)} />
            <div className="relative z-10 w-64 popup-surface bg-white dark:bg-slate-900 h-full flex flex-col p-4">
              <div className="flex items-center justify-between pb-4 border-b border-slate-200 dark:border-slate-800">
                <div className="flex items-center gap-2.5">
                  <BrandWordmark heightClass="h-6" />
                </div>
                <button type="button" onClick={() => setMobileMenuOpen(false)} aria-label="Close menu">
                  <X className="w-5 h-5" />
                </button>
              </div>
              <nav className="mt-4 space-y-1 flex-1 overflow-y-auto">
                {groupedMenu.map((section, idx) => (
                  <div key={section.group ?? `mgrp-${idx}`} className={idx > 0 ? 'pt-3 space-y-1' : 'space-y-1'}>
                    {section.group && (
                      <p className="px-3 pb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                        {section.group}
                      </p>
                    )}
                    {section.items.map((item) => (
                      <button
                        key={item.key}
                        type="button"
                        onClick={() => navigateTo(item.key)}
                        className="w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        {item.icon}
                        <span>{item.label}</span>
                      </button>
                    ))}
                  </div>
                ))}
              </nav>
              <div className="mt-4 pt-3 border-t border-slate-200 dark:border-slate-800 space-y-3">
                <div className="flex items-center gap-2.5 text-xs">
                  {user.avatarUrl ? (
                    <img
                      src={user.avatarUrl}
                      alt={user.fullName}
                      referrerPolicy="no-referrer"
                      className="w-8 h-8 rounded-full object-cover border border-slate-200 dark:border-slate-700 shrink-0"
                    />
                  ) : (
                    <div className="w-8 h-8 rounded-full bg-slate-800 dark:bg-slate-700 text-white flex items-center justify-center font-semibold shrink-0">
                      {user.fullName.slice(0, 2).toUpperCase()}
                    </div>
                  )}
                  <div className="min-w-0">
                    <p className="font-medium text-slate-900 dark:text-slate-100 truncate">{user.fullName}</p>
                    <p className="text-[11px] text-slate-500 truncate">
                      {user.roles.map((r) => ROLE_LABELS[r]).join(' + ')}
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleLogout}
                  className="w-full inline-flex items-center justify-center gap-2 rounded-lg border border-slate-300 dark:border-slate-700 py-2 text-xs font-medium"
                >
                  <LogOut className="w-3.5 h-3.5" /> Sign out
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Main Content Area */}
        <div className="relative z-10 flex-1 flex flex-col min-w-0">
          {(secopsStatus.exerciseActive || secopsStatus.maintenanceReadOnly || secopsStatus.killSwitchAll) && (
            <div className="px-4 py-2 text-xs font-medium text-center bg-amber-100 dark:bg-amber-950/80 text-amber-900 dark:text-amber-200 border-b border-amber-300 dark:border-amber-800 space-x-3">
              {secopsStatus.exerciseActive && <span>Practice Mode is active — drills are isolated from live cases.</span>}
              {secopsStatus.maintenanceReadOnly && <span>Read-only maintenance mode is active.</span>}
              {secopsStatus.killSwitchAll && <span>Emergency stop is active — automated security tasks are paused.</span>}
            </div>
          )}

          {/* Top Bar */}
          <header className="sticky top-0 z-30 glass-bar border-b px-3 sm:px-6 py-3 flex items-center justify-between gap-2 sm:gap-4">
            <div className="flex items-center gap-3 min-w-0">
              <button
                type="button"
                onClick={() => setMobileMenuOpen(true)}
                aria-label="Open navigation menu"
                className="md:hidden p-2 rounded-lg border border-slate-200 dark:border-slate-800 min-w-[40px] min-h-[40px] flex items-center justify-center"
              >
                <Menu className="w-4 h-4" />
              </button>
              <div className="text-xs text-slate-500 dark:text-slate-400 truncate">
                TriageX / <span className="font-medium text-slate-900 dark:text-slate-100">{currentBreadcrumb}</span>
              </div>
            </div>

            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="hidden lg:flex items-center gap-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-100/70 dark:bg-slate-900 px-3 py-1.5 text-xs text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 w-80 text-start"
            >
              <Search className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span className="truncate flex-1">Search cases, devices, alerts... (Ctrl+K)</span>
            </button>

            {/* Right actions */}
            <div className="flex items-center gap-2 shrink-0">
              <span className="hidden xl:inline text-xs font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap">
                Signal in. Containment out.
              </span>

              <button
                type="button"
                onClick={() => navigatePath('/')}
                aria-label="Go to public home page"
                className="inline-flex items-center gap-1.5 px-2.5 py-2 rounded-lg border border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-900 whitespace-nowrap"
              >
                <Home className="w-3.5 h-3.5" aria-hidden="true" />
                <span className="hidden sm:inline">Home</span>
              </button>

              <button
                type="button"
                onClick={() => navigateTo('profile')}
                aria-label={`Open profile for ${user.displayName?.trim() || user.fullName}`}
                className="inline-flex items-center gap-2 ps-1 pe-2.5 py-1 rounded-lg border border-slate-200 dark:border-slate-800 hover:border-[#0F766E] dark:hover:border-[#2DD4BF] text-xs font-medium text-slate-900 dark:text-slate-100 transition-colors"
              >
                {user.avatarUrl ? (
                  <img
                    src={user.avatarUrl}
                    alt={user.displayName?.trim() || user.fullName}
                    referrerPolicy="no-referrer"
                    className="w-6 h-6 rounded-full object-cover border border-slate-200 dark:border-slate-700 shrink-0"
                  />
                ) : (
                  <span className="w-6 h-6 rounded-full bg-[#0F766E] text-white text-[10px] font-semibold flex items-center justify-center shrink-0">
                    {(user.displayName?.trim() || user.fullName)
                      .split(/\s+/)
                      .slice(0, 2)
                      .map((p) => p[0] ?? '')
                      .join('')
                      .toUpperCase()}
                  </span>
                )}
                <span className="hidden sm:inline max-w-[120px] truncate">
                  {user.displayName?.trim() || user.fullName}
                </span>
              </button>

              {/* Notification Bell (Unit 4: solid background + Escape & outside-click close) */}
              <div className="relative" ref={notifRef}>
                <button
                  type="button"
                  onClick={() => setNotifOpen((o) => !o)}
                  aria-label="Open notifications"
                  aria-expanded={notifOpen}
                  className="relative p-2 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-900"
                >
                  <Bell className="w-4 h-4" />
                  {(unreadNotifCount > 0 || failedNotifCount > 0) && (
                    <span className="absolute -top-1 -end-1 w-4 h-4 rounded-full bg-rose-600 text-white text-[10px] font-semibold flex items-center justify-center tabular-nums">
                      {unreadNotifCount || failedNotifCount}
                    </span>
                  )}
                </button>

                {notifOpen && (
                  <div
                    role="dialog"
                    aria-label="Notifications"
                    className="absolute end-0 mt-2 w-80 sm:w-96 popup-surface bg-white dark:bg-slate-900 rounded-2xl shadow-2xl p-4 z-50 max-h-96 overflow-y-auto"
                  >
                    <div className="flex items-center justify-between pb-2.5 border-b border-slate-200 dark:border-slate-800">
                      <span className="text-xs font-semibold">Notifications</span>
                      <button type="button" onClick={() => setNotifOpen(false)} className="text-xs text-slate-500 hover:text-slate-900 dark:hover:text-slate-100">
                        Close
                      </button>
                    </div>
                    <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                      {notifications.length === 0 ? (
                        <p className="py-6 text-center text-slate-500">No notifications yet.</p>
                      ) : (
                        notifications.map((n) => (
                          <div key={n.id} className="py-3 space-y-1">
                            <div className="flex justify-between gap-2">
                              <span className={n.status === 'failed' ? 'text-rose-600 font-semibold' : 'text-slate-600 dark:text-slate-400'}>
                                {n.channel.toUpperCase()} · {n.status}
                              </span>
                              <span className="text-slate-500">{formatRelativeTime(n.createdAt)}</span>
                            </div>
                            <p className="text-slate-800 dark:text-slate-200">{n.message}</p>
                            {n.lastErrorSafe && <p className="text-rose-600">{n.lastErrorSafe}</p>}
                            <div className="flex items-center gap-3 pt-1">
                              {!n.readAt && (
                                <button type="button" onClick={() => handleMarkRead(n.id)} className="text-blue-700 dark:text-blue-400 hover:underline">
                                  Mark read
                                </button>
                              )}
                              {n.status === 'failed' && (
                                <button
                                  type="button"
                                  onClick={() => handleRetryNotification(n.id)}
                                  className="inline-flex items-center gap-1 text-amber-700 dark:text-amber-400 font-medium hover:underline"
                                >
                                  <RefreshCw className="w-3 h-3" /> Retry in-app
                                </button>
                              )}
                            </div>
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                )}
              </div>

              <button
                type="button"
                onClick={toggleTheme}
                aria-label="Toggle theme"
                className="p-2 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-900"
              >
                {resolveIsDark(theme) ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
              </button>

              <button
                type="button"
                onClick={() => setSidebarCollapsed((c) => !c)}
                aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
                title={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
                className="hidden md:inline-flex p-2 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-900 transition-colors shrink-0"
              >
                {sidebarCollapsed ? <PanelLeftOpen className="w-4 h-4" /> : <PanelLeftClose className="w-4 h-4" />}
              </button>
            </div>
          </header>

          {user.mfaEnrollmentRequired && activeScreen !== 'profile' && (
            <div
              role="alert"
              className="mx-4 sm:mx-6 lg:mx-8 mt-4 rounded-xl border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/60 px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs text-amber-900 dark:text-amber-200"
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <Shield className="w-4 h-4 shrink-0 text-amber-700 dark:text-amber-400" aria-hidden="true" />
                <span>
                  <strong>Two-step verification required:</strong> Privileged administrator and security manager accounts must enroll an authenticator app.
                </span>
              </div>
              <button
                type="button"
                onClick={() => navigateTo('profile')}
                className="rounded-lg bg-amber-700 hover:bg-amber-800 text-white px-3 py-1.5 font-medium whitespace-nowrap shrink-0"
              >
                Set up authenticator
              </button>
            </div>
          )}

          <main id="main-workspace" className="flex-1 p-4 sm:p-6 lg:p-8 max-w-7xl w-full mx-auto pb-28 md:pb-24">
            <FadeThrough id={selectedIncidentId ? `inc-${selectedIncidentId}` : activeScreen}>
              <Suspense fallback={screenFallback}>
                {selectedIncidentId ? (
                  <IncidentDetailView
                    incidentId={selectedIncidentId}
                    user={user}
                    responders={responders}
                    allIncidents={incidents}
                    onBack={() => {
                      setSelectedIncidentId(null);
                      refreshWorkspaceData(user);
                    }}
                    onRequireStepUp={handleRequireStepUp}
                    onIncidentChanged={() => refreshWorkspaceData(user)}
                  />
                ) : activeScreen === 'dashboard' ? (
                  <RoleDashboards
                    user={user}
                    dashboard={dashboard}
                    incidents={incidents}
                    pendingExternalVerification={pendingExternalVerification}
                    liveState={liveState}
                    lastLiveNotice={lastLiveNotice}
                    onSelectIncident={(id) => setSelectedIncidentId(id)}
                    onOpenReportModal={() => setReportModalOpen(true)}
                    onNavigate={navigateTo}
                  />
                ) : activeScreen === 'incidents' ? (
                  <IncidentQueueView
                    user={user}
                    incidents={incidents}
                    globalQuery={globalQuery}
                    pagination={incidentsMeta}
                    onSelectIncident={(id) => setSelectedIncidentId(id)}
                    onOpenReportModal={() => setReportModalOpen(true)}
                  />
                ) : activeSecOpsTab ? (
                  <SecurityOpsHubView
                    user={user}
                    lockedTab={activeSecOpsTab as 'soc' | 'assets' | 'forensics' | 'pentest' | 'metrics' | 'assurance' | 'resilience'}
                    onRequireStepUp={handleRequireStepUp}
                    onStatusChanged={() => refreshWorkspaceData(user)}
                  />
                ) : activeScreen === 'audit' ? (
                  <AuditReportsView user={user} onRequireStepUp={handleRequireStepUp} />
                ) : activeAdminTab ? (
                  <AdminConsoleView
                    user={user}
                    lockedTab={activeAdminTab as 'users' | 'policies' | 'handoffs' | 'connectors'}
                    onRequireStepUp={handleRequireStepUp}
                    onDataChanged={() => refreshWorkspaceData(user)}
                  />
                ) : activeScreen === 'directory' ? (
                  <TeamsDirectoryView />
                ) : activeScreen === 'request_role' ? (
                  <RequestRoleView
                    user={user}
                    onRefreshUser={() => {
                      apiFetch<{ user: UserProfile }>('/api/auth/me').then((r) => setUser(r.user)).catch(() => {});
                    }}
                  />
                ) : activeScreen === 'access_inbox' ? (
                  <CisoAccessInboxView
                    user={user}
                    onRequireStepUp={handleRequireStepUp}
                    onDataChanged={() => refreshWorkspaceData(user)}
                  />
                ) : activeScreen === 'governance' ? (
                  <AdminGovernanceView
                    user={user}
                    onDataChanged={() => refreshWorkspaceData(user)}
                  />
                ) : activeScreen === 'access_audit' ? (
                  <AuditorGovernanceView />
                ) : (
                  <ProfilePrivacyCenter
                    user={user}
                    theme={theme}
                    onThemeChange={handleThemeChange}
                    onRequestRoleClick={canRequestRoleOnProfile ? () => navigateTo('request_role') : undefined}
                    onUserUpdated={(u) => {
                      setUser(u);
                      if (u.themePref) {
                        setTheme(u.themePref);
                        applyThemeImmediately(u.themePref);
                      }
                    }}
                    onRequireStepUp={handleRequireStepUp}
                  />
                )}
              </Suspense>
            </FadeThrough>
          </main>

          <footer className="border-t border-slate-200/80 dark:border-slate-800/80 px-6 py-4 pb-20 md:pb-4 text-xs text-slate-500 dark:text-slate-400 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Shield className="w-3.5 h-3.5" aria-hidden="true" />
              <span>TriageX · Signal in. Containment out.</span>
            </div>
            {user.roles.some((r) => ['security_analyst', 'incident_response', 'security_manager', 'it_admin', 'system_admin', 'executive', 'auditor'].includes(r)) && (
              <span>All external feeds and protective actions are simulated software interfaces.</span>
            )}
          </footer>
        </div>

        {/* Mobile Bottom Tab Bar (safe-area aware, >=44px targets, same menu config) */}
        <nav
          aria-label="Mobile quick navigation"
          className="md:hidden fixed bottom-0 inset-x-0 z-30 glass-bar border-t flex items-center justify-around px-1 pt-1 pb-safe"
        >
          {menuItems.slice(0, 4).map((item) => {
            const active = item.key !== 'report' && activeScreen === item.key && !selectedIncidentId;
            return (
              <button
                key={item.key}
                type="button"
                aria-current={active ? 'page' : undefined}
                onClick={() => navigateTo(item.key)}
                className={`min-h-[44px] flex-1 flex flex-col items-center justify-center gap-0.5 text-[10px] font-medium focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 rounded-lg ${
                  active ? 'text-blue-700 dark:text-blue-400' : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                {item.icon}
                <span className="truncate max-w-[72px]">{item.label}</span>
              </button>
            );
          })}
          <button
            type="button"
            onClick={() => setMobileMenuOpen(true)}
            className="min-h-[44px] flex-1 flex flex-col items-center justify-center gap-0.5 text-[10px] font-medium text-slate-500"
          >
            <Menu className="w-4 h-4" />
            <span>Menu</span>
          </button>
        </nav>

        <CommandPalette
          open={paletteOpen}
          onClose={() => setPaletteOpen(false)}
          navItems={menuItems}
          onNavigate={navigateTo}
          onSelectIncident={(id) => setSelectedIncidentId(id)}
        />

        <ShortcutsOverlay open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />

        <Suspense fallback={null}>
          <ReportIncidentModal
            open={reportModalOpen}
            onClose={() => setReportModalOpen(false)}
            onCreated={(created) => {
              refreshWorkspaceData(user);
              setSelectedIncidentId(created.id);
            }}
          />
        </Suspense>

        <StepUpModal
          open={stepUpOpen}
          mfaEnabled={user.mfaEnabled}
          onClose={() => {
            setStepUpOpen(false);
            setStepUpRetry(null);
          }}
          onVerified={() => {
            setStepUpOpen(false);
            const fn = stepUpRetry;
            setStepUpRetry(null);
            if (fn) fn();
          }}
        />

        <Suspense fallback={null}>
          <SupportAssistantWidget
            currentScreen={currentBreadcrumb}
            isAuthenticated={true}
            onOpenReport={() => setReportModalOpen(true)}
          />
        </Suspense>
      </div>
    </MotionProvider>
  );
}
