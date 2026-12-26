import React from 'react';
import { motion } from 'motion/react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  Clock,
  FilePlus2,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Users,
} from 'lucide-react';
import type { IncidentSummary, UserProfile } from '../shared/types.ts';
import { CATEGORY_LABELS, ROLE_LABELS } from '../shared/types.ts';
import { formatPktDateTime, formatRelativeTime } from '../shared/format.ts';
import { IncidentTimelineChart, type TimelineBucket } from './IncidentTimelineChart.tsx';
import { ThreatFeedWidget } from './ThreatFeedWidget.tsx';
import { ThreatMapWidget } from './ThreatMapWidget.tsx';
import type { RealtimeConnectionState } from '../lib/realtime.ts';
import { Button, Card, SeverityBadge, StatusIndicator } from './UiPrimitives.tsx';
import { DashboardSkeleton } from './StatePrimitives.tsx';

export interface DashboardPayload {
  roleScope: string;
  updatedAt?: string;
  note?: string;
  kpis: {
    totalVisible?: number;
    openCount?: number;
    resolvedCount?: number;
    closedCount?: number;
    criticalHighOpen?: number;
    overdueTriage?: number;
    pendingApprovals?: number;
    unackEscalations?: number;
    overdueReviews?: number;
    regulatedReferrals?: number;
    totalUsers?: number;
    activeUsers?: number;
    pendingExternal?: number;
    openTickets?: number;
  };
  charts?: {
    byCategory: Array<{ name: string; count: number }>;
    bySeverity: Array<{ name: string; count: number }>;
    byStatus: Array<{ key?: string; name: string; count: number }>;
    trendDays: Array<{ day: string; count: number }>;
    timeline?: TimelineBucket[];
  };
}

const CHART_COLORS = ['#14B8A6', '#0F766E', '#E7B24B', '#E45454', '#6F7F7D', '#3CB484', '#36C9B8'];
const SEVERITY_COLORS: Record<string, string> = {
  critical: '#E45454',
  high: '#F09050',
  medium: '#E7B24B',
  low: '#3CB484',
  unassigned: '#8A9896',
};
const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'unassigned'];

const STATUS_COLORS: Record<string, string> = {
  reported: '#14B8A6',
  triage: '#E7B24B',
  assigned: '#0D9488',
  investigating: '#36C9B8',
  contained: '#F09050',
  resolved: '#3CB484',
  closed: '#0F766E',
  rejected: '#8A9896',
};

export function RoleDashboards({
  user,
  dashboard,
  incidents,
  pendingExternalVerification,
  liveState,
  lastLiveNotice,
  onSelectIncident,
  onOpenReportModal,
  onNavigate,
}: {
  user: UserProfile;
  dashboard: DashboardPayload | null;
  incidents: IncidentSummary[];
  pendingExternalVerification: boolean;
  liveState?: RealtimeConnectionState;
  lastLiveNotice?: string | null;
  onSelectIncident: (id: string) => void;
  onOpenReportModal: () => void;
  onNavigate: (tab: string) => void;
}) {
  if (!dashboard) {
    return <DashboardSkeleton />;
  }

  // Unverified External Reporter view (BR-02, FR-16)
  if (pendingExternalVerification) {
    return (
      <Card className="p-8 max-w-2xl">
        <div className="flex items-center gap-3 text-amber-700 dark:text-amber-400">
          <Clock className="w-6 h-6" />
          <h2 className="font-display text-xl font-semibold">Pending Administrator Verification</h2>
        </div>
        <p className="mt-3 text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
          Thank you for registering as an External Reporter. Before you can submit incident reports, a System Administrator must verify your partner affiliation. You will receive an email notification once verified.
        </p>
      </Card>
    );
  }

  // Pure System Administrator view (BR-24: no incident data anywhere)
  if (dashboard.roleScope === 'system_admin') {
    const k = dashboard.kpis;
    return (
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="font-display text-2xl font-semibold text-slate-900 dark:text-slate-100">
              System Administrator Overview
            </h1>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
              You manage people, access changes, security settings, help requests, connected services, and backups — never incidents or evidence.
            </p>
          </div>
          <Button type="button" onClick={() => onNavigate('admin:users')} className="whitespace-nowrap">
            <Users className="w-4 h-4" />
            <span>Manage User Accounts</span>
          </Button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <MetricCard label="Total Accounts" value={k.totalUsers ?? 0} subtitle={`${k.activeUsers ?? 0} active`} />
          <MetricCard label="Pending External Reporters" value={k.pendingExternal ?? 0} subtitle="Awaiting verification" highlight={(k.pendingExternal ?? 0) > 0 ? 'amber' : undefined} />
          <MetricCard label="Open Help Requests" value={k.openTickets ?? 0} subtitle="From 24/7 Support Desk" highlight={(k.openTickets ?? 0) > 0 ? 'blue' : undefined} />
          <MetricCard label="Incident & Evidence Access" value="Restricted" subtitle="Not available to this role" />
        </div>
      </div>
    );
  }

  const roles = user.roles;
  const k = dashboard.kpis;
  const isReporterOnly =
    (roles.includes('employee') || roles.includes('external_reporter')) &&
    !roles.some((r) => ['security_analyst', 'incident_response', 'security_manager', 'it_admin', 'executive', 'auditor'].includes(r));

  if (isReporterOnly) {
    return (
      <div className="space-y-6">
        <Card className="p-6 sm:p-8 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h1 className="font-display text-2xl font-semibold text-slate-900 dark:text-slate-100">
              Welcome, {user.displayName}
            </h1>
            <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400 max-w-xl">
              Report suspicious emails, unexpected access, lost devices, or workplace cyber-harassment safely. You can track the live status of your own reports here.
            </p>
          </div>
          <Button type="button" onClick={onOpenReportModal} className="whitespace-nowrap shrink-0">
            <FilePlus2 className="w-4 h-4" />
            <span>Report an Incident</span>
          </Button>
        </Card>

        <div className="glass-surface rounded-2xl p-6">
          <div className="flex items-center justify-between mb-4">
            <h2 className="font-display text-lg font-semibold">My Submitted Reports</h2>
            <span className="text-xs text-slate-500 tabular-nums">{incidents.length} total</span>
          </div>
          {incidents.length === 0 ? (
            <div className="py-10 text-center text-sm text-slate-500 dark:text-slate-400">
              You have not submitted any reports yet. Use <strong className="text-slate-700 dark:text-slate-200">Report an Incident</strong> if you notice anything unusual.
            </div>
          ) : (
            <div className="divide-y divide-slate-200/80 dark:divide-slate-800/80">
              {incidents.map((inc) => (
                <button
                  key={inc.id}
                  type="button"
                  onClick={() => onSelectIncident(inc.id)}
                  className="w-full py-3.5 text-left flex flex-col sm:flex-row sm:items-center justify-between gap-2 hover:bg-slate-50/70 dark:hover:bg-slate-800/40 px-2 rounded-lg transition-colors"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                      <span className="font-mono font-medium text-slate-700 dark:text-slate-300">{inc.displayId}</span>
                      <span aria-hidden="true">·</span>
                      <span>{CATEGORY_LABELS[inc.category]}</span>
                      {inc.isConfidential && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="inline-flex items-center gap-1 text-amber-700 dark:text-amber-400">
                            <Lock className="w-3 h-3" /> Confidential
                          </span>
                        </>
                      )}
                    </div>
                    <p className="mt-1 text-sm font-medium text-slate-900 dark:text-slate-100 truncate">{inc.title}</p>
                  </div>
                  <div className="flex items-center gap-4 shrink-0">
                    <StatusIndicator status={inc.status} />
                    <span className="text-xs text-slate-500 tabular-nums">{formatRelativeTime(inc.createdAt)}</span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    );
  }

  // Operational & Executive Dashboards
  const priorityQueue = incidents
    .filter((i) => !['closed', 'rejected'].includes(i.status))
    .slice(0, 7);

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      className="space-y-6"
    >
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-semibold text-slate-900 dark:text-slate-100">
            {roles.map((r) => ROLE_LABELS[r]).join(' & ')} Workspace
          </h1>
          {roles.length === 1 && roles[0] === 'it_admin' && (
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
              You look after devices, connected services, backups, and technical fixes on cases you are added to — never user accounts or evidence files.
            </p>
          )}
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400 flex flex-wrap items-center gap-x-2 gap-y-1">
            <span>Live metrics from IndusGrid Operations records · Asia/Karachi (PKT)</span>
            {liveState && (
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300">
                <span
                  aria-hidden="true"
                  className={`w-2 h-2 rounded-full ${
                    liveState === 'live'
                      ? 'bg-emerald-500 motion-safe:animate-pulse'
                      : liveState === 'reconnecting' || liveState === 'connecting'
                      ? 'bg-amber-500'
                      : 'bg-slate-400'
                  }`}
                />
                <span>
                  {liveState === 'live'
                    ? 'Live'
                    : liveState === 'reconnecting'
                    ? 'Reconnecting'
                    : liveState === 'connecting'
                    ? 'Connecting'
                    : 'Offline'}
                </span>
                {dashboard.updatedAt && (
                  <span className="text-slate-500 font-mono text-[11px] tabular-nums">
                    · {new Date(dashboard.updatedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                  </span>
                )}
              </span>
            )}
          </p>
        </div>
        <div className="flex items-center gap-3">
          {!roles.includes('auditor') && !roles.includes('executive') && (
            <Button type="button" onClick={onOpenReportModal} className="whitespace-nowrap">
              <FilePlus2 className="w-4 h-4" />
              <span>Report Incident</span>
            </Button>
          )}
          <Button type="button" variant="secondary" onClick={() => onNavigate('incidents')} className="whitespace-nowrap">
            <span>View Full Queue</span>
            <ArrowUpRight className="w-4 h-4" />
          </Button>
        </div>
      </div>

      {lastLiveNotice && (
        <div
          role="status"
          aria-live="polite"
          className="rounded-xl border border-emerald-200 dark:border-emerald-800 bg-emerald-50/90 dark:bg-emerald-950/50 px-4 py-2.5 text-xs font-medium text-emerald-800 dark:text-emerald-200 flex items-center gap-2"
        >
          <span className="w-2 h-2 rounded-full bg-emerald-500 shrink-0" aria-hidden="true" />
          <span>{lastLiveNotice} — graphs updated live.</span>
        </div>
      )}

      {/* KPI Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          label="Open Incidents"
          value={k.openCount ?? 0}
          subtitle={`${k.resolvedCount ?? 0} resolved · ${k.closedCount ?? 0} closed · ${k.totalVisible ?? 0} total`}
        />
        <MetricCard
          label="Critical & High Open"
          value={k.criticalHighOpen ?? 0}
          subtitle={`${k.unackEscalations ?? 0} unacknowledged escalations`}
          highlight={(k.criticalHighOpen ?? 0) > 0 ? 'crimson' : undefined}
        />
        <MetricCard
          label="Overdue Triage SLA"
          value={k.overdueTriage ?? 0}
          subtitle="Target: 1h High/Crit · 4h others"
          highlight={(k.overdueTriage ?? 0) > 0 ? 'amber' : undefined}
        />
        <MetricCard
          label="Pending Approvals"
          value={k.pendingApprovals ?? 0}
          subtitle={`${k.overdueReviews ?? 0} post-incident reviews overdue`}
          highlight={(k.pendingApprovals ?? 0) > 0 ? 'blue' : undefined}
        />
      </div>

      {/* Charts Section (Executive / Manager / Analyst / Auditor) */}
      {dashboard.charts && (
        <div className="space-y-5">
          {dashboard.charts.timeline && (
            <IncidentTimelineChart
              data={dashboard.charts.timeline}
              onOpenQueue={!roles.includes('executive') ? () => onNavigate('incidents') : undefined}
            />
          )}

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-7 glass-surface rounded-2xl p-5">
              <div className="flex items-center justify-between mb-4">
                <div>
                  <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                    Incidents by Category
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Distribution across active and historical records
                  </p>
                </div>
                <span className="text-xs text-slate-500 tabular-nums">{k.regulatedReferrals ?? 0} regulated-data flags</span>
              </div>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={dashboard.charts.byCategory} margin={{ top: 8, right: 12, left: -12, bottom: 8 }}>
                    <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="rgba(138,152,150,0.16)" />
                    <XAxis dataKey="name" tick={{ fontSize: 11, fill: '#8A9896' }} axisLine={false} tickLine={false} interval={0} tickFormatter={(v: string) => v.split(' ')[0]} />
                    <YAxis tick={{ fontSize: 11, fill: '#8A9896' }} axisLine={false} tickLine={false} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: 'rgba(18, 21, 21, 0.96)',
                        border: '1px solid #1E2121',
                        borderRadius: '10px',
                        color: '#F2F5F5',
                        fontSize: '12px',
                      }}
                    />
                    <Bar dataKey="count" radius={[6, 6, 0, 0]} isAnimationActive={true} animationDuration={450}>
                      {dashboard.charts.byCategory.map((_entry, index) => (
                        <Cell key={`cell-${index}`} fill={CHART_COLORS[index % CHART_COLORS.length]} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="lg:col-span-5 glass-surface rounded-2xl p-5">
              <div className="mb-4">
                <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                  Incidents by Severity
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Breakdown across all records in scope
                </p>
              </div>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={[...dashboard.charts.bySeverity]
                      .sort((a, b) => SEVERITY_ORDER.indexOf(a.name) - SEVERITY_ORDER.indexOf(b.name))
                      .map((entry) => ({
                        ...entry,
                        displayLabel:
                          entry.name === 'unassigned'
                            ? 'Pending'
                            : entry.name.charAt(0).toUpperCase() + entry.name.slice(1),
                      }))}
                    layout="vertical"
                    margin={{ top: 8, right: 20, left: 10, bottom: 8 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" horizontal={false} stroke="rgba(138,152,150,0.16)" />
                    <XAxis type="number" tick={{ fontSize: 11, fill: '#8A9896' }} axisLine={false} tickLine={false} allowDecimals={false} />
                    <YAxis type="category" dataKey="displayLabel" width={68} tick={{ fontSize: 11, fill: '#8A9896' }} axisLine={false} tickLine={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: 'rgba(18, 21, 21, 0.96)',
                        border: '1px solid #1E2121',
                        borderRadius: '10px',
                        color: '#F2F5F5',
                        fontSize: '12px',
                      }}
                    />
                    <Bar dataKey="count" radius={[0, 6, 6, 0]} barSize={22} isAnimationActive={true} animationDuration={450}>
                      {[...dashboard.charts.bySeverity]
                        .sort((a, b) => SEVERITY_ORDER.indexOf(a.name) - SEVERITY_ORDER.indexOf(b.name))
                        .map((entry) => (
                          <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] ?? '#8A9896'} />
                        ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {dashboard.charts.byStatus.length > 0 && (
            <div className="glass-surface rounded-2xl p-5">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
                <div>
                  <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                    Incidents by Lifecycle Status
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Updates immediately as new threats arrive or move to Resolved and Closed
                  </p>
                </div>
                <span className="text-xs text-emerald-700 dark:text-emerald-400 font-medium tabular-nums">
                  {k.resolvedCount ?? 0} resolved · {k.closedCount ?? 0} closed
                </span>
              </div>
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={dashboard.charts.byStatus} margin={{ top: 8, right: 12, left: -12, bottom: 8 }}>
                    <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="rgba(138,152,150,0.16)" />
                    <XAxis
                      dataKey="name"
                      tick={{ fontSize: 11, fill: '#8A9896' }}
                      axisLine={false}
                      tickLine={false}
                      interval={0}
                    />
                    <YAxis
                      tick={{ fontSize: 11, fill: '#8A9896' }}
                      axisLine={false}
                      tickLine={false}
                      allowDecimals={false}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: 'rgba(18, 21, 21, 0.96)',
                        border: '1px solid #1E2121',
                        borderRadius: '10px',
                        color: '#F2F5F5',
                        fontSize: '12px',
                      }}
                    />
                    <Bar dataKey="count" radius={[6, 6, 0, 0]} maxBarSize={48} isAnimationActive={true} animationDuration={450}>
                      {dashboard.charts.byStatus.map((entry, idx) => (
                        <Cell
                          key={entry.key ?? `${entry.name}-${idx}`}
                          fill={STATUS_COLORS[entry.key ?? ''] ?? CHART_COLORS[idx % CHART_COLORS.length]}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Priority Active Queue (hidden for Executive aggregate-only role) */}
      {!roles.includes('executive') && (
        <div className="glass-surface rounded-2xl p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                Active Attention Queue
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Open incidents ordered by intake recency and SLA state
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('incidents')}
              className="text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline"
            >
              Open queue filters
            </button>
          </div>

          {priorityQueue.length === 0 ? (
            <div className="py-8 text-center text-sm text-slate-500 dark:text-slate-400 flex flex-col items-center gap-2">
              <ShieldCheck className="w-7 h-7 text-emerald-600" />
              <span>No open incidents currently require action in your role scope.</span>
            </div>
          ) : (
            <div className="divide-y divide-slate-200/80 dark:divide-slate-800/80">
              {priorityQueue.map((inc) => (
                <button
                  key={inc.id}
                  type="button"
                  onClick={() => onSelectIncident(inc.id)}
                  className="w-full py-3.5 px-2 text-left flex flex-col md:flex-row md:items-center justify-between gap-3 hover:bg-slate-50 dark:hover:bg-slate-800/50 rounded-lg transition-colors"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                      <span className="font-mono font-medium text-slate-800 dark:text-slate-200">{inc.displayId}</span>
                      <span aria-hidden="true">·</span>
                      <span>{inc.affectedAsset}</span>
                      <span aria-hidden="true">·</span>
                      <span>{inc.sourceType.toUpperCase()}</span>
                      {inc.triageOverdue && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="inline-flex items-center gap-1 font-medium text-rose-700 dark:text-rose-400">
                            <AlertTriangle className="w-3.5 h-3.5" /> Overdue triage
                          </span>
                        </>
                      )}
                      {inc.probableDuplicateCount > 0 && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="text-amber-700 dark:text-amber-400 font-medium">
                            Probable duplicate ({inc.probableDuplicateCount})
                          </span>
                        </>
                      )}
                      {inc.escalationPending && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="inline-flex items-center gap-1 text-orange-700 dark:text-orange-400 font-medium">
                            <ShieldAlert className="w-3.5 h-3.5" /> Escalation open
                          </span>
                        </>
                      )}
                    </div>
                    <p className="mt-1 text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                      {inc.title}
                    </p>
                  </div>
                  <div className="flex items-center gap-3 shrink-0">
                    <SeverityBadge severity={inc.severity} />
                    <StatusIndicator status={inc.status} />
                    <span className="text-xs text-slate-500 tabular-nums hidden sm:inline">
                      {formatPktDateTime(inc.createdAt)}
                    </span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>
      )}

      {roles.includes('executive') && (
        <div className="glass-surface rounded-2xl p-6 flex items-start gap-3">
          <CheckCircle2 className="w-5 h-5 text-blue-700 dark:text-blue-400 shrink-0 mt-0.5" />
          <div className="text-sm text-slate-600 dark:text-slate-300">
            <p className="font-medium text-slate-900 dark:text-slate-100">Executive Aggregation Policy</p>
            <p className="mt-1">
              This executive view displays organization-wide risk totals, category trends, and regulated-data referral counts without exposing internal investigation notes, raw evidence, or confidential reporter identities.
            </p>
          </div>
        </div>
      )}

      {/* Simulated Geographical Threat Vector Map */}
      <ThreatMapWidget user={user} onSelectIncident={onSelectIncident} />

      {/* Simulated Real-Time Threat Intelligence Feed */}
      <ThreatFeedWidget user={user} onSelectIncident={onSelectIncident} />
    </motion.div>
  );
}

function MetricCard({
  label,
  value,
  subtitle,
  highlight,
}: {
  label: string;
  value: number | string;
  subtitle: string;
  highlight?: 'crimson' | 'amber' | 'blue';
}) {
  const accent =
    highlight === 'crimson'
      ? 'text-rose-700 dark:text-rose-400'
      : highlight === 'amber'
      ? 'text-amber-700 dark:text-amber-400'
      : highlight === 'blue'
      ? 'text-blue-700 dark:text-blue-400'
      : 'text-slate-900 dark:text-slate-100';

  return (
    <div className="glass-surface rounded-2xl p-5">
      <p className="text-xs font-medium text-slate-500 dark:text-slate-400">{label}</p>
      <p className={`mt-2 font-display text-3xl font-semibold tabular-nums ${accent}`}>{value}</p>
      <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">{subtitle}</p>
    </div>
  );
}
