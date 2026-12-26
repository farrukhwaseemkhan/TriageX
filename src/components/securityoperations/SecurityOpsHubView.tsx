import React, { useEffect, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Database,
  Lock,
  Play,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  StopCircle,
  Target,
} from 'lucide-react';
import { apiFetch, ApiError } from '../../lib/api.ts';
import type { UserProfile } from '../../shared/types.ts';
import { formatPktDateTime } from '../../shared/format.ts';
import { EmptyState, InlineErrorBanner, SkeletonRows } from '../StatePrimitives.tsx';

type SecOpsTab = 'soc' | 'assets' | 'forensics' | 'pentest' | 'metrics' | 'assurance' | 'resilience';

export function SecurityOpsHubView({
  user,
  lockedTab,
  onRequireStepUp,
  onStatusChanged,
}: {
  user: UserProfile;
  lockedTab?: SecOpsTab;
  onRequireStepUp: (retryFn: () => void) => void;
  onStatusChanged: () => void;
}) {
  const roles = user.roles;
  const canSoc = roles.some((r) => ['security_analyst', 'security_manager', 'incident_response', 'auditor'].includes(r));
  const canAssets = roles.some((r) => ['security_analyst', 'security_manager', 'incident_response', 'it_admin', 'auditor', 'executive'].includes(r));
  const canForensics = roles.some((r) => ['security_analyst', 'security_manager', 'incident_response', 'auditor'].includes(r));
  const canPentest = roles.some((r) => ['security_analyst', 'security_manager', 'it_admin', 'auditor'].includes(r));
  const canMetrics = canAssets;
  const canAssurance = roles.some((r) => ['auditor', 'security_manager'].includes(r));
  const canResilience = canAssets || roles.includes('system_admin');
  const isCiso = roles.includes('security_manager');

  const tabs: Array<{ id: SecOpsTab; label: string; icon: React.ReactNode; show: boolean }> = [
    { id: 'soc', label: 'Security Alerts', icon: <Activity className="w-3.5 h-3.5" />, show: canSoc },
    { id: 'assets', label: 'Devices & Weak Points', icon: <Radar className="w-3.5 h-3.5" />, show: canAssets },
    { id: 'forensics', label: 'Evidence Investigation', icon: <Database className="w-3.5 h-3.5" />, show: canForensics },
    { id: 'pentest', label: 'Security Testing', icon: <Target className="w-3.5 h-3.5" />, show: canPentest },
    { id: 'metrics', label: 'Risks & Performance', icon: <ShieldAlert className="w-3.5 h-3.5" />, show: canMetrics },
    { id: 'assurance', label: 'Record Protection', icon: <Lock className="w-3.5 h-3.5" />, show: canAssurance },
    { id: 'resilience', label: 'Emergency Controls & Backup', icon: <ShieldCheck className="w-3.5 h-3.5" />, show: canResilience },
  ];
  const visibleTabs = tabs.filter((t) => t.show);

  const [tab, setTab] = useState<SecOpsTab>(lockedTab ?? visibleTabs[0]?.id ?? 'resilience');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [socData, setSocData] = useState<{ alerts: any[]; rules: any[]; handovers: any[] } | null>(null);
  const [assetData, setAssetData] = useState<{ assets: any[]; profiles: any[]; jobs: any[] } | null>(null);
  const [vulnData, setVulnData] = useState<{ observations: any[]; findings: any[] } | null>(null);
  const [forensicsData, setForensicsData] = useState<{ cases: any[]; acquisitions: any[]; timeline: any[]; indicators: any[] } | null>(null);
  const [pentestData, setPentestData] = useState<{ engagements: any[]; findings: any[] } | null>(null);
  const [metricsData, setMetricsData] = useState<{ snapshot: any; risks: any[]; savedSnapshots: any[] } | null>(null);
  const [assuranceData, setAssuranceData] = useState<any>(null);
  const [resilienceData, setResilienceData] = useState<any>(null);

  // Forms
  const [jobAssetId, setJobAssetId] = useState('asset-gw-01');
  const [jobProfileId, setJobProfileId] = useState('prof-safe-headers');
  const [jobReason, setJobReason] = useState('Routine authorized lab security-header check');
  const [exerciseTitle, setExerciseTitle] = useState('Q4 Phishing Practice Drill');
  const [exerciseScenario, setExerciseScenario] = useState('phishing_campaign');
  const [riskStmt, setRiskStmt] = useState('');
  const [riskLikelihood, setRiskLikelihood] = useState(3);
  const [riskImpact, setRiskImpact] = useState(3);

  async function loadTab(targetTab: SecOpsTab) {
    setLoading(true);
    setError(null);
    try {
      if (targetTab === 'soc') setSocData(await apiFetch('/api/secops/soc'));
      else if (targetTab === 'assets') {
        const [a, v] = await Promise.all([apiFetch<any>('/api/secops/assets'), apiFetch<any>('/api/secops/vulnerabilities')]);
        setAssetData(a);
        setVulnData(v);
      } else if (targetTab === 'forensics') setForensicsData(await apiFetch('/api/secops/forensics'));
      else if (targetTab === 'pentest') setPentestData(await apiFetch('/api/secops/pentest'));
      else if (targetTab === 'metrics') setMetricsData(await apiFetch('/api/secops/metrics-risk'));
      else if (targetTab === 'assurance') setAssuranceData(await apiFetch('/api/secops/assurance'));
      else if (targetTab === 'resilience') setResilienceData(await apiFetch('/api/secops/resilience'));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load security operations data.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (lockedTab && lockedTab !== tab) {
      setTab(lockedTab);
    }
  }, [lockedTab]);

  useEffect(() => {
    void loadTab(tab);
  }, [tab]);

  async function runGuarded(fn: () => Promise<void>, okMsg: string) {
    setError(null);
    setNotice(null);
    try {
      await fn();
      setNotice(okMsg);
      await loadTab(tab);
      onStatusChanged();
    } catch (err) {
      if (err instanceof ApiError && err.code === 'STEP_UP_REQUIRED') {
        onRequireStepUp(() => runGuarded(fn, okMsg));
        return;
      }
      setError(err instanceof ApiError ? err.message : 'Action failed.');
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-semibold text-slate-900 dark:text-slate-100">
            {lockedTab ? (tabs.find((t) => t.id === lockedTab)?.label ?? 'Security Operations') : 'Security Operations'}
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Simulated security checks, alert first review, evidence investigation, testing controls, record protection, and isolated practice drills.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadTab(tab)}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Refresh
        </button>
      </div>

      {!lockedTab && (
        <div className="flex items-center gap-1 p-1 rounded-xl bg-slate-200/70 dark:bg-slate-900/80 overflow-x-auto">
          {visibleTabs.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                setNotice(null);
                setTab(item.id);
              }}
              className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                tab === item.id
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}
        </div>
      )}

      {notice && (
        <div role="status" className="flex items-center gap-2 rounded-xl border border-emerald-200 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/60 px-4 py-3 text-xs text-emerald-800 dark:text-emerald-300">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{notice}</span>
        </div>
      )}
      {error && <InlineErrorBanner message={error} onRetry={() => void loadTab(tab)} />}

      {loading ? (
        <div className="glass-surface rounded-2xl p-6">
          <SkeletonRows rows={5} />
        </div>
      ) : tab === 'soc' && socData ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
          <div className="lg:col-span-8 glass-surface rounded-2xl p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="font-display text-base font-semibold">Priority Alert Queue ({socData.alerts.length})</h2>
              <span className="text-xs text-slate-500">Sample data · Deconflicted with planned tests</span>
            </div>
            {socData.alerts.length === 0 ? (
              <EmptyState title="No alerts in queue" description="Simulated security alerts will appear here when received." />
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {socData.alerts.map((a) => (
                  <div key={a.id} className="py-3.5 space-y-2">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0 space-y-0.5">
                        <p className="font-medium text-slate-900 dark:text-slate-100">{a.title}</p>
                        <p className="text-slate-500 tabular-nums">
                          Priority {a.priority}/100 · {a.severity.toUpperCase()} · {a.status} · {a.attackTactic} · {a.occurrenceCount} events
                          {a.plannedActivity ? ` · Planned test (${a.plannedRef})` : ''}
                        </p>
                        <p className="text-[11px] text-slate-500 font-mono ltr-iso">
                          {a.host} · {a.indicator || 'no indicator'} · Last seen {formatPktDateTime(a.lastSeen)}
                        </p>
                      </div>
                      {roles.some((r) => ['security_analyst', 'security_manager'].includes(r)) && a.status === 'new' && (
                        <div className="flex items-center gap-1.5 shrink-0">
                          <button
                            type="button"
                            onClick={() =>
                              runGuarded(
                                () => apiFetch(`/api/secops/soc/alerts/${a.id}/triage`, { method: 'POST', body: JSON.stringify({ status: 'true_positive', reason: 'Confirmed during analyst first review.' }) }),
                                'Alert marked as a true alert.'
                              )
                            }
                            title="True Positive"
                            className="rounded-lg bg-rose-700 hover:bg-rose-800 text-white px-2.5 py-1 font-medium whitespace-nowrap"
                          >
                            True Alert
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              runGuarded(
                                () => apiFetch(`/api/secops/soc/alerts/${a.id}/triage`, { method: 'POST', body: JSON.stringify({ status: 'false_positive', reason: 'Reviewed alert system signals and confirmed false alarm.' }) }),
                                'Alert marked as a false alarm.'
                              )
                            }
                            title="False Positive"
                            className="rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1 font-medium hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                          >
                            False Alarm
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="lg:col-span-4 space-y-5">
            <div className="glass-surface rounded-2xl p-5 space-y-3 text-xs">
              <h2 className="font-display text-sm font-semibold">Detection Rules &amp; Health</h2>
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {socData.rules.map((r) => (
                  <div key={r.id} className="py-2.5 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium text-slate-900 dark:text-slate-100">{r.ruleKey} · {r.name}</span>
                      <span className="text-slate-500">{r.status}</span>
                    </div>
                    <p className="text-[11px] text-slate-500 tabular-nums">
                      {r.attackTactic} ({r.attackTechnique}) ·{' '}
                      <span title="True Positives">True Alerts {r.truePositiveCount}</span> /{' '}
                      <span title="False Positives">False Alarms {r.falsePositiveCount}</span> · Tests {r.lastTestPassed ? 'passing' : 'failed'}
                    </p>
                    {roles.some((x) => ['security_analyst', 'security_manager'].includes(x)) && (
                      <button
                        type="button"
                        onClick={() =>
                          runGuarded(
                            () => apiFetch(`/api/secops/soc/rules/${r.id}/test`, { method: 'POST' }),
                            `Rule test suite ran for ${r.ruleKey}.`
                          )
                        }
                        className="text-blue-700 dark:text-blue-400 font-medium hover:underline"
                      >
                        Run rule test cases
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>

            <div className="glass-surface rounded-2xl p-5 space-y-2 text-xs">
              <h2 className="font-display text-sm font-semibold">Shift Handovers</h2>
              {socData.handovers.map((h) => (
                <div key={h.id} className="py-1.5 space-y-0.5">
                  <p className="font-medium">{h.shiftLabel} · {h.authorName}</p>
                  <p className="text-slate-600 dark:text-slate-400">{h.summary}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      ) : tab === 'assets' && assetData && vulnData ? (
        <div className="space-y-5">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            <div className="lg:col-span-7 glass-surface rounded-2xl p-5 space-y-3 text-xs">
              <h2 className="font-display text-base font-semibold">Authorized Devices &amp; Systems ({assetData.assets.length})</h2>
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {assetData.assets.map((a) => (
                  <div key={a.id} className="py-3 flex flex-wrap justify-between gap-2">
                    <div>
                      <p className="font-medium text-slate-900 dark:text-slate-100">{a.name}</p>
                      <p className="text-slate-500 font-mono ltr-iso">{a.hostname} · {a.ipAddress}</p>
                      <p className="text-[11px] text-slate-500">
                        {a.environment} · Criticality {a.criticality}/5 · {a.exposure} · {a.authCount > 0 ? 'Authorized' : 'No authorization'}
                      </p>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {roles.some((r) => ['security_analyst', 'security_manager', 'it_admin'].includes(r)) && (
              <div className="lg:col-span-5 glass-surface rounded-2xl p-5 space-y-3 text-xs">
                <h2 className="font-display text-sm font-semibold">Request Safe Lab Scan Job</h2>
                <p className="text-slate-500">Only allow-listed passive, low, or medium checks against authorized lab devices. Intrusive types are prohibited.</p>
                <select value={jobAssetId} onChange={(e) => setJobAssetId(e.target.value)} className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2">
                  {assetData.assets.map((a) => (
                    <option key={a.id} value={a.id}>{a.name} ({a.environment})</option>
                  ))}
                </select>
                <select value={jobProfileId} onChange={(e) => setJobProfileId(e.target.value)} className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2">
                  {assetData.profiles.map((p) => (
                    <option key={p.id} value={p.id}>{p.name} ({p.riskClass})</option>
                  ))}
                </select>
                <input
                  type="text"
                  value={jobReason}
                  onChange={(e) => setJobReason(e.target.value)}
                  placeholder="Documented reason (10+ chars)"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2"
                />
                <button
                  type="button"
                  onClick={() =>
                    runGuarded(
                      () =>
                        apiFetch('/api/secops/jobs', {
                          method: 'POST',
                          body: JSON.stringify({
                            jobType: jobProfileId === 'prof-safe-connect' ? 'port_service_discovery' : jobProfileId === 'prof-safe-tls' ? 'tls_check' : jobProfileId === 'prof-yara-static' ? 'yara_static' : 'http_headers',
                            profileId: jobProfileId,
                            targetAssetIds: [jobAssetId],
                            reason: jobReason,
                          }),
                        }),
                      'Service job requested and logged.'
                    )
                  }
                  className="w-full rounded-lg bg-blue-700 hover:bg-blue-800 text-white py-2 font-medium"
                >
                  Request Safe Job
                </button>

                {assetData.jobs.length > 0 && (
                  <div className="pt-3 border-t border-slate-200 dark:border-slate-800 divide-y divide-slate-200 dark:divide-slate-800">
                    {assetData.jobs.slice(0, 5).map((j) => (
                      <div key={j.id} className="py-2 flex items-center justify-between gap-2">
                        <div className="min-w-0">
                          <p className="font-medium truncate">{j.profileName}</p>
                          <p className="text-[11px] text-slate-500">{j.riskClass} · {j.status}</p>
                        </div>
                        {isCiso && ['requested', 'approved'].includes(j.status) && (
                          <button
                            type="button"
                            onClick={() =>
                              runGuarded(
                                () => apiFetch(`/api/secops/jobs/${j.id}/approve-and-run-simulated`, { method: 'POST' }),
                                'Job approved and simulated result saved.'
                              )
                            }
                            className="inline-flex items-center gap-1 rounded-md bg-teal-700 hover:bg-teal-800 text-white px-2.5 py-1 whitespace-nowrap"
                          >
                            <Play className="w-3 h-3" /> Approve &amp; Simulate
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>

          <div className="glass-surface rounded-2xl p-5 space-y-3 text-xs">
            <h2 className="font-display text-base font-semibold" title="Vulnerability Findings">Weak Points Found ({vulnData.findings.length})</h2>
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {vulnData.findings.map((f) => (
                <div key={f.id} className="py-3 flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <p className="font-medium text-slate-900 dark:text-slate-100">
                      <span className="font-mono ltr-iso">{f.cveId}</span> · {f.title}
                    </p>
                    <p className="text-slate-500 tabular-nums">
                      {f.assetName} :{f.port} · Priority {f.riskScore}/100 ·{' '}
                      <span title="CVSS score (0–10)" className="underline decoration-dotted cursor-help">Risk Score {f.cvssScore}</span> ·{' '}
                      <span title="EPSS exploit probability (0–1)" className="underline decoration-dotted cursor-help">Likelihood {f.epssScore}</span>{' '}
                      {f.knownExploited ? '· Known Exploited' : ''} · {f.status}
                    </p>
                  </div>
                  {roles.some((r) => ['security_analyst', 'security_manager', 'it_admin'].includes(r)) && f.status !== 'verified_fixed' && (
                    <button
                      type="button"
                      onClick={() =>
                        runGuarded(
                          () => apiFetch(`/api/secops/vulnerabilities/${f.id}/status`, { method: 'POST', body: JSON.stringify({ status: 'fixed_pending_verification', reason: 'Fix applied; awaiting verification check.' }) }),
                          'Finding marked as fixed and waiting for verification.'
                        )
                      }
                      className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1 font-medium hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                    >
                      Mark Pending Verification
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      ) : tab === 'forensics' && forensicsData ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 text-xs">
          <div className="lg:col-span-6 glass-surface rounded-2xl p-5 space-y-3">
            <h2 className="font-display text-base font-semibold" title="Digital Forensics Cases">Evidence Investigation Cases</h2>
            {forensicsData.cases.map((c) => (
              <div key={c.id} className="py-2.5 border-b border-slate-200 dark:border-slate-800 space-y-1.5">
                <p className="font-medium text-slate-900 dark:text-slate-100">{c.caseCode} · {c.title}</p>
                <p className="text-slate-600 dark:text-slate-400">{c.scope}</p>
                <p className="text-[11px] text-slate-500">
                  Examiner: {c.leadExaminerName} · Status: {c.status} · Legal hold: {c.legalHold ? 'Active' : 'Off'}
                </p>
                {isCiso && (
                  <button
                    type="button"
                    onClick={() =>
                      runGuarded(
                        () => apiFetch(`/api/secops/forensics/${c.id}/legal-hold`, { method: 'POST', body: JSON.stringify({ legalHold: !c.legalHold, reason: 'CISO step-up reviewed legal hold decision.' }) }),
                        `Legal hold ${c.legalHold ? 'released' : 'placed'}.`
                      )
                    }
                    className="text-blue-700 dark:text-blue-400 font-medium hover:underline"
                  >
                    {c.legalHold ? 'Release legal hold' : 'Place legal hold'}
                  </button>
                )}
              </div>
            ))}
            <h3 className="font-semibold pt-2" title="Defanged IOCs">Safe Warning Signs</h3>
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {forensicsData.indicators.map((ind) => (
                <div key={ind.id} className="py-1.5 flex justify-between gap-2">
                  <span className="font-mono ltr-iso truncate">{ind.defangedValue}</span>
                  <span className="text-slate-500 shrink-0">{ind.indicatorType}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="lg:col-span-6 glass-surface rounded-2xl p-5 space-y-3">
            <h2 className="font-display text-base font-semibold" title="Normalized UTC Timeline">Time-Synced Event Timeline</h2>
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {forensicsData.timeline.map((ev) => (
                <div key={ev.id} className="py-2.5 space-y-0.5">
                  <p className="font-medium text-slate-900 dark:text-slate-100">{ev.summary}</p>
                  <p className="text-[11px] text-slate-500 font-mono ltr-iso tabular-nums">
                    {formatPktDateTime(ev.eventTimeUtc)} (offset {ev.clockOffsetSeconds}s) · {ev.sourceType} · {ev.host} · {ev.attackTechnique}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </div>
      ) : tab === 'pentest' && pentestData ? (
        <div className="space-y-5 text-xs">
          <div className="glass-surface rounded-2xl p-5 space-y-3">
            <h2 className="font-display text-base font-semibold" title="Penetration-Test Engagements">Security Tests</h2>
            {pentestData.engagements.map((e) => (
              <div key={e.id} className="py-3 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1 max-w-2xl">
                  <p className="font-medium text-slate-900 dark:text-slate-100">{e.name}</p>
                  <p className="text-slate-600 dark:text-slate-400">{e.purpose}</p>
                  <p className="text-[11px] text-slate-500">
                    {e.engagementType} · {e.status} · Approved by {e.approvedByName || 'Pending'} · Forbidden: {e.forbiddenTechniques}
                  </p>
                  {e.emergencyStoppedAt && (
                    <p className="text-rose-600 font-medium">Emergency stopped: {e.emergencyStopReason}</p>
                  )}
                </div>
                {roles.some((r) => ['security_manager', 'security_analyst', 'it_admin'].includes(r)) && ['approved', 'in_progress'].includes(e.status) && (
                  <button
                    type="button"
                    onClick={() =>
                      runGuarded(
                        () => apiFetch(`/api/secops/pentest/${e.id}/emergency-stop`, { method: 'POST', body: JSON.stringify({ reason: 'Operator triggered emergency engagement stop.' }) }),
                        'Emergency stop recorded and engagement paused.'
                      )
                    }
                    className="inline-flex items-center gap-1.5 rounded-lg bg-rose-700 hover:bg-rose-800 text-white px-3 py-1.5 font-medium whitespace-nowrap"
                  >
                    <StopCircle className="w-3.5 h-3.5" /> Emergency Stop
                  </button>
                )}
              </div>
            ))}
          </div>

          <div className="glass-surface rounded-2xl p-5 space-y-3">
            <h2 className="font-display text-base font-semibold">Engagement Findings &amp; Retest Queue</h2>
            {pentestData.findings.map((f) => (
              <div key={f.id} className="py-3 border-b border-slate-200 dark:border-slate-800 space-y-1.5">
                <div className="flex flex-wrap justify-between gap-2">
                  <p className="font-medium text-slate-900 dark:text-slate-100">{f.title}</p>
                  <span className="tabular-nums text-slate-500">
                    {f.cweRef} · <span title="CVSS score (0–10)" className="underline decoration-dotted cursor-help">Risk Score {f.cvssScore}</span> ({f.severity}) · {f.status}
                  </span>
                </div>
                <p className="text-slate-600 dark:text-slate-400">{f.description}</p>
                <p className="text-[11px] text-slate-500 font-mono">Protected test steps: {f.reproductionDetails}</p>
                {roles.some((r) => ['security_analyst', 'security_manager'].includes(r)) && f.status !== 'closed' && (
                  <button
                    type="button"
                    onClick={() =>
                      runGuarded(
                        () => apiFetch(`/api/secops/pentest/findings/${f.id}/retest`, { method: 'POST', body: JSON.stringify({ result: 'passed', notes: 'Verified fix in authorized lab mirror retest.' }) }),
                        'Retest passed and finding closed.'
                      )
                    }
                    className="rounded-lg border border-emerald-400 dark:border-emerald-700 text-emerald-800 dark:text-emerald-300 px-3 py-1 font-medium hover:bg-emerald-50 dark:hover:bg-emerald-950/40"
                  >
                    Record Passing Retest &amp; Close
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
      ) : tab === 'metrics' && metricsData ? (
        <div className="space-y-5 text-xs">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            {[
              ['Average Time to Respond', 'Median Triage / MTTA', metricsData.snapshot.mttaMinutes.median !== null ? `${metricsData.snapshot.mttaMinutes.median} min` : '—', `P90: ${metricsData.snapshot.mttaMinutes.p90 ?? '—'} · n=${metricsData.snapshot.sampleSizes.triagedIncidents}`],
              ['Average Time to Fix', 'Median Resolve / MTTR', metricsData.snapshot.mttrMinutes.median !== null ? `${metricsData.snapshot.mttrMinutes.median} min` : '—', `P90: ${metricsData.snapshot.mttrMinutes.p90 ?? '—'} · n=${metricsData.snapshot.sampleSizes.closedIncidents}`],
              ['First Review Time Limit Met', 'Triage SLA compliance', metricsData.snapshot.slaTriageCompliancePct !== null ? `${metricsData.snapshot.slaTriageCompliancePct}%` : '—', `n=${metricsData.snapshot.sampleSizes.incidents} incidents`],
              ['Check Coverage', 'Authorized asset scan coverage', metricsData.snapshot.scanCoveragePct !== null ? `${metricsData.snapshot.scanCoveragePct}%` : '—', `${metricsData.snapshot.sampleSizes.assets} authorized devices`],
            ].map(([label, tooltip, val, sub]) => (
              <div key={label} className="glass-surface rounded-2xl p-4 space-y-1">
                <p className="text-slate-500 underline decoration-dotted cursor-help inline-block" title={tooltip}>{label}</p>
                <p className="font-display text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">{val}</p>
                <p className="text-[11px] text-slate-500 tabular-nums">{sub}</p>
              </div>
            ))}
          </div>

          {metricsData.snapshot.dataQualityIssues.length > 0 && (
            <div className="glass-surface rounded-2xl p-4 border border-amber-200 dark:border-amber-800 space-y-1">
              <p className="font-semibold text-amber-800 dark:text-amber-300">Data Quality Checks</p>
              {metricsData.snapshot.dataQualityIssues.map((dq: any, i: number) => (
                <p key={i} className="text-slate-700 dark:text-slate-300">{dq.area}: {dq.count} — {dq.detail}</p>
              ))}
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            <div className="lg:col-span-7 glass-surface rounded-2xl p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="font-display text-base font-semibold" title="Living Risk Register">Active Risk List ({metricsData.risks.length})</h2>
                {roles.some((r) => ['security_manager', 'executive', 'auditor'].includes(r)) && (
                  <button
                    type="button"
                    onClick={() =>
                      runGuarded(
                        () => apiFetch('/api/secops/metrics-risk/snapshot', { method: 'POST', body: JSON.stringify({ periodLabel: new Date().toISOString().slice(0, 7) }) }),
                        'Immutable metric snapshot saved.'
                      )
                    }
                    className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1 font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    Lock Monthly Snapshot
                  </button>
                )}
              </div>
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {metricsData.risks.map((r) => (
                  <div key={r.id} className="py-2.5 space-y-0.5">
                    <p className="font-medium text-slate-900 dark:text-slate-100">{r.statement}</p>
                    <p className="text-[11px] text-slate-500 tabular-nums">
                      Inherent {r.inherentScore} · Residual {r.residualScore} · {r.treatment} · {r.status} · Guidance: {r.nistFunction}
                    </p>
                  </div>
                ))}
              </div>
            </div>

            {roles.some((r) => ['security_manager', 'security_analyst'].includes(r)) && (
              <div className="lg:col-span-5 glass-surface rounded-2xl p-5 space-y-3">
                <h2 className="font-display text-sm font-semibold">Log Risk Entry</h2>
                <textarea value={riskStmt} onChange={(e) => setRiskStmt(e.target.value)} rows={2} placeholder="Risk statement (10+ characters)" className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2" />
                <div className="grid grid-cols-2 gap-2">
                  <label className="space-y-1">
                    <span className="text-slate-500">Likelihood (1–5)</span>
                    <input type="number" min={1} max={5} value={riskLikelihood} onChange={(e) => setRiskLikelihood(Number(e.target.value))} className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 tabular-nums" />
                  </label>
                  <label className="space-y-1">
                    <span className="text-slate-500">Impact (1–5)</span>
                    <input type="number" min={1} max={5} value={riskImpact} onChange={(e) => setRiskImpact(Number(e.target.value))} className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 tabular-nums" />
                  </label>
                </div>
                <button
                  type="button"
                  disabled={riskStmt.trim().length < 10}
                  onClick={() =>
                    runGuarded(async () => {
                      await apiFetch('/api/secops/metrics-risk/risks', { method: 'POST', body: JSON.stringify({ statement: riskStmt.trim(), likelihood: riskLikelihood, impact: riskImpact }) });
                      setRiskStmt('');
                    }, 'Risk register entry saved.')
                  }
                  className="w-full rounded-lg bg-blue-700 hover:bg-blue-800 text-white py-2 font-medium disabled:opacity-50"
                >
                  Add Risk Entry
                </button>
              </div>
            )}
          </div>
        </div>
      ) : tab === 'assurance' && assuranceData ? (
        <div className="space-y-5 text-xs">
          <div className="glass-surface rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1">
              <h2 className="font-display text-base font-semibold" title="Audit Hash Chain & Merkle Anchoring">Record Protection &amp; Tamper Check</h2>
              <p className="text-slate-600 dark:text-slate-400 tabular-nums">
                <span title="SHA-256 hash chain" className="underline decoration-dotted cursor-help">Tamper check</span>: <strong className={assuranceData.chainStatus.valid ? 'text-emerald-700 dark:text-emerald-400' : 'text-rose-600'}>{assuranceData.chainStatus.valid ? 'Valid' : 'Broken'}</strong> ({assuranceData.chainStatus.totalEntries} entries) · Checkpoints verified: <strong className={assuranceData.anchorVerification.valid ? 'text-emerald-700 dark:text-emerald-400' : 'text-rose-600'}>{assuranceData.anchorVerification.checked} checked</strong>
              </p>
            </div>
            <button
              type="button"
              title="Create Merkle Anchor"
              onClick={() =>
                runGuarded(
                  () => apiFetch('/api/secops/assurance/anchor', { method: 'POST' }),
                  'New record checkpoint locked (simulated timestamp proof).'
                )
              }
              className="rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-4 py-2 font-medium whitespace-nowrap"
            >
              Lock a Record Checkpoint
            </button>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="glass-surface rounded-2xl p-5 space-y-2">
              <h3 className="font-semibold">Recent Checkpoints</h3>
              {assuranceData.anchors.length === 0 ? (
                <p className="text-slate-500">No checkpoints locked yet.</p>
              ) : (
                assuranceData.anchors.map((a: any) => (
                  <div key={a.id} className="py-2 border-b border-slate-200 dark:border-slate-800 space-y-0.5">
                    <p className="font-mono ltr-iso tabular-nums">Range #{a.rangeFromId}–#{a.rangeToId} ({a.entryCount} entries)</p>
                    <p className="font-mono text-[11px] text-slate-500 truncate ltr-iso" title="Merkle Root">Checkpoint Fingerprint: {a.merkleRoot}</p>
                    <p className="text-[11px] text-slate-500">{a.externalRef} · {formatPktDateTime(a.anchoredAt)}</p>
                  </div>
                ))
              )}
            </div>
            <div className="glass-surface rounded-2xl p-5 space-y-2">
              <h3 className="font-semibold">Envelope Key Metadata (No Secrets Stored)</h3>
              {assuranceData.keys.map((k: any) => (
                <div key={k.keyId} className="py-2 border-b border-slate-200 dark:border-slate-800">
                  <p className="font-mono ltr-iso">{k.keyId} · v{k.version} · {k.status}</p>
                  <p className="text-[11px] text-slate-500">{k.purpose}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      ) : tab === 'resilience' && resilienceData ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 text-xs items-start">
          <div className="lg:col-span-6 glass-surface rounded-2xl p-5 space-y-3">
            <h2 className="font-display text-base font-semibold" title="Kill Switches & Safety Controls">Emergency Stop &amp; Safety Controls</h2>
            <p className="text-slate-600 dark:text-slate-400">
              Lab mode: <strong>{resilienceData.labModeOnly ? 'On (production blocked)' : 'Off'}</strong> · <span title="Kill Switch" className="underline decoration-dotted cursor-help">Emergency stop</span>: <strong className={resilienceData.killSwitchAll ? 'text-rose-600' : 'text-emerald-700 dark:text-emerald-400'}>{resilienceData.killSwitchAll ? 'Engaged (stopped)' : 'Standby'}</strong>
            </p>
            {roles.some((r) => ['security_manager', 'it_admin', 'system_admin'].includes(r)) && (
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  title="Engage Kill Switch"
                  onClick={() =>
                    runGuarded(
                      () => apiFetch('/api/secops/kill-switch', { method: 'POST', body: JSON.stringify({ action: 'stop', reason: 'Operator engaged emergency security-service stop.' }) }),
                      'All security service jobs stopped.'
                    )
                  }
                  className="rounded-lg bg-rose-700 hover:bg-rose-800 text-white px-4 py-2 font-medium"
                >
                  Engage Emergency Stop (Stop All)
                </button>
                {isCiso && resilienceData.killSwitchAll && (
                  <button
                    type="button"
                    onClick={() =>
                      runGuarded(
                        () => apiFetch('/api/secops/kill-switch', { method: 'POST', body: JSON.stringify({ action: 'resume', reason: 'CISO verified stability and resumed services.' }) }),
                        'Security services resumed.'
                      )
                    }
                    className="rounded-lg border border-emerald-400 dark:border-emerald-700 text-emerald-800 dark:text-emerald-300 px-4 py-2 font-medium"
                  >
                    CISO Resume Services
                  </button>
                )}
              </div>
            )}
          </div>

          <div className="lg:col-span-6 glass-surface rounded-2xl p-5 space-y-3">
            <h2 className="font-display text-base font-semibold" title="Isolated Exercise Mode (Tabletop Drills)">Practice Mode (Isolated Drills)</h2>
            <p className="text-slate-600 dark:text-slate-400">
              Practice drills stay strictly isolated from real incidents, dashboards, and external messages.
            </p>
            {isCiso && (
              <div className="space-y-2">
                <input value={exerciseTitle} onChange={(e) => setExerciseTitle(e.target.value)} className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2" />
                <select value={exerciseScenario} onChange={(e) => setExerciseScenario(e.target.value)} className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2">
                  <option value="phishing_campaign">Phishing Campaign</option>
                  <option value="ransomware_tabletop">Ransomware Practice Drill</option>
                  <option value="siem_outage">Security Log System Outage (SIEM)</option>
                  <option value="credential_leak">Credential Leak</option>
                  <option value="ddos_spike">Traffic Flood Spike (DDoS)</option>
                </select>
                <button
                  type="button"
                  title="Start Tabletop Exercise"
                  onClick={() =>
                    runGuarded(
                      () => apiFetch('/api/secops/resilience/exercises', { method: 'POST', body: JSON.stringify({ title: exerciseTitle, scenarioType: exerciseScenario }) }),
                      'Isolated practice drill started.'
                    )
                  }
                  className="rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-4 py-2 font-medium"
                >
                  Start Practice Drill
                </button>
              </div>
            )}
            <div className="divide-y divide-slate-200 dark:divide-slate-800 pt-2">
              {resilienceData.runs.map((run: any) => (
                <div key={run.id} className="py-2 flex items-center justify-between gap-2">
                  <div>
                    <p className="font-medium">{run.title}</p>
                    <p className="text-[11px] text-slate-500">{run.scenarioType} · {run.status} · {run.startedByName}</p>
                  </div>
                  {isCiso && run.status === 'active' && (
                    <button
                      type="button"
                      onClick={() =>
                        runGuarded(
                          () => apiFetch(`/api/secops/resilience/exercises/${run.id}/complete`, { method: 'POST', body: JSON.stringify({ lessonsLearned: 'Completed drill; runbooks verified.' }) }),
                          'Exercise marked completed.'
                        )
                      }
                      className="rounded-md border border-slate-300 dark:border-slate-700 px-2.5 py-1 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      Complete
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
