import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Download,
  Eye,
  FileText,
  Globe,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload,
} from 'lucide-react';
import { CaseAccessPanel } from './CaseAccessPanel.tsx';
import { apiFetch, ApiError } from '../lib/api.ts';
import {
  CATEGORY_LABELS,
  INCIDENT_CATEGORIES,
  SEVERITY_LABELS,
  SEVERITY_LEVELS,
  STATUS_LABELS,
  type IncidentCategory,
  type IncidentDetail,
  type IncidentStatus,
  type IncidentSummary,
  type SeverityLevel,
  type UserProfile,
} from '../shared/types.ts';
import { formatBytes, formatPktDateTime } from '../shared/format.ts';
import { SeverityBadge, StatusIndicator } from './UiPrimitives.tsx';
import { IncidentDetailSkeleton } from './StatePrimitives.tsx';

type DetailTab = 'summary' | 'timeline' | 'response' | 'evidence' | 'intel' | 'governance';

const LIFECYCLE_STEPS: IncidentStatus[] = [
  'reported',
  'triage',
  'assigned',
  'investigating',
  'contained',
  'resolved',
  'closed',
];

function fileToBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const str = String(reader.result || '');
      const i = str.indexOf(',');
      resolve(i >= 0 ? str.slice(i + 1) : str);
    };
    reader.onerror = () => reject(new Error('Failed to read file.'));
    reader.readAsDataURL(file);
  });
}

export function IncidentDetailView({
  incidentId,
  user,
  responders,
  allIncidents = [],
  onBack,
  onRequireStepUp,
  onIncidentChanged,
}: {
  incidentId: string;
  user: UserProfile;
  responders: Array<{ id: string; fullName: string; department: string }>;
  allIncidents?: IncidentSummary[];
  onBack: () => void;
  onRequireStepUp: (retryFn: () => void) => void;
  onIncidentChanged?: () => void;
}) {
  const [incident, setIncident] = useState<IncidentDetail | null>(null);
  const [safeReporterView, setSafeReporterView] = useState(false);
  const [tab, setTab] = useState<DetailTab>('summary');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  // Triage / Assign / Reject / Transition / Duplicate forms
  const [triageCat, setTriageCat] = useState<IncidentCategory>('phishing');
  const [triageSev, setTriageSev] = useState<SeverityLevel>('high');
  const [triageRegulated, setTriageRegulated] = useState(false);
  const [triageLegal, setTriageLegal] = useState(false);
  const [triageReason, setTriageReason] = useState('');
  const [assignOwner, setAssignOwner] = useState('');
  const [assignReason, setAssignReason] = useState('');
  const [rejectReason, setRejectReason] = useState('');
  const [dupTargetId, setDupTargetId] = useState('');
  const [dupReason, setDupReason] = useState('');
  const [nextStatus, setNextStatus] = useState<IncidentStatus>('investigating');
  const [transitionReason, setTransitionReason] = useState('');

  // Notes & Actions & Recovery
  const [noteKind, setNoteKind] = useState<'investigation' | 'containment' | 'remediation' | 'recovery'>('investigation');
  const [noteBody, setNoteBody] = useState('');
  const [actionType, setActionType] = useState<'containment' | 'remediation' | 'recovery'>('containment');
  const [actionDesc, setActionDesc] = useState('');
  const [affectsLive, setAffectsLive] = useState(false);
  const [recSource, setRecSource] = useState<'manual' | 'backup_system'>('manual');
  const [recStatus, setRecStatus] = useState<'verified_success' | 'failed'>('verified_success');
  const [recSystem, setRecSystem] = useState('');
  const [recNotes, setRecNotes] = useState('');

  // Closure / Reopen / Review / Legal / Sharing
  const [closeSummary, setCloseSummary] = useState('');
  const [closeRootCause, setCloseRootCause] = useState('');
  const [closeVerify, setCloseVerify] = useState('');
  const [reopenReason, setReopenReason] = useState('');
  const [reviewBody, setReviewBody] = useState('');
  const [legalNeeded, setLegalNeeded] = useState(false);
  const [legalNote, setLegalNote] = useState('');
  const [shareLevel, setShareLevel] = useState<'internal_restricted' | 'regulator_only' | 'external_partner'>('regulator_only');
  const [shareRecipient, setShareRecipient] = useState('');

  // Threat Intel
  const [tiIndicator, setTiIndicator] = useState('');
  const [tiType, setTiType] = useState<'ip' | 'domain' | 'url' | 'sha256'>('domain');

  // Advisory AI state
  const [aiSuggestion, setAiSuggestion] = useState<{
    model: string;
    generatedAt: string;
    suggestion: {
      suggestedCategory: IncidentCategory;
      suggestedSeverity: SeverityLevel;
      rationale: string;
      recommendedNextSteps: string[];
    };
  } | null>(null);
  const [aiSummary, setAiSummary] = useState<{ model: string; summary: string; generatedAt: string } | null>(null);
  const [aiStatusMsg, setAiStatusMsg] = useState<string | null>(null);
  const [aiBusy, setAiBusy] = useState(false);
  const [exportingPdf, setExportingPdf] = useState(false);

  const roles = user.roles;
  const isAnalystOrManager = roles.includes('security_analyst') || roles.includes('security_manager');
  const isResponderOrManager = roles.includes('incident_response') || roles.includes('security_manager');
  const isApprover = roles.includes('security_manager') || roles.includes('it_admin');
  const isCiso = roles.includes('security_manager');

  async function loadIncident() {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ incident: IncidentDetail; safeReporterView: boolean }>(`/api/incidents/${incidentId}`);
      setIncident(res.incident);
      setSafeReporterView(res.safeReporterView);
      setTriageCat(res.incident.category);
      setTriageSev(res.incident.severity ?? res.incident.suggestedSeverity ?? 'medium');
      setTriageRegulated(res.incident.involvesRegulatedData);
      setTriageLegal(res.incident.legalImpact);
      setRecSystem(res.incident.affectedAsset);
      if (responders.length > 0 && !assignOwner) {
        setAssignOwner(responders[0].id);
      }
      const nextMap: Record<IncidentStatus, IncidentStatus> = {
        reported: 'triage',
        triage: 'assigned',
        assigned: 'investigating',
        investigating: 'contained',
        contained: 'resolved',
        resolved: 'closed',
        closed: 'investigating',
        rejected: 'rejected',
      };
      setNextStatus(nextMap[res.incident.status]);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load incident.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadIncident();
  }, [incidentId]);

  async function runAction(fn: () => Promise<void>, successMessage: string) {
    setError(null);
    setFeedback(null);
    try {
      await fn();
      setFeedback(successMessage);
      await loadIncident();
      onIncidentChanged?.();
    } catch (err) {
      if (err instanceof ApiError && err.code === 'STEP_UP_REQUIRED') {
        onRequireStepUp(() => runAction(fn, successMessage));
        return;
      }
      setError(err instanceof ApiError ? err.message : 'Action failed.');
    }
  }

  async function handleAiSuggest() {
    setAiBusy(true);
    setAiStatusMsg(null);
    try {
      const res = await apiFetch<{
        available: boolean;
        reason?: string;
        model?: string;
        generatedAt?: string;
        suggestion?: {
          suggestedCategory: IncidentCategory;
          suggestedSeverity: SeverityLevel;
          rationale: string;
          recommendedNextSteps: string[];
        };
      }>('/api/ai/triage-suggest', {
        method: 'POST',
        body: JSON.stringify({ incidentId }),
      });
      if (res.available && res.suggestion && res.model && res.generatedAt) {
        setAiSuggestion({
          model: res.model,
          generatedAt: res.generatedAt,
          suggestion: res.suggestion,
        });
      } else {
        setAiStatusMsg(res.reason || 'Advisory AI unavailable.');
      }
    } catch (err) {
      setAiStatusMsg(err instanceof ApiError ? err.message : 'Advisory AI unavailable.');
    } finally {
      setAiBusy(false);
    }
  }

  async function handleAiSummarize() {
    setAiBusy(true);
    setAiStatusMsg(null);
    try {
      const res = await apiFetch<{
        available: boolean;
        reason?: string;
        model?: string;
        summary?: string;
        generatedAt?: string;
      }>('/api/ai/summarize', {
        method: 'POST',
        body: JSON.stringify({ incidentId }),
      });
      if (res.available && res.summary && res.model && res.generatedAt) {
        setAiSummary({
          model: res.model,
          summary: res.summary,
          generatedAt: res.generatedAt,
        });
      } else {
        setAiStatusMsg(res.reason || 'Advisory summary unavailable.');
      }
    } catch (err) {
      setAiStatusMsg(err instanceof ApiError ? err.message : 'Advisory summary unavailable.');
    } finally {
      setAiBusy(false);
    }
  }

  async function handleEvidenceUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    await runAction(async () => {
      const contentBase64 = await fileToBase64(file);
      await apiFetch(`/api/incidents/${incidentId}/evidence`, {
        method: 'POST',
        body: JSON.stringify({
          fileName: file.name,
          mimeType: file.type,
          contentBase64,
          restricted: Boolean(incident?.isConfidential),
        }),
      });
    }, `Evidence "${file.name}" hashed and stored in vault.`);
    e.target.value = '';
  }

  async function handleDownloadEvidence(evId: string, name: string) {
    setError(null);
    try {
      const blob = await apiFetch<Blob>(`/api/evidence/${evId}/download`);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = name;
      a.click();
      URL.revokeObjectURL(url);
      await loadIncident();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not verify and download evidence.');
    }
  }

  async function handleExportPdf() {
    if (!incident || exportingPdf) return;
    setError(null);
    setFeedback(null);
    setExportingPdf(true);
    try {
      const blob = await apiFetch<Blob>(`/api/incidents/${incidentId}/export-pdf`);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `TriageX-${incident.displayId}-Report.pdf`;
      a.click();
      URL.revokeObjectURL(url);
      setFeedback(`Downloaded PDF report for ${incident.displayId}.`);
    } catch (err) {
      if (err instanceof ApiError && err.code === 'STEP_UP_REQUIRED') {
        onRequireStepUp(handleExportPdf);
        return;
      }
      setError(err instanceof ApiError ? err.message : 'Could not generate PDF incident report.');
    } finally {
      setExportingPdf(false);
    }
  }

  async function handleDownloadReceipt() {
    if (!incident) return;
    setError(null);
    setFeedback(null);
    try {
      const blob = await apiFetch<Blob>(`/api/incidents/${incidentId}/receipt.pdf`);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `TriageX-${incident.displayId}-Receipt.pdf`;
      a.click();
      URL.revokeObjectURL(url);
      setFeedback(`Downloaded acknowledgement receipt for ${incident.displayId}.`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not download report receipt.');
    }
  }

  if (loading) {
    return <IncidentDetailSkeleton />;
  }

  if (!incident) {
    return (
      <div className="glass-surface rounded-2xl p-6 space-y-4">
        <p className="text-sm text-rose-700 dark:text-rose-400">{error || 'Incident not found.'}</p>
        <button type="button" onClick={onBack} className="inline-flex items-center gap-2 text-sm font-medium text-blue-700 dark:text-blue-400">
          <ArrowLeft className="w-4 h-4" /> Back to queue
        </button>
      </div>
    );
  }

  const tabs: Array<{ id: DetailTab; label: string }> = safeReporterView
    ? [
        { id: 'summary', label: 'Summary' },
        { id: 'timeline', label: 'Status Updates' },
        { id: 'evidence', label: 'My Attachments' },
      ]
    : [
        { id: 'summary', label: 'Summary & Triage' },
        { id: 'timeline', label: 'Timeline' },
        { id: 'response', label: 'Notes & Actions' },
        { id: 'evidence', label: 'Evidence Vault' },
        { id: 'intel', label: 'Threat Intel' },
        { id: 'governance', label: 'Governance & Closure' },
      ];

  const currentStepIdx = LIFECYCLE_STEPS.indexOf(incident.status);

  return (
    <div className="space-y-5">
      {/* Header & Stepper */}
      <div className="glass-surface rounded-2xl p-5 sm:p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-1">
            <button
              type="button"
              onClick={onBack}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 hover:text-slate-900 dark:hover:text-slate-200 mb-2"
            >
              <ArrowLeft className="w-3.5 h-3.5" /> Back to incidents
            </button>

            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">{incident.displayId}</span>
              <span aria-hidden="true">·</span>
              <span>{CATEGORY_LABELS[incident.category]}</span>
              <span aria-hidden="true">·</span>
              <span>Asset: <span className="font-mono">{incident.affectedAsset}</span></span>
              {incident.isConfidential && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="inline-flex items-center gap-1 text-amber-700 dark:text-amber-400 font-medium">
                    <Lock className="w-3 h-3" /> Confidential Reporter Protected
                  </span>
                </>
              )}
            </div>

            <h1 className="mt-1.5 font-display text-xl sm:text-2xl font-semibold text-slate-900 dark:text-slate-100">
              {incident.title}
            </h1>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            {!safeReporterView && <SeverityBadge severity={incident.severity} />}
            <StatusIndicator status={incident.status} />
            {!safeReporterView && (
              <button
                type="button"
                disabled={exportingPdf}
                onClick={handleExportPdf}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-100 px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 disabled:opacity-50"
              >
                <Download className="w-3.5 h-3.5" />
                <span>{exportingPdf ? 'Generating PDF...' : 'Export PDF Report'}</span>
              </button>
            )}
            <button
              type="button"
              onClick={handleDownloadReceipt}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-100 px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download report receipt</span>
            </button>
            {incident.escalationPending && isCiso && (
              <button
                type="button"
                onClick={() => runAction(() => apiFetch(`/api/incidents/${incidentId}/acknowledge`, { method: 'POST' }), 'Escalation acknowledged.')}
                className="inline-flex items-center gap-1.5 rounded-lg bg-orange-600 hover:bg-orange-700 text-white px-3 py-1.5 text-xs font-medium whitespace-nowrap"
              >
                <ShieldAlert className="w-3.5 h-3.5" /> Acknowledge Escalation
              </button>
            )}
          </div>
        </div>

        {/* Lifecycle Progress Bar */}
        {incident.status !== 'rejected' && (
          <div className="mt-6 pt-5 border-t border-slate-200/80 dark:border-slate-800/80 overflow-x-auto">
            <div className="flex items-center justify-between min-w-[560px] gap-2">
              {LIFECYCLE_STEPS.map((st, idx) => {
                const done = currentStepIdx >= idx;
                const active = incident.status === st;
                return (
                  <div key={st} className="flex-1 flex items-center gap-2">
                    <div
                      className={`w-6 h-6 rounded-full flex items-center justify-center text-[11px] font-semibold shrink-0 ${
                        active
                          ? 'bg-blue-700 text-white ring-4 ring-blue-100 dark:ring-blue-950'
                          : done
                          ? 'bg-emerald-600 text-white'
                          : 'bg-slate-200 dark:bg-slate-800 text-slate-500'
                      }`}
                    >
                      {done && !active ? '✓' : idx + 1}
                    </div>
                    <span className={`text-xs whitespace-nowrap ${active ? 'font-semibold text-slate-900 dark:text-white' : 'text-slate-500 dark:text-slate-400'}`}>
                      {STATUS_LABELS[st]}
                    </span>
                    {idx < LIFECYCLE_STEPS.length - 1 && (
                      <div className={`h-0.5 flex-1 ${done && currentStepIdx > idx ? 'bg-emerald-600' : 'bg-slate-200 dark:bg-slate-800'}`} />
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>

      {feedback && (
        <div role="status" className="flex items-center gap-2 rounded-xl border border-emerald-200 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/60 px-4 py-3 text-xs text-emerald-800 dark:text-emerald-300">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{feedback}</span>
        </div>
      )}

      {error && (
        <div role="alert" className="flex items-center gap-2 rounded-xl border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/60 px-4 py-3 text-xs text-rose-700 dark:text-rose-300">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Tab Navigation */}
      <div className="flex items-center gap-1 p-1 rounded-xl bg-slate-200/70 dark:bg-slate-900/80 overflow-x-auto">
        {tabs.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTab(t.id)}
            className={`px-3.5 py-2 rounded-lg text-xs font-medium whitespace-nowrap transition-colors ${
              tab === t.id
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* Tab 1: Summary & Triage */}
      {tab === 'summary' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-7 glass-surface rounded-2xl p-6 space-y-5">
            <div>
              <h2 className="font-display text-base font-semibold">Incident Description</h2>
              <p className="mt-2 text-sm text-slate-700 dark:text-slate-300 whitespace-pre-wrap leading-relaxed">
                {incident.description}
              </p>
            </div>

            <dl className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-4 border-t border-slate-200/80 dark:border-slate-800/80 text-xs">
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Reporter</dt>
                <dd className="mt-1 font-medium text-slate-900 dark:text-slate-100">{incident.reporterName}</dd>
              </div>
              {!safeReporterView && (
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Case Lead</dt>
                  <dd className="mt-1 font-medium text-slate-900 dark:text-slate-100">
                    {incident.ownerName ? `${incident.ownerName}${incident.ownerTeam ? ` · ${incident.ownerTeam}` : ''}` : 'Unassigned'}
                  </dd>
                </div>
              )}
              <div>
                <dt className="text-slate-500 dark:text-slate-400">{safeReporterView ? 'Reported Time' : 'Discovery Time'}</dt>
                <dd className="mt-1 font-mono text-slate-800 dark:text-slate-200">{formatPktDateTime(incident.discoveryTime)}</dd>
              </div>
              {!safeReporterView && (
                <>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">First Review Time Limit</dt>
                    <dd className={`mt-1 font-mono ${incident.triageOverdue ? 'text-rose-600 font-semibold' : 'text-slate-800 dark:text-slate-200'}`}>
                      {formatPktDateTime(incident.triageDueAt)} {incident.triageOverdue ? '(Overdue)' : ''}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Source</dt>
                    <dd className="mt-1 uppercase font-medium text-slate-800 dark:text-slate-200">
                      {incident.sourceType}{incident.externalRef ? ` · ${incident.externalRef}` : ''}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Regulated / Legal Flag</dt>
                    <dd className="mt-1 font-medium text-slate-800 dark:text-slate-200">
                      {incident.involvesRegulatedData || incident.legalImpact ? 'Referred to CISO & Management' : 'Standard operational'}
                    </dd>
                  </div>
                </>
              )}
            </dl>

            {/* Optional Advisory AI Buttons for Analyst / Manager (Prompt 9) */}
            {!safeReporterView && isAnalystOrManager && (
              <div className="pt-4 border-t border-slate-200/80 dark:border-slate-800/80 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
                    Advisory tools (never auto-apply severity or status)
                  </span>
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      disabled={aiBusy}
                      onClick={handleAiSuggest}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                    >
                      <Sparkles className="w-3.5 h-3.5 text-blue-600" />
                      <span>Suggest Triage</span>
                    </button>
                    <button
                      type="button"
                      disabled={aiBusy}
                      onClick={handleAiSummarize}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                    >
                      <FileText className="w-3.5 h-3.5 text-teal-600" />
                      <span>Summarize</span>
                    </button>
                  </div>
                </div>

                {aiStatusMsg && <p className="text-xs text-slate-500">{aiStatusMsg}</p>}

                {aiSuggestion && (
                  <div className="rounded-xl border border-blue-200 dark:border-blue-900 bg-blue-50/70 dark:bg-blue-950/40 p-4 text-xs space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-blue-800 dark:text-blue-300">
                        Advisory Suggestion · Review required
                      </span>
                      <span className="font-mono text-[11px] text-slate-500">
                        {aiSuggestion.model}
                      </span>
                    </div>
                    <p className="text-slate-700 dark:text-slate-200">
                      Suggested: <strong>{CATEGORY_LABELS[aiSuggestion.suggestion.suggestedCategory]}</strong> ·{' '}
                      <strong>{SEVERITY_LABELS[aiSuggestion.suggestion.suggestedSeverity]}</strong>
                    </p>
                    <p className="text-slate-600 dark:text-slate-300">{aiSuggestion.suggestion.rationale}</p>
                    <button
                      type="button"
                      onClick={() => {
                        setTriageCat(aiSuggestion.suggestion.suggestedCategory);
                        setTriageSev(aiSuggestion.suggestion.suggestedSeverity);
                        setTriageReason(`Accepted advisory suggestion: ${aiSuggestion.suggestion.rationale.slice(0, 120)}`);
                      }}
                      className="text-blue-700 dark:text-blue-400 font-medium hover:underline"
                    >
                      Load into triage form for review
                    </button>
                  </div>
                )}

                {aiSummary && (
                  <div className="rounded-xl border border-teal-200 dark:border-teal-900 bg-teal-50/70 dark:bg-teal-950/40 p-4 text-xs space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-teal-800 dark:text-teal-300">Advisory Summary · Handover</span>
                      <span className="font-mono text-[11px] text-slate-500">
                        {aiSummary.model}
                      </span>
                    </div>
                    <p className="text-slate-700 dark:text-slate-200 leading-relaxed">{aiSummary.summary}</p>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Right column: Analyst Triage, Assignment & Lifecycle Transition */}
          {!safeReporterView && (
            <div className="lg:col-span-5 space-y-5">
              {isAnalystOrManager && ['reported', 'triage'].includes(incident.status) && (
                <div className="glass-surface rounded-2xl p-5 space-y-3">
                  <h3 className="font-display text-sm font-semibold">Triage &amp; Severity Classification</h3>
                  <div className="grid grid-cols-2 gap-3">
                    <select
                      value={triageCat}
                      onChange={(e) => setTriageCat(e.target.value as IncidentCategory)}
                      aria-label="Category"
                      className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2 text-xs"
                    >
                      {INCIDENT_CATEGORIES.map((c) => (
                        <option key={c} value={c}>{CATEGORY_LABELS[c]}</option>
                      ))}
                    </select>
                    <select
                      value={triageSev}
                      onChange={(e) => setTriageSev(e.target.value as SeverityLevel)}
                      aria-label="Severity"
                      className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2 text-xs"
                    >
                      {SEVERITY_LEVELS.map((s) => (
                        <option key={s} value={s}>{SEVERITY_LABELS[s]}</option>
                      ))}
                    </select>
                  </div>
                  <div className="flex flex-wrap gap-4 text-xs text-slate-600 dark:text-slate-300">
                    <label className="flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={triageRegulated}
                        onChange={(e) => setTriageRegulated(e.target.checked)}
                      />
                      <span>Involves regulated data</span>
                    </label>
                    <label className="flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={triageLegal}
                        onChange={(e) => setTriageLegal(e.target.checked)}
                      />
                      <span>Potential legal impact</span>
                    </label>
                  </div>
                  <input
                    type="text"
                    value={triageReason}
                    onChange={(e) => setTriageReason(e.target.value)}
                    placeholder="Classification rationale (required)"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                  />
                  <button
                    type="button"
                    onClick={() =>
                      runAction(
                        () =>
                          apiFetch(`/api/incidents/${incidentId}/triage`, {
                            method: 'POST',
                            body: JSON.stringify({
                              category: triageCat,
                              severity: triageSev,
                              reason: triageReason,
                              involvesRegulatedData: triageRegulated,
                              legalImpact: triageLegal,
                            }),
                          }),
                        'Triage classification saved.'
                      )
                    }
                    className="w-full rounded-lg bg-blue-700 hover:bg-blue-800 text-white py-2 text-xs font-medium"
                  >
                    Save Triage &amp; Severity
                  </button>
                </div>
              )}

              {isAnalystOrManager && ['triage', 'assigned', 'investigating'].includes(incident.status) && (
                <div className="glass-surface rounded-2xl p-5 space-y-3">
                  <h3 className="font-display text-sm font-semibold">Assign Incident Response Owner</h3>
                  <select
                    value={assignOwner}
                    onChange={(e) => setAssignOwner(e.target.value)}
                    aria-label="Select Incident Response owner"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                  >
                    {responders.map((r) => (
                      <option key={r.id} value={r.id}>{r.fullName} ({r.department})</option>
                    ))}
                  </select>
                  <input
                    type="text"
                    value={assignReason}
                    onChange={(e) => setAssignReason(e.target.value)}
                    placeholder="Assignment note (required)"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                  />
                  <button
                    type="button"
                    onClick={() =>
                      runAction(
                        () =>
                          apiFetch(`/api/incidents/${incidentId}/assign`, {
                            method: 'POST',
                            body: JSON.stringify({ ownerId: assignOwner, reason: assignReason }),
                          }),
                        'Accountable owner assigned.'
                      )
                    }
                    className="w-full rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 py-2 text-xs font-medium"
                  >
                    Assign Owner
                  </button>
                </div>
              )}

              {isResponderOrManager && ['assigned', 'investigating', 'contained'].includes(incident.status) && (
                <div className="glass-surface rounded-2xl p-5 space-y-3">
                  <h3 className="font-display text-sm font-semibold">Advance Lifecycle Stage</h3>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Next stage: <strong>{STATUS_LABELS[nextStatus]}</strong> (server verifies containment/remediation/recovery preconditions).
                  </p>
                  <input
                    type="text"
                    value={transitionReason}
                    onChange={(e) => setTransitionReason(e.target.value)}
                    placeholder="Reason for status change (required)"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                  />
                  <button
                    type="button"
                    onClick={() =>
                      runAction(
                        () =>
                          apiFetch(`/api/incidents/${incidentId}/transition`, {
                            method: 'POST',
                            body: JSON.stringify({ toStatus: nextStatus, reason: transitionReason }),
                          }),
                        `Incident moved to ${STATUS_LABELS[nextStatus]}.`
                      )
                    }
                    className="w-full rounded-lg bg-teal-700 hover:bg-teal-800 text-white py-2 text-xs font-medium"
                  >
                    Move to {STATUS_LABELS[nextStatus]}
                  </button>
                </div>
              )}

              {isAnalystOrManager && ['reported', 'triage'].includes(incident.status) && (
                <div className="glass-surface rounded-2xl p-5 space-y-3">
                  <h3 className="font-display text-sm font-semibold text-rose-700 dark:text-rose-400">Reject as False Alarm / Invalid</h3>
                  <input
                    type="text"
                    value={rejectReason}
                    onChange={(e) => setRejectReason(e.target.value)}
                    placeholder="Recorded rejection reason (min 10 chars)"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                  />
                  <button
                    type="button"
                    onClick={() =>
                      runAction(
                        () =>
                          apiFetch(`/api/incidents/${incidentId}/reject`, {
                            method: 'POST',
                            body: JSON.stringify({ reason: rejectReason }),
                          }),
                        'Incident marked as Rejected (record preserved).'
                      )
                    }
                    className="w-full rounded-lg border border-rose-300 dark:border-rose-800 text-rose-700 dark:text-rose-300 py-2 text-xs font-medium hover:bg-rose-50 dark:hover:bg-rose-950/50"
                  >
                    Reject Report
                  </button>
                </div>
              )}
              {isAnalystOrManager && !['closed', 'rejected'].includes(incident.status) && allIncidents.some((i) => i.id !== incident.id) && (
                <div className="glass-surface rounded-2xl p-5 space-y-3">
                  <h3 className="font-display text-sm font-semibold">Link Duplicate Report</h3>
                  {incident.duplicateOfDisplayId && (
                    <p className="text-xs text-amber-700 dark:text-amber-400 font-medium">
                      Currently linked to primary case {incident.duplicateOfDisplayId}.
                    </p>
                  )}
                  <select
                    value={dupTargetId}
                    onChange={(e) => setDupTargetId(e.target.value)}
                    aria-label="Original incident"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                  >
                    <option value="">Select primary incident...</option>
                    {allIncidents
                      .filter((i) => i.id !== incident.id)
                      .map((i) => (
                        <option key={i.id} value={i.id}>
                          {i.displayId} · {i.title.slice(0, 48)}
                        </option>
                      ))}
                  </select>
                  <input
                    type="text"
                    value={dupReason}
                    onChange={(e) => setDupReason(e.target.value)}
                    placeholder="Duplicate rationale (required)"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                  />
                  <button
                    type="button"
                    disabled={!dupTargetId}
                    onClick={() =>
                      runAction(
                        async () => {
                          await apiFetch(`/api/incidents/${incidentId}/link-duplicate`, {
                            method: 'POST',
                            body: JSON.stringify({ originalIncidentId: dupTargetId, reason: dupReason }),
                          });
                          setDupReason('');
                        },
                        'Duplicate relationship linked.'
                      )
                    }
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 py-2 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
                  >
                    Link as Duplicate
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Tab 2: Timeline */}
      {tab === 'timeline' && (
        <div className="space-y-5">
          <div className="glass-surface rounded-2xl p-6 space-y-4">
            <h2 className="font-display text-base font-semibold">
              {safeReporterView ? 'Report Status Cycle' : 'Append-Only Status History'}
            </h2>
            <div className="space-y-3">
              {incident.statusHistory.map((h) => (
                <div key={h.id} className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 py-2.5 border-b border-slate-200/70 dark:border-slate-800/70 text-xs">
                  <div>
                    <span className="font-medium text-slate-900 dark:text-slate-100">
                      {h.fromStatus ? `${STATUS_LABELS[h.fromStatus]} → ` : ''}{STATUS_LABELS[h.toStatus]}
                    </span>
                    {!safeReporterView && <span className="text-slate-500"> · by {h.actorName}</span>}
                    {!safeReporterView && h.reason && (
                      <p className="mt-0.5 text-slate-600 dark:text-slate-300">{h.reason}</p>
                    )}
                  </div>
                  <span className="font-mono text-slate-500 shrink-0">{formatPktDateTime(h.at)}</span>
                </div>
              ))}
            </div>
          </div>

          {!safeReporterView && incident.assignments.length > 0 && (
            <div className="glass-surface rounded-2xl p-6 space-y-4">
              <h2 className="font-display text-base font-semibold">Assignment History</h2>
              <div className="space-y-3">
                {incident.assignments.map((a) => (
                  <div key={a.id} className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 py-2.5 border-b border-slate-200/70 dark:border-slate-800/70 text-xs">
                    <div>
                      <span className="font-medium text-slate-900 dark:text-slate-100">
                        Assigned to {a.assigneeName ?? a.assigneeTeam ?? 'Response Team'}
                      </span>
                      <span className="text-slate-500"> · by {a.assignedByName}</span>
                      <p className="mt-0.5 text-slate-600 dark:text-slate-300">{a.reason}</p>
                    </div>
                    <span className="font-mono text-slate-500 shrink-0">{formatPktDateTime(a.at)}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Tab 3: Notes & Actions */}
      {tab === 'response' && !safeReporterView && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-6 glass-surface rounded-2xl p-6 space-y-4">
            <h2 className="font-display text-base font-semibold">Investigation Notes (Append-Only)</h2>
            <div className="space-y-3 max-h-80 overflow-y-auto pr-1">
              {incident.notes.length === 0 ? (
                <p className="text-xs text-slate-500">No investigation notes recorded yet.</p>
              ) : (
                incident.notes.map((n) => (
                  <div key={n.id} className="rounded-xl border border-slate-200 dark:border-slate-800 p-3 text-xs space-y-1">
                    <div className="flex items-center justify-between text-slate-500">
                      <span className="font-medium text-slate-800 dark:text-slate-200">{n.authorName} · {n.kind}</span>
                      <span className="font-mono">{formatPktDateTime(n.at)}</span>
                    </div>
                    <p className="text-slate-700 dark:text-slate-300 whitespace-pre-wrap">{n.body}</p>
                  </div>
                ))
              )}
            </div>

            {incident.status !== 'closed' && (isResponderOrManager || isAnalystOrManager || roles.includes('it_admin')) && (
              <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
                <select
                  value={noteKind}
                  onChange={(e) => setNoteKind(e.target.value as typeof noteKind)}
                  aria-label="Note category"
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
                >
                  <option value="investigation">Investigation</option>
                  <option value="containment">Containment</option>
                  <option value="remediation">Remediation</option>
                  <option value="recovery">Recovery</option>
                </select>
                <textarea
                  rows={3}
                  value={noteBody}
                  onChange={(e) => setNoteBody(e.target.value)}
                  placeholder="Add timestamped investigation note..."
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                />
                <button
                  type="button"
                  onClick={() =>
                    runAction(
                      async () => {
                        await apiFetch(`/api/incidents/${incidentId}/notes`, {
                          method: 'POST',
                          body: JSON.stringify({ kind: noteKind, body: noteBody }),
                        });
                        setNoteBody('');
                      },
                      'Investigation note appended.'
                    )
                  }
                  className="rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-4 py-2 text-xs font-medium"
                >
                  Append Note
                </button>
              </div>
            )}
          </div>

          <div className="lg:col-span-6 space-y-5">
            {/* Response & Live-System Actions */}
            <div className="glass-surface rounded-2xl p-6 space-y-4">
              <h2 className="font-display text-base font-semibold">Response &amp; Live-System Actions</h2>
              <div className="space-y-3">
                {incident.actions.map((a) => (
                  <div key={a.id} className="rounded-xl border border-slate-200 dark:border-slate-800 p-3.5 text-xs space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold uppercase text-slate-800 dark:text-slate-200">
                        {a.type} {a.affectsLiveSystem ? '· LIVE SYSTEM (SIMULATED)' : ''}
                      </span>
                      <span className={`font-medium ${a.approvalStatus === 'pending' ? 'text-amber-700 dark:text-amber-400' : a.approvalStatus === 'denied' ? 'text-rose-600' : 'text-emerald-700 dark:text-emerald-400'}`}>
                        {a.approvalStatus.replace('_', ' ')}
                      </span>
                    </div>
                    <p className="text-slate-700 dark:text-slate-300">{a.description}</p>
                    <p className="text-slate-500">Requested by {a.requestedByName} · {formatPktDateTime(a.createdAt)}</p>
                    {a.outcome && <p className="text-teal-700 dark:text-teal-400 font-medium">{a.outcome}</p>}

                    {a.approvalStatus === 'pending' && isApprover && a.requestedById !== user.id && (
                      <div className="pt-2 flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() =>
                            runAction(
                              () =>
                                apiFetch(`/api/incidents/${incidentId}/actions/${a.id}/decide`, {
                                  method: 'POST',
                                  body: JSON.stringify({ decision: 'approved', reason: 'Approved after reviewing containment scope.' }),
                                }),
                              'SIMULATED live-system action approved and executed.'
                            )
                          }
                          className="rounded-lg bg-emerald-700 hover:bg-emerald-800 text-white px-3 py-1.5 text-xs font-medium"
                        >
                          Approve &amp; Execute (Simulated)
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            runAction(
                              () =>
                                apiFetch(`/api/incidents/${incidentId}/actions/${a.id}/decide`, {
                                  method: 'POST',
                                  body: JSON.stringify({ decision: 'denied', reason: 'Denied pending additional host impact check.' }),
                                }),
                              'Live-system action denied.'
                            )
                          }
                          className="rounded-lg border border-rose-300 dark:border-rose-800 text-rose-700 dark:text-rose-300 px-3 py-1.5 text-xs font-medium"
                        >
                          Deny
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>

              {incident.status !== 'closed' && isResponderOrManager && (
                <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
                  <div className="flex items-center gap-3">
                    <select
                      value={actionType}
                      onChange={(e) => setActionType(e.target.value as typeof actionType)}
                      aria-label="Action type"
                      className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
                    >
                      <option value="containment">Containment</option>
                      <option value="remediation">Remediation</option>
                      <option value="recovery">Recovery</option>
                    </select>
                    <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                      <input type="checkbox" checked={affectsLive} onChange={(e) => setAffectsLive(e.target.checked)} />
                      <span>Affects live system (requires CISO/IT Admin approval)</span>
                    </label>
                  </div>
                  <input
                    type="text"
                    value={actionDesc}
                    onChange={(e) => setActionDesc(e.target.value)}
                    placeholder="Describe containment or remediation action..."
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                  />
                  <button
                    type="button"
                    onClick={() =>
                      runAction(
                        async () => {
                          await apiFetch(`/api/incidents/${incidentId}/actions`, {
                            method: 'POST',
                            body: JSON.stringify({ type: actionType, description: actionDesc, affectsLiveSystem: affectsLive }),
                          });
                          setActionDesc('');
                        },
                        affectsLive ? 'Live-system action submitted for approval.' : 'Response action recorded.'
                      )
                    }
                    className="rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 px-4 py-2 text-xs font-medium"
                  >
                    Record Action
                  </button>
                </div>
              )}
            </div>

            {/* Recovery Verification (FR-19) */}
            <div className="glass-surface rounded-2xl p-6 space-y-3">
              <h3 className="font-display text-sm font-semibold">Recovery Verification Results</h3>
              {incident.recoveryResults.map((rr) => (
                <div key={rr.id} className="text-xs border-b border-slate-200/70 dark:border-slate-800/70 pb-2">
                  <span className="font-medium">{rr.systemName}</span> · <span className="uppercase">{rr.source}</span> ·{' '}
                  <span className={rr.status === 'verified_success' ? 'text-emerald-700 dark:text-emerald-400 font-medium' : 'text-rose-600 font-medium'}>
                    {rr.status}
                  </span>
                  {rr.notes && <p className="text-slate-500 mt-0.5">{rr.notes}</p>}
                </div>
              ))}
              {incident.status !== 'closed' && (isResponderOrManager || roles.includes('it_admin')) && (
                <div className="pt-2 space-y-2">
                  <div className="grid grid-cols-2 gap-2">
                    <select
                      value={recSource}
                      onChange={(e) => setRecSource(e.target.value as 'manual' | 'backup_system')}
                      aria-label="Verification source"
                      className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-1.5 text-xs"
                    >
                      <option value="manual">Manual verification</option>
                      <option value="backup_system">Backup/Recovery System (Simulated)</option>
                    </select>
                    <select
                      value={recStatus}
                      onChange={(e) => setRecStatus(e.target.value as 'verified_success' | 'failed')}
                      aria-label="Verification outcome"
                      className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-1.5 text-xs"
                    >
                      <option value="verified_success">Verified Success</option>
                      <option value="failed">Failed</option>
                    </select>
                  </div>
                  <input
                    type="text"
                    value={recNotes}
                    onChange={(e) => setRecNotes(e.target.value)}
                    placeholder="Verification notes (optional)"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs"
                  />
                  <button
                    type="button"
                    onClick={() =>
                      runAction(
                        () =>
                          apiFetch(`/api/incidents/${incidentId}/recovery`, {
                            method: 'POST',
                            body: JSON.stringify({ source: recSource, status: recStatus, systemName: recSystem || incident.affectedAsset, notes: recNotes || undefined }),
                          }),
                        'Recovery verification logged.'
                      )
                    }
                    className="rounded-lg border border-slate-300 dark:border-slate-700 px-3.5 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    Record Recovery Result
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Tab 4: Evidence Files & Handling History (Unit 8 enforced) */}
      {tab === 'evidence' && (
        <div className="glass-surface rounded-2xl p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-display text-base font-semibold">Evidence Files &amp; Handling History</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Files are protected outside public folders with file fingerprint checks on upload and download.
              </p>
            </div>
            {incident.status !== 'closed' && incident.evidenceAccessLevel !== 'none' && incident.evidenceAccessLevel !== 'metadata_only' && (
              <label className="inline-flex items-center gap-2 rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-4 py-2 text-xs font-medium cursor-pointer">
                <Upload className="w-4 h-4" />
                <span>Upload Evidence</span>
                <input type="file" className="sr-only" onChange={handleEvidenceUpload} />
              </label>
            )}
          </div>

          {!safeReporterView && incident.evidenceAccessLevel === 'none' ? (
            <div className="rounded-xl border border-amber-200 dark:border-amber-900/50 bg-amber-50 dark:bg-amber-950/30 p-5 text-xs text-amber-900 dark:text-amber-200">
              You do not have access to this evidence. Ask the Case Lead.
            </div>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {incident.evidence.length === 0 ? (
                <p className="py-6 text-xs text-slate-500">No evidence files uploaded for this case.</p>
              ) : (
                incident.evidence.map((ev) => {
                  const canView =
                    safeReporterView ||
                    incident.evidenceAccessLevel === 'manage' ||
                    incident.evidenceAccessLevel === 'download' ||
                    incident.evidenceAccessLevel === 'view';
                  const canDownload =
                    safeReporterView ||
                    incident.evidenceAccessLevel === 'manage' ||
                    incident.evidenceAccessLevel === 'download';
                  return (
                    <div key={ev.id} className="py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
                      <div className="min-w-0">
                        <p className="font-medium text-slate-900 dark:text-slate-100 truncate">{ev.originalName}</p>
                        <p className="mt-0.5 text-slate-500 font-mono truncate">
                          File Fingerprint: {ev.sha256} · {formatBytes(ev.sizeBytes)} · Uploaded by {ev.uploaderName}
                        </p>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        {canView && !safeReporterView && (
                          <a
                            href={`/api/evidence/${ev.id}/view`}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                          >
                            <Eye className="w-3.5 h-3.5" /> View
                          </a>
                        )}
                        {canDownload && (
                          <button
                            type="button"
                            onClick={() => handleDownloadEvidence(ev.id, ev.originalName)}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                          >
                            <Download className="w-3.5 h-3.5" /> Verify &amp; Download
                          </button>
                        )}
                        {!canView && incident.evidenceAccessLevel === 'metadata_only' && (
                          <span className="text-[11px] text-slate-500 italic">List &amp; history only</span>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          )}

          {!safeReporterView && incident.evidenceAccessLevel !== 'none' && incident.evidenceAccessLogs.length > 0 && (
            <div className="pt-4 border-t border-slate-200 dark:border-slate-800">
              <h3 className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">Evidence Handling History</h3>
              <div className="space-y-1.5 text-xs text-slate-600 dark:text-slate-400">
                {incident.evidenceAccessLogs.map((log) => (
                  <div key={log.id} className="flex justify-between gap-2">
                    <span>
                      {log.originalName} · <strong>{log.action}</strong> by {log.userName} · {log.hashVerified ? 'Fingerprint verified' : 'FINGERPRINT MISMATCH'}
                    </span>
                    <span className="font-mono shrink-0">{formatPktDateTime(log.at)}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {!safeReporterView && incident.canManageAccess && (
            <CaseAccessPanel
              incidentId={incident.id}
              currentUserId={user.id}
              isCiso={roles.includes('security_manager')}
              currentOwnerId={incident.ownerId}
              currentWingTeamId={incident.wingTeamId ?? null}
              onChanged={() => {
                void loadIncident();
                onIncidentChanged?.();
              }}
            />
          )}
        </div>
      )}

      {/* Tab 5: Known Threat Information */}
      {tab === 'intel' && !safeReporterView && (
        <div className="glass-surface rounded-2xl p-6 space-y-5">
          <div>
            <h2 className="font-display text-base font-semibold">Known Threat Information (Simulated)</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Only the warning sign (IP, website, or file fingerprint) is sent — never case text or reporter identity. Results provide context, not proof.
            </p>
          </div>

          {(isAnalystOrManager || roles.includes('incident_response')) && (
            <div className="flex flex-wrap gap-2">
              <select
                value={tiType}
                onChange={(e) => setTiType(e.target.value as typeof tiType)}
                aria-label="Warning sign type"
                className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
              >
                <option value="domain">Domain</option>
                <option value="ip">IPv4</option>
                <option value="url">URL</option>
                <option value="sha256">File Fingerprint (SHA-256)</option>
              </select>
              <input
                type="text"
                value={tiIndicator}
                onChange={(e) => setTiIndicator(e.target.value)}
                placeholder="Enter warning sign to check..."
                className="flex-1 min-w-[200px] rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs font-mono"
              />
              <button
                type="button"
                onClick={() =>
                  runAction(
                    async () => {
                      await apiFetch(`/api/incidents/${incidentId}/threat-intel`, {
                        method: 'POST',
                        body: JSON.stringify({ indicator: tiIndicator, indicatorType: tiType }),
                      });
                      setTiIndicator('');
                    },
                    'Threat intelligence lookup completed.'
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-4 py-2 text-xs font-medium"
              >
                <Globe className="w-3.5 h-3.5" /> Query Indicator
              </button>
            </div>
          )}

          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {incident.threatLookups.length === 0 ? (
              <p className="text-xs text-slate-500 py-4">No indicators queried for this incident yet.</p>
            ) : (
              incident.threatLookups.map((t) => (
                <div key={t.id} className="py-3 flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div>
                    <span className="font-mono font-medium text-slate-900 dark:text-slate-100">{t.indicator}</span>
                    <span className="text-slate-500"> · {t.indicatorType.toUpperCase()} · {t.category} · {t.source}</span>
                  </div>
                  <div className="flex items-center gap-3">
                    <span className={`font-semibold uppercase ${t.reputation === 'malicious' ? 'text-rose-600' : t.reputation === 'suspicious' ? 'text-amber-600' : 'text-emerald-600'}`}>
                      {t.reputation}
                    </span>
                    <span className="font-mono text-slate-500">{formatPktDateTime(t.retrievedAt)}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* Tab 6: Governance & Closure */}
      {tab === 'governance' && !safeReporterView && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <div className="glass-surface rounded-2xl p-6 space-y-4">
            <h2 className="font-display text-base font-semibold">Closure &amp; Reopen Governance</h2>
            {incident.closures.map((c) => (
              <div key={c.id} className="rounded-xl border border-slate-200 dark:border-slate-800 p-4 text-xs space-y-1.5">
                <p className="font-semibold text-slate-900 dark:text-slate-100">Closed by {c.closedByName} · {formatPktDateTime(c.closedAt)}</p>
                <p><strong>Summary:</strong> {c.summary}</p>
                <p><strong>Root Cause:</strong> {c.rootCause}</p>
                <p><strong>Verification:</strong> {c.verificationResult}</p>
              </div>
            ))}

            {isCiso && incident.status === 'resolved' && (
              <div className="space-y-3 pt-2">
                <textarea
                  rows={2}
                  value={closeSummary}
                  onChange={(e) => setCloseSummary(e.target.value)}
                  placeholder="Closure summary (min 15 chars)"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                />
                <input
                  type="text"
                  value={closeRootCause}
                  onChange={(e) => setCloseRootCause(e.target.value)}
                  placeholder="Root cause analysis (min 10 chars)"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                />
                <input
                  type="text"
                  value={closeVerify}
                  onChange={(e) => setCloseVerify(e.target.value)}
                  placeholder="Final verification result"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                />
                <button
                  type="button"
                  onClick={() =>
                    runAction(
                      () =>
                        apiFetch(`/api/incidents/${incidentId}/close`, {
                          method: 'POST',
                          body: JSON.stringify({ summary: closeSummary, rootCause: closeRootCause, verificationResult: closeVerify }),
                        }),
                      'Incident formally closed.'
                    )
                  }
                  className="rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-4 py-2 text-xs font-medium"
                >
                  Close Incident (CISO Step-Up)
                </button>
              </div>
            )}

            {isCiso && incident.status === 'closed' && (
              <div className="space-y-2 pt-2 border-t border-slate-200 dark:border-slate-800">
                <input
                  type="text"
                  value={reopenReason}
                  onChange={(e) => setReopenReason(e.target.value)}
                  placeholder="Reason to reopen closed incident"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                />
                <button
                  type="button"
                  onClick={() =>
                    runAction(
                      () =>
                        apiFetch(`/api/incidents/${incidentId}/reopen`, {
                          method: 'POST',
                          body: JSON.stringify({ reason: reopenReason }),
                        }),
                      'Incident reopened into Investigating.'
                    )
                  }
                  className="rounded-lg border border-amber-400 text-amber-800 dark:text-amber-300 px-4 py-2 text-xs font-medium"
                >
                  Reopen Closed Incident
                </button>
              </div>
            )}
          </div>

          <div className="space-y-5">
            {/* Post-Incident Review (FR-27) */}
            <div className="glass-surface rounded-2xl p-6 space-y-3">
              <h3 className="font-display text-sm font-semibold">Post-Incident Review (14-Day Critical/High)</h3>
              {incident.postIncidentReview ? (
                <div className="text-xs space-y-2">
                  <p className={incident.postIncidentReview.overdue ? 'text-rose-600 font-semibold' : 'text-slate-600 dark:text-slate-300'}>
                    Due: {formatPktDateTime(incident.postIncidentReview.dueAt)} {incident.postIncidentReview.overdue ? '(OVERDUE)' : ''}
                  </p>
                  {incident.postIncidentReview.completedAt ? (
                    <p className="text-slate-700 dark:text-slate-200">{incident.postIncidentReview.body}</p>
                  ) : (
                    isCiso && (
                      <div className="space-y-2">
                        <textarea
                          rows={3}
                          value={reviewBody}
                          onChange={(e) => setReviewBody(e.target.value)}
                          placeholder="Lessons learned, control improvements, and follow-up owners..."
                          className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                        />
                        <button
                          type="button"
                          onClick={() =>
                            runAction(
                              () =>
                                apiFetch(`/api/incidents/${incidentId}/review`, {
                                  method: 'POST',
                                  body: JSON.stringify({ body: reviewBody }),
                                }),
                              'Post-incident review recorded.'
                            )
                          }
                          className="rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 px-4 py-2 text-xs font-medium"
                        >
                          Complete Review
                        </button>
                      </div>
                    )
                  )}
                </div>
              ) : (
                <p className="text-xs text-slate-500">Post-incident review is scheduled automatically upon closing a Critical or High incident.</p>
              )}
            </div>

            {/* Legal Notification Decision (FR-30) */}
            <div className="glass-surface rounded-2xl p-6 space-y-3">
              <h3 className="font-display text-sm font-semibold">Legal &amp; Regulatory Referral Decision</h3>
              {incident.legalDecision && (
                <div className="text-xs rounded-xl border border-slate-200 dark:border-slate-800 p-3 space-y-1">
                  <p className="font-medium">
                    Notification required: {incident.legalDecision.notificationNeeded ? 'Yes' : 'No'} · Decided by {incident.legalDecision.decidedByName}
                  </p>
                  <p className="text-slate-600 dark:text-slate-300">{incident.legalDecision.note}</p>
                </div>
              )}
              {(isCiso || roles.includes('executive')) && (
                <div className="space-y-2 pt-1">
                  <label className="flex items-center gap-2 text-xs cursor-pointer">
                    <input type="checkbox" checked={legalNeeded} onChange={(e) => setLegalNeeded(e.target.checked)} />
                    <span>External regulatory or victim notification required</span>
                  </label>
                  <input
                    type="text"
                    value={legalNote}
                    onChange={(e) => setLegalNote(e.target.value)}
                    placeholder="Decision rationale (refer to applicable legal counsel guidance)"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                  />
                  <button
                    type="button"
                    onClick={() =>
                      runAction(
                        () =>
                          apiFetch(`/api/incidents/${incidentId}/legal-decision`, {
                            method: 'POST',
                            body: JSON.stringify({ notificationNeeded: legalNeeded, note: legalNote }),
                          }),
                        'Legal notification decision recorded.'
                      )
                    }
                    className="rounded-lg border border-slate-300 dark:border-slate-700 px-3.5 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    Record Decision
                  </button>
                </div>
              )}
            </div>

            {/* External Sharing Approval (FR-23) */}
            <div className="glass-surface rounded-2xl p-6 space-y-3">
              <h3 className="font-display text-sm font-semibold">External Sharing &amp; Partner Approvals</h3>
              {incident.sharingApprovals.length === 0 ? (
                <p className="text-xs text-slate-500">No external sharing approvals recorded for this incident.</p>
              ) : (
                <div className="space-y-2 text-xs">
                  {incident.sharingApprovals.map((sa) => (
                    <div key={sa.id} className="rounded-xl border border-slate-200 dark:border-slate-800 p-3 flex justify-between gap-2">
                      <div>
                        <span className="font-medium">{sa.sharingLevel}</span> · {sa.recipientLabel}
                        <div className="text-slate-500">Approved by {sa.approvedByName}</div>
                      </div>
                      <span className="font-mono text-slate-500 shrink-0">{formatPktDateTime(sa.createdAt)}</span>
                    </div>
                  ))}
                </div>
              )}
              {isCiso && (
                <div className="space-y-2 pt-1">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    <select
                      value={shareLevel}
                      onChange={(e) => setShareLevel(e.target.value as typeof shareLevel)}
                      aria-label="Sharing level"
                      className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
                    >
                      <option value="internal_restricted">Internal Restricted</option>
                      <option value="regulator_only">Regulator Only</option>
                      <option value="external_partner">External Partner</option>
                    </select>
                    <input
                      type="text"
                      value={shareRecipient}
                      onChange={(e) => setShareRecipient(e.target.value)}
                      placeholder="Recipient / authority label"
                      className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs"
                    />
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      runAction(
                        async () => {
                          await apiFetch(`/api/incidents/${incidentId}/sharing-approval`, {
                            method: 'POST',
                            body: JSON.stringify({ sharingLevel: shareLevel, recipientLabel: shareRecipient }),
                          });
                          setShareRecipient('');
                        },
                        'Sharing approval recorded.'
                      )
                    }
                    className="rounded-lg border border-slate-300 dark:border-slate-700 px-3.5 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    Approve Sharing Level (CISO Step-Up)
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
