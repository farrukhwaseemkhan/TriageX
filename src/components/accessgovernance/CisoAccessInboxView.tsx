import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FileText,
  Paperclip,
  RefreshCw,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { apiFetch, ApiError } from '../../lib/api.ts';
import { ROLE_LABELS, type RoleName, type UserProfile } from '../../shared/types.ts';
import { InboxSkeleton } from '../StatePrimitives.tsx';
import {
  ADMIN_ACTION_LABELS,
  PrintableDecisionModal,
  STATUS_DISPLAY,
  accountAgeDays,
  fileToBase64,
  formatGovDate,
  type GovAdminAction,
  type GovRoleRequest,
  type GovernanceMeta,
  type PrintableDecisionPayload,
  type TeamLevel,
} from './types.tsx';

type InboxTab = 'roles' | 'admin_actions' | 'emergency';

export function CisoAccessInboxView({
  user,
  onRequireStepUp,
  onDataChanged,
}: {
  user: UserProfile;
  onRequireStepUp: (retryFn: () => void) => void;
  onDataChanged?: () => void;
}) {
  const [tab, setTab] = useState<InboxTab>('roles');
  const [meta, setMeta] = useState<GovernanceMeta | null>(null);
  const [roleRequests, setRoleRequests] = useState<GovRoleRequest[]>([]);
  const [adminActions, setAdminActions] = useState<GovAdminAction[]>([]);
  const [statusFilter, setStatusFilter] = useState('all');
  const [riskOnly, setRiskOnly] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [selectedReq, setSelectedReq] = useState<GovRoleRequest | null>(null);
  const [decisionMode, setDecisionMode] = useState<'approved' | 'rejected' | 'approved_alternative' | 'exhausted_alternative' | 'exhausted_no_change'>('approved');
  const [reason, setReason] = useState('');
  const [altRole, setAltRole] = useState<RoleName>('employee');
  const [altTeamId, setAltTeamId] = useState('');
  const [altLevel, setAltLevel] = useState<TeamLevel>('junior');
  const [approvalDocId, setApprovalDocId] = useState<string | null>(null);
  const [printable, setPrintable] = useState<PrintableDecisionPayload | null>(null);

  async function loadInbox() {
    setLoading(true);
    setError(null);
    try {
      const [m, inbox] = await Promise.all([
        apiFetch<GovernanceMeta>('/api/governance/meta'),
        apiFetch<{ roleRequests: GovRoleRequest[]; adminActions: GovAdminAction[] }>('/api/governance/ciso/inbox'),
      ]);
      setMeta(m);
      setRoleRequests(inbox.roleRequests);
      setAdminActions(inbox.adminActions);
      if (m.teams.length > 0 && !altTeamId) setAltTeamId(m.teams[0].id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load Access Requests inbox.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadInbox();
  }, []);

  async function handleUploadSignedDoc(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setError(null);
    try {
      const contentBase64 = await fileToBase64(file);
      const res = await apiFetch<{ id: string }>('/api/governance/attachments', {
        method: 'POST',
        body: JSON.stringify({
          purpose: 'signed_approval_doc',
          originalName: file.name,
          mimeType: file.type,
          contentBase64,
        }),
      });
      setApprovalDocId(res.id);
      setNotice('Optional approval document attached.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not attach document.');
    }
  }

  async function submitRoleDecision() {
    if (!selectedReq) return;
    setError(null);
    setNotice(null);
    const isExhausted = decisionMode === 'exhausted_alternative' || decisionMode === 'exhausted_no_change';
    const url = isExhausted
      ? `/api/governance/ciso/requests/${selectedReq.id}/exhausted-decide`
      : `/api/governance/ciso/requests/${selectedReq.id}/decide`;
    const body = isExhausted
      ? {
          decision: decisionMode,
          reason: reason.trim(),
          ...(decisionMode === 'exhausted_alternative'
            ? {
                alternativeRole: altRole,
                approvedTeamId: altRole === 'incident_response' ? altTeamId : null,
                approvedLevel: altRole === 'incident_response' ? altLevel : null,
              }
            : {}),
        }
      : {
          decision: decisionMode,
          reason: reason.trim(),
          ...(decisionMode === 'approved_alternative'
            ? {
                alternativeRole: altRole,
                approvedTeamId: altRole === 'incident_response' ? altTeamId : null,
                approvedLevel: altRole === 'incident_response' ? altLevel : null,
              }
            : {}),
          approvalDocAttachmentId: approvalDocId,
        };
    try {
      await apiFetch(url, { method: 'POST', body: JSON.stringify(body) });
      setNotice(`Decision recorded for ${selectedReq.requesterName ?? 'requester'}.`);
      setSelectedReq(null);
      setReason('');
      setApprovalDocId(null);
      await loadInbox();
      onDataChanged?.();
    } catch (err) {
      if (err instanceof ApiError && (err.code === 'STEP_UP_REQUIRED' || err.status === 401 || err.status === 403 && err.message.toLowerCase().includes('step-up'))) {
        onRequireStepUp(() => void submitRoleDecision());
        return;
      }
      setError(err instanceof Error ? err.message : 'Decision failed.');
    }
  }

  async function decideAdminAction(id: string, decision: 'approved' | 'denied') {
    const promptReason = reason.trim();
    if (promptReason.length < 20) {
      setError('Enter a documented reason (at least 20 characters) in the decision reason box before acting.');
      return;
    }
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`/api/governance/ciso/admin-actions/${id}/decide`, {
        method: 'POST',
        body: JSON.stringify({ decision, reason: promptReason }),
      });
      setNotice(`Admin action ${decision}.`);
      setReason('');
      await loadInbox();
      onDataChanged?.();
    } catch (err) {
      if (err instanceof ApiError && (err.code === 'STEP_UP_REQUIRED' || err.message.toLowerCase().includes('step-up'))) {
        onRequireStepUp(() => void decideAdminAction(id, decision));
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to decide admin action.');
    }
  }

  async function reviewEmergency(id: string, decision: 'confirmed_exception' | 'restored_exception') {
    const reviewReason = reason.trim();
    if (reviewReason.length < 20) {
      setError('Provide at least 20 characters explaining your emergency suspension review.');
      return;
    }
    setError(null);
    try {
      await apiFetch(`/api/governance/ciso/emergency/${id}/review`, {
        method: 'POST',
        body: JSON.stringify({ decision, reason: reviewReason }),
      });
      setNotice(decision === 'restored_exception' ? 'Account restored and exception closed.' : 'Emergency suspension confirmed.');
      setReason('');
      await loadInbox();
      onDataChanged?.();
    } catch (err) {
      if (err instanceof ApiError && (err.code === 'STEP_UP_REQUIRED' || err.message.toLowerCase().includes('step-up'))) {
        onRequireStepUp(() => void reviewEmergency(id, decision));
        return;
      }
      setError(err instanceof Error ? err.message : 'Could not record emergency review.');
    }
  }

  async function openPrintable(id: string) {
    try {
      const rec = await apiFetch<PrintableDecisionPayload>(`/api/governance/requests/${id}/printable`);
      setPrintable(rec);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not open printable record.');
    }
  }

  const filteredRoles = roleRequests.filter((r) => {
    if (statusFilter !== 'all' && r.status !== statusFilter) return false;
    if (riskOnly && r.riskFlags.length === 0) return false;
    return true;
  });
  const regularActions = adminActions.filter((a) => !a.isEmergencyException);
  const emergencyActions = adminActions.filter((a) => a.isEmergencyException);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-semibold tracking-tight">Access Requests Inbox</h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Dual-control approval desk for {user.roles.includes('security_manager') ? 'Security Manager / CISO' : 'Executive escalation'}. Every decision requires recent step-up verification.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadInbox()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Refresh
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-300 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/50 p-3.5 text-sm text-rose-800 dark:text-rose-200 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}
      {notice && (
        <div className="rounded-xl border border-emerald-300 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/50 p-3.5 text-sm text-emerald-800 dark:text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{notice}</span>
        </div>
      )}

      {/* Tabs */}
      <div className="flex flex-wrap gap-2 border-b border-slate-200 dark:border-slate-800 pb-2">
        {[
          { id: 'roles' as InboxTab, label: `Role Requests (${roleRequests.length})` },
          { id: 'admin_actions' as InboxTab, label: `Admin Action Approvals (${regularActions.length})` },
          { id: 'emergency' as InboxTab, label: `Emergency Reviews (${emergencyActions.filter((e) => e.status === 'emergency_pending_review').length})` },
        ].map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTab(t.id)}
            className={`px-3.5 py-2 rounded-lg text-xs font-medium transition-colors ${
              tab === t.id
                ? 'bg-blue-700 text-white'
                : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {loading ? (
        <InboxSkeleton label="Loading access requests inbox" />
      ) : tab === 'roles' ? (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5"
            >
              <option value="all">All statuses</option>
              <option value="with_ciso">With CISO</option>
              <option value="sent_back">Sent back</option>
              <option value="exhausted">Exhausted</option>
              <option value="approved">Approved</option>
              <option value="completed">Completed</option>
              <option value="rejected">Rejected</option>
            </select>
            <label className="inline-flex items-center gap-1.5 cursor-pointer text-slate-700 dark:text-slate-300">
              <input type="checkbox" checked={riskOnly} onChange={(e) => setRiskOnly(e.target.checked)} />
              <span>Risk-flagged only</span>
            </label>
          </div>

          {filteredRoles.length === 0 ? (
            <div className="glass-surface rounded-2xl p-8 text-center text-sm text-slate-500">
              No role requests match the selected filter.
            </div>
          ) : (
            <div className="space-y-3">
              {filteredRoles.map((req) => {
                const canDecide = req.status === 'with_ciso' || req.status === 'sent_back' || req.status === 'exhausted';
                return (
                  <div key={req.id} className="glass-surface rounded-2xl p-5 space-y-3">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <h3 className="font-semibold text-sm">{req.requesterName ?? req.requesterId}</h3>
                          <span className="text-xs text-slate-500">{req.requesterEmail}</span>
                          <span className={`px-2 py-0.5 rounded border text-[11px] font-medium ${STATUS_DISPLAY[req.status]?.tone ?? ''}`}>
                            {STATUS_DISPLAY[req.status]?.label ?? req.status}
                          </span>
                        </div>
                        <p className="text-xs text-slate-600 dark:text-slate-400">
                          Asking for <strong>{ROLE_LABELS[req.requestedRole]}</strong>
                          {req.requestedTeamName ? ` · ${req.requestedTeamName}` : ''}
                          {req.requestedLevel ? ` (${req.requestedLevel})` : ''} · Attempt{' '}
                          <span className="tabular-nums font-medium">{req.attemptNumber}/3</span> · Account age:{' '}
                          <span className="tabular-nums">{accountAgeDays(req.requesterCreatedAt)}</span> · Email verified:{' '}
                          <strong>{req.requesterEmailVerified ? 'Yes' : 'No'}</strong>
                        </p>
                      </div>
                      <div className="flex flex-wrap gap-2">
                        <button
                          type="button"
                          onClick={() => void openPrintable(req.id)}
                          className="px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium inline-flex items-center gap-1 hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          <FileText className="w-3.5 h-3.5" /> Record
                        </button>
                        {canDecide && req.requesterId !== user.id && (
                          <button
                            type="button"
                            onClick={() => {
                              setSelectedReq(req);
                              setDecisionMode(req.status === 'exhausted' ? 'exhausted_alternative' : 'approved');
                              setReason('');
                              setApprovalDocId(null);
                            }}
                            className="px-3 py-1.5 rounded-lg bg-blue-700 text-white text-xs font-medium hover:bg-blue-800"
                          >
                            {req.status === 'exhausted' ? 'Decide exhausted chain' : 'Review & Decide'}
                          </button>
                        )}
                      </div>
                    </div>

                    {req.riskFlags.length > 0 && (
                      <div className="flex flex-wrap items-center gap-2 text-xs text-amber-800 dark:text-amber-300">
                        <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                        <span className="font-medium">Risk flags:</span>
                        <span>{req.riskFlags.map((f) => f.replace(/_/g, ' ')).join(', ')}</span>
                      </div>
                    )}

                    <p className="text-xs text-slate-700 dark:text-slate-300 bg-slate-50 dark:bg-slate-800/50 rounded-lg p-3 whitespace-pre-wrap">
                      {req.justification}
                    </p>

                    {req.previousRejectionResponse && (
                      <p className="text-xs text-blue-900 dark:text-blue-200 border-l-2 border-blue-500 pl-3">
                        <strong>Response to prior rejection:</strong> {req.previousRejectionResponse}
                      </p>
                    )}

                    {req.earlierChainAttempts && req.earlierChainAttempts.length > 0 && (
                      <div className="text-xs text-slate-500 space-y-1">
                        <p className="font-medium text-slate-700 dark:text-slate-300">Earlier attempts in chain:</p>
                        {req.earlierChainAttempts.map((prev) => (
                          <p key={prev.id}>
                            Attempt {prev.attemptNumber} ({prev.status}):{' '}
                            {prev.decisions.map((d) => `${d.decision} — ${d.reason}`).join(' | ') || 'No decision'}
                          </p>
                        ))}
                      </div>
                    )}

                    {req.attachments && req.attachments.length > 0 && (
                      <div className="flex flex-wrap gap-3 text-xs">
                        {req.attachments.map((att) => (
                          <a
                            key={att.id}
                            href={`/api/governance/attachments/${att.id}`}
                            className="inline-flex items-center gap-1 text-blue-700 dark:text-blue-400 hover:underline"
                          >
                            <Paperclip className="w-3 h-3" /> {att.originalName}
                          </a>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      ) : tab === 'admin_actions' ? (
        <div className="space-y-4">
          <div className="glass-surface rounded-xl p-4 space-y-2 text-xs">
            <label className="font-medium text-slate-700 dark:text-slate-300">Decision reason (required ≥20 characters before Approve / Deny)</label>
            <textarea
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              rows={2}
              placeholder="Document the security rationale for approving or denying this administrator action…"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
            />
          </div>
          {regularActions.length === 0 ? (
            <div className="glass-surface rounded-2xl p-8 text-center text-sm text-slate-500">No admin action requests queued.</div>
          ) : (
            regularActions.map((act) => (
              <div key={act.id} className="glass-surface rounded-2xl p-5 space-y-2.5 text-xs">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <p className="font-semibold text-sm text-slate-900 dark:text-slate-100">
                      {ADMIN_ACTION_LABELS[act.actionType] ?? act.actionType}
                    </p>
                    <p className="text-slate-500">
                      Requested by {act.requesterName ?? act.requesterId} · Target: {act.targetUserName ?? act.targetKey ?? '—'} ·{' '}
                      <span className="tabular-nums">{formatGovDate(act.createdAt)}</span>
                    </p>
                  </div>
                  <span className={`px-2 py-0.5 rounded border font-medium ${STATUS_DISPLAY[act.status]?.tone ?? ''}`}>
                    {STATUS_DISPLAY[act.status]?.label ?? act.status}
                  </span>
                </div>
                <p className="text-slate-700 dark:text-slate-300">{act.reason}</p>
                <pre className="p-2.5 rounded-lg bg-slate-50 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 text-[11px] overflow-x-auto">
                  {JSON.stringify(act.payload, null, 2)}
                </pre>
                <p className="font-mono text-[10px] text-slate-500 break-all">Payload hash: {act.payloadHash}</p>
                {act.status === 'pending_ciso' && act.requesterId !== user.id && (
                  <div className="flex gap-2 pt-1">
                    <button
                      type="button"
                      onClick={() => void decideAdminAction(act.id, 'approved')}
                      className="px-3 py-1.5 rounded-lg bg-emerald-700 text-white font-medium hover:bg-emerald-800 inline-flex items-center gap-1"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" /> Approve (hash-bound)
                    </button>
                    <button
                      type="button"
                      onClick={() => void decideAdminAction(act.id, 'denied')}
                      className="px-3 py-1.5 rounded-lg border border-rose-300 dark:border-rose-800 text-rose-700 dark:text-rose-300 font-medium hover:bg-rose-50 dark:hover:bg-rose-950/50 inline-flex items-center gap-1"
                    >
                      <XCircle className="w-3.5 h-3.5" /> Deny
                    </button>
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      ) : (
        <div className="space-y-4">
          <div className="glass-surface rounded-xl p-4 space-y-2 text-xs">
            <label className="font-medium text-slate-700 dark:text-slate-300">24-hour exception review reason (min 20 chars)</label>
            <textarea
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              rows={2}
              placeholder="Document review findings for the emergency account suspension…"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
            />
          </div>
          {emergencyActions.length === 0 ? (
            <div className="glass-surface rounded-2xl p-8 text-center text-sm text-slate-500">No emergency suspensions recorded.</div>
          ) : (
            emergencyActions.map((em) => (
              <div key={em.id} className="glass-surface rounded-2xl p-5 space-y-2 text-xs border-l-4 border-rose-600">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="font-semibold text-sm">Emergency Suspension · {em.targetUserName ?? em.targetUserId}</p>
                  <span className={`px-2 py-0.5 rounded border font-medium ${STATUS_DISPLAY[em.status]?.tone ?? ''}`}>
                    {STATUS_DISPLAY[em.status]?.label ?? em.status}
                  </span>
                </div>
                <p className="text-slate-700 dark:text-slate-300">{em.reason}</p>
                <p className="text-slate-500 tabular-nums">
                  Triggered by {em.requesterName ?? em.requesterId} · Review due: {formatGovDate(em.reviewDueAt)}
                </p>
                {em.status === 'emergency_pending_review' && (
                  <div className="flex gap-2 pt-2">
                    <button
                      type="button"
                      onClick={() => void reviewEmergency(em.id, 'confirmed_exception')}
                      className="px-3 py-1.5 rounded-lg bg-slate-800 dark:bg-slate-200 text-white dark:text-slate-900 font-medium"
                    >
                      Confirm Suspension
                    </button>
                    <button
                      type="button"
                      onClick={() => void reviewEmergency(em.id, 'restored_exception')}
                      className="px-3 py-1.5 rounded-lg bg-emerald-700 text-white font-medium"
                    >
                      Restore Account
                    </button>
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      )}

      {/* Decision Modal */}
      {selectedReq && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 overflow-y-auto">
          <div className="w-full max-w-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-2xl p-6 space-y-4 shadow-2xl">
            <h2 className="text-lg font-semibold">
              {selectedReq.status === 'exhausted' ? 'Exhausted Chain Decision' : 'Record CISO Decision'}
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Requester: <strong>{selectedReq.requesterName}</strong> · Requested: <strong>{ROLE_LABELS[selectedReq.requestedRole]}</strong>
            </p>

            <div className="space-y-1.5 text-xs">
              <label className="font-medium">Decision</label>
              <select
                value={decisionMode}
                onChange={(e) => setDecisionMode(e.target.value as typeof decisionMode)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
              >
                {selectedReq.status === 'exhausted' ? (
                  <>
                    <option value="exhausted_alternative">Offer alternative internal role</option>
                    <option value="exhausted_no_change">Leave role unchanged</option>
                  </>
                ) : (
                  <>
                    <option value="approved">Approve requested role</option>
                    <option value="approved_alternative">Approve a different role</option>
                    <option value="rejected">Reject (reason ≥20 chars mandatory)</option>
                  </>
                )}
              </select>
            </div>

            {(decisionMode === 'approved_alternative' || decisionMode === 'exhausted_alternative') && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <label className="block space-y-1">
                  <span className="font-medium">Alternative role</span>
                  <select
                    value={altRole}
                    onChange={(e) => setAltRole(e.target.value as RoleName)}
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2"
                  >
                    <option value="employee">Employee / End User</option>
                    <option value="external_reporter">External Reporter</option>
                    <option value="incident_response">Incident Response Team</option>
                    <option value="security_analyst">Security Analyst</option>
                    <option value="auditor">Auditor</option>
                    <option value="it_admin">IT Administrator</option>
                    <option value="executive">Management / Executive</option>
                  </select>
                </label>
                {altRole === 'incident_response' && meta && (
                  <>
                    <label className="block space-y-1">
                      <span className="font-medium">Team</span>
                      <select
                        value={altTeamId}
                        onChange={(e) => setAltTeamId(e.target.value)}
                        className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2"
                      >
                        {meta.teams.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
                      </select>
                    </label>
                    <label className="block space-y-1">
                      <span className="font-medium">Level</span>
                      <select
                        value={altLevel}
                        onChange={(e) => setAltLevel(e.target.value as TeamLevel)}
                        className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2"
                      >
                        <option value="junior">Junior</option>
                        <option value="senior">Senior</option>
                      </select>
                    </label>
                  </>
                )}
              </div>
            )}

            <label className="block space-y-1.5 text-xs">
              <span className="font-medium">Recorded reason (minimum 20 characters)</span>
              <textarea
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                rows={4}
                required
                placeholder="Explain your approval, alternative grant, or rejection clearly…"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
              />
            </label>

            {meta?.policies.signedApprovalDocEnabled && (
              <label className="inline-flex items-center gap-2 text-xs text-blue-700 dark:text-blue-400 cursor-pointer">
                <Paperclip className="w-3.5 h-3.5" />
                <span>{approvalDocId ? 'Approval document attached' : 'Attach optional signed approval document'}</span>
                <input type="file" className="hidden" onChange={handleUploadSignedDoc} />
              </label>
            )}

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-200 dark:border-slate-800">
              <button
                type="button"
                onClick={() => setSelectedReq(null)}
                className="px-4 py-2 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={reason.trim().length < 20}
                onClick={() => void submitRoleDecision()}
                className="px-4 py-2 rounded-lg bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-50"
              >
                Confirm Decision (Step-up verified)
              </button>
            </div>
          </div>
        </div>
      )}

      <PrintableDecisionModal record={printable} onClose={() => setPrintable(null)} />
    </div>
  );
}
