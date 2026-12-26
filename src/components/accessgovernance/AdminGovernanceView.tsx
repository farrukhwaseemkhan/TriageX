import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Play,
  RefreshCw,
  ShieldAlert,
  Undo2,
} from 'lucide-react';
import { apiFetch } from '../../lib/api.ts';
import { ROLE_LABELS, type UserProfile } from '../../shared/types.ts';
import { InboxSkeleton } from '../StatePrimitives.tsx';
import {
  ADMIN_ACTION_LABELS,
  STATUS_DISPLAY,
  formatGovDate,
  type GovAdminAction,
  type GovRoleRequest,
  type GovernanceMeta,
} from './types.tsx';

interface TeamMemberRow {
  userId: string;
  userName?: string;
  teamId: string;
  teamName?: string;
  level: string;
  approvalId: string;
  assignedAt: string;
}

interface AdminQueuePayload {
  approvedRequests: GovRoleRequest[];
  adminActions: GovAdminAction[];
  teamMembers: TeamMemberRow[];
  recentGrants: Array<{
    id: string;
    userName?: string;
    role: string;
    teamName?: string | null;
    level?: string | null;
    executedAt: string;
    contentHash: string;
  }>;
}

type AdminTab = 'grants' | 'actions' | 'emergency' | 'teams';

export function AdminGovernanceView({
  user,
  onDataChanged,
}: {
  user: UserProfile;
  onDataChanged?: () => void;
}) {
  const [tab, setTab] = useState<AdminTab>('grants');
  const [meta, setMeta] = useState<GovernanceMeta | null>(null);
  const [data, setData] = useState<AdminQueuePayload | null>(null);
  const [users, setUsers] = useState<Array<{ id: string; fullName: string; email: string }>>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [sendBackReasons, setSendBackReasons] = useState<Record<string, string>>({});

  // Propose admin action form
  const [actionType, setActionType] = useState('verify_external_reporter');
  const [targetUserId, setTargetUserId] = useState('');
  const [targetKey, setTargetKey] = useState('');
  const [payloadText, setPayloadText] = useState('{"isVerifiedExternal": true}');
  const [actionReason, setActionReason] = useState('');

  // Emergency suspend form
  const [emTargetId, setEmTargetId] = useState('');
  const [emReason, setEmReason] = useState('');
  const [inviteHint, setInviteHint] = useState<string | null>(null);

  async function loadAll() {
    setLoading(true);
    setError(null);
    try {
      const [m, q, u] = await Promise.all([
        apiFetch<GovernanceMeta>('/api/governance/meta'),
        apiFetch<AdminQueuePayload>('/api/governance/admin/queues'),
        apiFetch<{ users: Array<{ id: string; fullName: string; email: string }> }>('/api/admin/users').catch(() => ({ users: [] })),
      ]);
      setMeta(m);
      setData(q);
      setUsers(u.users);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load governance queues.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadAll();
  }, []);

  async function executeGrant(req: GovRoleRequest) {
    const latestApproval = req.decisions?.find((d) =>
      ['approved', 'approved_alternative', 'exhausted_alternative'].includes(d.decision)
    );
    if (!latestApproval) {
      setError('No valid CISO approval decision found.');
      return;
    }
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`/api/governance/admin/requests/${req.id}/execute`, {
        method: 'POST',
        body: JSON.stringify({
          approvalId: latestApproval.id,
          role: latestApproval.approvedRole ?? latestApproval.alternativeRole,
          teamId: latestApproval.approvedTeamId,
          level: latestApproval.approvedLevel,
        }),
      });
      setNotice('Approved role grant executed and consumed. Sessions refreshed and notifications sent.');
      await loadAll();
      onDataChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Grant execution failed.');
    }
  }

  async function sendBack(reqId: string) {
    const r = (sendBackReasons[reqId] ?? '').trim();
    if (r.length < 20) {
      setError('Provide at least 20 characters explaining why this approval is sent back to the CISO.');
      return;
    }
    setError(null);
    try {
      await apiFetch(`/api/governance/admin/requests/${reqId}/send-back`, {
        method: 'POST',
        body: JSON.stringify({ reason: r }),
      });
      setNotice('Approval returned to the CISO.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not send back.');
    }
  }

  async function proposeAction(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    let parsedPayload: Record<string, unknown>;
    try {
      parsedPayload = JSON.parse(payloadText || '{}');
    } catch {
      setError('Action payload must be valid JSON.');
      return;
    }
    try {
      await apiFetch('/api/governance/admin/actions', {
        method: 'POST',
        body: JSON.stringify({
          actionType,
          targetUserId: targetUserId || null,
          targetKey: targetKey.trim() || null,
          payload: parsedPayload,
          reason: actionReason.trim(),
        }),
      });
      setActionReason('');
      setNotice('Admin action submitted to CISO for hash-bound dual-control approval.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not propose admin action.');
    }
  }

  async function executeAdminAction(act: GovAdminAction) {
    const approval = act.approvals?.find((a) => a.decision === 'approved');
    if (!approval) {
      setError('No CISO approval found for this action.');
      return;
    }
    setError(null);
    setNotice(null);
    setInviteHint(null);
    try {
      const res = await apiFetch<{ outcome: string; invitation?: { id: string; expiresAt: string } | null }>(
        `/api/governance/admin/actions/${act.id}/execute`,
        {
          method: 'POST',
          body: JSON.stringify({ approvalId: approval.id }),
        }
      );
      setNotice(`Executed: ${res.outcome}`);
      if (res.invitation) {
        setInviteHint(`Activation invite ${res.invitation.id} dispatched to user email (expires ${formatGovDate(res.invitation.expiresAt)}). Administrators never view the secret token or password.`);
      }
      await loadAll();
      onDataChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not execute admin action.');
    }
  }

  async function triggerEmergencySuspend(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await apiFetch('/api/governance/admin/emergency-suspend', {
        method: 'POST',
        body: JSON.stringify({ targetUserId: emTargetId, reason: emReason.trim() }),
      });
      setEmReason('');
      setNotice('Emergency suspension executed immediately (reversible). CISO notified for 24-hour review.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Emergency suspension failed.');
    }
  }

  async function runReminders() {
    setError(null);
    try {
      const res = await apiFetch<{ reminded: number; escalated: number; expired: number; emergencyOverdue: number }>(
        '/api/governance/reminders/run',
        { method: 'POST' }
      );
      setNotice(
        `Scheduler tick: ${res.reminded} reminded, ${res.escalated} escalated, ${res.expired} expired, ${res.emergencyOverdue} overdue emergency reviews.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scheduler run failed.');
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-semibold tracking-tight">Access Governance Execution</h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Execute exact CISO-approved role grants and hash-bound administrative actions. You cannot widen grants or view/set user passwords.
          </p>
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => void runReminders()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <Clock className="w-3.5 h-3.5" /> Run Reminders
          </button>
          <button
            type="button"
            onClick={() => void loadAll()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        </div>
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
      {inviteHint && (
        <div className="rounded-xl border border-blue-300 dark:border-blue-800 bg-blue-50 dark:bg-blue-950/40 p-3.5 text-xs space-y-1">
          <p className="font-semibold text-blue-900 dark:text-blue-200">Single-use 24-hour activation invitation sent</p>
          <p className="text-blue-800 dark:text-blue-300">{inviteHint}</p>
        </div>
      )}

      <div className="flex flex-wrap gap-2 border-b border-slate-200 dark:border-slate-800 pb-2">
        {[
          { id: 'grants' as AdminTab, label: `Approved Requests (${data?.approvedRequests.length ?? 0})` },
          { id: 'actions' as AdminTab, label: `Admin Approvals (${data?.adminActions.length ?? 0})` },
          { id: 'emergency' as AdminTab, label: 'Emergency Suspend' },
          { id: 'teams' as AdminTab, label: `Teams & Severity Policy (${data?.teamMembers.length ?? 0})` },
        ].map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTab(t.id)}
            className={`px-3.5 py-2 rounded-lg text-xs font-medium ${
              tab === t.id ? 'bg-blue-700 text-white' : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {loading || !data ? (
        <InboxSkeleton label="Loading execution queues" />
      ) : tab === 'grants' ? (
        <div className="space-y-4">
          {data.approvedRequests.length === 0 ? (
            <div className="glass-surface rounded-2xl p-8 text-center text-sm text-slate-500">No approved role grants awaiting execution.</div>
          ) : (
            data.approvedRequests.map((req) => {
              const ap = req.decisions?.find((d) => ['approved', 'approved_alternative', 'exhausted_alternative'].includes(d.decision));
              const isSelfOrApprover = req.requesterId === user.id || ap?.deciderId === user.id;
              return (
                <div key={req.id} className="glass-surface rounded-2xl p-5 space-y-3 text-xs">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <p className="font-semibold text-sm">{req.requesterName ?? req.requesterId}</p>
                      <p className="text-slate-500">
                        Approved role: <strong className="text-emerald-700 dark:text-emerald-400">
                          {ap?.approvedRole ? ROLE_LABELS[ap.approvedRole] : '—'}
                          {ap?.approvedLevel ? ` (${ap.approvedLevel})` : ''}
                        </strong> · Approved by {ap?.deciderName ?? 'CISO'} · Expires {formatGovDate(ap?.expiresAt)}
                      </p>
                    </div>
                    <span className={`px-2 py-0.5 rounded border font-medium ${STATUS_DISPLAY[req.status]?.tone ?? ''}`}>
                      {STATUS_DISPLAY[req.status]?.label ?? req.status}
                    </span>
                  </div>
                  {ap && <p className="font-mono text-[10px] text-slate-500 break-all">Content Hash: {ap.contentHash}</p>}
                  {req.status === 'approved' && !isSelfOrApprover && user.roles.includes('system_admin') && (
                    <div className="flex flex-wrap items-center gap-2 pt-2">
                      <button
                        type="button"
                        onClick={() => void executeGrant(req)}
                        className="px-3.5 py-1.5 rounded-lg bg-emerald-700 text-white font-medium hover:bg-emerald-800 inline-flex items-center gap-1.5"
                      >
                        <Play className="w-3.5 h-3.5" /> Execute exact grant
                      </button>
                      <input
                        type="text"
                        value={sendBackReasons[req.id] ?? ''}
                        onChange={(e) => setSendBackReasons((p) => ({ ...p, [req.id]: e.target.value }))}
                        placeholder="Reason to send back (≥20 chars)…"
                        className="flex-1 min-w-52 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5"
                      />
                      <button
                        type="button"
                        onClick={() => void sendBack(req.id)}
                        className="px-3 py-1.5 rounded-lg border border-amber-300 dark:border-amber-800 text-amber-800 dark:text-amber-300 font-medium inline-flex items-center gap-1"
                      >
                        <Undo2 className="w-3.5 h-3.5" /> Send back
                      </button>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      ) : tab === 'actions' ? (
        <div className="space-y-6">
          <form onSubmit={proposeAction} className="glass-surface rounded-2xl p-5 space-y-4 text-xs">
            <h2 className="text-sm font-semibold">Propose Sensitive Admin Action (Requires CISO Approval)</h2>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <label className="block space-y-1">
                <span className="font-medium">Action Type</span>
                <select
                  value={actionType}
                  onChange={(e) => {
                    const v = e.target.value;
                    setActionType(v);
                    const defaults: Record<string, string> = {
                      create_account: '{"email":"new.user@indusgrid-demo.example","fullName":"New User","department":"Operations","role":"employee"}',
                      issue_credentials: '{"purpose":"reissue"}',
                      set_account_enabled: '{"isActive":false}',
                      change_role_team: '{"role":"employee"}',
                      verify_external_reporter: '{"isVerifiedExternal":true}',
                      change_policy: '{"key":"maintenance_read_only","value":false}',
                      toggle_connector: '{"enabled":true}',
                      rotate_connector_secret: '{"connector":"siem"}',
                    };
                    if (defaults[v]) setPayloadText(defaults[v]);
                  }}
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2"
                >
                  {Object.entries(ADMIN_ACTION_LABELS)
                    .filter(([k]) => k !== 'emergency_suspend')
                    .map(([k, label]) => <option key={k} value={k}>{label}</option>)}
                </select>
              </label>
              <label className="block space-y-1">
                <span className="font-medium">Target User (optional)</span>
                <select
                  value={targetUserId}
                  onChange={(e) => setTargetUserId(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2"
                >
                  <option value="">None / N/A</option>
                  {users.map((u) => <option key={u.id} value={u.id}>{u.fullName} ({u.email})</option>)}
                </select>
              </label>
              <label className="block space-y-1">
                <span className="font-medium">Target Key (policy/connector)</span>
                <input
                  type="text"
                  value={targetKey}
                  onChange={(e) => setTargetKey(e.target.value)}
                  placeholder="e.g., siem or gov_cooling_off_days"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2"
                />
              </label>
            </div>
            <label className="block space-y-1">
              <span className="font-medium">Exact JSON Payload (hashed & locked on submit)</span>
              <textarea
                value={payloadText}
                onChange={(e) => setPayloadText(e.target.value)}
                rows={3}
                className="w-full font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2"
              />
            </label>
            <label className="block space-y-1">
              <span className="font-medium">Reason (minimum 10 characters)</span>
              <input
                type="text"
                value={actionReason}
                onChange={(e) => setActionReason(e.target.value)}
                required
                minLength={10}
                placeholder="Document why this privileged change is needed…"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2"
              />
            </label>
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-blue-700 text-white font-medium hover:bg-blue-800"
            >
              Submit for CISO Approval
            </button>
          </form>

          <div className="space-y-3">
            {data.adminActions.map((act) => (
              <div key={act.id} className="glass-surface rounded-xl p-4 text-xs space-y-2">
                <div className="flex flex-wrap justify-between gap-2">
                  <span className="font-semibold text-sm">{ADMIN_ACTION_LABELS[act.actionType] ?? act.actionType}</span>
                  <span className={`px-2 py-0.5 rounded border font-medium ${STATUS_DISPLAY[act.status]?.tone ?? ''}`}>
                    {STATUS_DISPLAY[act.status]?.label ?? act.status}
                  </span>
                </div>
                <p className="text-slate-600 dark:text-slate-400">{act.reason}</p>
                <p className="font-mono text-[10px] text-slate-500 break-all">Hash: {act.payloadHash}</p>
                {act.status === 'approved' && user.roles.includes('system_admin') && (
                  <button
                    type="button"
                    onClick={() => void executeAdminAction(act)}
                    className="px-3 py-1.5 rounded-lg bg-emerald-700 text-white font-medium hover:bg-emerald-800 inline-flex items-center gap-1"
                  >
                    <Play className="w-3.5 h-3.5" /> Execute approved action
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
      ) : tab === 'emergency' ? (
        <form onSubmit={triggerEmergencySuspend} className="glass-surface rounded-2xl p-6 space-y-4 text-xs">
          <div className="flex items-start gap-2.5 text-rose-700 dark:text-rose-300">
            <ShieldAlert className="w-5 h-5 shrink-0 mt-0.5" />
            <div>
              <h2 className="text-base font-semibold">Emergency Account Suspension (Exception Path)</h2>
              <p className="text-slate-600 dark:text-slate-400 mt-0.5">
                Suspend only (never delete or change roles). Reversible immediately, notifies the CISO at once, and requires CISO review within 24 hours.
                {meta && !meta.policies.emergencySuspendEnabled && (
                  <strong className="text-rose-600 block mt-1">Currently DISABLED by policy setting.</strong>
                )}
              </p>
            </div>
          </div>
          <label className="block space-y-1">
            <span className="font-medium">Account to suspend</span>
            <select
              value={emTargetId}
              onChange={(e) => setEmTargetId(e.target.value)}
              required
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
            >
              <option value="">Select user…</option>
              {users.filter((u) => u.id !== user.id).map((u) => (
                <option key={u.id} value={u.id}>{u.fullName} ({u.email})</option>
              ))}
            </select>
          </label>
          <label className="block space-y-1">
            <span className="font-medium">Compromise rationale (min 20 chars)</span>
            <textarea
              value={emReason}
              onChange={(e) => setEmReason(e.target.value)}
              required
              minLength={20}
              rows={3}
              placeholder="Describe the suspected compromise evidence triggering immediate suspension…"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
            />
          </label>
          <button
            type="submit"
            disabled={!meta?.policies.emergencySuspendEnabled || !emTargetId || emReason.trim().length < 20}
            className="px-4 py-2 rounded-lg bg-rose-700 text-white font-medium hover:bg-rose-800 disabled:opacity-50"
          >
            Suspend Account Immediately
          </button>
        </form>
      ) : (
        <div className="space-y-4">
          {meta && (
            <div className="glass-surface rounded-2xl p-5 space-y-2 text-xs">
              <h2 className="text-sm font-semibold">Incident Severity Assignment Policy</h2>
              {meta.severityLevelPolicy.map((p) => (
                <p key={p.level} className="capitalize">
                  <strong>{p.level}</strong> responders may handle: <span className="text-slate-600 dark:text-slate-300">{p.allowedSeverities.join(', ')}</span>
                </p>
              ))}
            </div>
          )}
          <div className="glass-surface rounded-2xl p-5 space-y-3 text-xs">
            <h2 className="text-sm font-semibold">Enrolled Team Members</h2>
            {data.teamMembers.length === 0 ? (
              <p className="text-slate-500">No team enrollments recorded yet.</p>
            ) : (
              <table className="w-full text-left">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <th className="py-2 pr-3 font-medium">Responder</th>
                    <th className="py-2 pr-3 font-medium">Team</th>
                    <th className="py-2 pr-3 font-medium">Level</th>
                    <th className="py-2 font-medium">Approval Ref</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {data.teamMembers.map((tm) => (
                    <tr key={`${tm.userId}-${tm.teamId}`}>
                      <td className="py-2.5 pr-3 font-medium">{tm.userName ?? tm.userId}</td>
                      <td className="py-2.5 pr-3">{tm.teamName ?? tm.teamId}</td>
                      <td className="py-2.5 pr-3 capitalize">{tm.level}</td>
                      <td className="py-2.5 font-mono text-[10px] text-slate-500">{tm.approvalId.slice(0, 12)}…</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
