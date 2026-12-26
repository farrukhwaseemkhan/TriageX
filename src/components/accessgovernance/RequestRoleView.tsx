import React, { useEffect, useState } from 'react';
import { motion } from 'motion/react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  FileText,
  Paperclip,
  Send,
  ShieldAlert,
  Trash2,
  XCircle,
} from 'lucide-react';
import { apiFetch } from '../../lib/api.ts';
import { ROLE_LABELS, type UserProfile } from '../../shared/types.ts';
import { FormCardSkeleton } from '../StatePrimitives.tsx';
import {
  PrintableDecisionModal,
  REQUESTABLE_ROLE_OPTIONS,
  STATUS_DISPLAY,
  fileToBase64,
  formatGovDate,
  type CoolingOffRow,
  type GovAttachment,
  type GovRoleRequest,
  type GovernanceMeta,
  type PrintableDecisionPayload,
  type RequestableRole,
  type TeamLevel,
} from './types.tsx';

const STEP_LABELS = ['Submitted', 'With the CISO', 'Approved', 'Being set up', 'Done'];

function stepIndexForStatus(status: string): number {
  switch (status) {
    case 'submitted': return 0;
    case 'with_ciso':
    case 'sent_back': return 1;
    case 'approved': return 2;
    case 'executing': return 3;
    case 'completed': return 4;
    default: return -1;
  }
}

export function RequestRoleView({
  user,
  onRefreshUser,
}: {
  user: UserProfile;
  onRefreshUser?: () => void;
}) {
  const [meta, setMeta] = useState<GovernanceMeta | null>(null);
  const [requests, setRequests] = useState<GovRoleRequest[]>([]);
  const [coolingOff, setCoolingOff] = useState<CoolingOffRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [selectedRole, setSelectedRole] = useState<RequestableRole>('security_analyst');
  const [teamId, setTeamId] = useState('');
  const [level, setLevel] = useState<TeamLevel>('junior');
  const [supervisor, setSupervisor] = useState('');
  const [department, setDepartment] = useState(user.department || '');
  const [justification, setJustification] = useState('');
  const [previousRejectionResponse, setPreviousRejectionResponse] = useState('');
  const [uploadedAttachments, setUploadedAttachments] = useState<GovAttachment[]>([]);
  const [uploading, setUploading] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const [printable, setPrintable] = useState<PrintableDecisionPayload | null>(null);

  async function loadAll() {
    setLoading(true);
    setError(null);
    try {
      const [m, mine] = await Promise.all([
        apiFetch<GovernanceMeta>('/api/governance/meta'),
        apiFetch<{ requests: GovRoleRequest[]; coolingOff: CoolingOffRow[] }>('/api/governance/requests/mine'),
      ]);
      setMeta(m);
      setRequests(mine.requests);
      setCoolingOff(mine.coolingOff);
      if (m.teams.length > 0 && !teamId) {
        setTeamId(m.teams[0].id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load role request workspace.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadAll();
  }, []);

  const openRequest = requests.find((r) =>
    ['submitted', 'with_ciso', 'approved', 'executing', 'sent_back'].includes(r.status)
  );
  const latestRequest = requests[0] ?? null;
  const canResubmitRejected =
    !openRequest &&
    latestRequest?.status === 'rejected' &&
    latestRequest.attemptNumber < 3;

  useEffect(() => {
    if (canResubmitRejected && latestRequest) {
      setSelectedRole(latestRequest.requestedRole);
      if (latestRequest.requestedTeamId) setTeamId(latestRequest.requestedTeamId);
      if (latestRequest.requestedLevel) setLevel(latestRequest.requestedLevel);
      setSupervisor(latestRequest.supervisor);
      setDepartment(latestRequest.department);
    }
  }, [canResubmitRejected, latestRequest?.id]);

  async function handleFileSelect(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setUploading(true);
    setError(null);
    try {
      const contentBase64 = await fileToBase64(file);
      const att = await apiFetch<GovAttachment>('/api/governance/attachments', {
        method: 'POST',
        body: JSON.stringify({
          purpose: 'justification',
          originalName: file.name,
          mimeType: file.type,
          contentBase64,
        }),
      });
      setUploadedAttachments((prev) => [...prev, att]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'File upload failed.');
    } finally {
      setUploading(false);
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setSubmitting(true);
    try {
      await apiFetch('/api/governance/requests', {
        method: 'POST',
        body: JSON.stringify({
          requestedRole: selectedRole,
          requestedTeamId: selectedRole === 'incident_response' ? teamId : null,
          requestedLevel: selectedRole === 'incident_response' ? level : null,
          justification: justification.trim(),
          supervisor: supervisor.trim(),
          department: department.trim(),
          attachmentIds: uploadedAttachments.map((a) => a.id),
          ...(canResubmitRejected ? { responseToRejection: previousRejectionResponse.trim() } : {}),
        }),
      });
      setJustification('');
      setPreviousRejectionResponse('');
      setUploadedAttachments([]);
      setNotice('Role request submitted for CISO review (or Executive review if you hold CISO).');
      await loadAll();
      onRefreshUser?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not submit role request.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleCancel(id: string) {
    setError(null);
    try {
      await apiFetch(`/api/governance/requests/${id}/cancel`, { method: 'POST' });
      setNotice('Open role request cancelled.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not cancel request.');
    }
  }

  async function handleOpenPrintable(id: string) {
    try {
      const rec = await apiFetch<PrintableDecisionPayload>(`/api/governance/requests/${id}/printable`);
      setPrintable(rec);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not load decision record.');
    }
  }

  const coolingForSelected = coolingOff.find((c) => c.role === selectedRole);
  const justLen = justification.trim().length;
  const activeStep = openRequest ? stepIndexForStatus(openRequest.status) : -1;

  if (loading) {
    return <FormCardSkeleton label="Loading role request status" />;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-semibold tracking-tight">Request a Role</h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            All role, team, and level changes require CISO approval and System Administrator execution.
            System Administrator and CISO cannot be self-requested.
          </p>
        </div>
        <div className="text-xs text-slate-500 dark:text-slate-400">
          Current role: <span className="font-semibold text-slate-900 dark:text-slate-100">{user.roles.map((r) => ROLE_LABELS[r]).join(' + ')}</span>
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

      {coolingOff.length > 0 && (
        <div className="rounded-xl border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/40 p-4 text-xs text-amber-900 dark:text-amber-200 space-y-1">
          <p className="font-semibold flex items-center gap-1.5">
            <ShieldAlert className="w-4 h-4" /> Cooling-off period active
          </p>
          {coolingOff.map((c) => (
            <p key={c.role}>
              <strong>{ROLE_LABELS[c.role as keyof typeof ROLE_LABELS] ?? c.role}</strong> cannot be requested until{' '}
              <span className="tabular-nums font-medium">{formatGovDate(c.untilAt)}</span> (chain exhausted after 3 rejections).
            </p>
          ))}
        </div>
      )}

      {/* Open request live tracker with Motion stepper */}
      {openRequest && (
        <motion.section
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          className="glass-surface rounded-2xl p-6 space-y-5"
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <p className="text-xs text-slate-500">
                Active Request · Attempt <span className="tabular-nums font-semibold">{openRequest.attemptNumber} of 3</span>
              </p>
              <h2 className="text-lg font-semibold mt-0.5">
                {ROLE_LABELS[openRequest.requestedRole]}
                {openRequest.requestedTeamName ? ` · ${openRequest.requestedTeamName}` : ''}
                {openRequest.requestedLevel ? ` (${openRequest.requestedLevel})` : ''}
              </h2>
            </div>
            <div className="flex items-center gap-2">
              <span className={`px-2.5 py-1 rounded-md border text-xs font-medium ${STATUS_DISPLAY[openRequest.status]?.tone ?? ''}`}>
                {STATUS_DISPLAY[openRequest.status]?.label ?? openRequest.status}
              </span>
              <button
                type="button"
                onClick={() => handleOpenPrintable(openRequest.id)}
                className="px-2.5 py-1 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1"
              >
                <FileText className="w-3.5 h-3.5" /> Record
              </button>
              <button
                type="button"
                onClick={() => handleCancel(openRequest.id)}
                className="px-2.5 py-1 rounded-md border border-rose-300 dark:border-rose-800 text-xs font-medium text-rose-700 dark:text-rose-300 hover:bg-rose-50 dark:hover:bg-rose-950/50"
              >
                Cancel
              </button>
            </div>
          </div>

          <div className="grid grid-cols-5 gap-2 pt-2">
            {STEP_LABELS.map((label, idx) => {
              const reached = idx <= activeStep;
              return (
                <div key={label} className="space-y-2">
                  <div className="h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                    <motion.div
                      initial={{ width: 0 }}
                      animate={{ width: reached ? '100%' : '0%' }}
                      transition={{ duration: 0.45, delay: idx * 0.08 }}
                      className="h-full bg-blue-600"
                    />
                  </div>
                  <p className={`text-[11px] font-medium ${reached ? 'text-blue-700 dark:text-blue-400' : 'text-slate-500'}`}>
                    {label}
                  </p>
                </div>
              );
            })}
          </div>

          <div className="text-xs text-slate-600 dark:text-slate-400 flex flex-wrap gap-x-6 gap-y-1">
            <span>Supervisor: <strong className="text-slate-800 dark:text-slate-200">{openRequest.supervisor}</strong></span>
            <span>Department: <strong className="text-slate-800 dark:text-slate-200">{openRequest.department}</strong></span>
            {openRequest.expiresAt && (
              <span className="inline-flex items-center gap-1">
                <Clock className="w-3.5 h-3.5" /> Review window ends {formatGovDate(openRequest.expiresAt)}
              </span>
            )}
          </div>
        </motion.section>
      )}

      {/* Rejection response banner */}
      {canResubmitRejected && latestRequest && (
        <motion.section
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          className="rounded-2xl border border-rose-300 dark:border-rose-800 bg-rose-50/70 dark:bg-rose-950/30 p-5 space-y-2"
        >
          <div className="flex items-center gap-2 text-rose-800 dark:text-rose-200 font-semibold text-sm">
            <XCircle className="w-4 h-4" />
            <span>Previous attempt rejected ({latestRequest.attemptNumber} of 3)</span>
          </div>
          <p className="text-xs text-rose-900 dark:text-rose-200">
            <strong>CISO reason:</strong> {latestRequest.decisions?.find((d) => d.decision === 'rejected')?.reason ?? 'See decision record.'}
          </p>
          <p className="text-xs text-rose-700 dark:text-rose-300">
            Address this reason in the response box below to submit attempt {latestRequest.attemptNumber + 1} of 3.
          </p>
        </motion.section>
      )}

      {/* Request form (shown when no open request) */}
      {!openRequest && (
        <form onSubmit={handleSubmit} className="glass-surface rounded-2xl p-6 space-y-6">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-base font-semibold">
              {canResubmitRejected ? 'Respond and resubmit' : 'New role request'}
            </h2>
            {!user.emailVerified && (
              <span className="text-xs font-medium text-rose-600">Email verification required before submitting</span>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
            {REQUESTABLE_ROLE_OPTIONS.map((opt) => {
              const selected = selectedRole === opt.role;
              const isCooling = coolingOff.some((c) => c.role === opt.role);
              return (
                <button
                  key={opt.role}
                  type="button"
                  disabled={isCooling || canResubmitRejected}
                  onClick={() => setSelectedRole(opt.role)}
                  className={`text-left p-4 rounded-xl border transition-colors ${
                    selected
                      ? 'border-blue-600 bg-blue-50/70 dark:bg-blue-950/40'
                      : 'border-slate-200 dark:border-slate-800 hover:border-slate-400 dark:hover:border-slate-600'
                  } ${isCooling ? 'opacity-50 cursor-not-allowed' : ''}`}
                >
                  <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">{opt.title}</p>
                  <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">{opt.summary}</p>
                  {isCooling && <p className="text-[11px] text-rose-600 mt-1.5 font-medium">Cooling-off active</p>}
                </button>
              );
            })}
          </div>

          {selectedRole === 'incident_response' && meta && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-1">
              <label className="block space-y-1.5 text-xs">
                <span className="font-medium text-slate-700 dark:text-slate-300">Response Team</span>
                <select
                  value={teamId}
                  onChange={(e) => setTeamId(e.target.value)}
                  required
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
                >
                  {meta.teams.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name} — {t.specialty}
                    </option>
                  ))}
                </select>
              </label>
              <label className="block space-y-1.5 text-xs">
                <span className="font-medium text-slate-700 dark:text-slate-300">Requested Level</span>
                <select
                  value={level}
                  onChange={(e) => setLevel(e.target.value as TeamLevel)}
                  required
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
                >
                  <option value="junior">Junior (Low / Medium incidents)</option>
                  <option value="senior">Senior (Low / Medium / High / Critical)</option>
                </select>
              </label>
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <label className="block space-y-1.5 text-xs">
              <span className="font-medium text-slate-700 dark:text-slate-300">Supervisor Name</span>
              <input
                type="text"
                value={supervisor}
                onChange={(e) => setSupervisor(e.target.value)}
                required
                minLength={2}
                placeholder="Direct manager or team lead"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
              />
            </label>
            <label className="block space-y-1.5 text-xs">
              <span className="font-medium text-slate-700 dark:text-slate-300">Department</span>
              <input
                type="text"
                value={department}
                onChange={(e) => setDepartment(e.target.value)}
                required
                minLength={2}
                placeholder="e.g., Security Operations"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
              />
            </label>
          </div>

          {canResubmitRejected && (
            <label className="block space-y-1.5 text-xs">
              <span className="font-medium text-rose-700 dark:text-rose-300">
                Response to rejection reason (required, min 20 chars)
              </span>
              <textarea
                value={previousRejectionResponse}
                onChange={(e) => setPreviousRejectionResponse(e.target.value)}
                required
                minLength={20}
                rows={3}
                placeholder="Directly address the CISO's previous concern with supporting context…"
                className="w-full rounded-lg border border-rose-300 dark:border-rose-800 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
              />
            </label>
          )}

          <label className="block space-y-1.5 text-xs">
            <div className="flex justify-between">
              <span className="font-medium text-slate-700 dark:text-slate-300">Business justification (50–1,500 characters)</span>
              <span className={`tabular-nums ${justLen < 50 || justLen > 1500 ? 'text-amber-600' : 'text-emerald-600'}`}>
                {justLen} / 1,500
              </span>
            </div>
            <textarea
              value={justification}
              onChange={(e) => setJustification(e.target.value)}
              required
              minLength={50}
              maxLength={1500}
              rows={4}
              placeholder="Explain why you need this role, which duties require it, and how it supports security operations…"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
            />
          </label>

          <div className="space-y-2 text-xs">
            <div className="flex flex-wrap items-center gap-3">
              <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 cursor-pointer hover:bg-slate-100 dark:hover:bg-slate-800">
                <Paperclip className="w-3.5 h-3.5" />
                <span>{uploading ? 'Scanning & uploading…' : 'Attach supporting file (optional)'}</span>
                <input type="file" className="hidden" accept=".pdf,.png,.jpg,.jpeg,.txt" onChange={handleFileSelect} disabled={uploading} />
              </label>
              <span className="text-slate-500">Checked by the file guard (PDF, PNG, JPG, TXT)</span>
            </div>
            {uploadedAttachments.length > 0 && (
              <ul className="space-y-1">
                {uploadedAttachments.map((att) => (
                  <li key={att.id} className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
                    <span>{att.originalName} ({Math.round(att.sizeBytes / 1024)} KB)</span>
                    <button
                      type="button"
                      onClick={() => setUploadedAttachments((prev) => prev.filter((x) => x.id !== att.id))}
                      className="text-rose-600 hover:underline"
                      aria-label="Remove attachment"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="flex items-center justify-end gap-3 pt-2 border-t border-slate-200 dark:border-slate-800">
            <button
              type="submit"
              disabled={submitting || !user.emailVerified || Boolean(coolingForSelected) || justLen < 50}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-blue-700 text-white text-sm font-medium hover:bg-blue-800 disabled:opacity-50"
            >
              <Send className="w-4 h-4" />
              <span>{submitting ? 'Submitting…' : canResubmitRejected ? 'Respond & Resubmit' : 'Submit Role Request'}</span>
            </button>
          </div>
        </form>
      )}

      {/* Request history */}
      <section className="glass-surface rounded-2xl p-6 space-y-4">
        <h2 className="text-base font-semibold">Request History</h2>
        {requests.length === 0 ? (
          <p className="text-sm text-slate-500">You have not submitted any role requests yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                  <th className="py-2 pr-3 font-medium">Role</th>
                  <th className="py-2 pr-3 font-medium">Attempt</th>
                  <th className="py-2 pr-3 font-medium">Status</th>
                  <th className="py-2 pr-3 font-medium">Submitted</th>
                  <th className="py-2 font-medium text-right">Record</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {requests.map((r) => (
                  <tr key={r.id}>
                    <td className="py-3 pr-3 font-medium">
                      {ROLE_LABELS[r.requestedRole]}
                      {r.requestedLevel ? ` (${r.requestedLevel})` : ''}
                    </td>
                    <td className="py-3 pr-3 tabular-nums">{r.attemptNumber} / 3</td>
                    <td className="py-3 pr-3">
                      <span className={`px-2 py-0.5 rounded border ${STATUS_DISPLAY[r.status]?.tone ?? ''}`}>
                        {STATUS_DISPLAY[r.status]?.label ?? r.status}
                      </span>
                    </td>
                    <td className="py-3 pr-3 text-slate-500 tabular-nums">{formatGovDate(r.createdAt)}</td>
                    <td className="py-3 text-right">
                      <button
                        type="button"
                        onClick={() => handleOpenPrintable(r.id)}
                        className="text-blue-700 dark:text-blue-400 hover:underline font-medium"
                      >
                        Printable view
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <PrintableDecisionModal record={printable} onClose={() => setPrintable(null)} />
    </div>
  );
}
