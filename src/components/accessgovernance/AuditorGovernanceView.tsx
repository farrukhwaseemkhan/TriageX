import React, { useEffect, useState } from 'react';
import { FileText, RefreshCw } from 'lucide-react';
import { apiFetch } from '../../lib/api.ts';
import { ROLE_LABELS, type RoleName } from '../../shared/types.ts';
import {
  ADMIN_ACTION_LABELS,
  PrintableDecisionModal,
  STATUS_DISPLAY,
  formatGovDate,
  type PrintableDecisionPayload,
} from './types.tsx';
import { TableSkeleton } from '../StatePrimitives.tsx';

interface AuditorHistoryPayload {
  requests: Array<{
    id: string;
    requesterId: string;
    requesterEmail: string;
    requestedRole: RoleName;
    requestedLevel: string | null;
    attemptNumber: number;
    status: string;
    riskFlags: string[];
    createdAt: string;
  }>;
  grants: Array<{
    id: string;
    userId: string;
    role: RoleName;
    level: string | null;
    executedBy: string;
    executedAt: string;
    contentHash: string;
  }>;
  adminActions: Array<{
    id: string;
    actionType: string;
    requesterId: string;
    status: string;
    isEmergencyException: boolean;
    payloadHash: string;
    createdAt: string;
  }>;
}

export function AuditorGovernanceView() {
  const [history, setHistory] = useState<AuditorHistoryPayload | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [printable, setPrintable] = useState<PrintableDecisionPayload | null>(null);

  async function load() {
    setError(null);
    try {
      const res = await apiFetch<AuditorHistoryPayload>('/api/governance/auditor/history');
      setHistory(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load auditor access history.');
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function openPrintable(id: string) {
    try {
      const rec = await apiFetch<PrintableDecisionPayload>(`/api/governance/requests/${id}/printable`);
      setPrintable(rec);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not open record.');
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-semibold tracking-tight">Access Governance Audit</h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Read-only, PII-minimized ledger of role requests, CISO decisions, consumed grants, and dual-control admin actions.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Refresh
        </button>
      </div>

      {error && <div className="rounded-xl border border-rose-300 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/50 p-3 text-sm text-rose-800 dark:text-rose-200">{error}</div>}

      {!history ? (
        <TableSkeleton rows={6} cols={6} label="Loading audit records" />
      ) : (
        <div className="space-y-6">
          <section className="glass-surface rounded-2xl p-5 space-y-3 overflow-x-auto">
            <h2 className="text-sm font-semibold">Role Requests ({history.requests.length})</h2>
            <table className="w-full text-xs text-left">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                  <th className="py-2 pr-3 font-medium">Masked Email</th>
                  <th className="py-2 pr-3 font-medium">Role</th>
                  <th className="py-2 pr-3 font-medium">Attempt</th>
                  <th className="py-2 pr-3 font-medium">Status</th>
                  <th className="py-2 pr-3 font-medium">Created</th>
                  <th className="py-2 font-medium text-right">Evidence</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {history.requests.map((r) => (
                  <tr key={r.id}>
                    <td className="py-2.5 pr-3 font-mono">{r.requesterEmail}</td>
                    <td className="py-2.5 pr-3">{ROLE_LABELS[r.requestedRole] ?? r.requestedRole}{r.requestedLevel ? ` (${r.requestedLevel})` : ''}</td>
                    <td className="py-2.5 pr-3 tabular-nums">{r.attemptNumber}/3</td>
                    <td className="py-2.5 pr-3">
                      <span className={`px-2 py-0.5 rounded border ${STATUS_DISPLAY[r.status]?.tone ?? ''}`}>
                        {STATUS_DISPLAY[r.status]?.label ?? r.status}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 tabular-nums text-slate-500">{formatGovDate(r.createdAt)}</td>
                    <td className="py-2.5 text-right">
                      <button
                        type="button"
                        onClick={() => void openPrintable(r.id)}
                        className="inline-flex items-center gap-1 text-blue-700 dark:text-blue-400 hover:underline"
                      >
                        <FileText className="w-3.5 h-3.5" /> Record
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>

          <section className="glass-surface rounded-2xl p-5 space-y-3 overflow-x-auto">
            <h2 className="text-sm font-semibold">Consumed Role Grants ({history.grants.length})</h2>
            <table className="w-full text-xs text-left">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                  <th className="py-2 pr-3 font-medium">Role</th>
                  <th className="py-2 pr-3 font-medium">Executed At</th>
                  <th className="py-2 font-medium">Content Hash</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {history.grants.map((g) => (
                  <tr key={g.id}>
                    <td className="py-2.5 pr-3 font-medium">{ROLE_LABELS[g.role] ?? g.role}{g.level ? ` (${g.level})` : ''}</td>
                    <td className="py-2.5 pr-3 tabular-nums text-slate-500">{formatGovDate(g.executedAt)}</td>
                    <td className="py-2.5 font-mono text-[10px] text-slate-500">{g.contentHash}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>

          <section className="glass-surface rounded-2xl p-5 space-y-3 overflow-x-auto">
            <h2 className="text-sm font-semibold">Admin Actions & Emergency Exceptions ({history.adminActions.length})</h2>
            <table className="w-full text-xs text-left">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                  <th className="py-2 pr-3 font-medium">Action</th>
                  <th className="py-2 pr-3 font-medium">Status</th>
                  <th className="py-2 pr-3 font-medium">Created</th>
                  <th className="py-2 font-medium">Payload Hash</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {history.adminActions.map((a) => (
                  <tr key={a.id}>
                    <td className="py-2.5 pr-3 font-medium">
                      {ADMIN_ACTION_LABELS[a.actionType] ?? a.actionType}
                      {a.isEmergencyException ? ' (Exception)' : ''}
                    </td>
                    <td className="py-2.5 pr-3">{STATUS_DISPLAY[a.status]?.label ?? a.status}</td>
                    <td className="py-2.5 pr-3 tabular-nums text-slate-500">{formatGovDate(a.createdAt)}</td>
                    <td className="py-2.5 font-mono text-[10px] text-slate-500">{a.payloadHash}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        </div>
      )}

      <PrintableDecisionModal record={printable} onClose={() => setPrintable(null)} />
    </div>
  );
}
