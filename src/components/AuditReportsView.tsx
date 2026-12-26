import React, { useEffect, useState } from 'react';
import { Download, ShieldAlert, ShieldCheck } from 'lucide-react';
import { apiFetch, ApiError } from '../lib/api.ts';
import type { AuditEntry, UserProfile } from '../shared/types.ts';
import { formatPktDateTime } from '../shared/format.ts';

export function AuditReportsView({
  user,
  onRequireStepUp,
}: {
  user: UserProfile;
  onRequireStepUp: (retryFn: () => void) => void;
}) {
  const canViewAudit = user.roles.includes('auditor') || user.roles.includes('security_manager');
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [chain, setChain] = useState<{ valid: boolean; totalEntries: number; brokenAtId: number | null } | null>(null);
  const [actionFilter, setActionFilter] = useState('');
  const [outcomeFilter, setOutcomeFilter] = useState('');
  const [sharingLevel, setSharingLevel] = useState<'internal_restricted' | 'regulator_only'>('internal_restricted');
  const [error, setError] = useState<string | null>(null);

  async function loadAudit() {
    if (!canViewAudit) return;
    setError(null);
    try {
      const qs = new URLSearchParams();
      if (actionFilter) qs.set('action', actionFilter);
      if (outcomeFilter) qs.set('outcome', outcomeFilter);
      const res = await apiFetch<{
        entries: AuditEntry[];
        chainVerification: { valid: boolean; totalEntries: number; brokenAtId: number | null };
      }>(`/api/audit?${qs.toString()}`);
      setEntries(res.entries);
      setChain(res.chainVerification);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load audit ledger.');
    }
  }

  useEffect(() => {
    loadAudit();
  }, [actionFilter, outcomeFilter]);

  async function handleExport() {
    setError(null);
    try {
      const blob = await apiFetch<Blob>(`/api/reports/export?sharingLevel=${encodeURIComponent(sharingLevel)}`);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'triagex-summary.csv';
      a.click();
      URL.revokeObjectURL(url);
      await loadAudit();
    } catch (err) {
      if (err instanceof ApiError && err.code === 'STEP_UP_REQUIRED') {
        onRequireStepUp(handleExport);
        return;
      }
      setError(err instanceof ApiError ? err.message : 'Export failed.');
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-semibold text-slate-900 dark:text-slate-100">
            {canViewAudit ? 'Audit Ledger & Summary Exports' : 'Summary Reports & Exports'}
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Append-only activity history with cryptographic hash-chain verification · Every export is audited.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={sharingLevel}
            onChange={(e) => setSharingLevel(e.target.value as typeof sharingLevel)}
            aria-label="Export sharing level"
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
          >
            <option value="internal_restricted">Internal Restricted</option>
            <option value="regulator_only">External / Regulator (CISO Only)</option>
          </select>
          <button
            type="button"
            onClick={handleExport}
            className="inline-flex items-center gap-2 rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-4 py-2 text-xs font-medium whitespace-nowrap"
          >
            <Download className="w-4 h-4" /> Export CSV Summary
          </button>
        </div>
      </div>

      {error && (
        <div role="alert" className="rounded-xl border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/60 px-4 py-3 text-xs text-rose-700 dark:text-rose-300">
          {error}
        </div>
      )}

      {canViewAudit && chain && (
        <div className={`glass-surface rounded-2xl p-5 flex items-center justify-between gap-4`}>
          <div className="flex items-center gap-3">
            {chain.valid ? (
              <ShieldCheck className="w-6 h-6 text-emerald-600 shrink-0" />
            ) : (
              <ShieldAlert className="w-6 h-6 text-rose-600 shrink-0" />
            )}
            <div>
              <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {chain.valid ? 'Audit Hash Chain Intact' : `Hash Chain Tamper Alert at Entry #${chain.brokenAtId}`}
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Verified {chain.totalEntries} sequential append-only entries from genesis.
              </p>
            </div>
          </div>
          <span className="font-mono text-xs text-slate-500 tabular-nums">{chain.totalEntries} records</span>
        </div>
      )}

      {canViewAudit && (
        <div className="glass-surface rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap gap-3">
            <input
              type="text"
              value={actionFilter}
              onChange={(e) => setActionFilter(e.target.value)}
              placeholder="Filter by action (e.g. sign_in, incident_closed, denied)..."
              className="flex-1 min-w-[220px] rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
            />
            <select
              value={outcomeFilter}
              onChange={(e) => setOutcomeFilter(e.target.value)}
              aria-label="Filter by outcome"
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
            >
              <option value="">All outcomes</option>
              <option value="success">Success</option>
              <option value="denied">Denied</option>
              <option value="failed">Failed</option>
            </select>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                  <th className="py-2.5 pr-4 font-medium">ID</th>
                  <th className="py-2.5 pr-4 font-medium">Timestamp (PKT)</th>
                  <th className="py-2.5 pr-4 font-medium">Actor</th>
                  <th className="py-2.5 pr-4 font-medium">Action</th>
                  <th className="py-2.5 pr-4 font-medium">Outcome</th>
                  <th className="py-2.5 font-medium">Details &amp; Hash</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
                {entries.map((e) => (
                  <tr key={e.id} className="hover:bg-slate-50 dark:hover:bg-slate-900/40">
                    <td className="py-2.5 pr-4 font-mono tabular-nums text-slate-500">#{e.id}</td>
                    <td className="py-2.5 pr-4 font-mono whitespace-nowrap">{formatPktDateTime(e.at)}</td>
                    <td className="py-2.5 pr-4 whitespace-nowrap">{e.actorName ?? e.actorType}</td>
                    <td className="py-2.5 pr-4 font-mono">{e.action}</td>
                    <td className="py-2.5 pr-4">
                      <span className={e.outcome === 'success' ? 'text-emerald-700 dark:text-emerald-400 font-medium' : 'text-rose-600 font-medium'}>
                        {e.outcome}
                      </span>
                    </td>
                    <td className="py-2.5 max-w-xs truncate text-slate-600 dark:text-slate-400">
                      {e.reason || e.targetType} · <span className="font-mono text-[10px]">{e.entryHash.slice(0, 12)}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
