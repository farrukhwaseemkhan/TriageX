import React, { useEffect, useState } from 'react';
import { AlertTriangle, ChevronLeft, ChevronRight, FilePlus2, Lock, Search } from 'lucide-react';
import {
  CATEGORY_LABELS,
  INCIDENT_CATEGORIES,
  INCIDENT_STATUSES,
  SEVERITY_LEVELS,
  STATUS_LABELS,
  type IncidentSummary,
  type UserProfile,
} from '../shared/types.ts';
import { formatPktDateTime } from '../shared/format.ts';
import { apiFetch } from '../lib/api.ts';
import { Button, Card, SeverityBadge, StatusIndicator } from './UiPrimitives.tsx';

export interface IncidentQueueFilters {
  page: number;
  pageSize: number;
  total: number;
  totalPages: number;
}

export function IncidentQueueView({
  user,
  incidents: initialIncidents,
  globalQuery,
  pagination,
  onSelectIncident,
  onOpenReportModal,
}: {
  user: UserProfile;
  incidents: IncidentSummary[];
  globalQuery: string;
  pagination?: IncidentQueueFilters;
  onSelectIncident: (id: string) => void;
  onOpenReportModal: () => void;
}) {
  const [localQuery, setLocalQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('');
  const [sourceFilter, setSourceFilter] = useState('');
  const [overdueOnly, setOverdueOnly] = useState(false);

  const [page, setPage] = useState(pagination?.page ?? 1);
  const pageSize = pagination?.pageSize ?? 50;
  const [items, setItems] = useState<IncidentSummary[]>(initialIncidents);
  const [total, setTotal] = useState(pagination?.total ?? initialIncidents.length);
  const [totalPages, setTotalPages] = useState(pagination?.totalPages ?? 1);
  const [loading, setLoading] = useState(false);
  const [fetchError, setFetchError] = useState<string | null>(null);

  const effectiveQuery = (localQuery || globalQuery).trim();
  const hasActiveFilters = Boolean(effectiveQuery || statusFilter || severityFilter || categoryFilter || sourceFilter || overdueOnly);

  useEffect(() => {
    setItems(initialIncidents);
    if (pagination) {
      setTotal(pagination.total);
      setTotalPages(pagination.totalPages);
      if (page === 1 && !hasActiveFilters) {
        setPage(pagination.page);
      }
    }
  }, [initialIncidents, pagination?.total, pagination?.totalPages]);

  // Unit 11: Fetch server-side pages & filters
  useEffect(() => {
    let active = true;
    const timer = setTimeout(() => {
      const params = new URLSearchParams();
      params.set('page', String(page));
      params.set('pageSize', String(pageSize));
      if (effectiveQuery) params.set('q', effectiveQuery);
      if (statusFilter) params.set('status', statusFilter);
      if (severityFilter) params.set('severity', severityFilter);
      if (categoryFilter) params.set('category', categoryFilter);
      if (sourceFilter) params.set('source', sourceFilter);
      if (overdueOnly) params.set('overdue', 'true');

      setLoading(true);
      setFetchError(null);
      apiFetch<{
        incidents: IncidentSummary[];
        page?: number;
        pageSize?: number;
        total?: number;
        totalPages?: number;
      }>(`/api/incidents?${params.toString()}`)
        .then((res) => {
          if (!active) return;
          setItems(res.incidents);
          setTotal(res.total ?? res.incidents.length);
          setTotalPages(res.totalPages ?? Math.max(1, Math.ceil((res.total ?? res.incidents.length) / pageSize)));
        })
        .catch((err: unknown) => {
          if (!active) return;
          setFetchError(err instanceof Error ? err.message : 'Unable to load cases.');
        })
        .finally(() => {
          if (active) setLoading(false);
        });
    }, effectiveQuery ? 220 : 0);

    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [page, pageSize, effectiveQuery, statusFilter, severityFilter, categoryFilter, sourceFilter, overdueOnly]);

  const canCreate = user.roles.some((r) => ['employee', 'external_reporter', 'security_analyst', 'security_manager'].includes(r));
  const isReporterOnly =
    (user.roles.includes('employee') || user.roles.includes('external_reporter')) &&
    !user.roles.some((r) => ['security_analyst', 'incident_response', 'security_manager', 'it_admin', 'executive', 'auditor'].includes(r));

  const startIdx = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const endIdx = Math.min(total, (page - 1) * pageSize + items.length);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-semibold text-slate-900 dark:text-slate-100">
            Incident Queue &amp; Case Explorer
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Showing {startIdx}–{endIdx} of {total} cases visible to your role.
          </p>
        </div>
        {canCreate && (
          <Button type="button" onClick={onOpenReportModal} className="whitespace-nowrap">
            <FilePlus2 className="w-4 h-4" /> Report Incident
          </Button>
        )}
      </div>

      {/* Filter Bar */}
      <Card className={`p-4 grid grid-cols-1 sm:grid-cols-2 ${isReporterOnly ? 'lg:grid-cols-4' : 'lg:grid-cols-6'} gap-3 text-xs`}>
        <div className="lg:col-span-2 relative">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" aria-hidden="true" />
          <input
            type="text"
            value={localQuery}
            onChange={(e) => {
              setLocalQuery(e.target.value);
              setPage(1);
            }}
            placeholder={isReporterOnly ? 'Search by reference or title...' : 'Search by ID, title, device...'}
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 pl-9 pr-3 py-2"
          />
        </div>
        <select
          value={statusFilter}
          onChange={(e) => {
            setStatusFilter(e.target.value);
            setPage(1);
          }}
          aria-label="Filter by status"
          className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2"
        >
          <option value="">All statuses</option>
          {INCIDENT_STATUSES.map((s) => (
            <option key={s} value={s}>{STATUS_LABELS[s]}</option>
          ))}
        </select>
        {!isReporterOnly && (
          <select
            value={severityFilter}
            onChange={(e) => {
              setSeverityFilter(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by severity"
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2"
          >
            <option value="">All severities</option>
            {SEVERITY_LEVELS.map((s) => (
              <option key={s} value={s}>{s.toUpperCase()}</option>
            ))}
          </select>
        )}
        <select
          value={categoryFilter}
          onChange={(e) => {
            setCategoryFilter(e.target.value);
            setPage(1);
          }}
          aria-label="Filter by category"
          className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2"
        >
          <option value="">All categories</option>
          {INCIDENT_CATEGORIES.map((c) => (
            <option key={c} value={c}>{CATEGORY_LABELS[c]}</option>
          ))}
        </select>
        {!isReporterOnly && (
          <div className="flex items-center justify-between gap-2">
            <select
              value={sourceFilter}
              onChange={(e) => {
                setSourceFilter(e.target.value);
                setPage(1);
              }}
              aria-label="Filter by source"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2"
            >
              <option value="">All sources</option>
              <option value="user">User Report</option>
              <option value="siem">Security Log System</option>
              <option value="firewall">Firewall</option>
              <option value="email_gateway">Email Filter</option>
            </select>
            <label className="inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer">
              <input
                type="checkbox"
                checked={overdueOnly}
                onChange={(e) => {
                  setOverdueOnly(e.target.checked);
                  setPage(1);
                }}
              />
              <span>Overdue</span>
            </label>
          </div>
        )}
      </Card>

      {fetchError && (
        <div role="alert" className="rounded-xl border border-rose-200 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/40 px-4 py-3 text-xs text-rose-800 dark:text-rose-200">
          {fetchError}
        </div>
      )}

      {/* Responsive List / Table */}
      <Card className="overflow-hidden">
        {loading && items.length === 0 ? (
          <div className="p-10 text-center text-sm text-slate-500">Loading cases...</div>
        ) : items.length === 0 ? (
          <div className="p-10 text-center text-sm text-slate-500 space-y-3">
            <p>No cases match your current filters.</p>
            {hasActiveFilters && (
              <Button
                type="button"
                variant="secondary"
                size="sm"
                onClick={() => {
                  setLocalQuery('');
                  setStatusFilter('');
                  setSeverityFilter('');
                  setCategoryFilter('');
                  setSourceFilter('');
                  setOverdueOnly(false);
                  setPage(1);
                }}
              >
                Clear filters
              </Button>
            )}
          </div>
        ) : (
          <div className={`divide-y divide-slate-200/80 dark:divide-slate-800/80 ${loading ? 'opacity-70' : ''}`}>
            {items.map((inc) => (
              <button
                key={inc.id}
                type="button"
                onClick={() => onSelectIncident(inc.id)}
                className="w-full p-4 text-start hover:bg-slate-50/80 dark:hover:bg-slate-800/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-blue-600 transition-colors flex flex-col md:flex-row md:items-center justify-between gap-3"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                    <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">{inc.displayId}</span>
                    <span aria-hidden="true">·</span>
                    <span>{CATEGORY_LABELS[inc.category]}</span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono">{inc.affectedAsset}</span>
                    {inc.isConfidential && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="inline-flex items-center gap-1 text-amber-700 dark:text-amber-400 font-medium">
                          <Lock className="w-3 h-3" /> Confidential
                        </span>
                      </>
                    )}
                    {!isReporterOnly && inc.triageOverdue && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="inline-flex items-center gap-1 text-rose-600 font-medium">
                          <AlertTriangle className="w-3 h-3" /> Overdue first review
                        </span>
                      </>
                    )}
                  </div>
                  <p className="mt-1 text-sm font-medium text-slate-900 dark:text-slate-100 truncate">{inc.title}</p>
                  {!isReporterOnly && (
                    <p className="mt-0.5 text-xs text-slate-500">
                      Reporter: {inc.reporterName} · Case Lead: {inc.ownerName ?? 'Unassigned'}
                    </p>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-3 shrink-0">
                  {!isReporterOnly && <SeverityBadge severity={inc.severity} />}
                  <StatusIndicator status={inc.status} />
                  <span className="font-mono text-xs text-slate-500 tabular-nums">
                    {formatPktDateTime(inc.createdAt)}
                  </span>
                </div>
              </button>
            ))}
          </div>
        )}
      </Card>

      {/* Server-side Pagination Controls (Unit 11) */}
      {totalPages > 1 && (
        <div className="flex items-center justify-between text-xs text-slate-600 dark:text-slate-400 px-1">
          <span>
            Page {page} of {totalPages} ({total} total)
          </span>
          <div className="flex items-center gap-2">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={page <= 1 || loading}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
            >
              <ChevronLeft className="w-3.5 h-3.5" /> Previous
            </Button>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={page >= totalPages || loading}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            >
              Next <ChevronRight className="w-3.5 h-3.5" />
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
