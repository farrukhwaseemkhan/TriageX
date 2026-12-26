import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Check,
  CheckCircle2,
  Copy,
  HelpCircle,
  Pause,
  Play,
  PlusCircle,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import { apiFetch, ApiError } from '../lib/api.ts';
import { formatPktDateTime, formatRelativeTime } from '../shared/format.ts';
import type {
  IndicatorReputation,
  IndicatorType,
  ThreatFeedItem,
  ThreatFeedResponse,
  UserProfile,
} from '../shared/types.ts';
import { FeedSkeleton } from './StatePrimitives.tsx';

type ReputationFilter = 'all' | 'malicious' | 'suspicious' | 'clean';
type TypeFilter = 'all' | IndicatorType;

const SIMULATE_ROLES = new Set([
  'security_analyst',
  'incident_response',
  'security_manager',
  'it_admin',
]);

const TYPE_LABELS: Record<IndicatorType, string> = {
  ip: 'IPv4',
  domain: 'Domain',
  url: 'URL',
  sha256: 'File Fingerprint',
};

function ReputationLabel({ reputation }: { reputation: IndicatorReputation }) {
  if (reputation === 'malicious') {
    return (
      <span className="inline-flex items-center gap-1 font-semibold text-rose-700 dark:text-rose-400 whitespace-nowrap">
        <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
        <span>Malicious</span>
      </span>
    );
  }
  if (reputation === 'suspicious') {
    return (
      <span className="inline-flex items-center gap-1 font-semibold text-amber-700 dark:text-amber-400 whitespace-nowrap">
        <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
        <span>Suspicious</span>
      </span>
    );
  }
  if (reputation === 'clean') {
    return (
      <span className="inline-flex items-center gap-1 font-semibold text-emerald-700 dark:text-emerald-400 whitespace-nowrap">
        <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
        <span>Clean</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 font-medium text-slate-600 dark:text-slate-400 whitespace-nowrap">
      <HelpCircle className="w-3.5 h-3.5" aria-hidden="true" />
      <span>Unknown</span>
    </span>
  );
}

export function ThreatFeedWidget({
  user,
  onSelectIncident,
}: {
  user: UserProfile;
  onSelectIncident: (id: string) => void;
}) {
  const [feed, setFeed] = useState<ThreatFeedResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [simulating, setSimulating] = useState(false);
  const [liveStream, setLiveStream] = useState(true);
  const [reputationFilter, setReputationFilter] = useState<ReputationFilter>('all');
  const [typeFilter, setTypeFilter] = useState<TypeFilter>('all');
  const [error, setError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const canSimulate = user.roles.some((r) => SIMULATE_ROLES.has(r));

  const fetchFeed = useCallback(
    async (silent = false) => {
      if (!silent) setRefreshing(true);
      try {
        const params = new URLSearchParams();
        if (reputationFilter !== 'all') params.set('reputation', reputationFilter);
        if (typeFilter !== 'all') params.set('indicatorType', typeFilter);
        params.set('limit', '10');
        const data = await apiFetch<ThreatFeedResponse>(`/api/threat-feed?${params.toString()}`);
        setFeed(data);
        setError(null);
      } catch (err) {
        setError(err instanceof ApiError ? err.message : 'Unable to load threat feed.');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [reputationFilter, typeFilter]
  );

  useEffect(() => {
    void fetchFeed(false);
  }, [fetchFeed]);

  useEffect(() => {
    if (!liveStream) return;
    const connectorUp = feed?.connectorAvailable ?? true;
    if (!connectorUp) return;

    const timer = window.setInterval(() => {
      if (canSimulate) {
        void (async () => {
          try {
            await apiFetch('/api/threat-feed/simulate', {
              method: 'POST',
              body: JSON.stringify({ mode: 'stream' }),
            });
          } catch {
            // Stream falls back to read-only refresh if connector toggled off or rate-limited
          } finally {
            await fetchFeed(true);
          }
        })();
      } else {
        void fetchFeed(true);
      }
    }, 10_000);

    return () => window.clearInterval(timer);
  }, [liveStream, canSimulate, feed?.connectorAvailable, fetchFeed]);

  async function handleSimulateSingle() {
    setSimulating(true);
    setError(null);
    try {
      await apiFetch<{ item: ThreatFeedItem }>('/api/threat-feed/simulate', {
        method: 'POST',
        body: JSON.stringify({ mode: 'manual' }),
      });
      await fetchFeed(true);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to emit simulated IoC.');
    } finally {
      setSimulating(false);
    }
  }

  async function handleCopy(item: ThreatFeedItem) {
    try {
      await navigator.clipboard.writeText(item.indicator);
      setCopiedId(item.id);
      window.setTimeout(() => {
        setCopiedId((prev) => (prev === item.id ? null : prev));
      }, 1500);
    } catch {
      // Clipboard may be unavailable in restricted contexts
    }
  }

  const connectorAvailable = feed?.connectorAvailable ?? true;
  const items = feed?.items ?? [];
  const stats = feed?.stats ?? { total: 0, malicious: 0, suspicious: 0, clean: 0 };

  return (
    <section aria-label="Simulated Real-Time Threat Intelligence Feed" className="glass-surface rounded-2xl p-5 space-y-4">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <Activity className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0" aria-hidden="true" />
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              Real-Time Threat Feed
            </h2>
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Simulated · Indicator-only telemetry
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            Recent window: <strong className="text-slate-700 dark:text-slate-200">{stats.total}</strong> indicators
            <span aria-hidden="true"> · </span>
            <span className="text-rose-700 dark:text-rose-400 font-medium">{stats.malicious} malicious</span>
            <span aria-hidden="true"> · </span>
            <span className="text-amber-700 dark:text-amber-400 font-medium">{stats.suspicious} suspicious</span>
            <span aria-hidden="true"> · </span>
            <span className="text-emerald-700 dark:text-emerald-400 font-medium">{stats.clean} clean</span>
            {feed?.lastUpdatedAt && (
              <>
                <span aria-hidden="true"> · </span>
                <span>Updated {formatRelativeTime(feed.lastUpdatedAt)}</span>
              </>
            )}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setLiveStream((v) => !v)}
            disabled={!connectorAvailable}
            aria-pressed={liveStream && connectorAvailable}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 transition-colors disabled:opacity-50 ${
              liveStream && connectorAvailable
                ? 'border-emerald-300 dark:border-emerald-800 bg-emerald-50/70 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300'
                : 'border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
            }`}
          >
            {liveStream && connectorAvailable ? (
              <>
                <Pause className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Live Stream On</span>
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Stream Paused</span>
              </>
            )}
          </button>

          {canSimulate && (
            <button
              type="button"
              onClick={handleSimulateSingle}
              disabled={simulating || !connectorAvailable}
              className="inline-flex items-center gap-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 disabled:opacity-50"
            >
              <PlusCircle className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{simulating ? 'Emitting...' : 'Simulate IoC'}</span>
            </button>
          )}

          <button
            type="button"
            onClick={() => void fetchFeed(false)}
            disabled={refreshing}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap shrink-0 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200/80 dark:border-slate-800/80 pt-3">
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter by indicator reputation">
          {(['all', 'malicious', 'suspicious', 'clean'] as ReputationFilter[]).map((rep) => {
            const active = reputationFilter === rep;
            const label = rep === 'all' ? 'All verdicts' : rep[0].toUpperCase() + rep.slice(1);
            return (
              <button
                key={rep}
                type="button"
                onClick={() => setReputationFilter(rep)}
                className={`px-2.5 py-1 rounded-lg text-xs font-medium whitespace-nowrap transition-colors ${
                  active
                    ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70'
                }`}
              >
                {label}
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-2">
          <label htmlFor="ioc-type-filter" title="IOC type" className="text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
            Warning sign type
          </label>
          <select
            id="ioc-type-filter"
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value as TypeFilter)}
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1 text-xs text-slate-800 dark:text-slate-200 focus:outline-none focus:ring-2 focus:ring-blue-600"
          >
            <option value="all">All types</option>
            <option value="ip">IPv4</option>
            <option value="domain">Domain</option>
            <option value="url">URL</option>
            <option value="sha256">File Fingerprint (SHA-256)</option>
          </select>
        </div>
      </div>

      {/* Connector disabled notice */}
      {!connectorAvailable && (
        <div
          role="status"
          className="flex items-center gap-2 rounded-lg border border-amber-200 dark:border-amber-800/70 bg-amber-50/80 dark:bg-amber-950/40 px-3 py-2 text-xs text-amber-800 dark:text-amber-300"
        >
          <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
          <span title="Threat Intelligence Connector">
            Known Threat Information connection is currently unavailable. Live updates are paused while saved sample warning signs stay visible.
          </span>
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="flex items-center gap-2 rounded-lg border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/50 px-3 py-2 text-xs text-rose-700 dark:text-rose-300"
        >
          <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {/* Feed Items */}
      {loading ? (
        <FeedSkeleton rows={5} />
      ) : items.length === 0 ? (
        <div className="py-8 text-center text-sm text-slate-500 dark:text-slate-400">
          No indicators match the selected filters.
        </div>
      ) : (
        <div className="divide-y divide-slate-200/80 dark:divide-slate-800/80">
          {items.map((item) => (
            <div
              key={item.id}
              className="py-3 flex flex-col md:flex-row md:items-center justify-between gap-3"
            >
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                  <span className="font-mono font-semibold uppercase tracking-wide text-slate-700 dark:text-slate-300">
                    {TYPE_LABELS[item.indicatorType]}
                  </span>
                  <span aria-hidden="true">·</span>
                  <ReputationLabel reputation={item.reputation} />
                  <span aria-hidden="true">·</span>
                  <span className="tabular-nums">{item.confidence}% confidence</span>
                  <span aria-hidden="true">·</span>
                  <span className="text-slate-700 dark:text-slate-300 font-medium">{item.category}</span>
                </div>

                <div className="mt-1 flex items-center gap-2 min-w-0">
                  <code className="font-mono text-sm font-medium text-slate-900 dark:text-slate-100 break-all">
                    {item.indicator}
                  </code>
                  <button
                    type="button"
                    onClick={() => void handleCopy(item)}
                    aria-label={`Copy indicator ${item.indicator}`}
                    title="Copy indicator"
                    className="inline-flex items-center justify-center rounded-md p-1 text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
                  >
                    {copiedId === item.id ? (
                      <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                    )}
                  </button>
                </div>

                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  {item.source}
                </p>
              </div>

              <div className="flex items-center gap-3 shrink-0">
                {item.incidentId && item.incidentDisplayId && (
                  <button
                    type="button"
                    onClick={() => onSelectIncident(item.incidentId!)}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-xs font-mono font-medium text-blue-700 dark:text-blue-400 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                  >
                    <span>{item.incidentDisplayId}</span>
                    <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
                  </button>
                )}
                <span
                  className="text-xs text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap"
                  title={formatPktDateTime(item.observedAt)}
                >
                  {formatPktDateTime(item.observedAt)}
                </span>
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
