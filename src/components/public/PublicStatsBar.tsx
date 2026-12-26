import React, { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, Clock, FileText, RefreshCw, SearchCheck } from 'lucide-react';

interface PublicStats {
  reported: number;
  inQueue: number;
  underInvestigation: number;
  solved: number;
  updatedAt: string;
}

type LoadState = 'loading' | 'ready' | 'error';

export function PublicStatsBar() {
  const [stats, setStats] = useState<PublicStats | null>(null);
  const [state, setState] = useState<LoadState>('loading');

  const fetchStats = useCallback(async (signal?: AbortSignal) => {
    setState('loading');
    try {
      const res = await fetch('/api/public/stats', {
        method: 'GET',
        headers: { Accept: 'application/json' },
        signal,
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = (await res.json()) as Partial<PublicStats>;
      if (
        typeof data.reported !== 'number' ||
        typeof data.inQueue !== 'number' ||
        typeof data.underInvestigation !== 'number' ||
        typeof data.solved !== 'number'
      ) {
        throw new Error('Invalid stats response');
      }
      setStats({
        reported: data.reported,
        inQueue: data.inQueue,
        underInvestigation: data.underInvestigation,
        solved: data.solved,
        updatedAt: typeof data.updatedAt === 'string' ? data.updatedAt : '',
      });
      setState('ready');
    } catch (err) {
      if ((err as Error)?.name === 'AbortError') return;
      setState('error');
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void fetchStats(controller.signal);
    return () => controller.abort();
  }, [fetchStats]);

  const items = [
    {
      id: 'reported',
      label: 'Reported cases',
      value: stats?.reported ?? 0,
      icon: FileText,
    },
    {
      id: 'in-queue',
      label: 'In queue',
      value: stats?.inQueue ?? 0,
      icon: Clock,
    },
    {
      id: 'under-investigation',
      label: 'Under investigation',
      value: stats?.underInvestigation ?? 0,
      icon: SearchCheck,
    },
    {
      id: 'solved',
      label: 'Solved cases',
      value: stats?.solved ?? 0,
      icon: CheckCircle2,
    },
  ];

  return (
    <section
      aria-label="Live case counts"
      className="bg-white dark:bg-[#0D1313] border-y border-slate-200/80 dark:border-[#1E2121]"
    >
      <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-6 sm:py-8">
        {state === 'error' ? (
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 py-2 text-sm text-slate-600 dark:text-slate-300">
            <span>Unable to load live case counts right now.</span>
            <button
              type="button"
              onClick={() => void fetchStats()}
              className="inline-flex items-center justify-center gap-1.5 self-start sm:self-auto px-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium text-slate-800 dark:text-slate-100 hover:bg-slate-100 dark:hover:bg-[#121515] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600"
            >
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Retry</span>
            </button>
          </div>
        ) : (
          <dl className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-200/80 dark:divide-[#1E2121]">
            {items.map((item, index) => {
              const Icon = item.icon;
              return (
                <div
                  key={item.id}
                  className={`flex flex-col justify-between gap-2 py-4 lg:py-1 ${
                    index % 2 === 1 ? 'ps-4 sm:ps-6 lg:px-6' : 'pe-4 sm:pe-6 lg:px-6'
                  } ${index === 0 ? 'lg:ps-0' : ''} ${index === items.length - 1 ? 'lg:pe-0' : ''}`}
                >
                  <dt className="flex items-center gap-2 text-xs font-medium text-slate-600 dark:text-slate-400">
                    <Icon className="w-4 h-4 text-[#0F766E] dark:text-[#2DD4BF] shrink-0" aria-hidden="true" />
                    <span>{item.label}</span>
                  </dt>
                  <dd className="font-mono tabular-nums text-3xl sm:text-4xl font-semibold tracking-tight text-slate-900 dark:text-[#F2F5F5]">
                    {state === 'loading' ? (
                      <span
                        aria-hidden="true"
                        className="inline-block h-9 w-16 rounded-md bg-slate-200/80 dark:bg-slate-800/80 animate-pulse"
                      />
                    ) : (
                      item.value.toLocaleString('en-US')
                    )}
                  </dd>
                </div>
              );
            })}
          </dl>
        )}

        <p className="mt-4 pt-3 border-t border-slate-100 dark:border-[#1E2121]/80 text-xs text-slate-500 dark:text-slate-400">
          Live counts only — no case details are shown.
        </p>
      </div>
    </section>
  );
}
