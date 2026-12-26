import React from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';

export function EmptyState({
  title,
  description,
  actionLabel,
  onAction,
}: {
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
}) {
  return (
    <div className="py-10 px-6 text-center space-y-3">
      <svg
        width="56"
        height="56"
        viewBox="0 0 56 56"
        fill="none"
        aria-hidden="true"
        className="mx-auto text-slate-300 dark:text-slate-700"
      >
        <rect x="8" y="12" width="40" height="32" rx="8" stroke="currentColor" strokeWidth="2" />
        <path d="M18 24h20M18 32h12" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
      </svg>
      <p className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">{title}</p>
      <p className="text-xs text-slate-500 max-w-sm mx-auto">{description}</p>
      {actionLabel && onAction && (
        <button
          type="button"
          onClick={onAction}
          className="inline-flex items-center rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-4 py-2 text-xs font-medium"
        >
          {actionLabel}
        </button>
      )}
    </div>
  );
}

export function SkeletonBlock({ className = '' }: { className?: string }) {
  return <div aria-hidden="true" className={`skeleton-pulse rounded-lg ${className}`} />;
}

export function SkeletonRows({ rows = 4, label = 'Loading records' }: { rows?: number; label?: string }) {
  const widths = ['w-full', 'w-11/12', 'w-5/6', 'w-4/5'];
  return (
    <div className="space-y-3 py-2" role="status" aria-busy="true" aria-label={label}>
      <span className="sr-only">{label}</span>
      {Array.from({ length: rows }).map((_, i) => (
        <div
          key={i}
          className="flex items-center gap-3 rounded-xl border border-slate-200/60 dark:border-slate-800/60 bg-white/40 dark:bg-slate-900/30 px-3.5 py-2.5"
        >
          <SkeletonBlock className="h-7 w-7 shrink-0 rounded-lg" />
          <div className="flex-1 space-y-1.5 min-w-0">
            <SkeletonBlock className={`h-3 ${widths[i % widths.length]}`} />
            <SkeletonBlock className="h-2.5 w-1/3" />
          </div>
          <SkeletonBlock className="h-5 w-14 shrink-0 rounded-md" />
        </div>
      ))}
    </div>
  );
}

export function WorkspaceShellSkeleton() {
  return (
    <div
      className="min-h-screen flex bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
      role="status"
      aria-busy="true"
      aria-label="Loading workspace"
    >
      <span className="sr-only">Loading workspace</span>
      {/* Sidebar skeleton (desktop) */}
      <aside
        aria-hidden="true"
        className="hidden lg:flex w-64 shrink-0 flex-col border-r border-slate-200/80 dark:border-slate-800/80 bg-white/70 dark:bg-slate-900/60 p-4 gap-6"
      >
        <div className="flex items-center gap-3 px-1">
          <SkeletonBlock className="h-9 w-9 rounded-xl shrink-0" />
          <div className="flex-1 space-y-1.5">
            <SkeletonBlock className="h-3.5 w-24" />
            <SkeletonBlock className="h-2.5 w-16" />
          </div>
        </div>
        <div className="space-y-2 flex-1">
          {[0, 1, 2, 3, 4, 5].map((i) => (
            <div key={i} className="flex items-center gap-3 px-2 py-2">
              <SkeletonBlock className="h-4 w-4 rounded" />
              <SkeletonBlock className={`h-3 ${i === 0 ? 'w-28' : i % 2 === 0 ? 'w-24' : 'w-32'}`} />
            </div>
          ))}
        </div>
        <div className="flex items-center gap-3 rounded-xl border border-slate-200/70 dark:border-slate-800/70 p-2.5">
          <SkeletonBlock className="h-9 w-9 rounded-full shrink-0" />
          <div className="flex-1 space-y-1.5">
            <SkeletonBlock className="h-3 w-24" />
            <SkeletonBlock className="h-2.5 w-16" />
          </div>
        </div>
      </aside>

      {/* Main area skeleton */}
      <div className="flex-1 flex flex-col min-w-0">
        <header
          aria-hidden="true"
          className="h-16 border-b border-slate-200/80 dark:border-slate-800/80 bg-white/70 dark:bg-slate-900/60 px-4 sm:px-6 flex items-center justify-between gap-4"
        >
          <div className="flex items-center gap-3">
            <SkeletonBlock className="h-8 w-8 rounded-lg lg:hidden" />
            <SkeletonBlock className="h-5 w-40 rounded-md" />
          </div>
          <div className="flex items-center gap-2.5">
            <SkeletonBlock className="hidden sm:block h-9 w-48 rounded-lg" />
            <SkeletonBlock className="h-9 w-9 rounded-lg" />
            <SkeletonBlock className="h-9 w-9 rounded-full" />
          </div>
        </header>
        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-7xl w-full mx-auto">
          <DashboardSkeleton />
        </main>
      </div>
    </div>
  );
}

export function DashboardSkeleton() {
  return (
    <div className="space-y-6" role="status" aria-busy="true" aria-label="Loading dashboard">
      <span className="sr-only">Loading dashboard</span>
      {/* Heading row */}
      <div className="flex flex-wrap items-end justify-between gap-4" aria-hidden="true">
        <div className="space-y-2">
          <SkeletonBlock className="h-7 w-56 rounded-lg" />
          <SkeletonBlock className="h-3.5 w-72 rounded-md" />
        </div>
        <div className="flex items-center gap-2">
          <SkeletonBlock className="h-9 w-28 rounded-lg" />
          <SkeletonBlock className="h-9 w-36 rounded-lg" />
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4" aria-hidden="true">
        {[0, 1, 2, 3].map((i) => (
          <div key={i} className="glass-surface rounded-2xl p-5 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <SkeletonBlock className="h-3 w-24 rounded-md" />
              <SkeletonBlock className="h-8 w-8 rounded-lg" />
            </div>
            <SkeletonBlock className="h-8 w-16 rounded-lg" />
            <div className="flex items-end gap-1 h-4">
              {[45, 70, 55, 85, 65, 95, 75].map((h, idx) => (
                <div
                  key={idx}
                  className="skeleton-pulse flex-1 rounded-sm"
                  style={{ height: `${h}%` }}
                />
              ))}
            </div>
          </div>
        ))}
      </div>

      {/* Primary chart card */}
      <div className="glass-surface rounded-2xl p-5 sm:p-6 space-y-4" aria-hidden="true">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-1.5">
            <SkeletonBlock className="h-4 w-48 rounded-md" />
            <SkeletonBlock className="h-3 w-64 rounded-md" />
          </div>
          <div className="flex gap-2">
            <SkeletonBlock className="h-7 w-16 rounded-md" />
            <SkeletonBlock className="h-7 w-16 rounded-md" />
            <SkeletonBlock className="h-7 w-16 rounded-md" />
          </div>
        </div>
        <div className="h-56 flex items-end gap-2 pt-4">
          {[35, 58, 42, 74, 52, 86, 62, 78, 48, 90, 68, 56].map((h, idx) => (
            <div
              key={idx}
              className="skeleton-pulse flex-1 rounded-t-md"
              style={{ height: `${h}%` }}
            />
          ))}
        </div>
      </div>

      {/* Secondary 2-column charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4" aria-hidden="true">
        {[0, 1].map((card) => (
          <div key={card} className="glass-surface rounded-2xl p-5 space-y-4">
            <SkeletonBlock className="h-4 w-44 rounded-md" />
            <div className="space-y-3 pt-1">
              {[82, 60, 44, 28].map((w, idx) => (
                <div key={idx} className="flex items-center gap-3">
                  <SkeletonBlock className="h-3 w-20 rounded-md shrink-0" />
                  <div className="flex-1 h-4 rounded-md bg-slate-100 dark:bg-slate-800/50 overflow-hidden">
                    <div className="skeleton-pulse h-full rounded-md" style={{ width: `${w}%` }} />
                  </div>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function IncidentDetailSkeleton() {
  return (
    <div className="space-y-5" role="status" aria-busy="true" aria-label="Loading incident details">
      <span className="sr-only">Loading incident details</span>
      <div aria-hidden="true" className="space-y-5">
        <SkeletonBlock className="h-4 w-28 rounded-md" />

        {/* Header summary */}
        <div className="glass-surface rounded-2xl p-5 sm:p-6 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="space-y-2.5 flex-1 min-w-[220px]">
              <div className="flex items-center gap-2">
                <SkeletonBlock className="h-5 w-28 rounded-md" />
                <SkeletonBlock className="h-5 w-16 rounded-md" />
                <SkeletonBlock className="h-5 w-20 rounded-md" />
              </div>
              <SkeletonBlock className="h-7 w-3/4 max-w-lg rounded-lg" />
              <SkeletonBlock className="h-3.5 w-52 rounded-md" />
            </div>
            <div className="flex gap-2">
              <SkeletonBlock className="h-9 w-28 rounded-lg" />
              <SkeletonBlock className="h-9 w-28 rounded-lg" />
            </div>
          </div>

          {/* Stepper */}
          <div className="grid grid-cols-4 sm:grid-cols-7 gap-2 pt-2">
            {[0, 1, 2, 3, 4, 5, 6].map((i) => (
              <SkeletonBlock key={i} className="h-8 rounded-lg" />
            ))}
          </div>
        </div>

        {/* Tab strip */}
        <div className="flex gap-2 overflow-hidden">
          {[0, 1, 2, 3, 4].map((i) => (
            <SkeletonBlock key={i} className="h-9 w-24 shrink-0 rounded-lg" />
          ))}
        </div>

        {/* Content grid */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
          <div className="lg:col-span-2 glass-surface rounded-2xl p-5 space-y-4">
            <SkeletonBlock className="h-4 w-36 rounded-md" />
            <div className="space-y-2">
              <SkeletonBlock className="h-3.5 w-full rounded-md" />
              <SkeletonBlock className="h-3.5 w-11/12 rounded-md" />
              <SkeletonBlock className="h-3.5 w-4/5 rounded-md" />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2">
              {[0, 1, 2, 3].map((i) => (
                <div key={i} className="rounded-xl border border-slate-200/70 dark:border-slate-800/70 p-3.5 space-y-2">
                  <SkeletonBlock className="h-2.5 w-20 rounded-md" />
                  <SkeletonBlock className="h-4 w-32 rounded-md" />
                </div>
              ))}
            </div>
          </div>
          <div className="glass-surface rounded-2xl p-5 space-y-3">
            <SkeletonBlock className="h-4 w-32 rounded-md" />
            {[0, 1, 2, 3].map((i) => (
              <div key={i} className="flex items-start gap-3 py-1.5">
                <SkeletonBlock className="h-6 w-6 rounded-full shrink-0" />
                <div className="flex-1 space-y-1.5">
                  <SkeletonBlock className="h-3 w-4/5 rounded-md" />
                  <SkeletonBlock className="h-2.5 w-1/2 rounded-md" />
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

export function TableSkeleton({
  rows = 5,
  cols = 5,
  label = 'Loading table',
}: {
  rows?: number;
  cols?: number;
  label?: string;
}) {
  return (
    <div
      className="glass-surface rounded-2xl p-5 space-y-4 overflow-hidden"
      role="status"
      aria-busy="true"
      aria-label={label}
    >
      <span className="sr-only">{label}</span>
      <div aria-hidden="true" className="space-y-4">
        <div className="flex items-center justify-between gap-3">
          <SkeletonBlock className="h-4 w-40 rounded-md" />
          <SkeletonBlock className="h-8 w-24 rounded-lg" />
        </div>
        <div className="grid gap-3" style={{ gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))` }}>
          {Array.from({ length: cols }).map((_, c) => (
            <SkeletonBlock key={c} className="h-3 w-3/4 rounded-md" />
          ))}
        </div>
        <div className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
          {Array.from({ length: rows }).map((_, r) => (
            <div
              key={r}
              className="grid gap-3 py-3 items-center"
              style={{ gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))` }}
            >
              {Array.from({ length: cols }).map((__, c) => (
                <SkeletonBlock
                  key={c}
                  className={`h-3.5 rounded-md ${c === 0 ? 'w-11/12' : c === cols - 1 ? 'w-14 ml-auto' : 'w-4/5'}`}
                />
              ))}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export function InboxSkeleton({ label = 'Loading requests' }: { label?: string }) {
  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-4" role="status" aria-busy="true" aria-label={label}>
      <span className="sr-only">{label}</span>
      <div className="lg:col-span-5 space-y-3" aria-hidden="true">
        {[0, 1, 2, 3].map((i) => (
          <div key={i} className="glass-surface rounded-2xl p-4 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <SkeletonBlock className="h-4 w-36 rounded-md" />
              <SkeletonBlock className="h-5 w-16 rounded-md" />
            </div>
            <SkeletonBlock className="h-3 w-4/5 rounded-md" />
            <div className="flex items-center gap-2 pt-1">
              <SkeletonBlock className="h-3 w-20 rounded-md" />
              <SkeletonBlock className="h-3 w-24 rounded-md" />
            </div>
          </div>
        ))}
      </div>
      <div className="lg:col-span-7 glass-surface rounded-2xl p-5 sm:p-6 space-y-4" aria-hidden="true">
        <div className="flex items-start justify-between gap-3">
          <div className="space-y-2 flex-1">
            <SkeletonBlock className="h-5 w-48 rounded-md" />
            <SkeletonBlock className="h-3 w-64 rounded-md" />
          </div>
          <SkeletonBlock className="h-6 w-20 rounded-md" />
        </div>
        <div className="space-y-2 pt-2">
          <SkeletonBlock className="h-3.5 w-full rounded-md" />
          <SkeletonBlock className="h-3.5 w-11/12 rounded-md" />
          <SkeletonBlock className="h-3.5 w-2/3 rounded-md" />
        </div>
        <div className="flex flex-wrap gap-2 pt-4">
          <SkeletonBlock className="h-9 w-28 rounded-lg" />
          <SkeletonBlock className="h-9 w-28 rounded-lg" />
        </div>
      </div>
    </div>
  );
}

export function FeedSkeleton({ rows = 4 }: { rows?: number }) {
  return (
    <div className="divide-y divide-slate-200/70 dark:divide-slate-800/70" role="status" aria-busy="true" aria-label="Loading threat feed">
      <span className="sr-only">Loading threat feed</span>
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="py-3 flex items-center justify-between gap-3" aria-hidden="true">
          <div className="flex items-center gap-3 flex-1 min-w-0">
            <SkeletonBlock className="h-8 w-8 rounded-lg shrink-0" />
            <div className="space-y-1.5 flex-1 min-w-0">
              <SkeletonBlock className={`h-3.5 rounded-md ${i % 2 === 0 ? 'w-3/5' : 'w-1/2'}`} />
              <SkeletonBlock className="h-2.5 w-2/5 rounded-md" />
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <SkeletonBlock className="h-5 w-16 rounded-md" />
            <SkeletonBlock className="hidden sm:block h-5 w-12 rounded-md" />
          </div>
        </div>
      ))}
    </div>
  );
}

export function MapSkeleton() {
  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-5" role="status" aria-busy="true" aria-label="Loading threat map">
      <span className="sr-only">Loading threat map</span>
      <div
        aria-hidden="true"
        className="lg:col-span-8 rounded-xl border border-slate-200/80 dark:border-slate-800/80 p-4 flex flex-col justify-between min-h-[300px] sm:min-h-[340px] bg-slate-50/70 dark:bg-slate-950/60"
      >
        <div className="flex items-center justify-between gap-2">
          <SkeletonBlock className="h-4 w-32 rounded-md" />
          <div className="flex gap-1.5">
            <SkeletonBlock className="h-6 w-14 rounded-md" />
            <SkeletonBlock className="h-6 w-14 rounded-md" />
          </div>
        </div>
        <SkeletonBlock className="flex-1 my-4 rounded-xl min-h-[190px]" />
        <div className="flex items-center justify-between gap-2">
          <SkeletonBlock className="h-3 w-40 rounded-md" />
          <SkeletonBlock className="h-3 w-24 rounded-md" />
        </div>
      </div>
      <div
        aria-hidden="true"
        className="lg:col-span-4 rounded-xl border border-slate-200/80 dark:border-slate-800/80 p-4 space-y-3"
      >
        <SkeletonBlock className="h-4 w-32 rounded-md" />
        <SkeletonBlock className="h-3 w-48 rounded-md" />
        <div className="space-y-2.5 pt-2">
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="rounded-lg border border-slate-200/60 dark:border-slate-800/60 p-3 space-y-1.5">
              <SkeletonBlock className="h-3 w-3/4 rounded-md" />
              <SkeletonBlock className="h-2.5 w-1/2 rounded-md" />
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export function FormCardSkeleton({ label = 'Loading form' }: { label?: string }) {
  return (
    <div className="space-y-5 max-w-3xl" role="status" aria-busy="true" aria-label={label}>
      <span className="sr-only">{label}</span>
      <div aria-hidden="true" className="space-y-2">
        <SkeletonBlock className="h-7 w-48 rounded-lg" />
        <SkeletonBlock className="h-3.5 w-80 max-w-full rounded-md" />
      </div>
      <div aria-hidden="true" className="glass-surface rounded-2xl p-6 space-y-5">
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          {[0, 1].map((i) => (
            <div key={i} className="space-y-2">
              <SkeletonBlock className="h-3 w-24 rounded-md" />
              <SkeletonBlock className="h-10 w-full rounded-xl" />
            </div>
          ))}
        </div>
        <div className="space-y-2">
          <SkeletonBlock className="h-3 w-32 rounded-md" />
          <SkeletonBlock className="h-24 w-full rounded-xl" />
        </div>
        <div className="flex justify-end gap-2 pt-2">
          <SkeletonBlock className="h-10 w-36 rounded-xl" />
        </div>
      </div>
    </div>
  );
}

export function ActivationSkeleton() {
  return (
    <div className="space-y-4 py-2" role="status" aria-busy="true" aria-label="Verifying activation link">
      <span className="sr-only">Verifying activation link</span>
      <div aria-hidden="true" className="space-y-3">
        <SkeletonBlock className="h-4 w-3/4 rounded-md" />
        <SkeletonBlock className="h-10 w-full rounded-xl" />
        <SkeletonBlock className="h-10 w-full rounded-xl" />
        <SkeletonBlock className="h-10 w-full rounded-xl mt-2" />
      </div>
    </div>
  );
}

export function SearchResultsSkeleton({ rows = 3 }: { rows?: number }) {
  return (
    <div className="space-y-1.5 px-1 py-1" role="status" aria-busy="true" aria-label="Searching authorized records">
      <span className="sr-only">Searching authorized records</span>
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="flex items-center justify-between gap-3 px-2 py-2 rounded-lg" aria-hidden="true">
          <div className="flex items-center gap-2.5 flex-1">
            <SkeletonBlock className="h-4 w-4 rounded" />
            <SkeletonBlock className={`h-3 rounded-md ${i % 2 === 0 ? 'w-44' : 'w-32'}`} />
          </div>
          <SkeletonBlock className="h-4 w-16 rounded-md" />
        </div>
      ))}
    </div>
  );
}

export function InlineErrorBanner({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/60 px-4 py-3 text-xs text-rose-700 dark:text-rose-300"
    >
      <span className="flex items-center gap-2">
        <AlertTriangle className="w-4 h-4 shrink-0" />
        <span>{message}</span>
      </span>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="inline-flex items-center gap-1 rounded-md border border-rose-300 dark:border-rose-700 px-2.5 py-1 font-medium hover:bg-rose-100 dark:hover:bg-rose-900/50"
        >
          <RefreshCw className="w-3 h-3" /> Retry
        </button>
      )}
    </div>
  );
}
