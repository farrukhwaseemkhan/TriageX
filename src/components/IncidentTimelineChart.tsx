import React, { useMemo, useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ComposedChart,
  Line,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Activity, CalendarDays } from 'lucide-react';

export interface TimelineBucket {
  date: string;
  label: string;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unassigned: number;
  resolved?: number;
  closed: number;
}

type RangeKey = 7 | 14 | 30 | 90;
type ChartView = 'volume' | 'severity' | 'cumulative';

const RANGE_OPTIONS: Array<{ key: RangeKey; label: string }> = [
  { key: 7, label: '7D' },
  { key: 14, label: '14D' },
  { key: 30, label: '30D' },
  { key: 90, label: '90D' },
];

const VIEW_OPTIONS: Array<{ key: ChartView; label: string }> = [
  { key: 'volume', label: 'Volume' },
  { key: 'severity', label: 'By severity' },
  { key: 'cumulative', label: 'Cumulative' },
];

const SEVERITY_SERIES = [
  { key: 'critical', label: 'Critical', color: '#E45454' },
  { key: 'high', label: 'High', color: '#F09050' },
  { key: 'medium', label: 'Medium', color: '#FCCC6C' },
  { key: 'low', label: 'Low', color: '#3CB484' },
  { key: 'unassigned', label: 'Pending triage', color: '#8A9896' },
] as const;

type SeveritySeriesKey = (typeof SEVERITY_SERIES)[number]['key'];

interface ComputedPoint extends TimelineBucket {
  resolvedCount: number;
  movingAvg: number;
  cumulativeReported: number;
  cumulativeResolved: number;
  cumulativeClosed: number;
}

function TimelineTooltip({
  active,
  payload,
  view,
}: {
  active?: boolean;
  payload?: Array<{ payload: ComputedPoint }>;
  view: ChartView;
}) {
  if (!active || !payload || payload.length === 0) return null;
  const pt = payload[0].payload;

  return (
    <div className="rounded-xl bg-slate-950/95 border border-slate-800 px-3.5 py-2.5 text-xs text-slate-100 shadow-xl min-w-[190px]">
      <div className="flex items-center justify-between gap-4 pb-1.5 mb-1.5 border-b border-slate-800">
        <span className="font-semibold text-white">{pt.label}</span>
        <span className="font-mono text-[11px] text-slate-400 tabular-nums">{pt.date}</span>
      </div>

      {view === 'volume' && (
        <div className="space-y-1">
          <div className="flex items-center justify-between gap-4">
            <span className="text-sky-300">Reported incidents</span>
            <span className="font-mono font-semibold tabular-nums">{pt.total}</span>
          </div>
          <div className="flex items-center justify-between gap-4">
            <span className="text-emerald-300">Resolved incidents</span>
            <span className="font-mono font-semibold tabular-nums">{pt.resolvedCount}</span>
          </div>
          <div className="flex items-center justify-between gap-4">
            <span className="text-teal-300">Closed incidents</span>
            <span className="font-mono font-semibold tabular-nums">{pt.closed}</span>
          </div>
          <div className="flex items-center justify-between gap-4">
            <span className="text-slate-300">3-day avg</span>
            <span className="font-mono tabular-nums">{pt.movingAvg.toFixed(1)}</span>
          </div>
        </div>
      )}

      {view === 'severity' && (
        <div className="space-y-1">
          {SEVERITY_SERIES.map((s) => (
            <div key={s.key} className="flex items-center justify-between gap-4">
              <span className="inline-flex items-center gap-1.5 text-slate-200">
                <span className="w-2 h-2 rounded-xs shrink-0" style={{ backgroundColor: s.color }} aria-hidden="true" />
                {s.label}
              </span>
              <span className="font-mono tabular-nums">{pt[s.key]}</span>
            </div>
          ))}
          <div className="flex items-center justify-between gap-4 pt-1 mt-1 border-t border-slate-800 font-semibold">
            <span>Total</span>
            <span className="font-mono tabular-nums">{pt.total}</span>
          </div>
        </div>
      )}

      {view === 'cumulative' && (
        <div className="space-y-1">
          <div className="flex items-center justify-between gap-4">
            <span className="text-sky-300">Cumulative reported</span>
            <span className="font-mono font-semibold tabular-nums">{pt.cumulativeReported}</span>
          </div>
          <div className="flex items-center justify-between gap-4">
            <span className="text-emerald-300">Cumulative resolved</span>
            <span className="font-mono font-semibold tabular-nums">{pt.cumulativeResolved}</span>
          </div>
          <div className="flex items-center justify-between gap-4">
            <span className="text-teal-300">Cumulative closed</span>
            <span className="font-mono font-semibold tabular-nums">{pt.cumulativeClosed}</span>
          </div>
          <div className="flex items-center justify-between gap-4 pt-1 mt-1 border-t border-slate-800">
            <span className="text-slate-300">Net open delta</span>
            <span className="font-mono tabular-nums">{Math.max(0, pt.cumulativeReported - pt.cumulativeClosed)}</span>
          </div>
        </div>
      )}
    </div>
  );
}

export function IncidentTimelineChart({
  data,
  onOpenQueue,
}: {
  data: TimelineBucket[];
  onOpenQueue?: () => void;
}) {
  const [range, setRange] = useState<RangeKey>(30);
  const [view, setView] = useState<ChartView>('volume');
  const [hiddenSeverities, setHiddenSeverities] = useState<Set<SeveritySeriesKey>>(new Set());

  const { chartData, stats, hasAnyData } = useMemo(() => {
    const sliced = data.slice(-range);
    let runningReported = 0;
    let runningResolved = 0;
    let runningClosed = 0;
    let critHighSum = 0;
    let peakTotal = 0;
    let peakDayLabel = '';

    const enriched: ComputedPoint[] = sliced.map((bucket, idx) => {
      const resolvedCount = bucket.resolved ?? 0;
      runningReported += bucket.total;
      runningResolved += resolvedCount;
      runningClosed += bucket.closed;
      critHighSum += bucket.critical + bucket.high;
      if (bucket.total > peakTotal) {
        peakTotal = bucket.total;
        peakDayLabel = bucket.label;
      }
      const winStart = Math.max(0, idx - 2);
      const winSlice = sliced.slice(winStart, idx + 1);
      const movingAvg = winSlice.reduce((sum, item) => sum + item.total, 0) / winSlice.length;
      return {
        ...bucket,
        resolvedCount,
        movingAvg: Number(movingAvg.toFixed(2)),
        cumulativeReported: runningReported,
        cumulativeResolved: runningResolved,
        cumulativeClosed: runningClosed,
      };
    });

    const days = Math.max(1, sliced.length);
    const dailyAvg = runningReported / days;
    const critHighPct = runningReported > 0 ? Math.round((critHighSum / runningReported) * 100) : 0;

    return {
      chartData: enriched,
      hasAnyData: runningReported > 0 || runningResolved > 0 || runningClosed > 0,
      stats: {
        totalReported: runningReported,
        totalResolved: runningResolved,
        totalClosed: runningClosed,
        dailyAvg,
        critHighSum,
        critHighPct,
        peakLabel: peakTotal > 0 ? `${peakDayLabel} (${peakTotal})` : 'None',
      },
    };
  }, [data, range]);

  const xInterval = range === 90 ? 11 : range === 30 ? 3 : range === 14 ? 1 : 0;

  function toggleSeverity(key: SeveritySeriesKey) {
    setHiddenSeverities((prev) => {
      const next = new Set(prev);
      if (next.has(key)) {
        next.delete(key);
      } else if (next.size < SEVERITY_SERIES.length - 1) {
        next.add(key);
      }
      return next;
    });
  }

  return (
    <section
      aria-label="Incident frequency timeline chart"
      className="glass-surface rounded-2xl p-5 sm:p-6 space-y-5"
    >
      {/* Header + Controls */}
      <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <CalendarDays className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Incident frequency over time</span>
            <span aria-hidden="true">·</span>
            <span>UTC daily buckets</span>
          </div>
          <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
            Security Incident Timeline
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {/* View mode selector */}
          <div
            role="group"
            aria-label="Chart view mode"
            className="inline-flex items-center gap-0.5 p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200/70 dark:border-slate-700/60"
          >
            {VIEW_OPTIONS.map((opt) => (
              <button
                key={opt.key}
                type="button"
                onClick={() => setView(opt.key)}
                className={`px-2.5 py-1.5 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                  view === opt.key
                    ? 'bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {/* Timeframe selector */}
          <div
            role="group"
            aria-label="Timeframe"
            className="inline-flex items-center gap-0.5 p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200/70 dark:border-slate-700/60"
          >
            {RANGE_OPTIONS.map((opt) => (
              <button
                key={opt.key}
                type="button"
                onClick={() => setRange(opt.key)}
                className={`px-2.5 py-1.5 rounded-md text-xs font-medium tabular-nums whitespace-nowrap shrink-0 transition-colors ${
                  range === opt.key
                    ? 'bg-blue-700 text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Inline KPI summary strip (unboxed, hairline separated) */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4 py-3.5 border-y border-slate-200/80 dark:border-slate-800/80">
        <div>
          <p className="text-xs text-slate-500 dark:text-slate-400">Reported ({range}d)</p>
          <p className="mt-0.5 font-display text-xl font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
            {stats.totalReported}
            <span className="ml-2 text-xs font-normal text-emerald-700 dark:text-emerald-400 tabular-nums">
              {stats.totalResolved} resolved
            </span>
            <span className="ml-1.5 text-xs font-normal text-slate-500 dark:text-slate-400 tabular-nums">
              · {stats.totalClosed} closed
            </span>
          </p>
        </div>
        <div>
          <p className="text-xs text-slate-500 dark:text-slate-400">Daily average</p>
          <p className="mt-0.5 font-display text-xl font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
            {stats.dailyAvg.toFixed(2)}
            <span className="ml-1.5 text-xs font-normal text-slate-500 dark:text-slate-400">/ day</span>
          </p>
        </div>
        <div>
          <p className="text-xs text-slate-500 dark:text-slate-400">Peak intake day</p>
          <p className="mt-0.5 font-display text-xl font-semibold text-slate-900 dark:text-slate-100 tabular-nums truncate">
            {stats.peakLabel}
          </p>
        </div>
        <div>
          <p className="text-xs text-slate-500 dark:text-slate-400">Critical &amp; high share</p>
          <p className="mt-0.5 font-display text-xl font-semibold text-rose-700 dark:text-rose-400 tabular-nums">
            {stats.critHighPct}%
            <span className="ml-2 text-xs font-normal text-slate-500 dark:text-slate-400 tabular-nums">
              {stats.critHighSum} incidents
            </span>
          </p>
        </div>
      </div>

      {/* Chart viewport */}
      {!hasAnyData ? (
        <div className="h-72 flex flex-col items-center justify-center text-center gap-3 px-4">
          <Activity className="w-7 h-7 text-slate-400" aria-hidden="true" />
          <div className="space-y-1">
            <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
              No incidents recorded in the last {range} days
            </p>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Try expanding the timeframe to 30D or 90D to inspect earlier activity.
            </p>
          </div>
          <div className="flex items-center gap-3">
            {range !== 90 && (
              <button
                type="button"
                onClick={() => setRange(90)}
                className="px-3.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                Show 90D history
              </button>
            )}
            {onOpenQueue && (
              <button
                type="button"
                onClick={onOpenQueue}
                className="px-3.5 py-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white text-xs font-medium whitespace-nowrap"
              >
                Open Incident Queue
              </button>
            )}
          </div>
        </div>
      ) : (
        <div className="h-72 w-full">
          <ResponsiveContainer width="100%" height="100%">
            {view === 'volume' ? (
              <ComposedChart data={chartData} margin={{ top: 10, right: 12, left: -16, bottom: 4 }}>
                <defs>
                  <linearGradient id="timelineVolumeFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#2DD4BF" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="#2DD4BF" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="rgba(138,152,150,0.16)" />
                <XAxis
                  dataKey="label"
                  tick={{ fontSize: 11, fill: '#8A9896' }}
                  axisLine={false}
                  tickLine={false}
                  interval={xInterval}
                />
                <YAxis
                  tick={{ fontSize: 11, fill: '#8A9896' }}
                  axisLine={false}
                  tickLine={false}
                  allowDecimals={false}
                />
                <Tooltip
                  content={<TimelineTooltip view="volume" />}
                  cursor={{ stroke: 'rgba(84,228,228,0.32)', strokeWidth: 1 }}
                />
                <Bar
                  dataKey="resolvedCount"
                  name="Resolved"
                  fill="#3CB484"
                  fillOpacity={0.85}
                  barSize={range === 90 ? 4 : range === 30 ? 8 : 14}
                  radius={[4, 4, 0, 0]}
                  isAnimationActive={true}
                  animationDuration={450}
                />
                <Bar
                  dataKey="closed"
                  name="Closed"
                  fill="#0F766E"
                  fillOpacity={0.8}
                  barSize={range === 90 ? 4 : range === 30 ? 8 : 14}
                  radius={[4, 4, 0, 0]}
                  isAnimationActive={true}
                  animationDuration={450}
                />
                <Area
                  type="monotone"
                  dataKey="total"
                  name="Reported"
                  stroke="#14B8A6"
                  strokeWidth={2}
                  fill="url(#timelineVolumeFill)"
                  activeDot={{ r: 4, fill: '#14B8A6', stroke: '#FFFFFF', strokeWidth: 2 }}
                  isAnimationActive={true}
                  animationDuration={450}
                />
                <Line
                  type="monotone"
                  dataKey="movingAvg"
                  name="3-day avg"
                  stroke="#8A9896"
                  strokeWidth={1.5}
                  strokeDasharray="4 4"
                  dot={false}
                  isAnimationActive={true}
                  animationDuration={450}
                />
              </ComposedChart>
            ) : view === 'severity' ? (
              <BarChart data={chartData} margin={{ top: 10, right: 12, left: -16, bottom: 4 }}>
                <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="rgba(138,152,150,0.16)" />
                <XAxis
                  dataKey="label"
                  tick={{ fontSize: 11, fill: '#8A9896' }}
                  axisLine={false}
                  tickLine={false}
                  interval={xInterval}
                />
                <YAxis
                  tick={{ fontSize: 11, fill: '#8A9896' }}
                  axisLine={false}
                  tickLine={false}
                  allowDecimals={false}
                />
                <Tooltip content={<TimelineTooltip view="severity" />} cursor={{ fill: 'rgba(84,228,228,0.08)' }} />
                {SEVERITY_SERIES.map((s) =>
                  hiddenSeverities.has(s.key) ? null : (
                    <Bar
                      key={s.key}
                      dataKey={s.key}
                      stackId="sev"
                      fill={s.color}
                      barSize={range === 90 ? 6 : range === 30 ? 12 : 22}
                    />
                  )
                )}
              </BarChart>
            ) : (
              <AreaChart data={chartData} margin={{ top: 10, right: 12, left: -16, bottom: 4 }}>
                <defs>
                  <linearGradient id="cumReportedFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#2DD4BF" stopOpacity={0.24} />
                    <stop offset="95%" stopColor="#2DD4BF" stopOpacity={0.01} />
                  </linearGradient>
                  <linearGradient id="cumClosedFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#0F766E" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="#0F766E" stopOpacity={0.01} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="rgba(138,152,150,0.16)" />
                <XAxis
                  dataKey="label"
                  tick={{ fontSize: 11, fill: '#8A9896' }}
                  axisLine={false}
                  tickLine={false}
                  interval={xInterval}
                />
                <YAxis
                  tick={{ fontSize: 11, fill: '#8A9896' }}
                  axisLine={false}
                  tickLine={false}
                  allowDecimals={false}
                />
                <Tooltip content={<TimelineTooltip view="cumulative" />} />
                <Area
                  type="monotone"
                  dataKey="cumulativeReported"
                  stroke="#2DD4BF"
                  strokeWidth={2}
                  fill="url(#cumReportedFill)"
                  isAnimationActive={true}
                  animationDuration={450}
                />
                <Area
                  type="monotone"
                  dataKey="cumulativeResolved"
                  stroke="#3CB484"
                  strokeWidth={2}
                  fillOpacity={0}
                  isAnimationActive={true}
                  animationDuration={450}
                />
                <Area
                  type="monotone"
                  dataKey="cumulativeClosed"
                  stroke="#14B8A6"
                  strokeWidth={2}
                  fill="url(#cumClosedFill)"
                  isAnimationActive={true}
                  animationDuration={450}
                />
              </AreaChart>
            )}
          </ResponsiveContainer>
        </div>
      )}

      {/* Interactive Legend Footer */}
      <div className="flex flex-wrap items-center justify-between gap-3 pt-1 text-xs text-slate-600 dark:text-slate-400">
        {view === 'volume' && (
          <div className="flex flex-wrap items-center gap-4">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-blue-700" aria-hidden="true" />
              Reported
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-emerald-600" aria-hidden="true" />
              Resolved
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-teal-700" aria-hidden="true" />
              Closed
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-4 border-t border-dashed border-slate-500" aria-hidden="true" />
              3-day moving avg
            </span>
          </div>
        )}

        {view === 'severity' && (
          <div className="flex flex-wrap items-center gap-2">
            {SEVERITY_SERIES.map((s) => {
              const hidden = hiddenSeverities.has(s.key);
              return (
                <button
                  key={s.key}
                  type="button"
                  onClick={() => toggleSeverity(s.key)}
                  aria-pressed={!hidden}
                  className={`inline-flex items-center gap-1.5 px-2 py-1 rounded-md transition-opacity whitespace-nowrap ${
                    hidden ? 'opacity-40 line-through' : 'hover:bg-slate-100 dark:hover:bg-slate-800/70'
                  }`}
                >
                  <span className="w-2.5 h-2.5 rounded-xs shrink-0" style={{ backgroundColor: s.color }} aria-hidden="true" />
                  <span>{s.label}</span>
                </button>
              );
            })}
          </div>
        )}

        {view === 'cumulative' && (
          <div className="flex flex-wrap items-center gap-4">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-blue-700" aria-hidden="true" />
              Cumulative reported
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-emerald-600" aria-hidden="true" />
              Cumulative resolved
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-teal-700" aria-hidden="true" />
              Cumulative closed
            </span>
          </div>
        )}

        <span className="text-[11px] text-slate-500 dark:text-slate-400">
          {view === 'severity' ? 'Click a severity to toggle series' : 'Hover chart points for daily breakdown'}
        </span>
      </div>
    </section>
  );
}
