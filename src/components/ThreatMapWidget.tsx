import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  Globe2,
  Pause,
  Play,
  PlusCircle,
  RefreshCw,
  Shield,
} from 'lucide-react';
import { apiFetch, ApiError } from '../lib/api.ts';
import { formatPktDateTime, formatRelativeTime } from '../shared/format.ts';
import {
  CATEGORY_LABELS,
  SEVERITY_LABELS,
  type SeverityLevel,
  type ThreatMapResponse,
  type ThreatVectorItem,
  type UserProfile,
} from '../shared/types.ts';
import { SeverityBadge } from './UiPrimitives.tsx';
import { MapSkeleton } from './StatePrimitives.tsx';

type SeverityFilter = 'all' | SeverityLevel;
type RegionPreset = 'global' | 'south_asia' | 'europe_atlantic' | 'apac';

const SIMULATE_ROLES = new Set([
  'security_analyst',
  'incident_response',
  'security_manager',
  'it_admin',
]);

const REGION_VIEWBOXES: Record<RegionPreset, { label: string; viewBox: string }> = {
  global: { label: 'Global', viewBox: '10 25 980 410' },
  south_asia: { label: 'South Asia & MENA', viewBox: '555 110 280 175' },
  europe_atlantic: { label: 'Europe & Atlantic', viewBox: '215 65 445 215' },
  apac: { label: 'Asia-Pacific', viewBox: '645 90 340 295' },
};

// Equirectangular projection into 1000x500 map canvas
function project(lon: number, lat: number): { x: number; y: number } {
  return {
    x: Number((((lon + 180) / 360) * 1000).toFixed(1)),
    y: Number((((90 - lat) / 180) * 500).toFixed(1)),
  };
}

// Simplified geographical continent & major landmass outlines in 1000x500 equirectangular projection
const LANDMASS_PATHS = [
  // North & Central America
  'M 42 72 L 95 58 L 155 56 L 235 55 L 288 68 L 332 95 L 342 114 L 315 128 L 295 144 L 278 178 L 266 178 L 254 166 L 232 174 L 228 192 L 256 196 L 262 210 L 282 224 L 274 228 L 244 214 L 214 198 L 188 175 L 175 156 L 154 128 L 146 105 L 108 92 L 64 95 L 38 82 Z',
  // Greenland
  'M 326 32 L 382 20 L 446 32 L 436 66 L 392 86 L 354 84 L 342 62 Z',
  // South America
  'M 282 224 L 318 220 L 354 234 L 404 264 L 398 292 L 376 318 L 346 346 L 326 382 L 312 404 L 298 386 L 296 344 L 288 302 L 274 266 L 278 238 Z',
  // Europe (mainland + Scandinavia)
  'M 474 148 L 474 130 L 488 118 L 514 102 L 508 82 L 528 62 L 568 52 L 594 64 L 594 86 L 606 118 L 584 134 L 564 144 L 552 132 L 542 146 L 532 128 L 510 132 L 492 144 Z',
  // UK & Ireland
  'M 482 112 L 484 90 L 498 88 L 502 108 Z',
  // Africa
  'M 474 154 L 526 146 L 564 158 L 590 164 L 614 198 L 642 216 L 622 248 L 608 276 L 594 314 L 562 346 L 544 334 L 532 292 L 526 244 L 502 238 L 468 228 L 452 204 L 458 176 Z',
  // Madagascar
  'M 626 296 L 638 292 L 634 322 L 622 318 Z',
  // Eurasia / Asia mainland
  'M 576 138 L 596 122 L 612 96 L 642 66 L 710 46 L 792 38 L 882 48 L 968 66 L 946 102 L 916 112 L 882 128 L 856 154 L 836 164 L 826 184 L 804 202 L 802 222 L 788 246 L 774 232 L 766 204 L 748 198 L 724 230 L 702 198 L 682 184 L 664 192 L 642 210 L 622 212 L 596 174 L 590 162 Z',
  // Japan
  'M 862 160 L 880 150 L 896 130 L 904 136 L 888 156 L 870 166 Z',
  // Sumatra / Java / Borneo / Philippines
  'M 766 236 L 792 266 L 818 272 L 816 278 L 788 272 L 762 244 Z',
  'M 804 244 L 828 236 L 830 256 L 806 258 Z',
  'M 834 200 L 848 214 L 844 230 L 832 218 Z',
  // Australia & New Zealand
  'M 816 312 L 854 284 L 896 282 L 924 314 L 918 350 L 882 348 L 852 338 L 818 344 Z',
  'M 964 378 L 980 348 L 986 356 L 970 382 Z',
];

const SEVERITY_COLORS: Record<SeverityLevel, { stroke: string; fill: string; text: string }> = {
  critical: {
    stroke: '#E45454',
    fill: '#E45454',
    text: 'text-rose-700 dark:text-rose-400',
  },
  high: {
    stroke: '#F09050',
    fill: '#F09050',
    text: 'text-orange-700 dark:text-orange-400',
  },
  medium: {
    stroke: '#FCCC6C',
    fill: '#FCCC6C',
    text: 'text-amber-700 dark:text-amber-400',
  },
  low: {
    stroke: '#3CB484',
    fill: '#3CB484',
    text: 'text-teal-700 dark:text-teal-400',
  },
};

function buildArcPath(
  x1: number,
  y1: number,
  x2: number,
  y2: number
): string {
  const mx = (x1 + x2) / 2;
  const my = (y1 + y2) / 2;
  const dx = x2 - x1;
  const dy = y2 - y1;
  const dist = Math.hypot(dx, dy);
  // Arch height scales cleanly with distance, lifting northward for clean visual clarity
  const lift = Math.min(Math.max(dist * 0.24, 18), 95);
  return `M ${x1} ${y1} Q ${mx.toFixed(1)} ${(my - lift).toFixed(1)} ${x2} ${y2}`;
}

export function ThreatMapWidget({
  user,
  onSelectIncident,
}: {
  user: UserProfile;
  onSelectIncident: (id: string) => void;
}) {
  const [data, setData] = useState<ThreatMapResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [simulating, setSimulating] = useState(false);
  const [liveStream, setLiveStream] = useState(true);
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('all');
  const [targetFilter, setTargetFilter] = useState<string>('all');
  const [regionPreset, setRegionPreset] = useState<RegionPreset>('global');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const canSimulate = user.roles.some((r) => SIMULATE_ROLES.has(r));

  const fetchVectors = useCallback(
    async (silent = false) => {
      if (!silent) setRefreshing(true);
      try {
        const params = new URLSearchParams();
        if (severityFilter !== 'all') params.set('severity', severityFilter);
        if (targetFilter !== 'all') params.set('targetSite', targetFilter);
        const res = await apiFetch<ThreatMapResponse>(`/api/threat-map?${params.toString()}`);
        setData(res);
        setSelectedId((prev) => {
          if (prev && res.vectors.some((v) => v.id === prev)) return prev;
          return res.vectors[0]?.id ?? null;
        });
        setError(null);
      } catch (err) {
        setError(err instanceof ApiError ? err.message : 'Unable to load threat vector map.');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [severityFilter, targetFilter]
  );

  useEffect(() => {
    void fetchVectors(false);
  }, [fetchVectors]);

  useEffect(() => {
    if (!liveStream) return;
    const connectorUp = data?.connectorAvailable ?? true;
    if (!connectorUp) return;

    const timer = window.setInterval(() => {
      if (canSimulate) {
        void (async () => {
          try {
            await apiFetch('/api/threat-map/simulate', {
              method: 'POST',
              body: JSON.stringify({ mode: 'stream' }),
            });
          } catch {
            // Fall back to read-only refresh if unavailable or rate-limited
          } finally {
            await fetchVectors(true);
          }
        })();
      } else {
        void fetchVectors(true);
      }
    }, 12_000);

    return () => window.clearInterval(timer);
  }, [liveStream, canSimulate, data?.connectorAvailable, fetchVectors]);

  async function handleSimulateVector() {
    setSimulating(true);
    setError(null);
    try {
      const res = await apiFetch<{ vector: ThreatVectorItem }>('/api/threat-map/simulate', {
        method: 'POST',
        body: JSON.stringify({ mode: 'manual' }),
      });
      await fetchVectors(true);
      if (res.vector?.id) {
        setSelectedId(res.vector.id);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to simulate threat vector.');
    } finally {
      setSimulating(false);
    }
  }

  const vectors = data?.vectors ?? [];
  const connectorAvailable = data?.connectorAvailable ?? true;
  const summary = data?.summary ?? { activeVectors: 0, blockedEvents: 0, topOriginRegion: 'None' };

  const activeVector = useMemo(() => {
    const targetId = hoveredId ?? selectedId;
    return vectors.find((v) => v.id === targetId) ?? vectors[0] ?? null;
  }, [vectors, hoveredId, selectedId]);

  const targetFacilities = useMemo(() => {
    const map = new Map<string, { site: string; lat: number; lon: number; count: number }>();
    for (const v of vectors) {
      const existing = map.get(v.targetSite);
      if (existing) {
        existing.count += 1;
      } else {
        map.set(v.targetSite, {
          site: v.targetSite,
          lat: v.targetLat,
          lon: v.targetLon,
          count: 1,
        });
      }
    }
    return Array.from(map.values());
  }, [vectors]);

  const regionConfig = REGION_VIEWBOXES[regionPreset];

  return (
    <section
      aria-label="Simulated Geographical Threat Vector Map"
      className="glass-surface rounded-2xl p-5 space-y-4"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <Globe2 className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0" aria-hidden="true" />
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              Global Threat Vector Map
            </h2>
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Simulated · Origin-to-facility vectors
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            Active vectors: <strong className="text-slate-700 dark:text-slate-200">{summary.activeVectors}</strong>
            <span aria-hidden="true"> · </span>
            <span>
              <strong className="text-slate-700 dark:text-slate-200">{summary.blockedEvents.toLocaleString()}</strong> events blocked
            </span>
            <span aria-hidden="true"> · </span>
            <span>
              Top origin: <strong className="text-slate-700 dark:text-slate-200">{summary.topOriginRegion}</strong>
            </span>
            {data?.lastUpdatedAt && (
              <>
                <span aria-hidden="true"> · </span>
                <span>Updated {formatRelativeTime(data.lastUpdatedAt)}</span>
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
                <span>Live Vectors On</span>
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Vectors Paused</span>
              </>
            )}
          </button>

          {canSimulate && (
            <button
              type="button"
              onClick={() => void handleSimulateVector()}
              disabled={simulating || !connectorAvailable}
              className="inline-flex items-center gap-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 disabled:opacity-50"
            >
              <PlusCircle className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{simulating ? 'Emitting...' : 'Simulate Vector'}</span>
            </button>
          )}

          <button
            type="button"
            onClick={() => void fetchVectors(false)}
            disabled={refreshing}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap shrink-0 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Filters & Region Focus Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200/80 dark:border-slate-800/80 pt-3">
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Map region zoom focus">
          {(Object.keys(REGION_VIEWBOXES) as RegionPreset[]).map((preset) => {
            const active = regionPreset === preset;
            return (
              <button
                key={preset}
                type="button"
                onClick={() => setRegionPreset(preset)}
                className={`px-2.5 py-1 rounded-lg text-xs font-medium whitespace-nowrap transition-colors ${
                  active
                    ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70'
                }`}
              >
                {REGION_VIEWBOXES[preset].label}
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2">
            <label htmlFor="map-severity-filter" className="text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
              Severity
            </label>
            <select
              id="map-severity-filter"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value as SeverityFilter)}
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1 text-xs text-slate-800 dark:text-slate-200 focus:outline-none focus:ring-2 focus:ring-blue-600"
            >
              <option value="all">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>

          <div className="flex items-center gap-2">
            <label htmlFor="map-target-filter" className="text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
              Target facility
            </label>
            <select
              id="map-target-filter"
              value={targetFilter}
              onChange={(e) => setTargetFilter(e.target.value)}
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1 text-xs text-slate-800 dark:text-slate-200 focus:outline-none focus:ring-2 focus:ring-blue-600"
            >
              <option value="all">All IndusGrid sites</option>
              <option value="Karachi HQ">Karachi HQ</option>
              <option value="Lahore SCADA Node">Lahore SCADA Node</option>
              <option value="Islamabad Edge Gateway">Islamabad Edge Gateway</option>
            </select>
          </div>
        </div>
      </div>

      {!connectorAvailable && (
        <div
          role="status"
          className="flex items-center gap-2 rounded-lg border border-amber-200 dark:border-amber-800/70 bg-amber-50/80 dark:bg-amber-950/40 px-3 py-2 text-xs text-amber-800 dark:text-amber-300"
        >
          <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
          <span title="SIEM &amp; Threat Intelligence Telemetry">
            Security Log System and Known Threat Information connections are unavailable. Showing saved sample signals with live simulation paused.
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

      {/* Map + Inspector Split */}
      {loading ? (
        <MapSkeleton />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
          {/* Interactive SVG Map */}
          <div className="lg:col-span-8 flex flex-col justify-between rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/90 dark:bg-slate-950/75 overflow-hidden">
            <div className="relative flex-1 min-h-[280px] sm:min-h-[340px]">
              <svg
                viewBox={regionConfig.viewBox}
                role="img"
                aria-label={`Interactive world map showing ${vectors.length} simulated incident vectors targeting IndusGrid facilities`}
                className="w-full h-full block select-none"
                preserveAspectRatio="xMidYMid meet"
              >
                {/* Graticule grid (30-deg meridians & parallels) */}
                <g className="stroke-slate-200/80 dark:stroke-slate-800/70" strokeWidth="0.6">
                  {[-120, -60, 0, 60, 120].map((lon) => {
                    const p = project(lon, 0);
                    return <line key={`lon-${lon}`} x1={p.x} y1={0} x2={p.x} y2={500} strokeDasharray="2 3" />;
                  })}
                  {[-30, 0, 30, 60].map((lat) => {
                    const p = project(0, lat);
                    return <line key={`lat-${lat}`} x1={0} y1={p.y} x2={1000} y2={p.y} strokeDasharray="2 3" />;
                  })}
                </g>

                {/* Continents */}
                <g className="fill-slate-200/90 dark:fill-slate-800/90 stroke-slate-300 dark:stroke-slate-700" strokeWidth="0.8">
                  {LANDMASS_PATHS.map((d, idx) => (
                    <path key={idx} d={d} strokeLinejoin="round" />
                  ))}
                </g>

                {/* Attack Vectors (Curved Arcs) */}
                <g>
                  {vectors.map((v) => {
                    const src = project(v.originLon, v.originLat);
                    const dst = project(v.targetLon, v.targetLat);
                    const d = buildArcPath(src.x, src.y, dst.x, dst.y);
                    const isActive = activeVector?.id === v.id;
                    const color = SEVERITY_COLORS[v.severity].stroke;
                    return (
                      <g
                        key={`arc-${v.id}`}
                        className="cursor-pointer"
                        onClick={() => setSelectedId(v.id)}
                        onMouseEnter={() => setHoveredId(v.id)}
                        onMouseLeave={() => setHoveredId(null)}
                      >
                        {/* Invisible wide hit path for easy clicking */}
                        <path d={d} fill="none" stroke="transparent" strokeWidth={12} />
                        <path
                          d={d}
                          fill="none"
                          stroke={color}
                          strokeWidth={isActive ? 2.4 : 1.3}
                          strokeOpacity={isActive ? 0.95 : 0.42}
                          strokeLinecap="round"
                          strokeDasharray={isActive ? '5 3' : '3 4'}
                        >
                          {isActive && (
                            <animate
                              attributeName="stroke-dashoffset"
                              from="24"
                              to="0"
                              dur="1.4s"
                              repeatCount="indefinite"
                            />
                          )}
                        </path>
                      </g>
                    );
                  })}
                </g>

                {/* Origin Nodes */}
                <g>
                  {vectors.map((v) => {
                    const src = project(v.originLon, v.originLat);
                    const isActive = activeVector?.id === v.id;
                    const fill = SEVERITY_COLORS[v.severity].fill;
                    return (
                      <g
                        key={`origin-${v.id}`}
                        transform={`translate(${src.x}, ${src.y})`}
                        className="cursor-pointer"
                        onClick={() => setSelectedId(v.id)}
                        onMouseEnter={() => setHoveredId(v.id)}
                        onMouseLeave={() => setHoveredId(null)}
                      >
                        <circle r={isActive ? 10 : 7} fill="transparent" />
                        {isActive && (
                          <circle r={7.5} fill={fill} fillOpacity={0.22} stroke={fill} strokeWidth={1} />
                        )}
                        <circle
                          r={isActive ? 4.2 : 3}
                          fill={fill}
                          stroke="#ffffff"
                          strokeWidth={1}
                        />
                        {(isActive || regionPreset !== 'global') && (
                          <text
                            x={6}
                            y={-5}
                            className="fill-slate-800 dark:fill-slate-100 text-[8.5px] font-medium pointer-events-none"
                            style={{ paintOrder: 'stroke', strokeWidth: 2.5 }}
                          >
                            {v.originCity} ({v.originCode})
                          </text>
                        )}
                      </g>
                    );
                  })}
                </g>

                {/* Target IndusGrid Facility Nodes (Diamond markers) */}
                <g>
                  {targetFacilities.map((site) => {
                    const pt = project(site.lon, site.lat);
                    const isHighlighted = activeVector?.targetSite === site.site;
                    return (
                      <g key={site.site} transform={`translate(${pt.x}, ${pt.y})`}>
                        <polygon
                          points="0,-5.5 5.5,0 0,5.5 -5.5,0"
                          fill="#2DD4BF"
                          stroke="#070C0C"
                          strokeWidth={1.2}
                        />
                        {(isHighlighted || regionPreset === 'south_asia') && (
                          <text
                            x={8}
                            y={3}
                            className="fill-blue-800 dark:fill-blue-300 text-[8.5px] font-semibold pointer-events-none"
                          >
                            {site.site}
                          </text>
                        )}
                      </g>
                    );
                  })}
                </g>
              </svg>
            </div>

            {/* Map Legend Bar */}
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 dark:border-slate-800 px-3.5 py-2 text-[11px] text-slate-600 dark:text-slate-400">
              <div className="flex flex-wrap items-center gap-3">
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-full bg-rose-600 inline-block" aria-hidden="true" />
                  <span>Critical origin</span>
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-full bg-orange-600 inline-block" aria-hidden="true" />
                  <span>High</span>
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-full bg-amber-600 inline-block" aria-hidden="true" />
                  <span>Medium</span>
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-full bg-teal-600 inline-block" aria-hidden="true" />
                  <span>Low</span>
                </span>
              </div>
              <span className="inline-flex items-center gap-1.5 font-medium text-blue-700 dark:text-blue-400">
                <Shield className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Diamond: IndusGrid target site</span>
              </span>
            </div>
          </div>

          {/* Right Vector Inspector + Selectable Vector Feed */}
          <div className="lg:col-span-4 flex flex-col justify-between gap-4">
            {activeVector ? (
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 p-4 space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      {activeVector.originCity}, {activeVector.originCountry} → {activeVector.targetSite}
                    </p>
                    <h3 className="mt-0.5 text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {activeVector.attackVector}
                    </h3>
                  </div>
                  <SeverityBadge severity={activeVector.severity} />
                </div>

                <dl className="grid grid-cols-2 gap-x-3 gap-y-2 text-xs border-t border-slate-200/80 dark:border-slate-800/80 pt-3">
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Simulated Source IP</dt>
                    <dd className="font-mono font-medium text-slate-800 dark:text-slate-200 tabular-nums">
                      {activeVector.sourceIp}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Protocol</dt>
                    <dd className="font-mono font-medium text-slate-800 dark:text-slate-200">
                      {activeVector.protocol}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Observed Events</dt>
                    <dd className="font-medium text-slate-800 dark:text-slate-200 tabular-nums">
                      {activeVector.eventCount.toLocaleString()} ({activeVector.blockedRate}% blocked)
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Category</dt>
                    <dd className="font-medium text-slate-800 dark:text-slate-200 truncate" title={CATEGORY_LABELS[activeVector.category]}>
                      {CATEGORY_LABELS[activeVector.category]}
                    </dd>
                  </div>
                </dl>

                <div className="flex items-center justify-between gap-2 border-t border-slate-200/80 dark:border-slate-800/80 pt-2.5 text-xs">
                  <span className="text-slate-500 dark:text-slate-400 tabular-nums">
                    {formatPktDateTime(activeVector.observedAt)}
                  </span>
                  {activeVector.incidentId && activeVector.incidentDisplayId && (
                    <button
                      type="button"
                      onClick={() => onSelectIncident(activeVector.incidentId!)}
                      className="inline-flex items-center gap-1 font-mono font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap"
                    >
                      <span>{activeVector.incidentDisplayId}</span>
                      <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                  )}
                </div>
              </div>
            ) : (
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 p-4 text-xs text-slate-500 dark:text-slate-400">
                No threat vectors match the selected filters.
              </div>
            )}

            {/* Keyboard-accessible Vector Selector List */}
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 divide-y divide-slate-200/80 dark:divide-slate-800/80 max-h-56 overflow-y-auto">
              {vectors.slice(0, 6).map((v) => {
                const selected = activeVector?.id === v.id;
                return (
                  <button
                    key={v.id}
                    type="button"
                    onClick={() => setSelectedId(v.id)}
                    onMouseEnter={() => setHoveredId(v.id)}
                    onMouseLeave={() => setHoveredId(null)}
                    className={`w-full px-3 py-2.5 text-left flex items-center justify-between gap-2 transition-colors ${
                      selected
                        ? 'bg-blue-50/80 dark:bg-blue-950/35'
                        : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="min-w-0">
                      <p className="text-xs font-medium text-slate-900 dark:text-slate-100 truncate">
                        {v.originCity} ({v.originCode}) → {v.targetSite}
                      </p>
                      <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                        {v.attackVector}
                      </p>
                    </div>
                    <span className={`text-xs font-semibold shrink-0 ${SEVERITY_COLORS[v.severity].text}`}>
                      {SEVERITY_LABELS[v.severity]}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
