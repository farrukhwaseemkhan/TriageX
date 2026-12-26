import React, { useEffect, useState } from 'react';
import { AlertTriangle, Command, Keyboard, Search, Shield, X } from 'lucide-react';
import { apiFetch } from '../lib/api.ts';
import { SearchResultsSkeleton } from './StatePrimitives.tsx';

interface SearchResults {
  incidents: Array<{ id: string; displayId: string; title: string; severity: string | null; status: string }>;
  assets: Array<{ id: string; name: string; hostname: string; environment: string }>;
  alerts: Array<{ id: string; title: string; severity: string; status: string }>;
}

export function CommandPalette({
  open,
  onClose,
  navItems,
  onNavigate,
  onSelectIncident,
}: {
  open: boolean;
  onClose: () => void;
  navItems: Array<{ id: string; label: string; icon: React.ReactNode }>;
  onNavigate: (tabId: string) => void;
  onSelectIncident: (incidentId: string) => void;
}) {
  const [query, setQuery] = useState('');
  const [results, setResults] = useState<SearchResults>({ incidents: [], assets: [], alerts: [] });
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!open) {
      setQuery('');
      setResults({ incidents: [], assets: [], alerts: [] });
      return;
    }
    if (query.trim().length < 2) {
      setResults({ incidents: [], assets: [], alerts: [] });
      return;
    }
    const timer = setTimeout(() => {
      setLoading(true);
      apiFetch<SearchResults>(`/api/secops/search?q=${encodeURIComponent(query.trim())}`)
        .then(setResults)
        .catch(() => setResults({ incidents: [], assets: [], alerts: [] }))
        .finally(() => setLoading(false));
    }, 180);
    return () => clearTimeout(timer);
  }, [query, open]);

  if (!open) return null;

  const filteredPages = navItems.filter((n) =>
    n.label.toLowerCase().includes(query.trim().toLowerCase())
  );

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-20 px-4 bg-slate-950/60"
      role="dialog"
      aria-modal="true"
      aria-label="Command palette and global search"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl popup-surface bg-white dark:bg-slate-900 rounded-2xl shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 px-4 py-3 border-b border-slate-200 dark:border-slate-800">
          <Search className="w-4 h-4 text-slate-400 shrink-0" aria-hidden="true" />
          <input
            type="text"
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to a page or search incidents, devices, alerts..."
            className="flex-1 bg-transparent text-sm focus:outline-none text-slate-900 dark:text-slate-100"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close search"
            className="p-1 rounded-md text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="max-h-96 overflow-y-auto p-3 space-y-4 text-xs">
          {filteredPages.length > 0 && (
            <div className="space-y-1">
              <p className="px-2 text-[11px] font-medium text-slate-500">Pages</p>
              {filteredPages.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    onNavigate(item.id);
                    onClose();
                  }}
                  className="w-full flex items-center gap-3 px-3 py-2 rounded-lg text-start hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-200"
                >
                  {item.icon}
                  <span>{item.label}</span>
                </button>
              ))}
            </div>
          )}

          {loading && <SearchResultsSkeleton rows={3} />}

          {results.incidents.length > 0 && (
            <div className="space-y-1">
              <p className="px-2 text-[11px] font-medium text-slate-500">Incidents</p>
              {results.incidents.map((inc) => (
                <button
                  key={inc.id}
                  type="button"
                  onClick={() => {
                    onSelectIncident(inc.id);
                    onClose();
                  }}
                  className="w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-start hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <span className="truncate">
                    <span className="font-mono text-blue-700 dark:text-blue-400 ltr-iso">{inc.displayId}</span> · {inc.title}
                  </span>
                  <span className="text-slate-500 shrink-0">{inc.status}</span>
                </button>
              ))}
            </div>
          )}

          {results.alerts.length > 0 && (
            <div className="space-y-1">
              <p className="px-2 text-[11px] font-medium text-slate-500">Security Alerts</p>
              {results.alerts.map((al) => (
                <button
                  key={al.id}
                  type="button"
                  onClick={() => {
                    onNavigate('secops:soc');
                    onClose();
                  }}
                  className="w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-start hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <span className="flex items-center gap-2 truncate">
                    <AlertTriangle className="w-3.5 h-3.5 text-amber-600 shrink-0" />
                    <span className="truncate">{al.title}</span>
                  </span>
                  <span className="text-slate-500 shrink-0">{al.severity}</span>
                </button>
              ))}
            </div>
          )}

          {results.assets.length > 0 && (
            <div className="space-y-1">
              <p className="px-2 text-[11px] font-medium text-slate-500">Devices &amp; Systems</p>
              {results.assets.map((as) => (
                <button
                  key={as.id}
                  type="button"
                  onClick={() => {
                    onNavigate('secops:assets');
                    onClose();
                  }}
                  className="w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-start hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <span className="flex items-center gap-2 truncate">
                    <Shield className="w-3.5 h-3.5 text-teal-600 shrink-0" />
                    <span className="truncate">{as.name}</span>
                  </span>
                  <span className="font-mono text-slate-500 ltr-iso shrink-0">{as.environment}</span>
                </button>
              ))}
            </div>
          )}

          {!loading &&
            query.trim().length >= 2 &&
            filteredPages.length === 0 &&
            results.incidents.length === 0 &&
            results.alerts.length === 0 &&
            results.assets.length === 0 && (
              <p className="px-3 py-6 text-center text-slate-500">
                No matching pages or authorized records found.
              </p>
            )}
        </div>

        <div className="px-4 py-2 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between text-[11px] text-slate-500">
          <span className="inline-flex items-center gap-1">
            <Command className="w-3 h-3" /> Role-scoped search
          </span>
          <span>Press Esc to close</span>
        </div>
      </div>
    </div>
  );
}

export function ShortcutsOverlay({ open, onClose }: { open: boolean; onClose: () => void }) {
  if (!open) return null;
  const rows = [
    ['Ctrl / Cmd + K', 'Open global search & command palette'],
    ['?', 'Show or hide this shortcuts guide'],
    ['Esc', 'Close active dialog or palette'],
    ['g then i', 'Jump to Incidents queue (if permitted)'],
    ['g then s', 'Jump to Security Alerts (if permitted)'],
    ['g then o', 'Jump to Home dashboard'],
  ];
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/60"
      role="dialog"
      aria-modal="true"
      aria-label="Keyboard shortcuts"
      onClick={onClose}
    >
      <div
        className="w-full max-w-md popup-surface bg-white dark:bg-slate-900 rounded-2xl p-5 shadow-2xl space-y-4"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between">
          <h2 className="font-display text-base font-semibold flex items-center gap-2">
            <Keyboard className="w-4 h-4 text-blue-700" /> Keyboard Shortcuts
          </h2>
          <button type="button" onClick={onClose} aria-label="Close shortcuts" className="text-slate-500 hover:text-slate-900 dark:hover:text-slate-100">
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
          {rows.map(([keys, desc]) => (
            <div key={keys} className="py-2.5 flex items-center justify-between gap-3">
              <span className="text-slate-700 dark:text-slate-300">{desc}</span>
              <kbd className="font-mono text-[11px] px-2 py-0.5 rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 whitespace-nowrap ltr-iso">
                {keys}
              </kbd>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
