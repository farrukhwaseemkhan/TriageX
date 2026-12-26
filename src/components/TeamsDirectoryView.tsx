import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Building2, Eye, Layers, Shield, UserMinus, UserPlus, Users } from 'lucide-react';
import { ROLE_LABELS, ROLE_NAMES, type DirectoryDepartment, type DirectoryPerson, type DirectoryResponse, type DirectoryWing } from '../shared/types';
import { apiFetch } from '../lib/api';

const INITIALS_COLORS = [
  'bg-sky-700',
  'bg-indigo-700',
  'bg-teal-700',
  'bg-emerald-700',
  'bg-amber-700',
  'bg-slate-700',
];

function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return '?';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

function getColorClass(id: string): string {
  let hash = 0;
  for (let i = 0; i < id.length; i++) {
    hash = (hash * 31 + id.charCodeAt(i)) >>> 0;
  }
  return INITIALS_COLORS[hash % INITIALS_COLORS.length];
}

function formatRoleWithLevel(person: DirectoryPerson): string {
  const base = person.roleLabels.join(', ');
  if (person.level === 'head') return `${base} (Head)`;
  if (person.level === 'senior') return `${base} (Senior)`;
  if (person.level === 'junior') return `${base} (Junior)`;
  return base;
}

const LEVEL_RANK: Record<DirectoryPerson['level'], number> = {
  head: 1,
  senior: 2,
  junior: 3,
  member: 4,
};

function PersonAvatar({ person }: { person: DirectoryPerson }) {
  const [imgFailed, setImgFailed] = useState(false);
  if (person.avatarUrl && !imgFailed) {
    return (
      <img
        src={person.avatarUrl}
        alt={person.fullName}
        className="w-16 h-16 rounded-full object-cover border border-slate-200 dark:border-slate-700 shrink-0"
        onError={() => setImgFailed(true)}
      />
    );
  }
  return (
    <div
      aria-hidden="true"
      className={`w-16 h-16 rounded-full flex items-center justify-center text-white text-lg font-semibold shrink-0 ${getColorClass(person.id)}`}
    >
      {getInitials(person.fullName)}
    </div>
  );
}

/**
 * Unit 9: Teams & People directory with org chart (Leadership -> CISO + wings, IT, Internal Audit)
 * and clean cards showing only: picture, name, email, department, and role (+ Senior/Junior).
 * CISO can manage wing members; System Admin can show or hide configurable business departments.
 */
export function TeamsDirectoryView() {
  const [data, setData] = useState<DirectoryResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [selectedKind, setSelectedKind] = useState<'department' | 'wing'>('department');
  const [selectedId, setSelectedId] = useState<string>('dept-leadership');
  const [selectedUserId, setSelectedUserId] = useState<string>('');
  const [selectedLevel, setSelectedLevel] = useState<'junior' | 'senior'>('junior');

  const loadDirectory = useCallback(async (initial = false) => {
    if (initial) setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<DirectoryResponse>('/api/directory');
      setData(res);
      if (initial) {
        if (res.defaultView === 'wings' && res.wings.length > 0) {
          setSelectedKind('wing');
          setSelectedId(res.wings[0].id);
        } else if (res.departments.length > 0) {
          setSelectedKind('department');
          setSelectedId(res.departments[0].id);
        }
      }
      if (res.eligibleWingUsers && res.eligibleWingUsers.length > 0) {
        setSelectedUserId((prev) =>
          res.eligibleWingUsers?.some((u) => u.id === prev) ? prev : res.eligibleWingUsers![0].id
        );
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Could not load Teams & People.');
    } finally {
      if (initial) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadDirectory(true);
  }, [loadDirectory]);

  const handleAddWingMember = async (wingId: string) => {
    if (!selectedUserId || busy) return;
    setBusy(true);
    setActionError(null);
    setActionNotice(null);
    try {
      await apiFetch(`/api/directory/wings/${encodeURIComponent(wingId)}/members`, {
        method: 'POST',
        body: JSON.stringify({ userId: selectedUserId, level: selectedLevel }),
      });
      setActionNotice('Wing member saved.');
      await loadDirectory(false);
    } catch (err: unknown) {
      setActionError(err instanceof Error ? err.message : 'Could not update wing member.');
    } finally {
      setBusy(false);
    }
  };

  const handleRemoveWingMember = async (wingId: string, userId: string, fullName: string) => {
    if (busy) return;
    setBusy(true);
    setActionError(null);
    setActionNotice(null);
    try {
      await apiFetch(
        `/api/directory/wings/${encodeURIComponent(wingId)}/members/${encodeURIComponent(userId)}`,
        { method: 'DELETE' }
      );
      setActionNotice(`Removed ${fullName} from this wing.`);
      await loadDirectory(false);
    } catch (err: unknown) {
      setActionError(err instanceof Error ? err.message : 'Could not remove wing member.');
    } finally {
      setBusy(false);
    }
  };

  const selectedLabel = useMemo(() => {
    if (!data) return '';
    if (selectedKind === 'wing') {
      return data.wings.find((w) => w.id === selectedId)?.name ?? '';
    }
    return data.departments.find((d) => d.id === selectedId)?.name ?? '';
  }, [data, selectedKind, selectedId]);

  const people = useMemo(() => {
    if (!data) return [] as DirectoryPerson[];
    let list: DirectoryPerson[] = [];
    if (selectedKind === 'wing') {
      list = data.wings.find((w) => w.id === selectedId)?.members ?? [];
    } else {
      list = data.departments.find((d) => d.id === selectedId)?.members ?? [];
    }
    return [...list].sort((a, b) => {
      const rankDiff = LEVEL_RANK[a.level] - LEVEL_RANK[b.level];
      if (rankDiff !== 0) return rankDiff;
      return a.fullName.localeCompare(b.fullName);
    });
  }, [data, selectedKind, selectedId]);

  if (loading) {
    return (
      <div className="p-6 text-sm text-slate-600 dark:text-slate-300">Loading Teams & People...</div>
    );
  }

  if (error || !data) {
    return (
      <div className="p-6 rounded-xl border border-rose-200 dark:border-rose-900/50 bg-rose-50 dark:bg-rose-950/30 text-sm text-rose-800 dark:text-rose-200">
        {error ?? 'You do not have access to Teams & People.'}
      </div>
    );
  }

  const leadership = data.departments.find((d) => d.kind === 'leadership');
  const directReports = data.departments.filter((d) => d.kind !== 'leadership');

  const isDeptSelected = (d: DirectoryDepartment) => selectedKind === 'department' && selectedId === d.id;
  const isWingSelected = (w: DirectoryWing) => selectedKind === 'wing' && selectedId === w.id;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100">Teams & People</h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-0.5">
            Shows the 9 primary actors, 4 core departments, and 5 security sub-wings under the CISO.
          </p>
        </div>
        {data.readOnly && (
          <div className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200 self-start">
            <Eye className="w-3.5 h-3.5" />
            View Only
          </div>
        )}
      </div>

      {actionNotice && (
        <div
          role="status"
          className="px-4 py-2.5 rounded-lg border border-emerald-200 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/40 text-xs text-emerald-800 dark:text-emerald-200"
        >
          {actionNotice}
        </div>
      )}
      {actionError && (
        <div
          role="alert"
          className="px-4 py-2.5 rounded-lg border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/40 text-xs text-rose-800 dark:text-rose-200"
        >
          {actionError}
        </div>
      )}

      {/* Fixed 9 primary actors reference */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-2.5">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            Primary Actors ({ROLE_NAMES.length})
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Fixed system roles. Security sub-wings are team memberships, not primary actors.
          </div>
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-9 gap-2">
          {ROLE_NAMES.map((role) => (
            <div
              key={role}
              className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800/50 px-2.5 py-1.5 text-[11px] font-medium text-slate-800 dark:text-slate-200 text-center flex items-center justify-center leading-tight"
            >
              {ROLE_LABELS[role]}
            </div>
          ))}
        </div>
      </section>

      {/* Org chart */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-5">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
          <Building2 className="w-4 h-4" />
          Organization Chart
        </div>

        {/* Top: Leadership */}
        {leadership && (
          <div className="flex flex-col items-center">
            <button
              type="button"
              onClick={() => {
                setSelectedKind('department');
                setSelectedId(leadership.id);
              }}
              className={`px-5 py-3 rounded-xl border text-center transition-colors min-w-[220px] ${
                isDeptSelected(leadership)
                  ? 'border-sky-600 bg-sky-50 dark:bg-sky-950/50 text-sky-900 dark:text-sky-100'
                  : 'border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800/70 text-slate-900 dark:text-slate-100 hover:border-sky-400'
              }`}
            >
              <div className="text-sm font-semibold">{leadership.name}</div>
              <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">Executive oversight</div>
            </button>
            <div className="w-px h-5 bg-slate-300 dark:bg-slate-700" aria-hidden="true" />
          </div>
        )}

        {/* Second tier: Security Office (CISO), IT, Internal Audit, plus enabled business departments */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-1 border-t border-slate-200 dark:border-slate-700">
          {directReports.map((dept) => (
            <div key={dept.id} className="flex flex-col items-stretch">
              <button
                type="button"
                onClick={() => {
                  setSelectedKind('department');
                  setSelectedId(dept.id);
                }}
                className={`p-4 rounded-xl border text-left transition-colors ${
                  isDeptSelected(dept)
                    ? 'border-sky-600 bg-sky-50 dark:bg-sky-950/50 text-sky-900 dark:text-sky-100'
                    : 'border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800/60 text-slate-900 dark:text-slate-100 hover:border-sky-400'
                }`}
              >
                <div className="flex items-center gap-2">
                  {dept.kind === 'security_office' ? (
                    <Shield className="w-4 h-4 text-sky-600 dark:text-sky-400 shrink-0" />
                  ) : (
                    <Users className="w-4 h-4 text-slate-500 dark:text-slate-400 shrink-0" />
                  )}
                  <span className="text-sm font-semibold">{dept.name}</span>
                </div>
                <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                  {dept.kind === 'audit'
                    ? 'Reports directly to Leadership'
                    : dept.kind === 'security_office'
                      ? 'CISO and security sub-wings'
                      : dept.kind === 'business'
                        ? 'Separate business department (not a primary actor)'
                        : 'Infrastructure and account systems'}
                </div>
              </button>
            </div>
          ))}
        </div>

        {/* Security Wings under CISO */}
        <div className="space-y-2.5 pt-2 border-t border-slate-200 dark:border-slate-800">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              <Layers className="w-3.5 h-3.5" />
              Security Sub-Wings
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400">
              Sub-units under the CISO (team memberships, not primary actors)
            </div>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5">
            {data.wings.map((wing) => (
              <button
                key={wing.id}
                type="button"
                onClick={() => {
                  setSelectedKind('wing');
                  setSelectedId(wing.id);
                }}
                className={`p-3 rounded-lg border text-left transition-colors ${
                  isWingSelected(wing)
                    ? 'border-sky-600 bg-sky-50 dark:bg-sky-950/50 text-sky-900 dark:text-sky-100'
                    : 'border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800/40 text-slate-800 dark:text-slate-200 hover:border-sky-400'
                }`}
              >
                <div className="text-xs font-semibold leading-snug">{wing.name}</div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                  {wing.members.length === 0
                    ? 'No members yet'
                    : `${wing.members.length} ${wing.members.length === 1 ? 'member' : 'members'}`}
                </div>
              </button>
            ))}
          </div>
        </div>
      </section>

      {/* People cards — picture, name, email, department, role ONLY */}
      <section className="space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
            {selectedLabel}
          </h2>
          {data.manageWings && selectedKind === 'wing' && (data.eligibleWingUsers?.length ?? 0) > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label="Choose security staff member"
                value={selectedUserId}
                onChange={(e) => setSelectedUserId(e.target.value)}
                className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs text-slate-800 dark:text-slate-200"
              >
                {data.eligibleWingUsers!.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.fullName} ({u.roleLabels.join(', ')})
                  </option>
                ))}
              </select>
              <select
                aria-label="Member level"
                value={selectedLevel}
                onChange={(e) => setSelectedLevel(e.target.value as 'junior' | 'senior')}
                className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs text-slate-800 dark:text-slate-200"
              >
                <option value="junior">Junior</option>
                <option value="senior">Senior</option>
              </select>
              <button
                type="button"
                disabled={busy || !selectedUserId}
                onClick={() => void handleAddWingMember(selectedId)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 text-white px-3 py-1.5 text-xs font-medium disabled:opacity-50 whitespace-nowrap"
              >
                <UserPlus className="w-3.5 h-3.5" />
                Add to Sub-Wing
              </button>
            </div>
          )}
        </div>
        {people.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            No members yet
          </div>
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4">
            {people.map((person) => (
              <div
                key={`${selectedId}-${person.id}`}
                className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 flex flex-col items-center text-center"
              >
                <PersonAvatar person={person} />
                <div className="mt-3 text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {person.fullName}
                </div>
                <div className="mt-0.5 text-xs text-slate-600 dark:text-slate-400 break-all">
                  {person.email}
                </div>
                <div className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                  {person.department}
                </div>
                <div className="mt-1 text-xs font-medium text-sky-700 dark:text-sky-300">
                  {formatRoleWithLevel(person)}
                </div>
                {data.manageWings && selectedKind === 'wing' && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleRemoveWingMember(selectedId, person.id, person.fullName)}
                    className="mt-3 inline-flex items-center gap-1 rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-300 hover:border-rose-400 hover:text-rose-700 dark:hover:text-rose-300 disabled:opacity-50"
                  >
                    <UserMinus className="w-3 h-3" />
                    Remove
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

