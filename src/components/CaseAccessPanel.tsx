import React, { useEffect, useState } from 'react';
import { Shield, Trash2, UserPlus } from 'lucide-react';
import { apiFetch, ApiError } from '../lib/api.ts';
import { ROLE_LABELS, type RoleName } from '../shared/types.ts';
import { formatPktDateTime } from '../shared/format.ts';

interface AccessPayload {
  grants: Array<{
    id: string;
    userId: string;
    userName: string;
    userEmail: string;
    permission: 'view' | 'download';
    reason: string;
    grantedByName: string;
    grantedAt: string;
    revokedAt: string | null;
    revokedByName: string | null;
    revokeReason: string | null;
  }>;
  collaborators: Array<{
    userId: string;
    userName: string;
    userEmail: string;
    roles: RoleName[];
    addedByName: string;
    addedAt: string;
  }>;
  eligibleUsers: Array<{
    id: string;
    fullName: string;
    email: string;
    department: string;
    roles: RoleName[];
  }>;
  wings: Array<{
    id: string;
    name: string;
    specialty: string;
  }>;
}

/**
 * Unit 8: Case Access panel — visible only to CISO and Case Lead.
 * Allows appointing/changing the Case Lead (CISO only), adding/removing case helpers
 * (never grants evidence access), and granting/revoking evidence access (view or download)
 * with mandatory reason. Nobody can grant access to themselves.
 */
export function CaseAccessPanel({
  incidentId,
  currentUserId,
  isCiso,
  currentOwnerId,
  currentWingTeamId,
  onChanged,
}: {
  incidentId: string;
  currentUserId: string;
  isCiso: boolean;
  currentOwnerId: string | null;
  currentWingTeamId: string | null;
  onChanged: () => void;
}) {
  const [data, setData] = useState<AccessPayload | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [grantUserId, setGrantUserId] = useState('');
  const [grantPermission, setGrantPermission] = useState<'view' | 'download'>('view');
  const [grantReason, setGrantReason] = useState('');

  const [collabUserId, setCollabUserId] = useState('');

  const [leadUserId, setLeadUserId] = useState(currentOwnerId ?? '');
  const [leadWingId, setLeadWingId] = useState(currentWingTeamId ?? '');
  const [leadReason, setLeadReason] = useState('');

  async function load() {
    setError(null);
    try {
      const res = await apiFetch<AccessPayload>(`/api/incidents/${incidentId}/access`);
      setData(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load case access.');
    }
  }

  useEffect(() => {
    void load();
  }, [incidentId]);

  useEffect(() => {
    setLeadUserId(currentOwnerId ?? '');
    setLeadWingId(currentWingTeamId ?? '');
  }, [currentOwnerId, currentWingTeamId]);

  if (!data) {
    return error ? (
      <div className="rounded-xl border border-rose-200 dark:border-rose-900/50 bg-rose-50 dark:bg-rose-950/30 p-4 text-xs text-rose-800 dark:text-rose-200">
        {error}
      </div>
    ) : null;
  }

  // Only security staff (never self, never IT Admin / System Admin) can receive evidence access
  const evidenceEligible = data.eligibleUsers.filter(
    (u) =>
      u.id !== currentUserId &&
      u.roles.some((r) => r === 'security_analyst' || r === 'incident_response' || r === 'security_manager')
  );

  // Security staff + IT Administrators can be added as case helpers (no evidence access)
  const leadEligible = data.eligibleUsers.filter((u) =>
    u.roles.some((r) => r === 'security_analyst' || r === 'incident_response' || r === 'security_manager')
  );

  async function handleGrantEvidence(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`/api/incidents/${incidentId}/evidence-access`, {
        method: 'POST',
        body: JSON.stringify({ userId: grantUserId, permission: grantPermission, reason: grantReason }),
      });
      setGrantUserId('');
      setGrantReason('');
      setNotice('Evidence access granted and recorded in the activity log.');
      await load();
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not grant evidence access.');
    }
  }

  async function handleRevoke(grantId: string) {
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`/api/incidents/${incidentId}/evidence-access/${grantId}`, {
        method: 'DELETE',
        body: JSON.stringify({ reason: 'Removed from Case Access panel.' }),
      });
      setNotice('Evidence access removed immediately.');
      await load();
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not remove evidence access.');
    }
  }

  async function handleAddCollaborator(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`/api/incidents/${incidentId}/collaborators`, {
        method: 'POST',
        body: JSON.stringify({ userId: collabUserId }),
      });
      setCollabUserId('');
      setNotice('Helper added to this case (no evidence access granted).');
      await load();
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not add helper.');
    }
  }

  async function handleRemoveCollaborator(userId: string) {
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`/api/incidents/${incidentId}/collaborators/${userId}`, { method: 'DELETE' });
      setNotice('Helper removed from this case.');
      await load();
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not remove helper.');
    }
  }

  async function handleChangeCaseLead(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`/api/incidents/${incidentId}/case-lead`, {
        method: 'POST',
        body: JSON.stringify({
          userId: leadUserId,
          wingTeamId: leadWingId || null,
          reason: leadReason,
        }),
      });
      setLeadReason('');
      setNotice('Case Lead updated.');
      await load();
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not update Case Lead.');
    }
  }

  const activeGrants = data.grants.filter((g) => !g.revokedAt);
  const pastGrants = data.grants.filter((g) => Boolean(g.revokedAt));

  return (
    <div className="pt-5 border-t border-slate-200 dark:border-slate-800 space-y-5 text-xs">
      <div className="flex items-center gap-2">
        <Shield className="w-4 h-4 text-blue-700 dark:text-blue-400" />
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Case Access</h3>
      </div>

      {notice && (
        <div role="status" className="rounded-lg border border-emerald-200 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/50 px-3 py-2 text-emerald-800 dark:text-emerald-200">
          {notice}
        </div>
      )}
      {error && (
        <div role="alert" className="rounded-lg border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/50 px-3 py-2 text-rose-800 dark:text-rose-200">
          {error}
        </div>
      )}

      {/* CISO-only Case Lead & Wing appointment */}
      {isCiso && (
        <form onSubmit={handleChangeCaseLead} className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/60 p-4 space-y-3">
          <div className="font-semibold text-slate-800 dark:text-slate-200">Appoint or Change Case Lead (CISO only)</div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
            <select
              value={leadUserId}
              onChange={(e) => setLeadUserId(e.target.value)}
              required
              aria-label="Select Case Lead"
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2"
            >
              <option value="">Choose Case Lead...</option>
              {leadEligible.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.fullName} ({u.roles.map((r) => ROLE_LABELS[r]).join(', ')})
                </option>
              ))}
            </select>
            <select
              value={leadWingId}
              onChange={(e) => setLeadWingId(e.target.value)}
              aria-label="Select security wing"
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2"
            >
              <option value="">Keep current wing / unassigned</option>
              {data.wings.map((w) => (
                <option key={w.id} value={w.id}>{w.name}</option>
              ))}
            </select>
            <input
              type="text"
              value={leadReason}
              onChange={(e) => setLeadReason(e.target.value)}
              required
              minLength={5}
              placeholder="Reason (5+ chars)"
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2"
            />
          </div>
          <button
            type="submit"
            className="rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 px-3 py-1.5 font-medium"
          >
            Save Case Lead
          </button>
        </form>
      )}

      {/* Grant Evidence Access */}
      <form onSubmit={handleGrantEvidence} className="rounded-xl border border-slate-200 dark:border-slate-800 p-4 space-y-3">
        <div className="font-semibold text-slate-800 dark:text-slate-200">Give Evidence Access (Security Staff Only)</div>
        <p className="text-slate-500 dark:text-slate-400">
          Administrators and external accounts can never be given evidence access. You cannot grant access to yourself.
        </p>
        <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
          <select
            value={grantUserId}
            onChange={(e) => setGrantUserId(e.target.value)}
            required
            aria-label="Choose person for evidence access"
            className="sm:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2"
          >
            <option value="">Choose person...</option>
            {evidenceEligible.map((u) => (
              <option key={u.id} value={u.id}>
                {u.fullName} — {u.roles.map((r) => ROLE_LABELS[r]).join(', ')}
              </option>
            ))}
          </select>
          <select
            value={grantPermission}
            onChange={(e) => setGrantPermission(e.target.value as 'view' | 'download')}
            aria-label="Choose permission"
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2"
          >
            <option value="view">View only</option>
            <option value="download">View &amp; Download</option>
          </select>
          <input
            type="text"
            value={grantReason}
            onChange={(e) => setGrantReason(e.target.value)}
            required
            minLength={5}
            placeholder="Reason (required)"
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2"
          />
        </div>
        <button
          type="submit"
          className="inline-flex items-center gap-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-3 py-1.5 font-medium"
        >
          <UserPlus className="w-3.5 h-3.5" /> Grant Access
        </button>

        {activeGrants.length > 0 && (
          <div className="pt-3 border-t border-slate-200 dark:border-slate-800 divide-y divide-slate-200 dark:divide-slate-800">
            {activeGrants.map((g) => (
              <div key={g.id} className="py-2 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-medium text-slate-900 dark:text-slate-100">{g.userName}</span>
                  <span className="text-slate-500"> · {g.permission === 'download' ? 'View & Download' : 'View only'} · Reason: {g.reason}</span>
                  <div className="text-[11px] text-slate-500">
                    Granted by {g.grantedByName} at {formatPktDateTime(g.grantedAt)}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => handleRevoke(g.id)}
                  className="inline-flex items-center gap-1 rounded-lg border border-rose-300 dark:border-rose-800 text-rose-700 dark:text-rose-300 px-2.5 py-1 hover:bg-rose-50 dark:hover:bg-rose-950/40"
                >
                  <Trash2 className="w-3 h-3" /> Remove
                </button>
              </div>
            ))}
          </div>
        )}

        {pastGrants.length > 0 && (
          <div className="pt-2 text-[11px] text-slate-500 space-y-1">
            <div className="font-medium">Removed Grants</div>
            {pastGrants.slice(0, 5).map((g) => (
              <div key={g.id}>
                {g.userName} ({g.permission}) — removed {g.revokedAt ? formatPktDateTime(g.revokedAt) : ''} by {g.revokedByName ?? '—'}
              </div>
            ))}
          </div>
        )}
      </form>

      {/* Case helpers (e.g. IT Admin for technical fixes — NEVER grants evidence access) */}
      <form onSubmit={handleAddCollaborator} className="rounded-xl border border-slate-200 dark:border-slate-800 p-4 space-y-3">
        <div className="font-semibold text-slate-800 dark:text-slate-200">Case Helpers (No Evidence Access)</div>
        <p className="text-slate-500 dark:text-slate-400">
          Add an IT Administrator or cross-wing responder to help with technical tasks. Adding a helper never gives them access to evidence files.
        </p>
        <div className="flex flex-wrap gap-2">
          <select
            value={collabUserId}
            onChange={(e) => setCollabUserId(e.target.value)}
            required
            aria-label="Choose helper"
            className="flex-1 min-w-[200px] rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2"
          >
            <option value="">Choose person to add...</option>
            {data.eligibleUsers.map((u) => (
              <option key={u.id} value={u.id}>
                {u.fullName} — {u.roles.map((r) => ROLE_LABELS[r]).join(', ')}
              </option>
            ))}
          </select>
          <button
            type="submit"
            className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-2 font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            Add Helper
          </button>
        </div>

        {data.collaborators.length > 0 && (
          <div className="pt-2 divide-y divide-slate-200 dark:divide-slate-800">
            {data.collaborators.map((c) => (
              <div key={c.userId} className="py-2 flex items-center justify-between gap-2">
                <div>
                  <span className="font-medium text-slate-900 dark:text-slate-100">{c.userName}</span>
                  <span className="text-slate-500"> · {c.roles.map((r) => ROLE_LABELS[r]).join(', ')}</span>
                </div>
                <button
                  type="button"
                  onClick={() => handleRemoveCollaborator(c.userId)}
                  className="text-rose-600 hover:underline"
                >
                  Remove
                </button>
              </div>
            ))}
          </div>
        )}
      </form>
    </div>
  );
}
