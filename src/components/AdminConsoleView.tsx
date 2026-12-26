import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  DatabaseBackup,
  Eye,
  EyeOff,
  KeyRound,
  LockOpen,
  Mail,
  Play,
  Power,
  RefreshCw,
  Search,
  Shield,
  ShieldOff,
  UserCheck,
  UserCog,
  UserPlus,
} from 'lucide-react';
import { apiFetch, ApiError } from '../lib/api.ts';
import {
  ROLE_LABELS,
  ROLE_NAMES,
  type AdminUserRecord,
  type ConnectorInfo,
  type HandoffTicket,
  type RoleName,
  type UserProfile,
} from '../shared/types.ts';
import { formatPktDateTime } from '../shared/format.ts';

function generateStrongPassphrase(): string {
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const digits = '23456789';
  const symbols = '!@#$%&*-_=+?';
  const all = upper + lower + digits + symbols;
  const pick = (pool: string) => {
    const buf = new Uint32Array(1);
    window.crypto.getRandomValues(buf);
    return pool[buf[0] % pool.length];
  };
  const chars = [pick(upper), pick(lower), pick(digits), pick(symbols)];
  while (chars.length < 16) {
    chars.push(pick(all));
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const buf = new Uint32Array(1);
    window.crypto.getRandomValues(buf);
    const j = buf[0] % (i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

function getPasswordChecks(pw: string) {
  return [
    { label: '12+ chars', ok: pw.length >= 12 },
    { label: 'Upper & lower', ok: /[A-Z]/.test(pw) && /[a-z]/.test(pw) },
    { label: 'Number & symbol', ok: /\d/.test(pw) && /[^\w\s]/.test(pw) },
  ];
}

export function AdminConsoleView({
  user,
  lockedTab,
  onRequireStepUp,
  onDataChanged,
}: {
  user: UserProfile;
  lockedTab?: 'users' | 'policies' | 'handoffs' | 'connectors';
  onRequireStepUp: (retryFn: () => void) => void;
  onDataChanged: () => void;
}) {
  const isSysAdmin = user.roles.includes('system_admin');
  const isItAdmin = user.roles.includes('it_admin');

  const [subTab, setSubTab] = useState<'users' | 'policies' | 'handoffs' | 'connectors'>(
    lockedTab ?? (isSysAdmin ? 'users' : 'connectors')
  );

  useEffect(() => {
    if (lockedTab) setSubTab(lockedTab);
  }, [lockedTab]);

  const [users, setUsers] = useState<AdminUserRecord[]>([]);
  const [policies, setPolicies] = useState<Record<string, unknown>>({});
  const [tickets, setTickets] = useState<HandoffTicket[]>([]);
  const [connectors, setConnectors] = useState<ConnectorInfo[]>([]);
  const [drills, setDrills] = useState<
    Array<{ id: string; initiatedByName: string; status: string; durationMs: number; recordCount: number; createdAt: string }>
  >([]);

  // User search & filter
  const [userQuery, setUserQuery] = useState('');
  const [userFilter, setUserFilter] = useState<'all' | 'no_password' | 'locked' | 'pending_external'>('all');
  const [demoSeedPassword, setDemoSeedPassword] = useState('');
  const [showDemoSeedPassword, setShowDemoSeedPassword] = useState(false);

  // Pending password change requests (required before admin password change)
  const [passwordRequests, setPasswordRequests] = useState<
    Array<{
      id: string;
      userId: string;
      userName: string;
      userEmail: string;
      reason: string;
      status: string;
      requestedAt: string;
      expiresAt: string;
      handledAt: string | null;
      adminNote: string | null;
      handledByName: string | null;
    }>
  >([]);
  const [rejectReqId, setRejectReqId] = useState<string | null>(null);
  const [rejectReqReason, setRejectReqReason] = useState('');

  // Per-user password assignment drawer
  const [pwTargetId, setPwTargetId] = useState<string | null>(null);
  const [assignPassword, setAssignPassword] = useState('');
  const [showAssignPassword, setShowAssignPassword] = useState(false);
  const [assignPwReason, setAssignPwReason] = useState('Password updated by System Administrator');
  const [revokeOnPwReset, setRevokeOnPwReset] = useState(true);

  // Per-user email editor drawer
  const [emailTargetId, setEmailTargetId] = useState<string | null>(null);
  const [editEmail, setEditEmail] = useState('');
  const [editEmailReason, setEditEmailReason] = useState('Email address updated by System Administrator');
  const [revokeOnEmailChange, setRevokeOnEmailChange] = useState(false);

  // Per-user role editor drawer
  const [roleTargetId, setRoleTargetId] = useState<string | null>(null);
  const [editRoles, setEditRoles] = useState<RoleName[]>([]);
  const [editRolesReason, setEditRolesReason] = useState('Role assignment updated by administrator');

  // New user form
  const [newEmail, setNewEmail] = useState('');
  const [newName, setNewName] = useState('');
  const [newDept, setNewDept] = useState('Security Operations');
  const [newJob, setNewJob] = useState('Security Analyst');
  const [newRoles, setNewRoles] = useState<RoleName[]>(['security_analyst']);
  const [newPassword, setNewPassword] = useState('');
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [newReason, setNewReason] = useState('New team member onboarding');

  const [policyReason, setPolicyReason] = useState('');
  const [replyMap, setReplyMap] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  async function loadAll() {
    setError(null);
    try {
      if (isSysAdmin) {
        const [uRes, pRes, tRes, prRes] = await Promise.all([
          apiFetch<{ users: AdminUserRecord[] }>('/api/admin/users'),
          apiFetch<{ settings: Record<string, unknown> }>('/api/admin/policies'),
          apiFetch<{ tickets: HandoffTicket[] }>('/api/admin/handoff-tickets'),
          apiFetch<{ requests: typeof passwordRequests }>('/api/admin/password-requests').catch(() => ({ requests: [] })),
        ]);
        setUsers(uRes.users);
        setPolicies(pRes.settings);
        setTickets(tRes.tickets);
        setPasswordRequests(prRes.requests);
      }
      if (isItAdmin || user.roles.includes('security_analyst') || user.roles.includes('security_manager')) {
        const cRes = await apiFetch<{ connectors: ConnectorInfo[] }>('/api/connectors');
        setConnectors(cRes.connectors);
      }
      if (isItAdmin || isSysAdmin) {
        const dRes = await apiFetch<{ drills: typeof drills }>('/api/admin/backup-status');
        setDrills(dRes.drills);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not load administration workspace.');
    }
  }

  useEffect(() => {
    loadAll();
  }, [user.id]);

  async function runGuarded(fn: () => Promise<void>, okMsg: string) {
    setError(null);
    setNotice(null);
    try {
      await fn();
      setNotice(okMsg);
      await loadAll();
      onDataChanged();
    } catch (err) {
      if (err instanceof ApiError && err.code === 'STEP_UP_REQUIRED') {
        onRequireStepUp(() => runGuarded(fn, okMsg));
        return;
      }
      setError(err instanceof ApiError ? err.message : 'Operation failed.');
    }
  }

  const missingPasswordUsers = useMemo(() => users.filter((u) => !u.hasPassword), [users]);
  const pendingPasswordRequests = useMemo(
    () => passwordRequests.filter((r) => r.status === 'pending'),
    [passwordRequests]
  );
  const pendingRequestByUserId = useMemo(() => {
    const map = new Map<string, (typeof passwordRequests)[number]>();
    for (const r of pendingPasswordRequests) {
      map.set(r.userId, r);
    }
    return map;
  }, [pendingPasswordRequests]);

  const filteredUsers = useMemo(() => {
    const q = userQuery.trim().toLowerCase();
    return users.filter((u) => {
      const isLocked = Boolean(u.lockedUntil && new Date(u.lockedUntil).getTime() > Date.now());
      if (userFilter === 'no_password' && u.hasPassword) return false;
      if (userFilter === 'locked' && !isLocked && u.failedLoginAttempts === 0) return false;
      if (userFilter === 'pending_external' && !(u.roles.includes('external_reporter') && !u.isVerifiedExternal)) return false;
      if (q) {
        const hay = `${u.fullName} ${u.email} ${u.department} ${u.roles.map((r) => ROLE_LABELS[r]).join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [users, userQuery, userFilter]);

  function toggleRoleSelection(current: RoleName[], role: RoleName, setter: (next: RoleName[]) => void) {
    if (current.includes(role)) {
      if (current.length <= 1) return;
      setter(current.filter((r) => r !== role));
    } else {
      if (current.length >= 3) return;
      setter([...current, role]);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-semibold text-slate-900 dark:text-slate-100">
            {lockedTab === 'users'
              ? 'User Accounts'
              : lockedTab === 'policies'
                ? 'Security Settings'
                : lockedTab === 'handoffs'
                  ? 'Help Requests'
                  : lockedTab === 'connectors'
                    ? 'Connected Services & Backup'
                    : 'Administration & System Controls'}
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Manage user accounts, security settings, help requests, and connected services.
          </p>
        </div>
      </div>

      {!lockedTab && (
        <div className="flex items-center gap-1 p-1 rounded-xl bg-slate-200/70 dark:bg-slate-900/80 overflow-x-auto">
          {isSysAdmin && (
            <>
              <button
                type="button"
                onClick={() => setSubTab('users')}
                className={`px-3.5 py-2 rounded-lg text-xs font-medium whitespace-nowrap ${
                  subTab === 'users' ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm' : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                User Accounts
              </button>
              <button
                type="button"
                onClick={() => setSubTab('policies')}
                className={`px-3.5 py-2 rounded-lg text-xs font-medium whitespace-nowrap ${
                  subTab === 'policies' ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm' : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                Security Settings
              </button>
              <button
                type="button"
                onClick={() => setSubTab('handoffs')}
                className={`px-3.5 py-2 rounded-lg text-xs font-medium whitespace-nowrap ${
                  subTab === 'handoffs' ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm' : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                Help Requests ({tickets.filter((t) => t.status !== 'resolved').length})
              </button>
            </>
          )}
          {(isItAdmin || isSysAdmin) && (
            <button
              type="button"
              onClick={() => setSubTab('connectors')}
              className={`px-3.5 py-2 rounded-lg text-xs font-medium whitespace-nowrap ${
                subTab === 'connectors' ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm' : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Connected Services &amp; Backup (Simulated)
            </button>
          )}
        </div>
      )}

      {notice && (
        <div role="status" className="flex items-center gap-2 rounded-xl border border-emerald-200 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/60 px-4 py-3 text-xs text-emerald-800 dark:text-emerald-300">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{notice}</span>
        </div>
      )}
      {error && (
        <div role="alert" className="flex items-center gap-2 rounded-xl border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/60 px-4 py-3 text-xs text-rose-700 dark:text-rose-300">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {subTab === 'users' && isSysAdmin && (
        <div className="space-y-5">
          {/* Pending User Password Change Requests */}
          <div className="glass-surface rounded-2xl p-5 space-y-3 border border-blue-200 dark:border-blue-900">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                  <KeyRound className="w-4 h-4 text-blue-700" />
                  <span>Pending Password Change Requests ({pendingPasswordRequests.length})</span>
                </h2>
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
                  A System Administrator may only change an individual user&apos;s password after the user submits an active request (valid 24h, single-use, step-up verified, no self-reset).
                </p>
              </div>
            </div>

            {pendingPasswordRequests.length === 0 ? (
              <p className="text-xs text-slate-500">
                No pending password change requests right now. Users can submit a request from Profile &amp; Privacy.
              </p>
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {pendingPasswordRequests.map((req) => (
                  <div key={req.id} className="py-3 space-y-2 text-xs">
                    <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                      <div className="min-w-0 space-y-0.5">
                        <p className="font-medium text-slate-900 dark:text-slate-100">
                          {req.userName} · <span className="font-mono text-slate-500">{req.userEmail}</span>
                        </p>
                        <p className="text-slate-700 dark:text-slate-300">{req.reason}</p>
                        <p className="text-[11px] text-slate-500 font-mono">
                          Requested {formatPktDateTime(req.requestedAt)} · Expires {formatPktDateTime(req.expiresAt)}
                        </p>
                      </div>
                      {req.userId !== user.id ? (
                        <div className="flex items-center gap-2 shrink-0">
                          <button
                            type="button"
                            onClick={() => {
                              setPwTargetId(req.userId);
                              setRoleTargetId(null);
                              setAssignPassword('');
                              setShowAssignPassword(false);
                              setAssignPwReason(`Fulfilled user password request (${req.userName})`);
                              setUserFilter('all');
                              setUserQuery(req.userEmail);
                            }}
                            className="inline-flex items-center gap-1 rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-3 py-1.5 font-medium whitespace-nowrap"
                          >
                            <KeyRound className="w-3.5 h-3.5" /> Set Password
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              setRejectReqId(rejectReqId === req.id ? null : req.id);
                              setRejectReqReason('');
                            }}
                            className="rounded-lg border border-rose-300 dark:border-rose-800 text-rose-700 dark:text-rose-300 px-3 py-1.5 font-medium hover:bg-rose-50 dark:hover:bg-rose-950/50 whitespace-nowrap"
                          >
                            Decline
                          </button>
                        </div>
                      ) : (
                        <span className="text-[11px] text-amber-700 dark:text-amber-400 font-medium shrink-0">
                          Own request (use Profile)
                        </span>
                      )}
                    </div>

                    {rejectReqId === req.id && (
                      <div className="flex flex-col sm:flex-row gap-2 pt-1">
                        <input
                          type="text"
                          value={rejectReqReason}
                          onChange={(e) => setRejectReqReason(e.target.value)}
                          placeholder="Reason for declining (10–500 characters)"
                          className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5"
                        />
                        <button
                          type="button"
                          disabled={rejectReqReason.trim().length < 10}
                          onClick={() =>
                            runGuarded(async () => {
                              await apiFetch(`/api/admin/password-requests/${req.id}/reject`, {
                                method: 'POST',
                                body: JSON.stringify({ reason: rejectReqReason.trim() }),
                              });
                              setRejectReqId(null);
                              setRejectReqReason('');
                            }, `Declined password request for ${req.userName}.`)
                          }
                          className="rounded-lg bg-rose-700 hover:bg-rose-800 text-white px-3.5 py-1.5 font-medium disabled:opacity-50 whitespace-nowrap"
                        >
                          Confirm Decline
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* System Admin: set a temporary test password across demo testing accounts */}
          <div className="glass-surface rounded-2xl p-4 border border-slate-200 dark:border-slate-800 space-y-2.5 text-xs">
            <div className="font-semibold text-slate-900 dark:text-slate-100">
              Demo Testing Accounts
            </div>
            <p className="text-slate-600 dark:text-slate-400">
              Enter a strong temporary password to activate all demo testing accounts across the 9 primary actors (excluding your System Administrator account).
            </p>
            <div className="flex flex-col sm:flex-row gap-2">
              <div className="relative flex-1">
                <input
                  type={showDemoSeedPassword ? 'text' : 'password'}
                  value={demoSeedPassword}
                  onChange={(e) => setDemoSeedPassword(e.target.value)}
                  placeholder="Temporary test password (12+ chars, upper, lower, number, symbol)"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 pr-16 text-xs text-slate-900 dark:text-slate-100"
                />
                <button
                  type="button"
                  onClick={() => setShowDemoSeedPassword((v) => !v)}
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-[11px] font-medium text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
                >
                  {showDemoSeedPassword ? 'Hide' : 'Show'}
                </button>
              </div>
              <button
                type="button"
                disabled={demoSeedPassword.length < 12}
                onClick={() =>
                  runGuarded(async () => {
                    const res = await apiFetch<{ updatedCount: number }>('/api/admin/seed-demo-accounts', {
                      method: 'POST',
                      body: JSON.stringify({ password: demoSeedPassword }),
                    });
                    setDemoSeedPassword('');
                    setShowDemoSeedPassword(false);
                    setNotice(`Updated test password for ${res.updatedCount} demo testing account(s).`);
                  }, 'Demo testing accounts updated.')
                }
                className="rounded-lg bg-sky-700 hover:bg-sky-800 text-white px-3.5 py-1.5 font-medium disabled:opacity-50 whitespace-nowrap"
              >
                Apply to Demo Accounts
              </button>
            </div>
          </div>

          {/* Policy notice for accounts missing passwords (bulk assign retired) */}
          {missingPasswordUsers.length > 0 && (
            <div className="glass-surface rounded-2xl p-4 border border-amber-200 dark:border-amber-900 text-xs text-slate-700 dark:text-slate-300">
              <strong className="text-slate-900 dark:text-slate-100">
                {missingPasswordUsers.length} account{missingPasswordUsers.length === 1 ? '' : 's'} without a password configured.
              </strong>{' '}
              Bulk password assignment is retired for accountability. For new accounts, send a 24-hour single-use activation invitation; for existing users, fulfill an active user-submitted password change request above.
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            <div className="lg:col-span-7 glass-surface rounded-2xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h2 className="font-display text-base font-semibold">
                  Registered Accounts ({filteredUsers.length})
                </h2>
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <div className="relative">
                    <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2" aria-hidden="true" />
                    <input
                      type="text"
                      value={userQuery}
                      onChange={(e) => setUserQuery(e.target.value)}
                      placeholder="Search name, email, role..."
                      className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 pl-8 pr-2.5 py-1.5 w-48"
                    />
                  </div>
                  <select
                    value={userFilter}
                    onChange={(e) => setUserFilter(e.target.value as typeof userFilter)}
                    aria-label="Filter accounts"
                    className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5"
                  >
                    <option value="all">All accounts</option>
                    <option value="no_password">No password set ({missingPasswordUsers.length})</option>
                    <option value="locked">Locked / failed attempts</option>
                    <option value="pending_external">Pending external check</option>
                  </select>
                </div>
              </div>

              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredUsers.length === 0 ? (
                  <p className="py-6 text-xs text-slate-500 text-center">No accounts match this filter.</p>
                ) : (
                  filteredUsers.map((u) => {
                    const isLocked = Boolean(u.lockedUntil && new Date(u.lockedUntil).getTime() > Date.now());
                    const isPwOpen = pwTargetId === u.id;
                    const isEmailOpen = emailTargetId === u.id;
                    const isRoleOpen = roleTargetId === u.id;

                    return (
                      <div key={u.id} className="py-3.5 space-y-3 text-xs">
                        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                          <div className="min-w-0 space-y-0.5">
                            <p className="font-medium text-slate-900 dark:text-slate-100 truncate">
                              {u.fullName} · <span className="font-mono text-slate-500">{u.email}</span>
                            </p>
                            <p className="text-slate-500 dark:text-slate-400">
                              {u.roles.map((r) => ROLE_LABELS[r]).join(' + ')} · {u.department}
                            </p>
                            <p className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                              <span className={u.isActive ? 'text-emerald-700 dark:text-emerald-400 font-medium' : 'text-rose-600 font-medium'}>
                                {u.isActive ? 'Active' : 'Disabled'}
                              </span>
                              <span aria-hidden="true"> · </span>
                              <span className={u.hasPassword ? 'text-slate-600 dark:text-slate-300' : 'text-amber-700 dark:text-amber-400 font-medium'}>
                                {u.hasPassword ? 'Password set' : 'No password set'}
                              </span>
                              <span aria-hidden="true"> · </span>
                              <span>{u.mfaEnabled ? 'MFA enabled' : 'MFA off'}</span>
                              <span aria-hidden="true"> · </span>
                              <span>{u.activeSessionCount} active session{u.activeSessionCount === 1 ? '' : 's'}</span>
                              {(isLocked || u.failedLoginAttempts > 0) && (
                                <>
                                  <span aria-hidden="true"> · </span>
                                  <span className="text-rose-600 font-medium">
                                    {isLocked ? 'Locked out' : `${u.failedLoginAttempts} failed tries`}
                                  </span>
                                </>
                              )}
                              {u.roles.includes('external_reporter') && !u.isVerifiedExternal && (
                                <>
                                  <span aria-hidden="true"> · </span>
                                  <span className="text-amber-700 dark:text-amber-400 font-medium">Pending External Verification</span>
                                </>
                              )}
                            </p>
                          </div>

                          <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                            <button
                              type="button"
                              onClick={() => {
                                setEmailTargetId(isEmailOpen ? null : u.id);
                                setPwTargetId(null);
                                setRoleTargetId(null);
                                setEditEmail(u.email);
                                setEditEmailReason(`Email updated for ${u.fullName}`);
                              }}
                              className="inline-flex items-center gap-1 rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 px-2.5 py-1.5 font-medium whitespace-nowrap"
                            >
                              <Mail className="w-3.5 h-3.5" />
                              <span>Change Email</span>
                            </button>

                            <button
                              type="button"
                              onClick={() => {
                                setPwTargetId(isPwOpen ? null : u.id);
                                setEmailTargetId(null);
                                setRoleTargetId(null);
                                setAssignPassword('');
                                setShowAssignPassword(false);
                                setAssignPwReason(
                                  pendingRequestByUserId.has(u.id)
                                    ? `Fulfilled user password request (${u.fullName})`
                                    : `Password updated for ${u.fullName}`
                                );
                              }}
                              className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1.5 font-medium whitespace-nowrap ${
                                pendingRequestByUserId.has(u.id)
                                  ? 'border-blue-500 bg-blue-50 dark:bg-blue-950/60 text-blue-800 dark:text-blue-300'
                                  : 'border-blue-300 dark:border-blue-800 text-blue-700 dark:text-blue-400 hover:bg-blue-50 dark:hover:bg-blue-950/50'
                              }`}
                            >
                              <KeyRound className="w-3.5 h-3.5" />
                              <span>
                                {pendingRequestByUserId.has(u.id)
                                  ? 'Fulfill PW Request'
                                  : u.hasPassword
                                    ? 'Reset Password'
                                    : 'Assign Password'}
                              </span>
                            </button>

                            {u.id !== user.id && (
                              <button
                                type="button"
                                onClick={() => {
                                  setRoleTargetId(isRoleOpen ? null : u.id);
                                  setPwTargetId(null);
                                  setEmailTargetId(null);
                                  setEditRoles(u.roles);
                                  setEditRolesReason(`Role update for ${u.fullName}`);
                                }}
                                className="inline-flex items-center gap-1 rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                              >
                                <UserCog className="w-3.5 h-3.5" />
                                <span>Roles</span>
                              </button>
                            )}

                            {(isLocked || u.failedLoginAttempts > 0) && (
                              <button
                                type="button"
                                onClick={() =>
                                  runGuarded(
                                    () =>
                                      apiFetch(`/api/admin/users/${u.id}/unlock`, {
                                        method: 'POST',
                                        body: JSON.stringify({ reason: `Account unlocked for ${u.fullName}` }),
                                      }),
                                    `Unlocked ${u.fullName}.`
                                  )
                                }
                                className="inline-flex items-center gap-1 rounded-lg border border-amber-300 dark:border-amber-800 text-amber-800 dark:text-amber-300 px-2.5 py-1.5 font-medium hover:bg-amber-50 dark:hover:bg-amber-950/50 whitespace-nowrap"
                              >
                                <LockOpen className="w-3.5 h-3.5" /> Unlock
                              </button>
                            )}

                            {u.activeSessionCount > 0 && (
                              <button
                                type="button"
                                onClick={() =>
                                  runGuarded(
                                    () =>
                                      apiFetch(`/api/admin/users/${u.id}/revoke-sessions`, {
                                        method: 'POST',
                                        body: JSON.stringify({ reason: `Sessions signed out by administrator for ${u.fullName}` }),
                                      }),
                                    `Active sessions revoked for ${u.fullName}.`
                                  )
                                }
                                className="inline-flex items-center gap-1 rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                              >
                                <RefreshCw className="w-3 h-3" /> Sign Out
                              </button>
                            )}

                            {u.mfaEnabled && (
                              <button
                                type="button"
                                onClick={() =>
                                  runGuarded(
                                    () =>
                                      apiFetch(`/api/admin/users/${u.id}/reset-mfa`, {
                                        method: 'POST',
                                        body: JSON.stringify({ reason: `Authenticator MFA reset by administrator for ${u.fullName}` }),
                                      }),
                                    `Authenticator MFA reset for ${u.fullName}.`
                                  )
                                }
                                className="inline-flex items-center gap-1 rounded-lg border border-rose-300 dark:border-rose-800 text-rose-700 dark:text-rose-300 px-2.5 py-1.5 font-medium hover:bg-rose-50 dark:hover:bg-rose-950/50 whitespace-nowrap"
                              >
                                <ShieldOff className="w-3.5 h-3.5" /> Reset MFA
                              </button>
                            )}

                            {u.roles.includes('external_reporter') && !u.isVerifiedExternal && (
                              <button
                                type="button"
                                onClick={() =>
                                  runGuarded(
                                    () =>
                                      apiFetch(`/api/admin/users/${u.id}`, {
                                        method: 'PATCH',
                                        body: JSON.stringify({
                                          isVerifiedExternal: true,
                                          reason: 'Verified external partner identity.',
                                        }),
                                      }),
                                    `${u.fullName} verified as External Reporter.`
                                  )
                                }
                                className="inline-flex items-center gap-1 rounded-lg bg-emerald-700 hover:bg-emerald-800 text-white px-2.5 py-1.5 font-medium whitespace-nowrap"
                              >
                                <UserCheck className="w-3.5 h-3.5" /> Verify Partner
                              </button>
                            )}

                            {u.id !== user.id && (
                              <button
                                type="button"
                                onClick={() =>
                                  runGuarded(
                                    () =>
                                      apiFetch(`/api/admin/users/${u.id}`, {
                                        method: 'PATCH',
                                        body: JSON.stringify({
                                          isActive: !u.isActive,
                                          reason: u.isActive
                                            ? 'Account disabled by administrator.'
                                            : 'Account re-enabled.',
                                        }),
                                      }),
                                    `Account ${u.isActive ? 'disabled' : 'enabled'}.`
                                  )
                                }
                                className="rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                              >
                                {u.isActive ? 'Disable' : 'Enable'}
                              </button>
                            )}
                          </div>
                        </div>

                        {/* Inline Change Email Panel */}
                        {isEmailOpen && (
                          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-900/60 p-3.5 space-y-2.5">
                            <div className="flex items-center justify-between">
                              <span className="font-semibold text-slate-900 dark:text-slate-100">
                                Change email address for {u.fullName}
                              </span>
                              <button
                                type="button"
                                onClick={() => setEmailTargetId(null)}
                                className="text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
                              >
                                Cancel
                              </button>
                            </div>
                            <input
                              type="email"
                              value={editEmail}
                              onChange={(e) => setEditEmail(e.target.value)}
                              placeholder="New email address"
                              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2"
                            />
                            <div className="flex flex-col sm:flex-row gap-2 items-stretch sm:items-center">
                              <input
                                type="text"
                                value={editEmailReason}
                                onChange={(e) => setEditEmailReason(e.target.value)}
                                placeholder="Documented reason (required)"
                                className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5"
                              />
                              <label className="inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer text-slate-600 dark:text-slate-300">
                                <input
                                  type="checkbox"
                                  checked={revokeOnEmailChange}
                                  onChange={(e) => setRevokeOnEmailChange(e.target.checked)}
                                />
                                <span>Sign out old sessions</span>
                              </label>
                              <button
                                type="button"
                                onClick={() =>
                                  runGuarded(async () => {
                                    await apiFetch(`/api/admin/users/${u.id}/email`, {
                                      method: 'POST',
                                      body: JSON.stringify({
                                        email: editEmail,
                                        reason: editEmailReason,
                                        revokeOtherSessions: revokeOnEmailChange,
                                      }),
                                    });
                                    setEmailTargetId(null);
                                  }, `Email updated for ${u.fullName}.`)
                                }
                                className="rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-4 py-1.5 font-medium whitespace-nowrap"
                              >
                                Save Email
                              </button>
                            </div>
                          </div>
                        )}

                        {/* Inline Assign / Reset Password Panel */}
                        {isPwOpen && (
                          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-900/60 p-3.5 space-y-2.5">
                            <div className="flex items-center justify-between">
                              <span className="font-semibold text-slate-900 dark:text-slate-100">
                                {u.hasPassword ? `Reset password for ${u.fullName}` : `Assign password for ${u.fullName}`}
                              </span>
                              <button
                                type="button"
                                onClick={() => setPwTargetId(null)}
                                className="text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
                              >
                                Cancel
                              </button>
                            </div>
                            {(() => {
                              const activeReq = pendingRequestByUserId.get(u.id);
                              return activeReq ? (
                                <p className="rounded-lg border border-emerald-200 dark:border-emerald-800 bg-emerald-50/70 dark:bg-emerald-950/40 px-2.5 py-1.5 text-[11px] text-emerald-800 dark:text-emerald-300">
                                  Active request from user (expires {formatPktDateTime(activeReq.expiresAt)}): &ldquo;{activeReq.reason}&rdquo;
                                </p>
                              ) : (
                                <p className="rounded-lg border border-blue-200 dark:border-blue-800 bg-blue-50/70 dark:bg-blue-950/40 px-2.5 py-1.5 text-[11px] text-blue-800 dark:text-blue-300">
                                  As System Administrator, you can set a new strong password directly. This change is recorded in the audit log.
                                </p>
                              );
                            })()}

                            <div className="flex flex-col sm:flex-row gap-2">
                              <div className="relative flex-1">
                                <input
                                  type={showAssignPassword ? 'text' : 'password'}
                                  value={assignPassword}
                                  onChange={(e) => setAssignPassword(e.target.value)}
                                  placeholder="Strong passphrase (12+ chars, upper, lower, digit, symbol)"
                                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 pr-9"
                                />
                                <button
                                  type="button"
                                  onClick={() => setShowAssignPassword((s) => !s)}
                                  aria-label={showAssignPassword ? 'Hide password' : 'Show password'}
                                  className="absolute right-2.5 top-2 text-slate-500"
                                >
                                  {showAssignPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                                </button>
                              </div>
                              <button
                                type="button"
                                onClick={() => {
                                  setAssignPassword(generateStrongPassphrase());
                                  setShowAssignPassword(true);
                                }}
                                className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-2 font-medium hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                              >
                                Generate Strong
                              </button>
                            </div>

                            <div className="flex flex-wrap gap-3 text-[11px]">
                              {getPasswordChecks(assignPassword).map((c) => (
                                <span key={c.label} className={c.ok ? 'text-emerald-700 dark:text-emerald-400' : 'text-slate-500'}>
                                  {c.ok ? '✓' : '○'} {c.label}
                                </span>
                              ))}
                            </div>

                            <div className="flex flex-col sm:flex-row gap-2 items-stretch sm:items-center">
                              <input
                                type="text"
                                value={assignPwReason}
                                onChange={(e) => setAssignPwReason(e.target.value)}
                                placeholder="Documented reason (required)"
                                className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5"
                              />
                              <label className="inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer text-slate-600 dark:text-slate-300">
                                <input
                                  type="checkbox"
                                  checked={revokeOnPwReset}
                                  onChange={(e) => setRevokeOnPwReset(e.target.checked)}
                                />
                                <span>Sign out old sessions</span>
                              </label>
                              <button
                                type="button"
                                onClick={() =>
                                  runGuarded(async () => {
                                    await apiFetch(`/api/admin/users/${u.id}/password`, {
                                      method: 'POST',
                                      body: JSON.stringify({
                                        password: assignPassword,
                                        reason: assignPwReason,
                                        revokeOtherSessions: revokeOnPwReset,
                                      }),
                                    });
                                    setPwTargetId(null);
                                    setAssignPassword('');
                                  }, `Password assigned for ${u.fullName}.`)
                                }
                                className="rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-4 py-1.5 font-medium whitespace-nowrap"
                              >
                                Save Password
                              </button>
                            </div>
                          </div>
                        )}

                        {/* Inline Role Editor Panel */}
                        {isRoleOpen && (
                          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-900/60 p-3.5 space-y-2.5">
                            <div className="flex items-center justify-between">
                              <span className="font-semibold text-slate-900 dark:text-slate-100">
                                Edit roles for {u.fullName} (select 1–3)
                              </span>
                              <button
                                type="button"
                                onClick={() => setRoleTargetId(null)}
                                className="text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
                              >
                                Cancel
                              </button>
                            </div>
                            <div className="grid grid-cols-1 sm:grid-cols-3 gap-1.5">
                              {ROLE_NAMES.map((r) => (
                                <label key={r} className="flex items-center gap-1.5 cursor-pointer py-0.5">
                                  <input
                                    type="checkbox"
                                    checked={editRoles.includes(r)}
                                    onChange={() => toggleRoleSelection(editRoles, r, setEditRoles)}
                                  />
                                  <span className="truncate">{ROLE_LABELS[r]}</span>
                                </label>
                              ))}
                            </div>
                            <div className="flex gap-2">
                              <input
                                type="text"
                                value={editRolesReason}
                                onChange={(e) => setEditRolesReason(e.target.value)}
                                placeholder="Reason for role update"
                                className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5"
                              />
                              <button
                                type="button"
                                onClick={() =>
                                  runGuarded(async () => {
                                    await apiFetch(`/api/admin/users/${u.id}`, {
                                      method: 'PATCH',
                                      body: JSON.stringify({ roles: editRoles, reason: editRolesReason }),
                                    });
                                    setRoleTargetId(null);
                                  }, `Roles updated for ${u.fullName}.`)
                                }
                                className="rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 px-4 py-1.5 font-medium whitespace-nowrap"
                              >
                                Save Roles
                              </button>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            </div>

            <div className="lg:col-span-5 glass-surface rounded-2xl p-5 space-y-3">
              <h2 className="font-display text-base font-semibold flex items-center gap-2">
                <UserPlus className="w-4 h-4 text-blue-700" /> Provision New Account
              </h2>
              <input
                type="text"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="Full name"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
              />
              <input
                type="email"
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
                placeholder="Work email"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
              />
              <div className="grid grid-cols-2 gap-2">
                <input
                  type="text"
                  value={newDept}
                  onChange={(e) => setNewDept(e.target.value)}
                  placeholder="Department"
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                />
                <input
                  type="text"
                  value={newJob}
                  onChange={(e) => setNewJob(e.target.value)}
                  placeholder="Job title"
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
                />
              </div>

              <div className="space-y-1.5 text-xs">
                <p className="font-medium text-slate-700 dark:text-slate-300">Assigned Roles (select 1–3)</p>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 rounded-lg border border-slate-200 dark:border-slate-800 p-2.5 bg-white/50 dark:bg-slate-900/40">
                  {ROLE_NAMES.map((r) => (
                    <label key={r} className="flex items-center gap-1.5 cursor-pointer py-0.5">
                      <input
                        type="checkbox"
                        checked={newRoles.includes(r)}
                        onChange={() => toggleRoleSelection(newRoles, r, setNewRoles)}
                      />
                      <span className="truncate">{ROLE_LABELS[r]}</span>
                    </label>
                  ))}
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center gap-2">
                  <div className="relative flex-1">
                    <input
                      type={showNewPassword ? 'text' : 'password'}
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                      placeholder="Initial passphrase (12+ chars, strong)"
                      className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 pr-9 text-xs"
                    />
                    <button
                      type="button"
                      onClick={() => setShowNewPassword((s) => !s)}
                      aria-label={showNewPassword ? 'Hide passphrase' : 'Show passphrase'}
                      className="absolute right-2.5 top-2 text-slate-500"
                    >
                      {showNewPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setNewPassword(generateStrongPassphrase());
                      setShowNewPassword(true);
                    }}
                    className="rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-2 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                  >
                    Generate
                  </button>
                </div>
                <div className="flex flex-wrap gap-3 text-[11px]">
                  {getPasswordChecks(newPassword).map((c) => (
                    <span key={c.label} className={c.ok ? 'text-emerald-700 dark:text-emerald-400' : 'text-slate-500'}>
                      {c.ok ? '✓' : '○'} {c.label}
                    </span>
                  ))}
                </div>
              </div>

              <input
                type="text"
                value={newReason}
                onChange={(e) => setNewReason(e.target.value)}
                placeholder="Provisioning reason"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
              />
              <button
                type="button"
                onClick={() =>
                  runGuarded(
                    async () => {
                      await apiFetch('/api/admin/users', {
                        method: 'POST',
                        body: JSON.stringify({
                          email: newEmail,
                          fullName: newName,
                          department: newDept,
                          jobTitle: newJob,
                          roles: newRoles,
                          password: newPassword,
                          reason: newReason,
                        }),
                      });
                      setNewEmail('');
                      setNewName('');
                      setNewPassword('');
                    },
                    'Account provisioned and audited.'
                  )
                }
                className="w-full rounded-lg bg-blue-700 hover:bg-blue-800 text-white py-2 text-xs font-medium"
              >
                Create Account
              </button>
            </div>
          </div>
        </div>
      )}

      {subTab === 'policies' && isSysAdmin && (
        <div className="glass-surface rounded-2xl p-6 space-y-4 max-w-3xl">
          <h2 className="font-display text-base font-semibold">Operational Policy Thresholds</h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
            {[
              ['triage_target_high_min', 'High/Critical Triage SLA (minutes)'],
              ['triage_target_other_min', 'Medium/Low Triage SLA (minutes)'],
              ['escalation_critical_min', 'Critical Escalation Window (minutes)'],
              ['escalation_high_min', 'High Escalation Window (minutes)'],
              ['retention_days', 'Record Retention Period (days)'],
              ['evidence_max_mb', 'Max Evidence Size (MB)'],
              ['idle_timeout_min', 'Session Idle Timeout (minutes)'],
              ['duplicate_window_minutes', 'Duplicate Detection Window (minutes)'],
            ].map(([key, label]) => (
              <div key={key}>
                <label className="block font-medium text-slate-700 dark:text-slate-300">{label}</label>
                <input
                  type="number"
                  value={Number(policies[key] ?? 0)}
                  onChange={(e) => setPolicies((prev) => ({ ...prev, [key]: Number(e.target.value) }))}
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 font-mono text-xs"
                />
              </div>
            ))}
          </div>

          <div className="flex flex-wrap gap-6 pt-2 text-xs">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(policies.ai_enabled)}
                onChange={(e) => setPolicies((p) => ({ ...p, ai_enabled: e.target.checked }))}
              />
              <span>Enable Advisory AI Suggestions</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(policies.assistant_enabled)}
                onChange={(e) => setPolicies((p) => ({ ...p, assistant_enabled: e.target.checked }))}
              />
              <span>Enable 24/7 Support Desk Assistant</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(policies.gov_signed_approval_doc_enabled)}
                onChange={(e) => setPolicies((p) => ({ ...p, gov_signed_approval_doc_enabled: e.target.checked }))}
              />
              <span>Allow Signed Approval Document Attachments</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(policies.gov_emergency_suspend_enabled)}
                onChange={(e) => setPolicies((p) => ({ ...p, gov_emergency_suspend_enabled: e.target.checked }))}
              />
              <span>Allow Emergency Account Suspension Exception</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(policies.passkeys_enabled)}
                onChange={(e) => setPolicies((p) => ({ ...p, passkeys_enabled: e.target.checked }))}
              />
              <span>Passkeys Policy Flag (WebAuthn enrollment not yet registered)</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer text-rose-700 dark:text-rose-400 font-medium">
              <input
                type="checkbox"
                checked={Boolean(policies.maintenance_read_only)}
                onChange={(e) => setPolicies((p) => ({ ...p, maintenance_read_only: e.target.checked }))}
              />
              <span title="Kill Switch">Read-Only Maintenance Mode (Emergency Stop)</span>
            </label>
          </div>

          <div className="flex flex-col sm:flex-row gap-3 pt-3 border-t border-slate-200 dark:border-slate-800">
            <input
              type="text"
              value={policyReason}
              onChange={(e) => setPolicyReason(e.target.value)}
              placeholder="Documented reason for policy update (required)"
              className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs"
            />
            <button
              type="button"
              onClick={() =>
                runGuarded(
                  () =>
                    apiFetch('/api/admin/policies', {
                      method: 'PATCH',
                      body: JSON.stringify({ updates: policies, reason: policyReason }),
                    }),
                  'Policy settings saved and audited.'
                )
              }
              className="rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-5 py-2 text-xs font-medium whitespace-nowrap"
            >
              Save Policy Changes
            </button>
          </div>
        </div>
      )}

      {subTab === 'handoffs' && isSysAdmin && (
        <div className="glass-surface rounded-2xl p-6 space-y-4">
          <h2 className="font-display text-base font-semibold">Support Desk Handoff Inbox</h2>
          {tickets.length === 0 ? (
            <p className="text-xs text-slate-500">No support handoff tickets yet.</p>
          ) : (
            <div className="space-y-3">
              {tickets.map((t) => (
                <div key={t.id} className="rounded-xl border border-slate-200 dark:border-slate-800 p-4 text-xs space-y-2">
                  <div className="flex flex-wrap justify-between gap-2">
                    <span className="font-medium">{t.userEmail || 'Signed-out visitor'}</span>
                    <span className="uppercase font-semibold text-blue-700 dark:text-blue-400">{t.status}</span>
                  </div>
                  <p className="text-slate-700 dark:text-slate-300">{t.summary}</p>
                  {t.adminReply && <p className="text-emerald-700 dark:text-emerald-400">Reply: {t.adminReply}</p>}
                  {t.status !== 'resolved' && (
                    <div className="flex gap-2 pt-1">
                      <input
                        type="text"
                        value={replyMap[t.id] ?? ''}
                        onChange={(e) => setReplyMap((m) => ({ ...m, [t.id]: e.target.value }))}
                        placeholder="Write response to email user..."
                        className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5"
                      />
                      <button
                        type="button"
                        onClick={() =>
                          runGuarded(
                            () =>
                              apiFetch(`/api/admin/handoff-tickets/${t.id}`, {
                                method: 'PATCH',
                                body: JSON.stringify({
                                  status: 'resolved',
                                  adminReply: replyMap[t.id] || 'Resolved by System Administrator.',
                                }),
                              }),
                            'Support ticket resolved and user notified.'
                          )
                        }
                        className="rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 px-3.5 py-1.5 font-medium"
                      >
                        Resolve
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {subTab === 'connectors' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-7 glass-surface rounded-2xl p-6 space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="font-display text-base font-semibold">Simulated External Connectors</h2>
                <p className="text-xs text-slate-500">All six interfaces run in software simulation mode (no live physical appliances).</p>
              </div>
              <Shield className="w-5 h-5 text-blue-700 dark:text-blue-400" />
            </div>

            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {connectors.map((c) => (
                <div key={c.name} className="py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
                  <div>
                    <p className="font-medium text-slate-900 dark:text-slate-100">
                      {c.label} · <span className="text-slate-500">Simulated</span>
                    </p>
                    <p className="text-slate-500">
                      {c.direction} · Status:{' '}
                      <strong className={c.enabled && c.status === 'ok' ? 'text-emerald-700 dark:text-emerald-400' : 'text-rose-600'}>
                        {c.enabled && c.status === 'ok' ? 'Available' : 'Unavailable'}
                      </strong>
                      {c.lastSeenAt ? ` · Last event ${formatPktDateTime(c.lastSeenAt)}` : ''}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    {['siem', 'firewall', 'email_gateway'].includes(c.name) && (
                      <button
                        type="button"
                        onClick={() =>
                          runGuarded(
                            () => apiFetch(`/api/connectors/${c.name}/simulate-alert`, { method: 'POST' }),
                            `Simulated ${c.label} alert ingested.`
                          )
                        }
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        <Play className="w-3 h-3" /> Test Alert
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() =>
                        runGuarded(
                          () =>
                            apiFetch(`/api/connectors/${c.name}`, {
                              method: 'PATCH',
                              body: JSON.stringify({ enabled: !c.enabled, status: !c.enabled ? 'ok' : 'unavailable' }),
                            }),
                          `${c.label} toggled.`
                        )
                      }
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      <Power className="w-3 h-3" /> {c.enabled ? 'Disable' : 'Enable'}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="lg:col-span-5 glass-surface rounded-2xl p-6 space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="font-display text-base font-semibold">Backup &amp; Restore Verification</h2>
                <p className="text-xs text-slate-500">Run a simulated restore integrity drill.</p>
              </div>
              <DatabaseBackup className="w-5 h-5 text-teal-600" />
            </div>

            <button
              type="button"
              onClick={() =>
                runGuarded(
                  () => apiFetch('/api/admin/backup-restore-drill', { method: 'POST' }),
                  'Backup integrity & simulated restore drill completed.'
                )
              }
              className="w-full rounded-lg bg-teal-700 hover:bg-teal-800 text-white py-2 text-xs font-medium"
            >
              Run Restore Verification Drill (Simulated)
            </button>

            <div className="space-y-2 text-xs">
              {drills.map((d) => (
                <div key={d.id} className="rounded-lg border border-slate-200 dark:border-slate-800 p-2.5 flex justify-between gap-2">
                  <div>
                    <span className="font-medium text-emerald-700 dark:text-emerald-400">{d.status}</span> · {d.recordCount} incidents ({d.durationMs} ms)
                    <div className="text-slate-500">By {d.initiatedByName}</div>
                  </div>
                  <span className="font-mono text-slate-500 shrink-0">{formatPktDateTime(d.createdAt)}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
