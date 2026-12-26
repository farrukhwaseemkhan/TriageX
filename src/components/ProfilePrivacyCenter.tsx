import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Bell,
  Camera,
  Check,
  CheckCircle2,
  Copy,
  Crop,
  Download,
  Eye,
  EyeOff,
  KeyRound,
  Laptop,
  Link2,
  Lock,
  Mail,
  Plus,
  Printer,
  Shield,
  ShieldCheck,
  Smartphone,
  Trash2,
  XCircle,
} from 'lucide-react';
import { AnimatePresence, m } from 'motion/react';
import { apiFetch, ApiError } from '../lib/api.ts';
import { AvatarCropModal, type CroppedAvatarPayload } from './AvatarCropModal.tsx';
import {
  archiveSecurityNote,
  auth,
  createSecurityNote,
  type FirestoreSecurityNote,
  formatAuthProviderError,
  getProviderLinkIdToken,
  loadMySecurityNotes,
  syncFirebaseUserPreferences,
} from '../lib/firebase.ts';
import {
  ROLE_LABELS,
  type NotificationPrefs,
  type PrivacyPrefs,
  type ThemePref,
  type UserProfile,
} from '../shared/types.ts';
import { isPlaceholderEmail } from '../shared/validation.ts';
import { formatPktDateTime } from '../shared/format.ts';
import { useMotionLevel, type MotionLevel } from './MotionPrimitives.tsx';
import { Button, DialogSheet } from './UiPrimitives.tsx';

export function ProfilePrivacyCenter({
  user,
  theme,
  onThemeChange,
  onRequestRoleClick,
  onUserUpdated,
  onRequireStepUp,
}: {
  user: UserProfile;
  theme: ThemePref;
  onThemeChange: (t: ThemePref) => void;
  onRequestRoleClick?: () => void;
  onUserUpdated: (u: UserProfile) => void;
  onRequireStepUp: (retryFn: () => void) => void;
}) {
  const { level: motionLevel, setLevel: setMotionLevel } = useMotionLevel();
  const [fullName, setFullName] = useState(user.fullName);
  const [displayName, setDisplayName] = useState(user.displayName);
  const [department, setDepartment] = useState(user.department);
  const [jobTitle, setJobTitle] = useState(user.jobTitle);
  const [notifPref, setNotifPref] = useState<NotificationPrefs>(user.notificationPref);
  const [privacy, setPrivacy] = useState<PrivacyPrefs>(user.privacyPrefs);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPasswords, setShowPasswords] = useState(false);

  const [mfaSetup, setMfaSetup] = useState<{ secret: string; qrDataUrl: string } | null>(null);
  const [mfaVerifyCode, setMfaVerifyCode] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [copiedSecret, setCopiedSecret] = useState(false);
  const [copiedCodes, setCopiedCodes] = useState(false);
  const [mfaTestOpen, setMfaTestOpen] = useState(false);
  const [mfaTestCode, setMfaTestCode] = useState('');
  const [mfaTestBusy, setMfaTestBusy] = useState(false);
  const [mfaTestResult, setMfaTestResult] = useState<{
    id: number;
    ok: boolean;
    message: string;
    checkedAt?: string;
  } | null>(null);
  const [mfaCardStatus, setMfaCardStatus] = useState<{
    id: number;
    ok: boolean;
    label: string;
    message: string;
    checkedAt?: string;
  } | null>(null);
  const [mfaSetupBusy, setMfaSetupBusy] = useState(false);

  const [cropModalOpen, setCropModalOpen] = useState(false);
  const [cropInitialFile, setCropInitialFile] = useState<File | null>(null);
  const [cropInitialUrl, setCropInitialUrl] = useState<string | null>(null);

  const [sessions, setSessions] = useState<Array<{ id: string; device_label: string; last_active_at: string; isCurrent: boolean }>>([]);
  const [loginHistory, setLoginHistory] = useState<Array<{ id: string; method: string; outcome: string; created_at: string }>>([]);
  const [authz, setAuthz] = useState<{
    firebaseLinked: boolean;
    authProvider: string;
    roles: string[];
    permissions: string[];
    stepUpActive: boolean;
    privacyShieldActive: boolean;
  } | null>(null);
  const [privateNotes, setPrivateNotes] = useState<FirestoreSecurityNote[]>([]);
  const [noteTitle, setNoteTitle] = useState('');
  const [noteBody, setNoteBody] = useState('');
  const [noteBusy, setNoteBusy] = useState(false);

  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [pwRequests, setPwRequests] = useState<
    Array<{
      id: string;
      reason: string;
      status: string;
      requestedAt: string;
      expiresAt: string;
      handledAt: string | null;
      adminNote: string | null;
      handledByName: string | null;
    }>
  >([]);
  const [pwReqReason, setPwReqReason] = useState('');
  const [pwReqBusy, setPwReqBusy] = useState(false);
  const [linkBusy, setLinkBusy] = useState<'google' | 'facebook' | null>(null);
  const [outboxStatus, setOutboxStatus] = useState<{
    smtp: { configured: boolean; host: string | null; port: number | null; secure: boolean };
    items: Array<{ id: string; to_email: string; subject: string; status: string; attempts: number; max_attempts: number; created_at: string; last_error: string | null }>;
  } | null>(null);

  const isAdminOutboxViewer = user.roles.includes('system_admin') || user.roles.includes('it_admin');

  async function loadSecurityLists() {
    try {
      const [sRes, hRes, aRes, prRes, obRes] = await Promise.all([
        apiFetch<{ sessions: typeof sessions }>('/api/auth/sessions'),
        apiFetch<{ history: typeof loginHistory }>('/api/auth/login-history'),
        apiFetch<{
          firebaseLinked: boolean;
          authProvider: string;
          roles: string[];
          permissions: string[];
          stepUpActive: boolean;
          privacyShieldActive: boolean;
        }>('/api/auth/authorization'),
        apiFetch<{ requests: typeof pwRequests }>('/api/password-requests/mine').catch(() => ({ requests: [] })),
        isAdminOutboxViewer
          ? apiFetch<NonNullable<typeof outboxStatus>>('/api/admin/outbox/status').catch(() => null)
          : Promise.resolve(null),
      ]);
      setSessions(sRes.sessions);
      setLoginHistory(hRes.history);
      setAuthz(aRes);
      setPwRequests(prRes.requests);
      if (obRes) setOutboxStatus(obRes);
      if (auth.currentUser?.emailVerified) {
        const notes = await loadMySecurityNotes().catch(() => []);
        setPrivateNotes(notes);
      }
    } catch {
      // ignore
    }
  }

  async function handleLinkProvider(provider: 'google' | 'facebook') {
    setError(null);
    setNotice(null);
    setLinkBusy(provider);
    try {
      const { idToken } = await getProviderLinkIdToken(provider);
      const res = await apiFetch<{ user: UserProfile; linkedProvider: string }>('/api/auth/link-provider', {
        method: 'POST',
        body: JSON.stringify({ idToken }),
      });
      onUserUpdated(res.user);
      setNotice(`${provider === 'facebook' ? 'Facebook' : 'Google'} sign-in linked to your account.`);
      await loadSecurityLists();
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        const msg = formatAuthProviderError(err, provider === 'facebook' ? 'Facebook' : 'Google');
        if (msg) setError(msg);
      }
    } finally {
      setLinkBusy(null);
    }
  }

  useEffect(() => {
    loadSecurityLists();
  }, [user.id]);

  async function runGuarded(fn: () => Promise<void>, okMsg: string) {
    setError(null);
    setNotice(null);
    try {
      await fn();
      setNotice(okMsg);
      await loadSecurityLists();
    } catch (err) {
      if (err instanceof ApiError && err.code === 'STEP_UP_REQUIRED') {
        onRequireStepUp(() => runGuarded(fn, okMsg));
        return;
      }
      setError(err instanceof ApiError ? err.message : 'Update failed.');
    }
  }

  const minPwLen = user.mfaEnabled ? 8 : 15;
  const passwordChecks = [
    { label: `${minPwLen}–128 characters`, ok: newPassword.length >= minPwLen && newPassword.length <= 128 },
    { label: 'Spaces allowed', ok: newPassword.length > 0 },
    { label: 'Matches confirm', ok: Boolean(newPassword) && newPassword === confirmPassword },
  ];
  const emailIsPlaceholder = user.hasPlaceholderEmail || isPlaceholderEmail(user.email);
  const slideOffset = motionLevel === 'full' ? 10 : 0;
  const resultDuration = motionLevel === 'full' ? 0.28 : 0.14;

  function renderMfaStatusBadge(ok: boolean, label?: string) {
    return (
      <span
        className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-semibold whitespace-nowrap ${
          ok
            ? 'border-emerald-300 dark:border-emerald-700 bg-emerald-100/90 dark:bg-emerald-900/50 text-emerald-800 dark:text-emerald-200'
            : 'border-rose-300 dark:border-rose-700 bg-rose-100/90 dark:bg-rose-900/50 text-rose-800 dark:text-rose-200'
        }`}
      >
        {ok ? (
          <CheckCircle2 className="w-3 h-3 shrink-0" aria-hidden="true" />
        ) : (
          <XCircle className="w-3 h-3 shrink-0" aria-hidden="true" />
        )}
        <span>{label ?? (ok ? 'Verified' : 'Failed')}</span>
      </span>
    );
  }

  async function handleActivateMfaCode() {
    if (mfaVerifyCode.length !== 6 || mfaSetupBusy) return;
    setMfaSetupBusy(true);
    setError(null);
    setNotice(null);
    const eventId = Date.now();
    try {
      const res = await apiFetch<{ recoveryCodes: string[]; user: UserProfile }>('/api/auth/mfa/enable', {
        method: 'POST',
        body: JSON.stringify({ code: mfaVerifyCode }),
      });
      const checkedAt = new Date().toISOString();
      setRecoveryCodes(res.recoveryCodes);
      setMfaSetup(null);
      setMfaVerifyCode('');
      onUserUpdated(res.user);
      setMfaCardStatus({
        id: eventId,
        ok: true,
        label: 'Verified',
        message: 'Two-step verification enabled. Save your recovery codes below.',
        checkedAt,
      });
      setNotice('Two-step verification enabled! Save your recovery codes below.');
      await loadSecurityLists();
    } catch (err) {
      if (err instanceof ApiError && err.code === 'STEP_UP_REQUIRED') {
        onRequireStepUp(() => void handleActivateMfaCode());
        return;
      }
      const message = err instanceof ApiError ? err.message : 'Verification failed. Check your 6-digit code and try again.';
      setMfaCardStatus({
        id: eventId,
        ok: false,
        label: 'Verification Failed',
        message,
        checkedAt: new Date().toISOString(),
      });
      setError(message);
    } finally {
      setMfaSetupBusy(false);
    }
  }

  return (
    <div className="space-y-6 max-w-5xl">
      <div>
        <h1 className="font-display text-2xl font-semibold text-slate-900 dark:text-slate-100">
          Profile, Password, Two-Step Verification &amp; Privacy Center
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Set or change your account password, customize alerts, control directory visibility, manage authenticator protection, and review active sessions.
        </p>
      </div>

      {notice && (
        <div role="status" className="flex items-center gap-2 rounded-xl border border-emerald-200 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/60 px-4 py-3 text-xs text-emerald-800 dark:text-emerald-300">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{notice}</span>
        </div>
      )}
      {error && (
        <div role="alert" className="rounded-xl border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/60 px-4 py-3 text-xs text-rose-700 dark:text-rose-300">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Profile Card */}
        <div className="lg:col-span-6 glass-surface rounded-2xl p-6 space-y-4">
          <div className="flex items-center gap-4">
            <button
              type="button"
              onClick={() => {
                setCropInitialFile(null);
                setCropInitialUrl(user.avatarUrl ?? null);
                setCropModalOpen(true);
              }}
              aria-label={user.avatarUrl ? 'Adjust or change profile photo' : 'Add profile photo'}
              className="group relative w-16 h-16 rounded-full overflow-hidden shrink-0 border-2 border-slate-200 dark:border-slate-700 focus:outline-none focus:ring-2 focus:ring-blue-600 focus:ring-offset-2 dark:focus:ring-offset-slate-900"
            >
              {user.avatarUrl ? (
                <img
                  src={user.avatarUrl}
                  alt={user.fullName}
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover"
                />
              ) : (
                <div className="w-full h-full bg-blue-700 text-white flex items-center justify-center font-display text-lg font-semibold">
                  {user.fullName.slice(0, 2).toUpperCase()}
                </div>
              )}
              <span className="absolute inset-0 bg-slate-950/55 text-white opacity-0 group-hover:opacity-100 group-focus-visible:opacity-100 transition-opacity flex flex-col items-center justify-center text-[10px] font-medium gap-0.5">
                <Camera className="w-4 h-4" />
                <span>{user.avatarUrl ? 'Edit' : 'Add'}</span>
              </span>
            </button>
            <div className="flex-1 min-w-0">
              <h2 className="font-display text-base font-semibold">{user.fullName}</h2>
              {emailIsPlaceholder ? (
                <p className="text-xs text-amber-700 dark:text-amber-400 mt-0.5">
                  No verified email added yet (link Google or contact an administrator)
                </p>
              ) : (
                <p className="text-xs text-slate-500 font-mono truncate">{user.email}</p>
              )}
              <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
                Role: {user.roles.map((r) => ROLE_LABELS[r]).join(' + ')} (managed by System Admin)
              </p>
              <div className="mt-2 flex flex-wrap items-center gap-2 text-[11px]">
                <label className="cursor-pointer inline-flex items-center gap-1.5 rounded-md border border-slate-300 dark:border-slate-700 px-2.5 py-1 font-medium hover:bg-slate-100 dark:hover:bg-slate-800">
                  <Camera className="w-3 h-3" />
                  <span>{user.avatarUrl ? 'Change photo' : 'Add photo'}</span>
                  <input
                    type="file"
                    accept="image/png,image/jpeg,image/webp"
                    className="hidden"
                    onChange={(e) => {
                      const file = e.target.files?.[0];
                      e.target.value = '';
                      if (!file) return;
                      if (!['image/png', 'image/jpeg', 'image/webp'].includes(file.type)) {
                        setError('Only PNG, JPG, and WebP profile photos are allowed.');
                        return;
                      }
                      setError(null);
                      setNotice(null);
                      setCropInitialUrl(null);
                      setCropInitialFile(file);
                      setCropModalOpen(true);
                    }}
                  />
                </label>
                {user.avatarUrl && (
                  <button
                    type="button"
                    onClick={() => {
                      setError(null);
                      setNotice(null);
                      setCropInitialFile(null);
                      setCropInitialUrl(user.avatarUrl ?? null);
                      setCropModalOpen(true);
                    }}
                    className="inline-flex items-center gap-1 rounded-md border border-slate-300 dark:border-slate-700 px-2.5 py-1 font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    <Crop className="w-3 h-3" />
                    <span>Adjust frame</span>
                  </button>
                )}
                {user.avatarUrl && (
                  <button
                    type="button"
                    onClick={async () => {
                      setError(null);
                      setNotice(null);
                      try {
                        await apiFetch('/api/auth/profile/avatar', { method: 'DELETE' });
                        onUserUpdated({ ...user, avatarUrl: null });
                        setNotice('Profile photo removed.');
                      } catch (err) {
                        setError(err instanceof ApiError ? err.message : 'Unable to remove photo.');
                      }
                    }}
                    className="rounded-md px-2 py-1 text-rose-700 dark:text-rose-400 hover:underline"
                  >
                    Remove photo
                  </button>
                )}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300">Full Name</label>
              <input
                type="text"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300">Display Name</label>
              <input
                type="text"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300">Department</label>
              <input
                type="text"
                value={department}
                onChange={(e) => setDepartment(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300">Job Title</label>
              <input
                type="text"
                value={jobTitle}
                onChange={(e) => setJobTitle(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300">Theme Preference</label>
              <select
                value={theme}
                onChange={(e) => onThemeChange(e.target.value as ThemePref)}
                className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2"
              >
                <option value="light">Light</option>
                <option value="dark">Dark</option>
                <option value="system">Match System</option>
              </select>
            </div>
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300">Motion Preference</label>
              <select
                value={motionLevel}
                onChange={(e) => setMotionLevel(e.target.value as MotionLevel)}
                className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2"
              >
                <option value="full">Full (Standard)</option>
                <option value="reduced">Reduced (Minimal movement)</option>
                <option value="calm">Calm (Soft fades only)</option>
              </select>
            </div>
          </div>

          <div className="pt-2 space-y-2 text-xs">
            <p className="font-medium text-slate-700 dark:text-slate-300 flex items-center gap-1.5">
              <Bell className="w-3.5 h-3.5" /> Notification Channels
            </p>
            <div className="flex flex-wrap gap-4">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={notifPref.inApp}
                  onChange={(e) => setNotifPref((p) => ({ ...p, inApp: e.target.checked }))}
                />
                <span>In-app</span>
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={notifPref.email}
                  onChange={(e) => setNotifPref((p) => ({ ...p, email: e.target.checked }))}
                />
                <span>Email (Simulated)</span>
              </label>
            </div>
          </div>

          <button
            type="button"
            onClick={() =>
              runGuarded(async () => {
                const res = await apiFetch<{ user: UserProfile }>('/api/profile', {
                  method: 'PATCH',
                  body: JSON.stringify({
                    fullName,
                    displayName,
                    department,
                    jobTitle,
                    themePref: theme,
                    notificationPref: notifPref,
                  }),
                });
                onUserUpdated(res.user);
                await syncFirebaseUserPreferences({
                  displayName: res.user.displayName,
                  department: res.user.department,
                  themePref: theme,
                  hideEmailFromDirectory: res.user.privacyPrefs.hideEmailFromDirectory,
                }).catch(() => {});
              }, 'Profile and alert preferences saved.')
            }
            className="rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-4 py-2 text-xs font-medium"
          >
            Save Profile &amp; Preferences
          </button>

          {onRequestRoleClick && (
            <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div>
                <p className="font-semibold text-slate-900 dark:text-slate-100">Need a different role?</p>
                <p className="text-slate-500 dark:text-slate-400">
                  Submit a role change request for security review and approval.
                </p>
              </div>
              <Button type="button" variant="secondary" size="sm" onClick={onRequestRoleClick}>
                <KeyRound className="w-3.5 h-3.5" /> Request a Role
              </Button>
            </div>
          )}

          {/* Set or Change Password */}
          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2.5 text-xs">
            <div className="flex items-center justify-between gap-2">
              <h3 className="font-semibold flex items-center gap-1.5">
                <KeyRound className="w-3.5 h-3.5" />
                <span>{user.hasPassword ? 'Change Account Password' : 'Set Account Password'}</span>
              </h3>
              <button
                type="button"
                onClick={() => setShowPasswords((s) => !s)}
                className="inline-flex items-center gap-1 text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
              >
                {showPasswords ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                <span>{showPasswords ? 'Hide' : 'Show'}</span>
              </button>
            </div>
            {!user.hasPassword && (
              <p className="text-amber-700 dark:text-amber-400">
                Your account does not have a password configured yet. Set a strong passphrase below so you can sign in with email and password anytime.
              </p>
            )}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {user.hasPassword && (
                <input
                  type={showPasswords ? 'text' : 'password'}
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  placeholder="Current password"
                  className="sm:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2"
                />
              )}
              <input
                type={showPasswords ? 'text' : 'password'}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder={`New passphrase (${minPwLen}+ chars, spaces allowed)`}
                className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2"
              />
              <input
                type={showPasswords ? 'text' : 'password'}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Confirm new password"
                className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2"
              />
            </div>
            <div className="flex flex-wrap gap-3 text-[11px]">
              {passwordChecks.map((c) => (
                <span key={c.label} className={c.ok ? 'text-emerald-700 dark:text-emerald-400' : 'text-slate-500'}>
                  {c.ok ? '✓' : '○'} {c.label}
                </span>
              ))}
            </div>
            <button
              type="button"
              onClick={() => {
                if (newPassword !== confirmPassword) {
                  setError('New password and confirmation do not match.');
                  return;
                }
                runGuarded(async () => {
                  const res = await apiFetch<{ message: string; user: UserProfile }>('/api/profile/change-password', {
                    method: 'POST',
                    body: JSON.stringify({
                      currentPassword: user.hasPassword ? currentPassword : '',
                      newPassword,
                    }),
                  });
                  setCurrentPassword('');
                  setNewPassword('');
                  setConfirmPassword('');
                  if (res.user) onUserUpdated(res.user);
                }, user.hasPassword ? 'Password changed and other sessions signed out.' : 'Password set successfully. You can now sign in with your password.');
              }}
              className="rounded-lg border border-slate-300 dark:border-slate-700 px-3.5 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              {user.hasPassword ? 'Update Password' : 'Set Password'}
            </button>
          </div>

          {/* Request Password Change from System Administrator */}
          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2.5 text-xs">
            <h3 className="font-semibold flex items-center gap-1.5">
              <Shield className="w-3.5 h-3.5 text-blue-700" />
              <span>Request Password Change from System Administrator</span>
            </h3>
            <p className="text-slate-600 dark:text-slate-400">
              A System Administrator can only change your account password after you submit an active request here. Requests stay valid for 24 hours and are single-use.
            </p>
            {(() => {
              const activeReq = pwRequests.find((r) => r.status === 'pending');
              const pastReqs = pwRequests.filter((r) => r.status !== 'pending').slice(0, 3);
              return (
                <>
                  {activeReq ? (
                    <div className="rounded-xl border border-amber-200 dark:border-amber-800 bg-amber-50/70 dark:bg-amber-950/40 p-3 space-y-2">
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <p className="font-semibold text-amber-900 dark:text-amber-200">Pending Request</p>
                          <p className="text-slate-700 dark:text-slate-300 mt-0.5">{activeReq.reason}</p>
                          <p className="text-[11px] text-slate-500 mt-1 font-mono">
                            Submitted {formatPktDateTime(activeReq.requestedAt)} · Expires {formatPktDateTime(activeReq.expiresAt)}
                          </p>
                        </div>
                        <button
                          type="button"
                          disabled={pwReqBusy}
                          onClick={async () => {
                            setPwReqBusy(true);
                            setError(null);
                            setNotice(null);
                            try {
                              await apiFetch(`/api/password-requests/${activeReq.id}/cancel`, { method: 'POST' });
                              setNotice('Password change request cancelled.');
                              await loadSecurityLists();
                            } catch (err) {
                              setError(err instanceof ApiError ? err.message : 'Could not cancel request.');
                            } finally {
                              setPwReqBusy(false);
                            }
                          }}
                          className="rounded-lg border border-rose-300 dark:border-rose-800 text-rose-700 dark:text-rose-300 px-2.5 py-1 font-medium hover:bg-rose-50 dark:hover:bg-rose-950/50 shrink-0 disabled:opacity-50"
                        >
                          Cancel Request
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="space-y-2">
                      <textarea
                        value={pwReqReason}
                        onChange={(e) => setPwReqReason(e.target.value)}
                        rows={2}
                        maxLength={500}
                        placeholder="Why do you need a System Administrator to reset your password? (10–500 characters)"
                        className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2"
                      />
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] text-slate-500">{pwReqReason.trim().length}/500 chars (min 10)</span>
                        <button
                          type="button"
                          disabled={pwReqBusy || pwReqReason.trim().length < 10}
                          onClick={async () => {
                            setPwReqBusy(true);
                            setError(null);
                            setNotice(null);
                            try {
                              await apiFetch('/api/password-requests', {
                                method: 'POST',
                                body: JSON.stringify({ reason: pwReqReason.trim() }),
                              });
                              setPwReqReason('');
                              setNotice('Password change request sent to System Administrators (valid 24 hours).');
                              await loadSecurityLists();
                            } catch (err) {
                              setError(err instanceof ApiError ? err.message : 'Could not submit request.');
                            } finally {
                              setPwReqBusy(false);
                            }
                          }}
                          className="rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-3.5 py-1.5 font-medium disabled:opacity-50"
                        >
                          Submit Request
                        </button>
                      </div>
                    </div>
                  )}

                  {pastReqs.length > 0 && (
                    <div className="pt-1 space-y-1">
                      <p className="text-[11px] font-medium text-slate-500">Recent Request History</p>
                      <div className="divide-y divide-slate-200 dark:divide-slate-800">
                        {pastReqs.map((r) => (
                          <div key={r.id} className="py-1.5 flex items-start justify-between gap-2 text-[11px]">
                            <div className="min-w-0">
                              <span
                                className={
                                  r.status === 'fulfilled'
                                    ? 'font-semibold uppercase text-emerald-700 dark:text-emerald-400'
                                    : r.status === 'rejected'
                                      ? 'font-semibold uppercase text-rose-600 dark:text-rose-400'
                                      : 'font-semibold uppercase text-slate-500'
                                }
                              >
                                {r.status}
                              </span>
                              {r.adminNote && <span className="text-slate-600 dark:text-slate-400"> · {r.adminNote}</span>}
                            </div>
                            <span className="font-mono text-slate-500 shrink-0">
                              {formatPktDateTime(r.handledAt || r.requestedAt)}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </>
              );
            })()}
          </div>
        </div>

        {/* Two-Step Verification (TOTP) */}
        <div className="lg:col-span-6 glass-surface rounded-2xl p-6 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0">
              <h2 className="font-display text-base font-semibold flex items-center gap-2">
                <Smartphone className="w-4 h-4 text-blue-700 shrink-0" /> Two-Step Verification (Authenticator)
              </h2>
              <div className="flex flex-wrap items-center gap-2 mt-1">
                <p className="text-xs text-slate-500">
                  Status:{' '}
                  <strong className={user.mfaEnabled ? 'text-emerald-700 dark:text-emerald-400' : 'text-amber-700 dark:text-amber-400'}>
                    {user.mfaEnabled ? 'Active' : user.mfaEnrollmentRequired ? 'Required — not yet enrolled' : 'Not enrolled'}
                  </strong>
                </p>
                <AnimatePresence mode="wait">
                  {mfaCardStatus && (
                    <m.span
                      key={mfaCardStatus.id}
                      initial={{ opacity: 0, y: -slideOffset, scale: 0.96 }}
                      animate={{ opacity: 1, y: 0, scale: 1 }}
                      exit={{ opacity: 0, y: slideOffset * 0.6, scale: 0.96 }}
                      transition={{ duration: resultDuration, ease: [0.16, 1, 0.3, 1] }}
                      className="inline-flex"
                    >
                      {renderMfaStatusBadge(mfaCardStatus.ok, mfaCardStatus.label)}
                    </m.span>
                  )}
                </AnimatePresence>
              </div>
            </div>
            <ShieldCheck className="w-5 h-5 text-blue-600 shrink-0" />
          </div>

          <AnimatePresence mode="wait">
            {mfaCardStatus && (
              <m.div
                key={mfaCardStatus.id}
                role={mfaCardStatus.ok ? 'status' : 'alert'}
                aria-live={mfaCardStatus.ok ? 'polite' : 'assertive'}
                initial={{ opacity: 0, y: slideOffset, scale: 0.985 }}
                animate={{ opacity: 1, y: 0, scale: 1 }}
                exit={{ opacity: 0, y: -slideOffset * 0.6, scale: 0.985 }}
                transition={{ duration: resultDuration, ease: [0.16, 1, 0.3, 1] }}
                className={`flex items-start gap-2.5 rounded-xl border px-3.5 py-2.5 text-xs ${
                  mfaCardStatus.ok
                    ? 'border-emerald-200 dark:border-emerald-800 bg-emerald-50/90 dark:bg-emerald-950/60 text-emerald-800 dark:text-emerald-200'
                    : 'border-rose-200 dark:border-rose-800 bg-rose-50/90 dark:bg-rose-950/60 text-rose-800 dark:text-rose-200'
                }`}
              >
                {mfaCardStatus.ok ? (
                  <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                ) : (
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-rose-600 dark:text-rose-400" aria-hidden="true" />
                )}
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    {renderMfaStatusBadge(mfaCardStatus.ok, mfaCardStatus.label)}
                    {mfaCardStatus.checkedAt && (
                      <span className="font-mono text-[11px] opacity-80">
                        {formatPktDateTime(mfaCardStatus.checkedAt)}
                      </span>
                    )}
                  </div>
                  <p className="leading-relaxed">{mfaCardStatus.message}</p>
                </div>
                <button
                  type="button"
                  onClick={() => setMfaCardStatus(null)}
                  aria-label="Dismiss authenticator status"
                  className="rounded-md px-1.5 py-0.5 text-[11px] font-medium opacity-70 hover:opacity-100 hover:bg-black/5 dark:hover:bg-white/10 shrink-0"
                >
                  Dismiss
                </button>
              </m.div>
            )}
          </AnimatePresence>

          {user.mfaEnrollmentRequired && !user.mfaEnabled && (
            <div role="alert" className="rounded-xl border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/60 px-3.5 py-2.5 text-xs text-amber-900 dark:text-amber-200">
              Administrator and Security Manager accounts require an authenticator app. Enroll below to satisfy account security policy.
            </div>
          )}

          <p className="text-xs text-slate-600 dark:text-slate-400">
            Protect your sign-in with 6-digit codes from any authenticator app (such as Google Authenticator, Microsoft Authenticator, or Authy).
          </p>

          {!user.mfaEnabled && !mfaSetup && (
            <button
              type="button"
              onClick={() =>
                runGuarded(async () => {
                  const res = await apiFetch<{ secret: string; qrDataUrl: string }>('/api/auth/mfa/setup', { method: 'POST' });
                  setMfaVerifyCode('');
                  setCopiedSecret(false);
                  setMfaSetup(res);
                }, 'Scan the QR code with your authenticator app and enter the 6-digit code.')
              }
              className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 px-4 py-2 text-xs font-medium hover:opacity-90"
            >
              <Smartphone className="w-3.5 h-3.5" />
              <span>Add Authenticator App</span>
            </button>
          )}

          {mfaSetup && (
            <div className="space-y-3 text-xs border border-slate-200 dark:border-slate-800 rounded-xl p-4 bg-slate-50/60 dark:bg-slate-950/30">
              <div className="flex flex-col sm:flex-row gap-4 items-start">
                <img
                  src={mfaSetup.qrDataUrl}
                  alt="Scan this QR code with your authenticator app"
                  className="w-40 h-40 rounded-lg bg-white p-1.5 border border-slate-200 shrink-0"
                />
                <div className="space-y-2 min-w-0 flex-1">
                  <p className="font-semibold text-slate-900 dark:text-slate-100">
                    1. Scan the QR code in your authenticator app
                  </p>
                  <p className="text-slate-600 dark:text-slate-400">
                    Or enter this setup key manually if you cannot scan the image:
                  </p>
                  <div className="flex items-center gap-2">
                    <code className="flex-1 min-w-0 font-mono text-[11px] break-all rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 px-2.5 py-1.5 text-slate-800 dark:text-slate-200">
                      {mfaSetup.secret}
                    </code>
                    <button
                      type="button"
                      onClick={async () => {
                        try {
                          await navigator.clipboard.writeText(mfaSetup.secret);
                          setCopiedSecret(true);
                          setTimeout(() => setCopiedSecret(false), 2000);
                        } catch {
                          setError('Could not copy key automatically. Please select and copy it manually.');
                        }
                      }}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
                    >
                      {copiedSecret ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedSecret ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>
                </div>
              </div>

              <div className="pt-2 border-t border-slate-200 dark:border-slate-800 space-y-2">
                <label htmlFor="mfa-verify-code" className="block font-semibold text-slate-900 dark:text-slate-100">
                  2. Enter the 6-digit code shown in your app
                </label>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    id="mfa-verify-code"
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    maxLength={6}
                    value={mfaVerifyCode}
                    onChange={(e) => setMfaVerifyCode(e.target.value.replace(/\D/g, ''))}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' && mfaVerifyCode.length === 6) {
                        void handleActivateMfaCode();
                      }
                    }}
                    placeholder="000000"
                    className="w-36 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 font-mono text-sm tracking-widest text-center"
                  />
                  <button
                    type="button"
                    disabled={mfaVerifyCode.length !== 6 || mfaSetupBusy}
                    onClick={() => void handleActivateMfaCode()}
                    className="rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-4 py-2 font-medium disabled:opacity-50"
                  >
                    {mfaSetupBusy ? 'Verifying...' : 'Verify & Activate'}
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      setMfaSetup(null);
                      setMfaVerifyCode('');
                      await apiFetch('/api/auth/mfa/cancel', { method: 'POST' }).catch(() => {});
                    }}
                    className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-2 font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    Cancel
                  </button>
                </div>
              </div>
            </div>
          )}

          {recoveryCodes && (
            <div className="rounded-xl border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/50 p-4 text-xs space-y-3">
              <div>
                <p className="font-semibold text-amber-900 dark:text-amber-200">
                  Single-Use Recovery Codes (shown only once)
                </p>
                <p className="text-amber-800/90 dark:text-amber-300/90 mt-0.5">
                  Save these codes in a safe place. You can use one to sign in if you lose access to your authenticator app.
                </p>
              </div>
              <div className="grid grid-cols-2 gap-1.5 font-mono text-slate-900 dark:text-slate-100 bg-white/70 dark:bg-slate-900/60 rounded-lg p-3 border border-amber-200 dark:border-amber-900">
                {recoveryCodes.map((c) => (
                  <span key={c}>{c}</span>
                ))}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText(recoveryCodes.join('\n'));
                      setCopiedCodes(true);
                      setTimeout(() => setCopiedCodes(false), 2000);
                    } catch {
                      setError('Could not copy recovery codes automatically.');
                    }
                  }}
                  className="inline-flex items-center gap-1 rounded-lg border border-amber-400 dark:border-amber-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 font-medium hover:bg-amber-100 dark:hover:bg-amber-900/40"
                >
                  {copiedCodes ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedCodes ? 'Copied' : 'Copy all'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    const text = [
                      `Two-Step Verification Recovery Codes (${user.email})`,
                      'Each code can be used once. Store these safely.',
                      '',
                      ...recoveryCodes,
                    ].join('\n');
                    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = 'recovery-codes.txt';
                    a.click();
                    URL.revokeObjectURL(url);
                  }}
                  className="inline-flex items-center gap-1 rounded-lg border border-amber-400 dark:border-amber-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 font-medium hover:bg-amber-100 dark:hover:bg-amber-900/40"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Download (.txt)</span>
                </button>
                <button
                  type="button"
                  onClick={() => window.print()}
                  className="inline-flex items-center gap-1 rounded-lg border border-amber-400 dark:border-amber-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 font-medium hover:bg-amber-100 dark:hover:bg-amber-900/40"
                >
                  <Printer className="w-3.5 h-3.5" />
                  <span>Print</span>
                </button>
                <button
                  type="button"
                  onClick={() => setRecoveryCodes(null)}
                  className="ms-auto rounded-lg px-2.5 py-1.5 text-amber-900 dark:text-amber-300 hover:underline"
                >
                  I saved these, hide
                </button>
              </div>
            </div>
          )}

          {user.mfaEnabled && !mfaSetup && (
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                variant="secondary"
                size="sm"
                onClick={() => {
                  setMfaTestCode('');
                  setMfaTestResult(null);
                  setMfaTestOpen(true);
                }}
              >
                <Smartphone className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Test Authenticator Code</span>
              </Button>
              <button
                type="button"
                onClick={() =>
                  runGuarded(async () => {
                    const res = await apiFetch<{ secret: string; qrDataUrl: string }>('/api/auth/mfa/setup', { method: 'POST' });
                    setMfaVerifyCode('');
                    setCopiedSecret(false);
                    setMfaCardStatus(null);
                    setMfaSetup(res);
                  }, 'Scan the new QR code to move your authenticator to a new device.')
                }
                className="rounded-lg border border-slate-300 dark:border-slate-700 px-3.5 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Replace Authenticator App
              </button>
              <button
                type="button"
                onClick={() =>
                  runGuarded(async () => {
                    const res = await apiFetch<{ user: UserProfile }>('/api/auth/mfa/disable', { method: 'POST' });
                    setMfaCardStatus(null);
                    setMfaTestResult(null);
                    onUserUpdated(res.user);
                  }, 'Two-step verification disabled.')
                }
                className="rounded-lg border border-rose-300 dark:border-rose-800 text-rose-700 dark:text-rose-300 px-3.5 py-1.5 text-xs font-medium hover:bg-rose-50 dark:hover:bg-rose-950/40"
              >
                Disable Two-Step Verification
              </button>
            </div>
          )}

          {/* Privacy Center Controls */}
          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3 text-xs">
            <h3 className="font-semibold flex items-center gap-1.5"><Lock className="w-3.5 h-3.5" /> Privacy Checkup &amp; Directory Controls</h3>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <label className="block text-slate-600 dark:text-slate-400">Profile visibility</label>
                <select
                  value={privacy.profileVisibility}
                  onChange={(e) => setPrivacy((p) => ({ ...p, profileVisibility: e.target.value as PrivacyPrefs['profileVisibility'] }))}
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5"
                >
                  <option value="everyone">Organization</option>
                  <option value="team">My Team Only</option>
                  <option value="nobody">Nobody</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-600 dark:text-slate-400">Support chat auto-delete</label>
                <select
                  value={privacy.chatRetentionDays}
                  onChange={(e) => setPrivacy((p) => ({ ...p, chatRetentionDays: Number(e.target.value) as PrivacyPrefs['chatRetentionDays'] }))}
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5"
                >
                  <option value={7}>7 days</option>
                  <option value={30}>30 days</option>
                  <option value={90}>90 days</option>
                  <option value={365}>1 year</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-600 dark:text-slate-400">Inactivity screen lock</label>
                <select
                  value={privacy.appLockMinutes}
                  onChange={(e) => setPrivacy((p) => ({ ...p, appLockMinutes: Number(e.target.value) as PrivacyPrefs['appLockMinutes'] }))}
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5"
                >
                  <option value={0}>Off</option>
                  <option value={5}>5 minutes</option>
                  <option value={15}>15 minutes</option>
                  <option value={30}>30 minutes</option>
                </select>
              </div>
            </div>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={privacy.hideEmailFromDirectory}
                onChange={(e) => setPrivacy((p) => ({ ...p, hideEmailFromDirectory: e.target.checked }))}
              />
              <span>Hide email address from internal directory</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={privacy.hideOnlineStatus}
                onChange={(e) => setPrivacy((p) => ({ ...p, hideOnlineStatus: e.target.checked }))}
              />
              <span>Hide &ldquo;online now&rdquo; and &ldquo;last seen&rdquo; status</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={privacy.readReceipts}
                onChange={(e) => setPrivacy((p) => ({ ...p, readReceipts: e.target.checked }))}
              />
              <span>Send read receipts on internal support messages</span>
            </label>
            <p className="text-[11px] text-slate-500">
              Note: Confidential reporter identity is always masked regardless of directory settings. Incident records and audit history are retained for the organization&apos;s retention period and cannot be erased by users.
            </p>
            <button
              type="button"
              onClick={() =>
                runGuarded(async () => {
                  const res = await apiFetch<{ user: UserProfile }>('/api/profile/privacy', {
                    method: 'PATCH',
                    body: JSON.stringify(privacy),
                  });
                  onUserUpdated(res.user);
                  await syncFirebaseUserPreferences({
                    displayName: res.user.displayName,
                    department: res.user.department,
                    themePref: theme,
                    hideEmailFromDirectory: res.user.privacyPrefs.hideEmailFromDirectory,
                  }).catch(() => {});
                }, 'Privacy preferences saved.')
              }
              className="rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 px-4 py-2 font-medium"
            >
              Save Privacy Preferences
            </button>
          </div>
        </div>
      </div>

      {/* Active Sessions & Login History */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="glass-surface rounded-2xl p-6 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="font-display text-base font-semibold flex items-center gap-2">
              <Laptop className="w-4 h-4" /> Signed-In Devices
            </h2>
            <button
              type="button"
              onClick={() =>
                runGuarded(
                  () => apiFetch('/api/auth/sessions/revoke-all', { method: 'POST' }),
                  'Signed out of all other sessions.'
                )
              }
              className="text-xs text-rose-700 dark:text-rose-400 font-medium hover:underline"
            >
              Sign out everywhere else
            </button>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
            {sessions.map((s) => (
              <div key={s.id} className="py-2.5 flex items-center justify-between gap-2">
                <div>
                  <p className="font-medium">{s.device_label} {s.isCurrent ? '(This session)' : ''}</p>
                  <p className="text-slate-500 font-mono">Last active: {formatPktDateTime(s.last_active_at)}</p>
                </div>
                {!s.isCurrent && (
                  <button
                    type="button"
                    onClick={() =>
                      runGuarded(
                        () => apiFetch(`/api/auth/sessions/${s.id}`, { method: 'DELETE' }),
                        'Device session revoked.'
                      )
                    }
                    className="rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    Revoke
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>

        <div className="glass-surface rounded-2xl p-6 space-y-3">
          <h2 className="font-display text-base font-semibold">Recent Sign-In History</h2>
          <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs max-h-64 overflow-y-auto">
            {loginHistory.map((h) => (
              <div key={h.id} className="py-2 flex items-center justify-between gap-2">
                <span>
                  <strong className={h.outcome === 'success' ? 'text-emerald-700 dark:text-emerald-400' : 'text-rose-600'}>{h.outcome}</strong> · {h.method}
                </span>
                <span className="font-mono text-slate-500">{formatPktDateTime(h.created_at)}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Authentication & Authorization Access Matrix */}
      {authz && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-6 glass-surface rounded-2xl p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="font-display text-base font-semibold flex items-center gap-2">
                <Shield className="w-4 h-4 text-blue-700" /> Authentication &amp; Authorization State
              </h2>
              <span className="text-xs font-medium text-emerald-700 dark:text-emerald-400">
                {authz.privacyShieldActive ? 'PII Shield Active' : 'Custom Privacy'}
              </span>
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-3">
                <span className="text-slate-500 block">Identity Provider</span>
                <span className="font-medium text-slate-900 dark:text-slate-100 mt-0.5 block">
                  {authz.firebaseLinked ? 'Google Sign-In (Verified)' : 'Workspace Session'}
                </span>
              </div>
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-3">
                <span className="text-slate-500 block">Step-Up Verification</span>
                <span className="font-medium text-slate-900 dark:text-slate-100 mt-0.5 block">
                  {authz.stepUpActive ? 'Verified (5m window)' : 'Prompt on privileged write'}
                </span>
              </div>
            </div>
            <div className="text-xs space-y-2 pt-2 border-t border-slate-200 dark:border-slate-800">
              <p className="font-medium text-slate-700 dark:text-slate-300 flex items-center gap-1.5">
                <Link2 className="w-3.5 h-3.5" /> Linked Sign-In Methods
              </p>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                Link Google or Facebook while signed in here so you can never accidentally merge accounts by unverified email.
              </p>
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  disabled={linkBusy !== null}
                  onClick={() => handleLinkProvider('google')}
                >
                  {linkBusy === 'google' ? 'Linking...' : 'Link Google'}
                </Button>
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  disabled={linkBusy !== null}
                  onClick={() => handleLinkProvider('facebook')}
                >
                  {linkBusy === 'facebook' ? 'Linking...' : 'Link Facebook'}
                </Button>
              </div>
            </div>
            <div className="text-xs space-y-1.5">
              <p className="font-medium text-slate-700 dark:text-slate-300">
                Effective Authorization Scopes ({authz.permissions.length})
              </p>
              <div className="flex flex-wrap gap-1.5">
                {authz.permissions.map((perm) => (
                  <span
                    key={perm}
                    className="rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-700 dark:text-slate-300"
                  >
                    {perm}
                  </span>
                ))}
              </div>
            </div>
          </div>

          <div className="lg:col-span-6 glass-surface rounded-2xl p-6 space-y-4">
            <h2 className="font-display text-base font-semibold flex items-center gap-2">
              <Lock className="w-4 h-4 text-blue-700" /> Private Investigator Notes
            </h2>
            {!auth.currentUser?.emailVerified ? (
              <p className="text-xs text-slate-500">
                Sign in with Google to save private notes visible only to your account.
              </p>
            ) : (
              <>
                <div className="space-y-2 text-xs">
                  <input
                    type="text"
                    value={noteTitle}
                    onChange={(e) => setNoteTitle(e.target.value)}
                    placeholder="Private note title (3-120 chars)"
                    maxLength={120}
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2"
                  />
                  <textarea
                    value={noteBody}
                    onChange={(e) => setNoteBody(e.target.value)}
                    placeholder="Owner-scoped operational reminder (no sensitive PII)..."
                    rows={2}
                    maxLength={2000}
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2"
                  />
                  <button
                    type="button"
                    disabled={noteBusy || noteTitle.trim().length < 3 || noteBody.trim().length < 5}
                    onClick={async () => {
                      setError(null);
                      setNoteBusy(true);
                      try {
                        const created = await createSecurityNote(noteTitle, noteBody);
                        setPrivateNotes((prev) => [created, ...prev]);
                        setNoteTitle('');
                        setNoteBody('');
                        setNotice('Private note saved to your account.');
                      } catch (err) {
                        setError(err instanceof Error ? err.message : 'Unable to save note.');
                      } finally {
                        setNoteBusy(false);
                      }
                    }}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-3.5 py-1.5 font-medium disabled:opacity-50"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>Save Private Note</span>
                  </button>
                </div>

                <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs max-h-40 overflow-y-auto">
                  {privateNotes.length === 0 ? (
                    <p className="py-2 text-slate-500">No private notes saved yet.</p>
                  ) : (
                    privateNotes.map((note) => (
                      <div key={note.id} className="py-2 flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <p className="font-medium text-slate-900 dark:text-slate-100 truncate">{note.title}</p>
                          <p className="text-slate-600 dark:text-slate-400 break-words">{note.body}</p>
                        </div>
                        <button
                          type="button"
                          aria-label="Archive private note"
                          onClick={async () => {
                            try {
                              await archiveSecurityNote(note.id);
                              setPrivateNotes((prev) => prev.filter((n) => n.id !== note.id));
                            } catch (err) {
                              setError(err instanceof Error ? err.message : 'Archive failed.');
                            }
                          }}
                          className="p-1.5 rounded-md text-slate-500 hover:text-rose-600 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    ))
                  )}
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {isAdminOutboxViewer && outboxStatus && (
        <div className="glass-surface rounded-2xl p-6 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="font-display text-base font-semibold flex items-center gap-2">
              <Mail className="w-4 h-4 text-blue-700" aria-hidden="true" />
              <span>Email Delivery Queue</span>
            </h2>
            <span className={outboxStatus.smtp.configured ? 'text-emerald-700 dark:text-emerald-400 font-medium' : 'text-amber-700 dark:text-amber-400 font-medium'}>
              {outboxStatus.smtp.configured
                ? `SMTP active (${outboxStatus.smtp.host}:${outboxStatus.smtp.port})`
                : 'SMTP not configured — message bodies omitted'}
            </span>
          </div>
          {outboxStatus.items.length === 0 ? (
            <p className="text-slate-500 dark:text-slate-400">No outbound email deliveries recorded yet.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                    <th className="py-2 pr-3 font-medium">Recipient</th>
                    <th className="py-2 pr-3 font-medium">Subject</th>
                    <th className="py-2 pr-3 font-medium">Status</th>
                    <th className="py-2 pr-3 font-medium">Attempts</th>
                    <th className="py-2 font-medium">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
                  {outboxStatus.items.slice(0, 10).map((item) => (
                    <tr key={item.id}>
                      <td className="py-2 pr-3 font-mono text-[11px] truncate max-w-[180px]">{item.to_email}</td>
                      <td className="py-2 pr-3 truncate max-w-[220px]">{item.subject}</td>
                      <td className="py-2 pr-3 capitalize">
                        <span
                          className={
                            item.status === 'sent'
                              ? 'text-emerald-700 dark:text-emerald-400 font-medium'
                              : item.status === 'failed'
                              ? 'text-rose-700 dark:text-rose-400 font-medium'
                              : 'text-amber-700 dark:text-amber-400 font-medium'
                          }
                        >
                          {item.status.replace('_', ' ')}
                        </span>
                      </td>
                      <td className="py-2 pr-3 font-mono tabular-nums">{item.attempts}/{item.max_attempts}</td>
                      <td className="py-2 font-mono text-[11px] text-slate-500 whitespace-nowrap">{formatPktDateTime(item.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      <AvatarCropModal
        open={cropModalOpen}
        initialFile={cropInitialFile}
        initialImageUrl={cropInitialUrl}
        userName={user.fullName}
        onClose={() => {
          setCropModalOpen(false);
          setCropInitialFile(null);
          setCropInitialUrl(null);
        }}
        onSave={async (payload: CroppedAvatarPayload) => {
          setError(null);
          setNotice(null);
          const res = await apiFetch<{ avatarUrl: string }>('/api/auth/profile/avatar', {
            method: 'POST',
            body: JSON.stringify(payload),
          });
          onUserUpdated({ ...user, avatarUrl: res.avatarUrl });
          setNotice('Profile photo updated.');
        }}
      />
      <DialogSheet
        open={mfaTestOpen}
        onClose={() => {
          setMfaTestOpen(false);
          setMfaTestCode('');
          setMfaTestResult(null);
        }}
        title="Test Google Authenticator Code"
        description="Enter the current 6-digit code from your phone to confirm it matches your enrolled setup. This check does not change your session."
        icon={<Smartphone className="w-5 h-5 text-blue-700 dark:text-blue-400 shrink-0" aria-hidden="true" />}
        size="sm"
      >
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (mfaTestCode.length !== 6) return;
            setMfaTestBusy(true);
            setMfaTestResult(null);
            const eventId = Date.now();
            try {
              const res = await apiFetch<{ valid: boolean; message: string; checkedAt?: string }>('/api/auth/mfa/test', {
                method: 'POST',
                body: JSON.stringify({ code: mfaTestCode }),
              });
              const checkedAt = res.checkedAt ?? new Date().toISOString();
              setMfaTestResult({ id: eventId, ok: true, message: res.message, checkedAt });
              setMfaCardStatus({
                id: eventId,
                ok: true,
                label: 'Verified',
                message: res.message,
                checkedAt,
              });
              setMfaTestCode('');
            } catch (err) {
              const message = err instanceof ApiError ? err.message : 'Unable to verify code right now.';
              const checkedAt = new Date().toISOString();
              setMfaTestResult({
                id: eventId,
                ok: false,
                message,
                checkedAt,
              });
              setMfaCardStatus({
                id: eventId,
                ok: false,
                label: 'Verification Failed',
                message,
                checkedAt,
              });
            } finally {
              setMfaTestBusy(false);
            }
          }}
          className="space-y-4"
        >
          <div>
            <label htmlFor="mfa-quick-test-code" className="block text-sm font-medium text-slate-700 dark:text-slate-300">
              6-digit authenticator code
            </label>
            <input
              id="mfa-quick-test-code"
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={6}
              required
              autoFocus
              value={mfaTestCode}
              onChange={(e) => setMfaTestCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              placeholder="000000"
              className="mt-1.5 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2.5 text-center font-mono text-lg tracking-[0.4em] focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>

          <AnimatePresence mode="wait">
            {mfaTestResult && (
              <m.div
                key={mfaTestResult.id}
                role={mfaTestResult.ok ? 'status' : 'alert'}
                aria-live={mfaTestResult.ok ? 'polite' : 'assertive'}
                initial={{ opacity: 0, y: slideOffset, scale: 0.98 }}
                animate={{ opacity: 1, y: 0, scale: 1 }}
                exit={{ opacity: 0, y: -slideOffset * 0.6, scale: 0.98 }}
                transition={{ duration: resultDuration, ease: [0.16, 1, 0.3, 1] }}
                className={`flex items-start gap-2.5 rounded-xl border px-3.5 py-3 text-xs ${
                  mfaTestResult.ok
                    ? 'border-emerald-200 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/60 text-emerald-800 dark:text-emerald-200'
                    : 'border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/60 text-rose-800 dark:text-rose-200'
                }`}
              >
                {mfaTestResult.ok ? (
                  <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                ) : (
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-rose-600 dark:text-rose-400" aria-hidden="true" />
                )}
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    {renderMfaStatusBadge(mfaTestResult.ok, mfaTestResult.ok ? 'Verified' : 'Verification Failed')}
                    {mfaTestResult.checkedAt && (
                      <span className="font-mono text-[11px] opacity-80">
                        Checked {formatPktDateTime(mfaTestResult.checkedAt)}
                      </span>
                    )}
                  </div>
                  <p className="leading-relaxed">{mfaTestResult.message}</p>
                </div>
              </m.div>
            )}
          </AnimatePresence>

          <div className="flex items-center justify-end gap-2.5 pt-1">
            <Button
              type="button"
              variant="secondary"
              onClick={() => {
                setMfaTestOpen(false);
                setMfaTestCode('');
                setMfaTestResult(null);
              }}
            >
              Close
            </Button>
            <Button type="submit" disabled={mfaTestBusy || mfaTestCode.length !== 6}>
              {mfaTestBusy ? 'Checking...' : 'Verify Code'}
            </Button>
          </div>
        </form>
      </DialogSheet>
    </div>
  );
}
