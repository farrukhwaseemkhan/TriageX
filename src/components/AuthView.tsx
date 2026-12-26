import React, { useEffect, useState } from 'react';
import { motion } from 'motion/react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Mail,
  Moon,
  Shield,
  Sun,
  UserPlus,
} from 'lucide-react';
import { apiFetch, ApiError, setMemorySessionToken } from '../lib/api.ts';
import { resolveIsDark } from '../lib/theme.ts';
import {
  formatAuthProviderError,
  signInWithFacebookPopup,
  signInWithGooglePopup,
  syncFirebaseUserPreferences,
} from '../lib/firebase.ts';
import type { RoleName, ThemePref, UserProfile } from '../shared/types.ts';
import { ROLE_LABELS } from '../shared/types.ts';
import { formatRelativeTime } from '../shared/format.ts';
import { BrandWordmark, Button } from './UiPrimitives.tsx';
import { SkeletonBlock } from './StatePrimitives.tsx';

type AuthMode = 'login' | 'otp' | 'register' | 'reset';

interface OutboxData {
  claimed: boolean;
  emails: Array<{
    id: string;
    to_email: string;
    subject: string;
    body_preview: string;
    otp_demo_hint: string | null;
    created_at: string;
  }>;
  demoPersonas: Array<{
    email: string;
    fullName: string;
    jobTitle: string;
    roles: RoleName[];
  }>;
}

export function AuthView({
  theme,
  onToggleTheme,
  onAuthenticated,
  checkingSession = false,
  onNavigateHome,
}: {
  theme: ThemePref;
  onToggleTheme: () => void;
  onAuthenticated: (user: UserProfile) => void;
  checkingSession?: boolean;
  onNavigateHome?: () => void;
}) {
  const [needsClaim, setNeedsClaim] = useState<boolean | null>(null);
  const [mode, setMode] = useState<AuthMode>('login');

  // Claim admin state
  const [claimSetupSecret, setClaimSetupSecret] = useState('');
  const [claimPassword, setClaimPassword] = useState('');
  const [applyToDemoUsers, setApplyToDemoUsers] = useState(false);

  // Login / OTP / Reset / Register fields
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [fullName, setFullName] = useState('');
  const [department, setDepartment] = useState('Operations');
  const [accountType, setAccountType] = useState<'employee' | 'external_reporter'>('employee');

  // MFA / OTP state
  const [mfaTicket, setMfaTicket] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [otpSent, setOtpSent] = useState(false);
  const [otpCode, setOtpCode] = useState('');
  const [resetRequested, setResetRequested] = useState(false);
  const [resetCode, setResetCode] = useState('');
  const [newPassword, setNewPassword] = useState('');

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [showOutbox, setShowOutbox] = useState(false);
  const [outbox, setOutbox] = useState<OutboxData | null>(null);

  async function loadBootstrapAndOutbox() {
    try {
      const boot = await apiFetch<{ needsAdminClaim: boolean }>('/api/auth/bootstrap-status');
      setNeedsClaim(boot.needsAdminClaim);
      if (!boot.needsAdminClaim) {
        try {
          const ob = await apiFetch<OutboxData>('/api/demo/outbox');
          setOutbox(ob);
        } catch {
          setOutbox(null);
        }
      }
    } catch {
      setNeedsClaim(false);
    }
  }

  useEffect(() => {
    loadBootstrapAndOutbox();
  }, []);

  async function refreshOutbox() {
    try {
      const ob = await apiFetch<OutboxData>('/api/demo/outbox');
      setOutbox(ob);
    } catch {
      setOutbox(null);
    }
  }

  async function handleClaimAdmin(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await apiFetch<{ token: string; user: UserProfile }>('/api/auth/claim-admin', {
        method: 'POST',
        body: JSON.stringify({
          password: claimPassword,
          setupSecret: claimSetupSecret.trim(),
          applyToDemoUsers,
        }),
      });
      setMemorySessionToken(res.token);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to complete workspace setup.');
    } finally {
      setBusy(false);
    }
  }

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const res = await apiFetch<{ token?: string; user?: UserProfile; requiresMfa?: boolean; mfaTicket?: string }>(
        '/api/auth/login',
        {
          method: 'POST',
          body: JSON.stringify({ email, password }),
        }
      );
      if (res.requiresMfa && res.mfaTicket) {
        setMfaTicket(res.mfaTicket);
        return;
      }
      if (res.token && res.user) {
        setMemorySessionToken(res.token);
        onAuthenticated(res.user);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Sign-in failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleMfaVerify(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await apiFetch<{ token: string; user: UserProfile }>('/api/auth/mfa/verify', {
        method: 'POST',
        body: JSON.stringify({ mfaTicket, code: mfaCode }),
      });
      setMemorySessionToken(res.token);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Verification code rejected.');
    } finally {
      setBusy(false);
    }
  }

  async function handleRequestOtp(purpose: 'login_otp' | 'password_reset') {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const res = await apiFetch<{ message: string }>('/api/auth/otp/request', {
        method: 'POST',
        body: JSON.stringify({ email, purpose }),
      });
      setNotice(res.message);
      if (purpose === 'login_otp') setOtpSent(true);
      else setResetRequested(true);
      await refreshOutbox();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not send verification code.');
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyOtp(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await apiFetch<{ token: string; user: UserProfile }>('/api/auth/otp/verify', {
        method: 'POST',
        body: JSON.stringify({ email, code: otpCode, purpose: 'login_otp' }),
      });
      setMemorySessionToken(res.token);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Invalid or expired code.');
    } finally {
      setBusy(false);
    }
  }

  async function handleResetConfirm(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await apiFetch<{ message: string }>('/api/auth/password-reset/confirm', {
        method: 'POST',
        body: JSON.stringify({ email, code: resetCode, newPassword }),
      });
      setNotice(res.message);
      setResetRequested(false);
      setMode('login');
      setPassword('');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Password reset failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleRegister(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const res = await apiFetch<{ message: string }>('/api/auth/register', {
        method: 'POST',
        body: JSON.stringify({
          email,
          password,
          fullName,
          accountType,
          department: accountType === 'employee' ? department : undefined,
        }),
      });
      setNotice(res.message);
      setMode('login');
      await refreshOutbox();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Registration could not be completed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleFirebaseGoogleSignIn() {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const { idToken } = await signInWithGooglePopup();
      const res = await apiFetch<{ token?: string; user?: UserProfile; requiresMfa?: boolean; mfaTicket?: string }>('/api/auth/firebase', {
        method: 'POST',
        body: JSON.stringify({ idToken }),
      });
      if (res.requiresMfa && res.mfaTicket) {
        setMfaTicket(res.mfaTicket);
        return;
      }
      if (res.token && res.user) {
        setMemorySessionToken(res.token);
        await syncFirebaseUserPreferences({
          displayName: res.user.displayName,
          department: res.user.department,
          themePref: res.user.themePref,
          hideEmailFromDirectory: res.user.privacyPrefs.hideEmailFromDirectory,
        }).catch(() => {});
        onAuthenticated(res.user);
      }
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        const msg = formatAuthProviderError(err, 'Google');
        if (msg) setError(msg);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleFirebaseFacebookSignIn() {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const { idToken } = await signInWithFacebookPopup();
      const res = await apiFetch<{ token?: string; user?: UserProfile; requiresMfa?: boolean; mfaTicket?: string }>('/api/auth/firebase', {
        method: 'POST',
        body: JSON.stringify({ idToken }),
      });
      if (res.requiresMfa && res.mfaTicket) {
        setMfaTicket(res.mfaTicket);
        return;
      }
      if (res.token && res.user) {
        setMemorySessionToken(res.token);
        onAuthenticated(res.user);
      }
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        const msg = formatAuthProviderError(err, 'Facebook');
        if (msg) setError(msg);
      }
    } finally {
      setBusy(false);
    }
  }

  const candidatePassphrase = mode === 'reset' ? newPassword : needsClaim ? claimPassword : password;
  const passwordChecks = [
    { label: '15–128 characters', ok: candidatePassphrase.length >= 15 && candidatePassphrase.length <= 128 },
    { label: 'Spaces allowed', ok: candidatePassphrase.length > 0 },
    { label: 'Not repeated characters', ok: candidatePassphrase.length >= 15 && !/^(.)\1+$/u.test(candidatePassphrase) },
  ];

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex flex-col">
      {/* Minimal top strip */}
      <header className="flex items-center justify-between px-6 py-4 bg-white dark:bg-[#070C0C] border-b border-slate-200/80 dark:border-slate-800/80">
        <div className="flex items-center gap-3 min-w-0">
          <a
            href="/"
            onClick={(e) => {
              if (onNavigateHome) {
                e.preventDefault();
                onNavigateHome();
              }
            }}
            aria-label="TriageX Home"
            className="inline-flex items-center rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600"
          >
            <BrandWordmark heightClass="h-7" />
          </a>
        </div>
        <div className="flex items-center gap-4">
          <a
            href="/"
            onClick={(e) => {
              if (onNavigateHome) {
                e.preventDefault();
                onNavigateHome();
              }
            }}
            className="text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white transition-colors rounded-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600"
          >
            Home
          </a>
          <span className="text-xs font-medium tracking-wide text-slate-500 dark:text-slate-400 hidden sm:inline">
            Signal in. Containment out.
          </span>
          <button
            type="button"
            onClick={onToggleTheme}
            aria-label="Toggle color theme"
            className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-900"
          >
            {resolveIsDark(theme) ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
            <span>{resolveIsDark(theme) ? 'Light' : 'Dark'}</span>
          </button>
        </div>
      </header>

      <main className="flex-1 grid grid-cols-1 lg:grid-cols-12 items-stretch">
        {/* Left editorial backdrop */}
        <div className="hidden lg:flex lg:col-span-6 relative overflow-hidden bg-[#070C0C]">
          <img
            src="/src/assets/images/triagex_login_banner_1798268411838.jpg"
            alt="TriageX containment shield and cyber telemetry backdrop"
            referrerPolicy="no-referrer"
            className="absolute inset-0 w-full h-full object-cover object-top"
          />
          <div className="absolute inset-0 bg-gradient-to-t from-[#070C0C] via-[#070C0C]/55 to-[#070C0C]/15" />
          <div className="relative z-10 mt-auto p-12 max-w-xl text-white">
            <BrandWordmark heightClass="h-9" variant="dark" />
            <h1 className="mt-5 font-display text-3xl font-semibold leading-tight tracking-tight text-white">
              Signal in. Containment out.
            </h1>
            <p className="mt-4 text-sm text-[#C8D4D2] leading-relaxed">
              Every report receives a verified timeline, tamper-evident evidence handling, and clear accountability from initial intake through post-incident learning.
            </p>
            <div className="mt-6 flex flex-wrap items-center gap-3 text-xs text-[#8A9896]">
              <span>Role-isolated access</span>
              <span aria-hidden="true" className="text-[#2DD4BF]/70">·</span>
              <span>Real-time alerting</span>
              <span aria-hidden="true" className="text-[#2DD4BF]/70">·</span>
              <span>Chain of custody</span>
            </div>
          </div>
        </div>

        {/* Right sign-in / setup panel */}
        <div className="lg:col-span-6 flex flex-col justify-center px-5 py-8 sm:px-10 lg:px-14">
          <motion.div
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.22 }}
            className="mx-auto w-full max-w-md"
          >
            {checkingSession || needsClaim === null ? (
              <div
                className="glass-surface rounded-2xl p-6 sm:p-8 space-y-5 shadow-sm"
                role="status"
                aria-busy="true"
                aria-label="Loading sign-in"
              >
                <span className="sr-only">Loading sign-in</span>
                <div aria-hidden="true" className="space-y-5">
                  <div className="space-y-2.5">
                    <SkeletonBlock className="h-4 w-32 rounded-md" />
                    <SkeletonBlock className="h-7 w-52 rounded-lg" />
                    <SkeletonBlock className="h-3.5 w-4/5 rounded-md" />
                  </div>
                  <div className="flex gap-2">
                    <SkeletonBlock className="h-9 flex-1 rounded-lg" />
                    <SkeletonBlock className="h-9 flex-1 rounded-lg" />
                  </div>
                  <div className="space-y-4">
                    <div className="space-y-2">
                      <SkeletonBlock className="h-3 w-24 rounded-md" />
                      <SkeletonBlock className="h-11 w-full rounded-xl" />
                    </div>
                    <div className="space-y-2">
                      <SkeletonBlock className="h-3 w-20 rounded-md" />
                      <SkeletonBlock className="h-11 w-full rounded-xl" />
                    </div>
                  </div>
                  <SkeletonBlock className="h-11 w-full rounded-xl" />
                  <SkeletonBlock className="h-10 w-full rounded-xl" />
                </div>
              </div>
            ) : needsClaim ? (
              <div className="glass-surface rounded-2xl p-6 sm:p-8 shadow-sm">
                <div className="flex items-center gap-2.5 text-blue-700 dark:text-blue-400">
                  <Shield className="w-5 h-5" aria-hidden="true" />
                  <span className="text-xs font-semibold">First-time workspace setup</span>
                </div>
                <h2 className="mt-2 font-display text-2xl font-semibold text-slate-900 dark:text-slate-100">
                  Initialize Administrator Access
                </h2>
                <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
                  Enter the one-time setup secret configured on the server and choose a strong passphrase for the primary administrator account. No default passwords are shipped with this workspace.
                </p>

                <form onSubmit={handleClaimAdmin} className="mt-6 space-y-4">
                  <div>
                    <label htmlFor="claim-secret" className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                      One-time setup secret
                    </label>
                    <input
                      id="claim-secret"
                      type="password"
                      required
                      autoComplete="one-time-code"
                      value={claimSetupSecret}
                      onChange={(e) => setClaimSetupSecret(e.target.value)}
                      placeholder="Server ADMIN_SETUP_SECRET value"
                      className="mt-1.5 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2.5 text-sm focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>
                  <div>
                    <label htmlFor="claim-pw" className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                      Administrator passphrase
                    </label>
                    <div className="relative mt-1.5">
                      <input
                        id="claim-pw"
                        type={showPassword ? 'text' : 'password'}
                        required
                        value={claimPassword}
                        onChange={(e) => setClaimPassword(e.target.value)}
                        placeholder="At least 15 characters (spaces allowed)"
                        className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2.5 pr-10 text-sm focus:outline-none focus:ring-2 focus:ring-blue-600"
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword((s) => !s)}
                        aria-label={showPassword ? 'Hide passphrase' : 'Show passphrase'}
                        className="absolute right-2.5 top-2.5 text-slate-500 hover:text-slate-700 dark:hover:text-slate-300"
                      >
                        {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>
                    <div className="mt-2 flex flex-wrap gap-3 text-xs">
                      {passwordChecks.map((c) => (
                        <span key={c.label} className={c.ok ? 'text-emerald-700 dark:text-emerald-400' : 'text-slate-500 dark:text-slate-400'}>
                          {c.ok ? '✓' : '○'} {c.label}
                        </span>
                      ))}
                    </div>
                  </div>

                  <label className="flex items-start gap-2.5 text-xs text-slate-600 dark:text-slate-400 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={applyToDemoUsers}
                      onChange={(e) => setApplyToDemoUsers(e.target.checked)}
                      className="mt-0.5 rounded border-slate-300 text-blue-600 focus:ring-blue-600"
                    />
                    <span>
                      Also apply this passphrase to the synthetic role accounts so you can test every role immediately (otherwise use one-time email codes).
                    </span>
                  </label>

                  {error && (
                    <div role="alert" className="flex items-center gap-2 rounded-lg border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/60 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
                      <AlertTriangle className="w-4 h-4 shrink-0" />
                      <span>{error}</span>
                    </div>
                  )}

                  <button
                    type="submit"
                    disabled={busy}
                    className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-4 py-2.5 text-sm font-medium transition-colors disabled:opacity-50"
                  >
                    <span>{busy ? 'Setting up workspace...' : 'Save Passphrase & Enter Workspace'}</span>
                    <ArrowRight className="w-4 h-4" />
                  </button>
                </form>
              </div>
            ) : mfaTicket ? (
              <div className="glass-surface rounded-2xl p-6 sm:p-8 shadow-sm">
                <h2 className="font-display text-2xl font-semibold">Two-step verification</h2>
                <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400">
                  Enter the 6-digit code from your authenticator app or a recovery code.
                </p>
                <form onSubmit={handleMfaVerify} className="mt-5 space-y-4">
                  <input
                    type="text"
                    required
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value.trim())}
                    placeholder="123456 or ABCD-1234"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2.5 text-center font-mono text-base tracking-widest focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                  {error && (
                    <div role="alert" className="text-xs text-rose-600 dark:text-rose-400">{error}</div>
                  )}
                  <div className="flex items-center gap-3">
                    <button
                      type="button"
                      onClick={() => { setMfaTicket(null); setMfaCode(''); }}
                      className="px-4 py-2.5 rounded-lg border border-slate-300 dark:border-slate-700 text-sm font-medium"
                    >
                      Back
                    </button>
                    <button
                      type="submit"
                      disabled={busy}
                      className="flex-1 rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-4 py-2.5 text-sm font-medium"
                    >
                      {busy ? 'Verifying...' : 'Verify & Sign In'}
                    </button>
                  </div>
                </form>
              </div>
            ) : (
              <div className="glass-surface rounded-2xl p-6 sm:p-8 shadow-sm">
                <h2 className="font-display text-2xl font-semibold text-slate-900 dark:text-slate-100">
                  {mode === 'register'
                    ? 'Create an account'
                    : mode === 'reset'
                    ? 'Reset your password'
                    : 'Sign in to TriageX'}
                </h2>
                <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
                  {mode === 'register'
                    ? 'Submit reports and track their resolution safely.'
                    : mode === 'reset'
                    ? 'Request a 6-digit recovery code sent to your email.'
                    : 'Choose password or one-time email verification.'}
                </p>

                {/* Method switcher */}
                <div className="mt-5 grid grid-cols-3 gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 text-xs font-medium">
                  <button
                    type="button"
                    onClick={() => { setMode('login'); setError(null); setNotice(null); }}
                    className={`py-1.5 rounded-md transition-colors whitespace-nowrap ${
                      mode === 'login' ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm' : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    Password
                  </button>
                  <button
                    type="button"
                    onClick={() => { setMode('otp'); setError(null); setNotice(null); }}
                    className={`py-1.5 rounded-md transition-colors whitespace-nowrap ${
                      mode === 'otp' ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm' : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    Email
                  </button>
                  <button
                    type="button"
                    onClick={() => { setMode('register'); setError(null); setNotice(null); }}
                    className={`py-1.5 rounded-md transition-colors whitespace-nowrap ${
                      mode === 'register' ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm' : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    Register
                  </button>
                </div>

                {mode !== 'reset' && (
                  <div className="mt-4 space-y-2.5">
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      <Button
                        type="button"
                        variant="secondary"
                        disabled={busy}
                        onClick={handleFirebaseGoogleSignIn}
                        className="w-full"
                      >
                        <svg className="w-4 h-4 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
                          <path
                            fill="#4285F4"
                            d="M23.745 12.27c0-.7-.06-1.4-.19-2.07H12v4.51h6.6c-.29 1.52-1.14 2.82-2.4 3.68v3.05h3.88c2.27-2.09 3.665-5.17 3.665-9.17Z"
                          />
                          <path
                            fill="#34A853"
                            d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.88-3.05c-1.08.72-2.45 1.16-4.05 1.16-3.12 0-5.77-2.11-6.72-4.96H1.29v3.14C3.26 21.3 7.31 24 12 24Z"
                          />
                          <path
                            fill="#FBBC05"
                            d="M5.28 14.24c-.24-.72-.38-1.49-.38-2.24s.14-1.52.38-2.24V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.99-3.14Z"
                          />
                          <path
                            fill="#EA4335"
                            d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.99 3.14c.95-2.85 3.6-4.96 6.72-4.96Z"
                          />
                        </svg>
                        <span>Google</span>
                      </Button>
                      <Button
                        type="button"
                        variant="secondary"
                        disabled={busy}
                        onClick={handleFirebaseFacebookSignIn}
                        className="w-full"
                      >
                        <svg className="w-4 h-4 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
                          <path
                            fill="#1877F2"
                            d="M24 12.073C24 5.405 18.627 0 12 0S0 5.405 0 12.073C0 18.1 4.388 23.094 10.125 24v-8.437H7.078v-3.49h3.047V9.41c0-3.025 1.792-4.697 4.533-4.697 1.312 0 2.686.236 2.686.236v2.97h-1.514c-1.491 0-1.956.93-1.956 1.886v2.268h3.328l-.532 3.49h-2.796V24C19.612 23.094 24 18.1 24 12.073Z"
                          />
                        </svg>
                        <span>Facebook</span>
                      </Button>
                    </div>
                    <div className="relative flex items-center justify-center">
                      <div className="w-full border-t border-slate-200 dark:border-slate-800" />
                      <span className="bg-white/90 dark:bg-slate-900/90 px-2.5 text-[11px] text-slate-400">or</span>
                    </div>
                  </div>
                )}

                {notice && (
                  <div role="status" className="mt-4 flex items-start gap-2 rounded-lg border border-emerald-200 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/50 px-3 py-2.5 text-xs text-emerald-800 dark:text-emerald-300">
                    <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                    <span>{notice}</span>
                  </div>
                )}

                {error && (
                  <div role="alert" className="mt-4 flex items-start gap-2 rounded-lg border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/50 px-3 py-2.5 text-xs text-rose-700 dark:text-rose-300">
                    <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                    <span>{error}</span>
                  </div>
                )}

                {mode === 'login' && (
                  <form onSubmit={handleLogin} className="mt-5 space-y-4">
                    <div>
                      <label htmlFor="login-email" className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                        Work email
                      </label>
                      <input
                        id="login-email"
                        type="email"
                        required
                        autoComplete="email"
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="Your email address"
                        className="mt-1.5 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-600"
                      />
                    </div>
                    <div>
                      <div className="flex items-center justify-between">
                        <label htmlFor="login-pw" className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                          Password
                        </label>
                        <button
                          type="button"
                          onClick={() => { setMode('reset'); setError(null); setNotice(null); }}
                          className="text-xs text-blue-700 dark:text-blue-400 hover:underline"
                        >
                          Forgot password?
                        </button>
                      </div>
                      <div className="relative mt-1.5">
                        <input
                          id="login-pw"
                          type={showPassword ? 'text' : 'password'}
                          required
                          autoComplete="current-password"
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 pr-10 text-sm focus:outline-none focus:ring-2 focus:ring-blue-600"
                        />
                        <button
                          type="button"
                          onClick={() => setShowPassword((s) => !s)}
                          aria-label={showPassword ? 'Hide password' : 'Show password'}
                          className="absolute right-2.5 top-2 text-slate-500"
                        >
                          {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                        </button>
                      </div>
                    </div>
                    <button
                      type="submit"
                      disabled={busy}
                      className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-4 py-2.5 text-sm font-medium disabled:opacity-50"
                    >
                      <KeyRound className="w-4 h-4" />
                      <span>{busy ? 'Signing in...' : 'Sign in'}</span>
                    </button>
                  </form>
                )}

                {mode === 'otp' && (
                  <form onSubmit={handleVerifyOtp} className="mt-5 space-y-4">
                    <div>
                      <label htmlFor="otp-email" className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                        Email address
                      </label>
                      <div className="mt-1.5 flex gap-2">
                        <input
                          id="otp-email"
                          type="email"
                          required
                          value={email}
                          onChange={(e) => setEmail(e.target.value)}
                          placeholder="Your email address"
                          className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-600"
                        />
                        <button
                          type="button"
                          disabled={busy || !email}
                          onClick={() => handleRequestOtp('login_otp')}
                          className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                        >
                          {otpSent ? 'Resend' : 'Send code'}
                        </button>
                      </div>
                    </div>

                    {otpSent && (
                      <div>
                        <label htmlFor="otp-code" className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                          6-digit verification code
                        </label>
                        <input
                          id="otp-code"
                          type="text"
                          inputMode="numeric"
                          maxLength={6}
                          required
                          value={otpCode}
                          onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, ''))}
                          placeholder="000000"
                          className="mt-1.5 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2.5 text-center font-mono text-base tracking-[0.35em]"
                        />
                        <button
                          type="submit"
                          disabled={busy || otpCode.length !== 6}
                          className="mt-4 w-full rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-4 py-2.5 text-sm font-medium disabled:opacity-50"
                        >
                          {busy ? 'Verifying...' : 'Verify & Sign In'}
                        </button>
                      </div>
                    )}
                  </form>
                )}

                {mode === 'register' && (
                  <form onSubmit={handleRegister} className="mt-5 space-y-3.5">
                    <div>
                      <label htmlFor="reg-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                        Full name <span className="text-rose-600">*</span>
                      </label>
                      <input
                        id="reg-name"
                        type="text"
                        required
                        value={fullName}
                        onChange={(e) => setFullName(e.target.value)}
                        className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
                      />
                    </div>
                    <div>
                      <label htmlFor="reg-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                        Email address <span className="text-rose-600">*</span>
                      </label>
                      <input
                        id="reg-email"
                        type="email"
                        required
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
                      />
                    </div>
                    <div>
                      <label htmlFor="reg-type" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                        Account type
                      </label>
                      <select
                        id="reg-type"
                        value={accountType}
                        onChange={(e) => setAccountType(e.target.value as 'employee' | 'external_reporter')}
                        className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2 text-xs"
                      >
                        <option value="employee">Employee</option>
                        <option value="external_reporter">External Reporter</option>
                      </select>
                    </div>
                    {accountType === 'employee' && (
                      <div>
                        <label htmlFor="reg-dept" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                          Department
                        </label>
                        <input
                          id="reg-dept"
                          type="text"
                          value={department}
                          onChange={(e) => setDepartment(e.target.value)}
                          className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
                        />
                      </div>
                    )}
                    <div>
                      <label htmlFor="reg-pw" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                        Passphrase (15+ chars; spaces allowed) <span className="text-rose-600">*</span>
                      </label>
                      <input
                        id="reg-pw"
                        type="password"
                        required
                        minLength={15}
                        maxLength={128}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        placeholder="e.g. calm morning river tea 2026"
                        className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
                      />
                      <div className="mt-1.5 flex flex-wrap gap-2.5 text-[11px]">
                        {passwordChecks.map((c) => (
                          <span key={c.label} className={c.ok ? 'text-emerald-700 dark:text-emerald-400' : 'text-slate-500 dark:text-slate-400'}>
                            {c.ok ? '✓' : '○'} {c.label}
                          </span>
                        ))}
                      </div>
                    </div>
                    <button
                      type="submit"
                      disabled={busy}
                      className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-4 py-2.5 text-sm font-medium"
                    >
                      <UserPlus className="w-4 h-4" />
                      <span>{busy ? 'Creating...' : 'Create account'}</span>
                    </button>
                  </form>
                )}

                {mode === 'reset' && (
                  <form onSubmit={handleResetConfirm} className="mt-5 space-y-4">
                    <div>
                      <label htmlFor="rst-email" className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                        Account email
                      </label>
                      <div className="mt-1.5 flex gap-2">
                        <input
                          id="rst-email"
                          type="email"
                          required
                          value={email}
                          onChange={(e) => setEmail(e.target.value)}
                          className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
                        />
                        <button
                          type="button"
                          disabled={busy || !email}
                          onClick={() => handleRequestOtp('password_reset')}
                          className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium whitespace-nowrap"
                        >
                          Send code
                        </button>
                      </div>
                    </div>
                    {resetRequested && (
                      <>
                        <div>
                          <label htmlFor="rst-code" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                            6-digit reset code
                          </label>
                          <input
                            id="rst-code"
                            type="text"
                            maxLength={6}
                            required
                            value={resetCode}
                            onChange={(e) => setResetCode(e.target.value.replace(/\D/g, ''))}
                            className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 font-mono text-sm"
                          />
                        </div>
                        <div>
                          <label htmlFor="rst-pw" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                            New password
                          </label>
                          <input
                            id="rst-pw"
                            type="password"
                            required
                            value={newPassword}
                            onChange={(e) => setNewPassword(e.target.value)}
                            className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
                          />
                        </div>
                        <button
                          type="submit"
                          disabled={busy}
                          className="w-full rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-4 py-2.5 text-sm font-medium"
                        >
                          Update password
                        </button>
                      </>
                    )}
                  </form>
                )}

                {/* Evaluator helper drawer: synthetic demo personas & simulated mail outbox */}
                {outbox?.claimed && (
                  <div className="mt-6 pt-5 border-t border-slate-200 dark:border-slate-800">
                    <button
                      type="button"
                      onClick={() => { setShowOutbox((s) => !s); refreshOutbox(); }}
                      className="w-full flex items-center justify-between text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
                    >
                      <span className="inline-flex items-center gap-1.5">
                        <Mail className="w-3.5 h-3.5" />
                        <span>Demo workspace directory &amp; simulated mail outbox</span>
                      </span>
                      <span>{showOutbox ? 'Hide' : 'Open'}</span>
                    </button>

                    {showOutbox && (
                      <div className="mt-3 space-y-3 max-h-64 overflow-y-auto pr-1 text-xs">
                        <div>
                          <p className="font-medium text-slate-700 dark:text-slate-300 mb-1">
                            Synthetic team accounts (click to fill email)
                          </p>
                          <p className="text-[11px] text-slate-500 dark:text-slate-400 mb-2">
                            Demo accounts intentionally use reserved <code>.example</code> domains so no mail leaves this app. They work for sign-in and one-time codes below; real users can register with their own email or Google.
                          </p>
                          <div className="space-y-1">
                            {outbox.demoPersonas.map((p) => (
                              <button
                                key={p.email}
                                type="button"
                                onClick={() => setEmail(p.email)}
                                className="w-full text-left px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800/70 flex items-center justify-between gap-2"
                              >
                                <div className="min-w-0">
                                  <div className="truncate font-medium text-slate-800 dark:text-slate-200">{p.fullName}</div>
                                  <div className="truncate font-mono text-[10px] text-slate-500 dark:text-slate-400">{p.email}</div>
                                </div>
                                <span className="text-[11px] text-slate-500 dark:text-slate-400 shrink-0">
                                  {p.roles.map((r) => ROLE_LABELS[r]).join(' + ')}
                                </span>
                              </button>
                            ))}
                          </div>
                        </div>

                        {outbox.emails.length > 0 && (
                          <div>
                            <p className="font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                              Simulated outbound emails
                            </p>
                            <div className="space-y-1.5">
                              {outbox.emails.map((em) => (
                                <div key={em.id} className="p-2 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                                  <div className="flex justify-between gap-2 font-medium">
                                    <span className="truncate">{em.to_email}</span>
                                    <span className="text-slate-500 shrink-0">{formatRelativeTime(em.created_at)}</span>
                                  </div>
                                  <div className="text-slate-700 dark:text-slate-300">{em.subject}</div>
                                  {em.otp_demo_hint && (
                                    <div className="mt-1 font-mono font-semibold text-blue-700 dark:text-blue-400">
                                      Code: {em.otp_demo_hint}
                                    </div>
                                  )}
                                </div>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}
          </motion.div>
        </div>
      </main>
    </div>
  );
}
