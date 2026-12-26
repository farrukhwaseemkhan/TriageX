import React, { useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, KeyRound, ShieldCheck } from 'lucide-react';
import { apiFetch } from '../../lib/api.ts';
import { BrandLogo } from '../UiPrimitives.tsx';
import { ActivationSkeleton } from '../StatePrimitives.tsx';

interface InviteInfo {
  email: string;
  fullName: string;
  requiresMfa: boolean;
  expiresAt: string;
}

export function ActivationInviteView({
  token,
  onDone,
}: {
  token: string;
  onDone: () => void;
}) {
  const [info, setInfo] = useState<InviteInfo | null>(null);
  const [mfaSetup, setMfaSetup] = useState<{ secret: string; qrDataUrl: string } | null>(null);
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState(false);

  useEffect(() => {
    apiFetch<{ invitation: InviteInfo; mfaSetup: { secret: string; qrDataUrl: string } | null }>(
      `/api/invitations/inspect?token=${encodeURIComponent(token)}`
    )
      .then((res) => {
        setInfo(res.invitation);
        setMfaSetup(res.mfaSetup);
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Invitation link is invalid or expired.'))
      .finally(() => setLoading(false));
  }, [token]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (password !== confirm) {
      setError('Passwords do not match.');
      return;
    }
    try {
      await apiFetch('/api/invitations/accept', {
        method: 'POST',
        body: JSON.stringify({
          token,
          password,
          ...(info?.requiresMfa && mfaSetup
            ? { totpSecret: mfaSetup.secret, totpCode: totpCode.trim() }
            : {}),
        }),
      });
      setSuccess(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not activate account.');
    }
  }

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex items-center justify-center p-4">
      <div className="w-full max-w-md glass-surface rounded-2xl p-6 sm:p-8 space-y-5">
        <div className="flex items-center gap-3">
          <BrandLogo className="w-8 h-8" />
          <div>
            <h1 className="font-display text-lg font-semibold">Activate TriageX Account</h1>
            <p className="text-xs text-slate-500">Single-use 24-hour credential setup</p>
          </div>
        </div>

        {loading ? (
          <ActivationSkeleton />
        ) : success ? (
          <div className="space-y-4">
            <div className="rounded-xl border border-emerald-300 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/50 p-4 text-sm text-emerald-800 dark:text-emerald-200 flex items-start gap-2">
              <CheckCircle2 className="w-5 h-5 shrink-0" />
              <span>Your password{info?.requiresMfa ? ' and authenticator' : ''} are set. No administrator ever saw your password.</span>
            </div>
            <button
              type="button"
              onClick={onDone}
              className="w-full py-2.5 rounded-xl bg-blue-700 text-white text-sm font-medium hover:bg-blue-800"
            >
              Proceed to Sign In
            </button>
          </div>
        ) : error && !info ? (
          <div className="space-y-4">
            <div className="rounded-xl border border-rose-300 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/50 p-4 text-sm text-rose-800 dark:text-rose-200 flex items-start gap-2">
              <AlertTriangle className="w-5 h-5 shrink-0" />
              <span>{error}</span>
            </div>
            <button
              type="button"
              onClick={onDone}
              className="w-full py-2 rounded-xl border border-slate-300 dark:border-slate-700 text-xs font-medium"
            >
              Back to Sign In
            </button>
          </div>
        ) : info ? (
          <form onSubmit={handleSubmit} className="space-y-4 text-xs">
            <div className="p-3 rounded-xl bg-slate-100 dark:bg-slate-800/70 space-y-0.5">
              <p className="font-semibold text-sm text-slate-900 dark:text-slate-100">{info.fullName}</p>
              <p className="text-slate-600 dark:text-slate-400">{info.email}</p>
            </div>

            {error && (
              <div className="rounded-lg border border-rose-300 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/50 p-3 text-rose-700 dark:text-rose-200">
                {error}
              </div>
            )}

            <label className="block space-y-1">
              <span className="font-medium">Choose your password (min 12 chars)</span>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                minLength={12}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
              />
            </label>
            <label className="block space-y-1">
              <span className="font-medium">Confirm password</span>
              <input
                type="password"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                required
                minLength={12}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
              />
            </label>

            {info.requiresMfa && mfaSetup && (
              <div className="p-3 rounded-xl border border-blue-200 dark:border-blue-800 bg-blue-50/50 dark:bg-blue-950/30 space-y-3">
                <p className="font-semibold flex items-center gap-1.5 text-blue-900 dark:text-blue-200">
                  <ShieldCheck className="w-4 h-4" /> Two-step verification required for your role
                </p>
                <img src={mfaSetup.qrDataUrl} alt="Authenticator QR code" className="w-36 h-36 mx-auto rounded-lg bg-white p-1.5" />
                <p className="font-mono text-[10px] text-center break-all text-slate-600 dark:text-slate-400">
                  Secret: {mfaSetup.secret}
                </p>
                <label className="block space-y-1">
                  <span className="font-medium">6-digit authenticator code</span>
                  <input
                    type="text"
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    required
                    inputMode="numeric"
                    maxLength={6}
                    placeholder="123456"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm tabular-nums"
                  />
                </label>
              </div>
            )}

            <button
              type="submit"
              className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-xl bg-blue-700 text-white text-sm font-medium hover:bg-blue-800"
            >
              <KeyRound className="w-4 h-4" /> Activate Account
            </button>
          </form>
        ) : null}
      </div>
    </div>
  );
}
