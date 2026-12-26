import React, { useEffect, useId, useRef, useState } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Eye,
  Info,
  Lock,
  ShieldAlert,
  ShieldCheck,
  X,
  XCircle,
} from 'lucide-react';
import {
  SEVERITY_LABELS,
  STATUS_LABELS,
  type IncidentStatus,
  type SeverityLevel,
} from '../shared/types.ts';
import { apiFetch, ApiError } from '../lib/api.ts';
import { auth, reauthenticateWithGoogleStepUp } from '../lib/firebase.ts';

export function BrandLogo({ className = 'w-8 h-8' }: { className?: string }) {
  return (
    <img
      src="/src/assets/images/triagex-emblem.png"
      alt="TriageX emblem"
      className={`${className} object-contain shrink-0`}
      width={32}
      height={32}
    />
  );
}

export function BrandWordmark({
  heightClass = 'h-7',
  variant = 'auto',
}: {
  heightClass?: string;
  variant?: 'auto' | 'dark';
}) {
  if (variant === 'dark') {
    return (
      <span className="inline-flex items-center shrink-0">
        <img
          src="/src/assets/images/triagex-logo.png"
          alt="TriageX"
          className={`${heightClass} w-auto object-contain select-none`}
        />
      </span>
    );
  }

  return (
    <span className="inline-flex items-center shrink-0">
      <img
        src="/src/assets/images/triagex-logo-light.png"
        alt="TriageX"
        className={`${heightClass} w-auto object-contain select-none dark:hidden`}
      />
      <img
        src="/src/assets/images/triagex-logo.png"
        alt="TriageX"
        className={`${heightClass} w-auto object-contain select-none hidden dark:block`}
      />
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: SeverityLevel | null }) {
  if (!severity) {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400">
        <Clock className="w-3.5 h-3.5" aria-hidden="true" />
        <span>Pending triage</span>
      </span>
    );
  }

  const config: Record<SeverityLevel, { icon: React.ReactNode; classes: string }> = {
    critical: {
      icon: <AlertOctagon className="w-3.5 h-3.5" aria-hidden="true" />,
      classes: 'text-rose-700 bg-rose-50 border-rose-200 dark:text-rose-300 dark:bg-rose-950/60 dark:border-rose-800/70',
    },
    high: {
      icon: <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />,
      classes: 'text-orange-700 bg-orange-50 border-orange-200 dark:text-orange-300 dark:bg-orange-950/60 dark:border-orange-800/70',
    },
    medium: {
      icon: <Info className="w-3.5 h-3.5" aria-hidden="true" />,
      classes: 'text-amber-800 bg-amber-50 border-amber-200 dark:text-amber-300 dark:bg-amber-950/60 dark:border-amber-800/70',
    },
    low: {
      icon: <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />,
      classes: 'text-emerald-700 bg-emerald-50 border-emerald-200 dark:text-emerald-300 dark:bg-emerald-950/60 dark:border-emerald-800/70',
    },
  };

  const c = config[severity];
  return (
    <span className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md border text-xs font-medium whitespace-nowrap ${c.classes}`}>
      {c.icon}
      <span>{SEVERITY_LABELS[severity]}</span>
    </span>
  );
}

export function StatusIndicator({ status }: { status: IncidentStatus }) {
  const map: Record<IncidentStatus, { icon: React.ReactNode; color: string }> = {
    reported: { icon: <Clock className="w-3.5 h-3.5" aria-hidden="true" />, color: 'text-slate-700 dark:text-slate-300' },
    triage: { icon: <Eye className="w-3.5 h-3.5" aria-hidden="true" />, color: 'text-blue-700 dark:text-blue-300' },
    assigned: { icon: <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />, color: 'text-indigo-700 dark:text-indigo-300' },
    investigating: { icon: <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />, color: 'text-amber-700 dark:text-amber-300' },
    contained: { icon: <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />, color: 'text-teal-700 dark:text-teal-300' },
    resolved: { icon: <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />, color: 'text-emerald-700 dark:text-emerald-300' },
    closed: { icon: <Lock className="w-3.5 h-3.5" aria-hidden="true" />, color: 'text-slate-600 dark:text-slate-400' },
    rejected: { icon: <XCircle className="w-3.5 h-3.5" aria-hidden="true" />, color: 'text-rose-700 dark:text-rose-400' },
  };
  const item = map[status];
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${item.color}`}>
      {item.icon}
      <span>{STATUS_LABELS[status]}</span>
    </span>
  );
}

export function StepUpModal({
  open,
  mfaEnabled,
  onClose,
  onVerified,
}: {
  open: boolean;
  mfaEnabled: boolean;
  onClose: () => void;
  onVerified: () => void;
}) {
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  if (!open) return null;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await apiFetch('/api/auth/step-up', {
        method: 'POST',
        body: JSON.stringify(mfaEnabled && totpCode ? { totpCode } : { password }),
      });
      setPassword('');
      setTotpCode('');
      onVerified();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Verification failed.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleFirebaseStepUp() {
    setError(null);
    setSubmitting(true);
    try {
      const firebaseIdToken = await reauthenticateWithGoogleStepUp();
      await apiFetch('/api/auth/step-up', {
        method: 'POST',
        body: JSON.stringify({ firebaseIdToken }),
      });
      onVerified();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Google verification failed. Please try again.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <DialogSheet
      open={open}
      onClose={onClose}
      title="Confirm your identity"
      description="Sensitive actions require a fresh confirmation within the last 5 minutes."
      icon={<Lock className="w-5 h-5 text-blue-700 dark:text-blue-400 shrink-0" aria-hidden="true" />}
      size="sm"
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        {mfaEnabled && (
          <Input
            id="stepup-totp"
            label="Authenticator 6-digit code"
            type="text"
            inputMode="numeric"
            maxLength={6}
            value={totpCode}
            onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, ''))}
            placeholder="123456"
            className="font-mono tracking-widest"
          />
        )}

        <Input
          id="stepup-password"
          label={mfaEnabled ? 'Or enter your password' : 'Password'}
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />

        {auth.currentUser && (
          <div className="space-y-3">
            <Button
              type="button"
              variant="secondary"
              disabled={submitting}
              onClick={handleFirebaseStepUp}
              className="w-full"
            >
              {submitting ? 'Verifying...' : 'Re-verify with Google'}
            </Button>
            <div className="relative flex items-center justify-center">
              <div className="w-full border-t border-slate-200 dark:border-slate-800" />
              <span className="bg-white dark:bg-slate-900 px-2 text-xs text-slate-500 dark:text-slate-400">or</span>
            </div>
          </div>
        )}

        {error && (
          <div role="alert" className="flex items-center gap-2 rounded-lg border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/60 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
            <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        <div className="flex items-center justify-end gap-3 pt-2">
          <Button type="button" variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={submitting || (!password && totpCode.length !== 6)}>
            {submitting ? 'Verifying...' : 'Confirm'}
          </Button>
        </div>
      </form>
    </DialogSheet>
  );
}

/* -------------------------------------------------------------------------- */
/* Shared Design-System Primitives (Button, Card, Input, Segmented, Table,    */
/* DialogSheet with focus trap + Escape + mobile bottom sheet, Toast)         */
/* -------------------------------------------------------------------------- */

export type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger';
export type ButtonSize = 'sm' | 'md';

export function Button({
  variant = 'primary',
  size = 'md',
  className = '',
  type = 'button',
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: ButtonVariant;
  size?: ButtonSize;
}) {
  const variants: Record<ButtonVariant, string> = {
    primary: 'bg-blue-700 hover:bg-blue-800 text-white border border-transparent focus-visible:ring-blue-600',
    secondary:
      'bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-100 border border-slate-300 dark:border-slate-700 focus-visible:ring-blue-600',
    ghost:
      'bg-transparent hover:bg-slate-100 dark:hover:bg-slate-800/80 text-slate-700 dark:text-slate-300 border border-transparent focus-visible:ring-slate-400',
    danger: 'bg-rose-700 hover:bg-rose-800 text-white border border-transparent focus-visible:ring-rose-600',
  };
  const sizes: Record<ButtonSize, string> = {
    sm: 'px-3 py-1.5 text-xs min-h-[36px]',
    md: 'px-4 py-2 text-sm min-h-[40px]',
  };
  return (
    <button
      type={type}
      className={`inline-flex items-center justify-center gap-2 rounded-lg font-medium whitespace-nowrap shrink-0 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-offset-2 focus-visible:ring-offset-white dark:focus-visible:ring-offset-slate-950 disabled:opacity-50 disabled:pointer-events-none ${variants[variant]} ${sizes[size]} ${className}`}
      {...props}
    />
  );
}

export function Card({
  className = '',
  children,
  ...props
}: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div className={`glass-surface rounded-2xl p-5 sm:p-6 ${className}`} {...props}>
      {children}
    </div>
  );
}

export function Input({
  id,
  label,
  helper,
  error,
  className = '',
  ...props
}: React.InputHTMLAttributes<HTMLInputElement> & {
  label?: string;
  helper?: string;
  error?: string | null;
}) {
  const autoId = useId();
  const inputId = id ?? autoId;
  const descId = helper || error ? `${inputId}-desc` : undefined;
  return (
    <div>
      {label && (
        <label htmlFor={inputId} className="block text-sm font-medium text-slate-700 dark:text-slate-300">
          {label}
        </label>
      )}
      <input
        id={inputId}
        aria-invalid={error ? true : undefined}
        aria-describedby={descId}
        className={`mt-1.5 w-full rounded-lg border ${
          error ? 'border-rose-500 focus:ring-rose-500' : 'border-slate-300 dark:border-slate-700 focus:ring-blue-600'
        } bg-white dark:bg-slate-900 px-3 py-2 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 min-h-[40px] ${className}`}
        {...props}
      />
      {(error || helper) && (
        <p id={descId} className={`mt-1 text-xs ${error ? 'text-rose-700 dark:text-rose-300' : 'text-slate-500 dark:text-slate-400'}`}>
          {error ?? helper}
        </p>
      )}
    </div>
  );
}

export function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
  ariaLabel,
  className = '',
}: {
  options: Array<{ value: T; label: string }>;
  value: T;
  onChange: (next: T) => void;
  ariaLabel: string;
  className?: string;
}) {
  return (
    <div
      role="group"
      aria-label={ariaLabel}
      className={`inline-flex items-center gap-1 p-1 rounded-xl bg-slate-100/90 dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-700/70 ${className}`}
    >
      {options.map((opt) => {
        const active = opt.value === value;
        return (
          <button
            key={opt.value}
            type="button"
            aria-pressed={active}
            onClick={() => onChange(opt.value)}
            className={`px-3 py-1.5 text-xs font-medium rounded-lg whitespace-nowrap transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 ${
              active
                ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}

export function DataTable({
  headers,
  children,
  className = '',
}: {
  headers: React.ReactNode[];
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={`w-full overflow-x-auto rounded-xl border border-slate-200/90 dark:border-slate-800/90 ${className}`}>
      <table className="w-full text-start border-collapse text-sm">
        <thead className="bg-slate-50/90 dark:bg-slate-900/80 border-b border-slate-200 dark:border-slate-800">
          <tr>
            {headers.map((h, i) => (
              <th
                key={i}
                scope="col"
                className="px-4 py-2.5 text-start text-xs font-semibold text-slate-600 dark:text-slate-400 whitespace-nowrap"
              >
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70 bg-white/70 dark:bg-slate-950/40 tabular-nums">
          {children}
        </tbody>
      </table>
    </div>
  );
}

export function DialogSheet({
  open,
  onClose,
  title,
  description,
  icon,
  size = 'md',
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  icon?: React.ReactNode;
  size?: 'sm' | 'md' | 'lg';
  children: React.ReactNode;
}) {
  const titleId = useId();
  const descId = useId();
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const prevFocused = document.activeElement as HTMLElement | null;
    const panel = containerRef.current;

    const getFocusable = () =>
      panel
        ? Array.from(
            panel.querySelectorAll<HTMLElement>(
              'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
            )
          )
        : [];

    const first = getFocusable()[0];
    (first ?? panel)?.focus();

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key === 'Tab') {
        const items = getFocusable();
        if (items.length === 0) return;
        const firstEl = items[0];
        const lastEl = items[items.length - 1];
        if (e.shiftKey && document.activeElement === firstEl) {
          e.preventDefault();
          lastEl.focus();
        } else if (!e.shiftKey && document.activeElement === lastEl) {
          e.preventDefault();
          firstEl.focus();
        }
      }
    };

    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      prevFocused?.focus();
    };
  }, [open, onClose]);

  if (!open) return null;

  const widths = { sm: 'sm:max-w-md', md: 'sm:max-w-lg', lg: 'sm:max-w-2xl' };

  return (
    <div
      className="fixed inset-0 z-50 flex items-end sm:items-center justify-center bg-slate-950/60 sm:p-4"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={containerRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={description ? descId : undefined}
        className={`popup-surface bg-white dark:bg-slate-900 w-full ${widths[size]} rounded-t-3xl sm:rounded-2xl p-5 sm:p-6 pb-safe max-h-[92vh] overflow-y-auto focus:outline-none`}
      >
        <div className="mx-auto mb-3 h-1 w-10 rounded-full bg-slate-300 dark:bg-slate-600 sm:hidden" aria-hidden="true" />
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0">
            <h3 id={titleId} className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
              {title}
            </h3>
            {description && (
              <p id={descId} className="mt-1 text-sm text-slate-600 dark:text-slate-400">
                {description}
              </p>
            )}
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {icon}
            <button
              type="button"
              onClick={onClose}
              aria-label="Close dialog"
              className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>
        <div className="mt-5">{children}</div>
      </div>
    </div>
  );
}

export function Toast({
  message,
  tone = 'info',
  onDismiss,
}: {
  message: string | null;
  tone?: 'info' | 'success' | 'error';
  onDismiss?: () => void;
}) {
  if (!message) return null;
  const tones = {
    info: 'text-slate-900 dark:text-slate-100 border-slate-300 dark:border-slate-700',
    success: 'text-emerald-800 dark:text-emerald-200 border-emerald-300 dark:border-emerald-800',
    error: 'text-rose-800 dark:text-rose-200 border-rose-300 dark:border-rose-800',
  };
  const icons = {
    info: <Info className="w-4 h-4 shrink-0" aria-hidden="true" />,
    success: <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />,
    error: <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />,
  };
  return (
    <div
      role={tone === 'error' ? 'alert' : 'status'}
      aria-live={tone === 'error' ? 'assertive' : 'polite'}
      className={`glass-sheet fixed bottom-[calc(4.75rem+env(safe-area-inset-bottom))] md:bottom-5 start-1/2 -translate-x-1/2 z-50 flex items-center gap-2.5 rounded-xl px-4 py-2.5 text-sm font-medium ${tones[tone]}`}
    >
      {icons[tone]}
      <span>{message}</span>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          aria-label="Dismiss notification"
          className="ms-1 p-1 rounded-md hover:bg-slate-200/70 dark:hover:bg-slate-800"
        >
          <X className="w-3.5 h-3.5" />
        </button>
      )}
    </div>
  );
}
