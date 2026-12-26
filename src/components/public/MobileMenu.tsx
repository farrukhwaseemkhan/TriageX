import React, { useEffect, useRef } from 'react';
import { ArrowRight, X } from 'lucide-react';
import { BrandWordmark } from '../UiPrimitives.tsx';
import { PUBLIC_NAV_ITEMS } from '../../content/publicContent.ts';
import type { UserProfile } from '../../shared/types.ts';

interface MobileMenuProps {
  open: boolean;
  currentPath: string;
  user?: UserProfile | null;
  onClose: () => void;
  onNavigate: (path: string) => void;
}

export function MobileMenu({ open, currentPath, user = null, onClose, onNavigate }: MobileMenuProps) {
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const displayName = user ? (user.displayName?.trim() || user.fullName) : '';
  const initials = displayName
    ? displayName
        .split(/\s+/)
        .slice(0, 2)
        .map((part) => part[0] ?? '')
        .join('')
        .toUpperCase()
    : '';

  useEffect(() => {
    if (!open) return;
    closeBtnRef.current?.focus();
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  function handleLinkClick(e: React.MouseEvent<HTMLAnchorElement>, path: string) {
    e.preventDefault();
    onNavigate(path);
    onClose();
  }

  return (
    <div className="fixed inset-0 z-50 md:hidden flex" role="dialog" aria-modal="true" aria-label="Site navigation">
      <div
        className="fixed inset-0 bg-slate-950/60 backdrop-blur-[2px]"
        onClick={onClose}
        aria-hidden="true"
      />
      <div className="relative z-10 w-72 max-w-[85vw] h-full bg-white dark:bg-[#070C0C] border-e border-slate-200 dark:border-slate-800 flex flex-col p-5 shadow-xl">
        <div className="flex items-center justify-between pb-4 border-b border-slate-200 dark:border-slate-800">
          <a
            href="/"
            onClick={(e) => handleLinkClick(e, '/')}
            aria-label="TriageX Home"
            className="inline-flex items-center focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 rounded-md"
          >
            <BrandWordmark heightClass="h-6" />
          </a>
          <button
            ref={closeBtnRef}
            type="button"
            onClick={onClose}
            aria-label="Close navigation menu"
            className="inline-flex items-center justify-center w-10 h-10 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-900 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600"
          >
            <X className="w-5 h-5" aria-hidden="true" />
          </button>
        </div>

        <nav className="mt-5 flex-1 space-y-1" aria-label="Mobile primary">
          {PUBLIC_NAV_ITEMS.map((item) => {
            const active = currentPath === item.href;
            return (
              <a
                key={item.href}
                href={item.href}
                onClick={(e) => handleLinkClick(e, item.href)}
                aria-current={active ? 'page' : undefined}
                className={`flex items-center min-h-[44px] px-3 rounded-lg text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 ${
                  active
                    ? 'bg-slate-100 text-teal-700 dark:bg-[#121515] dark:text-[#2DD4BF]'
                    : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-[#121515]'
                }`}
              >
                {item.label}
              </a>
            );
          })}
        </nav>

        <div className="pt-4 border-t border-slate-200 dark:border-slate-800">
          {user ? (
            <a
              href="/app"
              onClick={(e) => handleLinkClick(e, '/app')}
              aria-label={`Open workspace as ${displayName}`}
              className="flex items-center gap-3 min-h-[44px] w-full px-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0D1313] hover:border-[#0F766E] dark:hover:border-[#2DD4BF] text-sm font-medium text-slate-900 dark:text-[#F2F5F5] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600"
            >
              {user.avatarUrl ? (
                <img
                  src={user.avatarUrl}
                  alt={displayName}
                  referrerPolicy="no-referrer"
                  className="w-7 h-7 rounded-full object-cover border border-slate-200 dark:border-slate-700 shrink-0"
                />
              ) : (
                <span className="w-7 h-7 rounded-full bg-[#0F766E] text-white text-xs font-semibold flex items-center justify-center shrink-0">
                  {initials}
                </span>
              )}
              <span className="truncate flex-1">{displayName}</span>
              <span className="text-xs text-[#0F766E] dark:text-[#2DD4BF] shrink-0">Workspace</span>
            </a>
          ) : (
            <a
              href="/login"
              onClick={(e) => handleLinkClick(e, '/login')}
              className="group flex items-center justify-center gap-2 min-h-[44px] w-full rounded-lg bg-[#0F766E] hover:bg-[#0D6760] text-white text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-500 focus-visible:ring-offset-2 focus-visible:ring-offset-white dark:focus-visible:ring-offset-[#070C0C]"
            >
              <span>Sign in</span>
              <ArrowRight className="w-4 h-4 sign-in-arrow shrink-0" aria-hidden="true" />
            </a>
          )}
        </div>
      </div>
    </div>
  );
}
