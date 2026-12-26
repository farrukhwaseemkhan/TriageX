import React from 'react';
import { ArrowRight, Menu, Moon, Sun } from 'lucide-react';
import { BrandWordmark } from '../UiPrimitives.tsx';
import { PUBLIC_NAV_ITEMS } from '../../content/publicContent.ts';
import { resolveIsDark } from '../../lib/theme.ts';
import type { ThemePref, UserProfile } from '../../shared/types.ts';

interface PublicNavbarProps {
  currentPath: string;
  theme: ThemePref;
  user?: UserProfile | null;
  onToggleTheme: () => void;
  onNavigate: (path: string) => void;
  onOpenMobileMenu: () => void;
}

export function PublicNavbar({
  currentPath,
  theme,
  user = null,
  onToggleTheme,
  onNavigate,
  onOpenMobileMenu,
}: PublicNavbarProps) {
  const isDark = resolveIsDark(theme);
  const displayName = user ? (user.displayName?.trim() || user.fullName) : '';
  const initials = displayName
    ? displayName
        .split(/\s+/)
        .slice(0, 2)
        .map((part) => part[0] ?? '')
        .join('')
        .toUpperCase()
    : '';

  function handleLinkClick(e: React.MouseEvent<HTMLAnchorElement>, path: string) {
    e.preventDefault();
    onNavigate(path);
  }

  return (
    <header className="sticky top-0 z-40 bg-white/95 dark:bg-[#070C0C]/95 backdrop-blur-md border-b border-slate-200/80 dark:border-slate-800/80">
      <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-4">
        <a
          href="/"
          onClick={(e) => handleLinkClick(e, '/')}
          aria-label="TriageX Home"
          className="inline-flex items-center shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 rounded-md"
        >
          <BrandWordmark heightClass="h-7" />
        </a>

        <nav className="hidden md:flex items-center gap-4 lg:gap-6 min-w-0" aria-label="Primary">
          {PUBLIC_NAV_ITEMS.map((item) => {
            const active = currentPath === item.href;
            return (
              <a
                key={item.href}
                href={item.href}
                onClick={(e) => handleLinkClick(e, item.href)}
                aria-current={active ? 'page' : undefined}
                className={`text-sm font-medium whitespace-nowrap py-1 border-b-2 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 rounded-sm ${
                  active
                    ? 'border-[#0F766E] text-slate-900 dark:border-[#2DD4BF] dark:text-white'
                    : 'border-transparent text-slate-600 hover:text-slate-900 hover:border-slate-300 dark:text-slate-300 dark:hover:text-white dark:hover:border-slate-700'
                }`}
              >
                {item.label}
              </a>
            );
          })}
        </nav>

        <div className="flex items-center gap-2 sm:gap-3 shrink-0">
          <button
            type="button"
            onClick={onToggleTheme}
            aria-label={isDark ? 'Switch to light mode' : 'Switch to dark mode'}
            className="inline-flex items-center justify-center w-10 h-10 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-[#121515] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600"
          >
            {isDark ? <Sun className="w-4 h-4" aria-hidden="true" /> : <Moon className="w-4 h-4" aria-hidden="true" />}
          </button>

          {user ? (
            <a
              href="/app"
              onClick={(e) => handleLinkClick(e, '/app')}
              aria-label={`Open workspace as ${displayName}`}
              className="hidden sm:inline-flex items-center gap-2.5 min-h-[40px] ps-1.5 pe-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D1313] hover:border-[#0F766E] dark:hover:border-[#2DD4BF] text-sm font-medium text-slate-900 dark:text-[#F2F5F5] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600"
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
              <span className="max-w-[140px] truncate whitespace-nowrap">{displayName}</span>
            </a>
          ) : (
            <a
              href="/login"
              onClick={(e) => handleLinkClick(e, '/login')}
              className="group hidden sm:inline-flex items-center justify-center gap-1.5 min-h-[40px] px-4 rounded-lg bg-[#0F766E] hover:bg-[#0D6760] text-white text-sm font-medium whitespace-nowrap transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-500 focus-visible:ring-offset-2 focus-visible:ring-offset-white dark:focus-visible:ring-offset-[#070C0C]"
            >
              <span>Sign in</span>
              <ArrowRight className="w-3.5 h-3.5 sign-in-arrow shrink-0" aria-hidden="true" />
            </a>
          )}

          <button
            type="button"
            onClick={onOpenMobileMenu}
            aria-label="Open navigation menu"
            className="md:hidden inline-flex items-center justify-center w-10 h-10 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-[#121515] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600"
          >
            <Menu className="w-5 h-5" aria-hidden="true" />
          </button>
        </div>
      </div>
    </header>
  );
}
