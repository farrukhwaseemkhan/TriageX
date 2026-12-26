import { apiFetch } from './api.ts';
import type { ThemePref } from '../shared/types.ts';

const THEME_STORAGE_KEY = 'aegisdesk_theme';

let activeRequest = false;
let pendingTheme: ThemePref | null = null;

export function getSavedTheme(): ThemePref {
  if (typeof window === 'undefined') return 'light';
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === 'light' || saved === 'dark' || saved === 'system') {
      return saved;
    }
  } catch {
    // ignore storage access issues
  }
  return 'light';
}

export function resolveIsDark(theme: ThemePref): boolean {
  if (theme === 'dark') return true;
  if (theme === 'light') return false;
  if (typeof window === 'undefined' || !window.matchMedia) return false;
  return window.matchMedia('(prefers-color-scheme: dark)').matches;
}

/**
 * Applies the theme immediately with CSS transitions and backdrop blur
 * temporarily switched off so rapid clicking never stutters or lags.
 */
export function applyThemeImmediately(theme: ThemePref): void {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  root.classList.add('theme-switching');
  root.classList.toggle('dark', resolveIsDark(theme));
  try {
    localStorage.setItem(THEME_STORAGE_KEY, theme);
  } catch {
    // ignore storage access issues
  }
  // Force a synchronous style flush before re-enabling transitions
  void root.offsetHeight;
  requestAnimationFrame(() => {
    requestAnimationFrame(() => {
      root.classList.remove('theme-switching');
    });
  });
}

/**
 * Persists theme preference using a single in-flight request at a time.
 * Rapid clicks coalesce so the last selected theme always wins on the server.
 */
export function persistThemePref(theme: ThemePref): void {
  pendingTheme = theme;
  if (activeRequest) return;
  void flushPendingTheme();
}

async function flushPendingTheme(): Promise<void> {
  if (activeRequest) return;
  while (pendingTheme !== null) {
    const next = pendingTheme;
    pendingTheme = null;
    activeRequest = true;
    try {
      await apiFetch('/api/profile', {
        method: 'PATCH',
        body: JSON.stringify({ themePref: next }),
      });
    } catch {
      // keep local choice applied even if user is signed out or offline
    } finally {
      activeRequest = false;
    }
  }
}

export function switchThemeFast(theme: ThemePref, persist: boolean): void {
  applyThemeImmediately(theme);
  if (persist) {
    persistThemePref(theme);
  }
}
