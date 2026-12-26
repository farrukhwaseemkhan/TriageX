import React from 'react';
import { ArrowRight } from 'lucide-react';
import { BrandWordmark } from '../UiPrimitives.tsx';
import { PUBLIC_BRAND, PUBLIC_NAV_ITEMS } from '../../content/publicContent.ts';

interface FooterProps {
  onNavigate: (path: string) => void;
}

export function Footer({ onNavigate }: FooterProps) {
  function handleLinkClick(e: React.MouseEvent<HTMLAnchorElement>, path: string) {
    e.preventDefault();
    onNavigate(path);
  }

  return (
    <footer className="bg-white dark:bg-[#070C0C] border-t border-slate-200/80 dark:border-slate-800/80">
      <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-10 flex flex-col md:flex-row md:items-start md:justify-between gap-8">
        <div className="max-w-sm space-y-3">
          <a
            href="/"
            onClick={(e) => handleLinkClick(e, '/')}
            aria-label="TriageX Home"
            className="inline-flex items-center focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 rounded-md"
          >
            <BrandWordmark heightClass="h-6" />
          </a>
          <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
            {PUBLIC_BRAND.footerSummary}
          </p>
        </div>

        <nav
          aria-label="Footer"
          className="flex flex-wrap items-center gap-x-6 gap-y-3 md:justify-end"
        >
          {PUBLIC_NAV_ITEMS.map((item) => (
            <a
              key={item.href}
              href={item.href}
              onClick={(e) => handleLinkClick(e, item.href)}
              className="text-sm text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 rounded-sm"
            >
              {item.label}
            </a>
          ))}
          <a
            href="/login"
            onClick={(e) => handleLinkClick(e, '/login')}
            className="group inline-flex items-center gap-1 text-sm font-medium text-[#0F766E] hover:text-[#0D6760] dark:text-[#2DD4BF] dark:hover:text-[#14B8A6] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 rounded-sm"
          >
            <span>Sign in</span>
            <ArrowRight className="w-3.5 h-3.5 sign-in-arrow shrink-0" aria-hidden="true" />
          </a>
        </nav>
      </div>

      <div className="border-t border-slate-200/70 dark:border-slate-800/70">
        <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
          <span>{PUBLIC_BRAND.copyright}</span>
          <span>{PUBLIC_BRAND.tagline}</span>
        </div>
      </div>
    </footer>
  );
}
