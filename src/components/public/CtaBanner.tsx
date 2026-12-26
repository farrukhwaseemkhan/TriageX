import React from 'react';
import { ArrowRight } from 'lucide-react';
import { CTA_BANNER_CONTENT } from '../../content/publicContent.ts';

interface CtaBannerProps {
  onNavigate: (path: string) => void;
  buttonLabel?: string;
  href?: string;
}

export function CtaBanner({
  onNavigate,
  buttonLabel = CTA_BANNER_CONTENT.buttonLabel,
  href = CTA_BANNER_CONTENT.href,
}: CtaBannerProps) {
  function handleLinkClick(e: React.MouseEvent<HTMLAnchorElement>) {
    e.preventDefault();
    onNavigate(href);
  }

  return (
    <section className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-12 sm:py-16 lg:py-20">
      <div className="rounded-2xl bg-gradient-to-br from-[#F0FDFA] via-white to-[#EBF4F3] dark:from-[#0C1918] dark:via-[#121515] dark:to-[#0D1313] border border-slate-200 dark:border-[#1E2121] px-6 py-8 sm:px-10 sm:py-12 lg:px-12 flex flex-col md:flex-row md:items-center md:justify-between gap-6 shadow-[0_12px_36px_-22px_rgba(15,118,110,0.22)] dark:shadow-[0_18px_48px_-24px_rgba(0,0,0,0.85)]">
        <div className="max-w-xl min-w-0">
          <h2 className="font-display text-2xl sm:text-3xl font-semibold text-slate-900 dark:text-[#F2F5F5] tracking-tight text-balance">
            {CTA_BANNER_CONTENT.heading}
          </h2>
          <p className="mt-2.5 text-sm sm:text-base text-slate-600 dark:text-[#A9B8B6] leading-relaxed">
            {CTA_BANNER_CONTENT.subline}
          </p>
        </div>

        <a
          href={href}
          onClick={handleLinkClick}
          className="group inline-flex items-center justify-center gap-2 min-h-[44px] w-full sm:w-auto px-6 rounded-lg bg-[#0F766E] hover:bg-[#0D6760] dark:hover:bg-[#14B8A6] dark:hover:text-[#070C0C] text-white text-sm font-medium whitespace-nowrap shrink-0 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-500 focus-visible:ring-offset-2 focus-visible:ring-offset-white dark:focus-visible:ring-offset-[#121515]"
        >
          <span>{buttonLabel}</span>
          <ArrowRight className="w-4 h-4 sign-in-arrow shrink-0" aria-hidden="true" />
        </a>
      </div>
    </section>
  );
}
