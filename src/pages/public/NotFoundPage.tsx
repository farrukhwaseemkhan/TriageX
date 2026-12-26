import React from 'react';
import { ArrowLeft } from 'lucide-react';
import { NOT_FOUND_CONTENT } from '../../content/publicContent.ts';

interface NotFoundPageProps {
  onNavigate: (path: string) => void;
}

export function NotFoundPage({ onNavigate }: NotFoundPageProps) {
  function handleLinkClick(e: React.MouseEvent<HTMLAnchorElement>) {
    e.preventDefault();
    onNavigate(NOT_FOUND_CONTENT.href);
  }

  return (
    <section className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-20 sm:py-28">
      <div className="max-w-lg">
        <p className="font-mono tabular-nums text-sm font-medium text-[#0F766E] dark:text-[#2DD4BF]">
          404
        </p>
        <h1 className="mt-2 font-display text-3xl sm:text-4xl font-semibold tracking-tight text-slate-900 dark:text-[#F2F5F5]">
          {NOT_FOUND_CONTENT.heading}
        </h1>
        <p className="mt-3 text-base text-slate-600 dark:text-[#A9B8B6] leading-relaxed">
          {NOT_FOUND_CONTENT.description}
        </p>
        <div className="mt-8">
          <a
            href={NOT_FOUND_CONTENT.href}
            onClick={handleLinkClick}
            className="inline-flex items-center justify-center gap-2 min-h-[44px] px-5 rounded-lg bg-[#0F766E] hover:bg-[#0D6760] text-white text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-500 focus-visible:ring-offset-2 focus-visible:ring-offset-[#F4F7F7] dark:focus-visible:ring-offset-[#070C0C]"
          >
            <ArrowLeft className="w-4 h-4" aria-hidden="true" />
            <span>{NOT_FOUND_CONTENT.buttonLabel}</span>
          </a>
        </div>
      </div>
    </section>
  );
}
