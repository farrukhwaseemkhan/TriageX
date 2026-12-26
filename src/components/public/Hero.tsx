import React from 'react';
import { ArrowRight } from 'lucide-react';
import { HOME_CONTENT } from '../../content/publicContent.ts';
import heroCommandImg from '../../assets/images/hero_security_command_1798279145577.jpg';
import { ThemedVisual } from './ThemedVisual.tsx';

interface HeroProps {
  onNavigate: (path: string) => void;
}

export function Hero({ onNavigate }: HeroProps) {
  function handleLinkClick(e: React.MouseEvent<HTMLAnchorElement>, path: string) {
    e.preventDefault();
    onNavigate(path);
  }

  return (
    <section className="bg-white dark:bg-[#070C0C] border-b border-slate-200/80 dark:border-slate-800/80">
      <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-12 sm:py-16 lg:py-20">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-12 items-stretch">
          <div className="lg:col-span-6 flex flex-col justify-center min-w-0">
            <h1 className="font-display text-3xl sm:text-4xl lg:text-[2.85rem] font-semibold tracking-tight leading-[1.12] text-slate-900 dark:text-[#F2F5F5] text-balance">
              {HOME_CONTENT.heading}
            </h1>
            <p className="mt-5 text-base sm:text-lg text-slate-600 dark:text-[#A9B8B6] leading-relaxed max-w-xl">
              {HOME_CONTENT.subline}
            </p>

            <div className="mt-8 flex flex-col sm:flex-row sm:flex-wrap items-stretch sm:items-center gap-3 sm:gap-4">
              <a
                href={HOME_CONTENT.primaryCta.href}
                onClick={(e) => handleLinkClick(e, HOME_CONTENT.primaryCta.href)}
                className="group inline-flex items-center justify-center gap-2 min-h-[44px] px-6 rounded-lg bg-[#0F766E] hover:bg-[#0D6760] text-white text-sm font-medium whitespace-nowrap transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-500 focus-visible:ring-offset-2 focus-visible:ring-offset-white dark:focus-visible:ring-offset-[#070C0C]"
              >
                <span>{HOME_CONTENT.primaryCta.label}</span>
                <ArrowRight
                  className="w-4 h-4 sign-in-arrow shrink-0"
                  aria-hidden="true"
                />
              </a>
              <a
                href={HOME_CONTENT.secondaryCta.href}
                onClick={(e) => handleLinkClick(e, HOME_CONTENT.secondaryCta.href)}
                className="inline-flex items-center justify-center min-h-[44px] px-5 rounded-lg border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-[#F2F5F5] hover:bg-slate-50 dark:hover:bg-[#121515] text-sm font-medium whitespace-nowrap transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600"
              >
                {HOME_CONTENT.secondaryCta.label}
              </a>
            </div>
          </div>

          <div className="lg:col-span-6 min-w-0 flex">
            <ThemedVisual
              src={heroCommandImg}
              alt="Modern security operations room with emerald-teal analytical displays"
              aspectClass="aspect-[16/10] lg:aspect-auto w-full min-h-[240px] sm:min-h-[300px] lg:min-h-[360px]"
              className="shadow-[0_16px_40px_-24px_rgba(7,12,12,0.22)] dark:shadow-[0_20px_56px_-24px_rgba(0,0,0,0.85)]"
              priority
            />
          </div>
        </div>
      </div>
    </section>
  );
}
