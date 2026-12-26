import React from 'react';
import { ArrowRight } from 'lucide-react';
import { ABOUT_CONTENT } from '../../content/publicContent.ts';
import { CtaBanner } from '../../components/public/CtaBanner.tsx';
import { ThemedVisual } from '../../components/public/ThemedVisual.tsx';
import aboutImg from '../../assets/images/about_mission_studio_1798279147186.jpg';

interface AboutPageProps {
  onNavigate: (path: string) => void;
}

export function AboutPage({ onNavigate }: AboutPageProps) {
  function handleLinkClick(e: React.MouseEvent<HTMLAnchorElement>, path: string) {
    e.preventDefault();
    onNavigate(path);
  }

  return (
    <>
      <section className="bg-white dark:bg-[#070C0C] border-b border-slate-200/80 dark:border-slate-800/80">
        <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-14 sm:py-20">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-12 items-center">
            <div className="lg:col-span-6 min-w-0">
              <h1 className="font-display text-3xl sm:text-4xl font-semibold tracking-tight text-slate-900 dark:text-[#F2F5F5] text-balance">
                {ABOUT_CONTENT.heading}
              </h1>
              <p className="mt-5 text-base sm:text-lg text-slate-600 dark:text-[#A9B8B6] leading-relaxed">
                {ABOUT_CONTENT.description}
              </p>
              <div className="mt-8">
                <a
                  href={ABOUT_CONTENT.secondaryCta.href}
                  onClick={(e) => handleLinkClick(e, ABOUT_CONTENT.secondaryCta.href)}
                  className="group inline-flex items-center justify-center gap-2 min-h-[44px] w-full sm:w-auto px-5 rounded-lg bg-[#0F766E] hover:bg-[#0D6760] text-white text-sm font-medium whitespace-nowrap transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-500 focus-visible:ring-offset-2 focus-visible:ring-offset-white dark:focus-visible:ring-offset-[#070C0C]"
                >
                  <span>{ABOUT_CONTENT.secondaryCta.label}</span>
                  <ArrowRight className="w-4 h-4 transition-transform duration-200 ease-out group-hover:translate-x-1" aria-hidden="true" />
                </a>
              </div>
            </div>
            <div className="lg:col-span-6 min-w-0">
              <ThemedVisual
                src={aboutImg}
                alt="Calm modern briefing room with floor-to-ceiling glass and deep-teal acoustic panels"
                aspectClass="aspect-[16/9] w-full"
                priority
              />
            </div>
          </div>
        </div>
      </section>

      <CtaBanner onNavigate={onNavigate} />
    </>
  );
}
