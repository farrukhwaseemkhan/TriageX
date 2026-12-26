import React from 'react';
import { HOW_IT_WORKS_CONTENT } from '../../content/publicContent.ts';
import { ProcessSteps } from '../../components/public/ProcessSteps.tsx';
import { CtaBanner } from '../../components/public/CtaBanner.tsx';
import { ThemedVisual } from '../../components/public/ThemedVisual.tsx';
import flowImg from '../../assets/images/how_it_works_flow_1798279146658.jpg';

interface HowItWorksPageProps {
  onNavigate: (path: string) => void;
}

export function HowItWorksPage({ onNavigate }: HowItWorksPageProps) {
  return (
    <>
      <section className="bg-white dark:bg-[#070C0C] border-b border-slate-200/80 dark:border-slate-800/80">
        <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-12 sm:py-16">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-12 items-center">
            <div className="lg:col-span-6 min-w-0">
              <h1 className="font-display text-3xl sm:text-4xl font-semibold tracking-tight text-slate-900 dark:text-[#F2F5F5] text-balance">
                {HOW_IT_WORKS_CONTENT.heading}
              </h1>
              <p className="mt-4 text-base text-slate-600 dark:text-[#A9B8B6] leading-relaxed max-w-xl">
                {HOW_IT_WORKS_CONTENT.intro}
              </p>
            </div>
            <div className="lg:col-span-6 min-w-0">
              <ThemedVisual
                src={flowImg}
                alt="Five layered smoked-glass and deep-teal planes representing the five response stages"
                aspectClass="aspect-[16/9] w-full"
                priority
              />
            </div>
          </div>
        </div>
      </section>

      <section className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-12 sm:py-16">
        <ProcessSteps steps={HOW_IT_WORKS_CONTENT.steps} variant="list" />
      </section>

      <CtaBanner onNavigate={onNavigate} />
    </>
  );
}
