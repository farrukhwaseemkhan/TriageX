import React from 'react';
import { SERVICES_CONTENT } from '../../content/publicContent.ts';
import { ServiceCard } from '../../components/public/ServiceCard.tsx';
import { CtaBanner } from '../../components/public/CtaBanner.tsx';
import { ThemedVisual } from '../../components/public/ThemedVisual.tsx';
import servicesOpsImg from '../../assets/images/services_triage_ops_1798279148596.jpg';

interface ServicesPageProps {
  onNavigate: (path: string) => void;
}

export function ServicesPage({ onNavigate }: ServicesPageProps) {
  return (
    <>
      <section className="bg-white dark:bg-[#070C0C] border-b border-slate-200/80 dark:border-slate-800/80">
        <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-12 sm:py-16">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-12 items-center">
            <div className="lg:col-span-6 min-w-0">
              <h1 className="font-display text-3xl sm:text-4xl font-semibold tracking-tight text-slate-900 dark:text-[#F2F5F5] text-balance">
                {SERVICES_CONTENT.heading}
              </h1>
              <p className="mt-4 text-base text-slate-600 dark:text-[#A9B8B6] leading-relaxed max-w-xl">
                {SERVICES_CONTENT.intro}
              </p>
            </div>
            <div className="lg:col-span-6 min-w-0">
              <ThemedVisual
                src={servicesOpsImg}
                alt="Enterprise security server hardware lined with subtle emerald-teal indicators"
                aspectClass="aspect-[4/3] w-full max-h-[320px]"
                priority
              />
            </div>
          </div>
        </div>
      </section>

      <section className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-12 sm:py-16">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-5">
          {SERVICES_CONTENT.items.map((item, idx) => (
            <ServiceCard key={item.id} item={item} index={idx} />
          ))}
        </div>
      </section>

      <CtaBanner onNavigate={onNavigate} />
    </>
  );
}
