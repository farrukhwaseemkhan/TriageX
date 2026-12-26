import React from 'react';
import { ArrowRight } from 'lucide-react';
import {
  HOME_CONTENT,
  SERVICES_CONTENT,
} from '../../content/publicContent.ts';
import { Hero } from '../../components/public/Hero.tsx';
import { PublicStatsBar } from '../../components/public/PublicStatsBar.tsx';
import { DashboardPreview } from '../../components/public/DashboardPreview.tsx';
import { ServiceCard } from '../../components/public/ServiceCard.tsx';
import { ProcessSteps } from '../../components/public/ProcessSteps.tsx';
import { CtaBanner } from '../../components/public/CtaBanner.tsx';

interface HomePageProps {
  onNavigate: (path: string) => void;
}

export function HomePage({ onNavigate }: HomePageProps) {
  const featuredServices = SERVICES_CONTENT.items.filter((item) => item.featuredOnHome);

  function handleLinkClick(e: React.MouseEvent<HTMLAnchorElement>, path: string) {
    e.preventDefault();
    onNavigate(path);
  }

  return (
    <>
      <Hero onNavigate={onNavigate} />

      <PublicStatsBar />

      <DashboardPreview />

      <section
        aria-labelledby="home-services-heading"
        className="bg-white dark:bg-[#0D1313] border-y border-slate-200/80 dark:border-[#1E2121]"
      >
        <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-14 sm:py-20">
          <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4 mb-8">
            <h2
              id="home-services-heading"
              className="font-display text-2xl sm:text-3xl font-semibold text-slate-900 dark:text-[#F2F5F5] tracking-tight"
            >
              {HOME_CONTENT.servicesHeading}
            </h2>
            <a
              href="/services"
              onClick={(e) => handleLinkClick(e, '/services')}
              className="group inline-flex items-center gap-1.5 text-sm font-medium text-[#0F766E] hover:text-[#0D6760] dark:text-[#2DD4BF] dark:hover:text-[#14B8A6] whitespace-nowrap transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 rounded-sm"
            >
              <span>{HOME_CONTENT.servicesLinkLabel}</span>
              <ArrowRight className="w-4 h-4 transition-transform duration-200 ease-out group-hover:translate-x-1" aria-hidden="true" />
            </a>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
            {featuredServices.map((item, idx) => (
              <ServiceCard key={item.id} item={item} index={idx} />
            ))}
          </div>
        </div>
      </section>

      <section
        aria-labelledby="home-process-heading"
        className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-14 sm:py-20"
      >
        <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4 mb-8">
          <h2
            id="home-process-heading"
            className="font-display text-2xl sm:text-3xl font-semibold text-slate-900 dark:text-[#F2F5F5] tracking-tight"
          >
            {HOME_CONTENT.processHeading}
          </h2>
          <a
            href="/how-it-works"
            onClick={(e) => handleLinkClick(e, '/how-it-works')}
            className="group inline-flex items-center gap-1.5 text-sm font-medium text-[#0F766E] hover:text-[#0D6760] dark:text-[#2DD4BF] dark:hover:text-[#14B8A6] whitespace-nowrap transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 rounded-sm"
          >
            <span>{HOME_CONTENT.processLinkLabel}</span>
            <ArrowRight className="w-4 h-4 transition-transform duration-200 ease-out group-hover:translate-x-1" aria-hidden="true" />
          </a>
        </div>

        <ProcessSteps steps={HOME_CONTENT.processSteps} variant="row" />
      </section>

      <CtaBanner onNavigate={onNavigate} />
    </>
  );
}
