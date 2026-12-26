import React from 'react';
import { HOME_CONTENT } from '../../content/publicContent.ts';
import privateVaultImg from '../../assets/images/private_workspace_vault_1798279144067.jpg';
import { ThemedVisual } from './ThemedVisual.tsx';

export function DashboardPreview() {
  return (
    <section
      aria-labelledby="preview-heading"
      className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-12 sm:py-16"
    >
      <div className="rounded-2xl bg-white dark:bg-[#121515] border border-slate-200 dark:border-[#1E2121] overflow-hidden shadow-[0_12px_36px_-20px_rgba(7,12,12,0.16)] dark:shadow-[0_18px_48px_-24px_rgba(0,0,0,0.85)]">
        <div className="grid grid-cols-1 lg:grid-cols-12 items-stretch border-b border-slate-200 dark:border-[#1E2121]">
          <div className="lg:col-span-7 px-6 sm:px-8 py-6 sm:py-8 flex flex-col justify-center min-w-0">
            <h2
              id="preview-heading"
              className="font-display text-xl sm:text-2xl font-semibold text-slate-900 dark:text-[#F2F5F5] tracking-tight"
            >
              {HOME_CONTENT.previewHeading}
            </h2>
            <p className="mt-2.5 text-sm sm:text-base text-slate-600 dark:text-[#A9B8B6] leading-relaxed max-w-2xl">
              {HOME_CONTENT.previewDisclaimer}
            </p>
          </div>
          <div className="lg:col-span-5 p-4 sm:p-5 lg:p-6 flex">
            <ThemedVisual
              src={privateVaultImg}
              alt="Frosted smoked-glass private workspace partitions illuminated in deep teal"
              aspectClass="aspect-[16/9] lg:aspect-auto w-full min-h-[180px]"
              className="rounded-xl"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-slate-200 dark:divide-[#1E2121]">
          {HOME_CONTENT.privatePillars.map((pillar) => (
            <div key={pillar.label} className="px-6 sm:px-8 py-6 min-w-0">
              <span className="font-mono tabular-nums text-xs font-medium text-[#0F766E] dark:text-[#2DD4BF]">
                {pillar.label}
              </span>
              <h3 className="mt-2 font-display text-base font-semibold text-slate-900 dark:text-[#F2F5F5]">
                {pillar.title}
              </h3>
              <p className="mt-1.5 text-sm text-slate-600 dark:text-[#A9B8B6] leading-relaxed">
                {pillar.description}
              </p>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
