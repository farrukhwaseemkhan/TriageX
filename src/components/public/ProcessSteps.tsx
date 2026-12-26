import React from 'react';
import type { ProcessStepItem } from '../../content/publicContent.ts';

interface ProcessStepsProps {
  steps: ProcessStepItem[];
  variant?: 'row' | 'list';
}

export function ProcessSteps({ steps, variant = 'row' }: ProcessStepsProps) {
  if (variant === 'list') {
    return (
      <ol className="divide-y divide-slate-200 dark:divide-[#1E2121] border-y border-slate-200 dark:border-[#1E2121]">
        {steps.map((step) => (
          <li
            key={step.number}
            className="py-7 sm:py-8 grid grid-cols-1 sm:grid-cols-12 gap-3 sm:gap-6 items-baseline"
          >
            <span className="sm:col-span-2 font-mono tabular-nums text-sm font-medium text-[#0F766E] dark:text-[#2DD4BF]">
              Step {step.number}
            </span>
            <h3 className="sm:col-span-3 font-display text-xl font-semibold text-slate-900 dark:text-[#F2F5F5]">
              {step.title}
            </h3>
            <p className="sm:col-span-7 text-sm sm:text-base text-slate-600 dark:text-[#A9B8B6] leading-relaxed">
              {step.description}
            </p>
          </li>
        ))}
      </ol>
    );
  }

  return (
    <ol className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-6 lg:gap-5">
      {steps.map((step) => (
        <li
          key={step.number}
          className="pt-4 border-t border-slate-200 dark:border-[#1E2121] flex flex-col"
        >
          <span className="font-mono tabular-nums text-xs font-medium text-[#0F766E] dark:text-[#2DD4BF]">
            {step.number}
          </span>
          <h3 className="mt-2 font-display text-base font-semibold text-slate-900 dark:text-[#F2F5F5]">
            {step.title}
          </h3>
          <p className="mt-1.5 text-sm text-slate-600 dark:text-[#A9B8B6] leading-relaxed">
            {step.description}
          </p>
        </li>
      ))}
    </ol>
  );
}
