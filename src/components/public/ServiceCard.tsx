import React from 'react';
import type { ServiceItem } from '../../content/publicContent.ts';

interface ServiceCardProps {
  item: ServiceItem;
  index?: number;
}

export function ServiceCard({ item, index }: ServiceCardProps) {
  const num = index !== undefined ? String(index + 1).padStart(2, '0') : null;

  return (
    <article className="h-full rounded-xl bg-white dark:bg-[#121515] border border-slate-200 dark:border-[#1E2121] p-6 flex flex-col">
      {num && (
        <span className="font-mono tabular-nums text-xs text-[#0F766E] dark:text-[#2DD4BF] mb-3">
          {num}
        </span>
      )}
      <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-[#F2F5F5]">
        {item.title}
      </h3>
      <p className="mt-2 text-sm text-slate-600 dark:text-[#A9B8B6] leading-relaxed">
        {item.description}
      </p>
    </article>
  );
}
