import React from 'react';
import type { RoleSummaryItem } from '../../content/publicContent.ts';

interface RoleCardProps {
  role: RoleSummaryItem;
}

export function RoleCard({ role }: RoleCardProps) {
  return (
    <article className="h-full rounded-xl bg-white dark:bg-[#121515] border border-slate-200 dark:border-[#1E2121] p-6 flex flex-col">
      <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F5F5]">
        {role.title}
      </h3>
      <p className="mt-2 text-sm text-slate-600 dark:text-[#A9B8B6] leading-relaxed">
        {role.description}
      </p>
    </article>
  );
}
