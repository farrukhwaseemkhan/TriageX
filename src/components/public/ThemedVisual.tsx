import React, { useState } from 'react';
import { ShieldCheck } from 'lucide-react';

interface ThemedVisualProps {
  src: string;
  alt: string;
  aspectClass?: string;
  className?: string;
  imgClassName?: string;
  priority?: boolean;
}

export function ThemedVisual({
  src,
  alt,
  aspectClass = 'aspect-[16/9]',
  className = '',
  imgClassName = '',
  priority = false,
}: ThemedVisualProps) {
  const [failed, setFailed] = useState(false);

  return (
    <div
      className={`relative overflow-hidden rounded-2xl border border-slate-200 dark:border-[#1E2121] bg-gradient-to-br from-[#E2ECEB] via-[#F4F7F7] to-[#CCFBF1]/60 dark:from-[#0D1A19] dark:via-[#121515] dark:to-[#070C0C] ${aspectClass} ${className}`}
    >
      {failed ? (
        <div
          className="absolute inset-0 flex flex-col items-center justify-center gap-3 p-6 text-center text-[#0F766E] dark:text-[#2DD4BF]"
          role="img"
          aria-label={alt}
        >
          <ShieldCheck className="w-10 h-10 opacity-80" aria-hidden="true" />
          <span className="max-w-xs text-xs font-medium text-slate-600 dark:text-[#A9B8B6]">{alt}</span>
        </div>
      ) : (
        <img
          src={src}
          alt={alt}
          loading={priority ? 'eager' : 'lazy'}
          decoding="async"
          referrerPolicy="no-referrer"
          onError={() => setFailed(true)}
          className={`w-full h-full object-cover object-center transition-transform duration-500 ease-out hover:scale-[1.02] ${imgClassName}`}
        />
      )}
    </div>
  );
}
