import React, { createContext, useContext, useEffect, useState } from 'react';
import { LazyMotion, MotionConfig, domAnimation, m } from 'motion/react';

export type MotionLevel = 'full' | 'reduced' | 'calm';

interface MotionCtx {
  level: MotionLevel;
  setLevel: (next: MotionLevel) => void;
}

const MotionContext = createContext<MotionCtx>({ level: 'full', setLevel: () => {} });

export function useMotionLevel() {
  return useContext(MotionContext);
}

export function MotionProvider({ children }: { children: React.ReactNode }) {
  const [level, setLevelState] = useState<MotionLevel>(() => {
    try {
      const saved = localStorage.getItem('aegisdesk_motion');
      if (saved === 'full' || saved === 'reduced' || saved === 'calm') return saved;
      if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) return 'reduced';
    } catch {
      // ignore
    }
    return 'full';
  });

  useEffect(() => {
    document.documentElement.dataset.motion = level;
    try {
      localStorage.setItem('aegisdesk_motion', level);
    } catch {
      // ignore
    }
  }, [level]);

  return (
    <MotionContext.Provider value={{ level, setLevel: setLevelState }}>
      <LazyMotion features={domAnimation}>
        <MotionConfig reducedMotion={level === 'full' ? 'user' : 'always'}>
          {children}
        </MotionConfig>
      </LazyMotion>
    </MotionContext.Provider>
  );
}

export function FadeThrough({
  id,
  children,
}: {
  id: string;
  children: React.ReactNode;
}) {
  const { level } = useMotionLevel();
  const move = level === 'full' ? 6 : 0;
  return (
    <m.div
      key={id}
      initial={{ opacity: 0, y: move }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: level === 'calm' ? 0.12 : 0.22, ease: [0.16, 1, 0.3, 1] }}
    >
      {children}
    </m.div>
  );
}

export function CountUp({ value, suffix = '' }: { value: number; suffix?: string }) {
  const { level } = useMotionLevel();
  const [shown, setShown] = useState(level === 'full' ? 0 : value);

  useEffect(() => {
    if (level !== 'full') {
      setShown(value);
      return;
    }
    const start = performance.now();
    const duration = 380;
    let raf = 0;
    const tick = (now: number) => {
      const p = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - p, 3);
      setShown(Math.round(value * eased));
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [value, level]);

  return (
    <span className="tabular-nums">
      {shown}
      {suffix}
    </span>
  );
}
