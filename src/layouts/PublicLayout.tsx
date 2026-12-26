import React, { useState } from 'react';
import type { ThemePref, UserProfile } from '../shared/types.ts';
import { PublicNavbar } from '../components/public/PublicNavbar.tsx';
import { MobileMenu } from '../components/public/MobileMenu.tsx';
import { Footer } from '../components/public/Footer.tsx';

interface PublicLayoutProps {
  currentPath: string;
  theme: ThemePref;
  user?: UserProfile | null;
  onToggleTheme: () => void;
  onNavigate: (path: string) => void;
  children: React.ReactNode;
}

export function PublicLayout({
  currentPath,
  theme,
  user = null,
  onToggleTheme,
  onNavigate,
  children,
}: PublicLayoutProps) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  return (
    <div className="min-h-screen flex flex-col bg-[#F4F7F7] dark:bg-[#070C0C] text-[#0E1A19] dark:text-[#F2F5F5] overflow-x-clip">
      <a
        href="#public-main"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:start-3 focus:z-50 focus:px-4 focus:py-2 focus:rounded-lg focus:bg-[#0F766E] focus:text-white"
      >
        Skip to main content
      </a>

      <PublicNavbar
        currentPath={currentPath}
        theme={theme}
        user={user}
        onToggleTheme={onToggleTheme}
        onNavigate={onNavigate}
        onOpenMobileMenu={() => setMobileMenuOpen(true)}
      />

      <MobileMenu
        open={mobileMenuOpen}
        currentPath={currentPath}
        user={user}
        onClose={() => setMobileMenuOpen(false)}
        onNavigate={onNavigate}
      />

      <main id="public-main" className="flex-1">
        {children}
      </main>

      <Footer onNavigate={onNavigate} />
    </div>
  );
}
