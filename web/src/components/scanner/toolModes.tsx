import { useEffect, useRef, useState } from 'react';
import {
  ChevronDown,
  Compass,
  EyeOff,
  FileSearch,
  HardDrive,
  HeartPulse,
  Network,
  Send,
  ShieldCheck,
  Split,
  Waypoints,
  type LucideIcon,
} from 'lucide-react';
import type { DiagnosticFocus } from '../../types/diagnostics';

export type ToolModeId = 'search' | 'research' | DiagnosticFocus;

export interface ToolModeConfig {
  id: ToolModeId;
  label: string;
  activeLabel: string;
  href: string;
  icon: LucideIcon;
  placeholder: string;
}

export const TOOL_MODES: readonly ToolModeConfig[] = [
  {
    id: 'search',
    label: 'Availability',
    activeLabel: 'Availability',
    href: '/',
    icon: Compass,
    placeholder: 'Type a domain or brand idea...',
  },
  {
    id: 'research',
    label: 'History',
    activeLabel: 'History',
    href: '/domain-research',
    icon: FileSearch,
    placeholder: 'Enter a domain name',
  },
  {
    id: 'overview',
    label: 'Health',
    activeLabel: 'Health Check',
    href: '/domain-health-checker',
    icon: HeartPulse,
    placeholder: 'Enter a domain name',
  },
  {
    id: 'dns',
    label: 'DNS',
    activeLabel: 'DNS & MX',
    href: '/bulk-dns-checker',
    icon: Network,
    placeholder: 'Enter a domain for DNS & MX lookup',
  },
  {
    id: 'ssl',
    label: 'SSL',
    activeLabel: 'SSL Certs',
    href: '/bulk-ssl-checker',
    icon: ShieldCheck,
    placeholder: 'Enter a domain for SSL check',
  },
  {
    id: 'email',
    label: 'Email',
    activeLabel: 'SPF & DMARC',
    href: '/bulk-spf-dmarc-checker',
    icon: Send,
    placeholder: 'Enter a domain for SPF & DMARC check',
  },
  {
    id: 'rdns',
    label: 'rDNS',
    activeLabel: 'Reverse DNS',
    href: '/reverse-dns-lookup',
    icon: Waypoints,
    placeholder: 'Enter a domain or mail host',
  },
  {
    id: 'redirect',
    label: 'Redirects',
    activeLabel: 'Redirects',
    href: '/domain-redirect-checker',
    icon: Split,
    placeholder: 'Enter a domain to trace redirects',
  },
] as const;

export function getToolModeConfig(mode: ToolModeId): ToolModeConfig {
  return TOOL_MODES.find((m) => m.id === mode) ?? TOOL_MODES[0]!;
}

export function buildToolHref(target: ToolModeId, currentDomain?: string): string {
  const mode = getToolModeConfig(target);
  const clean = (currentDomain ?? '').trim();
  if (!clean) return mode.href;
  if (target === 'search') {
    return `/?query=${encodeURIComponent(clean)}`;
  }
  if (target === 'research') {
    return `/domain-research?domain=${encodeURIComponent(clean)}`;
  }
  if (clean.includes('.')) {
    return `${mode.href}?domain=${encodeURIComponent(clean)}`;
  }
  return mode.href;
}

/**
 * Top-mounted Neo-Brutalist folder tabs on desktop (`md+`),
 * collapsing into a single-row dropdown switcher on mobile.
 */
export function ToolModePills({
  activeMode,
  currentDomain,
}: {
  activeMode: ToolModeId;
  currentDomain?: string;
}) {
  const [open, setOpen] = useState(false);
  const mobileRef = useRef<HTMLDivElement | null>(null);
  const active = getToolModeConfig(activeMode);
  const ActiveIcon = active.icon;

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: MouseEvent | TouchEvent) => {
      if (mobileRef.current && !mobileRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('pointerdown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('pointerdown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [open]);

  return (
    <>
      {/* Mobile single-row tool switcher + 2-column dropdown */}
      <div
        ref={mobileRef}
        className="relative md:hidden"
        role="navigation"
        aria-label="Diagnostic tools"
      >
        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          aria-expanded={open}
          aria-haspopup="true"
          aria-label={`Active tool: ${active.label}. Switch tool`}
          className="relative z-10 -mb-[2px] flex h-10 w-full cursor-pointer items-center justify-between border-2 border-b-0 border-[#111111] bg-[#F7F6F2] pr-3 text-left dark:border-[#353530] dark:bg-[#141412]"
        >
          <span className="inline-flex h-full items-center gap-1.5 border-r-2 border-[#111111] bg-[#B7F52A] px-3 font-mono text-xs font-bold text-[#111111] dark:border-[#B7F52A]">
            <ActiveIcon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>{active.label}</span>
          </span>
          <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-semibold text-[#52524E] dark:text-[#9B9A92]">
            <span>Switch tool</span>
            <ChevronDown
              className={`h-3.5 w-3.5 shrink-0 transition-transform duration-150 ${open ? 'rotate-180' : ''}`}
              aria-hidden="true"
            />
          </span>
        </button>

        {open && (
          <div className="absolute left-0 right-0 top-full z-30 mt-1 border-2 border-[#111111] bg-white p-2 shadow-[4px_4px_0px_#111111] dark:border-[#353530] dark:bg-[#1A1A18] dark:shadow-[4px_4px_0px_#000000]">
            <div className="grid grid-cols-2 gap-1.5">
              {TOOL_MODES.map((mode) => {
                const Icon = mode.icon;
                const isActive = mode.id === activeMode;
                if (isActive) {
                  return (
                    <span
                      key={mode.id}
                      aria-current="page"
                      className="inline-flex h-10 items-center gap-2 border-2 border-[#111111] bg-[#B7F52A] px-3 font-mono text-xs font-bold text-[#111111] dark:border-[#B7F52A]"
                    >
                      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <span className="truncate">{mode.label}</span>
                    </span>
                  );
                }
                return (
                  <a
                    key={mode.id}
                    href={buildToolHref(mode.id, currentDomain)}
                    onClick={() => setOpen(false)}
                    className="inline-flex h-10 items-center gap-2 border-2 border-[#111111]/20 bg-[#F7F6F2] px-3 font-mono text-xs font-medium text-[#111111] transition-colors hover:border-[#111111] hover:bg-white dark:border-[#353530] dark:bg-[#232320] dark:text-[#E5E4DE] dark:hover:border-[#B7F52A] dark:hover:text-[#F5F4EF]"
                  >
                    <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span className="truncate">{mode.label}</span>
                  </a>
                );
              })}
            </div>
          </div>
        )}
      </div>

      {/* Desktop single-row top-mounted folder tabs */}
      <div
        className="hidden items-end gap-1 md:flex"
        role="navigation"
        aria-label="Diagnostic tools"
      >
        {TOOL_MODES.map((mode) => {
          const Icon = mode.icon;
          const isActive = mode.id === activeMode;
          if (isActive) {
            return (
              <span
                key={mode.id}
                aria-current="page"
                className="relative z-10 -mb-[2px] inline-flex h-9 shrink-0 items-center gap-1.5 border-2 border-b-0 border-[#111111] bg-[#B7F52A] px-3 font-mono text-xs font-bold text-[#111111] dark:border-[#B7F52A]"
              >
                <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>{mode.label}</span>
              </span>
            );
          }
          return (
            <a
              key={mode.id}
              href={buildToolHref(mode.id, currentDomain)}
              className="inline-flex h-8 shrink-0 items-center gap-1.5 border-2 border-b-0 border-[#111111]/20 bg-[#F7F6F2] px-2.5 font-mono text-xs font-medium text-[#2A2A28] transition-colors hover:border-[#111111] hover:bg-white hover:text-[#111111] dark:border-[#353530] dark:bg-[#141412] dark:text-[#9B9A92] dark:hover:border-[#B7F52A] dark:hover:bg-[#1A1A18] dark:hover:text-[#F5F4EF]"
            >
              <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>{mode.label}</span>
            </a>
          );
        })}
      </div>
    </>
  );
}

/**
 * Ultra-thin 3-item privacy strip rendered directly under idle search boxes.
 */
export function SearchPrivacyStrip() {
  return (
    <div className="mt-3 flex flex-wrap items-center justify-center gap-x-4 gap-y-1 font-mono text-[11px] font-normal text-[#52524E] dark:text-[#9B9A92]">
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
        <EyeOff className="h-3 w-3 shrink-0 opacity-80" strokeWidth={1.75} aria-hidden="true" />
        <span>Not logged</span>
      </span>
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
        <ShieldCheck className="h-3 w-3 shrink-0 opacity-80" strokeWidth={1.75} aria-hidden="true" />
        <span>No registrar tracking</span>
      </span>
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
        <HardDrive className="h-3 w-3 shrink-0 opacity-80" strokeWidth={1.75} aria-hidden="true" />
        <span>Local-only saves</span>
      </span>
    </div>
  );
}

/**
 * Framed Neo-Brutalist Hardware Rail rendered in active results views.
 */
export function ToolModeStrip({
  activeMode,
  currentDomain,
}: {
  activeMode: ToolModeId;
  currentDomain?: string;
}) {
  return (
    <nav
      aria-label="Diagnostic tools"
      className="flex items-center gap-1 overflow-x-auto border-2 border-[#111111] bg-[#F7F6F2] p-1 dark:border-[#353530] dark:bg-[#141412]"
    >
      {TOOL_MODES.map((mode) => {
        const Icon = mode.icon;
        const isActive = mode.id === activeMode;
        if (isActive) {
          return (
            <span
              key={mode.id}
              aria-current="page"
              className="inline-flex shrink-0 items-center gap-1.5 bg-[#111111] px-3 py-1.5 font-mono text-xs font-bold text-[#B7F52A] dark:bg-[#B7F52A] dark:text-[#111111]"
            >
              <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>{mode.activeLabel}</span>
            </span>
          );
        }
        return (
          <a
            key={mode.id}
            href={buildToolHref(mode.id, currentDomain)}
            className="inline-flex shrink-0 items-center gap-1.5 px-3 py-1.5 font-mono text-xs font-medium text-[#2A2A28] transition-colors hover:bg-white hover:text-[#111111] dark:text-[#9B9A92] dark:hover:bg-[#232320] dark:hover:text-[#F5F4EF]"
          >
            <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>{mode.activeLabel}</span>
          </a>
        );
      })}
    </nav>
  );
}
