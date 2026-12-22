import {
  Compass,
  FileSearch,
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
    label: 'Research',
    activeLabel: 'Research',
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
 * Top-mounted Neo-Brutalist folder tabs rendered ABOVE the idle input bar.
 */
export function ToolModePills({
  activeMode,
  currentDomain,
}: {
  activeMode: ToolModeId;
  currentDomain?: string;
}) {
  return (
    <div
      className="flex flex-wrap items-end gap-1"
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
