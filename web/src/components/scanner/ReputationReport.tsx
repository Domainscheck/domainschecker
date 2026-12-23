import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  ExternalLink,
  History,
} from 'lucide-react';
import type { PreBuyAuditBundle, SafetySummary } from '../../types/availability';
import { ProviderLogo, ProviderLogoBadge, type ProviderId } from './ProviderLogos';

export type BuyerCheckStatus = 'clean' | 'flagged' | 'review' | 'timeout';

interface BuyerCheckItem {
  id: string;
  providerId: ProviderId;
  providerName: string;
  status: BuyerCheckStatus;
  badgeLabel: string;
  explanation: string;
  linkHref?: string;
  linkLabel?: string;
}

export interface ReputationReportProps {
  domain: string;
  bundle: PreBuyAuditBundle;
  safetyFallback?: SafetySummary;
  googleSearchUrl?: string;
  onRecheck?: () => void;
  rechecking?: boolean;
}

const THREAT_TEXT_MAP = new Map<string, string>([
  ['MALWARE', 'malware'],
  ['SOCIAL_ENGINEERING', 'phishing'],
  ['UNWANTED_SOFTWARE', 'unwanted software'],
  ['SOCIAL_ENGINEERING_EXTENDED_COVERAGE', 'phishing'],
]);

function formatThreatList(threats: readonly string[]): string {
  const unique: string[] = [];
  for (const t of threats) {
    const label = THREAT_TEXT_MAP.get(t) ?? t.toLowerCase().replace(/_/g, ' ');
    if (!unique.includes(label)) unique.push(label);
  }
  if (unique.length === 0) return 'unsafe content';
  if (unique.length === 1) return unique[0]!;
  if (unique.length === 2) return `${unique[0]} and ${unique[1]}`;
  return `${unique.slice(0, -1).join(', ')}, and ${unique[unique.length - 1]}`;
}

function formatYearSpan(firstYear: number | null, lastYear: number | null): string {
  if (firstYear !== null && lastYear !== null) {
    return firstYear === lastYear ? `in ${firstYear}` : `from ${firstYear} to ${lastYear}`;
  }
  if (firstYear !== null) return `from ${firstYear}`;
  if (lastYear !== null) return `up to ${lastYear}`;
  return 'in past records';
}

function statusPillClasses(status: BuyerCheckStatus): string {
  if (status === 'clean') return 'status-PASS border-solid';
  if (status === 'flagged') return 'status-FAIL border-solid';
  if (status === 'review') return 'status-WARN border-solid';
  return 'status-UNAVAILABLE border-dashed border-[#111111]/35 dark:border-[#5C5C54]';
}

function StatusIcon({ status }: { status: BuyerCheckStatus }) {
  if (status === 'clean') return <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />;
  if (status === 'flagged') return <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />;
  if (status === 'review') return <History className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />;
  return <Clock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />;
}

function CheckRow({ item }: { item: BuyerCheckItem }) {
  return (
    <li
      className={`flex flex-col gap-2.5 px-4 py-3 sm:flex-row sm:items-start sm:justify-between ${
        item.status === 'flagged'
          ? 'bg-[#FF4D4D]/8 dark:bg-[#DC2626]/12'
          : item.status === 'timeout'
            ? 'bg-[#F7F6F2]/60 dark:bg-[#1E1E1B]'
            : 'bg-white dark:bg-[#1A1A18]'
      }`}
    >
      <div className="flex min-w-0 items-start gap-3">
        <ProviderLogoBadge provider={item.providerId} label={item.providerName} />
        <div className="min-w-0 space-y-0.5">
          <div className="font-display text-sm font-bold leading-snug text-[#111111] dark:text-[#F5F4EF]">
            {item.providerName}
          </div>
          <p className="text-xs leading-relaxed text-[#2A2A28] dark:text-[#D6D5CE]">
            {item.explanation}
          </p>
          {item.linkHref && item.linkLabel && (
            <a
              href={item.linkHref}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 pt-0.5 font-mono text-[11px] font-semibold text-[#111111] underline underline-offset-2 hover:text-[#2A7A00] dark:text-[#B7F52A]"
            >
              <span>{item.linkLabel}</span>
              <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
            </a>
          )}
        </div>
      </div>

      <span
        className={`inline-flex h-7 shrink-0 self-start items-center gap-1.5 border-2 px-2.5 font-mono text-[11px] font-bold whitespace-nowrap ${statusPillClasses(
          item.status
        )}`}
      >
        <StatusIcon status={item.status} />
        <span>{item.badgeLabel}</span>
      </span>
    </li>
  );
}

const FEED_DEFS: ReadonlyArray<{
  key: 'URLhaus' | 'OpenPhish' | 'Phishing Army';
  providerId: ProviderId;
  providerName: string;
  flaggedText: string;
  cleanText: string;
}> = [
  {
    key: 'URLhaus',
    providerId: 'urlhaus',
    providerName: 'URLhaus (abuse.ch)',
    flaggedText: 'Listed on URLhaus as a malware distribution domain.',
    cleanText: 'Not listed on the URLhaus malware blocklist.',
  },
  {
    key: 'OpenPhish',
    providerId: 'openphish',
    providerName: 'OpenPhish',
    flaggedText: 'Listed on OpenPhish as an active phishing domain.',
    cleanText: 'Not listed on the OpenPhish phishing list.',
  },
  {
    key: 'Phishing Army',
    providerId: 'phishing_army',
    providerName: 'Phishing Army',
    flaggedText: 'Listed on the Phishing Army blocklist.',
    cleanText: 'Not listed on the Phishing Army blocklist.',
  },
];

export default function ReputationReport({
  domain,
  bundle,
  safetyFallback,
  googleSearchUrl,
  onRecheck,
  rechecking = false,
}: ReputationReportProps) {
  const sb = bundle.safeBrowsing;
  const df = bundle.dnsThreatFilters;
  const safety = bundle.safety ?? safetyFallback;
  const hist = bundle.history;
  const ct = bundle.certHistory;

  const googleIndexUrl =
    googleSearchUrl ?? `https://www.google.com/search?q=site:${encodeURIComponent(domain)}`;
  const virusTotalUrl =
    bundle.virusTotalUrl ??
    `https://www.virustotal.com/gui/domain/${encodeURIComponent(domain)}`;
  const checkedTimeLabel = bundle.checkedAt
    ? new Date(bundle.checkedAt).toLocaleTimeString('en-US', {
        hour: '2-digit',
        minute: '2-digit',
      })
    : null;

  const cf = df.providers.find((p) => p.provider.includes('Cloudflare'));
  const ag = df.providers.find((p) => p.provider.includes('AdGuard'));
  const q9 = df.providers.find((p) => p.provider.includes('Quad9'));

  // Section A: Active Blacklists & Abuse Warnings
  const blacklistItems: BuyerCheckItem[] = [];

  // 1. Google Safe Browsing: only include in Section A when API is actually configured.
  // When provider === 'none', it stays cleanly accessible in the bottom Direct checks bar.
  const googleConfigured = !(sb.status === 'unavailable' && sb.provider === 'none');
  if (googleConfigured) {
    if (sb.status === 'flagged') {
      blacklistItems.push({
        id: 'google',
        providerId: 'google',
        providerName: 'Google Safe Browsing',
        status: 'flagged',
        badgeLabel: 'Flagged',
        explanation: `Flagged for ${formatThreatList(sb.threats)}. Browsers like Chrome and Safari will warn visitors away.`,
        linkHref: sb.transparencyReportUrl,
        linkLabel: 'View Google report',
      });
    } else if (sb.status === 'clean') {
      blacklistItems.push({
        id: 'google',
        providerId: 'google',
        providerName: 'Google Safe Browsing',
        status: 'clean',
        badgeLabel: 'Clean',
        explanation: 'Not flagged for malware or phishing.',
        linkHref: sb.transparencyReportUrl,
        linkLabel: 'View Google report',
      });
    } else {
      blacklistItems.push({
        id: 'google',
        providerId: 'google',
        providerName: 'Google Safe Browsing',
        status: 'timeout',
        badgeLabel: 'No response',
        explanation:
          'Google Safe Browsing was slow to respond. Open the official report directly.',
        linkHref: sb.transparencyReportUrl,
        linkLabel: 'Open Google report',
      });
    }
  }

  // 2. Cloudflare Security DNS
  if (cf?.status === 'blocked') {
    blacklistItems.push({
      id: 'cloudflare',
      providerId: 'cloudflare',
      providerName: 'Cloudflare Security',
      status: 'flagged',
      badgeLabel: 'Flagged',
      explanation: "Blocked by Cloudflare's security filter for malware or phishing.",
    });
  } else if (cf?.status === 'clean') {
    blacklistItems.push({
      id: 'cloudflare',
      providerId: 'cloudflare',
      providerName: 'Cloudflare Security',
      status: 'clean',
      badgeLabel: 'Clean',
      explanation: "Not blocked for malware or phishing on Cloudflare's security filter.",
    });
  } else {
    blacklistItems.push({
      id: 'cloudflare',
      providerId: 'cloudflare',
      providerName: 'Cloudflare Security',
      status: 'timeout',
      badgeLabel: 'No response',
      explanation: 'Cloudflare did not respond in time.',
    });
  }

  // 3. AdGuard Security DNS
  if (ag?.status === 'blocked') {
    blacklistItems.push({
      id: 'adguard',
      providerId: 'adguard',
      providerName: 'AdGuard DNS',
      status: 'flagged',
      badgeLabel: 'Flagged',
      explanation: "Blocked by AdGuard's security filter for malware or phishing.",
    });
  } else if (ag?.status === 'clean') {
    blacklistItems.push({
      id: 'adguard',
      providerId: 'adguard',
      providerName: 'AdGuard DNS',
      status: 'clean',
      badgeLabel: 'Clean',
      explanation: "Not blocked by AdGuard's security filter.",
    });
  } else {
    blacklistItems.push({
      id: 'adguard',
      providerId: 'adguard',
      providerName: 'AdGuard DNS',
      status: 'timeout',
      badgeLabel: 'No response',
      explanation: 'AdGuard did not respond in time.',
    });
  }

  // 4. Quad9: omit when not_applicable (domain has no active A record yet; nothing failed)
  if (q9 && q9.status !== 'not_applicable') {
    if (q9.status === 'blocked') {
      blacklistItems.push({
        id: 'quad9',
        providerId: 'quad9',
        providerName: 'Quad9',
        status: 'flagged',
        badgeLabel: 'Flagged',
        explanation: 'Blocked by Quad9 for known security threats.',
      });
    } else if (q9.status === 'clean') {
      blacklistItems.push({
        id: 'quad9',
        providerId: 'quad9',
        providerName: 'Quad9',
        status: 'clean',
        badgeLabel: 'Clean',
        explanation: "Not blocked on Quad9's threat filter.",
      });
    } else {
      blacklistItems.push({
        id: 'quad9',
        providerId: 'quad9',
        providerName: 'Quad9',
        status: 'timeout',
        badgeLabel: 'No response',
        explanation: 'Quad9 did not respond in time.',
      });
    }
  }

  // 5. Public threat feeds: only show feeds that actually loaded or matched.
  // If zero feeds loaded at all, show one calm summary row instead of 3 duplicate error rows.
  let activeFeedRowsAdded = 0;
  for (const feed of FEED_DEFS) {
    const isHit = safety?.sources.includes(feed.key) ?? false;
    const isChecked = safety?.feedsChecked?.includes(feed.key) ?? false;
    const legacyClean = !safety?.feedsChecked && safety?.status === 'clean';
    if (isHit) {
      activeFeedRowsAdded++;
      blacklistItems.push({
        id: feed.providerId,
        providerId: feed.providerId,
        providerName: feed.providerName,
        status: 'flagged',
        badgeLabel: 'Flagged',
        explanation: feed.flaggedText,
      });
    } else if (isChecked || legacyClean) {
      activeFeedRowsAdded++;
      blacklistItems.push({
        id: feed.providerId,
        providerId: feed.providerId,
        providerName: feed.providerName,
        status: 'clean',
        badgeLabel: 'Clean',
        explanation: feed.cleanText,
      });
    }
  }

  if (activeFeedRowsAdded === 0) {
    blacklistItems.push({
      id: 'public_feeds',
      providerId: 'phishing_army',
      providerName: 'Public malware & phishing lists',
      status: 'timeout',
      badgeLabel: 'No response',
      explanation: 'Public threat lists are still refreshing. Click Re-check in a moment.',
    });
  }

  // Section B: Past Website & Abuse History (2 providers)
  const waybackSpan = formatYearSpan(hist.firstYear, hist.lastYear);
  const waybackItem: BuyerCheckItem =
    hist.status === 'unavailable'
      ? {
          id: 'wayback',
          providerId: 'wayback',
          providerName: 'Wayback Machine (Internet Archive)',
          status: 'timeout',
          badgeLabel: 'No response',
          explanation:
            'Wayback Machine was slow to respond. Open it directly to view past snapshots.',
          linkHref: hist.waybackUrl,
          linkLabel: 'View Wayback snapshots',
        }
      : (hist.suspiciousPathCount ?? 0) >= 1
        ? {
            id: 'wayback',
            providerId: 'wayback',
            providerName: 'Wayback Machine (Internet Archive)',
            status: 'flagged',
            badgeLabel: 'Spam signals',
            explanation: `Archived pages (${waybackSpan}) include ${hist.suspiciousPathCount} old ${
              hist.suspiciousPathCount === 1 ? 'URL' : 'URLs'
            } matching common spam topics such as casino, pharmacy, adult, or doorway pages. Inspect old snapshots before buying.`,
            linkHref: hist.waybackUrl,
            linkLabel: 'View Wayback snapshots',
          }
        : hist.status === 'found' && (hist.redirectRatio ?? 0) >= 0.65
          ? {
              id: 'wayback',
              providerId: 'wayback',
              providerName: 'Wayback Machine (Internet Archive)',
              status: 'review',
              badgeLabel: 'Mostly redirects',
              explanation: `Most archived captures (${waybackSpan}) redirected visitors elsewhere. Open a few snapshots to see where this domain pointed.`,
              linkHref: hist.waybackUrl,
              linkLabel: 'View Wayback snapshots',
            }
          : hist.status === 'found'
            ? {
                id: 'wayback',
                providerId: 'wayback',
                providerName: 'Wayback Machine (Internet Archive)',
                status: 'review',
                badgeLabel: 'Past site found',
                explanation: `A website was archived here (${waybackSpan}). Open a few old snapshots to confirm it was not used for spam.`,
                linkHref: hist.waybackUrl,
                linkLabel: 'View Wayback snapshots',
              }
            : {
                id: 'wayback',
                providerId: 'wayback',
                providerName: 'Wayback Machine (Internet Archive)',
                status: 'clean',
                badgeLabel: 'No archived site',
                explanation:
                  'No archived pages were found. A good sign, though previous owners can block archiving.',
                linkHref: hist.waybackUrl,
                linkLabel: 'View Wayback snapshots',
              };

  const certSpan = formatYearSpan(ct.firstYear, ct.lastYear);
  const certItem: BuyerCheckItem =
    ct.status === 'unavailable'
      ? {
          id: 'cert_transparency',
          providerId: 'cert_transparency',
          providerName: 'Past HTTPS Records (Certificate Transparency)',
          status: 'timeout',
          badgeLabel: 'No response',
          explanation:
            'Public certificate records were slow to respond. Open directly to view.',
          linkHref: ct.crtShUrl,
          linkLabel: 'View certificate records',
        }
      : ct.status === 'found' && ct.hasSubdomainBurst
        ? {
            id: 'cert_transparency',
            providerId: 'cert_transparency',
            providerName: 'Past HTTPS Records (Certificate Transparency)',
            status: 'flagged',
            badgeLabel: 'Subdomain burst',
            explanation: `Security records show ${ct.totalCerts} past certificates across ${ct.uniqueSubdomainCount} different subdomains (${certSpan}). Large subdomain bursts can indicate past spam or abuse.`,
            linkHref: ct.crtShUrl,
            linkLabel: 'View certificate records',
          }
        : ct.status === 'found'
          ? {
              id: 'cert_transparency',
              providerId: 'cert_transparency',
              providerName: 'Past HTTPS Records (Certificate Transparency)',
              status: 'review',
              badgeLabel: 'Past use found',
              explanation: `HTTPS security certificates were issued (${certSpan}), confirming this domain hosted a site or service before.`,
              linkHref: ct.crtShUrl,
              linkLabel: 'View certificate records',
            }
          : {
              id: 'cert_transparency',
              providerId: 'cert_transparency',
              providerName: 'Past HTTPS Records (Certificate Transparency)',
              status: 'clean',
              badgeLabel: 'No past records',
              explanation:
                'No previous HTTPS security certificates were found, which suggests this domain likely has not hosted a modern site.',
              linkHref: ct.crtShUrl,
              linkLabel: 'View certificate records',
            };

  const historyItems: BuyerCheckItem[] = [waybackItem, certItem];
  const allItems = [...blacklistItems, ...historyItems];

  const cleanCount = allItems.filter((i) => i.status === 'clean').length;
  const flaggedCount = allItems.filter((i) => i.status === 'flagged').length;
  const reviewCount = allItems.filter((i) => i.status === 'review').length;
  const timeoutCount = allItems.filter((i) => i.status === 'timeout').length;

  let overallTone: 'flagged' | 'review' | 'incomplete' | 'clean';
  let overallBadge: string;
  let overallHeadline: string;
  if (flaggedCount > 0 || bundle.verdict.level === 'high_risk') {
    overallTone = 'flagged';
    overallBadge = 'RED FLAGS FOUND';
    overallHeadline = 'Red flags found. We recommend avoiding this domain.';
  } else if (reviewCount > 0 || bundle.verdict.level === 'review') {
    overallTone = 'review';
    overallBadge = 'REVIEW HISTORY';
    overallHeadline = 'No active blacklists, but this domain was used before.';
  } else if (cleanCount === 0 || bundle.verdict.level === 'incomplete') {
    overallTone = 'incomplete';
    overallBadge = 'SLOW RESPONSE';
    overallHeadline = 'External sources did not respond in time.';
  } else {
    overallTone = 'clean';
    overallBadge = 'LOOKS CLEAN';
    overallHeadline = 'No blacklists, spam warnings, or past abuse found.';
  }

  const accentBorderClass =
    overallTone === 'flagged'
      ? 'border-l-[#C81E1E] dark:border-l-[#DC2626]'
      : overallTone === 'review'
        ? 'border-l-[#C98A00] dark:border-l-[#F5C423]'
        : overallTone === 'incomplete'
          ? 'border-l-[#52524E] dark:border-l-[#6B6A62]'
          : 'border-l-[#2A7A00] dark:border-l-[#B7F52A]';

  const overallBadgeClasses =
    overallTone === 'flagged'
      ? 'status-FAIL'
      : overallTone === 'review'
        ? 'status-WARN'
        : overallTone === 'incomplete'
          ? 'status-UNAVAILABLE'
          : 'status-PASS';

  const metaParts: string[] = [];
  if (cleanCount > 0) metaParts.push(`${cleanCount} clean`);
  if (flaggedCount > 0) metaParts.push(`${flaggedCount} flagged`);
  if (reviewCount > 0) metaParts.push(`${reviewCount} past history`);
  if (overallTone === 'incomplete' && timeoutCount > 0) {
    metaParts.push(`${timeoutCount} no response`);
  }
  if (checkedTimeLabel) metaParts.push(checkedTimeLabel);

  return (
    <div
      className="mt-5 space-y-4 border-t-2 border-[#111111]/15 pt-5 dark:border-[#353530]"
      aria-label={`History and reputation report for ${domain}`}
    >
      {/* Top Verdict Summary Card */}
      <div
        className={`border-2 border-[#111111] border-l-[6px] bg-[#F7F6F2] p-4 sm:p-5 dark:border-[#353530] dark:bg-[#141412] ${accentBorderClass}`}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className={`brutal-badge ${overallBadgeClasses}`}>{overallBadge}</span>
          {metaParts.length > 0 && (
            <span className="font-mono text-[11px] font-medium text-[#52524E] tabular-nums dark:text-[#9B9A92]">
              {metaParts.join(' · ')}
            </span>
          )}
        </div>

        <p className="mt-3 font-display text-lg font-bold leading-snug text-[#111111] dark:text-[#F5F4EF]">
          {overallHeadline}
        </p>

        {overallTone === 'review' && (
          <p className="mt-1 text-xs leading-relaxed text-[#2A2A28] dark:text-[#D6D5CE]">
            Open the archived snapshots below to check what was previously hosted here.
          </p>
        )}

        {overallTone === 'incomplete' && timeoutCount > 0 && (
          <p className="mt-1 text-xs leading-relaxed text-[#52524E] dark:text-[#9B9A92]">
            {timeoutCount} external {timeoutCount === 1 ? 'source' : 'sources'} did not respond in time.
            {onRecheck && (
              <>
                {' '}
                <button
                  type="button"
                  disabled={rechecking}
                  onClick={onRecheck}
                  className="cursor-pointer font-semibold text-[#111111] underline underline-offset-2 hover:text-[#2A7A00] disabled:opacity-55 dark:text-[#B7F52A] dark:hover:text-white"
                >
                  {rechecking ? 'Retrying...' : 'Try again'}
                </button>
              </>
            )}
          </p>
        )}
      </div>

      {/* Section A: Blacklists & Abuse Warnings */}
      <section className="overflow-hidden border-2 border-[#111111] bg-white dark:border-[#353530] dark:bg-[#1A1A18]">
        <div className="border-b-2 border-[#111111] bg-[#F7F6F2] px-4 py-3 dark:border-[#353530] dark:bg-[#232320]">
          <h3 className="font-display text-sm font-bold text-[#111111] dark:text-[#F5F4EF]">
            Blacklists &amp; Abuse Warnings
          </h3>
          <p className="mt-0.5 text-xs text-[#52524E] dark:text-[#9B9A92]">
            Checks for active malware, phishing, and security blocklists.
          </p>
        </div>
        <ul className="divide-y divide-[#111111]/12 dark:divide-white/10">
          {blacklistItems.map((item) => (
            <CheckRow key={item.id} item={item} />
          ))}
        </ul>
      </section>

      {/* Section B: Past Website & Abuse History */}
      <section className="overflow-hidden border-2 border-[#111111] bg-white dark:border-[#353530] dark:bg-[#1A1A18]">
        <div className="border-b-2 border-[#111111] bg-[#F7F6F2] px-4 py-3 dark:border-[#353530] dark:bg-[#232320]">
          <h3 className="font-display text-sm font-bold text-[#111111] dark:text-[#F5F4EF]">
            Past Website &amp; Abuse History
          </h3>
          <p className="mt-0.5 text-xs text-[#52524E] dark:text-[#9B9A92]">
            Checks whether this domain hosted a site before or shows signs of past spam.
          </p>
        </div>
        <ul className="divide-y divide-[#111111]/12 dark:divide-white/10">
          {historyItems.map((item) => (
            <CheckRow key={item.id} item={item} />
          ))}
        </ul>
      </section>

      {/* Bottom Direct Checks & Limits Strip */}
      <div className="flex flex-col gap-3 border-2 border-dashed border-[#111111]/30 bg-[#F7F6F2] p-4 dark:border-[#4A4A43] dark:bg-[#141412]">
        <p className="text-xs leading-relaxed text-[#2A2A28] dark:text-[#D6D5CE]">
          <strong className="font-semibold text-[#111111] dark:text-[#F5F4EF]">
            Direct checks &amp; limits:
          </strong>{' '}
          no public tool can see private Google Search Console manual penalties or past ranking drops.
        </p>
        <div className="flex flex-wrap items-center gap-2">
          <a
            href={sb.transparencyReportUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex h-9 items-center gap-2 border-2 border-[#111111] bg-white px-3 font-mono text-xs font-semibold text-[#111111] transition-colors hover:bg-[#B7F52A] dark:border-[#353530] dark:bg-[#1A1A18] dark:text-[#F5F4EF] dark:hover:border-[#B7F52A]"
          >
            <ProviderLogo provider="google" className="h-4 w-4 shrink-0" />
            <span>Google Safe Browsing</span>
            <ExternalLink className="h-3 w-3 shrink-0 opacity-70" aria-hidden="true" />
          </a>

          <a
            href={googleIndexUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex h-9 items-center gap-2 border-2 border-[#111111] bg-white px-3 font-mono text-xs font-semibold text-[#111111] transition-colors hover:bg-[#B7F52A] dark:border-[#353530] dark:bg-[#1A1A18] dark:text-[#F5F4EF] dark:hover:border-[#B7F52A]"
          >
            <ProviderLogo provider="google" className="h-4 w-4 shrink-0" />
            <span>Check Google index</span>
            <ExternalLink className="h-3 w-3 shrink-0 opacity-70" aria-hidden="true" />
          </a>

          <a
            href={virusTotalUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex h-9 items-center gap-2 border-2 border-[#111111] bg-white px-3 font-mono text-xs font-semibold text-[#111111] transition-colors hover:bg-[#B7F52A] dark:border-[#353530] dark:bg-[#1A1A18] dark:text-[#F5F4EF] dark:hover:border-[#B7F52A]"
          >
            <ProviderLogo provider="virustotal" className="h-4 w-4 shrink-0" />
            <span>VirusTotal (70+ engines)</span>
            <ExternalLink className="h-3 w-3 shrink-0 opacity-70" aria-hidden="true" />
          </a>
        </div>
      </div>
    </div>
  );
}
