import type { SafeBrowsingResult } from '../data/safeBrowsing.js';
import type { CertHistoryInfo } from './certHistory.js';
import type { DnsThreatFiltersResult } from './dnsThreatFilters.js';

export type PreBuyVerdictLevel = 'clean' | 'review' | 'high_risk' | 'incomplete';

export interface PreBuyVerdict {
  level: PreBuyVerdictLevel;
  label: 'Clean' | 'Review history' | 'High risk' | 'Incomplete checks';
  summary: string;
  reasons: string[];
  checksCompleted: number;
  checksTotal: number;
}

export interface PreBuyVerdictInput {
  safety: {
    status: 'flagged' | 'clean' | 'unavailable';
    sources?: string[];
    note?: string;
  };
  safeBrowsing: Pick<SafeBrowsingResult, 'status' | 'provider' | 'threats' | 'note'>;
  dnsThreatFilters: Pick<DnsThreatFiltersResult, 'status' | 'blockedBy' | 'note'>;
  history: {
    status: 'found' | 'none' | 'unavailable';
    firstYear: number | null;
    lastYear: number | null;
    redirectRatio?: number | null;
    suspiciousPathCount?: number;
    suspiciousSignals?: string[];
    note: string;
  };
  certHistory: Pick<
    CertHistoryInfo,
    'status' | 'totalCerts' | 'uniqueSubdomainCount' | 'hasSubdomainBurst' | 'firstYear' | 'lastYear' | 'note'
  >;
}

export function computePreBuyVerdict(input: PreBuyVerdictInput): PreBuyVerdict {
  const { safety, safeBrowsing, dnsThreatFilters, history, certHistory } = input;
  const highRiskReasons: string[] = [];
  const reviewReasons: string[] = [];
  const infoNotes: string[] = [];

  if (safeBrowsing.status === 'flagged') {
    highRiskReasons.push(safeBrowsing.note || 'Flagged by Google Safe Browsing.');
  }

  if (dnsThreatFilters.status === 'blocked') {
    highRiskReasons.push(
      dnsThreatFilters.blockedBy.length > 0
        ? `Blocked by ${dnsThreatFilters.blockedBy.join(' and ')}.`
        : dnsThreatFilters.note || 'Blocked by public DNS threat filters.'
    );
  }

  if (safety.status === 'flagged') {
    const src = safety.sources && safety.sources.length > 0 ? safety.sources.join(', ') : 'public safety feed';
    highRiskReasons.push(`Flagged on ${src}.`);
  }

  if ((history.suspiciousPathCount ?? 0) >= 3) {
    highRiskReasons.push(
      `${history.suspiciousPathCount} archived URLs matched spam or abuse path patterns.`
    );
  }

  if (history.status === 'found') {
    const span =
      history.firstYear !== null && history.lastYear !== null
        ? history.firstYear === history.lastYear
          ? `${history.firstYear}`
          : `${history.firstYear} to ${history.lastYear}`
        : 'past years';
    reviewReasons.push(`Archived website snapshots found (${span}). Inspect before buying.`);
  }

  if ((history.redirectRatio ?? 0) >= 0.65) {
    const pct = Math.round((history.redirectRatio ?? 0) * 100);
    reviewReasons.push(`${pct}% of sampled Wayback captures were HTTP redirects.`);
  }

  if ((history.suspiciousPathCount ?? 0) > 0 && (history.suspiciousPathCount ?? 0) < 3) {
    reviewReasons.push(
      `${history.suspiciousPathCount} archived URL${history.suspiciousPathCount === 1 ? '' : 's'} matched spam-related path keywords.`
    );
  }

  if (certHistory.status === 'found') {
    if (certHistory.hasSubdomainBurst) {
      reviewReasons.push(
        `Certificate Transparency shows ${certHistory.uniqueSubdomainCount} historical subdomains.`
      );
    } else {
      const span =
        certHistory.firstYear !== null && certHistory.lastYear !== null
          ? certHistory.firstYear === certHistory.lastYear
            ? `in ${certHistory.firstYear}`
            : `from ${certHistory.firstYear} to ${certHistory.lastYear}`
          : '';
      reviewReasons.push(
        `${certHistory.totalCerts} historical SSL ${certHistory.totalCerts === 1 ? 'cert' : 'certs'} found${span ? ` ${span}` : ''}.`
      );
    }
  }

  // Track core checks completed (excluding unconfigured Google Web Risk from triggering false "incomplete")
  const sbUnconfigured = safeBrowsing.status === 'unavailable' && safeBrowsing.provider === 'none';
  const checkFlags: boolean[] = [
    safety.status !== 'unavailable',
    dnsThreatFilters.status !== 'unavailable',
    history.status !== 'unavailable',
    certHistory.status !== 'unavailable',
  ];
  if (!sbUnconfigured) {
    checkFlags.push(safeBrowsing.status !== 'unavailable');
  }
  const checksTotal = checkFlags.length;
  const checksCompleted = checkFlags.filter(Boolean).length;

  const unavailableCount = [
    !sbUnconfigured && safeBrowsing.status === 'unavailable',
    dnsThreatFilters.status === 'unavailable',
    history.status === 'unavailable',
    certHistory.status === 'unavailable',
  ].filter(Boolean).length;

  if (sbUnconfigured) {
    infoNotes.push('Live Google Web Risk API is not configured on this server. Verify directly on Google Transparency Report.');
  }

  if (highRiskReasons.length > 0) {
    return {
      level: 'high_risk',
      label: 'High risk',
      summary: highRiskReasons[0]!,
      reasons: [...highRiskReasons, ...reviewReasons],
      checksCompleted,
      checksTotal,
    };
  }

  if (reviewReasons.length > 0) {
    return {
      level: 'review',
      label: 'Review history',
      summary: reviewReasons[0]!,
      reasons: [...reviewReasons, ...infoNotes],
      checksCompleted,
      checksTotal,
    };
  }

  if (unavailableCount >= 2) {
    return {
      level: 'incomplete',
      label: 'Incomplete checks',
      summary: 'Two or more history or threat checks timed out. Verify manually before buying.',
      reasons: infoNotes.length > 0 ? infoNotes : ['Retry the check or open Wayback, ctlogs.dev, and Google Transparency Report directly.'],
      checksCompleted,
      checksTotal,
    };
  }

  return {
    level: 'clean',
    label: 'Clean',
    summary: sbUnconfigured
      ? 'No flags found on active DNS threat filters, safety lists, Wayback, or SSL history.'
      : 'No active threats, spam archive signals, or past SSL history detected.',
    reasons:
      infoNotes.length > 0
        ? infoNotes
        : ['Completed checks returned no threat listings or past-abuse indicators.'],
    checksCompleted,
    checksTotal,
  };
}
