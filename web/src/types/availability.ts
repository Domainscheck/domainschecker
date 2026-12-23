import type { DnsThreatFiltersResult, SafeBrowsingResult } from './diagnostics';

export type AvailabilityState = 'available' | 'taken' | 'unknown';
export type AvailabilityGroupId = 'popular' | 'business' | 'tech' | 'shop' | 'creative';
export type VerificationSource = 'RDAP' | 'WHOIS' | 'DNS' | 'NONE';
export type WaybackStatus = 'found' | 'none' | 'unavailable';
export type ThreatStatus = 'flagged' | 'clean' | 'unavailable';
export type CertHistoryStatus = 'found' | 'none' | 'unavailable';
export type PreBuyVerdictLevel = 'clean' | 'review' | 'high_risk' | 'incomplete';

export interface WaybackHistoryInfo {
  status: WaybackStatus;
  firstYear: number | null;
  lastYear: number | null;
  archivedMonths: number;
  capped: boolean;
  totalCaptures?: number;
  redirectRatio?: number | null;
  suspiciousPathCount?: number;
  suspiciousSignals?: string[];
  note: string;
  waybackUrl: string;
}

export interface CertHistoryInfo {
  status: CertHistoryStatus;
  totalCerts: number;
  firstYear: number | null;
  lastYear: number | null;
  uniqueSubdomainCount: number;
  sampleSubdomains: string[];
  hasSubdomainBurst: boolean;
  note: string;
  crtShUrl: string;
  checkedAt: string;
  cached: boolean;
}

export interface PreBuyVerdict {
  level: PreBuyVerdictLevel;
  label: 'Clean' | 'Review history' | 'High risk' | 'Incomplete checks';
  summary: string;
  reasons: string[];
  checksCompleted: number;
  checksTotal: number;
}

export interface PreBuyAuditBundle {
  domain: string;
  safety?: SafetySummary;
  safeBrowsing: SafeBrowsingResult;
  dnsThreatFilters: DnsThreatFiltersResult;
  history: WaybackHistoryInfo;
  certHistory: CertHistoryInfo;
  verdict: PreBuyVerdict;
  virusTotalUrl?: string;
  checkedAt?: string;
}

export interface SafetySummary {
  status: ThreatStatus;
  sources: string[];
  feedsChecked?: string[];
  note: string;
}

export interface DomainAvailabilityItem {
  domain: string;
  tld: string;
  isPrimary: boolean;
  availability: AvailabilityState;
  verificationSource: VerificationSource;
  availabilityReason: string;
  registrar: string | null;
  createdAt: string | null;
  expiresAt: string | null;
  ageYears: number | null;
  daysUntilExpiry: number | null;
  history: WaybackHistoryInfo;
  historyPending?: boolean;
  historyLoaded?: boolean;
  safety: SafetySummary;
  googleSearchUrl: string;
  checkedAt: string;
  cached: boolean;
}

export interface AvailabilitySearchResponse {
  query: string;
  mode: 'brand' | 'domain';
  primaryDomain: string;
  results: DomainAvailabilityItem[];
  durationMs: number;
  checkedAt: string;
}

export type AvailabilityStreamEvent =
  | {
      type: 'meta';
      query: string;
      mode: 'brand' | 'domain';
      primaryDomain: string;
      domains: string[];
      startedAt: string;
    }
  | {
      type: 'availability';
      data: DomainAvailabilityItem;
    }
  | {
      type: 'history';
      domain: string;
      history: WaybackHistoryInfo;
    }
  | {
      type: 'prebuy';
      domain: string;
      history: WaybackHistoryInfo;
      safeBrowsing: SafeBrowsingResult;
      dnsThreatFilters: DnsThreatFiltersResult;
      certHistory: CertHistoryInfo;
      verdict: PreBuyVerdict;
    }
  | {
      type: 'done';
      durationMs: number;
    };

export interface SavedDomainEntry {
  domain: string;
  availability: AvailabilityState;
  verificationSource: VerificationSource;
  registrar: string | null;
  historyNote: string;
  savedAt: string;
}
