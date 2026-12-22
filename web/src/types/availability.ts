export type AvailabilityState = 'available' | 'taken' | 'unknown';
export type AvailabilityGroupId = 'popular' | 'business' | 'tech' | 'shop' | 'creative';
export type VerificationSource = 'RDAP' | 'WHOIS' | 'DNS' | 'NONE';
export type WaybackStatus = 'found' | 'none' | 'unavailable';
export type ThreatStatus = 'flagged' | 'clean' | 'unavailable';

export interface WaybackHistoryInfo {
  status: WaybackStatus;
  firstYear: number | null;
  lastYear: number | null;
  archivedMonths: number;
  capped: boolean;
  note: string;
  waybackUrl: string;
}

export interface SafetySummary {
  status: ThreatStatus;
  sources: string[];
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
