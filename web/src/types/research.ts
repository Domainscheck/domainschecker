import type {
  AvailabilityState,
  CertHistoryInfo,
  PreBuyVerdict,
  SafetySummary,
  VerificationSource,
  WaybackHistoryInfo,
} from './availability';
import type { DnsThreatFiltersResult, SafeBrowsingResult } from './diagnostics';

export interface SitePreviewInfo {
  reachable: boolean;
  statusCode: number | null;
  finalUrl: string | null;
  title: string | null;
  siteName: string | null;
  description: string | null;
  image: string | null;
  favicon: string | null;
  note: string;
}

export interface DomainNameScore {
  overall: number;
  label: 'Strong' | 'Good' | 'Fair' | 'Weak';
  breakdown: {
    brandable: number;
    pronunciation: number;
    extension: number;
    cleanliness: number;
  };
  note: string;
}

export interface AlternativeDomainItem {
  domain: string;
  tld: string;
  availability: AvailabilityState;
  verificationSource: VerificationSource;
  registrar: string | null;
}

export interface ResearchDnsSummary {
  ns: string[];
  mxHosts: string[];
  mailProvider: string | null;
  dnssec: 'signed' | 'unsigned' | 'unknown';
}

export interface ResearchRegistrationInfo {
  registrar: string | null;
  createdAt: string | null;
  expiresAt: string | null;
  updatedAt: string | null;
  ageYears: number | null;
  daysUntilExpiry: number | null;
  eppStatus: string[];
  source: 'RDAP' | 'WHOIS' | 'DNS' | 'NONE';
  rdapUrl: string | null;
  whoisServer: string | null;
}

export interface DomainResearchResult {
  domain: string;
  sld: string;
  tld: string;
  checkedAt: string;
  cached: boolean;
  availability: AvailabilityState;
  verificationSource: VerificationSource;
  availabilityReason: string;
  registration: ResearchRegistrationInfo;
  history: WaybackHistoryInfo;
  safety: SafetySummary;
  safeBrowsing?: SafeBrowsingResult;
  dnsThreatFilters?: DnsThreatFiltersResult;
  certHistory?: CertHistoryInfo;
  preBuyVerdict?: PreBuyVerdict;
  dns: ResearchDnsSummary;
  preview: SitePreviewInfo;
  nameScore: DomainNameScore;
  alternatives: AlternativeDomainItem[];
  extensions: AlternativeDomainItem[];
  googleSearchUrl: string;
}
