export type CheckStatus =
  | 'PASS'
  | 'WARN'
  | 'FAIL'
  | 'INFO'
  | 'UNAVAILABLE'
  | 'NOT_CONFIGURED'
  | 'NOT_TESTED';

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type CategoryKey =
  | 'domainConfiguration'
  | 'emailAuthentication'
  | 'connectionSecurity'
  | 'availabilityAndOperations'
  | 'securityIntelligence';

export interface DiagnosticFinding {
  id: string;
  checkName: string;
  category: CategoryKey;
  status: CheckStatus;
  severity: FindingSeverity;
  shortExplanation: string;
  technicalEvidence: string[];
  whyItMatters: string;
  recommendedAction: string;
  actionType: 'necessary' | 'optional' | 'none';
  testedAt: string;
  limitations: string[];
}

export interface CoverageSummary {
  tested: number;
  total: number;
  unavailable: number;
  notTested: number;
  notConfigured: number;
  percentage: number;
}

export interface ScoreDeduction {
  category: CategoryKey;
  checkName: string;
  status: CheckStatus;
  pointsDeducted: number;
  reason: string;
}

export interface CategoryScore {
  key: CategoryKey;
  label: string;
  status: CheckStatus;
  score: number | null;
  weight: number;
  coverage: CoverageSummary;
  deductions: ScoreDeduction[];
  summary: string;
}

export interface ScoringSummary {
  methodology: string;
  overallStatus: CheckStatus;
  overallScore: number | null;
  coverage: CoverageSummary;
  categories: Record<CategoryKey, CategoryScore>;
  deductions: ScoreDeduction[];
  inconclusive: boolean;
}

export type DnsRecordErrorClass =
  | 'OK'
  | 'NXDOMAIN'
  | 'NODATA'
  | 'SERVFAIL'
  | 'TIMEOUT'
  | 'REFUSED'
  | 'UNKNOWN';

export interface DnsRecordDiagnostic {
  type: 'A' | 'AAAA' | 'CNAME' | 'MX' | 'NS' | 'TXT' | 'SOA';
  status: CheckStatus;
  errorClass: DnsRecordErrorClass;
  count: number;
  errorCode?: string;
}

export interface MxRecordInfo {
  exchange: string;
  priority: number;
  provider: string | null;
  resolvedIps: string[];
  resolvable: boolean;
  tested: boolean;
  errorClass?: DnsRecordErrorClass;
}

export interface MxReadinessInfo {
  status: CheckStatus;
  resolvableCount: number;
  testedCount: number;
  totalCount: number;
  unresolvableHosts: string[];
  isNullMx: boolean;
  notes: string[];
}

export interface PtrRecordInfo {
  ip: string;
  ipFamily?: 'IPv4' | 'IPv6';
  hostnames: string[];
  status: CheckStatus;
  fcrdnsValid?: boolean | null;
  fcrdnsMatchedHost?: string | null;
  fcrdnsResolvedIps?: string[];
  error?: string;
}

export interface DanglingCnameInfo {
  detected: boolean;
  status: CheckStatus;
  cnameTarget: string | null;
  targetErrorClass?: DnsRecordErrorClass;
  notes: string[];
}

export interface DnssecPresenceInfo {
  status: CheckStatus;
  scopeLabel: string;
  hasDsRecord: boolean;
  hasDnskeyRecord: boolean;
  validatedAdFlag: boolean | null;
  notes: string[];
}

export interface SoaRecordInfo {
  nsname: string;
  hostmaster: string;
  serial: number;
  refresh: number;
  retry: number;
  expire: number;
  minttl: number;
}

export interface DnsCheckResult {
  status: CheckStatus;
  durationMs: number;
  timedOut?: boolean;
  timeoutMs?: number;
  observedAt: string;
  resolversUsed: string[];
  domainAvailability: CheckStatus;
  emailAvailability: CheckStatus;
  ipv4Status: CheckStatus;
  ipv6Status: CheckStatus;
  nsRedundancyStatus: CheckStatus;
  a: string[];
  aaaa: string[];
  cname: string[];
  mx: MxRecordInfo[];
  mxReadiness: MxReadinessInfo;
  mailProvider: string | null;
  ns: string[];
  txt: string[];
  soa: SoaRecordInfo | null;
  ptr: PtrRecordInfo[];
  danglingCname?: DanglingCnameInfo;
  caa?: CaaResult;
  dnssecPresence?: DnssecPresenceInfo;
  recordDiagnostics: DnsRecordDiagnostic[];
  notes: string[];
  limitations: string[];
  error?: string;
}

export interface SpfHop {
  domain: string;
  record: string | null;
  mechanisms: string[];
  depth: number;
  voidLookup?: boolean;
  error?: string;
}

export interface SpfResult {
  status: CheckStatus;
  record: string | null;
  syntaxValid: boolean;
  invalidMechanisms: string[];
  lookupCount: number;
  maxLookups: number;
  voidLookupCount: number;
  maxVoidLookups: number;
  allQualifier: '-all' | '~all' | '?all' | '+all' | 'none';
  hasRedirect: boolean;
  loopDetected: boolean;
  loopPath?: string[];
  chain: SpfHop[];
  notes: string[];
  limitations: string[];
}

export interface DmarcResult {
  status: CheckStatus;
  record: string | null;
  discoveredAt: string | null;
  inheritedFromOrgDomain: boolean;
  syntaxValid: boolean;
  policy: 'reject' | 'quarantine' | 'none' | 'missing' | 'invalid';
  subdomainPolicy: string | null;
  pct: number | null;
  adkim: 'r' | 's' | null;
  aspf: 'r' | 's' | null;
  rua: string[];
  ruf: string[];
  hasRua?: boolean;
  monitoringWithoutRua?: boolean;
  invalidReportingUris: string[];
  externalReportingDomains: string[];
  notes: string[];
  limitations: string[];
}

export interface DkimResult {
  status: CheckStatus;
  tested: boolean;
  selector: string | null;
  queryDomain: string | null;
  cnameTarget: string | null;
  record: string | null;
  keyType: string | null;
  keyBits: number | null;
  revoked: boolean;
  publicKeyValid: boolean | null;
  note: string;
  notes: string[];
  limitations: string[];
}

export interface MtaStsResult {
  status: CheckStatus;
  present: boolean;
  dnsPresent: boolean;
  policyPresent: boolean;
  record: string | null;
  policyId: string | null;
  policyUrl: string | null;
  policyVersion: string | null;
  mode: 'enforce' | 'testing' | 'none' | 'invalid' | null;
  mxPatterns: string[];
  maxAge: number | null;
  consistent: boolean;
  notes: string[];
  limitations: string[];
}

export interface TlsRptResult {
  status: CheckStatus;
  present: boolean;
  record: string | null;
  version: string | null;
  rua: string[];
  invalidUris: string[];
  notes: string[];
}

export interface BimiResult {
  status: CheckStatus;
  present: boolean;
  record: string | null;
  queryDomain: string;
  version: string | null;
  logoUrl: string | null;
  authorityUrl: string | null;
  dmarcEligible: boolean;
  notes: string[];
}

export interface EmailAuthCheckResult {
  status: CheckStatus;
  durationMs: number;
  timedOut?: boolean;
  timeoutMs?: number;
  spf: SpfResult;
  dmarc: DmarcResult;
  dkim: DkimResult;
  mtaSts: MtaStsResult;
  tlsRpt: TlsRptResult;
  bimi?: BimiResult;
  error?: string;
}

export interface CertChainNode {
  subject: string;
  issuer: string;
  validFrom: string;
  validTo: string;
  fingerprint256: string;
}

export type SslConnectionState =
  | 'connected'
  | 'dns_failed'
  | 'blocked_private_ip'
  | 'connection_refused'
  | 'handshake_failed'
  | 'timeout';

export interface SslProtocolSupport {
  tls13: 'supported' | 'unsupported' | 'untested';
  tls12: 'supported' | 'unsupported' | 'untested';
  tls11: 'supported' | 'unsupported' | 'untested';
  tls10: 'supported' | 'unsupported' | 'untested';
}

export interface SslCheckResult {
  status: CheckStatus;
  durationMs: number;
  timedOut?: boolean;
  timeoutMs?: number;
  connectionState: SslConnectionState;
  valid: boolean;
  authorized: boolean;
  authorizationError: string | null;
  errorCode: string | null;
  subject: string | null;
  issuer: string | null;
  edgeProvider: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  renewalUrgency?: 'expired' | 'critical' | 'warning' | 'ok' | null;
  protocol: string | null;
  supportedProtocols: SslProtocolSupport;
  cipherName: string | null;
  cipherStandardName: string | null;
  cipherVersion: string | null;
  sanCount: number;
  sans: string[];
  chainValid: boolean;
  chainLength: number;
  chain: CertChainNode[];
  notes: string[];
  limitations: string[];
  error?: string;
}

export interface DnsblHit {
  ip: string;
  list: string;
  providerLabel: string;
  code: string;
  codeMeaning: string;
  severity: 'FAIL' | 'WARN';
  sharedInfrastructure: boolean;
  mailProvider: string | null;
}

export interface DnsblResult {
  status: CheckStatus;
  checkedIps: string[];
  listsChecked: string[];
  hits: DnsblHit[];
  lookupErrors: Array<{ ip: string; list: string; code: string }>;
  sharedMailProvider: string | null;
  note: string;
  limitations: string[];
}

export interface HttpSecurityHeadersResult {
  status: CheckStatus;
  httpsConfirmed: boolean;
  csp: {
    present: boolean;
    value: string | null;
    strength: 'strong' | 'moderate' | 'weak' | 'missing';
    hasFrameAncestors: boolean;
    weaknesses: string[];
  };
  xFrameOptions: {
    present: boolean;
    value: string | null;
    satisfiedByCsp: boolean;
  };
  xContentTypeOptions: { present: boolean; value: string | null };
  referrerPolicy: { present: boolean; value: string | null; safe: boolean };
  permissionsPolicy: { present: boolean; value: string | null };
  missing: string[];
  optionalMissing: string[];
  notes: string[];
}

export type DnssecValidationState =
  | 'signed_validated'
  | 'unsigned'
  | 'signed_invalid'
  | 'indeterminate';

export interface DnssecResult {
  status: CheckStatus;
  validationState: DnssecValidationState;
  hasDsRecord: boolean;
  hasDnskeyRecord: boolean;
  hasRrsigRecord: boolean;
  adFlag: boolean | null;
  dsMatchesDnskey: boolean | null;
  rrsigExpired: boolean | null;
  records: string[];
  dnskeyCount: number;
  notes: string[];
  limitations: string[];
}

export interface CaaResult {
  status: CheckStatus;
  syntaxValid: boolean;
  records: string[];
  issuingCas: string[];
  wildcardCas: string[];
  iodef?: string[];
  hasWildcardRestriction: boolean;
  missingIssuewildWarning?: boolean;
  invalidRecords: string[];
  notes: string[];
}

export interface ThreatIntelMatch {
  feed: string;
  matchType: 'exact_host' | 'exact_url' | 'parent_domain';
  matchedIndicator: string;
  confirmedBySource: boolean;
  feedLastUpdated: string | null;
  checkedAt: string;
}

export interface ThreatIntelResult {
  status: CheckStatus;
  listed: boolean;
  sources: string[];
  matches: ThreatIntelMatch[];
  feedsChecked: string[];
  feedLastUpdated: string | null;
  feedAgeMinutes: number | null;
  checkedAt: string;
  note?: string;
  limitations: string[];
}

export type SafeBrowsingStatus = 'clean' | 'flagged' | 'unavailable';
export type SafeBrowsingProvider = 'google_web_risk' | 'google_safe_browsing' | 'none';
export type SafeBrowsingThreatType =
  | 'MALWARE'
  | 'SOCIAL_ENGINEERING'
  | 'UNWANTED_SOFTWARE'
  | 'SOCIAL_ENGINEERING_EXTENDED_COVERAGE';

export interface SafeBrowsingResult {
  status: SafeBrowsingStatus;
  provider: SafeBrowsingProvider;
  threats: SafeBrowsingThreatType[];
  checkedUrls: string[];
  expireTime: string | null;
  transparencyReportUrl: string;
  checkedAt: string;
  cached: boolean;
  note: string;
}

export type DnsFilterProviderStatus = 'clean' | 'blocked' | 'not_applicable' | 'unavailable';

export interface DnsFilterProviderResult {
  provider: 'Cloudflare Security (1.1.1.2)' | 'Quad9 (9.9.9.9)' | 'AdGuard Security DNS';
  status: DnsFilterProviderStatus;
  note: string;
}

export interface DnsThreatFiltersResult {
  status: 'clean' | 'blocked' | 'unavailable';
  blockedBy: string[];
  providers: DnsFilterProviderResult[];
  checkedAt: string;
  cached: boolean;
  note: string;
}

export interface SecurityCheckResult {
  status: CheckStatus;
  durationMs: number;
  timedOut?: boolean;
  timeoutMs?: number;
  dnssec: DnssecResult;
  caa: CaaResult;
  hsts: {
    status: CheckStatus;
    httpsConfirmed: boolean;
    present: boolean;
    header: string | null;
    maxAge: number | null;
    includeSubDomains: boolean;
    preload: boolean;
    notes: string[];
  };
  httpHeaders: HttpSecurityHeadersResult;
  mtaSts: {
    status: CheckStatus;
    present: boolean;
    record: string | null;
    mode?: MtaStsResult['mode'];
    policyPresent?: boolean;
  };
  dnsbl: DnsblResult;
  mailReputation: DnsblResult;
  threatIntel: ThreatIntelResult;
  safeBrowsing?: SafeBrowsingResult;
  dnsThreatFilters?: DnsThreatFiltersResult;
  notes: string[];
  limitations: string[];
  error?: string;
}

export interface RdapCheckResult {
  status: CheckStatus;
  expiryStatus: CheckStatus;
  registrationStatus: CheckStatus;
  durationMs: number;
  timedOut?: boolean;
  timeoutMs?: number;
  source: 'RDAP' | 'WHOIS' | 'NONE';
  createdAt: string | null;
  expiresAt: string | null;
  updatedAt: string | null;
  ageYears: number | null;
  daysUntilExpiry: number | null;
  registrar: string | null;
  eppStatus: string[];
  notes: string[];
  limitations: string[];
  error?: string;
}

export interface RedirectHop {
  url: string;
  statusCode: number;
  location: string | null;
  durationMs: number;
  redirectType?: 'permanent' | 'temporary' | 'other' | 'final';
}

export interface RedirectConfigResult {
  status: CheckStatus;
  httpsEnforcement: CheckStatus;
  upgradesToHttps: boolean;
  httpsDowngrade: boolean;
  crossDomainRedirect: boolean;
  wwwConsistency: 'canonical_www' | 'canonical_apex' | 'mixed' | 'unchanged';
  redirectCount: number;
  loopDetected: boolean;
  maxHopsExceeded: boolean;
  statusCodesUsed: number[];
  notes: string[];
}

export interface SiteAvailabilityResult {
  status: CheckStatus;
  reachable: boolean;
  finalUrl: string | null;
  finalStatusCode: number | null;
  notes: string[];
}

export interface RedirectCheckResult {
  status: CheckStatus;
  durationMs: number;
  timedOut?: boolean;
  timeoutMs?: number;
  startUrl: string;
  finalUrl: string | null;
  finalStatusCode: number | null;
  hopCount: number;
  hops: RedirectHop[];
  upgradesToHttps: boolean;
  httpsDowngrade: boolean;
  crossDomainRedirect: boolean;
  loopDetected: boolean;
  maxHopsExceeded: boolean;
  redirectConfig: RedirectConfigResult;
  siteAvailability: SiteAvailabilityResult;
  notes: string[];
  limitations: string[];
  error?: string;
}

export interface DomainDiagnosticResult {
  domain: string;
  checkedAt: string;
  cached: boolean;
  durationMs: number;
  overallStatus: CheckStatus;
  score: number;
  scoring: ScoringSummary;
  findings: DiagnosticFinding[];
  dns: DnsCheckResult;
  emailAuth: EmailAuthCheckResult;
  ssl: SslCheckResult;
  security: SecurityCheckResult;
  rdap: RdapCheckResult;
  redirect: RedirectCheckResult;
}

export interface SanitizedBatch {
  valid: string[];
  invalid: Array<{ input: string; reason: string }>;
  truncatedCount: number;
  duplicateCount: number;
}

export type StreamEvent =
  | {
      type: 'meta';
      total: number;
      domains: string[];
      invalid: Array<{ input: string; reason: string }>;
      truncatedCount: number;
      duplicateCount: number;
      startedAt: string;
    }
  | {
      type: 'result';
      data: DomainDiagnosticResult;
    }
  | {
      type: 'error';
      domain: string;
      message: string;
    }
  | {
      type: 'done';
      completed: number;
      durationMs: number;
    };
