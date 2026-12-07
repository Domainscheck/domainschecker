export type CheckStatus = 'PASS' | 'WARN' | 'FAIL' | 'UNAVAILABLE' | 'INFO';

export interface MxRecordInfo {
  exchange: string;
  priority: number;
  provider: string | null;
  resolvedIps: string[];
  resolvable: boolean;
}

export interface MxReadinessInfo {
  status: CheckStatus;
  resolvableCount: number;
  unresolvableHosts: string[];
  isNullMx: boolean;
  notes: string[];
}

export interface PtrRecordInfo {
  ip: string;
  hostnames: string[];
  status: CheckStatus;
  error?: string;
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
  a: string[];
  aaaa: string[];
  mx: MxRecordInfo[];
  mxReadiness: MxReadinessInfo;
  mailProvider: string | null;
  ns: string[];
  txt: string[];
  soa: SoaRecordInfo | null;
  ptr: PtrRecordInfo[];
  notes: string[];
  error?: string;
}

export interface SpfHop {
  domain: string;
  record: string | null;
  mechanisms: string[];
  depth: number;
  error?: string;
}

export interface SpfResult {
  status: CheckStatus;
  record: string | null;
  lookupCount: number;
  maxLookups: number;
  allQualifier: '-all' | '~all' | '?all' | '+all' | 'none';
  loopDetected: boolean;
  loopPath?: string[];
  chain: SpfHop[];
  notes: string[];
}

export interface DmarcResult {
  status: CheckStatus;
  record: string | null;
  policy: 'reject' | 'quarantine' | 'none' | 'missing' | 'invalid';
  subdomainPolicy: string | null;
  pct: number | null;
  rua: string[];
  ruf: string[];
  notes: string[];
}

export interface DkimResult {
  status: 'INFO';
  note: string;
}

export interface EmailAuthCheckResult {
  status: CheckStatus;
  durationMs: number;
  spf: SpfResult;
  dmarc: DmarcResult;
  dkim: DkimResult;
  error?: string;
}

export interface CertChainNode {
  subject: string;
  issuer: string;
  validFrom: string;
  validTo: string;
  fingerprint256: string;
}

export interface SslCheckResult {
  status: CheckStatus;
  durationMs: number;
  valid: boolean;
  authorized: boolean;
  authorizationError: string | null;
  errorCode: string | null;
  subject: string | null;
  issuer: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  protocol: string | null;
  cipherName: string | null;
  cipherStandardName: string | null;
  cipherVersion: string | null;
  sanCount: number;
  sans: string[];
  chainValid: boolean;
  chainLength: number;
  chain: CertChainNode[];
  notes: string[];
  error?: string;
}

export interface DnsblHit {
  ip: string;
  list: string;
  code: string;
  severity: 'FAIL' | 'WARN';
}

export interface DnsblResult {
  status: CheckStatus;
  checkedIps: string[];
  listsChecked: string[];
  hits: DnsblHit[];
  note: string;
}

export interface HttpSecurityHeadersResult {
  status: CheckStatus;
  csp: { present: boolean; value: string | null };
  xFrameOptions: { present: boolean; value: string | null };
  xContentTypeOptions: { present: boolean; value: string | null };
  missing: string[];
}

export interface SecurityCheckResult {
  status: CheckStatus;
  durationMs: number;
  dnssec: {
    status: CheckStatus;
    hasDsRecord: boolean;
    records: string[];
  };
  caa: {
    status: CheckStatus;
    records: string[];
  };
  hsts: {
    status: CheckStatus;
    present: boolean;
    header: string | null;
    maxAge: number | null;
    includeSubDomains: boolean;
    preload: boolean;
  };
  httpHeaders: HttpSecurityHeadersResult;
  mtaSts: {
    status: CheckStatus;
    present: boolean;
    record: string | null;
  };
  dnsbl: DnsblResult;
  threatIntel: {
    status: CheckStatus;
    listed: boolean;
    sources: string[];
    note?: string;
  };
  notes: string[];
  error?: string;
}

export interface RdapCheckResult {
  status: CheckStatus;
  durationMs: number;
  source: 'RDAP' | 'WHOIS' | 'NONE';
  createdAt: string | null;
  expiresAt: string | null;
  updatedAt: string | null;
  ageYears: number | null;
  daysUntilExpiry: number | null;
  registrar: string | null;
  eppStatus: string[];
  notes: string[];
  error?: string;
}

export interface RedirectHop {
  url: string;
  statusCode: number;
  location: string | null;
  durationMs: number;
}

export interface RedirectCheckResult {
  status: CheckStatus;
  durationMs: number;
  startUrl: string;
  finalUrl: string | null;
  finalStatusCode: number | null;
  hopCount: number;
  hops: RedirectHop[];
  upgradesToHttps: boolean;
  loopDetected: boolean;
  maxHopsExceeded: boolean;
  notes: string[];
  error?: string;
}

export interface DomainDiagnosticResult {
  domain: string;
  checkedAt: string;
  cached: boolean;
  durationMs: number;
  overallStatus: CheckStatus;
  score: number;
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
