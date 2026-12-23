import crypto from 'node:crypto';
import net from 'node:net';
import { request } from 'undici';
import { TimeoutError, withTimeout } from '../dsa/workerPool.js';
import { threatIntel } from '../data/threatIntel.js';
import { safeBrowsing } from '../data/safeBrowsing.js';
import { checkDnsThreatFilters } from './dnsThreatFilters.js';
import { detectMailProvider } from '../data/mxProviders.js';
import {
  classifyDnsError,
  createPublicResolver,
  resolvePublicIp,
} from '../utils/dnsResolver.js';
import {
  isPrivateOrReservedIp,
  pinnedRequest,
  sanitizePublicErrorMessage,
} from '../utils/networkGuard.js';
import type {
  CaaResult,
  CheckStatus,
  DnsblHit,
  DnsblResult,
  DnssecResult,
  HttpSecurityHeadersResult,
  SecurityCheckResult,
  ThreatIntelResult,
} from '../types/diagnostics.js';

export const SECURITY_TIMEOUT_MS = 5_000;
const MAX_DNSBL_IPS = 3;

export interface DnsblProvider {
  zone: string;
  label: string;
  severity: 'FAIL' | 'WARN';
  codeDescriptions: Record<string, string>;
}

/**
 * Public DNSBLs empirically verified to respond cleanly over public resolvers
 * (1.1.1.1 / 8.8.8.8) without returning resolver-block error codes like Spamhaus
 * 127.255.255.254. Queried strictly against resolved MX mail-server IPv4s (never
 * shared web CDN A-records).
 */
export const VERIFIED_DNSBLS: readonly DnsblProvider[] = [
  {
    zone: 'bl.spamcop.net',
    label: 'SpamCop',
    severity: 'FAIL',
    codeDescriptions: {
      '127.0.0.2': 'Listed on SpamCop Blocking List (recent spam trap or user reports)',
    },
  },
  {
    zone: 'b.barracudacentral.org',
    label: 'Barracuda',
    severity: 'FAIL',
    codeDescriptions: {
      '127.0.0.2': 'Listed on Barracuda Reputation Block List (BRBL)',
    },
  },
  {
    zone: 'psbl.surriel.com',
    label: 'PSBL',
    severity: 'FAIL',
    codeDescriptions: {
      '127.0.0.2': 'Listed on Passive Spam Block List (unsolicited mail observed)',
    },
  },
  {
    zone: 'dnsbl-1.uceprotect.net',
    label: 'UCEPROTECT-1',
    severity: 'WARN',
    codeDescriptions: {
      '127.0.0.2':
        'Listed on UCEPROTECT Level 1 (single-IP list; does not by itself confirm a compromised domain)',
    },
  },
];

const SHARED_MAIL_PROVIDERS = new Set<string>([
  'Google Workspace',
  'Microsoft 365',
  'Zoho Mail',
  'Proton Mail',
  'Fastmail',
  'Cloudflare Email Routing',
  'Apple iCloud Mail',
  'Amazon SES / WorkMail',
  'Mimecast',
  'Proofpoint',
  'Proofpoint Essentials',
  'Barracuda',
  'Mailgun',
  'SendGrid',
  'Postmark',
  'GoDaddy',
  'Rackspace',
  'Namecheap',
  'Namecheap Private Email',
  'Migadu',
  'Tuta',
  'ImprovMX',
  'Forward Email',
  'Yandex Mail',
  'OVHcloud Mail',
  'IONOS Mail',
  'Titan Email',
  'MXroute',
]);

export type Resolve4Fn = (hostname: string) => Promise<string[]>;

export function reverseIpv4(ip: string): string | null {
  if (net.isIPv4(ip) === false) return null;
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  return `${parts[3]}.${parts[2]}.${parts[1]}.${parts[0]}`;
}

/**
 * Valid DNSBL listing return codes live in 127.0.0.2 - 127.0.0.99 per RFC 5782.
 * Rejects error/policy codes in 127.255.255.x (e.g., Spamhaus 127.255.255.254
 * "query via public resolver") so resolver errors never trigger false listings.
 */
export function isValidDnsblListingCode(code: string): boolean {
  const match = /^127\.0\.0\.(\d{1,3})$/.exec(code.trim());
  if (!match?.[1]) return false;
  const octet = Number.parseInt(match[1], 10);
  return octet >= 2 && octet <= 99;
}

export async function checkDnsblForIps(
  ips: readonly string[],
  resolve4: Resolve4Fn,
  lists: readonly DnsblProvider[] = VERIFIED_DNSBLS,
  options?: { ipProviders?: ReadonlyMap<string, string | null> }
): Promise<DnsblResult> {
  const uniquePublicIps = [...new Set(ips)]
    .filter((ip) => net.isIPv4(ip) && !isPrivateOrReservedIp(ip))
    .slice(0, MAX_DNSBL_IPS);

  const listsChecked = lists.map((l) => l.zone);
  const limitations = [
    `Checks ${lists.length} public DNSBLs against MX mail-server IPv4s only. Shared mail providers rotate outbound pools; inbound MX IP reputation may differ from outbound sending IPs.`,
  ];

  let sharedMailProvider: string | null = null;
  if (options?.ipProviders) {
    for (const ip of uniquePublicIps) {
      const prov = options.ipProviders.get(ip) ?? null;
      if (prov && SHARED_MAIL_PROVIDERS.has(prov)) {
        sharedMailProvider = prov;
        break;
      }
    }
  }

  if (uniquePublicIps.length === 0) {
    return {
      status: 'NOT_TESTED',
      checkedIps: [],
      listsChecked,
      hits: [],
      lookupErrors: [],
      sharedMailProvider: null,
      note: 'No public mail server IPv4s (MX) found to check against email reputation lists',
      limitations,
    };
  }

  const hits: DnsblHit[] = [];
  const lookupErrors: Array<{ ip: string; list: string; code: string }> = [];

  await Promise.all(
    uniquePublicIps.flatMap((ip) => {
      const reversed = reverseIpv4(ip);
      if (!reversed) return [];
      const mailProvider = options?.ipProviders?.get(ip) ?? null;
      const sharedInfrastructure = mailProvider !== null && SHARED_MAIL_PROVIDERS.has(mailProvider);

      return lists.map(async (provider) => {
        try {
          const answers = await resolve4(`${reversed}.${provider.zone}`);
          const validCodes = answers.filter(isValidDnsblListingCode);
          if (validCodes.length > 0) {
            const code = validCodes[0]!;
            hits.push({
              ip,
              list: provider.zone,
              providerLabel: provider.label,
              code,
              codeMeaning:
                provider.codeDescriptions[code] ?? `Listed on ${provider.label} (return code ${code})`,
              severity: provider.severity,
              sharedInfrastructure,
              mailProvider,
            });
          } else if (answers.length > 0) {
            // Policy/error code like 127.255.255.254 -> treat as lookup error, NEVER as a listing
            lookupErrors.push({ ip, list: provider.zone, code: answers[0]! });
          }
        } catch (err) {
          const errCls = classifyDnsError(err);
          // NXDOMAIN / NODATA means clean (not listed); transient errors recorded separately
          if (errCls === 'TIMEOUT' || errCls === 'SERVFAIL' || errCls === 'REFUSED') {
            lookupErrors.push({ ip, list: provider.zone, code: errCls });
          }
        }
      });
    })
  );

  if (hits.length > 0) {
    const hasHighSeverityNonShared = hits.some(
      (h) => h.severity === 'FAIL' && !h.sharedInfrastructure
    );
    const hasHighSeverityShared = hits.some(
      (h) => h.severity === 'FAIL' && h.sharedInfrastructure
    );
    const distinctHighLists = new Set(
      hits.filter((h) => h.severity === 'FAIL').map((h) => h.list)
    ).size;

    // Single UCEPROTECT-1 hit or single shared-provider hit -> WARN, never automatically FAIL
    const status: CheckStatus =
      hasHighSeverityNonShared || distinctHighLists >= 2 || (hasHighSeverityShared && hits.length >= 2)
        ? 'FAIL'
        : 'WARN';

    const sharedSuffix = sharedMailProvider
      ? ` (shared ${sharedMailProvider} mail infrastructure — listing may reflect neighboring tenants rather than your domain)`
      : '';

    return {
      status,
      checkedIps: uniquePublicIps,
      listsChecked,
      hits,
      lookupErrors,
      sharedMailProvider,
      note: `Mail server IP listed on ${hits.map((h) => `${h.providerLabel} [${h.list}] (${h.ip}, ${h.code})`).join(', ')}${sharedSuffix}`,
      limitations,
    };
  }

  if (lookupErrors.length >= uniquePublicIps.length * lists.length) {
    return {
      status: 'UNAVAILABLE',
      checkedIps: uniquePublicIps,
      listsChecked,
      hits: [],
      lookupErrors,
      sharedMailProvider,
      note: 'Mail server reputation lists could not be queried due to resolver errors/timeouts',
      limitations,
    };
  }

  return {
    status: 'PASS',
    checkedIps: uniquePublicIps,
    listsChecked,
    hits: [],
    lookupErrors,
    sharedMailProvider,
    note: `No listings found across ${lists.length} checked mail reputation lists (${uniquePublicIps.length} MX IPv4 checked)${sharedMailProvider ? ` [${sharedMailProvider}]` : ''}`,
    limitations,
  };
}

// ============================================================================
// Cryptographic DNSSEC Validation (RFC 4034 DS + DNSKEY + RRSIG + AD flag)
// ============================================================================

export interface DohAnswer {
  name?: string;
  type?: number;
  TTL?: number;
  data?: string;
}

export interface DohJsonResponse {
  Status?: number;
  AD?: boolean;
  CD?: boolean;
  Answer?: DohAnswer[];
}

function encodeDnsNameWire(domain: string): Buffer {
  const labels = domain
    .toLowerCase()
    .replace(/\.+$/, '')
    .split('.')
    .filter(Boolean);
  const chunks: Buffer[] = [];
  for (const label of labels) {
    const b = Buffer.from(label, 'ascii');
    chunks.push(Buffer.from([b.length]), b);
  }
  chunks.push(Buffer.from([0]));
  return Buffer.concat(chunks);
}

/**
 * Computes RFC 4034 Appendix B key tag over DNSKEY rdata.
 */
export function computeDnskeyTag(rdata: Buffer): number {
  let ac = 0;
  for (let i = 0; i < rdata.length; i++) {
    ac += (i & 1) === 1 ? rdata[i]! : rdata[i]! << 8;
  }
  ac += (ac >> 16) & 0xffff;
  return ac & 0xffff;
}

function parseDnskeyRdata(data: string): {
  flags: number;
  protocol: number;
  algorithm: number;
  keyTag: number;
  rdata: Buffer;
} | null {
  const parts = data.trim().split(/\s+/);
  if (parts.length < 4) return null;
  const flags = Number.parseInt(parts[0]!, 10);
  const protocol = Number.parseInt(parts[1]!, 10);
  const algorithm = Number.parseInt(parts[2]!, 10);
  if (Number.isNaN(flags) || Number.isNaN(protocol) || Number.isNaN(algorithm)) return null;
  const keyB64 = parts.slice(3).join('');
  const keyBytes = Buffer.from(keyB64, 'base64');
  if (keyBytes.length === 0) return null;

  const header = Buffer.alloc(4);
  header.writeUInt16BE(flags, 0);
  header.writeUInt8(protocol, 2);
  header.writeUInt8(algorithm, 3);
  const rdata = Buffer.concat([header, keyBytes]);
  return {
    flags,
    protocol,
    algorithm,
    keyTag: computeDnskeyTag(rdata),
    rdata,
  };
}

function parseDsData(data: string): {
  keyTag: number;
  algorithm: number;
  digestType: number;
  digestHex: string;
} | null {
  const parts = data.trim().split(/\s+/);
  if (parts.length < 4) return null;
  const keyTag = Number.parseInt(parts[0]!, 10);
  const algorithm = Number.parseInt(parts[1]!, 10);
  const digestType = Number.parseInt(parts[2]!, 10);
  const digestHex = parts.slice(3).join('').toLowerCase();
  if (
    Number.isNaN(keyTag) ||
    Number.isNaN(algorithm) ||
    Number.isNaN(digestType) ||
    !/^[0-9a-f]+$/.test(digestHex)
  ) {
    return null;
  }
  return { keyTag, algorithm, digestType, digestHex };
}

function computeDsDigestHex(
  ownerDomain: string,
  dnskeyRdata: Buffer,
  digestType: number
): string | null {
  const hashAlg =
    digestType === 1
      ? 'sha1'
      : digestType === 2
        ? 'sha256'
        : digestType === 4
          ? 'sha384'
          : null;
  if (!hashAlg) return null;
  const wireName = encodeDnsNameWire(ownerDomain);
  return crypto.createHash(hashAlg).update(wireName).update(dnskeyRdata).digest('hex');
}

function parseRrsigTime(raw: string): number | null {
  // RFC 4034: YYYYMMDDHHmmSS or Unix epoch seconds
  if (/^\d{14}$/.test(raw)) {
    const y = Number.parseInt(raw.slice(0, 4), 10);
    const mo = Number.parseInt(raw.slice(4, 6), 10) - 1;
    const d = Number.parseInt(raw.slice(6, 8), 10);
    const h = Number.parseInt(raw.slice(8, 10), 10);
    const mi = Number.parseInt(raw.slice(10, 12), 10);
    const s = Number.parseInt(raw.slice(12, 14), 10);
    return Date.UTC(y, mo, d, h, mi, s);
  }
  if (/^\d{9,11}$/.test(raw)) {
    return Number.parseInt(raw, 10) * 1000;
  }
  return null;
}

function checkRrsigWindow(rrsigDataList: readonly string[], nowMs: number): {
  validWindow: boolean;
  expired: boolean;
} {
  if (rrsigDataList.length === 0) return { validWindow: false, expired: false };
  let anyValid = false;
  let anyExpired = false;

  for (const rrsig of rrsigDataList) {
    // Format: typeCovered alg labels origTTL sigExp sigInc keyTag signerName sig
    const parts = rrsig.trim().split(/\s+/);
    if (parts.length < 7) continue;
    const expMs = parseRrsigTime(parts[4]!);
    const incMs = parseRrsigTime(parts[5]!);
    if (expMs === null || incMs === null) continue;
    if (nowMs > expMs) {
      anyExpired = true;
    } else if (nowMs >= incMs && nowMs <= expMs) {
      anyValid = true;
    }
  }

  return { validWindow: anyValid, expired: !anyValid && anyExpired };
}

export interface DnssecEvidenceInput {
  domain: string;
  dsRecords: string[];
  dnskeyRecords: string[];
  rrsigRecords: string[];
  validatingAdFlag: boolean | null;
  validatingServfail: boolean;
  cdFallbackSucceeded?: boolean;
  lookupFailed?: boolean;
  nowMs?: number;
}

/**
 * Pure deterministic DNSSEC evaluator supporting unit testing of every DNSSEC scenario:
 * signed_validated, unsigned, missing DNSKEY, mismatched DS, invalid/expired RRSIG, timeout.
 */
export function evaluateDnssecEvidence(input: DnssecEvidenceInput): DnssecResult {
  const nowMs = input.nowMs ?? Date.now();
  const notes: string[] = [];
  const limitations = [
    'Validates parent DS, child DNSKEY matching, RRSIG validity windows, and validating resolver AD status.',
  ];

  if (input.lookupFailed) {
    return {
      status: 'UNAVAILABLE',
      validationState: 'indeterminate',
      hasDsRecord: false,
      hasDnskeyRecord: false,
      hasRrsigRecord: false,
      adFlag: null,
      dsMatchesDnskey: null,
      rrsigExpired: null,
      records: [],
      dnskeyCount: 0,
      notes: ['DNSSEC validation could not complete due to resolver timeout or upstream error.'],
      limitations,
    };
  }

  const hasDs = input.dsRecords.length > 0;
  const hasDnskey = input.dnskeyRecords.length > 0;
  const hasRrsig = input.rrsigRecords.length > 0;

  // Case 1: Validating resolver returned SERVFAIL while checking-disabled (CD=1) succeeded -> bogus signature/chain!
  if (input.validatingServfail && input.cdFallbackSucceeded) {
    notes.push(
      'Validating resolver returned SERVFAIL while CD=1 succeeded: DNSSEC signature or chain of trust failed validation.'
    );
    return {
      status: 'FAIL',
      validationState: 'signed_invalid',
      hasDsRecord: hasDs,
      hasDnskeyRecord: hasDnskey,
      hasRrsigRecord: hasRrsig,
      adFlag: false,
      dsMatchesDnskey: hasDs && hasDnskey ? false : null,
      rrsigExpired: null,
      records: input.dsRecords.slice(0, 6),
      dnskeyCount: input.dnskeyRecords.length,
      notes,
      limitations,
    };
  }

  // Case 2: No DS record published at parent zone -> Unsigned (optional hardening, NOT a failure)
  if (!hasDs) {
    if (input.validatingServfail) {
      return {
        status: 'UNAVAILABLE',
        validationState: 'indeterminate',
        hasDsRecord: false,
        hasDnskeyRecord: hasDnskey,
        hasRrsigRecord: hasRrsig,
        adFlag: null,
        dsMatchesDnskey: null,
        rrsigExpired: null,
        records: [],
        dnskeyCount: input.dnskeyRecords.length,
        notes: ['DNSSEC status could not be determined (resolver returned SERVFAIL).'],
        limitations,
      };
    }

    notes.push(
      hasDnskey
        ? 'Child zone publishes DNSKEY, but no DS record is published at the parent zone (chain of trust is not active).'
        : 'Domain is unsigned (no parent DS record). DNSSEC is an optional hardening measure, not a critical failure.'
    );
    return {
      status: 'NOT_CONFIGURED',
      validationState: 'unsigned',
      hasDsRecord: false,
      hasDnskeyRecord: hasDnskey,
      hasRrsigRecord: hasRrsig,
      adFlag: input.validatingAdFlag,
      dsMatchesDnskey: null,
      rrsigExpired: null,
      records: [],
      dnskeyCount: input.dnskeyRecords.length,
      notes,
      limitations,
    };
  }

  // Case 3: DS record IS present at parent zone -> zone MUST have matching DNSKEY and valid RRSIG
  if (!hasDnskey) {
    notes.push(
      'Parent zone publishes a DS record, but no DNSKEY record was returned by the child zone (broken DNSSEC delegation).'
    );
    return {
      status: 'FAIL',
      validationState: 'signed_invalid',
      hasDsRecord: true,
      hasDnskeyRecord: false,
      hasRrsigRecord: hasRrsig,
      adFlag: false,
      dsMatchesDnskey: false,
      rrsigExpired: null,
      records: input.dsRecords.slice(0, 6),
      dnskeyCount: 0,
      notes,
      limitations,
    };
  }

  // Cryptographically verify at least one DS matches a published DNSKEY
  const parsedKeys = input.dnskeyRecords
    .map(parseDnskeyRdata)
    .filter((k): k is NonNullable<typeof k> => k !== null);
  const parsedDs = input.dsRecords
    .map(parseDsData)
    .filter((d): d is NonNullable<typeof d> => d !== null);

  let dsMatchesDnskey: boolean | null = null;
  if (parsedKeys.length > 0 && parsedDs.length > 0) {
    let matched = false;
    let supportedDigestChecked = false;
    for (const ds of parsedDs) {
      for (const key of parsedKeys) {
        if (ds.keyTag !== key.keyTag || ds.algorithm !== key.algorithm) continue;
        const computed = computeDsDigestHex(input.domain, key.rdata, ds.digestType);
        if (computed !== null) {
          supportedDigestChecked = true;
          if (computed === ds.digestHex) {
            matched = true;
            break;
          }
        }
      }
      if (matched) break;
    }
    dsMatchesDnskey = supportedDigestChecked || parsedDs.length > 0 ? matched : null;
  }

  if (dsMatchesDnskey === false) {
    notes.push(
      'Parent DS record digest/key-tag does not match any child DNSKEY record (DNSSEC chain of trust broken).'
    );
    return {
      status: 'FAIL',
      validationState: 'signed_invalid',
      hasDsRecord: true,
      hasDnskeyRecord: true,
      hasRrsigRecord: hasRrsig,
      adFlag: false,
      dsMatchesDnskey: false,
      rrsigExpired: null,
      records: input.dsRecords.slice(0, 6),
      dnskeyCount: input.dnskeyRecords.length,
      notes,
      limitations,
    };
  }

  // Check RRSIG expiration if RRSIGs are present
  const rrsigCheck = checkRrsigWindow(input.rrsigRecords, nowMs);
  if (hasRrsig && rrsigCheck.expired) {
    notes.push('DNSSEC RRSIG signature has expired (validation will fail on validating resolvers).');
    return {
      status: 'FAIL',
      validationState: 'signed_invalid',
      hasDsRecord: true,
      hasDnskeyRecord: true,
      hasRrsigRecord: true,
      adFlag: false,
      dsMatchesDnskey,
      rrsigExpired: true,
      records: input.dsRecords.slice(0, 6),
      dnskeyCount: input.dnskeyRecords.length,
      notes,
      limitations,
    };
  }

  if (input.validatingAdFlag === false) {
    notes.push(
      'Parent DS and child DNSKEY exist, but the validating resolver did not set the Authenticated Data (AD) flag (invalid signature or broken chain).'
    );
    return {
      status: 'FAIL',
      validationState: 'signed_invalid',
      hasDsRecord: true,
      hasDnskeyRecord: true,
      hasRrsigRecord: hasRrsig,
      adFlag: false,
      dsMatchesDnskey,
      rrsigExpired: hasRrsig ? rrsigCheck.expired : null,
      records: input.dsRecords.slice(0, 6),
      dnskeyCount: input.dnskeyRecords.length,
      notes,
      limitations,
    };
  }

  notes.push(
    `DNSSEC signed and cryptographically validated (${input.dsRecords.length} DS, ${input.dnskeyRecords.length} DNSKEY${input.validatingAdFlag ? ', AD=1' : ''}).`
  );
  return {
    status: 'PASS',
    validationState: 'signed_validated',
    hasDsRecord: true,
    hasDnskeyRecord: true,
    hasRrsigRecord: hasRrsig,
    adFlag: input.validatingAdFlag,
    dsMatchesDnskey: dsMatchesDnskey ?? true,
    rrsigExpired: hasRrsig ? false : null,
    records: input.dsRecords.slice(0, 6),
    dnskeyCount: input.dnskeyRecords.length,
    notes,
    limitations,
  };
}

async function fetchDohJson(
  domain: string,
  type: 'DS' | 'DNSKEY' | 'SOA',
  signal: AbortSignal,
  cd = false
): Promise<DohJsonResponse | null> {
  try {
    const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${type}&do=1${cd ? '&cd=1' : ''}`;
    const res = await request(url, {
      method: 'GET',
      signal,
      headers: {
        accept: 'application/dns-json',
        'user-agent': 'domainschecker.net/1.0',
      },
      headersTimeout: 2_500,
      bodyTimeout: 2_000,
    });
    if (res.statusCode !== 200) {
      await res.body.dump();
      return null;
    }
    return (await res.body.json()) as DohJsonResponse;
  } catch {
    return null;
  }
}

async function queryDnssecViaDoh(domain: string, signal: AbortSignal): Promise<DnssecResult> {
  const [dsJson, dnskeyJson, soaJson] = await Promise.all([
    fetchDohJson(domain, 'DS', signal, false),
    fetchDohJson(domain, 'DNSKEY', signal, false),
    fetchDohJson(domain, 'SOA', signal, false),
  ]);

  if (!dsJson && !dnskeyJson && !soaJson) {
    return evaluateDnssecEvidence({
      domain,
      dsRecords: [],
      dnskeyRecords: [],
      rrsigRecords: [],
      validatingAdFlag: null,
      validatingServfail: false,
      lookupFailed: true,
    });
  }

  const dsRecords = (dsJson?.Answer ?? [])
    .filter((a) => a.type === 43 && typeof a.data === 'string')
    .map((a) => a.data!.trim());

  let dnskeyRecords = (dnskeyJson?.Answer ?? [])
    .filter((a) => a.type === 48 && typeof a.data === 'string')
    .map((a) => a.data!.trim());

  const rrsigRecords = [
    ...(dnskeyJson?.Answer ?? []),
    ...(soaJson?.Answer ?? []),
  ]
    .filter((a) => a.type === 46 && typeof a.data === 'string')
    .map((a) => a.data!.trim());

  const validatingServfail = soaJson?.Status === 2 || dnskeyJson?.Status === 2;
  let cdFallbackSucceeded = false;

  if (validatingServfail) {
    const cdSoa = await fetchDohJson(domain, 'SOA', signal, true);
    if (cdSoa && cdSoa.Status === 0) {
      cdFallbackSucceeded = true;
    }
    if (dnskeyRecords.length === 0) {
      const cdKey = await fetchDohJson(domain, 'DNSKEY', signal, true);
      dnskeyRecords = (cdKey?.Answer ?? [])
        .filter((a) => a.type === 48 && typeof a.data === 'string')
        .map((a) => a.data!.trim());
    }
  }

  const validatingAdFlag =
    typeof soaJson?.AD === 'boolean'
      ? soaJson.AD
      : typeof dnskeyJson?.AD === 'boolean'
        ? dnskeyJson.AD
        : null;

  return evaluateDnssecEvidence({
    domain,
    dsRecords,
    dnskeyRecords,
    rrsigRecords,
    validatingAdFlag,
    validatingServfail,
    cdFallbackSucceeded,
  });
}

// ============================================================================
// CAA Validation (RFC 8659)
// ============================================================================

const SUPPORTED_CAA_TAGS = new Set(['issue', 'issuewild', 'iodef', 'issuemail', 'issuevmc']);

export interface RawCaaRecord {
  critical: number;
  issue?: string;
  issuewild?: string;
  iodef?: string;
  contactemail?: string;
  contactphone?: string;
  tag?: string;
  value?: string;
}

export function evaluateCaaRecords(rows: readonly RawCaaRecord[]): CaaResult {
  if (rows.length === 0) {
    return {
      status: 'NOT_CONFIGURED',
      syntaxValid: true,
      records: [],
      issuingCas: [],
      wildcardCas: [],
      hasWildcardRestriction: false,
      invalidRecords: [],
      notes: [
        'No CAA records published. CAA is an optional hardening record that restricts which Certificate Authorities may issue certificates.',
      ],
    };
  }

  const records: string[] = [];
  const issuingCas: string[] = [];
  const wildcardCas: string[] = [];
  const iodef: string[] = [];
  const invalidRecords: string[] = [];
  const notes: string[] = [];
  let hasWildcardRestriction = false;

  for (const r of rows.slice(0, 12)) {
    const flagValid = r.critical === 0 || r.critical === 128;
    let tag: string | null = null;
    let value = '';

    if (r.issue !== undefined) {
      tag = 'issue';
      value = r.issue.trim();
      if (value && value !== ';') issuingCas.push(value.split(';')[0]!.trim());
    } else if (r.issuewild !== undefined) {
      tag = 'issuewild';
      value = r.issuewild.trim();
      hasWildcardRestriction = true;
      if (value && value !== ';') wildcardCas.push(value.split(';')[0]!.trim());
    } else if (r.iodef !== undefined) {
      tag = 'iodef';
      value = r.iodef.trim();
      if (value) iodef.push(value);
    } else if (r.tag) {
      tag = r.tag.toLowerCase();
      value = (r.value ?? '').trim();
      if (tag === 'iodef' && value) iodef.push(value);
    }

    const formatted = `${r.critical} ${tag ?? 'unknown'} "${value}"`;
    records.push(formatted);

    if (!flagValid || !tag || !SUPPORTED_CAA_TAGS.has(tag)) {
      invalidRecords.push(formatted);
    } else if (tag === 'iodef' && !/^(mailto:|https?:\/\/)/i.test(value)) {
      invalidRecords.push(formatted);
    }
  }

  const syntaxValid = invalidRecords.length === 0;
  const missingIssuewildWarning = syntaxValid && issuingCas.length > 0 && !hasWildcardRestriction;

  if (!syntaxValid) {
    notes.push(`CAA record(s) with invalid flag, tag, or value: ${invalidRecords.join(', ')}`);
  } else {
    notes.push(
      `CAA restricts issuance to: ${issuingCas.length > 0 ? issuingCas.join(', ') : 'none (issue ";")'}${hasWildcardRestriction ? ` | wildcard: ${wildcardCas.length > 0 ? wildcardCas.join(', ') : 'blocked (";")'}` : ''}.`
    );
    if (missingIssuewildWarning) {
      notes.push(
        'CAA defines issue without an explicit issuewild tag: wildcard certificates inherit issue rules implicitly; publish issuewild to make wildcard SSL issuance/renewal policy explicit.'
      );
    }
  }

  return {
    status: !syntaxValid || missingIssuewildWarning ? 'WARN' : 'PASS',
    syntaxValid,
    records,
    issuingCas,
    wildcardCas,
    iodef,
    hasWildcardRestriction,
    missingIssuewildWarning,
    invalidRecords,
    notes,
  };
}

// ============================================================================
// HTTP Security Headers (HSTS, CSP, XFO, XCTO, Referrer-Policy, Permissions-Policy)
// ============================================================================

function readSingleHeader(
  headers: Record<string, string | string[] | undefined>,
  key: string
): string | null {
  const raw = headers[key];
  if (Array.isArray(raw)) return raw[0]?.trim() || null;
  if (typeof raw === 'string') return raw.trim() || null;
  return null;
}

const SAFE_REFERRER_POLICIES = new Set([
  'no-referrer',
  'no-referrer-when-downgrade',
  'same-origin',
  'origin',
  'strict-origin',
  'origin-when-cross-origin',
  'strict-origin-when-cross-origin',
]);

function evaluateCspPolicy(cspVal: string | null): HttpSecurityHeadersResult['csp'] {
  if (!cspVal) {
    return {
      present: false,
      value: null,
      strength: 'missing',
      hasFrameAncestors: false,
      weaknesses: [],
    };
  }

  const lower = cspVal.toLowerCase();
  const hasFrameAncestors = /(?:^|;)\s*frame-ancestors\s+[^;]+/i.test(cspVal);
  const weaknesses: string[] = [];

  if (lower.includes("'unsafe-inline'")) {
    weaknesses.push("uses 'unsafe-inline' (weakens XSS protection)");
  }
  if (lower.includes("'unsafe-eval'")) {
    weaknesses.push("uses 'unsafe-eval'");
  }
  if (/(?:default-src|script-src)\s+[^;]*\*/.test(lower)) {
    weaknesses.push('allows wildcard (*) in script-src or default-src');
  }
  if (/(?:default-src|script-src)\s+[^;]*http:/i.test(lower)) {
    weaknesses.push('allows insecure http: script/default sources');
  }

  const strength: 'strong' | 'moderate' | 'weak' =
    weaknesses.length >= 2 || lower.includes("'unsafe-eval'") || /(?:default-src|script-src)\s+[^;]*\*/.test(lower)
      ? 'weak'
      : weaknesses.length === 1
        ? 'moderate'
        : 'strong';

  return {
    present: true,
    value: cspVal.slice(0, 240),
    strength,
    hasFrameAncestors,
    weaknesses,
  };
}

export function parseSecurityHeadersFromResponse(
  headers: Record<string, string | string[] | undefined>,
  httpsConfirmed = true
): {
  hsts: SecurityCheckResult['hsts'];
  httpHeaders: HttpSecurityHeadersResult;
} {
  const hstsRaw = readSingleHeader(headers, 'strict-transport-security');
  let hsts: SecurityCheckResult['hsts'];

  if (!httpsConfirmed) {
    hsts = {
      status: 'NOT_TESTED',
      httpsConfirmed: false,
      present: false,
      header: null,
      maxAge: null,
      includeSubDomains: false,
      preload: false,
      notes: ['HSTS was not evaluated because HTTPS connection was not confirmed (RFC 6797 requires HTTPS).'],
    };
  } else if (!hstsRaw) {
    hsts = {
      status: 'NOT_CONFIGURED',
      httpsConfirmed: true,
      present: false,
      header: null,
      maxAge: null,
      includeSubDomains: false,
      preload: false,
      notes: ['Strict-Transport-Security (HSTS) header is not configured on HTTPS root.'],
    };
  } else {
    const maxAgeMatch = /max-age\s*=\s*(\d+)/i.exec(hstsRaw);
    const maxAge = maxAgeMatch?.[1] ? Number.parseInt(maxAgeMatch[1], 10) : null;
    const includeSubDomains = /includesubdomains/i.test(hstsRaw);
    const preload = /preload/i.test(hstsRaw);
    const hstsNotes: string[] = [];

    let hstsStatus: CheckStatus = 'PASS';
    if (maxAge === null || maxAge === 0) {
      hstsStatus = 'WARN';
      hstsNotes.push('HSTS header has max-age=0 or missing max-age (does not enforce HTTPS).');
    } else if (maxAge < 15_552_000) {
      hstsStatus = 'WARN';
      hstsNotes.push(`HSTS max-age=${maxAge}s is shorter than the recommended 15552000s (180 days).`);
    } else {
      hstsNotes.push(
        `HSTS active (max-age=${maxAge}s${includeSubDomains ? ', includeSubDomains' : ''}${preload ? ', preload' : ''}).`
      );
    }
    if (!includeSubDomains) {
      hstsNotes.push('Optional: includeSubDomains is not set.');
    }

    hsts = {
      status: hstsStatus,
      httpsConfirmed: true,
      present: true,
      header: hstsRaw,
      maxAge,
      includeSubDomains,
      preload,
      notes: hstsNotes,
    };
  }

  const cspVal = readSingleHeader(headers, 'content-security-policy');
  const xfoVal = readSingleHeader(headers, 'x-frame-options');
  const xctoVal = readSingleHeader(headers, 'x-content-type-options');
  const rpVal = readSingleHeader(headers, 'referrer-policy');
  const ppVal = readSingleHeader(headers, 'permissions-policy');

  const csp = evaluateCspPolicy(cspVal);
  const xfoSatisfiedByCsp = !xfoVal && csp.hasFrameAncestors;
  const xctoPresent = Boolean(xctoVal && xctoVal.toLowerCase() === 'nosniff');
  const rpSafe = Boolean(
    rpVal &&
      rpVal
        .toLowerCase()
        .split(',')
        .some((p) => SAFE_REFERRER_POLICIES.has(p.trim()))
  );

  // Core missing list (CSP frame-ancestors satisfies clickjacking protection in place of XFO)
  const missing: string[] = [];
  if (!csp.present) missing.push('Content-Security-Policy');
  if (!xfoVal && !xfoSatisfiedByCsp) missing.push('X-Frame-Options');
  if (!xctoPresent) missing.push('X-Content-Type-Options');

  const optionalMissing: string[] = [];
  if (!rpVal) optionalMissing.push('Referrer-Policy');
  if (!ppVal) optionalMissing.push('Permissions-Policy');

  const headerNotes: string[] = [];
  if (xfoSatisfiedByCsp) {
    headerNotes.push('Clickjacking protection provided via CSP frame-ancestors (X-Frame-Options not required).');
  }
  if (csp.present && csp.weaknesses.length > 0) {
    headerNotes.push(`CSP present (${csp.strength}): ${csp.weaknesses.join('; ')}.`);
  }
  if (rpVal && !rpSafe) {
    headerNotes.push(`Referrer-Policy "${rpVal}" may leak full URLs cross-origin.`);
  }

  let headerStatus: CheckStatus = 'PASS';
  if (missing.length > 0 || csp.strength === 'weak' || (rpVal !== null && !rpSafe)) {
    headerStatus = 'WARN';
  } else if (optionalMissing.length > 0) {
    headerStatus = 'PASS';
    headerNotes.push(`Optional hardening headers not set: ${optionalMissing.join(', ')}.`);
  }

  const httpHeaders: HttpSecurityHeadersResult = {
    status: headerStatus,
    httpsConfirmed,
    csp,
    xFrameOptions: {
      present: Boolean(xfoVal),
      value: xfoVal,
      satisfiedByCsp: xfoSatisfiedByCsp,
    },
    xContentTypeOptions: {
      present: xctoPresent,
      value: xctoVal,
    },
    referrerPolicy: {
      present: Boolean(rpVal),
      value: rpVal,
      safe: rpSafe,
    },
    permissionsPolicy: {
      present: Boolean(ppVal),
      value: ppVal ? ppVal.slice(0, 180) : null,
    },
    missing,
    optionalMissing,
    notes: headerNotes,
  };

  return { hsts, httpHeaders };
}

async function fetchHttpsSecurityHeaders(
  domain: string,
  signal: AbortSignal
): Promise<{
  hsts: SecurityCheckResult['hsts'];
  httpHeaders: HttpSecurityHeadersResult;
}> {
  const unavailable = {
    hsts: {
      status: 'UNAVAILABLE' as CheckStatus,
      httpsConfirmed: false,
      present: false,
      header: null,
      maxAge: null,
      includeSubDomains: false,
      preload: false,
      notes: ['Could not fetch HTTPS headers from origin.'],
    },
    httpHeaders: {
      status: 'UNAVAILABLE' as CheckStatus,
      httpsConfirmed: false,
      csp: { present: false, value: null, strength: 'missing' as const, hasFrameAncestors: false, weaknesses: [] },
      xFrameOptions: { present: false, value: null, satisfiedByCsp: false },
      xContentTypeOptions: { present: false, value: null },
      referrerPolicy: { present: false, value: null, safe: false },
      permissionsPolicy: { present: false, value: null },
      missing: [],
      optionalMissing: [],
      notes: ['HTTPS connection could not be completed to inspect security headers.'],
    },
  };

  try {
    const ip = await resolvePublicIp(domain, signal);
    if (isPrivateOrReservedIp(ip)) return unavailable;

    const fetchOnce = async (targetUrl: string, targetIp: string) => {
      let res = await pinnedRequest(targetUrl, targetIp, {
        method: 'HEAD',
        signal,
        headers: {
          'user-agent': 'domainschecker.net/1.0 (+https://domainschecker.net)',
        },
        headersTimeout: 2_500,
        bodyTimeout: 1_500,
        connectTimeout: 2_000,
      });
      await res.body.dump();

      if (res.statusCode === 405 || res.statusCode === 501) {
        res = await pinnedRequest(targetUrl, targetIp, {
          method: 'GET',
          signal,
          headers: {
            'user-agent': 'domainschecker.net/1.0 (+https://domainschecker.net)',
          },
          headersTimeout: 2_500,
          bodyTimeout: 1_500,
          connectTimeout: 2_000,
        });
        await res.body.dump();
      }

      return res;
    };

    let res = await fetchOnce(`https://${domain}/`, ip);
    const location = readSingleHeader(res.headers, 'location');

    // Follow 1 same-site HTTPS redirect (e.g., https://domain/ -> https://www.domain/) using pinned IP validation
    if (res.statusCode >= 300 && res.statusCode < 400 && location) {
      try {
        const nextUrl = new URL(location, `https://${domain}/`);
        const nextHost = nextUrl.hostname.toLowerCase();
        if (
          nextUrl.protocol === 'https:' &&
          (nextHost === domain || nextHost.endsWith(`.${domain}`))
        ) {
          const nextIp = await resolvePublicIp(nextHost, signal);
          if (!isPrivateOrReservedIp(nextIp)) {
            res = await fetchOnce(nextUrl.toString(), nextIp);
          }
        }
      } catch {
        // ignore invalid redirect target
      }
    }

    return parseSecurityHeadersFromResponse(res.headers, true);
  } catch {
    return unavailable;
  }
}

async function resolveMxIpv4sWithProviders(
  domain: string,
  resolver: ReturnType<typeof createPublicResolver>
): Promise<{ ips: string[]; ipProviders: Map<string, string | null> }> {
  const ipProviders = new Map<string, string | null>();
  try {
    const mxRows = await resolver.resolveMx(domain);
    const hosts = [...mxRows]
      .sort((a, b) => a.priority - b.priority)
      .map((m) => m.exchange.toLowerCase().replace(/\.+$/, ''))
      .filter((h) => Boolean(h) && net.isIP(h) === 0)
      .slice(0, MAX_DNSBL_IPS);

    if (hosts.length === 0) return { ips: [], ipProviders };

    const results = await Promise.all(
      hosts.map(async (host) => {
        const provider = detectMailProvider(host);
        try {
          const ips = await resolver.resolve4(host);
          return { ips, provider };
        } catch {
          return { ips: [] as string[], provider };
        }
      })
    );

    const ips: string[] = [];
    for (const item of results) {
      for (const ip of item.ips) {
        if (!ipProviders.has(ip)) {
          ipProviders.set(ip, item.provider);
          ips.push(ip);
        }
        if (ips.length >= MAX_DNSBL_IPS) break;
      }
      if (ips.length >= MAX_DNSBL_IPS) break;
    }

    return { ips, ipProviders };
  } catch {
    return { ips: [], ipProviders };
  }
}

export async function checkSecurity(
  domain: string,
  timeoutMs = SECURITY_TIMEOUT_MS
): Promise<SecurityCheckResult> {
  const started = performance.now();

  const threat = threatIntel.check(domain);
  const threatIntelResult: ThreatIntelResult = !threat.loaded
    ? {
        status: 'UNAVAILABLE',
        listed: false,
        sources: [],
        matches: [],
        feedsChecked: [],
        feedLastUpdated: threat.feedLastUpdated,
        feedAgeMinutes: threat.feedAgeMinutes,
        checkedAt: threat.checkedAt,
        note: 'Public threat feeds (URLhaus, OpenPhish) were not loaded on the scanner.',
        limitations: ['Threat intelligence check could not run because feeds are not loaded.'],
      }
    : threat.listed
      ? {
          status: 'FAIL',
          listed: true,
          sources: threat.sources,
          matches: threat.matches,
          feedsChecked: threat.feedsChecked,
          feedLastUpdated: threat.feedLastUpdated,
          feedAgeMinutes: threat.feedAgeMinutes,
          checkedAt: threat.checkedAt,
          note: `Matched ${threat.matches.map((m) => `${m.feed} (${m.matchType}: ${m.matchedIndicator})`).join(', ')}`,
          limitations: [
            'Matches reflect entries reported in public feeds at last refresh; verify directly with feed maintainers if disputed.',
          ],
        }
      : {
          status: 'PASS',
          listed: false,
          sources: [],
          matches: [],
          feedsChecked: threat.feedsChecked,
          feedLastUpdated: threat.feedLastUpdated,
          feedAgeMinutes: threat.feedAgeMinutes,
          checkedAt: threat.checkedAt,
          note: `Not listed on checked feeds (${threat.feedsChecked.join(', ')}). A clean feed result is not a guarantee that the website is free of malware or compromise.`,
          limitations: [
            'Only checks public URLhaus and OpenPhish feeds; does not scan website source code, plugins, or private server state.',
          ],
        };

  try {
    return await withTimeout(
      async (signal) => {
        const resolver = createPublicResolver(2_500);
        const onAbort = () => {
          try {
            resolver.cancel();
          } catch {
            // ignore
          }
        };
        signal.addEventListener('abort', onAbort, { once: true });

        try {
          const [dnssec, caaRes, mtaStsRes, headerAudit, mailReputation, sbResult, dnsFilterResult] = await Promise.all([
            queryDnssecViaDoh(domain, signal),
            resolver.resolveCaa(domain).then(
              (rows) => ({ ok: true as const, rows }),
              (err: unknown) => ({ ok: false as const, err, rows: [] as never[] })
            ),
            resolver.resolveTxt(`_mta-sts.${domain}`).then(
              (rows) => ({ ok: true as const, rows: rows.map((r) => r.join('')) }),
              () => ({ ok: false as const, rows: [] as string[] })
            ),
            fetchHttpsSecurityHeaders(domain, signal),
            resolveMxIpv4sWithProviders(domain, resolver).then(({ ips, ipProviders }) =>
              checkDnsblForIps(ips, (host) => resolver.resolve4(host), VERIFIED_DNSBLS, {
                ipProviders,
              })
            ),
            safeBrowsing.check(domain),
            checkDnsThreatFilters(domain),
          ]);

          const { hsts, httpHeaders } = headerAudit;

          let caa: CaaResult;
          if (!caaRes.ok) {
            const caaErrCls = classifyDnsError(caaRes.err);
            if (caaErrCls === 'TIMEOUT' || caaErrCls === 'SERVFAIL' || caaErrCls === 'REFUSED') {
              caa = {
                status: 'UNAVAILABLE',
                syntaxValid: true,
                records: [],
                issuingCas: [],
                wildcardCas: [],
                hasWildcardRestriction: false,
                invalidRecords: [],
                notes: [`CAA lookup unavailable (${caaErrCls}).`],
              };
            } else {
              caa = evaluateCaaRecords([]);
            }
          } else {
            caa = evaluateCaaRecords(caaRes.rows);
          }

          const mtaStsRec =
            mtaStsRes.rows.find((r) => /^v=STSv1/i.test(r.trim()))?.trim() ?? null;
          const mtaSts: SecurityCheckResult['mtaSts'] = {
            status: mtaStsRec ? 'INFO' : 'NOT_CONFIGURED',
            present: mtaStsRec !== null,
            record: mtaStsRec,
          };

          const notes: string[] = [];
          const limitations: string[] = [
            'Passive external checks only (DNSSEC, CAA, HTTP headers, Google Safe Browsing / Web Risk, Cloudflare Security & Quad9 DNS filters, URLhaus/OpenPhish, MX DNSBL). Does not audit server software, CMS plugins, or application vulnerabilities.',
          ];

          if (sbResult.status === 'flagged') {
            notes.push(`GOOGLE SAFE BROWSING FLAGGED: ${sbResult.note}`);
          }
          if (dnsFilterResult.status === 'blocked') {
            notes.push(`DNS THREAT FILTER BLOCKED: ${dnsFilterResult.note}`);
          }
          if (threatIntelResult.listed) {
            notes.push(`THREAT INTEL MATCH: ${threatIntelResult.note}`);
          }
          if (dnssec.validationState === 'signed_invalid') {
            notes.push(`DNSSEC VALIDATION FAILED: ${dnssec.notes[0] ?? 'Broken chain of trust'}`);
          }
          if (mailReputation.hits.length > 0) {
            notes.push(`MAIL SERVER REPUTATION: ${mailReputation.note}`);
          }
          if (dnssec.validationState === 'unsigned') {
            notes.push('DNSSEC is not configured (optional hardening).');
          }
          if (caa.status === 'NOT_CONFIGURED') {
            notes.push('CAA records are not configured (optional CA restriction).');
          }
          if (hsts.status === 'NOT_CONFIGURED') {
            notes.push('HSTS header is not configured on HTTPS root (recommended hardening).');
          }
          if (httpHeaders.missing.length > 0) {
            notes.push(`Optional/recommended HTTP headers missing: ${httpHeaders.missing.join(', ')}.`);
          }

          // Top-level security status reflects confirmed security failures (threat intel match, Safe Browsing, DNS filter block, or broken DNSSEC),
          // without hiding warnings or conflating optional hardening with critical failures.
          let status: CheckStatus = 'PASS';
          if (
            threatIntelResult.listed ||
            sbResult.status === 'flagged' ||
            dnsFilterResult.status === 'blocked' ||
            dnssec.validationState === 'signed_invalid'
          ) {
            status = 'FAIL';
          } else if (
            dnssec.status === 'UNAVAILABLE' &&
            hsts.status === 'UNAVAILABLE' &&
            !threat.loaded &&
            sbResult.status === 'unavailable' &&
            dnsFilterResult.status === 'unavailable'
          ) {
            status = 'UNAVAILABLE';
          } else if (
            mailReputation.status === 'FAIL' ||
            mailReputation.status === 'WARN' ||
            hsts.status === 'WARN' ||
            caa.status === 'WARN'
          ) {
            status = 'WARN';
          }

          return {
            status,
            durationMs: Math.round(performance.now() - started),
            dnssec,
            caa,
            hsts,
            httpHeaders,
            mtaSts,
            dnsbl: mailReputation,
            mailReputation,
            threatIntel: threatIntelResult,
            safeBrowsing: sbResult,
            dnsThreatFilters: dnsFilterResult,
            notes,
            limitations,
          };
        } finally {
          signal.removeEventListener('abort', onAbort);
        }
      },
      timeoutMs,
      `Security check (${domain})`
    );
  } catch (err) {
    const timedOut = err instanceof TimeoutError;
    const message = sanitizePublicErrorMessage(
      err instanceof Error ? err.message : 'Security check timed out',
      'Security check timed out'
    );
    const unavailableReputation: DnsblResult = {
      status: 'UNAVAILABLE',
      checkedIps: [],
      listsChecked: VERIFIED_DNSBLS.map((l) => l.zone),
      hits: [],
      lookupErrors: [],
      sharedMailProvider: null,
      note: message,
      limitations: [],
    };
    return {
      status: threatIntelResult.listed ? 'FAIL' : 'UNAVAILABLE',
      durationMs: Math.round(performance.now() - started),
      timedOut,
      timeoutMs,
      dnssec: {
        status: 'UNAVAILABLE',
        validationState: 'indeterminate',
        hasDsRecord: false,
        hasDnskeyRecord: false,
        hasRrsigRecord: false,
        adFlag: null,
        dsMatchesDnskey: null,
        rrsigExpired: null,
        records: [],
        dnskeyCount: 0,
        notes: [message],
        limitations: [],
      },
      caa: {
        status: 'UNAVAILABLE',
        syntaxValid: true,
        records: [],
        issuingCas: [],
        wildcardCas: [],
        hasWildcardRestriction: false,
        invalidRecords: [],
        notes: [message],
      },
      hsts: {
        status: 'UNAVAILABLE',
        httpsConfirmed: false,
        present: false,
        header: null,
        maxAge: null,
        includeSubDomains: false,
        preload: false,
        notes: [message],
      },
      httpHeaders: {
        status: 'UNAVAILABLE',
        httpsConfirmed: false,
        csp: { present: false, value: null, strength: 'missing', hasFrameAncestors: false, weaknesses: [] },
        xFrameOptions: { present: false, value: null, satisfiedByCsp: false },
        xContentTypeOptions: { present: false, value: null },
        referrerPolicy: { present: false, value: null, safe: false },
        permissionsPolicy: { present: false, value: null },
        missing: [],
        optionalMissing: [],
        notes: [message],
      },
      mtaSts: { status: 'UNAVAILABLE', present: false, record: null },
      dnsbl: unavailableReputation,
      mailReputation: unavailableReputation,
      threatIntel: threatIntelResult,
      notes: [message],
      limitations: ['Security check timed out before completing all sub-checks.'],
      error: message,
    };
  }
}
