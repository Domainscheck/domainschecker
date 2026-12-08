import net from 'node:net';
import { TimeoutError, withTimeout } from '../dsa/workerPool.js';
import {
  classifyDnsError,
  createPublicResolver,
  getConfiguredDnsServers,
  getDnsErrorCode,
} from '../utils/dnsResolver.js';
import { sanitizePublicErrorMessage } from '../utils/networkGuard.js';
import { detectMailProvider, detectPrimaryMailProvider } from '../data/mxProviders.js';
import type {
  CheckStatus,
  DanglingCnameInfo,
  DnsCheckResult,
  DnsRecordDiagnostic,
  DnsRecordErrorClass,
  MxReadinessInfo,
  MxRecordInfo,
  PtrRecordInfo,
  SoaRecordInfo,
} from '../types/diagnostics.js';

export const DNS_TIMEOUT_MS = 3_500;
const MAX_PTR_IPS_PER_FAMILY = 4;
const MAX_FCRDNS_HOSTS = 3;
const MAX_MX_RESOLVE = 6;

function expandIpv6ToFullHex(ip: string): string {
  const clean = ip.toLowerCase().split('%')[0] ?? ip.toLowerCase();
  const [leftRaw, rightRaw] = clean.split('::');
  const left = leftRaw ? leftRaw.split(':').filter(Boolean) : [];
  const right = rightRaw !== undefined ? rightRaw.split(':').filter(Boolean) : [];

  const expandGroup = (groups: string[]): string[] => {
    const out: string[] = [];
    for (const g of groups) {
      if (g.includes('.')) {
        const octets = g.split('.').map((o) => Number.parseInt(o, 10));
        if (octets.length === 4 && octets.every((n) => !Number.isNaN(n) && n >= 0 && n <= 255)) {
          out.push(((octets[0]! << 8) | octets[1]!).toString(16).padStart(4, '0'));
          out.push(((octets[2]! << 8) | octets[3]!).toString(16).padStart(4, '0'));
          continue;
        }
      }
      out.push(g.padStart(4, '0'));
    }
    return out;
  };

  const l = expandGroup(left);
  const r = expandGroup(right);
  const fillCount = Math.max(0, 8 - l.length - r.length);
  const full = rightRaw !== undefined ? [...l, ...Array<string>(fillCount).fill('0000'), ...r] : l;
  return full.join(':');
}

export function normalizeIpForCompare(ip: string): string {
  const trimmed = ip.trim().toLowerCase();
  const ver = net.isIP(trimmed);
  if (ver === 6) return expandIpv6ToFullHex(trimmed);
  return trimmed;
}

export type ForwardIpLookupFn = (hostname: string, family: 'IPv4' | 'IPv6') => Promise<string[]>;

/**
 * Verifies Forward-Confirmed Reverse DNS (FCrDNS) for an IP and its PTR hostname(s).
 * Checks up to MAX_FCRDNS_HOSTS hostnames to see if forward resolution maps back to the original IP.
 */
export async function verifyFcrdns(
  ip: string,
  ptrHostnames: readonly string[],
  forwardLookup: ForwardIpLookupFn
): Promise<{
  fcrdnsValid: boolean | null;
  fcrdnsMatchedHost: string | null;
  fcrdnsResolvedIps: string[];
  hadTransientError: boolean;
}> {
  if (ptrHostnames.length === 0) {
    return {
      fcrdnsValid: null,
      fcrdnsMatchedHost: null,
      fcrdnsResolvedIps: [],
      hadTransientError: false,
    };
  }

  const family: 'IPv4' | 'IPv6' = net.isIP(ip) === 6 ? 'IPv6' : 'IPv4';
  const normalizedTarget = normalizeIpForCompare(ip);
  const resolvedSet = new Set<string>();
  let hadTransientError = false;
  let anyCompleted = false;

  for (const host of ptrHostnames.slice(0, MAX_FCRDNS_HOSTS)) {
    try {
      const ips = await forwardLookup(host, family);
      anyCompleted = true;
      for (const candidate of ips) {
        resolvedSet.add(candidate);
        if (normalizeIpForCompare(candidate) === normalizedTarget) {
          return {
            fcrdnsValid: true,
            fcrdnsMatchedHost: host,
            fcrdnsResolvedIps: [...resolvedSet].slice(0, 8),
            hadTransientError: false,
          };
        }
      }
    } catch (err) {
      const cls = classifyDnsError(err);
      if (cls === 'TIMEOUT' || cls === 'SERVFAIL' || cls === 'REFUSED') {
        hadTransientError = true;
      } else {
        anyCompleted = true;
      }
    }
  }

  if (hadTransientError && !anyCompleted) {
    return {
      fcrdnsValid: null,
      fcrdnsMatchedHost: null,
      fcrdnsResolvedIps: [...resolvedSet].slice(0, 8),
      hadTransientError: true,
    };
  }

  return {
    fcrdnsValid: false,
    fcrdnsMatchedHost: null,
    fcrdnsResolvedIps: [...resolvedSet].slice(0, 8),
    hadTransientError,
  };
}

/**
 * Pure deterministic evaluator for dangling CNAME / subdomain takeover risk.
 */
export function evaluateDanglingCname(
  cnameTargets: readonly string[],
  targetResolved: boolean,
  targetErrorClass: DnsRecordErrorClass
): DanglingCnameInfo {
  const primaryTarget = cnameTargets[0] ?? null;
  if (!primaryTarget) {
    return {
      detected: false,
      status: 'INFO',
      cnameTarget: null,
      notes: [],
    };
  }

  if (targetResolved) {
    return {
      detected: false,
      status: 'PASS',
      cnameTarget: primaryTarget,
      targetErrorClass: 'OK',
      notes: [`CNAME target ${primaryTarget} resolves normally.`],
    };
  }

  if (targetErrorClass === 'NXDOMAIN') {
    return {
      detected: true,
      status: 'FAIL',
      cnameTarget: primaryTarget,
      targetErrorClass: 'NXDOMAIN',
      notes: [
        `Dangling CNAME detected: target ${primaryTarget} returned NXDOMAIN (high-severity subdomain takeover risk if hosted on an unclaimed third-party service).`,
      ],
    };
  }

  if (
    targetErrorClass === 'TIMEOUT' ||
    targetErrorClass === 'SERVFAIL' ||
    targetErrorClass === 'REFUSED'
  ) {
    return {
      detected: false,
      status: 'UNAVAILABLE',
      cnameTarget: primaryTarget,
      targetErrorClass,
      notes: [`CNAME target ${primaryTarget} could not be verified (${targetErrorClass}).`],
    };
  }

  return {
    detected: false,
    status: 'WARN',
    cnameTarget: primaryTarget,
    targetErrorClass,
    notes: [`CNAME target ${primaryTarget} returned no A/AAAA records (${targetErrorClass}).`],
  };
}

export function evaluateMxReadiness(mx: readonly MxRecordInfo[]): MxReadinessInfo {
  const totalCount = mx.length;
  if (totalCount === 0) {
    return {
      status: 'NOT_CONFIGURED',
      resolvableCount: 0,
      testedCount: 0,
      totalCount: 0,
      unresolvableHosts: [],
      isNullMx: false,
      notes: [
        'No MX records published. This is normal for web-only domains that do not receive email.',
      ],
    };
  }

  // RFC 7505 Null MX: single record "0 ." normalized to empty exchange string
  if (totalCount === 1 && mx[0]!.priority === 0 && mx[0]!.exchange === '') {
    return {
      status: 'INFO',
      resolvableCount: 0,
      testedCount: 1,
      totalCount: 1,
      unresolvableHosts: [],
      isNullMx: true,
      notes: ['Null MX (0 .) published per RFC 7505: domain explicitly declines incoming email.'],
    };
  }

  const tested = mx.filter((m) => m.tested);
  const testedCount = tested.length;
  const resolvableCount = tested.filter((m) => m.resolvable).length;
  const unresolvableHosts = tested
    .filter((m) => !m.resolvable)
    .map((m) => m.exchange || '(empty)');
  const bareIpHosts = tested.filter((m) => m.exchange && net.isIP(m.exchange) !== 0).map((m) => m.exchange);
  const notes: string[] = [];

  if (bareIpHosts.length > 0) {
    notes.push(
      `Invalid RFC 2181 MX target(s) using bare IP address instead of hostname: ${bareIpHosts.join(', ')}`
    );
  }

  if (testedCount < totalCount) {
    notes.push(`Tested ${testedCount} of ${totalCount} published MX records (sorted by priority).`);
  }

  if (testedCount > 0 && resolvableCount === 0) {
    const allTimedOut = tested.every(
      (m) => m.errorClass === 'TIMEOUT' || m.errorClass === 'SERVFAIL' || m.errorClass === 'REFUSED'
    );
    if (allTimedOut) {
      notes.push(`MX host resolution timed out or failed upstream for: ${unresolvableHosts.join(', ')}`);
      return {
        status: 'UNAVAILABLE',
        resolvableCount,
        testedCount,
        totalCount,
        unresolvableHosts,
        isNullMx: false,
        notes,
      };
    }

    notes.push(
      `None of the ${testedCount} tested MX mail host(s) resolved to an IP address: ${unresolvableHosts.join(', ')}`
    );
    return {
      status: 'FAIL',
      resolvableCount,
      testedCount,
      totalCount,
      unresolvableHosts,
      isNullMx: false,
      notes,
    };
  }

  if (unresolvableHosts.length > 0) {
    notes.push(
      `Partial MX resolution (${resolvableCount}/${testedCount} resolvable). Unresolvable host(s): ${unresolvableHosts.join(', ')}`
    );
    return {
      status: 'WARN',
      resolvableCount,
      testedCount,
      totalCount,
      unresolvableHosts,
      isNullMx: false,
      notes,
    };
  }

  return {
    status: 'PASS',
    resolvableCount,
    testedCount,
    totalCount,
    unresolvableHosts: [],
    isNullMx: false,
    notes,
  };
}

export interface DnsSnapshotInput {
  domain: string;
  observedAt: string;
  resolversUsed: string[];
  a: string[];
  aErrorClass: DnsRecordErrorClass;
  aErrorCode?: string;
  aaaa: string[];
  aaaaErrorClass: DnsRecordErrorClass;
  aaaaErrorCode?: string;
  cname: string[];
  cnameErrorClass: DnsRecordErrorClass;
  cnameErrorCode?: string;
  mx: MxRecordInfo[];
  mxErrorClass: DnsRecordErrorClass;
  mxErrorCode?: string;
  ns: string[];
  nsErrorClass: DnsRecordErrorClass;
  nsErrorCode?: string;
  txt: string[];
  txtErrorClass: DnsRecordErrorClass;
  txtErrorCode?: string;
  soa: SoaRecordInfo | null;
  soaErrorClass: DnsRecordErrorClass;
  soaErrorCode?: string;
  ptr: PtrRecordInfo[];
  danglingCname?: DanglingCnameInfo;
  durationMs: number;
}

function isTransientDnsError(cls: DnsRecordErrorClass): boolean {
  return cls === 'TIMEOUT' || cls === 'SERVFAIL' || cls === 'REFUSED';
}

function makeRecordDiag(
  type: DnsRecordDiagnostic['type'],
  count: number,
  errorClass: DnsRecordErrorClass,
  errorCode?: string
): DnsRecordDiagnostic {
  if (count > 0) {
    return { type, status: 'PASS', errorClass: 'OK', count };
  }
  if (isTransientDnsError(errorClass)) {
    return { type, status: 'UNAVAILABLE', errorClass, count: 0, errorCode };
  }
  if (errorClass === 'NXDOMAIN') {
    return { type, status: 'FAIL', errorClass, count: 0, errorCode };
  }
  return { type, status: 'NOT_CONFIGURED', errorClass, count: 0, errorCode };
}

/**
 * Pure deterministic evaluator for DNS snapshots.
 * Keeps domain availability, IPv4/IPv6 connectivity, NS redundancy, and email MX availability cleanly separated.
 */
export function evaluateDnsSnapshot(input: DnsSnapshotInput): DnsCheckResult {
  const { a, aaaa, cname, mx, ns, txt, soa, ptr } = input;
  const recordDiagnostics: DnsRecordDiagnostic[] = [
    makeRecordDiag('A', a.length, input.aErrorClass, input.aErrorCode),
    makeRecordDiag('AAAA', aaaa.length, input.aaaaErrorClass, input.aaaaErrorCode),
    makeRecordDiag('CNAME', cname.length, input.cnameErrorClass, input.cnameErrorCode),
    makeRecordDiag('MX', mx.length, input.mxErrorClass, input.mxErrorCode),
    makeRecordDiag('NS', ns.length, input.nsErrorClass, input.nsErrorCode),
    makeRecordDiag('TXT', txt.length, input.txtErrorClass, input.txtErrorCode),
    makeRecordDiag('SOA', soa ? 1 : 0, input.soaErrorClass, input.soaErrorCode),
  ];

  const ipv4Status: CheckStatus =
    a.length > 0
      ? 'PASS'
      : isTransientDnsError(input.aErrorClass)
        ? 'UNAVAILABLE'
        : 'NOT_CONFIGURED';

  const ipv6Status: CheckStatus =
    aaaa.length > 0
      ? 'PASS'
      : isTransientDnsError(input.aaaaErrorClass)
        ? 'UNAVAILABLE'
        : 'NOT_CONFIGURED';

  const mxReadiness: MxReadinessInfo =
    mx.length === 0 && isTransientDnsError(input.mxErrorClass)
      ? {
          status: 'UNAVAILABLE',
          resolvableCount: 0,
          testedCount: 0,
          totalCount: 0,
          unresolvableHosts: [],
          isNullMx: false,
          notes: [`MX lookup could not be verified (${input.mxErrorClass})`],
        }
      : evaluateMxReadiness(mx);

  const mailProvider = detectPrimaryMailProvider(mx.map((m) => m.exchange).filter(Boolean));
  const notes: string[] = [];
  const limitations: string[] = [
    `Observed via recursive resolver(s) ${input.resolversUsed.join(', ')} at ${input.observedAt}. DNS propagation and geo-routed answers may differ across regions.`,
  ];

  const hasAnyRecord =
    a.length > 0 ||
    aaaa.length > 0 ||
    cname.length > 0 ||
    mx.length > 0 ||
    ns.length > 0 ||
    soa !== null ||
    txt.length > 0;

  const coreErrors = [input.aErrorClass, input.aaaaErrorClass, input.nsErrorClass, input.soaErrorClass];
  const anyTransientCoreError = coreErrors.some(isTransientDnsError);
  const isNxdomain =
    !hasAnyRecord &&
    !anyTransientCoreError &&
    coreErrors.some((c) => c === 'NXDOMAIN');

  let domainAvailability: CheckStatus;
  if (hasAnyRecord) {
    domainAvailability = 'PASS';
  } else if (anyTransientCoreError) {
    domainAvailability = 'UNAVAILABLE';
  } else {
    domainAvailability = 'FAIL';
  }

  let nsRedundancyStatus: CheckStatus;
  if (ns.length >= 2) {
    nsRedundancyStatus = 'PASS';
  } else if (ns.length === 1) {
    nsRedundancyStatus = 'WARN';
  } else if (isTransientDnsError(input.nsErrorClass)) {
    nsRedundancyStatus = 'UNAVAILABLE';
  } else if (hasAnyRecord) {
    // Subdomains or CNAME targets legitimately inherit parent-zone NS records
    nsRedundancyStatus = cname.length > 0 ? 'INFO' : 'NOT_CONFIGURED';
  } else {
    nsRedundancyStatus = 'FAIL';
  }

  const emailAvailability: CheckStatus = mxReadiness.status;

  let status: CheckStatus = 'PASS';

  if (domainAvailability === 'UNAVAILABLE') {
    status = 'UNAVAILABLE';
    const transientTypes = recordDiagnostics
      .filter((d) => isTransientDnsError(d.errorClass))
      .map((d) => `${d.type}:${d.errorClass}`);
    notes.push(
      `Authoritative DNS did not respond reliably (${transientTypes.join(', ') || 'TIMEOUT/SERVFAIL'}). Missing records cannot be inferred from resolver errors.`
    );
  } else if (domainAvailability === 'FAIL') {
    status = 'FAIL';
    notes.push(
      isNxdomain
        ? 'Domain returned NXDOMAIN (no DNS zone or records exist in public DNS).'
        : 'No DNS records (A, AAAA, CNAME, MX, NS, SOA, TXT) were returned for this hostname.'
    );
  } else {
    // Domain exists in DNS — keep domain availability, web records, NS redundancy, and MX clearly separated
    if (a.length === 0 && aaaa.length === 0 && cname.length === 0) {
      status = 'WARN';
      notes.push(
        'No web addressing records (A, AAAA, or CNAME) found on this hostname, though other DNS records exist.'
      );
    } else if (a.length === 0 && aaaa.length > 0) {
      notes.push('IPv6-only configuration (AAAA present without IPv4 A record).');
    } else if (a.length > 0 && aaaa.length === 0) {
      notes.push('IPv4 (A) configured; IPv6 (AAAA) is not configured.');
    }

    if (cname.length > 0) {
      notes.push(`CNAME alias points to ${cname.join(', ')}.`);
    }

    if (input.danglingCname?.detected) {
      status = 'FAIL';
      notes.push(...input.danglingCname.notes);
    } else if (input.danglingCname?.status === 'WARN') {
      if (status === 'PASS') status = 'WARN';
      notes.push(...input.danglingCname.notes);
    }

    if (nsRedundancyStatus === 'WARN') {
      if (status === 'PASS') status = 'WARN';
      notes.push(
        'Only 1 nameserver returned (RFC 2182 recommends at least 2 geographically diverse nameservers for redundancy). DNS is still available.'
      );
    } else if (nsRedundancyStatus === 'UNAVAILABLE') {
      notes.push('Nameserver (NS) redundancy could not be checked due to resolver timeout/error.');
    }

    if (mxReadiness.status === 'FAIL' || mxReadiness.status === 'WARN') {
      // Surface MX routing issue in notes without marking domain DNS unavailable
      notes.push(...mxReadiness.notes);
    } else if (mxReadiness.status === 'INFO' || mxReadiness.status === 'NOT_CONFIGURED') {
      notes.push(...mxReadiness.notes);
    }

    const fcrdnsFailures = ptr.filter((p) => p.fcrdnsValid === false);
    if (fcrdnsFailures.length > 0) {
      notes.push(
        `FCrDNS mismatch on ${fcrdnsFailures.map((p) => p.ip).join(', ')}: PTR hostname does not resolve back to the IP (outbound mail rejection risk on Gmail and strict receivers).`
      );
    } else if (ptr.length > 0 && ptr.every((p) => p.hostnames.length === 0)) {
      notes.push(
        'No reverse DNS (PTR) record found for resolved A/AAAA IP(s) (optional for web servers; outbound mail rejection risk for dedicated mail servers).'
      );
    }
  }

  return {
    status,
    durationMs: input.durationMs,
    observedAt: input.observedAt,
    resolversUsed: input.resolversUsed,
    domainAvailability,
    emailAvailability,
    ipv4Status,
    ipv6Status,
    nsRedundancyStatus,
    a,
    aaaa,
    cname,
    mx,
    mxReadiness,
    mailProvider,
    ns,
    txt,
    soa,
    ptr,
    ...(input.danglingCname ? { danglingCname: input.danglingCname } : {}),
    recordDiagnostics,
    notes,
    limitations,
  };
}

export async function checkDns(
  domain: string,
  timeoutMs = DNS_TIMEOUT_MS
): Promise<DnsCheckResult> {
  const started = performance.now();
  const observedAt = new Date().toISOString();
  const resolversUsed = getConfiguredDnsServers();

  try {
    return await withTimeout(
      async (signal) => {
        const resolver = createPublicResolver(Math.max(1_500, timeoutMs - 500));
        const onAbort = () => {
          try {
            resolver.cancel();
          } catch {
            // ignore cancel error
          }
        };
        signal.addEventListener('abort', onAbort, { once: true });

        try {
          const [aRes, aaaaRes, cnameRes, mxRes, nsRes, txtRes, soaRes] = await Promise.allSettled([
            resolver.resolve4(domain),
            resolver.resolve6(domain),
            resolver.resolveCname(domain),
            resolver.resolveMx(domain),
            resolver.resolveNs(domain),
            resolver.resolveTxt(domain),
            resolver.resolveSoa(domain),
          ]);

          const a = aRes.status === 'fulfilled' ? aRes.value.slice(0, 16) : [];
          const aaaa = aaaaRes.status === 'fulfilled' ? aaaaRes.value.slice(0, 16) : [];
          const cname =
            cnameRes.status === 'fulfilled'
              ? cnameRes.value.map((c) => c.toLowerCase().replace(/\.+$/, '')).slice(0, 8)
              : [];

          const mxRaw =
            mxRes.status === 'fulfilled'
              ? [...mxRes.value].sort((x, y) => x.priority - y.priority).slice(0, 12)
              : [];

          const forwardLookup: ForwardIpLookupFn = async (host, family) =>
            family === 'IPv6' ? resolver.resolve6(host) : resolver.resolve4(host);

          const ptrTargets: Array<{ ip: string; ipFamily: 'IPv4' | 'IPv6' }> = [
            ...a.slice(0, MAX_PTR_IPS_PER_FAMILY).map((ip) => ({ ip, ipFamily: 'IPv4' as const })),
            ...aaaa
              .slice(0, MAX_PTR_IPS_PER_FAMILY)
              .map((ip) => ({ ip, ipFamily: 'IPv6' as const })),
          ];

          const checkCnameTarget = async (): Promise<DanglingCnameInfo | undefined> => {
            if (cname.length === 0) return undefined;
            const target = cname[0]!;
            const [tv4, tv6, tcname] = await Promise.allSettled([
              resolver.resolve4(target),
              resolver.resolve6(target),
              resolver.resolveCname(target),
            ]);
            const resolved =
              (tv4.status === 'fulfilled' && tv4.value.length > 0) ||
              (tv6.status === 'fulfilled' && tv6.value.length > 0) ||
              (tcname.status === 'fulfilled' && tcname.value.length > 0);
            if (resolved) {
              return evaluateDanglingCname(cname, true, 'OK');
            }
            const classes = [
              tv4.status === 'rejected' ? classifyDnsError(tv4.reason) : 'NODATA',
              tv6.status === 'rejected' ? classifyDnsError(tv6.reason) : 'NODATA',
              tcname.status === 'rejected' ? classifyDnsError(tcname.reason) : 'NODATA',
            ];
            const errCls: DnsRecordErrorClass = classes.includes('NXDOMAIN')
              ? 'NXDOMAIN'
              : classes.find(isTransientDnsError) ?? 'NODATA';
            return evaluateDanglingCname(cname, false, errCls);
          };

          // Resolve MX mail hostnames, IPv4+IPv6 PTR/FCrDNS, and CNAME target concurrently
          const [mx, ptr, danglingCname] = await Promise.all([
            Promise.all(
              mxRaw.map(async (rec, idx): Promise<MxRecordInfo> => {
                const exchange = rec.exchange.toLowerCase().replace(/\.+$/, '');
                const provider = exchange ? detectMailProvider(exchange) : null;

                // RFC 7505 Null MX
                if (!exchange) {
                  return {
                    exchange,
                    priority: rec.priority,
                    provider: null,
                    resolvedIps: [],
                    resolvable: false,
                    tested: true,
                    errorClass: 'OK',
                  };
                }

                // RFC 2181 bare IP violation
                if (net.isIP(exchange) !== 0) {
                  return {
                    exchange,
                    priority: rec.priority,
                    provider,
                    resolvedIps: [],
                    resolvable: false,
                    tested: true,
                    errorClass: 'UNKNOWN',
                  };
                }

                if (idx >= MAX_MX_RESOLVE) {
                  return {
                    exchange,
                    priority: rec.priority,
                    provider,
                    resolvedIps: [],
                    resolvable: true,
                    tested: false,
                  };
                }

                const [v4, v6] = await Promise.allSettled([
                  resolver.resolve4(exchange),
                  resolver.resolve6(exchange),
                ]);
                const ipv4 = v4.status === 'fulfilled' ? v4.value : [];
                const ipv6 = v6.status === 'fulfilled' ? v6.value : [];
                const resolvedIps = [...ipv4, ...ipv6].slice(0, 4);
                const errCls: DnsRecordErrorClass =
                  resolvedIps.length > 0
                    ? 'OK'
                    : v4.status === 'rejected'
                      ? classifyDnsError(v4.reason)
                      : v6.status === 'rejected'
                        ? classifyDnsError(v6.reason)
                        : 'NODATA';

                return {
                  exchange,
                  priority: rec.priority,
                  provider,
                  resolvedIps,
                  resolvable: resolvedIps.length > 0,
                  tested: true,
                  errorClass: errCls,
                };
              })
            ),
            Promise.all(
              ptrTargets.map(async ({ ip, ipFamily }): Promise<PtrRecordInfo> => {
                try {
                  const hosts = (await resolver.reverse(ip))
                    .map((h) => h.toLowerCase().replace(/\.+$/, ''))
                    .slice(0, 5);
                  if (hosts.length === 0) {
                    return {
                      ip,
                      ipFamily,
                      hostnames: [],
                      status: 'NOT_CONFIGURED',
                      fcrdnsValid: null,
                      error: 'No PTR record published for IP',
                    };
                  }

                  const fcrdns = await verifyFcrdns(ip, hosts, forwardLookup);
                  const ptrStatus: CheckStatus =
                    fcrdns.fcrdnsValid === false ? 'WARN' : 'PASS';
                  return {
                    ip,
                    ipFamily,
                    hostnames: hosts,
                    status: ptrStatus,
                    fcrdnsValid: fcrdns.fcrdnsValid,
                    fcrdnsMatchedHost: fcrdns.fcrdnsMatchedHost,
                    fcrdnsResolvedIps: fcrdns.fcrdnsResolvedIps,
                    ...(fcrdns.fcrdnsValid === false
                      ? {
                          error:
                            'FCrDNS mismatch: PTR hostname does not resolve back to this IP (outbound mail rejection risk)',
                        }
                      : {}),
                  };
                } catch (err) {
                  const errCls = classifyDnsError(err);
                  if (errCls === 'NXDOMAIN' || errCls === 'NODATA') {
                    return {
                      ip,
                      ipFamily,
                      hostnames: [],
                      status: 'NOT_CONFIGURED',
                      fcrdnsValid: null,
                      error: 'No PTR record published for IP',
                    };
                  }
                  return {
                    ip,
                    ipFamily,
                    hostnames: [],
                    status: 'UNAVAILABLE',
                    fcrdnsValid: null,
                    error: `Reverse lookup unavailable (${errCls})`,
                  };
                }
              })
            ),
            checkCnameTarget(),
          ]);

          const ns =
            nsRes.status === 'fulfilled'
              ? nsRes.value.map((n) => n.toLowerCase().replace(/\.+$/, '')).slice(0, 12)
              : [];

          const txt =
            txtRes.status === 'fulfilled'
              ? txtRes.value.map((chunks) => chunks.join('')).slice(0, 20)
              : [];

          let soa: SoaRecordInfo | null = null;
          if (soaRes.status === 'fulfilled') {
            soa = {
              nsname: soaRes.value.nsname.toLowerCase().replace(/\.+$/, ''),
              hostmaster: soaRes.value.hostmaster.toLowerCase().replace(/\.+$/, ''),
              serial: soaRes.value.serial,
              refresh: soaRes.value.refresh,
              retry: soaRes.value.retry,
              expire: soaRes.value.expire,
              minttl: soaRes.value.minttl,
            };
          }

          return evaluateDnsSnapshot({
            domain,
            observedAt,
            resolversUsed,
            a,
            aErrorClass: aRes.status === 'fulfilled' ? 'OK' : classifyDnsError(aRes.reason),
            aErrorCode: aRes.status === 'rejected' ? getDnsErrorCode(aRes.reason) : undefined,
            aaaa,
            aaaaErrorClass: aaaaRes.status === 'fulfilled' ? 'OK' : classifyDnsError(aaaaRes.reason),
            aaaaErrorCode: aaaaRes.status === 'rejected' ? getDnsErrorCode(aaaaRes.reason) : undefined,
            cname,
            cnameErrorClass: cnameRes.status === 'fulfilled' ? 'OK' : classifyDnsError(cnameRes.reason),
            cnameErrorCode: cnameRes.status === 'rejected' ? getDnsErrorCode(cnameRes.reason) : undefined,
            mx,
            mxErrorClass: mxRes.status === 'fulfilled' ? 'OK' : classifyDnsError(mxRes.reason),
            mxErrorCode: mxRes.status === 'rejected' ? getDnsErrorCode(mxRes.reason) : undefined,
            ns,
            nsErrorClass: nsRes.status === 'fulfilled' ? 'OK' : classifyDnsError(nsRes.reason),
            nsErrorCode: nsRes.status === 'rejected' ? getDnsErrorCode(nsRes.reason) : undefined,
            txt,
            txtErrorClass: txtRes.status === 'fulfilled' ? 'OK' : classifyDnsError(txtRes.reason),
            txtErrorCode: txtRes.status === 'rejected' ? getDnsErrorCode(txtRes.reason) : undefined,
            soa,
            soaErrorClass: soaRes.status === 'fulfilled' ? 'OK' : classifyDnsError(soaRes.reason),
            soaErrorCode: soaRes.status === 'rejected' ? getDnsErrorCode(soaRes.reason) : undefined,
            ptr,
            danglingCname,
            durationMs: Math.round(performance.now() - started),
          });
        } finally {
          signal.removeEventListener('abort', onAbort);
        }
      },
      timeoutMs,
      `DNS check (${domain})`
    );
  } catch (err) {
    const timedOut = err instanceof TimeoutError;
    const message = sanitizePublicErrorMessage(
      err instanceof Error ? err.message : 'DNS lookup timed out',
      'DNS lookup timed out'
    );
    return {
      status: 'UNAVAILABLE',
      durationMs: Math.round(performance.now() - started),
      timedOut,
      timeoutMs,
      observedAt,
      resolversUsed,
      domainAvailability: 'UNAVAILABLE',
      emailAvailability: 'UNAVAILABLE',
      ipv4Status: 'UNAVAILABLE',
      ipv6Status: 'UNAVAILABLE',
      nsRedundancyStatus: 'UNAVAILABLE',
      a: [],
      aaaa: [],
      cname: [],
      mx: [],
      mxReadiness: {
        status: 'UNAVAILABLE',
        resolvableCount: 0,
        testedCount: 0,
        totalCount: 0,
        unresolvableHosts: [],
        isNullMx: false,
        notes: [message],
      },
      mailProvider: null,
      ns: [],
      txt: [],
      soa: null,
      ptr: [],
      recordDiagnostics: [],
      notes: [message],
      limitations: [
        'DNS lookup timed out before authoritative results could be verified. Timeout does not mean records are missing.',
      ],
      error: message,
    };
  }
}
