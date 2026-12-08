import crypto from 'node:crypto';
import net from 'node:net';
import { TimeoutError, withTimeout } from '../dsa/workerPool.js';
import {
  classifyDnsError,
  createPublicResolver,
  getDnsErrorCode,
  resolvePublicIp,
} from '../utils/dnsResolver.js';
import {
  isPrivateOrReservedIp,
  pinnedRequest,
  sanitizePublicErrorMessage,
} from '../utils/networkGuard.js';
import { normalizeRdapTarget } from './rdap.js';
import type {
  BimiResult,
  CheckStatus,
  DkimResult,
  DmarcResult,
  EmailAuthCheckResult,
  MtaStsResult,
  SpfHop,
  SpfResult,
  TlsRptResult,
} from '../types/diagnostics.js';

export const EMAIL_AUTH_TIMEOUT_MS = 5_000;
export const RFC7208_MAX_SPF_LOOKUPS = 10;
export const RFC7208_MAX_VOID_LOOKUPS = 2;

export type TxtLookupFn = (hostname: string) => Promise<string[]>;
export type CnameLookupFn = (hostname: string) => Promise<string[]>;
export type VoidProbeFn = (
  hostname: string,
  type: 'A' | 'MX'
) => Promise<'FOUND' | 'VOID' | 'ERROR'>;
export type PolicyFetchFn = (
  url: string,
  signal: AbortSignal
) => Promise<{ statusCode: number; body: string } | null>;

function isValidIpv4Cidr(spec: string): boolean {
  const parts = spec.split('/');
  if (parts.length > 2) return false;
  if (!net.isIPv4(parts[0] ?? '')) return false;
  if (parts.length === 2) {
    if (!/^\d{1,2}$/.test(parts[1] ?? '')) return false;
    const prefix = Number.parseInt(parts[1]!, 10);
    if (prefix < 0 || prefix > 32) return false;
  }
  return true;
}

function isValidIpv6Cidr(spec: string): boolean {
  const parts = spec.split('/');
  if (parts.length > 2) return false;
  if (!net.isIPv6(parts[0] ?? '')) return false;
  if (parts.length === 2) {
    if (!/^\d{1,3}$/.test(parts[1] ?? '')) return false;
    const prefix = Number.parseInt(parts[1]!, 10);
    if (prefix < 0 || prefix > 128) return false;
  }
  return true;
}

function isValidSpfDomainSpec(spec: string): boolean {
  if (!spec) return false;
  if (spec.includes('%')) return true; // RFC 7208 macro expansion
  const stripped = spec.split('/')[0] ?? '';
  return /^[a-z0-9_.-]+$/i.test(stripped) && stripped.includes('.');
}

function validateSpfToken(
  token: string
): { valid: boolean; kind: 'all' | 'include' | 'redirect' | 'a' | 'mx' | 'ptr' | 'exists' | 'ip4' | 'ip6' | 'exp' | 'unknown'; target?: string } {
  const lower = token.toLowerCase();
  if (/^[+\-~?]?all$/.test(lower)) {
    return { valid: true, kind: 'all' };
  }

  // Modifiers (no leading qualifier allowed per RFC 7208 §4.6.1)
  if (lower.startsWith('redirect=')) {
    const target = lower.slice('redirect='.length).trim();
    return { valid: isValidSpfDomainSpec(target), kind: 'redirect', target };
  }
  if (lower.startsWith('exp=')) {
    const target = lower.slice('exp='.length).trim();
    return { valid: isValidSpfDomainSpec(target), kind: 'exp', target };
  }

  // Strip optional leading qualifier (+, -, ~, ?)
  const bare = /^[+\-~?]/.test(lower) ? lower.slice(1) : lower;

  if (bare.startsWith('include:')) {
    const target = bare.slice('include:'.length).trim();
    return { valid: isValidSpfDomainSpec(target), kind: 'include', target };
  }
  if (bare.startsWith('ip4:')) {
    const spec = bare.slice('ip4:'.length).trim();
    return { valid: isValidIpv4Cidr(spec), kind: 'ip4', target: spec };
  }
  if (bare.startsWith('ip6:')) {
    const spec = bare.slice('ip6:'.length).trim();
    return { valid: isValidIpv6Cidr(spec), kind: 'ip6', target: spec };
  }
  if (bare === 'a' || bare.startsWith('a:') || bare.startsWith('a/')) {
    const target = bare.startsWith('a:') ? bare.slice(2).split('/')[0] : undefined;
    const valid = target ? isValidSpfDomainSpec(target) : /^a(?:\/\d{1,3}(?:\/\/\d{1,3})?)?$/.test(bare);
    return { valid, kind: 'a', target };
  }
  if (bare === 'mx' || bare.startsWith('mx:') || bare.startsWith('mx/')) {
    const target = bare.startsWith('mx:') ? bare.slice(3).split('/')[0] : undefined;
    const valid = target ? isValidSpfDomainSpec(target) : /^mx(?:\/\d{1,3}(?:\/\/\d{1,3})?)?$/.test(bare);
    return { valid, kind: 'mx', target };
  }
  if (bare === 'ptr' || bare.startsWith('ptr:')) {
    const target = bare.startsWith('ptr:') ? bare.slice(4).trim() : undefined;
    return { valid: target ? isValidSpfDomainSpec(target) : true, kind: 'ptr', target };
  }
  if (bare.startsWith('exists:')) {
    const target = bare.slice('exists:'.length).trim();
    return { valid: isValidSpfDomainSpec(target), kind: 'exists', target };
  }

  // Unknown modifier (name=value) is ignored per RFC 7208 §6, unknown mechanism is PermError
  if (/^[a-z][a-z0-9_.-]*=.+$/i.test(lower)) {
    return { valid: true, kind: 'exp' };
  }

  return { valid: false, kind: 'unknown' };
}

/**
 * Recursive SPF Resolver — DFS with Cycle Detection over Directed Graph.
 *
 * Complexity: O(V + E) bounded strictly by RFC 7208's 10 DNS-querying term limit.
 * Tracks void lookups (RFC 7208 §4.6.4), validates mechanism syntax, follows redirect=,
 * and clearly distinguishes syntactically valid permissive `+all` from syntax errors.
 */
export async function resolveSpfGraph(
  rootDomain: string,
  lookupTxt: TxtLookupFn,
  options?: { probeVoid?: VoidProbeFn }
): Promise<SpfResult> {
  const visited = new Set<string>();
  const activeStack = new Set<string>();
  const stackOrder: string[] = [];
  const chain: SpfHop[] = [];
  const notes: string[] = [];
  const invalidMechanisms: string[] = [];
  const limitations: string[] = [
    'Macro-expanded SPF mechanisms (containing %) cannot be statically expanded without a live sending IP.',
  ];

  const state: {
    lookupCount: number;
    voidLookupCount: number;
    rootRecord: string | null;
    allQualifier: SpfResult['allQualifier'];
    hasRedirect: boolean;
    loopDetected: boolean;
    loopPath: string[] | undefined;
    multipleSpfError: boolean;
    lookupLimitExceeded: boolean;
    dnsUnavailable: boolean;
    syntaxValid: boolean;
  } = {
    lookupCount: 0,
    voidLookupCount: 0,
    rootRecord: null,
    allQualifier: 'none',
    hasRedirect: false,
    loopDetected: false,
    loopPath: undefined,
    multipleSpfError: false,
    lookupLimitExceeded: false,
    dnsUnavailable: false,
    syntaxValid: true,
  };

  async function dfs(domain: string, depth: number, viaRedirect: boolean): Promise<void> {
    const normalized = domain.toLowerCase().replace(/\.+$/, '');

    if (activeStack.has(normalized)) {
      state.loopDetected = true;
      const cycleStart = stackOrder.indexOf(normalized);
      state.loopPath = [...stackOrder.slice(Math.max(0, cycleStart)), normalized];
      notes.push(`Circular SPF include/redirect loop detected: ${state.loopPath.join(' -> ')}`);
      return;
    }

    if (visited.has(normalized)) {
      return;
    }

    if (state.lookupCount > RFC7208_MAX_SPF_LOOKUPS) {
      state.lookupLimitExceeded = true;
      return;
    }

    visited.add(normalized);
    activeStack.add(normalized);
    stackOrder.push(normalized);

    let txtRecords: string[];
    try {
      txtRecords = await lookupTxt(normalized);
    } catch (err) {
      const errClass = classifyDnsError(err);
      const code = getDnsErrorCode(err);
      if (depth === 0 && (errClass === 'TIMEOUT' || errClass === 'SERVFAIL' || errClass === 'REFUSED')) {
        state.dnsUnavailable = true;
      } else if (depth > 0 && (errClass === 'NXDOMAIN' || errClass === 'NODATA')) {
        state.voidLookupCount++;
      }
      chain.push({
        domain: normalized,
        record: null,
        mechanisms: [],
        depth,
        voidLookup: depth > 0 && (errClass === 'NXDOMAIN' || errClass === 'NODATA'),
        error: code,
      });
      activeStack.delete(normalized);
      stackOrder.pop();
      return;
    }

    const spfRecords = txtRecords.filter((rec) => /^v=spf1(?:\s|$)/i.test(rec.trim()));
    if (spfRecords.length === 0) {
      if (depth > 0) {
        state.voidLookupCount++;
      }
      chain.push({
        domain: normalized,
        record: null,
        mechanisms: [],
        depth,
        voidLookup: depth > 0,
        error: depth === 0 ? 'NO_SPF_RECORD' : 'INCLUDE_MISSING_SPF',
      });
      activeStack.delete(normalized);
      stackOrder.pop();
      return;
    }

    if (spfRecords.length > 1) {
      state.multipleSpfError = true;
      state.syntaxValid = false;
      notes.push(
        `Multiple v=spf1 TXT records found on ${normalized} (RFC 7208 §3.2 PermError)`
      );
    }

    const spfRecord = spfRecords[0]!.trim();
    if (depth === 0) {
      state.rootRecord = spfRecord;
    }

    const tokens = spfRecord.split(/\s+/).slice(1).filter(Boolean);
    const hop: SpfHop = {
      domain: normalized,
      record: spfRecord,
      mechanisms: tokens,
      depth,
    };
    chain.push(hop);

    const includesToVisit: string[] = [];
    let redirectTarget: string | null = null;
    let redirectCount = 0;

    for (const rawToken of tokens) {
      const parsed = validateSpfToken(rawToken);
      const lower = rawToken.toLowerCase();

      if (!parsed.valid) {
        state.syntaxValid = false;
        invalidMechanisms.push(rawToken);
        notes.push(`Invalid SPF mechanism or syntax "${rawToken}" on ${normalized}`);
        continue;
      }

      if (parsed.kind === 'all') {
        // Capture root all qualifier, or redirect target's all qualifier if root had no all
        if (depth === 0 || (viaRedirect && state.allQualifier === 'none')) {
          if (lower === '-all') state.allQualifier = '-all';
          else if (lower === '~all') state.allQualifier = '~all';
          else if (lower === '?all') state.allQualifier = '?all';
          else state.allQualifier = '+all';
        }
        continue;
      }

      if (parsed.kind === 'include') {
        state.lookupCount++;
        const target = parsed.target ?? '';
        if (state.lookupCount > RFC7208_MAX_SPF_LOOKUPS) {
          state.lookupLimitExceeded = true;
          notes.push(
            `SPF exceeded RFC 7208 mandatory limit of ${RFC7208_MAX_SPF_LOOKUPS} DNS-querying terms (short-circuited at include:${target})`
          );
          break;
        }
        if (target && !target.includes('%')) {
          includesToVisit.push(target);
        }
      } else if (parsed.kind === 'redirect') {
        redirectCount++;
        if (redirectCount > 1) {
          state.syntaxValid = false;
          invalidMechanisms.push(rawToken);
          notes.push(`Duplicate redirect= modifier on ${normalized} (RFC 7208 §6.1 PermError)`);
          continue;
        }
        if (depth === 0) state.hasRedirect = true;
        state.lookupCount++;
        const target = parsed.target ?? '';
        if (state.lookupCount > RFC7208_MAX_SPF_LOOKUPS) {
          state.lookupLimitExceeded = true;
          notes.push(
            `SPF exceeded RFC 7208 mandatory limit of ${RFC7208_MAX_SPF_LOOKUPS} DNS-querying terms (short-circuited at redirect=${target})`
          );
          break;
        }
        if (target && !target.includes('%')) {
          redirectTarget = target;
        }
      } else if (
        parsed.kind === 'a' ||
        parsed.kind === 'mx' ||
        parsed.kind === 'ptr' ||
        parsed.kind === 'exists'
      ) {
        state.lookupCount++;
        if (parsed.kind === 'ptr') {
          notes.push(`Deprecated 'ptr' mechanism used on ${normalized} (RFC 7208 §5.5)`);
        }
        if (state.lookupCount > RFC7208_MAX_SPF_LOOKUPS) {
          state.lookupLimitExceeded = true;
          notes.push(
            `SPF exceeded RFC 7208 mandatory limit of ${RFC7208_MAX_SPF_LOOKUPS} DNS-querying terms (short-circuited at ${rawToken})`
          );
          break;
        }
        if (
          options?.probeVoid &&
          (parsed.kind === 'a' || parsed.kind === 'mx') &&
          (!parsed.target || !parsed.target.includes('%'))
        ) {
          const probeHost = parsed.target ?? normalized;
          const res = await options.probeVoid(probeHost, parsed.kind === 'a' ? 'A' : 'MX');
          if (res === 'VOID') {
            state.voidLookupCount++;
          }
        }
      }
    }

    if (!state.lookupLimitExceeded) {
      for (const target of includesToVisit) {
        if (state.lookupLimitExceeded || state.loopDetected) break;
        await dfs(target, depth + 1, false);
      }

      if (redirectTarget && !state.lookupLimitExceeded && !state.loopDetected) {
        await dfs(redirectTarget, depth + 1, true);
      }
    }

    activeStack.delete(normalized);
    stackOrder.pop();
  }

  await dfs(rootDomain, 0, false);

  let status: CheckStatus = 'PASS';
  if (state.dnsUnavailable) {
    status = 'UNAVAILABLE';
    notes.push('DNS server timed out or returned SERVFAIL while resolving SPF');
  } else if (!state.rootRecord) {
    status = 'NOT_CONFIGURED';
    notes.push(
      'No SPF (v=spf1) TXT record found. Publishing SPF is recommended for domains that send email, or "v=spf1 -all" to explicitly disallow sending.'
    );
  } else if (
    state.loopDetected ||
    state.lookupLimitExceeded ||
    state.multipleSpfError ||
    !state.syntaxValid
  ) {
    status = 'FAIL';
  } else if (state.allQualifier === '+all') {
    status = 'FAIL';
    notes.push(
      'Syntactically valid SPF record uses dangerously permissive +all, authorizing every IP on the Internet to send mail for this domain.'
    );
  } else {
    if (state.voidLookupCount > RFC7208_MAX_VOID_LOOKUPS) {
      status = 'WARN';
      notes.push(
        `SPF triggered ${state.voidLookupCount} void DNS lookups (RFC 7208 §4.6.4 recommends at most ${RFC7208_MAX_VOID_LOOKUPS} void lookups).`
      );
    }
    if (state.allQualifier === '?all' || (state.allQualifier === 'none' && !state.hasRedirect)) {
      status = 'WARN';
      notes.push(
        state.allQualifier === '?all'
          ? 'Neutral ?all mechanism provides no anti-spoofing signal.'
          : 'Missing explicit all mechanism (-all or ~all recommended; implicit ?all applies).'
      );
    } else if (state.lookupCount >= 8) {
      status = 'WARN';
      notes.push(
        `Preventative threshold warning: SPF uses ${state.lookupCount}/${RFC7208_MAX_SPF_LOOKUPS} DNS-querying terms (compliant with RFC 7208, but close to the hard 10-lookup limit).`
      );
    }
  }

  return {
    status,
    record: state.rootRecord,
    syntaxValid: state.syntaxValid,
    invalidMechanisms,
    lookupCount: state.lookupCount,
    maxLookups: RFC7208_MAX_SPF_LOOKUPS,
    voidLookupCount: state.voidLookupCount,
    maxVoidLookups: RFC7208_MAX_VOID_LOOKUPS,
    allQualifier: state.allQualifier,
    hasRedirect: state.hasRedirect,
    loopDetected: state.loopDetected,
    loopPath: state.loopPath,
    chain,
    notes,
    limitations,
  };
}

function validateDmarcUri(uri: string): { valid: boolean; domain: string | null } {
  const cleaned = uri.split('!')[0]?.trim() ?? '';
  if (!/^mailto:[^@\s]+@[^@\s]+\.[^@\s]+$/i.test(cleaned)) {
    return { valid: false, domain: null };
  }
  const atIdx = cleaned.lastIndexOf('@');
  const domain = cleaned.slice(atIdx + 1).toLowerCase().replace(/\.+$/, '');
  return { valid: true, domain };
}

/**
 * Parses and validates a DMARC record against RFC 7489 / DMARCbis (RFC 9989).
 */
export function parseDmarcRecord(
  txtRecords: readonly string[],
  options?: {
    domain?: string;
    discoveredAt?: string;
    inheritedFromOrgDomain?: boolean;
  }
): DmarcResult {
  const notes: string[] = [];
  const limitations: string[] = [
    'DMARC enforcement effectiveness depends on SPF and DKIM alignment of all legitimate sending services.',
  ];
  const dmarcRecords = txtRecords.filter((r) => /^v=DMARC1(?:\s*;|$)/i.test(r.trim()));

  if (dmarcRecords.length === 0) {
    return {
      status: 'FAIL',
      record: null,
      discoveredAt: options?.discoveredAt ?? null,
      inheritedFromOrgDomain: options?.inheritedFromOrgDomain ?? false,
      syntaxValid: true,
      policy: 'missing',
      subdomainPolicy: null,
      pct: null,
      adkim: null,
      aspf: null,
      rua: [],
      ruf: [],
      hasRua: false,
      monitoringWithoutRua: false,
      invalidReportingUris: [],
      externalReportingDomains: [],
      notes: [
        'Missing DMARC record at _dmarc subdomain (critical: Gmail, Yahoo, and Microsoft reject or filter unauthenticated mail and domains without DMARC are vulnerable to spoofing).',
      ],
      limitations,
    };
  }

  let syntaxValid = true;
  if (dmarcRecords.length > 1) {
    syntaxValid = false;
    notes.push('Multiple DMARC TXT records detected (RFC requires exactly one v=DMARC1 record).');
  }

  const record = dmarcRecords[0]!.trim();
  const rawParts = record.split(';').map((p) => p.trim()).filter(Boolean);

  if (rawParts.length === 0 || !/^v\s*=\s*DMARC1$/i.test(rawParts[0]!)) {
    syntaxValid = false;
    notes.push('DMARC record must begin with v=DMARC1 as the first tag.');
  }

  const tags = new Map<string, string>();
  for (const part of rawParts) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) {
      syntaxValid = false;
      notes.push(`Malformed DMARC tag "${part}" (missing "=").`);
      continue;
    }
    const key = part.slice(0, eqIdx).trim().toLowerCase();
    const val = part.slice(eqIdx + 1).trim();
    if (!key || !val) {
      syntaxValid = false;
      notes.push(`Empty DMARC tag key or value in "${part}".`);
      continue;
    }
    tags.set(key, val);
  }

  const rawP = tags.get('p')?.toLowerCase();
  let policy: DmarcResult['policy'] = 'invalid';
  if (rawP === 'reject' || rawP === 'quarantine' || rawP === 'none') {
    policy = rawP;
  } else {
    syntaxValid = false;
  }

  const rawSp = tags.get('sp')?.toLowerCase() ?? null;
  let sp: string | null = rawSp;
  if (rawSp !== null && rawSp !== 'reject' && rawSp !== 'quarantine' && rawSp !== 'none') {
    syntaxValid = false;
    notes.push(`Invalid DMARC subdomain policy sp=${rawSp} (expected none, quarantine, or reject).`);
  }

  const rawPct = tags.get('pct');
  let pct: number | null = null;
  if (rawPct !== undefined) {
    if (!/^\d{1,3}$/.test(rawPct)) {
      syntaxValid = false;
      notes.push(`Invalid DMARC pct value "${rawPct}" (expected integer 0-100).`);
    } else {
      const parsedPct = Number.parseInt(rawPct, 10);
      if (parsedPct < 0 || parsedPct > 100) {
        syntaxValid = false;
        notes.push(`DMARC pct=${parsedPct} is out of range (must be 0-100).`);
      } else {
        pct = parsedPct;
      }
    }
  }

  const rawAdkim = tags.get('adkim')?.toLowerCase();
  const adkim: 'r' | 's' | null = rawAdkim === 'r' || rawAdkim === 's' ? rawAdkim : null;
  if (rawAdkim !== undefined && adkim === null) {
    syntaxValid = false;
    notes.push(`Invalid DMARC adkim=${rawAdkim} (expected r or s).`);
  }

  const rawAspf = tags.get('aspf')?.toLowerCase();
  const aspf: 'r' | 's' | null = rawAspf === 'r' || rawAspf === 's' ? rawAspf : null;
  if (rawAspf !== undefined && aspf === null) {
    syntaxValid = false;
    notes.push(`Invalid DMARC aspf=${rawAspf} (expected r or s).`);
  }

  const rua = (tags.get('rua') ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const ruf = (tags.get('ruf') ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const invalidReportingUris: string[] = [];
  const externalReportingDomains = new Set<string>();
  const checkedOrg = options?.domain ? normalizeRdapTarget(options.domain) : null;

  for (const uri of [...rua, ...ruf]) {
    const check = validateDmarcUri(uri);
    if (!check.valid) {
      invalidReportingUris.push(uri);
    } else if (check.domain && checkedOrg) {
      const targetOrg = normalizeRdapTarget(check.domain);
      if (targetOrg !== checkedOrg) {
        externalReportingDomains.add(check.domain);
      }
    }
  }

  if (invalidReportingUris.length > 0) {
    notes.push(
      `Malformed DMARC reporting URI(s): ${invalidReportingUris.join(', ')} (must use mailto:user@domain).`
    );
  }

  if (externalReportingDomains.size > 0) {
    const extList = [...externalReportingDomains];
    notes.push(
      `External reporting destination(s) configured (${extList.join(', ')}): receiving domains must publish external report authorization TXT records.`
    );
    limitations.push('External reporting authorization DNS records were not independently queried.');
  }

  if (options?.inheritedFromOrgDomain && options.discoveredAt) {
    notes.push(`DMARC policy inherited from organizational domain (${options.discoveredAt}).`);
  }

  const hasRua = rua.length > 0;
  const monitoringWithoutRua = policy === 'none' && !hasRua;

  let status: CheckStatus = 'PASS';
  if (policy === 'invalid' || !syntaxValid || dmarcRecords.length > 1) {
    status = 'FAIL';
    if (policy === 'invalid') {
      notes.push('Missing or invalid DMARC p= tag (expected none, quarantine, or reject).');
    }
  } else if (monitoringWithoutRua) {
    status = 'WARN';
    notes.push(
      'Monitoring-only DMARC (p=none) with no rua= report address provides zero spoofing protection and zero visibility into failing senders.'
    );
  } else if (policy === 'none') {
    status = 'WARN';
    notes.push(
      'DMARC is in monitoring mode (p=none) with aggregate reporting (rua=). Review reports to verify legitimate senders, then progress toward p=quarantine or p=reject.'
    );
  } else if (pct !== null && pct < 100) {
    status = 'WARN';
    notes.push(
      `Partial DMARC enforcement: policy p=${policy} applies to only ${pct}% of failing messages (pct=${pct}).`
    );
  } else if (invalidReportingUris.length > 0) {
    status = 'WARN';
  } else {
    notes.push(
      `DMARC enforcement policy p=${policy} is published${pct !== null ? ` at pct=${pct}%` : ''}. Verify all legitimate senders pass aligned SPF/DKIM before tightening further.`
    );
  }

  if (!hasRua && policy !== 'none') {
    notes.push('No rua= aggregate reporting address configured (recommended for visibility into authentication failures).');
  }

  return {
    status,
    record,
    discoveredAt: options?.discoveredAt ?? null,
    inheritedFromOrgDomain: options?.inheritedFromOrgDomain ?? false,
    syntaxValid,
    policy,
    subdomainPolicy: sp,
    pct,
    adkim,
    aspf,
    rua,
    ruf,
    hasRua,
    monitoringWithoutRua,
    invalidReportingUris,
    externalReportingDomains: [...externalReportingDomains],
    notes,
    limitations,
  };
}

/**
 * Parses and cryptographically validates a DKIM TXT record (RFC 6376).
 */
export function parseDkimRecord(
  selector: string,
  domain: string,
  txtRecords: readonly string[],
  cnameTarget: string | null = null
): DkimResult {
  const queryDomain = `${selector}._domainkey.${domain}`;
  const notes: string[] = [];
  const limitations: string[] = [
    'DKIM check verifies the published DNS public key for the specified selector only; active outbound signing can only be confirmed by inspecting a sent email header.',
  ];

  if (cnameTarget) {
    notes.push(`DKIM selector resolves via CNAME to ${cnameTarget}.`);
  }

  const dkimRecord =
    txtRecords.find((r) => /(?:^|;\s*)(?:v=DKIM1|p=)/i.test(r.trim()))?.trim() ?? null;

  if (!dkimRecord) {
    return {
      status: 'NOT_CONFIGURED',
      tested: true,
      selector,
      queryDomain,
      cnameTarget,
      record: null,
      keyType: null,
      keyBits: null,
      revoked: false,
      publicKeyValid: null,
      note: `No DKIM TXT record found at ${queryDomain}`,
      notes: [...notes, `No DKIM public key record found for selector "${selector}" at ${queryDomain}.`],
      limitations,
    };
  }

  const tags = new Map<string, string>();
  let syntaxOk = true;
  for (const part of dkimRecord.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) {
      syntaxOk = false;
      notes.push(`Malformed DKIM tag "${trimmed}".`);
      continue;
    }
    const key = trimmed.slice(0, eqIdx).trim().toLowerCase();
    const val = trimmed.slice(eqIdx + 1).trim();
    tags.set(key, val);
  }

  const version = tags.get('v');
  if (version !== undefined && version.toUpperCase() !== 'DKIM1') {
    syntaxOk = false;
    notes.push(`Invalid DKIM version tag v=${version} (expected DKIM1).`);
  }

  const keyType = (tags.get('k') ?? 'rsa').toLowerCase();
  const hasPTag = tags.has('p');
  const rawP = (tags.get('p') ?? '').replace(/\s+/g, '');

  if (!hasPTag || !syntaxOk) {
    return {
      status: 'FAIL',
      tested: true,
      selector,
      queryDomain,
      cnameTarget,
      record: dkimRecord,
      keyType,
      keyBits: null,
      revoked: false,
      publicKeyValid: false,
      note: !hasPTag ? 'Malformed DKIM record: missing p= public key tag' : 'Malformed DKIM record syntax',
      notes: [...notes, !hasPTag ? 'Required p= public key tag is missing.' : 'DKIM tag syntax error.'],
      limitations,
    };
  }

  if (rawP === '') {
    return {
      status: 'FAIL',
      tested: true,
      selector,
      queryDomain,
      cnameTarget,
      record: dkimRecord,
      keyType,
      keyBits: null,
      revoked: true,
      publicKeyValid: false,
      note: `DKIM selector "${selector}" has an empty p= value (key is revoked)`,
      notes: [...notes, 'Empty p= tag indicates this DKIM key has been explicitly revoked (RFC 6376 §3.6.1).'],
      limitations,
    };
  }

  if (!/^[A-Za-z0-9+/]+=*$/.test(rawP) || rawP.length % 4 === 1) {
    return {
      status: 'FAIL',
      tested: true,
      selector,
      queryDomain,
      cnameTarget,
      record: dkimRecord,
      keyType,
      keyBits: null,
      revoked: false,
      publicKeyValid: false,
      note: 'Invalid Base64 encoding in DKIM p= public key',
      notes: [...notes, 'DKIM p= public key is not valid Base64.'],
      limitations,
    };
  }

  const der = Buffer.from(rawP, 'base64');

  if (keyType === 'ed25519') {
    // RFC 8463: raw 32-byte Ed25519 public key (or 44-byte SubjectPublicKeyInfo)
    if (der.length === 32 || der.length === 44) {
      return {
        status: 'PASS',
        tested: true,
        selector,
        queryDomain,
        cnameTarget,
        record: dkimRecord,
        keyType: 'ed25519',
        keyBits: 256,
        revoked: false,
        publicKeyValid: true,
        note: `Valid Ed25519 DKIM public key found for selector "${selector}"`,
        notes: [...notes, 'Valid Ed25519 (256-bit) DKIM public key.'],
        limitations,
      };
    }
    return {
      status: 'FAIL',
      tested: true,
      selector,
      queryDomain,
      cnameTarget,
      record: dkimRecord,
      keyType: 'ed25519',
      keyBits: null,
      revoked: false,
      publicKeyValid: false,
      note: 'Invalid Ed25519 DKIM public key length',
      notes: [...notes, `Unexpected Ed25519 key length (${der.length} bytes; expected 32 bytes).`],
      limitations,
    };
  }

  if (keyType !== 'rsa') {
    return {
      status: 'WARN',
      tested: true,
      selector,
      queryDomain,
      cnameTarget,
      record: dkimRecord,
      keyType,
      keyBits: null,
      revoked: false,
      publicKeyValid: null,
      note: `Unsupported DKIM key type k=${keyType}`,
      notes: [...notes, `Unsupported DKIM key algorithm k=${keyType}.`],
      limitations,
    };
  }

  try {
    const pubKey = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
    const bits = pubKey.asymmetricKeyDetails?.modulusLength ?? null;
    if (pubKey.asymmetricKeyType !== 'rsa' || bits === null) {
      throw new Error('Not an RSA SPKI public key');
    }

    if (bits < 1024) {
      return {
        status: 'FAIL',
        tested: true,
        selector,
        queryDomain,
        cnameTarget,
        record: dkimRecord,
        keyType: 'rsa',
        keyBits: bits,
        revoked: false,
        publicKeyValid: true,
        note: `Weak RSA-${bits} DKIM key (< 1024 bits)`,
        notes: [...notes, `DKIM RSA key is only ${bits} bits (RFC 8301 requires at least 1024 bits; 2048 bits recommended).`],
        limitations,
      };
    }

    if (bits < 2048) {
      return {
        status: 'WARN',
        tested: true,
        selector,
        queryDomain,
        cnameTarget,
        record: dkimRecord,
        keyType: 'rsa',
        keyBits: bits,
        revoked: false,
        publicKeyValid: true,
        note: `Valid RSA-${bits} DKIM key (2048-bit recommended)`,
        notes: [...notes, `DKIM key is ${bits}-bit RSA. Still accepted, but rotating to 2048-bit RSA is recommended.`],
        limitations,
      };
    }

    return {
      status: 'PASS',
      tested: true,
      selector,
      queryDomain,
      cnameTarget,
      record: dkimRecord,
      keyType: 'rsa',
      keyBits: bits,
      revoked: false,
      publicKeyValid: true,
      note: `Valid RSA-${bits} DKIM public key found for selector "${selector}"`,
      notes: [...notes, `Valid ${bits}-bit RSA DKIM public key.`],
      limitations,
    };
  } catch {
    return {
      status: 'FAIL',
      tested: true,
      selector,
      queryDomain,
      cnameTarget,
      record: dkimRecord,
      keyType: 'rsa',
      keyBits: null,
      revoked: false,
      publicKeyValid: false,
      note: 'DKIM p= value could not be decoded as a valid RSA public key',
      notes: [...notes, 'Published p= key data failed ASN.1 DER SubjectPublicKeyInfo validation.'],
      limitations,
    };
  }
}

export async function checkDkim(
  domain: string,
  selector: string | undefined,
  lookupTxt: TxtLookupFn,
  lookupCname?: CnameLookupFn
): Promise<DkimResult> {
  if (!selector) {
    return {
      status: 'NOT_TESTED',
      tested: false,
      selector: null,
      queryDomain: null,
      cnameTarget: null,
      record: null,
      keyType: null,
      keyBits: null,
      revoked: false,
      publicKeyValid: null,
      note: 'Requires selector (not tested — DKIM cannot be verified without a known selector)',
      notes: [
        'No DKIM selector was supplied. Supply a selector (e.g., google, selector1, s1, k1) to verify the published DKIM public key.',
      ],
      limitations: ['DKIM selectors are domain-specific and cannot be enumerated via DNS.'],
    };
  }

  const queryDomain = `${selector}._domainkey.${domain}`;
  let cnameTarget: string | null = null;

  if (lookupCname) {
    try {
      const cnames = await lookupCname(queryDomain);
      if (cnames[0]) {
        cnameTarget = cnames[0].toLowerCase().replace(/\.+$/, '');
      }
    } catch {
      // No CNAME (normal for direct TXT records)
    }
  }

  try {
    const txtRows = await lookupTxt(cnameTarget ?? queryDomain);
    return parseDkimRecord(selector, domain, txtRows, cnameTarget);
  } catch (err) {
    const errCls = classifyDnsError(err);
    if (errCls === 'TIMEOUT' || errCls === 'SERVFAIL' || errCls === 'REFUSED') {
      return {
        status: 'UNAVAILABLE',
        tested: true,
        selector,
        queryDomain,
        cnameTarget,
        record: null,
        keyType: null,
        keyBits: null,
        revoked: false,
        publicKeyValid: null,
        note: `DKIM lookup unavailable (${errCls})`,
        notes: [`DNS lookup for ${queryDomain} could not complete (${errCls}).`],
        limitations: ['Transient DNS error prevented verifying this DKIM selector.'],
      };
    }
    return parseDkimRecord(selector, domain, [], cnameTarget);
  }
}

/**
 * Evaluates MTA-STS DNS TXT record + HTTPS policy file consistency per RFC 8461.
 */
export function evaluateMtaSts(
  domain: string,
  dnsTxtRecords: readonly string[],
  policyResponse: { statusCode: number; body: string } | null
): MtaStsResult {
  const policyUrl = `https://mta-sts.${domain}/.well-known/mta-sts.txt`;
  const notes: string[] = [];
  const limitations: string[] = [
    'Verifies MTA-STS DNS record and HTTPS policy syntax; SMTP STARTTLS certificate validation against MX hosts requires port 25 connectivity.',
  ];

  const stsRecord = dnsTxtRecords.find((r) => /^v=STSv1(?:\s*;|$)/i.test(r.trim()))?.trim() ?? null;
  let policyId: string | null = null;
  let dnsValid = false;

  if (stsRecord) {
    const idMatch = /(?:^|;\s*)id=([A-Za-z0-9]{1,32})(?:\s*;|$)/i.exec(stsRecord);
    if (idMatch?.[1]) {
      policyId = idMatch[1];
      dnsValid = true;
    } else {
      notes.push('MTA-STS DNS TXT record is missing a valid alphanumeric id= field (RFC 8461 §3.1).');
    }
  }

  const dnsPresent = stsRecord !== null;

  // Parse HTTPS policy file if returned with HTTP 200
  let policyPresent = false;
  let policyVersion: string | null = null;
  let mode: MtaStsResult['mode'] = null;
  const mxPatterns: string[] = [];
  let maxAge: number | null = null;
  let policySyntaxValid = true;

  if (policyResponse && policyResponse.statusCode === 200 && policyResponse.body.trim().length > 0) {
    policyPresent = true;
    for (const rawLine of policyResponse.body.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      const colonIdx = line.indexOf(':');
      if (colonIdx === -1) {
        policySyntaxValid = false;
        notes.push(`Malformed MTA-STS policy line "${line.slice(0, 60)}".`);
        continue;
      }
      const key = line.slice(0, colonIdx).trim().toLowerCase();
      const val = line.slice(colonIdx + 1).trim();
      if (key === 'version') {
        policyVersion = val;
        if (val !== 'STSv1') {
          policySyntaxValid = false;
          notes.push(`Invalid MTA-STS policy version "${val}" (expected STSv1).`);
        }
      } else if (key === 'mode') {
        const lowerMode = val.toLowerCase();
        if (lowerMode === 'enforce' || lowerMode === 'testing' || lowerMode === 'none') {
          mode = lowerMode;
        } else {
          mode = 'invalid';
          policySyntaxValid = false;
          notes.push(`Invalid MTA-STS policy mode "${val}" (expected enforce, testing, or none).`);
        }
      } else if (key === 'mx') {
        if (val && /^(\*\.)?[a-z0-9.-]+$/i.test(val)) {
          mxPatterns.push(val.toLowerCase());
        } else {
          policySyntaxValid = false;
          notes.push(`Invalid MTA-STS mx pattern "${val}".`);
        }
      } else if (key === 'max_age') {
        if (/^\d+$/.test(val)) {
          maxAge = Number.parseInt(val, 10);
          if (maxAge < 0 || maxAge > 31_557_600) {
            policySyntaxValid = false;
            notes.push(`MTA-STS max_age ${maxAge} out of RFC 8461 range (0..31557600).`);
          }
        } else {
          policySyntaxValid = false;
          notes.push(`Invalid MTA-STS max_age "${val}".`);
        }
      }
    }

    if (policyVersion !== 'STSv1') {
      policySyntaxValid = false;
      notes.push('MTA-STS policy file is missing "version: STSv1".');
    }
    if (!mode || mode === 'invalid') {
      policySyntaxValid = false;
      notes.push('MTA-STS policy file is missing a valid mode field.');
    }
    if (maxAge === null) {
      policySyntaxValid = false;
      notes.push('MTA-STS policy file is missing max_age.');
    }
    if (mode !== 'none' && mxPatterns.length === 0) {
      policySyntaxValid = false;
      notes.push('MTA-STS policy file must include at least one mx pattern when mode is testing or enforce.');
    }
  }

  if (!dnsPresent && !policyPresent) {
    return {
      status: 'NOT_CONFIGURED',
      present: false,
      dnsPresent: false,
      policyPresent: false,
      record: null,
      policyId: null,
      policyUrl,
      policyVersion: null,
      mode: null,
      mxPatterns: [],
      maxAge: null,
      consistent: true,
      notes: ['MTA-STS is not configured (optional transport encryption policy for inbound SMTP).'],
      limitations,
    };
  }

  const consistent = dnsPresent && dnsValid && policyPresent && policySyntaxValid;
  let status: CheckStatus;

  if (dnsPresent && !dnsValid) {
    status = 'FAIL';
  } else if (dnsPresent && !policyPresent) {
    status = 'FAIL';
    notes.push(
      `DNS record _mta-sts.${domain} is published, but HTTPS policy could not be retrieved from ${policyUrl}${policyResponse ? ` (HTTP ${policyResponse.statusCode})` : ''}. MTA-STS is not operational.`
    );
  } else if (!dnsPresent && policyPresent) {
    status = 'WARN';
    notes.push(`HTTPS policy exists at ${policyUrl}, but _mta-sts.${domain} DNS TXT record is missing.`);
  } else if (!policySyntaxValid) {
    status = 'FAIL';
  } else if (mode === 'testing') {
    status = 'WARN';
    notes.push('MTA-STS is valid and consistent, currently in testing mode (reports failures without enforcing TLS).');
  } else if (mode === 'none') {
    status = 'INFO';
    notes.push('MTA-STS policy is explicitly set to mode: none (policy disabled).');
  } else {
    status = 'PASS';
    if (maxAge !== null && maxAge < 86_400) {
      status = 'WARN';
      notes.push(`MTA-STS enforce mode has a short max_age (${maxAge}s; >= 86400s recommended).`);
    } else {
      notes.push(`MTA-STS enforce policy verified (id=${policyId}, max_age=${maxAge}s, ${mxPatterns.length} MX pattern(s)).`);
    }
  }

  return {
    status,
    present: dnsPresent || policyPresent,
    dnsPresent,
    policyPresent,
    record: stsRecord,
    policyId,
    policyUrl,
    policyVersion,
    mode,
    mxPatterns,
    maxAge,
    consistent,
    notes,
    limitations,
  };
}

/**
 * Parses and validates SMTP TLS Reporting (_smtp._tls.{domain}) per RFC 8460.
 */
export function parseTlsRptRecord(txtRecords: readonly string[]): TlsRptResult {
  const notes: string[] = [];
  const tlsRptRec =
    txtRecords.find((r) => /^v=TLSRPTv1(?:\s*;|$)/i.test(r.trim()))?.trim() ?? null;

  if (!tlsRptRec) {
    return {
      status: 'NOT_CONFIGURED',
      present: false,
      record: null,
      version: null,
      rua: [],
      invalidUris: [],
      notes: ['SMTP TLS-RPT (_smtp._tls) is not configured (optional recommendation for TLS delivery reporting).'],
    };
  }

  const tags = new Map<string, string>();
  for (const part of tlsRptRec.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;
    tags.set(trimmed.slice(0, eqIdx).trim().toLowerCase(), trimmed.slice(eqIdx + 1).trim());
  }

  const version = tags.get('v') ?? null;
  const rua = (tags.get('rua') ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const invalidUris: string[] = [];
  for (const uri of rua) {
    const isMailto = /^mailto:[^@\s]+@[^@\s]+\.[^@\s]+$/i.test(uri);
    const isHttps = /^https:\/\/[^\s]+$/i.test(uri);
    if (!isMailto && !isHttps) {
      invalidUris.push(uri);
    }
  }

  if (rua.length === 0) {
    notes.push('TLS-RPT record is missing a required rua= reporting destination (RFC 8460 §3).');
    return {
      status: 'FAIL',
      present: true,
      record: tlsRptRec,
      version,
      rua,
      invalidUris,
      notes,
    };
  }

  if (invalidUris.length > 0) {
    notes.push(
      `Invalid TLS-RPT reporting URI(s): ${invalidUris.join(', ')} (expected mailto: or https:).`
    );
    return {
      status: 'WARN',
      present: true,
      record: tlsRptRec,
      version,
      rua,
      invalidUris,
      notes,
    };
  }

  notes.push(`Valid TLS-RPT v1 record reporting to ${rua.join(', ')}.`);
  return {
    status: 'PASS',
    present: true,
    record: tlsRptRec,
    version,
    rua,
    invalidUris: [],
    notes,
  };
}

/**
 * Parses and validates a BIMI TXT record at default._bimi.{domain}.
 */
export function parseBimiRecord(
  domain: string,
  txtRecords: readonly string[],
  dmarcPolicy: DmarcResult['policy'],
  dmarcPct: number | null = null
): BimiResult {
  const queryDomain = `default._bimi.${domain}`;
  const dmarcEligible =
    (dmarcPolicy === 'quarantine' || dmarcPolicy === 'reject') &&
    (dmarcPct === null || dmarcPct === 100);
  const notes: string[] = [];

  const bimiRec =
    txtRecords.find((r) => /^v=BIMI1(?:\s*;|$)/i.test(r.trim()))?.trim() ?? null;

  if (!bimiRec) {
    return {
      status: 'NOT_CONFIGURED',
      present: false,
      record: null,
      queryDomain,
      version: null,
      logoUrl: null,
      authorityUrl: null,
      dmarcEligible,
      notes: [
        dmarcEligible
          ? 'No BIMI record found at default._bimi (optional; DMARC policy meets BIMI enforcement prerequisite).'
          : 'No BIMI record found at default._bimi (optional; requires DMARC p=quarantine or p=reject at 100% before enabling).',
      ],
    };
  }

  const tags = new Map<string, string>();
  for (const part of bimiRec.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;
    tags.set(trimmed.slice(0, eqIdx).trim().toLowerCase(), trimmed.slice(eqIdx + 1).trim());
  }

  const version = tags.get('v') ?? null;
  const logoUrl = tags.get('l') || null;
  const authorityUrl = tags.get('a') || null;

  const logoValid = logoUrl !== null && /^https:\/\/[^\s]+\.svg(?:\?[^\s]*)?$/i.test(logoUrl);
  const authorityValid = authorityUrl === null || /^https:\/\/[^\s]+$/i.test(authorityUrl);

  let status: CheckStatus = 'PASS';
  if (!logoUrl) {
    status = 'WARN';
    notes.push('BIMI record published without an l= SVG logo URL (explicitly declines brand logo display).');
  } else if (!logoValid) {
    status = 'WARN';
    notes.push(`BIMI l= logo URL "${logoUrl}" should be an HTTPS SVG Tiny P/S URL.`);
  }

  if (!authorityValid) {
    status = 'WARN';
    notes.push(`BIMI a= VMC/CMC authority URL "${authorityUrl}" must use https://.`);
  }

  if (!dmarcEligible) {
    status = 'WARN';
    notes.push(
      `BIMI record is published, but DMARC policy (p=${dmarcPolicy}${dmarcPct !== null ? `, pct=${dmarcPct}%` : ''}) does not meet BIMI prerequisite (requires p=quarantine or p=reject at 100%).`
    );
  } else if (status === 'PASS') {
    notes.push(
      `Valid BIMI v1 record published (${authorityUrl ? 'with VMC/CMC authority URL' : 'logo URL only, no VMC'}) and DMARC enforcement prerequisite is met.`
    );
  }

  return {
    status,
    present: true,
    record: bimiRec,
    queryDomain,
    version,
    logoUrl,
    authorityUrl,
    dmarcEligible,
    notes,
  };
}

const liveMtaStsPolicyFetcher: PolicyFetchFn = async (url, signal) => {
  try {
    const parsed = new URL(url);
    const ip = await resolvePublicIp(parsed.hostname, signal);
    if (isPrivateOrReservedIp(ip)) return null;

    const res = await pinnedRequest(url, ip, {
      method: 'GET',
      signal,
      headers: {
        'user-agent': 'domainschecker.net/1.0 (+https://domainschecker.net)',
        accept: 'text/plain',
      },
      headersTimeout: 2_000,
      bodyTimeout: 1_500,
      connectTimeout: 2_000,
    });
    const text = await res.body.text();
    return { statusCode: res.statusCode, body: text.slice(0, 16_384) };
  } catch {
    return null;
  }
};

export async function checkEmailAuth(
  domain: string,
  options?: { dkimSelector?: string; timeoutMs?: number; policyFetcher?: PolicyFetchFn }
): Promise<EmailAuthCheckResult> {
  const started = performance.now();
  const timeoutMs = options?.timeoutMs ?? EMAIL_AUTH_TIMEOUT_MS;
  const policyFetcher = options?.policyFetcher ?? liveMtaStsPolicyFetcher;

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

        const lookupTxt: TxtLookupFn = async (host) => {
          const rows = await resolver.resolveTxt(host);
          return rows.map((chunks) => chunks.join(''));
        };

        const lookupCname: CnameLookupFn = async (host) => resolver.resolveCname(host);

        const probeVoid: VoidProbeFn = async (host, type) => {
          try {
            if (type === 'A') {
              const v4 = await resolver.resolve4(host);
              if (v4.length > 0) return 'FOUND';
              const v6 = await resolver.resolve6(host);
              return v6.length > 0 ? 'FOUND' : 'VOID';
            }
            const mx = await resolver.resolveMx(host);
            return mx.length > 0 ? 'FOUND' : 'VOID';
          } catch (err) {
            const cls = classifyDnsError(err);
            return cls === 'NXDOMAIN' || cls === 'NODATA' ? 'VOID' : 'ERROR';
          }
        };

        const discoverDmarc = async (): Promise<DmarcResult> => {
          const directHost = `_dmarc.${domain}`;
          try {
            const records = await lookupTxt(directHost);
            const parsed = parseDmarcRecord(records, {
              domain,
              discoveredAt: directHost,
              inheritedFromOrgDomain: false,
            });
            if (parsed.policy !== 'missing') return parsed;
          } catch (err) {
            const errCls = classifyDnsError(err);
            if (errCls === 'TIMEOUT' || errCls === 'SERVFAIL' || errCls === 'REFUSED') {
              return {
                status: 'UNAVAILABLE',
                record: null,
                discoveredAt: directHost,
                inheritedFromOrgDomain: false,
                syntaxValid: true,
                policy: 'missing',
                subdomainPolicy: null,
                pct: null,
                adkim: null,
                aspf: null,
                rua: [],
                ruf: [],
                invalidReportingUris: [],
                externalReportingDomains: [],
                notes: [`DMARC lookup unavailable (${errCls})`],
                limitations: ['Transient DNS error prevented checking _dmarc record.'],
              };
            }
          }

          // RFC 7489 / DMARCbis organizational-domain fallback for subdomains
          const orgDomain = normalizeRdapTarget(domain);
          if (orgDomain !== domain) {
            const orgHost = `_dmarc.${orgDomain}`;
            try {
              const orgRecords = await lookupTxt(orgHost);
              const parsedOrg = parseDmarcRecord(orgRecords, {
                domain,
                discoveredAt: orgHost,
                inheritedFromOrgDomain: true,
              });
              if (parsedOrg.policy !== 'missing') return parsedOrg;
            } catch {
              // ignore org fallback miss
            }
          }

          return parseDmarcRecord([], { domain, discoveredAt: directHost });
        };

        const checkMtaStsLive = async (): Promise<MtaStsResult> => {
          let dnsRows: string[] = [];
          try {
            dnsRows = await lookupTxt(`_mta-sts.${domain}`);
          } catch (err) {
            const errCls = classifyDnsError(err);
            if (errCls === 'TIMEOUT' || errCls === 'SERVFAIL' || errCls === 'REFUSED') {
              return {
                status: 'UNAVAILABLE',
                present: false,
                dnsPresent: false,
                policyPresent: false,
                record: null,
                policyId: null,
                policyUrl: `https://mta-sts.${domain}/.well-known/mta-sts.txt`,
                policyVersion: null,
                mode: null,
                mxPatterns: [],
                maxAge: null,
                consistent: false,
                notes: [`MTA-STS DNS lookup unavailable (${errCls})`],
                limitations: ['Transient DNS error prevented checking _mta-sts record.'],
              };
            }
          }

          const hasDnsSts = dnsRows.some((r) => /^v=STSv1(?:\s*;|$)/i.test(r.trim()));
          let policyResp: { statusCode: number; body: string } | null = null;
          if (hasDnsSts) {
            policyResp = await policyFetcher(
              `https://mta-sts.${domain}/.well-known/mta-sts.txt`,
              signal
            );
          }
          return evaluateMtaSts(domain, dnsRows, policyResp);
        };

        const checkTlsRptLive = async (): Promise<TlsRptResult> => {
          try {
            const rows = await lookupTxt(`_smtp._tls.${domain}`);
            return parseTlsRptRecord(rows);
          } catch (err) {
            const errCls = classifyDnsError(err);
            if (errCls === 'TIMEOUT' || errCls === 'SERVFAIL' || errCls === 'REFUSED') {
              return {
                status: 'UNAVAILABLE',
                present: false,
                record: null,
                version: null,
                rua: [],
                invalidUris: [],
                notes: [`TLS-RPT DNS lookup unavailable (${errCls})`],
              };
            }
            return parseTlsRptRecord([]);
          }
        };

        const checkBimiTxt = async (): Promise<{ rows: string[]; unavailable?: string }> => {
          try {
            const rows = await lookupTxt(`default._bimi.${domain}`);
            return { rows };
          } catch (err) {
            const errCls = classifyDnsError(err);
            if (errCls === 'TIMEOUT' || errCls === 'SERVFAIL' || errCls === 'REFUSED') {
              return { rows: [], unavailable: errCls };
            }
            return { rows: [] };
          }
        };

        try {
          const [spf, dmarc, dkim, mtaSts, tlsRpt, bimiRaw] = await Promise.all([
            resolveSpfGraph(domain, lookupTxt, { probeVoid }),
            discoverDmarc(),
            checkDkim(domain, options?.dkimSelector, lookupTxt, lookupCname),
            checkMtaStsLive(),
            checkTlsRptLive(),
            checkBimiTxt(),
          ]);

          const bimi: BimiResult = bimiRaw.unavailable
            ? {
                status: 'UNAVAILABLE',
                present: false,
                record: null,
                queryDomain: `default._bimi.${domain}`,
                version: null,
                logoUrl: null,
                authorityUrl: null,
                dmarcEligible:
                  (dmarc.policy === 'quarantine' || dmarc.policy === 'reject') &&
                  (dmarc.pct === null || dmarc.pct === 100),
                notes: [`BIMI DNS lookup unavailable (${bimiRaw.unavailable}).`],
              }
            : parseBimiRecord(domain, bimiRaw.rows, dmarc.policy, dmarc.pct);

          // Overall email auth status reflects actual failures/warnings without turning NOT_CONFIGURED optional controls into FAIL
          const coreStatuses = [spf.status, dmarc.status, ...(dkim.tested ? [dkim.status] : [])];
          let status: CheckStatus = 'PASS';

          if (
            coreStatuses.includes('FAIL') ||
            mtaSts.status === 'FAIL' ||
            tlsRpt.status === 'FAIL'
          ) {
            status = 'FAIL';
          } else if (spf.status === 'UNAVAILABLE' && dmarc.status === 'UNAVAILABLE') {
            status = 'UNAVAILABLE';
          } else if (
            coreStatuses.includes('WARN') ||
            coreStatuses.includes('UNAVAILABLE') ||
            mtaSts.status === 'WARN' ||
            tlsRpt.status === 'WARN'
          ) {
            status = 'WARN';
          } else if (spf.status === 'NOT_CONFIGURED' && dmarc.status === 'NOT_CONFIGURED') {
            status = 'NOT_CONFIGURED';
          } else if (spf.status === 'NOT_CONFIGURED' || dmarc.status === 'NOT_CONFIGURED') {
            status = 'WARN';
          }

          return {
            status,
            durationMs: Math.round(performance.now() - started),
            spf,
            dmarc,
            dkim,
            mtaSts,
            tlsRpt,
            bimi,
          };
        } finally {
          signal.removeEventListener('abort', onAbort);
        }
      },
      timeoutMs,
      `Email Auth check (${domain})`
    );
  } catch (err) {
    const timedOut = err instanceof TimeoutError;
    const message = sanitizePublicErrorMessage(
      err instanceof Error ? err.message : 'Email auth check timed out',
      'Email auth check timed out'
    );
    return {
      status: 'UNAVAILABLE',
      durationMs: Math.round(performance.now() - started),
      timedOut,
      timeoutMs,
      spf: {
        status: 'UNAVAILABLE',
        record: null,
        syntaxValid: true,
        invalidMechanisms: [],
        lookupCount: 0,
        maxLookups: RFC7208_MAX_SPF_LOOKUPS,
        voidLookupCount: 0,
        maxVoidLookups: RFC7208_MAX_VOID_LOOKUPS,
        allQualifier: 'none',
        hasRedirect: false,
        loopDetected: false,
        chain: [],
        notes: [message],
        limitations: ['SPF evaluation timed out before completing.'],
      },
      dmarc: {
        status: 'UNAVAILABLE',
        record: null,
        discoveredAt: null,
        inheritedFromOrgDomain: false,
        syntaxValid: true,
        policy: 'missing',
        subdomainPolicy: null,
        pct: null,
        adkim: null,
        aspf: null,
        rua: [],
        ruf: [],
        invalidReportingUris: [],
        externalReportingDomains: [],
        notes: [message],
        limitations: ['DMARC check timed out before completing.'],
      },
      dkim: {
        status: options?.dkimSelector ? 'UNAVAILABLE' : 'NOT_TESTED',
        tested: Boolean(options?.dkimSelector),
        selector: options?.dkimSelector ?? null,
        queryDomain: options?.dkimSelector ? `${options.dkimSelector}._domainkey.${domain}` : null,
        cnameTarget: null,
        record: null,
        keyType: null,
        keyBits: null,
        revoked: false,
        publicKeyValid: null,
        note: options?.dkimSelector ? message : 'Requires selector (not tested)',
        notes: [message],
        limitations: [],
      },
      mtaSts: {
        status: 'UNAVAILABLE',
        present: false,
        dnsPresent: false,
        policyPresent: false,
        record: null,
        policyId: null,
        policyUrl: `https://mta-sts.${domain}/.well-known/mta-sts.txt`,
        policyVersion: null,
        mode: null,
        mxPatterns: [],
        maxAge: null,
        consistent: false,
        notes: [message],
        limitations: [],
      },
      tlsRpt: {
        status: 'UNAVAILABLE',
        present: false,
        record: null,
        version: null,
        rua: [],
        invalidUris: [],
        notes: [message],
      },
      error: message,
    };
  }
}
