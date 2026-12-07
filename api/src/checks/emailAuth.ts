import { withTimeout } from '../dsa/workerPool.js';
import { createPublicResolver } from '../utils/dnsResolver.js';
import type {
  CheckStatus,
  DmarcResult,
  EmailAuthCheckResult,
  SpfHop,
  SpfResult,
} from '../types/diagnostics.js';

const MODULE_TIMEOUT_MS = 4_000;
export const RFC7208_MAX_SPF_LOOKUPS = 10;

export type TxtLookupFn = (hostname: string) => Promise<string[]>;

/**
 * Recursive SPF Resolver — DFS with Cycle Detection over Directed Graph.
 *
 * Complexity: O(V + E) bounded strictly by RFC 7208's 10 DNS lookup limit.
 * Short-circuits immediately when lookupCount > 10 or a circular loop is detected.
 */
export async function resolveSpfGraph(
  rootDomain: string,
  lookupTxt: TxtLookupFn
): Promise<SpfResult> {
  const visited = new Set<string>();
  const activeStack = new Set<string>();
  const stackOrder: string[] = [];
  const chain: SpfHop[] = [];
  const notes: string[] = [];

  const state: {
    lookupCount: number;
    rootRecord: string | null;
    allQualifier: SpfResult['allQualifier'];
    loopDetected: boolean;
    loopPath: string[] | undefined;
    multipleSpfError: boolean;
    lookupLimitExceeded: boolean;
    dnsUnavailable: boolean;
  } = {
    lookupCount: 0,
    rootRecord: null,
    allQualifier: 'none',
    loopDetected: false,
    loopPath: undefined,
    multipleSpfError: false,
    lookupLimitExceeded: false,
    dnsUnavailable: false,
  };

  async function dfs(domain: string, depth: number): Promise<void> {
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
      const code =
        err && typeof err === 'object' && 'code' in err && typeof err.code === 'string'
          ? err.code
          : 'LOOKUP_ERR';
      if (depth === 0 && (code === 'ETIMEOUT' || code === 'ESERVFAIL' || code === 'ECONNREFUSED')) {
        state.dnsUnavailable = true;
      }
      chain.push({
        domain: normalized,
        record: null,
        mechanisms: [],
        depth,
        error: code,
      });
      activeStack.delete(normalized);
      stackOrder.pop();
      return;
    }

    const spfRecords = txtRecords.filter((rec) => /^v=spf1(?:\s|$)/i.test(rec.trim()));
    if (spfRecords.length === 0) {
      chain.push({
        domain: normalized,
        record: null,
        mechanisms: [],
        depth,
        error: depth === 0 ? 'NO_SPF_RECORD' : 'INCLUDE_MISSING_SPF',
      });
      activeStack.delete(normalized);
      stackOrder.pop();
      return;
    }

    if (spfRecords.length > 1) {
      state.multipleSpfError = true;
      notes.push(
        `Multiple v=spf1 TXT records found on ${normalized} (RFC 7208 §3.2 PermError)`
      );
    }

    const spfRecord = spfRecords[0]!.trim();
    if (depth === 0) {
      state.rootRecord = spfRecord;
    }

    const tokens = spfRecord.split(/\s+/).slice(1);
    const hop: SpfHop = {
      domain: normalized,
      record: spfRecord,
      mechanisms: tokens,
      depth,
    };
    chain.push(hop);

    const includesToVisit: string[] = [];
    let redirectTarget: string | null = null;

    for (const rawToken of tokens) {
      const token = rawToken.toLowerCase();

      if (depth === 0 && /^[+\-~?]?all$/.test(token)) {
        if (token === '-all') state.allQualifier = '-all';
        else if (token === '~all') state.allQualifier = '~all';
        else if (token === '?all') state.allQualifier = '?all';
        else state.allQualifier = '+all';
        continue;
      }

      // Strip leading qualifier (+, -, ~, ?)
      const bare = /^[+\-~?]/.test(token) ? token.slice(1) : token;

      if (bare.startsWith('include:')) {
        state.lookupCount++;
        const target = bare.slice('include:'.length).trim();
        if (state.lookupCount > RFC7208_MAX_SPF_LOOKUPS) {
          state.lookupLimitExceeded = true;
          notes.push(
            `SPF exceeded RFC 7208 hard limit of ${RFC7208_MAX_SPF_LOOKUPS} DNS lookups (short-circuited at include:${target})`
          );
          break;
        }
        if (target && !target.includes('%')) {
          includesToVisit.push(target);
        }
      } else if (bare.startsWith('redirect=')) {
        state.lookupCount++;
        const target = bare.slice('redirect='.length).trim();
        if (state.lookupCount > RFC7208_MAX_SPF_LOOKUPS) {
          state.lookupLimitExceeded = true;
          notes.push(
            `SPF exceeded RFC 7208 hard limit of ${RFC7208_MAX_SPF_LOOKUPS} DNS lookups (short-circuited at redirect=${target})`
          );
          break;
        }
        if (target && !target.includes('%')) {
          redirectTarget = target;
        }
      } else if (
        bare === 'a' ||
        bare.startsWith('a:') ||
        bare.startsWith('a/') ||
        bare === 'mx' ||
        bare.startsWith('mx:') ||
        bare.startsWith('mx/') ||
        bare === 'ptr' ||
        bare.startsWith('ptr:') ||
        bare.startsWith('exists:')
      ) {
        state.lookupCount++;
        if (bare === 'ptr' || bare.startsWith('ptr:')) {
          notes.push(`Deprecated 'ptr' mechanism used on ${normalized} (RFC 7208 §5.5)`);
        }
        if (state.lookupCount > RFC7208_MAX_SPF_LOOKUPS) {
          state.lookupLimitExceeded = true;
          notes.push(
            `SPF exceeded RFC 7208 hard limit of ${RFC7208_MAX_SPF_LOOKUPS} DNS lookups (short-circuited at ${bare})`
          );
          break;
        }
      }
    }

    if (!state.lookupLimitExceeded) {
      for (const target of includesToVisit) {
        if (state.lookupLimitExceeded || state.loopDetected) break;
        await dfs(target, depth + 1);
      }

      if (redirectTarget && !state.lookupLimitExceeded && !state.loopDetected) {
        await dfs(redirectTarget, depth + 1);
      }
    }

    activeStack.delete(normalized);
    stackOrder.pop();
  }

  await dfs(rootDomain, 0);

  let status: CheckStatus = 'PASS';
  if (state.dnsUnavailable) {
    status = 'UNAVAILABLE';
    notes.push('DNS server unavailable while resolving SPF');
  } else if (!state.rootRecord) {
    status = 'FAIL';
    notes.push('No SPF (v=spf1) TXT record found');
  } else if (state.loopDetected || state.lookupLimitExceeded || state.multipleSpfError) {
    status = 'FAIL';
  } else if (state.allQualifier === '+all') {
    status = 'FAIL';
    notes.push('Dangerous +all mechanism authorizes every IP on the Internet to send mail');
  } else if (state.allQualifier === '?all' || state.allQualifier === 'none') {
    status = 'WARN';
    notes.push(
      state.allQualifier === '?all'
        ? 'Neutral ?all policy provides no spoofing protection'
        : 'Missing explicit all mechanism (-all or ~all recommended)'
    );
  } else if (state.lookupCount >= 8) {
    status = 'WARN';
    notes.push(`SPF uses ${state.lookupCount}/10 DNS lookups (approaching RFC 7208 limit)`);
  }

  return {
    status,
    record: state.rootRecord,
    lookupCount: state.lookupCount,
    maxLookups: RFC7208_MAX_SPF_LOOKUPS,
    allQualifier: state.allQualifier,
    loopDetected: state.loopDetected,
    loopPath: state.loopPath,
    chain,
    notes,
  };
}

export function parseDmarcRecord(txtRecords: readonly string[]): DmarcResult {
  const notes: string[] = [];
  const dmarcRecords = txtRecords.filter((r) => /^v=DMARC1\s*;/i.test(r.trim()));

  if (dmarcRecords.length === 0) {
    return {
      status: 'FAIL',
      record: null,
      policy: 'missing',
      subdomainPolicy: null,
      pct: null,
      rua: [],
      ruf: [],
      notes: ['No DMARC record published at _dmarc subdomain (RFC 7489)'],
    };
  }

  if (dmarcRecords.length > 1) {
    notes.push('Multiple DMARC TXT records detected (RFC 7489 requires exactly one)');
  }

  const record = dmarcRecords[0]!.trim();
  const tags = new Map<string, string>();
  for (const part of record.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim().toLowerCase();
    const val = trimmed.slice(eqIdx + 1).trim();
    tags.set(key, val);
  }

  const rawP = tags.get('p')?.toLowerCase();
  let policy: DmarcResult['policy'] = 'invalid';
  if (rawP === 'reject' || rawP === 'quarantine' || rawP === 'none') {
    policy = rawP;
  }

  const sp = tags.get('sp')?.toLowerCase() ?? null;
  const rawPct = tags.get('pct');
  const parsedPct = rawPct !== undefined ? Number.parseInt(rawPct, 10) : null;
  const pct = parsedPct !== null && !Number.isNaN(parsedPct) ? parsedPct : null;

  const rua = (tags.get('rua') ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const ruf = (tags.get('ruf') ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  let status: CheckStatus = 'PASS';
  if (policy === 'invalid' || dmarcRecords.length > 1) {
    status = 'FAIL';
    if (policy === 'invalid') {
      notes.push('Missing or invalid DMARC p= tag (expected reject, quarantine, or none)');
    }
  } else if (policy === 'none') {
    status = 'WARN';
    notes.push('DMARC policy is p=none (monitoring only; spoofed email is not blocked)');
  } else if (pct !== null && pct < 100) {
    status = 'WARN';
    notes.push(`DMARC enforcement applies to only ${pct}% of mail (pct=${pct})`);
  }

  if (rua.length === 0) {
    notes.push('No rua= aggregate reporting URI configured');
  }

  return {
    status,
    record,
    policy,
    subdomainPolicy: sp,
    pct,
    rua,
    ruf,
    notes,
  };
}

export async function checkEmailAuth(domain: string): Promise<EmailAuthCheckResult> {
  const started = performance.now();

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

        try {
          const [spf, dmarcRes] = await Promise.all([
            resolveSpfGraph(domain, lookupTxt),
            lookupTxt(`_dmarc.${domain}`).then(
              (records) => ({ ok: true as const, records }),
              (err: unknown) => ({ ok: false as const, err })
            ),
          ]);

          let dmarc: DmarcResult;
          if (dmarcRes.ok) {
            dmarc = parseDmarcRecord(dmarcRes.records);
          } else {
            const code =
              dmarcRes.err &&
              typeof dmarcRes.err === 'object' &&
              'code' in dmarcRes.err &&
              typeof dmarcRes.err.code === 'string'
                ? dmarcRes.err.code
                : 'ENOTFOUND';
            if (code === 'ETIMEOUT' || code === 'ESERVFAIL' || code === 'ECONNREFUSED') {
              dmarc = {
                status: 'UNAVAILABLE',
                record: null,
                policy: 'missing',
                subdomainPolicy: null,
                pct: null,
                rua: [],
                ruf: [],
                notes: [`DMARC lookup unavailable (${code})`],
              };
            } else {
              dmarc = parseDmarcRecord([]);
            }
          }

          let status: CheckStatus = 'PASS';
          if (spf.status === 'FAIL' || dmarc.status === 'FAIL') {
            status = 'FAIL';
          } else if (spf.status === 'UNAVAILABLE' && dmarc.status === 'UNAVAILABLE') {
            status = 'UNAVAILABLE';
          } else if (
            spf.status === 'WARN' ||
            dmarc.status === 'WARN' ||
            spf.status === 'UNAVAILABLE' ||
            dmarc.status === 'UNAVAILABLE'
          ) {
            status = 'WARN';
          }

          return {
            status,
            durationMs: Math.round(performance.now() - started),
            spf,
            dmarc,
            dkim: {
              status: 'INFO',
              note: 'Requires selector',
            },
          };
        } finally {
          signal.removeEventListener('abort', onAbort);
        }
      },
      MODULE_TIMEOUT_MS,
      `Email Auth check (${domain})`
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Email auth check timed out';
    return {
      status: 'UNAVAILABLE',
      durationMs: Math.round(performance.now() - started),
      spf: {
        status: 'UNAVAILABLE',
        record: null,
        lookupCount: 0,
        maxLookups: RFC7208_MAX_SPF_LOOKUPS,
        allQualifier: 'none',
        loopDetected: false,
        chain: [],
        notes: [message],
      },
      dmarc: {
        status: 'UNAVAILABLE',
        record: null,
        policy: 'missing',
        subdomainPolicy: null,
        pct: null,
        rua: [],
        ruf: [],
        notes: [message],
      },
      dkim: {
        status: 'INFO',
        note: 'Requires selector',
      },
      error: message,
    };
  }
}
