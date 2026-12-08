import net from 'node:net';
import { fetch } from 'undici';
import { TimeoutError, withTimeout } from '../dsa/workerPool.js';
import { rdapIndex } from '../data/rdapIndex.js';
import { sanitizePublicErrorMessage } from '../utils/networkGuard.js';
import type { CheckStatus, RdapCheckResult } from '../types/diagnostics.js';

export const RDAP_TIMEOUT_MS = 4_500;
const RDAP_REQUEST_SUBTIMEOUT_MS = 2_800;
const MAX_CONCURRENT_PER_RDAP_HOST = 2;
const RDAP_HOST_STAGGER_MS = 150;

interface RdapEvent {
  eventAction?: string;
  eventDate?: string;
}

interface RdapEntity {
  roles?: string[];
  vcardArray?: [string, Array<[string, Record<string, unknown>, string, unknown]>];
}

interface RdapDomainResponse {
  ldhName?: string;
  status?: string[];
  events?: RdapEvent[];
  entities?: RdapEntity[];
}

interface HostLimiterState {
  active: number;
  lastStartMs: number;
  queue: Array<() => void>;
}

/**
 * Per-RDAP-host bounded concurrency semaphore (max 2 concurrent) + 150ms stagger.
 * Prevents bulk `.com` scans from triggering Verisign RDAP burst throttling.
 */
export class PerHostThrottle {
  private readonly maxConcurrent: number;
  private readonly staggerMs: number;
  private readonly hosts = new Map<string, HostLimiterState>();

  constructor(maxConcurrent = MAX_CONCURRENT_PER_RDAP_HOST, staggerMs = RDAP_HOST_STAGGER_MS) {
    this.maxConcurrent = maxConcurrent;
    this.staggerMs = staggerMs;
  }

  public async run<T>(hostKey: string, signal: AbortSignal, fn: () => Promise<T>): Promise<T> {
    if (signal.aborted) {
      throw new Error('RDAP throttled request aborted');
    }

    let state = this.hosts.get(hostKey);
    if (!state) {
      state = { active: 0, lastStartMs: 0, queue: [] };
      this.hosts.set(hostKey, state);
    }

    if (state.active >= this.maxConcurrent) {
      await new Promise<void>((resolve, reject) => {
        const onAbort = () => {
          const idx = state!.queue.indexOf(grant);
          if (idx !== -1) state!.queue.splice(idx, 1);
          reject(new Error('RDAP queue wait aborted'));
        };
        const grant = () => {
          signal.removeEventListener('abort', onAbort);
          resolve();
        };
        signal.addEventListener('abort', onAbort, { once: true });
        state!.queue.push(grant);
      });
    }

    state.active++;

    try {
      const waitMs = Math.max(0, state.lastStartMs + this.staggerMs - Date.now());
      state.lastStartMs = Date.now() + waitMs;

      if (waitMs > 0) {
        await new Promise<void>((resolve, reject) => {
          const onAbort = () => {
            clearTimeout(timer);
            reject(new Error('RDAP stagger wait aborted'));
          };
          const timer = setTimeout(() => {
            signal.removeEventListener('abort', onAbort);
            resolve();
          }, waitMs);
          timer.unref();
          signal.addEventListener('abort', onAbort, { once: true });
        });
      }

      return await fn();
    } finally {
      state.active--;
      const next = state.queue.shift();
      if (next) {
        next();
      } else if (state.active === 0) {
        this.hosts.delete(hostKey);
      }
    }
  }
}

const rdapHostThrottle = new PerHostThrottle(MAX_CONCURRENT_PER_RDAP_HOST, RDAP_HOST_STAGGER_MS);

/**
 * In-flight apex RDAP deduplication map:
 * Subdomains sharing the same apex share a single in-flight lookup.
 */
const inFlightApexRdap = new Map<string, Promise<RdapCheckResult>>();

const MONTHS: Record<string, string> = {
  jan: '01',
  feb: '02',
  mar: '03',
  apr: '04',
  may: '05',
  jun: '06',
  jul: '07',
  aug: '08',
  sep: '09',
  oct: '10',
  nov: '11',
  dec: '12',
};

/**
 * Parses RDAP ISO-8601 and common Port 43 WHOIS date formats deterministically in UTC.
 */
export function parseRegistrationDate(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;

  // YYYY.MM.DD or YYYY/MM/DD
  const dotMatch = /^(\d{4})[./](\d{2})[./](\d{2})(?:\s+(\d{2}:\d{2}:\d{2}))?/.exec(trimmed);
  if (dotMatch) {
    const iso = `${dotMatch[1]}-${dotMatch[2]}-${dotMatch[3]}T${dotMatch[4] ?? '00:00:00'}Z`;
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }

  // DD-Mon-YYYY (e.g. 14-Aug-2028)
  const dmyMatch = /^(\d{1,2})-([A-Za-z]{3})-(\d{4})(?:\s+(\d{2}:\d{2}:\d{2}))?/.exec(trimmed);
  if (dmyMatch) {
    const mon = MONTHS[dmyMatch[2]!.toLowerCase()];
    if (mon) {
      const day = dmyMatch[1]!.padStart(2, '0');
      const iso = `${dmyMatch[3]}-${mon}-${day}T${dmyMatch[4] ?? '00:00:00'}Z`;
      const d = new Date(iso);
      return Number.isNaN(d.getTime()) ? null : d.toISOString();
    }
  }

  // Normalize "YYYY-MM-DD HH:mm:ss UTC" or bare "YYYY-MM-DD HH:mm:ss" as UTC
  const spaceUtc = /^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})(?:\s*UTC)?$/i.exec(trimmed);
  if (spaceUtc) {
    const d = new Date(`${spaceUtc[1]}T${spaceUtc[2]}Z`);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }

  // Bare YYYY-MM-DD -> UTC midnight
  if (/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) {
    const d = new Date(`${trimmed}T00:00:00Z`);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }

  const d = new Date(trimmed);
  if (Number.isNaN(d.getTime())) return null;
  return d.toISOString();
}

function extractRdapRegistrar(entities: RdapEntity[] | undefined): string | null {
  if (!Array.isArray(entities)) return null;
  for (const entity of entities) {
    if (!Array.isArray(entity.roles) || !entity.roles.includes('registrar')) continue;
    const vcard = entity.vcardArray?.[1];
    if (!Array.isArray(vcard)) continue;
    for (const item of vcard) {
      if (item[0] === 'fn' && typeof item[3] === 'string' && item[3].trim()) {
        return item[3].trim();
      }
    }
  }
  return null;
}

export function computeAgeAndExpiry(
  createdAt: string | null,
  expiresAt: string | null,
  nowMs = Date.now()
): {
  ageYears: number | null;
  daysUntilExpiry: number | null;
} {
  let ageYears: number | null = null;
  let daysUntilExpiry: number | null = null;

  if (createdAt) {
    const diffMs = nowMs - Date.parse(createdAt);
    if (!Number.isNaN(diffMs) && diffMs >= 0) {
      ageYears = Math.round((diffMs / (365.25 * 24 * 60 * 60 * 1000)) * 10) / 10;
    }
  }

  if (expiresAt) {
    const diffMs = Date.parse(expiresAt) - nowMs;
    if (!Number.isNaN(diffMs)) {
      daysUntilExpiry = Math.floor(diffMs / (24 * 60 * 60 * 1000));
    }
  }

  return { ageYears, daysUntilExpiry };
}

/**
 * Evaluates RDAP/WHOIS registration and expiry status accurately:
 * - Missing expiry NEVER receives PASS (expiryStatus = UNAVAILABLE).
 * - Expiry warnings are classified as operational renewal risk, not a security flaw.
 * - Never assumes auto-renew is enabled or treats missing creation date as newly registered.
 */
export function evaluateRdapStatus(
  daysUntilExpiry: number | null,
  expiresAt: string | null,
  createdAt: string | null,
  registrar: string | null
): {
  status: CheckStatus;
  expiryStatus: CheckStatus;
  registrationStatus: CheckStatus;
  notes: string[];
} {
  const notes: string[] = [];

  if (daysUntilExpiry === null && !createdAt && !registrar) {
    return {
      status: 'UNAVAILABLE',
      expiryStatus: 'UNAVAILABLE',
      registrationStatus: 'UNAVAILABLE',
      notes: ['Registry returned no expiry, creation date, or registrar metadata.'],
    };
  }

  const registrationStatus: CheckStatus = registrar || createdAt ? 'PASS' : 'UNAVAILABLE';
  const expiryDateStr = expiresAt ? expiresAt.slice(0, 10) : null;

  if (daysUntilExpiry === null) {
    notes.push(
      'Registry did not publish a domain expiration date; expiry cannot be verified automatically (verify renewal status directly at your registrar).'
    );
    return {
      status: 'INFO',
      expiryStatus: 'UNAVAILABLE',
      registrationStatus,
      notes,
    };
  }

  if (daysUntilExpiry <= 0) {
    notes.push(
      `Domain registration expired on ${expiryDateStr ?? 'recorded date'} (${Math.abs(daysUntilExpiry)} days ago). Renew immediately at your registrar.`
    );
    return {
      status: 'FAIL',
      expiryStatus: 'FAIL',
      registrationStatus,
      notes,
    };
  }

  if (daysUntilExpiry <= 30) {
    notes.push(
      `Operational renewal warning: domain registration expires on ${expiryDateStr ?? 'recorded date'} (${daysUntilExpiry} days remaining). Confirm renewal billing at your registrar (auto-renew status is not exposed by public RDAP).`
    );
    return {
      status: 'WARN',
      expiryStatus: 'WARN',
      registrationStatus,
      notes,
    };
  }

  if (daysUntilExpiry <= 60) {
    notes.push(
      `Upcoming renewal: domain registration expires on ${expiryDateStr ?? 'recorded date'} (${daysUntilExpiry} days remaining).`
    );
    return {
      status: 'PASS',
      expiryStatus: 'PASS',
      registrationStatus,
      notes,
    };
  }

  notes.push(
    `Domain registration expires on ${expiryDateStr ?? 'recorded date'} (${daysUntilExpiry} days remaining).`
  );
  return {
    status: 'PASS',
    expiryStatus: 'PASS',
    registrationStatus,
    notes,
  };
}

async function queryRdap(
  domain: string,
  signal: AbortSignal
): Promise<Omit<RdapCheckResult, 'durationMs'> | null> {
  const baseUrl = rdapIndex.getRdapBaseUrl(domain);
  if (!baseUrl) return null;

  let rdapHost = 'rdap-default';
  try {
    rdapHost = new URL(baseUrl).hostname.toLowerCase();
  } catch {
    // keep default key
  }

  try {
    return await rdapHostThrottle.run(rdapHost, signal, async () => {
      const subController = new AbortController();
      const onParentAbort = () => subController.abort();
      signal.addEventListener('abort', onParentAbort, { once: true });
      const subTimer = setTimeout(() => subController.abort(), RDAP_REQUEST_SUBTIMEOUT_MS);
      subTimer.unref();

      try {
        const res = await fetch(`${baseUrl}domain/${encodeURIComponent(domain)}`, {
          method: 'GET',
          signal: subController.signal,
          redirect: 'follow',
          headers: {
            accept: 'application/rdap+json, application/json',
            'user-agent': 'domainschecker.net/1.0 (+https://domainschecker.net)',
          },
        });

        if (!res.ok) {
          await res.body?.cancel();
          return null;
        }

        const data = (await res.json()) as RdapDomainResponse;
        let createdAt: string | null = null;
        let expiresAt: string | null = null;
        let updatedAt: string | null = null;

        for (const ev of data.events ?? []) {
          const action = ev.eventAction?.toLowerCase();
          if (action === 'registration') createdAt = parseRegistrationDate(ev.eventDate);
          else if (action === 'expiration') expiresAt = parseRegistrationDate(ev.eventDate);
          else if (action === 'last changed' || action === 'last update of rdap database') {
            if (!updatedAt) updatedAt = parseRegistrationDate(ev.eventDate);
          }
        }

        const registrar = extractRdapRegistrar(data.entities);
        const eppStatus = Array.isArray(data.status)
          ? data.status.filter((s): s is string => typeof s === 'string').slice(0, 10)
          : [];

        const { ageYears, daysUntilExpiry } = computeAgeAndExpiry(createdAt, expiresAt);
        const evaluated = evaluateRdapStatus(daysUntilExpiry, expiresAt, createdAt, registrar);

        return {
          status: evaluated.status,
          expiryStatus: evaluated.expiryStatus,
          registrationStatus: evaluated.registrationStatus,
          source: 'RDAP',
          createdAt,
          expiresAt,
          updatedAt,
          ageYears,
          daysUntilExpiry,
          registrar,
          eppStatus,
          notes: evaluated.notes,
          limitations: [
            'Public RDAP does not indicate whether registrar auto-renew billing is enabled or valid. Domain age is informational only and is not proof of trustworthiness.',
          ],
        };
      } finally {
        clearTimeout(subTimer);
        signal.removeEventListener('abort', onParentAbort);
      }
    });
  } catch {
    return null;
  }
}

async function queryWhoisPort43(
  domain: string,
  signal: AbortSignal
): Promise<Omit<RdapCheckResult, 'durationMs'> | null> {
  const host = rdapIndex.getWhoisServer(domain);

  const rawText = await new Promise<string | null>((resolve) => {
    let settled = false;
    let buffer = '';
    const socket = net.createConnection({ host, port: 43 });

    const done = (value: string | null) => {
      if (settled) return;
      settled = true;
      signal.removeEventListener('abort', onAbort);
      socket.destroy();
      resolve(value);
    };

    const onAbort = () => done(null);
    signal.addEventListener('abort', onAbort, { once: true });

    socket.setTimeout(1_500, () => done(null));

    socket.once('connect', () => {
      socket.write(`${domain}\r\n`);
    });

    socket.on('data', (chunk: Buffer) => {
      buffer += chunk.toString('utf8');
      if (buffer.length > 64_000) {
        done(buffer);
      }
    });

    socket.once('end', () => done(buffer));
    socket.once('error', () => done(null));
  });

  if (!rawText || rawText.trim().length < 20) {
    return null;
  }

  let createdAt: string | null = null;
  let expiresAt: string | null = null;
  let updatedAt: string | null = null;
  let registrar: string | null = null;
  const eppStatus: string[] = [];

  for (const rawLine of rawText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('%') || line.startsWith('#') || line.startsWith('>>>')) continue;
    const colonIdx = line.indexOf(':');
    if (colonIdx === -1) continue;
    const key = line.slice(0, colonIdx).trim().toLowerCase();
    const val = line.slice(colonIdx + 1).trim();
    if (!val) continue;

    if (
      !createdAt &&
      (key === 'creation date' ||
        key === 'created' ||
        key === 'registered on' ||
        key === 'created date')
    ) {
      createdAt = parseRegistrationDate(val);
    } else if (
      !expiresAt &&
      (key === 'registry expiry date' ||
        key === 'registrar registration expiration date' ||
        key === 'expiry date' ||
        key === 'expiration date' ||
        key === 'paid-till')
    ) {
      expiresAt = parseRegistrationDate(val);
    } else if (!updatedAt && (key === 'updated date' || key === 'last updated')) {
      updatedAt = parseRegistrationDate(val);
    } else if (!registrar && key === 'registrar') {
      registrar = val;
    } else if ((key === 'domain status' || key === 'status') && eppStatus.length < 10) {
      const code = val.split(/\s+/)[0];
      if (code && !eppStatus.includes(code)) {
        eppStatus.push(code);
      }
    }
  }

  if (!createdAt && !expiresAt && !registrar) {
    return null;
  }

  const { ageYears, daysUntilExpiry } = computeAgeAndExpiry(createdAt, expiresAt);
  const evaluated = evaluateRdapStatus(daysUntilExpiry, expiresAt, createdAt, registrar);

  return {
    status: evaluated.status,
    expiryStatus: evaluated.expiryStatus,
    registrationStatus: evaluated.registrationStatus,
    source: 'WHOIS',
    createdAt,
    expiresAt,
    updatedAt,
    ageYears,
    daysUntilExpiry,
    registrar,
    eppStatus,
    notes: evaluated.notes,
    limitations: [
      'Retrieved via Port 43 WHOIS fallback. Auto-renew status is not exposed publicly; verify renewal billing at your registrar.',
    ],
  };
}

/**
 * Extracts apex registrable-like domain (last 2 labels, or 3 for multi-part ccSLDs)
 * so subdomains deduplicate onto a single RDAP lookup.
 */
export function normalizeRdapTarget(domain: string): string {
  const parts = domain.toLowerCase().split('.');
  if (parts.length <= 2) return domain.toLowerCase();
  const secondLast = parts[parts.length - 2] ?? '';
  const multiPartSlds = new Set(['co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'ne', 'or']);
  if (multiPartSlds.has(secondLast) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

async function executeRdapLookup(target: string, timeoutMs: number): Promise<RdapCheckResult> {
  const started = performance.now();

  try {
    return await withTimeout(
      async (signal) => {
        const rdapRes = await queryRdap(target, signal);
        if (rdapRes) {
          return {
            ...rdapRes,
            durationMs: Math.round(performance.now() - started),
          };
        }

        const whoisRes = await queryWhoisPort43(target, signal);
        if (whoisRes) {
          return {
            ...whoisRes,
            durationMs: Math.round(performance.now() - started),
          };
        }

        return {
          status: 'UNAVAILABLE',
          expiryStatus: 'UNAVAILABLE',
          registrationStatus: 'UNAVAILABLE',
          durationMs: Math.round(performance.now() - started),
          source: 'NONE',
          createdAt: null,
          expiresAt: null,
          updatedAt: null,
          ageYears: null,
          daysUntilExpiry: null,
          registrar: null,
          eppStatus: [],
          notes: [
            'Registry RDAP and Port 43 WHOIS did not return domain data (rate-limited, redacted, or unsupported TLD).',
          ],
          limitations: ['Some ccTLDs and registries restrict automated RDAP/WHOIS queries.'],
          error: 'RDAP_AND_WHOIS_UNAVAILABLE',
        };
      },
      timeoutMs,
      `RDAP/WHOIS check (${target})`
    );
  } catch (err) {
    const timedOut = err instanceof TimeoutError;
    const message = sanitizePublicErrorMessage(
      err instanceof Error ? err.message : 'RDAP/WHOIS lookup timed out',
      'RDAP/WHOIS lookup timed out'
    );
    return {
      status: 'UNAVAILABLE',
      expiryStatus: 'UNAVAILABLE',
      registrationStatus: 'UNAVAILABLE',
      durationMs: Math.round(performance.now() - started),
      timedOut,
      timeoutMs,
      source: 'NONE',
      createdAt: null,
      expiresAt: null,
      updatedAt: null,
      ageYears: null,
      daysUntilExpiry: null,
      registrar: null,
      eppStatus: [],
      notes: [message],
      limitations: ['RDAP/WHOIS lookup timed out before registry response arrived.'],
      error: message,
    };
  }
}

export async function checkRdap(
  domain: string,
  timeoutMs = RDAP_TIMEOUT_MS
): Promise<RdapCheckResult> {
  const target = normalizeRdapTarget(domain);

  const existing = inFlightApexRdap.get(target);
  if (existing) {
    return await existing;
  }

  const promise = executeRdapLookup(target, timeoutMs).finally(() => {
    inFlightApexRdap.delete(target);
  });
  inFlightApexRdap.set(target, promise);
  return await promise;
}
