import net from 'node:net';
import { fetch } from 'undici';
import { withTimeout } from '../dsa/workerPool.js';
import { rdapIndex } from '../data/rdapIndex.js';
import type { CheckStatus, RdapCheckResult } from '../types/diagnostics.js';

const MODULE_TIMEOUT_MS = 4_000;
const RDAP_REQUEST_SUBTIMEOUT_MS = 2_600;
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
 * Subdomains sharing the same apex (e.g. expired.badssl.com & wrong.host.badssl.com)
 * share a single in-flight lookup for `badssl.com`.
 */
const inFlightApexRdap = new Map<string, Promise<RdapCheckResult>>();

function parseIsoDate(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const d = new Date(raw.trim());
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

function computeAgeAndExpiry(createdAt: string | null, expiresAt: string | null): {
  ageYears: number | null;
  daysUntilExpiry: number | null;
} {
  const now = Date.now();
  let ageYears: number | null = null;
  let daysUntilExpiry: number | null = null;

  if (createdAt) {
    const diffMs = now - Date.parse(createdAt);
    if (diffMs >= 0) {
      ageYears = Math.round((diffMs / (365.25 * 24 * 60 * 60 * 1000)) * 10) / 10;
    }
  }

  if (expiresAt) {
    const diffMs = Date.parse(expiresAt) - now;
    daysUntilExpiry = Math.floor(diffMs / (24 * 60 * 60 * 1000));
  }

  return { ageYears, daysUntilExpiry };
}

function evaluateRdapStatus(
  daysUntilExpiry: number | null,
  createdAt: string | null,
  registrar: string | null
): { status: CheckStatus; notes: string[] } {
  const notes: string[] = [];

  if (daysUntilExpiry === null && !createdAt && !registrar) {
    return {
      status: 'UNAVAILABLE',
      notes: ['Registry returned no expiry or registration dates'],
    };
  }

  if (daysUntilExpiry !== null) {
    if (daysUntilExpiry <= 0) {
      notes.push(`Domain expired ${Math.abs(daysUntilExpiry)} days ago`);
      return { status: 'FAIL', notes };
    }
    if (daysUntilExpiry <= 30) {
      notes.push(`Domain expires in ${daysUntilExpiry} days — renew soon`);
      return { status: 'WARN', notes };
    }
  }

  return { status: 'PASS', notes };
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
          if (action === 'registration') createdAt = parseIsoDate(ev.eventDate);
          else if (action === 'expiration') expiresAt = parseIsoDate(ev.eventDate);
          else if (action === 'last changed' || action === 'last update of rdap database') {
            if (!updatedAt) updatedAt = parseIsoDate(ev.eventDate);
          }
        }

        const registrar = extractRdapRegistrar(data.entities);
        const eppStatus = Array.isArray(data.status)
          ? data.status.filter((s): s is string => typeof s === 'string').slice(0, 10)
          : [];

        const { ageYears, daysUntilExpiry } = computeAgeAndExpiry(createdAt, expiresAt);
        const evaluated = evaluateRdapStatus(daysUntilExpiry, createdAt, registrar);

        return {
          status: evaluated.status,
          source: 'RDAP',
          createdAt,
          expiresAt,
          updatedAt,
          ageYears,
          daysUntilExpiry,
          registrar,
          eppStatus,
          notes: evaluated.notes,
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
      createdAt = parseIsoDate(val);
    } else if (
      !expiresAt &&
      (key === 'registry expiry date' ||
        key === 'registrar registration expiration date' ||
        key === 'expiry date' ||
        key === 'expiration date' ||
        key === 'paid-till')
    ) {
      expiresAt = parseIsoDate(val);
    } else if (!updatedAt && (key === 'updated date' || key === 'last updated')) {
      updatedAt = parseIsoDate(val);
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
  const evaluated = evaluateRdapStatus(daysUntilExpiry, createdAt, registrar);

  return {
    status: evaluated.status,
    source: 'WHOIS',
    createdAt,
    expiresAt,
    updatedAt,
    ageYears,
    daysUntilExpiry,
    registrar,
    eppStatus,
    notes: evaluated.notes,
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

async function executeRdapLookup(target: string): Promise<RdapCheckResult> {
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
            'Registry RDAP and Port 43 WHOIS did not return domain data (rate-limited or unsupported TLD)',
          ],
          error: 'RDAP_AND_WHOIS_UNAVAILABLE',
        };
      },
      MODULE_TIMEOUT_MS,
      `RDAP/WHOIS check (${target})`
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : 'RDAP/WHOIS lookup timed out';
    return {
      status: 'UNAVAILABLE',
      durationMs: Math.round(performance.now() - started),
      source: 'NONE',
      createdAt: null,
      expiresAt: null,
      updatedAt: null,
      ageYears: null,
      daysUntilExpiry: null,
      registrar: null,
      eppStatus: [],
      notes: [message],
      error: message,
    };
  }
}

export async function checkRdap(domain: string): Promise<RdapCheckResult> {
  const target = normalizeRdapTarget(domain);

  const existing = inFlightApexRdap.get(target);
  if (existing) {
    return await existing;
  }

  const promise = executeRdapLookup(target).finally(() => {
    inFlightApexRdap.delete(target);
  });
  inFlightApexRdap.set(target, promise);
  return await promise;
}
