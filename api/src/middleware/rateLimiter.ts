import crypto from 'node:crypto';
import net from 'node:net';
import type { FastifyRequest } from 'fastify';

export const DEFAULT_MAX_LRU_ENTRIES = 10_000;
export const DEFAULT_MAX_DOMAINS_PER_REQUEST = 10;
export const DEFAULT_IP_HOURLY_LIMIT = 10;
export const DEFAULT_IP_DAILY_LIMIT = 10;
export const DEFAULT_SUBNET_HOURLY_LIMIT = 30;
export const MAX_GLOBAL_CONCURRENT_DOMAINS = 15;

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

/**
 * Memory-bounded O(1) Least-Recently-Used Map backed by JavaScript Map insertion order.
 * - get/set/delete/evict are all O(1) amortized time.
 * - Strictly capped at maxEntries so IP-spray attacks cannot exhaust RAM.
 */
export class BoundedLRU<K, V> {
  private readonly map = new Map<K, V>();
  public readonly maxEntries: number;
  private evictionCount = 0;

  constructor(maxEntries = DEFAULT_MAX_LRU_ENTRIES) {
    if (!Number.isInteger(maxEntries) || maxEntries < 1) {
      throw new RangeError('BoundedLRU maxEntries must be a positive integer');
    }
    this.maxEntries = maxEntries;
  }

  public get size(): number {
    return this.map.size;
  }

  public get evictions(): number {
    return this.evictionCount;
  }

  public has(key: K): boolean {
    return this.map.has(key);
  }

  /**
   * Read-only O(1) lookup that does not mutate LRU recency or counters.
   */
  public peek(key: K): V | undefined {
    return this.map.get(key);
  }

  public get(key: K): V | undefined {
    const val = this.map.get(key);
    if (val === undefined) return undefined;
    // Refresh recency in O(1): move to MRU tail
    this.map.delete(key);
    this.map.set(key, val);
    return val;
  }

  public set(key: K, value: V): void {
    if (this.map.has(key)) {
      this.map.delete(key);
    } else if (this.map.size >= this.maxEntries) {
      const oldestKey = this.map.keys().next().value;
      if (oldestKey !== undefined) {
        this.map.delete(oldestKey);
        this.evictionCount++;
      }
    }
    this.map.set(key, value);
  }

  public delete(key: K): boolean {
    return this.map.delete(key);
  }

  public clear(): void {
    this.map.clear();
  }
}

/**
 * Normalizes IPv4-mapped IPv6 addresses (e.g. ::ffff:203.0.113.5 -> 203.0.113.5).
 */
export function normalizeIp(rawIp: string): string {
  const trimmed = rawIp.trim().toLowerCase();
  if (trimmed.startsWith('::ffff:')) {
    const v4 = trimmed.slice(7);
    if (net.isIPv4(v4)) return v4;
  }
  return trimmed;
}

/**
 * Zero-trust client IP extraction:
 * - Strictly reads CF-Connecting-IP (never trusts spoofable X-Forwarded-For).
 * - Falls back to request.ip ONLY in non-production environments (local dev/test).
 */
export function extractClientIp(
  request: Pick<FastifyRequest, 'headers' | 'ip'>,
  isProduction = process.env['NODE_ENV'] === 'production'
): string | null {
  const cfRaw = request.headers['cf-connecting-ip'];
  const cfIp = Array.isArray(cfRaw) ? cfRaw[0] : cfRaw;
  if (typeof cfIp === 'string' && cfIp.trim()) {
    const normalized = normalizeIp(cfIp);
    if (net.isIP(normalized) !== 0) {
      return normalized;
    }
  }

  if (!isProduction && typeof request.ip === 'string' && request.ip.trim()) {
    return normalizeIp(request.ip);
  }

  return null;
}

/**
 * Expands any compressed IPv6 literal into 8 zero-padded 4-hex-digit groups.
 */
function expandIpv6Groups(ip: string): string[] | null {
  const zoneIdx = ip.indexOf('%');
  const clean = zoneIdx === -1 ? ip : ip.slice(0, zoneIdx);
  const parts = clean.split('::');
  if (parts.length > 2) return null;

  const left = parts[0] ? parts[0].split(':').filter(Boolean) : [];
  const right = parts.length === 2 && parts[1] ? parts[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (parts.length === 1 && left.length !== 8) return null;
  if (missing < 0) return null;

  const full = [...left, ...Array<string>(parts.length === 2 ? missing : 0).fill('0'), ...right];
  if (full.length !== 8) return null;
  return full.map((g) => g.padStart(4, '0'));
}

/**
 * Computes subnet bucket key:
 * - IPv4 -> /24 prefix (e.g. "203.0.113.0/24")
 * - IPv6 -> canonical /48 prefix (e.g. "2001:0db8:0000::/48")
 */
export function computeSubnetKey(rawIp: string): string {
  const ip = normalizeIp(rawIp);
  if (net.isIPv4(ip)) {
    const octets = ip.split('.');
    return `${octets[0]}.${octets[1]}.${octets[2]}.0/24`;
  }
  if (net.isIPv6(ip)) {
    const groups = expandIpv6Groups(ip);
    if (groups) {
      return `${groups[0]}:${groups[1]}:${groups[2]}::/48`;
    }
  }
  return `unknown:${ip}`;
}

export interface WeightedWindowBucket {
  windowStart: number;
  currentCount: number;
  prevCount: number;
}

function advanceBucket(
  bucket: WeightedWindowBucket | undefined,
  windowMs: number,
  nowMs: number
): WeightedWindowBucket {
  const alignedStart = Math.floor(nowMs / windowMs) * windowMs;
  if (!bucket) {
    return { windowStart: alignedStart, currentCount: 0, prevCount: 0 };
  }

  const deltaWindows = Math.floor((alignedStart - bucket.windowStart) / windowMs);
  if (deltaWindows <= 0) {
    return bucket;
  }
  if (deltaWindows === 1) {
    return {
      windowStart: alignedStart,
      currentCount: 0,
      prevCount: bucket.currentCount,
    };
  }
  return {
    windowStart: alignedStart,
    currentCount: 0,
    prevCount: 0,
  };
}

function evaluateWeightedWindow(
  bucket: WeightedWindowBucket,
  cost: number,
  limit: number,
  windowMs: number,
  nowMs: number
): { allowed: boolean; effectiveAfter: number; remaining: number; retryAfterSec: number } {
  const elapsed = Math.max(0, Math.min(windowMs, nowMs - bucket.windowStart));
  const prevWeight = (windowMs - elapsed) / windowMs;
  const effectiveNow = bucket.currentCount + bucket.prevCount * prevWeight;

  if (effectiveNow + cost <= limit) {
    const effectiveAfter = effectiveNow + cost;
    return {
      allowed: true,
      effectiveAfter,
      remaining: Math.max(0, Math.floor(limit - effectiveAfter)),
      retryAfterSec: 0,
    };
  }

  let waitMs: number;
  if (bucket.currentCount + cost > limit) {
    // Even after prevCount decays to 0, currentCount + cost still exceeds limit -> wait until window rolls over
    // and then enough of the next window for currentCount (which becomes prevCount) to decay.
    const msToRollover = Math.max(1, windowMs - elapsed);
    const excessInNext = Math.max(0, bucket.currentCount + cost - limit);
    const decayMs =
      bucket.currentCount > 0 ? Math.ceil((excessInNext / bucket.currentCount) * windowMs) : 0;
    waitMs = msToRollover + Math.min(windowMs, decayMs);
  } else if (bucket.prevCount > 0) {
    // Wait until prevCount * ((windowMs - t) / windowMs) <= limit - (currentCount + cost)
    const allowedFromPrev = Math.max(0, limit - (bucket.currentCount + cost));
    const neededWeight = allowedFromPrev / bucket.prevCount;
    const targetElapsed = Math.ceil((1 - neededWeight) * windowMs);
    waitMs = Math.max(1_000, targetElapsed - elapsed);
  } else {
    waitMs = Math.max(1_000, windowMs - elapsed);
  }

  return {
    allowed: false,
    effectiveAfter: effectiveNow,
    remaining: 0,
    retryAfterSec: Math.max(1, Math.ceil(waitMs / 1_000)),
  };
}

export interface QuotaConfig {
  maxEntries?: number;
  maxDomainsPerRequest?: number;
  ipHourlyLimit?: number;
  ipDailyLimit?: number;
  subnetHourlyLimit?: number;
  hourWindowMs?: number;
  dayWindowMs?: number;
}

export interface QuotaSnapshot {
  perScanLimit: number;
  hourRemaining: number;
  hourLimit: number;
  hourResetAt: number;
  dayRemaining: number;
  dayLimit: number;
  dayResetAt: number;
}

export interface QuotaDecision {
  allowed: boolean;
  reason?: 'MAX_DOMAINS_PER_REQUEST' | 'IP_HOURLY_LIMIT' | 'IP_DAILY_LIMIT' | 'SUBNET_HOURLY_LIMIT';
  limit: number;
  remaining: number;
  retryAfterSec: number;
  ipKey: string;
  subnetKey: string;
  quota: QuotaSnapshot;
}

function summarizeWindowBucket(
  bucket: WeightedWindowBucket,
  limit: number,
  windowMs: number,
  nowMs: number
): { remaining: number; resetAt: number } {
  const elapsed = Math.max(0, Math.min(windowMs, nowMs - bucket.windowStart));
  const prevWeight = (windowMs - elapsed) / windowMs;
  const effectiveNow = bucket.currentCount + bucket.prevCount * prevWeight;
  const remaining = Math.max(0, Math.floor(limit - effectiveNow));

  if (remaining > 0) {
    return {
      remaining,
      resetAt: bucket.windowStart + windowMs,
    };
  }

  const nextSlot = evaluateWeightedWindow(bucket, 1, limit, windowMs, nowMs);
  return {
    remaining: 0,
    resetAt: nowMs + nextSlot.retryAfterSec * 1_000,
  };
}

/**
 * Dual-Key Domain-Budget Weighted Sliding Window Quota Engine.
 * - Tracks domains scanned (not just requests) across 3 bounded O(1) LRUs:
 *   1. Per-IP hourly budget (default 10 domains / hour)
 *   2. Per-IP daily budget (default 10 domains / day hard cap)
 *   3. Per-Subnet (/24 IPv4, /48 IPv6) hourly budget (default 30 domains / hour)
 * - Atomic check-before-commit: rejected requests never consume quota.
 */
export class DomainQuotaEngine {
  private readonly ipHourly: BoundedLRU<string, WeightedWindowBucket>;
  private readonly ipDaily: BoundedLRU<string, WeightedWindowBucket>;
  private readonly subnetHourly: BoundedLRU<string, WeightedWindowBucket>;

  public readonly maxDomainsPerRequest: number;
  public readonly ipHourlyLimit: number;
  public readonly ipDailyLimit: number;
  public readonly subnetHourlyLimit: number;
  private readonly hourWindowMs: number;
  private readonly dayWindowMs: number;

  constructor(config?: QuotaConfig) {
    const maxEntries = config?.maxEntries ?? DEFAULT_MAX_LRU_ENTRIES;
    this.ipHourly = new BoundedLRU<string, WeightedWindowBucket>(maxEntries);
    this.ipDaily = new BoundedLRU<string, WeightedWindowBucket>(maxEntries);
    this.subnetHourly = new BoundedLRU<string, WeightedWindowBucket>(maxEntries);

    this.maxDomainsPerRequest = config?.maxDomainsPerRequest ?? DEFAULT_MAX_DOMAINS_PER_REQUEST;
    this.ipHourlyLimit = config?.ipHourlyLimit ?? DEFAULT_IP_HOURLY_LIMIT;
    this.ipDailyLimit = config?.ipDailyLimit ?? DEFAULT_IP_DAILY_LIMIT;
    this.subnetHourlyLimit = config?.subnetHourlyLimit ?? DEFAULT_SUBNET_HOURLY_LIMIT;
    this.hourWindowMs = config?.hourWindowMs ?? HOUR_MS;
    this.dayWindowMs = config?.dayWindowMs ?? DAY_MS;
  }

  /**
   * Read-only quota inspection: computes remaining hourly and daily domain checks
   * and reset timestamps WITHOUT mutating maps or incrementing usage.
   */
  public peek(rawIp: string, nowMs = Date.now()): QuotaSnapshot {
    const ipKey = normalizeIp(rawIp);
    const hourBucket = advanceBucket(this.ipHourly.peek(ipKey), this.hourWindowMs, nowMs);
    const dayBucket = advanceBucket(this.ipDaily.peek(ipKey), this.dayWindowMs, nowMs);

    const hourStatus = summarizeWindowBucket(hourBucket, this.ipHourlyLimit, this.hourWindowMs, nowMs);
    const dayStatus = summarizeWindowBucket(dayBucket, this.ipDailyLimit, this.dayWindowMs, nowMs);

    return {
      perScanLimit: this.maxDomainsPerRequest,
      hourRemaining: hourStatus.remaining,
      hourLimit: this.ipHourlyLimit,
      hourResetAt: hourStatus.resetAt,
      dayRemaining: dayStatus.remaining,
      dayLimit: this.ipDailyLimit,
      dayResetAt: dayStatus.resetAt,
    };
  }

  private snapshotFromBuckets(
    hourBucket: WeightedWindowBucket,
    dayBucket: WeightedWindowBucket,
    nowMs: number
  ): QuotaSnapshot {
    const hourStatus = summarizeWindowBucket(hourBucket, this.ipHourlyLimit, this.hourWindowMs, nowMs);
    const dayStatus = summarizeWindowBucket(dayBucket, this.ipDailyLimit, this.dayWindowMs, nowMs);
    return {
      perScanLimit: this.maxDomainsPerRequest,
      hourRemaining: hourStatus.remaining,
      hourLimit: this.ipHourlyLimit,
      hourResetAt: hourStatus.resetAt,
      dayRemaining: dayStatus.remaining,
      dayLimit: this.ipDailyLimit,
      dayResetAt: dayStatus.resetAt,
    };
  }

  public consume(rawIp: string, domainCount: number, nowMs = Date.now()): QuotaDecision {
    const ipKey = normalizeIp(rawIp);
    const subnetKey = computeSubnetKey(ipKey);
    const cost = Math.max(1, Math.floor(domainCount));

    if (cost > this.maxDomainsPerRequest) {
      return {
        allowed: false,
        reason: 'MAX_DOMAINS_PER_REQUEST',
        limit: this.maxDomainsPerRequest,
        remaining: 0,
        retryAfterSec: 1,
        ipKey,
        subnetKey,
        quota: this.peek(ipKey, nowMs),
      };
    }

    const hourBucket = advanceBucket(this.ipHourly.get(ipKey), this.hourWindowMs, nowMs);
    const dayBucket = advanceBucket(this.ipDaily.get(ipKey), this.dayWindowMs, nowMs);
    const subnetBucket = advanceBucket(this.subnetHourly.get(subnetKey), this.hourWindowMs, nowMs);

    const hourEval = evaluateWeightedWindow(
      hourBucket,
      cost,
      this.ipHourlyLimit,
      this.hourWindowMs,
      nowMs
    );
    if (!hourEval.allowed) {
      this.ipHourly.set(ipKey, hourBucket);
      return {
        allowed: false,
        reason: 'IP_HOURLY_LIMIT',
        limit: this.ipHourlyLimit,
        remaining: 0,
        retryAfterSec: hourEval.retryAfterSec,
        ipKey,
        subnetKey,
        quota: this.snapshotFromBuckets(hourBucket, dayBucket, nowMs),
      };
    }

    const dayEval = evaluateWeightedWindow(
      dayBucket,
      cost,
      this.ipDailyLimit,
      this.dayWindowMs,
      nowMs
    );
    if (!dayEval.allowed) {
      this.ipDaily.set(ipKey, dayBucket);
      return {
        allowed: false,
        reason: 'IP_DAILY_LIMIT',
        limit: this.ipDailyLimit,
        remaining: 0,
        retryAfterSec: dayEval.retryAfterSec,
        ipKey,
        subnetKey,
        quota: this.snapshotFromBuckets(hourBucket, dayBucket, nowMs),
      };
    }

    const subnetEval = evaluateWeightedWindow(
      subnetBucket,
      cost,
      this.subnetHourlyLimit,
      this.hourWindowMs,
      nowMs
    );
    if (!subnetEval.allowed) {
      this.subnetHourly.set(subnetKey, subnetBucket);
      return {
        allowed: false,
        reason: 'SUBNET_HOURLY_LIMIT',
        limit: this.subnetHourlyLimit,
        remaining: 0,
        retryAfterSec: subnetEval.retryAfterSec,
        ipKey,
        subnetKey,
        quota: this.snapshotFromBuckets(hourBucket, dayBucket, nowMs),
      };
    }

    // All 3 checks passed -> commit atomically
    hourBucket.currentCount += cost;
    dayBucket.currentCount += cost;
    subnetBucket.currentCount += cost;

    this.ipHourly.set(ipKey, hourBucket);
    this.ipDaily.set(ipKey, dayBucket);
    this.subnetHourly.set(subnetKey, subnetBucket);

    return {
      allowed: true,
      limit: this.ipHourlyLimit,
      remaining: Math.min(hourEval.remaining, dayEval.remaining),
      retryAfterSec: 0,
      ipKey,
      subnetKey,
      quota: this.snapshotFromBuckets(hourBucket, dayBucket, nowMs),
    };
  }

  public stats(): {
    ipHourlyEntries: number;
    ipDailyEntries: number;
    subnetHourlyEntries: number;
    maxEntriesPerMap: number;
  } {
    return {
      ipHourlyEntries: this.ipHourly.size,
      ipDailyEntries: this.ipDaily.size,
      subnetHourlyEntries: this.subnetHourly.size,
      maxEntriesPerMap: this.ipHourly.maxEntries,
    };
  }
}

/**
 * O(1) Per-IP Concurrency Lock (max 1 active scan per IP).
 * Rejects parallel tab-spamming immediately with 429.
 */
export class IpConcurrencyLock {
  private readonly active = new Set<string>();
  private readonly maxActive: number;

  constructor(maxActive = DEFAULT_MAX_LRU_ENTRIES) {
    this.maxActive = maxActive;
  }

  public get size(): number {
    return this.active.size;
  }

  public tryAcquire(rawIp: string): boolean {
    const key = normalizeIp(rawIp);
    if (this.active.has(key)) return false;
    if (this.active.size >= this.maxActive) return false;
    this.active.add(key);
    return true;
  }

  public release(rawIp: string): void {
    this.active.delete(normalizeIp(rawIp));
  }
}

/**
 * Bounded Global Domain Semaphore:
 * Caps total concurrent domains scanning across the entire Node process (default 15)
 * to protect Render Free Tier CPU and 512 MB RAM ceiling.
 */
export class GlobalDomainSemaphore {
  private activeCount = 0;
  private readonly waiters: Array<() => void> = [];
  public readonly maxConcurrent: number;
  public readonly maxQueueSize: number;

  constructor(maxConcurrent = MAX_GLOBAL_CONCURRENT_DOMAINS, maxQueueSize = 150) {
    this.maxConcurrent = maxConcurrent;
    this.maxQueueSize = maxQueueSize;
  }

  public get active(): number {
    return this.activeCount;
  }

  public get queued(): number {
    return this.waiters.length;
  }

  public async acquire(): Promise<boolean> {
    if (this.activeCount < this.maxConcurrent) {
      this.activeCount++;
      return true;
    }
    if (this.waiters.length >= this.maxQueueSize) {
      return false;
    }
    await new Promise<void>((resolve) => {
      this.waiters.push(resolve);
    });
    this.activeCount++;
    return true;
  }

  public release(): void {
    this.activeCount = Math.max(0, this.activeCount - 1);
    const next = this.waiters.shift();
    if (next) next();
  }

  public async run<T>(fn: () => Promise<T>): Promise<T> {
    const acquired = await this.acquire();
    if (!acquired) {
      throw new Error('GLOBAL_CAPACITY_EXCEEDED');
    }
    try {
      return await fn();
    } finally {
      this.release();
    }
  }
}

/**
 * Constant-time X-Origin-Secret verification using SHA-256 fixed-length 32-byte
 * digests + crypto.timingSafeEqual (prevents both byte-timing and length-oracle leaks).
 */
export function verifyOriginSecret(
  providedHeader: string | string[] | undefined,
  expectedSecret: string
): boolean {
  if (!expectedSecret) return false;
  const provided = Array.isArray(providedHeader) ? providedHeader[0] : providedHeader;
  if (typeof provided !== 'string' || provided.length === 0) return false;

  const expectedDigest = crypto.createHash('sha256').update(expectedSecret, 'utf8').digest();
  const providedDigest = crypto.createHash('sha256').update(provided, 'utf8').digest();

  if (expectedDigest.length !== providedDigest.length) return false;
  return crypto.timingSafeEqual(expectedDigest, providedDigest);
}
