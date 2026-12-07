/**
 * Per-IP O(1) Sliding-Window Counter Rate Limiter with automatic stale-bucket pruning.
 *
 * Uses a weighted two-window sliding counter:
 *   estimatedCount = prevCount * (1 - elapsedRatio) + currCount
 * - Time complexity: O(1) per consume()
 * - Space complexity: O(active IPs) bounded via periodic stale pruning + hard maxBuckets cap
 */

export interface RateLimiterOptions {
  limit: number;
  windowMs: number;
  pruneIntervalMs?: number;
  maxBuckets?: number;
}

export interface RateLimitDecision {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSec: number;
  resetAtMs: number;
}

interface CounterBucket {
  windowStart: number;
  currCount: number;
  prevCount: number;
  lastSeen: number;
}

export class SlidingWindowRateLimiter {
  private readonly limit: number;
  private readonly windowMs: number;
  private readonly maxBuckets: number;
  private readonly buckets = new Map<string, CounterBucket>();
  private pruneTimer: ReturnType<typeof setInterval> | null = null;

  constructor(options: RateLimiterOptions) {
    if (options.limit <= 0 || options.windowMs <= 0) {
      throw new Error('RateLimiter limit and windowMs must be > 0');
    }
    this.limit = options.limit;
    this.windowMs = options.windowMs;
    this.maxBuckets = options.maxBuckets ?? 20_000;

    const pruneMs = options.pruneIntervalMs ?? Math.max(options.windowMs, 60_000);
    if (pruneMs > 0) {
      this.pruneTimer = setInterval(() => {
        this.pruneStale();
      }, pruneMs);
      this.pruneTimer.unref();
    }
  }

  public consume(key: string, now = Date.now()): RateLimitDecision {
    const currentWindowStart = Math.floor(now / this.windowMs) * this.windowMs;
    let bucket = this.buckets.get(key);

    if (!bucket) {
      if (this.buckets.size >= this.maxBuckets) {
        this.pruneStale(now);
        // If still at capacity, evict the oldest inserted key (Map preserves insertion order)
        if (this.buckets.size >= this.maxBuckets) {
          const oldestKey = this.buckets.keys().next().value;
          if (oldestKey !== undefined) {
            this.buckets.delete(oldestKey);
          }
        }
      }
      bucket = {
        windowStart: currentWindowStart,
        currCount: 0,
        prevCount: 0,
        lastSeen: now,
      };
      this.buckets.set(key, bucket);
    } else if (bucket.windowStart < currentWindowStart) {
      const windowsElapsed = Math.floor((currentWindowStart - bucket.windowStart) / this.windowMs);
      if (windowsElapsed === 1) {
        bucket.prevCount = bucket.currCount;
      } else {
        bucket.prevCount = 0;
      }
      bucket.currCount = 0;
      bucket.windowStart = currentWindowStart;
    }

    bucket.lastSeen = now;

    const elapsedInWindow = now - currentWindowStart;
    const prevWeight = Math.max(0, 1 - elapsedInWindow / this.windowMs);
    const estimatedBefore = bucket.prevCount * prevWeight + bucket.currCount;
    const resetAtMs = currentWindowStart + this.windowMs;

    if (estimatedBefore + 1 > this.limit) {
      const retryAfterSec = Math.max(1, Math.ceil((resetAtMs - now) / 1000));
      return {
        allowed: false,
        limit: this.limit,
        remaining: 0,
        retryAfterSec,
        resetAtMs,
      };
    }

    bucket.currCount += 1;
    const estimatedAfter = bucket.prevCount * prevWeight + bucket.currCount;
    const remaining = Math.max(0, Math.floor(this.limit - estimatedAfter));

    return {
      allowed: true,
      limit: this.limit,
      remaining,
      retryAfterSec: 0,
      resetAtMs,
    };
  }

  public pruneStale(now = Date.now()): number {
    const expiryCutoff = now - this.windowMs * 2;
    let removed = 0;
    for (const [key, bucket] of this.buckets.entries()) {
      if (bucket.lastSeen < expiryCutoff) {
        this.buckets.delete(key);
        removed++;
      }
    }
    return removed;
  }

  public get size(): number {
    return this.buckets.size;
  }

  public destroy(): void {
    if (this.pruneTimer) {
      clearInterval(this.pruneTimer);
      this.pruneTimer = null;
    }
    this.buckets.clear();
  }
}
