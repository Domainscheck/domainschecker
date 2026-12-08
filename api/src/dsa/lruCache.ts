/**
 * O(1) LRU Cache with TTL using a custom Doubly-Linked List + Hash Map.
 *
 * Complexity:
 * - get(key): O(1) time
 * - set(key, value): O(1) time
 * - delete(key): O(1) time
 * - Space: O(capacity) strictly bounded for Render 512 MB RAM guardrails.
 */

interface LruNode<K, V> {
  key: K;
  value: V;
  expiresAt: number;
  prev: LruNode<K, V> | null;
  next: LruNode<K, V> | null;
}

export interface LruCacheOptions {
  maxCapacity: number;
  ttlMs: number;
  sweepIntervalMs?: number;
}

export interface LruCacheStats {
  size: number;
  maxCapacity: number;
  hits: number;
  misses: number;
  evictions: number;
  expirations: number;
}

export class LruCache<K, V> {
  private readonly maxCapacity: number;
  private readonly ttlMs: number;
  private readonly map = new Map<K, LruNode<K, V>>();
  private head: LruNode<K, V> | null = null;
  private tail: LruNode<K, V> | null = null;
  private sweepTimer: ReturnType<typeof setInterval> | null = null;

  private hits = 0;
  private misses = 0;
  private evictions = 0;
  private expirations = 0;

  constructor(options: LruCacheOptions) {
    if (options.maxCapacity <= 0) {
      throw new Error('LruCache maxCapacity must be > 0');
    }
    if (options.ttlMs <= 0) {
      throw new Error('LruCache ttlMs must be > 0');
    }
    this.maxCapacity = options.maxCapacity;
    this.ttlMs = options.ttlMs;

    const sweepMs = options.sweepIntervalMs ?? 5 * 60 * 1000;
    if (sweepMs > 0) {
      this.sweepTimer = setInterval(() => {
        this.pruneExpired();
      }, sweepMs);
      this.sweepTimer.unref();
    }
  }

  public get size(): number {
    return this.map.size;
  }

  /**
   * Read-only O(1) freshness check without mutating hit/miss stats or LRU order.
   */
  public hasFresh(key: K, now = Date.now()): boolean {
    const node = this.map.get(key);
    return node !== undefined && now < node.expiresAt;
  }

  public get(key: K, now = Date.now()): V | undefined {
    const node = this.map.get(key);
    if (!node) {
      this.misses++;
      return undefined;
    }

    if (now >= node.expiresAt) {
      this.removeNode(node);
      this.map.delete(key);
      this.expirations++;
      this.misses++;
      return undefined;
    }

    this.moveToHead(node);
    this.hits++;
    return node.value;
  }

  public set(key: K, value: V, ttlMsOverride?: number, now = Date.now()): void {
    const expiresAt = now + (ttlMsOverride ?? this.ttlMs);
    const existing = this.map.get(key);

    if (existing) {
      existing.value = value;
      existing.expiresAt = expiresAt;
      this.moveToHead(existing);
      return;
    }

    const node: LruNode<K, V> = {
      key,
      value,
      expiresAt,
      prev: null,
      next: null,
    };

    this.map.set(key, node);
    this.addToHead(node);

    if (this.map.size > this.maxCapacity && this.tail) {
      const evicted = this.tail;
      this.removeNode(evicted);
      this.map.delete(evicted.key);
      this.evictions++;
    }
  }

  public delete(key: K): boolean {
    const node = this.map.get(key);
    if (!node) return false;
    this.removeNode(node);
    this.map.delete(key);
    return true;
  }

  public clear(): void {
    this.map.clear();
    this.head = null;
    this.tail = null;
  }

  /**
   * Periodic sweep of expired items. Traverses from tail (oldest) to head.
   */
  public pruneExpired(now = Date.now()): number {
    let removed = 0;
    let cursor = this.tail;
    while (cursor) {
      const prev = cursor.prev;
      if (now >= cursor.expiresAt) {
        this.removeNode(cursor);
        this.map.delete(cursor.key);
        this.expirations++;
        removed++;
      }
      cursor = prev;
    }
    return removed;
  }

  public stats(): LruCacheStats {
    return {
      size: this.map.size,
      maxCapacity: this.maxCapacity,
      hits: this.hits,
      misses: this.misses,
      evictions: this.evictions,
      expirations: this.expirations,
    };
  }

  public destroy(): void {
    if (this.sweepTimer) {
      clearInterval(this.sweepTimer);
      this.sweepTimer = null;
    }
    this.clear();
  }

  private addToHead(node: LruNode<K, V>): void {
    node.prev = null;
    node.next = this.head;
    if (this.head) {
      this.head.prev = node;
    }
    this.head = node;
    if (!this.tail) {
      this.tail = node;
    }
  }

  private removeNode(node: LruNode<K, V>): void {
    if (node.prev) {
      node.prev.next = node.next;
    } else {
      this.head = node.next;
    }

    if (node.next) {
      node.next.prev = node.prev;
    } else {
      this.tail = node.prev;
    }

    node.prev = null;
    node.next = null;
  }

  private moveToHead(node: LruNode<K, V>): void {
    if (this.head === node) return;
    this.removeNode(node);
    this.addToHead(node);
  }
}
