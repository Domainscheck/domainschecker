import { fetch } from 'undici';
import type { ThreatIntelMatch } from '../types/diagnostics.js';

const URLHAUS_HOSTFILE_URL = 'https://urlhaus.abuse.ch/downloads/hostfile/';
const OPENPHISH_FEED_URL = 'https://openphish.com/feed.txt';
const PHISHING_ARMY_URL = 'https://phishing.army/download/phishing_army_blocklist.txt';
const MAX_FEED_BYTES = 15 * 1024 * 1024; // 15 MB safety guard for Render 512 MB RAM
const REFRESH_INTERVAL_MS = 12 * 60 * 60 * 1000;

export interface ThreatLookupResult {
  loaded: boolean;
  listed: boolean;
  sources: string[];
  matches: ThreatIntelMatch[];
  feedsChecked: string[];
  feedLastUpdated: string | null;
  feedAgeMinutes: number | null;
  checkedAt: string;
}

function getParentDomains(host: string): string[] {
  const parts = host.split('.');
  const parents: string[] = [];
  // Walk up to registrable-like 2-label parent (never bare TLD)
  for (let i = 1; i <= parts.length - 2; i++) {
    parents.push(parts.slice(i).join('.'));
  }
  return parents;
}

class ThreatIntelIndex {
  private urlhausDomains = new Set<string>();
  private openphishDomains = new Map<string, string>(); // hostname -> sample URL
  private phishingArmyDomains = new Set<string>();
  private urlhausLoaded = false;
  private openphishLoaded = false;
  private phishingArmyLoaded = false;
  private lastUpdated: string | null = null;
  private initPromise: Promise<void> | null = null;
  private refreshTimer: ReturnType<typeof setInterval> | null = null;

  public async initialize(skipRemote = false): Promise<void> {
    if (skipRemote) return;
    if (!this.initPromise) {
      this.initPromise = this.refresh().finally(() => {
        this.initPromise = null;
      });
    }
    await this.initPromise;
    if (!this.refreshTimer) {
      this.refreshTimer = setInterval(() => {
        void this.refresh();
      }, REFRESH_INTERVAL_MS);
      this.refreshTimer.unref();
    }
  }

  public async waitForReady(timeoutMs = 2_500): Promise<void> {
    if (this.status().loaded || !this.initPromise) return;
    let timer: ReturnType<typeof setTimeout> | null = null;
    try {
      await Promise.race([
        this.initPromise,
        new Promise<void>((resolve) => {
          timer = setTimeout(resolve, timeoutMs);
          timer.unref();
        }),
      ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  public async refresh(): Promise<void> {
    const [uhOk, opOk, paOk] = await Promise.all([
      this.fetchUrlhaus(),
      this.fetchOpenphish(),
      this.fetchPhishingArmy(),
    ]);
    if (uhOk || opOk || paOk) {
      this.lastUpdated = new Date().toISOString();
    }
  }

  private async fetchUrlhaus(): Promise<boolean> {
    const authKey = process.env['URLHAUS_AUTH_KEY']?.trim();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    timer.unref();
    try {
      const headers: Record<string, string> = {
        'user-agent': 'domainschecker.net/1.0 (+https://domainschecker.net)',
      };
      if (authKey) {
        headers['Auth-Key'] = authKey;
      }
      const res = await fetch(URLHAUS_HOSTFILE_URL, {
        method: 'GET',
        signal: controller.signal,
        redirect: 'follow',
        headers,
      });
      if (!res.ok) {
        await res.body?.cancel();
        return false;
      }
      const text = await res.text();
      const nextSet = new Set<string>();
      for (const rawLine of text.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#')) continue;
        // Hostfile format: "127.0.0.1\texample.com"
        const parts = line.split(/\s+/);
        const host = (parts.length >= 2 ? parts[1] : parts[0])?.toLowerCase().replace(/\.+$/, '');
        if (host && host !== 'localhost' && host.includes('.')) {
          nextSet.add(host);
        }
      }
      if (nextSet.size > 0) {
        this.urlhausDomains = nextSet;
        this.urlhausLoaded = true;
        return true;
      }
      return false;
    } catch {
      return false;
    } finally {
      clearTimeout(timer);
    }
  }

  private async fetchOpenphish(): Promise<boolean> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    timer.unref();
    try {
      const res = await fetch(OPENPHISH_FEED_URL, {
        method: 'GET',
        signal: controller.signal,
        redirect: 'follow',
        headers: {
          'user-agent': 'domainschecker.net/1.0 (+https://domainschecker.net)',
        },
      });
      if (!res.ok) {
        await res.body?.cancel();
        return false;
      }
      const text = await res.text();
      const nextMap = new Map<string, string>();
      for (const rawLine of text.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#')) continue;
        try {
          const parsed = new URL(line);
          const host = parsed.hostname.toLowerCase().replace(/\.+$/, '');
          if (host && host.includes('.') && !nextMap.has(host)) {
            nextMap.set(host, line.slice(0, 180));
          }
        } catch {
          // Ignore malformed lines
        }
      }
      if (nextMap.size > 0) {
        this.openphishDomains = nextMap;
        this.openphishLoaded = true;
        return true;
      }
      return false;
    } catch {
      return false;
    } finally {
      clearTimeout(timer);
    }
  }

  private async fetchPhishingArmy(): Promise<boolean> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    timer.unref();
    try {
      const res = await fetch(PHISHING_ARMY_URL, {
        method: 'GET',
        signal: controller.signal,
        redirect: 'follow',
        headers: {
          'user-agent': 'domainschecker.net/1.0 (+https://domainschecker.net)',
        },
      });
      if (!res.ok) {
        await res.body?.cancel();
        return false;
      }
      const contentLen = Number.parseInt(res.headers.get('content-length') ?? '0', 10);
      if (Number.isFinite(contentLen) && contentLen > MAX_FEED_BYTES) {
        await res.body?.cancel();
        return false;
      }
      const text = await res.text();
      if (text.length > MAX_FEED_BYTES) return false;
      const nextSet = new Set<string>();
      for (const rawLine of text.split(/\r?\n/)) {
        const line = rawLine.trim().toLowerCase().replace(/\.+$/, '');
        if (!line || line.startsWith('#') || !line.includes('.')) continue;
        nextSet.add(line);
      }
      if (nextSet.size > 0) {
        this.phishingArmyDomains = nextSet;
        this.phishingArmyLoaded = true;
        return true;
      }
      return false;
    } catch {
      return false;
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * O(1) lookup against pre-loaded URLhaus, OpenPhish, and Phishing Army indexes.
   * Distinguishes exact host/URL matches from parent-domain matches and records feed freshness.
   */
  public check(domain: string): ThreatLookupResult {
    const normalized = domain.toLowerCase().replace(/\.+$/, '');
    const checkedAt = new Date().toISOString();
    const feedsChecked: string[] = [];
    if (this.urlhausLoaded) feedsChecked.push('URLhaus');
    if (this.openphishLoaded) feedsChecked.push('OpenPhish');
    if (this.phishingArmyLoaded) feedsChecked.push('Phishing Army');

    const loaded = feedsChecked.length > 0;
    const feedAgeMinutes =
      this.lastUpdated !== null
        ? Math.max(0, Math.round((Date.now() - Date.parse(this.lastUpdated)) / 60_000))
        : null;

    if (!loaded) {
      return {
        loaded: false,
        listed: false,
        sources: [],
        matches: [],
        feedsChecked: [],
        feedLastUpdated: this.lastUpdated,
        feedAgeMinutes,
        checkedAt,
      };
    }

    const sources: string[] = [];
    const matches: ThreatIntelMatch[] = [];
    const parents = getParentDomains(normalized);

    // URLhaus hostfile check (exact host, then parent domain)
    if (this.urlhausLoaded) {
      if (this.urlhausDomains.has(normalized)) {
        sources.push('URLhaus');
        matches.push({
          feed: 'URLhaus',
          matchType: 'exact_host',
          matchedIndicator: normalized,
          confirmedBySource: true,
          feedLastUpdated: this.lastUpdated,
          checkedAt,
        });
      } else {
        for (const parent of parents) {
          if (this.urlhausDomains.has(parent)) {
            sources.push('URLhaus');
            matches.push({
              feed: 'URLhaus',
              matchType: 'parent_domain',
              matchedIndicator: parent,
              confirmedBySource: true,
              feedLastUpdated: this.lastUpdated,
              checkedAt,
            });
            break;
          }
        }
      }
    }

    // OpenPhish URL feed check (exact URL host, then parent domain)
    if (this.openphishLoaded) {
      const exactSample = this.openphishDomains.get(normalized);
      if (exactSample !== undefined) {
        sources.push('OpenPhish');
        matches.push({
          feed: 'OpenPhish',
          matchType: exactSample.startsWith('http') ? 'exact_url' : 'exact_host',
          matchedIndicator: exactSample || normalized,
          confirmedBySource: true,
          feedLastUpdated: this.lastUpdated,
          checkedAt,
        });
      } else {
        for (const parent of parents) {
          const parentSample = this.openphishDomains.get(parent);
          if (parentSample !== undefined) {
            sources.push('OpenPhish');
            matches.push({
              feed: 'OpenPhish',
              matchType: 'parent_domain',
              matchedIndicator: parentSample || parent,
              confirmedBySource: true,
              feedLastUpdated: this.lastUpdated,
              checkedAt,
            });
            break;
          }
        }
      }
    }

    // Phishing Army domain list check (exact host, then parent domain)
    if (this.phishingArmyLoaded) {
      if (this.phishingArmyDomains.has(normalized)) {
        sources.push('Phishing Army');
        matches.push({
          feed: 'Phishing Army',
          matchType: 'exact_host',
          matchedIndicator: normalized,
          confirmedBySource: true,
          feedLastUpdated: this.lastUpdated,
          checkedAt,
        });
      } else {
        for (const parent of parents) {
          if (this.phishingArmyDomains.has(parent)) {
            sources.push('Phishing Army');
            matches.push({
              feed: 'Phishing Army',
              matchType: 'parent_domain',
              matchedIndicator: parent,
              confirmedBySource: true,
              feedLastUpdated: this.lastUpdated,
              checkedAt,
            });
            break;
          }
        }
      }
    }

    return {
      loaded: true,
      listed: matches.length > 0,
      sources,
      matches,
      feedsChecked,
      feedLastUpdated: this.lastUpdated,
      feedAgeMinutes,
      checkedAt,
    };
  }

  /**
   * Used in unit tests to seed deterministic entries without remote network calls.
   */
  public seedForTest(
    urlhaus: readonly string[],
    openphish: readonly string[],
    lastUpdated = new Date().toISOString(),
    phishingArmy?: readonly string[]
  ): void {
    this.urlhausDomains = new Set(urlhaus.map((d) => d.toLowerCase().replace(/\.+$/, '')));
    this.openphishDomains = new Map();
    for (const entry of openphish) {
      const trimmed = entry.trim();
      if (/^https?:\/\//i.test(trimmed)) {
        try {
          const parsed = new URL(trimmed);
          this.openphishDomains.set(parsed.hostname.toLowerCase().replace(/\.+$/, ''), trimmed);
          continue;
        } catch {
          // fall through
        }
      }
      const host = trimmed.toLowerCase().replace(/\.+$/, '');
      if (host) this.openphishDomains.set(host, host);
    }
    this.phishingArmyDomains = new Set(
      (phishingArmy ?? []).map((d) => d.toLowerCase().replace(/\.+$/, ''))
    );
    this.urlhausLoaded = true;
    this.openphishLoaded = true;
    this.phishingArmyLoaded = Array.isArray(phishingArmy);
    this.lastUpdated = lastUpdated;
  }

  public status(): {
    loaded: boolean;
    urlhausCount: number;
    openphishCount: number;
    phishingArmyCount: number;
    lastUpdated: string | null;
  } {
    return {
      loaded: this.urlhausLoaded || this.openphishLoaded || this.phishingArmyLoaded,
      urlhausCount: this.urlhausDomains.size,
      openphishCount: this.openphishDomains.size,
      phishingArmyCount: this.phishingArmyDomains.size,
      lastUpdated: this.lastUpdated,
    };
  }

  public destroy(): void {
    if (this.refreshTimer) {
      clearInterval(this.refreshTimer);
      this.refreshTimer = null;
    }
  }
}

export const threatIntel = new ThreatIntelIndex();
