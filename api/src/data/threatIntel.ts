import { fetch } from 'undici';

const URLHAUS_HOSTFILE_URL = 'https://urlhaus.abuse.ch/downloads/hostfile/';
const OPENPHISH_FEED_URL = 'https://openphish.com/feed.txt';
const REFRESH_INTERVAL_MS = 12 * 60 * 60 * 1000;

export interface ThreatLookupResult {
  loaded: boolean;
  listed: boolean;
  sources: string[];
}

class ThreatIntelIndex {
  private urlhausDomains = new Set<string>();
  private openphishDomains = new Set<string>();
  private urlhausLoaded = false;
  private openphishLoaded = false;
  private lastUpdated: string | null = null;
  private refreshTimer: ReturnType<typeof setInterval> | null = null;

  public async initialize(skipRemote = false): Promise<void> {
    if (skipRemote) return;
    await this.refresh();
    if (!this.refreshTimer) {
      this.refreshTimer = setInterval(() => {
        void this.refresh();
      }, REFRESH_INTERVAL_MS);
      this.refreshTimer.unref();
    }
  }

  public async refresh(): Promise<void> {
    const [uhOk, opOk] = await Promise.all([this.fetchUrlhaus(), this.fetchOpenphish()]);
    if (uhOk || opOk) {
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
      const nextSet = new Set<string>();
      for (const rawLine of text.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#')) continue;
        try {
          const parsed = new URL(line);
          const host = parsed.hostname.toLowerCase().replace(/\.+$/, '');
          if (host && host.includes('.')) {
            nextSet.add(host);
          }
        } catch {
          // Ignore malformed lines
        }
      }
      if (nextSet.size > 0) {
        this.openphishDomains = nextSet;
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

  /**
   * O(1) lookup against pre-loaded URLhaus & OpenPhish Sets.
   */
  public check(domain: string): ThreatLookupResult {
    const normalized = domain.toLowerCase().replace(/\.+$/, '');
    const loaded = this.urlhausLoaded || this.openphishLoaded;
    if (!loaded) {
      return { loaded: false, listed: false, sources: [] };
    }

    const sources: string[] = [];
    if (this.urlhausDomains.has(normalized)) {
      sources.push('URLhaus');
    }
    if (this.openphishDomains.has(normalized)) {
      sources.push('OpenPhish');
    }

    return {
      loaded: true,
      listed: sources.length > 0,
      sources,
    };
  }

  /**
   * Used in unit tests to seed deterministic entries without remote network calls.
   */
  public seedForTest(urlhaus: readonly string[], openphish: readonly string[]): void {
    this.urlhausDomains = new Set(urlhaus.map((d) => d.toLowerCase()));
    this.openphishDomains = new Set(openphish.map((d) => d.toLowerCase()));
    this.urlhausLoaded = true;
    this.openphishLoaded = true;
    this.lastUpdated = new Date().toISOString();
  }

  public status(): {
    loaded: boolean;
    urlhausCount: number;
    openphishCount: number;
    lastUpdated: string | null;
  } {
    return {
      loaded: this.urlhausLoaded || this.openphishLoaded,
      urlhausCount: this.urlhausDomains.size,
      openphishCount: this.openphishDomains.size,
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
