import { request } from 'undici';

const IANA_RDAP_BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json';
const REFRESH_INTERVAL_MS = 24 * 60 * 60 * 1000;

interface IanaRdapBootstrap {
  services?: Array<[string[], string[]]>;
}

/**
 * Seed fallback RDAP servers for major TLDs in case startup IANA fetch is transiently unreachable.
 * Replaced/augmented immediately when IANA dns.json loads.
 */
const SEED_RDAP_MAP: ReadonlyArray<readonly [string, string]> = [
  ['com', 'https://rdap.verisign.com/com/v1/'],
  ['net', 'https://rdap.verisign.com/net/v1/'],
  ['org', 'https://rdap.publicinterestregistry.org/rdap/'],
  ['info', 'https://rdap.identitydigital.services/rdap/'],
  ['io', 'https://rdap.identitydigital.services/rdap/'],
  ['ai', 'https://rdap.identitydigital.services/rdap/'],
  ['dev', 'https://pubapi.registry.google/rdap/'],
  ['app', 'https://pubapi.registry.google/rdap/'],
  ['page', 'https://pubapi.registry.google/rdap/'],
  ['cloud', 'https://rdap.registry.cloud/rdap/'],
  ['co', 'https://rdap.registry.co/rdap/'],
  ['xyz', 'https://rdap.centralnic.com/xyz/'],
  ['tech', 'https://rdap.centralnic.com/tech/'],
  ['uk', 'https://rdap.nominet.uk/uk/'],
  ['ca', 'https://rdap.ca.fury.ca/rdap/'],
  ['au', 'https://rdap.auda.org.au/'],
  ['nl', 'https://rdap.sidn.nl/'],
  ['fr', 'https://rdap.nic.fr/'],
  ['ch', 'https://rdap.nic.ch/'],
  ['me', 'https://rdap.identitydigital.services/rdap/'],
  ['sh', 'https://rdap.identitydigital.services/rdap/'],
];

/**
 * Port 43 WHOIS fallback servers by TLD when RDAP is unavailable or missing.
 */
const WHOIS_SERVER_MAP = new Map<string, string>([
  ['com', 'whois.verisign-grs.com'],
  ['net', 'whois.verisign-grs.com'],
  ['org', 'whois.pir.org'],
  ['io', 'whois.nic.io'],
  ['ai', 'whois.nic.ai'],
  ['co', 'whois.registry.co'],
  ['dev', 'whois.nic.google'],
  ['app', 'whois.nic.google'],
  ['de', 'whois.denic.de'],
  ['uk', 'whois.nic.uk'],
  ['eu', 'whois.eu'],
  ['fr', 'whois.nic.fr'],
  ['nl', 'whois.domain-registry.nl'],
  ['ca', 'whois.cira.ca'],
  ['au', 'whois.auda.org.au'],
  ['in', 'whois.nixiregistry.in'],
  ['jp', 'whois.jprs.jp'],
  ['ch', 'whois.nic.ch'],
  ['se', 'whois.iis.se'],
  ['it', 'whois.nic.it'],
  ['es', 'whois.nic.es'],
  ['me', 'whois.nic.me'],
  ['tv', 'whois.nic.tv'],
  ['cc', 'ccwhois.verisign-grs.com'],
  ['xyz', 'whois.nic.xyz'],
  ['info', 'whois.nic.info'],
  ['biz', 'whois.nic.biz'],
  ['us', 'whois.nic.us'],
  ['gg', 'whois.gg'],
]);

class RdapBootstrapIndex {
  private readonly rdapMap = new Map<string, string>(SEED_RDAP_MAP);
  private ianaLoaded = false;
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

  public async refresh(): Promise<boolean> {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 8_000);
      timer.unref();
      try {
        const res = await request(IANA_RDAP_BOOTSTRAP_URL, {
          method: 'GET',
          signal: controller.signal,
          headers: {
            'user-agent': 'domainschecker.net/1.0 (+https://domainschecker.net)',
            accept: 'application/json',
          },
        });
        if (res.statusCode !== 200) {
          await res.body.dump();
          return false;
        }
        const json = (await res.body.json()) as IanaRdapBootstrap;
        if (!Array.isArray(json.services)) return false;

        let indexedCount = 0;
        for (const entry of json.services) {
          const [tlds, urls] = entry;
          if (!Array.isArray(tlds) || !Array.isArray(urls) || urls.length === 0) continue;
          const preferredUrl = urls.find((u) => u.startsWith('https://')) ?? urls[0];
          if (!preferredUrl) continue;
          const normalizedUrl = preferredUrl.endsWith('/') ? preferredUrl : `${preferredUrl}/`;
          for (const tld of tlds) {
            if (typeof tld === 'string' && tld.length > 0) {
              this.rdapMap.set(tld.toLowerCase(), normalizedUrl);
              indexedCount++;
            }
          }
        }

        if (indexedCount > 0) {
          this.ianaLoaded = true;
          this.lastUpdated = new Date().toISOString();
          return true;
        }
        return false;
      } finally {
        clearTimeout(timer);
      }
    } catch {
      return false;
    }
  }

  /**
   * O(1) lookup by TLD.
   */
  public getRdapBaseUrl(domain: string): string | null {
    const tld = extractTld(domain);
    if (!tld) return null;
    return this.rdapMap.get(tld) ?? null;
  }

  /**
   * O(1) WHOIS Port 43 server lookup by TLD.
   */
  public getWhoisServer(domain: string): string {
    const tld = extractTld(domain);
    if (!tld) return 'whois.iana.org';
    return WHOIS_SERVER_MAP.get(tld) ?? `whois.nic.${tld}`;
  }

  public status(): { ianaLoaded: boolean; tldCount: number; lastUpdated: string | null } {
    return {
      ianaLoaded: this.ianaLoaded,
      tldCount: this.rdapMap.size,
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

export function extractTld(domain: string): string | null {
  const idx = domain.lastIndexOf('.');
  if (idx === -1 || idx === domain.length - 1) return null;
  return domain.slice(idx + 1).toLowerCase();
}

export const rdapIndex = new RdapBootstrapIndex();
