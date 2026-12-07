export interface RouteMeta {
  path: string;
  shortLabel: string;
  title: string;
  badge: string;
  summary: string;
}

export const SITE_ORIGIN = 'https://domainschecker.net';

export const TOOL_ROUTES: readonly RouteMeta[] = [
  {
    path: '/',
    shortLabel: 'Health Suite',
    title: 'Bulk Domain Health Checker',
    badge: '6-IN-1',
    summary: 'Full 6-module open-protocol diagnostics for up to 25 domains at once.',
  },
  {
    path: '/bulk-dns-checker',
    shortLabel: 'Bulk DNS & MX',
    title: 'Bulk DNS & MX Lookup',
    badge: 'DNS',
    summary: 'A, AAAA, MX + mail provider auto-detection, NS, TXT, SOA records.',
  },
  {
    path: '/bulk-ssl-checker',
    shortLabel: 'SSL & Ciphers',
    title: 'Bulk SSL Certificate & Chain Checker',
    badge: 'TLS',
    summary: 'Port 443 SNI handshake, cert chain verification, cipher suites, and exact error codes.',
  },
  {
    path: '/bulk-spf-dmarc-checker',
    shortLabel: 'SPF & DMARC',
    title: 'Bulk SPF & DMARC Validator',
    badge: 'AUTH',
    summary: 'Recursive RFC 7208 10-lookup SPF graph traversal, cycle detection, and DMARC syntax.',
  },
  {
    path: '/reverse-dns-lookup',
    shortLabel: 'Reverse DNS',
    title: 'Bulk Reverse DNS (PTR) Lookup',
    badge: 'PTR',
    summary: 'Resolve apex A record IPs and verify matching reverse PTR hostnames in bulk.',
  },
  {
    path: '/domain-redirect-checker',
    shortLabel: 'Redirects',
    title: 'Domain Redirect Chain Checker',
    badge: 'HTTP',
    summary: 'Hop-by-hop 301/302/307/308/200 tracer with HTTP→HTTPS upgrade and loop detection.',
  },
  {
    path: '/mxtoolbox-alternative',
    shortLabel: 'vs MXToolbox',
    title: 'MXToolbox Alternative',
    badge: 'COMPARE',
    summary: 'Deterministic, ad-free, 25-domain bulk diagnostics with instant CSV & Slack export.',
  },
  {
    path: '/domain-monitoring',
    shortLabel: 'Monitoring',
    title: 'Automated Domain Monitoring',
    badge: '$9/MO',
    summary: 'Daily SSL, DNS, SPF/DMARC, and RDAP expiry monitoring — Early Access waitlist.',
  },
] as const;
