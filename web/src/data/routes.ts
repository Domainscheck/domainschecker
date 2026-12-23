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
    shortLabel: 'Domains',
    title: 'Domain Availability & History Checker',
    badge: 'CHECK',
    summary: 'Check if a domain is available across extensions in real time.',
  },
  {
    path: '/domain-research',
    shortLabel: 'History',
    title: 'Domain Research',
    badge: 'HISTORY',
    summary: 'Preview live sites, inspect registration and archive history, score names, and find alternatives.',
  },
  {
    path: '/safe-browsing-checker',
    shortLabel: 'Safe Browsing',
    title: 'Safe Browsing & Threat Checker',
    badge: 'SAFETY',
    summary: 'Check domains against Google Safe Browsing (Web Risk), Cloudflare 1.1.1.2, Quad9, URLhaus, and OpenPhish.',
  },
  {
    path: '/domain-health-checker',
    shortLabel: 'Health',
    title: 'Domain Health Checker',
    badge: '6-IN-1',
    summary: 'Check DNS, mail servers, SPF and DMARC, SSL certificates, domain expiry, and redirects.',
  },
  {
    path: '/bulk-dns-checker',
    shortLabel: 'DNS',
    title: 'Bulk DNS & MX Lookup',
    badge: 'DNS',
    summary: 'Check where your website and email point, detect your email provider, and spot missing records.',
  },
  {
    path: '/bulk-ssl-checker',
    shortLabel: 'SSL',
    title: 'Bulk SSL Certificate Checker',
    badge: 'SSL',
    summary: 'Verify your HTTPS certificate, expiry dates, chain, and encryption protocol.',
  },
  {
    path: '/bulk-spf-dmarc-checker',
    shortLabel: 'Email',
    title: 'Bulk SPF & DMARC Checker',
    badge: 'EMAIL',
    summary: 'Check the email rules that stop spoofing and help keep messages out of spam folders.',
  },
  {
    path: '/reverse-dns-lookup',
    shortLabel: 'rDNS',
    title: 'Bulk Reverse DNS (PTR) Lookup',
    badge: 'PTR',
    summary: 'Check whether server IP addresses point back cleanly to a verified hostname.',
  },
  {
    path: '/domain-redirect-checker',
    shortLabel: 'Redirects',
    title: 'Domain Redirect Checker',
    badge: 'LINKS',
    summary: 'Trace every step from http:// to https:// to catch broken redirects, extra hops, and loops.',
  },
  {
    path: '/domain-monitoring',
    shortLabel: 'Monitoring',
    title: 'Monitoring & Agency Plans',
    badge: '$9/$29',
    summary: 'Daily diff alerts ($9/mo Starter) and white-label PDF audits for up to 150 domains ($29/mo Agency).',
  },
] as const;
