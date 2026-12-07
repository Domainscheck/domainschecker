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
    shortLabel: 'Health Check',
    title: 'Website & Domain Health Checker',
    badge: '6-IN-1',
    summary: 'Audit up to 10 domains free for DNS, mail blacklists, SPF/DMARC, SSL, expiry, and redirects.',
  },
  {
    path: '/bulk-dns-checker',
    shortLabel: 'DNS & MX',
    title: 'Bulk DNS & MX Lookup',
    badge: 'DNS',
    summary: 'Check where your website and email point, detect your email provider, and spot missing records.',
  },
  {
    path: '/bulk-ssl-checker',
    shortLabel: 'SSL Check',
    title: 'Bulk SSL Certificate Checker',
    badge: 'SSL',
    summary: 'Verify your HTTPS padlock, expiry dates, certificate chain, and encryption strength.',
  },
  {
    path: '/bulk-spf-dmarc-checker',
    shortLabel: 'SPF & DMARC',
    title: 'Bulk SPF & DMARC Checker',
    badge: 'EMAIL',
    summary: 'Check the email rules that stop spoofing and help keep your messages out of spam folders.',
  },
  {
    path: '/reverse-dns-lookup',
    shortLabel: 'Reverse DNS',
    title: 'Bulk Reverse DNS (PTR) Lookup',
    badge: 'PTR',
    summary: 'Check whether your server IP addresses point back cleanly to a verified hostname.',
  },
  {
    path: '/domain-redirect-checker',
    shortLabel: 'Redirects',
    title: 'Domain Redirect Checker',
    badge: 'LINKS',
    summary: 'Trace every step from http:// to https:// to catch broken redirects, extra hops, and loops.',
  },
  {
    path: '/mxtoolbox-alternative',
    shortLabel: 'vs MXToolbox',
    title: 'MXToolbox Alternative',
    badge: 'COMPARE',
    summary: 'See how our free, ad-free bulk checker compares to legacy single-domain lookup tools.',
  },
  {
    path: '/domain-monitoring',
    shortLabel: 'Monitoring',
    title: 'Monitoring & Agency Plans',
    badge: '$9/$29',
    summary: '90-day Diff Alerts ($9/mo Starter) and White-Label PDF Audits + 150 domains ($29/mo Agency).',
  },
] as const;
