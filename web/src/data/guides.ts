export interface GuideMeta {
  slug: string;
  path: string;
  title: string;
  shortTitle: string;
  description: string;
  topic: string;
  readTime: string;
  datePublished: string;
  dateModified: string;
  relatedToolPath: string;
  relatedToolLabel: string;
  imagePath: string;
  imageAlt: string;
}

export const GUIDES: readonly GuideMeta[] = [
  {
    slug: 'fix-spf-too-many-dns-lookups',
    path: '/guides/fix-spf-too-many-dns-lookups',
    title: 'How to Fix SPF Too Many DNS Lookups (10-Lookup Limit Guide)',
    shortTitle: 'Fix SPF 10-Lookup Limit',
    description:
      'Step-by-step guide to fixing the SPF 10-lookup error so invoices, order emails, and newsletters stop landing in spam.',
    topic: 'Email Delivery',
    readTime: '6 min read',
    datePublished: '2026-12-07',
    dateModified: '2026-12-07',
    relatedToolPath: '/bulk-spf-dmarc-checker',
    relatedToolLabel: 'Check Your SPF Record',
    imagePath: '/images/guides/spf-lookup-limit-diagram.svg',
    imageAlt:
      'Diagram showing how nested SPF include rules count toward the 10 DNS lookup limit compared to a cleaned record under 10 lookups',
  },
  {
    slug: 'dmarc-policy-guide',
    path: '/guides/dmarc-policy-guide',
    title: 'DMARC Explained: p=none vs p=quarantine vs p=reject',
    shortTitle: 'DMARC Policy Guide',
    description:
      'Learn what each DMARC policy does and how to move safely from p=none to p=quarantine and p=reject without blocking legitimate emails.',
    topic: 'Email Safety',
    readTime: '6 min read',
    datePublished: '2026-12-07',
    dateModified: '2026-12-07',
    relatedToolPath: '/bulk-spf-dmarc-checker',
    relatedToolLabel: 'Check Your DMARC Policy',
    imagePath: '/images/guides/dmarc-policy-stages.svg',
    imageAlt:
      'Three-stage DMARC rollout diagram moving from p=none monitoring to p=quarantine spam filtering and p=reject full blocking',
  },
  {
    slug: 'fix-ssl-certificate-errors',
    path: '/guides/fix-ssl-certificate-errors',
    title: 'How to Fix Common SSL Certificate Errors (Expired, Mismatch & Chain)',
    shortTitle: 'Fix SSL Certificate Errors',
    description:
      'Plain-English guide to fixing expired SSL certificates, hostname mismatches, and incomplete certificate chains on any web host.',
    topic: 'HTTPS & SSL',
    readTime: '6 min read',
    datePublished: '2026-12-07',
    dateModified: '2026-12-07',
    relatedToolPath: '/bulk-ssl-checker',
    relatedToolLabel: 'Inspect Your SSL Certificate',
    imagePath: '/images/guides/ssl-certificate-chain-diagram.svg',
    imageAlt:
      'Diagram comparing a valid complete SSL certificate chain from website to intermediate and root authority against a broken chain missing the intermediate certificate',
  },
  {
    slug: 'fix-too-many-redirects',
    path: '/guides/fix-too-many-redirects',
    title: 'How to Fix ERR_TOO_MANY_REDIRECTS on WordPress & Cloudflare',
    shortTitle: 'Fix Redirect Loops',
    description:
      'Find out why redirect loops happen between WordPress, Cloudflare, and web servers, and how to set up a clean single-step HTTPS redirect.',
    topic: 'Redirects & Speed',
    readTime: '5 min read',
    datePublished: '2026-12-07',
    dateModified: '2026-12-07',
    relatedToolPath: '/domain-redirect-checker',
    relatedToolLabel: 'Trace Your Redirect Chain',
    imagePath: '/images/guides/redirect-loop-vs-clean-301.svg',
    imageAlt:
      'Diagram contrasting a broken HTTP to HTTPS redirect loop between CDN and origin server with a clean single-hop permanent 301 redirect',
  },
] as const;
