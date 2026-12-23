import type {
  CheckStatus,
  DiagnosticFocus,
  DomainDiagnosticResult,
} from '../../types/diagnostics';

export type TechnicalTab = 'dns' | 'email' | 'ssl' | 'security' | 'rdap' | 'redirect' | 'json';

export type ReportGroupKey = 'website' | 'email' | 'dns' | 'registration';

export type ActionUrgency =
  | 'Action needed'
  | 'Recommended'
  | 'Optional'
  | 'Not tested'
  | 'No action needed';

export interface FixRecord {
  type: string;
  host: string;
  value: string;
  isTemplate?: boolean;
  note?: string;
}

export interface ActionItem {
  id: string;
  category: string;
  reportGroup: ReportGroupKey;
  severity: CheckStatus;
  actionNeeded: ActionUrgency;
  title: string;
  technicalName: string;
  description: string;
  impact: string;
  whyItMatters?: string;
  fix: string;
  verifyStep: string;
  fixRecord?: FixRecord;
  manualSteps?: string[];
  technicalDetails: string[];
  limitations?: string[];
  tab: TechnicalTab;
}

export interface DomainActionPlan {
  headline: string;
  summary: string;
  overallVerdict: string;
  nextStepSummary: string;
  hasIncompleteChecks: boolean;
  incompleteCount: number;
  scopeNote: string;
  criticalItems: ActionItem[];
  warningItems: ActionItem[];
  optionalItems: ActionItem[];
  notTestedItems: ActionItem[];
  passedItems: ActionItem[];
  unavailableItems: ActionItem[];
  criticalCount: number;
  warningCount: number;
  optionalCount: number;
  notTestedCount: number;
  passedCount: number;
  unavailableCount: number;
}

export interface ReportCheckRow {
  id: string;
  group: ReportGroupKey;
  groupLabel: string;
  plainTitle: string;
  technicalName: string;
  status: CheckStatus;
  summary: string;
  keyValue?: string;
  evidence: string[];
  actionItemId?: string;
  tab: TechnicalTab;
}

export interface ReportHealthGroup {
  key: ReportGroupKey;
  title: string;
  description: string;
  checks: ReportCheckRow[];
  criticalCount: number;
  warningCount: number;
  incompleteCount: number;
  passedCount: number;
  overallStatus: CheckStatus;
}

export interface ReportHealthSummary {
  groups: ReportHealthGroup[];
  allChecksSorted: ReportCheckRow[];
}

export interface ScanComparison {
  previousCheckedAt: string;
  currentCheckedAt: string;
  resolved: ActionItem[];
  introduced: ActionItem[];
  remainingCount: number;
  scoreDelta: number | null;
  hasChanges: boolean;
}

export const HONEST_SCOPE_NOTE =
  'This check inspects publicly visible settings: DNS records, website HTTPS security, redirects, email authentication rules, public safety lists, mail server IP blocklists, and public registration records. It cannot see inside your private web server, CMS plugins, or mailboxes, and cannot guarantee a site is free of hidden issues.';

function formatDaysReadable(days: number): string {
  if (days >= 365) {
    const yrs = (days / 365.25).toFixed(1).replace(/\.0$/, '');
    return `${yrs} ${yrs === '1' ? 'year' : 'years'}`;
  }
  return `${days} ${days === 1 ? 'day' : 'days'}`;
}

export function statusSeverityOrder(status: CheckStatus): number {
  switch (status) {
    case 'FAIL':
      return 0;
    case 'WARN':
      return 1;
    case 'UNAVAILABLE':
      return 2;
    case 'NOT_TESTED':
      return 3;
    case 'NOT_CONFIGURED':
      return 4;
    case 'INFO':
      return 5;
    case 'PASS':
    default:
      return 6;
  }
}

export function buildDomainActionPlan(result: DomainDiagnosticResult): DomainActionPlan {
  const items: ActionItem[] = [];
  const mailRep = result.security.mailReputation ?? result.security.dnsbl;
  const domainAvail = result.dns.domainAvailability ?? result.dns.status;
  const hasActiveMail = !(result.dns.mxReadiness?.isNullMx) && result.dns.mx.length > 0;

  // 1. Domain DNS & Mail Routing
  if (domainAvail === 'FAIL') {
    items.push({
      id: 'dns-missing',
      category: 'DNS health',
      reportGroup: 'dns',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: 'Your domain could not be found online',
      technicalName: 'DNS resolution failed (NXDOMAIN / no records)',
      description:
        'No active web or email routing records were returned for this domain name.',
      impact:
        'Visitors cannot open your website and emails sent to your domain will bounce.',
      whyItMatters:
        'Without working DNS records, browsers and mail servers cannot find where your site or inbox lives.',
      fix: 'Sign in to where you bought your domain (your registrar), make sure the domain is active and renewed, and verify its nameservers point to your DNS host.',
      verifyStep:
        'After updating your nameservers or renewing the domain, wait 15–60 minutes and run this check again.',
      technicalDetails: [
        result.dns.notes[0] ?? 'No DNS records returned',
        ...(result.dns.resolversUsed ? [`Resolvers: ${result.dns.resolversUsed.join(', ')}`] : []),
      ],
      tab: 'dns',
    });
  } else if (domainAvail === 'UNAVAILABLE') {
    items.push({
      id: 'dns-unavailable',
      category: 'DNS health',
      reportGroup: 'dns',
      severity: 'UNAVAILABLE',
      actionNeeded: 'Recommended',
      title: "We could not reach your domain's DNS servers in time",
      technicalName: 'Authoritative DNS timeout or SERVFAIL',
      description:
        'Public resolvers timed out or received an error while looking up your domain. This does not prove your records are missing.',
      impact:
        'If your DNS provider is having an outage or a broken DNSSEC setting, visitors may not be able to reach your site.',
      fix: 'Wait a minute and run the check again. If it keeps failing, check your DNS provider status page or DNSSEC settings.',
      verifyStep: 'Click "Run check again" to confirm your DNS servers respond normally.',
      technicalDetails: [result.dns.notes[0] ?? 'DNS lookup timed out or returned SERVFAIL'],
      tab: 'dns',
    });
  } else {
    if (
      result.dns.a.length === 0 &&
      result.dns.aaaa.length === 0 &&
      (result.dns.cname?.length ?? 0) === 0
    ) {
      items.push({
        id: 'dns-no-web-ip',
        category: 'DNS health',
        reportGroup: 'dns',
        severity: 'WARN',
        actionNeeded: 'Recommended',
        title: 'Your domain does not point to a web server',
        technicalName: 'Missing A, AAAA, or CNAME record on hostname',
        description:
          'Your domain exists in DNS, but there is no website address record pointing visitors to a server.',
        impact:
          'Anyone typing this domain directly may see an error unless your site only runs on a subdomain such as www.',
        fix: 'Copy the IP address or hosting target from your website host (e.g., Shopify, Webflow, Vercel, or your web host) and add it in your DNS settings.',
        verifyStep:
          'Wait 5–15 minutes after saving the record, then run this check again to verify your domain resolves to your website.',
        technicalDetails: [
          `Nameservers (${result.dns.ns.length}): ${result.dns.ns.join(', ') || 'Inherited / none'}`,
        ],
        tab: 'dns',
      });
    }

    if (result.dns.nsRedundancyStatus === 'WARN' || result.dns.ns.length === 1) {
      items.push({
        id: 'dns-single-ns',
        category: 'DNS health',
        reportGroup: 'dns',
        severity: 'WARN',
        actionNeeded: 'Recommended',
        title: 'Your domain only uses one nameserver (no backup)',
        technicalName: 'Single authoritative NS record (RFC 2182 redundancy)',
        description:
          'Your domain works right now, but relies on a single nameserver instead of at least two backups.',
        impact:
          'If that one server goes offline, your website and email will stop working until it recovers.',
        fix: 'Ask your DNS provider for their secondary nameserver address and add it in your domain registrar settings.',
        verifyStep: 'After adding a second nameserver, run this check again to confirm 2 or more nameservers appear.',
        technicalDetails: [`Active NS (1): ${result.dns.ns.join(', ')}`],
        tab: 'dns',
      });
    }

    if (result.dns.mxReadiness?.status === 'FAIL') {
      items.push({
        id: 'dns-mx-unresolvable',
        category: 'Email health',
        reportGroup: 'email',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: 'Your email server address could not be reached',
        technicalName: 'MX host resolution failed',
        description: `Your email routing points to ${result.dns.mxReadiness.unresolvableHosts.join(', ')}, which does not resolve to an active mail server.`,
        impact:
          'People trying to email your domain may get bounce-back errors and miss your inbox.',
        whyItMatters:
          'Incoming email fails whenever your domain points to a misspelled or broken mail server address.',
        fix: 'Open your email provider setup guide (e.g., Google Workspace, Microsoft 365, or Zoho) and replace the broken MX records with the exact addresses they provide.',
        verifyStep:
          'Wait 10–30 minutes after saving, then click "Run check again" to confirm your email server records work.',
        technicalDetails: result.dns.mxReadiness.notes,
        tab: 'dns',
      });
    } else if (
      result.dns.mxReadiness?.status === 'WARN' &&
      result.dns.mxReadiness.unresolvableHosts.length > 0
    ) {
      items.push({
        id: 'dns-mx-partial',
        category: 'Email health',
        reportGroup: 'email',
        severity: 'WARN',
        actionNeeded: 'Recommended',
        title: 'One of your backup email servers could not be reached',
        technicalName: `Partial MX resolution (${result.dns.mxReadiness.resolvableCount}/${result.dns.mxReadiness.testedCount ?? result.dns.mx.length})`,
        description: `Your main email server works, but ${result.dns.mxReadiness.unresolvableHosts.join(', ')} did not resolve.`,
        impact:
          'Normal email may still arrive, but backup delivery could fail during an outage.',
        fix: 'Compare your MX records against your email provider dashboard and remove any outdated or mistyped entries.',
        verifyStep: 'After updating your MX list, run this check again to confirm every mail server resolves.',
        technicalDetails: result.dns.mxReadiness.notes,
        tab: 'dns',
      });
    } else if (result.dns.mxReadiness?.isNullMx) {
      items.push({
        id: 'dns-null-mx',
        category: 'Email health',
        reportGroup: 'email',
        severity: 'INFO',
        actionNeeded: 'No action needed',
        title: 'This domain is set not to receive email',
        technicalName: 'RFC 7505 Null MX (0 .)',
        description:
          'A special record tells mail servers that this domain intentionally declines incoming messages.',
        impact: 'Helps prevent wasted bounce messages for website-only domains.',
        fix: 'No action needed unless you plan to create mailboxes on this domain.',
        verifyStep: 'No change required.',
        technicalDetails: ['MX: [0] . (RFC 7505 Null MX)'],
        tab: 'dns',
      });
    }

    if (result.dns.danglingCname?.detected && result.dns.danglingCname.cnameTarget) {
      const target = result.dns.danglingCname.cnameTarget;
      items.push({
        id: 'dns-dangling-cname',
        category: 'DNS health',
        reportGroup: 'dns',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: 'Your domain points to an old address that no longer exists',
        technicalName: `Dangling CNAME -> NXDOMAIN (${target})`,
        description: `Your DNS points ${result.domain} to ${target}, which is no longer active.`,
        impact:
          'Someone else could claim that abandoned target on a third-party platform and host fake pages under your domain.',
        whyItMatters:
          'Dangling DNS pointers are a common takeover risk when old services are cancelled without removing their DNS record.',
        fix: `Delete the DNS alias pointing to ${target}, or update it to point to your current active website host.`,
        verifyStep: 'After removing or updating the record, click "Run check again" to confirm the warning clears.',
        fixRecord: {
          type: 'CNAME (REMOVE)',
          host: result.domain,
          value: target,
          note: 'Delete this old alias in your DNS provider, or replace it with your active destination.',
        },
        manualSteps: [
          `Open your DNS settings and find the CNAME record pointing ${result.domain} to ${target}.`,
          'Delete it if you no longer use that service, or replace it with your new active hostname.',
          'Run this check again to confirm the issue is gone.',
        ],
        technicalDetails: [
          `CNAME: ${result.domain} -> ${target}`,
          `Target resolution: ${result.dns.danglingCname.targetErrorClass ?? 'NXDOMAIN'}`,
        ],
        tab: 'dns',
      });
    }

    const fcrdnsMismatches = result.dns.ptr.filter((p) => p.fcrdnsValid === false);
    if (fcrdnsMismatches.length > 0) {
      const first = fcrdnsMismatches[0]!;
      items.push({
        id: 'dns-fcrdns-mismatch',
        category: 'DNS health',
        reportGroup: 'dns',
        severity: 'WARN',
        actionNeeded: 'Recommended',
        title: "Your server's reverse DNS name does not match its IP address",
        technicalName: `FCrDNS mismatch on ${first.ip}`,
        description: `The IP address ${first.ip} points back to ${first.hostnames.join(', ')}, which does not point forward back to ${first.ip}.`,
        impact:
          'If this server sends email directly, strict inbox providers like Gmail and Microsoft may reject or spam-filter those emails.',
        whyItMatters:
          'Dedicated mail servers need matching forward and reverse DNS names to prove identity to receiving mail servers.',
        fix: `Update the reverse DNS (PTR) record at your hosting or VPS provider so it matches a hostname that resolves back to ${first.ip}.`,
        verifyStep: 'After your hosting provider updates the PTR record, run this check again to confirm the match passes.',
        fixRecord: {
          type: `PTR / ${first.ipFamily === 'IPv6' ? 'AAAA' : 'A'}`,
          host: first.ip,
          value: first.hostnames[0] ?? `mail.${result.domain}`,
          note: `PTR is managed in your VPS/cloud provider networking panel, not your domain registrar.`,
        },
        manualSteps: [
          'Sign in to your hosting, VPS, or cloud server networking dashboard.',
          `Make sure your mail hostname points forward to ${first.ip}.`,
          `Set the reverse DNS (PTR) for ${first.ip} to that exact hostname.`,
        ],
        technicalDetails: fcrdnsMismatches.map(
          (p) => `${p.ip} (${p.ipFamily ?? 'IP'}) -> PTR: ${p.hostnames.join(', ')} (forward IPs: ${p.fcrdnsResolvedIps?.join(', ') || 'none'})`
        ),
        tab: 'dns',
      });
    }

    const missingPtrs = result.dns.ptr.filter(
      (p) => p.status === 'NOT_CONFIGURED' && p.hostnames.length === 0
    );
    if (missingPtrs.length > 0 && fcrdnsMismatches.length === 0) {
      const first = missingPtrs[0]!;
      items.push({
        id: 'dns-ptr-missing',
        category: 'DNS health',
        reportGroup: 'dns',
        severity: 'INFO',
        actionNeeded: 'Optional',
        title: 'No reverse DNS name is set for your server IP',
        technicalName: `Missing PTR record (${missingPtrs.map((p) => p.ip).join(', ')})`,
        description:
          'This is completely normal for websites on shared hosts or CDNs (like Cloudflare, Shopify, or Vercel). It only matters if this IP sends email directly.',
        impact:
          'Only affects dedicated outbound email servers, where missing reverse DNS can trigger spam filters.',
        whyItMatters:
          'Dedicated outbound mail servers need a matching PTR record to pass strict spam checks.',
        fix: `Skip this for standard websites. If ${first.ip} sends email directly, set its PTR record in your VPS or cloud hosting dashboard.`,
        verifyStep: 'Only needed for dedicated mail servers; re-run this check after your host adds a PTR record.',
        fixRecord: {
          type: 'PTR (IP PROVIDER)',
          host: first.ip,
          value: `mail.${result.domain}`,
          isTemplate: true,
          note: 'Only needed if this IP sends outbound email directly; replace with your real mail server hostname.',
        },
        technicalDetails: missingPtrs.map((p) => `${p.ip} (${p.ipFamily ?? 'IP'}): no PTR`),
        tab: 'dns',
      });
    }

    if (domainAvail === 'PASS' && result.dns.status === 'PASS') {
      items.push({
        id: 'dns-pass',
        category: 'DNS health',
        reportGroup: 'dns',
        severity: 'PASS',
        actionNeeded: 'No action needed',
        title: result.dns.mailProvider
          ? `Your domain resolves normally and email routes through ${result.dns.mailProvider}`
          : 'Your domain resolves normally online',
        technicalName: 'DNS resolution and NS redundancy verified',
        description:
          'Public DNS returned working website addresses with backup nameservers.',
        impact: 'Visitors can reliably locate your website.',
        fix: 'No action needed.',
        verifyStep: 'Everything looks good here.',
        technicalDetails: [
          `IPv4 (A): ${result.dns.a.join(', ') || 'None'} | IPv6 (AAAA): ${result.dns.aaaa.length > 0 ? `${result.dns.aaaa.length} record(s)` : 'Not configured'}`,
          `Nameservers (${result.dns.ns.length}): ${result.dns.ns.slice(0, 3).join(', ')}`,
        ],
        tab: 'dns',
      });
    }
  }

  // 2. SSL / TLS Connection Security
  if (result.ssl.status === 'FAIL') {
    const code = result.ssl.errorCode ?? '';
    if (
      code === 'CERT_HAS_EXPIRED' ||
      (result.ssl.daysRemaining !== null && result.ssl.daysRemaining <= 0)
    ) {
      items.push({
        id: 'ssl-expired',
        category: 'Website health',
        reportGroup: 'website',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: "Your website's security certificate has expired",
        technicalName: `SSL certificate expired (${code || 'CERT_HAS_EXPIRED'})`,
        description: result.ssl.validTo
          ? `The HTTPS padlock certificate stopped being valid on ${result.ssl.validTo.slice(0, 10)}.`
          : 'The HTTPS padlock certificate is past its expiration date.',
        impact:
          'Web browsers block visitors with a full-screen security warning and may prevent checkouts or form submissions.',
        whyItMatters:
          'Most visitors leave immediately when they see a "Your connection is not private" warning.',
        fix: `Renew your SSL certificate in your hosting panel or CDN dashboard${result.ssl.issuer ? ` (current issuer: ${result.ssl.issuer})` : ''} and make sure automatic renewal is turned on.`,
        verifyStep:
          'Once renewed, click "Run check again" to confirm the certificate shows a future expiration date.',
        manualSteps: [
          'Open the SSL/HTTPS page in your web hosting panel or CDN dashboard.',
          'Click renew (or check why automatic renewal stopped working).',
          'Re-run this check to verify the new expiration date and valid status.',
        ],
        technicalDetails: [
          `Error: ${code || 'CERT_HAS_EXPIRED'}`,
          ...(result.ssl.validTo ? [`Expired: ${result.ssl.validTo.slice(0, 10)}`] : []),
          ...(result.ssl.issuer ? [`Issuer: ${result.ssl.issuer}`] : []),
        ],
        tab: 'ssl',
      });
    } else if (code === 'ERR_TLS_CERT_ALTNAME_INVALID') {
      items.push({
        id: 'ssl-mismatch',
        category: 'Website health',
        reportGroup: 'website',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: "Your website's security certificate is for a different address",
        technicalName: `SSL hostname mismatch (${code})`,
        description: `The certificate on your server does not list ${result.domain} as one of its covered website addresses.`,
        impact:
          'Browsers block the page with a security warning saying the connection is not private.',
        whyItMatters:
          'A certificate must match the exact web address visitors type (including with or without www).',
        fix: `Reissue your SSL certificate so it includes ${result.domain} (and www.${result.domain} if you use it).`,
        verifyStep: 'After installing the updated certificate, run this check again to confirm the mismatch is resolved.',
        manualSteps: [
          `Check which domain names your current certificate covers in your host/CDN SSL settings.`,
          `Issue a new certificate that explicitly includes ${result.domain}.`,
          'Run this check again to confirm browsers trust the connection.',
        ],
        technicalDetails: [
          `Error: ${code}`,
          ...(result.ssl.sans.length > 0 ? [`Covered names (SANs): ${result.ssl.sans.slice(0, 5).join(', ')}`] : []),
        ],
        tab: 'ssl',
      });
    } else if (result.ssl.protocol === 'TLSv1' || result.ssl.protocol === 'TLSv1.1') {
      items.push({
        id: 'ssl-deprecated-tls',
        category: 'Website health',
        reportGroup: 'website',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: 'Your website uses an outdated security protocol',
        technicalName: `Deprecated TLS version negotiated (${result.ssl.protocol})`,
        description: `Your server negotiated ${result.ssl.protocol}, which modern browsers no longer consider secure.`,
        impact: 'Visitors on up-to-date browsers may be blocked or have weaker encryption.',
        whyItMatters:
          'Old TLS 1.0/1.1 versions are deprecated and rejected by modern browsers and payment services.',
        fix: 'Turn on TLS 1.2 and TLS 1.3 and turn off TLS 1.0/1.1 in your hosting or CDN security settings.',
        verifyStep: 'After updating your server or CDN TLS settings, run this check again to confirm TLS 1.2 or 1.3.',
        technicalDetails: [`Negotiated protocol: ${result.ssl.protocol}`],
        tab: 'ssl',
      });
    } else {
      items.push({
        id: 'ssl-chain',
        category: 'Website health',
        reportGroup: 'website',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: "We could not verify your website's security certificate",
        technicalName: `SSL certificate chain verification failed (${code || 'INVALID_CERT'})`,
        description:
          'Your certificate is either self-signed, untrusted, or missing an intermediate link needed for browsers to verify it.',
        impact:
          'Phones, modern browsers, and automated apps may refuse to load your website safely.',
        whyItMatters:
          'Even if one browser opens the site, missing certificate chain files break mobile visitors and API integrations.',
        fix: 'Install a certificate from a trusted provider (like Let’s Encrypt or your CDN) and make sure your server sends the full certificate chain bundle.',
        verifyStep: 'After installing the full chain bundle, click "Run check again" to confirm verification passes.',
        manualSteps: [
          'Download the full certificate bundle (leaf + intermediate certificates) from your SSL provider.',
          'Configure your web host or server to serve the full bundle file.',
          'Run this check again to verify the certificate chain passes.',
        ],
        technicalDetails: [
          `Error: ${code || 'INVALID_CERT'}`,
          `Chain length: ${result.ssl.chainLength}`,
          ...(result.ssl.issuer ? [`Issuer: ${result.ssl.issuer}`] : []),
        ],
        tab: 'ssl',
      });
    }
  } else if (result.ssl.status === 'WARN') {
    const isUrgentRenewal =
      result.ssl.renewalUrgency === 'critical' ||
      (result.ssl.daysRemaining !== null && result.ssl.daysRemaining <= 14);
    items.push({
      id: 'ssl-warn',
      category: 'Website health',
      reportGroup: 'website',
      severity: 'WARN',
      actionNeeded: isUrgentRenewal ? 'Action needed' : 'Recommended',
      title:
        result.ssl.daysRemaining !== null && result.ssl.daysRemaining <= 30
          ? `Your website's security certificate expires in ${formatDaysReadable(result.ssl.daysRemaining)}`
          : "Your website's HTTPS security has a minor warning",
      technicalName:
        result.ssl.daysRemaining !== null && result.ssl.daysRemaining <= 30
          ? `SSL certificate renewal warning (${result.ssl.daysRemaining}d remaining)`
          : 'TLS configuration warning',
      description:
        result.ssl.daysRemaining !== null && result.ssl.daysRemaining <= 30
          ? `Your site is secure today, but the certificate ends on ${result.ssl.validTo?.slice(0, 10) ?? 'an upcoming date'}.`
          : result.ssl.notes[0] ?? 'Your HTTPS connection works, though one setting should be reviewed.',
      impact:
        'If automatic renewal fails before expiration, browsers will immediately block access to your site.',
      whyItMatters:
        'Renewing early prevents sudden outages — many providers no longer send expiry reminder emails.',
      fix: `Open your hosting or CDN SSL settings${result.ssl.issuer ? ` (${result.ssl.issuer})` : ''} and confirm automatic renewal is enabled, or renew manually now.`,
      verifyStep: 'After renewal, run this check again to confirm the new expiration date is further out.',
      technicalDetails: [
        ...(result.ssl.validTo ? [`Expires: ${result.ssl.validTo.slice(0, 10)} (${result.ssl.daysRemaining}d)`] : []),
        ...(result.ssl.issuer ? [`Issuer: ${result.ssl.issuer}`] : []),
        ...(result.ssl.protocol ? [`Protocol: ${result.ssl.protocol}`] : []),
        ...(result.ssl.edgeProvider ? [`Edge: ${result.ssl.edgeProvider}`] : []),
      ],
      tab: 'ssl',
    });
  } else if (result.ssl.status === 'UNAVAILABLE') {
    const connState = result.ssl.connectionState;
    items.push({
      id: 'ssl-unavailable',
      category: 'Website health',
      reportGroup: 'website',
      severity: 'UNAVAILABLE',
      actionNeeded: connState === 'blocked_private_ip' ? 'Optional' : 'Recommended',
      title:
        connState === 'dns_failed'
          ? 'Security certificate could not be checked because DNS failed'
          : connState === 'connection_refused'
            ? 'Your server refused a secure HTTPS connection'
            : connState === 'blocked_private_ip'
              ? 'Certificate check skipped for private IP safety'
              : "We could not connect to test your website's security certificate",
      technicalName: `TLS connection unavailable (${connState ?? result.ssl.errorCode ?? 'UNAVAILABLE'})`,
      description:
        connState === 'dns_failed'
          ? 'We need working DNS records before we can check your HTTPS certificate.'
          : connState === 'connection_refused'
            ? 'Port 443 refused our connection. This usually means HTTPS is turned off or blocked by a firewall.'
            : 'Our scanner could not finish connecting on port 443, so we cannot verify your certificate yet.',
      impact:
        connState === 'blocked_private_ip'
          ? 'Our scanner only checks publicly reachable websites.'
          : 'If HTTPS is disabled or blocked, visitors may see errors when trying to visit securely.',
      fix:
        connState === 'dns_failed'
          ? 'Fix the DNS problem first, then run this check again.'
          : connState === 'connection_refused'
            ? 'Enable HTTPS/SSL in your hosting panel and confirm port 443 is open in your firewall.'
            : 'Check whether your site opens with https:// in your browser, then run this check again.',
      verifyStep: 'Once HTTPS loads in a browser, click "Run check again" to verify your certificate.',
      technicalDetails: [
        `Connection state: ${connState ?? 'unavailable'}`,
        `Code: ${result.ssl.errorCode ?? 'UNAVAILABLE'}`,
      ],
      tab: 'ssl',
    });
  } else {
    items.push({
      id: 'ssl-pass',
      category: 'Website health',
      reportGroup: 'website',
      severity: 'PASS',
      actionNeeded: 'No action needed',
      title: "Your website's security certificate is valid",
      technicalName: `Valid ${result.ssl.protocol ?? 'TLS'} certificate`,
      description:
        result.ssl.daysRemaining !== null
          ? `Trusted HTTPS padlock is active with ${formatDaysReadable(result.ssl.daysRemaining)} left${result.ssl.validTo ? ` (renews by ${result.ssl.validTo.slice(0, 10)})` : ''}.`
          : 'Your public HTTPS certificate passed verification.',
      impact: 'Visitors can connect privately with no browser security warnings.',
      fix: 'No action needed.',
      verifyStep: 'Everything looks good here.',
      technicalDetails: [
        ...(result.ssl.protocol ? [`Protocol: ${result.ssl.protocol}`] : []),
        ...(result.ssl.issuer ? [`Issuer: ${result.ssl.issuer}`] : []),
        ...(result.ssl.validTo ? [`Expires: ${result.ssl.validTo.slice(0, 10)}`] : []),
      ],
      tab: 'ssl',
    });
  }

  // 3. Email Authentication (SPF, DMARC, DKIM, MTA-STS)
  if (result.emailAuth.spf.status === 'FAIL') {
    const spf = result.emailAuth.spf;
    const isPlusAll = spf.allQualifier === '+all' && spf.syntaxValid !== false;
    const observedIncludes = [
      ...new Set(
        spf.chain
          .flatMap((h) => h.mechanisms)
          .filter((m) => /^(?:[+\-~?]?include:|redirect=)/i.test(m))
      ),
    ];
    items.push({
      id: 'spf-fail',
      category: 'Email health',
      reportGroup: 'email',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: 'Your email sending settings have a problem',
      technicalName: spf.loopDetected
        ? 'SPF record circular loop (RFC 7208 PermError)'
        : spf.lookupCount > spf.maxLookups
          ? `SPF record validation failed (${spf.lookupCount}/10 DNS lookups)`
          : isPlusAll
            ? 'SPF record uses unsafe +all mechanism'
            : 'SPF record validation failed (syntax or duplicate TXT)',
      description: spf.loopDetected
        ? 'Your email sender rule loops back on itself, so mail providers cannot finish checking it.'
        : spf.lookupCount > spf.maxLookups
          ? `Too many email services are listed (${spf.lookupCount} lookups, max allowed is 10).`
          : isPlusAll
            ? 'Your rule currently lets any server in the world send email pretending to be you.'
            : 'There is a formatting error or duplicate email sender rule on your domain.',
      impact: isPlusAll
        ? 'Spammers can impersonate your domain and pass email verification checks.'
        : 'Real emails you send (like invoices or replies) may land in spam or be blocked.',
      whyItMatters: isPlusAll
        ? 'Allowing every sender removes protection against brand impersonation.'
        : 'Gmail, Outlook, and Yahoo penalize broken SPF rules by filtering legitimate messages.',
      fix: spf.lookupCount > spf.maxLookups
        ? 'Remove old email tools you no longer use from your SPF TXT record, or move bulk newsletters to a subdomain so total lookups stay at 10 or fewer.'
        : isPlusAll
          ? 'Replace +all with ~all in your SPF TXT record so only your approved email tools are allowed.'
          : 'Make sure you have exactly one valid v=spf1 TXT record listing only your active email services.',
      verifyStep:
        'After saving your updated DNS TXT record, wait 5–15 minutes and run this check again.',
      ...(spf.lookupCount > spf.maxLookups && observedIncludes.length > 0
        ? {
            fixRecord: {
              type: 'TXT (CURRENT INCLUDES)',
              host: '@',
              value: observedIncludes.join(' '),
              note: 'Review these included senders and remove any retired tools so total lookups stay <= 10.',
            },
          }
        : isPlusAll && spf.record
          ? {
              fixRecord: {
                type: 'TXT',
                host: '@',
                value: spf.record.replace(/\+all\b/i, '~all'),
                note: 'Replaces +all with ~all while keeping your existing approved senders.',
              },
            }
          : {}),
      manualSteps:
        spf.lookupCount > spf.maxLookups
          ? [
              'List every email app you actually send from (e.g., Google Workspace, Mailchimp, CRM).',
              'Remove any cancelled or unused tools from your v=spf1 TXT record.',
              'If you still need more, move marketing emails to a subdomain like mail.yourdomain.com.',
            ]
          : [
              'Open your DNS settings and check for TXT records starting with v=spf1.',
              'Keep only one combined v=spf1 record listing your approved email services.',
              'End the record with ~all or -all and save.',
            ],
      technicalDetails: [
        `Lookups: ${spf.lookupCount}/${spf.maxLookups}${spf.voidLookupCount !== undefined ? ` | Void: ${spf.voidLookupCount}/2` : ''}`,
        ...(spf.record ? [`Record: ${spf.record}`] : []),
      ],
      tab: 'email',
    });
  } else if (result.emailAuth.spf.status === 'WARN') {
    const spf = result.emailAuth.spf;
    const nearLimit = spf.lookupCount >= 8;
    items.push({
      id: 'spf-warn',
      category: 'Email health',
      reportGroup: 'email',
      severity: 'WARN',
      actionNeeded: 'Recommended',
      title: nearLimit
        ? 'Your email sending settings are close to the limit'
        : 'Your email sending settings could be stronger',
      technicalName: nearLimit
        ? `SPF near lookup limit (${spf.lookupCount}/${spf.maxLookups} DNS lookups)`
        : spf.voidLookupCount && spf.voidLookupCount > 2
          ? `SPF void lookup warning (${spf.voidLookupCount}/2)`
          : `SPF weak qualifier (${spf.allQualifier})`,
      description: nearLimit
        ? `You are using ${spf.lookupCount} of the 10 allowed DNS lookups. Adding one more email app could break it.`
        : 'Your email sender rule works, but has a loose or inefficient setting that is worth tidying up.',
      impact: nearLimit
        ? 'If you connect another email service later, legitimate emails could suddenly start hitting spam.'
        : 'Slightly weakens how reliably inbox providers verify your genuine emails.',
      whyItMatters:
        'Staying comfortably under the 10-lookup limit keeps email delivery reliable as your tools grow.',
      fix: 'Check your list of approved email apps and remove any services you no longer use, ending the rule with ~all or -all.',
      verifyStep: 'After cleaning up your SPF record, run this check again to verify the lookup count drops.',
      technicalDetails: [
        `Lookups: ${spf.lookupCount}/${spf.maxLookups}`,
        ...(spf.record ? [`Record: ${spf.record}`] : []),
      ],
      tab: 'email',
    });
  } else if (result.emailAuth.spf.status === 'NOT_CONFIGURED') {
    items.push({
      id: 'spf-not-configured',
      category: 'Email health',
      reportGroup: 'email',
      severity: 'NOT_CONFIGURED',
      actionNeeded: hasActiveMail ? 'Recommended' : 'Optional',
      title: 'Email sending rules are not set up',
      technicalName: 'SPF record not configured (no v=spf1 TXT)',
      description: hasActiveMail
        ? 'Your domain receives email, but does not publish a list of approved sending servers.'
        : 'No email sending rule is published. This is optional if this domain never sends email.',
      impact: hasActiveMail
        ? 'Emails you send are more likely to be questioned or filtered to spam.'
        : 'Minimal impact unless you start sending emails from this domain.',
      whyItMatters:
        'A sender list helps Gmail and Outlook tell your real emails apart from impostors.',
      fix: hasActiveMail
        ? 'Ask your email provider for their SPF TXT record and add it to your DNS settings.'
        : 'If this domain never sends email, you can optionally publish "v=spf1 -all".',
      verifyStep: 'Wait 5–15 minutes after saving the TXT record, then run this check again.',
      fixRecord: hasActiveMail
        ? {
            type: 'TXT',
            host: '@',
            value: 'v=spf1 include:<your-mail-provider-spf> ~all',
            isTemplate: true,
            note: 'Replace <your-mail-provider-spf> with the exact value from your email provider.',
          }
        : {
            type: 'TXT',
            host: '@',
            value: 'v=spf1 -all',
            isTemplate: true,
            note: 'Use only if this domain never sends email.',
          },
      technicalDetails: ['No v=spf1 TXT record found at root domain'],
      tab: 'email',
    });
  }

  if (result.emailAuth.dmarc.policy === 'missing' && result.emailAuth.dmarc.status !== 'UNAVAILABLE') {
    items.push({
      id: 'dmarc-missing',
      category: 'Email health',
      reportGroup: 'email',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: 'Your domain has no protection against spoofed emails',
      technicalName: `DMARC record missing (_dmarc.${result.domain})`,
      description:
        'There is no DMARC anti-spoofing rule telling inbox providers what to do with fake emails using your domain name.',
      impact:
        'Scammers can send emails pretending to be you, and Gmail, Yahoo, and Outlook may send your real emails to spam.',
      whyItMatters:
        'Major email providers require a DMARC rule for reliable inbox delivery and brand safety.',
      fix: `Add the safe starter TXT record below at _dmarc.${result.domain}. It lets you collect reports first without blocking any real emails.`,
      verifyStep:
        'Wait 5–15 minutes after adding the TXT record, then click "Run check again" to confirm DMARC is detected.',
      fixRecord: {
        type: 'TXT',
        host: `_dmarc.${result.domain}`,
        value: `v=DMARC1; p=none; rua=mailto:dmarc@${result.domain}; adkim=r; aspf=r;`,
        note: 'Safe starter rule: collects reports without blocking real emails while you verify your senders.',
      },
      manualSteps: [
        `Make sure dmarc@${result.domain} exists (or swap it for an email inbox you check).`,
        `Add a TXT record for host _dmarc.${result.domain} in your DNS settings using the value above.`,
        'After 1–2 weeks of clean reports, tighten p=none to p=quarantine or p=reject.',
      ],
      technicalDetails: [`Queried: _dmarc.${result.domain}`],
      tab: 'email',
    });
  } else if (result.emailAuth.dmarc.status === 'FAIL') {
    items.push({
      id: 'dmarc-fail',
      category: 'Email health',
      reportGroup: 'email',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: 'Your anti-spoofing email rule has a formatting error',
      technicalName: 'DMARC record syntax or duplicate error',
      description:
        'There is either a typo in your DMARC rule or more than one DMARC TXT record published.',
      impact: 'Mail providers ignore broken or duplicate rules, leaving your domain unprotected.',
      whyItMatters:
        'An invalid rule gives the same risk as having no anti-spoofing rule at all.',
      fix: `Keep exactly one valid DMARC TXT record at _dmarc.${result.domain} starting with "v=DMARC1;".`,
      verifyStep: 'Save the corrected TXT record, wait 5–15 minutes, and run this check again.',
      fixRecord: {
        type: 'TXT',
        host: result.emailAuth.dmarc.discoveredAt ?? `_dmarc.${result.domain}`,
        value: `v=DMARC1; p=none; rua=mailto:dmarc@${result.domain}; adkim=r; aspf=r;`,
        note: 'Safe replacement baseline if fixing a broken or duplicate record.',
      },
      technicalDetails: [
        `Host: ${result.emailAuth.dmarc.discoveredAt ?? `_dmarc.${result.domain}`}`,
        result.emailAuth.dmarc.record ?? 'Invalid DMARC record',
      ],
      tab: 'email',
    });
  } else if (result.emailAuth.dmarc.status === 'WARN') {
    const isNone = result.emailAuth.dmarc.policy === 'none';
    const noRua =
      result.emailAuth.dmarc.monitoringWithoutRua ??
      (isNone && result.emailAuth.dmarc.rua.length === 0);
    const dmarcHost = result.emailAuth.dmarc.discoveredAt ?? `_dmarc.${result.domain}`;
    items.push({
      id: 'dmarc-warn',
      category: 'Email health',
      reportGroup: 'email',
      severity: 'WARN',
      actionNeeded: 'Recommended',
      title: noRua
        ? 'Your anti-spoofing rule is monitoring only, with no report address'
        : isNone
          ? 'Your anti-spoofing rule is not blocking fake emails yet'
          : 'Your anti-spoofing rule only protects some of your email',
      technicalName: noRua
        ? 'DMARC p=none without rua= reporting address'
        : isNone
          ? 'DMARC policy p=none (monitoring mode)'
          : `DMARC partial enforcement (p=${result.emailAuth.dmarc.policy}, pct=${result.emailAuth.dmarc.pct ?? 100}%)`,
      description: noRua
        ? 'Your rule is set to watch only, but has no email address to send reports to.'
        : isNone
          ? 'Your DMARC rule collects reports, which is a good start, but still lets spoofed emails through.'
          : 'Only a percentage of failing emails are currently being quarantined or blocked.',
      impact: noRua
        ? 'Spoofed emails still pass through and you get no warning reports when something fails.'
        : 'Fake emails pretending to be from your domain are not fully blocked yet.',
      whyItMatters:
        'Moving to quarantine or reject after verifying your senders prevents scammers from impersonating you.',
      fix: noRua
        ? `Add rua=mailto:dmarc@${result.domain}; to your DMARC record so you can see who sends mail as your domain before blocking.`
        : 'Once your reports confirm all real email tools pass checks, update p=none to p=quarantine (and later p=reject).',
      verifyStep: 'After updating your _dmarc TXT record, wait 5–15 minutes and run this check again.',
      ...(noRua
        ? {
            fixRecord: {
              type: 'TXT',
              host: dmarcHost,
              value: `v=DMARC1; p=none; rua=mailto:dmarc@${result.domain};`,
              note: 'Adds a report inbox to your existing monitoring rule.',
            },
          }
        : isNone && result.emailAuth.dmarc.record
          ? {
              fixRecord: {
                type: 'TXT',
                host: dmarcHost,
                value: result.emailAuth.dmarc.record.replace(/p\s*=\s*none/i, 'p=quarantine'),
                note: 'Apply only after confirming every legitimate email tool passes checks in your reports.',
              },
            }
          : {}),
      technicalDetails: [
        `Discovered at: ${dmarcHost}`,
        result.emailAuth.dmarc.record ?? `p=${result.emailAuth.dmarc.policy}`,
      ],
      tab: 'email',
    });
  }

  // DKIM
  if (result.emailAuth.dkim.status === 'NOT_TESTED') {
    items.push({
      id: 'dkim-not-tested',
      category: 'Email health',
      reportGroup: 'email',
      severity: 'NOT_TESTED',
      actionNeeded: 'Not tested',
      title: 'Email signing (DKIM) was not checked',
      technicalName: 'DKIM NOT_TESTED (selector not provided)',
      description:
        'Checking DKIM requires a provider-specific label (called a selector). Leaving it blank does not mean DKIM is missing.',
      impact: 'This part of email health was excluded from your results.',
      fix: 'If you want to test it, copy the DKIM selector from your email provider settings (or an email header "s=" value) and enter it under Advanced options before scanning.',
      verifyStep: 'Re-run the scan with your DKIM selector entered in Advanced options.',
      technicalDetails: ['Status: NOT_TESTED (no selector supplied)'],
      tab: 'email',
    });
  } else if (result.emailAuth.dkim.status === 'FAIL' || result.emailAuth.dkim.status === 'WARN') {
    const isWeakBits =
      result.emailAuth.dkim.keyBits !== null &&
      result.emailAuth.dkim.keyBits !== undefined &&
      result.emailAuth.dkim.keyBits < 2048;
    items.push({
      id: 'dkim-issue',
      category: 'Email health',
      reportGroup: 'email',
      severity: result.emailAuth.dkim.status,
      actionNeeded: result.emailAuth.dkim.status === 'FAIL' ? 'Action needed' : 'Recommended',
      title: result.emailAuth.dkim.revoked
        ? 'Your email signing key has been turned off'
        : isWeakBits
          ? 'Your email signing key uses an older, weaker key size'
          : 'Your email signing key has a problem',
      technicalName: result.emailAuth.dkim.note,
      description: result.emailAuth.dkim.notes?.[0] ?? result.emailAuth.dkim.note,
      impact: 'Emails signed with a broken or old key may fail checks and land in spam.',
      fix: `Generate a fresh 2048-bit DKIM key in your email provider for selector "${result.emailAuth.dkim.selector ?? 'default'}" and publish the new DNS record.`,
      verifyStep: 'Wait 5–15 minutes after publishing the new key, then run this check again with the same selector.',
      technicalDetails: [
        ...(result.emailAuth.dkim.queryDomain ? [`Host: ${result.emailAuth.dkim.queryDomain}`] : []),
        ...(result.emailAuth.dkim.keyBits ? [`Key size: ${result.emailAuth.dkim.keyBits}-bit ${result.emailAuth.dkim.keyType ?? ''}`.trim()] : []),
      ],
      tab: 'email',
    });
  } else if (result.emailAuth.dkim.status === 'PASS') {
    items.push({
      id: 'dkim-pass',
      category: 'Email health',
      reportGroup: 'email',
      severity: 'PASS',
      actionNeeded: 'No action needed',
      title: 'Your email signing key is valid',
      technicalName: result.emailAuth.dkim.note,
      description: 'The published DKIM public key passed verification.',
      impact: 'Inbox providers can confirm emails signed with this key are authentic.',
      fix: 'No action needed.',
      verifyStep: 'Everything looks good here.',
      technicalDetails: [
        ...(result.emailAuth.dkim.queryDomain ? [`Host: ${result.emailAuth.dkim.queryDomain}`] : []),
        ...(result.emailAuth.dkim.cnameTarget ? [`CNAME: ${result.emailAuth.dkim.cnameTarget}`] : []),
      ],
      tab: 'email',
    });
  }

  // MTA-STS inconsistency
  if (result.emailAuth.mtaSts?.status === 'FAIL') {
    items.push({
      id: 'mta-sts-fail',
      category: 'Email health',
      reportGroup: 'email',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: 'Your encrypted mail policy setup is incomplete',
      technicalName: 'MTA-STS DNS / HTTPS policy mismatch (RFC 8461)',
      description:
        'A DNS record for encrypted email delivery was found, but its matching web policy file is missing or invalid.',
      impact: 'Other mail servers cannot rely on your policy until both parts match.',
      fix: `Publish a valid policy file at ${result.emailAuth.mtaSts.policyUrl ?? `https://mta-sts.${result.domain}/.well-known/mta-sts.txt`}, or remove the unfinished _mta-sts TXT record.`,
      verifyStep: 'Click "Run check again" once the policy file loads or the TXT record is removed.',
      technicalDetails: [
        `DNS TXT: ${result.emailAuth.mtaSts.record ?? 'missing'}`,
        `HTTPS Policy: ${result.emailAuth.mtaSts.policyPresent ? 'present (invalid)' : 'unreachable/missing'}`,
      ],
      tab: 'email',
    });
  }

  if (result.emailAuth.spf.status === 'PASS' && result.emailAuth.dmarc.status === 'PASS') {
    items.push({
      id: 'email-pass',
      category: 'Email health',
      reportGroup: 'email',
      severity: 'PASS',
      actionNeeded: 'No action needed',
      title: 'Your email anti-spoofing rules are working',
      technicalName: `SPF (${result.emailAuth.spf.lookupCount}/10) & DMARC (p=${result.emailAuth.dmarc.policy})`,
      description:
        'Both your approved sender list (SPF) and anti-spoofing policy (DMARC) passed checks.',
      impact: 'Helps your emails reach the inbox and protects against domain spoofing.',
      fix: 'No action needed.',
      verifyStep: 'Everything looks good here.',
      technicalDetails: [
        `SPF: ${result.emailAuth.spf.lookupCount}/${result.emailAuth.spf.maxLookups} (${result.emailAuth.spf.allQualifier})`,
        `DMARC: p=${result.emailAuth.dmarc.policy}${result.emailAuth.dmarc.pct !== null ? ` (pct=${result.emailAuth.dmarc.pct}%)` : ''}`,
      ],
      tab: 'email',
    });
  }

  // 4. Redirect Configuration vs Final Site Availability
  const rc = result.redirect.redirectConfig;
  const avail = result.redirect.siteAvailability;

  if (rc) {
    const canonicalHttpsTarget =
      result.redirect.finalUrl && result.redirect.finalUrl.startsWith('https://')
        ? result.redirect.finalUrl
        : `https://${result.domain}/`;
    if (rc.status === 'FAIL') {
      items.push({
        id: 'redirect-config-fail',
        category: 'Website health',
        reportGroup: 'website',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: rc.httpsDowngrade
          ? 'Your website sends secure visitors back to an insecure connection'
          : rc.loopDetected
            ? 'Your website is stuck in a redirect loop'
            : 'Your website bounces visitors through too many redirects',
        technicalName: rc.httpsDowngrade
          ? 'HTTPS to HTTP downgrade redirect'
          : rc.loopDetected
            ? 'Infinite HTTP redirect loop'
            : 'Redirect chain exceeded 5 hops',
        description: rc.loopDetected
          ? 'Two addresses keep forwarding visitors back and forth until browsers stop loading the page.'
          : rc.httpsDowngrade
            ? 'Instead of keeping visitors on https://, your site sends them back to unencrypted http://.'
            : 'Your homepage takes more than 5 redirects before finishing.',
        impact: 'Visitors cannot open your website cleanly or lose encryption along the way.',
        whyItMatters:
          'Redirect loops take your site offline for visitors and search engines.',
        fix: `Set up one direct permanent redirect (301) from ${result.redirect.startUrl} straight to ${canonicalHttpsTarget}. If you use a CDN like Cloudflare, make sure SSL mode is Full (Strict).`,
        verifyStep: 'After updating your redirect rules, click "Run check again" to verify a clean single redirect.',
        fixRecord: {
          type: 'HTTP 301 RULE',
          host: result.redirect.startUrl,
          value: `301 -> ${canonicalHttpsTarget}`,
          note: 'Send http:// straight to your final https:// address in one step.',
        },
        manualSteps: [
          'Check your hosting panel, CMS plugins, and CDN for two conflicting redirect rules.',
          'If using Cloudflare, set SSL/TLS encryption mode to Full (Strict).',
          `Point ${result.redirect.startUrl} directly to ${canonicalHttpsTarget} with a 301 redirect.`,
        ],
        technicalDetails: result.redirect.hops.map(
          (h, i) => `Hop ${i + 1}: HTTP ${h.statusCode} ${h.url}${h.location ? ` -> ${h.location}` : ''}`
        ),
        tab: 'redirect',
      });
    } else if (rc.status === 'WARN') {
      items.push({
        id: 'redirect-config-warn',
        category: 'Website health',
        reportGroup: 'website',
        severity: 'WARN',
        actionNeeded: 'Recommended',
        title: !rc.upgradesToHttps
          ? "Visitors typing your domain aren't automatically sent to the secure version"
          : 'Your website uses extra redirect steps before loading',
        technicalName: !rc.upgradesToHttps
          ? 'Missing HTTP to HTTPS redirect'
          : `Multi-hop redirect chain (${rc.redirectCount} redirects)`,
        description: !rc.upgradesToHttps
          ? 'Opening http:// stays on an unencrypted connection instead of switching to https://.'
          : `Your address takes ${rc.redirectCount} hops to reach the final page.`,
        impact: !rc.upgradesToHttps
          ? 'Visitors who omit https:// may see a "Not Secure" warning in their browser.'
          : 'Extra redirect steps slightly slow down how fast your page loads.',
        fix: `Turn on "Force HTTPS" or add one permanent 301 redirect from ${result.redirect.startUrl} directly to ${canonicalHttpsTarget}.`,
        verifyStep: 'Run this check again to confirm visitors land straight on HTTPS in 1 step.',
        fixRecord: {
          type: 'HTTP 301 RULE',
          host: result.redirect.startUrl,
          value: `301 -> ${canonicalHttpsTarget}`,
          note: 'Single permanent redirect to your secure HTTPS address.',
        },
        technicalDetails: [
          `Redirects: ${rc.redirectCount} | Codes: ${rc.statusCodesUsed.join(', ') || 'none'}`,
          `Trace: ${result.redirect.startUrl} -> ${result.redirect.finalUrl ?? 'n/a'}`,
        ],
        tab: 'redirect',
      });
    } else if (rc.status === 'PASS') {
      items.push({
        id: 'redirect-config-pass',
        category: 'Website health',
        reportGroup: 'website',
        severity: 'PASS',
        actionNeeded: 'No action needed',
        title: 'Visitors are sent automatically to the secure HTTPS site',
        technicalName: `Clean HTTP -> HTTPS upgrade (${rc.redirectCount} hop${rc.redirectCount === 1 ? '' : 's'})`,
        description:
          'Typing http:// forwards cleanly to https:// with no loops or downgrades.',
        impact: 'Visitors automatically land on the encrypted version of your website.',
        fix: 'No action needed.',
        verifyStep: 'Everything looks good here.',
        technicalDetails: [
          `HTTPS enforcement: PASS | Final URL: ${result.redirect.finalUrl ?? 'HTTPS'}`,
        ],
        tab: 'redirect',
      });
    }
  }

  if (avail && avail.status !== 'UNAVAILABLE' && !(rc && rc.loopDetected)) {
    if (avail.status === 'FAIL') {
      items.push({
        id: 'site-avail-fail',
        category: 'Website health',
        reportGroup: 'website',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: `Your homepage returned a server error (HTTP ${avail.finalStatusCode ?? '5xx'})`,
        technicalName: `Final HTTP status ${avail.finalStatusCode ?? '5xx'}`,
        description: 'Your server answered, but failed to load the homepage properly.',
        impact: 'Visitors opening your website see an error page instead of your site.',
        fix: 'Check your website hosting dashboard and server error logs right away.',
        verifyStep: 'Once your homepage loads normally, click "Run check again" to confirm HTTP 200.',
        technicalDetails: [
          `Final URL: ${avail.finalUrl ?? result.redirect.startUrl}`,
          `HTTP status: ${avail.finalStatusCode ?? 'Error'}`,
        ],
        tab: 'redirect',
      });
    } else if (avail.status === 'WARN') {
      const code = avail.finalStatusCode;
      items.push({
        id: 'site-avail-warn',
        category: 'Website health',
        reportGroup: 'website',
        severity: 'WARN',
        actionNeeded: 'Recommended',
        title:
          code === 403
            ? 'A firewall blocked our automated visit (HTTP 403)'
            : `Your homepage returned an unusual status (HTTP ${code ?? '4xx'})`,
        technicalName: `Final HTTP status ${code ?? '4xx'}`,
        description:
          code === 403
            ? 'Your HTTPS redirect worked, but your site blocked automated requests from reading the page.'
            : `The final address responded with HTTP ${code} instead of a normal page (200).`,
        impact:
          code === 403
            ? 'Real visitors in a web browser may still see your site fine, though link previews or uptime monitors can be blocked.'
            : 'Visitors or search engines may see an error page on your main web address.',
        fix:
          code === 403
            ? 'Open your site in a regular browser to make sure visitors can view it normally.'
            : 'Check that your homepage route is live and returns a normal page in your web host or CMS.',
        verifyStep: 'Click "Run check again" after adjusting firewall rules or fixing the homepage route.',
        technicalDetails: [
          `HTTPS Enforcement: ${rc?.httpsEnforcement ?? 'PASS'}`,
          `Final URL: ${avail.finalUrl ?? 'n/a'} (HTTP ${code})`,
        ],
        tab: 'redirect',
      });
    }
  }

  // 5. DNSSEC broken validation
  if (result.security.dnssec.validationState === 'signed_invalid') {
    items.push({
      id: 'dnssec-invalid',
      category: 'DNS health',
      reportGroup: 'dns',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: "Your domain's DNS security signature is broken",
      technicalName: 'DNSSEC validation failed (signed_invalid)',
      description:
        'DNSSEC is turned on, but the security keys at your registrar and DNS host do not match.',
      impact:
        'Many internet providers and DNS servers will refuse to load your domain at all.',
      whyItMatters:
        'A mismatched DNSSEC key can make your entire website and email vanish for most users.',
      fix: 'Compare the DS key at your domain registrar with the active DNSSEC key at your DNS provider and update or coordinate turning it off cleanly.',
      verifyStep: 'Wait 15–60 minutes after updating the DS key, then run this check again.',
      technicalDetails: [
        `State: ${result.security.dnssec.validationState}`,
        `DS: ${result.security.dnssec.records.length} | DNSKEY: ${result.security.dnssec.dnskeyCount ?? 0}`,
      ],
      tab: 'security',
    });
  }

  // 6. Security Intelligence: Google Safe Browsing, DNS Threat Filters, Threat Feeds & Mail Server Reputation
  if (result.security.safeBrowsing?.status === 'flagged') {
    const sb = result.security.safeBrowsing;
    items.push({
      id: 'google-safe-browsing-flagged',
      category: 'Website health',
      reportGroup: 'website',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: 'Google Safe Browsing flagged this domain',
      technicalName: `Google Safe Browsing / Web Risk (${sb.threats.join(', ')})`,
      description:
        sb.note ||
        'Google flags this domain for malware, phishing, or unwanted software.',
      impact:
        'Chrome, Safari, and Firefox can show a full-screen red warning page that blocks visitors from opening your site.',
      whyItMatters:
        'A Google Safe Browsing listing removes trust immediately and cuts search and direct traffic.',
      fix: 'Scan your server, CMS plugins, and admin accounts for injected malware or phishing pages. Clean the threat, then request a review in Google Search Console under Security Issues.',
      verifyStep: `Open ${sb.transparencyReportUrl} after Google completes review to confirm the warning is cleared.`,
      technicalDetails: [
        `Provider: ${sb.provider}`,
        `Threats: ${sb.threats.join(', ')}`,
        ...(sb.expireTime ? [`Cache expiry: ${sb.expireTime}`] : []),
        `Report: ${sb.transparencyReportUrl}`,
      ],
      tab: 'security',
    });
  } else if (result.security.safeBrowsing?.status === 'clean') {
    items.push({
      id: 'google-safe-browsing-pass',
      category: 'Website health',
      reportGroup: 'website',
      severity: 'PASS',
      actionNeeded: 'No action needed',
      title: 'Not flagged by Google Safe Browsing',
      technicalName: `Google Safe Browsing (${result.security.safeBrowsing.provider})`,
      description: result.security.safeBrowsing.note,
      impact: 'No active Google Safe Browsing warning returned for the root URL.',
      fix: 'No action needed.',
      verifyStep: 'Everything looks good here.',
      technicalDetails: [
        `Report: ${result.security.safeBrowsing.transparencyReportUrl}`,
      ],
      tab: 'security',
    });
  }

  if (result.security.dnsThreatFilters?.status === 'blocked') {
    const df = result.security.dnsThreatFilters;
    items.push({
      id: 'dns-threat-filter-blocked',
      category: 'Website health',
      reportGroup: 'website',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: 'Public DNS threat filters block this domain',
      technicalName: `DNS filter block (${df.blockedBy.join(', ')})`,
      description: df.note,
      impact:
        'Users on Cloudflare Security (1.1.1.2) or Quad9 (9.9.9.9) DNS resolvers cannot reach your website.',
      fix: 'Inspect the site for malware or phishing, clean any compromised content, and submit a false-positive or review request to the blocking DNS provider.',
      verifyStep: 'Run this check again after the provider updates its blocklist.',
      technicalDetails: df.providers.map((p) => `${p.provider}: ${p.status} (${p.note})`),
      tab: 'security',
    });
  }

  if (result.security.threatIntel.listed) {
    items.push({
      id: 'security-threat',
      category: 'Website health',
      reportGroup: 'website',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: 'Your domain appears on a public safety warning list',
      technicalName: `Threat feed match (${result.security.threatIntel.sources.join(', ')})`,
      description:
        'A public malware or phishing list currently flags an address linked to this domain.',
      impact:
        'Browsers, antivirus tools, and email filters may warn people away or block links to your site.',
      whyItMatters:
        'Safety listings can sharply drop traffic and prevent customers from trusting your website.',
      fix: 'Review the matched entry in technical details, scan your website and admin accounts for unauthorized changes, remove anything suspicious, and request a review from the listing source.',
      verifyStep: 'Public lists refresh every 12 hours; run this check again after the feed removes your domain.',
      technicalDetails:
        result.security.threatIntel.matches?.map(
          (m) => `${m.feed} (${m.matchType}): ${m.matchedIndicator}`
        ) ?? [`Sources: ${result.security.threatIntel.sources.join(', ')}`],
      tab: 'security',
    });
  } else if (result.security.threatIntel.status === 'PASS') {
    items.push({
      id: 'security-threat-pass',
      category: 'Website health',
      reportGroup: 'website',
      severity: 'PASS',
      actionNeeded: 'No action needed',
      title: 'No public malware or phishing warnings found',
      technicalName: 'Threat feed check (URLhaus / OpenPhish)',
      description:
        'Your domain was not listed in the public safety feeds we checked.',
      impact: 'No active warning from these public blocklists.',
      fix: 'No action needed.',
      verifyStep: 'Everything looks good here.',
      technicalDetails: [
        `Feeds: ${result.security.threatIntel.feedsChecked?.join(', ') || 'URLhaus, OpenPhish'}`,
        ...(result.security.threatIntel.feedLastUpdated
          ? [`Feed refreshed: ${result.security.threatIntel.feedLastUpdated.slice(0, 16)}Z`]
          : []),
      ],
      tab: 'security',
    });
  }

  if (mailRep && mailRep.hits.length > 0) {
    const isCritical = mailRep.status === 'FAIL';
    const isShared = Boolean(mailRep.sharedMailProvider);
    items.push({
      id: 'mail-reputation-hit',
      category: 'Email health',
      reportGroup: 'email',
      severity: isCritical ? 'FAIL' : 'WARN',
      actionNeeded: isCritical ? 'Action needed' : 'Recommended',
      title: isShared
        ? `A shared ${mailRep.sharedMailProvider} mail server IP appears on a spam list`
        : 'Your email server IP appears on a spam blocklist',
      technicalName: `Mail IP DNSBL hit (${mailRep.hits.map((h) => h.list).join(', ')})`,
      description: isShared
        ? `This affects a shared ${mailRep.sharedMailProvider} mail server, not your website. Another customer on the same pool may have caused it.`
        : 'A public email blocklist flagged an IP address used by your mail server. This affects email only, not your website.',
      impact:
        'Some strict email receivers may delay or filter messages coming from a listed mail server IP.',
      fix: isShared
        ? `Check if any emails are bouncing; if so, contact ${mailRep.sharedMailProvider} support.`
        : 'Check your outbound mail server logs for spam activity, secure any compromised mailboxes, and follow the blocklist provider’s free delisting process.',
      verifyStep: 'After delisting completes, click "Run check again" to confirm the IP is clear.',
      technicalDetails: mailRep.hits.map(
        (h) => `${h.ip} -> ${h.providerLabel ?? h.list} (${h.code}): ${h.codeMeaning ?? 'listed'}`
      ),
      tab: 'security',
    });
  }

  // CAA Warnings
  if (result.security.caa.status === 'WARN') {
    const firstCa = result.security.caa.issuingCas?.[0];
    const missingWild = Boolean(result.security.caa.missingIssuewildWarning);
    items.push({
      id: 'caa-warn',
      category: 'DNS health',
      reportGroup: 'dns',
      severity: 'WARN',
      actionNeeded: 'Recommended',
      title: missingWild
        ? 'Your certificate issuer rule does not cover wildcard certificates explicitly'
        : 'Your certificate issuer rule (CAA) has a formatting warning',
      technicalName: missingWild ? 'CAA issue set without issuewild (RFC 8659)' : 'CAA record syntax warning',
      description: missingWild
        ? 'Adding an explicit wildcard rule helps avoid surprises when renewing wildcard SSL certificates.'
        : 'An incorrectly formatted CAA record may be ignored or block SSL renewals.',
      impact: 'Could affect future automatic SSL certificate renewals.',
      fix:
        missingWild && firstCa
          ? `Add a CAA record authorizing "${firstCa}" for wildcard certificates (or ";" to block wildcards).`
          : 'Review and fix the CAA record formatting in your DNS settings.',
      verifyStep: 'Wait 5–15 minutes after saving your CAA record, then run this check again.',
      ...(missingWild && firstCa
        ? {
            fixRecord: {
              type: 'CAA',
              host: '@',
              value: `0 issuewild "${firstCa}"`,
              note: 'Use your wildcard SSL provider, or use 0 issuewild ";" to block wildcard certs.',
            },
          }
        : {}),
      technicalDetails: [
        ...(result.security.caa.records.length > 0
          ? [`CAA records: ${result.security.caa.records.join(' | ')}`]
          : []),
      ],
      tab: 'security',
    });
  }

  // Optional Hardening
  const optionalNotConfigured: string[] = [];
  if (result.security.hsts.status === 'NOT_CONFIGURED') optionalNotConfigured.push('HSTS');
  if (result.security.httpHeaders?.missing.length) {
    optionalNotConfigured.push(...result.security.httpHeaders.missing);
  }
  if (result.security.httpHeaders?.optionalMissing?.length) {
    optionalNotConfigured.push(...result.security.httpHeaders.optionalMissing);
  }
  if (result.security.dnssec.validationState === 'unsigned') optionalNotConfigured.push('DNSSEC');
  if (result.security.caa.status === 'NOT_CONFIGURED') optionalNotConfigured.push('CAA');
  if (result.emailAuth.mtaSts?.status === 'NOT_CONFIGURED') optionalNotConfigured.push('MTA-STS');
  if (result.emailAuth.tlsRpt?.status === 'NOT_CONFIGURED') optionalNotConfigured.push('TLS-RPT');

  if (optionalNotConfigured.length > 0) {
    items.push({
      id: 'optional-hardening',
      category: 'Optional extras',
      reportGroup: 'dns',
      severity: 'NOT_CONFIGURED',
      actionNeeded: 'Optional',
      title: `${optionalNotConfigured.length} optional extra security setting${optionalNotConfigured.length === 1 ? '' : 's'} not turned on`,
      technicalName: `Unconfigured optional controls: ${optionalNotConfigured.join(', ')}`,
      description:
        'Many healthy websites skip these. Not having them does not mean your website is broken.',
      impact: 'Turning selected items on can add extra layers of protection over time.',
      fix: `Optional: ask your developer whether enabling ${optionalNotConfigured.join(', ')} makes sense for your setup.`,
      verifyStep: 'Only needed if you decide to turn any of these optional controls on.',
      technicalDetails: [`Not configured: ${optionalNotConfigured.join(', ')}`],
      tab: 'security',
    });
  }

  // 7. Domain Registration Expiry
  const expiryStatus = result.rdap.expiryStatus ?? result.rdap.status;
  if (expiryStatus === 'FAIL') {
    items.push({
      id: 'rdap-expired',
      category: 'Domain registration',
      reportGroup: 'registration',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: 'Your domain registration has expired',
      technicalName: 'Domain registration expired (RDAP/WHOIS)',
      description: result.rdap.expiresAt
        ? `Public registry records show this domain expired on ${result.rdap.expiresAt.slice(0, 10)}.`
        : 'Public registry records show this domain is past its expiration date.',
      impact: 'Your website and email can go offline completely and you risk losing the domain.',
      whyItMatters:
        'Expired domains eventually become unavailable or can be registered by someone else.',
      fix: `Sign in to your domain registrar${result.rdap.registrar ? ` (${result.rdap.registrar})` : ''} and renew the domain immediately.`,
      verifyStep: 'After renewing, click "Run check again" to confirm a future expiration date.',
      technicalDetails: [
        ...(result.rdap.expiresAt ? [`Expired: ${result.rdap.expiresAt.slice(0, 10)}`] : []),
        ...(result.rdap.registrar ? [`Registrar: ${result.rdap.registrar}`] : []),
      ],
      tab: 'rdap',
    });
  } else if (expiryStatus === 'WARN') {
    items.push({
      id: 'rdap-expiring',
      category: 'Domain registration',
      reportGroup: 'registration',
      severity: 'WARN',
      actionNeeded: 'Recommended',
      title:
        result.rdap.daysUntilExpiry !== null
          ? `Your domain registration expires in ${formatDaysReadable(result.rdap.daysUntilExpiry)}`
          : 'Your domain registration expires soon',
      technicalName: 'Domain renewal approaching (RDAP/WHOIS)',
      description: result.rdap.expiresAt
        ? `Scheduled expiration date is ${result.rdap.expiresAt.slice(0, 10)}. We cannot see whether auto-renew billing is turned on.`
        : 'Your renewal date is coming up soon.',
      impact: 'If renewal fails, both your website and email will stop working.',
      fix: `Sign in to your domain registrar${result.rdap.registrar ? ` (${result.rdap.registrar})` : ''} to confirm auto-renew is on and your payment card is current.`,
      verifyStep: 'After renewing, run this check again to verify the updated expiration date.',
      technicalDetails: [
        ...(result.rdap.expiresAt ? [`Expires: ${result.rdap.expiresAt.slice(0, 10)} (${result.rdap.daysUntilExpiry}d)`] : []),
        ...(result.rdap.registrar ? [`Registrar: ${result.rdap.registrar}`] : []),
      ],
      tab: 'rdap',
    });
  } else if (expiryStatus === 'UNAVAILABLE') {
    items.push({
      id: 'rdap-unavailable',
      category: 'Domain registration',
      reportGroup: 'registration',
      severity: 'UNAVAILABLE',
      actionNeeded: 'Optional',
      title: 'Your domain registry hides the expiration date',
      technicalName: `RDAP/WHOIS expiry unavailable (source: ${result.rdap.source})`,
      description:
        'Public registry records did not return an expiration date for this domain, so we could not check it automatically.',
      impact: 'We cannot warn you automatically before renewal.',
      fix: 'Check your renewal date and auto-renew setting directly inside your domain registrar account.',
      verifyStep: 'Verify your renewal date inside your registrar dashboard.',
      technicalDetails: [
        `Source: ${result.rdap.source}`,
        ...(result.rdap.registrar ? [`Registrar: ${result.rdap.registrar}`] : ['Registrar: unavailable']),
      ],
      tab: 'rdap',
    });
  } else if (expiryStatus === 'PASS') {
    items.push({
      id: 'rdap-pass',
      category: 'Domain registration',
      reportGroup: 'registration',
      severity: 'PASS',
      actionNeeded: 'No action needed',
      title:
        result.rdap.daysUntilExpiry !== null
          ? `Your domain is registered for ${formatDaysReadable(result.rdap.daysUntilExpiry)} more`
          : 'Your domain registration is active',
      technicalName: 'Domain registration active (RDAP/WHOIS)',
      description: result.rdap.expiresAt
        ? `Expires on ${result.rdap.expiresAt.slice(0, 10)}. Keep auto-renew enabled at your registrar.`
        : 'Public registry records show this domain is active.',
      impact: 'No immediate renewal risk.',
      fix: 'No action needed.',
      verifyStep: 'Everything looks good here.',
      technicalDetails: [
        ...(result.rdap.registrar ? [`Registrar: ${result.rdap.registrar}`] : []),
        ...(result.rdap.expiresAt ? [`Expires: ${result.rdap.expiresAt.slice(0, 10)}`] : []),
      ],
      tab: 'rdap',
    });
  }

  const criticalItems = items.filter((i) => i.severity === 'FAIL');
  const warningItems = items.filter((i) => i.severity === 'WARN');
  const optionalItems = items.filter((i) => i.severity === 'INFO' || i.severity === 'NOT_CONFIGURED');
  const notTestedItems = items.filter((i) => i.severity === 'NOT_TESTED');
  const passedItems = items.filter((i) => i.severity === 'PASS');
  const unavailableItems = items.filter((i) => i.severity === 'UNAVAILABLE');

  const incompleteCount = unavailableItems.length + notTestedItems.length;
  const hasIncompleteChecks =
    incompleteCount > 0 || Boolean(result.scoring?.inconclusive);
  const scoringCategories = result.scoring ? Object.values(result.scoring.categories) : [];
  const failCategories = scoringCategories.filter((c) => c.status === 'FAIL');
  const warnCategories = scoringCategories.filter((c) => c.status === 'WARN');

  let overallVerdict = 'No major problems found.';
  let nextStepSummary = 'Everything we checked is working normally. You can run this check again anytime after making changes.';

  if (result.overallStatus === 'UNAVAILABLE') {
    overallVerdict = 'We could not complete the check for this domain.';
    nextStepSummary = 'Most checks did not return reliable answers. Double-check the domain spelling and try again in a moment.';
  } else if (criticalItems.length === 1) {
    overallVerdict = 'Your domain has a configuration problem.';
    nextStepSummary = `Start with: "${criticalItems[0]!.title}." Follow the fix step below, then run the check again.`;
  } else if (criticalItems.length > 1) {
    overallVerdict = `We found ${criticalItems.length} critical problems to fix.`;
    nextStepSummary = `Most important first: "${criticalItems[0]!.title}." Fix each critical item below, starting from the top.`;
  } else if (failCategories.length > 0 || result.overallStatus === 'FAIL') {
    overallVerdict = 'Your domain has a configuration problem.';
    nextStepSummary = 'Review the issues requiring attention below for exact next steps.';
  } else if (warningItems.length === 1) {
    overallVerdict = 'We found 1 thing worth fixing.';
    nextStepSummary = `Your main setup works, but review: "${warningItems[0]!.title}."`;
  } else if (warningItems.length > 1) {
    overallVerdict = `We found ${warningItems.length} things to fix.`;
    nextStepSummary = `No critical outages were found. Start with: "${warningItems[0]!.title}."`;
  } else if (warnCategories.length > 0 || result.overallStatus === 'WARN') {
    overallVerdict = 'No critical problems, with minor warnings to review.';
    nextStepSummary = 'Check the section below for recommended improvements.';
  } else if (hasIncompleteChecks) {
    overallVerdict = 'No problems found in completed checks, though some checks were not performed.';
    nextStepSummary = `${incompleteCount} check${incompleteCount === 1 ? ' was' : 's were'} incomplete or not tested, so we cannot call this domain fully verified yet.`;
  }

  return {
    headline: overallVerdict,
    summary: nextStepSummary,
    overallVerdict,
    nextStepSummary,
    hasIncompleteChecks,
    incompleteCount,
    scopeNote: HONEST_SCOPE_NOTE,
    criticalItems,
    warningItems,
    optionalItems,
    notTestedItems,
    passedItems,
    unavailableItems,
    criticalCount: criticalItems.length,
    warningCount: warningItems.length,
    optionalCount: optionalItems.length,
    notTestedCount: notTestedItems.length,
    passedCount: passedItems.length,
    unavailableCount: unavailableItems.length,
  };
}

function summarizeGroupStatus(checks: readonly ReportCheckRow[]): CheckStatus {
  if (checks.some((c) => c.status === 'FAIL')) return 'FAIL';
  if (checks.some((c) => c.status === 'WARN')) return 'WARN';
  if (checks.some((c) => c.status === 'UNAVAILABLE')) return 'UNAVAILABLE';
  if (checks.every((c) => c.status === 'NOT_TESTED' || c.status === 'NOT_CONFIGURED' || c.status === 'INFO')) {
    return 'INFO';
  }
  return 'PASS';
}

function sortBySeverity(rows: ReportCheckRow[]): ReportCheckRow[] {
  return [...rows].sort((a, b) => statusSeverityOrder(a.status) - statusSeverityOrder(b.status));
}

function findActionId(plan: DomainActionPlan, candidates: string[]): string | undefined {
  const actionable = [...plan.criticalItems, ...plan.warningItems];
  return actionable.find((i) => candidates.includes(i.id))?.id;
}

/**
 * Builds the exact 4 grouped diagnostic sections used in Sections 3-6 of the report
 * plus the severity-sorted flat list used in Section 7 ("All diagnostic checks").
 */
export function buildReportHealthGroups(
  result: DomainDiagnosticResult,
  plan: DomainActionPlan
): ReportHealthSummary {
  const mailRep = result.security.mailReputation ?? result.security.dnsbl;
  const rc = result.redirect.redirectConfig;
  const avail = result.redirect.siteAvailability;
  const expiryStatus = result.rdap.expiryStatus ?? result.rdap.status;

  // 3. Website health
  const websiteChecks = sortBySeverity([
    {
      id: 'chk-ssl',
      group: 'website',
      groupLabel: 'Website health',
      plainTitle:
        result.ssl.status === 'PASS'
          ? "Your website's security certificate is valid"
          : result.ssl.status === 'WARN'
            ? "Your website's security certificate needs renewal soon"
            : result.ssl.status === 'FAIL'
              ? result.ssl.errorCode === 'CERT_HAS_EXPIRED'
                ? "Your website's security certificate has expired"
                : "We could not verify your website's security certificate"
              : "We could not test your website's security certificate",
      technicalName: `SSL/TLS check on port 443${result.ssl.errorCode ? ` (${result.ssl.errorCode})` : ''}`,
      status: result.ssl.status,
      summary:
        result.ssl.daysRemaining !== null
          ? result.ssl.daysRemaining <= 0
            ? `Expired on ${result.ssl.validTo?.slice(0, 10) ?? 'unknown date'}.`
            : `${formatDaysReadable(result.ssl.daysRemaining)} left until renewal.`
          : result.ssl.notes[0] ?? 'TLS handshake did not complete.',
      keyValue:
        result.ssl.daysRemaining !== null
          ? `${result.ssl.protocol ?? 'TLS'} · ${Math.max(0, result.ssl.daysRemaining)}d left`
          : result.ssl.errorCode ?? 'Unavailable',
      evidence: [
        ...(result.ssl.issuer ? [`Issuer: ${result.ssl.issuer}`] : []),
        ...(result.ssl.validTo ? [`Valid until: ${result.ssl.validTo.slice(0, 10)}`] : []),
        ...(result.ssl.protocol ? [`Protocol: ${result.ssl.protocol}`] : []),
        ...(result.ssl.cipherName ? [`Cipher: ${result.ssl.cipherName}`] : []),
        ...(result.ssl.errorCode ? [`Error code: ${result.ssl.errorCode}`] : []),
      ],
      actionItemId: findActionId(plan, ['ssl-expired', 'ssl-mismatch', 'ssl-deprecated-tls', 'ssl-chain', 'ssl-warn']),
      tab: 'ssl',
    },
    {
      id: 'chk-redirect',
      group: 'website',
      groupLabel: 'Website health',
      plainTitle:
        (rc?.status ?? result.redirect.status) === 'PASS'
          ? 'Visitors are sent automatically to the secure HTTPS site'
          : result.redirect.loopDetected
            ? 'Your website is stuck in a redirect loop'
            : result.redirect.httpsDowngrade
              ? 'Your website sends visitors back to insecure HTTP'
              : !result.redirect.upgradesToHttps
                ? 'Plain HTTP does not automatically switch to HTTPS'
                : 'Your website redirects need a look',
      technicalName: 'HTTP -> HTTPS redirect chain check',
      status: rc?.status ?? result.redirect.status,
      summary: result.redirect.loopDetected
        ? 'Too many circular redirects stop pages from loading.'
        : result.redirect.hopCount === 0
          ? 'Responded directly without redirecting.'
          : `${result.redirect.hopCount} redirect step${result.redirect.hopCount === 1 ? '' : 's'} to final address.`,
      keyValue: result.redirect.loopDetected
        ? 'Loop detected'
        : `${result.redirect.hopCount} hop${result.redirect.hopCount === 1 ? '' : 's'}`,
      evidence: result.redirect.hops.map(
        (h, i) => `Hop ${i + 1}: HTTP ${h.statusCode} ${h.url}${h.location ? ` -> ${h.location}` : ''}`
      ),
      actionItemId: findActionId(plan, ['redirect-config-fail', 'redirect-config-warn']),
      tab: 'redirect',
    },
    {
      id: 'chk-availability',
      group: 'website',
      groupLabel: 'Website health',
      plainTitle:
        (avail?.status ?? 'UNAVAILABLE') === 'PASS'
          ? 'Your homepage responded normally'
          : avail?.finalStatusCode === 403
            ? 'A firewall blocked our automated visit (HTTP 403)'
            : avail?.status === 'FAIL'
              ? `Your homepage returned an error (HTTP ${avail.finalStatusCode ?? '5xx'})`
              : avail?.status === 'WARN'
                ? `Your homepage returned HTTP ${avail.finalStatusCode ?? '4xx'}`
                : 'Homepage response could not be confirmed',
      technicalName: `HTTP site availability (${avail?.finalStatusCode ?? 'no status'})`,
      status: avail?.status ?? 'UNAVAILABLE',
      summary:
        avail?.finalUrl
          ? `Final destination: ${avail.finalUrl}`
          : 'No final HTTP response received.',
      keyValue: avail?.finalStatusCode ? `HTTP ${avail.finalStatusCode}` : 'Incomplete',
      evidence: [
        ...(avail?.finalUrl ? [`Final URL: ${avail.finalUrl}`] : []),
        ...(avail?.notes ?? []),
      ],
      actionItemId: findActionId(plan, ['site-avail-fail', 'site-avail-warn']),
      tab: 'redirect',
    },
    {
      id: 'chk-threat-intel',
      group: 'website',
      groupLabel: 'Website health',
      plainTitle: result.security.threatIntel.listed
        ? 'Your domain appears on a public safety warning list'
        : result.security.threatIntel.status === 'PASS'
          ? 'No public malware or phishing warnings found'
          : 'Public safety list check could not be completed',
      technicalName: 'URLhaus / OpenPhish threat intelligence check',
      status: result.security.threatIntel.status,
      summary: result.security.threatIntel.listed
        ? 'One or more public threat feeds reported this domain.'
        : result.security.threatIntel.note ?? 'Checked against public threat feeds.',
      keyValue: result.security.threatIntel.listed ? 'Listed' : result.security.threatIntel.status === 'PASS' ? 'Clear' : 'Incomplete',
      evidence: [
        `Feeds checked: ${result.security.threatIntel.feedsChecked?.join(', ') || 'URLhaus, OpenPhish'}`,
        ...(result.security.threatIntel.feedLastUpdated
          ? [`Last refreshed: ${result.security.threatIntel.feedLastUpdated.slice(0, 16)}Z`]
          : []),
      ],
      actionItemId: findActionId(plan, ['security-threat']),
      tab: 'security',
    },
    {
      id: 'chk-sec-headers',
      group: 'website',
      groupLabel: 'Website health',
      plainTitle:
        result.security.hsts.status === 'PASS' && (result.security.httpHeaders?.missing.length ?? 0) === 0
          ? 'Optional browser security headers are set'
          : 'Some optional browser security headers are not turned on',
      technicalName: 'HTTP security headers (HSTS, CSP, X-Frame-Options, XCTO)',
      status:
        result.security.hsts.status === 'PASS' && (result.security.httpHeaders?.status ?? 'PASS') === 'PASS'
          ? 'PASS'
          : 'NOT_CONFIGURED',
      summary:
        result.security.hsts.present
          ? 'HSTS is enabled. Extra headers add optional defense-in-depth.'
          : 'These are optional hardening headers — skipping them does not break your site.',
      keyValue: result.security.hsts.present ? 'HSTS on' : 'Optional',
      evidence: [
        `HSTS: ${result.security.hsts.header ?? 'Not set'}`,
        ...(result.security.httpHeaders
          ? [
              `CSP: ${result.security.httpHeaders.csp.present ? 'Present' : 'Not set'}`,
              `X-Frame-Options: ${result.security.httpHeaders.xFrameOptions.value ?? (result.security.httpHeaders.xFrameOptions.satisfiedByCsp ? 'Covered by CSP' : 'Not set')}`,
              `X-Content-Type-Options: ${result.security.httpHeaders.xContentTypeOptions.value ?? 'Not set'}`,
            ]
          : []),
      ],
      tab: 'security',
    },
  ]);

  // 4. Email health
  const emailChecks = sortBySeverity([
    {
      id: 'chk-mx',
      group: 'email',
      groupLabel: 'Email health',
      plainTitle:
        result.dns.mxReadiness?.isNullMx
          ? 'This domain is set not to receive email'
          : result.dns.mxReadiness?.status === 'PASS'
            ? 'Your email server records are working'
            : result.dns.mxReadiness?.status === 'FAIL'
              ? 'Your email server address could not be reached'
              : result.dns.mxReadiness?.status === 'WARN'
                ? 'One of your backup email servers could not be reached'
                : result.dns.mx.length === 0
                  ? 'No email server records found'
                  : 'Your email server records could not be checked',
      technicalName: 'MX record lookup and host resolution',
      status: result.dns.mxReadiness?.isNullMx
        ? 'INFO'
        : result.dns.mxReadiness?.status ?? (result.dns.mx.length > 0 ? 'PASS' : 'NOT_CONFIGURED'),
      summary: result.dns.mailProvider
        ? `Email hosted with ${result.dns.mailProvider}.`
        : result.dns.mx.length > 0
          ? `${result.dns.mx.length} custom mail server record${result.dns.mx.length === 1 ? '' : 's'} found.`
          : 'No incoming mail servers configured.',
      keyValue: result.dns.mailProvider ?? (result.dns.mx.length > 0 ? `${result.dns.mx.length} MX` : 'None'),
      evidence: result.dns.mx.length > 0
        ? result.dns.mx.map((m) => `[${m.priority}] ${m.exchange || '(Null MX)'}${m.resolvedIps?.length ? ` -> ${m.resolvedIps[0]}` : ''}`)
        : ['No MX records returned.'],
      actionItemId: findActionId(plan, ['dns-mx-unresolvable', 'dns-mx-partial']),
      tab: 'dns',
    },
    {
      id: 'chk-spf',
      group: 'email',
      groupLabel: 'Email health',
      plainTitle:
        result.emailAuth.spf.status === 'PASS'
          ? 'Your approved email sender list is working'
          : result.emailAuth.spf.status === 'FAIL'
            ? 'Your email sending settings have a problem'
            : result.emailAuth.spf.status === 'WARN'
              ? 'Your email sending settings are close to the limit'
              : result.emailAuth.spf.status === 'NOT_CONFIGURED'
                ? 'Email sending rules are not set up'
                : 'Email sending rules could not be checked',
      technicalName: 'SPF record validation (RFC 7208)',
      status: result.emailAuth.spf.status,
      summary: result.emailAuth.spf.record
        ? `Uses ${result.emailAuth.spf.lookupCount} of ${result.emailAuth.spf.maxLookups} allowed DNS lookups.`
        : 'No v=spf1 sender list found.',
      keyValue: result.emailAuth.spf.record
        ? `${result.emailAuth.spf.lookupCount}/${result.emailAuth.spf.maxLookups} lookups`
        : 'Not set',
      evidence: [
        ...(result.emailAuth.spf.record ? [`Record: ${result.emailAuth.spf.record}`] : ['No v=spf1 TXT record found']),
        ...result.emailAuth.spf.notes,
      ],
      actionItemId: findActionId(plan, ['spf-fail', 'spf-warn']),
      tab: 'email',
    },
    {
      id: 'chk-dmarc',
      group: 'email',
      groupLabel: 'Email health',
      plainTitle:
        result.emailAuth.dmarc.status === 'PASS'
          ? 'Your anti-spoofing email policy is active'
          : result.emailAuth.dmarc.policy === 'missing'
            ? 'Your domain has no protection against spoofed emails'
            : result.emailAuth.dmarc.status === 'FAIL'
              ? 'Your anti-spoofing email rule has a formatting error'
              : result.emailAuth.dmarc.status === 'WARN'
                ? 'Your anti-spoofing rule is not fully blocking fake emails yet'
                : 'Anti-spoofing email policy could not be checked',
      technicalName: `DMARC policy check (_dmarc.${result.domain})`,
      status: result.emailAuth.dmarc.status,
      summary:
        result.emailAuth.dmarc.policy === 'missing'
          ? 'No _dmarc record found.'
          : result.emailAuth.dmarc.policy === 'none'
            ? 'Currently monitoring only (p=none).'
            : `Policy set to p=${result.emailAuth.dmarc.policy}.`,
      keyValue:
        result.emailAuth.dmarc.policy === 'missing'
          ? 'Missing'
          : `p=${result.emailAuth.dmarc.policy}`,
      evidence: [
        ...(result.emailAuth.dmarc.record ? [`Record: ${result.emailAuth.dmarc.record}`] : ['No v=DMARC1 TXT record found']),
        ...result.emailAuth.dmarc.notes,
      ],
      actionItemId: findActionId(plan, ['dmarc-missing', 'dmarc-fail', 'dmarc-warn']),
      tab: 'email',
    },
    {
      id: 'chk-dkim',
      group: 'email',
      groupLabel: 'Email health',
      plainTitle:
        result.emailAuth.dkim.status === 'PASS'
          ? 'Your email signing key is valid'
          : result.emailAuth.dkim.status === 'NOT_TESTED'
            ? 'Email signing (DKIM) was not checked'
            : result.emailAuth.dkim.status === 'FAIL' || result.emailAuth.dkim.status === 'WARN'
              ? 'Your email signing key needs attention'
              : 'Email signing (DKIM) check unavailable',
      technicalName: `DKIM selector verification${result.emailAuth.dkim.selector ? ` (${result.emailAuth.dkim.selector})` : ''}`,
      status: result.emailAuth.dkim.status,
      summary:
        result.emailAuth.dkim.status === 'NOT_TESTED'
          ? 'Add your provider selector under Advanced options to check DKIM.'
          : result.emailAuth.dkim.note,
      keyValue: result.emailAuth.dkim.keyBits
        ? `${result.emailAuth.dkim.keyBits}-bit`
        : result.emailAuth.dkim.status === 'NOT_TESTED'
          ? 'Needs selector'
          : result.emailAuth.dkim.status,
      evidence: [
        result.emailAuth.dkim.note,
        ...(result.emailAuth.dkim.queryDomain ? [`Host: ${result.emailAuth.dkim.queryDomain}`] : []),
      ],
      actionItemId: findActionId(plan, ['dkim-issue']),
      tab: 'email',
    },
    {
      id: 'chk-mail-rep',
      group: 'email',
      groupLabel: 'Email health',
      plainTitle:
        mailRep && mailRep.hits.length > 0
          ? 'Your email server IP appears on a spam blocklist'
          : mailRep?.status === 'PASS'
            ? 'Your email server IP is clear on checked spam lists'
            : 'Email server reputation check skipped or incomplete',
      technicalName: 'MX IP DNSBL reputation check',
      status: mailRep?.status ?? 'UNAVAILABLE',
      summary: mailRep?.note ?? 'No mail server IPs were checked.',
      keyValue: mailRep
        ? mailRep.hits.length > 0
          ? `${mailRep.hits.length} listed`
          : mailRep.status === 'PASS'
            ? 'Clear'
            : 'Skipped'
        : 'Incomplete',
      evidence: [
        ...(mailRep?.checkedIps.length ? [`Checked MX IPs: ${mailRep.checkedIps.join(', ')}`] : []),
        ...(mailRep?.hits.map((h) => `${h.ip} listed on ${h.list} (${h.code})`) ?? []),
      ],
      actionItemId: findActionId(plan, ['mail-reputation-hit']),
      tab: 'security',
    },
    ...(result.emailAuth.mtaSts &&
    (result.emailAuth.mtaSts.status === 'FAIL' ||
      result.emailAuth.mtaSts.status === 'WARN' ||
      result.emailAuth.mtaSts.status === 'PASS')
      ? [
          {
            id: 'chk-mta-sts',
            group: 'email' as const,
            groupLabel: 'Email health',
            plainTitle:
              result.emailAuth.mtaSts.status === 'FAIL'
                ? 'Your encrypted mail policy setup is incomplete'
                : result.emailAuth.mtaSts.status === 'PASS'
                  ? 'Your encrypted mail delivery policy is active'
                  : 'Your encrypted mail policy needs a review',
            technicalName: 'MTA-STS DNS & HTTPS policy (RFC 8461)',
            status: result.emailAuth.mtaSts.status,
            summary:
              result.emailAuth.mtaSts.notes[0] ??
              (result.emailAuth.mtaSts.policyPresent
                ? `Policy mode: ${result.emailAuth.mtaSts.mode ?? 'unknown'}.`
                : 'DNS record found without a matching HTTPS policy file.'),
            keyValue: result.emailAuth.mtaSts.mode ?? (result.emailAuth.mtaSts.policyPresent ? 'Active' : 'Incomplete'),
            evidence: [
              `DNS TXT: ${result.emailAuth.mtaSts.record ?? 'None'}`,
              `HTTPS policy: ${result.emailAuth.mtaSts.policyPresent ? `mode=${result.emailAuth.mtaSts.mode}` : 'Missing or unreachable'}`,
            ],
            actionItemId: findActionId(plan, ['mta-sts-fail']),
            tab: 'email' as const,
          },
        ]
      : []),
  ]);

  // 5. DNS health
  const dnsChecks = sortBySeverity([
    {
      id: 'chk-dns-resolve',
      group: 'dns',
      groupLabel: 'DNS health',
      plainTitle:
        result.dns.danglingCname?.detected
          ? 'Your domain points to an old address that no longer exists'
          : (result.dns.domainAvailability ?? result.dns.status) === 'FAIL'
            ? 'Your domain could not be found online'
            : (result.dns.domainAvailability ?? result.dns.status) === 'UNAVAILABLE'
              ? "We could not reach your domain's DNS servers in time"
              : result.dns.a.length === 0 && result.dns.aaaa.length === 0 && !result.dns.cname?.length
                ? 'Your domain does not point to a web server'
                : 'Your domain points to a working web address',
      technicalName: 'DNS A / AAAA / CNAME resolution',
      status: result.dns.danglingCname?.detected
        ? 'FAIL'
        : result.dns.domainAvailability === 'FAIL' || result.dns.domainAvailability === 'UNAVAILABLE'
          ? result.dns.domainAvailability
          : result.dns.a.length === 0 && result.dns.aaaa.length === 0 && !result.dns.cname?.length
            ? 'WARN'
            : 'PASS',
      summary:
        result.dns.a.length > 0 || result.dns.aaaa.length > 0
          ? `Found ${result.dns.a.length} IPv4 and ${result.dns.aaaa.length} IPv6 address${result.dns.aaaa.length === 1 ? '' : 'es'}.`
          : result.dns.cname?.length
            ? `Points to alias ${result.dns.cname[0]}.`
            : 'No web server IP record returned.',
      keyValue: result.dns.a[0] ?? result.dns.aaaa[0] ?? result.dns.cname?.[0] ?? 'None',
      evidence: [
        `A (IPv4): ${result.dns.a.join(', ') || 'None'}`,
        `AAAA (IPv6): ${result.dns.aaaa.join(', ') || 'None'}`,
        ...(result.dns.cname?.length ? [`CNAME: ${result.dns.cname.join(', ')}`] : []),
      ],
      actionItemId: findActionId(plan, ['dns-missing', 'dns-no-web-ip', 'dns-dangling-cname']),
      tab: 'dns',
    },
    {
      id: 'chk-ns',
      group: 'dns',
      groupLabel: 'DNS health',
      plainTitle:
        result.dns.ns.length >= 2
          ? 'Your domain uses backup nameservers'
          : result.dns.ns.length === 1
            ? 'Your domain only uses one nameserver (no backup)'
            : 'No nameserver records found directly on this hostname',
      technicalName: 'Authoritative NS redundancy (RFC 2182)',
      status:
        result.dns.ns.length >= 2
          ? 'PASS'
          : result.dns.ns.length === 1
            ? 'WARN'
            : 'INFO',
      summary:
        result.dns.ns.length > 0
          ? `${result.dns.ns.length} active nameserver${result.dns.ns.length === 1 ? '' : 's'} returned.`
          : 'Subdomains typically inherit nameservers from their parent domain.',
      keyValue: `${result.dns.ns.length} NS`,
      evidence: result.dns.ns.length > 0 ? result.dns.ns : ['No direct NS records on this hostname'],
      actionItemId: findActionId(plan, ['dns-single-ns']),
      tab: 'dns',
    },
    {
      id: 'chk-ptr',
      group: 'dns',
      groupLabel: 'DNS health',
      plainTitle: result.dns.ptr.some((p) => p.fcrdnsValid === false)
        ? "Your server's reverse DNS name does not match its IP address"
        : result.dns.ptr.some((p) => p.status === 'PASS')
          ? 'Your server reverse DNS records resolve cleanly'
          : 'No reverse DNS record set (optional for websites)',
      technicalName: 'Reverse DNS (PTR) & FCrDNS check',
      status: result.dns.ptr.some((p) => p.fcrdnsValid === false)
        ? 'WARN'
        : result.dns.ptr.some((p) => p.status === 'PASS')
          ? 'PASS'
          : 'NOT_CONFIGURED',
      summary: result.dns.ptr.some((p) => p.fcrdnsValid === false)
        ? 'PTR hostname does not point back to the server IP.'
        : result.dns.ptr.length > 0
          ? `${result.dns.ptr.filter((p) => p.hostnames.length > 0).length} of ${result.dns.ptr.length} IP addresses returned a PTR name.`
          : 'No server IPs available for reverse lookup.',
      keyValue:
        result.dns.ptr.length > 0
          ? `${result.dns.ptr.filter((p) => p.hostnames.length > 0).length}/${result.dns.ptr.length} PTR`
          : 'None',
      evidence: result.dns.ptr.map(
        (p) => `${p.ip} -> ${p.hostnames.join(', ') || p.error || 'no PTR'}${p.fcrdnsValid === true ? ' (FCrDNS valid)' : p.fcrdnsValid === false ? ' (FCrDNS mismatch)' : ''}`
      ),
      actionItemId: findActionId(plan, ['dns-fcrdns-mismatch']),
      tab: 'dns',
    },
    {
      id: 'chk-dnssec-caa',
      group: 'dns',
      groupLabel: 'DNS health',
      plainTitle:
        result.security.dnssec.validationState === 'signed_invalid'
          ? "Your domain's DNS security signature is broken"
          : result.security.caa.status === 'WARN'
            ? 'Your certificate issuer rule needs a review'
            : result.security.dnssec.hasDsRecord || result.security.caa.records.length > 0
              ? 'Extra DNS security protections are enabled'
              : 'Optional DNS security extras (DNSSEC / CAA) are not turned on',
      technicalName: 'DNSSEC validation & CAA policy (RFC 8659)',
      status:
        result.security.dnssec.validationState === 'signed_invalid'
          ? 'FAIL'
          : result.security.caa.status === 'WARN'
            ? 'WARN'
            : result.security.dnssec.hasDsRecord && result.security.caa.status === 'PASS'
              ? 'PASS'
              : result.security.dnssec.hasDsRecord || result.security.caa.records.length > 0
                ? 'PASS'
                : 'NOT_CONFIGURED',
      summary:
        result.security.dnssec.validationState === 'signed_invalid'
          ? 'DS and DNSKEY records do not match.'
          : `DNSSEC: ${result.security.dnssec.hasDsRecord ? 'enabled' : 'optional (off)'} · CAA: ${result.security.caa.records.length > 0 ? `${result.security.caa.records.length} rule(s)` : 'optional (off)'}.`,
      keyValue:
        result.security.dnssec.validationState === 'signed_invalid'
          ? 'Invalid'
          : result.security.dnssec.hasDsRecord
            ? 'Signed'
            : 'Optional',
      evidence: [
        `DNSSEC state: ${result.security.dnssec.validationState ?? 'unsigned'}`,
        ...(result.security.caa.records.length > 0
          ? result.security.caa.records.map((r) => `CAA: ${r}`)
          : ['CAA: none configured']),
      ],
      actionItemId: findActionId(plan, ['dnssec-invalid', 'caa-warn']),
      tab: 'security',
    },
  ]);

  // 6. Domain registration
  const registrationChecks = sortBySeverity([
    {
      id: 'chk-expiry',
      group: 'registration',
      groupLabel: 'Domain registration',
      plainTitle:
        expiryStatus === 'FAIL'
          ? 'Your domain registration has expired'
          : expiryStatus === 'WARN'
            ? 'Your domain registration expires soon'
            : expiryStatus === 'PASS'
              ? 'Your domain registration is active'
              : 'Your domain registry hides the expiration date',
      technicalName: `RDAP/WHOIS expiry check (source: ${result.rdap.source})`,
      status: expiryStatus,
      summary:
        result.rdap.daysUntilExpiry !== null
          ? result.rdap.daysUntilExpiry <= 0
            ? `Expired on ${result.rdap.expiresAt?.slice(0, 10) ?? 'recorded date'}.`
            : `Expires on ${result.rdap.expiresAt?.slice(0, 10) ?? 'recorded date'} (${formatDaysReadable(result.rdap.daysUntilExpiry)} left).`
          : 'Check your renewal date inside your domain registrar dashboard.',
      keyValue:
        result.rdap.daysUntilExpiry !== null
          ? result.rdap.daysUntilExpiry <= 0
            ? 'Expired'
            : `${formatDaysReadable(result.rdap.daysUntilExpiry)}`
          : 'Hidden',
      evidence: [
        `Source: ${result.rdap.source}`,
        `Expires: ${result.rdap.expiresAt ? result.rdap.expiresAt.slice(0, 10) : 'Unavailable'}`,
        `Registrar: ${result.rdap.registrar ?? 'Unavailable'}`,
      ],
      actionItemId: findActionId(plan, ['rdap-expired', 'rdap-expiring']),
      tab: 'rdap',
    },
    {
      id: 'chk-reg-meta',
      group: 'registration',
      groupLabel: 'Domain registration',
      plainTitle: result.rdap.registrar
        ? `Registered with ${result.rdap.registrar}`
        : 'Registrar details are private or unavailable',
      technicalName: 'Domain age, registrar & EPP lock codes',
      status: result.rdap.registrar || result.rdap.createdAt ? 'INFO' : 'UNAVAILABLE',
      summary: result.rdap.createdAt
        ? `First registered on ${result.rdap.createdAt.slice(0, 10)}${result.rdap.ageYears !== null ? ` (${result.rdap.ageYears} years old)` : ''}.`
        : 'Creation date was not shared by the public registry.',
      keyValue:
        result.rdap.ageYears !== null
          ? `${result.rdap.ageYears} yrs old`
          : result.rdap.registrar
            ? 'Active'
            : 'Hidden',
      evidence: [
        `Created: ${result.rdap.createdAt ? result.rdap.createdAt.slice(0, 10) : 'Unavailable'}`,
        `Updated: ${result.rdap.updatedAt ? result.rdap.updatedAt.slice(0, 10) : 'Unavailable'}`,
        ...(result.rdap.eppStatus.length > 0 ? [`EPP status: ${result.rdap.eppStatus.join(', ')}`] : []),
      ],
      tab: 'rdap',
    },
  ]);

  const makeGroup = (
    key: ReportGroupKey,
    title: string,
    description: string,
    checks: ReportCheckRow[]
  ): ReportHealthGroup => ({
    key,
    title,
    description,
    checks,
    criticalCount: checks.filter((c) => c.status === 'FAIL').length,
    warningCount: checks.filter((c) => c.status === 'WARN').length,
    incompleteCount: checks.filter((c) => c.status === 'UNAVAILABLE' || c.status === 'NOT_TESTED').length,
    passedCount: checks.filter((c) => c.status === 'PASS').length,
    overallStatus: summarizeGroupStatus(checks),
  });

  const groups: ReportHealthGroup[] = [
    makeGroup('website', 'Website health', 'Security certificate, redirects, homepage response, and public safety.', websiteChecks),
    makeGroup('email', 'Email health', 'Mail server routing, sender rules, anti-spoofing, and spam list reputation.', emailChecks),
    makeGroup('dns', 'DNS health', 'How visitors and servers find your domain across the internet.', dnsChecks),
    makeGroup('registration', 'Domain registration', 'Renewal date, registrar, and ownership lock status.', registrationChecks),
  ];

  const allChecksSorted = sortBySeverity(groups.flatMap((g) => g.checks));
  return { groups, allChecksSorted };
}

/**
 * Compares two real scan results for the same domain so users can immediately
 * verify whether their fixes resolved earlier issues.
 */
export function compareScanResults(
  previous: DomainDiagnosticResult,
  current: DomainDiagnosticResult
): ScanComparison {
  const prevPlan = buildDomainActionPlan(previous);
  const currPlan = buildDomainActionPlan(current);

  const prevIssues = [...prevPlan.criticalItems, ...prevPlan.warningItems];
  const currIssues = [...currPlan.criticalItems, ...currPlan.warningItems];

  const prevIds = new Set(prevIssues.map((i) => i.id));
  const currIds = new Set(currIssues.map((i) => i.id));

  const resolved = prevIssues.filter((i) => !currIds.has(i.id));
  const introduced = currIssues.filter((i) => !prevIds.has(i.id));
  const remainingCount = currIssues.filter((i) => prevIds.has(i.id)).length;

  const prevScore = previous.scoring ? previous.scoring.overallScore : previous.score;
  const currScore = current.scoring ? current.scoring.overallScore : current.score;
  const scoreDelta =
    prevScore !== null && currScore !== null ? currScore - prevScore : null;

  return {
    previousCheckedAt: previous.checkedAt,
    currentCheckedAt: current.checkedAt,
    resolved,
    introduced,
    remainingCount,
    scoreDelta,
    hasChanges: resolved.length > 0 || introduced.length > 0 || (scoreDelta !== null && scoreDelta !== 0),
  };
}

export function buildIssueDeveloperNote(domain: string, item: ActionItem): string {
  const lines: string[] = [
    `Domain Diagnostic Item: ${domain}`,
    `Priority: ${item.actionNeeded} (${item.category}) | Status: ${item.severity}`,
    `Summary: ${item.title}`,
    `Technical check: ${item.technicalName}`,
    '',
    `What happened: ${item.description}`,
    `Why it matters: ${item.impact}`,
    `What to do: ${item.fix}`,
    `How to verify: ${item.verifyStep}`,
  ];

  if (item.technicalDetails.length > 0) {
    lines.push('', 'Technical evidence:');
    for (const detail of item.technicalDetails) {
      lines.push(`- ${detail}`);
    }
  }

  lines.push('', 'Report generated with domainschecker.net');
  return lines.join('\n');
}

export function buildFixGuideText(result: DomainDiagnosticResult): string {
  const plan = buildDomainActionPlan(result);
  const actionable = [...plan.criticalItems, ...plan.warningItems];
  const coverageStr = result.scoring
    ? ` | Coverage: ${result.scoring.coverage.tested}/${result.scoring.coverage.total} (${result.scoring.coverage.percentage}%)`
    : '';

  const lines: string[] = [
    `Domain Health Report: ${result.domain}`,
    `Result: ${plan.overallVerdict}`,
    `Summary: ${plan.criticalCount} critical, ${plan.warningCount} warning(s), ${plan.passedCount} passed${plan.incompleteCount > 0 ? `, ${plan.incompleteCount} incomplete/not tested` : ''}${coverageStr}`,
    '',
  ];

  if (actionable.length === 0) {
    lines.push('No critical problems or warnings found.');
  } else {
    lines.push('Issues to fix:');
    actionable.forEach((item, index) => {
      lines.push(`${index + 1}. [${item.severity === 'FAIL' ? 'CRITICAL' : 'WARNING'}] ${item.title}`);
      lines.push(`   Technical check: ${item.technicalName}`);
      lines.push(`   What happened: ${item.description}`);
      lines.push(`   Why it matters: ${item.impact}`);
      lines.push(`   What to do: ${item.fix}`);
      if (item.fixRecord) {
        lines.push(`   Record (${item.fixRecord.type} @ ${item.fixRecord.host}): ${item.fixRecord.value}`);
      }
      lines.push(`   How to verify: ${item.verifyStep}`);
      lines.push('');
    });
  }

  if (plan.passedItems.length > 0) {
    lines.push('Checks passed:');
    plan.passedItems.forEach((item) => {
      lines.push(`- ${item.title}`);
    });
    lines.push('');
  }

  lines.push(`Note: ${plan.scopeNote}`);
  lines.push('Checked with domainschecker.net');
  return lines.join('\n');
}

export function getActionItemsForFocus(
  plan: DomainActionPlan,
  focus: DiagnosticFocus
): ActionItem[] {
  const actionable = [...plan.criticalItems, ...plan.warningItems];
  if (focus === 'overview') return actionable;
  switch (focus) {
    case 'ssl':
      return actionable.filter((i) => i.tab === 'ssl' || i.id === 'caa-warn');
    case 'redirect':
      return actionable.filter((i) => i.tab === 'redirect');
    case 'email':
      return actionable.filter(
        (i) => i.tab === 'email' || i.id === 'mail-reputation-hit' || i.id === 'dns-mx-unresolvable' || i.id === 'dns-mx-partial'
      );
    case 'rdns':
      return [...actionable, ...plan.optionalItems].filter(
        (i) => i.id === 'dns-fcrdns-mismatch' || i.id === 'dns-ptr-missing'
      );
    case 'dns':
      return actionable.filter(
        (i) =>
          i.tab === 'dns' ||
          i.id === 'dnssec-invalid' ||
          i.id === 'caa-warn'
      );
    default:
      return actionable;
  }
}

export function buildFixBriefMarkdown(
  result: DomainDiagnosticResult,
  focus: DiagnosticFocus
): string {
  const plan = buildDomainActionPlan(result);
  const scopedItems = getActionItemsForFocus(plan, focus);
  const modeLabels: Record<DiagnosticFocus, string> = {
    overview: 'Full Domain Health Check',
    dns: 'DNS & MX Diagnostics',
    ssl: 'SSL / TLS Certificate Check',
    email: 'SPF, DMARC, DKIM & BIMI Check',
    rdns: 'Reverse DNS (PTR & FCrDNS)',
    redirect: 'HTTP Redirect Chain Check',
  };

  const moduleStatus: CheckStatus =
    focus === 'ssl'
      ? result.ssl.status
      : focus === 'redirect'
        ? result.redirect.status
        : focus === 'dns'
          ? result.dns.status
          : focus === 'email'
            ? result.emailAuth.status
            : focus === 'rdns'
              ? result.dns.ptr.some((p) => p.fcrdnsValid === false)
                ? 'WARN'
                : result.dns.ptr.some((p) => p.status === 'PASS')
                  ? 'PASS'
                  : 'UNAVAILABLE'
              : result.overallStatus;

  const lines: string[] = [
    `# Domain Diagnostic Fix Brief: ${result.domain}`,
    '',
    `- **Mode:** ${modeLabels[focus]}`,
    `- **Scanned At:** ${result.checkedAt}`,
    `- **Status:** ${moduleStatus}${focus === 'overview' && result.scoring?.overallScore !== null && result.scoring?.overallScore !== undefined ? ` (Score: ${result.scoring.overallScore}/100, Coverage: ${result.scoring.coverage.percentage}%)` : ''}`,
    '',
  ];

  if (scopedItems.length === 0) {
    lines.push('## Summary', '', 'No confirmed failures or warnings found in this diagnostic scope.', '');
  } else {
    lines.push(`## Actionable Findings (${scopedItems.length})`, '');
    scopedItems.forEach((item, index) => {
      lines.push(`### ${index + 1}. [${item.severity}] ${item.title}`);
      lines.push(`- **Technical Check:** ${item.technicalName}`);
      lines.push(`- **Why it matters:** ${item.whyItMatters ?? item.impact}`);
      if (item.technicalDetails.length > 0) {
        lines.push(`- **Observed:** ${item.technicalDetails.join(' | ')}`);
      }
      if (item.fixRecord) {
        const tag = item.fixRecord.isTemplate ? ' (TEMPLATE — customize before publishing)' : '';
        lines.push(`- **Copy-Paste Fix${tag}:**`);
        lines.push('```text');
        lines.push(`Type:  ${item.fixRecord.type}`);
        lines.push(`Host:  ${item.fixRecord.host}`);
        lines.push(`Value: ${item.fixRecord.value}`);
        lines.push('```');
        if (item.fixRecord.note) {
          lines.push(`  > ${item.fixRecord.note}`);
        }
      } else {
        lines.push(`- **Recommended Fix:** ${item.fix}`);
      }
      lines.push(`- **How to verify:** ${item.verifyStep}`);
      lines.push('');
    });
  }

  const limitations: string[] = [];
  if ((focus === 'overview' || focus === 'email') && result.emailAuth.dkim.status === 'NOT_TESTED') {
    limitations.push('DKIM was NOT TESTED because no selector was supplied (do not assume DKIM is missing).');
  }
  if (focus === 'overview' || focus === 'ssl') {
    limitations.push('SSL check inspects TCP port 443 via SNI only (no OCSP/CRL revocation check, no active TLS 1.0/1.1 probes, origin TLS behind CDNs is not tested).');
  }
  if (focus === 'overview' || focus === 'redirect') {
    limitations.push('Redirect trace starts at root http://{domain}/ (max 5 hops; JavaScript/meta-refresh redirects are not executed).');
  }
  if ((focus === 'overview' || focus === 'dns' || focus === 'ssl') && result.dns.dnssecPresence) {
    limitations.push(`DNSSEC scope: ${result.dns.dnssecPresence.scopeLabel}.`);
  }
  if (limitations.length === 0) {
    limitations.push(plan.scopeNote);
  }

  lines.push('## Scope & Untested Items', '');
  limitations.forEach((lim) => lines.push(`- ${lim}`));
  lines.push('', '---', 'Generated deterministically via domainschecker.net');

  return lines.join('\n');
}
