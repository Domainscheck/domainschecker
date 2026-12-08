import type {
  CheckStatus,
  DiagnosticFocus,
  DomainDiagnosticResult,
} from '../../types/diagnostics';

export type TechnicalTab = 'dns' | 'email' | 'ssl' | 'security' | 'rdap' | 'redirect' | 'json';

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
  severity: CheckStatus;
  actionNeeded: ActionUrgency;
  title: string;
  description: string;
  impact: string;
  whyItMatters?: string;
  fix: string;
  fixRecord?: FixRecord;
  manualSteps?: string[];
  technicalDetails: string[];
  limitations?: string[];
  tab: TechnicalTab;
}

export interface DomainActionPlan {
  headline: string;
  summary: string;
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

export const HONEST_SCOPE_NOTE =
  'This report inspects public external signals: DNS records, public-facing HTTPS/TLS, HTTP redirects, email authentication records, public threat feeds, MX mail IP reputation, and public RDAP/WHOIS. It does not audit origin servers behind a CDN, private server software, CMS plugins, page content, or guarantee a website is free of compromise.';

function formatDaysReadable(days: number): string {
  if (days >= 365) {
    const yrs = (days / 365.25).toFixed(1).replace(/\.0$/, '');
    return `${yrs} years`;
  }
  return `${days} ${days === 1 ? 'day' : 'days'}`;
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
      category: 'Domain Configuration',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: 'Domain does not resolve in public DNS (NXDOMAIN / no records)',
      description:
        'Public recursive resolvers returned no active DNS records (A, AAAA, CNAME, MX, NS, SOA, or TXT) for this domain.',
      impact:
        'Visitors cannot reach the website and external mail servers cannot locate the domain.',
      fix: 'Sign in to your domain registrar, confirm the domain is active and not suspended, and verify its authoritative nameservers are delegated to your DNS host.',
      technicalDetails: [
        result.dns.notes[0] ?? 'No DNS records returned',
        ...(result.dns.resolversUsed ? [`Resolvers: ${result.dns.resolversUsed.join(', ')}`] : []),
      ],
      tab: 'dns',
    });
  } else if (domainAvail === 'UNAVAILABLE') {
    items.push({
      id: 'dns-unavailable',
      category: 'Availability & Operations',
      severity: 'UNAVAILABLE',
      actionNeeded: 'Recommended',
      title: 'Authoritative DNS did not respond in time (timeout or SERVFAIL)',
      description:
        'Public DNS resolvers timed out or returned SERVFAIL while querying this domain. A timeout does not prove records are missing.',
      impact:
        'If your authoritative DNS host is experiencing an outage or broken DNSSEC delegation, visitors may fail to resolve your site.',
      fix: 'Re-run the check shortly. If SERVFAIL persists, check DNSSEC delegation and authoritative nameserver status with your DNS provider.',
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
        category: 'Domain Configuration',
        severity: 'WARN',
        actionNeeded: 'Recommended',
        title: 'No web address record (A, AAAA, or CNAME) found on this hostname',
        description:
          'DNS records exist for this domain, but no A, AAAA, or CNAME record points the root hostname to a web server.',
        impact:
          'Visitors opening this hostname directly in a browser may fail to connect unless your site is hosted solely on a subdomain such as www.',
        fix: 'Obtain the web server IP address or CNAME/ALIAS target from your hosting or CDN provider and publish it in your DNS zone.',
        technicalDetails: [
          `Nameservers (${result.dns.ns.length}): ${result.dns.ns.join(', ') || 'Inherited / none'}`,
        ],
        tab: 'dns',
      });
    }

    if (result.dns.nsRedundancyStatus === 'WARN' || result.dns.ns.length === 1) {
      items.push({
        id: 'dns-single-ns',
        category: 'Domain Configuration',
        severity: 'WARN',
        actionNeeded: 'Recommended',
        title: 'Only one authoritative nameserver detected (no DNS redundancy)',
        description:
          'DNS is currently resolving, but only 1 NS record was returned. RFC 2182 recommends at least two independent nameservers.',
        impact:
          'If that single nameserver goes offline, DNS resolution for your website and email will stop until it recovers.',
        fix: 'Ask your DNS hosting provider for their secondary nameserver hostname and add it at your domain registrar.',
        technicalDetails: [`Active NS (1): ${result.dns.ns.join(', ')}`],
        tab: 'dns',
      });
    }

    if (result.dns.mxReadiness?.status === 'FAIL') {
      items.push({
        id: 'dns-mx-unresolvable',
        category: 'Email Authentication',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: 'Published MX mail host(s) failed to resolve',
        description: `Your domain advertises MX record(s) (${result.dns.mxReadiness.unresolvableHosts.join(', ')}) that did not resolve to any IP address or used an invalid bare IP target.`,
        impact:
          'Incoming email addressed to this domain will fail to route and bounce back to senders.',
        fix: 'Obtain the exact MX hostnames from your email provider documentation and replace the unresolvable MX entries in your DNS zone.',
        technicalDetails: result.dns.mxReadiness.notes,
        tab: 'dns',
      });
    } else if (
      result.dns.mxReadiness?.status === 'WARN' &&
      result.dns.mxReadiness.unresolvableHosts.length > 0
    ) {
      items.push({
        id: 'dns-mx-partial',
        category: 'Email Authentication',
        severity: 'WARN',
        actionNeeded: 'Recommended',
        title: `Partial MX resolution (${result.dns.mxReadiness.resolvableCount}/${result.dns.mxReadiness.testedCount ?? result.dns.mx.length} hosts resolved)`,
        description: `At least one MX host resolved, but backup or secondary host(s) (${result.dns.mxReadiness.unresolvableHosts.join(', ')}) did not resolve.`,
        impact:
          'Primary email routing may work, but failover delivery can stall if a primary mail host is temporarily unreachable.',
        fix: 'Verify your MX list against your email provider settings and remove outdated or misspelled MX records.',
        technicalDetails: result.dns.mxReadiness.notes,
        tab: 'dns',
      });
    } else if (result.dns.mxReadiness?.isNullMx) {
      items.push({
        id: 'dns-null-mx',
        category: 'Email Authentication',
        severity: 'INFO',
        actionNeeded: 'No action needed',
        title: 'Null MX (0 .) published — domain intentionally declines email',
        description:
          'Per RFC 7505, a single "0 ." MX record explicitly tells sending servers this domain does not accept incoming mail.',
        impact: 'Prevents misdirected bounce queues for non-email domains.',
        fix: 'No action needed unless you plan to receive email on this domain.',
        technicalDetails: ['MX: [0] . (RFC 7505 Null MX)'],
        tab: 'dns',
      });
    }

    if (result.dns.danglingCname?.detected && result.dns.danglingCname.cnameTarget) {
      const target = result.dns.danglingCname.cnameTarget;
      items.push({
        id: 'dns-dangling-cname',
        category: 'Domain Configuration',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: `Dangling CNAME detected: ${result.domain} points to NXDOMAIN (${target})`,
        description: `The CNAME record on ${result.domain} targets ${target}, which returned NXDOMAIN (does not exist).`,
        impact:
          'High-severity subdomain takeover risk if an attacker registers the unclaimed target service on a third-party cloud/SaaS host.',
        whyItMatters:
          'Attackers can claim dangling third-party CNAME targets to host phishing or steal cookies under your domain.',
        fix: `Remove the stale CNAME record pointing to ${target}, or repoint it to an active verified host.`,
        fixRecord: {
          type: 'CNAME (REMOVE)',
          host: result.domain,
          value: target,
          note: 'Delete this CNAME record in your DNS provider, or replace it with an active destination.',
        },
        manualSteps: [
          `Open your DNS zone and locate the CNAME record for ${result.domain} pointing to ${target}.`,
          'Delete the CNAME record if the service was decommissioned, or update it to your new active hostname.',
          'Re-run DNS & MX check to confirm NXDOMAIN is resolved.',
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
        category: 'Domain Configuration',
        severity: 'WARN',
        actionNeeded: 'Recommended',
        title: `FCrDNS mismatch on ${first.ip} (PTR does not resolve back to IP)`,
        description: `Reverse DNS for ${first.ip} returned ${first.hostnames.join(', ')}, which does not resolve back to ${first.ip} in forward DNS.`,
        impact:
          'Strict mail receivers (including Gmail and Microsoft) frequently defer or reject outbound email from IPs that fail Forward-Confirmed Reverse DNS.',
        whyItMatters:
          'Failed FCrDNS causes outbound mail delivery rejections on dedicated mail servers.',
        fix: `Update the PTR record at your IP/VPS/cloud provider or add a matching forward ${first.ipFamily === 'IPv6' ? 'AAAA' : 'A'} record so ${first.hostnames[0] ?? `mail.${result.domain}`} resolves back to ${first.ip}.`,
        fixRecord: {
          type: `PTR / ${first.ipFamily === 'IPv6' ? 'AAAA' : 'A'}`,
          host: first.ip,
          value: first.hostnames[0] ?? `mail.${result.domain}`,
          note: `Set PTR at your hosting/VPS provider for ${first.ip} and ensure forward DNS for that hostname returns ${first.ip}.`,
        },
        manualSteps: [
          `Sign in to your hosting, VPS, or cloud provider networking panel (PTR is managed by the IP owner, not your registrar).`,
          `Ensure a forward ${first.ipFamily === 'IPv6' ? 'AAAA' : 'A'} record exists pointing your mail hostname to ${first.ip}.`,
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
        category: 'Domain Configuration',
        severity: 'INFO',
        actionNeeded: 'Optional',
        title: `No PTR reverse DNS record published for ${missingPtrs.map((p) => p.ip).join(', ')}`,
        description:
          'No reverse DNS (PTR) hostname was returned for the resolved server IP(s). Optional for CDN/web servers, but required for dedicated outbound mail servers.',
        impact:
          'If this IP sends outbound email directly, Gmail and strict receivers may reject messages without a valid PTR and matching FCrDNS.',
        whyItMatters:
          'Dedicated outbound mail servers need a matching PTR + forward A/AAAA record to avoid spam rejections.',
        fix: `If ${first.ip} sends mail directly, configure its PTR record at your VPS/cloud provider to match its forward mail hostname.`,
        fixRecord: {
          type: 'PTR (IP PROVIDER)',
          host: first.ip,
          value: `mail.${result.domain}`,
          isTemplate: true,
          note: 'Only needed if this IP sends outbound email directly; replace with your real mail server hostname.',
        },
        manualSteps: [
          'Skip this if the IP belongs to a web CDN or shared web host (e.g., Cloudflare, Vercel, Shopify).',
          `For a dedicated mail server on ${first.ip}, create a forward ${first.ipFamily === 'IPv6' ? 'AAAA' : 'A'} record for your mail hostname.`,
          'Configure the matching PTR record in your VPS or cloud provider networking panel.',
        ],
        technicalDetails: missingPtrs.map((p) => `${p.ip} (${p.ipFamily ?? 'IP'}): no PTR`),
        tab: 'dns',
      });
    }

    if (domainAvail === 'PASS' && result.dns.status === 'PASS') {
      items.push({
        id: 'dns-pass',
        category: 'Domain Configuration',
        severity: 'PASS',
        actionNeeded: 'No action needed',
        title: result.dns.mailProvider
          ? `DNS resolution and ${result.dns.mailProvider} MX routing verified`
          : 'DNS resolution and nameserver redundancy verified',
        description:
          'Public resolvers returned valid records for this domain with redundant nameservers.',
        impact: 'Visitors can resolve this domain reliably across DNS caches.',
        fix: 'No action needed.',
        technicalDetails: [
          `IPv4 (A): ${result.dns.a.join(', ') || 'None'} | IPv6 (AAAA): ${result.dns.aaaa.length > 0 ? `${result.dns.aaaa.length} record(s)` : 'Not configured'}`,
          `Nameservers (${result.dns.ns.length}): ${result.dns.ns.slice(0, 3).join(', ')}`,
        ],
        tab: 'dns',
      });
    }
  }

  // 2. SSL / TLS Connection Security (strictly distinguishing connection/DNS/SSRF errors from cert failures!)
  if (result.ssl.status === 'FAIL') {
    const code = result.ssl.errorCode ?? '';
    if (
      code === 'CERT_HAS_EXPIRED' ||
      (result.ssl.daysRemaining !== null && result.ssl.daysRemaining <= 0)
    ) {
      items.push({
        id: 'ssl-expired',
        category: 'Connection Security',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: `HTTPS certificate expired${result.ssl.validTo ? ` on ${result.ssl.validTo.slice(0, 10)}` : ''}`,
        description:
          'The public-facing TLS certificate presented on port 443 is past its validity end date.',
        impact:
          'Browsers block access with a full-screen certificate expiry warning.',
        whyItMatters:
          'Expired certificates block visitors with a full-screen browser security error.',
        fix: `Renew the TLS certificate from ${result.ssl.issuer ?? 'your CA / hosting panel'} immediately and confirm automated ACME renewal is active.`,
        manualSteps: [
          `Trigger an immediate certificate renewal in your hosting panel, CDN dashboard, or ACME client (current issuer: ${result.ssl.issuer ?? 'unknown'}).`,
          'Verify automated renewal cron/systemd timers are healthy (modern certificates have shorter lifetimes and Let\'s Encrypt no longer sends expiry reminder emails).',
          'Re-run SSL Check to verify the updated expiry date and verified chain.',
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
        category: 'Connection Security',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: 'HTTPS certificate does not match this hostname',
        description:
          'The certificate presented on port 443 does not include this exact domain name in its Subject Alternative Names (SANs).',
        impact:
          'Browsers reject the connection with a hostname mismatch warning.',
        whyItMatters:
          'Hostname mismatches cause browsers and API clients to abort HTTPS connections.',
        fix: `Reissue the TLS certificate so its SAN list explicitly includes ${result.domain} (and www.${result.domain} if served).`,
        manualSteps: [
          `Inspect your host/CDN TLS binding for ${result.domain} (currently serving: ${result.ssl.sans.slice(0, 3).join(', ') || result.ssl.subject || 'other host'}).`,
          `Issue a certificate covering ${result.domain} in its SAN list.`,
          'Confirm the server presents the right certificate via SNI on port 443.',
        ],
        technicalDetails: [
          `Error: ${code}`,
          ...(result.ssl.sans.length > 0 ? [`SANs: ${result.ssl.sans.slice(0, 5).join(', ')}`] : []),
        ],
        tab: 'ssl',
      });
    } else if (result.ssl.protocol === 'TLSv1' || result.ssl.protocol === 'TLSv1.1') {
      items.push({
        id: 'ssl-deprecated-tls',
        category: 'Connection Security',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: `Deprecated TLS protocol negotiated (${result.ssl.protocol})`,
        description:
          `The server negotiated ${result.ssl.protocol}, which is deprecated by RFC 8996 and rejected by modern browsers.`,
        impact: 'Users on modern browsers may be blocked or exposed to known cryptographic weaknesses.',
        whyItMatters:
          'TLS 1.0/1.1 are deprecated by RFC 8996 and rejected by modern browsers.',
        fix: 'Enable TLS 1.2 and TLS 1.3 and disable TLS 1.0/1.1 in your web server or CDN TLS settings.',
        manualSteps: [
          'Open your web server (Nginx/Apache/Caddy) or CDN TLS configuration.',
          'Set minimum TLS version to TLSv1.2 and enable TLSv1.3.',
          'Reload the server and re-test SSL Check.',
        ],
        technicalDetails: [`Negotiated protocol: ${result.ssl.protocol}`],
        tab: 'ssl',
      });
    } else {
      items.push({
        id: 'ssl-chain',
        category: 'Connection Security',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: 'HTTPS certificate trust chain could not be verified',
        description:
          result.ssl.notes[0] ?? 'The TLS certificate is self-signed, untrusted, or missing intermediate CA certificates.',
        impact:
          'Browsers, mobile clients, and API consumers may fail TLS verification.',
        whyItMatters:
          'Missing intermediate certificates break mobile browsers, APIs, and webhook deliveries.',
        fix: 'Install a certificate issued by a publicly trusted CA and configure your server to send the full intermediate certificate chain (fullchain.pem).',
        manualSteps: [
          'Download the full certificate chain bundle (leaf + intermediate CA) from your CA.',
          'Configure your web server or load balancer to serve fullchain.pem instead of the leaf cert alone.',
          'Re-run SSL Check to verify chainValid is true.',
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
      category: 'Connection Security',
      severity: 'WARN',
      actionNeeded: isUrgentRenewal ? 'Action needed' : 'Recommended',
      title:
        result.ssl.daysRemaining !== null && result.ssl.daysRemaining <= 30
          ? `${isUrgentRenewal ? 'Urgent SSL renewal: ' : ''}HTTPS certificate expires in ${formatDaysReadable(result.ssl.daysRemaining)}${result.ssl.validTo ? ` (${result.ssl.validTo.slice(0, 10)})` : ''}`
          : 'TLS configuration has a recommended improvement',
      description:
        result.ssl.notes[0] ?? 'Your TLS connection works today, but a certificate or protocol setting warrants review.',
      impact:
        'If renewal fails before expiry, browsers immediately block visitors. Shorter ~200-day cert lifetimes and retired Let\'s Encrypt expiry emails make automated renewal essential.',
      whyItMatters:
        'Stalled auto-renewal causes sudden HTTPS outages with no CA reminder emails.',
      fix: `Verify automated renewal for ${result.ssl.issuer ?? 'your certificate'} is active (or trigger manual renewal now before ${result.ssl.validTo?.slice(0, 10) ?? 'expiry'}).`,
      manualSteps: [
        `Check your hosting panel, CDN SSL dashboard, or ACME logs (Certbot/Caddy/acme.sh) for renewal errors on ${result.domain}.`,
        'Ensure HTTP-01 or DNS-01 validation is not blocked by firewall rules or CAA restrictions.',
        'Confirm the renewed certificate is deployed and re-run SSL Check.',
      ],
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
      category: 'Connection Security',
      severity: 'UNAVAILABLE',
      actionNeeded: connState === 'blocked_private_ip' ? 'Optional' : 'Recommended',
      title:
        connState === 'dns_failed'
          ? 'SSL check skipped because DNS did not resolve'
          : connState === 'blocked_private_ip'
            ? 'SSL check blocked by scanner private-IP safety restriction'
            : connState === 'connection_refused'
              ? 'Port 443 refused connection (not an invalid certificate)'
              : 'Could not complete TLS handshake on port 443',
      description:
        result.ssl.notes[0] ?? 'A TLS handshake could not be completed, so certificate validity could not be determined.',
      impact:
        connState === 'blocked_private_ip'
          ? 'The scanner refuses connections to private/reserved IP ranges for SSRF safety.'
          : connState === 'dns_failed'
            ? 'Certificate checks require working DNS resolution first.'
            : 'If HTTPS is not enabled or port 443 is firewalled, visitors cannot connect securely.',
      fix:
        connState === 'dns_failed'
          ? 'Resolve the DNS configuration issue first, then re-run the SSL check.'
          : connState === 'blocked_private_ip'
            ? 'This scanner only tests publicly routable IP addresses.'
            : connState === 'connection_refused'
              ? 'Verify HTTPS is enabled on port 443 in your hosting or CDN panel and that firewalls allow inbound TCP/443.'
              : 'Confirm https:// opens in a standard browser and re-run the check.',
      technicalDetails: [
        `Connection state: ${connState ?? 'unavailable'}`,
        `Code: ${result.ssl.errorCode ?? 'UNAVAILABLE'}`,
      ],
      tab: 'ssl',
    });
  } else {
    items.push({
      id: 'ssl-pass',
      category: 'Connection Security',
      severity: 'PASS',
      actionNeeded: 'No action needed',
      title:
        result.ssl.daysRemaining !== null
          ? `Valid ${result.ssl.protocol ?? 'TLS'} certificate (${formatDaysReadable(result.ssl.daysRemaining)} remaining${result.ssl.validTo ? `, until ${result.ssl.validTo.slice(0, 10)}` : ''})`
          : 'Valid and trusted HTTPS certificate',
      description: result.ssl.edgeProvider
        ? `Public-facing certificate verified on ${result.ssl.edgeProvider}. Origin TLS behind the edge proxy is not independently tested.`
        : 'Public-facing TLS certificate chain, hostname match, and protocol passed verification.',
      impact: 'Traffic between visitors and the public-facing HTTPS endpoint is encrypted.',
      fix: 'No action needed.',
      technicalDetails: [
        ...(result.ssl.protocol ? [`Protocol: ${result.ssl.protocol}`] : []),
        ...(result.ssl.issuer ? [`Issuer: ${result.ssl.issuer}`] : []),
        ...(result.ssl.validTo ? [`Expires: ${result.ssl.validTo.slice(0, 10)}`] : []),
      ],
      tab: 'ssl',
    });
  }

  // 3. Email Authentication (SPF, DMARC, DKIM, MTA-STS, TLS-RPT)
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
      category: 'Email Authentication',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: spf.loopDetected
        ? 'SPF record contains a circular include/redirect loop'
        : spf.lookupCount > spf.maxLookups
          ? `SPF exceeds RFC 7208 mandatory limit (${spf.lookupCount} of 10 DNS lookups)`
          : isPlusAll
            ? 'SPF uses dangerously permissive +all (syntactically valid, allows any sender)'
            : 'SPF record has a syntax or duplicate-record PermError',
      description:
        spf.notes[0] ?? 'Receiving mail servers will return an SPF PermError or treat the policy as unsafe.',
      impact:
        isPlusAll
          ? 'Any server on the Internet is authorized to pass SPF while spoofing your domain.'
          : 'Legitimate outbound email may fail SPF authentication and be routed to spam.',
      whyItMatters: isPlusAll
        ? 'Using +all lets any server spoof your domain and pass SPF.'
        : 'SPF PermErrors cause Gmail, Outlook, and Yahoo to reject or spam-folder legitimate mail.',
      fix: 'Inventory every legitimate service that sends email for your domain with your email provider(s) first, then maintain a single valid v=spf1 TXT record within 10 DNS lookups ending in ~all or -all.',
      ...(spf.lookupCount > spf.maxLookups && observedIncludes.length > 0
        ? {
            fixRecord: {
              type: 'SPF MECHANISMS FOUND',
              host: '@',
              value: observedIncludes.join(' '),
              note: 'Audit these observed include:/redirect= mechanisms and remove retired providers or move marketing tools to a subdomain to stay <= 10 lookups.',
            },
          }
        : isPlusAll && spf.record
          ? {
              fixRecord: {
                type: 'TXT',
                host: '@',
                value: spf.record.replace(/\+all\b/i, '~all'),
                note: 'Replaces +all with ~all (softfail) while keeping your existing authorized senders.',
              },
            }
          : {}),
      manualSteps:
        spf.lookupCount > spf.maxLookups
          ? [
              `Review the ${observedIncludes.length} include/redirect mechanism(s) currently chained in your SPF record.`,
              'Remove any retired SaaS/marketing senders or move bulk mailers to a dedicated subdomain (e.g., mail.yourdomain.com).',
              'Update the single root TXT record so total DNS lookups stay at or below 10.',
            ]
          : [
              'List every service that actively sends email for your domain.',
              'Publish exactly one valid v=spf1 TXT record at @ ending with ~all or -all.',
              'Re-run SPF & DMARC check to verify 0 syntax errors and <= 10 lookups.',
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
      category: 'Email Authentication',
      severity: 'WARN',
      actionNeeded: 'Recommended',
      title: nearLimit
        ? `SPF preventative warning: ${spf.lookupCount}/10 DNS lookups used`
        : spf.voidLookupCount && spf.voidLookupCount > 2
          ? `SPF triggered ${spf.voidLookupCount} void DNS lookups (RFC 7208 recommends <= 2)`
          : 'SPF record uses neutral (?all) or omits an explicit all mechanism',
      description:
        spf.notes[0] ?? 'Your SPF record is evaluated, but has a recommended configuration improvement.',
      impact: nearLimit
        ? 'Compliant today, but adding another include: could exceed the hard 10-lookup RFC 7208 limit.'
        : 'Weakens SPF signal or wastes void DNS lookups during evaluation.',
      whyItMatters:
        'Staying cleanly under 10 lookups with ~all or -all prevents sudden SPF PermErrors when providers add nested includes.',
      fix: 'Confirm which sending services are still actively used before removing unused includes or updating the qualifier to ~all / -all.',
      manualSteps: [
        'Inspect the SPF include chain below for unused or void-lookup domains.',
        'Prune retired providers and end the record with ~all or -all.',
        'Re-test to confirm lookup count stays comfortably under 10.',
      ],
      technicalDetails: [
        `Lookups: ${spf.lookupCount}/${spf.maxLookups}`,
        ...(spf.record ? [`Record: ${spf.record}`] : []),
      ],
      tab: 'email',
    });
  } else if (result.emailAuth.spf.status === 'NOT_CONFIGURED') {
    items.push({
      id: 'spf-not-configured',
      category: 'Email Authentication',
      severity: 'NOT_CONFIGURED',
      actionNeeded: hasActiveMail ? 'Recommended' : 'Optional',
      title: 'SPF record is not configured',
      description:
        'No v=spf1 TXT record was published. This does not mean the domain is invalid, but inbox providers have no published sender list.',
      impact: hasActiveMail
        ? 'Because this domain publishes MX records, missing SPF can reduce inbox deliverability and make spoofing easier.'
        : 'For domains that never send email, publishing "v=spf1 -all" optionally signals that no server is authorized to send mail.',
      whyItMatters:
        'Without SPF, receiving mail servers cannot verify which hosts are authorized to send mail for your domain.',
      fix: hasActiveMail
        ? 'Obtain the exact SPF include value from each email provider you send through (do not copy generic records blindly) and publish one combined v=spf1 TXT record.'
        : 'If this domain never sends email, you may optionally publish "v=spf1 -all".',
      fixRecord: hasActiveMail
        ? {
            type: 'TXT',
            host: '@',
            value: 'v=spf1 include:<your-mail-provider-spf> ~all',
            isTemplate: true,
            note: 'TEMPLATE — replace <your-mail-provider-spf> with the exact SPF include from your real email provider(s). Never publish an unverified provider.',
          }
        : {
            type: 'TXT',
            host: '@',
            value: 'v=spf1 -all',
            isTemplate: true,
            note: 'For non-sending domains only: explicitly declares no server is authorized to send email.',
          },
      manualSteps: hasActiveMail
        ? [
            'Check your email provider documentation (e.g., Google Workspace, Microsoft 365, transactional ESP) for their exact SPF include.',
            'Combine all active senders into a single root TXT record at @.',
            'Re-run SPF & DMARC check to verify <= 10 DNS lookups.',
          ]
        : [
            'Confirm this domain never sends outbound email.',
            'Optionally publish a root TXT record with value "v=spf1 -all".',
          ],
      technicalDetails: ['No v=spf1 TXT record found at root domain'],
      tab: 'email',
    });
  }

  if (result.emailAuth.dmarc.policy === 'missing' && result.emailAuth.dmarc.status !== 'UNAVAILABLE') {
    items.push({
      id: 'dmarc-missing',
      category: 'Email Authentication',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: 'DMARC record is missing (critical deliverability & spoofing risk)',
      description:
        'No v=DMARC1 record was found at _dmarc (or the organizational domain). Gmail, Yahoo, and Microsoft increasingly reject or spam-folder unauthenticated mail without DMARC.',
      impact:
        'Without DMARC, attackers can spoof your domain unchecked and legitimate outbound mail risks spam filtering or rejection.',
      whyItMatters:
        'Missing DMARC leaves your domain unprotected against spoofing and hurts inbox delivery on Gmail and Outlook.',
      fix: `Publish a safe starter monitoring DMARC TXT record at _dmarc.${result.domain} with an aggregate reporting address (rua=), then advance to p=quarantine/p=reject after verifying alignment.`,
      fixRecord: {
        type: 'TXT',
        host: `_dmarc.${result.domain}`,
        value: `v=DMARC1; p=none; rua=mailto:dmarc@${result.domain}; adkim=r; aspf=r;`,
        note: 'Safe starter monitoring record — collects reports without blocking mail while you verify all legitimate senders.',
      },
      manualSteps: [
        `Ensure the mailbox dmarc@${result.domain} (or your DMARC reporting inbox) exists to receive aggregate reports.`,
        `Add the TXT record above at host _dmarc.${result.domain} in your DNS provider.`,
        'Review aggregate reports for 1–2 weeks to verify SPF/DKIM alignment, then upgrade to p=quarantine and p=reject.',
      ],
      technicalDetails: [`Queried: _dmarc.${result.domain}`],
      tab: 'email',
    });
  } else if (result.emailAuth.dmarc.status === 'FAIL') {
    items.push({
      id: 'dmarc-fail',
      category: 'Email Authentication',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: 'DMARC record has a syntax error or duplicate TXT records',
      description:
        result.emailAuth.dmarc.notes[0] ?? 'The published _dmarc TXT record failed RFC syntax validation.',
      impact: 'Receiving mail servers ignore invalid or duplicated DMARC records.',
      whyItMatters:
        'Malformed or duplicate DMARC records are ignored by receiving mail servers.',
      fix: `Ensure exactly one TXT record exists at _dmarc.${result.domain} starting with "v=DMARC1;" and containing a valid p= policy.`,
      fixRecord: {
        type: 'TXT',
        host: result.emailAuth.dmarc.discoveredAt ?? `_dmarc.${result.domain}`,
        value: `v=DMARC1; p=none; rua=mailto:dmarc@${result.domain}; adkim=r; aspf=r;`,
        note: 'Safe valid baseline if replacing a broken or duplicate _dmarc record.',
      },
      manualSteps: [
        `Delete any duplicate _dmarc TXT records at ${result.emailAuth.dmarc.discoveredAt ?? `_dmarc.${result.domain}`}.`,
        'Publish one valid v=DMARC1 record with valid p= and mailto: rua= tags.',
        'Re-run SPF & DMARC check to verify syntax passes.',
      ],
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
      category: 'Email Authentication',
      severity: 'WARN',
      actionNeeded: 'Recommended',
      title: noRua
        ? 'Monitoring-only DMARC (p=none) has no rua= report address'
        : isNone
          ? 'DMARC is in monitoring mode (p=none) with reporting enabled'
          : result.emailAuth.dmarc.pct !== null && result.emailAuth.dmarc.pct < 100
            ? `DMARC partial enforcement (p=${result.emailAuth.dmarc.policy}, pct=${result.emailAuth.dmarc.pct}%)`
            : 'DMARC record has a reporting URI warning',
      description: noRua
        ? 'Monitoring-only DMARC (p=none) without a rua= address gives zero spoofing protection and zero visibility into failing senders.'
        : isNone
          ? 'Your DMARC record is collecting aggregate reports (rua=), which is the right starting phase, but does not yet quarantine or reject spoofed mail.'
          : result.emailAuth.dmarc.notes[0] ?? 'DMARC enforcement is currently partial.',
      impact: noRua
        ? 'Because neither enforcement nor reporting is active, spoofed mail passes silently and you receive no failure reports.'
        : 'Monitoring mode does not instruct receivers to quarantine or reject spoofed mail yet.',
      whyItMatters: noRua
        ? 'p=none without rua= provides neither spoofing protection nor visibility.'
        : 'Advancing from p=none to p=quarantine/p=reject blocks domain impersonation once legitimate senders align.',
      fix: noRua
        ? `Add a rua=mailto:dmarc@${result.domain} reporting address to your _dmarc TXT record immediately so you can audit senders before enforcing.`
        : 'Review aggregate DMARC reports (rua=) to confirm every legitimate email source passes aligned SPF and DKIM BEFORE moving gradually to p=quarantine and later p=reject.',
      ...(noRua
        ? {
            fixRecord: {
              type: 'TXT',
              host: dmarcHost,
              value: `v=DMARC1; p=none; rua=mailto:dmarc@${result.domain};`,
              note: 'Adds aggregate reporting (rua=) to your existing p=none policy.',
            },
          }
        : isNone && result.emailAuth.dmarc.record
          ? {
              fixRecord: {
                type: 'TXT',
                host: dmarcHost,
                value: result.emailAuth.dmarc.record.replace(/p\s*=\s*none/i, 'p=quarantine'),
                note: 'Apply ONLY after confirming all legitimate senders pass aligned SPF/DKIM in your rua= reports.',
              },
            }
          : {}),
      manualSteps: noRua
        ? [
            `Create or designate a reporting inbox (e.g., dmarc@${result.domain}).`,
            `Update the TXT record at ${dmarcHost} to include rua=mailto:dmarc@${result.domain};.`,
            'Inspect incoming reports and then advance to p=quarantine / p=reject.',
          ]
        : [
            'Review aggregate reports received at your rua= address.',
            'Fix any legitimate sending service failing SPF or DKIM alignment.',
            'Step policy up from p=none to p=quarantine and then p=reject.',
          ],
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
      category: 'Email Authentication',
      severity: 'NOT_TESTED',
      actionNeeded: 'Not tested',
      title: 'DKIM was not tested (selector not provided)',
      description:
        'DKIM selectors are provider- and domain-specific and cannot be discovered via DNS alone. This does not mean DKIM is missing.',
      impact: 'DKIM public key validity and key size were excluded from scoring.',
      whyItMatters: 'Public DNS cannot enumerate DKIM selectors without a supplied selector name.',
      fix: 'Find your selector in your email provider admin panel (or the "s=" tag in an outbound email DKIM-Signature header) and enter it in the optional DKIM Selector field to test.',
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
      category: 'Email Authentication',
      severity: result.emailAuth.dkim.status,
      actionNeeded: result.emailAuth.dkim.status === 'FAIL' ? 'Action needed' : 'Recommended',
      title: result.emailAuth.dkim.revoked
        ? `DKIM key for selector "${result.emailAuth.dkim.selector}" is revoked (empty p=)`
        : isWeakBits
          ? `DKIM key for selector "${result.emailAuth.dkim.selector}" uses weak ${result.emailAuth.dkim.keyBits}-bit RSA`
          : result.emailAuth.dkim.note,
      description:
        result.emailAuth.dkim.notes?.[0] ?? result.emailAuth.dkim.note,
      impact: 'Messages signed with an invalid, revoked, or weak DKIM key may fail verification or be downgraded by receivers.',
      whyItMatters: isWeakBits
        ? '1024-bit RSA DKIM keys are considered weak; rotating to 2048-bit RSA or Ed25519 improves cryptographic security.'
        : 'Broken or revoked DKIM keys cause DKIM verification failures on outbound mail.',
      fix: `Rotate selector "${result.emailAuth.dkim.selector ?? 'default'}" in your email provider to a 2048-bit RSA (or Ed25519) key and publish the new TXT/CNAME record at ${result.emailAuth.dkim.queryDomain ?? `<selector>._domainkey.${result.domain}`}.`,
      manualSteps: [
        'Open DKIM / Email Authentication settings in your mail provider.',
        'Generate a new 2048-bit RSA (or Ed25519) DKIM key pair.',
        `Publish the new public key TXT/CNAME record in DNS, activate signing, then retire the old ${result.emailAuth.dkim.keyBits ?? ''} key.`,
      ],
      technicalDetails: [
        ...(result.emailAuth.dkim.queryDomain ? [`Host: ${result.emailAuth.dkim.queryDomain}`] : []),
        ...(result.emailAuth.dkim.keyBits ? [`Key size: ${result.emailAuth.dkim.keyBits}-bit ${result.emailAuth.dkim.keyType ?? ''}`.trim()] : []),
      ],
      tab: 'email',
    });
  } else if (result.emailAuth.dkim.status === 'PASS') {
    items.push({
      id: 'dkim-pass',
      category: 'Email Authentication',
      severity: 'PASS',
      actionNeeded: 'No action needed',
      title: result.emailAuth.dkim.note,
      description: 'Published DKIM public key parsed and validated successfully.',
      impact: 'Receiving mail servers can verify DKIM signatures made with this selector.',
      fix: 'No action needed.',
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
      category: 'Email Authentication',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: 'MTA-STS DNS record and HTTPS policy are inconsistent or invalid',
      description:
        result.emailAuth.mtaSts.notes[0] ?? 'MTA-STS DNS record was found without a valid HTTPS policy file.',
      impact: 'Sending mail servers cannot validate your MTA-STS policy until both DNS and HTTPS policy files match RFC 8461.',
      fix: `Publish a valid text policy at ${result.emailAuth.mtaSts.policyUrl ?? `https://mta-sts.${result.domain}/.well-known/mta-sts.txt`} (with version: STSv1, mode, mx, max_age) or remove the incomplete _mta-sts TXT record.`,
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
      category: 'Email Authentication',
      severity: 'PASS',
      actionNeeded: 'No action needed',
      title: `SPF (${result.emailAuth.spf.lookupCount}/10) and DMARC (p=${result.emailAuth.dmarc.policy}) configured`,
      description:
        'SPF lookup budget and DMARC enforcement policy passed syntax and limit checks. Continue monitoring aggregate reports to keep legitimate senders aligned.',
      impact: 'Improves sender authentication signal and reduces domain spoofing risk.',
      fix: 'No action needed.',
      technicalDetails: [
        `SPF: ${result.emailAuth.spf.lookupCount}/${result.emailAuth.spf.maxLookups} (${result.emailAuth.spf.allQualifier})`,
        `DMARC: p=${result.emailAuth.dmarc.policy}${result.emailAuth.dmarc.pct !== null ? ` (pct=${result.emailAuth.dmarc.pct}%)` : ''}`,
      ],
      tab: 'email',
    });
  }

  // 4. Redirect Configuration vs Final Site Availability (STRICTLY SEPARATED!)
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
        category: 'Connection Security',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: rc.httpsDowngrade
          ? 'HTTPS downgrade redirect detected (HTTPS redirected to plain HTTP)'
          : rc.loopDetected
            ? 'Infinite HTTP redirect loop detected'
            : 'Excessive redirect chain exceeded 5 redirects',
        description: rc.notes[0] ?? 'HTTP redirect rules failed to resolve cleanly.',
        impact: 'Browsers abort loops/excessive chains or drop visitors onto unencrypted HTTP.',
        whyItMatters:
          'Redirect loops lock visitors out completely and HTTPS downgrades strip transport encryption.',
        fix: `Consolidate redirect rules so ${result.redirect.startUrl} returns a single 301 redirect directly to ${canonicalHttpsTarget}.`,
        fixRecord: {
          type: 'HTTP 301 RULE',
          host: result.redirect.startUrl,
          value: `301 -> ${canonicalHttpsTarget}`,
          note: 'Ensure CDN SSL mode is Full (Strict) and remove duplicate HTTP/HTTPS redirect rules in CMS or origin config.',
        },
        manualSteps: [
          'Inspect each hop in the trace to find which server/CDN is issuing the conflicting redirect.',
          'If behind a CDN like Cloudflare, verify SSL/TLS mode is Full (Strict), not Flexible.',
          `Configure a single permanent 301 redirect from ${result.redirect.startUrl} directly to ${canonicalHttpsTarget}.`,
        ],
        technicalDetails: result.redirect.hops.map(
          (h, i) => `Hop ${i + 1}: HTTP ${h.statusCode} ${h.url}${h.location ? ` -> ${h.location}` : ''}`
        ),
        tab: 'redirect',
      });
    } else if (rc.status === 'WARN') {
      items.push({
        id: 'redirect-config-warn',
        category: 'Connection Security',
        severity: 'WARN',
        actionNeeded: 'Recommended',
        title: !rc.upgradesToHttps
          ? 'Plain HTTP does not automatically redirect to HTTPS'
          : `Redirect chain uses ${rc.redirectCount} redirects (consolidate to 1)`,
        description:
          rc.notes[0] ?? 'HTTP redirect configuration has a recommended optimization.',
        impact: !rc.upgradesToHttps
          ? 'Visitors typing your domain without https:// stay on unencrypted HTTP.'
          : 'Multiple redirect hops add latency before first byte.',
        whyItMatters: !rc.upgradesToHttps
          ? 'Plain HTTP leaves visitors unencrypted when they omit https://.'
          : 'Multi-hop redirect chains add round-trip latency and split SEO signals.',
        fix: `Configure a single permanent 301 redirect from ${result.redirect.startUrl} directly to ${canonicalHttpsTarget}.`,
        fixRecord: {
          type: 'HTTP 301 RULE',
          host: result.redirect.startUrl,
          value: `301 -> ${canonicalHttpsTarget}`,
          note: 'Single permanent hop from plain HTTP directly to your canonical HTTPS URL.',
        },
        manualSteps: [
          'Open your web server, hosting panel, or CDN redirect rules.',
          `Replace multi-step or missing HTTP rules with a single 301 redirect to ${canonicalHttpsTarget}.`,
          'Re-run Redirects check to confirm 1 clean 301 hop to HTTP 200.',
        ],
        technicalDetails: [
          `Redirects: ${rc.redirectCount} | Codes: ${rc.statusCodesUsed.join(', ') || 'none'}`,
          `Trace: ${result.redirect.startUrl} -> ${result.redirect.finalUrl ?? 'n/a'}`,
        ],
        tab: 'redirect',
      });
    } else if (rc.status === 'PASS') {
      items.push({
        id: 'redirect-config-pass',
        category: 'Connection Security',
        severity: 'PASS',
        actionNeeded: 'No action needed',
        title: `HTTP cleanly upgrades to HTTPS (${rc.redirectCount} redirect${rc.redirectCount === 1 ? '' : 's'})`,
        description:
          'Plain http:// requests redirect cleanly to https:// without loops or downgrades.',
        impact: 'Visitors automatically land on the encrypted HTTPS address.',
        fix: 'No action needed.',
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
        category: 'Availability & Operations',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: `Final homepage returned server error HTTP ${avail.finalStatusCode ?? '5xx'}`,
        description: avail.notes[0] ?? 'The destination web server returned a 5xx error.',
        impact: 'Visitors reaching the root URL receive an error page.',
        fix: 'Inspect your web server/application logs and hosting status for the root URL.',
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
        category: 'Availability & Operations',
        severity: 'WARN',
        actionNeeded: 'Recommended',
        title:
          code === 403
            ? 'Final HTTPS URL returned HTTP 403 (possible WAF/bot block)'
            : `Final destination returned HTTP ${code ?? '4xx'}`,
        description:
          code === 403
            ? 'HTTPS redirection succeeded, but the destination returned HTTP 403 to our automated request.'
            : `HTTPS redirection completed, but the final URL returned HTTP ${code}.`,
        impact:
          code === 403
            ? 'Normal browsers may still load the page fine, though strict WAF rules can block uptime checks or link previews.'
            : 'Visitors or crawlers requesting the root URL receive a 4xx error response.',
        fix:
          code === 403
            ? 'Open the URL in a standard browser to verify human visitors can access it normally.'
            : 'Verify the root URL route is configured to serve an HTTP 200 page on your web server.',
        technicalDetails: [
          `HTTPS Enforcement: ${rc?.httpsEnforcement ?? 'PASS'}`,
          `Final URL: ${avail.finalUrl ?? 'n/a'} (HTTP ${code})`,
        ],
        tab: 'redirect',
      });
    }
  }

  // 5. DNSSEC broken validation (critical!) vs unsigned (optional!)
  if (result.security.dnssec.validationState === 'signed_invalid') {
    items.push({
      id: 'dnssec-invalid',
      category: 'Domain Configuration',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: 'DNSSEC is enabled but cryptographic validation failed',
      description:
        result.security.dnssec.notes?.[0] ?? 'Parent DS record and child DNSKEY/RRSIG failed validation.',
      impact:
        'Validating DNS resolvers (Cloudflare, Google Public DNS, ISP resolvers) return SERVFAIL and fail to resolve your domain.',
      fix: 'Check your DNS host and domain registrar immediately to align the DS record with the active child DNSKEY, or coordinate carefully with your DNS provider to repair signing.',
      technicalDetails: [
        `State: ${result.security.dnssec.validationState}`,
        `DS: ${result.security.dnssec.records.length} | DNSKEY: ${result.security.dnssec.dnskeyCount ?? 0}`,
      ],
      tab: 'security',
    });
  }

  // 6. Security Intelligence: Threat Feeds & Mail Server Reputation (strictly separated!)
  if (result.security.threatIntel.listed) {
    items.push({
      id: 'security-threat',
      category: 'Security Intelligence',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: 'Domain matched public malware or phishing feed',
      description:
        result.security.threatIntel.note ?? 'Public threat intelligence feed reported an indicator matching this domain.',
      impact:
        'Browsers, endpoint security tools, and email filters may warn visitors away or block links.',
      fix: 'Inspect the matched indicator in technical details, audit website files and admin accounts for compromise, remediate any malicious content, and request review from the reporting feed.',
      technicalDetails:
        result.security.threatIntel.matches?.map(
          (m) => `${m.feed} (${m.matchType}): ${m.matchedIndicator}`
        ) ?? [`Sources: ${result.security.threatIntel.sources.join(', ')}`],
      tab: 'security',
    });
  } else if (result.security.threatIntel.status === 'PASS') {
    items.push({
      id: 'security-threat-pass',
      category: 'Security Intelligence',
      severity: 'PASS',
      actionNeeded: 'No action needed',
      title: 'No matches on checked public threat feeds (URLhaus / OpenPhish)',
      description:
        'This domain was not listed in the checked URLhaus and OpenPhish feeds at the last refresh. This is a passive check and not a guarantee that the site is free of malware or vulnerabilities.',
      impact: 'No active public blocklist warning from the checked feeds.',
      fix: 'No action needed.',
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
      category: 'Security Intelligence',
      severity: isCritical ? 'FAIL' : 'WARN',
      actionNeeded: isCritical ? 'Action needed' : 'Recommended',
      title: isShared
        ? `Shared ${mailRep.sharedMailProvider} mail IP listed on DNSBL`
        : mailRep.hits.every((h) => h.list === 'dnsbl-1.uceprotect.net')
          ? 'Mail server IP appears on UCEPROTECT Level 1 (single-IP list)'
          : 'Mail server IP is listed on a public email blocklist',
      description:
        isShared
          ? `An MX IP belonging to shared ${mailRep.sharedMailProvider} infrastructure appeared on a public DNSBL. This reflects mail server reputation only (not website compromise) and may be caused by another tenant on the shared pool.`
          : 'A public email DNSBL returned a listing code for a resolved MX IP. This affects mail reputation, not website security.',
      impact:
        'Some strict receiving mail filters may score or defer mail from listed IPs depending on whether your outbound mail shares the same IP.',
      fix: isShared
        ? `Monitor outbound email bounce logs; contact ${mailRep.sharedMailProvider} support if delivery issues occur.`
        : 'Audit outbound mail logs for unauthorized sending, secure compromised accounts, and follow the specific blacklist provider delisting process (never pay third-party delisting fees).',
      technicalDetails: mailRep.hits.map(
        (h) => `${h.ip} -> ${h.providerLabel ?? h.list} (${h.code}): ${h.codeMeaning ?? 'listed'}`
      ),
      tab: 'security',
    });
  }

  // 5b. CAA Warnings (missing issuewild when issue is set, or malformed CAA)
  if (result.security.caa.status === 'WARN') {
    const firstCa = result.security.caa.issuingCas?.[0];
    const missingWild = Boolean(result.security.caa.missingIssuewildWarning);
    items.push({
      id: 'caa-warn',
      category: 'Domain Configuration',
      severity: 'WARN',
      actionNeeded: 'Recommended',
      title: missingWild
        ? 'CAA sets issue without an explicit issuewild tag'
        : 'CAA record has a syntax or tag warning',
      description:
        result.security.caa.notes?.[0] ??
        'CAA record configuration warrants review to avoid unintended SSL issuance or renewal failures.',
      impact: missingWild
        ? 'Wildcard SSL renewals inherit issue rules implicitly; publishing an explicit issuewild record prevents surprise wildcard renewal failures or unintended CA authorization.'
        : 'Malformed CAA tags may be ignored or cause strict CAs to refuse certificate issuance.',
      whyItMatters: missingWild
        ? 'Explicit issuewild CAA rules prevent unexpected wildcard SSL renewal failures.'
        : 'Invalid CAA records can block automated SSL certificate renewals.',
      fix: missingWild && firstCa
        ? `Publish an explicit CAA issuewild record at @ authorizing your wildcard CA (or ";" to block wildcards).`
        : 'Correct invalid CAA flags (0 or 128), tags (issue, issuewild, iodef), and values in your DNS zone.',
      ...(missingWild && firstCa
        ? {
            fixRecord: {
              type: 'CAA',
              host: '@',
              value: `0 issuewild "${firstCa}"`,
              note: 'Use your wildcard-issuing CA domain (or 0 issuewild ";" to disallow wildcard certificates).',
            },
          }
        : {}),
      manualSteps: [
        'Confirm which Certificate Authorities issue standard and wildcard certs for your domain.',
        missingWild && firstCa
          ? `Add CAA record 0 issuewild "${firstCa}" (or 0 issuewild ";" to block wildcards) at @.`
          : 'Fix any malformed CAA records flagged in technical details.',
        'Re-run SSL Check or DNS & MX check to verify CAA passes cleanly.',
      ],
      technicalDetails: [
        ...(result.security.caa.records.length > 0
          ? [`CAA records: ${result.security.caa.records.join(' | ')}`]
          : []),
      ],
      tab: 'security',
    });
  }

  // Optional Hardening (Calm, non-alarmist, NEVER marked as failures)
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
      category: 'Optional Hardening',
      severity: 'NOT_CONFIGURED',
      actionNeeded: 'Optional',
      title: `${optionalNotConfigured.length} optional hardening control${optionalNotConfigured.length === 1 ? '' : 's'} not configured`,
      description:
        'These optional security controls are not enabled. Skipping them does not mean your domain or website is broken or insecure, and they do not penalize your score as failures.',
      impact:
        'Enabling selected controls adds defense-in-depth (browser header protections, CA restrictions, DNS signing, or SMTP TLS policies).',
      fix: `Optional: review ${optionalNotConfigured.join(', ')} with your developer or DNS/CDN provider. Only enable DNSSEC if both your DNS host and registrar support automated key rollovers.`,
      technicalDetails: [`Not configured: ${optionalNotConfigured.join(', ')}`],
      tab: 'security',
    });
  }

  // 7. Domain Registration Expiry (Operational risk — separated from security!)
  const expiryStatus = result.rdap.expiryStatus ?? result.rdap.status;
  if (expiryStatus === 'FAIL') {
    items.push({
      id: 'rdap-expired',
      category: 'Availability & Operations',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: `Domain registration expired${result.rdap.expiresAt ? ` on ${result.rdap.expiresAt.slice(0, 10)}` : ''}`,
      description:
        'Public registry data reports that this domain name is past its expiration date.',
      impact:
        'Operational outage risk: an expired domain can stop resolving and eventually enter redemption or release.',
      fix: 'Sign in to your domain registrar immediately to renew the domain registration.',
      technicalDetails: [
        ...(result.rdap.expiresAt ? [`Expired: ${result.rdap.expiresAt.slice(0, 10)}`] : []),
        ...(result.rdap.registrar ? [`Registrar: ${result.rdap.registrar}`] : []),
      ],
      tab: 'rdap',
    });
  } else if (expiryStatus === 'WARN') {
    items.push({
      id: 'rdap-expiring',
      category: 'Availability & Operations',
      severity: 'WARN',
      actionNeeded: 'Recommended',
      title:
        result.rdap.daysUntilExpiry !== null
          ? `Domain registration expires in ${formatDaysReadable(result.rdap.daysUntilExpiry)}${result.rdap.expiresAt ? ` (${result.rdap.expiresAt.slice(0, 10)})` : ''}`
          : 'Domain registration renewal approaching',
      description:
        'Operational renewal warning (this does not mean your website is insecure). Public RDAP does not expose whether registrar auto-renew billing is enabled.',
      impact: 'If registration lapses, both website and email services will go offline.',
      fix: 'Sign in to your domain registrar to verify renewal status and confirm your billing method is up to date.',
      technicalDetails: [
        ...(result.rdap.expiresAt ? [`Expires: ${result.rdap.expiresAt.slice(0, 10)} (${result.rdap.daysUntilExpiry}d)`] : []),
        ...(result.rdap.registrar ? [`Registrar: ${result.rdap.registrar}`] : []),
      ],
      tab: 'rdap',
    });
  } else if (expiryStatus === 'UNAVAILABLE') {
    items.push({
      id: 'rdap-unavailable',
      category: 'Availability & Operations',
      severity: 'UNAVAILABLE',
      actionNeeded: 'Optional',
      title: 'Domain expiration date not published by registry',
      description:
        'Public RDAP/WHOIS did not publish an expiration date for this domain (common on certain ccTLDs or redacted registries). Excluded from scoring.',
      impact: 'Automated expiry tracking is not possible from public lookup alone.',
      fix: 'Verify your domain renewal date directly inside your domain registrar account.',
      technicalDetails: [
        `Source: ${result.rdap.source}`,
        ...(result.rdap.registrar ? [`Registrar: ${result.rdap.registrar}`] : ['Registrar: unavailable']),
      ],
      tab: 'rdap',
    });
  } else if (expiryStatus === 'PASS') {
    items.push({
      id: 'rdap-pass',
      category: 'Availability & Operations',
      severity: 'PASS',
      actionNeeded: 'No action needed',
      title:
        result.rdap.daysUntilExpiry !== null
          ? `Domain registration active until ${result.rdap.expiresAt?.slice(0, 10) ?? 'recorded date'} (${formatDaysReadable(result.rdap.daysUntilExpiry)} remaining)`
          : 'Domain registration verified',
      description:
        'Public registry data shows the registration is active well ahead of expiration. Verify auto-renew settings directly at your registrar.',
      impact: 'No immediate expiration risk.',
      fix: 'No action needed.',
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

  const coveragePct = result.scoring?.coverage.percentage;
  const inconclusive = result.scoring?.inconclusive ?? false;
  const scoringCategories = result.scoring ? Object.values(result.scoring.categories) : [];
  const failCategories = scoringCategories.filter((c) => c.status === 'FAIL');
  const warnCategories = scoringCategories.filter((c) => c.status === 'WARN');

  let headline = 'All tested diagnostic criteria passed';
  let summary =
    coveragePct !== undefined
      ? `Completed ${result.scoring!.coverage.tested} of ${result.scoring!.coverage.total} checks (${coveragePct}% coverage). Review category scores below for full details.`
      : 'All primary checks passed across DNS, HTTPS, email authentication, and public threat feeds.';

  if (result.overallStatus === 'UNAVAILABLE') {
    headline = 'Diagnostic scan could not complete';
    summary =
      'Too few checks returned reliable answers to assess this domain. Confirm the hostname and re-run the check.';
  } else if (criticalItems.length > 0) {
    headline =
      criticalItems.length === 1
        ? '1 confirmed failure requires attention'
        : `${criticalItems.length} confirmed failures require attention`;
    summary =
      warningItems.length > 0
        ? `Address the ${criticalItems.length} confirmed failure${criticalItems.length === 1 ? '' : 's'} first, then review ${warningItems.length} recommended improvement${warningItems.length === 1 ? '' : 's'}.`
        : 'Review the confirmed failure(s) below with supporting technical evidence.';
  } else if (failCategories.length > 0 || result.overallStatus === 'FAIL') {
    headline =
      failCategories.length === 1
        ? `Action needed in ${failCategories[0]!.label}`
        : `${failCategories.length || 1} category check${failCategories.length === 1 ? '' : 's'} reported a failure`;
    summary =
      'One or more diagnostic categories reported a failure. Open the full report to inspect category deductions and supporting evidence.';
  } else if (warningItems.length > 0) {
    headline =
      warningItems.length === 1
        ? 'Core checks passed with 1 recommended improvement'
        : `Core checks passed with ${warningItems.length} recommended improvements`;
    summary =
      'No critical failures were confirmed. Reviewing the warnings below will improve reliability or configuration strength.';
  } else if (warnCategories.length > 0 || result.overallStatus === 'WARN') {
    if (warnCategories.length === 1) {
      const cat = warnCategories[0]!;
      headline = `Core checks passed with 1 warning in ${cat.label}`;
      summary = `No critical failures were confirmed, though ${cat.label} scored ${cat.score !== null ? `${cat.score}/100` : 'WARN'}. Review category deductions and optional hardening details below.`;
    } else if (warnCategories.length > 1) {
      headline = `Core checks passed with warnings in ${warnCategories.length} categories`;
      summary = `No critical failures were confirmed, though ${warnCategories.map((c) => c.label).join(', ')} flagged warnings. Review category details below.`;
    } else {
      headline = 'Core checks passed with minor warnings';
      summary =
        'No critical failures were confirmed. Review the category breakdown and optional hardening details below.';
    }
  } else if (inconclusive || unavailableItems.length > 0) {
    headline = 'Tested checks passed (partial coverage)';
    summary =
      `${unavailableItems.length} check${unavailableItems.length === 1 ? ' was' : 's were'} unavailable and excluded from scoring. Partial scans are not awarded an unconditional PASS.`;
  }

  return {
    headline,
    summary,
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

export function buildIssueDeveloperNote(domain: string, item: ActionItem): string {
  const lines: string[] = [
    `Domain Diagnostic Item: ${domain}`,
    `Priority: ${item.actionNeeded} (${item.category}) | Status: ${item.severity}`,
    `Summary: ${item.title}`,
    '',
    `What we found: ${item.description}`,
    `Why it matters: ${item.impact}`,
    `Recommended action: ${item.fix}`,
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
    `Domain Diagnostic Report: ${result.domain}`,
    `Overall Status: ${result.overallStatus} | Score: ${result.scoring?.overallScore ?? result.score}/100${coverageStr}`,
    `Summary: ${plan.headline}. ${plan.summary}`,
    '',
  ];

  if (result.scoring) {
    lines.push('Category Scores:');
    for (const cat of Object.values(result.scoring.categories)) {
      lines.push(
        `- ${cat.label}: ${cat.score !== null ? `${cat.score}/100` : 'N/A'} [${cat.status}] (${cat.coverage.tested}/${cat.coverage.total} tested)`
      );
    }
    lines.push('');
  }

  if (actionable.length === 0) {
    lines.push('No confirmed failures or warnings found.');
  } else {
    lines.push('Findings Requiring Review:');
    actionable.forEach((item, index) => {
      lines.push(`${index + 1}. [${item.severity}] ${item.category}: ${item.title}`);
      lines.push(`   Evidence: ${item.technicalDetails.join(' | ') || item.description}`);
      lines.push(`   Why it matters: ${item.impact}`);
      lines.push(`   Recommended action: ${item.fix}`);
      lines.push('');
    });
  }

  if (plan.passedItems.length > 0) {
    lines.push('Passed Checks:');
    plan.passedItems.forEach((item) => {
      lines.push(`- ${item.category}: ${item.title}`);
    });
    lines.push('');
  }

  lines.push(`Scope & Limitations: ${plan.scopeNote}`);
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

/**
 * Generates a structured Markdown Fix Brief for developers or AI coding agents,
 * scoped strictly to the active diagnostic focus with exact observed data,
 * copy-paste DNS/config fixes, and explicit untested/scope boundaries.
 */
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
      if (item.manualSteps && item.manualSteps.length > 0) {
        lines.push('- **Steps:**');
        item.manualSteps.forEach((s, idx) => {
          lines.push(`  ${idx + 1}. ${s}`);
        });
      }
      lines.push('');
    });
  }

  // Explicit Scope & Untested Boundaries (prevents AI agents or devs from misreading untested controls)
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
