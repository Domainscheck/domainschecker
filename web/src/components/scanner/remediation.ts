import type { CheckStatus, DomainDiagnosticResult } from '../../types/diagnostics';

export type TechnicalTab = 'dns' | 'email' | 'ssl' | 'security' | 'rdap' | 'redirect' | 'json';

export interface ActionItem {
  id: string;
  category: string;
  severity: CheckStatus;
  title: string;
  description: string;
  impact: string;
  fix: string;
  technicalDetails: string[];
  tab: TechnicalTab;
}

export interface DomainActionPlan {
  headline: string;
  summary: string;
  criticalItems: ActionItem[];
  warningItems: ActionItem[];
  passedItems: ActionItem[];
  unavailableItems: ActionItem[];
  criticalCount: number;
  warningCount: number;
  passedCount: number;
  unavailableCount: number;
}

export function buildDomainActionPlan(result: DomainDiagnosticResult): DomainActionPlan {
  const items: ActionItem[] = [];

  // 1. Website Connection (DNS & Mail)
  if (result.dns.status === 'FAIL') {
    items.push({
      id: 'dns-missing',
      category: 'Website Connection',
      severity: 'FAIL',
      title: 'Your domain is not connected to a live web server',
      description: 'No active DNS records were found for this domain name.',
      impact: 'Visitors cannot load your website and any email sent to your domain will bounce.',
      fix: 'Sign in to your domain registrar, confirm your domain is active, and verify it points to your web host nameservers.',
      technicalDetails: [
        result.dns.notes[0] ?? 'No A, AAAA, MX, NS, or SOA records returned',
      ],
      tab: 'dns',
    });
  } else if (result.dns.status === 'UNAVAILABLE') {
    items.push({
      id: 'dns-unavailable',
      category: 'Website Connection',
      severity: 'UNAVAILABLE',
      title: 'Your domain servers did not respond in time',
      description: 'We could not get a response from the DNS servers for this domain.',
      impact: 'Visitors may see slow page loads or temporary connection errors if your DNS host is experiencing an outage.',
      fix: 'Run this check again in a few minutes. If the issue continues, contact your domain registrar or DNS host.',
      technicalDetails: [result.dns.notes[0] ?? 'DNS lookup timed out'],
      tab: 'dns',
    });
  } else {
    if (result.dns.a.length === 0 && result.dns.aaaa.length === 0) {
      items.push({
        id: 'dns-no-web-ip',
        category: 'Website Connection',
        severity: 'WARN',
        title: 'Main website address is missing a server IP',
        description: 'Your root domain does not publish an A or AAAA record pointing to a web server.',
        impact: 'People typing your domain without www may see an error page instead of your website.',
        fix: 'Add an A record in your DNS settings pointing your root domain (@) to your web hosting server IP address.',
        technicalDetails: [
          `Nameservers: ${result.dns.ns.join(', ') || 'None'}`,
          'Missing apex A and AAAA records',
        ],
        tab: 'dns',
      });
    }
    if (result.dns.ns.length > 0 && result.dns.ns.length < 2) {
      items.push({
        id: 'dns-single-ns',
        category: 'Website Connection',
        severity: 'WARN',
        title: 'Only one nameserver is active for your domain',
        description: 'Your domain relies on a single DNS nameserver with no backup.',
        impact: 'If that single server goes offline for maintenance or an outage, your entire website and email stop working.',
        fix: 'Add at least two nameservers from your DNS provider inside your domain registrar panel.',
        technicalDetails: [`Active NS (${result.dns.ns.length}): ${result.dns.ns.join(', ')}`],
        tab: 'dns',
      });
    }
    if (result.dns.mxReadiness && result.dns.mxReadiness.status === 'FAIL') {
      items.push({
        id: 'dns-mx-unresolvable',
        category: 'Email Delivery',
        severity: 'FAIL',
        title: 'Your MX mail servers do not resolve to a working IP address',
        description: `Published MX mail hosts failed to resolve: ${result.dns.mxReadiness.unresolvableHosts.join(', ')}.`,
        impact: 'Incoming email sent to your domain will bounce because sending servers cannot find your mail host.',
        fix: 'Open your DNS settings and update your MX records to the exact hostnames provided by your email provider.',
        technicalDetails: result.dns.mxReadiness.notes,
        tab: 'dns',
      });
    } else if (
      result.dns.mxReadiness &&
      result.dns.mxReadiness.status === 'WARN' &&
      result.dns.mxReadiness.unresolvableHosts.length > 0
    ) {
      items.push({
        id: 'dns-mx-partial',
        category: 'Email Delivery',
        severity: 'WARN',
        title: 'One or more backup MX mail servers do not resolve',
        description: `Unresolvable MX host(s): ${result.dns.mxReadiness.unresolvableHosts.join(', ')}.`,
        impact: 'If your primary mail server is busy, backup email delivery may fail or stall.',
        fix: 'Remove retired or misspelled backup MX entries from your DNS settings.',
        technicalDetails: result.dns.mxReadiness.notes,
        tab: 'dns',
      });
    }

    if (result.dns.status === 'PASS') {
      items.push({
        id: 'dns-pass',
        category: 'Website Connection',
        severity: 'PASS',
        title: result.dns.mailProvider
          ? `Website connection and ${result.dns.mailProvider} email routing are active`
          : 'Website connection and backup nameservers are healthy',
        description: 'Your domain resolves properly to a live server with backup nameservers.',
        impact: 'Visitors and search engines can reach your website reliably.',
        fix: 'No action needed.',
        technicalDetails: [
          result.dns.a.length > 0 ? `IPv4 (A): ${result.dns.a.join(', ')}` : 'IPv6 active',
          `Nameservers (${result.dns.ns.length}): ${result.dns.ns.slice(0, 3).join(', ')}`,
          ...(result.dns.mailProvider ? [`Mail provider: ${result.dns.mailProvider}`] : []),
        ],
        tab: 'dns',
      });
    }
  }

  // 2. Security Certificate (SSL / HTTPS)
  if (result.ssl.status === 'FAIL') {
    const code = result.ssl.errorCode ?? '';
    if (code === 'CERT_HAS_EXPIRED' || (result.ssl.daysRemaining !== null && result.ssl.daysRemaining <= 0)) {
      items.push({
        id: 'ssl-expired',
        category: 'Security Certificate',
        severity: 'FAIL',
        title: 'Your SSL security certificate has expired',
        description: 'The security certificate that enables HTTPS encryption on your website is past its expiration date.',
        impact: 'Browsers display a full-screen security warning and block most people from visiting your website or completing purchases.',
        fix: 'Open your web hosting panel or CDN dashboard, renew your SSL certificate immediately, and make sure automatic renewal is turned on.',
        technicalDetails: [
          `Error: ${code || 'CERT_HAS_EXPIRED'}`,
          ...(result.ssl.validTo ? [`Expired on: ${result.ssl.validTo.slice(0, 10)}`] : []),
          ...(result.ssl.issuer ? [`Issuer: ${result.ssl.issuer}`] : []),
        ],
        tab: 'ssl',
      });
    } else if (code === 'ERR_TLS_CERT_ALTNAME_INVALID') {
      items.push({
        id: 'ssl-mismatch',
        category: 'Security Certificate',
        severity: 'FAIL',
        title: 'Your SSL certificate does not match this website address',
        description: 'The installed SSL certificate was issued for a different domain name.',
        impact: 'Visitors see a browser privacy warning claiming your connection is not private.',
        fix: 'Reissue your SSL certificate in your hosting or CDN dashboard so it covers both your main domain and your www address.',
        technicalDetails: [
          `Error: ${code}`,
          ...(result.ssl.subject ? [`Certificate subject: ${result.ssl.subject}`] : []),
          ...(result.ssl.sans.length > 0 ? [`Covered domains: ${result.ssl.sans.slice(0, 5).join(', ')}`] : []),
        ],
        tab: 'ssl',
      });
    } else if (code === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' || code === 'DEPTH_ZERO_SELF_SIGNED_CERT') {
      items.push({
        id: 'ssl-chain',
        category: 'Security Certificate',
        severity: 'FAIL',
        title: 'Your SSL certificate is untrusted or incomplete',
        description: 'Your server is using a self-signed certificate or forgot to include its intermediate trust certificate.',
        impact: 'Mobile browsers, apps, and payment tools will reject secure connections to your website.',
        fix: 'Install a trusted public SSL certificate (such as Let\'s Encrypt) and configure your server to send the full certificate chain bundle.',
        technicalDetails: [
          `Error: ${code}`,
          `Chain length: ${result.ssl.chainLength}`,
          ...(result.ssl.issuer ? [`Issuer: ${result.ssl.issuer}`] : []),
        ],
        tab: 'ssl',
      });
    } else if (code === 'ECONNREFUSED') {
      items.push({
        id: 'ssl-refused',
        category: 'Security Certificate',
        severity: 'FAIL',
        title: 'Your website is not accepting secure HTTPS connections',
        description: 'Your web server actively refused a secure HTTPS connection on port 443.',
        impact: 'Visitors cannot load your website securely and browsers label it as Not Secure.',
        fix: 'Enable SSL / HTTPS inside your web hosting panel and confirm your server firewall allows HTTPS traffic.',
        technicalDetails: ['Error: ECONNREFUSED on port 443'],
        tab: 'ssl',
      });
    } else {
      items.push({
        id: 'ssl-fail-generic',
        category: 'Security Certificate',
        severity: 'FAIL',
        title: 'Your website SSL certificate failed verification',
        description: 'Browsers could not establish a trusted encrypted connection to your website.',
        impact: 'Visitors may see a security warning or fail to load your website completely.',
        fix: 'Open your hosting or CDN SSL settings, check the certificate status, and reissue it if needed.',
        technicalDetails: [
          `Error: ${code || 'SSL_VERIFICATION_FAILED'}`,
          ...(result.ssl.notes[0] ? [result.ssl.notes[0]] : []),
        ],
        tab: 'ssl',
      });
    }
  } else if (result.ssl.status === 'WARN') {
    items.push({
      id: 'ssl-expiring',
      category: 'Security Certificate',
      severity: 'WARN',
      title:
        result.ssl.daysRemaining !== null
          ? `Your SSL certificate expires in ${result.ssl.daysRemaining} days`
          : 'Your SSL certificate needs attention soon',
      description: 'Your HTTPS certificate works today, but its renewal deadline is approaching quickly.',
      impact: 'If automatic renewal does not run in time, visitors will be locked out with a browser security warning.',
      fix: 'Check your hosting or CDN SSL settings today to make sure automatic renewal is enabled, or renew the certificate manually.',
      technicalDetails: [
        ...(result.ssl.validTo ? [`Expires on: ${result.ssl.validTo.slice(0, 10)}`] : []),
        ...(result.ssl.issuer ? [`Issuer: ${result.ssl.issuer}`] : []),
      ],
      tab: 'ssl',
    });
  } else if (result.ssl.status === 'UNAVAILABLE') {
    items.push({
      id: 'ssl-unavailable',
      category: 'Security Certificate',
      severity: 'UNAVAILABLE',
      title: 'Could not reach your website over HTTPS',
      description: 'The server did not respond in time when checking your SSL certificate.',
      impact: 'If your website is down or blocking HTTPS connections, visitors will not be able to reach it.',
      fix: 'Open your website with https:// in a browser to confirm it loads, then run this check again.',
      technicalDetails: [`Status: ${result.ssl.errorCode ?? 'Timed out'}`],
      tab: 'ssl',
    });
  } else {
    items.push({
      id: 'ssl-pass',
      category: 'Security Certificate',
      severity: 'PASS',
      title:
        result.ssl.daysRemaining !== null
          ? `SSL certificate is valid (${result.ssl.daysRemaining} days left)`
          : 'SSL certificate is valid and trusted',
      description: 'Your website uses a valid, trusted HTTPS certificate with modern encryption.',
      impact: 'Visitors see a trusted connection and their data is encrypted.',
      fix: 'No action needed.',
      technicalDetails: [
        ...(result.ssl.protocol ? [`Protocol: ${result.ssl.protocol}`] : []),
        ...(result.ssl.issuer ? [`Issuer: ${result.ssl.issuer}`] : []),
        ...(result.ssl.validTo ? [`Expires: ${result.ssl.validTo.slice(0, 10)}`] : []),
      ],
      tab: 'ssl',
    });
  }

  // 3. Email Safety (SPF & DMARC)
  if (result.emailAuth.spf.status === 'FAIL') {
    if (!result.emailAuth.spf.record) {
      items.push({
        id: 'spf-missing',
        category: 'Email Delivery',
        severity: 'FAIL',
        title: 'No SPF email sender record found',
        description: 'Your domain does not publish an SPF rule listing which services are allowed to send email for you.',
        impact: 'Gmail, Outlook, and Yahoo are far more likely to send your invoices, order confirmations, and newsletters to spam.',
        fix: 'Open your DNS settings and add a TXT record for SPF provided by your email service (such as Google Workspace, Microsoft 365, or your web host).',
        technicalDetails: ['Missing v=spf1 TXT record at root domain'],
        tab: 'email',
      });
    } else if (result.emailAuth.spf.loopDetected) {
      items.push({
        id: 'spf-loop',
        category: 'Email Delivery',
        severity: 'FAIL',
        title: 'Your SPF email rule contains a circular loop',
        description: 'One of the included domains in your SPF record points back to an earlier domain in the same chain.',
        impact: 'Inbox providers automatically fail looped SPF records, which can block or spam-folder your legitimate emails.',
        fix: 'Edit your SPF TXT record in DNS settings and remove the repeated include or redirect reference causing the loop.',
        technicalDetails: [
          `Loop path: ${result.emailAuth.spf.loopPath?.join(' -> ') ?? 'Circular reference'}`,
          `Current SPF: ${result.emailAuth.spf.record}`,
        ],
        tab: 'email',
      });
    } else if (result.emailAuth.spf.lookupCount > result.emailAuth.spf.maxLookups) {
      items.push({
        id: 'spf-limit',
        category: 'Email Delivery',
        severity: 'FAIL',
        title: `Your SPF email rule exceeds the 10-lookup limit (${result.emailAuth.spf.lookupCount}/10)`,
        description: 'Too many third-party email tools are chained inside your SPF record.',
        impact: 'Mail providers treat SPF records over 10 lookups as broken, sending real customer emails to spam.',
        fix: 'Remove old email marketing or CRM tools you no longer use from your SPF TXT record, or send marketing campaigns from a dedicated subdomain.',
        technicalDetails: [
          `SPF lookups: ${result.emailAuth.spf.lookupCount}/${result.emailAuth.spf.maxLookups}`,
          `Current SPF: ${result.emailAuth.spf.record}`,
        ],
        tab: 'email',
      });
    } else {
      items.push({
        id: 'spf-fail',
        category: 'Email Delivery',
        severity: 'FAIL',
        title: 'Your SPF email rule has a configuration error',
        description: result.emailAuth.spf.notes[0] ?? 'Your SPF TXT record violates email authentication rules.',
        impact: 'Email providers may reject or flag messages sent from your domain as untrusted.',
        fix: 'Keep only one v=spf1 TXT record in your DNS settings and end it with ~all or -all (never +all).',
        technicalDetails: [
          ...(result.emailAuth.spf.notes.length > 0 ? result.emailAuth.spf.notes : []),
          `Current SPF: ${result.emailAuth.spf.record}`,
        ],
        tab: 'email',
      });
    }
  } else if (result.emailAuth.spf.status === 'WARN') {
    const nearLimit = result.emailAuth.spf.lookupCount >= 8;
    items.push({
      id: 'spf-warn',
      category: 'Email Delivery',
      severity: 'WARN',
      title: nearLimit
        ? `Your SPF email rule is close to the 10-lookup limit (${result.emailAuth.spf.lookupCount}/10)`
        : 'Your SPF email rule does not clearly block unapproved senders',
      description: nearLimit
        ? 'You are currently using most of the 10 allowed DNS lookups in your SPF record.'
        : 'Your SPF record uses a neutral or missing ending rule.',
      impact: nearLimit
        ? 'Connecting one more newsletter or support app could push you past 10 lookups and break email delivery.'
        : 'Unauthorized senders are not clearly flagged, making your domain easier to spoof.',
      fix: nearLimit
        ? 'Review your SPF TXT record in DNS settings and clean out any email tools you no longer use.'
        : 'Update the end of your SPF TXT record to ~all or -all in your DNS settings.',
      technicalDetails: [
        `SPF lookups: ${result.emailAuth.spf.lookupCount}/${result.emailAuth.spf.maxLookups}`,
        ...(result.emailAuth.spf.record ? [`Current SPF: ${result.emailAuth.spf.record}`] : []),
      ],
      tab: 'email',
    });
  }

  if (result.emailAuth.dmarc.status === 'FAIL') {
    const isMissing = result.emailAuth.dmarc.policy === 'missing';
    items.push({
      id: 'dmarc-fail',
      category: 'Email Delivery',
      severity: 'FAIL',
      title: isMissing
        ? 'No DMARC anti-spoofing policy found'
        : 'Your DMARC email policy has a syntax error',
      description: isMissing
        ? 'Your domain has no _dmarc TXT record telling inbox providers how to handle fake emails.'
        : 'Your _dmarc TXT record is invalid or duplicated.',
      impact: 'Scammers can impersonate your domain name, and Gmail or Yahoo may filter your real emails into spam.',
      fix: 'Add a single TXT record named _dmarc in your DNS settings (for example: v=DMARC1; p=quarantine; rua=mailto:you@yourdomain.com).',
      technicalDetails: [
        `Host: _dmarc.${result.domain}`,
        result.emailAuth.dmarc.record ?? 'No v=DMARC1 record found',
      ],
      tab: 'email',
    });
  } else if (result.emailAuth.dmarc.status === 'WARN') {
    const isNone = result.emailAuth.dmarc.policy === 'none';
    items.push({
      id: 'dmarc-warn',
      category: 'Email Delivery',
      severity: 'WARN',
      title: isNone
        ? 'DMARC is only monitoring, not blocking spoofed emails yet'
        : 'DMARC protection only applies to part of your email',
      description: isNone
        ? 'Your DMARC record is set to p=none, which observes failures without stopping fake messages.'
        : `Your DMARC policy currently enforces only ${result.emailAuth.dmarc.pct ?? 0}% of messages.`,
      impact: 'Fake emails pretending to come from your business can still reach customer inboxes.',
      fix: 'Once you verify your regular email services pass SPF and DKIM, update your _dmarc TXT record to p=quarantine or p=reject at 100%.',
      technicalDetails: [
        `Host: _dmarc.${result.domain}`,
        result.emailAuth.dmarc.record ?? `p=${result.emailAuth.dmarc.policy}`,
      ],
      tab: 'email',
    });
  }

  if (result.emailAuth.status === 'PASS') {
    items.push({
      id: 'email-pass',
      category: 'Email Delivery',
      severity: 'PASS',
      title: 'SPF and DMARC email protections are active',
      description: 'Your domain verifies approved email senders and instructs inbox providers to block spoofed messages.',
      impact: 'Your emails are more likely to reach the inbox and your brand is better protected from impersonation.',
      fix: 'No action needed.',
      technicalDetails: [
        `SPF: ${result.emailAuth.spf.lookupCount}/${result.emailAuth.spf.maxLookups} lookups (${result.emailAuth.spf.allQualifier})`,
        `DMARC: p=${result.emailAuth.dmarc.policy}`,
      ],
      tab: 'email',
    });
  }

  // 4. Page Redirects (HTTP -> HTTPS)
  if (result.redirect.status === 'FAIL') {
    if (result.redirect.loopDetected) {
      items.push({
        id: 'redirect-loop',
        category: 'Page Redirects',
        severity: 'FAIL',
        title: 'Your website is stuck in a redirect loop',
        description: 'Your homepage keeps forwarding visitors back and forth between the same URLs.',
        impact: 'Visitors see a "Too Many Redirects" error and cannot load your website at all.',
        fix: 'Check for conflicting HTTPS or www redirect rules between your web host, WordPress settings, and CDN (for example, set CDN SSL mode to Full Strict).',
        technicalDetails: result.redirect.hops.map(
          (h, i) => `Step ${i + 1}: HTTP ${h.statusCode} ${h.url}${h.location ? ` -> ${h.location}` : ''}`
        ),
        tab: 'redirect',
      });
    } else if (result.redirect.maxHopsExceeded) {
      items.push({
        id: 'redirect-hops',
        category: 'Page Redirects',
        severity: 'FAIL',
        title: 'Too many redirects before your website loads',
        description: 'Your domain bounced through more than 5 redirects without reaching a final page.',
        impact: 'Browsers and search engines stop following long redirect chains, causing visitors to see an error.',
        fix: 'Simplify your redirect rules so http:// goes directly to your final https:// homepage in one permanent 301 step.',
        technicalDetails: result.redirect.hops.map(
          (h, i) => `Step ${i + 1}: HTTP ${h.statusCode} ${h.url}${h.location ? ` -> ${h.location}` : ''}`
        ),
        tab: 'redirect',
      });
    } else {
      items.push({
        id: 'redirect-error',
        category: 'Page Redirects',
        severity: 'FAIL',
        title: `Your website returned a server error (HTTP ${result.redirect.finalStatusCode ?? '5xx'})`,
        description: 'When visitors load your homepage, your web server responds with an error page.',
        impact: 'People visiting your website see an error message instead of your content.',
        fix: 'Sign in to your hosting dashboard and check recent plugin updates, server logs, or billing status.',
        technicalDetails: [
          `Final URL: ${result.redirect.finalUrl ?? result.redirect.startUrl}`,
          `Status: HTTP ${result.redirect.finalStatusCode ?? 'Error'}`,
        ],
        tab: 'redirect',
      });
    }
  } else if (result.redirect.status === 'WARN') {
    if (!result.redirect.upgradesToHttps) {
      items.push({
        id: 'redirect-no-https',
        category: 'Page Redirects',
        severity: 'WARN',
        title: 'Visitors typing http:// are not redirected to secure https://',
        description: 'Your site still loads over unencrypted http:// instead of automatically upgrading to https://.',
        impact: 'Visitors may see a "Not Secure" label in their browser and Google prefers HTTPS for search rankings.',
        fix: 'Enable "Force HTTPS" or add a permanent 301 redirect from http:// to https:// in your hosting or CDN panel.',
        technicalDetails: [
          `Start: ${result.redirect.startUrl}`,
          `Final URL: ${result.redirect.finalUrl ?? 'HTTP'} (HTTP ${result.redirect.finalStatusCode ?? 'N/A'})`,
        ],
        tab: 'redirect',
      });
    } else {
      items.push({
        id: 'redirect-warn',
        category: 'Page Redirects',
        severity: 'WARN',
        title: 'Your redirect path has extra steps or an unexpected response',
        description: result.redirect.notes[0] ?? 'Your homepage redirect chain could be cleaner.',
        impact: 'Extra redirect steps slow down first-time page loads on mobile and can weaken SEO signals.',
        fix: 'Point http:// directly to your final https:// address using one permanent 301 redirect.',
        technicalDetails: [
          `Steps: ${result.redirect.hopCount}`,
          `Final URL: ${result.redirect.finalUrl ?? 'N/A'} (HTTP ${result.redirect.finalStatusCode ?? 'N/A'})`,
        ],
        tab: 'redirect',
      });
    }
  } else if (result.redirect.status === 'PASS') {
    items.push({
      id: 'redirect-pass',
      category: 'Page Redirects',
      severity: 'PASS',
      title: 'Visitors are redirected smoothly to HTTPS',
      description: 'Plain http:// visits upgrade cleanly to your secure https:// homepage.',
      impact: 'Visitors land on the secure version of your site quickly without extra delays.',
      fix: 'No action needed.',
      technicalDetails: [
        `${result.redirect.hopCount} step(s) -> ${result.redirect.finalUrl ?? 'HTTPS'} (HTTP ${result.redirect.finalStatusCode ?? 200})`,
      ],
      tab: 'redirect',
    });
  }

  // 5. Website Safety (Threat lists, Mail-IP DNSBLs, HTTP Headers, HSTS, DNSSEC, CAA)
  if (result.security.dnsbl && result.security.dnsbl.hits.length > 0) {
    const isCritical = result.security.dnsbl.status === 'FAIL';
    const isUceOnly =
      !isCritical &&
      result.security.dnsbl.hits.every((h) => h.list === 'dnsbl-1.uceprotect.net');

    items.push({
      id: 'security-dnsbl',
      category: 'Email Blacklists',
      severity: isCritical ? 'FAIL' : 'WARN',
      title: isUceOnly
        ? 'Mail IP flagged on UCEPROTECT Level 1 (secondary blacklist)'
        : 'Your mail server IP is listed on a major email blacklist',
      description: result.security.dnsbl.note,
      impact: isUceOnly
        ? 'Major providers like Gmail and Microsoft generally do not block on UCEPROTECT alone, but some corporate mail filters may score your mail higher for spam.'
        : 'Receiving mail servers (Gmail, Outlook, corporate filters) actively block or spam-folder emails sent from blacklisted IPs.',
      fix: isUceOnly
        ? 'Check outbound mail volume for unusual spikes; UCEPROTECT Level 1 auto-expires after 7 days with no new spam reports. Never pay third-party whitelisting fees.'
        : 'Contact your email or hosting provider to stop any outbound spam, clean compromised accounts, and request delisting from the affected DNSBL(s).',
      technicalDetails: result.security.dnsbl.hits.map(
        (h) => `${h.ip} listed on ${h.list} (code ${h.code})`
      ),
      tab: 'security',
    });
  }

  if (result.security.threatIntel.listed) {
    items.push({
      id: 'security-threat',
      category: 'Website Safety',
      severity: 'FAIL',
      title: 'Your domain is flagged on an active malware or phishing list',
      description: 'Public threat lists currently report malicious or phishing activity linked to this domain.',
      impact: 'Web browsers, antivirus tools, and email filters may block visitors from opening your website.',
      fix: 'Scan your website files, WordPress plugins, and user accounts immediately for unauthorized changes, clean any compromised content, and request delisting.',
      technicalDetails: [`Flagged by: ${result.security.threatIntel.sources.join(', ')}`],
      tab: 'security',
    });
  } else if (result.security.status === 'WARN' || (result.security.status === 'FAIL' && result.security.dnsbl?.status === 'FAIL')) {
    const missingShields: string[] = [];
    if (!result.security.hsts.present && result.security.hsts.status !== 'UNAVAILABLE') {
      missingShields.push('HSTS');
    }
    if (result.security.httpHeaders && result.security.httpHeaders.missing.length > 0) {
      missingShields.push(...result.security.httpHeaders.missing);
    }
    if (!result.security.dnssec.hasDsRecord && result.security.dnssec.status !== 'UNAVAILABLE') {
      missingShields.push('DNSSEC');
    }
    if (result.security.caa.records.length === 0) {
      missingShields.push('CAA');
    }

    if (missingShields.length > 0) {
      items.push({
        id: 'security-shields',
        category: 'Website Safety',
        severity: 'WARN',
        title:
          missingShields.length === 1
            ? `Missing 1 recommended security setting (${missingShields[0]})`
            : `Missing ${missingShields.length} recommended security headers or DNS locks`,
        description: 'Your domain is clean on malware/phishing lists, but key browser security headers or DNS locks are not enabled.',
        impact: 'Missing headers like CSP, X-Frame-Options, and HSTS leave visitors more exposed to clickjacking, script injection, and downgrade attacks.',
        fix: `Enable ${missingShields.join(', ')} in your web server, CDN (such as Cloudflare Transform Rules), or registrar security settings.`,
        technicalDetails: [`Missing: ${missingShields.join(', ')}`],
        tab: 'security',
      });
    }
  } else if (result.security.status === 'PASS') {
    items.push({
      id: 'security-pass',
      category: 'Website Safety',
      severity: 'PASS',
      title: 'Clean reputation with email blacklists and security headers passing',
      description: 'Your domain and mail IPs are clean on public blacklists, with HSTS, CSP, X-Frame-Options, X-Content-Type-Options, DNSSEC, and CAA active.',
      impact: 'Visitors, email delivery, and domain settings have strong protection.',
      fix: 'No action needed.',
      technicalDetails: [
        'Malware/phishing: Clean',
        ...(result.security.dnsbl ? [`Mail DNSBL: ${result.security.dnsbl.note}`] : []),
      ],
      tab: 'security',
    });
  }

  // 6. Domain Renewal (RDAP / WHOIS)
  if (result.rdap.status === 'FAIL') {
    items.push({
      id: 'rdap-expired',
      category: 'Domain Renewal',
      severity: 'FAIL',
      title: 'Your domain registration has expired',
      description: 'The public domain registry reports that this domain name has passed its expiration date.',
      impact: 'Your website and email can go completely offline and you risk losing ownership of the domain name.',
      fix: 'Sign in to your domain registrar right now to renew your domain and update your payment card.',
      technicalDetails: [
        ...(result.rdap.expiresAt ? [`Expired on: ${result.rdap.expiresAt.slice(0, 10)}`] : ['Domain expired']),
        ...(result.rdap.registrar ? [`Registrar: ${result.rdap.registrar}`] : []),
      ],
      tab: 'rdap',
    });
  } else if (result.rdap.status === 'WARN') {
    items.push({
      id: 'rdap-expiring',
      category: 'Domain Renewal',
      severity: 'WARN',
      title:
        result.rdap.daysUntilExpiry !== null
          ? `Your domain registration expires in ${result.rdap.daysUntilExpiry} days`
          : 'Your domain registration expires soon',
      description: 'Your domain renewal date is coming up within the next 30 days.',
      impact: 'If auto-renew fails because of an expired credit card, your entire website and email will stop working.',
      fix: 'Log in to your domain registrar today, verify auto-renew is turned on, and confirm your billing card is current.',
      technicalDetails: [
        ...(result.rdap.expiresAt ? [`Expires on: ${result.rdap.expiresAt.slice(0, 10)}`] : []),
        ...(result.rdap.registrar ? [`Registrar: ${result.rdap.registrar}`] : []),
      ],
      tab: 'rdap',
    });
  } else if (result.rdap.status === 'UNAVAILABLE') {
    items.push({
      id: 'rdap-unavailable',
      category: 'Domain Renewal',
      severity: 'UNAVAILABLE',
      title: 'Domain renewal date is not shared publicly',
      description: 'The registry for this domain extension hides public expiration dates.',
      impact: 'We cannot automatically remind you of your renewal date from public lookup data.',
      fix: 'Sign in directly to your domain registrar dashboard to double-check your renewal date and auto-renew setting.',
      technicalDetails: ['Registry did not return expiration metadata'],
      tab: 'rdap',
    });
  } else if (result.rdap.status === 'PASS') {
    items.push({
      id: 'rdap-pass',
      category: 'Domain Renewal',
      severity: 'PASS',
      title:
        result.rdap.daysUntilExpiry !== null
          ? `Domain registration is active (${result.rdap.daysUntilExpiry} days left)`
          : 'Domain registration is active',
      description: 'Your domain is registered and well ahead of its renewal deadline.',
      impact: 'No immediate risk of accidental expiration.',
      fix: 'No action needed.',
      technicalDetails: [
        ...(result.rdap.registrar ? [`Registrar: ${result.rdap.registrar}`] : []),
        ...(result.rdap.expiresAt ? [`Expires on: ${result.rdap.expiresAt.slice(0, 10)}`] : []),
      ],
      tab: 'rdap',
    });
  }

  const criticalItems = items.filter((i) => i.severity === 'FAIL');
  const warningItems = items.filter((i) => i.severity === 'WARN');
  const passedItems = items.filter((i) => i.severity === 'PASS');
  const unavailableItems = items.filter((i) => i.severity === 'UNAVAILABLE');

  let headline = 'Everything looks healthy on your website';
  let summary =
    'All major checks passed. Your website connects reliably, loads over a valid HTTPS certificate, and protects your email.';

  if (criticalItems.length > 0) {
    headline =
      criticalItems.length === 1
        ? '1 critical issue needs immediate attention'
        : `${criticalItems.length} critical issues need immediate attention`;
    summary =
      warningItems.length > 0
        ? `Fix the critical problem(s) below first to prevent downtime, browser warnings, or missed emails. There are also ${warningItems.length} warning(s) worth reviewing.`
        : 'Fix the critical problem(s) below first to prevent downtime, browser warnings, or missed emails.';
  } else if (warningItems.length > 0) {
    headline =
      warningItems.length === 1
        ? 'Your website is working, with 1 warning to review'
        : `Your website is working, with ${warningItems.length} warnings to review`;
    summary =
      'Nothing critical is broken right now, but addressing the warnings below will strengthen your security and email reliability.';
  } else if (result.overallStatus === 'UNAVAILABLE') {
    headline = 'We could not complete the check for this website';
    summary =
      'The website or its domain servers did not respond in time. Double-check the address spelling and try scanning again.';
  }

  return {
    headline,
    summary,
    criticalItems,
    warningItems,
    passedItems,
    unavailableItems,
    criticalCount: criticalItems.length,
    warningCount: warningItems.length,
    passedCount: passedItems.length,
    unavailableCount: unavailableItems.length,
  };
}

export function buildIssueDeveloperNote(domain: string, item: ActionItem): string {
  const severityLabel =
    item.severity === 'FAIL'
      ? 'CRITICAL'
      : item.severity === 'WARN'
        ? 'WARNING'
        : item.severity === 'UNAVAILABLE'
          ? 'UNAVAILABLE'
          : 'PASSED';

  const lines: string[] = [
    `Website Issue to Fix: ${domain}`,
    `Severity: ${severityLabel} (${item.category})`,
    `Issue: ${item.title}`,
    '',
    `What is wrong: ${item.description}`,
    `Impact: ${item.impact}`,
    `Recommended fix: ${item.fix}`,
  ];

  if (item.technicalDetails.length > 0) {
    lines.push('', 'Technical details:');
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

  const lines: string[] = [
    `Website Health Report: ${result.domain}`,
    `Health Score: ${result.score}/100 (${plan.criticalCount} critical, ${plan.warningCount} warnings, ${plan.passedCount} passed)`,
    `Summary: ${plan.headline}. ${plan.summary}`,
    '',
  ];

  if (actionable.length === 0) {
    lines.push('No critical issues or warnings found.');
  } else {
    lines.push('Issues to Fix:');
    actionable.forEach((item, index) => {
      const tag = item.severity === 'FAIL' ? 'CRITICAL' : 'WARNING';
      lines.push(`${index + 1}. [${tag}] ${item.category}: ${item.title}`);
      lines.push(`   What is wrong: ${item.description}`);
      lines.push(`   Why it matters: ${item.impact}`);
      lines.push(`   How to fix: ${item.fix}`);
      if (item.technicalDetails.length > 0) {
        lines.push(`   Technical details: ${item.technicalDetails.join(' | ')}`);
      }
      lines.push('');
    });
  }

  lines.push('Checked with domainschecker.net');
  return lines.join('\n');
}
