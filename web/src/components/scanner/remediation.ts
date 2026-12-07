import type { CheckStatus, DomainDiagnosticResult } from '../../types/diagnostics';

export type TechnicalTab = 'dns' | 'email' | 'ssl' | 'security' | 'rdap' | 'redirect' | 'json';

export type ActionUrgency = 'Action needed' | 'Recommended' | 'Optional' | 'No action needed';

export interface ActionItem {
  id: string;
  category: string;
  severity: CheckStatus;
  actionNeeded: ActionUrgency;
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
  scopeNote: string;
  criticalItems: ActionItem[];
  warningItems: ActionItem[];
  optionalItems: ActionItem[];
  passedItems: ActionItem[];
  unavailableItems: ActionItem[];
  criticalCount: number;
  warningCount: number;
  optionalCount: number;
  passedCount: number;
  unavailableCount: number;
}

export const HONEST_SCOPE_NOTE =
  'This report checks your domain foundation: website reachability, HTTPS connection, email delivery settings, safety reputation, and domain renewal. It does not audit page content, design, site speed, or Google AdSense eligibility.';

function formatDaysReadable(days: number): string {
  if (days >= 365) {
    const yrs = (days / 365.25).toFixed(1).replace(/\.0$/, '');
    return `${yrs} years`;
  }
  return `${days} ${days === 1 ? 'day' : 'days'}`;
}

export function buildDomainActionPlan(result: DomainDiagnosticResult): DomainActionPlan {
  const items: ActionItem[] = [];

  // 1. Website Connection (DNS & Mail Routing)
  if (result.dns.status === 'FAIL') {
    items.push({
      id: 'dns-missing',
      category: 'Website Connection',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: 'Your domain is not connected to a working web server',
      description:
        'Browsers use domain records (DNS) like a phonebook to find where your website lives. Right now, no active records were returned for this domain.',
      impact:
        'Visitors cannot open your website at all, and any business emails sent to your domain address will fail to arrive.',
      fix: 'Sign in to the company where you bought your domain (your registrar), confirm the domain is active and paid, and verify it points to your web host nameservers.',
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
      actionNeeded: 'Recommended',
      title: 'Your domain servers did not respond in time',
      description:
        'The servers responsible for looking up your domain address took too long to answer our check.',
      impact:
        'If your DNS host is having an outage, visitors may see slow page loads or temporary connection errors.',
      fix: 'Run this check again in a few minutes. If the problem continues, contact your domain registrar or web host support.',
      technicalDetails: [result.dns.notes[0] ?? 'DNS lookup timed out'],
      tab: 'dns',
    });
  } else {
    if (result.dns.a.length === 0 && result.dns.aaaa.length === 0) {
      items.push({
        id: 'dns-no-web-ip',
        category: 'Website Connection',
        severity: 'WARN',
        actionNeeded: 'Recommended',
        title: 'Your main address without "www" is not pointing to a web server',
        description:
          'Your root domain does not publish a web server address (A or AAAA record), even if your "www" version works.',
        impact:
          'People who type your website address without "www" in front may see an error page instead of your site.',
        fix: 'Open your DNS settings at your registrar or web host and add an A record pointing your root domain (@) to your web hosting server IP address.',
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
        actionNeeded: 'Recommended',
        title: 'Your domain has only one DNS server with no backup',
        description:
          'Most domains list at least two DNS nameservers so a second server takes over automatically if one goes down.',
        impact:
          'If that single server goes offline for maintenance or an outage, your website and email will stop working until it comes back.',
        fix: 'Sign in to your domain registrar and add the secondary nameserver provided by your web host or DNS provider.',
        technicalDetails: [`Active NS (${result.dns.ns.length}): ${result.dns.ns.join(', ')}`],
        tab: 'dns',
      });
    }
    if (result.dns.mxReadiness && result.dns.mxReadiness.status === 'FAIL') {
      items.push({
        id: 'dns-mx-unresolvable',
        category: 'Email Delivery',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: 'Your email inbox routing points to a server that cannot be found',
        description: `Your domain lists mail servers (${result.dns.mxReadiness.unresolvableHosts.join(', ')}) that do not resolve to a live address.`,
        impact:
          'Customer inquiries, order replies, and password resets sent to your domain email addresses will bounce back undelivered.',
        fix: 'Open your DNS settings and replace your MX records with the exact mail server addresses provided by your email provider (such as Google Workspace, Microsoft 365, or Zoho).',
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
        actionNeeded: 'Recommended',
        title: 'One of your backup email servers cannot be found',
        description: `A secondary mail server listed in your DNS settings (${result.dns.mxReadiness.unresolvableHosts.join(', ')}) does not resolve.`,
        impact:
          'Your main inbox still works, but backup delivery could stall if your primary email server is briefly busy.',
        fix: 'Open your DNS settings and remove any old or misspelled backup MX entries.',
        technicalDetails: result.dns.mxReadiness.notes,
        tab: 'dns',
      });
    }

    if (result.dns.status === 'PASS') {
      items.push({
        id: 'dns-pass',
        category: 'Website Connection',
        severity: 'PASS',
        actionNeeded: 'No action needed',
        title: result.dns.mailProvider
          ? `Website connection and ${result.dns.mailProvider} email routing are working`
          : 'Website connection and backup DNS servers are working properly',
        description:
          'Your domain points cleanly to a live web server and has backup nameservers active.',
        impact: 'Visitors can reliably reach your website address.',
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

  // 2. HTTPS Security Lock (SSL / TLS Certificate)
  if (result.ssl.status === 'FAIL') {
    const code = result.ssl.errorCode ?? '';
    if (
      code === 'CERT_HAS_EXPIRED' ||
      (result.ssl.daysRemaining !== null && result.ssl.daysRemaining <= 0)
    ) {
      items.push({
        id: 'ssl-expired',
        category: 'HTTPS Connection',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: 'Your website HTTPS security certificate has expired',
        description:
          'The digital certificate that enables the secure HTTPS connection for your website is past its expiration date.',
        impact:
          'Chrome, Safari, and Edge show a full-screen "Your connection is not private" warning, causing most visitors to leave immediately.',
        fix: 'Log in to your web hosting panel or CDN dashboard today, renew your SSL certificate, and turn on automatic renewal so it does not expire again.',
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
        category: 'HTTPS Connection',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: 'Your HTTPS certificate is issued for a different domain name',
        description:
          'Your web server is presenting a security certificate that does not list this exact website address.',
        impact:
          'Visitors see a browser warning saying the connection is not private and may assume the website is unsafe.',
        fix: 'Open your hosting or CDN SSL settings and reissue the certificate so it covers both your main domain and your "www" address.',
        technicalDetails: [
          `Error: ${code}`,
          ...(result.ssl.subject ? [`Certificate subject: ${result.ssl.subject}`] : []),
          ...(result.ssl.sans.length > 0
            ? [`Covered domains: ${result.ssl.sans.slice(0, 5).join(', ')}`]
            : []),
        ],
        tab: 'ssl',
      });
    } else if (
      code === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' ||
      code === 'DEPTH_ZERO_SELF_SIGNED_CERT'
    ) {
      items.push({
        id: 'ssl-chain',
        category: 'HTTPS Connection',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: 'Your HTTPS certificate is self-signed or missing part of its trust chain',
        description:
          'Browsers need a complete certificate chain from a recognized certificate authority to verify your website automatically.',
        impact:
          'Mobile browsers, checkout tools, and many desktop browsers may reject connections or show a security warning.',
        fix: "Install a free trusted SSL certificate (such as Let's Encrypt) through your web host and ask your host to include the full intermediate certificate chain.",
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
        category: 'HTTPS Connection',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: 'Your website is not accepting secure HTTPS connections',
        description:
          'Your web server refused a secure HTTPS connection on the standard web security port (443).',
        impact:
          'Visitors cannot load your site securely and modern browsers mark plain HTTP pages as "Not Secure."',
        fix: 'Sign in to your web hosting panel, enable SSL / HTTPS for your domain, and verify your hosting firewall allows HTTPS traffic.',
        technicalDetails: ['Error: ECONNREFUSED on port 443'],
        tab: 'ssl',
      });
    } else {
      items.push({
        id: 'ssl-fail-generic',
        category: 'HTTPS Connection',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: 'Your website HTTPS certificate could not be verified',
        description:
          'Browsers could not complete a trusted encrypted connection to your website.',
        impact:
          'Visitors may encounter a browser security warning or fail to load your website.',
        fix: 'Open your web hosting or CDN SSL settings, check whether your certificate is active, and reissue it if needed.',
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
      category: 'HTTPS Connection',
      severity: 'WARN',
      actionNeeded: 'Recommended',
      title:
        result.ssl.daysRemaining !== null
          ? `Your HTTPS security certificate expires in ${formatDaysReadable(result.ssl.daysRemaining)}`
          : 'Your HTTPS security certificate is approaching renewal',
      description:
        'Your website loads securely today, but the certificate expiration date is less than 30 days away.',
      impact:
        'If automatic renewal does not run before the deadline, browsers will start blocking visitors with a security warning.',
      fix: 'Check your hosting or CDN SSL dashboard to confirm auto-renewal is enabled (many hosts like Cloudflare and Let\'s Encrypt renew automatically 15 to 30 days early).',
      technicalDetails: [
        ...(result.ssl.validTo ? [`Expires on: ${result.ssl.validTo.slice(0, 10)}`] : []),
        ...(result.ssl.issuer ? [`Issuer: ${result.ssl.issuer}`] : []),
      ],
      tab: 'ssl',
    });
  } else if (result.ssl.status === 'UNAVAILABLE') {
    items.push({
      id: 'ssl-unavailable',
      category: 'HTTPS Connection',
      severity: 'UNAVAILABLE',
      actionNeeded: 'Recommended',
      title: 'Could not reach your website over HTTPS during this check',
      description:
        'Your server did not respond in time when we tried to inspect your HTTPS certificate.',
      impact:
        'If your site is offline or blocking secure requests, visitors will not be able to reach it.',
      fix: 'Open your website with https:// in a browser to confirm it loads normally, then run this check again.',
      technicalDetails: [`Status: ${result.ssl.errorCode ?? 'Timed out'}`],
      tab: 'ssl',
    });
  } else {
    items.push({
      id: 'ssl-pass',
      category: 'HTTPS Connection',
      severity: 'PASS',
      actionNeeded: 'No action needed',
      title:
        result.ssl.daysRemaining !== null
          ? `HTTPS security lock is active (${formatDaysReadable(result.ssl.daysRemaining)} remaining)`
          : 'HTTPS security lock is valid and trusted',
      description:
        'Your website uses a valid SSL certificate that encrypts traffic between visitors and your server so browsers do not show security warnings.',
      impact:
        'Visitors get an encrypted connection without browser errors. Note that SSL protects data in transit and does not replace keeping website plugins and passwords secure.',
      fix: 'No action needed.',
      technicalDetails: [
        ...(result.ssl.protocol ? [`Protocol: ${result.ssl.protocol}`] : []),
        ...(result.ssl.issuer ? [`Issuer: ${result.ssl.issuer}`] : []),
        ...(result.ssl.validTo ? [`Expires: ${result.ssl.validTo.slice(0, 10)}`] : []),
      ],
      tab: 'ssl',
    });
  }

  // 3. Email Trust & Delivery (SPF & DMARC)
  if (result.emailAuth.spf.status === 'FAIL') {
    if (!result.emailAuth.spf.record) {
      items.push({
        id: 'spf-missing',
        category: 'Email Delivery',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: 'Your domain is missing an email sender verification setting (SPF)',
        description:
          'An SPF setting tells inbox providers which email services are officially allowed to send messages using your domain name. Right now, none is published.',
        impact:
          'If you send business emails, receipts, or newsletters from this domain, Gmail, Outlook, and Yahoo are more likely to place them in Spam, and scammers can more easily impersonate your address.',
        fix: 'Open your DNS settings at your registrar or DNS host and add the single SPF TXT record provided by your email service (for example, Google Workspace, Microsoft 365, or your web host). If you never send email from this domain, publish "v=spf1 -all" to block impersonation.',
        technicalDetails: ['Missing v=spf1 TXT record at root domain'],
        tab: 'email',
      });
    } else if (result.emailAuth.spf.loopDetected) {
      items.push({
        id: 'spf-loop',
        category: 'Email Delivery',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: 'Your email sender rule (SPF) has a circular loop',
        description:
          'One of the included email services inside your SPF record points back to an earlier domain in the same chain.',
        impact:
          'Inbox providers automatically fail looped SPF rules, which can cause legitimate emails from your domain to land in spam or bounce.',
        fix: 'Edit your SPF TXT record in your DNS settings and remove the repeated include or redirect reference causing the loop.',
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
        actionNeeded: 'Action needed',
        title: `Your email sender rule (SPF) has too many linked services (${result.emailAuth.spf.lookupCount} of 10 allowed)`,
        description:
          'Email standards allow at most 10 DNS lookups inside an SPF record, and your domain currently exceeds that limit.',
        impact:
          'Receiving mail servers treat over-limit SPF rules as broken, increasing the chance that customer emails and invoices land in spam.',
        fix: 'Open your DNS settings, edit your SPF TXT record, and remove old newsletter, CRM, or helpdesk tools you no longer use.',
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
        actionNeeded: 'Action needed',
        title: 'Your email sender setting (SPF) has a formatting error',
        description:
          result.emailAuth.spf.notes[0] ??
          'Your SPF TXT record contains a syntax error or duplicate entry.',
        impact:
          'Inbox providers may ignore the rule and treat legitimate emails from your business with lower trust.',
        fix: 'In your DNS settings, make sure you have only one TXT record starting with "v=spf1" and end it with "~all" or "-all" (never "+all").',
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
      actionNeeded: 'Recommended',
      title: nearLimit
        ? `Your email sender setting (SPF) is close to the 10-service limit (${result.emailAuth.spf.lookupCount}/10)`
        : 'Your email sender setting (SPF) does not clearly flag unapproved senders',
      description: nearLimit
        ? 'You are using almost all 10 allowed DNS lookups in your SPF email record.'
        : 'Your SPF record uses a neutral or missing ending rule.',
      impact: nearLimit
        ? 'Adding one more email tool (like a newsletter or support app) could push you past the limit and cause email delivery issues.'
        : 'Unapproved senders are not clearly flagged, making your domain slightly easier to spoof.',
      fix: nearLimit
        ? 'Review your SPF TXT record in DNS settings and remove any old email tools you no longer use.'
        : 'Update the end of your SPF TXT record to "~all" or "-all" in your DNS settings.',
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
      actionNeeded: 'Action needed',
      title: isMissing
        ? 'Your domain is missing an anti-spoofing email policy (DMARC)'
        : 'Your anti-spoofing email policy (DMARC) has a formatting error',
      description: isMissing
        ? 'A DMARC policy tells Gmail, Outlook, and Yahoo what to do if someone sends a fake email pretending to be your business.'
        : 'Your _dmarc TXT record is duplicated or formatted incorrectly.',
      impact:
        'Without DMARC, scammers can more easily impersonate your domain name, and bulk or automated emails you send are more likely to be filtered into spam.',
      fix: 'Open your DNS settings and add a single TXT record with host "_dmarc" and value "v=DMARC1; p=quarantine; rua=mailto:you@yourdomain.com" (start with p=none for a week if you want to monitor first).',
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
      actionNeeded: 'Recommended',
      title: isNone
        ? 'Your email protection (DMARC) is in monitor-only mode'
        : 'Your email protection (DMARC) only checks part of your email',
      description: isNone
        ? 'You already have a DMARC record, which is great, but it is currently set to observe ("p=none") instead of blocking fake emails.'
        : `Your DMARC rule currently applies to only ${result.emailAuth.dmarc.pct ?? 0}% of messages.`,
      impact:
        'Your normal emails still deliver fine, but scammers pretending to email from your domain are not automatically sent to spam yet.',
      fix: 'Once you confirm your regular email tools pass SPF and DKIM, update your "_dmarc" TXT record from "p=none" to "p=quarantine" or "p=reject" at 100%.',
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
      actionNeeded: 'No action needed',
      title: 'Email sender verification and anti-spoofing rules (SPF & DMARC) are active',
      description:
        'Your domain tells inbox providers which email services are approved and instructs them to filter or block spoofed messages.',
      impact:
        'Your business emails have stronger inbox trust and your domain is harder for scammers to impersonate.',
      fix: 'No action needed.',
      technicalDetails: [
        `SPF: ${result.emailAuth.spf.lookupCount}/${result.emailAuth.spf.maxLookups} lookups (${result.emailAuth.spf.allQualifier})`,
        `DMARC: p=${result.emailAuth.dmarc.policy}`,
      ],
      tab: 'email',
    });
  }

  // 4. Web Address Redirects (HTTP -> HTTPS)
  if (result.redirect.status === 'FAIL') {
    if (result.redirect.loopDetected) {
      items.push({
        id: 'redirect-loop',
        category: 'Web Address Redirects',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: 'Your website is stuck in an infinite redirect loop',
        description:
          'When someone tries to open your website, it keeps forwarding their browser back and forth between the same addresses.',
        impact:
          'Visitors see a "Too Many Redirects" error screen and cannot view your website at all.',
        fix: 'Check for conflicting HTTPS or "www" redirect rules between your web host, WordPress URL settings, and CDN (for example, set Cloudflare SSL mode to Full Strict).',
        technicalDetails: result.redirect.hops.map(
          (h, i) =>
            `Step ${i + 1}: HTTP ${h.statusCode} ${h.url}${h.location ? ` -> ${h.location}` : ''}`
        ),
        tab: 'redirect',
      });
    } else if (result.redirect.maxHopsExceeded) {
      items.push({
        id: 'redirect-hops',
        category: 'Web Address Redirects',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: 'Your website bounces through too many redirects before loading',
        description:
          'Your domain redirected more than 5 times in a row without reaching a final working page.',
        impact:
          'Browsers stop following long redirect chains and show visitors an error page instead of your website.',
        fix: 'Simplify your hosting or CDN redirect rules so plain http:// goes straight to your final https:// homepage in one permanent (301) step.',
        technicalDetails: result.redirect.hops.map(
          (h, i) =>
            `Step ${i + 1}: HTTP ${h.statusCode} ${h.url}${h.location ? ` -> ${h.location}` : ''}`
        ),
        tab: 'redirect',
      });
    } else {
      items.push({
        id: 'redirect-error',
        category: 'Web Address Redirects',
        severity: 'FAIL',
        actionNeeded: 'Action needed',
        title: `Your homepage returned a server error (HTTP ${result.redirect.finalStatusCode ?? '5xx'})`,
        description:
          'When our check requested your homepage, your web server responded with an internal error instead of a normal page.',
        impact:
          'Visitors trying to open your website may see a broken error page instead of your content.',
        fix: 'Sign in to your hosting dashboard and check recent plugin or theme updates, server error logs, or hosting account status.',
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
        category: 'Web Address Redirects',
        severity: 'WARN',
        actionNeeded: 'Recommended',
        title: 'Visitors typing http:// are not automatically moved to secure https://',
        description:
          'If someone types your website without "https://" in front, your server leaves them on the unencrypted http:// version.',
        impact:
          'Visitors may see a "Not Secure" label in their browser address bar even if you already have a valid SSL certificate installed.',
        fix: 'Turn on "Force HTTPS" (or "Always Use HTTPS") in your web hosting panel or CDN dashboard.',
        technicalDetails: [
          `Start: ${result.redirect.startUrl}`,
          `Final URL: ${result.redirect.finalUrl ?? 'HTTP'} (HTTP ${result.redirect.finalStatusCode ?? 'N/A'})`,
        ],
        tab: 'redirect',
      });
    } else if (
      result.redirect.finalStatusCode !== null &&
      result.redirect.finalStatusCode >= 400
    ) {
      const code = result.redirect.finalStatusCode;
      items.push({
        id: 'redirect-4xx',
        category: 'Web Address Redirects',
        severity: 'WARN',
        actionNeeded: 'Recommended',
        title:
          code === 403
            ? 'Your website blocked automated checks (HTTP 403)'
            : `Your homepage returned an HTTP ${code} response`,
        description:
          code === 403
            ? 'Your site upgraded to HTTPS, but a firewall or security plugin returned HTTP 403 (Forbidden) to our automated request.'
            : `After redirecting to HTTPS, your server returned status HTTP ${code} instead of a normal 200 OK page.`,
        impact:
          code === 403
            ? 'Human visitors in normal browsers can usually still view your site, though overly strict firewalls can sometimes block uptime monitors or social link previews.'
            : 'Visitors or search engine crawlers following your root address may see a missing or blocked page.',
        fix:
          code === 403
            ? 'Open your homepage in a private browser window to confirm it loads normally. If it does, no urgent change is required unless link previews or monitors are also blocked.'
            : 'Open your homepage in a browser and verify your root URL points to a live page returning HTTP 200.',
        technicalDetails: [
          `Steps: ${result.redirect.hopCount}`,
          `Final URL: ${result.redirect.finalUrl ?? 'N/A'} (HTTP ${code})`,
        ],
        tab: 'redirect',
      });
    } else {
      items.push({
        id: 'redirect-warn',
        category: 'Web Address Redirects',
        severity: 'WARN',
        actionNeeded: 'Recommended',
        title: 'Your website uses extra redirect steps before loading',
        description:
          result.redirect.notes[0] ??
          'Visitors are forwarded multiple times before reaching your final homepage address.',
        impact:
          'Extra redirect hops add small delays on slower mobile connections, though your site still loads.',
        fix: 'Update your hosting or CDN redirect rule so http:// forwards directly to your final https:// address in a single permanent (301) step.',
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
      category: 'Web Address Redirects',
      severity: 'PASS',
      actionNeeded: 'No action needed',
      title: 'Visitors are smoothly forwarded to your secure HTTPS address',
      description:
        'Typing plain http:// automatically takes visitors to your live https:// homepage without loops or errors.',
      impact: 'Visitors land on the secure version of your site quickly and cleanly.',
      fix: 'No action needed.',
      technicalDetails: [
        `${result.redirect.hopCount} ${result.redirect.hopCount === 1 ? 'hop' : 'hops'} -> ${result.redirect.finalUrl ?? 'HTTPS'} (HTTP ${result.redirect.finalStatusCode ?? 200})`,
      ],
      tab: 'redirect',
    });
  }

  // 5. Safety Reputation & Optional Hardening
  if (result.security.dnsbl && result.security.dnsbl.hits.length > 0) {
    const isCritical = result.security.dnsbl.status === 'FAIL';
    const isUceOnly =
      !isCritical &&
      result.security.dnsbl.hits.every((h) => h.list === 'dnsbl-1.uceprotect.net');

    items.push({
      id: 'security-dnsbl',
      category: 'Safety & Reputation',
      severity: isCritical ? 'FAIL' : 'WARN',
      actionNeeded: isCritical ? 'Action needed' : 'Recommended',
      title: isUceOnly
        ? 'Your email server IP appears on a secondary spam list (UCEPROTECT)'
        : 'Your email server IP is listed on a major spam blacklist',
      description:
        isUceOnly
          ? 'One secondary spam database currently flags the server IP used by your mail host.'
          : 'A widely used anti-spam database currently flags the mail server IP linked to your domain.',
      impact: isUceOnly
        ? 'Major providers like Gmail and Outlook generally do not block mail on UCEPROTECT alone, though some strict corporate mail filters may flag messages.'
        : 'Emails sent from your domain (such as quotes, receipts, or replies) are very likely to be blocked or routed straight to Spam.',
      fix: isUceOnly
        ? 'Check your email account for unusual sent messages; UCEPROTECT Level 1 clears automatically after 7 days with no new spam reports. Never pay third-party delisting fees.'
        : 'Contact your email or web hosting provider right away, stop any compromised email accounts, and ask them to request delisting from the affected spam list.',
      technicalDetails: result.security.dnsbl.hits.map(
        (h) => `${h.ip} listed on ${h.list} (code ${h.code})`
      ),
      tab: 'security',
    });
  }

  if (result.security.threatIntel.listed) {
    items.push({
      id: 'security-threat',
      category: 'Safety & Reputation',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: 'Your domain appears on a public malware or phishing warning list',
      description:
        'Public security feeds currently report suspicious malware or phishing URLs linked to this domain.',
      impact:
        'Web browsers, antivirus tools, and email filters may warn visitors away or block access to your website.',
      fix: 'Scan your website files, plugins, and admin accounts immediately for unauthorized changes, remove any infected files, change all passwords, and request review/delisting.',
      technicalDetails: [`Flagged by: ${result.security.threatIntel.sources.join(', ')}`],
      tab: 'security',
    });
  } else if (result.security.status === 'PASS') {
    items.push({
      id: 'security-pass',
      category: 'Safety & Reputation',
      severity: 'PASS',
      actionNeeded: 'No action needed',
      title: 'Not flagged on checked malware, phishing, or email spam blocklists',
      description:
        'Your domain and mail server IPs came back clean on our public threat feeds and email blocklists.',
      impact:
        'No active blocklist warnings were detected. Note that public list checks cannot inspect private server files or WordPress plugins.',
      fix: 'No action needed.',
      technicalDetails: [
        'Malware/phishing feeds: Clean',
        ...(result.security.dnsbl ? [`Mail DNSBL: ${result.security.dnsbl.note}`] : []),
      ],
      tab: 'security',
    });
  }

  // Optional Security Enhancements (NEVER turn a healthy site yellow or cause false panic)
  const missingOptional: string[] = [];
  if (!result.security.hsts.present && result.security.hsts.status !== 'UNAVAILABLE') {
    missingOptional.push('HSTS');
  }
  if (result.security.httpHeaders && result.security.httpHeaders.missing.length > 0) {
    missingOptional.push(...result.security.httpHeaders.missing);
  }
  if (!result.security.dnssec.hasDsRecord && result.security.dnssec.status !== 'UNAVAILABLE') {
    missingOptional.push('DNSSEC');
  }
  if (result.security.caa.records.length === 0 && result.security.caa.status !== 'UNAVAILABLE') {
    missingOptional.push('CAA');
  }

  if (missingOptional.length > 0 && result.security.status !== 'UNAVAILABLE') {
    items.push({
      id: 'security-optional-hardening',
      category: 'Optional Hardening',
      severity: 'INFO',
      actionNeeded: 'Optional',
      title:
        missingOptional.length === 1
          ? `Optional extra security setting not enabled (${missingOptional[0]})`
          : `${missingOptional.length} optional security enhancements available`,
      description:
        'Your site is not broken or unsafe without these, and many major websites leave some of them off. They are extra browser headers or DNS locks that harden high-security sites.',
      impact:
        'Enabling them adds extra defense against advanced attacks like clickjacking or DNS tampering, but skipping them does not prevent visitors or search engines from using your site.',
      fix: `If you work with a developer or use a CDN like Cloudflare, you can optionally enable ${missingOptional.join(', ')} in your security header or DNS settings.`,
      technicalDetails: [`Not enabled: ${missingOptional.join(', ')}`],
      tab: 'security',
    });
  }

  // 6. Domain Renewal (RDAP / WHOIS)
  if (result.rdap.status === 'FAIL') {
    items.push({
      id: 'rdap-expired',
      category: 'Domain Renewal',
      severity: 'FAIL',
      actionNeeded: 'Action needed',
      title: 'Your domain name registration has expired',
      description:
        'The public domain registry reports that this domain name is past its renewal date.',
      impact:
        'Your website and email can stop working completely, and if left unrenewed too long, someone else can register your domain name.',
      fix: 'Sign in to your domain registrar immediately to renew your domain and update your payment method.',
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
      actionNeeded: 'Recommended',
      title:
        result.rdap.daysUntilExpiry !== null
          ? `Your domain registration expires in ${formatDaysReadable(result.rdap.daysUntilExpiry)}`
          : 'Your domain registration is due for renewal soon',
      description:
        'Your domain name renewal deadline is coming up within the next 30 days.',
      impact:
        'If automatic billing fails because of an expired card, your entire website and email will stop working.',
      fix: 'Log in to your domain registrar today, confirm auto-renew is turned on, and make sure your saved billing card is up to date.',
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
      actionNeeded: 'Optional',
      title: 'Domain renewal date is kept private by this registry',
      description:
        'Some country and specialty domain registries hide expiration dates from public lookup tools for privacy.',
      impact:
        'Nothing is wrong with your website, but our tool cannot check your renewal date automatically.',
      fix: 'Sign in directly to your domain registrar once a year to confirm auto-renew is active.',
      technicalDetails: ['Registry did not return public expiration metadata'],
      tab: 'rdap',
    });
  } else if (result.rdap.status === 'PASS') {
    items.push({
      id: 'rdap-pass',
      category: 'Domain Renewal',
      severity: 'PASS',
      actionNeeded: 'No action needed',
      title:
        result.rdap.daysUntilExpiry !== null
          ? `Domain registration is safe for ${formatDaysReadable(result.rdap.daysUntilExpiry)}`
          : 'Domain registration is active',
      description:
        'Your domain name is actively registered and well ahead of its renewal deadline.',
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
  const optionalItems = items.filter((i) => i.severity === 'INFO');
  const passedItems = items.filter((i) => i.severity === 'PASS');
  const unavailableItems = items.filter((i) => i.severity === 'UNAVAILABLE');

  let headline = 'Your website foundation looks healthy';
  let summary =
    'All core checks passed. Your site connects reliably, uses a valid HTTPS lock, protects your email, and is clear of checked blocklists.';

  if (criticalItems.length > 0) {
    headline =
      criticalItems.length === 1
        ? '1 important issue needs your attention'
        : `${criticalItems.length} important issues need your attention`;
    summary =
      warningItems.length > 0
        ? `Start with the ${criticalItems.length === 1 ? 'issue' : 'issues'} marked Action needed below, then review ${warningItems.length} recommended ${warningItems.length === 1 ? 'improvement' : 'improvements'}.`
        : 'Start with the issue(s) marked Action needed below to prevent website errors, browser warnings, or missed emails.';
  } else if (warningItems.length > 0) {
    headline =
      warningItems.length === 1
        ? 'Your website is working, with 1 recommended improvement'
        : `Your website is working, with ${warningItems.length} recommended improvements`;
    summary =
      'Nothing critical is broken right now. Reviewing the recommended items below will make your site and email setup more reliable.';
  } else if (result.overallStatus === 'UNAVAILABLE') {
    headline = 'We could not finish checking this website';
    summary =
      'The website or its domain servers did not respond in time. Double-check the address spelling and run the check again.';
  }

  return {
    headline,
    summary,
    scopeNote: HONEST_SCOPE_NOTE,
    criticalItems,
    warningItems,
    optionalItems,
    passedItems,
    unavailableItems,
    criticalCount: criticalItems.length,
    warningCount: warningItems.length,
    optionalCount: optionalItems.length,
    passedCount: passedItems.length,
    unavailableCount: unavailableItems.length,
  };
}

export function buildIssueDeveloperNote(domain: string, item: ActionItem): string {
  const lines: string[] = [
    `Website Health Item: ${domain}`,
    `Priority: ${item.actionNeeded} (${item.category})`,
    `Summary: ${item.title}`,
    '',
    `What we found: ${item.description}`,
    `Why it matters: ${item.impact}`,
    `What to do next: ${item.fix}`,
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
    `Health Score: ${result.score}/100 (${plan.criticalCount} action needed, ${plan.warningCount} recommended, ${plan.passedCount} working well)`,
    `Verdict: ${plan.headline}. ${plan.summary}`,
    '',
  ];

  if (actionable.length === 0) {
    lines.push('No urgent issues or warnings found.');
  } else {
    lines.push('What Needs Attention:');
    actionable.forEach((item, index) => {
      lines.push(`${index + 1}. [${item.actionNeeded.toUpperCase()}] ${item.category}: ${item.title}`);
      lines.push(`   What we found: ${item.description}`);
      lines.push(`   Why it matters: ${item.impact}`);
      lines.push(`   What to do next: ${item.fix}`);
      if (item.technicalDetails.length > 0) {
        lines.push(`   Technical details: ${item.technicalDetails.join(' | ')}`);
      }
      lines.push('');
    });
  }

  if (plan.passedItems.length > 0) {
    lines.push('What Is Working Well:');
    plan.passedItems.forEach((item) => {
      lines.push(`- ${item.category}: ${item.title}`);
    });
    lines.push('');
  }

  lines.push(`Scope: ${plan.scopeNote}`);
  lines.push('Checked with domainschecker.net');
  return lines.join('\n');
}
