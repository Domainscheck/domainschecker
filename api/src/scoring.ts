import type {
  CategoryKey,
  CategoryScore,
  CheckStatus,
  CoverageSummary,
  DiagnosticFinding,
  DnsCheckResult,
  EmailAuthCheckResult,
  FindingSeverity,
  RdapCheckResult,
  RedirectCheckResult,
  ScoreDeduction,
  ScoringSummary,
  SecurityCheckResult,
  SslCheckResult,
} from './types/diagnostics.js';

export const SCORING_METHODOLOGY =
  'Five independent category scores (0-100) calculated strictly from completed, applicable checks. Unavailable and untested checks are excluded from the denominator and never earn points; diagnostic coverage is reported separately. Optional best practices (DNSSEC, CAA, TLS-RPT, MTA-STS, IPv6, optional HTTP headers) do not cause failures when unconfigured. Score deductions are itemized per finding.';

interface WeightedCheckSpec {
  id: string;
  checkName: string;
  status: CheckStatus;
  weight: number;
  optional: boolean;
  reasonIfDeducted: string;
}

const CATEGORY_META: Record<CategoryKey, { label: string; weight: number }> = {
  domainConfiguration: { label: 'Domain Configuration', weight: 20 },
  emailAuthentication: { label: 'Email Authentication', weight: 20 },
  connectionSecurity: { label: 'Connection Security', weight: 25 },
  availabilityAndOperations: { label: 'Availability & Operations', weight: 20 },
  securityIntelligence: { label: 'Security Intelligence', weight: 15 },
};

function statusCreditRatio(status: CheckStatus): number | null {
  switch (status) {
    case 'PASS':
      return 1;
    case 'WARN':
      return 0.6;
    case 'FAIL':
      return 0;
    default:
      return null;
  }
}

function evaluateCategory(
  key: CategoryKey,
  specs: readonly WeightedCheckSpec[]
): CategoryScore {
  const meta = CATEGORY_META[key];

  let tested = 0;
  let unavailable = 0;
  let notTested = 0;
  let notConfigured = 0;

  let applicableWeight = 0;
  let earnedWeight = 0;
  let hasFail = false;
  let hasWarn = false;
  let hasRequiredNotConfigured = false;

  const rawDeductions: Array<{
    checkName: string;
    status: CheckStatus;
    lostWeight: number;
    reason: string;
  }> = [];

  for (const spec of specs) {
    if (spec.status === 'UNAVAILABLE') {
      unavailable++;
      continue;
    }
    if (spec.status === 'NOT_TESTED') {
      notTested++;
      continue;
    }

    tested++;

    if (spec.status === 'INFO') {
      continue;
    }

    if (spec.status === 'NOT_CONFIGURED') {
      notConfigured++;
      if (!spec.optional) {
        hasRequiredNotConfigured = true;
        // Context-relevant missing control (e.g., SPF/DMARC on a domain with active MX)
        // applies a moderate advisory deduction without fabricating a critical failure.
        applicableWeight += spec.weight;
        const credit = 0.5;
        earnedWeight += spec.weight * credit;
        rawDeductions.push({
          checkName: spec.checkName,
          status: spec.status,
          lostWeight: spec.weight * (1 - credit),
          reason: spec.reasonIfDeducted,
        });
      }
      continue;
    }

    const ratio = statusCreditRatio(spec.status);
    if (ratio === null) continue;

    applicableWeight += spec.weight;
    earnedWeight += spec.weight * ratio;

    if (spec.status === 'FAIL') hasFail = true;
    if (spec.status === 'WARN') hasWarn = true;

    if (ratio < 1) {
      rawDeductions.push({
        checkName: spec.checkName,
        status: spec.status,
        lostWeight: spec.weight * (1 - ratio),
        reason: spec.reasonIfDeducted,
      });
    }
  }

  const total = specs.length;
  const coverage: CoverageSummary = {
    tested,
    total,
    unavailable,
    notTested,
    notConfigured,
    percentage: total > 0 ? Math.round((tested / total) * 100) : 0,
  };

  let score: number | null = null;
  const deductions: ScoreDeduction[] = [];

  if (applicableWeight > 0) {
    score = Math.round((earnedWeight / applicableWeight) * 100);
    for (const d of rawDeductions) {
      const pts = Math.max(1, Math.round((d.lostWeight / applicableWeight) * 100));
      deductions.push({
        category: key,
        checkName: d.checkName,
        status: d.status,
        pointsDeducted: pts,
        reason: d.reason,
      });
    }
  }

  let status: CheckStatus;
  if (tested === 0 || (applicableWeight === 0 && unavailable > 0)) {
    status = 'UNAVAILABLE';
  } else if (hasFail) {
    status = 'FAIL';
  } else if (hasWarn || hasRequiredNotConfigured) {
    status = 'WARN';
  } else if (unavailable > 0) {
    status = 'WARN';
  } else if (applicableWeight === 0 && notConfigured > 0) {
    status = 'NOT_CONFIGURED';
  } else if (applicableWeight === 0) {
    status = 'INFO';
  } else {
    status = 'PASS';
  }

  const summary =
    status === 'UNAVAILABLE'
      ? `${meta.label} could not be verified (${unavailable} unavailable, ${notTested} not tested).`
      : status === 'FAIL'
        ? `${meta.label} has confirmed failure(s) requiring attention.`
        : status === 'WARN'
          ? unavailable > 0 && !hasWarn && !hasRequiredNotConfigured
            ? `${meta.label} passed tested checks, but ${unavailable} check(s) were unavailable.`
            : `${meta.label} has recommended improvement(s).`
          : status === 'NOT_CONFIGURED'
            ? `Optional ${meta.label.toLowerCase()} controls are not configured.`
            : `${meta.label} passed all tested criteria (${coverage.percentage}% coverage).`;

  return {
    key,
    label: meta.label,
    status,
    score,
    weight: meta.weight,
    coverage,
    deductions,
    summary,
  };
}

export interface DiagnosticModulesBundle {
  domain: string;
  checkedAt: string;
  dns: DnsCheckResult;
  emailAuth: EmailAuthCheckResult;
  ssl: SslCheckResult;
  security: SecurityCheckResult;
  rdap: RdapCheckResult;
  redirect: RedirectCheckResult;
}

/**
 * Evaluates all 5 independent scoring categories, coverage, and itemized deductions.
 */
export function evaluateDomainScoring(bundle: DiagnosticModulesBundle): ScoringSummary {
  const { dns, emailAuth, ssl, security, rdap, redirect } = bundle;
  const hasActiveMail = !dns.mxReadiness.isNullMx && dns.mx.length > 0;

  // A. Domain Configuration
  const domainConfiguration = evaluateCategory('domainConfiguration', [
    {
      id: 'dns-core',
      checkName: 'DNS Zone & Records',
      status: dns.danglingCname?.detected ? 'FAIL' : dns.domainAvailability,
      weight: 45,
      optional: false,
      reasonIfDeducted: dns.danglingCname?.detected
        ? (dns.danglingCname.notes[0] ?? 'Dangling CNAME target returned NXDOMAIN')
        : (dns.notes[0] ?? 'Domain DNS records could not be resolved'),
    },
    {
      id: 'ns-redundancy',
      checkName: 'Nameserver Redundancy',
      status: dns.nsRedundancyStatus,
      weight: 20,
      optional: dns.cname.length > 0,
      reasonIfDeducted: 'Fewer than 2 authoritative nameservers found (RFC 2182 redundancy risk)',
    },
    {
      id: 'dnssec',
      checkName: 'DNSSEC Validation',
      status: security.dnssec.status,
      weight: 15,
      optional: true, // Unsigned = NOT_CONFIGURED (0 penalty); broken signed_invalid = FAIL!
      reasonIfDeducted: security.dnssec.notes[0] ?? 'DNSSEC signature or DS chain failed validation',
    },
    {
      id: 'caa',
      checkName: 'CAA Records',
      status: security.caa.status,
      weight: 10,
      optional: true,
      reasonIfDeducted: security.caa.notes[0] ?? 'CAA record syntax issue detected',
    },
    {
      id: 'registration-meta',
      checkName: 'Registration Metadata',
      status: rdap.registrationStatus,
      weight: 10,
      optional: true,
      reasonIfDeducted: 'Domain registration metadata unavailable',
    },
  ]);

  // B. Email Authentication
  const emailAuthentication = evaluateCategory('emailAuthentication', [
    {
      id: 'mx-config',
      checkName: 'MX Configuration',
      status: dns.mxReadiness.status,
      weight: 25,
      optional: true, // Web-only domain without MX = NOT_CONFIGURED (0 penalty); Null MX = INFO; broken MX = FAIL
      reasonIfDeducted: dns.mxReadiness.notes[0] ?? 'MX mail host resolution issue',
    },
    {
      id: 'spf',
      checkName: 'SPF Policy (RFC 7208)',
      status: emailAuth.spf.status,
      weight: 25,
      optional: !hasActiveMail,
      reasonIfDeducted: emailAuth.spf.notes[0] ?? 'SPF policy warning or evaluation failure',
    },
    {
      id: 'dmarc',
      checkName: 'DMARC Policy',
      status: emailAuth.dmarc.status,
      weight: 25,
      optional: !hasActiveMail,
      reasonIfDeducted: emailAuth.dmarc.notes[0] ?? 'DMARC monitoring or configuration issue',
    },
    {
      id: 'dkim',
      checkName: 'DKIM Public Key',
      status: emailAuth.dkim.status,
      weight: 15,
      optional: !emailAuth.dkim.tested,
      reasonIfDeducted: emailAuth.dkim.note,
    },
    {
      id: 'mta-sts',
      checkName: 'MTA-STS Policy',
      status: emailAuth.mtaSts.status,
      weight: 5,
      optional: true,
      reasonIfDeducted: emailAuth.mtaSts.notes[0] ?? 'MTA-STS DNS/HTTPS policy inconsistency',
    },
    {
      id: 'tls-rpt',
      checkName: 'SMTP TLS-RPT',
      status: emailAuth.tlsRpt.status,
      weight: 5,
      optional: true,
      reasonIfDeducted: emailAuth.tlsRpt.notes[0] ?? 'TLS-RPT syntax issue',
    },
  ]);

  // C. Connection Security
  const connectionSecurity = evaluateCategory('connectionSecurity', [
    {
      id: 'ssl-tls',
      checkName: 'SSL/TLS Certificate & Protocol',
      status: ssl.status,
      weight: 55,
      optional: false,
      reasonIfDeducted: ssl.notes[0] ?? 'TLS certificate or protocol verification issue',
    },
    {
      id: 'https-enforcement',
      checkName: 'HTTPS Enforcement',
      status: redirect.redirectConfig.httpsEnforcement,
      weight: 25,
      optional: false,
      reasonIfDeducted: redirect.redirectConfig.httpsDowngrade
        ? 'HTTPS downgrade to plain HTTP detected'
        : 'Plain HTTP did not automatically upgrade to HTTPS',
    },
    {
      id: 'hsts',
      checkName: 'HSTS Policy',
      status: security.hsts.status,
      weight: 10,
      optional: true, // Optional hardening unless misconfigured (e.g. max-age < 180d)
      reasonIfDeducted: security.hsts.notes[0] ?? 'HSTS configuration warning',
    },
    {
      id: 'http-headers',
      checkName: 'HTTP Security Headers',
      status: security.httpHeaders.status === 'WARN' && security.httpHeaders.csp.strength !== 'weak' && security.httpHeaders.missing.length === 0
        ? 'PASS'
        : security.httpHeaders.status,
      weight: 10,
      optional: true,
      reasonIfDeducted:
        security.httpHeaders.notes[0] ??
        (security.httpHeaders.missing.length > 0
          ? `Recommended HTTP security headers missing: ${security.httpHeaders.missing.join(', ')}`
          : 'HTTP security header warning'),
    },
  ]);

  // D. Availability & Operations (RDAP expiry lives here — NEVER makes the site appear insecure!)
  const availabilityAndOperations = evaluateCategory('availabilityAndOperations', [
    {
      id: 'dns-resolution',
      checkName: 'DNS Resolution',
      status: dns.domainAvailability,
      weight: 30,
      optional: false,
      reasonIfDeducted: dns.notes[0] ?? 'Domain DNS resolution failed',
    },
    {
      id: 'http-availability',
      checkName: 'Website HTTP Availability',
      status: redirect.siteAvailability.status,
      weight: 30,
      optional: false,
      reasonIfDeducted:
        redirect.siteAvailability.notes[0] ?? 'Website did not return a successful HTTP response',
    },
    {
      id: 'redirect-behavior',
      checkName: 'Redirect Chain Behavior',
      status: redirect.redirectConfig.status,
      weight: 20,
      optional: false,
      reasonIfDeducted: redirect.redirectConfig.notes[0] ?? 'Redirect configuration issue',
    },
    {
      id: 'domain-expiry',
      checkName: 'Domain Registration Expiry',
      status: rdap.expiryStatus,
      weight: 20,
      optional: false,
      reasonIfDeducted: rdap.notes[0] ?? 'Domain registration expiry warning or expiration',
    },
  ]);

  // E. Security Intelligence
  const sbStatus: CheckStatus | null = security.safeBrowsing
    ? security.safeBrowsing.status === 'flagged'
      ? 'FAIL'
      : security.safeBrowsing.status === 'clean'
        ? 'PASS'
        : 'UNAVAILABLE'
    : null;
  const dnsFilterStatus: CheckStatus | null = security.dnsThreatFilters
    ? security.dnsThreatFilters.status === 'blocked'
      ? 'FAIL'
      : security.dnsThreatFilters.status === 'clean'
        ? 'PASS'
        : 'UNAVAILABLE'
    : null;

  const intelSpecs: WeightedCheckSpec[] = [
    {
      id: 'threat-intel',
      checkName: 'Public Malware & Phishing Feeds',
      status: security.threatIntel.status,
      weight: 35,
      optional: false,
      reasonIfDeducted: security.threatIntel.note ?? 'Domain matched public threat intelligence feed',
    },
    ...(sbStatus !== null
      ? [
          {
            id: 'google-safe-browsing',
            checkName: 'Google Safe Browsing (Web Risk)',
            status: sbStatus,
            weight: 30,
            optional: true,
            reasonIfDeducted:
              security.safeBrowsing?.note ?? 'Flagged by Google Safe Browsing',
          } satisfies WeightedCheckSpec,
        ]
      : []),
    ...(dnsFilterStatus !== null
      ? [
          {
            id: 'dns-threat-filters',
            checkName: 'Public DNS Threat Filters',
            status: dnsFilterStatus,
            weight: 20,
            optional: true,
            reasonIfDeducted:
              security.dnsThreatFilters?.note ?? 'Blocked by public DNS threat filter',
          } satisfies WeightedCheckSpec,
        ]
      : []),
    {
      id: 'mail-reputation',
      checkName: 'Mail Server Reputation (DNSBL)',
      status: security.mailReputation.status,
      weight: 15,
      optional: true,
      reasonIfDeducted: security.mailReputation.note,
    },
  ];
  const securityIntelligence = evaluateCategory('securityIntelligence', intelSpecs);

  const categories: Record<CategoryKey, CategoryScore> = {
    domainConfiguration,
    emailAuthentication,
    connectionSecurity,
    availabilityAndOperations,
    securityIntelligence,
  };

  const allCategories = Object.values(categories);
  const allDeductions = allCategories.flatMap((c) => c.deductions);

  const totalChecks = allCategories.reduce((sum, c) => sum + c.coverage.total, 0);
  const testedChecks = allCategories.reduce((sum, c) => sum + c.coverage.tested, 0);
  const unavailableChecks = allCategories.reduce((sum, c) => sum + c.coverage.unavailable, 0);
  const notTestedChecks = allCategories.reduce((sum, c) => sum + c.coverage.notTested, 0);
  const notConfiguredChecks = allCategories.reduce((sum, c) => sum + c.coverage.notConfigured, 0);

  const coverage: CoverageSummary = {
    tested: testedChecks,
    total: totalChecks,
    unavailable: unavailableChecks,
    notTested: notTestedChecks,
    notConfigured: notConfiguredChecks,
    percentage: totalChecks > 0 ? Math.round((testedChecks / totalChecks) * 100) : 0,
  };

  // Weighted average across categories that have a computable score (strictly excluding untestable categories)
  let totalWeight = 0;
  let weightedSum = 0;
  for (const cat of allCategories) {
    if (cat.score !== null) {
      totalWeight += cat.weight;
      weightedSum += cat.score * cat.weight;
    }
  }

  const overallScore = totalWeight > 0 ? Math.round(weightedSum / totalWeight) : null;
  const inconclusive = overallScore === null || coverage.percentage < 50;

  let overallStatus: CheckStatus;
  if (overallScore === null || testedChecks === 0) {
    overallStatus = 'UNAVAILABLE';
  } else if (allCategories.some((c) => c.status === 'FAIL')) {
    overallStatus = 'FAIL';
  } else if (allCategories.some((c) => c.status === 'WARN') || inconclusive || unavailableChecks > 0) {
    // An inconclusive or partially unavailable scan can NEVER produce a misleading PASS
    overallStatus = 'WARN';
  } else {
    overallStatus = 'PASS';
  }

  return {
    methodology: SCORING_METHODOLOGY,
    overallStatus,
    overallScore,
    coverage,
    categories,
    deductions: allDeductions,
    inconclusive,
  };
}

/**
 * Pure status-array helper retained for backward compatibility & direct unit testing.
 * Strictly excludes UNAVAILABLE / NOT_TESTED / INFO / NOT_CONFIGURED from earning points.
 */
export function computeOverallAndScore(statuses: readonly CheckStatus[]): {
  overallStatus: CheckStatus;
  score: number;
} {
  let failCount = 0;
  let warnCount = 0;
  let passCount = 0;
  let unavailableCount = 0;
  let notTestedCount = 0;

  for (const s of statuses) {
    if (s === 'FAIL') failCount++;
    else if (s === 'WARN') warnCount++;
    else if (s === 'PASS') passCount++;
    else if (s === 'UNAVAILABLE') unavailableCount++;
    else if (s === 'NOT_TESTED') notTestedCount++;
  }

  const scoredCount = passCount + warnCount + failCount;
  if (scoredCount === 0) {
    return { overallStatus: 'UNAVAILABLE', score: 0 };
  }

  const score = Math.round((passCount * 100 + warnCount * 60) / scoredCount);

  if (failCount > 0) {
    return { overallStatus: 'FAIL', score };
  }
  if (warnCount > 0 || unavailableCount > 0 || notTestedCount > 0) {
    return { overallStatus: 'WARN', score };
  }
  return { overallStatus: 'PASS', score: 100 };
}

function severityFor(status: CheckStatus, optional: boolean): FindingSeverity {
  if (status === 'FAIL') return 'critical';
  if (status === 'WARN') return optional ? 'low' : 'medium';
  if (status === 'UNAVAILABLE') return 'low';
  return 'info';
}

/**
 * Generates structured evidence-backed DiagnosticFindings covering every tested area.
 */
export function buildDiagnosticFindings(bundle: DiagnosticModulesBundle): DiagnosticFinding[] {
  const { dns, emailAuth, ssl, security, rdap, redirect, checkedAt } = bundle;
  const findings: DiagnosticFinding[] = [];

  // 1. DNS Zone & Connectivity
  findings.push({
    id: 'dns-availability',
    checkName: 'DNS Resolution & Records',
    category: 'availabilityAndOperations',
    status: dns.domainAvailability,
    severity: severityFor(dns.domainAvailability, false),
    shortExplanation:
      dns.domainAvailability === 'PASS'
        ? `DNS resolved cleanly (IPv4: ${dns.a.length}, IPv6: ${dns.aaaa.length}, NS: ${dns.ns.length}, MX: ${dns.mx.length}).`
        : dns.notes[0] ?? 'DNS resolution did not succeed.',
    technicalEvidence: [
      `A: ${dns.a.join(', ') || 'none'}`,
      `AAAA: ${dns.aaaa.join(', ') || 'none'}`,
      ...(dns.cname.length > 0 ? [`CNAME: ${dns.cname.join(', ')}`] : []),
      `NS (${dns.ns.length}): ${dns.ns.join(', ') || 'none'}`,
      `Resolvers: ${dns.resolversUsed.join(', ')}`,
    ],
    whyItMatters: 'Browsers and mail servers require working DNS records to locate your domain.',
    recommendedAction:
      dns.domainAvailability === 'PASS'
        ? 'No action needed.'
        : dns.domainAvailability === 'UNAVAILABLE'
          ? 'Re-run the check shortly; verify authoritative nameserver availability with your DNS host.'
          : 'Verify your domain is active at your registrar and that authoritative nameservers and DNS records are configured.',
    actionType: dns.domainAvailability === 'FAIL' ? 'necessary' : dns.domainAvailability === 'UNAVAILABLE' ? 'optional' : 'none',
    testedAt: dns.observedAt,
    limitations: dns.limitations,
  });

  // 2. MX Configuration
  findings.push({
    id: 'dns-mx',
    checkName: 'MX Mail Routing',
    category: 'emailAuthentication',
    status: dns.mxReadiness.status,
    severity: severityFor(dns.mxReadiness.status, true),
    shortExplanation:
      dns.mxReadiness.notes[0] ??
      `Resolved ${dns.mxReadiness.resolvableCount}/${dns.mxReadiness.testedCount} tested MX host(s)${dns.mailProvider ? ` (${dns.mailProvider})` : ''}.`,
    technicalEvidence:
      dns.mx.length > 0
        ? dns.mx.map(
            (m) =>
              `[${m.priority}] ${m.exchange || '(Null MX)'} -> ${m.resolvedIps.join(', ') || (m.tested ? 'unresolvable' : 'not tested')}`
          )
        : ['No MX records published'],
    whyItMatters: 'Inbound email delivery requires resolvable MX hostnames pointing to your mail provider.',
    recommendedAction:
      dns.mxReadiness.status === 'FAIL' || dns.mxReadiness.status === 'WARN'
        ? 'Obtain the exact MX hostnames from your email provider and replace unresolvable or invalid MX records in your DNS zone.'
        : 'No action needed unless you intend to receive email on this domain.',
    actionType:
      dns.mxReadiness.status === 'FAIL'
        ? 'necessary'
        : dns.mxReadiness.status === 'WARN'
          ? 'optional'
          : 'none',
    testedAt: dns.observedAt,
    limitations: ['Verifies DNS MX resolution only; live SMTP port 25 delivery is not tested.'],
  });

  // 3. SPF
  findings.push({
    id: 'email-spf',
    checkName: 'SPF Policy (RFC 7208)',
    category: 'emailAuthentication',
    status: emailAuth.spf.status,
    severity: severityFor(emailAuth.spf.status, false),
    shortExplanation:
      emailAuth.spf.notes[0] ??
      `Valid SPF record using ${emailAuth.spf.lookupCount}/${emailAuth.spf.maxLookups} DNS lookups (${emailAuth.spf.allQualifier}).`,
    technicalEvidence: [
      emailAuth.spf.record ?? 'No v=spf1 TXT record',
      `DNS lookups: ${emailAuth.spf.lookupCount}/${emailAuth.spf.maxLookups} | Void lookups: ${emailAuth.spf.voidLookupCount}/${emailAuth.spf.maxVoidLookups}`,
    ],
    whyItMatters: 'SPF lists authorized mail senders and helps receiving mail servers detect forged sender addresses.',
    recommendedAction:
      emailAuth.spf.status === 'PASS'
        ? 'No action needed.'
        : 'Confirm all legitimate sending services with your email provider(s) before modifying your single v=spf1 TXT record.',
    actionType:
      emailAuth.spf.status === 'FAIL'
        ? 'necessary'
        : emailAuth.spf.status === 'WARN' || emailAuth.spf.status === 'NOT_CONFIGURED'
          ? 'optional'
          : 'none',
    testedAt: checkedAt,
    limitations: emailAuth.spf.limitations,
  });

  // 4. DMARC
  findings.push({
    id: 'email-dmarc',
    checkName: 'DMARC Policy',
    category: 'emailAuthentication',
    status: emailAuth.dmarc.status,
    severity: severityFor(emailAuth.dmarc.status, false),
    shortExplanation:
      emailAuth.dmarc.notes[0] ?? `DMARC policy p=${emailAuth.dmarc.policy} published.`,
    technicalEvidence: [
      `Discovered at: ${emailAuth.dmarc.discoveredAt ?? `_dmarc.${bundle.domain}`}`,
      emailAuth.dmarc.record ?? 'No v=DMARC1 TXT record',
    ],
    whyItMatters: 'DMARC instructs receiving mail servers how to handle messages failing SPF/DKIM alignment and where to send visibility reports.',
    recommendedAction:
      emailAuth.dmarc.status === 'PASS'
        ? 'Continue reviewing aggregate (rua) DMARC reports periodically.'
        : emailAuth.dmarc.policy === 'none'
          ? 'Review DMARC aggregate reports to verify all legitimate senders pass aligned SPF/DKIM before moving to p=quarantine or p=reject.'
          : 'Start with a monitoring DMARC record (v=DMARC1; p=none; rua=mailto:...) and confirm legitimate mail alignment before enforcing quarantine or reject.',
    actionType:
      emailAuth.dmarc.status === 'FAIL'
        ? 'necessary'
        : emailAuth.dmarc.status === 'WARN' || emailAuth.dmarc.status === 'NOT_CONFIGURED'
          ? 'optional'
          : 'none',
    testedAt: checkedAt,
    limitations: emailAuth.dmarc.limitations,
  });

  // 5. DKIM
  findings.push({
    id: 'email-dkim',
    checkName: 'DKIM Public Key',
    category: 'emailAuthentication',
    status: emailAuth.dkim.status,
    severity: severityFor(emailAuth.dkim.status, !emailAuth.dkim.tested),
    shortExplanation: emailAuth.dkim.note,
    technicalEvidence: [
      ...(emailAuth.dkim.queryDomain ? [`Queried: ${emailAuth.dkim.queryDomain}`] : ['No selector supplied']),
      ...(emailAuth.dkim.cnameTarget ? [`CNAME: ${emailAuth.dkim.cnameTarget}`] : []),
      ...(emailAuth.dkim.keyType ? [`Key: ${emailAuth.dkim.keyType}${emailAuth.dkim.keyBits ? ` (${emailAuth.dkim.keyBits}-bit)` : ''}`] : []),
    ],
    whyItMatters: 'DKIM cryptographically signs outgoing email so recipients can verify message authenticity and integrity.',
    recommendedAction:
      emailAuth.dkim.status === 'NOT_TESTED'
        ? 'Supply your email provider DKIM selector (found in an outbound email DKIM-Signature s= header or your mail provider dashboard) to test DKIM.'
        : emailAuth.dkim.status === 'PASS'
          ? 'No action needed.'
          : 'Verify the DKIM selector and public key value in your email provider admin panel and publish it in DNS.',
    actionType: emailAuth.dkim.status === 'FAIL' ? 'necessary' : 'optional',
    testedAt: checkedAt,
    limitations: emailAuth.dkim.limitations,
  });

  // 6. MTA-STS & TLS-RPT
  findings.push({
    id: 'email-mta-sts',
    checkName: 'MTA-STS (RFC 8461)',
    category: 'emailAuthentication',
    status: emailAuth.mtaSts.status,
    severity: severityFor(emailAuth.mtaSts.status, true),
    shortExplanation: emailAuth.mtaSts.notes[0] ?? 'MTA-STS evaluated.',
    technicalEvidence: [
      `DNS TXT: ${emailAuth.mtaSts.record ?? 'none'}`,
      `HTTPS Policy (${emailAuth.mtaSts.policyUrl ?? 'n/a'}): ${emailAuth.mtaSts.policyPresent ? `mode=${emailAuth.mtaSts.mode}, max_age=${emailAuth.mtaSts.maxAge}` : 'not present'}`,
    ],
    whyItMatters: 'MTA-STS prevents downgrade attacks on inbound SMTP TLS connections.',
    recommendedAction:
      emailAuth.mtaSts.status === 'FAIL'
        ? 'Ensure both _mta-sts DNS TXT and https://mta-sts.<domain>/.well-known/mta-sts.txt are published and consistent.'
        : 'Optional hardening: configure MTA-STS in testing mode first if your mail provider supports it.',
    actionType: emailAuth.mtaSts.status === 'FAIL' ? 'necessary' : 'optional',
    testedAt: checkedAt,
    limitations: emailAuth.mtaSts.limitations,
  });

  findings.push({
    id: 'email-tls-rpt',
    checkName: 'SMTP TLS-RPT (RFC 8460)',
    category: 'emailAuthentication',
    status: emailAuth.tlsRpt.status,
    severity: severityFor(emailAuth.tlsRpt.status, true),
    shortExplanation: emailAuth.tlsRpt.notes[0] ?? 'TLS-RPT evaluated.',
    technicalEvidence: [emailAuth.tlsRpt.record ?? 'No _smtp._tls TXT record'],
    whyItMatters: 'TLS-RPT delivers daily reports when sending servers encounter TLS negotiation failures delivering to your domain.',
    recommendedAction:
      emailAuth.tlsRpt.status === 'FAIL' || emailAuth.tlsRpt.status === 'WARN'
        ? 'Fix the rua= destination in your _smtp._tls TXT record using a valid mailto: or https: URI.'
        : 'Optional: publish a _smtp._tls TXT record to receive SMTP TLS failure reports.',
    actionType: emailAuth.tlsRpt.status === 'FAIL' ? 'necessary' : 'optional',
    testedAt: checkedAt,
    limitations: [],
  });

  // 7. SSL/TLS
  findings.push({
    id: 'conn-ssl',
    checkName: 'SSL/TLS Certificate & Protocol',
    category: 'connectionSecurity',
    status: ssl.status,
    severity: severityFor(ssl.status, false),
    shortExplanation:
      ssl.notes[0] ??
      (ssl.status === 'PASS'
        ? `Valid ${ssl.protocol ?? 'TLS'} certificate (${ssl.daysRemaining ?? '?'} days remaining, expires ${ssl.validTo?.slice(0, 10) ?? 'n/a'}).`
        : 'SSL/TLS check requires review.'),
    technicalEvidence: [
      `Connection state: ${ssl.connectionState}`,
      ...(ssl.protocol ? [`Negotiated: ${ssl.protocol} (${ssl.cipherName ?? 'n/a'})`] : []),
      ...(ssl.validTo ? [`Expires: ${ssl.validTo.slice(0, 10)} (${ssl.daysRemaining} days)`] : []),
      ...(ssl.issuer ? [`Issuer: ${ssl.issuer}`] : []),
      ...(ssl.errorCode ? [`Code: ${ssl.errorCode}`] : []),
    ],
    whyItMatters: 'Valid TLS encrypts browser traffic and prevents full-screen browser security warnings.',
    recommendedAction:
      ssl.status === 'PASS'
        ? 'No action needed.'
        : ssl.connectionState === 'dns_failed'
          ? 'Fix DNS resolution first before troubleshooting SSL.'
          : ssl.connectionState === 'blocked_private_ip'
            ? 'Public scanner cannot connect to private or reserved IP addresses.'
            : ssl.connectionState === 'connection_refused'
              ? 'Enable HTTPS on port 443 in your hosting or CDN panel (keep CDN proxy enabled if used).'
              : 'Renew or reissue your SSL certificate with the full intermediate chain via your host or CDN.',
    actionType: ssl.status === 'FAIL' ? 'necessary' : ssl.status === 'WARN' ? 'optional' : 'none',
    testedAt: checkedAt,
    limitations: ssl.limitations,
  });

  // 8. Redirects & Site Availability (separate findings!)
  findings.push({
    id: 'conn-https-redirect',
    checkName: 'HTTPS Redirect Enforcement',
    category: 'connectionSecurity',
    status: redirect.redirectConfig.status,
    severity: severityFor(redirect.redirectConfig.status, false),
    shortExplanation:
      redirect.redirectConfig.notes[0] ??
      (redirect.redirectConfig.upgradesToHttps
        ? `HTTP cleanly upgrades to HTTPS in ${redirect.redirectConfig.redirectCount} redirect(s).`
        : 'HTTP redirect configuration reviewed.'),
    technicalEvidence: redirect.hops.map(
      (h, i) => `Hop ${i + 1}: HTTP ${h.statusCode} ${h.url}${h.location ? ` -> ${h.location}` : ''}`
    ),
    whyItMatters: 'Automatic HTTP-to-HTTPS redirection ensures visitors typing plain domain names are encrypted without redirect loops.',
    recommendedAction:
      redirect.redirectConfig.status === 'PASS'
        ? 'No action needed.'
        : 'Configure a single permanent 301/308 redirect from http:// to your canonical https:// URL without downgrades or loops.',
    actionType:
      redirect.redirectConfig.status === 'FAIL'
        ? 'necessary'
        : redirect.redirectConfig.status === 'WARN'
          ? 'optional'
          : 'none',
    testedAt: checkedAt,
    limitations: redirect.limitations,
  });

  findings.push({
    id: 'ops-http-availability',
    checkName: 'Website HTTP Availability',
    category: 'availabilityAndOperations',
    status: redirect.siteAvailability.status,
    severity: severityFor(redirect.siteAvailability.status, false),
    shortExplanation: redirect.siteAvailability.notes[0] ?? 'HTTP availability checked.',
    technicalEvidence: [
      `Final URL: ${redirect.siteAvailability.finalUrl ?? 'none'}`,
      `Final Status: ${redirect.siteAvailability.finalStatusCode ?? 'none'}`,
    ],
    whyItMatters: 'Visitors and search crawlers expect the root URL to return a healthy HTTP 200 response.',
    recommendedAction:
      redirect.siteAvailability.status === 'PASS'
        ? 'No action needed.'
        : redirect.siteAvailability.finalStatusCode === 403
          ? 'Verify your homepage loads in a standard browser; HTTP 403 may come from a WAF blocking automated scanners.'
          : 'Check your web server and application routing for the root URL.',
    actionType:
      redirect.siteAvailability.status === 'FAIL'
        ? 'necessary'
        : redirect.siteAvailability.status === 'WARN'
          ? 'optional'
          : 'none',
    testedAt: checkedAt,
    limitations: redirect.limitations,
  });

  // 9. DNSSEC, CAA, Security Headers
  findings.push({
    id: 'config-dnssec',
    checkName: 'DNSSEC Validation',
    category: 'domainConfiguration',
    status: security.dnssec.status,
    severity: severityFor(security.dnssec.status, security.dnssec.validationState !== 'signed_invalid'),
    shortExplanation: security.dnssec.notes[0] ?? `DNSSEC state: ${security.dnssec.validationState}.`,
    technicalEvidence: [
      `State: ${security.dnssec.validationState}`,
      `DS records: ${security.dnssec.records.length} | DNSKEY records: ${security.dnssec.dnskeyCount}`,
      ...(security.dnssec.adFlag !== null ? [`AD flag: ${security.dnssec.adFlag}`] : []),
    ],
    whyItMatters:
      security.dnssec.validationState === 'signed_invalid'
        ? 'A broken DNSSEC chain causes validating resolvers (Google, Cloudflare, ISPs) to fail resolving your domain with SERVFAIL.'
        : 'DNSSEC cryptographically signs DNS responses to prevent cache-poisoning spoofing.',
    recommendedAction:
      security.dnssec.validationState === 'signed_invalid'
        ? 'Coordinate with your DNS host and registrar immediately to update or remove mismatched DS records.'
        : security.dnssec.validationState === 'unsigned'
          ? 'Optional: only enable DNSSEC after confirming your DNS provider and registrar both support automated DS/DNSKEY management.'
          : 'No action needed.',
    actionType: security.dnssec.validationState === 'signed_invalid' ? 'necessary' : 'optional',
    testedAt: checkedAt,
    limitations: security.dnssec.limitations,
  });

  findings.push({
    id: 'conn-headers',
    checkName: 'HTTP Security Headers & HSTS',
    category: 'connectionSecurity',
    status:
      security.hsts.status === 'WARN' || security.httpHeaders.status === 'WARN'
        ? 'WARN'
        : security.hsts.status === 'PASS' && security.httpHeaders.status === 'PASS'
          ? 'PASS'
          : security.httpHeaders.status,
    severity: 'info',
    shortExplanation:
      security.httpHeaders.missing.length === 0 && security.hsts.present
        ? 'HSTS and primary browser security headers are configured.'
        : `Optional/recommended browser headers not set: ${[
            !security.hsts.present ? 'HSTS' : null,
            ...security.httpHeaders.missing,
            ...security.httpHeaders.optionalMissing,
          ]
            .filter(Boolean)
            .join(', ')}.`,
    technicalEvidence: [
      `HSTS: ${security.hsts.header ?? 'not set'}`,
      `CSP: ${security.httpHeaders.csp.present ? `present (${security.httpHeaders.csp.strength})` : 'not set'}`,
      `X-Frame-Options: ${security.httpHeaders.xFrameOptions.value ?? (security.httpHeaders.xFrameOptions.satisfiedByCsp ? 'satisfied by CSP frame-ancestors' : 'not set')}`,
      `X-Content-Type-Options: ${security.httpHeaders.xContentTypeOptions.value ?? 'not set'}`,
      `Referrer-Policy: ${security.httpHeaders.referrerPolicy.value ?? 'not set'}`,
      `Permissions-Policy: ${security.httpHeaders.permissionsPolicy.present ? 'present' : 'not set'}`,
    ],
    whyItMatters: 'HTTP security headers provide defense-in-depth against protocol downgrade, XSS, MIME sniffing, and clickjacking.',
    recommendedAction: 'Optional hardening: configure HSTS, CSP, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy at your web server or CDN after testing.',
    actionType: 'optional',
    testedAt: checkedAt,
    limitations: ['Inspected headers on root HTTPS response only; individual routes or API endpoints may differ.'],
  });

  // 10. Domain Registration Expiry
  findings.push({
    id: 'ops-rdap-expiry',
    checkName: 'Domain Registration Expiry',
    category: 'availabilityAndOperations',
    status: rdap.expiryStatus,
    severity: severityFor(rdap.expiryStatus, false),
    shortExplanation: rdap.notes[0] ?? 'Domain registration expiry checked.',
    technicalEvidence: [
      `Source: ${rdap.source}`,
      `Registrar: ${rdap.registrar ?? 'unavailable'}`,
      `Expires: ${rdap.expiresAt ? `${rdap.expiresAt.slice(0, 10)} (${rdap.daysUntilExpiry} days remaining)` : 'not published by registry'}`,
      ...(rdap.createdAt ? [`Created: ${rdap.createdAt.slice(0, 10)}`] : []),
    ],
    whyItMatters: 'Allowing a domain registration to lapse is an operational outage risk that disconnects both website and email.',
    recommendedAction:
      rdap.expiryStatus === 'FAIL' || rdap.expiryStatus === 'WARN'
        ? 'Sign in to your domain registrar and renew the domain registration.'
        : rdap.expiryStatus === 'UNAVAILABLE'
          ? 'Verify your renewal date directly in your domain registrar dashboard.'
          : 'No immediate action needed; confirm billing details periodically at your registrar.',
    actionType: rdap.expiryStatus === 'FAIL' ? 'necessary' : rdap.expiryStatus === 'WARN' ? 'optional' : 'none',
    testedAt: checkedAt,
    limitations: rdap.limitations,
  });

  // 11. Threat Intelligence & Mail Server Reputation
  findings.push({
    id: 'intel-threat',
    checkName: 'Public Threat Intelligence Feeds',
    category: 'securityIntelligence',
    status: security.threatIntel.status,
    severity: severityFor(security.threatIntel.status, false),
    shortExplanation: security.threatIntel.note ?? 'Public threat intelligence feeds checked.',
    technicalEvidence: [
      `Feeds checked: ${security.threatIntel.feedsChecked.join(', ') || 'none loaded'}`,
      `Feed last updated: ${security.threatIntel.feedLastUpdated ?? 'unknown'}`,
      ...security.threatIntel.matches.map(
        (m) => `${m.feed} (${m.matchType}): ${m.matchedIndicator}`
      ),
    ],
    whyItMatters: 'Domains listed on public malware or phishing feeds are blocked by browsers and email filters.',
    recommendedAction:
      security.threatIntel.listed
        ? 'Investigate the matched indicator immediately, audit site files/accounts for compromise, and request review from the reporting feed.'
        : 'No threat feed match found; continue standard security patching and monitoring.',
    actionType: security.threatIntel.listed ? 'necessary' : 'none',
    testedAt: security.threatIntel.checkedAt,
    limitations: security.threatIntel.limitations,
  });

  if (security.safeBrowsing) {
    const sbCheckStatus: CheckStatus =
      security.safeBrowsing.status === 'flagged'
        ? 'FAIL'
        : security.safeBrowsing.status === 'clean'
          ? 'PASS'
          : 'UNAVAILABLE';
    findings.push({
      id: 'intel-safe-browsing',
      checkName: 'Google Safe Browsing (Web Risk)',
      category: 'securityIntelligence',
      status: sbCheckStatus,
      severity: severityFor(sbCheckStatus, sbCheckStatus !== 'FAIL'),
      shortExplanation: security.safeBrowsing.note,
      technicalEvidence: [
        `Provider: ${security.safeBrowsing.provider}`,
        ...(security.safeBrowsing.threats.length > 0
          ? [`Threats: ${security.safeBrowsing.threats.join(', ')}`]
          : []),
        ...(security.safeBrowsing.expireTime
          ? [`Cache expiry: ${security.safeBrowsing.expireTime}`]
          : []),
        `Report: ${security.safeBrowsing.transparencyReportUrl}`,
      ],
      whyItMatters:
        'Chrome, Safari, and Firefox use Google Safe Browsing to show full-screen red warning pages for malware and phishing domains.',
      recommendedAction:
        security.safeBrowsing.status === 'flagged'
          ? 'Clean compromised files immediately, then request a review in Google Search Console under Security Issues.'
          : security.safeBrowsing.status === 'unavailable'
            ? 'Open the Google Transparency Report link directly to confirm status.'
            : 'No action needed.',
      actionType: security.safeBrowsing.status === 'flagged' ? 'necessary' : 'none',
      testedAt: security.safeBrowsing.checkedAt,
      limitations: [
        'Uses Google Web Risk API (commercial-permitted Safe Browsing database) when configured.',
      ],
    });
  }

  if (security.dnsThreatFilters) {
    const dfCheckStatus: CheckStatus =
      security.dnsThreatFilters.status === 'blocked'
        ? 'FAIL'
        : security.dnsThreatFilters.status === 'clean'
          ? 'PASS'
          : 'UNAVAILABLE';
    findings.push({
      id: 'intel-dns-filters',
      checkName: 'Public DNS Threat Filters (1.1.1.2 & Quad9)',
      category: 'securityIntelligence',
      status: dfCheckStatus,
      severity: severityFor(dfCheckStatus, dfCheckStatus !== 'FAIL'),
      shortExplanation: security.dnsThreatFilters.note,
      technicalEvidence: security.dnsThreatFilters.providers.map(
        (p) => `${p.provider}: ${p.status} (${p.note})`
      ),
      whyItMatters:
        'Networks running Cloudflare Security (1.1.1.2) or Quad9 (9.9.9.9) DNS resolvers block access to listed malware and phishing domains.',
      recommendedAction:
        security.dnsThreatFilters.status === 'blocked'
          ? 'Audit the domain for malware or phishing, remove the threat, and submit a review request to the blocking DNS provider.'
          : 'No action needed.',
      actionType: security.dnsThreatFilters.status === 'blocked' ? 'necessary' : 'none',
      testedAt: security.dnsThreatFilters.checkedAt,
      limitations: [
        'DNS sinkhole checks require an active A record for Quad9 block detection.',
      ],
    });
  }

  findings.push({
    id: 'intel-mail-reputation',
    checkName: 'Mail Server Reputation (DNSBL)',
    category: 'securityIntelligence',
    status: security.mailReputation.status,
    severity: severityFor(security.mailReputation.status, true),
    shortExplanation: security.mailReputation.note,
    technicalEvidence: [
      `Checked MX IPv4s: ${security.mailReputation.checkedIps.join(', ') || 'none'}`,
      ...security.mailReputation.hits.map(
        (h) => `${h.ip} on ${h.providerLabel} (${h.list}, ${h.code}): ${h.codeMeaning}`
      ),
    ],
    whyItMatters: 'Mail server IP reputation affects email deliverability independently of website security.',
    recommendedAction:
      security.mailReputation.hits.length > 0
        ? security.mailReputation.sharedMailProvider
          ? `Your MX IP belongs to shared ${security.mailReputation.sharedMailProvider} infrastructure; check outbound delivery logs and contact provider support if mail is bouncing.`
          : 'Check outbound mail logs for unauthorized sending and follow the specific DNSBL provider delisting procedure.'
        : 'No action needed.',
    actionType: security.mailReputation.status === 'FAIL' ? 'necessary' : 'optional',
    testedAt: checkedAt,
    limitations: security.mailReputation.limitations,
  });

  return findings;
}
