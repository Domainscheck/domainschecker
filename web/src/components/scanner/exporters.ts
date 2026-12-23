import type { DomainDiagnosticResult } from '../../types/diagnostics';

function csvEscape(value: string | number | boolean | null | undefined): string {
  if (value === null || value === undefined) return '';
  const str = String(value);
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function buildCsvReport(results: readonly DomainDiagnosticResult[]): string {
  const headers = [
    'domain',
    'overall_status',
    'score',
    'coverage_pct',
    'cat_domain_config',
    'cat_email_auth',
    'cat_connection_sec',
    'cat_availability_ops',
    'cat_security_intel',
    'dns_status',
    'a_records',
    'aaaa_records',
    'mx_provider',
    'ptr_records',
    'email_status',
    'spf_status',
    'spf_lookups',
    'dmarc_policy',
    'dkim_status',
    'mta_sts_status',
    'tls_rpt_status',
    'ssl_status',
    'ssl_connection_state',
    'ssl_days_remaining',
    'ssl_protocol',
    'ssl_cipher',
    'ssl_error_code',
    'security_status',
    'dnssec_state',
    'caa_status',
    'hsts_status',
    'http_headers_missing',
    'mail_reputation_status',
    'threat_listed',
    'google_safe_browsing',
    'dns_threat_filters',
    'rdap_expiry_status',
    'expires_at',
    'days_until_expiry',
    'registrar',
    'redirect_config_status',
    'site_availability_status',
    'redirect_hops',
    'upgrades_to_https',
    'final_status_code',
    'final_url',
    'checked_at',
  ];

  const rows = results.map((r) => {
    const mailRep = r.security.mailReputation ?? r.security.dnsbl;
    const cats = r.scoring?.categories;
    return [
      r.domain,
      r.overallStatus,
      r.scoring ? (r.scoring.overallScore ?? '') : r.score,
      r.scoring ? r.scoring.coverage.percentage : '',
      cats?.domainConfiguration.score ?? '',
      cats?.emailAuthentication.score ?? '',
      cats?.connectionSecurity.score ?? '',
      cats?.availabilityAndOperations.score ?? '',
      cats?.securityIntelligence.score ?? '',
      r.dns.status,
      r.dns.a.join(' | '),
      r.dns.aaaa.join(' | '),
      r.dns.mailProvider ?? '',
      r.dns.ptr.map((p) => `${p.ip}->${p.hostnames.join('/') || 'NONE'}`).join(' | '),
      r.emailAuth.status,
      r.emailAuth.spf.status,
      `${r.emailAuth.spf.lookupCount}/${r.emailAuth.spf.maxLookups}`,
      r.emailAuth.dmarc.policy,
      r.emailAuth.dkim.status,
      r.emailAuth.mtaSts?.status ?? r.security.mtaSts.status,
      r.emailAuth.tlsRpt?.status ?? '',
      r.ssl.status,
      r.ssl.connectionState ?? '',
      r.ssl.daysRemaining ?? '',
      r.ssl.protocol ?? '',
      r.ssl.cipherName ?? '',
      r.ssl.errorCode ?? '',
      r.security.status,
      r.security.dnssec.validationState ?? (r.security.dnssec.hasDsRecord ? 'signed' : 'unsigned'),
      r.security.caa.status,
      r.security.hsts.status,
      r.security.httpHeaders ? r.security.httpHeaders.missing.join(' | ') || 'NONE' : '',
      mailRep
        ? mailRep.hits.length > 0
          ? mailRep.hits.map((h) => `${h.ip}@${h.list}`).join(' | ')
          : mailRep.status
        : '',
      r.security.threatIntel.listed ? r.security.threatIntel.sources.join('|') : 'NOT_LISTED',
      r.security.safeBrowsing
        ? r.security.safeBrowsing.status === 'flagged'
          ? `FLAGGED (${r.security.safeBrowsing.threats.join('|')})`
          : r.security.safeBrowsing.status.toUpperCase()
        : 'NOT_CHECKED',
      r.security.dnsThreatFilters
        ? r.security.dnsThreatFilters.status === 'blocked'
          ? `BLOCKED (${r.security.dnsThreatFilters.blockedBy.join('|')})`
          : r.security.dnsThreatFilters.status.toUpperCase()
        : 'NOT_CHECKED',
      r.rdap.expiryStatus ?? r.rdap.status,
      r.rdap.expiresAt ?? '',
      r.rdap.daysUntilExpiry ?? '',
      r.rdap.registrar ?? '',
      r.redirect.redirectConfig?.status ?? r.redirect.status,
      r.redirect.siteAvailability?.status ?? r.redirect.status,
      r.redirect.hopCount,
      r.redirect.upgradesToHttps ? 'YES' : 'NO',
      r.redirect.finalStatusCode ?? '',
      r.redirect.finalUrl ?? '',
      r.checkedAt,
    ];
  });

  return [headers, ...rows].map((row) => row.map(csvEscape).join(',')).join('\r\n');
}

export function downloadCsvReport(results: readonly DomainDiagnosticResult[]): void {
  const csv = buildCsvReport(results);
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const stamp = new Date().toISOString().replace(/[:T]/g, '-').slice(0, 16);
  const a = document.createElement('a');
  a.href = url;
  a.download = `domainschecker-${stamp}.csv`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function statusTag(status: string): string {
  switch (status) {
    case 'PASS':
      return '[PASS]';
    case 'WARN':
      return '[WARN]';
    case 'FAIL':
      return '[FAIL]';
    case 'NOT_CONFIGURED':
      return '[UNSET]';
    case 'NOT_TESTED':
      return '[UNTESTED]';
    case 'INFO':
      return '[INFO]';
    default:
      return '[N/A]';
  }
}

export function buildMarkdownReport(results: readonly DomainDiagnosticResult[]): string {
  const pass = results.filter((r) => r.overallStatus === 'PASS').length;
  const warn = results.filter((r) => r.overallStatus === 'WARN').length;
  const fail = results.filter((r) => r.overallStatus === 'FAIL').length;

  const lines: string[] = [
    `### Domain Diagnostic Report (${results.length} sites | ${pass} PASS, ${warn} WARN, ${fail} FAIL)`,
    '',
    '| Website | Score (Coverage) | DNS & Mail | Email Auth | SSL/TLS | Security Intel | Renewal | Redirects / HTTP |',
    '| --- | --- | --- | --- | --- | --- | --- | --- |',
  ];

  for (const r of results) {
    const cov = r.scoring ? `${r.scoring.coverage.percentage}%` : 'n/a';
    const scoreDisplay = r.scoring?.overallScore !== null && r.scoring?.overallScore !== undefined ? `${r.scoring.overallScore}` : 'N/A';
    const dnsCol = `${statusTag(r.dns.status)} ${r.dns.mailProvider ?? (r.dns.a[0] ? r.dns.a[0] : 'No A')}`;
    const emailCol = `${statusTag(r.emailAuth.status)} SPF ${r.emailAuth.spf.lookupCount}/10, p=${r.emailAuth.dmarc.policy}`;
    const sslCol =
      r.ssl.daysRemaining !== null
        ? `${statusTag(r.ssl.status)} ${r.ssl.daysRemaining}d (${r.ssl.protocol ?? 'TLS'})`
        : `${statusTag(r.ssl.status)} ${r.ssl.connectionState ?? r.ssl.errorCode ?? 'Unavailable'}`;
    const secCol = `${statusTag(r.security.status)} ${r.security.safeBrowsing?.status === 'flagged' ? 'GSB:FLAGGED' : r.security.dnsThreatFilters?.status === 'blocked' ? 'DNS:BLOCKED' : (r.security.dnssec.validationState ?? 'dnssec')}`;
    const rdapCol =
      r.rdap.daysUntilExpiry !== null
        ? `${statusTag(r.rdap.expiryStatus ?? r.rdap.status)} ${r.rdap.daysUntilExpiry}d`
        : `${statusTag(r.rdap.expiryStatus ?? r.rdap.status)} Hidden`;
    const redirCol = `${statusTag(r.redirect.status)} ${r.redirect.hopCount}r ${r.redirect.upgradesToHttps ? 'HTTPS' : 'HTTP'} (${r.redirect.finalStatusCode ?? 'n/a'})`;

    lines.push(
      `| \`${r.domain}\` | **${r.overallStatus}** (${scoreDisplay}, ${cov}) | ${dnsCol} | ${emailCol} | ${sslCol} | ${secCol} | ${rdapCol} | ${redirCol} |`
    );
  }

  lines.push('', '_Checked via domainschecker.net_');
  return lines.join('\n');
}
