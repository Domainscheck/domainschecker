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
    'dns_status',
    'a_records',
    'mx_provider',
    'ptr_records',
    'email_status',
    'spf_status',
    'spf_lookups',
    'dmarc_policy',
    'ssl_status',
    'ssl_days_remaining',
    'ssl_protocol',
    'ssl_cipher',
    'ssl_error_code',
    'security_status',
    'dnssec',
    'caa_count',
    'hsts',
    'http_headers_missing',
    'dnsbl_status',
    'threat_listed',
    'rdap_status',
    'expires_at',
    'days_until_expiry',
    'registrar',
    'redirect_status',
    'redirect_hops',
    'upgrades_to_https',
    'final_url',
    'checked_at',
  ];

  const rows = results.map((r) => [
    r.domain,
    r.overallStatus,
    r.score,
    r.dns.status,
    r.dns.a.join(' | '),
    r.dns.mailProvider ?? '',
    r.dns.ptr.map((p) => `${p.ip}->${p.hostnames.join('/') || 'NONE'}`).join(' | '),
    r.emailAuth.status,
    r.emailAuth.spf.status,
    `${r.emailAuth.spf.lookupCount}/${r.emailAuth.spf.maxLookups}`,
    r.emailAuth.dmarc.policy,
    r.ssl.status,
    r.ssl.daysRemaining ?? '',
    r.ssl.protocol ?? '',
    r.ssl.cipherName ?? '',
    r.ssl.errorCode ?? '',
    r.security.status,
    r.security.dnssec.hasDsRecord ? 'SIGNED' : 'UNSIGNED',
    r.security.caa.records.length,
    r.security.hsts.present ? 'YES' : 'NO',
    r.security.httpHeaders ? r.security.httpHeaders.missing.join(' | ') || 'NONE' : '',
    r.security.dnsbl ? (r.security.dnsbl.hits.length > 0 ? r.security.dnsbl.hits.map((h) => `${h.ip}@${h.list}`).join(' | ') : r.security.dnsbl.status) : '',
    r.security.threatIntel.listed ? r.security.threatIntel.sources.join('|') : 'CLEAN',
    r.rdap.status,
    r.rdap.expiresAt ?? '',
    r.rdap.daysUntilExpiry ?? '',
    r.rdap.registrar ?? '',
    r.redirect.status,
    r.redirect.hopCount,
    r.redirect.upgradesToHttps ? 'YES' : 'NO',
    r.redirect.finalUrl ?? '',
    r.checkedAt,
  ]);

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
    default:
      return '[N/A]';
  }
}

export function buildMarkdownReport(results: readonly DomainDiagnosticResult[]): string {
  const pass = results.filter((r) => r.overallStatus === 'PASS').length;
  const warn = results.filter((r) => r.overallStatus === 'WARN').length;
  const fail = results.filter((r) => r.overallStatus === 'FAIL').length;

  const lines: string[] = [
    `### Website Health Report (${results.length} sites | ${pass} PASS, ${warn} WARN, ${fail} FAIL)`,
    '',
    '| Website | Score | DNS & Mail | Email Safety | SSL Padlock | Safety | Renewal | Redirects |',
    '| --- | --- | --- | --- | --- | --- | --- | --- |',
  ];

  for (const r of results) {
    const dnsCol = `${statusTag(r.dns.status)} ${r.dns.mailProvider ?? (r.dns.a[0] ? r.dns.a[0] : 'No A')}`;
    const emailCol = `${statusTag(r.emailAuth.status)} SPF ${r.emailAuth.spf.lookupCount}/10, p=${r.emailAuth.dmarc.policy}`;
    const sslCol =
      r.ssl.daysRemaining !== null
        ? `${statusTag(r.ssl.status)} ${r.ssl.daysRemaining}d (${r.ssl.protocol ?? 'TLS'})`
        : `${statusTag(r.ssl.status)} ${r.ssl.errorCode ?? 'Unavailable'}`;
    const secCol = `${statusTag(r.security.status)} ${r.security.dnssec.hasDsRecord ? 'DNSSEC' : 'No-DNSSEC'}${r.security.hsts.present ? '+HSTS' : ''}`;
    const rdapCol =
      r.rdap.daysUntilExpiry !== null
        ? `${statusTag(r.rdap.status)} ${r.rdap.daysUntilExpiry}d`
        : `${statusTag(r.rdap.status)} Unavailable`;
    const redirCol = `${statusTag(r.redirect.status)} ${r.redirect.hopCount}h ${r.redirect.upgradesToHttps ? 'HTTPS' : 'HTTP'}`;

    lines.push(
      `| \`${r.domain}\` | **${r.overallStatus}** (${r.score}) | ${dnsCol} | ${emailCol} | ${sslCol} | ${secCol} | ${rdapCol} | ${redirCol} |`
    );
  }

  lines.push('', '_Checked via domainschecker.net_');
  return lines.join('\n');
}
