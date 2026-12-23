import { memo, useCallback, useState } from 'react';
import { Check, Copy } from 'lucide-react';
import type { DomainDiagnosticResult } from '../../types/diagnostics';
import { CopyFixBriefButton } from './FixRecordBlock';
import type { TechnicalTab } from './remediation';
import { StatusPill } from './StatusPill';

interface TechnicalInspectorProps {
  result: DomainDiagnosticResult;
  activeTab: TechnicalTab;
  onTabChange: (tab: TechnicalTab) => void;
}

const TECH_TABS: ReadonlyArray<{ id: TechnicalTab; label: string }> = [
  { id: 'dns', label: 'DNS & Mail' },
  { id: 'email', label: 'SPF & DMARC' },
  { id: 'ssl', label: 'SSL Certificate' },
  { id: 'security', label: 'Safety & Headers' },
  { id: 'rdap', label: 'Registration' },
  { id: 'redirect', label: 'Redirects' },
  { id: 'json', label: 'Raw JSON' },
];

export const TechnicalInspector = memo(function TechnicalInspector({
  result,
  activeTab,
  onTabChange,
}: TechnicalInspectorProps) {
  const [copiedJson, setCopiedJson] = useState(false);

  const handleCopyRawJson = useCallback(async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(result, null, 2));
      setCopiedJson(true);
      setTimeout(() => setCopiedJson(false), 2000);
    } catch {
      // ignore clipboard errors
    }
  }, [result]);

  return (
    <div className="space-y-4">
      {/* Sub-tabs + developer fix brief export */}
      <div className="flex flex-col gap-3 border-b-2 border-[#111111]/15 pb-3 sm:flex-row sm:items-center sm:justify-between">
        <div
          role="tablist"
          aria-label="Technical diagnostic records"
          className="flex flex-wrap gap-1.5"
        >
          {TECH_TABS.map((tab) => {
            const isSelected = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={isSelected}
                onClick={() => onTabChange(tab.id)}
                className={`inline-flex min-h-[34px] cursor-pointer items-center justify-center border-2 border-[#111111] px-2.5 font-mono text-[11px] font-semibold uppercase leading-none transition-colors ${
                  isSelected
                    ? 'bg-[#111111] text-[#B7F52A] dark:border-[#B7F52A]'
                    : 'bg-[#F7F6F2] text-[#111111] hover:bg-[#B7F52A]/40'
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>

        <CopyFixBriefButton result={result} focus="overview" />
      </div>

      {/* Technical Panel Body */}
      <div role="tabpanel" className="text-sm">
        {activeTab === 'dns' && (
          <div className="space-y-3">
            {result.dns.mailProvider && (
              <div className="border-2 border-[#111111] bg-[#B7F52A]/30 p-3 font-mono text-xs text-[#111111]">
                EMAIL PROVIDER DETECTED: <strong>{result.dns.mailProvider}</strong>
              </div>
            )}

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                  IPv4 Addresses (A: {result.dns.a.length})
                </div>
                <div className="mt-1.5 space-y-1 font-mono text-xs">
                  {result.dns.a.length > 0 ? (
                    result.dns.a.map((ip) => <div key={ip}>{ip}</div>)
                  ) : (
                    <span className="text-[#52524E]">None found</span>
                  )}
                </div>
              </div>
              <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                  IPv6 Addresses (AAAA: {result.dns.aaaa.length})
                </div>
                <div className="mt-1.5 space-y-1 break-all font-mono text-xs">
                  {result.dns.aaaa.length > 0 ? (
                    result.dns.aaaa.map((ip) => <div key={ip}>{ip}</div>)
                  ) : (
                    <span className="text-[#52524E]">None found</span>
                  )}
                </div>
              </div>
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
              <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                Reverse DNS (PTR + FCrDNS)
              </div>
              {result.dns.ptr.length > 0 ? (
                <div className="mt-2 space-y-1.5 font-mono text-xs">
                  {result.dns.ptr.map((p) => (
                    <div
                      key={p.ip}
                      className="flex flex-wrap items-center justify-between gap-2 border-b border-[#111111]/10 pb-1.5 last:border-b-0 last:pb-0"
                    >
                      <span className="font-semibold">
                        [{p.ipFamily ?? (p.ip.includes(':') ? 'IPv6' : 'IPv4')}] {p.ip}
                      </span>
                      <span className="break-all text-[#2A2A28]">
                        {p.hostnames.length > 0
                          ? `${p.hostnames.join(', ')}${p.fcrdnsValid === true ? ' (FCrDNS PASS)' : p.fcrdnsValid === false ? ' (FCrDNS FAIL)' : ''}`
                          : (p.error ?? 'No PTR record')}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="mt-1 font-mono text-xs text-[#52524E]">
                  No IPv4 or IPv6 server addresses to look up
                </div>
              )}
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                  Mail Routing (MX: {result.dns.mx.length})
                </div>
                <div className="mt-1.5 space-y-1 font-mono text-xs">
                  {result.dns.mx.length > 0 ? (
                    result.dns.mx.map((m) => (
                      <div key={`${m.priority}-${m.exchange}`} className="break-all">
                        [{m.priority}] {m.exchange || '(Null MX)'}
                        {m.provider ? ` (${m.provider})` : ''}
                        {m.resolvedIps && m.resolvedIps.length > 0
                          ? ` -> ${m.resolvedIps[0]}`
                          : m.resolvable === false && m.exchange
                            ? ' [UNRESOLVABLE]'
                            : ''}
                      </div>
                    ))
                  ) : (
                    <span className="text-[#52524E]">None found</span>
                  )}
                </div>
              </div>
              <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                  Nameservers (NS: {result.dns.ns.length})
                </div>
                <div className="mt-1.5 space-y-1 break-all font-mono text-xs">
                  {result.dns.ns.length > 0 ? (
                    result.dns.ns.map((n) => <div key={n}>{n}</div>)
                  ) : (
                    <span className="text-[#52524E]">None found</span>
                  )}
                </div>
              </div>
            </div>

            {result.dns.soa && (
              <div className="border-2 border-[#111111] bg-[#111111] p-3 font-mono text-xs text-[#E5E5E0]">
                <div className="text-[#B7F52A]">SOA RECORD</div>
                <div className="mt-1 break-all">
                  Primary NS: {result.dns.soa.nsname} | Contact: {result.dns.soa.hostmaster}
                </div>
                <div>
                  Serial: {result.dns.soa.serial} | Refresh: {result.dns.soa.refresh}s | Retry:{' '}
                  {result.dns.soa.retry}s | Min TTL: {result.dns.soa.minttl}s
                </div>
              </div>
            )}

            {result.dns.txt.length > 0 && (
              <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                  TXT Records ({result.dns.txt.length})
                </div>
                <div className="mt-2 space-y-1.5 font-mono text-[11px]">
                  {result.dns.txt.map((t, idx) => (
                    <div
                      key={idx}
                      className="break-all border border-[#111111]/20 bg-white p-2"
                    >
                      {t}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        {activeTab === 'email' && (
          <div className="space-y-3">
            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs font-bold uppercase">
                  SPF ({result.emailAuth.spf.lookupCount}/{result.emailAuth.spf.maxLookups} lookups)
                </span>
                <StatusPill status={result.emailAuth.spf.status} compact />
              </div>
              <pre className="mt-2 overflow-x-auto border border-[#111111] bg-[#111111] p-3 font-mono text-xs text-[#B7F52A]">
                {result.emailAuth.spf.record ?? 'No SPF record found'}
              </pre>
              {result.emailAuth.spf.chain.length > 0 && (
                <div className="mt-3 space-y-1.5 font-mono text-[11px]">
                  {result.emailAuth.spf.chain.map((hop, idx) => (
                    <div
                      key={`${hop.domain}-${idx}`}
                      style={{ marginLeft: `${Math.min(hop.depth, 4) * 12}px` }}
                      className="border-l-2 border-[#111111] bg-white p-2"
                    >
                      <div className="font-semibold text-[#111111]">
                        [Level {hop.depth}] {hop.domain}
                      </div>
                      <div className="mt-0.5 break-all text-[#52524E]">
                        {hop.record ?? `Issue: ${hop.error ?? 'Missing SPF record'}`}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs font-bold uppercase">
                  DMARC (_dmarc.{result.domain}) | p={result.emailAuth.dmarc.policy}
                </span>
                <StatusPill status={result.emailAuth.dmarc.status} compact />
              </div>
              <pre className="mt-2 overflow-x-auto border border-[#111111] bg-[#111111] p-3 font-mono text-xs text-[#F7F6F2]">
                {result.emailAuth.dmarc.record ?? 'No DMARC record found'}
              </pre>
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs font-bold uppercase">
                  DKIM
                  {result.emailAuth.dkim.selector
                    ? ` (selector: ${result.emailAuth.dkim.selector})`
                    : ''}
                </span>
                <StatusPill status={result.emailAuth.dkim.status} compact />
              </div>
              <div className="mt-1 text-xs text-[#2A2A28]">{result.emailAuth.dkim.note}</div>
              {result.emailAuth.dkim.keyType && (
                <div className="mt-1 font-mono text-[11px] text-[#52524E]">
                  Key: {result.emailAuth.dkim.keyType}
                  {result.emailAuth.dkim.keyBits ? ` (${result.emailAuth.dkim.keyBits}-bit)` : ''}
                  {result.emailAuth.dkim.cnameTarget
                    ? ` | CNAME -> ${result.emailAuth.dkim.cnameTarget}`
                    : ''}
                </div>
              )}
            </div>

            {result.emailAuth.mtaSts && (
              <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold uppercase">
                    MTA-STS (DNS + HTTPS Policy)
                  </span>
                  <StatusPill status={result.emailAuth.mtaSts.status} compact />
                </div>
                <div className="mt-1 break-all font-mono text-xs text-[#2A2A28]">
                  DNS: {result.emailAuth.mtaSts.record ?? 'Not published'} | Policy:{' '}
                  {result.emailAuth.mtaSts.policyPresent
                    ? `mode=${result.emailAuth.mtaSts.mode}, max_age=${result.emailAuth.mtaSts.maxAge}s`
                    : 'Not fetched / missing'}
                </div>
              </div>
            )}

            {result.emailAuth.tlsRpt && (
              <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold uppercase">
                    SMTP TLS-RPT (_smtp._tls.{result.domain})
                  </span>
                  <StatusPill status={result.emailAuth.tlsRpt.status} compact />
                </div>
                <div className="mt-1 break-all font-mono text-xs text-[#2A2A28]">
                  {result.emailAuth.tlsRpt.record ?? 'Not configured (optional)'}
                </div>
              </div>
            )}

            {result.emailAuth.bimi && (
              <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold uppercase">
                    BIMI ({result.emailAuth.bimi.queryDomain})
                  </span>
                  <StatusPill status={result.emailAuth.bimi.status} compact />
                </div>
                <div className="mt-1 break-all font-mono text-xs text-[#2A2A28]">
                  {result.emailAuth.bimi.record ?? 'Not configured (optional)'}
                </div>
                <div className="mt-1 font-mono text-[11px] text-[#52524E]">
                  DMARC prerequisite (p=quarantine/reject):{' '}
                  {result.emailAuth.bimi.dmarcEligible ? 'Met' : 'Not met'}
                </div>
              </div>
            )}
          </div>
        )}

        {activeTab === 'ssl' && (
          <div className="space-y-3">
            {result.ssl.errorCode && (
              <div className="border-2 border-[#111111] bg-[#C81E1E] p-3 font-mono text-xs font-semibold text-white">
                ERROR CODE: {result.ssl.errorCode}
                {result.ssl.error ? ` (${result.ssl.error})` : ''}
              </div>
            )}

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3 font-mono text-xs">
                <div className="text-[10px] uppercase text-[#52524E]">Protocol &amp; Cipher</div>
                <div className="mt-1 font-bold">{result.ssl.protocol ?? 'N/A'}</div>
                <div className="mt-0.5 break-all text-[#2A2A28]">
                  {result.ssl.cipherName ?? 'N/A'}
                </div>
              </div>
              <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3 font-mono text-xs">
                <div className="text-[10px] uppercase text-[#52524E]">Validity &amp; Chain</div>
                <div className="mt-1 font-bold">
                  {result.ssl.daysRemaining !== null
                    ? `${result.ssl.daysRemaining} days remaining`
                    : 'Unavailable'}
                </div>
                <div className="mt-0.5 text-[#2A2A28]">
                  Chain: {result.ssl.chainValid ? 'VERIFIED' : 'UNVERIFIED'} (
                  {result.ssl.chainLength} certificates)
                </div>
              </div>
            </div>

            <div className="space-y-1 border-2 border-[#111111] bg-[#F7F6F2] p-3 font-mono text-xs">
              <div className="break-all">
                <span className="text-[#52524E]">SUBJECT:</span> {result.ssl.subject ?? 'N/A'}
              </div>
              <div className="break-all">
                <span className="text-[#52524E]">ISSUER:</span> {result.ssl.issuer ?? 'N/A'}
              </div>
              <div>
                <span className="text-[#52524E]">VALID FROM:</span> {result.ssl.validFrom ?? 'N/A'}
              </div>
              <div>
                <span className="text-[#52524E]">EXPIRES ON:</span> {result.ssl.validTo ?? 'N/A'}
              </div>
            </div>

            {result.ssl.chain.length > 0 && (
              <div className="border-2 border-[#111111] bg-[#111111] p-3.5 font-mono text-xs text-[#F7F6F2]">
                <div className="text-[#B7F52A]">
                  CERTIFICATE CHAIN ({result.ssl.chain.length})
                </div>
                <div className="mt-2 space-y-2">
                  {result.ssl.chain.map((cert, idx) => (
                    <div key={cert.fingerprint256} className="border-l-2 border-[#B7F52A] pl-3">
                      <div className="break-all font-bold text-white">
                        [{idx}] {cert.subject}
                      </div>
                      <div className="break-all text-[11px] text-[#E5E5E0]/75">
                        Issuer: {cert.issuer}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {result.ssl.sans.length > 0 && (
              <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                  Covered Domains ({result.ssl.sanCount})
                </div>
                <div className="mt-2 flex flex-wrap gap-1.5 font-mono text-[11px]">
                  {result.ssl.sans.map((san) => (
                    <span
                      key={san}
                      className="border border-[#111111] bg-white px-1.5 py-0.5"
                    >
                      {san}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        {activeTab === 'security' && (
          <div className="space-y-2.5">
            {(result.security.mailReputation ?? result.security.dnsbl) && (
              <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold uppercase">
                    Mail Server Reputation (DNSBL)
                  </span>
                  <StatusPill
                    status={(result.security.mailReputation ?? result.security.dnsbl)!.status}
                    compact
                  />
                </div>
                <p className="mt-1 font-mono text-xs text-[#2A2A28]">
                  {(result.security.mailReputation ?? result.security.dnsbl)!.note}
                </p>
                {(result.security.mailReputation ?? result.security.dnsbl)!.checkedIps.length >
                  0 && (
                  <div className="mt-1 break-all font-mono text-[11px] text-[#52524E]">
                    Checked MX IPs:{' '}
                    {(result.security.mailReputation ?? result.security.dnsbl)!.checkedIps.join(
                      ', '
                    )}
                  </div>
                )}
              </div>
            )}

            {result.security.safeBrowsing && (
              <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold uppercase">
                    Google Safe Browsing ({result.security.safeBrowsing.provider})
                  </span>
                  <StatusPill
                    status={
                      result.security.safeBrowsing.status === 'flagged'
                        ? 'FAIL'
                        : result.security.safeBrowsing.status === 'clean'
                          ? 'PASS'
                          : 'UNAVAILABLE'
                    }
                    compact
                  />
                </div>
                <p className="mt-1 font-mono text-xs text-[#2A2A28]">
                  {result.security.safeBrowsing.note}
                </p>
                {result.security.safeBrowsing.threats.length > 0 && (
                  <div className="mt-1 font-mono text-[11px] font-bold text-[#C81E1E]">
                    Threats: {result.security.safeBrowsing.threats.join(', ')}
                  </div>
                )}
                <a
                  href={result.security.safeBrowsing.transparencyReportUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="mt-1 inline-block font-mono text-[11px] font-semibold underline"
                >
                  Open Google Transparency Report
                </a>
              </div>
            )}

            {result.security.dnsThreatFilters && (
              <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold uppercase">
                    Public DNS Threat Filters (1.1.1.2 &amp; Quad9)
                  </span>
                  <StatusPill
                    status={
                      result.security.dnsThreatFilters.status === 'blocked'
                        ? 'FAIL'
                        : result.security.dnsThreatFilters.status === 'clean'
                          ? 'PASS'
                          : 'UNAVAILABLE'
                    }
                    compact
                  />
                </div>
                <p className="mt-1 font-mono text-xs text-[#2A2A28]">
                  {result.security.dnsThreatFilters.note}
                </p>
              </div>
            )}

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs font-bold uppercase">
                  Malware &amp; Phishing Feeds (URLhaus / OpenPhish)
                </span>
                <StatusPill status={result.security.threatIntel.status} compact />
              </div>
              <p className="mt-1 font-mono text-xs text-[#2A2A28]">
                {result.security.threatIntel.note}
              </p>
              {result.security.threatIntel.feedLastUpdated && (
                <div className="mt-1 font-mono text-[11px] text-[#52524E]">
                  Feed updated: {result.security.threatIntel.feedLastUpdated.slice(0, 16)}Z
                </div>
              )}
            </div>

            {result.security.httpHeaders && (
              <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold uppercase">
                    HTTP Security Headers
                  </span>
                  <StatusPill status={result.security.httpHeaders.status} compact />
                </div>
                <div className="mt-1.5 space-y-1 font-mono text-xs text-[#2A2A28]">
                  <div className="break-all">
                    CSP:{' '}
                    {result.security.httpHeaders.csp.present
                      ? `Present (${result.security.httpHeaders.csp.strength ?? 'configured'})`
                      : 'Not configured'}
                  </div>
                  <div>
                    X-Frame-Options:{' '}
                    {result.security.httpHeaders.xFrameOptions.value ??
                      (result.security.httpHeaders.xFrameOptions.satisfiedByCsp
                        ? 'Satisfied via CSP frame-ancestors'
                        : 'Not configured')}
                  </div>
                  <div>
                    X-Content-Type-Options:{' '}
                    {result.security.httpHeaders.xContentTypeOptions.value ?? 'Not configured'}
                  </div>
                  {result.security.httpHeaders.referrerPolicy && (
                    <div>
                      Referrer-Policy:{' '}
                      {result.security.httpHeaders.referrerPolicy.value ?? 'Not configured'}
                    </div>
                  )}
                  {result.security.httpHeaders.permissionsPolicy && (
                    <div className="break-all">
                      Permissions-Policy:{' '}
                      {result.security.httpHeaders.permissionsPolicy.present
                        ? 'Present'
                        : 'Not configured'}
                    </div>
                  )}
                </div>
              </div>
            )}

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs font-bold uppercase">
                  DNSSEC ({result.security.dnssec.validationState ?? 'checked'})
                </span>
                <StatusPill status={result.security.dnssec.status} compact />
              </div>
              <div className="mt-1 break-all font-mono text-xs text-[#2A2A28]">
                {result.security.dnssec.notes?.[0] ??
                  (result.security.dnssec.hasDsRecord
                    ? result.security.dnssec.records.join('\n')
                    : 'Unsigned / not configured')}
              </div>
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs font-bold uppercase">
                  CAA Records ({result.security.caa.records.length})
                </span>
                <StatusPill status={result.security.caa.status} compact />
              </div>
              <div className="mt-1 font-mono text-xs text-[#2A2A28]">
                {result.security.caa.records.length > 0
                  ? result.security.caa.records.map((r, i) => <div key={i}>{r}</div>)
                  : 'No CAA rules set'}
              </div>
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs font-bold uppercase">HSTS Header</span>
                <StatusPill status={result.security.hsts.status} compact />
              </div>
              <div className="mt-1 break-all font-mono text-xs text-[#2A2A28]">
                {result.security.hsts.header ?? 'Not enabled'}
              </div>
            </div>

            <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs font-bold uppercase">MTA-STS</span>
                <StatusPill status={result.security.mtaSts.status} compact />
              </div>
              <div className="mt-1 break-all font-mono text-xs text-[#2A2A28]">
                {result.security.mtaSts.record ?? 'Not configured'}
              </div>
            </div>
          </div>
        )}

        {activeTab === 'rdap' && (
          <div className="space-y-3">
            <div className="space-y-1.5 border-2 border-[#111111] bg-[#F7F6F2] p-3.5 font-mono text-xs">
              <div>
                <span className="text-[#52524E]">REGISTRAR:</span>{' '}
                <strong>{result.rdap.registrar ?? 'Unavailable'}</strong>
              </div>
              <div>
                <span className="text-[#52524E]">REGISTERED ON:</span>{' '}
                {result.rdap.createdAt ? result.rdap.createdAt.slice(0, 10) : 'Unavailable'}
                {result.rdap.ageYears !== null ? ` (${result.rdap.ageYears} years old)` : ''}
              </div>
              <div>
                <span className="text-[#52524E]">EXPIRES ON:</span>{' '}
                {result.rdap.expiresAt ? result.rdap.expiresAt.slice(0, 10) : 'Unavailable'}
                {result.rdap.daysUntilExpiry !== null
                  ? ` (${result.rdap.daysUntilExpiry} days remaining)`
                  : ''}
              </div>
              <div>
                <span className="text-[#52524E]">LAST UPDATED:</span>{' '}
                {result.rdap.updatedAt ? result.rdap.updatedAt.slice(0, 10) : 'Unavailable'}
              </div>
              <div>
                <span className="text-[#52524E]">LOOKUP SOURCE:</span> {result.rdap.source}
              </div>
            </div>

            {result.rdap.eppStatus.length > 0 && (
              <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                  Domain Lock &amp; Transfer Status (EPP)
                </div>
                <div className="mt-2 flex flex-wrap gap-1.5 font-mono text-[11px]">
                  {result.rdap.eppStatus.map((code) => (
                    <span key={code} className="border border-[#111111] bg-white px-2 py-0.5">
                      {code}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        {activeTab === 'redirect' && (
          <div className="space-y-3">
            <div className="grid gap-2.5 font-mono text-xs sm:grid-cols-3">
              <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                <div className="text-[10px] text-[#52524E]">REDIRECT STEPS</div>
                <div className="mt-1 text-base font-bold">{result.redirect.hopCount}</div>
              </div>
              <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                <div className="text-[10px] text-[#52524E]">USES HTTPS</div>
                <div className="mt-1 text-base font-bold">
                  {result.redirect.upgradesToHttps ? 'YES' : 'NO'}
                </div>
              </div>
              <div className="border-2 border-[#111111] bg-[#F7F6F2] p-3">
                <div className="text-[10px] text-[#52524E]">FINAL STATUS</div>
                <div className="mt-1 text-base font-bold">
                  {result.redirect.finalStatusCode ?? 'N/A'}
                </div>
              </div>
            </div>

            <div className="space-y-2">
              {result.redirect.hops.map((hop, idx) => (
                <div
                  key={`${hop.url}-${idx}`}
                  className="border-2 border-[#111111] bg-[#F7F6F2] p-3 font-mono text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`border border-[#111111] px-1.5 py-0.5 font-bold ${
                        hop.statusCode >= 200 && hop.statusCode < 300
                          ? 'bg-[#B7F52A] text-[#111111] dark:bg-[#B7F52A] dark:text-[#111111]'
                          : hop.statusCode >= 300 && hop.statusCode < 400
                            ? 'bg-[#FFD026] text-[#111111] dark:bg-[#F5C423] dark:text-[#111111]'
                            : 'bg-[#C81E1E] text-white dark:bg-[#DC2626]'
                      }`}
                    >
                      HTTP {hop.statusCode}
                    </span>
                    <span className="text-[#52524E]">{hop.durationMs}ms</span>
                  </div>
                  <div className="mt-1.5 break-all font-semibold">{hop.url}</div>
                  {hop.location && (
                    <div className="mt-1 break-all text-[#52524E]">
                      Redirects to &rarr; {hop.location}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {activeTab === 'json' && (
          <div className="space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="font-mono text-xs font-semibold text-[#52524E]">
                Complete raw report payload
              </span>
              <button
                type="button"
                onClick={handleCopyRawJson}
                className="brutal-btn brutal-btn-secondary h-9 px-3 font-mono text-xs"
              >
                {copiedJson ? (
                  <>
                    <Check className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Copy JSON</span>
                  </>
                )}
              </button>
            </div>
            <pre className="overflow-x-auto border-2 border-[#111111] bg-[#111111] p-3.5 font-mono text-[11px] leading-relaxed text-[#B7F52A]">
              {JSON.stringify(result, null, 2)}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
});
