import { useEffect, useState } from 'react';
import { Check, Copy, X } from 'lucide-react';
import type { DomainDiagnosticResult } from '../../types/diagnostics';
import { StatusPill } from './StatusPill';

type DrawerTab = 'dns' | 'email' | 'ssl' | 'security' | 'rdap' | 'redirect' | 'json';

interface ResultDrawerProps {
  result: DomainDiagnosticResult | null;
  initialTab?: DrawerTab;
  onClose: () => void;
}

const TABS: ReadonlyArray<{ id: DrawerTab; label: string }> = [
  { id: 'dns', label: 'DNS & PTR' },
  { id: 'email', label: 'SPF / DMARC' },
  { id: 'ssl', label: 'SSL / TLS' },
  { id: 'security', label: 'Security' },
  { id: 'rdap', label: 'RDAP / WHOIS' },
  { id: 'redirect', label: 'Redirects' },
  { id: 'json', label: 'Raw JSON' },
];

export function ResultDrawer({ result, initialTab = 'dns', onClose }: ResultDrawerProps) {
  const [activeTab, setActiveTab] = useState<DrawerTab>(initialTab);
  const [copiedJson, setCopiedJson] = useState(false);

  useEffect(() => {
    setActiveTab(initialTab);
  }, [initialTab, result?.domain]);

  useEffect(() => {
    if (!result) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [result, onClose]);

  if (!result) return null;

  const copyRawJson = async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(result, null, 2));
      setCopiedJson(true);
      setTimeout(() => setCopiedJson(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/55"
      role="dialog"
      aria-modal="true"
      aria-label={`Diagnostic inspection for ${result.domain}`}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="flex h-full w-full max-w-2xl flex-col border-l-4 border-[#111111] bg-[#F7F6F2] shadow-[-6px_0px_0px_#111111]">
        {/* Matte Charcoal Drawer Header */}
        <div className="border-b-2 border-[#111111] bg-[#111111] p-5 text-[#F7F6F2]">
          <div className="flex items-start justify-between gap-4">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <StatusPill status={result.overallStatus} />
                <span className="border border-[#E5E5E0]/40 px-1.5 py-0.5 font-mono text-[11px] text-[#B7F52A]">
                  SCORE {result.score}/100
                </span>
                <span className="font-mono text-[11px] text-[#E5E5E0]/70">
                  {result.durationMs}ms {result.cached ? '• CACHED' : '• LIVE'}
                </span>
              </div>
              <h2 className="mt-2 break-all font-mono text-xl font-bold text-white">
                {result.domain}
              </h2>
            </div>

            <button
              type="button"
              onClick={onClose}
              aria-label="Close inspection drawer"
              className="flex h-9 w-9 shrink-0 cursor-pointer items-center justify-center border-2 border-[#B7F52A] bg-[#111111] text-[#B7F52A] hover:bg-[#B7F52A] hover:text-[#111111]"
            >
              <X className="h-5 w-5" />
            </button>
          </div>

          {/* Drawer Tabs */}
          <div className="mt-4 flex flex-wrap gap-1.5">
            {TABS.map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`cursor-pointer border-2 px-2.5 py-1 font-mono text-[11px] font-semibold uppercase ${
                  activeTab === tab.id
                    ? 'border-[#B7F52A] bg-[#B7F52A] text-[#111111]'
                    : 'border-[#E5E5E0]/30 bg-black text-[#E5E5E0] hover:border-[#B7F52A]'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        {/* Scrollable Inspection Body */}
        <div className="flex-1 overflow-y-auto p-5 text-sm">
          {activeTab === 'dns' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-lg font-bold">DNS &amp; Reverse DNS (PTR)</h3>
                <StatusPill status={result.dns.status} />
              </div>

              {result.dns.mailProvider && (
                <div className="border-2 border-[#111111] bg-[#B7F52A]/35 p-3 font-mono text-xs">
                  AUTO-DETECTED MAIL PROVIDER: <strong>{result.dns.mailProvider}</strong>
                </div>
              )}

              <div className="grid gap-3 sm:grid-cols-2">
                <div className="border-2 border-[#111111] bg-white p-3">
                  <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                    A Records ({result.dns.a.length})
                  </div>
                  <div className="mt-1.5 space-y-1 font-mono text-xs">
                    {result.dns.a.length > 0 ? (
                      result.dns.a.map((ip) => <div key={ip}>{ip}</div>)
                    ) : (
                      <span className="text-[#52524E]">None</span>
                    )}
                  </div>
                </div>

                <div className="border-2 border-[#111111] bg-white p-3">
                  <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                    AAAA Records ({result.dns.aaaa.length})
                  </div>
                  <div className="mt-1.5 space-y-1 break-all font-mono text-xs">
                    {result.dns.aaaa.length > 0 ? (
                      result.dns.aaaa.map((ip) => <div key={ip}>{ip}</div>)
                    ) : (
                      <span className="text-[#52524E]">None</span>
                    )}
                  </div>
                </div>
              </div>

              <div className="border-2 border-[#111111] bg-white p-3">
                <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                  Reverse DNS (PTR) on Resolved A IPs
                </div>
                {result.dns.ptr.length > 0 ? (
                  <div className="mt-2 space-y-1.5 font-mono text-xs">
                    {result.dns.ptr.map((p) => (
                      <div
                        key={p.ip}
                        className="flex flex-wrap items-center justify-between gap-2 border-b border-[#111111]/10 pb-1.5 last:border-b-0 last:pb-0"
                      >
                        <span className="font-semibold">{p.ip}</span>
                        <span className="break-all text-[#2A2A28]">
                          {p.hostnames.length > 0 ? p.hostnames.join(', ') : (p.error ?? 'No PTR')}
                        </span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="mt-1 font-mono text-xs text-[#52524E]">No A IPs to reverse-lookup</div>
                )}
              </div>

              <div className="border-2 border-[#111111] bg-white p-3">
                <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                  MX Records ({result.dns.mx.length})
                </div>
                <div className="mt-2 space-y-1 font-mono text-xs">
                  {result.dns.mx.length > 0 ? (
                    result.dns.mx.map((m) => (
                      <div key={`${m.priority}-${m.exchange}`} className="flex justify-between gap-2">
                        <span className="break-all">
                          [{m.priority}] {m.exchange}
                        </span>
                        {m.provider && (
                          <span className="shrink-0 bg-[#F7F6F2] px-1.5 text-[10px] font-semibold">
                            {m.provider}
                          </span>
                        )}
                      </div>
                    ))
                  ) : (
                    <span className="text-[#52524E]">None</span>
                  )}
                </div>
              </div>

              <div className="border-2 border-[#111111] bg-white p-3">
                <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                  Nameservers ({result.dns.ns.length})
                </div>
                <div className="mt-1.5 space-y-1 font-mono text-xs">
                  {result.dns.ns.length > 0 ? (
                    result.dns.ns.map((n) => <div key={n}>{n}</div>)
                  ) : (
                    <span className="text-[#52524E]">None</span>
                  )}
                </div>
              </div>

              {result.dns.soa && (
                <div className="border-2 border-[#111111] bg-[#111111] p-3 font-mono text-xs text-[#E5E5E0]">
                  <div className="text-[#B7F52A]">SOA RECORD</div>
                  <div className="mt-1">
                    Primary NS: {result.dns.soa.nsname} | Hostmaster: {result.dns.soa.hostmaster}
                  </div>
                  <div>
                    Serial: {result.dns.soa.serial} | Refresh: {result.dns.soa.refresh}s | Retry:{' '}
                    {result.dns.soa.retry}s | MinTTL: {result.dns.soa.minttl}s
                  </div>
                </div>
              )}

              {result.dns.txt.length > 0 && (
                <div className="border-2 border-[#111111] bg-white p-3">
                  <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                    TXT Records ({result.dns.txt.length})
                  </div>
                  <div className="mt-2 space-y-1.5 font-mono text-[11px]">
                    {result.dns.txt.map((t, idx) => (
                      <div
                        key={idx}
                        className="break-all border border-[#111111]/20 bg-[#F7F6F2] p-2"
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
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-lg font-bold">Recursive SPF &amp; DMARC Auth</h3>
                <StatusPill status={result.emailAuth.status} />
              </div>

              {/* SPF Box */}
              <div className="border-2 border-[#111111] bg-white p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold uppercase">
                    SPF (RFC 7208 — {result.emailAuth.spf.lookupCount}/{result.emailAuth.spf.maxLookups}{' '}
                    LOOKUPS)
                  </span>
                  <StatusPill status={result.emailAuth.spf.status} />
                </div>
                <pre className="mt-2 overflow-x-auto border border-[#111111] bg-[#111111] p-3 font-mono text-xs text-[#B7F52A]">
                  {result.emailAuth.spf.record ?? 'No v=spf1 record published'}
                </pre>
                {result.emailAuth.spf.loopDetected && (
                  <div className="mt-2 border-2 border-[#111111] bg-[#FF4D4D] p-2 font-mono text-xs text-white">
                    CIRCULAR LOOP: {result.emailAuth.spf.loopPath?.join(' -> ')}
                  </div>
                )}
                {result.emailAuth.spf.notes.length > 0 && (
                  <ul className="mt-2 list-disc pl-5 text-xs text-[#2A2A28]">
                    {result.emailAuth.spf.notes.map((n, i) => (
                      <li key={i}>{n}</li>
                    ))}
                  </ul>
                )}

                {result.emailAuth.spf.chain.length > 0 && (
                  <div className="mt-3">
                    <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                      DFS Resolution Tree ({result.emailAuth.spf.chain.length} nodes)
                    </div>
                    <div className="mt-1.5 space-y-1.5 font-mono text-[11px]">
                      {result.emailAuth.spf.chain.map((hop, idx) => (
                        <div
                          key={`${hop.domain}-${idx}`}
                          style={{ marginLeft: `${Math.min(hop.depth, 4) * 14}px` }}
                          className="border-l-2 border-[#111111] bg-[#F7F6F2] p-2"
                        >
                          <div className="font-semibold text-[#111111]">
                            [depth {hop.depth}] {hop.domain}
                          </div>
                          <div className="mt-0.5 break-all text-[#52524E]">
                            {hop.record ?? `Error: ${hop.error ?? 'Missing SPF'}`}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              {/* DMARC Box */}
              <div className="border-2 border-[#111111] bg-white p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold uppercase">
                    DMARC (_dmarc.{result.domain}) — p={result.emailAuth.dmarc.policy}
                  </span>
                  <StatusPill status={result.emailAuth.dmarc.status} />
                </div>
                <pre className="mt-2 overflow-x-auto border border-[#111111] bg-[#111111] p-3 font-mono text-xs text-[#F7F6F2]">
                  {result.emailAuth.dmarc.record ?? 'No DMARC record published'}
                </pre>
                {result.emailAuth.dmarc.notes.length > 0 && (
                  <ul className="mt-2 list-disc pl-5 text-xs text-[#2A2A28]">
                    {result.emailAuth.dmarc.notes.map((n, i) => (
                      <li key={i}>{n}</li>
                    ))}
                  </ul>
                )}
              </div>

              {/* DKIM Honest Box */}
              <div className="flex items-center justify-between border-2 border-[#111111] bg-white p-3">
                <div>
                  <div className="font-mono text-xs font-bold uppercase">DKIM Signature Record</div>
                  <div className="text-xs text-[#52524E]">
                    {result.emailAuth.dkim.note} — we never fabricate or brute-force DKIM selectors.
                  </div>
                </div>
                <StatusPill status={result.emailAuth.dkim.status} />
              </div>
            </div>
          )}

          {activeTab === 'ssl' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-lg font-bold">Deep Web SSL/TLS Inspection (Port 443)</h3>
                <StatusPill status={result.ssl.status} />
              </div>

              {result.ssl.errorCode && (
                <div className="border-2 border-[#111111] bg-[#FF4D4D] p-3 font-mono text-xs font-semibold text-white">
                  ERROR CODE: {result.ssl.errorCode}
                  {result.ssl.error ? ` — ${result.ssl.error}` : ''}
                </div>
              )}

              <div className="grid gap-3 sm:grid-cols-2">
                <div className="border-2 border-[#111111] bg-white p-3 font-mono text-xs">
                  <div className="text-[10px] uppercase text-[#52524E]">Protocol &amp; Cipher</div>
                  <div className="mt-1 font-bold">{result.ssl.protocol ?? 'N/A'}</div>
                  <div className="mt-0.5 break-all text-[#2A2A28]">
                    {result.ssl.cipherName ?? 'N/A'}
                  </div>
                </div>
                <div className="border-2 border-[#111111] bg-white p-3 font-mono text-xs">
                  <div className="text-[10px] uppercase text-[#52524E]">Validity &amp; Chain</div>
                  <div className="mt-1 font-bold">
                    {result.ssl.daysRemaining !== null
                      ? `${result.ssl.daysRemaining} days remaining`
                      : 'Unavailable'}
                  </div>
                  <div className="mt-0.5 text-[#2A2A28]">
                    Chain: {result.ssl.chainValid ? 'VERIFIED' : 'UNVERIFIED'} ({result.ssl.chainLength}{' '}
                    certs)
                  </div>
                </div>
              </div>

              <div className="border-2 border-[#111111] bg-white p-3 font-mono text-xs">
                <div>
                  <span className="text-[#52524E]">SUBJECT:</span> {result.ssl.subject ?? 'N/A'}
                </div>
                <div className="mt-1">
                  <span className="text-[#52524E]">ISSUER:</span> {result.ssl.issuer ?? 'N/A'}
                </div>
                <div className="mt-1">
                  <span className="text-[#52524E]">VALID FROM:</span> {result.ssl.validFrom ?? 'N/A'}
                </div>
                <div className="mt-1">
                  <span className="text-[#52524E]">VALID TO:</span> {result.ssl.validTo ?? 'N/A'}
                </div>
              </div>

              {result.ssl.chain.length > 0 && (
                <div className="border-2 border-[#111111] bg-[#111111] p-4 font-mono text-xs text-[#F7F6F2]">
                  <div className="text-[#B7F52A]">CERTIFICATE CHAIN ({result.ssl.chain.length})</div>
                  <div className="mt-2 space-y-2.5">
                    {result.ssl.chain.map((cert, idx) => (
                      <div key={cert.fingerprint256} className="border-l-2 border-[#B7F52A] pl-3">
                        <div className="font-bold text-white">
                          [{idx}] {cert.subject}
                        </div>
                        <div className="text-[11px] text-[#E5E5E0]/75">Issuer: {cert.issuer}</div>
                        <div className="text-[11px] text-[#E5E5E0]/60">
                          Valid: {cert.validFrom} &rarr; {cert.validTo}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {result.ssl.sans.length > 0 && (
                <div className="border-2 border-[#111111] bg-white p-3">
                  <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                    Subject Alternative Names ({result.ssl.sanCount})
                  </div>
                  <div className="mt-2 flex flex-wrap gap-1.5 font-mono text-[11px]">
                    {result.ssl.sans.map((san) => (
                      <span key={san} className="border border-[#111111] bg-[#F7F6F2] px-1.5 py-0.5">
                        {san}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {activeTab === 'security' && (
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-lg font-bold">Domain Security Posture</h3>
                <StatusPill status={result.security.status} />
              </div>

              <div className="border-2 border-[#111111] bg-white p-3">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-bold uppercase">
                    Threat Intel (URLhaus &amp; OpenPhish)
                  </span>
                  <StatusPill status={result.security.threatIntel.status} />
                </div>
                <p className="mt-1.5 font-mono text-xs text-[#2A2A28]">
                  {result.security.threatIntel.note}
                </p>
              </div>

              <div className="border-2 border-[#111111] bg-white p-3">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-bold uppercase">DNSSEC (DS Record)</span>
                  <StatusPill status={result.security.dnssec.status} />
                </div>
                <div className="mt-1.5 break-all font-mono text-xs text-[#2A2A28]">
                  {result.security.dnssec.hasDsRecord
                    ? result.security.dnssec.records.join('\n')
                    : 'No DS record published at parent zone'}
                </div>
              </div>

              <div className="border-2 border-[#111111] bg-white p-3">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-bold uppercase">
                    CAA Records ({result.security.caa.records.length})
                  </span>
                  <StatusPill status={result.security.caa.status} />
                </div>
                <div className="mt-1.5 font-mono text-xs text-[#2A2A28]">
                  {result.security.caa.records.length > 0
                    ? result.security.caa.records.map((r, i) => <div key={i}>{r}</div>)
                    : 'No CAA records found'}
                </div>
              </div>

              <div className="border-2 border-[#111111] bg-white p-3">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-bold uppercase">HSTS Header</span>
                  <StatusPill status={result.security.hsts.status} />
                </div>
                <div className="mt-1.5 break-all font-mono text-xs text-[#2A2A28]">
                  {result.security.hsts.header ?? 'No Strict-Transport-Security header returned'}
                </div>
              </div>

              <div className="border-2 border-[#111111] bg-white p-3">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-bold uppercase">MTA-STS (_mta-sts)</span>
                  <StatusPill status={result.security.mtaSts.status} />
                </div>
                <div className="mt-1.5 break-all font-mono text-xs text-[#2A2A28]">
                  {result.security.mtaSts.record ?? 'Not configured'}
                </div>
              </div>
            </div>
          )}

          {activeTab === 'rdap' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-lg font-bold">
                  Domain Expiry &amp; Age ({result.rdap.source})
                </h3>
                <StatusPill status={result.rdap.status} />
              </div>

              <div className="border-2 border-[#111111] bg-white p-4 font-mono text-xs space-y-2">
                <div>
                  <span className="text-[#52524E]">REGISTRAR:</span>{' '}
                  <strong>{result.rdap.registrar ?? 'Unavailable'}</strong>
                </div>
                <div>
                  <span className="text-[#52524E]">CREATED:</span>{' '}
                  {result.rdap.createdAt ?? 'Unavailable'}
                  {result.rdap.ageYears !== null ? ` (${result.rdap.ageYears} yrs)` : ''}
                </div>
                <div>
                  <span className="text-[#52524E]">EXPIRES:</span>{' '}
                  {result.rdap.expiresAt ?? 'Unavailable'}
                  {result.rdap.daysUntilExpiry !== null
                    ? ` (${result.rdap.daysUntilExpiry} days remaining)`
                    : ''}
                </div>
                <div>
                  <span className="text-[#52524E]">UPDATED:</span>{' '}
                  {result.rdap.updatedAt ?? 'Unavailable'}
                </div>
              </div>

              {result.rdap.eppStatus.length > 0 && (
                <div className="border-2 border-[#111111] bg-white p-3">
                  <div className="font-mono text-[11px] font-semibold uppercase text-[#52524E]">
                    EPP Status Codes
                  </div>
                  <div className="mt-2 flex flex-wrap gap-1.5 font-mono text-[11px]">
                    {result.rdap.eppStatus.map((code) => (
                      <span
                        key={code}
                        className="border border-[#111111] bg-[#F7F6F2] px-2 py-0.5"
                      >
                        {code}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {result.rdap.notes.length > 0 && (
                <div className="border-2 border-[#111111] bg-[#E5E5E0] p-3 font-mono text-xs">
                  {result.rdap.notes.join(' | ')}
                </div>
              )}
            </div>
          )}

          {activeTab === 'redirect' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-lg font-bold">HTTP &rarr; HTTPS Redirect Chain</h3>
                <StatusPill status={result.redirect.status} />
              </div>

              <div className="grid gap-3 sm:grid-cols-3 font-mono text-xs">
                <div className="border-2 border-[#111111] bg-white p-3">
                  <div className="text-[10px] text-[#52524E]">HOPS</div>
                  <div className="mt-1 text-base font-bold">{result.redirect.hopCount}</div>
                </div>
                <div className="border-2 border-[#111111] bg-white p-3">
                  <div className="text-[10px] text-[#52524E]">HTTPS UPGRADE</div>
                  <div className="mt-1 text-base font-bold">
                    {result.redirect.upgradesToHttps ? 'YES' : 'NO'}
                  </div>
                </div>
                <div className="border-2 border-[#111111] bg-white p-3">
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
                    className="border-2 border-[#111111] bg-white p-3 font-mono text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={`border border-[#111111] px-1.5 py-0.5 font-bold ${
                          hop.statusCode >= 200 && hop.statusCode < 300
                            ? 'bg-[#B7F52A]'
                            : hop.statusCode >= 300 && hop.statusCode < 400
                              ? 'bg-[#FFD026]'
                              : 'bg-[#FF4D4D] text-white'
                        }`}
                      >
                        HTTP {hop.statusCode}
                      </span>
                      <span className="text-[#52524E]">{hop.durationMs}ms</span>
                    </div>
                    <div className="mt-1.5 break-all font-semibold">{hop.url}</div>
                    {hop.location && (
                      <div className="mt-1 break-all text-[#52524E]">
                        Location &rarr; {hop.location}
                      </div>
                    )}
                  </div>
                ))}
              </div>

              {result.redirect.notes.length > 0 && (
                <div className="border-2 border-[#111111] bg-[#FFD026]/40 p-3 font-mono text-xs">
                  {result.redirect.notes.join(' | ')}
                </div>
              )}
            </div>
          )}

          {activeTab === 'json' && (
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-lg font-bold">Raw Deterministic JSON Payload</h3>
                <button
                  type="button"
                  onClick={copyRawJson}
                  className="brutal-btn brutal-btn-secondary px-3 py-1.5 font-mono text-xs"
                >
                  {copiedJson ? (
                    <>
                      <Check className="h-3.5 w-3.5" /> COPIED
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" /> COPY JSON
                    </>
                  )}
                </button>
              </div>
              <pre className="overflow-x-auto border-2 border-[#111111] bg-[#111111] p-4 font-mono text-[11px] leading-relaxed text-[#B7F52A]">
                {JSON.stringify(result, null, 2)}
              </pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
