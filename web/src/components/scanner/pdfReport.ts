import type { CheckStatus, DomainDiagnosticResult } from '../../types/diagnostics';
import { buildDomainActionPlan } from './remediation';

export interface PdfAuditOptions {
  agencyName?: string;
  agencyContact?: string;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function urgencyRank(status: CheckStatus): number {
  switch (status) {
    case 'FAIL':
      return 0;
    case 'WARN':
      return 1;
    case 'UNAVAILABLE':
      return 2;
    case 'NOT_CONFIGURED':
      return 3;
    case 'NOT_TESTED':
      return 4;
    case 'INFO':
      return 5;
    case 'PASS':
    default:
      return 6;
  }
}

function statusBadgeHtml(status: CheckStatus): string {
  const map: Record<CheckStatus, { label: string; bg: string; color: string }> = {
    FAIL: { label: 'FAIL', bg: '#FF4D4D', color: '#FFFFFF' },
    WARN: { label: 'WARNING', bg: '#FFD026', color: '#111111' },
    PASS: { label: 'PASS', bg: '#B7F52A', color: '#111111' },
    UNAVAILABLE: { label: 'UNAVAILABLE', bg: '#E5E5E0', color: '#111111' },
    INFO: { label: 'INFO', bg: '#FFFFFF', color: '#111111' },
    NOT_CONFIGURED: { label: 'NOT CONFIGURED', bg: '#F3F2EC', color: '#2A2A28' },
    NOT_TESTED: { label: 'NOT TESTED', bg: '#EAE9E3', color: '#52524E' },
  };
  const cfg = map[status];
  return `<span style="display:inline-block;padding:2px 8px;border:1.5px solid #111111;background:${cfg.bg};color:${cfg.color};font-family:ui-monospace,Consolas,monospace;font-size:10px;font-weight:700;letter-spacing:0.04em;text-transform:uppercase;">${cfg.label}</span>`;
}

export function buildAuditPrintHtml(
  results: readonly DomainDiagnosticResult[],
  options?: PdfAuditOptions
): string {
  const sorted = [...results].sort((a, b) => {
    const diff = urgencyRank(a.overallStatus) - urgencyRank(b.overallStatus);
    return diff !== 0 ? diff : a.score - b.score;
  });

  const criticalSites = sorted.filter((r) => r.overallStatus === 'FAIL').length;
  const warningSites = sorted.filter((r) => r.overallStatus === 'WARN').length;
  const healthySites = sorted.filter((r) => r.overallStatus === 'PASS').length;
  const reportDate = new Date().toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'long',
    day: 'numeric',
  });

  const agencyName = (options?.agencyName ?? '').trim();
  const agencyContact = (options?.agencyContact ?? '').trim();

  const domainBlocks = sorted
    .map((r) => {
      const plan = buildDomainActionPlan(r);
      const issues = [...plan.criticalItems, ...plan.warningItems];

      const issueCards =
        issues.length > 0
          ? issues
              .map((item) => {
                const borderCol = item.severity === 'FAIL' ? '#FF4D4D' : '#FFD026';
                const tech = item.technicalDetails[0]
                  ? `<div style="margin-top:6px;font-family:ui-monospace,Consolas,monospace;font-size:10px;color:#52524E;">Technical proof: ${escapeHtml(item.technicalDetails[0])}</div>`
                  : '';
                return `
                  <div style="border:1.5px solid #111111;border-left:5px solid ${borderCol};padding:10px 12px;margin-top:8px;background:#FFFFFF;break-inside:avoid;">
                    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                      <strong style="font-size:13px;color:#111111;">${escapeHtml(item.title)}</strong>
                      ${statusBadgeHtml(item.severity)}
                    </div>
                    <div style="margin-top:4px;font-size:11.5px;color:#2A2A28;"><strong>What this means:</strong> ${escapeHtml(item.description)}</div>
                    <div style="margin-top:3px;font-size:11.5px;color:#2A2A28;"><strong>Why it matters:</strong> ${escapeHtml(item.impact)}</div>
                    <div style="margin-top:6px;padding:7px 9px;background:#F7F6F2;border:1px solid #111111;font-size:11.5px;color:#111111;"><strong>What to do next:</strong> ${escapeHtml(item.fix)}</div>
                    ${tech}
                  </div>
                `;
              })
              .join('')
          : `<div style="margin-top:8px;padding:10px 12px;border:1.5px solid #111111;background:#B7F52A33;font-size:12px;">No critical issues or warnings found. All primary health checks passed.</div>`;

      const passedSummary =
        plan.passedItems.length > 0
          ? `<div style="margin-top:8px;font-size:11px;color:#52524E;"><strong>Passed (${plan.passedItems.length}):</strong> ${plan.passedItems.map((p) => escapeHtml(p.category)).join(' | ')}</div>`
          : '';

      return `
        <section style="border:2px solid #111111;margin-top:16px;background:#FFFFFF;break-inside:avoid;">
          <div style="display:flex;justify-content:space-between;align-items:center;padding:10px 14px;background:#111111;color:#FFFFFF;">
            <div>
              <div style="font-family:ui-monospace,Consolas,monospace;font-size:15px;font-weight:700;">${escapeHtml(r.domain)}</div>
              <div style="font-size:11px;color:#E5E5E0;margin-top:2px;">${escapeHtml(plan.headline)}</div>
            </div>
            <div style="display:flex;align-items:center;gap:8px;">
              ${statusBadgeHtml(r.overallStatus)}
              <span style="font-family:ui-monospace,Consolas,monospace;font-size:13px;font-weight:700;color:#B7F52A;">${r.score}/100</span>
            </div>
          </div>
          <div style="padding:12px 14px;">
            <table style="width:100%;border-collapse:collapse;font-family:ui-monospace,Consolas,monospace;font-size:10px;border:1px solid #111111;">
              <tr style="background:#F7F6F2;">
                <th style="padding:5px 6px;text-align:left;border:1px solid #111111;">DNS &amp; Mail</th>
                <th style="padding:5px 6px;text-align:left;border:1px solid #111111;">SPF / DMARC</th>
                <th style="padding:5px 6px;text-align:left;border:1px solid #111111;">SSL</th>
                <th style="padding:5px 6px;text-align:left;border:1px solid #111111;">Blacklists / Safety</th>
                <th style="padding:5px 6px;text-align:left;border:1px solid #111111;">Expiry</th>
                <th style="padding:5px 6px;text-align:left;border:1px solid #111111;">Redirects</th>
              </tr>
              <tr>
                <td style="padding:5px 6px;border:1px solid #111111;">${escapeHtml(r.dns.status)} (${escapeHtml(r.dns.mailProvider ?? r.dns.a[0] ?? 'None')})</td>
                <td style="padding:5px 6px;border:1px solid #111111;">SPF ${r.emailAuth.spf.lookupCount}/10 | p=${escapeHtml(r.emailAuth.dmarc.policy)}</td>
                <td style="padding:5px 6px;border:1px solid #111111;">${r.ssl.daysRemaining !== null ? `${r.ssl.daysRemaining}d left` : escapeHtml(r.ssl.errorCode ?? 'N/A')}</td>
                <td style="padding:5px 6px;border:1px solid #111111;">${
                  r.security.safeBrowsing?.status === 'flagged'
                    ? 'GOOGLE FLAGGED'
                    : r.security.dnsThreatFilters?.status === 'blocked'
                      ? 'DNS BLOCKED'
                      : r.security.dnsbl && r.security.dnsbl.hits.length > 0
                        ? 'BLACKLISTED'
                        : escapeHtml(r.security.status)
                }</td>
                <td style="padding:5px 6px;border:1px solid #111111;">${r.rdap.daysUntilExpiry !== null ? `${r.rdap.daysUntilExpiry}d left` : 'Hidden'}</td>
                <td style="padding:5px 6px;border:1px solid #111111;">${r.redirect.loopDetected ? 'LOOP' : `${r.redirect.hopCount}h (${r.redirect.upgradesToHttps ? 'HTTPS' : 'HTTP'})`}</td>
              </tr>
            </table>
            ${issueCards}
            ${passedSummary}
          </div>
        </section>
      `;
    })
    .join('');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Domain Health Audit Report${agencyName ? ` - ${escapeHtml(agencyName)}` : ''}</title>
  <style>
    @page { size: A4; margin: 14mm; }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      color: #111111;
      background: #FFFFFF;
      -webkit-print-color-adjust: exact;
      print-color-adjust: exact;
    }
  </style>
</head>
<body>
  <header style="border:2px solid #111111;padding:16px 18px;background:#F7F6F2;display:flex;justify-content:space-between;align-items:flex-start;gap:16px;">
    <div style="display:flex;align-items:center;gap:12px;">
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="78 78 356 356" width="42" height="42" style="flex-shrink:0;" aria-hidden="true">
        <path fill="#0A0A0A" d="M412 126h14v300H112v-14h300V126z" />
        <path fill="#0A0A0A" d="M84 84h296l32 32v296H84V84z" />
        <path fill="#AEF70B" d="M101 101h272l22 22v272H101V101z" />
        <path fill="#0A0A0A" d="M152 182H230L250 218L234 246L214 209H179V303H214L282 182H339L360 207V234H333V217L326 209H298L230 330H152Z" />
        <path fill="#0A0A0A" d="M278 266L298 303H326L333 295V278H360V305L339 330H282L262 294Z" />
      </svg>
      <div>
        <div style="font-family:ui-monospace,Consolas,monospace;font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:#52524E;">
          WEBSITE &amp; DOMAIN HEALTH AUDIT REPORT
        </div>
        <h1 style="margin:4px 0 0;font-size:22px;line-height:1.15;">
          ${agencyName ? escapeHtml(agencyName) : 'Domain Health & Technical Audit'}
        </h1>
        ${agencyContact ? `<div style="margin-top:4px;font-family:ui-monospace,Consolas,monospace;font-size:11px;color:#2A2A28;">Contact: ${escapeHtml(agencyContact)}</div>` : ''}
      </div>
    </div>
    <div style="text-align:right;font-family:ui-monospace,Consolas,monospace;font-size:11px;color:#52524E;">
      <div><strong>Date:</strong> ${escapeHtml(reportDate)}</div>
      <div style="margin-top:3px;"><strong>Websites:</strong> ${sorted.length} (sorted most urgent first)</div>
    </div>
  </header>

  <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-top:12px;">
    <div style="border:2px solid #111111;padding:10px;background:#FFFFFF;">
      <div style="font-family:ui-monospace,Consolas,monospace;font-size:10px;color:#52524E;">AUDITED</div>
      <div style="font-size:22px;font-weight:700;margin-top:2px;">${sorted.length}</div>
    </div>
    <div style="border:2px solid #111111;padding:10px;background:#FF4D4D1A;">
      <div style="font-family:ui-monospace,Consolas,monospace;font-size:10px;color:#52524E;">CRITICAL</div>
      <div style="font-size:22px;font-weight:700;margin-top:2px;">${criticalSites}</div>
    </div>
    <div style="border:2px solid #111111;padding:10px;background:#FFD02633;">
      <div style="font-family:ui-monospace,Consolas,monospace;font-size:10px;color:#52524E;">WARNINGS</div>
      <div style="font-size:22px;font-weight:700;margin-top:2px;">${warningSites}</div>
    </div>
    <div style="border:2px solid #111111;padding:10px;background:#B7F52A44;">
      <div style="font-family:ui-monospace,Consolas,monospace;font-size:10px;color:#52524E;">HEALTHY</div>
      <div style="font-size:22px;font-weight:700;margin-top:2px;">${healthySites}</div>
    </div>
  </div>

  ${domainBlocks}

  <footer style="margin-top:20px;padding-top:10px;border-top:2px solid #111111;display:flex;justify-content:space-between;font-family:ui-monospace,Consolas,monospace;font-size:10px;color:#52524E;">
    <span>Audited by domainschecker.net</span>
    <span>Live DNS, MX, SPF/DMARC, SSL, Blacklist, Expiry &amp; Redirect Verification</span>
  </footer>
</body>
</html>`;
}

/**
 * Triggers a clean browser Save-as-PDF / Print dialog via a sandboxed hidden iframe
 * (never blocked by popup blockers, zero external library cost).
 */
export function printAuditPdfReport(
  results: readonly DomainDiagnosticResult[],
  options?: PdfAuditOptions
): void {
  if (typeof document === 'undefined' || results.length === 0) return;

  const html = buildAuditPrintHtml(results, options);
  const iframe = document.createElement('iframe');
  iframe.style.position = 'fixed';
  iframe.style.right = '0';
  iframe.style.bottom = '0';
  iframe.style.width = '0';
  iframe.style.height = '0';
  iframe.style.border = '0';
  iframe.setAttribute('aria-hidden', 'true');
  const cleanup = () => {
    setTimeout(() => {
      if (iframe.parentNode) {
        iframe.parentNode.removeChild(iframe);
      }
    }, 1000);
  };

  iframe.onload = () => {
    try {
      iframe.contentWindow?.focus();
      iframe.contentWindow?.print();
    } finally {
      cleanup();
    }
  };

  iframe.srcdoc = html;
  document.body.appendChild(iframe);
}
