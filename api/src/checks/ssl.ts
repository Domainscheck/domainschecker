import tls from 'node:tls';
import { TimeoutError, withTimeout } from '../dsa/workerPool.js';
import { resolvePublicIp } from '../utils/dnsResolver.js';
import {
  isPrivateOrReservedIp,
  sanitizePublicErrorMessage,
  SsrfBlockedError,
} from '../utils/networkGuard.js';
import type {
  CertChainNode,
  CheckStatus,
  SslCheckResult,
  SslConnectionState,
  SslProtocolSupport,
} from '../types/diagnostics.js';

export const SSL_TIMEOUT_MS = 4_500;

function formatSubject(obj: tls.PeerCertificate['subject'] | undefined): string {
  if (!obj) return 'Unknown';
  const parts: string[] = [];
  if (obj.CN) parts.push(`CN=${obj.CN}`);
  if (obj.O) parts.push(`O=${obj.O}`);
  if (obj.C) parts.push(`C=${obj.C}`);
  return parts.length > 0 ? parts.join(', ') : 'Unknown';
}

function parseSans(subjectaltname: string | undefined): string[] {
  if (!subjectaltname) return [];
  return subjectaltname
    .split(',')
    .map((entry) => entry.trim().replace(/^DNS:/i, ''))
    .filter(Boolean);
}

function detectEdgeProvider(
  issuer: string | null,
  subject: string | null,
  sans: readonly string[]
): string | null {
  const combined = `${issuer ?? ''} ${subject ?? ''} ${sans.join(' ')}`.toLowerCase();
  if (combined.includes('cloudflare') || combined.includes('sni.cloudflaressl.com')) {
    return 'Cloudflare Edge';
  }
  if (combined.includes('fastly')) return 'Fastly CDN Edge';
  if (combined.includes('akamai')) return 'Akamai Edge';
  if (combined.includes('cloudfront')) return 'Amazon CloudFront Edge';
  if (combined.includes('google trust services') && sans.some((s) => s.includes('google'))) {
    return 'Google Edge';
  }
  return null;
}

function buildCertChain(peer: tls.DetailedPeerCertificate): CertChainNode[] {
  const nodes: CertChainNode[] = [];
  const seen = new Set<string>();
  let current: tls.DetailedPeerCertificate | undefined = peer;

  while (current && current.fingerprint256 && !seen.has(current.fingerprint256)) {
    seen.add(current.fingerprint256);
    nodes.push({
      subject: formatSubject(current.subject),
      issuer: formatSubject(current.issuer),
      validFrom: current.valid_from ?? '',
      validTo: current.valid_to ?? '',
      fingerprint256: current.fingerprint256,
    });

    const next: tls.DetailedPeerCertificate | undefined = current.issuerCertificate;
    if (!next || next === current || !next.fingerprint256) {
      break;
    }
    current = next;
    if (nodes.length >= 10) break;
  }

  return nodes;
}

function normalizeErrorCode(err: unknown): string {
  if (err && typeof err === 'object' && 'code' in err && typeof err.code === 'string') {
    return err.code;
  }
  return 'TLS_CONNECT_ERROR';
}

export interface SslEvaluationInput {
  connectionState: SslConnectionState;
  authorized: boolean;
  authorizationError: string | null;
  identityErrorCode: string | null;
  subject: string | null;
  issuer: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  protocol: string | null;
  supportedProtocols: SslProtocolSupport;
  cipherName: string | null;
  cipherStandardName: string | null;
  cipherVersion: string | null;
  sans: string[];
  chain: CertChainNode[];
  errorCode?: string | null;
  errorMessage?: string;
  durationMs: number;
  timedOut?: boolean;
  timeoutMs?: number;
}

/**
 * Pure deterministic SSL/TLS evaluator.
 * Strictly separates connection/DNS/SSRF errors from actual certificate failures.
 */
export function evaluateSslInspection(input: SslEvaluationInput): SslCheckResult {
  const limitations: string[] = [
    'Inspects public-facing TLS on port 443 via SNI only. If a CDN/reverse proxy sits in front of the site, origin server TLS is not independently tested.',
  ];

  if (input.connectionState !== 'connected') {
    const notes: string[] = [];
    let errorCode = input.errorCode ?? null;
    if (input.connectionState === 'dns_failed') {
      notes.push(
        `DNS resolution failed before TLS handshake (${errorCode ?? 'ENOTFOUND'}). This is a DNS issue, not an SSL certificate failure.`
      );
    } else if (input.connectionState === 'blocked_private_ip') {
      errorCode = 'PRIVATE_IP_BLOCKED';
      notes.push(
        'Resolved IP belongs to a private or reserved network range and was blocked by scanner SSRF protection. This is a safety restriction, not proof of invalid SSL.'
      );
    } else if (input.connectionState === 'connection_refused') {
      errorCode = 'ECONNREFUSED';
      notes.push(
        'Server refused TCP connection on port 443 (ECONNREFUSED). HTTPS is not listening on port 443; this is a connection refusal, not an invalid certificate.'
      );
    } else if (input.connectionState === 'timeout') {
      errorCode = 'ETIMEDOUT';
      notes.push(
        input.errorMessage ?? `TLS handshake on port 443 timed out after ${input.timeoutMs ?? SSL_TIMEOUT_MS}ms.`
      );
    } else {
      notes.push(
        input.errorMessage ?? `TLS handshake could not complete on port 443 (${errorCode ?? 'TLS_CONNECT_ERROR'}).`
      );
    }

    return {
      status: 'UNAVAILABLE',
      durationMs: input.durationMs,
      timedOut: input.timedOut,
      timeoutMs: input.timeoutMs,
      connectionState: input.connectionState,
      valid: false,
      authorized: false,
      authorizationError: errorCode,
      errorCode,
      subject: null,
      issuer: null,
      edgeProvider: null,
      validFrom: null,
      validTo: null,
      daysRemaining: null,
      renewalUrgency: null,
      protocol: null,
      supportedProtocols: input.supportedProtocols,
      cipherName: null,
      cipherStandardName: null,
      cipherVersion: null,
      sanCount: 0,
      sans: [],
      chainValid: false,
      chainLength: 0,
      chain: [],
      notes,
      limitations,
      error: notes[0],
    };
  }

  let errorCode: string | null = input.identityErrorCode ?? input.authorizationError ?? input.errorCode ?? null;
  if (input.daysRemaining !== null && input.daysRemaining <= 0 && !errorCode) {
    errorCode = 'CERT_HAS_EXPIRED';
  }

  const chainValid = input.authorized && !input.identityErrorCode;
  const edgeProvider = detectEdgeProvider(input.issuer, input.subject, input.sans);
  const notes: string[] = [];
  let status: CheckStatus = 'PASS';

  if (edgeProvider) {
    notes.push(
      `Public-facing certificate is served by ${edgeProvider} (origin TLS behind the edge proxy is not independently tested).`
    );
  }

  const expiryDateStr = input.validTo ? input.validTo.slice(0, 10) : 'unknown date';
  let renewalUrgency: SslCheckResult['renewalUrgency'] = 'ok';

  if (!input.authorized || input.identityErrorCode || (input.daysRemaining !== null && input.daysRemaining <= 0)) {
    status = 'FAIL';
    if (errorCode === 'CERT_HAS_EXPIRED' || (input.daysRemaining !== null && input.daysRemaining <= 0)) {
      renewalUrgency = 'expired';
      notes.push(`TLS certificate expired on ${expiryDateStr} (${errorCode ?? 'CERT_HAS_EXPIRED'}).`);
    } else if (errorCode === 'ERR_TLS_CERT_ALTNAME_INVALID') {
      notes.push('TLS certificate hostname mismatch (domain is not listed in certificate SANs).');
    } else {
      notes.push(`TLS certificate chain or trust verification failed (${errorCode ?? 'INVALID_CERT'}).`);
    }
  } else {
    if (input.daysRemaining !== null && input.daysRemaining <= 14) {
      status = 'WARN';
      renewalUrgency = 'critical';
      notes.push(
        `Urgent SSL renewal: certificate expires in ${input.daysRemaining} day${input.daysRemaining === 1 ? '' : 's'} (on ${expiryDateStr}). With shorter ~200-day cert lifetimes and Let's Encrypt expiry reminder emails retired, verify automated ACME renewal immediately.`
      );
    } else if (input.daysRemaining !== null && input.daysRemaining <= 30) {
      status = 'WARN';
      renewalUrgency = 'warning';
      notes.push(
        `Certificate expires in ${input.daysRemaining} days (on ${expiryDateStr}). Confirm automated renewal is running (shorter cert lifetimes and no Let's Encrypt expiry reminder emails make manual tracking unreliable).`
      );
    }

    if (input.protocol === 'TLSv1' || input.protocol === 'TLSv1.1') {
      status = 'FAIL';
      notes.push(`Deprecated insecure protocol negotiated (${input.protocol}).`);
    } else if (
      input.supportedProtocols.tls10 === 'supported' ||
      input.supportedProtocols.tls11 === 'supported'
    ) {
      status = 'WARN';
      notes.push(
        `Server still accepts deprecated TLS protocol(s) (${[
          input.supportedProtocols.tls10 === 'supported' ? 'TLSv1.0' : null,
          input.supportedProtocols.tls11 === 'supported' ? 'TLSv1.1' : null,
        ]
          .filter(Boolean)
          .join(', ')}) alongside ${input.protocol ?? 'modern TLS'}.`
      );
    } else if (input.protocol === 'TLSv1.2' && input.supportedProtocols.tls13 === 'unsupported') {
      notes.push('Negotiated TLSv1.2 (TLSv1.3 not supported; enabling TLSv1.3 is recommended).');
    }
  }

  return {
    status,
    durationMs: input.durationMs,
    connectionState: 'connected',
    valid: chainValid && (input.daysRemaining === null || input.daysRemaining > 0),
    authorized: input.authorized,
    authorizationError: input.authorizationError,
    errorCode,
    subject: input.subject,
    issuer: input.issuer,
    edgeProvider,
    validFrom: input.validFrom,
    validTo: input.validTo,
    daysRemaining: input.daysRemaining,
    renewalUrgency,
    protocol: input.protocol,
    supportedProtocols: input.supportedProtocols,
    cipherName: input.cipherName,
    cipherStandardName: input.cipherStandardName,
    cipherVersion: input.cipherVersion,
    sanCount: input.sans.length,
    sans: input.sans.slice(0, 15),
    chainValid,
    chainLength: input.chain.length,
    chain: input.chain,
    notes,
    limitations,
  };
}

interface RawHandshakeOutcome {
  ok: boolean;
  peer?: tls.DetailedPeerCertificate;
  authorized?: boolean;
  rawAuthErr?: string | null;
  protocol?: string | null;
  cipher?: tls.CipherNameAndProtocol | null;
  retryableReset?: boolean;
  errorCode?: string;
  errorMessage?: string;
}

function probeSingleTlsVersion(
  targetIp: string,
  domain: string,
  version: tls.SecureVersion,
  signal: AbortSignal
): Promise<'supported' | 'unsupported' | 'untested'> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve('untested');
      return;
    }

    let settled = false;
    const finish = (outcome: 'supported' | 'unsupported' | 'untested') => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal.removeEventListener('abort', onAbort);
      socket.destroy();
      resolve(outcome);
    };

    const socket = tls.connect({
      host: targetIp,
      port: 443,
      servername: domain,
      rejectUnauthorized: false,
      minVersion: version,
      maxVersion: version,
    });

    const onAbort = () => finish('untested');
    signal.addEventListener('abort', onAbort, { once: true });
    const timer = setTimeout(() => finish('untested'), 1_100);
    timer.unref();

    socket.once('secureConnect', () => {
      finish(socket.getProtocol() === version ? 'supported' : 'unsupported');
    });

    socket.once('error', () => {
      finish('unsupported');
    });
  });
}

export async function checkSsl(
  domain: string,
  timeoutMs = SSL_TIMEOUT_MS
): Promise<SslCheckResult> {
  const started = performance.now();

  const defaultProtocols = (): SslProtocolSupport => ({
    tls13: 'untested',
    tls12: 'untested',
    tls11: 'untested',
    tls10: 'untested',
  });

  const attemptHandshake = (
    targetIp: string,
    signal: AbortSignal,
    maxVersion?: tls.SecureVersion
  ): Promise<RawHandshakeOutcome> =>
    new Promise<RawHandshakeOutcome>((resolve) => {
      if (signal.aborted) {
        resolve({
          ok: false,
          errorCode: 'ETIMEDOUT',
          errorMessage: `TLS handshake on port 443 timed out after ${timeoutMs}ms`,
        });
        return;
      }

      let settled = false;
      const finish = (outcome: RawHandshakeOutcome) => {
        if (settled) return;
        settled = true;
        signal.removeEventListener('abort', onAbort);
        socket.destroy();
        resolve(outcome);
      };

      const socket = tls.connect({
        host: targetIp,
        port: 443,
        servername: domain,
        rejectUnauthorized: false,
        ALPNProtocols: ['h2', 'http/1.1'],
        ...(maxVersion ? { maxVersion } : {}),
      });

      const onAbort = () => {
        finish({
          ok: false,
          errorCode: 'ETIMEDOUT',
          errorMessage: `TLS handshake on port 443 timed out after ${timeoutMs}ms`,
        });
      };
      signal.addEventListener('abort', onAbort, { once: true });

      socket.once('secureConnect', () => {
        const peer = socket.getPeerCertificate(true);
        finish({
          ok: true,
          peer,
          authorized: socket.authorized,
          rawAuthErr: socket.authorizationError ? String(socket.authorizationError) : null,
          protocol: socket.getProtocol(),
          cipher: socket.getCipher(),
        });
      });

      socket.once('error', (err) => {
        const code = normalizeErrorCode(err);
        const retryableReset =
          !maxVersion &&
          (code === 'ECONNRESET' ||
            code === 'ERR_SSL_PROTOCOL_ERROR' ||
            code === 'ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION');
        finish({
          ok: false,
          retryableReset,
          errorCode: code,
          errorMessage: sanitizePublicErrorMessage(
            `TLS connection failed on port 443 (${code}: ${err.message})`
          ),
        });
      });
    });

  try {
    return await withTimeout(
      async (signal) => {
        let targetIp: string;
        try {
          targetIp = await resolvePublicIp(domain, signal);
        } catch (err) {
          if (err instanceof SsrfBlockedError) {
            return evaluateSslInspection({
              connectionState: 'blocked_private_ip',
              authorized: false,
              authorizationError: 'PRIVATE_IP_BLOCKED',
              identityErrorCode: null,
              subject: null,
              issuer: null,
              validFrom: null,
              validTo: null,
              daysRemaining: null,
              protocol: null,
              supportedProtocols: defaultProtocols(),
              cipherName: null,
              cipherStandardName: null,
              cipherVersion: null,
              sans: [],
              chain: [],
              errorCode: 'PRIVATE_IP_BLOCKED',
              durationMs: Math.round(performance.now() - started),
            });
          }
          const code = normalizeErrorCode(err);
          return evaluateSslInspection({
            connectionState: 'dns_failed',
            authorized: false,
            authorizationError: code,
            identityErrorCode: null,
            subject: null,
            issuer: null,
            validFrom: null,
            validTo: null,
            daysRemaining: null,
            protocol: null,
            supportedProtocols: defaultProtocols(),
            cipherName: null,
            cipherStandardName: null,
            cipherVersion: null,
            sans: [],
            chain: [],
            errorCode: code,
            durationMs: Math.round(performance.now() - started),
          });
        }

        if (isPrivateOrReservedIp(targetIp)) {
          return evaluateSslInspection({
            connectionState: 'blocked_private_ip',
            authorized: false,
            authorizationError: 'PRIVATE_IP_BLOCKED',
            identityErrorCode: null,
            subject: null,
            issuer: null,
            validFrom: null,
            validTo: null,
            daysRemaining: null,
            protocol: null,
            supportedProtocols: defaultProtocols(),
            cipherName: null,
            cipherStandardName: null,
            cipherVersion: null,
            sans: [],
            chain: [],
            errorCode: 'PRIVATE_IP_BLOCKED',
            durationMs: Math.round(performance.now() - started),
          });
        }

        let outcome = await attemptHandshake(targetIp, signal);
        if (!outcome.ok && outcome.retryableReset && !signal.aborted) {
          outcome = await attemptHandshake(targetIp, signal, 'TLSv1.2');
        }

        if (!outcome.ok) {
          const code = outcome.errorCode ?? 'TLS_CONNECT_ERROR';
          const connState: SslConnectionState =
            code === 'ECONNREFUSED'
              ? 'connection_refused'
              : code === 'ETIMEDOUT'
                ? 'timeout'
                : 'handshake_failed';

          return evaluateSslInspection({
            connectionState: connState,
            authorized: false,
            authorizationError: code,
            identityErrorCode: null,
            subject: null,
            issuer: null,
            validFrom: null,
            validTo: null,
            daysRemaining: null,
            protocol: null,
            supportedProtocols: defaultProtocols(),
            cipherName: null,
            cipherStandardName: null,
            cipherVersion: null,
            sans: [],
            chain: [],
            errorCode: code,
            errorMessage: outcome.errorMessage,
            durationMs: Math.round(performance.now() - started),
          });
        }

        const peer = outcome.peer;
        if (!peer || Object.keys(peer).length === 0) {
          return evaluateSslInspection({
            connectionState: 'connected',
            authorized: false,
            authorizationError: 'NO_PEER_CERTIFICATE',
            identityErrorCode: null,
            subject: null,
            issuer: null,
            validFrom: null,
            validTo: null,
            daysRemaining: null,
            protocol: outcome.protocol ?? null,
            supportedProtocols: defaultProtocols(),
            cipherName: outcome.cipher?.name ?? null,
            cipherStandardName: outcome.cipher?.standardName ?? null,
            cipherVersion: outcome.cipher?.version ?? null,
            sans: [],
            chain: [],
            errorCode: 'NO_PEER_CERTIFICATE',
            durationMs: Math.round(performance.now() - started),
          });
        }

        const identityErr = tls.checkServerIdentity(domain, peer);
        const identityErrorCode = identityErr
          ? 'code' in identityErr && typeof identityErr.code === 'string'
            ? identityErr.code
            : 'ERR_TLS_CERT_ALTNAME_INVALID'
          : null;

        const validFromDate = peer.valid_from ? new Date(peer.valid_from) : null;
        const validToDate = peer.valid_to ? new Date(peer.valid_to) : null;
        const validFrom =
          validFromDate && !Number.isNaN(validFromDate.getTime())
            ? validFromDate.toISOString()
            : null;
        const validTo =
          validToDate && !Number.isNaN(validToDate.getTime()) ? validToDate.toISOString() : null;

        const daysRemaining =
          validToDate && !Number.isNaN(validToDate.getTime())
            ? Math.floor((validToDate.getTime() - Date.now()) / (24 * 60 * 60 * 1000))
            : null;

        const protocol = outcome.protocol ?? null;
        const supportedProtocols: SslProtocolSupport = {
          tls13: protocol === 'TLSv1.3' ? 'supported' : 'untested',
          tls12: protocol === 'TLSv1.2' ? 'supported' : 'untested',
          tls11: protocol === 'TLSv1.1' ? 'supported' : 'untested',
          tls10: protocol === 'TLSv1' ? 'supported' : 'untested',
        };

        // Actively probe complementary TLS versions if enough budget remains
        if (!signal.aborted && performance.now() - started < timeoutMs - 1_400) {
          const probes: Array<Promise<void>> = [];
          if (supportedProtocols.tls13 === 'untested') {
            probes.push(
              probeSingleTlsVersion(targetIp, domain, 'TLSv1.3', signal).then((r) => {
                supportedProtocols.tls13 = r;
              })
            );
          }
          if (supportedProtocols.tls12 === 'untested') {
            probes.push(
              probeSingleTlsVersion(targetIp, domain, 'TLSv1.2', signal).then((r) => {
                supportedProtocols.tls12 = r;
              })
            );
          }
          await Promise.all(probes);
        }

        return evaluateSslInspection({
          connectionState: 'connected',
          authorized: Boolean(outcome.authorized),
          authorizationError: outcome.rawAuthErr ?? null,
          identityErrorCode,
          subject: formatSubject(peer.subject),
          issuer: formatSubject(peer.issuer),
          validFrom,
          validTo,
          daysRemaining,
          protocol,
          supportedProtocols,
          cipherName: outcome.cipher?.name ?? null,
          cipherStandardName: outcome.cipher?.standardName ?? null,
          cipherVersion: outcome.cipher?.version ?? null,
          sans: parseSans(peer.subjectaltname),
          chain: buildCertChain(peer),
          durationMs: Math.round(performance.now() - started),
        });
      },
      timeoutMs,
      `SSL check (${domain})`
    );
  } catch (err) {
    const timedOut = err instanceof TimeoutError;
    const message = sanitizePublicErrorMessage(
      err instanceof Error ? err.message : 'TLS check timed out',
      'TLS check timed out'
    );
    return evaluateSslInspection({
      connectionState: 'timeout',
      authorized: false,
      authorizationError: 'ETIMEDOUT',
      identityErrorCode: null,
      subject: null,
      issuer: null,
      validFrom: null,
      validTo: null,
      daysRemaining: null,
      protocol: null,
      supportedProtocols: defaultProtocols(),
      cipherName: null,
      cipherStandardName: null,
      cipherVersion: null,
      sans: [],
      chain: [],
      errorCode: 'ETIMEDOUT',
      errorMessage: message,
      durationMs: Math.round(performance.now() - started),
      timedOut,
      timeoutMs,
    });
  }
}
