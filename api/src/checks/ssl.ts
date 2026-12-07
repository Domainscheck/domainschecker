import tls from 'node:tls';
import { withTimeout } from '../dsa/workerPool.js';
import { resolvePublicIp } from '../utils/dnsResolver.js';
import { isPrivateOrReservedIp } from '../utils/networkGuard.js';
import type { CertChainNode, CheckStatus, SslCheckResult } from '../types/diagnostics.js';

const MODULE_TIMEOUT_MS = 4_000;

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

interface RawHandshakeOutcome {
  ok: boolean;
  result?: SslCheckResult;
  retryableReset?: boolean;
  errorCode?: string;
  errorMessage?: string;
}

export async function checkSsl(domain: string): Promise<SslCheckResult> {
  const started = performance.now();

  const emptyResult = (
    status: CheckStatus,
    errorCode: string | null,
    message: string
  ): SslCheckResult => ({
    status,
    durationMs: Math.round(performance.now() - started),
    valid: false,
    authorized: false,
    authorizationError: errorCode,
    errorCode,
    subject: null,
    issuer: null,
    validFrom: null,
    validTo: null,
    daysRemaining: null,
    protocol: null,
    cipherName: null,
    cipherStandardName: null,
    cipherVersion: null,
    sanCount: 0,
    sans: [],
    chainValid: false,
    chainLength: 0,
    chain: [],
    notes: [message],
    error: message,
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
          errorMessage: `TLS handshake on port 443 timed out after ${MODULE_TIMEOUT_MS}ms`,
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
        rejectUnauthorized: false, // Inspect broken/expired/self-signed certs deterministically
        ALPNProtocols: ['h2', 'http/1.1'],
        ...(maxVersion ? { maxVersion } : {}),
      });

      const onAbort = () => {
        finish({
          ok: false,
          errorCode: 'ETIMEDOUT',
          errorMessage: `TLS handshake on port 443 timed out after ${MODULE_TIMEOUT_MS}ms`,
        });
      };
      signal.addEventListener('abort', onAbort, { once: true });

      socket.once('secureConnect', () => {
        const peer = socket.getPeerCertificate(true);
        if (!peer || Object.keys(peer).length === 0) {
          finish({
            ok: true,
            result: emptyResult(
              'FAIL',
              'NO_PEER_CERTIFICATE',
              'Server did not present a TLS certificate'
            ),
          });
          return;
        }

        const authorized = socket.authorized;
        const rawAuthErr = socket.authorizationError ? String(socket.authorizationError) : null;

        // Check hostname match explicitly in case Node reports altname error or cert mismatch
        const identityErr = tls.checkServerIdentity(domain, peer);
        let errorCode: string | null = rawAuthErr;
        if (identityErr) {
          errorCode =
            'code' in identityErr && typeof identityErr.code === 'string'
              ? identityErr.code
              : 'ERR_TLS_CERT_ALTNAME_INVALID';
        }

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

        if (daysRemaining !== null && daysRemaining <= 0 && !errorCode) {
          errorCode = 'CERT_HAS_EXPIRED';
        }

        const protocol = socket.getProtocol();
        const cipher = socket.getCipher();
        const sans = parseSans(peer.subjectaltname);
        const chain = buildCertChain(peer);
        const chainValid = authorized && !identityErr;

        const notes: string[] = [];
        let status: CheckStatus = 'PASS';

        if (!authorized || identityErr || (daysRemaining !== null && daysRemaining <= 0)) {
          status = 'FAIL';
          notes.push(`TLS certificate verification failed: ${errorCode ?? 'INVALID_CERT'}`);
        } else {
          if (daysRemaining !== null && daysRemaining <= 14) {
            status = 'WARN';
            notes.push(`Certificate expires in ${daysRemaining} days — renew immediately`);
          } else if (daysRemaining !== null && daysRemaining <= 30) {
            status = 'WARN';
            notes.push(`Certificate expires in ${daysRemaining} days`);
          }

          if (protocol === 'TLSv1' || protocol === 'TLSv1.1') {
            status = 'FAIL';
            notes.push(`Deprecated insecure protocol negotiated (${protocol})`);
          } else if (protocol === 'TLSv1.2') {
            notes.push('Negotiated TLSv1.2 (TLSv1.3 recommended)');
          }
        }

        finish({
          ok: true,
          result: {
            status,
            durationMs: Math.round(performance.now() - started),
            valid: chainValid && (daysRemaining === null || daysRemaining > 0),
            authorized,
            authorizationError: rawAuthErr,
            errorCode,
            subject: formatSubject(peer.subject),
            issuer: formatSubject(peer.issuer),
            validFrom,
            validTo,
            daysRemaining,
            protocol,
            cipherName: cipher?.name ?? null,
            cipherStandardName: cipher?.standardName ?? null,
            cipherVersion: cipher?.version ?? null,
            sanCount: sans.length,
            sans: sans.slice(0, 15),
            chainValid,
            chainLength: chain.length,
            chain,
            notes,
          },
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
          errorMessage: `TLS connection failed on port 443 (${code}: ${err.message})`,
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
          const code = normalizeErrorCode(err);
          return emptyResult(
            code === 'ENOTFOUND' || code === 'ENODATA' ? 'FAIL' : 'UNAVAILABLE',
            code,
            `Host resolution failed before TLS handshake (${code})`
          );
        }

        if (isPrivateOrReservedIp(targetIp)) {
          return emptyResult(
            'FAIL',
            'PRIVATE_IP_BLOCKED',
            `Resolved IP ${targetIp} is private/reserved and blocked`
          );
        }

        let outcome = await attemptHandshake(targetIp, signal);
        if (!outcome.ok && outcome.retryableReset && !signal.aborted) {
          // Retry once with TLSv1.2 maxVersion for legacy servers that reset TLS 1.3 ClientHello
          outcome = await attemptHandshake(targetIp, signal, 'TLSv1.2');
        }

        if (outcome.ok && outcome.result) {
          return outcome.result;
        }

        const code = outcome.errorCode ?? 'TLS_CONNECT_ERROR';
        const isRefused = code === 'ECONNREFUSED';
        return emptyResult(
          isRefused ? 'FAIL' : 'UNAVAILABLE',
          code,
          outcome.errorMessage ?? `TLS connection failed on port 443 (${code})`
        );
      },
      MODULE_TIMEOUT_MS,
      `SSL check (${domain})`
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : 'TLS check timed out';
    return emptyResult('UNAVAILABLE', 'ETIMEDOUT', message);
  }
}
