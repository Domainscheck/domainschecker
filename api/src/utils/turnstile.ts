import { fetch } from 'undici';

const TURNSTILE_SITEVERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
const MAX_TOKEN_LENGTH = 2048;

export interface TurnstileSiteverifyResponse {
  success: boolean;
  hostname?: string;
  action?: string;
  'error-codes'?: string[];
}

export interface TurnstileVerificationResult {
  enforced: boolean;
  ok: boolean;
  reason?: string;
  errorCodes?: string[];
}

export type TurnstileFetchFn = (
  secret: string,
  token: string,
  remoteIp: string
) => Promise<TurnstileSiteverifyResponse>;

const defaultSiteverifyFetch: TurnstileFetchFn = async (secret, token, remoteIp) => {
  const body = new URLSearchParams({
    secret,
    response: token,
    remoteip: remoteIp,
  });

  const res = await fetch(TURNSTILE_SITEVERIFY_URL, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: body.toString(),
    signal: AbortSignal.timeout(5_000),
  });

  if (!res.ok) {
    throw new Error(`Turnstile siteverify HTTP ${res.status}`);
  }

  return (await res.json()) as TurnstileSiteverifyResponse;
};

/**
 * Enforces Cloudflare Turnstile server-side siteverify whenever TURNSTILE_SECRET_KEY is configured.
 * Fails closed on missing/invalid tokens, upstream errors, or hostname mismatch.
 */
export async function verifyTurnstileToken(
  token: string | undefined,
  remoteIp: string,
  options?: {
    secretKey?: string;
    expectedHostnames?: readonly string[];
    fetcher?: TurnstileFetchFn;
  }
): Promise<TurnstileVerificationResult> {
  const secret = (options?.secretKey ?? process.env['TURNSTILE_SECRET_KEY'] ?? '').trim();
  if (!secret) {
    return { enforced: false, ok: true };
  }

  if (typeof token !== 'string' || token.trim().length === 0 || token.length > MAX_TOKEN_LENGTH) {
    return {
      enforced: true,
      ok: false,
      reason: 'Missing or malformed Turnstile verification token.',
      errorCodes: ['missing-input-response'],
    };
  }

  const envHostnames = (process.env['TURNSTILE_HOSTNAMES'] ?? '')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  const allowedHostnames = options?.expectedHostnames
    ? new Set(options.expectedHostnames.map((h) => h.toLowerCase()))
    : new Set(envHostnames);

  const fetcher = options?.fetcher ?? defaultSiteverifyFetch;

  let result: TurnstileSiteverifyResponse;
  try {
    result = await fetcher(secret, token.trim(), remoteIp);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'siteverify request failed';
    return {
      enforced: true,
      ok: false,
      reason: `Turnstile verification failed closed (${msg}).`,
      errorCodes: ['siteverify-network-error'],
    };
  }

  if (!result.success) {
    return {
      enforced: true,
      ok: false,
      reason: 'Turnstile challenge verification failed.',
      errorCodes: result['error-codes'] ?? ['verification-failed'],
    };
  }

  if (
    allowedHostnames.size > 0 &&
    (!result.hostname || !allowedHostnames.has(result.hostname.toLowerCase()))
  ) {
    return {
      enforced: true,
      ok: false,
      reason: `Turnstile token hostname "${result.hostname ?? 'unknown'}" is not allowed.`,
      errorCodes: ['hostname-mismatch'],
    };
  }

  return { enforced: true, ok: true };
}
