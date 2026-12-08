import { domainToASCII } from 'node:url';
import { isIP } from 'node:net';
import type { SanitizedBatch } from '../types/diagnostics.js';

export const MAX_BULK_DOMAINS = 10;

const RFC1035_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_ALPHA_OR_PUNYCODE_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/;
const DKIM_SELECTOR_LABEL_RE = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/i;

export interface SelectorSanitizeResult {
  ok: boolean;
  selector?: string;
  reason?: string;
}

/**
 * Validates and normalizes an optional RFC 6376 DKIM selector (e.g. "google", "selector1", "s1").
 * Supports multi-label selectors separated by dots (rare, allowed by RFC 6376 §3.1) while
 * rejecting whitespace, control chars, or DNS injection characters.
 */
export function sanitizeDkimSelector(rawInput: string | undefined | null): SelectorSanitizeResult {
  if (rawInput === undefined || rawInput === null) {
    return { ok: true, selector: undefined };
  }
  const trimmed = rawInput.trim().replace(/\.+$/, '');
  if (!trimmed) {
    return { ok: true, selector: undefined };
  }

  // Strip accidental "._domainkey..." suffix if user pasted the full DKIM host
  const lower = trimmed.toLowerCase();
  const domainkeyIdx = lower.indexOf('._domainkey');
  const candidate = domainkeyIdx !== -1 ? lower.slice(0, domainkeyIdx) : lower;

  if (!candidate || candidate.length > 128) {
    return { ok: false, reason: 'DKIM selector must be 1 to 128 characters' };
  }

  const labels = candidate.split('.');
  for (const label of labels) {
    if (!DKIM_SELECTOR_LABEL_RE.test(label)) {
      return { ok: false, reason: `Invalid DKIM selector label "${label}"` };
    }
  }

  return { ok: true, selector: candidate };
}

const RESERVED_TLDS = new Set<string>([
  'localhost',
  'local',
  'internal',
  'intranet',
  'lan',
  'home',
  'arpa',
  'corp',
  'localdomain',
]);

export interface SingleSanitizeResult {
  ok: boolean;
  domain?: string;
  reason?: string;
}

/**
 * Normalizes and validates a single domain input in O(L) where L is string length.
 */
export function sanitizeDomain(rawInput: string): SingleSanitizeResult {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { ok: false, reason: 'Empty input' };
  }

  // Strip surrounding angle brackets, quotes, or markdown bullets
  let candidate = trimmed.replace(/^[<"'`(\[]+|[>"'`)\]]+$/g, '').trim();

  // Strip scheme (http://, https://, mailto:, etc.)
  const schemeIdx = candidate.indexOf('://');
  if (schemeIdx !== -1) {
    candidate = candidate.slice(schemeIdx + 3);
  } else if (candidate.toLowerCase().startsWith('mailto:')) {
    candidate = candidate.slice(7);
  }

  // If user pasted an email address (user@domain.com), take host part after @
  const atIdx = candidate.lastIndexOf('@');
  if (atIdx !== -1) {
    candidate = candidate.slice(atIdx + 1);
  }

  // Strip path, query, or hash
  let cutIdx = candidate.length;
  for (let i = 0; i < candidate.length; i++) {
    const ch = candidate.charCodeAt(i);
    if (ch === 47 || ch === 63 || ch === 35) {
      // '/', '?', '#'
      cutIdx = i;
      break;
    }
  }
  candidate = candidate.slice(0, cutIdx);

  // Reject bracketed IPv6 literals
  if (candidate.startsWith('[') || candidate.includes(']')) {
    return { ok: false, reason: 'IPv6 literals are not valid domain names' };
  }

  // Strip port (:443, :8080)
  const colonIdx = candidate.indexOf(':');
  if (colonIdx !== -1) {
    candidate = candidate.slice(0, colonIdx);
  }

  // Strip trailing dots (FQDN root dot)
  while (candidate.endsWith('.')) {
    candidate = candidate.slice(0, -1);
  }

  if (!candidate) {
    return { ok: false, reason: 'No hostname found' };
  }

  // Convert Unicode/IDN to ASCII Punycode
  const ascii = domainToASCII(candidate).toLowerCase();
  if (!ascii) {
    return { ok: false, reason: 'Invalid IDN/Punycode hostname' };
  }

  if (ascii.length > 253) {
    return { ok: false, reason: 'Hostname exceeds RFC 1035 253-character limit' };
  }

  // Reject raw IPv4/IPv6 addresses
  if (isIP(ascii) !== 0) {
    return { ok: false, reason: 'IP addresses are not domain names' };
  }

  const labels = ascii.split('.');
  if (labels.length < 2) {
    return { ok: false, reason: 'Domain must include a public TLD (e.g. example.com)' };
  }

  for (const label of labels) {
    if (!RFC1035_LABEL_RE.test(label)) {
      return { ok: false, reason: `Invalid RFC 1035 label "${label}"` };
    }
  }

  const tld = labels[labels.length - 1] ?? '';
  if (!TLD_ALPHA_OR_PUNYCODE_RE.test(tld)) {
    return { ok: false, reason: `Invalid TLD ".${tld}"` };
  }

  if (RESERVED_TLDS.has(tld)) {
    return { ok: false, reason: `Reserved/private TLD ".${tld}" is blocked` };
  }

  return { ok: true, domain: ascii };
}

/**
 * Single-pass O(N) batch sanitizer:
 * Tokenizes raw text or string array, normalizes & validates each item,
 * deduplicates via Set, and hard-caps at maxDomains (default 10).
 */
export function sanitizeDomainBatch(
  input: string | readonly string[],
  maxDomains = MAX_BULK_DOMAINS
): SanitizedBatch {
  const tokens: string[] = [];

  if (typeof input === 'string') {
    // Single pass token scan separating on newlines, commas, semicolons, tabs, spaces
    let start = -1;
    for (let i = 0; i <= input.length; i++) {
      const ch = i < input.length ? input.charCodeAt(i) : 32;
      const isSep = ch === 10 || ch === 13 || ch === 44 || ch === 59 || ch === 9 || ch === 32;
      if (isSep) {
        if (start !== -1) {
          tokens.push(input.slice(start, i));
          start = -1;
        }
      } else if (start === -1) {
        start = i;
      }
    }
  } else {
    for (const entry of input) {
      if (typeof entry !== 'string') continue;
      const trimmed = entry.trim();
      if (trimmed) tokens.push(trimmed);
    }
  }

  const seen = new Set<string>();
  const valid: string[] = [];
  const invalid: Array<{ input: string; reason: string }> = [];
  let duplicateCount = 0;
  let truncatedCount = 0;

  for (const token of tokens) {
    const res = sanitizeDomain(token);
    if (!res.ok || !res.domain) {
      invalid.push({ input: token.slice(0, 120), reason: res.reason ?? 'Invalid domain' });
      continue;
    }

    if (seen.has(res.domain)) {
      duplicateCount++;
      continue;
    }
    seen.add(res.domain);

    if (valid.length >= maxDomains) {
      truncatedCount++;
      continue;
    }

    valid.push(res.domain);
  }

  return {
    valid,
    invalid,
    truncatedCount,
    duplicateCount,
  };
}
