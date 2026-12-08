import type { SanitizedBatch } from '../types/diagnostics.js';
import {
  MAX_PER_SCAN,
  extractDomainsFromInput,
  validateAndNormalizeHost,
} from './domainExtractor.js';

export const MAX_BULK_DOMAINS = MAX_PER_SCAN;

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

export interface SingleSanitizeResult {
  ok: boolean;
  domain?: string;
  reason?: string;
}

/**
 * Normalizes and validates a single domain input using the shared domainExtractor rules.
 */
export function sanitizeDomain(rawInput: string): SingleSanitizeResult {
  return validateAndNormalizeHost(rawInput);
}

/**
 * Batch sanitizer backed by the shared domainExtractor engine so frontend and backend
 * counts, extraction, deduplication, and validation rules never disagree.
 */
export function sanitizeDomainBatch(
  input: string | readonly string[],
  maxDomains = MAX_BULK_DOMAINS
): SanitizedBatch {
  const extracted = extractDomainsFromInput(input, maxDomains);

  return {
    valid: extracted.valid,
    invalid: extracted.ignoredLines.map((entry) => ({
      input: entry.raw,
      reason: entry.reason,
    })),
    truncatedCount: extracted.overflow.length,
    duplicateCount: extracted.duplicatesRemoved,
  };
}
