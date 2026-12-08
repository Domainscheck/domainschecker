export const MAX_INPUT_CHARS = 50_000;
export const MAX_PER_SCAN = 10;

export interface ExtractionResult {
  valid: string[];              // max 10, unique, normalized
  overflow: string[];           // valid domains beyond the 10-domain cap
  totalValidFound: number;      // valid.length + overflow.length
  duplicatesRemoved: number;
  emailsExtracted: number;
  ignoredLines: { raw: string; reason: string }[];
  truncated: boolean;
}

export interface HostValidationResult {
  ok: boolean;
  domain?: string;
  reason?: string;
}

const RFC1035_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_ALPHA_OR_PUNYCODE_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6_HINT_RE = /\[[0-9a-fA-F:.]+\]|(?:^|[\s/:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:$|[\s/])/;
const INVISIBLE_CHARS_RE = /[\u200B-\u200D\uFEFF\u00AD\u2060]/g;

export const RESERVED_TLDS: ReadonlySet<string> = new Set<string>([
  'localhost',
  'local',
  'internal',
  'intranet',
  'lan',
  'home',
  'arpa',
  'corp',
  'localdomain',
  'example',
  'invalid',
  'test',
]);

/**
 * Safely truncates raw input to MAX_INPUT_CHARS without splitting a UTF-16 surrogate pair.
 */
function safeTruncate(raw: string): { text: string; truncated: boolean } {
  if (raw.length <= MAX_INPUT_CHARS) {
    return { text: raw, truncated: false };
  }
  let end = MAX_INPUT_CHARS;
  const lastCode = raw.charCodeAt(end - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    end -= 1;
  }
  return { text: raw.slice(0, end), truncated: true };
}

/**
 * Strips invisible/zero-width Unicode characters and normalizes smart quotes and brackets.
 */
export function preSanitizeInput(raw: string): string {
  return raw
    .replace(INVISIBLE_CHARS_RE, '')
    .replace(/[\u2018\u2019\u201A\u201B]/g, "'")
    .replace(/[\u201C\u201D\u201E\u201F]/g, '"')
    .replace(/[\uFF08\u3008\u300A\u27E8]/g, '(')
    .replace(/[\uFF09\u3009\u300B\u27E9]/g, ')')
    .replace(/[\uFF3B\u3010]/g, '[')
    .replace(/[\uFF3D\u3011]/g, ']');
}

function stripTrailingPunctuation(token: string): string {
  return token.replace(/[.,:;!?'"`)\]}]+$/g, '');
}

/**
 * Normalizes and strictly validates a single extracted host/URL/email candidate.
 * Uses WHATWG `new URL('http://' + host).hostname` so browser and Node.js IDN Punycode
 * normalization behave identically. Preserves leading `www.` to match backend DNS/SSL/redirect checks.
 */
export function validateAndNormalizeHost(rawCandidate: string): HostValidationResult {
  let candidate = preSanitizeInput(rawCandidate).trim();
  if (!candidate) {
    return { ok: false, reason: 'Empty input' };
  }

  // Strip surrounding angle brackets, quotes, or brackets
  candidate = candidate.replace(/^[<"'`(\[]+|[>"'`)\]]+$/g, '').trim();

  // Strip scheme (http://, https://, ftp://, mailto:, protocol-relative //)
  const schemeIdx = candidate.indexOf('://');
  if (schemeIdx !== -1) {
    candidate = candidate.slice(schemeIdx + 3);
  } else if (candidate.startsWith('//')) {
    candidate = candidate.slice(2);
  } else if (candidate.toLowerCase().startsWith('mailto:')) {
    candidate = candidate.slice(7);
  }

  // Strip path, query, or hash BEFORE handling @ or : (so @ inside paths/queries is ignored)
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

  // If userinfo or email address (user@domain.com), take host part after @
  const atIdx = candidate.lastIndexOf('@');
  if (atIdx !== -1) {
    candidate = candidate.slice(atIdx + 1);
  }

  // Reject bracketed IPv6 literals
  if (candidate.startsWith('[') || candidate.includes(']')) {
    return { ok: false, reason: 'IP addresses are not domain names' };
  }

  // Reject unbracketed IPv6 literals (more than one colon)
  const firstColon = candidate.indexOf(':');
  if (firstColon !== -1) {
    if (candidate.indexOf(':', firstColon + 1) !== -1) {
      return { ok: false, reason: 'IP addresses are not domain names' };
    }
    // Strip :port
    const portPart = candidate.slice(firstColon + 1);
    if (portPart && !/^\d{1,5}$/.test(portPart)) {
      return { ok: false, reason: 'Invalid hostname or port' };
    }
    candidate = candidate.slice(0, firstColon);
  }

  // Strip trailing dots (FQDN root dot)
  while (candidate.endsWith('.')) {
    candidate = candidate.slice(0, -1);
  }

  if (!candidate) {
    return { ok: false, reason: 'No hostname found' };
  }

  // Reject whitespace or control characters inside candidate
  if (/[\s\u0000-\u001F\u007F]/.test(candidate)) {
    return { ok: false, reason: 'Invalid hostname characters' };
  }

  // Reject bare numeric strings (e.g. "1", "42", "2130706433") before URL parser converts to IPv4
  if (/^\d+$/.test(candidate)) {
    return { ok: false, reason: 'Domain must include a public TLD (e.g. example.com)' };
  }

  // Reject raw IPv4 directly before URL normalization
  if (IPV4_RE.test(candidate)) {
    return { ok: false, reason: 'IP addresses are not domain names' };
  }

  // Reject localhost explicitly
  if (candidate.toLowerCase() === 'localhost') {
    return { ok: false, reason: 'Localhost is not a public domain' };
  }

  // Convert Unicode/IDN to lowercase ASCII Punycode via WHATWG URL
  let ascii: string;
  try {
    ascii = new URL(`http://${candidate}`).hostname.toLowerCase();
  } catch {
    return { ok: false, reason: 'Invalid IDN/Punycode hostname' };
  }

  while (ascii.endsWith('.')) {
    ascii = ascii.slice(0, -1);
  }

  if (!ascii) {
    return { ok: false, reason: 'Invalid IDN/Punycode hostname' };
  }

  if (ascii.length > 253) {
    return { ok: false, reason: 'Hostname exceeds RFC 1035 253-character limit' };
  }

  // Reject IPv4/IPv6 produced by WHATWG URL normalization (e.g. hex/octal IPs)
  if (ascii.startsWith('[') || ascii.includes(':') || IPV4_RE.test(ascii)) {
    return { ok: false, reason: 'IP addresses are not domain names' };
  }

  const labels = ascii.split('.');
  if (labels.length < 2) {
    return { ok: false, reason: 'Domain must include a public TLD (e.g. example.com)' };
  }

  for (const label of labels) {
    if (label.length > 63 || !RFC1035_LABEL_RE.test(label)) {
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
 * Combined left-to-right linear-time O(N) token scanner (ordered most-specific to least-specific
 * so URLs and email spans are consumed once and their inner hostnames are never double-counted,
 * with strict lookbehind anchors and length bounds to prevent O(N^2) ReDoS backtracking):
 *   Group 1: HTML href/src attribute value (bounded to 2048 chars)
 *   Group 2: Full URL with scheme (http/https/ftp)
 *   Group 3: Email address (optional mailto:, RFC 5321 64-char local part max)
 *   Group 4: Bare host-like token with optional :port and /path?query#hash (flat class, RFC 1035 253-char cap)
 */
const LINE_TOKEN_RE =
  /(?:(?:href|src)\s*=\s*["']([^"'\n]{1,2048})["'])|((?:https?|ftp):\/\/(?:\[[0-9a-fA-F:.]{2,45}\][^\s<>"'()[\]{},;]*|[^\s<>"'()[\]{},;]+))|(?<![a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-])((?:mailto:)?[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@(?:[a-zA-Z0-9\u00A1-\uFFFF.-]{1,253}|\[[0-9a-fA-F:.]{2,45}\]))|(?<![\p{L}\p{N}_@/.-])([\p{L}\p{N}][\p{L}\p{N}.-]{1,252}[\p{L}\p{N}]\.?(?::\d{1,5})?(?:[/?#][^\s<>"'()[\]{},;]*)?)(?![\p{L}\p{N}-])/gu;

function stripLeadingListMarker(line: string): string {
  return line
    .trim()
    .replace(/^(?:[-*•▪◦‣]\s*(?:\[[ xX]\]\s*)?|\d{1,4}[.):-]\s+)/, '')
    .trim();
}

/**
 * Produces one concise, accurate line-level rejection reason when a non-empty line
 * yields zero valid public domains.
 */
function classifyIgnoredLine(trimmedLine: string, firstFailureReason: string | null): string {
  if (firstFailureReason) {
    return firstFailureReason;
  }

  const cleaned = stripLeadingListMarker(trimmedLine);
  if (!cleaned) {
    return 'No valid domain with a public TLD found';
  }

  if (IPV4_RE.test(cleaned) || /(?:^|[\s/([<"'])(?:\d{1,3}\.){3}\d{1,3}(?:$|[\s/:)\]>,"'])/.test(cleaned)) {
    return 'IP addresses are not domain names';
  }

  if (IPV6_HINT_RE.test(cleaned)) {
    return 'IP addresses are not domain names';
  }

  if (/(?:^|[\s/@(<"'])localhost(?:$|[\s:/?#,)>'"'])/i.test(cleaned)) {
    return 'Localhost is not a public domain';
  }

  const reservedMatch = cleaned.match(/\.([a-z]{2,15})(?:$|[\s:/?#,)>'"'])/i);
  if (reservedMatch?.[1] && RESERVED_TLDS.has(reservedMatch[1].toLowerCase())) {
    return `Reserved/private TLD ".${reservedMatch[1].toLowerCase()}" is blocked`;
  }

  // If the line looks like a single malformed hostname containing a dot (e.g. -bad-.com or 65-char label)
  if (!/\s/.test(cleaned) && cleaned.includes('.')) {
    const check = validateAndNormalizeHost(cleaned);
    if (!check.ok && check.reason) {
      return check.reason;
    }
  }

  return 'No valid domain with a public TLD found';
}

interface ExtractedCandidate {
  raw: string;
  fromEmail: boolean;
}

function extractLineCandidates(line: string): ExtractedCandidate[] {
  // Fast-path O(N) guard: a valid public domain must contain at least one dot (or URL scheme for error reporting)
  if (!line.includes('.') && !line.includes('://')) {
    return [];
  }

  const candidates: ExtractedCandidate[] = [];
  LINE_TOKEN_RE.lastIndex = 0;

  let match: RegExpExecArray | null = LINE_TOKEN_RE.exec(line);
  while (match !== null) {
    const attrVal = match[1];
    const urlVal = match[2];
    const emailVal = match[3];
    const bareVal = match[4];

    if (attrVal !== undefined) {
      const trimmedAttr = attrVal.trim();
      if (trimmedAttr.toLowerCase().startsWith('mailto:')) {
        candidates.push({ raw: trimmedAttr, fromEmail: true });
      } else if (/^(?:https?|ftp):\/\//i.test(trimmedAttr) || trimmedAttr.startsWith('//')) {
        candidates.push({ raw: trimmedAttr, fromEmail: false });
      } else if (trimmedAttr.includes('@') && !trimmedAttr.includes('/')) {
        candidates.push({ raw: trimmedAttr, fromEmail: true });
      } else if (!trimmedAttr.startsWith('/') && !trimmedAttr.startsWith('#') && trimmedAttr.includes('.')) {
        candidates.push({ raw: trimmedAttr, fromEmail: false });
      }
    } else if (urlVal !== undefined) {
      candidates.push({ raw: stripTrailingPunctuation(urlVal), fromEmail: false });
    } else if (emailVal !== undefined) {
      candidates.push({ raw: stripTrailingPunctuation(emailVal), fromEmail: true });
    } else if (bareVal !== undefined) {
      const cleaned = stripTrailingPunctuation(bareVal);
      if (cleaned.includes('.')) {
        candidates.push({ raw: cleaned, fromEmail: false });
      }
    }

    match = LINE_TOKEN_RE.exec(line);
  }

  return candidates;
}

/**
 * Pure TypeScript domain extraction & normalization engine shared identically between
 * the frontend live counter and backend scan endpoint.
 */
export function extractDomains(rawInput: string, maxPerScan = MAX_PER_SCAN): ExtractionResult {
  const { text: bounded, truncated } = safeTruncate(rawInput);
  const sanitized = preSanitizeInput(bounded);

  const seen = new Set<string>();
  const valid: string[] = [];
  const overflow: string[] = [];
  const ignoredLines: { raw: string; reason: string }[] = [];
  let duplicatesRemoved = 0;
  let emailsExtracted = 0;

  const lines = sanitized.split(/\r?\n/);

  for (const rawLine of lines) {
    const trimmedLine = rawLine.trim();
    if (!trimmedLine) continue;

    const candidates = extractLineCandidates(trimmedLine);
    let lineValidCount = 0;
    let firstFailureReason: string | null = null;

    for (const candidate of candidates) {
      const checked = validateAndNormalizeHost(candidate.raw);
      if (!checked.ok || !checked.domain) {
        if (!firstFailureReason && checked.reason) {
          firstFailureReason = checked.reason;
        }
        continue;
      }

      lineValidCount++;
      if (candidate.fromEmail) {
        emailsExtracted++;
      }

      if (seen.has(checked.domain)) {
        duplicatesRemoved++;
        continue;
      }

      seen.add(checked.domain);
      if (valid.length < maxPerScan) {
        valid.push(checked.domain);
      } else {
        overflow.push(checked.domain);
      }
    }

    if (lineValidCount === 0) {
      ignoredLines.push({
        raw: trimmedLine.slice(0, 120),
        reason: classifyIgnoredLine(trimmedLine, firstFailureReason),
      });
    }
  }

  return {
    valid,
    overflow,
    totalValidFound: valid.length + overflow.length,
    duplicatesRemoved,
    emailsExtracted,
    ignoredLines,
    truncated,
  };
}

/**
 * Accepts either a raw text blob or a string[] array (for API JSON payloads) and runs
 * the exact same extraction rules.
 */
export function extractDomainsFromInput(
  input: string | readonly string[],
  maxPerScan = MAX_PER_SCAN
): ExtractionResult {
  if (typeof input === 'string') {
    return extractDomains(input, maxPerScan);
  }
  const joined = input.filter((entry): entry is string => typeof entry === 'string').join('\n');
  return extractDomains(joined, maxPerScan);
}
