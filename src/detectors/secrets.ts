import type { MatchSpan, SecretsGuardOptions } from '../types';

const DEFAULT_ENTROPY_THRESHOLD = 3.8;
const DEFAULT_MIN_ENTROPY_LENGTH = 24;

const PLACEHOLDER_VALUE =
  /^(?:your[_-]?.*|example[_-]?.*|dummy[_-]?.*|test[_-]?.*|placeholder|changeme|replace[_-]?me|insert[_-]?.*|none|null|undefined|redacted|secret|token|password|passwd|<[^>]+>|[xX*._-]{6,}|0{8,}|1234567890+)$/i;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const URI_RE = /^[a-z][a-z0-9+.-]*:\/\//i;
const PEM_RE =
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----|$)/g;
const JWT_RE =
  /(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{10,})(?![A-Za-z0-9_-])/g;
const BEARER_RE =
  /\b(?:Authorization\s*:\s*(?:Bearer|Basic|Token|ApiKey)|Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{12,})/gi;
const CONN_STR_RE =
  /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/([^\s:/?#]+):([^\s/@]+)@[^\s]+/gi;
const KV_SECRET_RE =
  /\b(?:api[_-]?key|secret[_-]?key|aws[_-]?secret[_-]?access[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?secret|password|passwd)\b\s*[:=]\s*["']?([A-Za-z0-9_./+=-]{12,})["']?/gi;

const ASSIGN_ANY_RE = /\b([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*["']?([A-Za-z0-9_./+=-]{12,})["']?/g;

interface KnownPatternSpec {
  category: string;
  regex: RegExp;
  validate?: (match: string) => boolean;
}

const KNOWN_PREFIX_SPECS: KnownPatternSpec[] = [
  { category: 'anthropic_key', regex: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b/g },
  { category: 'openai_key', regex: /\bsk-(?:proj|svcacct)-[A-Za-z0-9_-]{20,}\b/g },
  {
    category: 'openai_legacy_key',
    regex: /\bsk-[A-Za-z0-9_-]{20,}\b/g,
    validate: (m) => /\d/.test(m) && shannonEntropy(m.replace(/^sk-/, '')) >= 3.2,
  },
  { category: 'stripe_key', regex: /\b(?:[rs]k_(?:live|test)|whsec)_[A-Za-z0-9]{16,}\b/g },
  { category: 'github_token', regex: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/g },
  { category: 'gitlab_token', regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/g },
  { category: 'aws_access_key', regex: /\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b/g },
  { category: 'google_api_key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { category: 'slack_token', regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  { category: 'npm_token', regex: /\bnpm_[A-Za-z0-9]{30,}\b/g },
  { category: 'pypi_token', regex: /\bpypi-AgEI[A-Za-z0-9_-]{30,}\b/g },
  { category: 'huggingface_token', regex: /\bhf_[A-Za-z0-9]{20,}\b/g },
  { category: 'sendgrid_key', regex: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g },
  {
    category: 'provider_api_key',
    regex: /\b(?:gsk_[A-Za-z0-9]{20,}|pplx-[A-Za-z0-9]{20,}|lin_api_[A-Za-z0-9]{20,}|re_[A-Za-z0-9_]{20,}|sbp_[A-Za-z0-9]{20,})\b/g,
  },
];

/**
 * Computes Shannon entropy in bits per character.
 */
export function shannonEntropy(value: string): number {
  if (value.length === 0) return 0;
  const counts = new Map<string, number>();
  for (let i = 0; i < value.length; i++) {
    const ch = value[i]!;
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = value.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function charClassCount(token: string): number {
  let classes = 0;
  if (/[a-z]/.test(token)) classes++;
  if (/[A-Z]/.test(token)) classes++;
  if (/\d/.test(token)) classes++;
  if (/[_+/=.-]/.test(token)) classes++;
  return classes;
}

function isValidJwt(token: string): boolean {
  const parts = token.split('.');
  if (parts.length !== 3) return false;
  try {
    const headerRaw = Buffer.from(parts[0]!, 'base64url').toString('utf8');
    const payloadRaw = Buffer.from(parts[1]!, 'base64url').toString('utf8');
    const header = JSON.parse(headerRaw) as unknown;
    const payload = JSON.parse(payloadRaw) as unknown;
    if (!header || typeof header !== 'object' || Array.isArray(header)) return false;
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return false;
    return 'alg' in header || 'typ' in header;
  } catch {
    return false;
  }
}

function isPlaceholder(value: string): boolean {
  if (PLACEHOLDER_VALUE.test(value)) return true;
  if (/^(.)\1+$/.test(value)) return true;
  if (new Set(value).size <= 3 && value.length >= 12) return true;
  return false;
}

function findKnownShapeSpans(text: string): MatchSpan[] {
  const spans: MatchSpan[] = [];

  PEM_RE.lastIndex = 0;
  for (const match of text.matchAll(PEM_RE)) {
    const start = match.index ?? 0;
    spans.push({
      start,
      end: start + match[0].length,
      match: match[0],
      category: 'private_key',
    });
  }

  JWT_RE.lastIndex = 0;
  for (const match of text.matchAll(JWT_RE)) {
    const token = match[1] ?? match[0];
    if (!isValidJwt(token)) continue;
    const start = match.index ?? 0;
    spans.push({
      start,
      end: start + token.length,
      match: token,
      category: 'jwt',
    });
  }

  BEARER_RE.lastIndex = 0;
  for (const match of text.matchAll(BEARER_RE)) {
    const full = match[0];
    const token = match[1];
    if (!token || isPlaceholder(token)) continue;
    // Avoid generic English words after "Token foo_bar_baz" unless it has digits/symbols or high entropy
    if (!/\d/.test(token) && !/[+/=._-]/.test(token) && shannonEntropy(token) < 3.4) continue;
    const start = match.index ?? 0;
    spans.push({
      start,
      end: start + full.length,
      match: full,
      category: 'bearer_token',
    });
  }

  CONN_STR_RE.lastIndex = 0;
  for (const match of text.matchAll(CONN_STR_RE)) {
    const password = match[2] ?? '';
    if (isPlaceholder(password) || password === 'pass') continue;
    const start = match.index ?? 0;
    spans.push({
      start,
      end: start + match[0].length,
      match: match[0],
      category: 'connection_string',
    });
  }

  KV_SECRET_RE.lastIndex = 0;
  for (const match of text.matchAll(KV_SECRET_RE)) {
    const value = match[1];
    if (!value || isPlaceholder(value)) continue;
    // Skip purely lowercase English phrases with underscores/hyphens unless high entropy
    if (/^[a-z_-]+$/.test(value) && shannonEntropy(value) < 3.8) continue;
    const start = match.index ?? 0;
    spans.push({
      start,
      end: start + match[0].length,
      match: match[0],
      category: 'secret_assignment',
    });
  }

  // Any WORD=value assignment whose value matches a known secret shape counts as secret.
  ASSIGN_ANY_RE.lastIndex = 0;
  for (const match of text.matchAll(ASSIGN_ANY_RE)) {
    const full = match[0];
    const label = match[1] ?? '';
    const value = match[2] ?? '';
    if (!value || isPlaceholder(value)) continue;
    // Skip labels already covered by KV_SECRET_RE handling above to avoid double-counting
    if (/\b(?:api[_-]?key|secret[_-]?key|aws[_-]?secret[_-]?access[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?secret|password|passwd)\b/i.test(label)) {
      continue;
    }
    const valueHasKnownShape = KNOWN_PREFIX_SPECS.some((spec) => {
      spec.regex.lastIndex = 0;
      const m = spec.regex.exec(value);
      if (!m) return false;
      if (m.index !== 0 || m[0].length !== value.length) return false;
      if (spec.validate && !spec.validate(value)) return false;
      return true;
    });
    if (valueHasKnownShape) {
      const start = match.index ?? 0;
      spans.push({
        start,
        end: start + full.length,
        match: full,
        category: 'secret_assignment_unknown_label',
      });
    }
  }

  for (const spec of KNOWN_PREFIX_SPECS) {
    spec.regex.lastIndex = 0;
    for (const match of text.matchAll(spec.regex)) {
      const value = match[0];
      if (spec.validate && !spec.validate(value)) continue;
      const start = match.index ?? 0;
      spans.push({
        start,
        end: start + value.length,
        match: value,
        category: spec.category,
      });
    }
  }

  return spans;
}

function isLikelyBenignPath(token: string): boolean {
  if (!token.includes('/')) return false;
  // Paths typically have multiple alphabetic segments separated by /
  const segments = token.split('/').filter(Boolean);
  if (segments.length < 2) return false;
  const wordSegments = segments.filter((seg) => /^[A-Za-z0-9._-]+$/.test(seg) && !/\d{4,}/.test(seg));
  return wordSegments.length === segments.length && !/[+/=]{2}/.test(token);
}

function findHighEntropySpans(
  text: string,
  covered: MatchSpan[],
  entropyThreshold: number,
  minEntropyLength: number,
): MatchSpan[] {
  const spans: MatchSpan[] = [];
  const TOKEN_RE = /\S+/g;

  for (const match of text.matchAll(TOKEN_RE)) {
    const raw = match[0];
    const rawStart = match.index ?? 0;

    // Trim wrapping quotes and trailing sentence punctuation
    const leadTrim = raw.match(/^["'`([{<]+/)?.[0].length ?? 0;
    const trailTrim = raw.match(/["'`)\]}>.,;:!?]+$/)?.[0].length ?? 0;
    const start = rawStart + leadTrim;
    const end = rawStart + raw.length - trailTrim;
    if (end <= start) continue;

    // Skip if already covered by a known pattern
    if (covered.some((c) => start < c.end && end > c.start)) continue;

    let token = text.slice(start, end);
    let tokenStart = start;

    // Handle key=VALUE where VALUE itself is high entropy
    const eqIndex = token.indexOf('=');
    if (eqIndex > 0 && eqIndex < token.length - 1) {
      token = token.slice(eqIndex + 1).replace(/^["']|["']$/g, '');
      tokenStart = start + eqIndex + 1;
    }

    if (token.length < minEntropyLength) continue;
    if (UUID_RE.test(token)) continue;
    if (URI_RE.test(token)) continue;
    if (isLikelyBenignPath(token)) continue;
    if (isPlaceholder(token)) continue;

    // Require high character class diversity (3+ of lower/upper/digit/symbol)
    if (charClassCount(token) < 3) continue;
    // Must include at least one digit so pure mixed-case identifiers (camelCase) pass
    if (!/\d/.test(token)) continue;
    // Reject obvious normal words joined with hyphens/underscores (e.g. v2-service-account-manager-prod)
    if (/^[a-z0-9]+(?:-[a-z0-9]+){3,}$/.test(token)) continue;
    // Skip valid Base64/Base64url that decodes to printable prose/JSON (already inspected by findEncodedSecrets)
    if (/^[A-Za-z0-9+/_-]{16,}={0,2}$/.test(token) && decodeBase64Flexible(token) !== undefined) {
      continue;
    }

    const entropy = shannonEntropy(token);
    if (entropy >= entropyThreshold) {
      spans.push({
        start: tokenStart,
        end: tokenStart + token.length,
        match: token,
        category: 'high_entropy_secret',
      });
    }
  }

  return spans;
}

function stripZeroWidthWithMap(text: string): { clean: string; map: number[] } {
  const chars: string[] = [];
  const map: number[] = [];
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (/[\u200B-\u200D\uFEFF\u00AD]/.test(ch)) continue;
    chars.push(ch);
    map.push(i);
  }
  return { clean: chars.join(''), map };
}

function findZeroWidthHiddenSpans(text: string): MatchSpan[] {
  if (!/[\u200B-\u200D\uFEFF\u00AD]/.test(text)) return [];
  const { clean, map } = stripZeroWidthWithMap(text);
  const found = findKnownShapeSpans(clean);
  return found.map((span) => ({
    start: map[span.start] ?? 0,
    end: (map[span.end - 1] ?? clean.length - 1) + 1,
    match: text.slice(map[span.start] ?? 0, (map[span.end - 1] ?? clean.length - 1) + 1),
    category: `${span.category}_obfuscated`,
  }));
}

const DESPACED_PATTERNS: Array<{ category: string; regex: RegExp; validate?: (m: string) => boolean }> = [
  { category: 'private_key_spaced', regex: /-----BEGIN(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED)?PRIVATEKEY-----/g },
  { category: 'anthropic_key_spaced', regex: /sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}/g },
  { category: 'openai_key_spaced', regex: /sk-(?:proj|svcacct)-[A-Za-z0-9_-]{20,}/g },
  {
    category: 'openai_legacy_key_spaced',
    regex: /sk-[A-Za-z0-9]{20,}/g,
    validate: (m) => /\d/.test(m) && /[A-Z]/.test(m) && shannonEntropy(m.slice(3)) >= 3.5,
  },
  { category: 'stripe_key_spaced', regex: /(?:[rs]k_(?:live|test)|whsec)_[A-Za-z0-9]{16,}/g },
  { category: 'github_token_spaced', regex: /(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})/g },
  { category: 'gitlab_token_spaced', regex: /glpat-[A-Za-z0-9_-]{20,}/g },
  { category: 'aws_access_key_spaced', regex: /(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}/g },
  { category: 'google_api_key_spaced', regex: /AIza[0-9A-Za-z_-]{35}/g },
  { category: 'slack_token_spaced', regex: /xox[baprs]-[0-9A-Za-z-]{10,}/g },
  { category: 'npm_token_spaced', regex: /npm_[A-Za-z0-9]{30,}/g },
  { category: 'huggingface_token_spaced', regex: /hf_[A-Za-z0-9]{20,}/g },
  { category: 'sendgrid_key_spaced', regex: /SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g },
  {
    category: 'jwt_spaced',
    regex: /eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{10,}/g,
    validate: isValidJwt,
  },
  {
    category: 'bearer_token_spaced',
    regex: /Bearer[A-Za-z0-9._~+/=-]{16,}/g,
    validate: (m) => /\d/.test(m.slice(6)) && shannonEntropy(m.slice(6)) >= 3.5,
  },
];

/**
 * Detects secrets split with inline spaces/tabs (e.g. "sk_live_ 51AbCd... GhIj..."
 * or "A K I A I O S F O D N N 7 E X A M P L E") while requiring a token boundary
 * in the original line so substrings inside prose words like "disk-based" never match,
 * and trimming trailing lowercase English words after a valid spaced key.
 */
function findSpacedSecrets(text: string, knownSpans: MatchSpan[]): MatchSpan[] {
  const spans: MatchSpan[] = [];
  let lineOffset = 0;

  for (const line of text.split('\n')) {
    const chars: string[] = [];
    const map: number[] = [];

    for (let i = 0; i < line.length; i++) {
      const ch = line[i]!;
      if (ch === ' ' || ch === '\t' || ch === '\r') continue;
      chars.push(ch);
      map.push(lineOffset + i);
    }

    const compact = chars.join('');
    if (compact.length >= 16) {
      for (const spec of DESPACED_PATTERNS) {
        spec.regex.lastIndex = 0;
        for (const match of compact.matchAll(spec.regex)) {
          const compactStart = match.index ?? 0;
          const compactEnd = compactStart + match[0].length;
          const origStart = map[compactStart]!;
          let origEnd = map[compactEnd - 1]! + 1;

          // Must start at a real token boundary in original text (not mid-word like "disk-")
          const prevOrig = origStart > 0 ? text[origStart - 1] : undefined;
          if (prevOrig && /[A-Za-z0-9_]/.test(prevOrig)) continue;

          // Skip if an unspaced known span already starts at this exact position
          if (knownSpans.some((k) => origStart >= k.start && origStart < k.end)) continue;

          // Trim trailing space-separated lowercase prose words (e.g. "... WxYz is active")
          let origSlice = text.slice(origStart, origEnd);
          while (/\s+[a-z]{2,}$/.test(origSlice)) {
            const trimmed = origSlice.replace(/\s+[a-z]{2,}$/, '');
            const compactTrimmed = trimmed.replace(/[ \t\r]+/g, '');
            spec.regex.lastIndex = 0;
            const recheck = spec.regex.exec(compactTrimmed);
            if (!recheck || recheck.index !== 0 || recheck[0].length !== compactTrimmed.length) {
              break;
            }
            origSlice = trimmed;
            origEnd = origStart + trimmed.length;
          }

          // Only report if there actually were spaces inside the matched span
          if (!/[ \t]/.test(origSlice)) continue;

          const compactFinal = origSlice.replace(/[ \t\r]+/g, '');
          if (spec.validate && !spec.validate(compactFinal)) continue;

          spans.push({
            start: origStart,
            end: origEnd,
            match: origSlice,
            category: spec.category,
          });
        }
      }
    }

    lineOffset += line.length + 1;
  }

  return spans;
}

const STRING_CONCAT_RE =
  /(["'`])([^"'`\n\\]{2,})\1(?:\s*[+,]\s*(["'`])([^"'`\n\\]{2,})\3)+/g;

function findSplitSecrets(
  text: string,
  entropyThreshold: number,
  minEntropyLength: number,
): MatchSpan[] {
  const spans: MatchSpan[] = [];

  // 1. Quoted concatenation: "sk_live_..." + "51AbCd..." or ['ghp_', '1234...']
  STRING_CONCAT_RE.lastIndex = 0;
  for (const match of text.matchAll(STRING_CONCAT_RE)) {
    const expr = match[0];
    const start = match.index ?? 0;
    const pieces: string[] = [];
    for (const part of expr.matchAll(/(["'`])([^"'`\n\\]{2,})\1/g)) {
      if (part[2]) pieces.push(part[2]);
    }
    const joined = pieces.join('');
    if (joined.length < 16) continue;

    const known = findKnownShapeSpans(joined);
    const entropy = findHighEntropySpans(joined, known, entropyThreshold, minEntropyLength);
    const all = [...known, ...entropy];
    if (all.length > 0) {
      spans.push({
        start,
        end: start + expr.length,
        match: expr,
        category: `${all[0]!.category}_split`,
      });
    }
  }

  // 2. Multi-line split secrets: consecutive lines ending/starting with partial token chunks
  //    (e.g. "sk-proj-abc123\ndef456..." or "part1: ghp_abc\npart2: def...")
  const lines = text.split('\n');
  const lineStarts: number[] = [];
  let acc = 0;
  for (const line of lines) {
    lineStarts.push(acc);
    acc += line.length + 1;
  }

  const LINE_PREFIX_STRIP = /^\s*(?:part\s*\d+\s*[:=]\s*|["'`]|\/\/\s*|#\s*)?/i;
  const LINE_SUFFIX_STRIP = /[\s"'`+\\,;]+$/;

  for (let i = 0; i < lines.length; i++) {
    let combined = '';
    const pieces: Array<{ lineIdx: number; text: string; startInLine: number; endInLine: number }> = [];

    for (let j = i; j < Math.min(lines.length, i + 4); j++) {
      const rawLine = lines[j]!.replace(/\r$/, '');
      const leadLen = rawLine.match(LINE_PREFIX_STRIP)?.[0].length ?? 0;
      const trimmedRight = rawLine.replace(LINE_SUFFIX_STRIP, '');
      if (trimmedRight.length <= leadLen) break;

      let chunk = trimmedRight.slice(leadLen);
      let chunkStartInLine = leadLen;
      // If first line has prose/assignment before the last token, take only its trailing token
      if (j === i) {
        const lastTokenMatch = chunk.match(/([A-Za-z0-9_./+=-]+)$/);
        if (!lastTokenMatch) break;
        chunkStartInLine += chunk.length - lastTokenMatch[1]!.length;
        chunk = lastTokenMatch[1]!;
      } else {
        // Continuation line must be a single token chunk (no internal spaces)
        if (/\s/.test(chunk) || !/^[A-Za-z0-9_./+=-]+$/.test(chunk)) break;
      }

      pieces.push({
        lineIdx: j,
        text: chunk,
        startInLine: chunkStartInLine,
        endInLine: chunkStartInLine + chunk.length,
      });
      combined += chunk;

      if (pieces.length >= 2) {
        const known = findKnownShapeSpans(combined);
        if (known.length > 0) {
          const first = pieces[0]!;
          const last = pieces[pieces.length - 1]!;
          const origStart = lineStarts[first.lineIdx]! + first.startInLine;
          const origEnd = lineStarts[last.lineIdx]! + last.endInLine;
          spans.push({
            start: origStart,
            end: origEnd,
            match: text.slice(origStart, origEnd),
            category: `${known[0]!.category}_multiline`,
          });
          i = j;
          break;
        }
      }
    }
  }

  return spans;
}

function printableAsciiRatio(str: string): number {
  if (str.length === 0) return 0;
  let printable = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if ((code >= 32 && code <= 126) || code === 9 || code === 10 || code === 13) {
      printable++;
    }
  }
  return printable / str.length;
}

function decodeBase64Flexible(token: string): string | undefined {
  if (token.length < 16 || token.length % 4 === 1) return undefined;
  try {
    const encoding = /[-_]/.test(token) && !/[+/]/.test(token) ? 'base64url' : 'base64';
    const buf = Buffer.from(token, encoding);
    if (buf.length < 10) return undefined;
    const decoded = buf.toString('utf8');
    if (printableAsciiRatio(decoded) < 0.85) return undefined;
    return decoded;
  } catch {
    return undefined;
  }
}

function decodeHexToken(token: string): string | undefined {
  const clean = token.startsWith('0x') || token.startsWith('0X') ? token.slice(2) : token;
  if (clean.length < 24 || clean.length % 2 !== 0) return undefined;
  const buf = Buffer.from(clean, 'hex');
  const decoded = buf.toString('utf8');
  if (printableAsciiRatio(decoded) < 0.9) return undefined;
  return decoded;
}

function safeDecodePercent(text: string): string {
  return text.replace(/(?:%[0-9A-Fa-f]{2})+/g, (seq) => {
    try {
      return decodeURIComponent(seq);
    } catch {
      return seq;
    }
  });
}

function safeDecodeEscapes(text: string): string {
  return text
    .replace(/\\x([0-9A-Fa-f]{2})/g, (_, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    )
    .replace(/\\u([0-9A-Fa-f]{4})/g, (_, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    );
}

function findEncodedSecrets(text: string): MatchSpan[] {
  const spans: MatchSpan[] = [];

  // 1. Base64 / Base64url tokens
  for (const match of text.matchAll(/(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/_=-])/g)) {
    const token = match[0];
    const decoded = decodeBase64Flexible(token);
    if (!decoded) continue;
    const inner = findKnownShapeSpans(decoded);
    if (inner.length > 0) {
      const start = match.index ?? 0;
      spans.push({
        start,
        end: start + token.length,
        match: token,
        category: `${inner[0]!.category}_base64`,
      });
    }
  }

  // 2. Hex-encoded secrets
  for (const match of text.matchAll(/\b(?:0x)?[0-9a-fA-F]{24,}\b/g)) {
    const token = match[0];
    const decoded = decodeHexToken(token);
    if (!decoded) continue;
    const inner = findKnownShapeSpans(decoded);
    if (inner.length > 0) {
      const start = match.index ?? 0;
      spans.push({
        start,
        end: start + token.length,
        match: token,
        category: `${inner[0]!.category}_hex`,
      });
    }
  }

  // 3. URL-encoded (%XX) secrets per non-whitespace token
  if (/%[0-9A-Fa-f]{2}/.test(text)) {
    for (const match of text.matchAll(/\S*%[0-9A-Fa-f]{2}\S*/g)) {
      const token = match[0];
      const decoded = safeDecodePercent(token);
      if (decoded === token) continue;
      const inner = findKnownShapeSpans(decoded);
      if (inner.length > 0) {
        const start = match.index ?? 0;
        spans.push({
          start,
          end: start + token.length,
          match: token,
          category: `${inner[0]!.category}_urlencoded`,
        });
      }
    }
  }

  // 4. \xHH / \uHHHH escaped secrets per line
  if (/\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4})/.test(text)) {
    let offset = 0;
    for (const line of text.split('\n')) {
      if (/\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4})/.test(line)) {
        const decoded = safeDecodeEscapes(line);
        const inner = findKnownShapeSpans(decoded);
        if (inner.length > 0) {
          spans.push({
            start: offset,
            end: offset + line.length,
            match: line,
            category: `${inner[0]!.category}_escaped`,
          });
        }
      }
      offset += line.length + 1;
    }
  }

  return spans;
}

/**
 * Finds API keys, bearer/basic tokens, JWTs, PEM private keys, DB credentials,
 * high-entropy random tokens, and adversarial obfuscated variants (spaced,
 * split across concats/lines, or base64/hex/URL-encoded).
 */
export function findSecrets(
  text: string,
  options: Pick<SecretsGuardOptions, 'entropyThreshold' | 'minEntropyLength'> = {},
): MatchSpan[] {
  const entropyThreshold = options.entropyThreshold ?? DEFAULT_ENTROPY_THRESHOLD;
  const minEntropyLength = options.minEntropyLength ?? DEFAULT_MIN_ENTROPY_LENGTH;

  const known = findKnownShapeSpans(text);
  const zeroWidth = findZeroWidthHiddenSpans(text);
  const spaced = findSpacedSecrets(text, known);
  const split = findSplitSecrets(text, entropyThreshold, minEntropyLength);
  const encoded = findEncodedSecrets(text);

  const structuralSpans = [...known, ...zeroWidth, ...spaced, ...split, ...encoded];
  const entropySpans = findHighEntropySpans(text, structuralSpans, entropyThreshold, minEntropyLength);

  return [...structuralSpans, ...entropySpans];
}
