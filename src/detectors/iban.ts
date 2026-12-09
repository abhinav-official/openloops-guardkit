import type { MatchSpan } from '../types';

/**
 * ISO 13616 IBAN lengths by two-letter country code.
 */
export const IBAN_COUNTRY_LENGTHS: Readonly<Record<string, number>> = {
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22,
  BH: 22, BI: 27, BR: 29, BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24,
  DE: 22, DJ: 27, DK: 18, DO: 28, EE: 20, EG: 29, ES: 24, FI: 18,
  FK: 18, FO: 18, FR: 27, GB: 22, GE: 22, GI: 23, GL: 18, GR: 27,
  GT: 28, HN: 28, HR: 21, HU: 28, IE: 22, IL: 23, IQ: 23, IS: 26,
  IT: 27, JO: 30, KW: 30, KZ: 20, LB: 28, LC: 32, LI: 21, LT: 20,
  LU: 20, LV: 21, LY: 25, MC: 27, MD: 24, ME: 22, MK: 19, MN: 20,
  MR: 27, MT: 31, MU: 30, NI: 28, NL: 18, NO: 15, OM: 23, PK: 24,
  PL: 28, PS: 29, PT: 25, QA: 29, RO: 24, RS: 22, RU: 33, SA: 24,
  SC: 31, SD: 18, SE: 24, SI: 19, SK: 24, SM: 27, SO: 23, ST: 25,
  SV: 28, TL: 23, TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, XK: 20,
  YE: 30,
};

/**
 * Computes ISO 7064 Mod 97-10 remainder for a normalized uppercase IBAN.
 * Valid IBANs always produce remainder 1.
 */
export function ibanMod97(normalized: string): number {
  const rearranged = normalized.slice(4) + normalized.slice(0, 4);
  let remainder = 0;

  for (let i = 0; i < rearranged.length; i++) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const value = code - 55; // A=10 .. Z=35
      remainder = (remainder * 100 + value) % 97;
    } else {
      return -1;
    }
  }

  return remainder;
}

/**
 * Validates an IBAN string (spaces/hyphens allowed) using ISO 13616 country
 * lengths, check-digit bounds (02-98), and the ISO 7064 mod-97 checksum.
 */
export function isValidIban(raw: string): boolean {
  const normalized = raw.replace(/[\s-]+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(normalized)) {
    return false;
  }

  const country = normalized.slice(0, 2);
  const expectedLength = IBAN_COUNTRY_LENGTHS[country];
  if (!expectedLength || normalized.length !== expectedLength) {
    return false;
  }

  const checkDigits = Number(normalized.slice(2, 4));
  if (checkDigits < 2 || checkDigits > 98) {
    return false;
  }

  // Every real BBAN includes digits; reject pure-letter coincidences
  const bbanDigits = normalized.slice(4).replace(/\D/g, '').length;
  if (bbanDigits < 4) {
    return false;
  }

  return ibanMod97(normalized) === 1;
}

const IBAN_START = /(?<![A-Za-z0-9])[A-Za-z]{2}[ \t-]?\d{2}(?=[ \t-]?[A-Za-z0-9])/g;
const CHUNK_AFTER = /^(?:[ \t-]+([A-Za-z0-9]{1,30})|([A-Za-z0-9]{11,30}))/;

/**
 * Finds all valid IBAN spans inside arbitrary text, supporting continuous,
 * space-grouped, and hyphen-grouped formatting without swallowing trailing words.
 */
export function findIbans(text: string): MatchSpan[] {
  const spans: MatchSpan[] = [];
  let searchFrom = 0;

  for (const match of text.matchAll(IBAN_START)) {
    const start = match.index ?? 0;
    if (start < searchFrom) continue;

    const headRaw = match[0];
    const headNorm = headRaw.replace(/[ \t-]+/g, '').toUpperCase();
    const country = headNorm.slice(0, 2);
    const expectedLength = IBAN_COUNTRY_LENGTHS[country];
    if (!expectedLength) continue;

    let cursor = start + headRaw.length;
    let normalized = headNorm;
    let matchedEnd: number | undefined;

    // Case 1: unspaced continuous BBAN immediately following country+check digits
    const restImmediate = text.slice(cursor);
    const continuous = restImmediate.match(/^[A-Za-z0-9]+/);
    if (continuous && normalized.length + continuous[0].length === expectedLength) {
      const candidate = text.slice(start, cursor + continuous[0].length);
      if (isValidIban(candidate)) {
        matchedEnd = cursor + continuous[0].length;
      }
    }

    // Case 2: space/hyphen-grouped BBAN chunks (accumulate chunk by chunk to exact length)
    if (matchedEnd === undefined) {
      while (normalized.length < expectedLength) {
        const slice = text.slice(cursor);
        const chunkMatch = slice.match(CHUNK_AFTER);
        if (!chunkMatch) break;

        const chunk = chunkMatch[1] ?? chunkMatch[2];
        if (!chunk) break;

        // Avoid crossing into adjacent tokens when no separator was matched on second+ step
        if (!chunkMatch[1] && normalized.length > 4) break;

        normalized += chunk.toUpperCase();
        cursor += chunkMatch[0].length;

        if (normalized.length === expectedLength) {
          // Ensure the end isn't immediately followed by alphanumeric characters
          const nextChar = text[cursor];
          if (nextChar && /[A-Za-z0-9]/.test(nextChar)) {
            break;
          }
          const candidate = text.slice(start, cursor);
          if (isValidIban(candidate)) {
            matchedEnd = cursor;
          }
          break;
        }
      }
    }

    if (matchedEnd !== undefined) {
      spans.push({
        start,
        end: matchedEnd,
        match: text.slice(start, matchedEnd),
        category: 'iban',
      });
      searchFrom = matchedEnd;
    }
  }

  return spans;
}
