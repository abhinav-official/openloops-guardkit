import type { MatchSpan } from '../types';
import { findIbans } from './iban';
import { parsePhoneNumberFromString } from 'libphonenumber-js/max';

const UNSPACED_E164 = /(?<![A-Za-z0-9_+])\+[1-9]\d{6,14}(?![A-Za-z0-9_])/g;
const FORMATTED_PLUS =
  /(?<![A-Za-z0-9_+])\+[1-9]\d{0,2}(?:[ \t.-]+\(?\d{1,5}\)?){1,5}(?![A-Za-z0-9_])/g;
const FORMATTED_00 =
  /(?<![A-Za-z0-9_])00[1-9]\d{0,2}(?:[ \t.-]+\(?\d{1,5}\)?){2,5}(?![A-Za-z0-9_])/g;
const PAREN_PHONE =
  /(?<![A-Za-z0-9_])(?:\+?1[ \t.-]*)?\(\d{2,5}\)[ \t.-]*\d{2,5}(?:[ \t.-]*\d{2,5}){1,3}(?![A-Za-z0-9_])/g;
const SEPARATED_PHONE =
  /(?<![A-Za-z0-9_.+-])\d{2,5}(?:[ \t.-]\d{2,7}){1,5}(?![A-Za-z0-9_.+-])/g;
const CONTEXTUAL_BARE =
  /\b(?:phone|tel(?:ephone)?|mobile|cell|fax|whatsapp|sms|call|contact|number)\b[^0-9+\n]{0,20}(\+?(?:\(\d{2,5}\)[ \t.-]*)?\d[\d \t.-]{5,18}\d)(?![A-Za-z0-9_])/gi;

function isIpv4(candidate: string): boolean {
  const parts = candidate.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

function isDateLike(candidate: string): boolean {
  if (/^(?:19|20)\d{2}[.-](?:0?[1-9]|1[0-2])[.-](?:0?[1-9]|[12]\d|3[01])$/.test(candidate)) {
    return true;
  }
  if (/^(?:0?[1-9]|[12]\d|3[01])[.-](?:0?[1-9]|1[0-2])[.-](?:19|20)\d{2}$/.test(candidate)) {
    return true;
  }
  return false;
}

function passesLuhn(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = Number(digits[i]);
    if (double) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    double = !double;
  }
  return sum % 10 === 0;
}

function overlapsSpan(start: number, end: number, spans: MatchSpan[]): boolean {
  return spans.some((span) => start < span.end && end > span.start);
}

function isLikelyPhoneWithLib(candidate: string, hasExplicitContext: boolean): boolean {
  if (candidate.startsWith('+')) {
    const pn = parsePhoneNumberFromString(candidate);
    return pn?.isValid() === true;
  }
  if (candidate.startsWith('00')) {
    const pn = parsePhoneNumberFromString('+' + candidate.slice(2));
    return pn?.isValid() === true;
  }
  // Try common defaults when no country code is present
  const pnNoDefault = parsePhoneNumberFromString(candidate);
  if (pnNoDefault?.isValid() === true) return true;
  const pnUs = parsePhoneNumberFromString(candidate, 'US');
  if (pnUs?.isValid() === true) return true;
  const pnGb = parsePhoneNumberFromString(candidate, 'GB');
  if (pnGb?.isValid() === true) return true;
  const pnIn = parsePhoneNumberFromString(candidate, 'IN');
  if (pnIn?.isValid() === true) return true;
  return false;
}

function isValidPhoneCandidate(
  text: string,
  candidate: string,
  start: number,
  end: number,
  ibanSpans: MatchSpan[],
  hasExplicitContext: boolean,
): boolean {
  if (overlapsSpan(start, end, ibanSpans)) return false;

  const digits = candidate.replace(/\D/g, '');
  if (digits.length < 7 || digits.length > 16) return false;

  const hasPlus = candidate.startsWith('+');
  const hasParens = candidate.includes('(') && candidate.includes(')');
  const hasIntl00 = candidate.startsWith('00');

  if (isIpv4(candidate) || isDateLike(candidate)) return false;

  if (/^\d{3}-\d{2}-\d{4}$/.test(candidate)) return false;
  if (candidate.includes('.') && candidate.includes('-')) return false;
  const dotCount = (candidate.match(/\./g) ?? []).length;
  if (dotCount >= 3 && !hasPlus && !hasParens) return false;

  if (!hasPlus && !hasParens && !hasIntl00 && !hasExplicitContext) {
    let left = start;
    while (left > 0 && /[\d \t.-]/.test(text[left - 1]!)) {
      left--;
    }
    let right = end;
    while (right < text.length && /[\d \t.-]/.test(text[right]!)) {
      right++;
    }
    const windowStr = text.slice(left, right);
    const windowDigits = windowStr.replace(/\D/g, '');
    if (windowDigits.length >= 13 && windowDigits.length <= 16 && passesLuhn(windowDigits)) {
      return false;
    }
    if (digits.length >= 13 && digits.length <= 16 && passesLuhn(digits)) {
      return false;
    }
  }

  if (!hasPlus && !hasParens && !hasIntl00 && !hasExplicitContext) {
    const separators = (candidate.match(/[ \t.-]/g) ?? []).length;
    if (separators === 1 && digits.length < 10) return false;
    if (!candidate.includes('-') && !candidate.includes('.') && digits.length < 10) {
      return false;
    }
  }

  const openParens = (candidate.match(/\(/g) ?? []).length;
  const closeParens = (candidate.match(/\)/g) ?? []).length;
  if (openParens !== closeParens) return false;

  if (!isLikelyPhoneWithLib(candidate, hasExplicitContext)) {
    if (hasExplicitContext && digits.length === 7) {
      return true;
    }
    return false;
  }

  return true;
}

function collectPattern(
  text: string,
  regex: RegExp,
  hasExplicitContext: boolean,
  ibanSpans: MatchSpan[],
  spans: MatchSpan[],
): void {
  regex.lastIndex = 0;
  for (const match of text.matchAll(regex)) {
    const full = match[0];
    const target = hasExplicitContext ? (match[1] ?? full) : full;
    const matchIndex = match.index ?? 0;
    const start = hasExplicitContext ? matchIndex + full.lastIndexOf(target) : matchIndex;
    const end = start + target.length;

    if (isValidPhoneCandidate(text, target, start, end, ibanSpans, hasExplicitContext)) {
      spans.push({
        start,
        end,
        match: target,
        category: 'phone',
      });
    }
  }
}

/**
 * Finds phone numbers (E.164, NANP, international formatted, and context-qualified
 * bare numbers) while filtering out IPs, dates, versions, IBANs, and payment cards.
 */
export function findPhones(text: string): MatchSpan[] {
  const ibanSpans = findIbans(text);
  const spans: MatchSpan[] = [];

  collectPattern(text, FORMATTED_PLUS, false, ibanSpans, spans);
  collectPattern(text, UNSPACED_E164, false, ibanSpans, spans);
  collectPattern(text, FORMATTED_00, false, ibanSpans, spans);
  collectPattern(text, PAREN_PHONE, false, ibanSpans, spans);
  collectPattern(text, SEPARATED_PHONE, false, ibanSpans, spans);
  collectPattern(text, CONTEXTUAL_BARE, true, ibanSpans, spans);

  return spans;
}
