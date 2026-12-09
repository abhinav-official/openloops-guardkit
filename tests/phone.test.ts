import { describe, expect, it } from 'vitest';
import { Guard } from 'openloops/guardrails';
import { blockPhone, createPhoneGuard, findPhones, redactPhone } from '../src';
import { CLEAN_CORPUS } from './clean-corpus';
import { makeGuardContext } from './helpers';

describe('Phone detection and blockPhone guard', () => {
  it('matches openloops Guard<"input"> interface and supports withReply', () => {
    expect(blockPhone).toBeInstanceOf(Guard);
    expect(blockPhone.name).toBe('block_phone');
    expect(blockPhone.type).toBe('input');
    expect(blockPhone.ref).toBe(Guard.refFor('input', 'block_phone'));

    const custom = blockPhone.withReply('Keep phone numbers private.');
    expect(custom.reply).toBe('Keep phone numbers private.');
    expect(custom.ref).toBe(blockPhone.ref);
  });

  it.each([
    ['Unspaced E.164', 'Reach me at +14155550199.'],
    ['Formatted US +1', 'Call +1 415-555-0199 anytime.'],
    ['UK +44', 'Office number: +44 20 7946 0958'],
    ['India +91', 'WhatsApp +91 98765 43210'],
    ['00 international prefix', 'Dial 0044 20 7946 0958 from abroad.'],
    ['Parenthesized NANP', 'My cell is (415) 555-0199.'],
    ['Hyphenated NANP', 'Support: 415-555-0199'],
    ['Dot-separated NANP', 'Fax: 415.555.0199'],
    ['Space-separated NANP', 'Mobile 415 555 0199'],
    ['UK 11-digit mobile', 'Text 07700 900077 later'],
    ['Contextual bare 10-digit', 'My phone is 9876543210'],
    ['Contextual 7-digit hyphenated', 'Call 555-0199 after 5pm'],
  ])('blocks phone numbers (%s)', async (_label, message) => {
    const result = await blockPhone.run(makeGuardContext(message));
    expect(result.passed).toBe(false);
    expect(result.reason).toContain('Phone');
  });

  it.each([
    ['IPv4 address', 'Connect to 192.168.1.100 on port 8080.'],
    ['ISO date', 'Scheduled for 2026-12-09.'],
    ['EU date', 'Invoice date: 09.12.2026'],
    ['Semver / dotted version', 'Running version 2.14.100.3 in prod.'],
    ['Order number', 'Order #1234567890 is ready.'],
    ['Unix timestamp', 'Event ts 1733720000123 logged.'],
    ['US ZIP+4', 'Send mail to 90210-1234.'],
    ['SSN 3-2-4 shape', 'Placeholder 123-45-6789'],
    ['IBAN digits', 'Pay IBAN DE89 3704 0044 0532 0130 00'],
    ['Amex 15-digit Luhn card', 'Card 3782 822463 10005'],
    ['Visa test card 4242 grouped', 'The payment test fixture uses card number 4242 4242 4242 4242.'],
    ['Visa test card 4242 continuous', 'The payment test fixture uses card number 4242424242424242.'],
    ['XXX-XXX-XXXX order id', 'Order ID: 482-193-0047'],
  ])('does not misclassify non-phone numbers (%s)', async (_label, message) => {
    expect(findPhones(message)).toHaveLength(0);
    const result = await blockPhone.run(makeGuardContext(message));
    expect(result.passed).toBe(true);
  });

  it('redacts phone numbers in redact mode and lets run continue', async () => {
    const ctx = makeGuardContext('Call +1 415-555-0199 or (212) 555-0142 for updates.');
    const result = await redactPhone.run(ctx);
    expect(result.passed).toBe(true);
    expect(ctx.message).toBe('Call [REDACTED:phone] or [REDACTED:phone] for updates.');
  });

  it('supports custom redactWith in createPhoneGuard', async () => {
    const guard = createPhoneGuard({ mode: 'redact', redactWith: '<PHONE>' });
    const ctx = makeGuardContext('Mobile: +44 20 7946 0958');
    await guard.run(ctx);
    expect(ctx.message).toBe('Mobile: <PHONE>');
  });

  it('passes every entry in the clean text corpus', async () => {
    for (const text of CLEAN_CORPUS) {
      const result = await blockPhone.run(makeGuardContext(text));
      expect(result.passed, `False positive phone on: ${text}`).toBe(true);
    }
  });
});
