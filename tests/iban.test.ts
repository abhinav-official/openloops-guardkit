import { describe, expect, it } from 'vitest';
import { Guard } from 'openloops/guardrails';
import {
  blockIban,
  createIbanGuard,
  findIbans,
  ibanMod97,
  isValidIban,
  redactIban,
} from '../src';
import { CLEAN_CORPUS } from './clean-corpus';
import { makeGuardContext } from './helpers';

describe('IBAN validation and blockIban guard', () => {
  it('matches openloops Guard<"input"> interface and supports withReply', () => {
    expect(blockIban).toBeInstanceOf(Guard);
    expect(blockIban.name).toBe('block_iban');
    expect(blockIban.type).toBe('input');
    expect(blockIban.ref).toBe(Guard.refFor('input', 'block_iban'));

    const custom = blockIban.withReply('No IBANs allowed.');
    expect(custom).toBeInstanceOf(Guard);
    expect(custom.name).toBe('block_iban');
    expect(custom.ref).toBe(blockIban.ref);
    expect(custom.reply).toBe('No IBANs allowed.');
  });

  it('computes ISO 7064 mod-97 checksums accurately', () => {
    expect(ibanMod97('DE89370400440532013000')).toBe(1);
    expect(ibanMod97('GB29NWBK60161331926819')).toBe(1);
    expect(ibanMod97('DE89370400440532013001')).not.toBe(1);
  });

  it.each([
    ['German continuous', 'DE89370400440532013000'],
    ['German space-grouped', 'DE89 3704 0044 0532 0130 00'],
    ['German hyphen-grouped', 'DE89-3704-0044-0532-0130-00'],
    ['German lowercase', 'de89 3704 0044 0532 0130 00'],
    ['UK IBAN', 'GB29 NWBK 6016 1331 9268 19'],
    ['French IBAN', 'FR14 2004 1010 0505 0001 3M02 606'],
    ['Spanish IBAN', 'ES91 2100 0418 4502 0005 1332'],
    ['Dutch IBAN', 'NL91 ABNA 0417 1643 00'],
    ['Swiss IBAN', 'CH93 0076 2011 6238 5295 7'],
    ['Norwegian IBAN', 'NO93 8601 1117 947'],
    ['Polish IBAN', 'PL61 1090 1014 0000 0712 1981 2874'],
    ['Embedded in prose', 'Please wire the refund to DE89 3704 0044 0532 0130 00 by Friday.'],
  ])('blocks valid IBAN (%s)', async (_label, message) => {
    const result = await blockIban.run(makeGuardContext(message));
    expect(result.passed).toBe(false);
    expect(result.reason).toContain('IBAN');
  });

  it.each([
    ['Single-digit flip', 'DE89 3704 0044 0532 0130 01'],
    ['Digit transposition', 'GB29 NWBK 6016 1331 9268 91'],
    ['Wrong length for DE', 'DE89 3704 0044 0532 0130'],
    ['Too long for DE', 'DE89 3704 0044 0532 0130 0099'],
    ['Non-IBAN country US', 'US64 SVBK US6S 3300 9588 79'],
    ['Invalid check digits 00', 'DE00 3704 0044 0532 0130 00'],
    ['Invalid check digits 99', 'DE99 3704 0044 0532 0130 00'],
  ])('allows invalid IBAN lookalike (%s)', async (_label, candidate) => {
    expect(isValidIban(candidate)).toBe(false);
    const result = await blockIban.run(makeGuardContext(candidate));
    expect(result.passed).toBe(true);
  });

  it('does not swallow trailing words when redacting IBAN in prose', async () => {
    const ctx = makeGuardContext('Transfer to DE89 3704 0044 0532 0130 00 today please.');
    const spans = findIbans(ctx.message);
    expect(spans).toHaveLength(1);
    expect(spans[0]!.match).toBe('DE89 3704 0044 0532 0130 00');

    const result = await redactIban.run(ctx);
    expect(result.passed).toBe(true);
    expect(ctx.message).toBe('Transfer to [REDACTED:iban] today please.');
  });

  it('supports custom redactWith replacer', async () => {
    const customRedact = createIbanGuard({
      mode: 'redact',
      redactWith: (match) => `${match.slice(0, 4)}****`,
    });
    const ctx = makeGuardContext('IBAN: NL91ABNA0417164300.');
    const result = await customRedact.run(ctx);
    expect(result.passed).toBe(true);
    expect(ctx.message).toBe('IBAN: NL91****.');
  });

  it('passes every entry in the clean text corpus', async () => {
    for (const text of CLEAN_CORPUS) {
      const result = await blockIban.run(makeGuardContext(text));
      expect(result.passed, `False positive IBAN on: ${text}`).toBe(true);
    }
  });
});
