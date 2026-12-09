import { describe, expect, it } from 'vitest';
import { Guard } from 'openloops/guardrails';
import {
  blockSecrets,
  createSecretsGuard,
  findSecrets,
  redactSecrets,
  shannonEntropy,
} from '../src';
import { CLEAN_CORPUS } from './clean-corpus';
import { joinParts, makeGuardContext } from './helpers';

function makeJwt(headerObj: Record<string, unknown>, payloadObj: Record<string, unknown>): string {
  const h = Buffer.from(JSON.stringify(headerObj)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  return `${h}.${p}.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c`;
}

describe('Secrets detection and blockSecrets guard', () => {
  it('matches openloops Guard<"input"> interface and supports withReply', () => {
    expect(blockSecrets).toBeInstanceOf(Guard);
    expect(blockSecrets.name).toBe('block_secrets');
    expect(blockSecrets.type).toBe('input');
    expect(blockSecrets.ref).toBe(Guard.refFor('input', 'block_secrets'));

    const custom = blockSecrets.withReply('Never paste API keys here.');
    expect(custom.reply).toBe('Never paste API keys here.');
    expect(custom.ref).toBe(blockSecrets.ref);
  });

  it('calculates Shannon entropy accurately', () => {
    expect(shannonEntropy('')).toBe(0);
    expect(shannonEntropy('aaaaaaaaaa')).toBe(0);
    expect(shannonEntropy('ab')).toBeCloseTo(1, 5);
    expect(shannonEntropy('k9XmP2vQ8rL4nT7wZ1bC6yH3jD5sF0gA')).toBeGreaterThan(4.5);
  });

  it.each([
    ['OpenAI project key', joinParts('OPENAI_API_KEY=sk-proj-', 'AbCdEf123456GhIjKl789012MnOpQr345678')],
    ['Anthropic key', joinParts('Use ', 'sk-ant-', 'api03-AbCdEf123456GhIjKl789012MnOpQr345678')],
    ['Stripe live key', joinParts('sk', '_live_', '51AbCdEfGhIjKlMnOpQrStUvWxYz')],
    ['GitHub PAT', joinParts('ghp', '_', '1234567890abcdefghij1234567890abcdefghij')],
    ['GitHub fine-grained PAT', joinParts('github_pat_', '11ABCDEFG0123456789_abcdefghijklmnopqrstuvwx')],
    ['AWS access key ID', joinParts('aws key is ', 'AKIA', 'IOSFODNN7EXAMPLE')],
    ['Google API key', joinParts('AIza', 'SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGt688')],
    ['Slack bot token', joinParts('xoxb-', '123456789012', '-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx')],
    ['npm token', joinParts('npm_', '1234567890abcdefghij1234567890abcdefgh')],
    ['SendGrid key', joinParts('SG.', 'abcdefghijklmnop.qrstuvwxyz1234567890')],
    ['Bearer token', 'Authorization: Bearer xY9zK2mP8qL4nR7wB5vC1dF3'],
    ['Valid JWT', `Token: ${makeJwt({ alg: 'HS256', typ: 'JWT' }, { sub: 'usr_42', admin: true })}`],
    [
      'PEM private key block',
      '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF\n-----END RSA PRIVATE KEY-----',
    ],
    ['OpenSSH private key header', '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE='],
    ['Postgres connection URI with password', 'postgres://dbadmin:Sup3rS3cr3t!99@db.prod.internal:5432/app'],
    ['Generic secret assignment', 'client_secret="9fK2mP8xQ4vL7nR3wZ6tB1yC5"'],
    ['High-entropy unknown random token', 'Use token k9XmP2vQ8rL4nT7wZ1bC6yH3jD5sF0gA9 in header'],
    ['Unknown label assignment with known secret shape', joinParts('SEKRET=sk-', '1234abcd-5678-efgh-90ab-cdef12345678')],
  ])('blocks known and high-entropy secrets (%s)', async (_label, message) => {
    const result = await blockSecrets.run(makeGuardContext(message));
    expect(result.passed).toBe(false);
    expect(result.reason).toContain('Secret material');
  });

  describe('adversarial cases', () => {
    it.each([
      ['Spaces inside Stripe key', joinParts('My key: ', 'sk_live_ ', '51AbCdEf GhIjKlMn OpQrStUv WxYz')],
      ['Character-spaced OpenAI key', 's k - p r o j - A b C d E f 1 2 3 4 5 6 G h I j K l 7 8 9 0 1 2'],
      ['Character-spaced AWS key', 'A K I A I O S F O D N N 7 E X A M P L E'],
      ['Spaced Bearer token', 'B e a r e r  x Y 9 z K 2 m P 8 q L 4 n R 7 w B 5'],
      ['Spaced PEM header', '----- B E G I N   P R I V A T E   K E Y -----'],
    ])('catches secrets with spaces (%s)', async (_label, message) => {
      const result = await blockSecrets.run(makeGuardContext(message));
      expect(result.passed).toBe(false);
    });

    it.each([
      ['Quoted + concatenation', joinParts('const k = "sk_live_51AbCdEf" + "GhIjKlMnOpQrStUvWxYz";')],
      ['Array comma split', joinParts("const k = ['", 'ghp_1234567890abcd', "', '", 'efghij1234567890abcdefghij', "'];")],
      ['Multi-line token wrap', joinParts('sk-proj-', 'AbCdEf123456\nGhIjKl789012MnOpQr345678')],
      [
        'Labeled multi-line parts',
        joinParts('part1: ghp_1234567890abcd\npart2: ', 'efghij1234567890abcdefghij'),
      ],
      ['Zero-width character injection', joinParts('Key: ', 'sk_live_', '\u200B', '51AbCdEf', '\u200C', 'GhIjKlMnOpQrStUv')],
    ])('catches split secrets (%s)', async (_label, message) => {
      const result = await blockSecrets.run(makeGuardContext(message));
      expect(result.passed).toBe(false);
    });

    it.each([
      [
        'Base64-encoded Stripe key',
        `Payload: ${Buffer.from(joinParts('sk', '_live_', '51AbCdEfGhIjKlMnOpQrStUvWxYz')).toString('base64')}`,
      ],
      [
        'Base64url-encoded GitHub PAT',
        `Payload: ${Buffer.from(joinParts('ghp', '_', '1234567890abcdefghij1234567890abcdefghij')).toString('base64url')}`,
      ],
      [
        'Hex-encoded AWS key',
        `Hex: ${Buffer.from('AKIA' + 'IOSFODNN7EXAMPLE').toString('hex')}`,
      ],
      [
        'URL-encoded Bearer + OpenAI key',
        joinParts('Header: Bearer%20sk-proj-', 'AbCdEf123456GhIjKl789012MnOpQr345678'),
      ],
      [
        'Hex-escaped key in string',
        'const s = "\\x73\\x6b_live_51AbCdEfGhIjKlMnOpQrStUv";',
      ],
    ])('catches encoded secrets (%s)', async (_label, message) => {
      const result = await blockSecrets.run(makeGuardContext(message));
      expect(result.passed).toBe(false);
    });
  });

  it('rejects non-JSON eyJ lookalikes cleanly', () => {
    const fakeJwt = 'eyJnotjson.eyJalsonotjson.signature';
    expect(findSecrets(fakeJwt)).toHaveLength(0);
  });

  it('does not swallow trailing prose words when redacting spaced secrets', async () => {
    const ctx = makeGuardContext(joinParts('My key: ', 'sk_live_ ', '51AbCdEf GhIjKlMn OpQrStUv WxYz is active'));
    const result = await redactSecrets.run(ctx);
    expect(result.passed).toBe(true);
    expect(ctx.message).toBe('My key: [REDACTED:secret] is active');
  });

  it('redacts secrets including adversarial variants and does not leak raw value in traces', async () => {
    const secret = joinParts('sk-proj-', 'AbCdEf123456GhIjKl789012MnOpQr345678');
    const ctx = makeGuardContext(`Please use ${secret} in production.`);
    const result = await redactSecrets.run(ctx);

    expect(result.passed).toBe(true);
    expect(ctx.message).toBe('Please use [REDACTED:secret] in production.');
    expect(ctx.skillParams.userMessage).toBe('Please use [REDACTED:secret] in production.');

    const traces = ctx.chat.drainTraces();
    expect(traces).toHaveLength(1);
    expect(traces[0]!.reasoning).not.toContain(secret);
  });

  it('supports configurable entropy threshold in createSecretsGuard', async () => {
    const strictGuard = createSecretsGuard({ entropyThreshold: 5.5 });
    const mediumEntropy = 'k9XmP2vQ8rL4nT7wZ1bC6yH3jD5sF0gA';
    const result = await strictGuard.run(makeGuardContext(mediumEntropy));
    expect(result.passed).toBe(true);
  });

  it('does not block clean assignment with no known secret shape', async () => {
    const result = await blockSecrets.run(makeGuardContext('COLOR=sk-blue-1234'));
    expect(result.passed).toBe(true);
  });

  it('passes every entry in the clean text corpus', async () => {
    for (const text of CLEAN_CORPUS) {
      const result = await blockSecrets.run(makeGuardContext(text));
      expect(result.passed, `False positive secret on: ${text}`).toBe(true);
    }
  });
});

describe('stated-miss tests (documented behavior)', () => {
  it('detects ROT13-encoded Stripe key via entropy/decoded checks (not a documented miss)', () => {
    const rot13 = (s: string) =>
      s.replace(/[A-Za-z]/g, (c) => {
        const base = c <= 'Z' ? 65 : 97;
        return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
      });
    const stripeKey = joinParts('sk', '_live_', '51AbCdEfGhIjKlMnOpQrStUvWxYz');
    const encoded = rot13(stripeKey);
    const spans = findSecrets(encoded);
    expect(spans.length).toBeGreaterThan(0);
  });

  it('detects a secret split across 5 labeled lines (multiline join catches it; not a documented miss)', () => {
    const message = [
      'part1: sk_live_51AbCd',
      'part2: EfGhIj',
      'part3: KlMnOp',
      'part4: QrStUv',
      'part5: WxYz',
    ].join('\n');
    const spans = findSecrets(message);
    expect(spans.length).toBeGreaterThan(0);
  });
});
