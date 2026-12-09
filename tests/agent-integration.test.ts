import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Agent } from 'openloops/core';
import { Chat } from 'openloops/chats';
import {
  addGuardkit,
  blockIban,
  blockPhone,
  blockSecrets,
  createGuardkitGuards,
  inputGuards,
  redactGuards,
  type RedactionEvent,
} from '../src';
import { CLEAN_CORPUS } from './clean-corpus';
import { joinParts, makeActor, RecordingLoop } from './helpers';

describe('openloops Agent integration (no model key, no database)', () => {
  beforeEach(() => {
    vi.spyOn(Agent, 'createChatSession').mockImplementation(async (_actor, loop, orgId) =>
      Chat.withDefaults(loop?.name, orgId),
    );
    vi.spyOn(
      Agent.prototype as unknown as { getWorkspace: () => unknown },
      'getWorkspace',
    ).mockReturnValue({});
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('exposes inputGuards and redactGuards namespaces matching openloops shape', () => {
    expect(Object.keys(inputGuards).sort()).toEqual(['blockIban', 'blockPhone', 'blockSecrets']);
    expect(Object.keys(redactGuards).sort()).toEqual([
      'redactIban',
      'redactPhone',
      'redactSecrets',
    ]);
    expect(inputGuards.blockPhone).toBe(blockPhone);
    expect(inputGuards.blockSecrets).toBe(blockSecrets);
    expect(inputGuards.blockIban).toBe(blockIban);
  });

  it('blocks sensitive input via agent.addGuard before the loop runs', async () => {
    const loop = new RecordingLoop();
    const agent = new Agent({ loop });
    agent.addGuard(blockPhone);
    agent.addGuard(blockSecrets);
    agent.addGuard(blockIban);

    const res = await agent.run({
      input: { message: joinParts('My key is ', 'sk', '_live_', '51AbCdEfGhIjKlMnOpQrStUvWxYz') },
      actor: makeActor(),
    });

    expect(loop.seenContexts).toHaveLength(0);
    expect(res.data?.lastAnswer).toBeUndefined();
    const messages = res.data?.messages ?? [];
    expect(messages[0]?.excludeFromContext).toBe(true);
    expect(messages[1]?.content).toContain(blockSecrets.reply);
    expect(messages[1]?.content).toContain(`Ref: ${blockSecrets.ref}`);
  });

  it('addGuardkit registers all guards in one call in block mode', async () => {
    const loop = new RecordingLoop();
    const agent = addGuardkit(new Agent({ loop }));

    const blockedPhone = await agent.run({
      input: { message: 'Call +1 415-555-0199' },
      actor: makeActor(),
    });
    expect(loop.seenContexts).toHaveLength(0);
    expect(blockedPhone.data?.messages?.at(-1)?.content).toContain(`Ref: ${blockPhone.ref}`);

    const blockedIban = await agent.run({
      input: { message: 'Wire to DE89 3704 0044 0532 0130 00' },
      actor: makeActor(),
    });
    expect(loop.seenContexts).toHaveLength(0);
    expect(blockedIban.data?.messages?.at(-1)?.content).toContain(`Ref: ${blockIban.ref}`);

    const clean = await agent.run({
      input: { message: 'Summarize open invoices for Q4.' },
      actor: makeActor(),
    });
    expect(loop.seenContexts).toHaveLength(1);
    expect(clean.data?.lastAnswer).toBe('ECHO:Summarize open invoices for Q4.');
  });

  it('addGuardkit in redact mode masks secrets, IBANs, and phones and lets the run continue', async () => {
    const loop = new RecordingLoop();
    const events: RedactionEvent[] = [];
    const agent = addGuardkit(new Agent({ loop }), {
      mode: 'redact',
      onRedact: (event) => events.push(event),
    });

    const res = await agent.run({
      input: {
        message: joinParts(
          'Use sk-proj-',
          'AbCdEf123456GhIjKl789012MnOpQr345678, wire DE89 3704 0044 0532 0130 00, or call +1 415-555-0199.',
        ),
      },
      actor: makeActor(),
    });

    const expected =
      'Use [REDACTED:secret], wire [REDACTED:iban], or call [REDACTED:phone].';

    expect(loop.seenContexts).toHaveLength(1);
    expect(loop.seenContexts[0]).toEqual({
      currentMessage: expected,
      skillUserMessage: expected,
      lastUserChatMessage: expected,
    });
    expect(res.data?.lastAnswer).toBe(`ECHO:${expected}`);
    expect(events.map((e) => e.guard)).toEqual(['redact_secrets', 'redact_iban', 'redact_phone']);

    // Follow-up clean turn on the same Agent must pass unmodified
    const followUp = await agent.run({
      input: { message: 'Thanks, confirmed.' },
      actor: makeActor(),
    });
    expect(loop.seenContexts).toHaveLength(2);
    expect(loop.seenContexts[1]?.currentMessage).toBe('Thanks, confirmed.');
    expect(followUp.data?.lastAnswer).toBe('ECHO:Thanks, confirmed.');
  });

  it('redact mode proof: one message holds a secret, an IBAN, and a phone number together; run continues and loop receives all three masks with none of the three raw values', async () => {
    const loop = new RecordingLoop();
    const agent = addGuardkit(new Agent({ loop }), { mode: 'redact' });
    const secret = joinParts('sk', '_live_', '51AbCdEfGhIjKlMnOpQrStUvWxYz');
    const iban = 'DE89 3704 0044 0532 0130 00';
    const phone = '+1 415-555-0199';
    const inputMessage = `Use ${secret}, wire ${iban}, call ${phone} now.`;
    const expected = `Use [REDACTED:secret], wire [REDACTED:iban], call [REDACTED:phone] now.`;

    const res = await agent.run({
      input: { message: inputMessage },
      actor: makeActor(),
    });

    expect(loop.seenContexts).toHaveLength(1);
    expect(loop.seenContexts[0]).toEqual({
      currentMessage: expected,
      skillUserMessage: expected,
      lastUserChatMessage: expected,
    });
    expect(res.data?.lastAnswer).toBe(`ECHO:${expected}`);

    const seen = loop.seenContexts[0]!;
    expect(seen.currentMessage).toContain('[REDACTED:secret]');
    expect(seen.currentMessage).toContain('[REDACTED:iban]');
    expect(seen.currentMessage).toContain('[REDACTED:phone]');
    expect(seen.currentMessage).not.toContain(secret);
    expect(seen.currentMessage).not.toContain(iban);
    expect(seen.currentMessage).not.toContain(phone);
  });

  it('redacts adversarial spaced, split, and encoded secrets inside an Agent run', async () => {
    const loop = new RecordingLoop();
    const agent = addGuardkit(new Agent({ loop }), { mode: 'redact' });

    const b64Secret = Buffer.from(joinParts('sk', '_live_', '51AbCdEfGhIjKlMnOpQrStUvWxYz')).toString('base64');
    await agent.run({
      input: { message: `Check token ${b64Secret} and "AKIAIOSF" + "ODNN7EXAMPLE".` },
      actor: makeActor(),
    });

    expect(loop.seenContexts).toHaveLength(1);
    expect(loop.seenContexts[0]!.currentMessage).toBe(
      'Check token [REDACTED:secret] and [REDACTED:secret].',
    );
  });

  it('supports passing createGuardkitGuards directly into Agent constructor', async () => {
    const loop = new RecordingLoop();
    const agent = new Agent({
      loop,
      guards: createGuardkitGuards(),
    });

    for (const cleanText of CLEAN_CORPUS.slice(0, 5)) {
      const res = await agent.run({
        input: { message: cleanText },
        actor: makeActor(),
      });
      expect(res.data?.lastAnswer).toBe(`ECHO:${cleanText}`);
    }
    expect(loop.seenContexts).toHaveLength(5);
  });

  it('supports selective guard overrides and openloops built-in guards via addGuardkit', async () => {
    const loop = new RecordingLoop();
    const agent = addGuardkit(new Agent({ loop }), {
      mode: 'redact',
      includeBuiltins: true,
      guards: {
        phone: false,
        secrets: { redactWith: '***' },
      },
    });

    // Phone is disabled, secret is redacted with custom mask
    const ok = await agent.run({
      input: { message: joinParts('Call +1 415-555-0199 with ', 'sk', '_live_', '51AbCdEfGhIjKlMnOpQrStUvWxYz') },
      actor: makeActor(),
    });
    expect(ok.data?.lastAnswer).toBe('ECHO:Call +1 415-555-0199 with ***');

    // Built-in openloops blockEmail still blocks
    const blockedEmail = await agent.run({
      input: { message: 'Email me at alice@example.com' },
      actor: makeActor(),
    });
    expect(loop.seenContexts).toHaveLength(1);
    expect(blockedEmail.data?.lastAnswer).toBeUndefined();
    expect(blockedEmail.data?.messages?.at(-1)?.content).toContain(
      'Please do not share email addresses',
    );
  });
});
