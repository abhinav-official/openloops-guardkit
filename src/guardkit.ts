import type { Agent } from 'openloops/core';
import { inputGuards as openloopsInputGuards, type Guard } from 'openloops/guardrails';
import type { Chat } from 'openloops/chats';
import { blockIban, createIbanGuard, redactIban } from './guards/block-iban';
import { blockPhone, createPhoneGuard, redactPhone } from './guards/block-phone';
import { blockSecrets, createSecretsGuard, redactSecrets } from './guards/block-secrets';
import { redactedMessageByChat } from './redact';
import type {
  GuardFactoryOptions,
  GuardkitOptions,
  GuardkitSet,
  RedactGuardkitSet,
  SecretsGuardOptions,
} from './types';

const hookedAgents = new WeakSet<Agent>();

/**
 * Ready-made input guards matching `openloops/guardrails`'s `inputGuards` shape.
 */
export const inputGuards: GuardkitSet = {
  blockPhone,
  blockSecrets,
  blockIban,
};

/**
 * Ready-made redact-mode input guards that mask sensitive values and allow the run to continue.
 */
export const redactGuards: RedactGuardkitSet = {
  redactPhone,
  redactSecrets,
  redactIban,
};

function mergeGuardOptions<T extends GuardFactoryOptions>(
  base: Pick<GuardkitOptions, 'mode' | 'onRedact'>,
  override?: boolean | T,
): T | undefined {
  if (override === false) return undefined;
  const specific = typeof override === 'object' ? override : ({} as T);
  return {
    ...specific,
    mode: specific.mode ?? base.mode ?? 'block',
    onRedact: specific.onRedact ?? base.onRedact,
  } as T;
}

/**
 * Builds the configured list of guardkit input guards (secrets -> IBAN -> phone).
 */
export function createGuardkitGuards(options: GuardkitOptions = {}): Guard<'input'>[] {
  const guards: Guard<'input'>[] = [];
  const base = { mode: options.mode, onRedact: options.onRedact };

  const secretsOpts = mergeGuardOptions<SecretsGuardOptions>(base, options.guards?.secrets);
  if (secretsOpts) {
    guards.push(createSecretsGuard(secretsOpts));
  }

  const ibanOpts = mergeGuardOptions<GuardFactoryOptions>(base, options.guards?.iban);
  if (ibanOpts) {
    guards.push(createIbanGuard(ibanOpts));
  }

  const phoneOpts = mergeGuardOptions<GuardFactoryOptions>(base, options.guards?.phone);
  if (phoneOpts) {
    guards.push(createPhoneGuard(phoneOpts));
  }

  if (options.includeBuiltins) {
    guards.push(
      openloopsInputGuards.blockCode,
      openloopsInputGuards.blockEmail,
      openloopsInputGuards.blockCard,
    );
  }

  return guards;
}

function ensureRedactionSyncHook(agent: Agent): void {
  if (hookedAgents.has(agent)) return;
  hookedAgents.add(agent);

  agent.addHook('pre_execution', () => {
    const internal = agent as unknown as {
      currentChat?: Chat;
      currentMessage?: string;
    };
    const chat = internal.currentChat;
    if (!chat) return;

    const redacted = redactedMessageByChat.get(chat);
    if (redacted !== undefined) {
      internal.currentMessage = redacted;
      redactedMessageByChat.delete(chat);
    }
  });
}

/**
 * Registers all guardkit input guards onto an `openloops` `Agent` in a single call.
 * When `mode: 'redact'` is enabled for any guard, also attaches a `pre_execution`
 * hook so `agent.currentMessage` and `skillParams.userMessage` receive the masked
 * text before the agent loop runs.
 */
export function addGuardkit(agent: Agent, options: GuardkitOptions = {}): Agent {
  const guards = createGuardkitGuards(options);
  for (const guard of guards) {
    agent.addGuard(guard);
  }

  const usesRedact =
    options.mode === 'redact' ||
    (typeof options.guards?.secrets === 'object' && options.guards.secrets.mode === 'redact') ||
    (typeof options.guards?.iban === 'object' && options.guards.iban.mode === 'redact') ||
    (typeof options.guards?.phone === 'object' && options.guards.phone.mode === 'redact');

  if (usesRedact) {
    ensureRedactionSyncHook(agent);
  }

  return agent;
}
