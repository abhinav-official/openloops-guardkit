import type { Guard } from 'openloops/guardrails';
import { findSecrets } from '../detectors/secrets';
import { createDetectorGuard } from '../redact';
import type { SecretsGuardOptions } from '../types';

const DEFAULT_SECRETS_REPLY =
  'Please do not share secrets, API keys, tokens, or private keys in this conversation.';

export function createSecretsGuard(options: SecretsGuardOptions = {}): Guard<'input'> {
  const mode = options.mode ?? 'block';
  return createDetectorGuard({
    name: mode === 'redact' ? 'redact_secrets' : 'block_secrets',
    description:
      mode === 'redact'
        ? 'Redacts secrets, API keys, tokens, and private keys before the model sees the message'
        : 'Blocks messages that contain secrets, API keys, tokens, or private keys',
    reply: options.reply ?? DEFAULT_SECRETS_REPLY,
    mode,
    defaultRedactWith: '[REDACTED:secret]',
    redactWith: options.redactWith,
    onRedact: options.onRedact,
    detect: (message) =>
      findSecrets(message, {
        entropyThreshold: options.entropyThreshold,
        minEntropyLength: options.minEntropyLength,
      }),
    reasonPrefix: 'Secret material',
  });
}

export const blockSecrets: Guard<'input'> = createSecretsGuard({ mode: 'block' });
export const redactSecrets: Guard<'input'> = createSecretsGuard({ mode: 'redact' });
