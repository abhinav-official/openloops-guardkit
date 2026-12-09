import type { Guard } from 'openloops/guardrails';
import { findIbans } from '../detectors/iban';
import { createDetectorGuard } from '../redact';
import type { GuardFactoryOptions } from '../types';

const DEFAULT_IBAN_REPLY = 'Please do not share IBAN numbers in this conversation.';

export function createIbanGuard(options: GuardFactoryOptions = {}): Guard<'input'> {
  const mode = options.mode ?? 'block';
  return createDetectorGuard({
    name: mode === 'redact' ? 'redact_iban' : 'block_iban',
    description:
      mode === 'redact'
        ? 'Redacts IBAN numbers before the model sees the message'
        : 'Blocks messages that contain an IBAN',
    reply: options.reply ?? DEFAULT_IBAN_REPLY,
    mode,
    defaultRedactWith: '[REDACTED:iban]',
    redactWith: options.redactWith,
    onRedact: options.onRedact,
    detect: findIbans,
    reasonPrefix: 'IBAN number',
  });
}

export const blockIban: Guard<'input'> = createIbanGuard({ mode: 'block' });
export const redactIban: Guard<'input'> = createIbanGuard({ mode: 'redact' });
