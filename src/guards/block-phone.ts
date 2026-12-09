import type { Guard } from 'openloops/guardrails';
import { findPhones } from '../detectors/phone';
import { createDetectorGuard } from '../redact';
import type { GuardFactoryOptions } from '../types';

const DEFAULT_PHONE_REPLY = 'Please do not share phone numbers in this conversation.';

export function createPhoneGuard(options: GuardFactoryOptions = {}): Guard<'input'> {
  const mode = options.mode ?? 'block';
  return createDetectorGuard({
    name: mode === 'redact' ? 'redact_phone' : 'block_phone',
    description:
      mode === 'redact'
        ? 'Redacts phone numbers before the model sees the message'
        : 'Blocks messages that contain a phone number',
    reply: options.reply ?? DEFAULT_PHONE_REPLY,
    mode,
    defaultRedactWith: '[REDACTED:phone]',
    redactWith: options.redactWith,
    onRedact: options.onRedact,
    detect: findPhones,
    reasonPrefix: 'Phone number',
  });
}

export const blockPhone: Guard<'input'> = createPhoneGuard({ mode: 'block' });
export const redactPhone: Guard<'input'> = createPhoneGuard({ mode: 'redact' });
