export { blockIban, redactIban, createIbanGuard } from './guards/block-iban';
export { blockPhone, redactPhone, createPhoneGuard } from './guards/block-phone';
export { blockSecrets, redactSecrets, createSecretsGuard } from './guards/block-secrets';
export { inputGuards, redactGuards, createGuardkitGuards, addGuardkit } from './guardkit';

export { IBAN_COUNTRY_LENGTHS, ibanMod97, isValidIban, findIbans } from './detectors/iban';
export { findPhones } from './detectors/phone';
export { shannonEntropy, findSecrets } from './detectors/secrets';
export { applyRedactions, mergeSpans } from './redact';

export type {
  GuardMode,
  MatchSpan,
  RedactionEvent,
  RedactReplacer,
  GuardFactoryOptions,
  SecretsGuardOptions,
  GuardkitOptions,
  GuardkitSet,
  RedactGuardkitSet,
} from './types';
