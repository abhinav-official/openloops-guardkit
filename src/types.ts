import type { Guard } from 'openloops/guardrails';

export type GuardMode = 'block' | 'redact';

export interface MatchSpan {
  start: number;
  end: number;
  match: string;
  category: string;
}

export interface RedactionEvent {
  guard: string;
  count: number;
  categories: string[];
  originalLength: number;
  redactedLength: number;
}

export type RedactReplacer = string | ((match: string, span: MatchSpan) => string);

export interface GuardFactoryOptions {
  mode?: GuardMode;
  reply?: string;
  redactWith?: RedactReplacer;
  onRedact?: (event: RedactionEvent) => void;
}

export interface SecretsGuardOptions extends GuardFactoryOptions {
  entropyThreshold?: number;
  minEntropyLength?: number;
}

export interface GuardkitOptions {
  mode?: GuardMode;
  includeBuiltins?: boolean;
  onRedact?: (event: RedactionEvent) => void;
  guards?: {
    secrets?: boolean | SecretsGuardOptions;
    iban?: boolean | GuardFactoryOptions;
    phone?: boolean | GuardFactoryOptions;
  };
}

export interface GuardkitSet {
  blockPhone: Guard<'input'>;
  blockSecrets: Guard<'input'>;
  blockIban: Guard<'input'>;
}

export interface RedactGuardkitSet {
  redactPhone: Guard<'input'>;
  redactSecrets: Guard<'input'>;
  redactIban: Guard<'input'>;
}
