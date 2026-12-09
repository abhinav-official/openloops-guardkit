import { Guard, type InputGuardContext } from 'openloops/guardrails';
import type { Chat } from 'openloops/chats';
import type { GuardMode, MatchSpan, RedactReplacer, RedactionEvent } from './types';

/**
 * Tracks the latest redacted user message per Chat instance so that
 * `addGuardkit`'s pre_execution hook can sync `agent.currentMessage`
 * before the loop builds its RunContext.
 */
export const redactedMessageByChat = new WeakMap<Chat, string>();

export function mergeSpans(spans: MatchSpan[]): MatchSpan[] {
  if (spans.length <= 1) return [...spans];
  const sorted = [...spans].sort((a, b) => a.start - b.start || b.end - a.end);
  const merged: MatchSpan[] = [sorted[0]!];

  for (let i = 1; i < sorted.length; i++) {
    const current = sorted[i]!;
    const last = merged[merged.length - 1]!;
    if (current.start < last.end) {
      if (current.end > last.end) {
        merged[merged.length - 1] = {
          start: last.start,
          end: current.end,
          match: last.match,
          category: last.category,
        };
      }
    } else {
      merged.push(current);
    }
  }

  return merged;
}

export function applyRedactions(
  text: string,
  spans: MatchSpan[],
  replacer: RedactReplacer,
): { redacted: string; merged: MatchSpan[] } {
  const merged = mergeSpans(spans);
  if (merged.length === 0) {
    return { redacted: text, merged };
  }

  const parts: string[] = [];
  let cursor = 0;

  for (const span of merged) {
    if (span.start > cursor) {
      parts.push(text.slice(cursor, span.start));
    }
    const replacement =
      typeof replacer === 'function' ? replacer(text.slice(span.start, span.end), span) : replacer;
    parts.push(replacement);
    cursor = span.end;
  }

  if (cursor < text.length) {
    parts.push(text.slice(cursor));
  }

  return { redacted: parts.join(''), merged };
}

function syncContextMessage(context: InputGuardContext, redacted: string): void {
  context.message = redacted;

  if (context.skillParams && typeof context.skillParams === 'object') {
    (context.skillParams as { userMessage?: string }).userMessage = redacted;
  }

  const messages = context.chat?.messages;
  if (Array.isArray(messages)) {
    for (let i = messages.length - 1; i >= 0; i--) {
      const msg = messages[i];
      if (msg?.role === 'user') {
        msg.content = redacted;
        break;
      }
    }
  }

  if (context.chat) {
    redactedMessageByChat.set(context.chat, redacted);
  }
}

export interface CreateInputGuardConfig {
  name: string;
  description: string;
  reply: string;
  mode: GuardMode;
  defaultRedactWith: string;
  redactWith?: RedactReplacer;
  onRedact?: (event: RedactionEvent) => void;
  detect: (message: string) => MatchSpan[];
  reasonPrefix: string;
}

export function createDetectorGuard(config: CreateInputGuardConfig): Guard<'input'> {
  const {
    name,
    description,
    reply,
    mode,
    defaultRedactWith,
    redactWith,
    onRedact,
    detect,
    reasonPrefix,
  } = config;

  return new Guard({
    name,
    description,
    type: 'input',
    reply,
    handler: (context) => {
      const spans = detect(context.message);
      if (spans.length === 0) {
        return { passed: true };
      }

      const categories = Array.from(new Set(spans.map((span) => span.category)));

      if (mode === 'redact') {
        const { redacted, merged } = applyRedactions(
          context.message,
          spans,
          redactWith ?? defaultRedactWith,
        );
        const originalLength = context.message.length;
        syncContextMessage(context, redacted);

        const summary = `Redacted ${merged.length} ${reasonPrefix.toLowerCase()} (${categories.join(', ')})`;
        if (typeof context.chat?.addTrace === 'function') {
          context.chat.addTrace({
            node: name,
            kind: 'guard',
            reasoning: summary,
          });
        }

        onRedact?.({
          guard: name,
          count: merged.length,
          categories,
          originalLength,
          redactedLength: redacted.length,
        });

        return { passed: true, reason: summary };
      }

      return {
        passed: false,
        reason: `${reasonPrefix}: ${categories.join(', ')}`,
      };
    },
  });
}
