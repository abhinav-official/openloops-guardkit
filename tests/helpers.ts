import { Actor, Logger } from 'nanosaas/common';
import { Chat } from 'openloops/chats';
import { AgentLoop, AgentStatus, type Harness, type RunContext } from 'openloops/core';
import type { InputGuardContext } from 'openloops/guardrails';

/** Join parts at runtime to avoid committing full scanner-shaped secret literals in test source. */
export function joinParts(...parts: string[]): string {
  return parts.join('');
}

export function makeActor() {
  const actor = Actor.fromClaims({
    userId: '6ab56894eb20887d1ef7942c',
  });
  if (!actor) throw new Error('Failed to build test actor');
  // Pre-populate profile & organization so openloops skips DB lookups
  return actor
    .withProfile({})
    .withOrganization('6ab56894eb20887d1ef7942d', 'member' as Parameters<Actor['withOrganization']>[1]);
}

export function makeGuardContext(message: string): InputGuardContext {
  const actor = makeActor();
  const chat = Chat.withDefaults('test-loop', '6ab56894eb20887d1ef7942d');
  chat.pushMessage({ role: 'user', content: message, source: 'user' });

  return {
    message,
    chat,
    actor,
    skillParams: {
      sessionId: 'test-session',
      answerId: 'test-answer',
      userMessage: message,
      actor,
      chat,
      callRef: { iteration: 1 },
    },
    logger: new Logger(),
  };
}

export class RecordingLoop extends AgentLoop {
  readonly seenContexts: Array<{
    currentMessage: string;
    skillUserMessage: string | undefined;
    lastUserChatMessage: string | undefined;
  }> = [];

  get initialNode() {
    return this.nodes.echo;
  }

  get nodes() {
    return {
      echo: this.echo,
    };
  }

  get name() {
    return 'recording-loop';
  }

  get version() {
    return '1.0.0';
  }

  get author() {
    return { name: 'Test', email: 'test@example.com' };
  }

  private async echo(ctx: RunContext, harness: Harness): Promise<void> {
    const lastUser = [...(ctx.chat.messages ?? [])]
      .reverse()
      .find((m) => m.role === 'user')?.content;

    this.seenContexts.push({
      currentMessage: ctx.currentMessage,
      skillUserMessage: ctx.skillParams.userMessage,
      lastUserChatMessage: lastUser,
    });

    ctx.chat.state?.setStatus(AgentStatus.IDLE);
    harness.reply(`ECHO:${ctx.currentMessage}`);
  }
}
