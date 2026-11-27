import type { CredentialDebugDecision, CredentialDebugRequest, SimulatedCondition } from '../api/client.ts'
import type { MessagePath } from '../locale/en.ts'

/** The longest message the debug check will accept, in Unicode scalar values. */
export const DEBUG_MESSAGE_LIMIT = 4000

const CONDITIONS: readonly SimulatedCondition[] = ['normal', 'network_error', 'unreachable']

const REPLIES = {
  forward: 'debug.reply.forward',
  refuse_new_work: 'debug.reply.refuse_new_work',
  fail_closed_transport: 'debug.reply.fail_closed_transport',
  refuse_disabled: 'debug.reply.refuse_disabled',
  refuse_credential: 'debug.reply.refuse_credential',
  refuse_selection: 'debug.reply.refuse_selection',
} as const satisfies Record<CredentialDebugDecision['strategy'], MessagePath>

/** One earlier turn the model may see. A debug note is not a turn. */
export interface DebugHistoryMessage {
  role: 'user' | 'assistant'
  content: string
}

/** One recorded chat exchange. The decision, reply, and conditions stay as they were when it was sent. */
export interface DebugTurn {
  message: string
  reply: string | null
  decision: CredentialDebugDecision
  conditions: CredentialDebugRequest['conditions']
}

export function isSimulatedCondition(value: string): value is SimulatedCondition {
  return (CONDITIONS as readonly string[]).includes(value)
}

/**
 * Builds the check the dialog sends.
 *
 * A null selection omits the provider, so the credential's own default applies.
 * A null message asks for the current decision without recording a turn.
 */
export function debugRequest(
  providerIds: readonly number[],
  conditions: Readonly<Record<number, SimulatedCondition>>,
  selection: number | null,
  message: string | null,
  history: readonly DebugHistoryMessage[],
): CredentialDebugRequest {
  const body: CredentialDebugRequest = {
    conditions: providerIds.map((providerId) => ({
      provider_id: providerId,
      condition: conditions[providerId] ?? 'normal',
    })),
  }
  if (selection !== null) body.provider_id = selection
  if (message !== null) {
    body.message = message
    if (history.length > 0) body.history = history.map((item) => ({ ...item }))
  }
  return body
}

/** The user and model turns already on screen, in the order the model should read them. */
export function chatHistory(turns: readonly DebugTurn[]): DebugHistoryMessage[] {
  const history: DebugHistoryMessage[] = []
  for (const turn of turns) {
    history.push({ role: 'user', content: turn.message })
    if (turn.reply) history.push({ role: 'assistant', content: turn.reply })
  }
  return history
}

/** Appends an exchange and leaves every earlier decision, reply, and condition snapshot untouched. */
export function recordTurn(
  turns: readonly DebugTurn[],
  message: string,
  reply: string | null,
  decision: CredentialDebugDecision,
  conditions: CredentialDebugRequest['conditions'],
): DebugTurn[] {
  return [
    ...turns,
    {
      message,
      reply,
      decision,
      conditions: conditions.map((item) => ({ ...item })),
    },
  ]
}

/** The sentence that explains one decision. */
export function replyPath(strategy: CredentialDebugDecision['strategy']): MessagePath {
  return REPLIES[strategy]
}
