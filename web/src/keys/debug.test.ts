import assert from 'node:assert/strict'
import { test } from 'node:test'

import type { CredentialDebugDecision, SimulatedCondition } from '../api/client.ts'
import { chatHistory, debugRequest, isSimulatedCondition, recordTurn, replyPath } from './debug.ts'

function decision(strategy: CredentialDebugDecision['strategy'], providerId: number | null): CredentialDebugDecision {
  return {
    selected_provider_id: providerId,
    decision: strategy === 'forward' ? 'admit' : 'refuse',
    code: strategy === 'forward' ? null : 'provider_unhealthy',
    strategy,
    http_status: strategy === 'forward' ? null : 503,
    rerouted: false,
    contacted_upstream: false,
    would_contact_upstream: strategy === 'forward',
    attempted_provider_ids: strategy === 'forward' && providerId !== null ? [providerId] : [],
    persisted: false,
    message: null,
    reply: null,
    upstream_status: null,
    upstream_error: null,
  }
}

test('a preview omits the message and the default selection', () => {
  const body = debugRequest([2, 1], { 1: 'network_error', 2: 'normal' }, null, null, [])
  assert.equal('message' in body, false)
  assert.equal('provider_id' in body, false)
  assert.deepEqual(body.conditions, [
    { provider_id: 2, condition: 'normal' },
    { provider_id: 1, condition: 'network_error' },
  ])
})

test('a chat turn names no model and keeps earlier replies as history', () => {
  const earlier = recordTurn([], 'hello', 'hi there', decision('forward', 1), [
    { provider_id: 1, condition: 'normal' },
  ])
  const body = debugRequest([1], { 1: 'unreachable' }, 1, 'again', chatHistory(earlier))
  assert.equal(body.provider_id, 1)
  assert.equal(body.message, 'again')
  assert.equal('model' in body, false)
  assert.deepEqual(body.history, [
    { role: 'user', content: 'hello' },
    { role: 'assistant', content: 'hi there' },
  ])
  assert.deepEqual(JSON.parse(JSON.stringify(body)), body)
})

test('an omitted condition is sent as normal and empty history is left out', () => {
  const body = debugRequest([4], {}, null, 'hello', [])
  assert.equal(body.conditions[0]?.condition, 'normal')
  assert.equal(body.message, 'hello')
  assert.equal('history' in body, false)
})

test('earlier turns keep the decision and the message they recorded', () => {
  const firstConditions: { provider_id: number; condition: SimulatedCondition }[] = [
    { provider_id: 1, condition: 'normal' },
    { provider_id: 2, condition: 'normal' },
  ]
  const first = recordTurn([], 'hello', null, decision('forward', 1), firstConditions)
  const secondConditions: { provider_id: number; condition: SimulatedCondition }[] = [
    { provider_id: 1, condition: 'unreachable' },
    { provider_id: 2, condition: 'normal' },
  ]
  const second = recordTurn(first, 'again', null, decision('refuse_new_work', 1), secondConditions)
  firstConditions[0].condition = 'unreachable'
  secondConditions[0].condition = 'normal'
  assert.equal(first.length, 1)
  assert.equal(first[0]?.message, 'hello')
  assert.equal(first[0]?.decision.strategy, 'forward')
  assert.equal(first[0]?.decision.selected_provider_id, 1)
  assert.equal(first[0]?.conditions[0]?.condition, 'normal')
  assert.equal(second[0]?.decision.strategy, 'forward')
  assert.equal(second[0]?.conditions[0]?.condition, 'normal')
  assert.equal(second[1]?.message, 'again')
  assert.equal(second[1]?.decision.strategy, 'refuse_new_work')
  assert.equal(second[1]?.conditions[0]?.condition, 'unreachable')
  assert.equal(second[1]?.decision.rerouted, false)
  assert.equal(replyPath('refuse_new_work'), 'debug.reply.refuse_new_work')
  assert.equal(replyPath('fail_closed_transport'), 'debug.reply.fail_closed_transport')
})

test('only the three simulated conditions are accepted from a control', () => {
  assert.equal(isSimulatedCondition('normal'), true)
  assert.equal(isSimulatedCondition('network_error'), true)
  assert.equal(isSimulatedCondition('unreachable'), true)
  assert.equal(isSimulatedCondition('maintenance'), false)
})
