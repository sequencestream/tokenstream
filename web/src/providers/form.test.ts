import assert from 'node:assert/strict'
import { test } from 'node:test'

import type { ProviderModel } from '../api/client.ts'
import {
  addModelRow,
  editModelRow,
  emptyModelsDraft,
  isCostRatio,
  modelsDraftFor,
  planModels,
  removeModelRow,
  settleStep,
  type ModelsDraft,
} from './form.ts'

function stored(id: number, upstream_model: string, cost_ratio: string, is_baseline = false): ProviderModel {
  return {
    id,
    provider_id: 1,
    upstream_model,
    cost_ratio,
    is_baseline,
    created_at: '2026-11-27T00:00:00Z',
    updated_at: '2026-11-27T00:00:00Z',
  }
}

function plan(draft: ModelsDraft) {
  const result = planModels(draft)
  assert.ok('value' in result, JSON.stringify(result))
  return result.value
}

test('a new provider starts with one blank model at ratio one', () => {
  const draft = emptyModelsDraft()
  assert.equal(draft.rows.length, 1)
  assert.equal(draft.rows[0].cost_ratio, '1')
  assert.equal(draft.rows[0].id, null)
})

test('cost ratios are positive decimals with at most six fractional digits', () => {
  for (const ratio of ['1', '0.5', '2.5', '0.000001', '1000000']) assert.ok(isCostRatio(ratio), ratio)
  for (const ratio of ['', '0', '0.0', '-1', '1.', '.5', '1.0000001', '1e3', '12345678']) {
    assert.ok(!isCostRatio(ratio), ratio)
  }
})

test('new rows are created with trimmed names in row order', () => {
  let draft = editModelRow(emptyModelsDraft(), 0, 'upstream_model', ' gpt-a ')
  draft = editModelRow(addModelRow(draft), 1, 'upstream_model', 'gpt-b')
  draft = editModelRow(draft, 1, 'cost_ratio', '2.5')
  assert.deepEqual(plan(draft), [
    { kind: 'create', index: 0, body: { upstream_model: 'gpt-a', cost_ratio: '1' } },
    { kind: 'create', index: 1, body: { upstream_model: 'gpt-b', cost_ratio: '2.5' } },
  ])
})

test('an unchanged stored model writes nothing and a changed one writes only what changed', () => {
  const draft = modelsDraftFor([stored(1, 'a', '1'), stored(2, 'b', '2')])
  assert.deepEqual(plan(draft), [])
  const renamed = editModelRow(draft, 1, 'upstream_model', 'b2')
  assert.deepEqual(plan(renamed), [{ kind: 'update', index: 1, id: 2, change: { upstream_model: 'b2' } }])
})

test('the baseline keeps its ratio and cannot be removed', () => {
  const draft = modelsDraftFor([stored(1, 'base', '1', true)])
  const edited = editModelRow(draft, 0, 'cost_ratio', '3')
  assert.deepEqual(plan(edited), [])
  assert.equal(removeModelRow(edited, 0), edited)
})

test('a removed stored model is withdrawn before any other write', () => {
  let draft = modelsDraftFor([stored(1, 'old', '1'), stored(2, 'keep', '1')])
  draft = removeModelRow(draft, 0)
  draft = editModelRow(addModelRow(draft), 1, 'upstream_model', 'old')
  assert.deepEqual(plan(draft), [
    { kind: 'withdraw', id: 1 },
    { kind: 'create', index: 1, body: { upstream_model: 'old', cost_ratio: '1' } },
  ])
})

test('removing an unsaved row withdraws nothing', () => {
  const draft = removeModelRow(addModelRow(modelsDraftFor([stored(1, 'a', '1')])), 1)
  assert.deepEqual(draft.withdrawn, [])
  assert.equal(draft.rows.length, 1)
})

test('blank, duplicate, and malformed rows are refused before any write', () => {
  assert.deepEqual(planModels(modelsDraftFor([])), { error: 'providerModels.required' })
  assert.deepEqual(planModels(emptyModelsDraft()), { error: 'providerModels.nameRequired' })
  const twice = editModelRow(
    editModelRow(addModelRow(emptyModelsDraft()), 0, 'upstream_model', 'a'),
    1,
    'upstream_model',
    ' a',
  )
  assert.deepEqual(planModels(twice), { error: 'providerModels.duplicate' })
  const long = editModelRow(emptyModelsDraft(), 0, 'upstream_model', 'm'.repeat(257))
  assert.deepEqual(planModels(long), { error: 'providerModels.nameTooLong' })
  const ratio = editModelRow(editModelRow(emptyModelsDraft(), 0, 'upstream_model', 'a'), 0, 'cost_ratio', '0')
  assert.deepEqual(planModels(ratio), { error: 'providerModels.ratioInvalid' })
})

test('a settled step is not planned again', () => {
  let draft = modelsDraftFor([stored(1, 'gone', '1')])
  draft = removeModelRow(draft, 0)
  draft = editModelRow(addModelRow(draft), 0, 'upstream_model', 'new')
  const [create, withdraw] = plan(draft)
  draft = settleStep(draft, create, stored(7, 'new', '1'))
  assert.deepEqual(plan(draft), [withdraw])
  draft = settleStep(draft, withdraw, null)
  assert.deepEqual(plan(draft), [])
  assert.equal(draft.rows[0].id, 7)
})
