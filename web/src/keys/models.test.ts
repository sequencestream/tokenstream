import { test } from 'node:test'
import assert from 'node:assert/strict'

import {
  addModel,
  modelDraftsFor,
  readModels,
  removeModel,
  renameModel,
  setDefaultModel,
  setModelTarget,
  type CustomModelDraft,
} from './models.ts'

function drafts(): CustomModelDraft[] {
  return modelDraftsFor([
    {
      name: 'coding',
      is_default: true,
      targets: [
        { provider_id: 1, provider_model_id: 11, upstream_model: 'gpt-5.2-codex' },
        { provider_id: 2, provider_model_id: 21, upstream_model: 'claude-sonnet' },
      ],
    },
    {
      name: 'writing',
      is_default: false,
      targets: [{ provider_id: 2, provider_model_id: 22, upstream_model: 'claude-opus' }],
    },
  ])
}

test('stored custom models read back with their targets keyed by provider', () => {
  const read = drafts()
  assert.equal(read[0].name, 'coding')
  assert.equal(read[0].is_default, true)
  assert.deepEqual(read[0].targets, { 1: 11, 2: 21 })
  assert.deepEqual(read[1].targets, { 2: 22 })
})

test('the first added model becomes the default and later ones do not', () => {
  const first = addModel([])
  assert.equal(first[0].is_default, true)
  const second = addModel(first)
  assert.equal(second[1].is_default, false)
})

test('choosing a default leaves exactly one', () => {
  const changed = setDefaultModel(drafts(), 1)
  assert.deepEqual(changed.map((draft) => draft.is_default), [false, true])
})

test('removing the default hands the role to the first model left', () => {
  const remaining = removeModel(drafts(), 0)
  assert.equal(remaining.length, 1)
  assert.equal(remaining[0].name, 'writing')
  assert.equal(remaining[0].is_default, true)
})

test('a write names targets in provider order and skips unbound providers', () => {
  const read = readModels(drafts(), [2, 1])
  assert.deepEqual(read, {
    value: [
      { name: 'coding', is_default: true, provider_model_ids: [21, 11] },
      { name: 'writing', is_default: false, provider_model_ids: [22] },
    ],
  })
  const narrowed = readModels(drafts(), [2])
  assert.deepEqual('value' in narrowed && narrowed.value[0].provider_model_ids, [21])
})

test('a target kept for an unbound provider returns when the provider is bound again', () => {
  const edited = setModelTarget(drafts(), 1, 1, 12)
  assert.deepEqual(readModels(edited, [2]), {
    value: [
      { name: 'coding', is_default: true, provider_model_ids: [21] },
      { name: 'writing', is_default: false, provider_model_ids: [22] },
    ],
  })
  const rebound = readModels(edited, [1, 2])
  assert.deepEqual('value' in rebound && rebound.value[1].provider_model_ids, [12, 22])
})

test('names are trimmed before they are written', () => {
  const read = readModels(renameModel(drafts(), 1, '  prose  '), [1, 2])
  assert.equal('value' in read && read.value[1].name, 'prose')
})

test('the page refuses what the server would refuse', () => {
  assert.deepEqual(readModels([], [1]), { error: 'models.required' })
  assert.deepEqual(readModels(renameModel(drafts(), 0, ' '), [1, 2]), { error: 'models.nameRequired' })
  assert.deepEqual(readModels(renameModel(drafts(), 1, 'coding '), [1, 2]), { error: 'models.duplicate' })
  const twoDefaults = drafts().map((draft) => ({ ...draft, is_default: true }))
  assert.deepEqual(readModels(twoDefaults, [1, 2]), { error: 'models.oneDefault' })
  assert.deepEqual(readModels(drafts(), [1]), { error: 'models.targetRequired' })
  assert.deepEqual(readModels(setModelTarget(drafts(), 1, 2, null), [1, 2]), { error: 'models.targetRequired' })
})
