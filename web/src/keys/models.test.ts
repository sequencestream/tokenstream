import { test } from 'node:test'
import assert from 'node:assert/strict'

import {
  addModel,
  addTarget,
  modelDraftsFor,
  readModels,
  removeModel,
  removeTarget,
  renameModel,
  setDefaultModel,
  setTarget,
  targetedProviders,
  type CustomModelDraft,
} from './models.ts'

/** Allowed models 11 and 12 belong to provider 1, 21 and 22 to provider 2. */
const providerOf = (id: number) => ({ 11: 1, 12: 1, 21: 2, 22: 2 })[id]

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

test('stored custom models read back with their targets in stored order', () => {
  const read = drafts()
  assert.equal(read[0].name, 'coding')
  assert.equal(read[0].is_default, true)
  assert.deepEqual(read[0].targets, [11, 21])
  assert.deepEqual(read[1].targets, [22])
})

test('a new model starts with one unchosen target, and only the first is the default', () => {
  const first = addModel([])
  assert.equal(first[0].is_default, true)
  assert.deepEqual(first[0].targets, [null])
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

test('target rows are added, chosen, and removed per model', () => {
  let edited = addTarget(drafts(), 1)
  assert.deepEqual(edited[1].targets, [22, null])
  edited = setTarget(edited, 1, 1, 12)
  assert.deepEqual(edited[1].targets, [22, 12])
  edited = removeTarget(edited, 1, 0)
  assert.deepEqual(edited[1].targets, [12])
  assert.deepEqual(edited[0].targets, [11, 21])
})

test('the providers reached follow the order targets are first chosen', () => {
  assert.deepEqual(targetedProviders(drafts(), providerOf), [1, 2])
  assert.deepEqual(targetedProviders(setTarget(drafts(), 0, 0, null), providerOf), [2])
  assert.deepEqual(targetedProviders(addModel([]), providerOf), [])
})

test('a write keeps target order and trims names', () => {
  const read = readModels(renameModel(drafts(), 1, '  prose  '), providerOf)
  assert.deepEqual(read, {
    value: [
      { name: 'coding', is_default: true, provider_model_ids: [11, 21] },
      { name: 'prose', is_default: false, provider_model_ids: [22] },
    ],
  })
})

test('the page refuses what the server would refuse', () => {
  assert.deepEqual(readModels([], providerOf), { error: 'models.required' })
  assert.deepEqual(readModels(renameModel(drafts(), 0, ' '), providerOf), { error: 'models.nameRequired' })
  assert.deepEqual(readModels(renameModel(drafts(), 1, 'coding '), providerOf), { error: 'models.duplicate' })
  assert.deepEqual(readModels(addTarget(drafts(), 1), providerOf), { error: 'models.targetRequired' })
  const twoDefaults = drafts().map((draft) => ({ ...draft, is_default: true }))
  assert.deepEqual(readModels(twoDefaults, providerOf), { error: 'models.oneDefault' })
  assert.deepEqual(readModels(setTarget(drafts(), 1, 0, null), providerOf), { error: 'models.targetRequired' })
  assert.deepEqual(readModels(setTarget(drafts(), 1, 0, 99), providerOf), { error: 'models.targetRequired' })
  const twice = setTarget(addTarget(drafts(), 1), 1, 1, 21)
  assert.deepEqual(readModels(twice, providerOf), { error: 'models.providerTwice' })
})
