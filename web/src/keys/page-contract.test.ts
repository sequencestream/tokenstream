// Drives the page's own edit module against the shape the HTTP contract
// accepts, so the payload the page submits is proven without a browser.
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { changeSetFor, editDraftFor, moveProvider, readExpiry, syncProviders } from './edit.ts'
import { readModels, removeTarget, targetedProviders } from './models.ts'
import type { ApiKey } from '../api/client.ts'

const stored: ApiKey = {
  id: 1,
  account_id: 1,
  name: 'ci',
  key_id: 'ts_abc',
  status: 'enabled',
  expires_at: null,
  default_provider_id: 1,
  provider_ids: [1, 2],
  max_concurrent_requests: 10,
  max_requests_per_second: 20,
  max_websockets: 5,
  models: [
    {
      name: 'coding',
      is_default: true,
      targets: [
        { provider_id: 1, provider_model_id: 11, upstream_model: 'gpt-5.2-codex' },
        { provider_id: 2, provider_model_id: 21, upstream_model: 'claude-sonnet' },
      ],
    },
  ],
  created_at: '2026-01-01T00:00:00Z',
}

const providerOf = (id: number) => ({ 11: 1, 21: 2 })[id]

function storedModels(draft: ReturnType<typeof editDraftFor>) {
  const read = readModels(draft.models, providerOf)
  assert.equal('error' in read, false)
  return (read as { value: Parameters<typeof changeSetFor>[3] }).value
}

test('the page submits exactly the fields the credential edit accepts', () => {
  const draft = editDraftFor(stored)
  // Reorder the set, then drop the only target on provider 1 so the provider
  // and the default it held leave with it.
  draft.provider_ids = moveProvider(draft.provider_ids, 2, -1)
  draft.models = removeTarget(draft.models, 0, 0)
  const synced = syncProviders(draft.provider_ids, draft.default_provider_id, targetedProviders(draft.models, providerOf))
  draft.provider_ids = synced.provider_ids
  draft.default_provider_id = synced.default_provider_id
  draft.name = 'edited'
  draft.status = 'disabled'
  draft.bounds.max_concurrent_requests = '7'
  draft.bounds.max_requests_per_second = ''
  draft.bounds.max_websockets = ''
  const expiry = readExpiry(draft.expires_at)
  assert.equal('error' in expiry, false)

  const payload = changeSetFor(
    draft,
    (expiry as { value: string | null }).value,
    {
      max_concurrent_requests: Number(draft.bounds.max_concurrent_requests),
      max_requests_per_second: null,
      max_websockets: null,
    },
    storedModels(draft),
  )

  // Exactly the keys the edit endpoint accepts, so a rename cannot slip a field
  // the contract does not carry.
  assert.deepEqual(Object.keys(payload).sort(), [
    'admission',
    'default_provider_id',
    'expires_at',
    'models',
    'name',
    'provider_ids',
    'status',
  ])
  // All three bounds travel together, and a cleared one is an explicit null.
  assert.deepEqual(payload.admission, {
    max_concurrent_requests: 7,
    max_requests_per_second: null,
    max_websockets: null,
  })
  assert.equal(payload.expires_at, null)
  assert.deepEqual(payload.provider_ids, [2])
  assert.equal(payload.default_provider_id, null)
  // The dropped provider's target leaves with it; the whole set is replaced.
  assert.deepEqual(payload.models, [{ name: 'coding', is_default: true, provider_model_ids: [21] }])
  assert.equal(payload.name, 'edited')
  assert.equal(payload.status, 'disabled')
  // A request body survives JSON unchanged.
  assert.deepEqual(JSON.parse(JSON.stringify(payload)), payload)
})

test('the page carries an expiration when the operator sets one', () => {
  const draft = editDraftFor(stored)
  const expiry = readExpiry('2030-01-02T03:04')
  assert.equal('error' in expiry, false)
  const payload = changeSetFor(
    draft,
    (expiry as { value: string }).value,
    { max_concurrent_requests: null, max_requests_per_second: null, max_websockets: null },
    storedModels(draft),
  )
  assert.equal(typeof payload.expires_at, 'string')
  assert.equal(Number.isNaN(new Date(payload.expires_at as string).getTime()), false)
})
