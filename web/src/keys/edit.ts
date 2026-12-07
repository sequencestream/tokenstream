import type { ApiKey, ApiKeyAdmissionWrite, ApiKeyModelWrite } from '../api/client.ts'
import type { MessagePath } from '../locale/en.ts'
import { addModel, modelDraftsFor, type CustomModelDraft } from './models.ts'

/**
 * The credential edit, as the page holds it.
 *
 * Every editable field has a draft, so an operator can abandon an edit without
 * the list ever having shown a half-applied credential. Bounds are drafts for
 * the same reason: a bound of zero is refused, and the page says so before the
 * request leaves rather than after.
 */
export interface CredentialEditDraft {
  name: string
  status: 'enabled' | 'disabled'
  /** The expiration as the page edits it: empty means it never expires. */
  expires_at: string
  /** Bound providers in preference order, most preferred first. */
  provider_ids: number[]
  default_provider_id: number | null
  models: CustomModelDraft[]
  bounds: {
    max_concurrent_requests: string
    max_requests_per_second: string
    max_websockets: string
  }
}

/** A blank credential for the issue dialog, with one model to name first. */
export function issueDraft(): CredentialEditDraft {
  return {
    name: '',
    status: 'enabled',
    expires_at: '',
    provider_ids: [],
    default_provider_id: null,
    models: addModel([]),
    bounds: { max_concurrent_requests: '', max_requests_per_second: '', max_websockets: '' },
  }
}

/**
 * Reads a stored credential into an edit draft.
 *
 * The stored provider order is the preference order, so the draft starts in that
 * order and a reorder is visible rather than implied.
 */
export function editDraftFor(key: ApiKey): CredentialEditDraft {
  return {
    name: key.name,
    status: key.status,
    expires_at: expiryDraft(key.expires_at),
    provider_ids: [...key.provider_ids],
    default_provider_id: key.default_provider_id,
    models: modelDraftsFor(key.models),
    bounds: {
      max_concurrent_requests: draftFor(key.max_concurrent_requests),
      max_requests_per_second: draftFor(key.max_requests_per_second),
      max_websockets: draftFor(key.max_websockets),
    },
  }
}

/** Renders a stored bound for an input: a count, or empty for unbounded. */
function draftFor(value: number | null): string {
  return value === null ? '' : String(value)
}

/**
 * Renders a stored expiration for an input as a local date and time.
 *
 * The instant is edited in the operator's own timezone and converted back on
 * save, because a raw instant is the one value nobody can check by eye.
 */
function expiryDraft(value: string | null): string {
  if (value === null) return ''
  const parsed = new Date(value)
  if (Number.isNaN(parsed.getTime())) return ''
  const pad = (part: number): string => String(part).padStart(2, '0')
  return (
    `${parsed.getFullYear()}-${pad(parsed.getMonth() + 1)}-${pad(parsed.getDate())}` +
    `T${pad(parsed.getHours())}:${pad(parsed.getMinutes())}`
  )
}

/**
 * Converts an expiration draft back to an instant.
 *
 * An empty draft clears the expiration, which the server expresses as an
 * explicit null rather than as an absent field.
 */
export function readExpiry(raw: string): { value: string | null } | { error: MessagePath } {
  const text = raw.trim()
  if (text === '') return { value: null }
  const parsed = new Date(text)
  if (Number.isNaN(parsed.getTime())) {
    return { error: 'expiry.invalid' }
  }
  if (parsed.getTime() <= Date.now()) {
    return { error: 'expiry.past' }
  }
  return { value: parsed.toISOString() }
}

/**
 * Moves one provider earlier or later in the preference order.
 *
 * Order is the credential's routing preference, so the page lets an operator
 * change it directly instead of making them rebind from scratch.
 */
export function moveProvider(
  provider_ids: number[],
  providerId: number,
  offset: number,
): number[] {
  const from = provider_ids.indexOf(providerId)
  if (from < 0) return [...provider_ids]
  const to = from + offset
  if (to < 0 || to >= provider_ids.length) return [...provider_ids]
  const next = [...provider_ids]
  next.splice(from, 1)
  next.splice(to, 0, providerId)
  return next
}

/**
 * Keeps the provider set equal to the providers the custom models reach.
 *
 * Providers already in the set keep their preference order, newly reached ones
 * join at the end, and a default that is no longer reached is cleared, because
 * the server refuses a default outside the set.
 */
export function syncProviders(
  provider_ids: number[],
  default_provider_id: number | null,
  targeted: number[],
): { provider_ids: number[]; default_provider_id: number | null } {
  const kept = provider_ids.filter((id) => targeted.includes(id))
  const next = [...kept, ...targeted.filter((id) => !kept.includes(id))]
  return {
    provider_ids: next,
    default_provider_id: default_provider_id !== null && next.includes(default_provider_id) ? default_provider_id : null,
  }
}

/**
 * The change set one edit submits.
 *
 * The provider set is always named, because the page edits it in order and a
 * reordered set is not expressible as "no change". Bounds are named together
 * for the same reason they are stored together, and the custom models are named
 * because a provider change can move their targets.
 */
export function changeSetFor(
  draft: CredentialEditDraft,
  expiresAt: string | null,
  bounds: ApiKeyAdmissionWrite,
  models: ApiKeyModelWrite[],
): {
  name: string
  status: 'enabled' | 'disabled'
  expires_at: string | null
  provider_ids: number[]
  default_provider_id: number | null
  models: ApiKeyModelWrite[]
  admission: ApiKeyAdmissionWrite
} {
  return {
    name: draft.name.trim(),
    status: draft.status,
    expires_at: expiresAt,
    provider_ids: [...draft.provider_ids],
    default_provider_id: draft.default_provider_id,
    models,
    admission: bounds,
  }
}
