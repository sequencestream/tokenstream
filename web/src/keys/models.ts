import type { ApiKeyModel, ApiKeyModelWrite } from '../api/client.ts'
import type { MessagePath } from '../locale/en.ts'

/**
 * One custom model as the page edits it.
 *
 * Targets are kept per provider even while that provider is unbound, so
 * unbinding and rebinding a provider in one edit does not lose the choice. Only
 * the targets on bound providers are submitted.
 */
export interface CustomModelDraft {
  name: string
  is_default: boolean
  /** The allowed model chosen on each provider. Absent or null means none. */
  targets: Record<number, number | null>
}

/** Reads stored custom models into drafts, in their stored order. */
export function modelDraftsFor(models: ApiKeyModel[]): CustomModelDraft[] {
  return models.map((model) => ({
    name: model.name,
    is_default: model.is_default,
    targets: Object.fromEntries(model.targets.map((target) => [target.provider_id, target.provider_model_id])),
  }))
}

/** Appends a blank model. The first model of a credential is its default. */
export function addModel(drafts: CustomModelDraft[]): CustomModelDraft[] {
  return [...drafts, { name: '', is_default: drafts.length === 0, targets: {} }]
}

/** Removes a model. Removing the default hands the role to the first model left. */
export function removeModel(drafts: CustomModelDraft[], index: number): CustomModelDraft[] {
  const remaining = drafts.filter((_, position) => position !== index)
  if (remaining.length > 0 && !remaining.some((draft) => draft.is_default)) {
    return remaining.map((draft, position) => ({ ...draft, is_default: position === 0 }))
  }
  return remaining
}

/** Makes one model the default, which a request without a model receives. */
export function setDefaultModel(drafts: CustomModelDraft[], index: number): CustomModelDraft[] {
  return drafts.map((draft, position) => ({ ...draft, is_default: position === index }))
}

export function renameModel(drafts: CustomModelDraft[], index: number, name: string): CustomModelDraft[] {
  return drafts.map((draft, position) => (position === index ? { ...draft, name } : draft))
}

/** Chooses the allowed model a custom model means on one provider, or none. */
export function setModelTarget(
  drafts: CustomModelDraft[],
  index: number,
  providerId: number,
  providerModelId: number | null,
): CustomModelDraft[] {
  return drafts.map((draft, position) =>
    position === index ? { ...draft, targets: { ...draft.targets, [providerId]: providerModelId } } : draft,
  )
}

/**
 * Converts drafts to the custom models one write submits.
 *
 * The server refuses the same shapes; checking here reports them before the
 * request leaves. Targets follow the provider order and skip unbound providers.
 */
export function readModels(
  drafts: CustomModelDraft[],
  providerIds: number[],
): { value: ApiKeyModelWrite[] } | { error: MessagePath } {
  if (drafts.length === 0) return { error: 'models.required' }
  const names = drafts.map((draft) => draft.name.trim())
  if (names.some((name) => name === '')) return { error: 'models.nameRequired' }
  if (new Set(names).size !== names.length) return { error: 'models.duplicate' }
  if (drafts.filter((draft) => draft.is_default).length !== 1) return { error: 'models.oneDefault' }
  const value = drafts.map((draft, index) => ({
    name: names[index],
    is_default: draft.is_default,
    provider_model_ids: providerIds
      .map((providerId) => draft.targets[providerId] ?? null)
      .filter((id): id is number => id !== null),
  }))
  if (value.some((model) => model.provider_model_ids.length === 0)) return { error: 'models.targetRequired' }
  return { value }
}
