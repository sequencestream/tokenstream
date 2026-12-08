import type { ApiKeyModel, ApiKeyModelWrite } from '../api/client.ts'
import type { MessagePath } from '../locale/en.ts'

/**
 * One custom model as the page edits it.
 *
 * A target is an allowed provider model, which already names its provider, so
 * choosing a model is how a custom model chooses a provider. A null target is a
 * row the operator added but has not chosen yet.
 */
export interface CustomModelDraft {
  name: string
  is_default: boolean
  targets: (number | null)[]
}

/** Finds the provider an allowed model belongs to. */
export type ProviderOf = (providerModelId: number) => number | undefined

/** Reads stored custom models into drafts, in their stored order. */
export function modelDraftsFor(models: ApiKeyModel[]): CustomModelDraft[] {
  return models.map((model) => ({
    name: model.name,
    is_default: model.is_default,
    targets: model.targets.map((target) => target.provider_model_id),
  }))
}

/** Appends a blank model with one unchosen target. The first model is the default. */
export function addModel(drafts: CustomModelDraft[]): CustomModelDraft[] {
  return [...drafts, { name: '', is_default: drafts.length === 0, targets: [null] }]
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

function withTargets(
  drafts: CustomModelDraft[],
  index: number,
  change: (targets: (number | null)[]) => (number | null)[],
): CustomModelDraft[] {
  return drafts.map((draft, position) => (position === index ? { ...draft, targets: change(draft.targets) } : draft))
}

/** Adds an unchosen target row, so the model can reach one more provider. */
export function addTarget(drafts: CustomModelDraft[], index: number): CustomModelDraft[] {
  return withTargets(drafts, index, (targets) => [...targets, null])
}

export function removeTarget(drafts: CustomModelDraft[], index: number, row: number): CustomModelDraft[] {
  return withTargets(drafts, index, (targets) => targets.filter((_, position) => position !== row))
}

/** Chooses the allowed model, and with it the provider, of one target row. */
export function setTarget(
  drafts: CustomModelDraft[],
  index: number,
  row: number,
  providerModelId: number | null,
): CustomModelDraft[] {
  return withTargets(drafts, index, (targets) =>
    targets.map((target, position) => (position === row ? providerModelId : target)),
  )
}

/** The providers the models reach, in the order they are first chosen. */
export function targetedProviders(drafts: CustomModelDraft[], providerOf: ProviderOf): number[] {
  const providers: number[] = []
  for (const draft of drafts) {
    for (const target of draft.targets) {
      const providerId = target === null ? undefined : providerOf(target)
      if (providerId !== undefined && !providers.includes(providerId)) providers.push(providerId)
    }
  }
  return providers
}

/**
 * Converts drafts to the custom models one write submits.
 *
 * The server refuses the same shapes; checking here reports them before the
 * request leaves. Every displayed target must be chosen.
 */
export function readModels(
  drafts: CustomModelDraft[],
  providerOf: ProviderOf,
): { value: ApiKeyModelWrite[] } | { error: MessagePath } {
  if (drafts.length === 0) return { error: 'models.required' }
  const names = drafts.map((draft) => draft.name.trim())
  if (names.some((name) => name === '')) return { error: 'models.nameRequired' }
  if (new Set(names).size !== names.length) return { error: 'models.duplicate' }
  if (drafts.filter((draft) => draft.is_default).length !== 1) return { error: 'models.oneDefault' }
  const value: ApiKeyModelWrite[] = []
  for (const [index, draft] of drafts.entries()) {
    const chosen = draft.targets.filter((target): target is number => target !== null)
    if (chosen.length !== draft.targets.length || chosen.length === 0 || chosen.some((target) => providerOf(target) === undefined)) {
      return { error: 'models.targetRequired' }
    }
    const providers = chosen.map((target) => providerOf(target))
    if (new Set(providers).size !== providers.length) return { error: 'models.providerTwice' }
    value.push({ name: names[index], is_default: draft.is_default, provider_model_ids: chosen })
  }
  return { value }
}
