import type { ProviderModel, ProviderModelWrite } from '../api/client.ts'
import type { MessagePath } from '../locale/en.ts'

/** One allowed model as the provider dialog edits it. */
export interface ModelRowDraft {
  /** The stored model this row edits, or null until it is saved. */
  id: number | null
  upstream_model: string
  cost_ratio: string
  is_baseline: boolean
  /** The stored values, so a save writes only the fields that changed. */
  stored: ProviderModelWrite | null
}

/** The allowed models of one dialog, and the stored models it will withdraw. */
export interface ModelsDraft {
  rows: ModelRowDraft[]
  withdrawn: number[]
}

/** One write a save makes, in the order the plan lists them. */
export type ModelStep =
  | { kind: 'withdraw'; id: number }
  | { kind: 'update'; index: number; id: number; change: Partial<ProviderModelWrite> }
  | { kind: 'create'; index: number; body: ProviderModelWrite }

const MAX_UPSTREAM_MODEL_LEN = 256
const COST_RATIO = /^\d{1,7}(\.\d{1,6})?$/

/** Reads stored models into rows, in their stored order. */
export function modelsDraftFor(models: ProviderModel[]): ModelsDraft {
  return {
    rows: models.map((model) => ({
      id: model.id,
      upstream_model: model.upstream_model,
      cost_ratio: model.cost_ratio,
      is_baseline: model.is_baseline,
      stored: { upstream_model: model.upstream_model, cost_ratio: model.cost_ratio },
    })),
    withdrawn: [],
  }
}

/** The rows a new provider starts with: one blank model at ratio one. */
export function emptyModelsDraft(): ModelsDraft {
  return addModelRow({ rows: [], withdrawn: [] })
}

export function addModelRow(draft: ModelsDraft): ModelsDraft {
  const row: ModelRowDraft = { id: null, upstream_model: '', cost_ratio: '1', is_baseline: false, stored: null }
  return { ...draft, rows: [...draft.rows, row] }
}

/** Removes a row. A stored model is withdrawn on save; the baseline is never removed. */
export function removeModelRow(draft: ModelsDraft, index: number): ModelsDraft {
  const row = draft.rows[index]
  if (!row || row.is_baseline) return draft
  return {
    rows: draft.rows.filter((_, position) => position !== index),
    withdrawn: row.id === null ? draft.withdrawn : [...draft.withdrawn, row.id],
  }
}

export function editModelRow(
  draft: ModelsDraft,
  index: number,
  field: 'upstream_model' | 'cost_ratio',
  value: string,
): ModelsDraft {
  return { ...draft, rows: draft.rows.map((row, position) => (position === index ? { ...row, [field]: value } : row)) }
}

/** A positive decimal with at most six fractional digits, as the server accepts. */
export function isCostRatio(text: string): boolean {
  return COST_RATIO.test(text) && /[1-9]/.test(text)
}

/**
 * Plans the writes that make the stored models match the rows.
 *
 * Withdrawals come first so a name they free can be reused by a rename or a new
 * row in the same save. The server refuses the same shapes this checks; checking
 * here reports them before any write is made.
 */
export function planModels(draft: ModelsDraft): { value: ModelStep[] } | { error: MessagePath } {
  const names = draft.rows.map((row) => row.upstream_model.trim())
  if (!names.length) return { error: 'providerModels.required' }
  if (names.length > 200) return { error: 'providerModels.limit' }
  if (names.some((name) => name === '')) return { error: 'providerModels.nameRequired' }
  if (names.some((name) => name.length > MAX_UPSTREAM_MODEL_LEN)) return { error: 'providerModels.nameTooLong' }
  if (new Set(names).size !== names.length) return { error: 'providerModels.duplicate' }
  const ratios = draft.rows.map((row) => row.cost_ratio.trim())
  if (draft.rows.some((row, index) => !row.is_baseline && !isCostRatio(ratios[index]))) {
    return { error: 'providerModels.ratioInvalid' }
  }

  const steps: ModelStep[] = draft.withdrawn.map((id) => ({ kind: 'withdraw', id }))
  draft.rows.forEach((row, index) => {
    if (row.id === null || row.stored === null) {
      steps.push({ kind: 'create', index, body: { upstream_model: names[index], cost_ratio: ratios[index] } })
      return
    }
    const change: Partial<ProviderModelWrite> = {
      ...(names[index] !== row.stored.upstream_model ? { upstream_model: names[index] } : {}),
      ...(!row.is_baseline && ratios[index] !== row.stored.cost_ratio ? { cost_ratio: ratios[index] } : {}),
    }
    if (Object.keys(change).length > 0) steps.push({ kind: 'update', index, id: row.id, change })
  })
  if (draft.withdrawn.length && draft.rows.every((row) => row.id === null)) {
    const first = steps.splice(draft.withdrawn.length, 1)[0]
    steps.splice(draft.withdrawn.length - 1, 0, first)
  }
  return { value: steps }
}

/**
 * Records one write that succeeded, so a save interrupted by a later failure
 * resumes from the remaining steps instead of repeating this one.
 */
export function settleStep(draft: ModelsDraft, step: ModelStep, saved: ProviderModel | null): ModelsDraft {
  if (step.kind === 'withdraw') {
    return { ...draft, withdrawn: draft.withdrawn.filter((id) => id !== step.id) }
  }
  if (!saved) return draft
  return {
    ...draft,
    rows: draft.rows.map((row, position) =>
      position === step.index
        ? {
            ...row,
            id: saved.id,
            cost_ratio: saved.cost_ratio,
            stored: { upstream_model: saved.upstream_model, cost_ratio: saved.cost_ratio },
          }
        : row,
    ),
  }
}
