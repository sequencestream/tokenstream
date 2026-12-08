<script setup lang="ts">
import { t } from '../locale/state.ts'
import { addModelRow, editModelRow, removeModelRow, type ModelsDraft } from './form.ts'

/**
 * Edits the upstream models a provider allows, each with its cost ratio.
 *
 * Nothing is written until the dialog saves; a removed stored model is
 * withdrawn then. The baseline keeps its ratio of one and cannot be removed.
 */
const props = defineProps<{ modelValue: ModelsDraft }>()

const emit = defineEmits<{ 'update:modelValue': [value: ModelsDraft] }>()

function update(next: ModelsDraft) {
  emit('update:modelValue', next)
}

function onInput(index: number, field: 'upstream_model' | 'cost_ratio', event: Event) {
  update(editModelRow(props.modelValue, index, field, (event.target as HTMLInputElement).value))
}
</script>

<template>
  <fieldset class="wide custom-models">
    <legend>{{ t('providerModels.legend') }}</legend>
    <p class="section-note">{{ t('providerModels.note') }}</p>
    <div v-for="(row, index) in modelValue.rows" :key="row.id ?? `new-${index}`" class="provider-model">
      <input
        :value="row.upstream_model"
        required
        maxlength="256"
        :placeholder="t('providerModels.upstream')"
        :aria-label="t('providerModels.ariaUpstream', { index: index + 1 })"
        @input="onInput(index, 'upstream_model', $event)"
      />
      <input
        :value="row.cost_ratio"
        inputmode="decimal"
        :disabled="row.is_baseline"
        :placeholder="t('providerModels.ratio')"
        :aria-label="t('providerModels.ariaRatio', { index: index + 1 })"
        @input="onInput(index, 'cost_ratio', $event)"
      />
      <span v-if="row.is_baseline" class="badge enabled">{{ t('providerModels.baseline') }}</span>
      <button
        class="button ghost"
        type="button"
        :disabled="row.is_baseline || modelValue.rows.length === 1"
        :aria-label="t('providerModels.removeRow', { index: index + 1 })"
        @click="update(removeModelRow(modelValue, index))"
      >{{ t('action.remove') }}</button>
    </div>
    <p v-if="modelValue.rows.length === 0" class="section-note">{{ t('providerModels.empty') }}</p>
    <button class="button ghost" type="button" @click="update(addModelRow(modelValue))">{{ t('providerModels.add') }}</button>
  </fieldset>
</template>
