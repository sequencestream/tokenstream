<script setup lang="ts">
import type { ProviderModel } from '../api/client.ts'
import { t } from '../locale/state.ts'
import {
  addModel,
  addTarget,
  removeModel,
  removeTarget,
  renameModel,
  setDefaultModel,
  setTarget,
  type CustomModelDraft,
} from './models.ts'

/**
 * Edits a credential's custom models, name first.
 *
 * Each model lists the providers it reaches as rows; a row chooses one allowed
 * model, which names its provider, so a model can reach several providers.
 */
const props = defineProps<{
  modelValue: CustomModelDraft[]
  /** Every provider the operator may choose from, in list order. */
  providers: { id: number; name: string }[]
  providerModels: Record<number, ProviderModel[]>
  /** Keeps the default choices of two editors on one page apart. */
  group: string
}>()

const emit = defineEmits<{ 'update:modelValue': [value: CustomModelDraft[]] }>()

function update(next: CustomModelDraft[]) {
  emit('update:modelValue', next)
}

function label(draft: CustomModelDraft): string {
  return draft.name.trim() || t('models.unnamed')
}

function onTarget(index: number, row: number, value: string) {
  update(setTarget(props.modelValue, index, row, value === '' ? null : Number(value)))
}
</script>

<template>
  <fieldset class="wide custom-models">
    <legend>{{ t('models.legend') }}</legend>
    <p class="section-note">{{ t('models.note') }}</p>
    <div v-for="(draft, index) in modelValue" :key="index" class="custom-model">
      <div class="custom-model-head">
        <input
          :value="draft.name"
          required
          maxlength="128"
          :placeholder="t('models.name')"
          :aria-label="t('models.name')"
          @input="update(renameModel(modelValue, index, ($event.target as HTMLInputElement).value))"
        />
        <label class="binding">
          <input
            type="radio"
            :name="`${group}-default-model`"
            :checked="draft.is_default"
            :aria-label="t('models.defaultFor', { name: label(draft) })"
            @change="update(setDefaultModel(modelValue, index))"
          />
          {{ t('models.default') }}
        </label>
        <button
          class="button ghost"
          type="button"
          :disabled="modelValue.length === 1"
          :aria-label="t('models.removeNamed', { name: label(draft) })"
          @click="update(removeModel(modelValue, index))"
        >{{ t('models.remove') }}</button>
      </div>
      <div v-for="(target, row) in draft.targets" :key="row" class="custom-model-target">
        <select
          required
          :value="target ?? ''"
          :aria-label="t('models.targetFor', { name: label(draft), index: row + 1 })"
          @change="onTarget(index, row, ($event.target as HTMLSelectElement).value)"
        >
          <option value="">{{ t('models.choose') }}</option>
          <optgroup v-for="provider in providers" :key="provider.id" :label="provider.name">
            <option v-for="allowed in providerModels[provider.id] ?? []" :key="allowed.id" :value="allowed.id">
              {{ provider.name }}: {{ allowed.upstream_model }}
            </option>
          </optgroup>
        </select>
        <button
          class="button ghost"
          type="button"
          :disabled="draft.targets.length === 1"
          :aria-label="t('models.removeTarget', { name: label(draft), index: row + 1 })"
          @click="update(removeTarget(modelValue, index, row))"
        >{{ t('action.remove') }}</button>
      </div>
      <button
        class="button ghost"
        type="button"
        :aria-label="t('models.addTargetFor', { name: label(draft) })"
        @click="update(addTarget(modelValue, index))"
      >{{ t('models.addTarget') }}</button>
    </div>
    <p v-if="providers.length === 0" class="section-note">{{ t('models.noProviders') }}</p>
    <button class="button ghost" type="button" @click="update(addModel(modelValue))">{{ t('models.add') }}</button>
  </fieldset>
</template>
