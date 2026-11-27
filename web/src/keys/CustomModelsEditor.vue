<script setup lang="ts">
import type { ProviderModel } from '../api/client.ts'
import { t } from '../locale/state.ts'
import {
  addModel,
  removeModel,
  renameModel,
  setDefaultModel,
  setModelTarget,
  type CustomModelDraft,
} from './models.ts'

/**
 * Edits a credential's custom models against its bound providers.
 *
 * Each model chooses at most one allowed model per bound provider, so the
 * editor offers one choice per provider rather than a free list of targets.
 */
const props = defineProps<{
  modelValue: CustomModelDraft[]
  providerIds: number[]
  providerModels: Record<number, ProviderModel[]>
  providerName: (providerId: number) => string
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

function onTarget(index: number, providerId: number, value: string) {
  update(setModelTarget(props.modelValue, index, providerId, value === '' ? null : Number(value)))
}
</script>

<template>
  <fieldset class="wide custom-models">
    <legend>{{ t('models.legend') }}</legend>
    <p class="section-note">{{ t('models.note') }}</p>
    <p v-if="providerIds.length === 0" class="section-note">{{ t('models.noProviders') }}</p>
    <div v-for="(draft, index) in modelValue" :key="index" class="custom-model">
      <input
        :value="draft.name"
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
      <select
        v-for="providerId in providerIds"
        :key="providerId"
        :value="draft.targets[providerId] ?? ''"
        :aria-label="t('models.targetFor', { name: label(draft), provider: providerName(providerId) })"
        :title="providerName(providerId)"
        @change="onTarget(index, providerId, ($event.target as HTMLSelectElement).value)"
      >
        <option value="">{{ providerName(providerId) }}: {{ t('models.none') }}</option>
        <option v-for="allowed in providerModels[providerId] ?? []" :key="allowed.id" :value="allowed.id">
          {{ providerName(providerId) }}: {{ allowed.upstream_model }}
        </option>
      </select>
      <button
        class="button ghost"
        type="button"
        :aria-label="t('models.removeNamed', { name: label(draft) })"
        @click="update(removeModel(modelValue, index))"
      >{{ t('models.remove') }}</button>
    </div>
    <button class="button ghost" type="button" @click="update(addModel(modelValue))">{{ t('models.add') }}</button>
  </fieldset>
</template>
