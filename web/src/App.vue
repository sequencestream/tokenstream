<script setup lang="ts">
import { computed, nextTick, onMounted, reactive, ref, watch } from 'vue'

import {
  AdminApi,
  type ApiKey,
  type CredentialDebugDecision,
  type ProviderHealthWrite,
  type ProviderModel,
  type ProviderStatus,
  type ProtocolType,
  type SimulatedCondition,
} from './api/client.ts'
import { emptyAccountPage, loadAccounts, type AccountPage } from './accounts/list.ts'
import { ENDPOINTS, PROTOCOL_LABELS, TROUBLESHOOTING, curlExamples, type TroubleshootingId } from './docs/endpoints.ts'
import { locale, setLocale, settingLabel, t, type MessagePath, type MessageVars } from './locale/state.ts'
import {
  changeSetFor,
  editDraftFor,
  moveProvider,
  readExpiry,
  removeProvider,
  toggleProvider as toggleBoundProvider,
  type CredentialEditDraft,
} from './keys/edit.ts'
import CustomModelsEditor from './keys/CustomModelsEditor.vue'
import { addModel, readModels, type CustomModelDraft } from './keys/models.ts'
import { chatHistory, debugRequest, isSimulatedCondition, recordTurn, replyPath, type DebugTurn } from './keys/debug.ts'
import { emptyApiKeyPage, loadApiKeys, type ApiKeyPage } from './keys/list.ts'
import { boundDraft, boundSummary, emptyBoundDrafts, readBounds, type BoundDrafts } from './limits/bounds.ts'
import { emptyLogFilters, logFiltersChanged, type LogFilterValues } from './logs/filters.ts'
import { loadLogs, type LogPage } from './logs/list.ts'
import { emptyProviderPage, loadProviders, type ProviderPage } from './providers/list.ts'
import { loadSettings } from './settings/list.ts'
import { useAdminSession, type ActionFailure } from './session/useAdminSession.ts'

const api = new AdminApi()
const session = useAdminSession(api)

const accountName = ref('')
const password = ref('')
const busy = ref(false)
type PageCopy =
  | { source: 'page'; key: MessagePath; vars?: MessageVars }
  | { source: 'server'; text: string }

const notice = ref<PageCopy | null>(null)
const errorMessage = ref<PageCopy | null>(null)
type View = 'providers' | 'keys' | 'accounts' | 'logs' | 'settings' | 'docs'
const activeView = ref<View>('keys')

// The Docs view is static copy, so it is computed once rather than per render.
const docsExamples = curlExamples()

const settingsPage = ref({ items: [] as import('./api/client.ts').Setting[] })
const settingDrafts = ref<Record<string, string>>({})

const providerPage = ref<ProviderPage>({ ...emptyProviderPage })
const keyPage = ref<ApiKeyPage>({ ...emptyApiKeyPage })
const accountPage = ref<AccountPage>({ ...emptyAccountPage })
const editingProviderId = ref<number | null>(null)
const creatingProvider = ref(false)
// Allowed models of every listed provider, which credential forms choose from.
const providerModels = ref<Record<number, ProviderModel[]>>({})
const modelsProviderId = ref<number | null>(null)
const modelEdits = ref<Record<number, { upstream_model: string; cost_ratio: string }>>({})
const newModel = reactive({ upstream_model: '', cost_ratio: '1' })
const costBaseline = ref<ProviderModel | null>(null)
const baselineDraft = ref<number | null>(null)
const oneTimeSecret = ref<string | null>(null)
const oneTimeAction = ref<PageCopy | null>(null)
const oneTimePassword = ref<string | null>(null)

function page(key: MessagePath, vars?: MessageVars): PageCopy {
  return { source: 'page', key, vars }
}

function show(copy: PageCopy | null): string {
  if (!copy) return ''
  return copy.source === 'server' ? copy.text : t(copy.key, copy.vars)
}

function failureCopy(failure: ActionFailure): PageCopy {
  switch (failure.reason) {
    case 'session-ended':
      return page('session.ended')
    case 'transport':
      return page('request.failed', { status: failure.status })
    case 'server':
      return { source: 'server', text: failure.message }
    case 'unknown':
      return page('request.incomplete')
  }
}

function emptyCreateForm() {
  return {
    name: '',
    protocol_type: 'openai' as ProtocolType,
    endpoint: 'https://',
    upstream_api_key: '',
    status: 'enabled' as ProviderStatus,
    health: { probe_path: '', failure_threshold: '3', probe_interval_ms: '30000', probe_timeout_ms: '5000' },
    bounds: { ...emptyBoundDrafts(), max_websockets: '' },
  }
}

const createForm = reactive(emptyCreateForm())
const editForm = reactive({
  name: '',
  endpoint: '',
  upstream_api_key: '',
  status: 'enabled' as ProviderStatus,
  health: { probe_path: '', failure_threshold: '3', probe_interval_ms: '30000', probe_timeout_ms: '5000' },
  bounds: { ...emptyBoundDrafts(), max_websockets: '' },
})

const PROVIDER_BOUND_FIELDS = ['max_concurrent_requests', 'max_requests_per_second'] as const
const CREDENTIAL_BOUND_FIELDS = [
  'max_concurrent_requests',
  'max_requests_per_second',
  'max_websockets',
] as const

const accountForm = reactive({ name: '', role: 'user' as 'admin' | 'user' })
const creatingAccount = ref(false)
const keyForm = reactive({
  account_id: 0,
  name: '',
  provider_ids: [] as number[],
  default_provider_id: null as number | null,
  models: addModel([]) as CustomModelDraft[],
  bounds: emptyBoundDrafts(),
})
const credentialDialog = ref<HTMLDialogElement | null>(null)
const issuingCredential = ref(false)
const debugDialog = ref<HTMLDialogElement | null>(null)
const debugMessageInput = ref<HTMLInputElement | null>(null)
const debugKey = ref<ApiKey | null>(null)
const debugSelection = ref<number | null>(null)
const debugConditions = ref<Record<number, SimulatedCondition>>({})
const debugTurns = ref<DebugTurn[]>([])
const debugPreview = ref<CredentialDebugDecision | null>(null)
const debugMessage = ref('')
const debugError = ref<PageCopy | null>(null)
const debugBusy = ref(false)
let debugEpoch = 0

// The credential row the page is editing, and its draft. The draft is separate
// from the list so abandoning an edit leaves the listed credential untouched.
const editingKeyId = ref<number | null>(null)
const keyEditDraft = reactive<CredentialEditDraft>(emptyCredentialEditDraft())
const keyEditBounds = reactive({ ...emptyBoundDrafts() })

const logPage = ref<LogPage>({ items: [], cursor: null, exhausted: true })

// The conditions the administrator is editing, and the conditions that produced
// the rows currently shown. Paging always uses the applied conditions and their
// cursor, so a half-edited form can never splice a second result set onto the
// first.
const logFilters = reactive<LogFilterValues>(emptyLogFilters())
const appliedLogFilters = reactive<LogFilterValues>(emptyLogFilters())
const logFiltersDirty = computed(() => logFiltersChanged(logFilters, appliedLogFilters))

const providers = computed(() => providerPage.value.items)
const providerById = computed(() => new Map(providers.value.map((item) => [item.id, item])))
const accountById = computed(() => new Map(accountPage.value.items.map((item) => [item.id, item])))
const isAdmin = computed(() => session.isAdmin.value)

/** A regular user's own account identifier, once it is known. */
const ownAccountId = computed(
  () => accountPage.value.items.find((item) => item.name === session.accountName.value)?.id ?? 0,
)

function clearFeedback() {
  notice.value = null
  errorMessage.value = null
}

/**
 * Runs one administrative action with the page's shared busy and feedback state.
 *
 * A failure that ended the session also discards the loaded providers and logs,
 * because those rows belong to a session that no longer exists.
 */
async function runAction(action: () => Promise<void>) {
  clearFeedback()
  busy.value = true
  try {
    await action()
  } catch (error) {
    const failure = session.handleFailure(error)
    if (!session.signedIn.value) resetWorkspace()
    errorMessage.value = failureCopy(failure)
  } finally {
    busy.value = false
  }
}

/** Loads the views this session's role can actually reach. */
async function loadReachableViews(): Promise<void> {
  const [nextProviders, nextLogs, nextKeys] = await Promise.all([
    loadProviders(api, providerPage.value, true),
    loadLogs(api, logPage.value, appliedLogFilters, true),
    loadApiKeys(api, keyPage.value, true),
  ])
  providerPage.value = nextProviders
  logPage.value = nextLogs
  keyPage.value = nextKeys
  await loadProviderModels()
  if (session.isAdmin.value) {
    const [nextAccounts, nextSettings, nextBaseline] = await Promise.all([
      loadAccounts(api, accountPage.value, true),
      loadSettings(api),
      api.costBaseline(),
    ])
    accountPage.value = nextAccounts
    settingsPage.value = nextSettings
    resetSettingDrafts()
    setBaseline(nextBaseline)
    keyForm.account_id = ownAccountId.value || (accountPage.value.items[0]?.id ?? 0)
  }
}

async function restoreSession() {
  if (await session.restore()) {
    await runAction(loadReachableViews)
  }
}

async function signIn() {
  await runAction(async () => {
    await session.signIn(accountName.value, password.value)
    accountName.value = ''
    password.value = ''
    activeView.value = 'keys'
    await loadReachableViews()
  })
}

async function signOut() {
  await runAction(async () => {
    await session.signOut()
    resetWorkspace()
    activeView.value = 'keys'
  })
}

/** Keeps the credential form pointing at the signed-in account by default. */
watch(ownAccountId, (id) => {
  if (id && !keyForm.account_id) keyForm.account_id = id
})

/** Closes the issue dialog when the operator leaves the credential list. */
watch(activeView, (view) => {
  if (view !== 'keys') {
    closeCredentialDialog()
    closeDebugDialog()
  }
})

/** Drops every loaded view when the session ends, including an open debug dialog. */
function resetWorkspace() {
  providerPage.value = { ...emptyProviderPage }
  providerModels.value = {}
  modelsProviderId.value = null
  setBaseline(null)
  logPage.value = { items: [], cursor: null, exhausted: true }
  keyPage.value = { ...emptyApiKeyPage }
  accountPage.value = { ...emptyAccountPage }
  cancelCreate()
  cancelKeyEdit()
  closeCredentialDialog()
  closeDebugDialog()
  dismissSecret()
}

async function loadMoreProviders() {
  await runAction(async () => {
    providerPage.value = await loadProviders(api, providerPage.value, false)
    await loadProviderModels()
  })
}

/** Reads the allowed models of every listed provider and resets their edits. */
async function loadProviderModels() {
  const entries = await Promise.all(
    providers.value.map(async (provider) => [provider.id, await api.providerModels(provider.id)] as const),
  )
  providerModels.value = Object.fromEntries(entries)
  modelEdits.value = Object.fromEntries(
    entries.flatMap(([, models]) =>
      models.map((model) => [model.id, { upstream_model: model.upstream_model, cost_ratio: model.cost_ratio }]),
    ),
  )
}

function setBaseline(baseline: ProviderModel | null) {
  costBaseline.value = baseline
  baselineDraft.value = baseline?.id ?? null
}

function toggleModels(providerId: number) {
  modelsProviderId.value = modelsProviderId.value === providerId ? null : providerId
  Object.assign(newModel, { upstream_model: '', cost_ratio: '1' })
  clearFeedback()
}

async function allowModel(providerId: number) {
  await runAction(async () => {
    await api.createProviderModel(providerId, {
      upstream_model: newModel.upstream_model.trim(),
      cost_ratio: newModel.cost_ratio.trim(),
    })
    Object.assign(newModel, { upstream_model: '', cost_ratio: '1' })
    notice.value = page('providerModels.created')
    await loadProviderModels()
  })
}

/** Saves only the fields that changed. The baseline keeps its ratio of exactly one. */
async function saveModel(model: ProviderModel) {
  const edit = modelEdits.value[model.id]
  const upstream = edit.upstream_model.trim()
  const ratio = edit.cost_ratio.trim()
  const change = {
    ...(upstream !== model.upstream_model ? { upstream_model: upstream } : {}),
    ...(!model.is_baseline && ratio !== model.cost_ratio ? { cost_ratio: ratio } : {}),
  }
  if (Object.keys(change).length === 0) {
    clearFeedback()
    notice.value = page('providerModels.unchanged')
    return
  }
  await runAction(async () => {
    await api.updateProviderModel(model.provider_id, model.id, change)
    notice.value = page('providerModels.updated')
    await loadProviderModels()
    if (model.is_baseline) setBaseline(await api.costBaseline())
  })
}

async function withdrawModel(model: ProviderModel) {
  if (!window.confirm(t('confirm.modelWithdraw', { name: model.upstream_model }))) return
  await runAction(async () => {
    await api.deleteProviderModel(model.provider_id, model.id)
    notice.value = page('providerModels.withdrawn')
    await loadProviderModels()
  })
}

/** Moves the baseline. The server rescales every ratio, so the page rereads them. */
async function saveBaseline() {
  const id = baselineDraft.value
  if (id === null) return
  if (id === costBaseline.value?.id) {
    clearFeedback()
    notice.value = page('baseline.unchanged')
    return
  }
  await runAction(async () => {
    setBaseline(await api.setCostBaseline(id))
    notice.value = page('baseline.saved')
    await loadProviderModels()
  })
}

/** A credential's custom models as one line, such as `coding (default) → a: gpt-5`. */
function modelSummary(key: ApiKey): string {
  return key.models
    .map((model) => {
      const targets = model.targets.map((target) => `${providerName(target.provider_id)}: ${target.upstream_model}`)
      const suffix = model.is_default ? t('credential.defaultSuffix') : ''
      return `${model.name}${suffix} → ${targets.join(', ')}`
    })
    .join('; ')
}

async function loadMoreKeys() {
  await runAction(async () => {
    keyPage.value = await loadApiKeys(api, keyPage.value, false)
  })
}

async function loadMoreAccounts() {
  await runAction(async () => {
    accountPage.value = await loadAccounts(api, accountPage.value, false)
  })
}

function beginCreate() {
  Object.assign(createForm, emptyCreateForm())
  creatingProvider.value = true
  clearFeedback()
}

function cancelCreate() {
  Object.assign(createForm, emptyCreateForm())
  creatingProvider.value = false
}

async function createProvider() {
  const bounds = readBounds(createForm.bounds, PROVIDER_BOUND_FIELDS)
  if ('error' in bounds) {
    errorMessage.value = page(bounds.error)
    return
  }
  const health = readHealth(createForm.health)
  if ('error' in health) {
    errorMessage.value = page(health.error)
    return
  }
  await runAction(async () => {
    const { bounds: _drafts, ...fields } = createForm
    const { health: _health, ...providerFields } = fields
    await api.createProvider({ ...providerFields, ...bounds.values, ...(health.value ? { health: health.value } : {}) })
    Object.assign(createForm, emptyCreateForm())
    creatingProvider.value = false
    notice.value = page('provider.created')
    providerPage.value = await loadProviders(api, providerPage.value, true)
    await loadProviderModels()
  })
}

function beginEdit(providerId: number, source: typeof providers.value[number]) {
  editingProviderId.value = providerId
  Object.assign(editForm, {
    name: source.name,
    endpoint: source.endpoint,
    upstream_api_key: '',
    status: source.status,
    health: {
      probe_path: source.health_probe?.probe_path ?? '',
      failure_threshold: String(source.health_probe?.failure_threshold ?? 3),
      probe_interval_ms: String(source.health_probe?.probe_interval_ms ?? 30000),
      probe_timeout_ms: String(source.health_probe?.probe_timeout_ms ?? 5000),
    },
    bounds: {
      max_concurrent_requests: boundDraft(source.max_concurrent_requests),
      max_requests_per_second: boundDraft(source.max_requests_per_second),
      max_websockets: '',
    },
  })
  clearFeedback()
}

async function saveProvider(id: number) {
  const bounds = readBounds(editForm.bounds, PROVIDER_BOUND_FIELDS)
  if ('error' in bounds) {
    errorMessage.value = page(bounds.error)
    return
  }
  const health = readHealth(editForm.health, true)
  if ('error' in health) {
    errorMessage.value = page(health.error)
    return
  }
  await runAction(async () => {
    await api.updateProvider(id, {
      name: editForm.name,
      endpoint: editForm.endpoint,
      status: editForm.status,
      admission: bounds.values,
      health: health.value!,
      ...(editForm.upstream_api_key ? { upstream_api_key: editForm.upstream_api_key } : {}),
    })
    editingProviderId.value = null
    notice.value = page('provider.updated')
    providerPage.value = await loadProviders(api, providerPage.value, true)
  })
}

function readHealth(
  fields: { probe_path: string; failure_threshold: string; probe_interval_ms: string; probe_timeout_ms: string },
  includeDisabled = false,
): { value: ProviderHealthWrite | null } | { error: MessagePath } {
  const probePath = fields.probe_path.trim()
  if (!probePath) {
    return includeDisabled
      ? { value: { probe_path: null, failure_threshold: null, probe_interval_ms: null, probe_timeout_ms: null } }
      : { value: null }
  }
  const values = [fields.failure_threshold, fields.probe_interval_ms, fields.probe_timeout_ms].map((value) => Number(value))
  if (values.some((value) => !Number.isSafeInteger(value) || value <= 0)) {
    return { error: 'healthProbe.positive' }
  }
  return {
    value: {
      probe_path: probePath,
      failure_threshold: values[0],
      probe_interval_ms: values[1],
      probe_timeout_ms: values[2],
    },
  }
}

async function toggleMaintenance(id: number, maintenance: boolean) {
  await runAction(async () => {
    await api.setProviderMaintenance(id, maintenance)
    notice.value = page(maintenance ? 'provider.enteredMaintenance' : 'provider.leftMaintenance')
    providerPage.value = await loadProviders(api, providerPage.value, true)
  })
}

async function toggleProvider(id: number, current: ProviderStatus) {
  await runAction(async () => {
    const status: ProviderStatus = current === 'enabled' ? 'disabled' : 'enabled'
    await api.updateProvider(id, { status })
    notice.value = page(status === 'disabled' ? 'provider.disabled' : 'provider.enabled')
    providerPage.value = await loadProviders(api, providerPage.value, true)
  })
}

async function deleteProvider(id: number, name: string) {
  if (!window.confirm(t('confirm.providerDelete', { name }))) {
    return
  }
  await runAction(async () => {
    await api.deleteProvider(id)
    notice.value = page('provider.deleted')
    providerPage.value = await loadProviders(api, providerPage.value, true)
    await loadProviderModels()
  })
}

function beginAccount() {
  accountForm.name = ''
  accountForm.role = 'user'
  creatingAccount.value = true
  clearFeedback()
}

function cancelAccount() {
  creatingAccount.value = false
}

async function createAccount() {
  await runAction(async () => {
    const created = await api.createAccount({
      name: accountForm.name,
      role: accountForm.role,
      status: 'enabled',
    })
    creatingAccount.value = false
    if (created.generated_password) {
      oneTimePassword.value = created.generated_password
    }
    notice.value = page('account.created', { name: created.account.name })
    accountPage.value = await loadAccounts(api, accountPage.value, true)
  })
}

async function toggleAccount(id: number, current: string, name: string) {
  const status = current === 'enabled' ? 'disabled' : 'enabled'
  if (status === 'disabled' && !window.confirm(t('confirm.accountDisable', { name }))) {
    return
  }
  await runAction(async () => {
    await api.updateAccount(id, { status })
    notice.value = page(status === 'disabled' ? 'account.disabled' : 'account.enabled')
    accountPage.value = await loadAccounts(api, accountPage.value, true)
  })
}

async function deleteAccount(id: number, name: string) {
  if (!window.confirm(t('confirm.accountDelete', { name }))) return
  await runAction(async () => {
    await api.deleteAccount(id)
    notice.value = page('account.deleted')
    accountPage.value = await loadAccounts(api, accountPage.value, true)
  })
}

function resetKeyForm() {
  keyForm.name = ''
  keyForm.provider_ids = []
  keyForm.default_provider_id = null
  keyForm.models = addModel([])
  keyForm.account_id = ownAccountId.value || keyForm.account_id
  Object.assign(keyForm.bounds, emptyBoundDrafts())
}

/** Opens a blank issue dialog over the credential list. */
function beginIssue() {
  const dialog = credentialDialog.value
  if (!dialog || dialog.open) return
  resetKeyForm()
  clearFeedback()
  issuingCredential.value = true
  dialog.showModal()
  dialog.querySelector<HTMLInputElement>('input')?.focus()
}

/** Closes the issue dialog. A dialog that is already closed stays closed. */
function closeCredentialDialog() {
  credentialDialog.value?.close()
}

/** Drops the draft when the dialog finishes closing, including Escape. */
function onCredentialDialogClose() {
  issuingCredential.value = false
  resetKeyForm()
}

/**
 * Keeps a submit that is still in flight from being abandoned by Escape.
 * A dismissal drops the dialog's validation error so it does not remain on the list.
 */
function onCredentialDialogCancel(event: Event) {
  if (busy.value) {
    event.preventDefault()
    return
  }
  errorMessage.value = null
}

/** Closes the dialog from its Cancel button and drops a validation error with it. */
function cancelIssue() {
  if (busy.value) return
  errorMessage.value = null
  closeCredentialDialog()
}

/** Opens the debug dialog for one stored credential. The draft of an edit is not used. */
async function openDebug(key: ApiKey) {
  const dialog = debugDialog.value
  if (!dialog || dialog.open) return
  debugEpoch += 1
  debugKey.value = key
  debugSelection.value = null
  debugConditions.value = Object.fromEntries(key.provider_ids.map((id) => [id, 'normal' as const]))
  debugTurns.value = []
  debugPreview.value = null
  debugMessage.value = ''
  debugError.value = null
  dialog.showModal()
  await nextTick()
  debugMessageInput.value?.focus()
  await refreshDebugPreview()
}

/** Closes the debug dialog. A dialog that is already closed stays closed. */
function closeDebugDialog() {
  debugEpoch += 1
  debugDialog.value?.close()
}

/** Drops the check when the dialog finishes closing, including Escape. */
function onDebugDialogClose() {
  debugEpoch += 1
  debugKey.value = null
  debugPreview.value = null
  debugTurns.value = []
  debugError.value = null
  debugMessage.value = ''
  debugBusy.value = false
}

function setDebugSelection(providerId: number | null) {
  if (debugSelection.value === providerId) return
  debugSelection.value = providerId
  debugEpoch += 1
  void refreshDebugPreview()
}

function setDebugCondition(providerId: number, value: string) {
  if (!isSimulatedCondition(value) || debugConditions.value[providerId] === value) return
  debugConditions.value = { ...debugConditions.value, [providerId]: value }
  debugEpoch += 1
  void refreshDebugPreview()
}

function debugReplyVars(decision: CredentialDebugDecision): MessageVars {
  const providerId = decision.selected_provider_id
  return {
    provider: providerId === null ? t('debug.noProvider') : providerName(providerId),
    code: decision.code ?? '',
    status: decision.http_status ?? '',
  }
}

function turnProvider(turn: DebugTurn): string {
  const providerId = turn.decision.selected_provider_id
  return providerId === null ? t('debug.noProvider') : providerName(providerId)
}

function conditionLabel(condition: SimulatedCondition): string {
  if (condition === 'network_error') return t('debug.condition.networkError')
  if (condition === 'unreachable') return t('debug.condition.unreachable')
  return t('debug.condition.normal')
}

function conditionLine(turn: DebugTurn): string {
  if (turn.conditions.length === 0) return t('debug.forward.none')
  return turn.conditions.map((item) => `${providerName(item.provider_id)} ${conditionLabel(item.condition)}`).join(', ')
}

function failureText(code: string | null): string {
  if (code === 'connect_failed') return t('debug.failure.connect')
  if (code === 'timed_out') return t('debug.failure.timeout')
  if (code === 'credential_unreadable') return t('debug.failure.credential')
  if (code === 'empty_reply') return t('debug.failure.empty')
  if (code === 'response_unreadable' || code === 'response_too_large') return t('debug.failure.unreadable')
  if (code === 'target_invalid' || code === 'request_invalid') return t('debug.failure.target')
  if (code === 'model_unavailable') return t('debug.failure.model')
  return code ?? ''
}

function debugNote(turn: DebugTurn): string {
  const vars = {
    ...debugReplyVars(turn.decision),
    error: failureText(turn.decision.upstream_error),
    status: String(turn.decision.upstream_status ?? turn.decision.http_status ?? ''),
  }
  if (turn.decision.strategy !== 'forward') return t(replyPath(turn.decision.strategy), vars)
  if (turn.reply) return t('debug.outcome.returned', vars)
  if (turn.decision.upstream_status !== null) return t('debug.outcome.upstreamError', vars)
  return t('debug.outcome.connectFailed', vars)
}

function debugFacts(turn: DebugTurn): string {
  const status = turn.decision.upstream_status ?? turn.decision.http_status
  return [
    turnProvider(turn),
    turn.decision.strategy,
    turn.decision.code ?? t('debug.forward.none'),
    status === null ? t('debug.forward.none') : `HTTP ${status}`,
    conditionLine(turn),
  ].join(' · ')
}

function explainDebugFailure(error: unknown): PageCopy {
  const failure = session.handleFailure(error)
  if (!session.signedIn.value) {
    resetWorkspace()
    errorMessage.value = failureCopy(failure)
  }
  return failureCopy(failure)
}

/** Reads the decision for the conditions currently on screen, without recording a message. */
async function refreshDebugPreview() {
  const key = debugKey.value
  if (!key) return
  const epoch = debugEpoch
  try {
    const decision = await api.debugCredential(
      key.id,
      debugRequest(key.provider_ids, debugConditions.value, debugSelection.value, null, []),
    )
    if (epoch !== debugEpoch || debugKey.value?.id !== key.id) return
    debugPreview.value = decision
    debugError.value = null
  } catch (error) {
    if (epoch !== debugEpoch) return
    debugPreview.value = null
    debugError.value = explainDebugFailure(error)
  }
}

/** Records one chat turn under the conditions in force now. Earlier turns stay as sent. */
async function sendDebugMessage() {
  const key = debugKey.value
  const message = debugMessage.value
  if (!key || message.trim() === '' || debugBusy.value) return
  debugBusy.value = true
  const epoch = debugEpoch
  const request = debugRequest(
    key.provider_ids,
    debugConditions.value,
    debugSelection.value,
    message,
    chatHistory(debugTurns.value),
  )
  try {
    const decision = await api.debugCredential(key.id, request)
    if (debugKey.value?.id !== key.id) return
    debugTurns.value = recordTurn(
      debugTurns.value,
      decision.message ?? message,
      decision.reply,
      decision,
      request.conditions,
    )
    debugMessage.value = ''
    if (epoch === debugEpoch) {
      debugPreview.value = decision
      debugError.value = null
    }
  } catch (error) {
    if (debugKey.value?.id === key.id) debugError.value = explainDebugFailure(error)
  } finally {
    debugBusy.value = false
  }
}

async function issueKey() {
  const bounds = readBounds(keyForm.bounds, CREDENTIAL_BOUND_FIELDS)
  if ('error' in bounds) {
    errorMessage.value = page(bounds.error)
    return
  }
  const models = readModels(keyForm.models, keyForm.provider_ids)
  if ('error' in models) {
    errorMessage.value = page(models.error)
    return
  }
  await runAction(async () => {
    const issued = await api.createApiKey({
      account_id: keyForm.account_id,
      name: keyForm.name,
      provider_ids: keyForm.provider_ids,
      default_provider_id: keyForm.default_provider_id,
      status: 'enabled',
      models: models.value,
      ...bounds.values,
    })
    showSecret(issued.api_key_secret, page('credential.forName', { name: issued.api_key.name }))
    resetKeyForm()
    closeCredentialDialog()
    keyPage.value = await loadApiKeys(api, keyPage.value, true)
  })
}

async function toggleProviderBinding(providerId: number) {
  const bound = keyForm.provider_ids.includes(providerId)
  keyForm.provider_ids = bound
    ? keyForm.provider_ids.filter((id) => id !== providerId)
    : [...keyForm.provider_ids, providerId]
  if (keyForm.default_provider_id !== null && !keyForm.provider_ids.includes(keyForm.default_provider_id)) {
    keyForm.default_provider_id = null
  }
}

/** A blank credential edit, used before any credential is chosen. */
function emptyCredentialEditDraft(): CredentialEditDraft {
  return {
    name: '',
    status: 'enabled',
    expires_at: '',
    provider_ids: [],
    default_provider_id: null,
    models: [],
    bounds: emptyBoundDrafts(),
  }
}

/**
 * Opens the inline edit for one credential.
 *
 * The stored bounds and provider order come back as drafts, so the operator
 * starts from what is actually stored and a cancelled edit changes nothing.
 */
function beginKeyEdit(key: typeof keyPage.value.items[number]) {
  editingKeyId.value = key.id
  const draft = editDraftFor(key)
  Object.assign(keyEditDraft, draft)
  Object.assign(keyEditBounds, {
    max_concurrent_requests: draft.bounds.max_concurrent_requests,
    max_requests_per_second: draft.bounds.max_requests_per_second,
    max_websockets: draft.bounds.max_websockets,
  })
  clearFeedback()
}

function cancelKeyEdit() {
  editingKeyId.value = null
  clearFeedback()
}

/** Adds or removes a provider from the edited set, keeping the default valid. */
function toggleKeyProvider(providerId: number) {
  const next = toggleBoundProvider(
    keyEditDraft.provider_ids,
    keyEditDraft.default_provider_id,
    providerId,
  )
  keyEditDraft.provider_ids = next.provider_ids
  keyEditDraft.default_provider_id = next.default_provider_id
}

/** Reorders the edited set, which is the credential's routing preference. */
function moveKeyProvider(providerId: number, offset: number) {
  keyEditDraft.provider_ids = moveProvider(keyEditDraft.provider_ids, providerId, offset)
}

/**
 * Saves the edited credential in place.
 *
 * Bounds and the expiration are read before the request, so a zero or a past
 * instant is reported here instead of costing a round trip. A failure keeps the
 * edit open with its drafts intact so the operator can correct it.
 */
async function saveKey(id: number) {
  const bounds = readBounds(keyEditBounds, CREDENTIAL_BOUND_FIELDS)
  if ('error' in bounds) {
    errorMessage.value = page(bounds.error)
    return
  }
  const expiry = readExpiry(keyEditDraft.expires_at)
  if ('error' in expiry) {
    errorMessage.value = page(expiry.error)
    return
  }
  if (keyEditDraft.provider_ids.length === 0) {
    errorMessage.value = page('credential.bind')
    return
  }
  if (keyEditDraft.name.trim() === '') {
    errorMessage.value = page('credential.nameRequired')
    return
  }
  const models = readModels(keyEditDraft.models, keyEditDraft.provider_ids)
  if ('error' in models) {
    errorMessage.value = page(models.error)
    return
  }
  await runAction(async () => {
    await api.updateApiKey(id, changeSetFor(keyEditDraft, expiry.value, bounds.values, models.value))
    editingKeyId.value = null
    notice.value = page('credential.updated')
    // Reloading with the applied conditions keeps the list on one result set.
    keyPage.value = await loadApiKeys(api, keyPage.value, true)
  })
}

async function rotateKey(id: number, name: string) {
  if (!window.confirm(t('confirm.credentialRotate', { name }))) {
    return
  }
  await runAction(async () => {
    const rotated = await api.rotateApiKey(id)
    showSecret(rotated.api_key_secret, page('credential.newForName', { name: rotated.api_key.name }))
    keyPage.value = await loadApiKeys(api, keyPage.value, true)
  })
}

async function deleteKey(id: number, name: string) {
  if (!window.confirm(t('confirm.credentialDelete', { name }))) {
    return
  }
  await runAction(async () => {
    await api.deleteApiKey(id)
    notice.value = page('credential.deleted')
    keyPage.value = await loadApiKeys(api, keyPage.value, true)
  })
}

function showSecret(value: string, action: PageCopy) {
  oneTimeSecret.value = value
  oneTimeAction.value = action
}

function dismissSecret() {
  oneTimeSecret.value = null
  oneTimeAction.value = null
  oneTimePassword.value = null
}

async function copyPassword() {
  if (!oneTimePassword.value) return
  await navigator.clipboard.writeText(oneTimePassword.value)
  notice.value = page('password.copied')
}

async function copySecret() {
  if (!oneTimeSecret.value) return
  await navigator.clipboard.writeText(oneTimeSecret.value)
  notice.value = page('credential.copied')
}

async function loadMoreLogs() {
  await runAction(async () => {
    logPage.value = await loadLogs(api, logPage.value, appliedLogFilters, false)
  })
}

async function applyLogFilters() {
  await runAction(async () => {
    Object.assign(appliedLogFilters, { ...logFilters })
    logPage.value = await loadLogs(api, logPage.value, appliedLogFilters, true)
  })
}

function resetLogFilters() {
  Object.assign(logFilters, emptyLogFilters())
  void applyLogFilters()
}

function resetSettingDrafts() {
  const drafts: Record<string, string> = {}
  for (const item of settingsPage.value.items) {
    drafts[item.name] = item.secret ? '' : (item.value ?? '')
  }
  settingDrafts.value = drafts
}

async function saveSettings() {
  await runAction(async () => {
    const patch: Record<string, string> = {}
    for (const item of settingsPage.value.items) {
      const draft = settingDrafts.value[item.name] ?? ''
      if (item.secret) {
        if (draft) patch[item.name] = draft
        continue
      }
      if (draft !== (item.value ?? '')) patch[item.name] = draft
    }
    if (Object.keys(patch).length === 0) {
      notice.value = page('settings.unchangedNotice')
      return
    }
    settingsPage.value = await api.updateSettings(patch)
    resetSettingDrafts()
    const pending = settingsPage.value.items.some((item) => item.pending_restart)
    notice.value = page(pending ? 'settings.savedPending' : 'settings.saved')
  })
}

function formatDate(value: string | null) {
  if (!value) return '—'
  return new Intl.DateTimeFormat(locale.value, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).format(new Date(value))
}

function providerName(providerId: number) {
  return providerById.value.get(providerId)?.name ?? `#${providerId}`
}

function accountLabel(accountId: number) {
  const account = accountById.value.get(accountId)
  return account ? account.name : `#${accountId}`
}

const viewTitleKey = {
  keys: 'view.keys.title',
  providers: 'view.providers.title',
  accounts: 'view.accounts.title',
  logs: 'view.logs.title',
  settings: 'view.settings.title',
  docs: 'view.docs.title',
} as const satisfies Record<View, MessagePath>

const viewLedeKey = {
  keys: 'view.keys.lede',
  providers: 'view.providers.lede',
  accounts: 'view.accounts.lede',
  logs: 'view.logs.lede',
  settings: 'view.settings.lede',
  docs: 'view.docs.lede',
} as const satisfies Record<View, MessagePath>

function viewTitle(view: View) {
  return t(viewTitleKey[view])
}

function viewLede(view: View) {
  return t(viewLedeKey[view])
}

function statusLabel(status: 'enabled' | 'disabled') {
  return status === 'enabled' ? t('status.enabled') : t('status.disabled')
}

function roleLabel(role: 'admin' | 'user') {
  return role === 'admin' ? t('role.admin') : t('role.user')
}

function healthLabel(state: 'healthy' | 'isolated' | 'maintenance') {
  if (state === 'healthy') return t('health.healthy')
  if (state === 'isolated') return t('health.isolated')
  return t('health.maintenance')
}

function exampleTitle(id: string) {
  if (id === 'chat-completions' || id === 'responses' || id === 'messages') return t(`docs.example.${id}`)
  return id
}

function troubleSymptom(id: TroubleshootingId) {
  if (id === 'unauthorized') return t('docs.symptom.unauthorized')
  if (id === 'mismatch') return t('docs.symptom.mismatch')
  return t('docs.symptom.unavailable')
}

function troubleCause(id: TroubleshootingId) {
  if (id === 'unauthorized') return t('docs.cause.unauthorized')
  if (id === 'mismatch') return t('docs.cause.mismatch')
  return t('docs.cause.unavailable')
}

onMounted(restoreSession)
</script>

<template>
  <div class="shell">
    <header class="masthead">
      <a class="brand" href="/" :aria-label="t('documentTitle')">
        <span class="brand-mark">T</span>
        <span>Tokenstream</span>
      </a>
      <nav v-if="session.signedIn.value" class="tabs" :aria-label="t('nav.label')">
        <button
          :class="{ active: activeView === 'keys' }"
          :aria-current="activeView === 'keys' ? 'page' : undefined"
          @click="activeView = 'keys'"
        >{{ t('nav.credentials') }}</button>
        <button
          v-if="isAdmin"
          :class="{ active: activeView === 'providers' }"
          :aria-current="activeView === 'providers' ? 'page' : undefined"
          @click="activeView = 'providers'"
        >{{ t('nav.providers') }}</button>
        <button
          v-if="isAdmin"
          :class="{ active: activeView === 'accounts' }"
          :aria-current="activeView === 'accounts' ? 'page' : undefined"
          @click="activeView = 'accounts'"
        >{{ t('nav.accounts') }}</button>
        <button
          :class="{ active: activeView === 'logs' }"
          :aria-current="activeView === 'logs' ? 'page' : undefined"
          @click="activeView = 'logs'"
        >{{ t('nav.logs') }}</button>
        <button
          v-if="isAdmin"
          :class="{ active: activeView === 'settings' }"
          :aria-current="activeView === 'settings' ? 'page' : undefined"
          @click="activeView = 'settings'"
        >{{ t('nav.settings') }}</button>
        <button
          :class="{ active: activeView === 'docs' }"
          :aria-current="activeView === 'docs' ? 'page' : undefined"
          @click="activeView = 'docs'"
        >{{ t('nav.docs') }}</button>
      </nav>
      <div class="masthead-end">
        <div class="locale" role="group" :aria-label="t('locale.switch')">
          <button type="button" :aria-pressed="locale === 'en'" @click="setLocale('en')">EN</button>
          <button type="button" :aria-pressed="locale === 'zh-CN'" @click="setLocale('zh-CN')">中文</button>
        </div>
        <span v-if="session.signedIn.value" class="identity">
          {{ session.accountName.value }}
          <span class="badge neutral">{{ roleLabel(session.role.value) }}</span>
        </span>
        <button v-if="session.signedIn.value" class="button ghost sign-out" :disabled="busy" @click="signOut">{{ t('session.signOut') }}</button>
      </div>
    </header>

    <main v-if="session.checking.value" class="center-card" aria-live="polite">
      <div class="spinner"></div>
      <p>{{ t('session.checking') }}</p>
    </main>

    <main v-else-if="!session.signedIn.value" class="login-layout">
      <form class="card login-card" @submit.prevent="signIn">
        <h2>{{ t('signIn.title') }}</h2>
        <p class="login-note">{{ t('signIn.note') }}</p>
        <label>
          {{ t('signIn.account') }}
          <input v-model="accountName" autocomplete="username" required autofocus placeholder="admin" />
        </label>
        <label>
          {{ t('signIn.password') }}
          <input v-model="password" type="password" autocomplete="current-password" required />
        </label>
        <p v-if="errorMessage" class="alert error" role="alert">{{ show(errorMessage) }}</p>
        <button class="button primary" :disabled="busy">{{ busy ? t('signIn.busy') : t('signIn.submit') }}</button>
      </form>
    </main>

    <main v-else class="workspace">
      <section class="page-heading">
        <div>
          <h1>{{ viewTitle(activeView) }}</h1>
          <p class="lede">{{ viewLede(activeView) }}</p>
        </div>
        <button
          v-if="activeView === 'keys' && !issuingCredential"
          class="button primary"
          type="button"
          :disabled="busy"
          @click="beginIssue"
        >{{ t('action.createCredential') }}</button>
        <button
          v-if="isAdmin && activeView === 'providers' && !creatingProvider"
          class="button primary"
          type="button"
          :disabled="busy"
          @click="beginCreate"
        >{{ t('action.newProvider') }}</button>
        <button
          v-if="isAdmin && activeView === 'accounts' && !creatingAccount"
          class="button primary"
          type="button"
          :disabled="busy"
          @click="beginAccount"
        >{{ t('action.newAccount') }}</button>
      </section>

      <p v-if="errorMessage && !issuingCredential" class="alert error" role="alert">{{ show(errorMessage) }}</p>
      <p v-if="notice" class="alert success" role="status">{{ show(notice) }}</p>

      <section v-if="oneTimeSecret" class="credential-card" aria-live="assertive">
        <div>
          <h2>{{ show(oneTimeAction) }}</h2>
          <p>{{ t('secret.once') }}</p>
        </div>
        <code>{{ oneTimeSecret }}</code>
        <div class="actions">
          <button class="button primary" @click="copySecret">{{ t('secret.copy') }}</button>
          <button class="button ghost" @click="dismissSecret">{{ t('secret.stored') }}</button>
        </div>
      </section>

      <section v-if="oneTimePassword" class="credential-card" aria-live="assertive">
        <div>
          <h2>{{ t('password.title') }}</h2>
          <p>{{ t('password.once') }}</p>
        </div>
        <code>{{ oneTimePassword }}</code>
        <div class="actions">
          <button class="button primary" @click="copyPassword">{{ t('password.copy') }}</button>
          <button class="button ghost" @click="dismissSecret">{{ t('secret.stored') }}</button>
        </div>
      </section>

      <template v-if="activeView === 'keys'">
        <dialog
          ref="credentialDialog"
          class="modal"
          aria-labelledby="credential-issue-title"
          @close="onCredentialDialogClose"
          @cancel="onCredentialDialogCancel"
        >
          <form class="provider-form" @submit.prevent="issueKey">
            <div class="section-title wide">
              <h2 id="credential-issue-title">{{ t('credential.issueTitle') }}</h2>
              <span class="section-note">{{ t('credential.issueNote') }}</span>
            </div>
            <p v-if="errorMessage && issuingCredential" class="alert error wide" role="alert">{{ show(errorMessage) }}</p>
            <label>{{ t('credential.name') }}<input v-model="keyForm.name" maxlength="128" required placeholder="ci" /></label>
            <label v-if="isAdmin">
              {{ t('credential.owningAccount') }}
              <select v-model.number="keyForm.account_id" required>
                <option v-for="account in accountPage.items" :key="account.id" :value="account.id">{{ account.name }}</option>
              </select>
            </label>
            <fieldset class="wide bindings">
              <legend>{{ t('credential.providersLegend') }}</legend>
              <label v-for="provider in providers" :key="provider.id" class="binding">
                <input
                  type="checkbox"
                  :value="provider.id"
                  :checked="keyForm.provider_ids.includes(provider.id)"
                  @change="toggleProviderBinding(provider.id)"
                />
                {{ provider.name }}
              </label>
              <p v-if="providers.length === 0" class="section-note">{{ t('credential.noProviders') }}</p>
            </fieldset>
            <label v-if="isAdmin" class="wide">
              {{ t('credential.defaultProvider') }}
              <select v-model="keyForm.default_provider_id">
                <option :value="null">{{ t('credential.firstBound') }}</option>
                <option v-for="id in keyForm.provider_ids" :key="id" :value="id">{{ providerName(id) }}</option>
              </select>
            </label>
            <CustomModelsEditor
              v-model="keyForm.models"
              :provider-ids="keyForm.provider_ids"
              :provider-models="providerModels"
              :provider-name="providerName"
              group="issue"
            />
            <fieldset class="wide bounds">
              <legend>{{ t('bounds.legendCredential') }}</legend>
              <label>{{ t('bounds.maxConcurrent') }}
                <input v-model="keyForm.bounds.max_concurrent_requests" inputmode="numeric" :placeholder="t('bounds.placeholder')" :aria-label="t('bounds.ariaConcurrent')" />
              </label>
              <label>{{ t('bounds.maxRate') }}
                <input v-model="keyForm.bounds.max_requests_per_second" inputmode="numeric" :placeholder="t('bounds.placeholder')" :aria-label="t('bounds.ariaRate')" />
              </label>
              <label>{{ t('bounds.maxWebsockets') }}
                <input v-model="keyForm.bounds.max_websockets" inputmode="numeric" :placeholder="t('bounds.placeholder')" :aria-label="t('bounds.ariaWebsockets')" />
              </label>
              <p class="section-note">{{ t('bounds.note') }}</p>
            </fieldset>
            <div class="actions wide">
              <button class="button primary" :disabled="busy" :title="keyForm.provider_ids.length === 0 ? t('credential.bindTitle') : undefined">{{ t('action.submit') }}</button>
              <button class="button ghost" type="button" :disabled="busy" @click="cancelIssue">{{ t('action.cancel') }}</button>
            </div>
          </form>
        </dialog>

        <dialog
          ref="debugDialog"
          class="modal debug-modal"
          aria-labelledby="credential-debug-title"
          @close="onDebugDialogClose"
        >
          <div class="section-title">
            <h2 id="credential-debug-title">{{ t('debug.title', { name: debugKey?.name ?? '' }) }}</h2>
            <span class="section-note">{{ t('debug.note') }}</span>
          </div>
          <p v-if="debugError" class="alert error" role="alert">{{ show(debugError) }}</p>
          <fieldset class="debug-providers">
            <legend>{{ t('debug.providers') }}</legend>
            <label class="debug-row debug-row-choice">
              <input
                type="radio"
                name="debug-target"
                :checked="debugSelection === null"
                @change="setDebugSelection(null)"
              />
              <span>{{ t('debug.addressDefault') }}</span>
            </label>
            <div v-for="id in debugKey?.provider_ids ?? []" :key="id" class="debug-row">
              <label class="debug-address">
                <input
                  type="radio"
                  name="debug-target"
                  :checked="debugSelection === id"
                  @change="setDebugSelection(id)"
                />
                <span class="debug-provider-name">{{ providerName(id) }}</span>
              </label>
              <span v-if="providerById.get(id)" class="section-note debug-stored">
                {{ statusLabel(providerById.get(id)!.status) }}
                ·
                {{ healthLabel(providerById.get(id)!.health) }}
              </span>
              <span v-else class="section-note debug-stored"></span>
              <select
                :value="debugConditions[id] ?? 'normal'"
                :aria-label="t('debug.conditionFor', { name: providerName(id) })"
                @change="setDebugCondition(id, ($event.target as HTMLSelectElement).value)"
              >
                <option value="normal">{{ t('debug.condition.normal') }}</option>
                <option value="network_error">{{ t('debug.condition.networkError') }}</option>
                <option value="unreachable">{{ t('debug.condition.unreachable') }}</option>
              </select>
            </div>
            <p v-if="(debugKey?.provider_ids.length ?? 0) === 0" class="section-note">{{ t('credential.noProviders') }}</p>
          </fieldset>
          <p class="section-note">{{ t('debug.noReroute') }}</p>
          <p v-if="debugPreview" class="debug-strategy" aria-live="polite">
            {{ t(replyPath(debugPreview.strategy), debugReplyVars(debugPreview)) }}
          </p>
          <p v-else-if="!debugError" class="section-note">{{ t('debug.checking') }}</p>
          <div class="debug-log" role="log" :aria-label="t('debug.chat')">
            <p v-if="debugTurns.length === 0" class="section-note">{{ t('debug.emptyChat') }}</p>
            <div v-for="(turn, index) in debugTurns" :key="index" class="debug-exchange">
              <article class="debug-msg user">
                <p class="debug-who">{{ t('debug.you') }}</p>
                <p class="debug-body">{{ turn.message }}</p>
              </article>
              <article v-if="turn.reply" class="debug-msg model">
                <p class="debug-who">{{ turnProvider(turn) }}</p>
                <p class="debug-body">{{ turn.reply }}</p>
              </article>
              <article class="debug-msg note">
                <p class="debug-who">{{ t('debug.kind.debug') }}</p>
                <p class="debug-body">{{ debugNote(turn) }}</p>
                <p class="debug-facts">{{ debugFacts(turn) }}</p>
              </article>
            </div>
          </div>
          <p class="section-note">{{ t('debug.history') }}</p>
          <form class="debug-compose" @submit.prevent="sendDebugMessage">
            <input
              ref="debugMessageInput"
              v-model="debugMessage"
              type="text"
              maxlength="4000"
              autocomplete="off"
              :placeholder="t('debug.placeholder')"
              :aria-label="t('debug.placeholder')"
            />
            <button class="button primary" :disabled="debugBusy || debugMessage.trim() === ''">{{ t('debug.send') }}</button>
            <button class="button ghost" type="button" @click="closeDebugDialog">{{ t('action.cancel') }}</button>
          </form>
        </dialog>

        <section class="card table-card" :aria-label="t('credential.tableLabel')">
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{{ t('column.id') }}</th>
                  <th>{{ t('column.name') }}</th>
                  <th v-if="isAdmin">{{ t('column.account') }}</th>
                  <th>{{ t('column.status') }}</th>
                  <th class="fill">{{ t('column.providers') }}</th>
                  <th>{{ t('column.models') }}</th>
                  <th>{{ t('column.bounds') }}</th>
                  <th>{{ t('column.keyId') }}</th>
                  <th>{{ t('column.expires') }}</th>
                  <th>{{ t('column.created') }}</th>
                  <th>{{ t('column.actions') }}</th>
                </tr>
              </thead>
              <tbody>
                <template v-for="key in keyPage.items" :key="key.id">
                  <tr v-if="editingKeyId === key.id">
                    <td>{{ key.id }}</td>
                    <td><input v-model="keyEditDraft.name" maxlength="128" required :aria-label="t('credential.ariaName')" /></td>
                    <td v-if="isAdmin">{{ accountLabel(key.account_id) }}</td>
                    <td>
                      <select v-model="keyEditDraft.status" :aria-label="t('credential.ariaStatus')">
                        <option value="enabled">{{ t('status.enabledOption') }}</option>
                        <option value="disabled">{{ t('status.disabledOption') }}</option>
                      </select>
                    </td>
                    <td class="fill">
                      <div class="row-bindings">
                        <div v-for="(id, index) in keyEditDraft.provider_ids" :key="id" class="binding-row">
                          <span class="binding-name">
                            {{ providerName(id) }}<span v-if="id === keyEditDraft.default_provider_id">{{ t('credential.defaultSuffix') }}</span>
                          </span>
                          <button
                            class="button ghost"
                            type="button"
                            :disabled="index === 0"
                            :aria-label="t('credential.moveEarlier', { name: providerName(id) })"
                            @click="moveKeyProvider(id, -1)"
                          >↑</button>
                          <button
                            class="button ghost"
                            type="button"
                            :disabled="index === keyEditDraft.provider_ids.length - 1"
                            :aria-label="t('credential.moveLater', { name: providerName(id) })"
                            @click="moveKeyProvider(id, 1)"
                          >↓</button>
                          <button
                            class="button ghost"
                            type="button"
                            :aria-label="t('credential.remove', { name: providerName(id) })"
                            @click="toggleKeyProvider(id)"
                          >{{ t('action.remove') }}</button>
                        </div>
                        <label v-for="provider in providers" :key="provider.id" v-show="!keyEditDraft.provider_ids.includes(provider.id)" class="binding">
                          <input type="checkbox" :value="provider.id" @change="toggleKeyProvider(provider.id)" />
                          {{ t('credential.add', { name: provider.name }) }}
                        </label>
                        <label class="binding">
                          {{ t('credential.defaultLabel') }}
                          <select v-model.number="keyEditDraft.default_provider_id">
                            <option :value="null">{{ t('credential.noDefault') }}</option>
                            <option v-for="id in keyEditDraft.provider_ids" :key="id" :value="id">{{ providerName(id) }}</option>
                          </select>
                        </label>
                      </div>
                    </td>
                    <td>
                      <CustomModelsEditor
                        v-model="keyEditDraft.models"
                        :provider-ids="keyEditDraft.provider_ids"
                        :provider-models="providerModels"
                        :provider-name="providerName"
                        :group="`edit-${key.id}`"
                      />
                    </td>
                    <td>
                      <div class="row-bounds">
                        <input
                          v-model="keyEditBounds.max_concurrent_requests"
                          inputmode="numeric"
                          :placeholder="t('bounds.placeholder')"
                          :aria-label="t('bounds.ariaConcurrent')"
                        />
                        <input
                          v-model="keyEditBounds.max_requests_per_second"
                          inputmode="numeric"
                          :placeholder="t('bounds.placeholder')"
                          :aria-label="t('bounds.ariaRate')"
                        />
                        <input
                          v-model="keyEditBounds.max_websockets"
                          inputmode="numeric"
                          :placeholder="t('bounds.placeholder')"
                          :aria-label="t('bounds.ariaWebsockets')"
                        />
                      </div>
                    </td>
                    <td><code>{{ key.key_id }}</code></td>
                    <td>
                      <input v-model="keyEditDraft.expires_at" type="datetime-local" :aria-label="t('expiry.aria')" />
                    </td>
                    <td>{{ formatDate(key.created_at) }}</td>
                    <td class="row-actions">
                      <div class="actions">
                        <button class="button primary" :disabled="busy" @click="saveKey(key.id)">{{ t('action.save') }}</button>
                        <button class="button ghost" type="button" @click="cancelKeyEdit">{{ t('action.cancel') }}</button>
                      </div>
                    </td>
                  </tr>
                  <tr v-else>
                    <td>{{ key.id }}</td>
                    <td>{{ key.name }}</td>
                    <td v-if="isAdmin">{{ accountLabel(key.account_id) }}</td>
                    <td><span class="badge" :class="key.status">{{ statusLabel(key.status) }}</span></td>
                    <td class="fill">
                      <span v-for="(id, index) in key.provider_ids" :key="id">
                        {{ providerName(id) }}<span v-if="id === key.default_provider_id">{{ t('credential.defaultSuffix') }}</span>{{ index < key.provider_ids.length - 1 ? ', ' : '' }}
                      </span>
                    </td>
                    <td>{{ modelSummary(key) }}</td>
                    <td>{{ boundSummary([[t('bounds.conc'), key.max_concurrent_requests], [t('bounds.rate'), key.max_requests_per_second], [t('bounds.ws'), key.max_websockets]], t('bounds.unbounded')) }}</td>
                    <td><code>{{ key.key_id }}</code></td>
                    <td>{{ formatDate(key.expires_at) }}</td>
                    <td>{{ formatDate(key.created_at) }}</td>
                    <td class="row-actions">
                      <div class="actions">
                        <button class="button ghost" type="button" @click="openDebug(key)">{{ t('action.debug') }}</button>
                        <button class="button ghost" @click="beginKeyEdit(key)">{{ t('action.edit') }}</button>
                        <button class="button ghost" :disabled="busy" @click="rotateKey(key.id, key.name)">{{ t('action.rotate') }}</button>
                        <button class="button danger" :disabled="busy" @click="deleteKey(key.id, key.name)">{{ t('action.delete') }}</button>
                      </div>
                    </td>
                  </tr>
                </template>
              </tbody>
            </table>
          </div>
          <div v-if="keyPage.items.length === 0" class="empty-state">{{ t('credential.empty') }}</div>
          <button v-if="!keyPage.exhausted" class="button load-more" :disabled="busy" @click="loadMoreKeys">{{ t('action.loadMore') }}</button>
        </section>
      </template>

      <template v-else-if="activeView === 'providers'">
        <section v-if="creatingProvider" class="card create-card">
          <div class="section-title">
            <h2>{{ t('provider.addTitle') }}</h2>
            <span class="section-note">{{ t('provider.addNote') }}</span>
          </div>
          <form class="provider-form" @submit.prevent="createProvider">
            <label>{{ t('provider.name') }}<input v-model="createForm.name" maxlength="128" required placeholder="primary-openai" /></label>
            <label>{{ t('provider.protocol') }}<select v-model="createForm.protocol_type"><option value="openai">OpenAI</option><option value="anthropic">Anthropic</option></select></label>
            <label>{{ t('column.status') }}<select v-model="createForm.status"><option value="enabled">{{ t('status.enabledOption') }}</option><option value="disabled">{{ t('status.disabledOption') }}</option></select></label>
            <label class="wide">{{ t('provider.endpoint') }}<input v-model="createForm.endpoint" type="url" required placeholder="https://api.example.com" /></label>
            <label class="wide">{{ t('provider.upstreamKey') }}<input v-model="createForm.upstream_api_key" type="password" autocomplete="new-password" required /></label>
            <fieldset class="wide bounds">
              <legend>{{ t('bounds.legendProvider') }}</legend>
              <label>{{ t('bounds.maxConcurrent') }}
                <input v-model="createForm.bounds.max_concurrent_requests" inputmode="numeric" :placeholder="t('bounds.placeholder')" :aria-label="t('bounds.ariaConcurrent')" />
              </label>
              <label>{{ t('bounds.maxRate') }}
                <input v-model="createForm.bounds.max_requests_per_second" inputmode="numeric" :placeholder="t('bounds.placeholder')" :aria-label="t('bounds.ariaRate')" />
              </label>
              <p class="section-note">{{ t('bounds.note') }}</p>
            </fieldset>
            <fieldset class="wide bounds">
              <legend>{{ t('healthProbe.legend') }}</legend>
              <label>{{ t('healthProbe.path') }}<input v-model="createForm.health.probe_path" :placeholder="t('healthProbe.pathPlaceholder')" :aria-label="t('healthProbe.ariaPath')" /></label>
              <label>{{ t('healthProbe.threshold') }}<input v-model="createForm.health.failure_threshold" inputmode="numeric" :aria-label="t('healthProbe.ariaThreshold')" /></label>
              <label>{{ t('healthProbe.interval') }}<input v-model="createForm.health.probe_interval_ms" inputmode="numeric" :aria-label="t('healthProbe.ariaInterval')" /></label>
              <label>{{ t('healthProbe.timeout') }}<input v-model="createForm.health.probe_timeout_ms" inputmode="numeric" :aria-label="t('healthProbe.ariaTimeout')" /></label>
              <p class="section-note">{{ t('healthProbe.note') }}</p>
            </fieldset>
            <div class="actions wide">
              <button class="button primary" :disabled="busy">{{ t('action.createProvider') }}</button>
              <button class="button ghost" type="button" @click="cancelCreate">{{ t('action.cancel') }}</button>
            </div>
          </form>
        </section>

        <section class="card table-card" :aria-label="t('provider.tableLabel')">
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{{ t('column.id') }}</th>
                  <th>{{ t('column.name') }}</th>
                  <th>{{ t('column.protocol') }}</th>
                  <th>{{ t('column.status') }}</th>
                  <th>{{ t('column.health') }}</th>
                  <th class="fill">{{ t('column.endpoint') }}</th>
                  <th>{{ t('column.upstreamKey') }}</th>
                  <th>{{ t('column.bounds') }}</th>
                  <th>{{ t('column.created') }}</th>
                  <th>{{ t('column.actions') }}</th>
                </tr>
              </thead>
              <tbody>
                <template v-for="provider in providers" :key="provider.id">
                  <tr v-if="editingProviderId === provider.id">
                    <td>{{ provider.id }}</td>
                    <td><input v-model="editForm.name" maxlength="128" required :aria-label="t('credential.ariaName')" /></td>
                    <td><span class="badge neutral">{{ PROTOCOL_LABELS[provider.protocol_type] }}</span></td>
                    <td>
                      <select v-model="editForm.status" :aria-label="t('credential.ariaStatus')">
                        <option value="enabled">{{ t('status.enabledOption') }}</option>
                        <option value="disabled">{{ t('status.disabledOption') }}</option>
                      </select>
                    </td>
                    <td>
                      <div class="row-probe">
                        <span class="badge" :class="provider.health">{{ healthLabel(provider.health) }}</span>
                        <input v-model="editForm.health.probe_path" :placeholder="t('healthProbe.editPlaceholder')" :aria-label="t('healthProbe.ariaPath')" />
                        <input v-model="editForm.health.failure_threshold" inputmode="numeric" :aria-label="t('healthProbe.ariaThreshold')" />
                        <input v-model="editForm.health.probe_interval_ms" inputmode="numeric" :aria-label="t('healthProbe.ariaInterval')" />
                        <input v-model="editForm.health.probe_timeout_ms" inputmode="numeric" :aria-label="t('healthProbe.ariaTimeout')" />
                      </div>
                    </td>
                    <td class="fill"><input v-model="editForm.endpoint" type="url" required :aria-label="t('provider.ariaEndpoint')" /></td>
                    <td>
                      <input
                        v-model="editForm.upstream_api_key"
                        type="password"
                        autocomplete="new-password"
                        :placeholder="t('provider.unchanged')"
                        :aria-label="t('provider.ariaReplaceKey')"
                      />
                    </td>
                    <td>
                      <div class="row-bounds">
                        <input
                          v-model="editForm.bounds.max_concurrent_requests"
                          inputmode="numeric"
                          :placeholder="t('bounds.placeholder')"
                          :aria-label="t('bounds.ariaConcurrent')"
                        />
                        <input
                          v-model="editForm.bounds.max_requests_per_second"
                          inputmode="numeric"
                          :placeholder="t('bounds.placeholder')"
                          :aria-label="t('bounds.ariaRate')"
                        />
                      </div>
                    </td>
                    <td>{{ formatDate(provider.created_at) }}</td>
                    <td class="row-actions">
                      <div class="actions">
                        <button class="button primary" :disabled="busy" @click="saveProvider(provider.id)">{{ t('action.save') }}</button>
                        <button class="button ghost" type="button" @click="editingProviderId = null">{{ t('action.cancel') }}</button>
                      </div>
                    </td>
                  </tr>
                  <tr v-else>
                    <td>{{ provider.id }}</td>
                    <td>{{ provider.name }}</td>
                    <td><span class="badge neutral">{{ PROTOCOL_LABELS[provider.protocol_type] }}</span></td>
                    <td><span class="badge" :class="provider.status">{{ statusLabel(provider.status) }}</span></td>
                    <td>
                      <span class="badge" :class="provider.health">{{ healthLabel(provider.health) }}</span>
                      <small v-if="provider.health_probe">{{ t('healthProbe.summary', { path: provider.health_probe.probe_path, count: provider.health_probe.failure_threshold, interval: provider.health_probe.probe_interval_ms }) }}</small>
                      <small v-else>{{ t('healthProbe.disabled') }}</small>
                    </td>
                    <td class="fill">{{ provider.endpoint }}</td>
                    <td>{{ provider.has_upstream_api_key ? t('status.configured') : t('status.notConfigured') }}</td>
                    <td>{{ boundSummary([[t('bounds.conc'), provider.max_concurrent_requests], [t('bounds.rate'), provider.max_requests_per_second]], t('bounds.unbounded')) }}</td>
                    <td>{{ formatDate(provider.created_at) }}</td>
                    <td class="row-actions">
                      <div class="actions">
                        <button class="button ghost" @click="beginEdit(provider.id, provider)">{{ t('action.edit') }}</button>
                        <button
                          class="button ghost"
                          type="button"
                          :aria-expanded="modelsProviderId === provider.id"
                          @click="toggleModels(provider.id)"
                        >{{ t('providerModels.toggle') }}</button>
                        <button
                          class="button ghost"
                          :disabled="busy"
                          @click="toggleMaintenance(provider.id, provider.health !== 'maintenance')"
                        >{{ provider.health === 'maintenance' ? t('action.leaveMaintenance') : t('action.maintenance') }}</button>
                        <button class="button ghost" :disabled="busy" @click="toggleProvider(provider.id, provider.status)">{{ provider.status === 'enabled' ? t('action.disable') : t('action.enable') }}</button>
                        <button class="button danger" :disabled="busy" @click="deleteProvider(provider.id, provider.name)">{{ t('action.delete') }}</button>
                      </div>
                    </td>
                  </tr>
                  <tr v-if="modelsProviderId === provider.id" class="models-row">
                    <td colspan="10">
                      <div class="section-title">
                        <h2>{{ t('providerModels.title', { name: provider.name }) }}</h2>
                        <span class="section-note">{{ t('providerModels.note') }}</span>
                      </div>
                      <div v-for="model in providerModels[provider.id] ?? []" :key="model.id" class="provider-model">
                        <input
                          v-model="modelEdits[model.id].upstream_model"
                          maxlength="256"
                          :aria-label="t('providerModels.ariaUpstream')"
                        />
                        <input
                          v-model="modelEdits[model.id].cost_ratio"
                          inputmode="decimal"
                          :disabled="model.is_baseline"
                          :aria-label="t('providerModels.ariaRatio')"
                        />
                        <span v-if="model.is_baseline" class="badge enabled">{{ t('providerModels.baseline') }}</span>
                        <button class="button ghost" type="button" :disabled="busy" @click="saveModel(model)">{{ t('action.save') }}</button>
                        <button
                          class="button danger"
                          type="button"
                          :disabled="busy || model.is_baseline"
                          @click="withdrawModel(model)"
                        >{{ t('action.delete') }}</button>
                      </div>
                      <p v-if="(providerModels[provider.id] ?? []).length === 0" class="section-note">{{ t('providerModels.empty') }}</p>
                      <form class="provider-model" @submit.prevent="allowModel(provider.id)">
                        <input
                          v-model="newModel.upstream_model"
                          maxlength="256"
                          required
                          :placeholder="t('providerModels.upstream')"
                          :aria-label="t('providerModels.ariaUpstream')"
                        />
                        <input
                          v-model="newModel.cost_ratio"
                          inputmode="decimal"
                          required
                          :placeholder="t('providerModels.ratio')"
                          :aria-label="t('providerModels.ariaRatio')"
                        />
                        <button class="button primary" :disabled="busy">{{ t('providerModels.allow') }}</button>
                      </form>
                    </td>
                  </tr>
                </template>
              </tbody>
            </table>
          </div>
          <div v-if="providers.length === 0" class="empty-state">{{ t('provider.empty') }}</div>
          <button v-if="!providerPage.exhausted" class="button load-more" :disabled="busy" @click="loadMoreProviders">{{ t('action.loadMore') }}</button>
        </section>
      </template>

      <template v-else-if="activeView === 'accounts'">
        <section v-if="creatingAccount" class="card create-card">
          <div class="section-title">
            <h2>{{ t('account.addTitle') }}</h2>
            <span class="section-note">{{ t('account.addNote') }}</span>
          </div>
          <form class="provider-form" @submit.prevent="createAccount">
            <label>{{ t('account.name') }}<input v-model="accountForm.name" maxlength="128" required placeholder="analyst" /></label>
            <label>{{ t('account.role') }}<select v-model="accountForm.role"><option value="user">{{ t('role.userOption') }}</option><option value="admin">{{ t('role.adminOption') }}</option></select></label>
            <div class="actions wide">
              <button class="button primary" :disabled="busy">{{ t('action.createAccount') }}</button>
              <button class="button ghost" type="button" @click="cancelAccount">{{ t('action.cancel') }}</button>
            </div>
          </form>
        </section>

        <section class="card table-card" :aria-label="t('account.tableLabel')">
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{{ t('column.id') }}</th>
                  <th>{{ t('column.name') }}</th>
                  <th>{{ t('column.role') }}</th>
                  <th>{{ t('column.status') }}</th>
                  <th>{{ t('column.created') }}</th>
                  <th>{{ t('column.actions') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="account in accountPage.items" :key="account.id">
                  <td>{{ account.id }}</td>
                  <td>
                    {{ account.name }}
                    <span v-if="account.is_bootstrap" class="badge neutral">{{ t('status.bootstrap') }}</span>
                  </td>
                  <td><span class="badge neutral">{{ roleLabel(account.role) }}</span></td>
                  <td><span class="badge" :class="account.status">{{ statusLabel(account.status) }}</span></td>
                  <td>{{ formatDate(account.created_at) }}</td>
                  <td class="row-actions">
                    <div class="actions">
                      <button
                        class="button ghost"
                        :disabled="busy || account.is_bootstrap"
                        :title="account.is_bootstrap ? t('account.cannotDisable') : undefined"
                        @click="toggleAccount(account.id, account.status, account.name)"
                      >{{ account.status === 'enabled' ? t('action.disable') : t('action.enable') }}</button>
                      <button
                        class="button danger"
                        :disabled="busy || account.is_bootstrap"
                        :title="account.is_bootstrap ? t('account.cannotDelete') : undefined"
                        @click="deleteAccount(account.id, account.name)"
                      >{{ t('action.delete') }}</button>
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-if="accountPage.items.length === 0" class="empty-state">{{ t('account.empty') }}</div>
          <button v-if="!accountPage.exhausted" class="button load-more" :disabled="busy" @click="loadMoreAccounts">{{ t('action.loadMore') }}</button>
        </section>
      </template>

      <template v-else-if="activeView === 'logs'">
        <section class="card filters-card">
          <form class="filters" @submit.prevent="applyLogFilters">
            <label>{{ t('logs.provider') }}<select v-model="logFilters.provider_id"><option value="">{{ t('logs.allProviders') }}</option><option v-for="provider in providers" :key="provider.id" :value="String(provider.id)">{{ provider.name }}</option></select></label>
            <label>{{ t('logs.transport') }}<select v-model="logFilters.transport_type"><option value="">{{ t('logs.allTransports') }}</option><option value="http">{{ t('logs.http') }}</option><option value="websocket">{{ t('logs.websocket') }}</option></select></label>
            <label>{{ t('logs.startedAfter') }}<input v-model="logFilters.start_time_gte" type="datetime-local" /></label>
            <label>{{ t('logs.startedBefore') }}<input v-model="logFilters.start_time_lt" type="datetime-local" /></label>
            <div class="actions filter-actions"><button class="button primary" :disabled="busy">{{ t('action.applyFilters') }}</button><button class="button ghost" type="button" @click="resetLogFilters">{{ t('action.reset') }}</button></div>
          </form>
          <p v-if="logFiltersDirty" class="filters-pending" role="status">
            {{ t('logs.pending') }}
          </p>
        </section>

        <section class="card table-card">
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{{ t('column.request') }}</th>
                  <th>{{ t('column.account') }}</th>
                  <th>{{ t('logs.provider') }}</th>
                  <th>{{ t('column.transport') }}</th>
                  <th class="fill">{{ t('column.route') }}</th>
                  <th>{{ t('column.status') }}</th>
                  <th>{{ t('column.started') }}</th>
                  <th>{{ t('column.completed') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="log in logPage.items" :key="log.id">
                  <td><code>{{ log.request_id }}</code></td>
                  <td>{{ isAdmin ? accountLabel(log.account_id) : session.accountName.value }}</td>
                  <td>{{ providerName(log.provider_id) }}</td>
                  <td>{{ log.transport_type }}</td>
                  <td class="fill"><code>{{ log.path }}</code></td>
                  <td><span v-if="log.incomplete" class="badge incomplete">{{ t('status.incomplete') }}</span><span v-else>{{ log.status_code ?? '—' }}</span><small v-if="log.error_msg" class="row-error">{{ log.error_msg }}</small></td>
                  <td>{{ formatDate(log.start_time) }}</td>
                  <td>{{ formatDate(log.end_time) }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-if="logPage.items.length === 0" class="empty-state">{{ t('logs.empty') }}</div>
          <button v-if="!logPage.exhausted" class="button load-more" :disabled="busy" @click="loadMoreLogs">{{ t('action.loadMore') }}</button>
        </section>
      </template>

      <template v-else-if="activeView === 'settings'">
        <section class="card create-card" :aria-label="t('baseline.title')">
          <div class="section-title">
            <h2>{{ t('baseline.title') }}</h2>
            <span class="section-note">{{ t('baseline.note') }}</span>
          </div>
          <form class="provider-model" @submit.prevent="saveBaseline">
            <label>
              {{ t('baseline.label') }}
              <select v-model="baselineDraft">
                <option :value="null" disabled>{{ t('baseline.none') }}</option>
                <optgroup
                  v-for="provider in providers.filter((item) => (providerModels[item.id] ?? []).length > 0)"
                  :key="provider.id"
                  :label="provider.name"
                >
                  <option v-for="model in providerModels[provider.id]" :key="model.id" :value="model.id">
                    {{ model.upstream_model }} · {{ model.cost_ratio }}
                  </option>
                </optgroup>
              </select>
            </label>
            <button class="button primary" :disabled="busy || baselineDraft === null">{{ t('baseline.save') }}</button>
          </form>
          <p v-if="Object.values(providerModels).every((models) => models.length === 0)" class="section-note">{{ t('baseline.empty') }}</p>
        </section>
        <section class="card table-card">
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{{ t('column.setting') }}</th>
                  <th class="fill">{{ t('column.value') }}</th>
                  <th>{{ t('column.applies') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="item in settingsPage.items" :key="item.name">
                  <td>
                    <strong>{{ settingLabel(item.name, item.label) }}</strong>
                    <small>{{ item.name }}</small>
                  </td>
                  <td class="fill">
                    <input
                      v-model="settingDrafts[item.name]"
                      :type="item.secret ? 'password' : 'text'"
                      :placeholder="item.secret ? t('settings.unchanged') : ''"
                      :autocomplete="item.secret ? 'new-password' : 'off'"
                    />
                  </td>
                  <td>
                    <span v-if="item.pending_restart" class="badge incomplete">{{ t('status.restartPending') }}</span>
                    <span v-else-if="item.restart_required" class="badge neutral">{{ t('status.nextStart') }}</span>
                    <span v-else class="badge enabled">{{ t('status.live') }}</span>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <div class="actions settings-actions">
            <button class="button primary" :disabled="busy" @click="saveSettings">{{ t('action.saveSettings') }}</button>
          </div>
        </section>
      </template>

      <template v-else-if="activeView === 'docs'">
        <section class="card docs-card">
          <div class="section-title">
            <h2>{{ t('docs.endpoints') }}</h2>
            <span class="section-note">{{ t('docs.staticNote') }}</span>
          </div>
          <p class="docs-note">{{ t('docs.baseUrl') }}</p>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{{ t('column.protocol') }}</th>
                  <th>{{ t('column.method') }}</th>
                  <th class="fill">{{ t('column.path') }}</th>
                  <th>{{ t('column.authentication') }}</th>
                  <th>{{ t('column.transport') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="row in ENDPOINTS" :key="`${row.protocol}-${row.method}-${row.path}-${row.transport}`">
                  <td>{{ PROTOCOL_LABELS[row.protocol] }}</td>
                  <td><code>{{ row.method }}</code></td>
                  <td class="fill"><code>{{ row.path }}</code></td>
                  <td><code>{{ row.auth }}</code></td>
                  <td>{{ row.transport }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <p class="section-note">{{ t('docs.websocket') }}</p>
        </section>

        <section class="card docs-card" :aria-label="t('docs.examplesLabel')">
          <div class="section-title">
            <h2>{{ t('docs.examples') }}</h2>
            <span class="section-note">{{ t('docs.examplesNote') }}</span>
          </div>
          <div class="docs-examples">
            <article v-for="example in docsExamples" :key="example.id" class="docs-example">
              <h3>{{ exampleTitle(example.id) }}</h3>
              <pre><code>{{ example.command }}</code></pre>
            </article>
          </div>
        </section>

        <section class="card docs-card" :aria-label="t('docs.troubleshootingLabel')">
          <div class="section-title">
            <h2>{{ t('docs.troubleshooting') }}</h2>
            <span class="section-note">{{ t('docs.troubleshootingNote') }}</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>{{ t('column.symptom') }}</th><th class="fill">{{ t('column.meaning') }}</th></tr></thead>
              <tbody>
                <tr v-for="note in TROUBLESHOOTING" :key="note.id">
                  <td><span class="badge neutral">{{ troubleSymptom(note.id) }}</span></td>
                  <td class="fill">{{ troubleCause(note.id) }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      </template>
    </main>
  </div>
</template>
<style>
:root {
  --color-ink: #1a211d;
  --color-muted: #5d6a63;
  --color-line: #d7dcd6;
  --color-fill: #f3f4f1;
  --color-paper: #fcfdfb;
  --color-control-fill: #f7f8f5;
  --color-control-ink: #24352b;
  --color-accent: #1d6b49;
  --color-accent-ink: #154e35;
  --color-on-accent: #ffffff;
  --color-inverse: #173d2a;
  --color-on-inverse: #effff4;
  --color-credential-fill: #e7f3e4;
  --color-credential-line: #c3dcc0;
  --color-danger: #8d2e27;
  --color-danger-fill: #fff8f7;
  --color-danger-line: #e3c4bf;
  --color-danger-wash: #fce8e5;
  --color-success: #24593c;
  --color-success-fill: #e3f1e7;
  --color-success-line: #c2dfca;
  --color-warning: #7c570e;
  --color-warning-fill: #f7e9bc;
  --color-enabled: #20613f;
  --color-enabled-fill: #d9efdf;
  --color-neutral: #47584d;
  --color-neutral-fill: #e8ece6;
  --color-focus: rgba(29, 107, 73, .14);
  --opacity-disabled: .58;

  --font-ui: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  --font-mono: ui-monospace, "SFMono-Regular", Consolas, monospace;
  --font-size-root: 13px;
  --font-size-page: 15px;
  --font-size-title: 12px;
  --font-size-body: 12px;
  --font-size-ui: 11px;
  --font-size-meta: 10px;
  --font-weight-medium: 500;
  --font-weight-semibold: 600;
  --font-weight-bold: 700;
  --line-height: 1.4;
  --tracking-tight: -.03em;
  --tracking-meta: .05em;

  --space-1: 4px;
  --space-compact: 6px;
  --space-2: 8px;
  --space-3: 12px;
  --space-4: 16px;
  --space-5: 20px;
  --space-6: 24px;
  --space-8: 32px;

  --radius-sm: 3px;
  --radius-md: 5px;
  --control-height: 24px;
  --control-height-lg: 28px;
  --masthead-height: 44px;
  --page-min-width: 1024px;
  --login-width: 352px;
  --mark-size: 18px;
  --z-masthead: 10;

  font-size: var(--font-size-root);
  color: var(--color-ink);
  background: var(--color-fill);
  font-family: var(--font-ui);
  line-height: var(--line-height);
  font-synthesis: none;
}

* { box-sizing: border-box; }
html, body { min-width: var(--page-min-width); }
body { margin: 0; min-height: 100vh; }
button, input, select { font: inherit; }
button { cursor: pointer; }
button:disabled { cursor: wait; opacity: var(--opacity-disabled); }
code { font-family: var(--font-mono); font-size: .92em; overflow-wrap: anywhere; }

.shell { min-width: var(--page-min-width); min-height: 100vh; background: var(--color-fill); }
.masthead {
  position: sticky;
  top: 0;
  z-index: var(--z-masthead);
  display: grid;
  grid-template-columns: auto 1fr auto;
  align-items: stretch;
  column-gap: var(--space-3);
  min-height: var(--masthead-height);
  padding: 0 var(--space-5);
  border-bottom: 1px solid var(--color-line);
  background: var(--color-paper);
}
.identity {
  display: inline-flex;
  align-items: center;
  gap: var(--space-2);
  align-self: center;
  color: var(--color-muted);
  font-size: var(--font-size-ui);
  white-space: nowrap;
}
.brand {
  grid-column: 1;
  display: inline-flex;
  align-items: center;
  gap: var(--space-2);
  color: inherit;
  text-decoration: none;
  font-size: var(--font-size-title);
  font-weight: var(--font-weight-semibold);
  letter-spacing: -.02em;
}
.brand-mark {
  display: grid;
  place-items: center;
  width: var(--mark-size);
  height: var(--mark-size);
  color: var(--color-on-inverse);
  background: var(--color-accent);
  border-radius: var(--radius-sm);
  font-size: var(--font-size-meta);
  font-weight: var(--font-weight-bold);
}
.tabs { grid-column: 2; display: flex; align-items: stretch; min-width: 0; }
.masthead-end {
  grid-column: 3;
  display: flex;
  align-items: center;
  gap: var(--space-3);
}
.locale {
  display: inline-flex;
  align-self: center;
  overflow: hidden;
  border: 1px solid var(--color-line);
  border-radius: var(--radius-md);
}
.locale button {
  min-height: var(--control-height);
  padding: 0 var(--space-2);
  border: 0;
  color: var(--color-muted);
  background: transparent;
  font-size: var(--font-size-ui);
  font-weight: var(--font-weight-semibold);
}
.locale button + button { border-left: 1px solid var(--color-line); }
.locale button[aria-pressed='true'] {
  color: var(--color-accent-ink);
  background: var(--color-control-fill);
}
:lang(zh-CN) th,
:lang(zh-CN) .badge {
  letter-spacing: 0;
  text-transform: none;
}
.tabs button {
  padding: 0 var(--space-3);
  border: 0;
  border-bottom: 2px solid transparent;
  color: var(--color-muted);
  background: transparent;
  font-size: var(--font-size-ui);
  font-weight: var(--font-weight-medium);
  white-space: nowrap;
}
.tabs button:hover { color: var(--color-ink); }
.tabs button.active {
  color: var(--color-accent-ink);
  border-bottom-color: var(--color-accent);
  font-weight: var(--font-weight-semibold);
}
.workspace {
  width: 100%;
  min-width: var(--page-min-width);
  padding: var(--space-4) var(--space-5) var(--space-8);
}
.page-heading {
  display: flex;
  align-items: start;
  justify-content: space-between;
  gap: var(--space-3);
  margin-bottom: var(--space-3);
}
.page-heading > .button { flex-shrink: 0; }
h1, h2, p { margin-top: 0; }
h1 {
  margin-bottom: 0;
  font-size: var(--font-size-page);
  line-height: 1.25;
  letter-spacing: var(--tracking-tight);
  font-weight: var(--font-weight-semibold);
}
h2 {
  margin-bottom: 0;
  font-size: var(--font-size-title);
  letter-spacing: -.01em;
  font-weight: var(--font-weight-semibold);
}
.lede { margin: var(--space-1) 0 0; color: var(--color-muted); font-size: var(--font-size-ui); }
.card {
  background: var(--color-paper);
  border: 1px solid var(--color-line);
  border-radius: var(--radius-md);
}
.button {
  min-height: var(--control-height);
  padding: var(--space-1) var(--space-2);
  border: 1px solid var(--color-line);
  border-radius: var(--radius-md);
  color: var(--color-control-ink);
  background: var(--color-control-fill);
  font-size: var(--font-size-ui);
  font-weight: var(--font-weight-semibold);
}
.button.primary { border-color: var(--color-accent); color: var(--color-on-accent); background: var(--color-accent); }
.button.danger { border-color: var(--color-danger-line); color: var(--color-danger); background: var(--color-danger-fill); }
.button.ghost { background: transparent; }
.button.sign-out { align-self: center; border-color: transparent; }
.center-card {
  min-height: calc(100vh - var(--masthead-height));
  display: grid;
  place-content: center;
  justify-items: center;
  color: var(--color-muted);
}
.spinner {
  width: var(--mark-size);
  height: var(--mark-size);
  border: 2px solid var(--color-line);
  border-top-color: var(--color-accent);
  border-radius: 50%;
  animation: spin .8s linear infinite;
}
@keyframes spin { to { transform: rotate(360deg); } }
.login-layout {
  display: grid;
  place-items: center;
  min-height: calc(100vh - var(--masthead-height));
  padding: var(--space-5);
}
.login-card { width: min(var(--login-width), 100%); padding: var(--space-4) var(--space-5); }
.login-card h2 { margin-bottom: var(--space-1); }
.login-note { margin: 0 0 var(--space-3); color: var(--color-muted); font-size: var(--font-size-ui); }
label {
  display: grid;
  gap: var(--space-1);
  color: var(--color-muted);
  font-size: var(--font-size-meta);
  font-weight: var(--font-weight-semibold);
}
label span { font-weight: var(--font-weight-medium); }
input, select {
  width: 100%;
  min-height: var(--control-height);
  padding: var(--space-1) var(--space-2);
  border: 1px solid var(--color-line);
  border-radius: var(--radius-md);
  color: var(--color-ink);
  background: var(--color-paper);
  outline: none;
}
input:focus, select:focus {
  border-color: var(--color-accent);
  box-shadow: 0 0 0 2px var(--color-focus);
}
.login-card label { margin-bottom: var(--space-3); }
.login-card .button { width: 100%; min-height: var(--control-height-lg); }
.alert {
  margin: 0 0 var(--space-2);
  padding: var(--space-compact) var(--space-2);
  border-radius: var(--radius-md);
  font-size: var(--font-size-ui);
}
.alert.error { color: var(--color-danger); background: var(--color-danger-wash); border: 1px solid var(--color-danger-line); }
.alert.success { color: var(--color-success); background: var(--color-success-fill); border: 1px solid var(--color-success-line); }
.credential-card {
  display: grid;
  grid-template-columns: 1fr auto;
  gap: var(--space-2) var(--space-3);
  margin-bottom: var(--space-2);
  padding: var(--space-3);
  color: var(--color-accent-ink);
  background: var(--color-credential-fill);
  border: 1px solid var(--color-credential-line);
  border-radius: var(--radius-md);
}
.credential-card p { margin: var(--space-1) 0 0; color: var(--color-muted); font-size: var(--font-size-ui); }
.credential-card code {
  grid-column: 1 / -1;
  padding: var(--space-compact) var(--space-2);
  color: var(--color-on-inverse);
  background: var(--color-inverse);
  border-radius: var(--radius-sm);
  font-size: var(--font-size-ui);
}
.actions { display: flex; flex-wrap: wrap; gap: var(--space-compact); }
.credential-card .actions { grid-column: 1 / -1; }
.create-card, .filters-card { width: 100%; margin-bottom: var(--space-2); padding: var(--space-3); }
.modal {
  width: min(736px, calc(100vw - 48px));
  max-height: calc(100vh - 48px);
  margin: auto;
  padding: var(--space-3);
  overflow: auto;
  color: var(--color-ink);
  background: var(--color-paper);
  border: 1px solid var(--color-line);
  border-radius: var(--radius-md);
  box-shadow: none;
}
.debug-modal { width: min(880px, calc(100vw - 48px)); }
.modal::backdrop { background: rgba(26, 33, 29, .32); }
.debug-providers {
  display: grid;
  gap: var(--space-1);
  margin: var(--space-2) 0;
  padding: var(--space-2) var(--space-3);
  border: 1px solid var(--color-line);
  border-radius: var(--radius-md);
}
.debug-providers legend { padding: 0 var(--space-1); color: var(--color-muted); font-size: var(--font-size-meta); }
.debug-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto minmax(8rem, 11rem);
  align-items: center;
  gap: var(--space-2);
  min-height: var(--control-height);
}
.debug-row-choice { grid-template-columns: minmax(0, 1fr); }
.debug-address, .debug-row-choice {
  display: inline-flex;
  align-items: center;
  gap: var(--space-2);
  min-width: 0;
  margin: 0;
  color: var(--color-ink);
  font-size: var(--font-size-ui);
  font-weight: var(--font-weight-medium);
}
.debug-row input[type="radio"] {
  width: 14px;
  height: 14px;
  min-width: 14px;
  min-height: 14px;
  flex: 0 0 14px;
  margin: 0;
  padding: 0;
  border: 0;
  background: transparent;
  accent-color: var(--color-accent);
  box-shadow: none;
}
.debug-provider-name, .debug-stored { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.debug-row select { width: 100%; min-width: 0; margin: 0; }
.debug-strategy { margin: 0 0 var(--space-2); }
.debug-log {
  display: flex;
  flex-direction: column;
  gap: var(--space-3);
  margin: 0 0 var(--space-2);
  padding: var(--space-2);
  border: 1px solid var(--color-line);
  border-radius: var(--radius-md);
  background: var(--color-control-fill);
}
.debug-exchange { display: flex; flex-direction: column; gap: var(--space-2); }
.debug-exchange + .debug-exchange { padding-top: var(--space-2); border-top: 1px solid var(--color-line); }
.debug-msg { max-width: 78%; padding: var(--space-2); border: 1px solid var(--color-line); border-radius: var(--radius-md); background: var(--color-paper); }
.debug-msg.user { align-self: flex-end; }
.debug-msg.model { align-self: flex-start; }
.debug-msg.note {
  align-self: stretch;
  max-width: none;
  color: var(--color-muted);
  background: transparent;
  border-style: dashed;
}
.debug-who {
  margin: 0;
  color: var(--color-muted);
  font-size: var(--font-size-meta);
  font-weight: var(--font-weight-semibold);
}
.debug-body { margin: 0; white-space: pre-wrap; overflow-wrap: anywhere; }
.debug-facts { margin: var(--space-1) 0 0; font-family: var(--font-mono); font-size: var(--font-size-meta); overflow-wrap: anywhere; }
.debug-compose { display: flex; gap: var(--space-2); }
.debug-compose input { min-width: 0; }
.debug-compose input:first-child { flex: 0 0 11rem; }
.debug-compose input:nth-child(2) { flex: 1; }
.modal .section-title, .modal .alert { margin-bottom: 0; }
.section-title {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: var(--space-3);
  margin-bottom: var(--space-2);
}
.section-note { color: var(--color-muted); font-size: var(--font-size-ui); }
.provider-form { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: var(--space-2) var(--space-3); }
.provider-form .wide { grid-column: 1 / -1; }
.bindings {
  display: flex;
  flex-wrap: wrap;
  gap: var(--space-2) var(--space-4);
  margin: 0;
  padding: var(--space-2) var(--space-3);
  border: 1px solid var(--color-line);
  border-radius: var(--radius-md);
}
.bindings legend { padding: 0 var(--space-1); color: var(--color-muted); font-size: var(--font-size-meta); }
.bounds { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: var(--space-2) var(--space-3); }
.bounds .section-note { grid-column: 1 / -1; margin: 0; }
.row-bounds { display: grid; gap: var(--space-1); }
.row-probe { display: grid; gap: var(--space-1); min-width: 10rem; }
.row-bindings { display: grid; gap: var(--space-1); min-width: 14rem; }
.binding-row {
  display: flex;
  align-items: center;
  gap: var(--space-compact);
}
.binding-name { flex: 1; min-width: 0; }
.binding-row .button { padding: 2px var(--space-compact); }
.binding { display: inline-flex; align-items: center; gap: var(--space-1); margin: 0; }
.binding input { width: auto; min-width: 0; }
.custom-models {
  display: grid;
  gap: var(--space-2);
  margin: 0;
  min-width: 18rem;
  padding: var(--space-2) var(--space-3);
  border: 1px solid var(--color-line);
  border-radius: var(--radius-md);
}
.custom-models legend { padding: 0 var(--space-1); color: var(--color-muted); font-size: var(--font-size-meta); }
.custom-models .section-note { margin: 0; }
.custom-model,
.provider-model { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-1) var(--space-2); margin-bottom: var(--space-1); }
.custom-model input:not([type="radio"]),
.provider-model input { flex: 1 1 10rem; width: auto; min-width: 0; }
.custom-model select { flex: 1 1 10rem; width: auto; min-width: 0; }
.custom-models > .button { justify-self: start; }
.badge {
  display: inline-flex;
  padding: 1px var(--space-compact);
  border-radius: var(--radius-sm);
  font-size: var(--font-size-meta);
  font-weight: var(--font-weight-bold);
  letter-spacing: var(--tracking-meta);
  text-transform: uppercase;
}
.badge.enabled { color: var(--color-enabled); background: var(--color-enabled-fill); }
.badge.disabled { color: var(--color-danger); background: var(--color-danger-fill); }
.badge.healthy { color: var(--color-success); background: var(--color-success-fill); }
.badge.isolated, .badge.maintenance { color: var(--color-warning); background: var(--color-warning-fill); }
.badge.neutral { color: var(--color-neutral); background: var(--color-neutral-fill); }
.badge.incomplete { color: var(--color-warning); background: var(--color-warning-fill); }
.filters { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)) auto; gap: var(--space-2) var(--space-3); align-items: end; }
.filter-actions { padding-bottom: 1px; }
.table-card { overflow: hidden; width: 100%; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: var(--font-size-body); }
th, td {
  padding: var(--space-compact) var(--space-3);
  border-bottom: 1px solid var(--color-line);
  text-align: left;
  vertical-align: middle;
  white-space: nowrap;
}
th {
  color: var(--color-muted);
  background: var(--color-control-fill);
  font-size: var(--font-size-meta);
  font-weight: var(--font-weight-bold);
  letter-spacing: var(--tracking-meta);
  text-transform: uppercase;
}
td input, td select { min-width: 8rem; width: 100%; }
th.fill, td.fill { width: 100%; }
.row-actions { width: 1%; }
.row-actions .actions { flex-wrap: nowrap; }
.row-error { display: block; margin-top: var(--space-1); color: var(--color-danger); }
.empty-state { padding: var(--space-6) var(--space-4); color: var(--color-muted); text-align: center; font-size: var(--font-size-ui); }
.load-more { display: block; margin: var(--space-2) auto; }
.filters-pending { margin: var(--space-2) 0 0; color: var(--color-muted); font-size: var(--font-size-ui); }
.settings-actions { padding: var(--space-2) var(--space-3) var(--space-3); }
td small { display: block; margin-top: var(--space-1); color: var(--color-muted); font-weight: var(--font-weight-medium); letter-spacing: 0; text-transform: none; }

.docs-card { width: 100%; margin-bottom: var(--space-2); padding: var(--space-3); }
.docs-note { margin: 0 0 var(--space-2); color: var(--color-muted); font-size: var(--font-size-ui); }
.docs-examples { display: grid; gap: var(--space-2); }
.docs-example h3 { margin-bottom: var(--space-1); font-size: var(--font-size-title); font-weight: var(--font-weight-semibold); }
.docs-example pre {
  margin: 0;
  padding: var(--space-2) var(--space-3);
  overflow-x: auto;
  background: var(--color-control-fill);
  border: 1px solid var(--color-line);
  border-radius: var(--radius-md);
}
.docs-example code { font-family: var(--font-mono); font-size: var(--font-size-body); white-space: pre; }

@media (max-width: 780px) {
  .masthead {
    grid-template-columns: 1fr auto;
    min-height: 0;
    padding: 0 var(--space-3);
  }
  .brand { grid-column: 1; grid-row: 1; height: 40px; }
  .masthead-end { grid-column: 2; grid-row: 1; }
  .tabs { grid-column: 1 / -1; grid-row: 2; }
  .tabs button { flex: 1; height: var(--control-height-lg); }
  .workspace { padding-top: var(--space-3); }
  .page-heading { margin-bottom: var(--space-2); }
  .provider-form, .filters { grid-template-columns: 1fr; }
  .provider-form .wide, .filter-actions { grid-column: auto; }
  .bounds { grid-template-columns: 1fr; }
  .credential-card { grid-template-columns: 1fr; }
  .credential-card code, .credential-card .actions { grid-column: auto; }
}
</style>
