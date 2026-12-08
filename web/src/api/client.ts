/**
 * The single place the page talks to the administration API.
 *
 * Every request is same-origin, so the session cookie and the CSRF token keep
 * working in every deployment. A deployment that serves the page from another
 * origin also serves the API from that origin, either directly or through the
 * development server's proxy.
 */
export const SESSION_PATH = '/admin/api/session'
export const ACCOUNTS_PATH = '/admin/api/accounts'
export const API_KEYS_PATH = '/admin/api/api-keys'
export const PROVIDERS_PATH = '/admin/api/providers'
export const REQUEST_LOGS_PATH = '/admin/api/request-logs'
export const SETTINGS_PATH = '/admin/api/settings'
export const COST_BASELINE_PATH = '/admin/api/cost-baseline'

export type ProtocolType = 'openai' | 'anthropic'
export type ProviderStatus = 'enabled' | 'disabled'
export type ProviderHealthState = 'healthy' | 'isolated' | 'maintenance'
export type TransportType = 'http' | 'websocket'
export type AccountRole = 'admin' | 'user'
export type AccountStatus = 'enabled' | 'disabled'
export type ApiKeyStatus = 'enabled' | 'disabled'
export type SimulatedCondition = 'normal' | 'network_error' | 'unreachable'
export type CredentialDebugStrategy =
  | 'forward'
  | 'refuse_new_work'
  | 'fail_closed_transport'
  | 'refuse_disabled'
  | 'refuse_credential'
  | 'refuse_selection'

/** A person or principal that owns data-plane credentials. */
export interface Account {
  id: number
  name: string
  role: AccountRole
  status: AccountStatus
  is_bootstrap: boolean
  created_at: string
}

export interface AccountWrite {
  name: string
  role: AccountRole
  status: AccountStatus
}

/** A credential belongs to an account, not to a provider. */
export interface ApiKey {
  id: number
  account_id: number
  name: string
  key_id: string
  status: ApiKeyStatus
  expires_at: string | null
  default_provider_id: number | null
  provider_ids: number[]
  /** Admission bounds. Null means unbounded. */
  max_concurrent_requests: number | null
  max_requests_per_second: number | null
  max_websockets: number | null
  /** The only model names this credential accepts. Exactly one is the default. */
  models: ApiKeyModel[]
  created_at: string
}

/** One provider's upstream model behind a custom model name. */
export interface ApiKeyModelTarget {
  provider_id: number
  provider_model_id: number
  upstream_model: string
}

/** A caller-facing model name and the upstream model it means on each provider. */
export interface ApiKeyModel {
  name: string
  is_default: boolean
  targets: ApiKeyModelTarget[]
}

/** A custom model as it is written: at most one allowed model per provider. */
export interface ApiKeyModelWrite {
  name: string
  is_default: boolean
  provider_model_ids: number[]
}

/** An upstream model a provider allows, priced against the baseline model. */
export interface ProviderModel {
  id: number
  provider_id: number
  upstream_model: string
  /** An exact decimal, carried as text. */
  cost_ratio: string
  is_baseline: boolean
  created_at: string
  updated_at: string
}

export interface ProviderModelWrite {
  upstream_model: string
  cost_ratio: string
}

export interface ApiKeyAdmissionWrite {
  max_concurrent_requests: number | null
  max_requests_per_second: number | null
  max_websockets: number | null
}

export interface ApiKeyWrite {
  account_id: number
  name: string
  provider_ids: number[]
  default_provider_id?: number | null
  status: ApiKeyStatus
  /** Absent or null means the credential never expires. */
  expires_at?: string | null
  max_concurrent_requests?: number | null
  max_requests_per_second?: number | null
  max_websockets?: number | null
  models: ApiKeyModelWrite[]
}

export interface Provider {
  id: number
  name: string
  protocol_type: ProtocolType
  endpoint: string
  status: ProviderStatus
  has_upstream_api_key: boolean
  /** Admission bounds. Null means unbounded. */
  max_concurrent_requests: number | null
  max_requests_per_second: number | null
  health: ProviderHealthState
  health_probe: ProviderHealthProbe | null
  created_at: string
}

export interface ProviderHealthProbe {
  probe_path: string
  failure_threshold: number
  probe_interval_ms: number
  probe_timeout_ms: number
}

export interface ProviderHealthWrite {
  probe_path: string | null
  failure_threshold: number | null
  probe_interval_ms: number | null
  probe_timeout_ms: number | null
}

export interface ProviderAdmissionWrite {
  max_concurrent_requests: number | null
  max_requests_per_second: number | null
}

export interface RequestLog {
  id: number
  request_id: string
  account_id: number
  api_key_id: number
  provider_id: number
  protocol_type: ProtocolType
  transport_type: TransportType
  path: string
  status_code: number | null
  start_time: string
  end_time: string | null
  error_msg: string | null
  incomplete: boolean
}

/** One page of an increasing-ID cursor list. */
export interface Page<T> {
  items: T[]
  next_after_id: number | null
}

export interface SessionResponse {
  signed_in: boolean
  csrf_token: string
  /** The signed-in account, so the page renders only what its role reaches. */
  account_name: string
  role: AccountRole
}

export type ModelTestOutcome = 'ok' | 'unauthorized' | 'forbidden' | 'missing' | 'limited' | 'invalidReply' | 'upstreamError' | 'timeout' | 'connectionFailed'
export interface ModelTestResult {
  outcome: ModelTestOutcome
  status: number | null
}

export interface ProviderWrite {
  models: ProviderModelWrite[]
  name: string
  protocol_type: ProtocolType
  endpoint: string
  upstream_api_key: string
  status: ProviderStatus
  /** Admission bounds. Absent or null means unbounded. */
  max_concurrent_requests?: number | null
  max_requests_per_second?: number | null
  health?: ProviderHealthWrite
}

export type ProviderUpdate = Partial<Omit<ProviderWrite, 'protocol_type' | 'models'>> & {
  /** Bounds are set together or not at all, so one edit can change them all. */
  admission?: ProviderAdmissionWrite
}

/** A one-time plaintext, present only at creation and at rotation. */
export interface ApiKeyIssueResponse {
  api_key: ApiKey
  api_key_secret: string
}

/** An account created without a password, whose password is shown once. */
export interface AccountCreateResponse {
  account: Account
  generated_password: string | null
}

export interface Setting {
  name: string
  label: string
  value: string | null
  configured: boolean
  secret: boolean
  restart_required: boolean
  pending_restart: boolean
}

export interface SettingsPage {
  items: Setting[]
}

export type SettingsPatch = Record<string, string>

/** One simulated admission check. History is sent only with a message. */
export interface CredentialDebugRequest {
  conditions: { provider_id: number; condition: SimulatedCondition }[]
  provider_id?: number
  message?: string
  history?: { role: 'user' | 'assistant'; content: string }[]
}

/** The admission decision for one debug check, plus the model's text when one call was made. */
export interface CredentialDebugDecision {
  selected_provider_id: number | null
  decision: 'admit' | 'refuse'
  code: string | null
  strategy: CredentialDebugStrategy
  http_status: number | null
  rerouted: boolean
  contacted_upstream: boolean
  would_contact_upstream: boolean
  attempted_provider_ids: number[]
  persisted: boolean
  message: string | null
  reply: string | null
  upstream_status: number | null
  upstream_error: string | null
}

/** Signals that the session ended, so the page returns to its sign-in view. */
export class SessionExpiredError extends Error {
  constructor() {
    super('The administrator session has ended. Sign in again.')
    this.name = 'SessionExpiredError'
  }
}

/**
 * An administration response that carried no error sentence.
 *
 * The page supplies its own sentence for this case. A response that did include
 * a sentence is thrown as a plain Error so that sentence can be shown unchanged.
 */
export class UnreadableResponseError extends Error {
  readonly status: number

  constructor(status: number) {
    super(`Request failed (${status}).`)
    this.name = 'UnreadableResponseError'
    this.status = status
  }
}

interface ErrorResponse {
  error?: { message?: string }
}

/**
 * Talks to the administration API on the page's own origin.
 *
 * The client owns the CSRF token and the same-origin credential policy, so no
 * caller can forget either. It also owns pagination for the cursor lists: a
 * page always carries the cursor and the conditions of one result set.
 */
export class AdminApi {
  #csrfToken = ''

  async #request<T>(path: string, options: RequestInit = {}): Promise<T> {
    const headers = new Headers(options.headers)
    if (options.body !== undefined) headers.set('content-type', 'application/json')
    if (options.method && !['GET', 'HEAD'].includes(options.method)) {
      headers.set('x-csrf-token', this.#csrfToken)
    }
    const response = await fetch(path, { ...options, headers, credentials: 'same-origin' })
    if (response.status === 401 && path !== SESSION_PATH) {
      this.#csrfToken = ''
      throw new SessionExpiredError()
    }
    if (!response.ok) {
      const body = (await response.json().catch(() => ({}))) as ErrorResponse
      const message = body.error?.message
      if (!message) throw new UnreadableResponseError(response.status)
      throw new Error(message)
    }
    if (response.status === 204) return undefined as T
    return response.json() as Promise<T>
  }

  /** Reads the current session state, including the CSRF token. */
  async session(): Promise<SessionResponse> {
    const session = await this.#request<SessionResponse>(SESSION_PATH)
    this.#csrfToken = session.csrf_token
    return session
  }

  /** Signs in with an account name and password, and adopts the new session. */
  async signIn(name: string, password: string): Promise<SessionResponse> {
    const session = await this.#request<SessionResponse>(SESSION_PATH, {
      method: 'POST',
      body: JSON.stringify({ name, password }),
    })
    this.#csrfToken = session.csrf_token
    return session
  }

  /** Revokes the current session and forgets the CSRF token. */
  async signOut(): Promise<void> {
    await this.#request<void>(SESSION_PATH, { method: 'DELETE' })
    this.#csrfToken = ''
  }

  /** Reads one page of a cursor list. The query already carries its cursor. */
  list<T>(path: string, query: URLSearchParams): Promise<Page<T>> {
    return this.#request<Page<T>>(`${path}?${query}`)
  }

  testProviderModel(body: { provider_id: number | null; protocol_type: ProtocolType; endpoint: string; upstream_api_key?: string; model: string }, signal: AbortSignal): Promise<ModelTestResult> {
    return this.#request(`${PROVIDERS_PATH}/test-model`, { method: 'POST', body: JSON.stringify(body), signal })
  }

  /** Creates a provider. A provider no longer issues any credential. */
  createProvider(body: ProviderWrite): Promise<Provider> {
    return this.#request<Provider>(PROVIDERS_PATH, {
      method: 'POST',
      body: JSON.stringify(body),
    })
  }

  /** Changes a provider's name, endpoint, upstream key, or status. */
  updateProvider(id: number, body: ProviderUpdate): Promise<Provider> {
    return this.#request<Provider>(`${PROVIDERS_PATH}/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    })
  }

  /** Opens or closes the provider's manual maintenance window. */
  setProviderMaintenance(id: number, maintenance: boolean): Promise<Provider> {
    return this.#request<Provider>(`${PROVIDERS_PATH}/${id}/maintenance`, {
      method: maintenance ? 'PUT' : 'DELETE',
    })
  }

  /** Deletes an unreferenced provider. */
  deleteProvider(id: number): Promise<void> {
    return this.#request<void>(`${PROVIDERS_PATH}/${id}`, { method: 'DELETE' })
  }

  /** Lists the upstream models a provider allows. */
  async providerModels(providerId: number): Promise<ProviderModel[]> {
    const page = await this.#request<{ items: ProviderModel[] }>(`${PROVIDERS_PATH}/${providerId}/models`)
    return page.items
  }

  /** Allows one more upstream model on a provider. */
  createProviderModel(providerId: number, body: ProviderModelWrite): Promise<ProviderModel> {
    return this.#request<ProviderModel>(`${PROVIDERS_PATH}/${providerId}/models`, {
      method: 'POST',
      body: JSON.stringify(body),
    })
  }

  /** Renames an allowed model or changes its cost ratio. */
  updateProviderModel(providerId: number, id: number, body: Partial<ProviderModelWrite>): Promise<ProviderModel> {
    return this.#request<ProviderModel>(`${PROVIDERS_PATH}/${providerId}/models/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    })
  }

  /** Withdraws a model that no custom model targets and that is not the baseline. */
  deleteProviderModel(providerId: number, id: number): Promise<void> {
    return this.#request<void>(`${PROVIDERS_PATH}/${providerId}/models/${id}`, { method: 'DELETE' })
  }

  /** Reads the baseline model every cost ratio is measured against, if one is chosen. */
  async costBaseline(): Promise<ProviderModel | null> {
    return (await this.#request<{ baseline: ProviderModel | null }>(COST_BASELINE_PATH)).baseline
  }

  /** Makes a model the baseline and re-expresses every other ratio against it. */
  async setCostBaseline(providerModelId: number): Promise<ProviderModel | null> {
    const view = await this.#request<{ baseline: ProviderModel | null }>(COST_BASELINE_PATH, {
      method: 'PUT',
      body: JSON.stringify({ provider_model_id: providerModelId }),
    })
    return view.baseline
  }

  /** Creates an account, optionally with a password the caller supplies. */
  createAccount(body: Partial<AccountWrite> & { name: string; password?: string }): Promise<AccountCreateResponse> {
    return this.#request<AccountCreateResponse>(ACCOUNTS_PATH, {
      method: 'POST',
      body: JSON.stringify(body),
    })
  }

  /** Changes an account's name, password, role, or status. */
  updateAccount(id: number, body: Partial<AccountWrite> & { password?: string }): Promise<Account> {
    return this.#request<Account>(`${ACCOUNTS_PATH}/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    })
  }

  /** Deletes an account that owns nothing. */
  deleteAccount(id: number): Promise<void> {
    return this.#request<void>(`${ACCOUNTS_PATH}/${id}`, { method: 'DELETE' })
  }

  /** Issues a credential for an account and returns its one-time plaintext. */
  createApiKey(body: ApiKeyWrite): Promise<ApiKeyIssueResponse> {
    return this.#request<ApiKeyIssueResponse>(API_KEYS_PATH, {
      method: 'POST',
      body: JSON.stringify(body),
    })
  }

  /** Issues a fresh plaintext and retires the previous one. */
  rotateApiKey(id: number): Promise<ApiKeyIssueResponse> {
    return this.#request<ApiKeyIssueResponse>(`${API_KEYS_PATH}/${id}:rotate`, { method: 'POST' })
  }

  /**
   * Edits a credential in place, without reissuing it.
   *
   * An absent field is left alone and an explicit null clears it, so one edit
   * can widen, narrow, or clear the expiration and the default provider
   * alongside the rest of the configuration.
   */
  updateApiKey(
    id: number,
    body: Partial<
      Pick<
        ApiKeyWrite,
        'name' | 'status' | 'provider_ids' | 'default_provider_id' | 'expires_at' | 'models'
      > & {
        /** Bounds are set together or not at all. */
        admission?: ApiKeyAdmissionWrite
      }
    >,
  ): Promise<ApiKey> {
    return this.#request<ApiKey>(`${API_KEYS_PATH}/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    })
  }

  /** Deletes a credential. */
  deleteApiKey(id: number): Promise<void> {
    return this.#request<void>(`${API_KEYS_PATH}/${id}`, { method: 'DELETE' })
  }

  /**
   * Asks how this credential would admit one new request under temporary
   * provider conditions. The conditions are not saved.
   */
  debugCredential(id: number, body: CredentialDebugRequest): Promise<CredentialDebugDecision> {
    return this.#request<CredentialDebugDecision>(`${API_KEYS_PATH}/${id}:debug`, {
      method: 'POST',
      body: JSON.stringify(body),
    })
  }

  /** Reads the process settings table. Secret values are omitted. */
  settings(): Promise<SettingsPage> {
    return this.#request<SettingsPage>(SETTINGS_PATH)
  }

  /** Persists setting changes. Secret fields are write-only. */
  updateSettings(body: SettingsPatch): Promise<SettingsPage> {
    return this.#request<SettingsPage>(SETTINGS_PATH, {
      method: 'PATCH',
      body: JSON.stringify(body),
    })
  }
}
