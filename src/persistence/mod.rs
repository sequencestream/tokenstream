use std::error::Error;
use std::fmt;
use std::future::Future;
use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::FromRow;
use url::Url;

use crate::domain::{
    Account, AccountCursor, AccountId, AccountRole, AccountStatus, AdmissionBound, ApiKey,
    ApiKeyBinding, ApiKeyCursor, ApiKeyId, ApiKeyModel, ApiKeyModelTarget, ApiKeyStatus,
    ApiKeyWithBindings, CostRatio, CredentialAdmission, EmptyOpaqueValueError, GatewayKeyId,
    MAX_ADMISSION_BOUND, ModelTable, PasswordHash, PositiveValueError, ProtocolType, Provider,
    ProviderAdmission, ProviderCursor, ProviderHealthState, ProviderId, ProviderModel,
    ProviderModelId, ProviderProbe, ProviderStatus, RequestId, RequestLog, RequestLogCursor,
    RequestLogId, SecretCiphertext, TransportType, validate_provider_probe,
};

pub mod postgres;
pub mod sqlite;
pub mod time;

use postgres::PostgresDatabase;
use sqlite::SqliteDatabase;

pub const MAX_PROVIDER_PAGE_SIZE: usize = 100;
pub const MAX_REQUEST_LOG_PAGE_SIZE: usize = 100;
pub const MAX_ACCOUNT_PAGE_SIZE: usize = 100;
pub const MAX_API_KEY_PAGE_SIZE: usize = 100;

/// Largest number of providers one credential may be bound to.
///
/// The bound keeps provider resolution off an unbounded scan: a request that
/// must pick one provider out of an allowed set reads at most this many rows.
pub const MAX_API_KEY_PROVIDERS: usize = 32;

/// Largest number of custom models one credential may hold.
///
/// The cap is the bound on the table frozen into a request snapshot. A write
/// past it fails, and a read that finds more than this fails closed instead of
/// dropping names.
pub const MAX_API_KEY_MODELS: usize = 100;

/// Largest number of models one provider may allow.
pub const MAX_PROVIDER_MODELS: usize = 200;

/// Longest a storage operation waits for a pooled connection before failing closed.
///
/// The pool's connection count is the hard upper bound; this deadline keeps an
/// exhausted pool from blocking an authentication lookup indefinitely. Exhaustion
/// and execution deadlines surface as [`RepositoryError::Timeout`].
pub const DEFAULT_POOL_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

/// Connection split and execution deadlines for one database handle.
///
/// `auth_connections` smaller than `max_connections` reserves that many pooled
/// connections for credential lookup. The remainder serves administration and
/// logging. When the values are equal, both paths share one pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DatabaseBounds {
    pub max_connections: usize,
    pub auth_connections: usize,
    pub acquire_timeout: Duration,
    pub auth_timeout: Duration,
    pub admin_timeout: Duration,
    pub log_timeout: Duration,
}

impl DatabaseBounds {
    /// A single shared pool whose acquire and execution deadlines match the
    /// historical connection-wait bound. Tests that do not exercise isolation
    /// or per-class deadlines use this layout.
    pub fn for_tests(max_connections: usize) -> Self {
        Self {
            max_connections,
            auth_connections: max_connections,
            acquire_timeout: DEFAULT_POOL_ACQUIRE_TIMEOUT,
            auth_timeout: DEFAULT_POOL_ACQUIRE_TIMEOUT,
            admin_timeout: DEFAULT_POOL_ACQUIRE_TIMEOUT,
            log_timeout: DEFAULT_POOL_ACQUIRE_TIMEOUT,
        }
    }
}

/// Cancels `fut` when `deadline` elapses so a stuck query cannot occupy a
/// caller or a pool slot indefinitely.
pub(crate) async fn timed<T>(
    deadline: Duration,
    fut: impl Future<Output = Result<T, sqlx::Error>>,
) -> Result<T, sqlx::Error> {
    match tokio::time::timeout(deadline, fut).await {
        Ok(result) => result,
        Err(_) => Err(sqlx::Error::PoolTimedOut),
    }
}

/// Bounds a whole multi-statement operation, such as a check-then-write
/// transaction, by one deadline. Dropping an unfinished transaction rolls it back.
pub(crate) async fn within<T>(
    deadline: Duration,
    fut: impl Future<Output = Result<T, RepositoryError>>,
) -> Result<T, RepositoryError> {
    match tokio::time::timeout(deadline, fut).await {
        Ok(result) => result,
        Err(_) => Err(RepositoryError::Timeout),
    }
}

/// Storage backend selected from the configured database URL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DatabaseBackend {
    Sqlite,
    Postgres,
}

impl DatabaseBackend {
    /// Selects a backend from a validated database URL.
    ///
    /// SQLite URLs use the `sqlite:` scheme; every other accepted URL targets
    /// PostgreSQL.
    pub fn from_url(database_url: &str) -> Self {
        if database_url.starts_with("sqlite:") {
            Self::Sqlite
        } else {
            Self::Postgres
        }
    }
}

/// One storage handle whose concrete backend is chosen from the database URL.
#[derive(Clone, Debug)]
pub enum Database {
    Sqlite(SqliteDatabase),
    Postgres(PostgresDatabase),
}

impl Database {
    /// Connects to the backend selected from `database_url` with a bounded pool.
    pub async fn connect(database_url: &str, max_connections: usize) -> Result<Self, sqlx::Error> {
        Self::connect_with_bounds(database_url, DatabaseBounds::for_tests(max_connections)).await
    }

    /// Connects with an explicit connection split and per-class execution deadlines.
    pub async fn connect_with_bounds(
        database_url: &str,
        bounds: DatabaseBounds,
    ) -> Result<Self, sqlx::Error> {
        match DatabaseBackend::from_url(database_url) {
            DatabaseBackend::Sqlite => Ok(Self::Sqlite(
                SqliteDatabase::connect_with_bounds(database_url, bounds).await?,
            )),
            DatabaseBackend::Postgres => Ok(Self::Postgres(
                PostgresDatabase::connect_with_bounds(database_url, bounds).await?,
            )),
        }
    }

    pub fn backend(&self) -> DatabaseBackend {
        match self {
            Self::Sqlite(_) => DatabaseBackend::Sqlite,
            Self::Postgres(_) => DatabaseBackend::Postgres,
        }
    }
}

impl crate::MigrationRunner for Database {
    async fn run(&self) -> std::io::Result<()> {
        match self {
            Self::Sqlite(database) => crate::MigrationRunner::run(database).await,
            Self::Postgres(database) => crate::MigrationRunner::run(database).await,
        }
    }
}

#[derive(Clone, Debug)]
pub struct NewProvider {
    models: Vec<(String, CostRatio)>,
    name: String,
    protocol_type: ProtocolType,
    endpoint: Url,
    upstream_api_key_ciphertext: SecretCiphertext,
    status: ProviderStatus,
    admission: ProviderAdmission,
    probe: Option<ProviderProbe>,
    created_at: DateTime<Utc>,
}

impl NewProvider {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: String,
        protocol_type: ProtocolType,
        endpoint: Url,
        upstream_api_key_ciphertext: SecretCiphertext,
        status: ProviderStatus,
        created_at: DateTime<Utc>,
    ) -> Self {
        Self {
            name,
            protocol_type,
            endpoint,
            models: Vec::new(),
            upstream_api_key_ciphertext,
            status,
            admission: ProviderAdmission::default(),
            probe: None,
            created_at,
        }
    }

    pub(crate) fn with_models(mut self, models: Vec<(String, CostRatio)>) -> Self {
        self.models = models;
        self
    }

    /// Attaches this provider's admission bounds, refusing a zero bound.
    pub fn with_admission(mut self, admission: ProviderAdmission) -> Self {
        self.admission = admission;
        self
    }

    /// Attaches the health probe this provider is checked with, if any.
    ///
    /// Absent is the default and means the provider is never probed, so health
    /// is opt-in per provider rather than a reachability contract the gateway
    /// would otherwise assert on the operator's behalf.
    pub fn with_probe(mut self, probe: Option<ProviderProbe>) -> Self {
        self.probe = probe;
        self
    }

    pub fn probe(&self) -> Option<&ProviderProbe> {
        self.probe.as_ref()
    }

    pub fn admission(&self) -> ProviderAdmission {
        self.admission
    }
}

/// A new account together with the single field set on creation.
///
/// The bootstrap administrator is created once, from the configured
/// administrator credentials, and is the only account that can carry the flag.
#[derive(Clone, Debug)]
pub struct NewAccount {
    name: String,
    password_hash: PasswordHash,
    role: AccountRole,
    status: AccountStatus,
    is_bootstrap: bool,
    created_at: DateTime<Utc>,
}

impl NewAccount {
    pub fn new(
        name: String,
        password_hash: PasswordHash,
        role: AccountRole,
        status: AccountStatus,
        is_bootstrap: bool,
        created_at: DateTime<Utc>,
    ) -> Self {
        Self {
            name,
            password_hash,
            role,
            status,
            is_bootstrap,
            created_at,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn password_hash(&self) -> &PasswordHash {
        &self.password_hash
    }

    pub fn role(&self) -> AccountRole {
        self.role
    }

    pub fn status(&self) -> AccountStatus {
        self.status
    }

    pub fn is_bootstrap(&self) -> bool {
        self.is_bootstrap
    }

    pub fn created_at(&self) -> DateTime<Utc> {
        self.created_at
    }
}

/// A field-scoped account change set.
///
/// Only the named fields are written. `role` and `status` are refused by the
/// service for the bootstrap administrator, so this type has no way to express
/// a lockout.
#[derive(Clone, Debug, Default)]
pub struct AccountUpdate {
    name: Option<String>,
    password_hash: Option<PasswordHash>,
    role: Option<AccountRole>,
    status: Option<AccountStatus>,
}

impl AccountUpdate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_name(mut self, name: String) -> Self {
        self.name = Some(name);
        self
    }

    pub fn with_password_hash(mut self, password_hash: PasswordHash) -> Self {
        self.password_hash = Some(password_hash);
        self
    }

    pub fn with_role(mut self, role: AccountRole) -> Self {
        self.role = Some(role);
        self
    }

    pub fn with_status(mut self, status: AccountStatus) -> Self {
        self.status = Some(status);
        self
    }

    pub fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.password_hash.is_none()
            && self.role.is_none()
            && self.status.is_none()
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn password_hash(&self) -> Option<&PasswordHash> {
        self.password_hash.as_ref()
    }

    pub fn role(&self) -> Option<AccountRole> {
        self.role
    }

    pub fn status(&self) -> Option<AccountStatus> {
        self.status
    }
}

/// A new account-owned credential with its provider bindings.
///
/// The bindings are written in the same transaction as the credential, so a
/// stored credential always resolves to at least one provider.
#[derive(Clone, Debug)]
pub struct NewApiKey {
    account_id: AccountId,
    name: String,
    key_id: GatewayKeyId,
    secret_hash: PasswordHash,
    status: ApiKeyStatus,
    default_provider_id: Option<ProviderId>,
    expires_at: Option<DateTime<Utc>>,
    provider_ids: Vec<ProviderId>,
    admission: CredentialAdmission,
    models: Vec<NewApiKeyModel>,
    created_at: DateTime<Utc>,
}

impl NewApiKey {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        account_id: AccountId,
        name: String,
        key_id: GatewayKeyId,
        secret_hash: PasswordHash,
        status: ApiKeyStatus,
        default_provider_id: Option<ProviderId>,
        expires_at: Option<DateTime<Utc>>,
        provider_ids: Vec<ProviderId>,
        created_at: DateTime<Utc>,
    ) -> Self {
        Self {
            account_id,
            name,
            key_id,
            secret_hash,
            status,
            default_provider_id,
            expires_at,
            provider_ids,
            admission: CredentialAdmission::default(),
            models: Vec::new(),
            created_at,
        }
    }

    /// Attaches this credential's admission bounds, refusing a zero bound.
    pub fn with_admission(mut self, admission: CredentialAdmission) -> Self {
        self.admission = admission;
        self
    }

    /// Attaches the custom models written with the credential.
    pub fn with_models(mut self, models: Vec<NewApiKeyModel>) -> Self {
        self.models = models;
        self
    }

    pub fn models(&self) -> &[NewApiKeyModel] {
        &self.models
    }

    pub fn account_id(&self) -> AccountId {
        self.account_id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn key_id(&self) -> &GatewayKeyId {
        &self.key_id
    }

    pub fn default_provider_id(&self) -> Option<ProviderId> {
        self.default_provider_id
    }

    pub fn expires_at(&self) -> Option<DateTime<Utc>> {
        self.expires_at
    }

    pub fn provider_ids(&self) -> &[ProviderId] {
        &self.provider_ids
    }

    pub fn admission(&self) -> CredentialAdmission {
        self.admission
    }
}

/// A field-scoped credential change set.
///
/// Naming the provider set replaces it wholesale and rewrites the default, so a
/// caller can never leave a stored default pointing outside the allowed set.
#[derive(Clone, Debug, Default)]
pub struct ApiKeyUpdate {
    name: Option<String>,
    status: Option<ApiKeyStatus>,
    expires_at: Option<Option<DateTime<Utc>>>,
    provider_ids: Option<Vec<ProviderId>>,
    default_provider_id: Option<Option<ProviderId>>,
    admission: Option<CredentialAdmission>,
    models: Option<Vec<NewApiKeyModel>>,
}

impl ApiKeyUpdate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_name(mut self, name: String) -> Self {
        self.name = Some(name);
        self
    }

    pub fn with_status(mut self, status: ApiKeyStatus) -> Self {
        self.status = Some(status);
        self
    }

    pub fn with_expires_at(mut self, expires_at: Option<DateTime<Utc>>) -> Self {
        self.expires_at = Some(expires_at);
        self
    }

    pub fn with_provider_ids(mut self, provider_ids: Vec<ProviderId>) -> Self {
        self.provider_ids = Some(provider_ids);
        self
    }

    pub fn with_default_provider_id(mut self, default_provider_id: Option<ProviderId>) -> Self {
        self.default_provider_id = Some(default_provider_id);
        self
    }

    /// Names all three admission bounds. An absent bound here is unbounded, so
    /// an edit can widen, narrow, or clear a credential's limits at once.
    pub fn with_admission(mut self, admission: CredentialAdmission) -> Self {
        self.admission = Some(admission);
        self
    }

    /// Replaces the whole custom model set.
    pub fn with_models(mut self, models: Vec<NewApiKeyModel>) -> Self {
        self.models = Some(models);
        self
    }

    pub fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.status.is_none()
            && self.expires_at.is_none()
            && self.provider_ids.is_none()
            && self.default_provider_id.is_none()
            && self.admission.is_none()
            && self.models.is_none()
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn status(&self) -> Option<ApiKeyStatus> {
        self.status
    }

    pub fn expires_at(&self) -> Option<Option<DateTime<Utc>>> {
        self.expires_at
    }

    pub fn provider_ids(&self) -> Option<&[ProviderId]> {
        self.provider_ids.as_deref()
    }

    pub fn default_provider_id(&self) -> Option<Option<ProviderId>> {
        self.default_provider_id
    }

    pub fn admission(&self) -> Option<CredentialAdmission> {
        self.admission
    }

    pub fn models(&self) -> Option<&[NewApiKeyModel]> {
        self.models.as_deref()
    }
}

/// One custom model to store on a credential.
///
/// Each target names a provider and the provider model it resolves to there.
/// The store checks, under the same transaction as the write, that every
/// provider model still exists on that provider and that every target
/// provider is one of the credential's providers.
#[derive(Clone, Debug)]
pub struct NewApiKeyModel {
    name: String,
    is_default: bool,
    targets: Vec<(ProviderId, ProviderModelId)>,
}

impl NewApiKeyModel {
    pub fn new(
        name: String,
        is_default: bool,
        targets: Vec<(ProviderId, ProviderModelId)>,
    ) -> Self {
        Self {
            name,
            is_default,
            targets,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn is_default(&self) -> bool {
        self.is_default
    }

    pub fn targets(&self) -> &[(ProviderId, ProviderModelId)] {
        &self.targets
    }
}

/// A new model a provider allows.
#[derive(Clone, Debug)]
pub struct NewProviderModel {
    provider_id: ProviderId,
    upstream_model: String,
    cost_ratio: CostRatio,
    created_at: DateTime<Utc>,
}

impl NewProviderModel {
    pub fn new(
        provider_id: ProviderId,
        upstream_model: String,
        cost_ratio: CostRatio,
        created_at: DateTime<Utc>,
    ) -> Self {
        Self {
            provider_id,
            upstream_model,
            cost_ratio,
            created_at,
        }
    }

    pub fn provider_id(&self) -> ProviderId {
        self.provider_id
    }

    pub fn upstream_model(&self) -> &str {
        &self.upstream_model
    }

    pub fn cost_ratio(&self) -> CostRatio {
        self.cost_ratio
    }

    pub fn created_at(&self) -> DateTime<Utc> {
        self.created_at
    }
}

/// A field-scoped provider model change set.
#[derive(Clone, Debug)]
pub struct ProviderModelUpdate {
    upstream_model: Option<String>,
    cost_ratio: Option<CostRatio>,
    updated_at: DateTime<Utc>,
}

impl ProviderModelUpdate {
    pub fn new(updated_at: DateTime<Utc>) -> Self {
        Self {
            upstream_model: None,
            cost_ratio: None,
            updated_at,
        }
    }

    pub fn with_upstream_model(mut self, upstream_model: String) -> Self {
        self.upstream_model = Some(upstream_model);
        self
    }

    pub fn with_cost_ratio(mut self, cost_ratio: CostRatio) -> Self {
        self.cost_ratio = Some(cost_ratio);
        self
    }

    pub fn is_empty(&self) -> bool {
        self.upstream_model.is_none() && self.cost_ratio.is_none()
    }

    pub fn upstream_model(&self) -> Option<&str> {
        self.upstream_model.as_deref()
    }

    pub fn cost_ratio(&self) -> Option<CostRatio> {
        self.cost_ratio
    }

    pub fn updated_at(&self) -> DateTime<Utc> {
        self.updated_at
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderListRequest {
    after_id: Option<ProviderCursor>,
    limit: usize,
}

impl ProviderListRequest {
    pub fn new(
        after_id: Option<ProviderCursor>,
        limit: usize,
    ) -> Result<Self, ProviderListRequestError> {
        if !(1..=MAX_PROVIDER_PAGE_SIZE).contains(&limit) {
            return Err(ProviderListRequestError);
        }
        Ok(Self { after_id, limit })
    }

    pub fn after_id(self) -> Option<ProviderCursor> {
        self.after_id
    }

    pub fn limit(self) -> usize {
        self.limit
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderListRequestError;

impl fmt::Display for ProviderListRequestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "provider page size must be between 1 and {MAX_PROVIDER_PAGE_SIZE}"
        )
    }
}

impl Error for ProviderListRequestError {}

/// A field-scoped provider change set.
///
/// Only the named fields are written. Every unnamed column keeps the value it
/// currently holds, so an edit can never restore a value the caller did not
/// name.
#[derive(Clone, Debug, Default)]
pub struct ProviderUpdate {
    name: Option<String>,
    endpoint: Option<Url>,
    upstream_api_key_ciphertext: Option<SecretCiphertext>,
    status: Option<ProviderStatus>,
    admission: Option<ProviderAdmission>,
    probe: Option<Option<ProviderProbe>>,
}

impl ProviderUpdate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_name(mut self, name: String) -> Self {
        self.name = Some(name);
        self
    }

    pub fn with_endpoint(mut self, endpoint: Url) -> Self {
        self.endpoint = Some(endpoint);
        self
    }

    pub fn with_upstream_api_key_ciphertext(mut self, ciphertext: SecretCiphertext) -> Self {
        self.upstream_api_key_ciphertext = Some(ciphertext);
        self
    }

    pub fn with_status(mut self, status: ProviderStatus) -> Self {
        self.status = Some(status);
        self
    }

    /// Names both admission bounds. An absent bound here is unbounded, so an
    /// edit can widen, narrow, or clear a provider's limits in one statement.
    pub fn with_admission(mut self, admission: ProviderAdmission) -> Self {
        self.admission = Some(admission);
        self
    }

    /// Replaces the health probe configuration.
    ///
    /// An inner `None` clears the probe, so a provider can be taken out of
    /// health observation entirely in one edit. Clearing it also means the
    /// provider is never isolated again, so it is a deliberate act rather than
    /// a way to hide a failing upstream.
    pub fn with_probe(mut self, probe: Option<ProviderProbe>) -> Self {
        self.probe = Some(probe);
        self
    }

    pub fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.endpoint.is_none()
            && self.upstream_api_key_ciphertext.is_none()
            && self.status.is_none()
            && self.admission.is_none()
            && self.probe.is_none()
    }

    pub fn admission(&self) -> Option<ProviderAdmission> {
        self.admission
    }

    /// The probe this update writes, absent when the update leaves it alone.
    ///
    /// Nested rather than flattened on purpose: an update that names no probe
    /// must leave the stored probe untouched, which is a different fact from
    /// writing an update that clears it.
    pub fn probe(&self) -> Option<Option<&ProviderProbe>> {
        self.probe.as_ref().map(Option::as_ref)
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn endpoint(&self) -> Option<&Url> {
        self.endpoint.as_ref()
    }

    pub fn upstream_api_key_ciphertext(&self) -> Option<&SecretCiphertext> {
        self.upstream_api_key_ciphertext.as_ref()
    }

    pub fn status(&self) -> Option<ProviderStatus> {
        self.status
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccountListRequest {
    after_id: Option<AccountCursor>,
    limit: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApiKeyListRequest {
    after_id: Option<ApiKeyCursor>,
    limit: usize,
    account_id: Option<AccountId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountListRequestError {
    InvalidLimit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApiKeyListRequestError {
    InvalidLimit,
}

impl fmt::Display for AccountListRequestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "account page size must be between 1 and {MAX_ACCOUNT_PAGE_SIZE}"
        )
    }
}

impl Error for AccountListRequestError {}

impl fmt::Display for ApiKeyListRequestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "credential page size must be between 1 and {MAX_API_KEY_PAGE_SIZE}"
        )
    }
}

impl Error for ApiKeyListRequestError {}

impl AccountListRequest {
    pub fn new(
        after_id: Option<AccountCursor>,
        limit: usize,
    ) -> Result<Self, AccountListRequestError> {
        if !(1..=MAX_ACCOUNT_PAGE_SIZE).contains(&limit) {
            return Err(AccountListRequestError::InvalidLimit);
        }
        Ok(Self { after_id, limit })
    }

    pub fn after_id(self) -> Option<AccountCursor> {
        self.after_id
    }

    pub fn limit(self) -> usize {
        self.limit
    }
}

impl ApiKeyListRequest {
    pub fn new(
        after_id: Option<ApiKeyCursor>,
        limit: usize,
        account_id: Option<AccountId>,
    ) -> Result<Self, ApiKeyListRequestError> {
        if !(1..=MAX_API_KEY_PAGE_SIZE).contains(&limit) {
            return Err(ApiKeyListRequestError::InvalidLimit);
        }
        Ok(Self {
            after_id,
            limit,
            account_id,
        })
    }

    pub fn after_id(self) -> Option<ApiKeyCursor> {
        self.after_id
    }

    pub fn limit(self) -> usize {
        self.limit
    }

    pub fn account_id(self) -> Option<AccountId> {
        self.account_id
    }
}

#[derive(Clone, Debug)]
pub struct AccountPage {
    items: Vec<Account>,
    has_more: bool,
}

impl AccountPage {
    fn new(items: Vec<Account>, has_more: bool) -> Self {
        Self { items, has_more }
    }

    pub fn items(&self) -> &[Account] {
        &self.items
    }

    pub fn has_more(&self) -> bool {
        self.has_more
    }

    pub fn next_after_id(&self) -> Option<AccountCursor> {
        self.items
            .last()
            .map(|account| AccountCursor::try_from(account.id().get()))
            .transpose()
            .expect("stored account IDs are positive")
    }
}

#[derive(Clone, Debug)]
pub struct ApiKeyPage {
    items: Vec<ApiKeyWithBindings>,
    has_more: bool,
}

impl ApiKeyPage {
    fn new(items: Vec<ApiKeyWithBindings>, has_more: bool) -> Self {
        Self { items, has_more }
    }

    pub fn items(&self) -> &[ApiKeyWithBindings] {
        &self.items
    }

    pub fn has_more(&self) -> bool {
        self.has_more
    }

    pub fn next_after_id(&self) -> Option<ApiKeyCursor> {
        self.items
            .last()
            .map(|key| ApiKeyCursor::try_from(key.api_key().id().get()))
            .transpose()
            .expect("stored credential IDs are positive")
    }
}

#[derive(Clone, Debug)]
pub struct RequestLogStarted {
    request_id: RequestId,
    account_id: AccountId,
    api_key_id: ApiKeyId,
    provider_id: ProviderId,
    protocol_type: ProtocolType,
    transport_type: TransportType,
    path: String,
    start_time: DateTime<Utc>,
}

impl RequestLogStarted {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        request_id: RequestId,
        account_id: AccountId,
        api_key_id: ApiKeyId,
        provider_id: ProviderId,
        protocol_type: ProtocolType,
        transport_type: TransportType,
        path: String,
        start_time: DateTime<Utc>,
    ) -> Self {
        Self {
            request_id,
            account_id,
            api_key_id,
            provider_id,
            protocol_type,
            transport_type,
            path,
            start_time,
        }
    }

    pub fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    pub fn account_id(&self) -> AccountId {
        self.account_id
    }

    pub fn api_key_id(&self) -> ApiKeyId {
        self.api_key_id
    }

    pub fn provider_id(&self) -> ProviderId {
        self.provider_id
    }

    pub fn protocol_type(&self) -> ProtocolType {
        self.protocol_type
    }

    pub fn transport_type(&self) -> TransportType {
        self.transport_type
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn start_time(&self) -> DateTime<Utc> {
        self.start_time
    }
}

#[derive(Clone, Debug)]
pub struct RequestLogCompleted {
    request_id: RequestId,
    status_code: Option<u16>,
    end_time: DateTime<Utc>,
    error_msg: Option<String>,
}

impl RequestLogCompleted {
    pub fn new(
        request_id: RequestId,
        status_code: Option<u16>,
        end_time: DateTime<Utc>,
        error_msg: Option<String>,
    ) -> Self {
        Self {
            request_id,
            status_code,
            end_time,
            error_msg,
        }
    }

    pub fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    pub fn status_code(&self) -> Option<u16> {
        self.status_code
    }

    pub fn end_time(&self) -> DateTime<Utc> {
        self.end_time
    }

    pub fn error_msg(&self) -> Option<&str> {
        self.error_msg.as_deref()
    }
}

/// One request-log mutation written as part of a storage batch.
#[derive(Clone, Debug)]
pub enum RequestLogWrite {
    Started(RequestLogStarted),
    Completed(RequestLogCompleted),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestLogQuery {
    after_id: Option<RequestLogCursor>,
    limit: usize,
    account_id: Option<AccountId>,
    provider_id: Option<ProviderId>,
    transport_type: Option<TransportType>,
    start_time_gte: Option<DateTime<Utc>>,
    start_time_lt: Option<DateTime<Utc>>,
}

impl RequestLogQuery {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        after_id: Option<RequestLogCursor>,
        limit: usize,
        account_id: Option<AccountId>,
        provider_id: Option<ProviderId>,
        transport_type: Option<TransportType>,
        start_time_gte: Option<DateTime<Utc>>,
        start_time_lt: Option<DateTime<Utc>>,
    ) -> Result<Self, RequestLogQueryError> {
        if !(1..=MAX_REQUEST_LOG_PAGE_SIZE).contains(&limit) {
            return Err(RequestLogQueryError::InvalidLimit);
        }
        if matches!((start_time_gte, start_time_lt), (Some(start), Some(end)) if start >= end) {
            return Err(RequestLogQueryError::InvalidTimeRange);
        }
        Ok(Self {
            after_id,
            limit,
            account_id,
            provider_id,
            transport_type,
            start_time_gte,
            start_time_lt,
        })
    }

    pub fn after_id(self) -> Option<RequestLogCursor> {
        self.after_id
    }

    pub fn limit(self) -> usize {
        self.limit
    }

    /// Scopes the result set to one account, so a regular user can only ever
    /// read its own traffic.
    pub fn account_id(self) -> Option<AccountId> {
        self.account_id
    }

    pub fn provider_id(self) -> Option<ProviderId> {
        self.provider_id
    }

    pub fn transport_type(self) -> Option<TransportType> {
        self.transport_type
    }

    pub fn start_time_gte(self) -> Option<DateTime<Utc>> {
        self.start_time_gte
    }

    pub fn start_time_lt(self) -> Option<DateTime<Utc>> {
        self.start_time_lt
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestLogQueryError {
    InvalidLimit,
    InvalidTimeRange,
}

impl fmt::Display for RequestLogQueryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimit => write!(
                formatter,
                "request log page size must be between 1 and {MAX_REQUEST_LOG_PAGE_SIZE}"
            ),
            Self::InvalidTimeRange => {
                formatter.write_str("request log start time lower bound must precede upper bound")
            }
        }
    }
}

impl Error for RequestLogQueryError {}

#[derive(Clone, Debug)]
pub struct RequestLogPage {
    items: Vec<RequestLog>,
    has_more: bool,
}

impl RequestLogPage {
    fn new(items: Vec<RequestLog>, has_more: bool) -> Self {
        Self { items, has_more }
    }

    pub fn items(&self) -> &[RequestLog] {
        &self.items
    }

    pub fn into_items(self) -> Vec<RequestLog> {
        self.items
    }

    pub fn has_more(&self) -> bool {
        self.has_more
    }

    pub fn next_after_id(&self) -> Option<RequestLogCursor> {
        self.items
            .last()
            .map(|log| RequestLogCursor::try_from(log.id().get()))
            .transpose()
            .expect("stored request log IDs are positive")
    }
}

#[derive(Debug)]
pub struct ProviderPage {
    items: Vec<Provider>,
    has_more: bool,
}

impl ProviderPage {
    fn new(items: Vec<Provider>, has_more: bool) -> Self {
        Self { items, has_more }
    }

    pub fn items(&self) -> &[Provider] {
        &self.items
    }

    pub fn into_items(self) -> Vec<Provider> {
        self.items
    }

    pub fn has_more(&self) -> bool {
        self.has_more
    }

    pub fn next_after_id(&self) -> Option<ProviderCursor> {
        self.items
            .last()
            .map(|provider| ProviderCursor::try_from(provider.id().get()))
            .transpose()
            .expect("stored provider IDs are positive")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RepositoryError {
    Conflict,
    /// A provider referenced by request logs, a custom model, or the cost
    /// baseline cannot be deleted.
    ProviderInUse,
    /// An account, credential, or provider model that other records reference
    /// cannot be deleted.
    InUse,
    /// A provider named by a credential binding cannot be deleted.
    ProviderBound,
    NotFound,
    /// A partial update named no writable field, so no statement was issued.
    NoFieldsToUpdate,
    InvalidStoredData,
    /// A configured item limit has been reached.
    Limit,
    /// The record is the cost baseline, which cannot be removed or re-rated.
    Baseline,
    /// A custom model targets a provider outside the credential's providers.
    ModelTargetUnbound,
    /// Rescaling to a new baseline would move a ratio out of range.
    RatioOutOfRange,
    LastModel,
    Storage,
    /// A pooled connection could not be acquired, or a query or transaction
    /// exceeded its execution deadline.
    Timeout,
}

pub(crate) fn diagnostic_error_kind(
    error: &sqlx::Error,
) -> crate::diagnostics::RepositoryErrorKind {
    use crate::diagnostics::RepositoryErrorKind;

    match error {
        sqlx::Error::Database(_) => RepositoryErrorKind::Database,
        sqlx::Error::Protocol(_) => RepositoryErrorKind::Protocol,
        sqlx::Error::Io(_) => RepositoryErrorKind::Io,
        sqlx::Error::Tls(_) => RepositoryErrorKind::Tls,
        sqlx::Error::ColumnDecode { .. }
        | sqlx::Error::Decode(_)
        | sqlx::Error::ColumnIndexOutOfBounds { .. }
        | sqlx::Error::ColumnNotFound(_)
        | sqlx::Error::TypeNotFound { .. } => RepositoryErrorKind::Decode,
        sqlx::Error::PoolClosed => RepositoryErrorKind::PoolClosed,
        sqlx::Error::WorkerCrashed => RepositoryErrorKind::WorkerCrashed,
        _ => RepositoryErrorKind::Unknown,
    }
}

impl fmt::Display for RepositoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Conflict => "record conflicts with existing data",
            Self::ProviderInUse => {
                "provider is referenced by a credential, request logs, or the cost baseline"
            }
            Self::InUse => "record is referenced by other records",
            Self::ProviderBound => "provider is bound to a credential",
            Self::NotFound => "referenced record was not found",
            Self::NoFieldsToUpdate => "the change set named no writable field",
            Self::InvalidStoredData => "stored data is invalid",
            Self::Limit => "a configured item limit has been reached",
            Self::Baseline => "record is the cost baseline",
            Self::ModelTargetUnbound => "a custom model targets a provider outside the credential",
            Self::LastModel => "a provider requires at least one model",
            Self::RatioOutOfRange => "rescaling would move a cost ratio out of range",
            Self::Storage => "storage operation failed",
            Self::Timeout => "storage operation timed out",
        };
        formatter.write_str(message)
    }
}

impl Error for RepositoryError {}

/// What a conditional health write actually did.
///
/// Splitting "applied", "already there", and "moved underneath me" is what
/// keeps a transition counter honest: only an applied move is a transition, and
/// a caller that lost the race is told what now holds rather than assuming its
/// own write landed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HealthOutcome {
    /// The move was written, so the state changed.
    Applied(ProviderHealthState),
    /// The row already held the requested state; nothing needed writing.
    Unchanged(ProviderHealthState),
    /// The row held a different state than the caller observed. The state now
    /// stored is reported so the caller can decide again from it.
    Moved(ProviderHealthState),
}

impl HealthOutcome {
    /// The state stored after the call.
    pub fn state(self) -> ProviderHealthState {
        match self {
            Self::Applied(state) | Self::Unchanged(state) | Self::Moved(state) => state,
        }
    }

    /// Whether this call is the one that changed the state.
    pub fn is_transition(self) -> bool {
        matches!(self, Self::Applied(_))
    }
}

// Both drivers accept numbered parameters. Only the one-to-one owner is
// joined here, so neither hash is repeated for each binding or model.
const GATEWAY_KEY: &str = "
    SELECT k.id, k.account_id, k.name, k.key_id, k.secret_hash, k.status,
           k.default_provider_id, k.expires_at, k.max_concurrent_requests,
           k.max_requests_per_second, k.max_websockets, k.created_at,
           a.id AS owner_id, a.name AS owner_name, a.password_hash, a.role,
           a.status AS owner_status, a.is_bootstrap, a.created_at AS owner_created_at
    FROM ts_api_key k
    LEFT JOIN ts_account a ON a.id = k.account_id
    WHERE k.key_id = $1";

const GATEWAY_BINDINGS: &str = "
    SELECT api_key_id, provider_id, order_seq FROM ts_api_key_provider
    WHERE api_key_id = $1 ORDER BY order_seq LIMIT $2";

const GATEWAY_PROVIDER: &str = "
    SELECT id, name, protocol_type, endpoint, upstream_api_key_ciphertext,
           status, health, probe_path, probe_interval_ms, probe_timeout_ms,
           probe_failure_threshold, max_concurrent_requests, max_requests_per_second, created_at
    FROM ts_provider WHERE id = $1";

const GATEWAY_MODELS: &str = "
    SELECT m.name, m.is_default, pm.upstream_model
    FROM ts_api_key_model m
    LEFT JOIN ts_api_key_model_target t
           ON t.api_key_model_id = m.id AND t.provider_id = $1
    LEFT JOIN ts_provider_model pm
           ON pm.id = t.provider_model_id AND pm.provider_id = t.provider_id
    WHERE m.api_key_id = $2 ORDER BY m.order_seq LIMIT $3";

#[derive(FromRow)]
struct GatewayKeyRow {
    #[sqlx(flatten)]
    key: ApiKeyRow,
    owner_id: Option<i64>,
    owner_name: Option<String>,
    password_hash: Option<String>,
    role: Option<String>,
    owner_status: Option<String>,
    is_bootstrap: Option<bool>,
    owner_created_at: Option<i64>,
}

impl GatewayKeyRow {
    fn into_parts(self) -> Result<(ApiKey, Option<Account>), RepositoryError> {
        let key = self.key.into_api_key()?;
        // A missing owner must not hide a disabled or expired credential.
        let Some(id) = self.owner_id else {
            return Ok((key, None));
        };
        let owner = AccountRow {
            id,
            name: self.owner_name.ok_or(RepositoryError::InvalidStoredData)?,
            password_hash: self
                .password_hash
                .ok_or(RepositoryError::InvalidStoredData)?,
            role: self.role.ok_or(RepositoryError::InvalidStoredData)?,
            status: self
                .owner_status
                .ok_or(RepositoryError::InvalidStoredData)?,
            is_bootstrap: self
                .is_bootstrap
                .ok_or(RepositoryError::InvalidStoredData)?,
            created_at: self
                .owner_created_at
                .ok_or(RepositoryError::InvalidStoredData)?,
        };
        Ok((key, Some(owner.into_account()?)))
    }
}

fn gateway_credential(
    key: ApiKey,
    rows: Vec<ApiKeyBindingRow>,
) -> Result<ApiKeyWithBindings, RepositoryError> {
    if rows.len() > MAX_API_KEY_PROVIDERS {
        return Err(RepositoryError::InvalidStoredData);
    }
    let bindings = rows
        .into_iter()
        .map(ApiKeyBindingRow::into_binding)
        .collect::<Result<_, _>>()?;
    Ok(ApiKeyWithBindings::new(key, bindings))
}

/// One bounded, consistent configuration view for a data-plane request.
pub struct GatewayConfiguration {
    pub credential: ApiKeyWithBindings,
    pub account: Option<Account>,
    pub provider: Option<Provider>,
    pub models: ModelTable,
}

impl GatewayConfiguration {
    pub(crate) fn selected_provider(
        owned: &ApiKeyWithBindings,
        selected: Option<&str>,
    ) -> Option<ProviderId> {
        match selected {
            Some(value) => value
                .parse::<i64>()
                .ok()
                .and_then(|id| ProviderId::try_from(id).ok())
                .filter(|id| owned.allows(*id)),
            None => owned
                .api_key()
                .default_provider_id()
                .or_else(|| owned.bindings().first().map(|binding| binding.provider_id)),
        }
    }
}

/// Reads only data needed to prepare one request, under a single lookup budget.
#[allow(async_fn_in_trait)]
pub trait GatewayLookupRepository: Send + Sync {
    async fn gateway_configuration(
        &self,
        key_id: &GatewayKeyId,
        selected: Option<&str>,
    ) -> Result<Option<GatewayConfiguration>, RepositoryError>;
}

impl GatewayLookupRepository for Database {
    async fn gateway_configuration(
        &self,
        key_id: &GatewayKeyId,
        selected: Option<&str>,
    ) -> Result<Option<GatewayConfiguration>, RepositoryError> {
        match self {
            Self::Sqlite(database) => database.gateway_configuration(key_id, selected).await,
            Self::Postgres(database) => database.gateway_configuration(key_id, selected).await,
        }
    }
}

#[allow(async_fn_in_trait)]
pub trait ProviderRepository: Send + Sync {
    /// Waits for previously issued writes, including detached driver work, to
    /// settle before a key generation can be retired. Unsupported stores fail closed.
    async fn settle_secret_writes(&self, _deadline: Duration) -> Result<(), RepositoryError> {
        Err(RepositoryError::Storage)
    }

    async fn find_by_id(&self, id: ProviderId) -> Result<Option<Provider>, RepositoryError>;

    async fn list(&self, request: ProviderListRequest) -> Result<ProviderPage, RepositoryError>;

    async fn create(&self, provider: NewProvider) -> Result<Provider, RepositoryError>;

    async fn update(
        &self,
        id: ProviderId,
        update: ProviderUpdate,
    ) -> Result<Provider, RepositoryError>;

    async fn delete(&self, id: ProviderId) -> Result<(), RepositoryError>;

    /// Moves a provider's health state, only from the state the caller observed.
    ///
    /// The write is conditional, so two concurrent probes or an operator cannot
    /// overwrite each other. The outcome distinguishes the three cases: the
    /// caller's move was applied, the caller already agreed with what is
    /// stored, or the row moved under the caller and now holds something else.
    /// Only the first is a transition, and only it is recorded as one.
    async fn set_health(
        &self,
        id: ProviderId,
        expected: ProviderHealthState,
        health: ProviderHealthState,
    ) -> Result<HealthOutcome, RepositoryError>;
}

/// Accounts, the principals that own credentials and sign into the control plane.
#[allow(async_fn_in_trait)]
pub trait AccountRepository: Send + Sync {
    /// Looks up the single bootstrap administrator, when one exists.
    async fn find_bootstrap(&self) -> Result<Option<Account>, RepositoryError>;

    async fn find_by_name(&self, name: &str) -> Result<Option<Account>, RepositoryError>;

    async fn find_by_id(&self, id: AccountId) -> Result<Option<Account>, RepositoryError>;

    async fn list(&self, request: AccountListRequest) -> Result<AccountPage, RepositoryError>;

    /// Creates an account, or adopts the staged legacy credentials into it.
    ///
    /// The legacy adoption runs only for the bootstrap administrator and only
    /// while staged rows remain, so it happens exactly once and never turns into
    /// a repeatable conversion.
    async fn create(&self, account: NewAccount) -> Result<Account, RepositoryError>;

    async fn update(
        &self,
        id: AccountId,
        update: AccountUpdate,
    ) -> Result<Account, RepositoryError>;

    async fn delete(&self, id: AccountId) -> Result<(), RepositoryError>;

    async fn count(&self) -> Result<i64, RepositoryError>;
}

/// Account-owned credentials and the providers each one may select.
#[allow(async_fn_in_trait)]
pub trait ApiKeyRepository: Send + Sync {
    /// The data-plane lookup: credential, its owning account, and its bindings.
    async fn find_by_key_id(
        &self,
        key_id: &GatewayKeyId,
    ) -> Result<Option<ApiKeyWithBindings>, RepositoryError>;

    async fn find_by_id(&self, id: ApiKeyId)
    -> Result<Option<ApiKeyWithBindings>, RepositoryError>;

    async fn list(&self, request: ApiKeyListRequest) -> Result<ApiKeyPage, RepositoryError>;

    async fn create(&self, api_key: NewApiKey) -> Result<ApiKeyWithBindings, RepositoryError>;

    async fn update(
        &self,
        id: ApiKeyId,
        update: ApiKeyUpdate,
    ) -> Result<ApiKeyWithBindings, RepositoryError>;

    async fn rotate(
        &self,
        id: ApiKeyId,
        key_id: GatewayKeyId,
        hash: PasswordHash,
    ) -> Result<ApiKeyWithBindings, RepositoryError>;

    async fn delete(&self, id: ApiKeyId) -> Result<(), RepositoryError>;
}

/// Provider model allowlists and the global cost baseline.
#[allow(async_fn_in_trait)]
pub trait ProviderModelRepository: Send + Sync {
    /// One provider's models in their stored order, bounded by [`MAX_PROVIDER_MODELS`].
    async fn list_provider_models(
        &self,
        provider_id: ProviderId,
    ) -> Result<Vec<ProviderModel>, RepositoryError>;

    /// The named models that exist, in no particular order.
    async fn find_provider_models(
        &self,
        ids: &[ProviderModelId],
    ) -> Result<Vec<ProviderModel>, RepositoryError>;

    /// Appends a model to an existing provider.
    async fn create_provider_model(
        &self,
        model: NewProviderModel,
    ) -> Result<ProviderModel, RepositoryError>;

    async fn update_provider_model(
        &self,
        id: ProviderModelId,
        update: ProviderModelUpdate,
    ) -> Result<ProviderModel, RepositoryError>;

    /// Deletes a model that is neither the baseline nor a custom model target.
    async fn delete_provider_model(&self, id: ProviderModelId) -> Result<(), RepositoryError>;

    async fn baseline_model(&self) -> Result<Option<ProviderModel>, RepositoryError>;

    /// Makes `id` the baseline and rescales every ratio against it at once.
    async fn set_baseline_model(
        &self,
        id: ProviderModelId,
        updated_at: DateTime<Utc>,
    ) -> Result<ProviderModel, RepositoryError>;
}

#[allow(async_fn_in_trait)]
pub trait RequestLogRepository: Send + Sync {
    async fn insert_started(&self, event: RequestLogStarted) -> Result<(), RepositoryError>;

    async fn apply_completed(&self, event: RequestLogCompleted) -> Result<(), RepositoryError>;

    async fn query(&self, query: RequestLogQuery) -> Result<RequestLogPage, RepositoryError>;
}

#[allow(async_fn_in_trait)]
impl ProviderRepository for Database {
    async fn settle_secret_writes(&self, deadline: Duration) -> Result<(), RepositoryError> {
        match self {
            Self::Sqlite(database) => database.settle_secret_writes(deadline).await,
            Self::Postgres(database) => database.settle_secret_writes(deadline).await,
        }
    }

    async fn find_by_id(&self, id: ProviderId) -> Result<Option<Provider>, RepositoryError> {
        match self {
            Self::Sqlite(database) => ProviderRepository::find_by_id(database, id).await,
            Self::Postgres(database) => ProviderRepository::find_by_id(database, id).await,
        }
    }

    async fn list(&self, request: ProviderListRequest) -> Result<ProviderPage, RepositoryError> {
        match self {
            Self::Sqlite(database) => ProviderRepository::list(database, request).await,
            Self::Postgres(database) => ProviderRepository::list(database, request).await,
        }
    }

    async fn create(&self, provider: NewProvider) -> Result<Provider, RepositoryError> {
        match self {
            Self::Sqlite(database) => ProviderRepository::create(database, provider).await,
            Self::Postgres(database) => ProviderRepository::create(database, provider).await,
        }
    }

    async fn update(
        &self,
        id: ProviderId,
        update: ProviderUpdate,
    ) -> Result<Provider, RepositoryError> {
        match self {
            Self::Sqlite(database) => ProviderRepository::update(database, id, update).await,
            Self::Postgres(database) => ProviderRepository::update(database, id, update).await,
        }
    }

    async fn delete(&self, id: ProviderId) -> Result<(), RepositoryError> {
        match self {
            Self::Sqlite(database) => ProviderRepository::delete(database, id).await,
            Self::Postgres(database) => ProviderRepository::delete(database, id).await,
        }
    }

    async fn set_health(
        &self,
        id: ProviderId,
        expected: ProviderHealthState,
        health: ProviderHealthState,
    ) -> Result<HealthOutcome, RepositoryError> {
        match self {
            Self::Sqlite(database) => {
                ProviderRepository::set_health(database, id, expected, health).await
            }
            Self::Postgres(database) => {
                ProviderRepository::set_health(database, id, expected, health).await
            }
        }
    }
}

#[allow(async_fn_in_trait)]
impl AccountRepository for Database {
    async fn find_bootstrap(&self) -> Result<Option<Account>, RepositoryError> {
        match self {
            Self::Sqlite(database) => AccountRepository::find_bootstrap(database).await,
            Self::Postgres(database) => AccountRepository::find_bootstrap(database).await,
        }
    }

    async fn find_by_name(&self, name: &str) -> Result<Option<Account>, RepositoryError> {
        match self {
            Self::Sqlite(database) => AccountRepository::find_by_name(database, name).await,
            Self::Postgres(database) => AccountRepository::find_by_name(database, name).await,
        }
    }

    async fn find_by_id(&self, id: AccountId) -> Result<Option<Account>, RepositoryError> {
        match self {
            Self::Sqlite(database) => AccountRepository::find_by_id(database, id).await,
            Self::Postgres(database) => AccountRepository::find_by_id(database, id).await,
        }
    }

    async fn list(&self, request: AccountListRequest) -> Result<AccountPage, RepositoryError> {
        match self {
            Self::Sqlite(database) => AccountRepository::list(database, request).await,
            Self::Postgres(database) => AccountRepository::list(database, request).await,
        }
    }

    async fn create(&self, account: NewAccount) -> Result<Account, RepositoryError> {
        match self {
            Self::Sqlite(database) => AccountRepository::create(database, account).await,
            Self::Postgres(database) => AccountRepository::create(database, account).await,
        }
    }

    async fn update(
        &self,
        id: AccountId,
        update: AccountUpdate,
    ) -> Result<Account, RepositoryError> {
        match self {
            Self::Sqlite(database) => AccountRepository::update(database, id, update).await,
            Self::Postgres(database) => AccountRepository::update(database, id, update).await,
        }
    }

    async fn delete(&self, id: AccountId) -> Result<(), RepositoryError> {
        match self {
            Self::Sqlite(database) => AccountRepository::delete(database, id).await,
            Self::Postgres(database) => AccountRepository::delete(database, id).await,
        }
    }

    async fn count(&self) -> Result<i64, RepositoryError> {
        match self {
            Self::Sqlite(database) => AccountRepository::count(database).await,
            Self::Postgres(database) => AccountRepository::count(database).await,
        }
    }
}

#[allow(async_fn_in_trait)]
impl ApiKeyRepository for Database {
    async fn find_by_key_id(
        &self,
        key_id: &GatewayKeyId,
    ) -> Result<Option<ApiKeyWithBindings>, RepositoryError> {
        match self {
            Self::Sqlite(database) => ApiKeyRepository::find_by_key_id(database, key_id).await,
            Self::Postgres(database) => ApiKeyRepository::find_by_key_id(database, key_id).await,
        }
    }

    async fn find_by_id(
        &self,
        id: ApiKeyId,
    ) -> Result<Option<ApiKeyWithBindings>, RepositoryError> {
        match self {
            Self::Sqlite(database) => ApiKeyRepository::find_by_id(database, id).await,
            Self::Postgres(database) => ApiKeyRepository::find_by_id(database, id).await,
        }
    }

    async fn list(&self, request: ApiKeyListRequest) -> Result<ApiKeyPage, RepositoryError> {
        match self {
            Self::Sqlite(database) => ApiKeyRepository::list(database, request).await,
            Self::Postgres(database) => ApiKeyRepository::list(database, request).await,
        }
    }

    async fn create(&self, api_key: NewApiKey) -> Result<ApiKeyWithBindings, RepositoryError> {
        match self {
            Self::Sqlite(database) => ApiKeyRepository::create(database, api_key).await,
            Self::Postgres(database) => ApiKeyRepository::create(database, api_key).await,
        }
    }

    async fn update(
        &self,
        id: ApiKeyId,
        update: ApiKeyUpdate,
    ) -> Result<ApiKeyWithBindings, RepositoryError> {
        match self {
            Self::Sqlite(database) => ApiKeyRepository::update(database, id, update).await,
            Self::Postgres(database) => ApiKeyRepository::update(database, id, update).await,
        }
    }

    async fn rotate(
        &self,
        id: ApiKeyId,
        key_id: GatewayKeyId,
        hash: PasswordHash,
    ) -> Result<ApiKeyWithBindings, RepositoryError> {
        match self {
            Self::Sqlite(database) => ApiKeyRepository::rotate(database, id, key_id, hash).await,
            Self::Postgres(database) => ApiKeyRepository::rotate(database, id, key_id, hash).await,
        }
    }

    async fn delete(&self, id: ApiKeyId) -> Result<(), RepositoryError> {
        match self {
            Self::Sqlite(database) => ApiKeyRepository::delete(database, id).await,
            Self::Postgres(database) => ApiKeyRepository::delete(database, id).await,
        }
    }
}

impl ProviderModelRepository for Database {
    async fn list_provider_models(
        &self,
        provider_id: ProviderId,
    ) -> Result<Vec<ProviderModel>, RepositoryError> {
        match self {
            Self::Sqlite(database) => database.list_provider_models(provider_id).await,
            Self::Postgres(database) => database.list_provider_models(provider_id).await,
        }
    }

    async fn find_provider_models(
        &self,
        ids: &[ProviderModelId],
    ) -> Result<Vec<ProviderModel>, RepositoryError> {
        match self {
            Self::Sqlite(database) => database.find_provider_models(ids).await,
            Self::Postgres(database) => database.find_provider_models(ids).await,
        }
    }

    async fn create_provider_model(
        &self,
        model: NewProviderModel,
    ) -> Result<ProviderModel, RepositoryError> {
        match self {
            Self::Sqlite(database) => database.create_provider_model(model).await,
            Self::Postgres(database) => database.create_provider_model(model).await,
        }
    }

    async fn update_provider_model(
        &self,
        id: ProviderModelId,
        update: ProviderModelUpdate,
    ) -> Result<ProviderModel, RepositoryError> {
        match self {
            Self::Sqlite(database) => database.update_provider_model(id, update).await,
            Self::Postgres(database) => database.update_provider_model(id, update).await,
        }
    }

    async fn delete_provider_model(&self, id: ProviderModelId) -> Result<(), RepositoryError> {
        match self {
            Self::Sqlite(database) => database.delete_provider_model(id).await,
            Self::Postgres(database) => database.delete_provider_model(id).await,
        }
    }

    async fn baseline_model(&self) -> Result<Option<ProviderModel>, RepositoryError> {
        match self {
            Self::Sqlite(database) => database.baseline_model().await,
            Self::Postgres(database) => database.baseline_model().await,
        }
    }

    async fn set_baseline_model(
        &self,
        id: ProviderModelId,
        updated_at: DateTime<Utc>,
    ) -> Result<ProviderModel, RepositoryError> {
        match self {
            Self::Sqlite(database) => database.set_baseline_model(id, updated_at).await,
            Self::Postgres(database) => database.set_baseline_model(id, updated_at).await,
        }
    }
}

#[allow(async_fn_in_trait)]
impl RequestLogRepository for Database {
    async fn insert_started(&self, event: RequestLogStarted) -> Result<(), RepositoryError> {
        match self {
            Self::Sqlite(database) => RequestLogRepository::insert_started(database, event).await,
            Self::Postgres(database) => RequestLogRepository::insert_started(database, event).await,
        }
    }

    async fn apply_completed(&self, event: RequestLogCompleted) -> Result<(), RepositoryError> {
        match self {
            Self::Sqlite(database) => RequestLogRepository::apply_completed(database, event).await,
            Self::Postgres(database) => {
                RequestLogRepository::apply_completed(database, event).await
            }
        }
    }

    async fn query(&self, query: RequestLogQuery) -> Result<RequestLogPage, RepositoryError> {
        match self {
            Self::Sqlite(database) => RequestLogRepository::query(database, query).await,
            Self::Postgres(database) => RequestLogRepository::query(database, query).await,
        }
    }
}

#[derive(FromRow)]
struct ProviderRow {
    id: i64,
    name: String,
    protocol_type: String,
    endpoint: String,
    upstream_api_key_ciphertext: String,
    status: String,
    health: String,
    probe_path: Option<String>,
    probe_interval_ms: Option<i64>,
    probe_timeout_ms: Option<i64>,
    probe_failure_threshold: Option<i64>,
    max_concurrent_requests: Option<i32>,
    max_requests_per_second: Option<i32>,
    created_at: i64,
}

impl ProviderRow {
    fn into_provider(self) -> Result<Provider, RepositoryError> {
        let id = ProviderId::try_from(self.id).map_err(invalid_positive_value)?;
        let protocol_type = match self.protocol_type.as_str() {
            "openai" => ProtocolType::OpenAi,
            "anthropic" => ProtocolType::Anthropic,
            _ => return Err(RepositoryError::InvalidStoredData),
        };
        let endpoint =
            Url::parse(&self.endpoint).map_err(|_| RepositoryError::InvalidStoredData)?;
        let status = match self.status.as_str() {
            "enabled" => ProviderStatus::Enabled,
            "disabled" => ProviderStatus::Disabled,
            _ => return Err(RepositoryError::InvalidStoredData),
        };
        let health = parse_health(&self.health)?;
        // The probe is resolved against this row's own endpoint on read, so an
        // endpoint edit moves the probe with it and a stored path can never
        // outlive the origin it was validated against.
        let probe = parse_probe(
            &endpoint,
            self.probe_path.as_deref(),
            self.probe_interval_ms,
            self.probe_timeout_ms,
            self.probe_failure_threshold,
        )?;
        let created_at = time::from_epoch_micros(self.created_at)?;
        let admission = ProviderAdmission::new(
            admission_bound(self.max_concurrent_requests)?,
            admission_bound(self.max_requests_per_second)?,
        )
        .map_err(|_| RepositoryError::InvalidStoredData)?;

        Ok(Provider::new(
            id,
            self.name,
            protocol_type,
            endpoint,
            SecretCiphertext::new(self.upstream_api_key_ciphertext),
            status,
            created_at,
        )
        .with_admission(admission)
        .with_health(health)
        .with_probe(probe))
    }
}

/// The stored probe columns of one row, as a probe configuration.
///
/// A probe is all-or-nothing: a row that carries a path without the rest, or any
/// of the three numbers without the path, was written outside this process and is
/// rejected rather than completed with a value nobody chose. The stored path is
/// re-validated here as well, so a hand-edited row cannot aim a probe at a target
/// the write path would have refused.
pub(crate) fn parse_probe(
    endpoint: &Url,
    path: Option<&str>,
    interval_ms: Option<i64>,
    timeout_ms: Option<i64>,
    failure_threshold: Option<i64>,
) -> Result<Option<ProviderProbe>, RepositoryError> {
    let probe = validate_provider_probe(path, failure_threshold, interval_ms, timeout_ms)
        .map_err(|_| RepositoryError::InvalidStoredData)?;
    let Some(probe) = probe else {
        return Ok(None);
    };
    probe
        .resolve(endpoint)
        .map(Some)
        .map_err(|_| RepositoryError::InvalidStoredData)
}

/// The stored columns of one probe, ready to be bound.
///
/// A resolved probe is decomposed back into its path and its three numbers rather
/// than storing the URL it resolved to, so the stored form stays origin-relative
/// and an endpoint edit moves the probe with it.
pub(crate) struct ProbeColumns {
    pub(crate) path: String,
    pub(crate) interval_ms: i64,
    pub(crate) timeout_ms: i64,
    pub(crate) failure_threshold: i64,
}

/// Decomposes a resolved probe into the four columns storage holds.
pub(crate) fn probe_columns(probe: &ProviderProbe) -> Result<ProbeColumns, RepositoryError> {
    let path = probe.path().to_owned();
    Ok(ProbeColumns {
        path,
        interval_ms: duration_millis(probe.interval())?,
        timeout_ms: duration_millis(probe.timeout())?,
        failure_threshold: i64::from(probe.failure_threshold()),
    })
}

/// Converts a duration to the positive millisecond count storage holds.
fn duration_millis(duration: Duration) -> Result<i64, RepositoryError> {
    i64::try_from(duration.as_millis()).map_err(|_| RepositoryError::InvalidStoredData)
}

/// The stored name of a health state.
///
/// Health names are stored as text rather than as an integer so a row stays
/// readable in a database and an operator can see which state a provider is in
/// without knowing the process's encoding.
pub(crate) const fn health_name(health: ProviderHealthState) -> &'static str {
    match health {
        ProviderHealthState::Healthy => "healthy",
        ProviderHealthState::Isolated => "isolated",
        ProviderHealthState::Maintenance => "maintenance",
    }
}

/// Reads one stored health state, rejecting a name this build does not know.
///
/// An unknown name is invalid stored data rather than a default, because
/// defaulting would silently bring a provider nobody chose back into service.
pub(crate) fn parse_health(value: &str) -> Result<ProviderHealthState, RepositoryError> {
    match value {
        "healthy" => Ok(ProviderHealthState::Healthy),
        "isolated" => Ok(ProviderHealthState::Isolated),
        "maintenance" => Ok(ProviderHealthState::Maintenance),
        _ => Err(RepositoryError::InvalidStoredData),
    }
}

/// Reads one stored admission bound.
///
/// Storage refuses a zero bound on both engines, so a stored zero would mean the
/// table was written outside this process; it is rejected as invalid stored data
/// rather than silently read as unbounded.
fn admission_bound(value: Option<i32>) -> Result<Option<u32>, RepositoryError> {
    match value {
        None => Ok(None),
        Some(value) => {
            let widened = i64::from(value);
            let bound = u32::try_from(widened).map_err(|_| RepositoryError::InvalidStoredData)?;
            if bound == 0 || bound > MAX_ADMISSION_BOUND {
                return Err(RepositoryError::InvalidStoredData);
            }
            Ok(Some(bound))
        }
    }
}

#[derive(FromRow)]
pub(crate) struct AccountRow {
    pub(crate) id: i64,
    pub(crate) name: String,
    pub(crate) password_hash: String,
    pub(crate) role: String,
    pub(crate) status: String,
    pub(crate) is_bootstrap: bool,
    pub(crate) created_at: i64,
}

impl AccountRow {
    pub(crate) fn into_account(self) -> Result<Account, RepositoryError> {
        let id = AccountId::try_from(self.id).map_err(invalid_positive_value)?;
        let role = match self.role.as_str() {
            "admin" => AccountRole::Admin,
            "user" => AccountRole::User,
            _ => return Err(RepositoryError::InvalidStoredData),
        };
        let status = match self.status.as_str() {
            "enabled" => AccountStatus::Enabled,
            "disabled" => AccountStatus::Disabled,
            _ => return Err(RepositoryError::InvalidStoredData),
        };
        Ok(Account::new(
            id,
            self.name,
            PasswordHash::new(self.password_hash),
            role,
            status,
            self.is_bootstrap,
            time::from_epoch_micros(self.created_at)?,
        ))
    }
}

#[derive(FromRow)]
pub(crate) struct ApiKeyRow {
    pub(crate) id: i64,
    pub(crate) account_id: i64,
    pub(crate) name: String,
    pub(crate) key_id: String,
    pub(crate) secret_hash: String,
    pub(crate) status: String,
    pub(crate) default_provider_id: Option<i64>,
    pub(crate) expires_at: Option<i64>,
    pub(crate) max_concurrent_requests: Option<i32>,
    pub(crate) max_requests_per_second: Option<i32>,
    pub(crate) max_websockets: Option<i32>,
    pub(crate) created_at: i64,
}

impl ApiKeyRow {
    pub(crate) fn into_api_key(self) -> Result<ApiKey, RepositoryError> {
        let status = match self.status.as_str() {
            "enabled" => ApiKeyStatus::Enabled,
            "disabled" => ApiKeyStatus::Disabled,
            _ => return Err(RepositoryError::InvalidStoredData),
        };
        let admission = CredentialAdmission::new(
            admission_bound(self.max_concurrent_requests)?,
            admission_bound(self.max_requests_per_second)?,
            admission_bound(self.max_websockets)?,
        )
        .map_err(|_| RepositoryError::InvalidStoredData)?;

        Ok(ApiKey::new(
            ApiKeyId::try_from(self.id).map_err(invalid_positive_value)?,
            AccountId::try_from(self.account_id).map_err(invalid_positive_value)?,
            self.name,
            GatewayKeyId::new(self.key_id).map_err(invalid_opaque_value)?,
            PasswordHash::new(self.secret_hash),
            status,
            self.default_provider_id
                .map(ProviderId::try_from)
                .transpose()
                .map_err(invalid_positive_value)?,
            self.expires_at.map(time::from_epoch_micros).transpose()?,
            time::from_epoch_micros(self.created_at)?,
        )
        .with_admission(admission))
    }
}

#[derive(FromRow)]
pub(crate) struct ApiKeyBindingRow {
    pub(crate) api_key_id: i64,
    pub(crate) provider_id: i64,
    pub(crate) order_seq: i64,
}

impl ApiKeyBindingRow {
    pub(crate) fn into_binding(self) -> Result<ApiKeyBinding, RepositoryError> {
        Ok(ApiKeyBinding {
            api_key_id: ApiKeyId::try_from(self.api_key_id).map_err(invalid_positive_value)?,
            provider_id: ProviderId::try_from(self.provider_id).map_err(invalid_positive_value)?,
            order_seq: self.order_seq,
        })
    }
}

pub(crate) const PROVIDER_MODEL_COLUMNS: &str = "id, provider_id, upstream_model, cost_ratio_ppm, is_baseline, order_seq, created_at, updated_at";

#[derive(FromRow)]
pub(crate) struct ProviderModelRow {
    pub(crate) id: i64,
    pub(crate) provider_id: i64,
    pub(crate) upstream_model: String,
    pub(crate) cost_ratio_ppm: i64,
    pub(crate) is_baseline: bool,
    pub(crate) order_seq: i64,
    pub(crate) created_at: i64,
    pub(crate) updated_at: i64,
}

impl ProviderModelRow {
    pub(crate) fn into_model(self) -> Result<ProviderModel, RepositoryError> {
        if self.upstream_model.is_empty() {
            return Err(RepositoryError::InvalidStoredData);
        }
        Ok(ProviderModel::new(
            ProviderModelId::try_from(self.id).map_err(invalid_positive_value)?,
            ProviderId::try_from(self.provider_id).map_err(invalid_positive_value)?,
            self.upstream_model,
            CostRatio::from_ppm(self.cost_ratio_ppm)
                .map_err(|_| RepositoryError::InvalidStoredData)?,
            self.is_baseline,
            self.order_seq,
            time::from_epoch_micros(self.created_at)?,
            time::from_epoch_micros(self.updated_at)?,
        ))
    }
}

/// One custom model joined with one of its targets, when it has any.
#[derive(FromRow)]
pub(crate) struct ApiKeyModelRow {
    pub(crate) model_id: i64,
    pub(crate) name: String,
    pub(crate) is_default: bool,
    pub(crate) provider_id: Option<i64>,
    pub(crate) provider_model_id: Option<i64>,
    pub(crate) upstream_model: Option<String>,
}

/// Groups rows ordered by custom model, then target, into custom models.
pub(crate) fn api_key_models_from_rows(
    rows: Vec<ApiKeyModelRow>,
) -> Result<Vec<ApiKeyModel>, RepositoryError> {
    let mut models: Vec<(i64, String, bool, Vec<ApiKeyModelTarget>)> = Vec::new();
    for row in rows {
        if models.last().is_none_or(|last| last.0 != row.model_id) {
            models.push((row.model_id, row.name, row.is_default, Vec::new()));
        }
        let target = match (row.provider_id, row.provider_model_id, row.upstream_model) {
            (None, None, None) => None,
            (Some(provider_id), Some(provider_model_id), Some(upstream_model)) => {
                Some(ApiKeyModelTarget::new(
                    ProviderId::try_from(provider_id).map_err(invalid_positive_value)?,
                    ProviderModelId::try_from(provider_model_id).map_err(invalid_positive_value)?,
                    upstream_model,
                ))
            }
            _ => return Err(RepositoryError::InvalidStoredData),
        };
        if let (Some(target), Some(last)) = (target, models.last_mut()) {
            last.3.push(target);
        }
    }
    Ok(models
        .into_iter()
        .map(|(_, name, is_default, targets)| ApiKeyModel::new(name, is_default, targets))
        .collect())
}

/// One custom model name and its upstream model on the selected provider.
#[derive(FromRow)]
pub(crate) struct ModelResolutionRow {
    pub(crate) name: String,
    pub(crate) is_default: bool,
    pub(crate) upstream_model: Option<String>,
}

/// Builds the frozen model table for one provider from a bounded read.
///
/// More rows than the credential cap means the stored set escaped the write
/// limit, so the read fails closed instead of silently dropping names. An empty
/// upstream model is stored data this process would not have written.
pub(crate) fn model_table_from_rows(
    rows: Vec<ModelResolutionRow>,
) -> Result<ModelTable, RepositoryError> {
    if rows.len() > MAX_API_KEY_MODELS {
        return Err(RepositoryError::Limit);
    }
    let mut table = ModelTable::with_capacity(rows.len());
    for row in rows {
        if row.upstream_model.as_deref() == Some("") {
            return Err(RepositoryError::InvalidStoredData);
        }
        table.insert(row.name, row.upstream_model, row.is_default);
    }
    Ok(table)
}

/// Whether every custom model target names one of `provider_ids`.
pub(crate) fn targets_within(models: &[NewApiKeyModel], provider_ids: &[ProviderId]) -> bool {
    models.iter().all(|model| {
        model
            .targets()
            .iter()
            .all(|(provider_id, _)| provider_ids.contains(provider_id))
    })
}

#[derive(FromRow)]
struct RequestLogRow {
    id: i64,
    request_id: String,
    account_id: i64,
    api_key_id: i64,
    provider_id: i64,
    protocol_type: String,
    transport_type: String,
    path: String,
    status_code: Option<i64>,
    start_time: i64,
    end_time: Option<i64>,
    error_msg: Option<String>,
}

impl RequestLogRow {
    fn into_request_log(self) -> Result<RequestLog, RepositoryError> {
        self.try_into_request_log().map_err(|_reason| {
            tracing::error!(
                target: "tokenstream::persistence",
                event = "invalid_request_log_row",
                message = "A stored request-log row contains invalid data.",
                backend = crate::diagnostics::RepositoryBackend::Generic.as_str(),
                operation = crate::diagnostics::RepositoryOperation::DecodeRequestLog.as_str(),
                error_kind = crate::diagnostics::RepositoryErrorKind::InvalidStoredData.as_str(),
            );
            RepositoryError::InvalidStoredData
        })
    }

    fn try_into_request_log(self) -> Result<RequestLog, &'static str> {
        let id = RequestLogId::try_from(self.id).map_err(|_| "id is not positive")?;
        let request_id = RequestId::new(self.request_id).map_err(|_| "request_id is empty")?;
        let account_id =
            AccountId::try_from(self.account_id).map_err(|_| "account_id is not positive")?;
        let api_key_id =
            ApiKeyId::try_from(self.api_key_id).map_err(|_| "api_key_id is not positive")?;
        let provider_id =
            ProviderId::try_from(self.provider_id).map_err(|_| "provider_id is not positive")?;
        let protocol_type = match self.protocol_type.as_str() {
            "openai" => ProtocolType::OpenAi,
            "anthropic" => ProtocolType::Anthropic,
            _ => return Err("protocol_type is unknown"),
        };
        let transport_type = match self.transport_type.as_str() {
            "http" => TransportType::Http,
            "websocket" => TransportType::WebSocket,
            _ => return Err("transport_type is unknown"),
        };
        let status_code = self
            .status_code
            .map(|value| u16::try_from(value).map_err(|_| "status_code is out of range"))
            .transpose()?;
        let start_time =
            time::from_epoch_micros(self.start_time).map_err(|_| "start_time is out of range")?;
        let end_time = self
            .end_time
            .map(|value| time::from_epoch_micros(value).map_err(|_| "end_time is out of range"))
            .transpose()?;

        Ok(RequestLog::new(
            id,
            request_id,
            account_id,
            api_key_id,
            provider_id,
            protocol_type,
            transport_type,
            self.path,
            status_code,
            start_time,
            end_time,
            self.error_msg,
        ))
    }
}

fn invalid_positive_value(_: PositiveValueError) -> RepositoryError {
    RepositoryError::InvalidStoredData
}

fn invalid_opaque_value(_: EmptyOpaqueValueError) -> RepositoryError {
    RepositoryError::InvalidStoredData
}

fn protocol_value(protocol_type: ProtocolType) -> &'static str {
    match protocol_type {
        ProtocolType::OpenAi => "openai",
        ProtocolType::Anthropic => "anthropic",
    }
}

fn transport_value(transport_type: TransportType) -> &'static str {
    match transport_type {
        TransportType::Http => "http",
        TransportType::WebSocket => "websocket",
    }
}

pub(crate) fn role_value(role: AccountRole) -> &'static str {
    match role {
        AccountRole::Admin => "admin",
        AccountRole::User => "user",
    }
}

pub(crate) fn account_status_value(status: AccountStatus) -> &'static str {
    match status {
        AccountStatus::Enabled => "enabled",
        AccountStatus::Disabled => "disabled",
    }
}

pub(crate) fn api_key_status_value(status: ApiKeyStatus) -> &'static str {
    match status {
        ApiKeyStatus::Enabled => "enabled",
        ApiKeyStatus::Disabled => "disabled",
    }
}

fn status_value(status: ProviderStatus) -> &'static str {
    match status {
        ProviderStatus::Enabled => "enabled",
        ProviderStatus::Disabled => "disabled",
    }
}

/// Renders one optional admission bound for storage.
///
/// An unbounded dimension is stored as `NULL` rather than as a sentinel large
/// number, so "no limit" and "a very large limit" are never the same row and a
/// later read cannot mistake one for the other.
pub(crate) fn admission_count(bound: AdmissionBound) -> Option<i32> {
    bound.get().map(|value| {
        i32::try_from(value).expect("the compiled admission maximum fits PostgreSQL INTEGER")
    })
}

#[cfg(test)]
mod diagnostic_tests {
    use super::*;

    fn assert_next_mapper(source: &str, anchor: &str, mapper: &str) {
        let suffix = source
            .rsplit_once(anchor)
            .unwrap_or_else(|| panic!("missing audited SQL call-site anchor: {anchor}"))
            .1;
        let mapping = suffix
            .split_once(".map_err(")
            .unwrap_or_else(|| panic!("missing error mapper after: {anchor}"))
            .1;
        assert!(
            mapping.starts_with(mapper),
            "{anchor} must use {mapper}, found {}",
            mapping.lines().next().unwrap_or_default()
        );
    }

    fn assert_every_transaction_boundary_is_classified(source: &str) {
        for boundary in ["self.shared.begin().await", "transaction.commit().await"] {
            let mut remainder = source;
            let mut count = 0;
            while let Some((_, suffix)) = remainder.split_once(boundary) {
                let line = suffix.lines().next().unwrap_or_default();
                assert!(
                    line.starts_with(".map_err(map_transaction_error)"),
                    "{boundary} must use the transaction mapper: {line}"
                );
                remainder = suffix;
                count += 1;
            }
            assert!(count > 0, "expected audited {boundary} call sites");
        }
    }

    #[test]
    fn repository_sql_call_sites_keep_read_write_and_transaction_classification() {
        for (backend, source, placeholder) in [
            ("sqlite", include_str!("sqlite.rs"), "?"),
            ("postgresql", include_str!("postgres.rs"), "$1"),
        ] {
            assert_next_mapper(
                source,
                &format!("FROM ts_provider_model WHERE provider_id = {placeholder}"),
                "map_read_error",
            );
            assert_next_mapper(
                source,
                "UPDATE ts_request_log\n                         SET status_code",
                "map_write_storage_error",
            );
            assert_every_transaction_boundary_is_classified(source);
            assert!(
                source.contains("fn map_storage_error("),
                "{backend} must keep the shared closed operation classifier"
            );
        }
    }

    #[test]
    fn invalid_request_log_row_emits_only_closed_context() {
        let secret = "Bearer row-secret?payload=row";
        let row = RequestLogRow {
            id: 1,
            request_id: secret.to_owned(),
            account_id: 1,
            api_key_id: 1,
            provider_id: 1,
            protocol_type: "hostile".to_owned(),
            transport_type: "http".to_owned(),
            path: secret.to_owned(),
            status_code: None,
            start_time: 1,
            end_time: None,
            error_msg: None,
        };
        let output = crate::diagnostics::capture_for_test(|| {
            assert!(matches!(
                row.into_request_log(),
                Err(RepositoryError::InvalidStoredData)
            ));
        });
        let event = crate::diagnostics::parse_diagnostic_line(output.trim());
        assert_eq!(event.event, "invalid_request_log_row");
        assert_eq!(event.param("backend"), Some("database"));
        assert_eq!(event.param("operation"), Some("decode_request_log"));
        assert!(!output.contains(secret));
    }
}
