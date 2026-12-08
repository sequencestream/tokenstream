use std::io;
use std::time::Duration;

use sqlx::postgres::PgPoolOptions;
use sqlx::{Executor, PgConnection, PgPool, Postgres, QueryBuilder, Row};

use super::time::to_epoch_micros;
use super::{
    AccountListRequest, AccountPage, AccountRepository, AccountRow, AccountUpdate,
    ApiKeyBindingRow, ApiKeyListRequest, ApiKeyModelRow, ApiKeyPage, ApiKeyRepository, ApiKeyRow,
    ApiKeyUpdate, DatabaseBounds, HealthOutcome, MAX_API_KEY_MODELS, MAX_PROVIDER_MODELS,
    ModelResolutionRow, NewAccount, NewApiKey, NewApiKeyModel, NewProvider, NewProviderModel,
    PROVIDER_MODEL_COLUMNS, ProviderListRequest, ProviderModelRepository, ProviderModelRow,
    ProviderModelUpdate, ProviderPage, ProviderRepository, ProviderRow, ProviderUpdate,
    RepositoryError, RequestLogCompleted, RequestLogPage, RequestLogQuery, RequestLogRepository,
    RequestLogRow, RequestLogStarted, RequestLogWrite, account_status_value, admission_count,
    api_key_models_from_rows, api_key_status_value, diagnostic_error_kind, health_name,
    model_table_from_rows, probe_columns, protocol_value, role_value, status_value, targets_within,
    timed, transport_value, within,
};
use crate::MigrationRunner;
use crate::domain::{
    Account, AccountId, ApiKey, ApiKeyBinding, ApiKeyId, ApiKeyModel, ApiKeyWithBindings,
    COST_RATIO_SCALE, CostRatio, GatewayKeyId, MAX_COST_RATIO_PPM, PasswordHash, Provider,
    ProviderHealthState, ProviderId, ProviderModel, ProviderModelId,
};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations/postgres");

const WRITE_OPERATION: crate::diagnostics::RepositoryOperation =
    crate::diagnostics::RepositoryOperation::WriteQuery;

/// Inserts a request log only while its account, credential, and provider exist.
///
/// The schema declares no foreign keys. Each referenced row is key-share
/// locked by the same statement, so a concurrent delete either waits for this
/// insert or wins first and leaves no row to write. No row written means a
/// missing reference.
const INSERT_REQUEST_LOG: &str = "INSERT INTO ts_request_log (
         request_id, account_id, api_key_id, provider_id, protocol_type,
         transport_type, path, start_time
     )
     SELECT $1, $2, $3, $4, $5, $6, $7, $8
     WHERE EXISTS (SELECT 1 FROM ts_account WHERE id = $2 FOR KEY SHARE)
       AND EXISTS (SELECT 1 FROM ts_api_key WHERE id = $3 FOR KEY SHARE)
       AND EXISTS (SELECT 1 FROM ts_provider WHERE id = $4 FOR KEY SHARE)";

#[derive(Clone, Debug)]
pub struct PostgresDatabase {
    auth: PgPool,
    shared: PgPool,
    auth_timeout: Duration,
    admin_timeout: Duration,
    log_timeout: Duration,
}

impl PostgresDatabase {
    pub async fn connect(database_url: &str, max_connections: usize) -> Result<Self, sqlx::Error> {
        Self::connect_with_bounds(database_url, DatabaseBounds::for_tests(max_connections)).await
    }

    /// Connects with an explicit pooled-connection count and acquisition deadline.
    ///
    /// The connection count is a hard upper bound; the deadline bounds how long a
    /// caller waits when every connection is busy before failing closed.
    pub async fn connect_with_acquire_timeout(
        database_url: &str,
        max_connections: usize,
        acquire_timeout: Duration,
    ) -> Result<Self, sqlx::Error> {
        let mut bounds = DatabaseBounds::for_tests(max_connections);
        bounds.acquire_timeout = acquire_timeout;
        Self::connect_with_bounds(database_url, bounds).await
    }

    pub async fn connect_with_bounds(
        database_url: &str,
        bounds: DatabaseBounds,
    ) -> Result<Self, sqlx::Error> {
        let auth_connections = bounds.auth_connections.min(bounds.max_connections).max(1);
        let partitioned = auth_connections < bounds.max_connections;
        let shared_connections = if partitioned {
            bounds.max_connections - auth_connections
        } else {
            bounds.max_connections
        };
        let auth_acquire = bounds.auth_timeout.min(bounds.acquire_timeout);
        let shared_acquire = bounds
            .acquire_timeout
            .min(bounds.admin_timeout.max(bounds.log_timeout));
        let auth = connect_pool(
            database_url,
            auth_connections,
            auth_acquire,
            bounds.auth_timeout,
        )
        .await?;
        let shared = if partitioned {
            connect_pool(
                database_url,
                shared_connections,
                shared_acquire,
                bounds.admin_timeout.max(bounds.log_timeout),
            )
            .await?
        } else {
            auth.clone()
        };
        Ok(Self {
            auth,
            shared,
            auth_timeout: bounds.auth_timeout,
            admin_timeout: bounds.admin_timeout,
            log_timeout: bounds.log_timeout,
        })
    }

    pub fn pool(&self) -> &PgPool {
        &self.shared
    }

    pub fn auth_pool(&self) -> &PgPool {
        &self.auth
    }

    pub async fn migrate(&self) -> Result<(), sqlx::migrate::MigrateError> {
        MIGRATOR.run(&self.shared).await
    }

    /// Persists one logger batch atomically so retry never observes a partial batch.
    pub(crate) async fn write_log_batch(
        &self,
        events: &[RequestLogWrite],
    ) -> Result<(), RepositoryError> {
        match tokio::time::timeout(self.log_timeout, self.write_log_batch_inner(events)).await {
            Ok(result) => result,
            Err(_) => Err(RepositoryError::Timeout),
        }
    }

    async fn write_log_batch_inner(
        &self,
        events: &[RequestLogWrite],
    ) -> Result<(), RepositoryError> {
        let mut transaction = self.shared.begin().await.map_err(map_transaction_error)?;
        for event in events {
            match event {
                RequestLogWrite::Started(event) => {
                    let result = sqlx::query(INSERT_REQUEST_LOG)
                        .bind(event.request_id().as_str())
                        .bind(event.account_id().get())
                        .bind(event.api_key_id().get())
                        .bind(event.provider_id().get())
                        .bind(protocol_value(event.protocol_type()))
                        .bind(transport_value(event.transport_type()))
                        .bind(event.path())
                        .bind(to_epoch_micros(event.start_time()))
                        .execute(&mut *transaction)
                        .await
                        .map_err(|error| map_write_error(error, WRITE_OPERATION))?;
                    if result.rows_affected() == 0 {
                        return Err(RepositoryError::NotFound);
                    }
                }
                RequestLogWrite::Completed(event) => {
                    sqlx::query(
                        "UPDATE ts_request_log
                         SET status_code = $1, end_time = $2, error_msg = $3
                         WHERE request_id = $4 AND end_time IS NULL",
                    )
                    .bind(event.status_code().map(i64::from))
                    .bind(to_epoch_micros(event.end_time()))
                    .bind(event.error_msg())
                    .bind(event.request_id().as_str())
                    .execute(&mut *transaction)
                    .await
                    .map_err(map_write_storage_error)?;
                }
            }
        }
        transaction.commit().await.map_err(map_transaction_error)
    }
}

async fn connect_pool(
    database_url: &str,
    max_connections: usize,
    acquire_timeout: Duration,
    statement_timeout: Duration,
) -> Result<PgPool, sqlx::Error> {
    let statement_timeout_ms = statement_timeout.as_millis();
    PgPoolOptions::new()
        .max_connections(max_connections as u32)
        .acquire_timeout(acquire_timeout)
        .after_connect(move |connection, _metadata| {
            Box::pin(async move {
                let sql = format!("SET statement_timeout = '{statement_timeout_ms}ms'");
                connection.execute(sql.as_str()).await?;
                Ok(())
            })
        })
        .connect(database_url)
        .await
}

impl MigrationRunner for PostgresDatabase {
    async fn run(&self) -> io::Result<()> {
        self.migrate().await.map_err(io::Error::other)
    }
}

impl ProviderRepository for PostgresDatabase {
    async fn settle_secret_writes(&self, deadline: Duration) -> Result<(), RepositoryError> {
        tokio::time::timeout(deadline, async {
            // A ready pooled connection has drained previous driver work. Hold
            // every slot together so cancellation cannot hide a late commit.
            let capacity = self.shared.options().get_max_connections();
            let mut held = Vec::with_capacity(capacity as usize);
            for _ in 0..capacity {
                let mut connection = self.shared.acquire().await.map_err(map_transaction_error)?;
                sqlx::query("SELECT 1")
                    .execute(&mut *connection)
                    .await
                    .map_err(map_transaction_error)?;
                held.push(connection);
            }
            Ok(())
        })
        .await
        .map_err(|_| RepositoryError::Timeout)?
    }

    async fn find_by_id(&self, id: ProviderId) -> Result<Option<Provider>, RepositoryError> {
        timed(
            self.admin_timeout,
            sqlx::query_as::<_, ProviderRow>(
                "SELECT id, name, protocol_type, endpoint, upstream_api_key_ciphertext,
                    status, health, probe_path, probe_interval_ms, probe_timeout_ms, probe_failure_threshold, max_concurrent_requests, max_requests_per_second, created_at
             FROM ts_provider
             WHERE id = $1",
            )
            .bind(id.get())
            .fetch_optional(&self.shared),
        )
        .await
        .map_err(map_read_error)?
        .map(ProviderRow::into_provider)
        .transpose()
    }

    async fn list(&self, request: ProviderListRequest) -> Result<ProviderPage, RepositoryError> {
        let after_id = request.after_id().map_or(0, |cursor| cursor.get());
        let fetch_limit =
            i64::try_from(request.limit() + 1).expect("bounded provider page size fits in i64");
        let mut rows = timed(
            self.admin_timeout,
            sqlx::query_as::<_, ProviderRow>(
                "SELECT id, name, protocol_type, endpoint, upstream_api_key_ciphertext,
                    status, health, probe_path, probe_interval_ms, probe_timeout_ms, probe_failure_threshold, max_concurrent_requests, max_requests_per_second, created_at
             FROM ts_provider
             WHERE id > $1
             ORDER BY id ASC
             LIMIT $2",
            )
            .bind(after_id)
            .bind(fetch_limit)
            .fetch_all(&self.shared),
        )
        .await
        .map_err(map_read_error)?;
        let has_more = rows.len() > request.limit();
        rows.truncate(request.limit());
        let items = rows
            .into_iter()
            .map(ProviderRow::into_provider)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ProviderPage::new(items, has_more))
    }

    async fn create(&self, provider: NewProvider) -> Result<Provider, RepositoryError> {
        // Read the bounds before the record is partially moved into the binds.
        let max_concurrent_requests =
            admission_count(provider.admission().max_concurrent_requests());
        let max_requests_per_second =
            admission_count(provider.admission().max_requests_per_second());
        // The probe is stored as its path and its three numbers rather than as
        // the URL it resolved to, so the row stays origin-relative.
        let probe = provider.probe().map(probe_columns).transpose()?;
        within(self.admin_timeout, async {
            let mut tx = self.shared.begin().await.map_err(map_transaction_error)?;
            let row = sqlx::query_as::<_, ProviderRow>(
                "INSERT INTO ts_provider (
                 name, protocol_type, endpoint, upstream_api_key_ciphertext, status,
                 max_concurrent_requests, max_requests_per_second,
                 probe_path, probe_interval_ms, probe_timeout_ms, probe_failure_threshold,
                 created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
             RETURNING id, name, protocol_type, endpoint, upstream_api_key_ciphertext,
                       status, health, probe_path, probe_interval_ms, probe_timeout_ms, probe_failure_threshold, max_concurrent_requests, max_requests_per_second, created_at",
            )
            .bind(provider.name)
            .bind(protocol_value(provider.protocol_type))
            .bind(provider.endpoint.as_str())
            .bind(provider.upstream_api_key_ciphertext.expose())
            .bind(status_value(provider.status))
            .bind(max_concurrent_requests)
            .bind(max_requests_per_second)
            .bind(probe.as_ref().map(|probe| probe.path.clone()))
            .bind(probe.as_ref().map(|probe| probe.interval_ms))
            .bind(probe.as_ref().map(|probe| probe.timeout_ms))
            .bind(probe.as_ref().map(|probe| probe.failure_threshold))
            .bind(to_epoch_micros(provider.created_at))
            .fetch_one(&mut *tx)
            .await
            .map_err(|error| map_write_error(error, WRITE_OPERATION))?
            .into_provider()?;
            for (order, (name, ratio)) in provider.models.into_iter().enumerate() {
                sqlx::query("INSERT INTO ts_provider_model (provider_id, upstream_model, cost_ratio_ppm, is_baseline, order_seq, created_at, updated_at) VALUES ($1, $2, $3, FALSE, $4, $5, $6)")
                    .bind(row.id().get())
                    .bind(name)
                    .bind(ratio.ppm())
                    .bind(order as i64)
                    .bind(to_epoch_micros(provider.created_at))
                    .bind(to_epoch_micros(provider.created_at))
                    .execute(&mut *tx)
                    .await
                    .map_err(|error| map_write_error(error, WRITE_OPERATION))?;
            }
            tx.commit().await.map_err(map_transaction_error)?;
            Ok(row)
        }).await
    }

    /// Writes only the named fields and returns the complete reloaded row.
    ///
    /// The `SET` clause is built from the change set itself, so a column the
    /// caller did not name keeps its stored value in the same statement.
    /// Writes only the named fields and returns the complete reloaded row.
    ///
    /// The `SET` clause is built from the change set itself, so a column the
    /// caller did not name keeps its stored value in the same statement. No
    /// gateway key column is writable through this path, so a configuration
    /// edit can never restore a rotated credential.
    async fn update(
        &self,
        id: ProviderId,
        update: ProviderUpdate,
    ) -> Result<Provider, RepositoryError> {
        if update.is_empty() {
            return Err(RepositoryError::NoFieldsToUpdate);
        }
        let mut builder = QueryBuilder::<Postgres>::new("UPDATE ts_provider SET ");
        {
            let mut assignments = builder.separated(", ");
            if let Some(name) = update.name() {
                assignments.push("name = ").push_bind_unseparated(name);
            }
            if let Some(endpoint) = update.endpoint() {
                assignments
                    .push("endpoint = ")
                    .push_bind_unseparated(endpoint.as_str());
            }
            if let Some(ciphertext) = update.upstream_api_key_ciphertext() {
                assignments
                    .push("upstream_api_key_ciphertext = ")
                    .push_bind_unseparated(ciphertext.expose());
            }
            if let Some(status) = update.status() {
                assignments
                    .push("status = ")
                    .push_bind_unseparated(status_value(status));
            }
            if let Some(admission) = update.admission() {
                assignments
                    .push("max_concurrent_requests = ")
                    .push_bind_unseparated(admission_count(admission.max_concurrent_requests()));
                assignments
                    .push("max_requests_per_second = ")
                    .push_bind_unseparated(admission_count(admission.max_requests_per_second()));
            }
            // A probe edit writes or clears all four columns together, so the
            // stored row can never hold a path without the numbers that make it
            // decidable.
            if let Some(probe) = update.probe() {
                let columns = probe.map(probe_columns).transpose()?;
                if columns.is_none() {
                    // Removing observation must not strand a provider in the
                    // probe-derived isolated state. Maintenance is manual and
                    // remains in force until the operator closes it.
                    assignments.push(
                        "health = CASE WHEN health = 'isolated' THEN 'healthy' ELSE health END",
                    );
                }
                assignments
                    .push("probe_path = ")
                    .push_bind_unseparated(columns.as_ref().map(|columns| columns.path.clone()));
                assignments
                    .push("probe_interval_ms = ")
                    .push_bind_unseparated(columns.as_ref().map(|columns| columns.interval_ms));
                assignments
                    .push("probe_timeout_ms = ")
                    .push_bind_unseparated(columns.as_ref().map(|columns| columns.timeout_ms));
                assignments
                    .push("probe_failure_threshold = ")
                    .push_bind_unseparated(
                        columns.as_ref().map(|columns| columns.failure_threshold),
                    );
            }
        }
        builder.push(" WHERE id = ").push_bind(id.get());
        builder.push(
            " RETURNING id, name, protocol_type, endpoint, upstream_api_key_ciphertext,
                      status, health, probe_path, probe_interval_ms, probe_timeout_ms, probe_failure_threshold, max_concurrent_requests, max_requests_per_second, created_at",
        );
        timed(
            self.admin_timeout,
            builder
                .build_query_as::<ProviderRow>()
                .fetch_optional(&self.shared),
        )
        .await
        .map_err(|error| map_write_error(error, WRITE_OPERATION))?
        .ok_or(RepositoryError::NotFound)?
        .into_provider()
    }

    /// Deletes a provider that nothing references, together with its models.
    ///
    /// The provider row is locked first. Every writer that adds a reference
    /// key-share locks the same row, so the checks below cannot race a new one.
    async fn delete(&self, id: ProviderId) -> Result<(), RepositoryError> {
        within(self.admin_timeout, async {
            let mut transaction = self.shared.begin().await.map_err(map_transaction_error)?;
            if !exists(
                &mut transaction,
                "SELECT 1 FROM ts_provider WHERE id = $1 FOR UPDATE",
                id.get(),
            )
            .await?
            {
                return Err(RepositoryError::NotFound);
            }
            for reference in [
                "SELECT 1 FROM ts_api_key_provider WHERE provider_id = $1 LIMIT 1",
                "SELECT 1 FROM ts_api_key_model_target WHERE provider_id = $1 LIMIT 1",
                "SELECT 1 FROM ts_request_log WHERE provider_id = $1 LIMIT 1",
                "SELECT 1 FROM ts_provider_model WHERE provider_id = $1 AND is_baseline = TRUE",
            ] {
                if exists(&mut transaction, reference, id.get()).await? {
                    return Err(RepositoryError::ProviderInUse);
                }
            }
            for statement in [
                "DELETE FROM ts_provider_model WHERE provider_id = $1",
                "DELETE FROM ts_legacy_gateway_key WHERE provider_id = $1",
                "DELETE FROM ts_provider WHERE id = $1",
            ] {
                sqlx::query(statement)
                    .bind(id.get())
                    .execute(&mut *transaction)
                    .await
                    .map_err(map_write_storage_error)?;
            }
            transaction.commit().await.map_err(map_transaction_error)
        })
        .await
    }

    /// Moves a provider between health states, only from the state the caller
    /// observed.
    ///
    /// A conditional write rather than a blind one: two probes observing the
    /// same provider, or a probe racing an operator closing a maintenance
    /// window, must not silently overwrite each other. A caller whose
    /// expectation no longer holds is told the current state instead, so it can
    /// decide again from what is actually stored.
    async fn set_health(
        &self,
        id: ProviderId,
        expected: ProviderHealthState,
        health: ProviderHealthState,
    ) -> Result<HealthOutcome, RepositoryError> {
        if expected == health {
            return Ok(HealthOutcome::Unchanged(health));
        }
        let result = timed(
            self.admin_timeout,
            sqlx::query("UPDATE ts_provider SET health = $1 WHERE id = $2 AND health = $3")
                .bind(health_name(health))
                .bind(id.get())
                .bind(health_name(expected))
                .execute(&self.shared),
        )
        .await
        .map_err(map_write_storage_error)?;
        if result.rows_affected() == 0 {
            // Either the provider is gone or its state moved under this caller.
            // Either way the expectation no longer holds, and reporting the
            // state now stored is more useful to a probe than a bare conflict.
            return match ProviderRepository::find_by_id(self, id).await? {
                Some(provider) => Ok(HealthOutcome::Moved(provider.health())),
                None => Err(RepositoryError::NotFound),
            };
        }
        Ok(HealthOutcome::Applied(health))
    }
}

impl RequestLogRepository for PostgresDatabase {
    async fn insert_started(&self, event: RequestLogStarted) -> Result<(), RepositoryError> {
        let result = timed(
            self.log_timeout,
            sqlx::query(INSERT_REQUEST_LOG)
                .bind(event.request_id.as_str())
                .bind(event.account_id.get())
                .bind(event.api_key_id.get())
                .bind(event.provider_id.get())
                .bind(protocol_value(event.protocol_type))
                .bind(transport_value(event.transport_type))
                .bind(event.path)
                .bind(to_epoch_micros(event.start_time))
                .execute(&self.shared),
        )
        .await
        .map_err(|error| map_write_error(error, WRITE_OPERATION))?;
        if result.rows_affected() == 0 {
            return Err(RepositoryError::NotFound);
        }
        Ok(())
    }

    async fn apply_completed(&self, event: RequestLogCompleted) -> Result<(), RepositoryError> {
        timed(
            self.log_timeout,
            sqlx::query(
                "UPDATE ts_request_log
             SET status_code = $1, end_time = $2, error_msg = $3
             WHERE request_id = $4 AND end_time IS NULL",
            )
            .bind(event.status_code.map(i64::from))
            .bind(to_epoch_micros(event.end_time))
            .bind(event.error_msg)
            .bind(event.request_id.as_str())
            .execute(&self.shared),
        )
        .await
        .map_err(map_write_storage_error)?;
        Ok(())
    }

    async fn query(&self, query: RequestLogQuery) -> Result<RequestLogPage, RepositoryError> {
        let mut statement = QueryBuilder::<Postgres>::new(
            "SELECT id, request_id, account_id, api_key_id, provider_id, protocol_type,
                    transport_type, path, status_code::BIGINT AS status_code,
                    start_time, end_time, error_msg
             FROM ts_request_log
             WHERE id > ",
        );
        statement.push_bind(query.after_id().map_or(0, |cursor| cursor.get()));
        if let Some(account_id) = query.account_id() {
            statement
                .push(" AND account_id = ")
                .push_bind(account_id.get());
        }
        if let Some(provider_id) = query.provider_id() {
            statement
                .push(" AND provider_id = ")
                .push_bind(provider_id.get());
        }
        if let Some(transport_type) = query.transport_type() {
            statement
                .push(" AND transport_type = ")
                .push_bind(transport_value(transport_type));
        }
        if let Some(start_time) = query.start_time_gte() {
            statement
                .push(" AND start_time >= ")
                .push_bind(to_epoch_micros(start_time));
        }
        if let Some(start_time) = query.start_time_lt() {
            statement
                .push(" AND start_time < ")
                .push_bind(to_epoch_micros(start_time));
        }
        statement.push(" ORDER BY id ASC LIMIT ").push_bind(
            i64::try_from(query.limit() + 1).expect("bounded request log page size fits in i64"),
        );

        let mut rows = timed(
            self.admin_timeout,
            statement
                .build_query_as::<RequestLogRow>()
                .fetch_all(&self.shared),
        )
        .await
        .map_err(map_read_error)?;
        let has_more = rows.len() > query.limit();
        rows.truncate(query.limit());
        let items = rows
            .into_iter()
            .map(RequestLogRow::into_request_log)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(RequestLogPage::new(items, has_more))
    }
}

impl AccountRepository for PostgresDatabase {
    async fn find_bootstrap(&self) -> Result<Option<Account>, RepositoryError> {
        timed(
            self.auth_timeout,
            sqlx::query_as::<_, AccountRow>(
                "SELECT id, name, password_hash, role, status, is_bootstrap, created_at
             FROM ts_account
             WHERE is_bootstrap = TRUE",
            )
            .fetch_optional(&self.auth),
        )
        .await
        .map_err(map_read_error)?
        .map(AccountRow::into_account)
        .transpose()
    }

    async fn find_by_name(&self, name: &str) -> Result<Option<Account>, RepositoryError> {
        timed(
            self.admin_timeout,
            sqlx::query_as::<_, AccountRow>(
                "SELECT id, name, password_hash, role, status, is_bootstrap, created_at
             FROM ts_account
             WHERE name = $1",
            )
            .bind(name)
            .fetch_optional(&self.shared),
        )
        .await
        .map_err(map_read_error)?
        .map(AccountRow::into_account)
        .transpose()
    }

    async fn find_by_id(&self, id: AccountId) -> Result<Option<Account>, RepositoryError> {
        timed(
            self.admin_timeout,
            sqlx::query_as::<_, AccountRow>(
                "SELECT id, name, password_hash, role, status, is_bootstrap, created_at
             FROM ts_account
             WHERE id = $1",
            )
            .bind(id.get())
            .fetch_optional(&self.shared),
        )
        .await
        .map_err(map_read_error)?
        .map(AccountRow::into_account)
        .transpose()
    }

    async fn list(&self, request: AccountListRequest) -> Result<AccountPage, RepositoryError> {
        let after_id = request.after_id().map_or(0, |cursor| cursor.get());
        let fetch_limit =
            i64::try_from(request.limit() + 1).expect("bounded account page size fits in i64");
        let mut rows = timed(
            self.admin_timeout,
            sqlx::query_as::<_, AccountRow>(
                "SELECT id, name, password_hash, role, status, is_bootstrap, created_at
             FROM ts_account
             WHERE id > $1
             ORDER BY id ASC
             LIMIT $2",
            )
            .bind(after_id)
            .bind(fetch_limit)
            .fetch_all(&self.shared),
        )
        .await
        .map_err(map_read_error)?;
        let has_more = rows.len() > request.limit();
        rows.truncate(request.limit());
        let items = rows
            .into_iter()
            .map(AccountRow::into_account)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(AccountPage::new(items, has_more))
    }

    /// Creates an account and, for the bootstrap one, adopts staged legacy keys.
    ///
    /// A credential issued before accounts existed resolves to a provider, not
    /// to an owner. Adoption rewrites each staged row as a credential of this
    /// account, bound to its original provider as the default, keeping the
    /// stored identifier and hash. A client holding that credential therefore
    /// keeps working across the upgrade. The staging table is cleared in the
    /// same transaction, so the conversion happens exactly once.
    async fn create(&self, account: NewAccount) -> Result<Account, RepositoryError> {
        let mut transaction = self.shared.begin().await.map_err(map_transaction_error)?;
        let created = timed(
            self.admin_timeout,
            sqlx::query_as::<_, AccountRow>(
                "INSERT INTO ts_account (name, password_hash, role, status, is_bootstrap, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             RETURNING id, name, password_hash, role, status, is_bootstrap, created_at",
            )
            .bind(account.name())
            .bind(account.password_hash().expose())
            .bind(role_value(account.role()))
            .bind(account_status_value(account.status()))
            .bind(account.is_bootstrap())
            .bind(to_epoch_micros(account.created_at()))
            .fetch_one(&mut *transaction),
        )
        .await
        .map_err(|error| map_write_error(error, WRITE_OPERATION))?
        .into_account()?;

        if account.is_bootstrap() {
            adopt_legacy_keys(&mut transaction, created.id()).await?;
        }
        transaction.commit().await.map_err(map_transaction_error)?;
        Ok(created)
    }

    async fn update(
        &self,
        id: AccountId,
        update: AccountUpdate,
    ) -> Result<Account, RepositoryError> {
        if update.is_empty() {
            return Err(RepositoryError::NoFieldsToUpdate);
        }
        let mut builder = QueryBuilder::<Postgres>::new("UPDATE ts_account SET ");
        {
            let mut assignments = builder.separated(", ");
            if let Some(name) = update.name() {
                assignments.push("name = ").push_bind_unseparated(name);
            }
            if let Some(hash) = update.password_hash() {
                assignments
                    .push("password_hash = ")
                    .push_bind_unseparated(hash.expose());
            }
            if let Some(role) = update.role() {
                assignments
                    .push("role = ")
                    .push_bind_unseparated(role_value(role));
            }
            if let Some(status) = update.status() {
                assignments
                    .push("status = ")
                    .push_bind_unseparated(account_status_value(status));
            }
        }
        builder
            .push(" WHERE id = ")
            .push_bind(id.get())
            .push(" RETURNING id, name, password_hash, role, status, is_bootstrap, created_at");
        timed(
            self.admin_timeout,
            builder
                .build_query_as::<AccountRow>()
                .fetch_optional(&self.shared),
        )
        .await
        .map_err(|error| map_write_error(error, WRITE_OPERATION))?
        .ok_or(RepositoryError::NotFound)?
        .into_account()
    }

    async fn delete(&self, id: AccountId) -> Result<(), RepositoryError> {
        within(self.admin_timeout, async {
            let mut transaction = self.shared.begin().await.map_err(map_transaction_error)?;
            if !exists(
                &mut transaction,
                "SELECT 1 FROM ts_account WHERE id = $1 FOR UPDATE",
                id.get(),
            )
            .await?
            {
                return Err(RepositoryError::NotFound);
            }
            for reference in [
                "SELECT 1 FROM ts_api_key WHERE account_id = $1 LIMIT 1",
                "SELECT 1 FROM ts_request_log WHERE account_id = $1 LIMIT 1",
            ] {
                if exists(&mut transaction, reference, id.get()).await? {
                    return Err(RepositoryError::InUse);
                }
            }
            sqlx::query("DELETE FROM ts_account WHERE id = $1")
                .bind(id.get())
                .execute(&mut *transaction)
                .await
                .map_err(map_write_storage_error)?;
            transaction.commit().await.map_err(map_transaction_error)
        })
        .await
    }

    async fn count(&self) -> Result<i64, RepositoryError> {
        timed(
            self.admin_timeout,
            sqlx::query_scalar("SELECT COUNT(*) FROM ts_account").fetch_one(&self.shared),
        )
        .await
        .map_err(map_read_error)
    }
}

impl ApiKeyRepository for PostgresDatabase {
    async fn find_by_key_id(
        &self,
        key_id: &GatewayKeyId,
    ) -> Result<Option<ApiKeyWithBindings>, RepositoryError> {
        let row = timed(
            self.auth_timeout,
            sqlx::query_as::<_, ApiKeyRow>(
                "SELECT id, account_id, name, key_id, secret_hash, status,
                        default_provider_id, expires_at,
                        max_concurrent_requests, max_requests_per_second, max_websockets, created_at
                 FROM ts_api_key
                 WHERE key_id = $1",
            )
            .bind(key_id.as_str())
            .fetch_optional(&self.auth),
        )
        .await
        .map_err(map_read_error)?
        .map(ApiKeyRow::into_api_key)
        .transpose()?;
        let Some(api_key) = row else {
            return Ok(None);
        };
        self.load(api_key).await.map(Some)
    }

    async fn find_by_id(
        &self,
        id: ApiKeyId,
    ) -> Result<Option<ApiKeyWithBindings>, RepositoryError> {
        let row = timed(
            self.admin_timeout,
            sqlx::query_as::<_, ApiKeyRow>(
                "SELECT id, account_id, name, key_id, secret_hash, status,
                        default_provider_id, expires_at,
                        max_concurrent_requests, max_requests_per_second, max_websockets, created_at
                 FROM ts_api_key
                 WHERE id = $1",
            )
            .bind(id.get())
            .fetch_optional(&self.shared),
        )
        .await
        .map_err(map_read_error)?
        .map(ApiKeyRow::into_api_key)
        .transpose()?;
        let Some(api_key) = row else {
            return Ok(None);
        };
        self.load(api_key).await.map(Some)
    }

    async fn list(&self, request: ApiKeyListRequest) -> Result<ApiKeyPage, RepositoryError> {
        let after_id = request.after_id().map_or(0, |cursor| cursor.get());
        let fetch_limit =
            i64::try_from(request.limit() + 1).expect("bounded credential page size fits in i64");
        let mut builder = QueryBuilder::<Postgres>::new(
            "SELECT id, account_id, name, key_id, secret_hash, status,
                    default_provider_id, expires_at,
                    max_concurrent_requests, max_requests_per_second, max_websockets, created_at
             FROM ts_api_key
             WHERE id > $1",
        );
        builder.push_bind(after_id);
        if let Some(account_id) = request.account_id() {
            builder
                .push(" AND account_id = $2")
                .push_bind(account_id.get());
        }
        builder
            .push(" ORDER BY id ASC LIMIT $")
            .push_bind(fetch_limit);
        let mut rows = timed(
            self.admin_timeout,
            builder
                .build_query_as::<ApiKeyRow>()
                .fetch_all(&self.shared),
        )
        .await
        .map_err(map_read_error)?;
        let has_more = rows.len() > request.limit();
        rows.truncate(request.limit());
        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            items.push(self.load(row.into_api_key()?).await?);
        }
        Ok(ApiKeyPage::new(items, has_more))
    }

    async fn create(&self, api_key: NewApiKey) -> Result<ApiKeyWithBindings, RepositoryError> {
        let created = within(self.admin_timeout, async {
            let mut transaction = self.shared.begin().await.map_err(map_transaction_error)?;
            if !exists(
                &mut transaction,
                "SELECT 1 FROM ts_account WHERE id = $1 FOR KEY SHARE",
                api_key.account_id.get(),
            )
            .await?
            {
                return Err(RepositoryError::NotFound);
            }
            let created = sqlx::query_as::<_, ApiKeyRow>(
                "INSERT INTO ts_api_key (
                     account_id, name, key_id, secret_hash, status,
                     default_provider_id, expires_at,
                     max_concurrent_requests, max_requests_per_second, max_websockets, created_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                 RETURNING id, account_id, name, key_id, secret_hash, status,
                           default_provider_id, expires_at,
                           max_concurrent_requests, max_requests_per_second, max_websockets,
                           created_at",
            )
            .bind(api_key.account_id.get())
            .bind(api_key.name.as_str())
            .bind(api_key.key_id.as_str())
            .bind(api_key.secret_hash.expose())
            .bind(api_key_status_value(api_key.status))
            .bind(api_key.default_provider_id.map(ProviderId::get))
            .bind(api_key.expires_at.map(to_epoch_micros))
            .bind(admission_count(
                api_key.admission().max_concurrent_requests(),
            ))
            .bind(admission_count(
                api_key.admission().max_requests_per_second(),
            ))
            .bind(admission_count(api_key.admission().max_websockets()))
            .bind(to_epoch_micros(api_key.created_at))
            .fetch_one(&mut *transaction)
            .await
            .map_err(|error| map_write_error(error, WRITE_OPERATION))?
            .into_api_key()?;
            write_bindings(&mut transaction, created.id(), api_key.provider_ids()).await?;
            write_models(
                &mut transaction,
                created.id(),
                api_key.models(),
                api_key.provider_ids(),
            )
            .await?;
            transaction.commit().await.map_err(map_transaction_error)?;
            Ok(created)
        })
        .await?;
        self.load(created).await
    }

    /// Writes only the named fields, then reloads the credential and its sets.
    ///
    /// The credential row is locked first, so concurrent edits of one
    /// credential serialize. The binding set, the default, and the custom
    /// models are written in one transaction, so a caller can never observe a
    /// default or a custom model target that points outside the allowed set.
    async fn update(
        &self,
        id: ApiKeyId,
        update: ApiKeyUpdate,
    ) -> Result<ApiKeyWithBindings, RepositoryError> {
        if update.is_empty() {
            return Err(RepositoryError::NoFieldsToUpdate);
        }
        let updated = within(self.admin_timeout, async {
            let mut transaction = self.shared.begin().await.map_err(map_transaction_error)?;
            if !exists(
                &mut transaction,
                "SELECT 1 FROM ts_api_key WHERE id = $1 FOR NO KEY UPDATE",
                id.get(),
            )
            .await?
            {
                return Err(RepositoryError::NotFound);
            }
            let provider_ids = match update.provider_ids() {
                Some(provider_ids) => {
                    sqlx::query("DELETE FROM ts_api_key_provider WHERE api_key_id = $1")
                        .bind(id.get())
                        .execute(&mut *transaction)
                        .await
                        .map_err(map_write_storage_error)?;
                    write_bindings(&mut transaction, id, provider_ids).await?;
                    provider_ids.to_vec()
                }
                None => bound_providers(&mut transaction, id).await?,
            };
            match update.models() {
                Some(models) => {
                    delete_models(&mut transaction, id).await?;
                    write_models(&mut transaction, id, models, &provider_ids).await?;
                }
                None if update.provider_ids().is_some() => {
                    let targeted = targeted_providers(&mut transaction, id).await?;
                    if targeted.iter().any(|target| !provider_ids.contains(target)) {
                        return Err(RepositoryError::ModelTargetUnbound);
                    }
                }
                None => {}
            }
            let mut builder = QueryBuilder::<Postgres>::new("UPDATE ts_api_key SET ");
            let mut assigned = false;
            {
                let mut assignments = builder.separated(", ");
                if let Some(name) = update.name() {
                    assignments.push("name = ").push_bind_unseparated(name);
                    assigned = true;
                }
                if let Some(status) = update.status() {
                    assignments
                        .push("status = ")
                        .push_bind_unseparated(api_key_status_value(status));
                    assigned = true;
                }
                if let Some(Some(expires_at)) = update.expires_at() {
                    assignments
                        .push("expires_at = ")
                        .push_bind_unseparated(to_epoch_micros(expires_at));
                    assigned = true;
                }
                if let Some(Some(provider_id)) = update.default_provider_id() {
                    assignments
                        .push("default_provider_id = ")
                        .push_bind_unseparated(provider_id.get());
                    assigned = true;
                }
                if update.expires_at() == Some(None) {
                    assignments.push("expires_at = NULL");
                    assigned = true;
                }
                if update.default_provider_id() == Some(None) {
                    assignments.push("default_provider_id = NULL");
                    assigned = true;
                }
                if let Some(admission) = update.admission() {
                    assignments
                        .push("max_concurrent_requests = ")
                        .push_bind_unseparated(admission_count(
                            admission.max_concurrent_requests(),
                        ));
                    assignments
                        .push("max_requests_per_second = ")
                        .push_bind_unseparated(admission_count(
                            admission.max_requests_per_second(),
                        ));
                    assignments
                        .push("max_websockets = ")
                        .push_bind_unseparated(admission_count(admission.max_websockets()));
                    assigned = true;
                }
            }
            let columns = "id, account_id, name, key_id, secret_hash, status,
                           default_provider_id, expires_at,
                           max_concurrent_requests, max_requests_per_second, max_websockets,
                           created_at";
            if assigned {
                builder
                    .push(" WHERE id = ")
                    .push_bind(id.get())
                    .push(format!(" RETURNING {columns}"));
            } else {
                // Only bindings or models changed, so the row is read back as it is.
                builder =
                    QueryBuilder::<Postgres>::new(format!("SELECT {columns} FROM ts_api_key"));
                builder.push(" WHERE id = ").push_bind(id.get());
            }
            let updated = builder
                .build_query_as::<ApiKeyRow>()
                .fetch_optional(&mut *transaction)
                .await
                .map_err(|error| map_write_error(error, WRITE_OPERATION))?
                .ok_or(RepositoryError::NotFound)?
                .into_api_key()?;
            transaction.commit().await.map_err(map_transaction_error)?;
            Ok(updated)
        })
        .await?;
        self.load(updated).await
    }

    async fn rotate(
        &self,
        id: ApiKeyId,
        key_id: GatewayKeyId,
        hash: PasswordHash,
    ) -> Result<ApiKeyWithBindings, RepositoryError> {
        let updated = timed(
            self.admin_timeout,
            sqlx::query_as::<_, ApiKeyRow>(
                "UPDATE ts_api_key
                 SET key_id = $1, secret_hash = $2
                 WHERE id = $3
                 RETURNING id, account_id, name, key_id, secret_hash, status,
                           default_provider_id, expires_at,
                           max_concurrent_requests, max_requests_per_second, max_websockets,
                           created_at",
            )
            .bind(key_id.as_str())
            .bind(hash.expose())
            .bind(id.get())
            .fetch_optional(&self.shared),
        )
        .await
        .map_err(|error| map_write_error(error, WRITE_OPERATION))?
        .ok_or(RepositoryError::NotFound)?
        .into_api_key()?;
        self.load(updated).await
    }

    /// Deletes a credential no request log references, with its bindings and
    /// custom models.
    async fn delete(&self, id: ApiKeyId) -> Result<(), RepositoryError> {
        within(self.admin_timeout, async {
            let mut transaction = self.shared.begin().await.map_err(map_transaction_error)?;
            if !exists(
                &mut transaction,
                "SELECT 1 FROM ts_api_key WHERE id = $1 FOR UPDATE",
                id.get(),
            )
            .await?
            {
                return Err(RepositoryError::NotFound);
            }
            if exists(
                &mut transaction,
                "SELECT 1 FROM ts_request_log WHERE api_key_id = $1 LIMIT 1",
                id.get(),
            )
            .await?
            {
                return Err(RepositoryError::InUse);
            }
            delete_models(&mut transaction, id).await?;
            for statement in [
                "DELETE FROM ts_api_key_provider WHERE api_key_id = $1",
                "DELETE FROM ts_api_key WHERE id = $1",
            ] {
                sqlx::query(statement)
                    .bind(id.get())
                    .execute(&mut *transaction)
                    .await
                    .map_err(map_write_storage_error)?;
            }
            transaction.commit().await.map_err(map_transaction_error)
        })
        .await
    }
}

impl ProviderModelRepository for PostgresDatabase {
    async fn list_provider_models(
        &self,
        provider_id: ProviderId,
    ) -> Result<Vec<ProviderModel>, RepositoryError> {
        let rows = timed(
            self.admin_timeout,
            sqlx::query_as::<_, ProviderModelRow>(&format!(
                "SELECT {PROVIDER_MODEL_COLUMNS} FROM ts_provider_model WHERE provider_id = $1
                 ORDER BY order_seq ASC LIMIT $2"
            ))
            .bind(provider_id.get())
            .bind(i64::try_from(MAX_PROVIDER_MODELS + 1).expect("bounded provider models"))
            .fetch_all(&self.shared),
        )
        .await
        .map_err(map_read_error)?;
        if rows.len() > MAX_PROVIDER_MODELS {
            return Err(RepositoryError::InvalidStoredData);
        }
        rows.into_iter().map(ProviderModelRow::into_model).collect()
    }

    async fn find_provider_models(
        &self,
        ids: &[ProviderModelId],
    ) -> Result<Vec<ProviderModel>, RepositoryError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<i64> = ids.iter().map(|id| id.get()).collect();
        timed(
            self.admin_timeout,
            sqlx::query_as::<_, ProviderModelRow>(&format!(
                "SELECT {PROVIDER_MODEL_COLUMNS} FROM ts_provider_model WHERE id = ANY($1)"
            ))
            .bind(ids)
            .fetch_all(&self.shared),
        )
        .await
        .map_err(map_read_error)?
        .into_iter()
        .map(ProviderModelRow::into_model)
        .collect()
    }

    /// Appends a model to a provider.
    ///
    /// The provider row is locked against concurrent model creates, so the
    /// count and the next order position are read and written as one step.
    async fn create_provider_model(
        &self,
        model: NewProviderModel,
    ) -> Result<ProviderModel, RepositoryError> {
        within(self.admin_timeout, async {
            let mut transaction = self.shared.begin().await.map_err(map_transaction_error)?;
            if !exists(
                &mut transaction,
                "SELECT 1 FROM ts_provider WHERE id = $1 FOR NO KEY UPDATE",
                model.provider_id().get(),
            )
            .await?
            {
                return Err(RepositoryError::NotFound);
            }
            let (count, last): (i64, Option<i64>) = sqlx::query_as(
                "SELECT COUNT(*), MAX(order_seq) FROM ts_provider_model WHERE provider_id = $1",
            )
            .bind(model.provider_id().get())
            .fetch_one(&mut *transaction)
            .await
            .map_err(map_read_error)?;
            if count >= i64::try_from(MAX_PROVIDER_MODELS).expect("bounded provider models") {
                return Err(RepositoryError::Limit);
            }
            let created_at = to_epoch_micros(model.created_at());
            let created = sqlx::query_as::<_, ProviderModelRow>(&format!(
                "INSERT INTO ts_provider_model (
                     provider_id, upstream_model, cost_ratio_ppm, is_baseline, order_seq,
                     created_at, updated_at
                 ) VALUES ($1, $2, $3, FALSE, $4, $5, $6)
                 RETURNING {PROVIDER_MODEL_COLUMNS}"
            ))
            .bind(model.provider_id().get())
            .bind(model.upstream_model())
            .bind(model.cost_ratio().ppm())
            .bind(last.map_or(0, |last| last + 1))
            .bind(created_at)
            .bind(created_at)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|error| map_write_error(error, WRITE_OPERATION))?
            .into_model()?;
            transaction.commit().await.map_err(map_transaction_error)?;
            Ok(created)
        })
        .await
    }

    async fn update_provider_model(
        &self,
        id: ProviderModelId,
        update: ProviderModelUpdate,
    ) -> Result<ProviderModel, RepositoryError> {
        if update.is_empty() {
            return Err(RepositoryError::NoFieldsToUpdate);
        }
        within(self.admin_timeout, async {
            let mut transaction = self.shared.begin().await.map_err(map_transaction_error)?;
            let current = provider_model(&mut transaction, id, " FOR NO KEY UPDATE")
                .await?
                .ok_or(RepositoryError::NotFound)?;
            if current.is_baseline()
                && update
                    .cost_ratio()
                    .is_some_and(|ratio| ratio != CostRatio::BASELINE)
            {
                return Err(RepositoryError::Baseline);
            }
            let mut builder = QueryBuilder::<Postgres>::new("UPDATE ts_provider_model SET ");
            {
                let mut assignments = builder.separated(", ");
                if let Some(upstream_model) = update.upstream_model() {
                    assignments
                        .push("upstream_model = ")
                        .push_bind_unseparated(upstream_model);
                }
                if let Some(cost_ratio) = update.cost_ratio() {
                    assignments
                        .push("cost_ratio_ppm = ")
                        .push_bind_unseparated(cost_ratio.ppm());
                }
                assignments
                    .push("updated_at = ")
                    .push_bind_unseparated(to_epoch_micros(update.updated_at()));
            }
            builder
                .push(" WHERE id = ")
                .push_bind(id.get())
                .push(format!(" RETURNING {PROVIDER_MODEL_COLUMNS}"));
            let updated = builder
                .build_query_as::<ProviderModelRow>()
                .fetch_one(&mut *transaction)
                .await
                .map_err(|error| map_write_error(error, WRITE_OPERATION))?
                .into_model()?;
            transaction.commit().await.map_err(map_transaction_error)?;
            Ok(updated)
        })
        .await
    }

    async fn delete_provider_model(&self, id: ProviderModelId) -> Result<(), RepositoryError> {
        within(self.admin_timeout, async {
            let mut transaction = self.shared.begin().await.map_err(map_transaction_error)?;
            if !exists(
                &mut transaction,
                "SELECT 1 FROM ts_provider WHERE id = (SELECT provider_id FROM ts_provider_model WHERE id = $1) FOR NO KEY UPDATE",
                id.get(),
            ).await? {
                return Err(RepositoryError::NotFound);
            }
            let current = provider_model(&mut transaction, id, " FOR UPDATE")
                .await?
                .ok_or(RepositoryError::NotFound)?;
            if current.is_baseline() {
                return Err(RepositoryError::Baseline);
            }
            if exists(
                &mut transaction,
                "SELECT 1 FROM ts_api_key_model_target WHERE provider_model_id = $1 LIMIT 1",
                id.get(),
            )
            .await?
            {
                return Err(RepositoryError::InUse);
            }
            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM ts_provider_model WHERE provider_id = $1")
                    .bind(current.provider_id().get())
                    .fetch_one(&mut *transaction)
                    .await
                    .map_err(map_read_error)?;
            if count <= 1 {
                return Err(RepositoryError::LastModel);
            }
            sqlx::query("DELETE FROM ts_provider_model WHERE id = $1")
                .bind(id.get())
                .execute(&mut *transaction)
                .await
                .map_err(map_write_storage_error)?;
            transaction.commit().await.map_err(map_transaction_error)
        })
        .await
    }

    async fn baseline_model(&self) -> Result<Option<ProviderModel>, RepositoryError> {
        timed(
            self.admin_timeout,
            sqlx::query_as::<_, ProviderModelRow>(&format!(
                "SELECT {PROVIDER_MODEL_COLUMNS} FROM ts_provider_model WHERE is_baseline = TRUE"
            ))
            .fetch_optional(&self.shared),
        )
        .await
        .map_err(map_read_error)?
        .map(ProviderModelRow::into_model)
        .transpose()
    }

    /// Re-expresses every ratio against the new baseline in one transaction.
    ///
    /// The table is locked against every other write for the duration, so no
    /// ratio can be added or changed against the old baseline mid-rescale. Each
    /// ratio becomes `round(ratio / new_baseline_ratio)` in fixed point, and a
    /// result outside the accepted range refuses the whole change.
    async fn set_baseline_model(
        &self,
        id: ProviderModelId,
        updated_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<ProviderModel, RepositoryError> {
        within(self.admin_timeout, async {
            let mut transaction = self.shared.begin().await.map_err(map_transaction_error)?;
            sqlx::query("LOCK TABLE ts_provider_model IN EXCLUSIVE MODE")
                .execute(&mut *transaction)
                .await
                .map_err(map_write_storage_error)?;
            let target = provider_model(&mut transaction, id, "")
                .await?
                .ok_or(RepositoryError::NotFound)?;
            if target.is_baseline() {
                return Ok(target);
            }
            let divisor = target.cost_ratio().ppm();
            let out_of_range: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM ts_provider_model
                 WHERE (cost_ratio_ppm * $1 * 2 + $2) / (2 * $2) NOT BETWEEN 1 AND $3",
            )
            .bind(COST_RATIO_SCALE)
            .bind(divisor)
            .bind(MAX_COST_RATIO_PPM)
            .fetch_one(&mut *transaction)
            .await
            .map_err(map_read_error)?;
            if out_of_range > 0 {
                return Err(RepositoryError::RatioOutOfRange);
            }
            sqlx::query(
                "UPDATE ts_provider_model SET is_baseline = FALSE WHERE is_baseline = TRUE",
            )
            .execute(&mut *transaction)
            .await
            .map_err(map_write_storage_error)?;
            sqlx::query(
                "UPDATE ts_provider_model
                 SET cost_ratio_ppm = (cost_ratio_ppm * $1 * 2 + $2) / (2 * $2), updated_at = $3",
            )
            .bind(COST_RATIO_SCALE)
            .bind(divisor)
            .bind(to_epoch_micros(updated_at))
            .execute(&mut *transaction)
            .await
            .map_err(map_write_storage_error)?;
            let baseline = sqlx::query_as::<_, ProviderModelRow>(&format!(
                "UPDATE ts_provider_model SET is_baseline = TRUE WHERE id = $1
                 RETURNING {PROVIDER_MODEL_COLUMNS}"
            ))
            .bind(id.get())
            .fetch_one(&mut *transaction)
            .await
            .map_err(|error| map_write_error(error, WRITE_OPERATION))?
            .into_model()?;
            transaction.commit().await.map_err(map_transaction_error)?;
            Ok(baseline)
        })
        .await
    }
}

impl PostgresDatabase {
    /// Attaches a credential's allowed providers and custom models.
    async fn load(&self, api_key: ApiKey) -> Result<ApiKeyWithBindings, RepositoryError> {
        let bindings = self.bindings_for(api_key.id()).await?;
        let models = self.models_for(api_key.id()).await?;
        Ok(ApiKeyWithBindings::new(api_key, bindings).with_models(models))
    }

    /// Reads one credential's allowed providers in preference order.
    async fn bindings_for(&self, id: ApiKeyId) -> Result<Vec<ApiKeyBinding>, RepositoryError> {
        let rows = timed(
            self.admin_timeout,
            sqlx::query_as::<_, ApiKeyBindingRow>(
                "SELECT api_key_id, provider_id, order_seq
                 FROM ts_api_key_provider
                 WHERE api_key_id = $1
                 ORDER BY order_seq ASC",
            )
            .bind(id.get())
            .fetch_all(&self.shared),
        )
        .await
        .map_err(map_read_error)?;
        rows.into_iter()
            .map(ApiKeyBindingRow::into_binding)
            .collect()
    }

    /// Reads one credential's custom models and their targets in stored order.
    async fn models_for(&self, id: ApiKeyId) -> Result<Vec<ApiKeyModel>, RepositoryError> {
        let rows = timed(
            self.admin_timeout,
            sqlx::query_as::<_, ApiKeyModelRow>(
                "SELECT m.id AS model_id, m.name AS name, m.is_default AS is_default,
                        t.provider_id AS provider_id, t.provider_model_id AS provider_model_id,
                        pm.upstream_model AS upstream_model
                 FROM ts_api_key_model m
                 LEFT JOIN ts_api_key_model_target t ON t.api_key_model_id = m.id
                 LEFT JOIN ts_provider_model pm ON pm.id = t.provider_model_id
                 WHERE m.api_key_id = $1
                 ORDER BY m.order_seq ASC, t.order_seq ASC",
            )
            .bind(id.get())
            .fetch_all(&self.shared),
        )
        .await
        .map_err(map_read_error)?;
        api_key_models_from_rows(rows)
    }
}

/// Whether the statement, bound to `id`, finds a row.
async fn exists(
    connection: &mut PgConnection,
    statement: &str,
    id: i64,
) -> Result<bool, RepositoryError> {
    sqlx::query(statement)
        .bind(id)
        .fetch_optional(&mut *connection)
        .await
        .map(|row| row.is_some())
        .map_err(map_read_error)
}

async fn provider_model(
    connection: &mut PgConnection,
    id: ProviderModelId,
    lock: &str,
) -> Result<Option<ProviderModel>, RepositoryError> {
    sqlx::query_as::<_, ProviderModelRow>(&format!(
        "SELECT {PROVIDER_MODEL_COLUMNS} FROM ts_provider_model WHERE id = $1{lock}"
    ))
    .bind(id.get())
    .fetch_optional(&mut *connection)
    .await
    .map_err(map_read_error)?
    .map(ProviderModelRow::into_model)
    .transpose()
}

async fn bound_providers(
    connection: &mut PgConnection,
    id: ApiKeyId,
) -> Result<Vec<ProviderId>, RepositoryError> {
    let rows: Vec<i64> = sqlx::query_scalar(
        "SELECT provider_id FROM ts_api_key_provider WHERE api_key_id = $1 ORDER BY order_seq ASC",
    )
    .bind(id.get())
    .fetch_all(&mut *connection)
    .await
    .map_err(map_read_error)?;
    rows.into_iter()
        .map(|id| ProviderId::try_from(id).map_err(|_| RepositoryError::InvalidStoredData))
        .collect()
}

async fn targeted_providers(
    connection: &mut PgConnection,
    id: ApiKeyId,
) -> Result<Vec<ProviderId>, RepositoryError> {
    let rows: Vec<i64> = sqlx::query_scalar(
        "SELECT DISTINCT t.provider_id
         FROM ts_api_key_model_target t
         JOIN ts_api_key_model m ON m.id = t.api_key_model_id
         WHERE m.api_key_id = $1",
    )
    .bind(id.get())
    .fetch_all(&mut *connection)
    .await
    .map_err(map_read_error)?;
    rows.into_iter()
        .map(|id| ProviderId::try_from(id).map_err(|_| RepositoryError::InvalidStoredData))
        .collect()
}

/// Writes a credential's allowed providers in preference order.
///
/// Each provider is key-share locked before its binding is written, so it
/// cannot be deleted before the binding commits. The statements run inside the
/// caller's transaction, so a failure part way through rolls everything back.
async fn write_bindings(
    connection: &mut PgConnection,
    api_key_id: ApiKeyId,
    provider_ids: &[ProviderId],
) -> Result<(), RepositoryError> {
    for (order_seq, provider_id) in provider_ids.iter().enumerate() {
        let order_seq = i64::try_from(order_seq).map_err(|_| RepositoryError::InvalidStoredData)?;
        if !exists(
            connection,
            "SELECT 1 FROM ts_provider WHERE id = $1 FOR KEY SHARE",
            provider_id.get(),
        )
        .await?
        {
            return Err(RepositoryError::NotFound);
        }
        sqlx::query(
            "INSERT INTO ts_api_key_provider (api_key_id, provider_id, order_seq)
             VALUES ($1, $2, $3)",
        )
        .bind(api_key_id.get())
        .bind(provider_id.get())
        .bind(order_seq)
        .execute(&mut *connection)
        .await
        .map_err(|error| map_write_error(error, WRITE_OPERATION))?;
    }
    Ok(())
}

/// Writes a credential's custom models after checking every reference.
///
/// Each target's provider model is key-share locked, so it cannot be deleted
/// before the target commits.
async fn write_models(
    connection: &mut PgConnection,
    api_key_id: ApiKeyId,
    models: &[NewApiKeyModel],
    provider_ids: &[ProviderId],
) -> Result<(), RepositoryError> {
    if models.len() > MAX_API_KEY_MODELS {
        return Err(RepositoryError::Limit);
    }
    if !targets_within(models, provider_ids) {
        return Err(RepositoryError::ModelTargetUnbound);
    }
    let created_at = to_epoch_micros(chrono::Utc::now());
    for (order_seq, model) in models.iter().enumerate() {
        let model_id: i64 = sqlx::query_scalar(
            "INSERT INTO ts_api_key_model (api_key_id, name, is_default, order_seq, created_at)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING id",
        )
        .bind(api_key_id.get())
        .bind(model.name())
        .bind(model.is_default())
        .bind(i64::try_from(order_seq).map_err(|_| RepositoryError::InvalidStoredData)?)
        .bind(created_at)
        .fetch_one(&mut *connection)
        .await
        .map_err(|error| map_write_error(error, WRITE_OPERATION))?;
        for (order_seq, (provider_id, provider_model_id)) in model.targets().iter().enumerate() {
            let found = sqlx::query(
                "SELECT 1 FROM ts_provider_model WHERE id = $1 AND provider_id = $2 FOR KEY SHARE",
            )
            .bind(provider_model_id.get())
            .bind(provider_id.get())
            .fetch_optional(&mut *connection)
            .await
            .map_err(map_read_error)?;
            if found.is_none() {
                return Err(RepositoryError::NotFound);
            }
            sqlx::query(
                "INSERT INTO ts_api_key_model_target
                 (api_key_model_id, provider_id, provider_model_id, order_seq)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(model_id)
            .bind(provider_id.get())
            .bind(provider_model_id.get())
            .bind(i64::try_from(order_seq).map_err(|_| RepositoryError::InvalidStoredData)?)
            .execute(&mut *connection)
            .await
            .map_err(|error| map_write_error(error, WRITE_OPERATION))?;
        }
    }
    Ok(())
}

async fn delete_models(
    connection: &mut PgConnection,
    api_key_id: ApiKeyId,
) -> Result<(), RepositoryError> {
    for statement in [
        "DELETE FROM ts_api_key_model_target
         WHERE api_key_model_id IN (SELECT id FROM ts_api_key_model WHERE api_key_id = $1)",
        "DELETE FROM ts_api_key_model WHERE api_key_id = $1",
    ] {
        sqlx::query(statement)
            .bind(api_key_id.get())
            .execute(&mut *connection)
            .await
            .map_err(map_write_storage_error)?;
    }
    Ok(())
}

/// Rewrites staged provider-issued credentials as credentials of `account_id`.
///
/// Each adopted credential keeps its identifier and hash, and is bound to its
/// original provider as the default, so a running client is never interrupted by
/// the upgrade. The staging rows are deleted, which is what makes the
/// conversion run once.
async fn adopt_legacy_keys(
    transaction: &mut sqlx::Transaction<'_, Postgres>,
    account_id: AccountId,
) -> Result<(), RepositoryError> {
    let staged = sqlx::query("SELECT provider_id, key_id, secret_hash FROM ts_legacy_gateway_key")
        .fetch_all(&mut **transaction)
        .await
        .map_err(map_read_error)?;
    for row in staged {
        let provider_id: i64 = row.get("provider_id");
        let key_id: String = row.get("key_id");
        let secret_hash: String = row.get("secret_hash");
        let created = sqlx::query(
            "INSERT INTO ts_api_key (
                 account_id, name, key_id, secret_hash, status,
                 default_provider_id, expires_at, created_at
             ) VALUES ($1, $2, $3, $4, 'enabled', $5, NULL, $6)
             RETURNING id",
        )
        .bind(account_id.get())
        .bind(format!("migrated-{provider_id}"))
        .bind(&key_id)
        .bind(&secret_hash)
        .bind(provider_id)
        .bind(to_epoch_micros(chrono::Utc::now()))
        .fetch_one(&mut **transaction)
        .await
        .map_err(|error| map_write_error(error, WRITE_OPERATION))?;
        let api_key_id: i64 = created.get("id");
        sqlx::query(
            "INSERT INTO ts_api_key_provider (api_key_id, provider_id, order_seq)
             VALUES ($1, $2, 0)",
        )
        .bind(api_key_id)
        .bind(provider_id)
        .execute(&mut **transaction)
        .await
        .map_err(|error| map_write_error(error, WRITE_OPERATION))?;
    }
    sqlx::query("DELETE FROM ts_legacy_gateway_key")
        .execute(&mut **transaction)
        .await
        .map_err(map_write_storage_error)?;
    Ok(())
}

fn map_write_error(
    error: sqlx::Error,
    operation: crate::diagnostics::RepositoryOperation,
) -> RepositoryError {
    if is_timeout_error(&error) {
        RepositoryError::Timeout
    } else if error
        .as_database_error()
        .is_some_and(sqlx::error::DatabaseError::is_unique_violation)
    {
        RepositoryError::Conflict
    } else {
        crate::diagnostics::repository_operation_failed(
            crate::diagnostics::RepositoryBackend::Postgresql,
            operation,
            diagnostic_error_kind(&error),
        );
        RepositoryError::Storage
    }
}

fn map_storage_error(
    error: sqlx::Error,
    operation: crate::diagnostics::RepositoryOperation,
) -> RepositoryError {
    if is_timeout_error(&error) {
        RepositoryError::Timeout
    } else {
        crate::diagnostics::repository_operation_failed(
            crate::diagnostics::RepositoryBackend::Postgresql,
            operation,
            diagnostic_error_kind(&error),
        );
        RepositoryError::Storage
    }
}

fn map_read_error(error: sqlx::Error) -> RepositoryError {
    map_storage_error(error, crate::diagnostics::RepositoryOperation::ReadQuery)
}

fn map_write_storage_error(error: sqlx::Error) -> RepositoryError {
    map_storage_error(error, crate::diagnostics::RepositoryOperation::WriteQuery)
}

impl super::GatewayLookupRepository for PostgresDatabase {
    async fn gateway_configuration(
        &self,
        key_id: &crate::domain::GatewayKeyId,
        selected: Option<&str>,
    ) -> Result<Option<super::GatewayConfiguration>, RepositoryError> {
        tokio::time::timeout(
            self.auth_timeout,
            self.read_gateway_configuration(key_id, selected),
        )
        .await
        .map_err(|_| RepositoryError::Timeout)?
    }
}

impl PostgresDatabase {
    async fn read_gateway_configuration(
        &self,
        key_id: &crate::domain::GatewayKeyId,
        selected: Option<&str>,
    ) -> Result<Option<super::GatewayConfiguration>, RepositoryError> {
        let mut transaction = self.auth.begin().await.map_err(map_transaction_error)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *transaction)
            .await
            .map_err(map_read_error)?;

        let key = sqlx::query_as::<_, ApiKeyRow>(
            "SELECT id, account_id, name, key_id, secret_hash, status,
                        default_provider_id, expires_at,
                        max_concurrent_requests, max_requests_per_second, max_websockets, created_at
                 FROM ts_api_key
                 WHERE key_id = $1",
        )
        .bind(key_id.as_str())
        .fetch_optional(&mut *transaction)
        .await
        .map_err(map_read_error)?;
        let Some(key) = key else {
            return Ok(None);
        };
        let key = key.into_api_key()?;
        let bindings = sqlx::query_as::<_, ApiKeyBindingRow>(
            "SELECT api_key_id, provider_id, order_seq
             FROM ts_api_key_provider
             WHERE api_key_id = $1
             ORDER BY order_seq ASC LIMIT $2",
        )
        .bind(key.id().get())
        .bind(i64::try_from(super::MAX_API_KEY_PROVIDERS + 1).expect("bounded bindings"))
        .fetch_all(&mut *transaction)
        .await
        .map_err(map_read_error)?;
        if bindings.len() > super::MAX_API_KEY_PROVIDERS {
            return Err(RepositoryError::InvalidStoredData);
        }
        let bindings = bindings
            .into_iter()
            .map(ApiKeyBindingRow::into_binding)
            .collect::<Result<Vec<_>, _>>()?;
        let credential = ApiKeyWithBindings::new(key, bindings);
        let account = sqlx::query_as::<_, AccountRow>(
            "SELECT id, name, password_hash, role, status, is_bootstrap, created_at
             FROM ts_account
             WHERE id = $1",
        )
        .bind(credential.api_key().account_id().get())
        .fetch_optional(&mut *transaction)
        .await
        .map_err(map_read_error)?
        .map(AccountRow::into_account)
        .transpose()?;
        let provider = match super::GatewayConfiguration::selected_provider(&credential, selected) {
            Some(id) => sqlx::query_as::<_, ProviderRow>(
                "SELECT id, name, protocol_type, endpoint, upstream_api_key_ciphertext,
                    status, health, probe_path, probe_interval_ms, probe_timeout_ms, probe_failure_threshold, max_concurrent_requests, max_requests_per_second, created_at
             FROM ts_provider
             WHERE id = $1",
            )
            .bind(id.get())
            .fetch_optional(&mut *transaction)
            .await
            .map_err(map_read_error)?
            .map(ProviderRow::into_provider)
            .transpose()?,
            None => None,
        };
        let models = if let Some(provider) = &provider {
            let rows = sqlx::query_as::<_, ModelResolutionRow>(
                "SELECT m.name AS name, m.is_default AS is_default, pm.upstream_model AS upstream_model
                 FROM ts_api_key_model m
                 LEFT JOIN ts_api_key_model_target t
                        ON t.api_key_model_id = m.id AND t.provider_id = $1
                 LEFT JOIN ts_provider_model pm
                        ON pm.id = t.provider_model_id AND pm.provider_id = t.provider_id
                 WHERE m.api_key_id = $2
                 ORDER BY m.order_seq ASC LIMIT $3",
            )
            .bind(provider.id().get())
            .bind(credential.api_key().id().get())
            .bind(i64::try_from(MAX_API_KEY_MODELS + 1).expect("bounded custom models"))
            .fetch_all(&mut *transaction)
            .await
            .map_err(map_read_error)?;
            model_table_from_rows(rows)?
        } else {
            crate::domain::ModelTable::default()
        };
        transaction.commit().await.map_err(map_transaction_error)?;
        Ok(Some(super::GatewayConfiguration {
            credential,
            account,
            provider,
            models,
        }))
    }
}

fn map_transaction_error(error: sqlx::Error) -> RepositoryError {
    map_storage_error(error, crate::diagnostics::RepositoryOperation::Transaction)
}

fn is_timeout_error(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::PoolTimedOut)
        || error
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .as_deref()
            == Some("57014")
}

#[cfg(test)]
mod diagnostic_tests {
    use super::*;

    #[test]
    fn hostile_storage_errors_keep_their_call_boundary_operation_without_rendering_text() {
        let secret = "postgres://user:password@host/db?payload=postgres";
        for (mapper, operation) in [
            (
                map_read_error as fn(sqlx::Error) -> RepositoryError,
                "read_query",
            ),
            (map_write_storage_error, "write_query"),
            (map_transaction_error, "transaction"),
        ] {
            let output = crate::diagnostics::capture_for_test(|| {
                assert_eq!(
                    mapper(sqlx::Error::Protocol(secret.to_owned())),
                    RepositoryError::Storage
                );
            });
            let event = crate::diagnostics::parse_diagnostic_line(output.trim());
            assert_eq!(event.event, "repository_operation_failed");
            assert_eq!(event.param("backend"), Some("postgresql"));
            assert_eq!(event.param("operation"), Some(operation));
            assert_eq!(event.param("error_kind"), Some("protocol"));
            assert!(!output.contains(secret));
        }
    }
}
