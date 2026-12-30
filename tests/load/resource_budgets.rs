//! Compute isolation, reserved database capacity, and execution deadlines.

use std::time::{Duration, Instant};

use argon2::Argon2;
use argon2::password_hash::{PasswordHasher, SaltString};
use bytes::Bytes;
use futures_util::FutureExt;
use http_body_util::{BodyExt, Full};
use hyper::header::AUTHORIZATION;
use hyper::{Method, Request, StatusCode};
use serde_json::{Value, json};
use tokenstream::admin::AdminApi;
use tokenstream::auth::{GatewayAuthError, GatewayAuthenticator};
use tokenstream::credentials::{CreateApiKeyRequest, CredentialService};
use tokenstream::crypto::{AesGcmCipher, Argon2GatewaySecretVerifier, PasswordWork};
use tokenstream::domain::{
    AccountId, ApiKeyId, ApiKeyStatus, GatewayKeyId, ProtocolType, ProviderStatus, SecretString,
};
use tokenstream::events::{Admitted, EmitResult, LifecycleEvent};
use tokenstream::logging::channel_with_metrics;
use tokenstream::persistence::postgres::PostgresDatabase;
use tokenstream::persistence::sqlite::SqliteDatabase;
use tokenstream::persistence::{
    ApiKeyRepository, DatabaseBounds, ProviderListRequest, ProviderRepository, RepositoryError,
};
use tokenstream::providers::{CreateProviderRequest, ProviderService};
use tokenstream::telemetry::ProxyFailureCategory;
use tokenstream::telemetry::{Metrics, SubscriberName};
use tokio::sync::oneshot;

#[path = "../support/mod.rs"]
mod support;
use support::{bootstrap_account, require_postgres_url};

static POSTGRES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const MASTER_KEY: [u8; 32] = [0x5c; 32];
const UPSTREAM_KEY: &str = "sk-upstream-secret-value";
const ADMIN_NAME: &str = "admin";
const ADMIN_PASSWORD: &str = "correct horse battery staple";

fn short_bounds(max_connections: usize, auth_connections: usize) -> DatabaseBounds {
    DatabaseBounds {
        max_connections,
        auth_connections,
        acquire_timeout: Duration::from_millis(200),
        auth_timeout: Duration::from_millis(200),
        admin_timeout: Duration::from_millis(200),
        log_timeout: Duration::from_millis(200),
    }
}

async fn sqlite(path: &std::path::Path, bounds: DatabaseBounds) -> SqliteDatabase {
    let url = format!("sqlite://{}", path.display());
    let database = SqliteDatabase::connect_with_bounds(&url, bounds)
        .await
        .expect("connect to SQLite");
    database.migrate().await.expect("migrate SQLite");
    database
}

fn create_request(name: &str) -> CreateProviderRequest {
    CreateProviderRequest::new(
        name.to_owned(),
        ProtocolType::OpenAi,
        "https://api.openai.example/v1".to_owned(),
        SecretString::new(UPSTREAM_KEY),
        ProviderStatus::Enabled,
        vec![(
            "initial-model".into(),
            tokenstream::domain::CostRatio::BASELINE,
        )],
    )
}

#[tokio::test(flavor = "current_thread")]
async fn control_plane_hashing_cannot_consume_data_plane_slots() {
    let data = PasswordWork::new(1);
    let control = PasswordWork::new(1);
    let (started, ready) = oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let occupying = control.clone();
    let task = tokio::spawn(async move {
        occupying
            .run(move || {
                started.send(()).unwrap();
                blocked.recv().unwrap();
            })
            .await
    });
    ready.await.unwrap();
    assert!(
        control.run(|| ()).await.is_err(),
        "control plane budget is isolated"
    );
    assert_eq!(
        data.run(|| 7)
            .await
            .expect("data plane keeps its own slots"),
        7
    );
    release.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn hashing_pressure_skips_new_lookups_and_rechecks_pending_ones() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let database = sqlite(
        &directory.path().join("busy.db"),
        DatabaseBounds::for_tests(1),
    )
    .await;
    let service = ProviderService::new(database.clone(), AesGcmCipher::new(&MASTER_KEY), false);
    let created = service
        .create(create_request("primary"))
        .await
        .expect("create provider");
    let accounts = CredentialService::new(database.clone(), Argon2GatewaySecretVerifier::new());
    let account = bootstrap_account(&accounts).await;
    let issued = accounts
        .create_api_key(
            CreateApiKeyRequest::new(
                account.id(),
                "busy".to_owned(),
                vec![created.id()],
                Some(created.id()),
                None,
                ApiKeyStatus::Enabled,
            )
            .with_models(support::test_models(&database, &[created.id()]).await),
        )
        .await
        .expect("issue a credential");
    let work = PasswordWork::new(1);
    let connection = database.auth_pool().acquire().await.unwrap();
    let authenticator = GatewayAuthenticator::new(
        database,
        AesGcmCipher::new(&MASTER_KEY),
        Argon2GatewaySecretVerifier::new(),
    )
    .with_password_work(work.clone());

    let mut headers = hyper::HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        format!("Bearer {}", issued.credential().render())
            .parse()
            .expect("valid header"),
    );
    // Pause a lookup at the only database connection. It must leave the
    // compute slot available to other work until verification starts.
    let pending = authenticator.authenticate(&headers);
    tokio::pin!(pending);
    assert!(futures_util::poll!(&mut pending).is_pending());

    let (started, ready) = oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let occupying = work.clone();
    let task = tokio::spawn(async move {
        occupying
            .run(move || {
                started.send(()).unwrap();
                blocked.recv().unwrap();
            })
            .await
    });
    ready.await.unwrap();

    // New work must reject synchronously while the database is still held.
    assert_eq!(
        authenticator
            .authenticate(&headers)
            .now_or_never()
            .expect("a saturated request must not wait for a database connection")
            .unwrap_err(),
        GatewayAuthError::Busy
    );
    let mut malformed = hyper::HeaderMap::new();
    malformed.insert(AUTHORIZATION, "Bearer malformed".parse().unwrap());
    assert_eq!(
        authenticator.authenticate(&malformed).await.unwrap_err(),
        GatewayAuthError::MalformedCredential
    );

    drop(connection);
    assert_eq!(
        pending.await.expect_err("capacity changed during lookup"),
        GatewayAuthError::Busy
    );
    release.send(()).unwrap();
    task.await.unwrap().unwrap();
    authenticator.authenticate(&headers).await.unwrap();
}

#[tokio::test]
async fn administrator_sign_in_reports_resource_exhausted_without_internal_error() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let database = sqlite(
        &directory.path().join("admin-busy.db"),
        DatabaseBounds::for_tests(2),
    )
    .await;
    let salt = SaltString::encode_b64(b"admin-budget-salt").expect("valid salt");
    let hash = Argon2::default()
        .hash_password(ADMIN_PASSWORD.as_bytes(), &salt)
        .expect("hash password")
        .to_string();
    let metrics = Metrics::default();
    let work = PasswordWork::new(1);
    let api = AdminApi::new(
        database,
        AesGcmCipher::new(&MASTER_KEY),
        Argon2GatewaySecretVerifier::new(),
        false,
        hash,
    )
    .with_password_work(work.clone())
    .with_metrics(metrics.clone());
    api.ensure_bootstrap_account(ADMIN_NAME, ADMIN_PASSWORD)
        .await
        .expect("create the bootstrap account");

    let (started, ready) = oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let occupying = work;
    let task = tokio::spawn(async move {
        occupying
            .run(move || {
                started.send(()).unwrap();
                blocked.recv().unwrap();
            })
            .await
    });
    ready.await.unwrap();

    let request = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/session")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(
            serde_json::to_vec(&json!({ "name": ADMIN_NAME, "password": ADMIN_PASSWORD }))
                .expect("JSON"),
        )))
        .expect("request");
    let response = api.handle(request, Metrics::default()).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: Value = serde_json::from_slice(
        &response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes(),
    )
    .expect("JSON envelope");
    assert_eq!(body["error"]["code"], "resource_exhausted");
    assert_eq!(
        metrics.failure_count(ProxyFailureCategory::ResourceExhausted),
        1
    );
    assert!(
        !serde_json::to_string(&body)
            .expect("render")
            .contains(ADMIN_PASSWORD)
    );
    release.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn sqlite_reserved_auth_connections_survive_shared_pool_exhaustion() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let database = sqlite(&directory.path().join("reserved.db"), short_bounds(3, 1)).await;
    let held = (
        database.pool().acquire().await.expect("shared slot 1"),
        database.pool().acquire().await.expect("shared slot 2"),
    );
    let started = Instant::now();
    ApiKeyRepository::find_by_key_id(&database, &GatewayKeyId::new("absent").expect("key"))
        .await
        .expect("auth lookup uses reserved capacity");
    assert!(started.elapsed() < Duration::from_millis(500));
    let list =
        ProviderRepository::list(&database, ProviderListRequest::new(None, 10).expect("page"))
            .await;
    assert_eq!(
        list.expect_err("shared pool is exhausted"),
        RepositoryError::Timeout
    );
    drop(held);
    ProviderRepository::list(&database, ProviderListRequest::new(None, 10).expect("page"))
        .await
        .expect("shared pool recovers");
}

#[tokio::test]
async fn sqlite_write_lock_wait_fails_within_the_deadline_and_pool_recovers() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let database = sqlite(&directory.path().join("lock.db"), short_bounds(2, 2)).await;
    let mut held = database.pool().acquire().await.expect("hold a connection");
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *held)
        .await
        .expect("reserved lock");
    let started = Instant::now();
    let service = ProviderService::new(database.clone(), AesGcmCipher::new(&MASTER_KEY), false);
    let result = service.create(create_request("blocked")).await;
    assert_eq!(
        result.expect_err("write lock wait fails closed"),
        tokenstream::providers::ProviderServiceError::Busy
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    sqlx::query("ROLLBACK")
        .execute(&mut *held)
        .await
        .expect("release lock");
    drop(held);
    service
        .create(create_request("after-lock"))
        .await
        .expect("pool is usable after the timed-out write");
}

#[tokio::test]
async fn sqlite_log_batch_deadline_does_not_block_a_later_write() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let database = sqlite(&directory.path().join("log-timeout.db"), short_bounds(2, 2)).await;
    let service = ProviderService::new(database.clone(), AesGcmCipher::new(&MASTER_KEY), false);
    service
        .create(create_request("logged"))
        .await
        .expect("create provider");

    let mut held = database.pool().acquire().await.expect("hold a connection");
    sqlx::query("BEGIN EXCLUSIVE")
        .execute(&mut *held)
        .await
        .expect("exclusive lock");
    let metrics = Metrics::default();
    let (events, worker) = channel_with_metrics(
        std::sync::Arc::new(tokenstream::persistence::Database::Sqlite(database.clone())),
        4,
        1,
        Duration::from_millis(10),
        metrics.clone(),
    );
    let worker = tokio::spawn(worker.run());
    let started = Instant::now();
    assert_eq!(
        events.emit(LifecycleEvent::Admitted(Admitted {
            request_id: tokenstream::domain::RequestId::new("req-log-timeout").expect("id"),
            account_id: AccountId::try_from(1).expect("account"),
            api_key_id: ApiKeyId::try_from(1).expect("credential"),
            provider_id: tokenstream::domain::ProviderId::try_from(1).expect("provider"),
            protocol_type: ProtocolType::OpenAi,
            transport_type: tokenstream::domain::TransportType::Http,
            path: "/v1/responses".to_owned(),
            observed_at: chrono::Utc::now(),
        })),
        EmitResult::Enqueued
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while metrics.subscriber(SubscriberName::RequestLog).queue_depth != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("log worker gives up within the batch deadline");
    assert!(started.elapsed() < Duration::from_secs(3));
    sqlx::query("ROLLBACK")
        .execute(&mut *held)
        .await
        .expect("release lock");
    drop(held);
    drop(events);
    worker.await.expect("worker exits");
}

#[tokio::test]
async fn postgres_lock_wait_and_sleep_fail_within_deadlines() {
    let _guard = POSTGRES.lock().await;
    let url = require_postgres_url("database execution deadlines");
    let database = PostgresDatabase::connect_with_bounds(&url, short_bounds(2, 2))
        .await
        .expect("connect to PostgreSQL");
    database.migrate().await.expect("migrate PostgreSQL");

    let mut held = database.pool().acquire().await.expect("hold a connection");
    sqlx::query("BEGIN")
        .execute(&mut *held)
        .await
        .expect("begin");
    sqlx::query("LOCK TABLE ts_provider IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *held)
        .await
        .expect("lock table");
    let started = Instant::now();
    let result = ProviderRepository::find_by_id(
        &database,
        tokenstream::domain::ProviderId::try_from(1).expect("positive provider ID"),
    )
    .await;
    assert_eq!(
        result.expect_err("lock wait fails closed"),
        RepositoryError::Timeout
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    sqlx::query("ROLLBACK")
        .execute(&mut *held)
        .await
        .expect("release lock");
    drop(held);

    let started = Instant::now();
    let stalled = tokio::time::timeout(
        Duration::from_millis(200),
        sqlx::query("SELECT pg_sleep(5)").execute(database.pool()),
    )
    .await;
    assert!(
        stalled.is_err() || stalled.unwrap().is_err(),
        "execution stall is cancelled"
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    ApiKeyRepository::find_by_key_id(&database, &GatewayKeyId::new("absent").expect("key"))
        .await
        .expect("pool is usable after a cancelled stall");
}

#[tokio::test]
async fn postgres_reserved_auth_connections_survive_shared_pool_exhaustion() {
    let _guard = POSTGRES.lock().await;
    let url = require_postgres_url("reserved authentication database capacity");
    let database = PostgresDatabase::connect_with_bounds(&url, short_bounds(3, 1))
        .await
        .expect("connect to PostgreSQL");
    database.migrate().await.expect("migrate PostgreSQL");
    let held = (
        database.pool().acquire().await.expect("shared slot 1"),
        database.pool().acquire().await.expect("shared slot 2"),
    );
    ApiKeyRepository::find_by_key_id(&database, &GatewayKeyId::new("absent").expect("key"))
        .await
        .expect("auth lookup uses reserved capacity");
    assert_eq!(
        ProviderRepository::list(&database, ProviderListRequest::new(None, 10).expect("page"),)
            .await
            .expect_err("shared pool is exhausted"),
        RepositoryError::Timeout
    );
    drop(held);
}

#[tokio::test]
async fn cancelled_authentication_keeps_compute_until_hashing_finishes() {
    let work = PasswordWork::new(1);
    let (started, ready) = oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let occupying = work.clone();
    let task = tokio::spawn(async move {
        occupying
            .run(move || {
                started.send(()).unwrap();
                blocked.recv().unwrap();
            })
            .await
    });
    ready.await.unwrap();
    task.abort();
    let _ = task.await;
    assert!(
        work.run(|| ()).await.is_err(),
        "a cancelled caller does not free a running hash"
    );
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while work.run(|| ()).await.is_err() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("capacity returns after the hash finishes");
}

async fn seed_consistent_lookup(
    database: &tokenstream::persistence::Database,
) -> (GatewayKeyId, i64, i64, i64) {
    use tokenstream::domain::{AccountRole, AccountStatus, PasswordHash, SecretCiphertext};
    use tokenstream::persistence::{
        AccountRepository, NewAccount, NewApiKey, NewApiKeyModel, NewProvider, NewProviderModel,
        ProviderModelRepository,
    };
    let prefix = format!(
        "lookup-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let account = AccountRepository::create(
        database,
        NewAccount::new(
            prefix.clone(),
            PasswordHash::new("hash"),
            AccountRole::User,
            AccountStatus::Enabled,
            false,
            chrono::Utc::now(),
        ),
    )
    .await
    .unwrap();
    let mut providers = Vec::new();
    for suffix in ["left", "right"] {
        providers.push(
            ProviderRepository::create(
                database,
                NewProvider::new(
                    format!("{prefix}-{suffix}"),
                    ProtocolType::OpenAi,
                    url::Url::parse("https://lookup.example").unwrap(),
                    SecretCiphertext::new("ciphertext"),
                    ProviderStatus::Enabled,
                    chrono::Utc::now(),
                ),
            )
            .await
            .unwrap(),
        );
    }
    let mut targets = Vec::new();
    for provider in &providers {
        let model = database
            .create_provider_model(NewProviderModel::new(
                provider.id(),
                provider.name().to_owned(),
                tokenstream::domain::CostRatio::BASELINE,
                chrono::Utc::now(),
            ))
            .await
            .unwrap();
        targets.push((provider.id(), model.id()));
    }
    let key_id = GatewayKeyId::new(prefix).unwrap();
    let credential = ApiKeyRepository::create(
        database,
        NewApiKey::new(
            account.id(),
            providers[0].name().to_owned(),
            key_id.clone(),
            PasswordHash::new("hash"),
            ApiKeyStatus::Enabled,
            None,
            None,
            vec![providers[0].id(), providers[1].id()],
            chrono::Utc::now(),
        )
        .with_models(vec![NewApiKeyModel::new(
            "coding".to_owned(),
            true,
            targets,
        )]),
    )
    .await
    .unwrap();
    (
        key_id,
        credential.api_key().id().get(),
        providers[0].id().get(),
        providers[1].id().get(),
    )
}

async fn assert_consistent_lookup(
    database: &tokenstream::persistence::Database,
    key: &GatewayKeyId,
) {
    use tokenstream::persistence::GatewayLookupRepository;
    let value = database
        .gateway_configuration(key, None)
        .await
        .unwrap()
        .unwrap();
    let provider = value.provider.unwrap();
    assert_eq!(value.credential.api_key().name(), provider.name());
    assert_eq!(
        value.models.lookup("coding"),
        tokenstream::domain::ModelLookup::Upstream(provider.name())
    );
    assert_eq!(
        value.account.unwrap().id(),
        value.credential.api_key().account_id()
    );
}

async fn exercise_consistent_lookup(database: tokenstream::persistence::Database) {
    let (key, credential, left, right) = seed_consistent_lookup(&database).await;
    let writing = database.clone();
    let writer = tokio::spawn(async move {
        for index in 0..80 {
            let provider = if index % 2 == 0 { right } else { left };
            macro_rules! change {
                ($pool:expr) => {{
                    let mut transaction = $pool.begin().await.unwrap();
                    sqlx::query(&format!("UPDATE ts_api_key SET name = (SELECT name FROM ts_provider WHERE id = {provider}) WHERE id = {credential}")).execute(&mut *transaction).await.unwrap();
                    tokio::task::yield_now().await;
                    sqlx::query(&format!("DELETE FROM ts_api_key_provider WHERE api_key_id = {credential}")).execute(&mut *transaction).await.unwrap();
                    sqlx::query(&format!("INSERT INTO ts_api_key_provider (api_key_id, provider_id, order_seq) VALUES ({credential}, {provider}, 0)")).execute(&mut *transaction).await.unwrap();
                    transaction.commit().await.unwrap();
                }};
            }
            match &writing {
                tokenstream::persistence::Database::Sqlite(db) => change!(db.pool()),
                tokenstream::persistence::Database::Postgres(db) => change!(db.pool()),
            }
        }
    });
    for _ in 0..100 {
        assert_consistent_lookup(&database, &key).await;
    }
    writer.await.unwrap();
    assert_consistent_lookup(&database, &key).await;
}

#[tokio::test]
async fn sqlite_complete_lookup_uses_reserved_capacity_and_one_consistent_view() {
    use tokenstream::persistence::Database;
    let directory = tempfile::tempdir().unwrap();
    let sqlite = sqlite(
        &directory.path().join("complete-reservation.db"),
        DatabaseBounds {
            max_connections: 3,
            auth_connections: 1,
            ..DatabaseBounds::for_tests(3)
        },
    )
    .await;
    let database = Database::Sqlite(sqlite.clone());
    let (key, _, _, _) = seed_consistent_lookup(&database).await;
    let held = (
        sqlite.pool().acquire().await.unwrap(),
        sqlite.pool().acquire().await.unwrap(),
    );
    tokio::time::timeout(
        Duration::from_secs(1),
        assert_consistent_lookup(&database, &key),
    )
    .await
    .unwrap();
    drop(held);
    exercise_consistent_lookup(database).await;
}

#[tokio::test]
async fn postgres_complete_lookup_uses_reserved_capacity_and_one_consistent_view() {
    use tokenstream::persistence::Database;
    let _guard = POSTGRES.lock().await;
    let pg = PostgresDatabase::connect_with_bounds(
        &require_postgres_url("complete configuration lookup"),
        DatabaseBounds {
            max_connections: 3,
            auth_connections: 1,
            ..DatabaseBounds::for_tests(3)
        },
    )
    .await
    .unwrap();
    pg.migrate().await.unwrap();
    let database = Database::Postgres(pg.clone());
    let (key, _, _, _) = seed_consistent_lookup(&database).await;
    let held = (
        pg.pool().acquire().await.unwrap(),
        pg.pool().acquire().await.unwrap(),
    );
    tokio::time::timeout(
        Duration::from_secs(1),
        assert_consistent_lookup(&database, &key),
    )
    .await
    .unwrap();
    drop(held);
    exercise_consistent_lookup(database).await;
}
