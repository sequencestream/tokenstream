//! Provider model allowlists, the cost baseline, and credential custom models,
//! verified against both storage engines.
//!
//! Integrity between these tables is enforced by the repository rather than by
//! foreign keys, so every refusal here is one the repository itself must make.

use std::path::Path;

use chrono::Utc;
use tokenstream::domain::{
    AccountRole, AccountStatus, ApiKeyStatus, CostRatio, ModelLookup, PasswordHash, ProtocolType,
    ProviderId, ProviderModelId, ProviderStatus, SecretCiphertext,
};
use tokenstream::persistence::postgres::PostgresDatabase;
use tokenstream::persistence::sqlite::SqliteDatabase;
use tokenstream::persistence::{
    AccountRepository, ApiKeyRepository, ApiKeyUpdate, GatewayLookupRepository, NewAccount,
    NewApiKey, NewApiKeyModel, NewProvider, NewProviderModel, ProviderModelRepository,
    ProviderModelUpdate, ProviderRepository, RepositoryError,
};
use url::Url;

#[path = "../support/mod.rs"]
mod support;
use support::{key_id, require_postgres_url, unique_value};

async fn sqlite(path: &Path) -> SqliteDatabase {
    let database = SqliteDatabase::connect(&format!("sqlite://{}", path.display()), 2)
        .await
        .expect("connect SQLite");
    database.migrate().await.expect("migrate SQLite");
    database
}

fn ratio(text: &str) -> CostRatio {
    CostRatio::parse(text).expect("valid cost ratio")
}

async fn provider<R: ProviderRepository>(repository: &R, prefix: &str, name: &str) -> ProviderId {
    ProviderRepository::create(
        repository,
        NewProvider::new(
            format!("{prefix}-{name}"),
            ProtocolType::OpenAi,
            Url::parse("https://example.com").expect("URL"),
            SecretCiphertext::new("ciphertext"),
            ProviderStatus::Enabled,
            Utc::now(),
        ),
    )
    .await
    .expect("create provider")
    .id()
}

async fn model<R: ProviderModelRepository>(
    repository: &R,
    provider: ProviderId,
    upstream: &str,
    cost_ratio: &str,
) -> ProviderModelId {
    repository
        .create_provider_model(NewProviderModel::new(
            provider,
            upstream.to_owned(),
            ratio(cost_ratio),
            Utc::now(),
        ))
        .await
        .expect("allow the provider model")
        .id()
}

async fn cost_of<R: ProviderModelRepository>(repository: &R, id: ProviderModelId) -> CostRatio {
    repository
        .find_provider_models(&[id])
        .await
        .expect("find the provider model")[0]
        .cost_ratio()
}

async fn verify_allowlist_and_baseline<R>(repository: &R, prefix: &str)
where
    R: ProviderRepository + ProviderModelRepository,
{
    let first = provider(repository, prefix, "first").await;
    let second = provider(repository, prefix, "second").await;
    let cheap = model(repository, first, "cheap", "2").await;
    let reference = model(repository, first, "reference", "4").await;
    let other = model(repository, second, "other", "1").await;

    let listed = repository
        .list_provider_models(first)
        .await
        .expect("list the allowlist");
    assert_eq!(
        listed
            .iter()
            .map(|model| model.upstream_model())
            .collect::<Vec<_>>(),
        ["cheap", "reference"]
    );
    assert_eq!(
        repository
            .create_provider_model(NewProviderModel::new(
                first,
                "cheap".to_owned(),
                CostRatio::BASELINE,
                Utc::now(),
            ))
            .await
            .expect_err("duplicate upstream model"),
        RepositoryError::Conflict
    );
    assert_eq!(
        repository
            .create_provider_model(NewProviderModel::new(
                ProviderId::try_from(i64::MAX).expect("positive"),
                "orphan".to_owned(),
                CostRatio::BASELINE,
                Utc::now(),
            ))
            .await
            .expect_err("a model needs an existing provider"),
        RepositoryError::NotFound
    );

    // Making `reference` the baseline re-expresses every ratio against it.
    let baseline = repository
        .set_baseline_model(reference, Utc::now())
        .await
        .expect("set the baseline");
    assert!(baseline.is_baseline());
    assert_eq!(baseline.cost_ratio(), CostRatio::BASELINE);
    assert_eq!(cost_of(repository, cheap).await, ratio("0.5"));
    assert_eq!(cost_of(repository, other).await, ratio("0.25"));
    assert_eq!(
        repository
            .baseline_model()
            .await
            .expect("read the baseline")
            .map(|model| model.id()),
        Some(reference)
    );

    assert_eq!(
        repository
            .update_provider_model(
                reference,
                ProviderModelUpdate::new(Utc::now()).with_cost_ratio(ratio("3")),
            )
            .await
            .expect_err("the baseline ratio is fixed"),
        RepositoryError::Baseline
    );
    assert_eq!(
        repository
            .delete_provider_model(reference)
            .await
            .expect_err("the baseline cannot be deleted"),
        RepositoryError::Baseline
    );
    assert_eq!(
        ProviderRepository::delete(repository, first)
            .await
            .expect_err("the baseline's provider cannot be deleted"),
        RepositoryError::ProviderInUse
    );

    // Moving the baseline back restores the original scale, so a shared
    // database ends each run with every other ratio where it started.
    repository
        .set_baseline_model(other, Utc::now())
        .await
        .expect("move the baseline");
    assert_eq!(cost_of(repository, cheap).await, ratio("2"));
    assert_eq!(cost_of(repository, reference).await, ratio("4"));
    assert_eq!(cost_of(repository, other).await, CostRatio::BASELINE);

    // A rescale that would push any ratio out of range moves nothing.
    let tiny = model(repository, second, "tiny", "0.000001").await;
    let huge = model(repository, second, "huge", "1000000").await;
    assert_eq!(
        repository
            .set_baseline_model(tiny, Utc::now())
            .await
            .expect_err("rescaling would overflow"),
        RepositoryError::RatioOutOfRange
    );
    assert_eq!(cost_of(repository, huge).await, ratio("1000000"));
    assert_eq!(
        repository
            .baseline_model()
            .await
            .expect("read the baseline")
            .map(|model| model.id()),
        Some(other)
    );

    let renamed = repository
        .update_provider_model(
            cheap,
            ProviderModelUpdate::new(Utc::now())
                .with_upstream_model("cheaper".to_owned())
                .with_cost_ratio(ratio("1.25")),
        )
        .await
        .expect("edit a model");
    assert_eq!(renamed.upstream_model(), "cheaper");
    assert_eq!(renamed.cost_ratio(), ratio("1.25"));
    repository
        .delete_provider_model(huge)
        .await
        .expect("delete an unreferenced model");
    repository
        .delete_provider_model(tiny)
        .await
        .expect("delete an unreferenced model");
}

async fn verify_custom_models<R>(repository: &R, prefix: &str)
where
    R: AccountRepository
        + ProviderRepository
        + ProviderModelRepository
        + ApiKeyRepository
        + GatewayLookupRepository,
{
    let account = AccountRepository::create(
        repository,
        NewAccount::new(
            format!("{prefix}-account"),
            PasswordHash::new("owner-hash"),
            AccountRole::User,
            AccountStatus::Enabled,
            false,
            Utc::now(),
        ),
    )
    .await
    .expect("create account");
    let first = provider(repository, prefix, "models-first").await;
    let second = provider(repository, prefix, "models-second").await;
    let codex = model(repository, first, "gpt-5.2-codex", "1").await;
    let sonnet = model(repository, second, "claude-sonnet", "1").await;
    let opus = model(repository, second, "claude-opus", "1").await;

    let key = key_id("custom-models");
    let created = ApiKeyRepository::create(
        repository,
        NewApiKey::new(
            account.id(),
            unique_value("custom-models"),
            key.clone(),
            PasswordHash::new("hash"),
            ApiKeyStatus::Enabled,
            Some(first),
            None,
            vec![first, second],
            Utc::now(),
        )
        .with_models(vec![
            NewApiKeyModel::new(
                "coding".to_owned(),
                true,
                vec![(first, codex), (second, sonnet)],
            ),
            NewApiKeyModel::new("writing".to_owned(), false, vec![(second, opus)]),
        ]),
    )
    .await
    .expect("create a credential with custom models");
    let models = created.models();
    assert_eq!(models.len(), 2);
    assert_eq!(models[0].name(), "coding");
    assert!(models[0].is_default());
    assert_eq!(models[0].targets()[1].upstream_model(), "claude-sonnet");
    assert_eq!(models[1].targets()[0].provider_model_id(), opus);

    let configuration = repository
        .gateway_configuration(&key, None)
        .await
        .expect("read the gateway configuration")
        .expect("the credential exists");
    let owner = configuration
        .account
        .as_ref()
        .expect("the credential owner");
    assert_eq!(owner.id(), account.id());
    assert_eq!(owner.name(), account.name());
    assert_eq!(owner.role(), account.role());
    assert_eq!(owner.status(), account.status());
    assert_eq!(owner.password_hash(), account.password_hash());
    let stored_key = configuration.credential.api_key();
    assert_eq!(stored_key.id(), created.api_key().id());
    assert_eq!(stored_key.name(), created.api_key().name());
    assert_eq!(stored_key.secret_hash(), created.api_key().secret_hash());
    assert_eq!(configuration.credential.bindings(), created.bindings());
    assert_eq!(
        configuration.models.lookup("coding"),
        ModelLookup::Upstream("gpt-5.2-codex")
    );
    assert_eq!(
        configuration.models.lookup("writing"),
        ModelLookup::Unavailable
    );
    assert_eq!(
        configuration.models.lookup("gpt-5.2-codex"),
        ModelLookup::NotAllowed
    );
    assert_eq!(
        configuration.models.default_model(),
        ModelLookup::Upstream("gpt-5.2-codex")
    );
    let selected = second.get().to_string();
    let configuration = repository
        .gateway_configuration(&key, Some(&selected))
        .await
        .expect("read the gateway configuration")
        .expect("the credential exists");
    assert_eq!(
        configuration.models.lookup("writing"),
        ModelLookup::Upstream("claude-opus")
    );

    assert_eq!(
        repository
            .delete_provider_model(opus)
            .await
            .expect_err("a targeted model cannot be deleted"),
        RepositoryError::InUse
    );
    assert_eq!(
        ProviderRepository::delete(repository, second)
            .await
            .expect_err("a bound provider cannot be deleted"),
        RepositoryError::ProviderInUse
    );
    let id = created.api_key().id();
    assert_eq!(
        ApiKeyRepository::update(
            repository,
            id,
            ApiKeyUpdate::new().with_provider_ids(vec![first]),
        )
        .await
        .expect_err("unbinding a targeted provider"),
        RepositoryError::ModelTargetUnbound
    );
    assert_eq!(
        ApiKeyRepository::update(
            repository,
            id,
            ApiKeyUpdate::new().with_models(vec![NewApiKeyModel::new(
                "coding".to_owned(),
                true,
                vec![(first, sonnet)],
            )]),
        )
        .await
        .expect_err("a target must be a model of its own provider"),
        RepositoryError::NotFound
    );

    // Replacing the provider set and the models together is one edit.
    let updated = ApiKeyRepository::update(
        repository,
        id,
        ApiKeyUpdate::new()
            .with_provider_ids(vec![first])
            .with_models(vec![NewApiKeyModel::new(
                "solo".to_owned(),
                true,
                vec![(first, codex)],
            )]),
    )
    .await
    .expect("replace providers and models");
    assert_eq!(updated.models().len(), 1);
    assert_eq!(updated.models()[0].name(), "solo");
    repository
        .delete_provider_model(opus)
        .await
        .expect("an untargeted model can be deleted");
    ProviderRepository::delete(repository, second)
        .await
        .expect("an unbound, untargeted provider can be deleted");
}

#[tokio::test]
async fn sqlite_provider_model_repository_contract() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let database = sqlite(&directory.path().join("models.db")).await;
    verify_allowlist_and_baseline(&database, &unique_value("sqlite-models")).await;
    verify_custom_models(&database, &unique_value("sqlite-custom")).await;
}

#[tokio::test]
async fn postgres_provider_model_repository_contract() {
    let url = require_postgres_url("the PostgreSQL provider model repository");
    let database = PostgresDatabase::connect(&url, 2)
        .await
        .expect("connect PostgreSQL");
    database.migrate().await.expect("migrate PostgreSQL");
    verify_allowlist_and_baseline(&database, &unique_value("postgres-models")).await;
    verify_custom_models(&database, &unique_value("postgres-custom")).await;
}
