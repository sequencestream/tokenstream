//! Provider model allowlists and the global cost baseline.
//!
//! A provider serves only the models configured here, each with a cost ratio
//! against one baseline model. This is control-plane state: the data plane
//! reads a frozen projection through persistence and does not depend on this
//! module.

use std::error::Error;
use std::fmt;

use chrono::Utc;

use crate::domain::{CostRatio, ProviderId, ProviderModel, ProviderModelId};
use crate::persistence::{
    NewProviderModel, ProviderModelRepository, ProviderModelUpdate, ProviderRepository,
    RepositoryError,
};

pub const MAX_UPSTREAM_MODEL_NAME_LEN: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderModelServiceError {
    /// The upstream model name is empty, too long, or contains control characters.
    InvalidUpstreamModel,
    ProviderNotFound,
    NotFound,
    /// The provider already allows a model with this upstream name.
    Conflict,
    /// The provider already allows the maximum number of models.
    Limit,
    /// The baseline model cannot be deleted, and its ratio is fixed at one.
    Baseline,
    /// A credential custom model targets this model.
    InUse,
    /// Rescaling to the requested baseline would move a ratio out of range.
    RatioOutOfRange,
    LastModel,
    NoFieldsToUpdate,
    Busy,
    Storage,
}

impl fmt::Display for ProviderModelServiceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidUpstreamModel => "upstream model name is invalid",
            Self::ProviderNotFound => "provider was not found",
            Self::NotFound => "provider model was not found",
            Self::Conflict => "the provider already allows this model",
            Self::Limit => "the provider has reached its model limit",
            Self::Baseline => "the baseline model cannot be deleted or re-rated",
            Self::InUse => "provider model is targeted by a credential custom model",
            Self::LastModel => "a provider requires at least one model",
            Self::RatioOutOfRange => "rescaling would move a cost ratio out of range",
            Self::NoFieldsToUpdate => "the edit named no writable field",
            Self::Busy => "provider model service has no spare capacity",
            Self::Storage => "provider model could not be persisted",
        };
        formatter.write_str(message)
    }
}

impl Error for ProviderModelServiceError {}

#[derive(Clone)]
pub struct ProviderModelService<R> {
    repository: R,
}

impl<R> ProviderModelService<R>
where
    R: ProviderModelRepository + ProviderRepository,
{
    pub fn new(repository: R) -> Self {
        Self { repository }
    }

    pub async fn list(
        &self,
        provider_id: ProviderId,
    ) -> Result<Vec<ProviderModel>, ProviderModelServiceError> {
        self.require_provider(provider_id).await?;
        self.repository
            .list_provider_models(provider_id)
            .await
            .map_err(map_repository_error)
    }

    pub async fn create(
        &self,
        provider_id: ProviderId,
        upstream_model: &str,
        cost_ratio: CostRatio,
    ) -> Result<ProviderModel, ProviderModelServiceError> {
        let upstream_model = validate_model_name(upstream_model, MAX_UPSTREAM_MODEL_NAME_LEN)
            .ok_or(ProviderModelServiceError::InvalidUpstreamModel)?;
        self.repository
            .create_provider_model(NewProviderModel::new(
                provider_id,
                upstream_model,
                cost_ratio,
                Utc::now(),
            ))
            .await
            .map_err(|error| match error {
                RepositoryError::NotFound => ProviderModelServiceError::ProviderNotFound,
                other => map_repository_error(other),
            })
    }

    pub async fn update(
        &self,
        provider_id: ProviderId,
        id: ProviderModelId,
        upstream_model: Option<&str>,
        cost_ratio: Option<CostRatio>,
    ) -> Result<ProviderModel, ProviderModelServiceError> {
        self.require_model_of(provider_id, id).await?;
        let mut update = ProviderModelUpdate::new(Utc::now());
        if let Some(upstream_model) = upstream_model {
            update = update.with_upstream_model(
                validate_model_name(upstream_model, MAX_UPSTREAM_MODEL_NAME_LEN)
                    .ok_or(ProviderModelServiceError::InvalidUpstreamModel)?,
            );
        }
        if let Some(cost_ratio) = cost_ratio {
            update = update.with_cost_ratio(cost_ratio);
        }
        self.repository
            .update_provider_model(id, update)
            .await
            .map_err(map_repository_error)
    }

    pub async fn delete(
        &self,
        provider_id: ProviderId,
        id: ProviderModelId,
    ) -> Result<(), ProviderModelServiceError> {
        self.require_model_of(provider_id, id).await?;
        self.repository
            .delete_provider_model(id)
            .await
            .map_err(map_repository_error)
    }

    pub async fn baseline(&self) -> Result<Option<ProviderModel>, ProviderModelServiceError> {
        self.repository
            .baseline_model()
            .await
            .map_err(map_repository_error)
    }

    /// Makes `id` the baseline and rescales every stored ratio against it.
    pub async fn set_baseline(
        &self,
        id: ProviderModelId,
    ) -> Result<ProviderModel, ProviderModelServiceError> {
        self.repository
            .set_baseline_model(id, Utc::now())
            .await
            .map_err(map_repository_error)
    }

    async fn require_provider(
        &self,
        provider_id: ProviderId,
    ) -> Result<(), ProviderModelServiceError> {
        ProviderRepository::find_by_id(&self.repository, provider_id)
            .await
            .map_err(map_repository_error)?
            .map(|_| ())
            .ok_or(ProviderModelServiceError::ProviderNotFound)
    }

    /// Refuses a model addressed under a provider that does not own it.
    async fn require_model_of(
        &self,
        provider_id: ProviderId,
        id: ProviderModelId,
    ) -> Result<(), ProviderModelServiceError> {
        let found = self
            .repository
            .find_provider_models(&[id])
            .await
            .map_err(map_repository_error)?;
        if found.iter().any(|model| model.provider_id() == provider_id) {
            Ok(())
        } else {
            Err(ProviderModelServiceError::NotFound)
        }
    }
}

/// Trims a model name and accepts it when non-empty, bounded, and printable.
pub fn validate_model_name(raw: &str, max_len: usize) -> Option<String> {
    let value = raw.trim();
    (!value.is_empty() && value.len() <= max_len && !value.chars().any(char::is_control))
        .then(|| value.to_owned())
}

fn map_repository_error(error: RepositoryError) -> ProviderModelServiceError {
    match error {
        RepositoryError::Conflict => ProviderModelServiceError::Conflict,
        RepositoryError::LastModel => ProviderModelServiceError::LastModel,
        RepositoryError::Limit => ProviderModelServiceError::Limit,
        RepositoryError::NotFound => ProviderModelServiceError::NotFound,
        RepositoryError::Baseline => ProviderModelServiceError::Baseline,
        RepositoryError::InUse => ProviderModelServiceError::InUse,
        RepositoryError::RatioOutOfRange => ProviderModelServiceError::RatioOutOfRange,
        RepositoryError::NoFieldsToUpdate => ProviderModelServiceError::NoFieldsToUpdate,
        RepositoryError::Timeout => ProviderModelServiceError::Busy,
        _ => ProviderModelServiceError::Storage,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_names_are_trimmed_and_bounded_in_bytes() {
        assert_eq!(
            validate_model_name("  gpt-5  ", MAX_UPSTREAM_MODEL_NAME_LEN).as_deref(),
            Some("gpt-5")
        );
        assert_eq!(validate_model_name("\n", MAX_UPSTREAM_MODEL_NAME_LEN), None);
        assert_eq!(
            validate_model_name("a\u{7}b", MAX_UPSTREAM_MODEL_NAME_LEN),
            None
        );
        assert_eq!(
            validate_model_name(
                &"x".repeat(MAX_UPSTREAM_MODEL_NAME_LEN + 1),
                MAX_UPSTREAM_MODEL_NAME_LEN
            ),
            None
        );
    }
}
