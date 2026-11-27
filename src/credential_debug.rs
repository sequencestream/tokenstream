//! One simulated admission check for a credential.
//!
//! The check answers the question an operator asks from the credential list:
//! if a bound provider were normal, unreachable, or failing its network, what
//! would the next request do? The answer uses the same gates as data-plane
//! authentication. A simulated condition is an input to this call only. It is
//! not stored, it does not contact an upstream, and it never moves the check
//! onto a different provider.

use serde::Deserialize;
use serde::Serialize;

use crate::domain::{ProviderHealthState, ProviderId, ProviderStatus};
use crate::proxy::error::GatewayError;

/// How a bound provider should be treated for this check alone.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimulatedCondition {
    /// Use the provider's stored status and health.
    Normal,
    /// One connect would fail. There is no retry.
    NetworkError,
    /// The provider is treated as unreachable, so new work is refused first.
    Unreachable,
}

/// A bound provider reduced to the facts admission reads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DebugProvider {
    pub id: ProviderId,
    pub status: ProviderStatus,
    pub health: ProviderHealthState,
}

/// The stored credential, account, and providers a check reads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DebugSubject {
    pub credential_enabled: bool,
    pub expired: bool,
    pub account_present: bool,
    pub account_enabled: bool,
    pub default_provider_id: Option<ProviderId>,
    /// Allowed providers in preference order.
    pub bindings: Vec<ProviderId>,
    pub providers: Vec<DebugProvider>,
}

/// The operator's selection and temporary conditions for one check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DebugQuery {
    /// The provider a request header would name. Absent uses the default, then
    /// the first binding.
    pub explicit_provider_id: Option<ProviderId>,
    pub conditions: Vec<(ProviderId, SimulatedCondition)>,
}

/// Whether the next request would be admitted or refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DebugAdmission {
    Admit,
    Refuse,
}

/// The policy that produced the decision.
///
/// These names are the contract the administration page displays. They describe
/// a refusal or a single attempt, never a move to another provider.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DebugStrategy {
    /// The request would be forwarded to the selected provider only.
    Forward,
    /// New work is refused before any upstream is contacted.
    RefuseNewWork,
    /// The one connect attempt would fail, and it would not be repeated.
    FailClosedTransport,
    /// The selected provider is disabled and stays the selected provider.
    RefuseDisabled,
    /// The credential or its account cannot start new work.
    RefuseCredential,
    /// The request did not resolve to an allowed provider.
    RefuseSelection,
}

/// The admission answer for one check.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DebugDecision {
    pub selected_provider_id: Option<i64>,
    pub decision: DebugAdmission,
    pub code: Option<&'static str>,
    pub strategy: DebugStrategy,
    pub http_status: Option<u16>,
    pub rerouted: bool,
    pub contacted_upstream: bool,
    pub would_contact_upstream: bool,
    pub attempted_provider_ids: Vec<i64>,
    /// Simulated conditions are never written.
    pub persisted: bool,
}

/// Decides how the next request for `subject` would be admitted under `query`.
pub fn evaluate(subject: &DebugSubject, query: &DebugQuery) -> DebugDecision {
    let selected = select_provider(subject, query.explicit_provider_id);
    if !subject.credential_enabled {
        return refuse(
            selected,
            DebugStrategy::RefuseCredential,
            GatewayError::InvalidGatewayCredential,
        );
    }
    if subject.expired {
        return refuse(
            selected,
            DebugStrategy::RefuseCredential,
            GatewayError::KeyExpired,
        );
    }
    if !subject.account_present {
        return refuse(
            selected,
            DebugStrategy::RefuseCredential,
            GatewayError::InvalidGatewayCredential,
        );
    }
    if !subject.account_enabled {
        return refuse(
            selected,
            DebugStrategy::RefuseCredential,
            GatewayError::AccountDisabled,
        );
    }

    let Some(provider) =
        selected.and_then(|id| subject.providers.iter().find(|item| item.id == id))
    else {
        let error = if subject.bindings.is_empty() && query.explicit_provider_id.is_none() {
            GatewayError::NoProviderSelected
        } else {
            GatewayError::InvalidGatewayCredential
        };
        return refuse(None, DebugStrategy::RefuseSelection, error);
    };

    if provider.status == ProviderStatus::Disabled {
        return refuse(
            selected,
            DebugStrategy::RefuseDisabled,
            GatewayError::ProviderDisabled,
        );
    }

    let condition = condition_for(query, provider.id);
    // Health is decided before a connect. A simulated network error cannot
    // override an isolation or maintenance window, and an unreachable mark
    // refuses new work the same way isolation does.
    if provider.health.refuses_new_requests() || condition == SimulatedCondition::Unreachable {
        return refuse(
            selected,
            DebugStrategy::RefuseNewWork,
            GatewayError::ProviderUnhealthy,
        );
    }
    if condition == SimulatedCondition::NetworkError {
        return attempt(
            selected,
            DebugStrategy::FailClosedTransport,
            Some(GatewayError::UpstreamConnectFailed),
        );
    }
    attempt(selected, DebugStrategy::Forward, None)
}

/// An explicit id must be one of the bindings. Otherwise the default is used,
/// and only when there is no default does the first binding apply.
fn select_provider(subject: &DebugSubject, explicit: Option<ProviderId>) -> Option<ProviderId> {
    match explicit {
        Some(id) if subject.bindings.contains(&id) => Some(id),
        Some(_) => None,
        None => subject
            .default_provider_id
            .or_else(|| subject.bindings.first().copied()),
    }
}

fn condition_for(query: &DebugQuery, id: ProviderId) -> SimulatedCondition {
    query
        .conditions
        .iter()
        .find(|(provider_id, _)| *provider_id == id)
        .map(|(_, condition)| *condition)
        .unwrap_or(SimulatedCondition::Normal)
}

fn refuse(
    selected: Option<ProviderId>,
    strategy: DebugStrategy,
    error: GatewayError,
) -> DebugDecision {
    DebugDecision {
        selected_provider_id: selected.map(ProviderId::get),
        decision: DebugAdmission::Refuse,
        code: Some(error.code()),
        strategy,
        http_status: Some(error.status().as_u16()),
        rerouted: false,
        contacted_upstream: false,
        would_contact_upstream: false,
        attempted_provider_ids: Vec::new(),
        persisted: false,
    }
}

fn attempt(
    selected: Option<ProviderId>,
    strategy: DebugStrategy,
    error: Option<GatewayError>,
) -> DebugDecision {
    let id = selected.map(ProviderId::get);
    DebugDecision {
        selected_provider_id: id,
        decision: if error.is_some() {
            DebugAdmission::Refuse
        } else {
            DebugAdmission::Admit
        },
        code: error.map(GatewayError::code),
        strategy,
        http_status: error.map(|error| error.status().as_u16()),
        rerouted: false,
        contacted_upstream: false,
        would_contact_upstream: true,
        attempted_provider_ids: id.into_iter().collect(),
        persisted: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(value: i64) -> ProviderId {
        ProviderId::try_from(value).expect("positive id")
    }

    fn provider(value: i64, status: ProviderStatus, health: ProviderHealthState) -> DebugProvider {
        DebugProvider {
            id: id(value),
            status,
            health,
        }
    }

    fn subject() -> DebugSubject {
        DebugSubject {
            credential_enabled: true,
            expired: false,
            account_present: true,
            account_enabled: true,
            default_provider_id: Some(id(1)),
            bindings: vec![id(1), id(2)],
            providers: vec![
                provider(1, ProviderStatus::Enabled, ProviderHealthState::Healthy),
                provider(2, ProviderStatus::Enabled, ProviderHealthState::Healthy),
            ],
        }
    }

    fn query(explicit: Option<i64>, conditions: &[(i64, SimulatedCondition)]) -> DebugQuery {
        DebugQuery {
            explicit_provider_id: explicit.map(id),
            conditions: conditions
                .iter()
                .map(|(provider_id, condition)| (id(*provider_id), *condition))
                .collect(),
        }
    }

    #[test]
    fn a_normal_provider_is_forwarded_and_the_other_binding_is_not_used() {
        let decision = evaluate(
            &subject(),
            &query(
                None,
                &[
                    (1, SimulatedCondition::Normal),
                    (2, SimulatedCondition::Unreachable),
                ],
            ),
        );
        assert_eq!(decision.decision, DebugAdmission::Admit);
        assert_eq!(decision.strategy, DebugStrategy::Forward);
        assert_eq!(decision.selected_provider_id, Some(1));
        assert_eq!(decision.attempted_provider_ids, vec![1]);
        assert!(decision.code.is_none());
        assert!(decision.http_status.is_none());
        assert!(decision.would_contact_upstream);
        assert!(!decision.contacted_upstream);
        assert!(!decision.rerouted);
        assert!(!decision.persisted);
    }

    #[test]
    fn a_network_error_fails_one_attempt_and_does_not_move_to_the_next_provider() {
        let healthy = evaluate(&subject(), &query(None, &[(1, SimulatedCondition::Normal)]));
        let failed = evaluate(
            &subject(),
            &query(
                None,
                &[
                    (1, SimulatedCondition::NetworkError),
                    (2, SimulatedCondition::Normal),
                ],
            ),
        );
        assert_eq!(healthy.strategy, DebugStrategy::Forward);
        assert_eq!(failed.strategy, DebugStrategy::FailClosedTransport);
        assert_eq!(failed.decision, DebugAdmission::Refuse);
        assert_eq!(failed.code, Some("upstream_connect_failed"));
        assert_eq!(failed.http_status, Some(502));
        assert_eq!(failed.selected_provider_id, Some(1));
        assert_eq!(failed.attempted_provider_ids, vec![1]);
        assert!(failed.would_contact_upstream);
        assert!(!failed.contacted_upstream);
        assert!(!failed.rerouted);
    }

    #[test]
    fn unreachable_refuses_new_work_before_contact() {
        let decision = evaluate(
            &subject(),
            &query(None, &[(1, SimulatedCondition::Unreachable)]),
        );
        assert_eq!(decision.strategy, DebugStrategy::RefuseNewWork);
        assert_eq!(decision.code, Some("provider_unhealthy"));
        assert_eq!(decision.http_status, Some(503));
        assert_eq!(decision.selected_provider_id, Some(1));
        assert!(decision.attempted_provider_ids.is_empty());
        assert!(!decision.would_contact_upstream);
        assert!(!decision.rerouted);
    }

    #[test]
    fn an_explicit_provider_is_the_only_one_the_condition_applies_to() {
        let decision = evaluate(
            &subject(),
            &query(
                Some(2),
                &[
                    (1, SimulatedCondition::Unreachable),
                    (2, SimulatedCondition::Normal),
                ],
            ),
        );
        assert_eq!(decision.strategy, DebugStrategy::Forward);
        assert_eq!(decision.selected_provider_id, Some(2));
        assert_eq!(decision.attempted_provider_ids, vec![2]);
    }

    #[test]
    fn stored_isolation_refuses_even_when_the_mark_says_normal_or_network_error() {
        let mut stored = subject();
        stored.providers[0].health = ProviderHealthState::Isolated;
        for condition in [SimulatedCondition::Normal, SimulatedCondition::NetworkError] {
            let decision = evaluate(&stored, &query(None, &[(1, condition)]));
            assert_eq!(decision.strategy, DebugStrategy::RefuseNewWork);
            assert_eq!(decision.code, Some("provider_unhealthy"));
            assert!(!decision.would_contact_upstream);
        }
        stored.providers[0].health = ProviderHealthState::Maintenance;
        let decision = evaluate(&stored, &query(None, &[(1, SimulatedCondition::Normal)]));
        assert_eq!(decision.strategy, DebugStrategy::RefuseNewWork);
    }

    #[test]
    fn a_disabled_provider_stays_selected_ahead_of_a_simulated_outage() {
        let mut stored = subject();
        stored.providers[0].status = ProviderStatus::Disabled;
        let decision = evaluate(
            &stored,
            &query(None, &[(1, SimulatedCondition::Unreachable)]),
        );
        assert_eq!(decision.strategy, DebugStrategy::RefuseDisabled);
        assert_eq!(decision.code, Some("provider_disabled"));
        assert_eq!(decision.http_status, Some(403));
        assert_eq!(decision.selected_provider_id, Some(1));
        assert!(decision.attempted_provider_ids.is_empty());
    }

    #[test]
    fn credential_and_account_gates_run_before_provider_conditions() {
        let mut disabled = subject();
        disabled.credential_enabled = false;
        let decision = evaluate(&disabled, &query(None, &[(1, SimulatedCondition::Normal)]));
        assert_eq!(decision.strategy, DebugStrategy::RefuseCredential);
        assert_eq!(decision.code, Some("invalid_gateway_credential"));
        assert_eq!(decision.http_status, Some(401));
        assert_eq!(decision.selected_provider_id, Some(1));

        let mut expired = subject();
        expired.expired = true;
        assert_eq!(
            evaluate(&expired, &query(None, &[])).code,
            Some("key_expired")
        );

        let mut account = subject();
        account.account_enabled = false;
        assert_eq!(
            evaluate(&account, &query(None, &[])).code,
            Some("account_disabled")
        );

        let mut missing = subject();
        missing.account_present = false;
        assert_eq!(
            evaluate(&missing, &query(None, &[])).code,
            Some("invalid_gateway_credential")
        );
    }

    #[test]
    fn a_missing_or_unbound_selection_does_not_fall_through_to_another_provider() {
        let unbound = evaluate(
            &subject(),
            &query(Some(9), &[(1, SimulatedCondition::Normal)]),
        );
        assert_eq!(unbound.strategy, DebugStrategy::RefuseSelection);
        assert_eq!(unbound.code, Some("invalid_gateway_credential"));
        assert_eq!(unbound.selected_provider_id, None);
        assert!(unbound.attempted_provider_ids.is_empty());

        let mut empty = subject();
        empty.bindings.clear();
        empty.default_provider_id = None;
        empty.providers.clear();
        let none = evaluate(&empty, &query(None, &[]));
        assert_eq!(none.code, Some("no_provider_selected"));
        assert_eq!(none.http_status, Some(400));
    }

    #[test]
    fn the_first_binding_is_used_when_the_credential_has_no_default() {
        let mut stored = subject();
        stored.default_provider_id = None;
        stored.bindings = vec![id(2), id(1)];
        let decision = evaluate(&stored, &query(None, &[]));
        assert_eq!(decision.selected_provider_id, Some(2));
        assert_eq!(decision.strategy, DebugStrategy::Forward);
    }
}
