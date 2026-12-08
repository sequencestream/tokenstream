# 0026. Required provider models and manual configuration tests

- Status: Accepted
- Date: 2026-12-07

## Context

An empty allowlist cannot serve a credential. A successful health check establishes reachability, while an operator configuring a provider also needs evidence that its key can obtain a completion for each selected model.

## Decision

Provider creation commits one to 200 allowed models with the provider. The last allowed model cannot be withdrawn. Existing empty providers remain readable and can be repaired by adding a model.

An administrator may test a draft before saving it. For each listed model, in order, the control plane sends one bounded, non-streaming completion using the provider protocol. A saved key can be used only with its stored endpoint and protocol. The console reports each result as it arrives and identifies authentication rejection across all models when every request returns HTTP 401.

## Consequences

Testing consumes upstream quota and is optional. Results are transient. Manual tests do not affect isolation, maintenance, request routing, or the decision to save.
