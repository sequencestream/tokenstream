# 0023. Credential custom models over provider model allowlists

- Status: Accepted
- Date: 2026-11-27

This decision supersedes [ADR 0019](./0019-account-owned-model-alias-configuration.md) and the
pass-through rules of [ADR 0020](./0020-model-alias-request-rewrite.md). The placement of the rewrite
after provider selection and outside the proxy core stands.

## Context

Account-owned aliases let a caller keep one model name across providers, but they left two gaps. A
provider served every model its upstream key could reach, so the operator had no control over which
models a credential spent money on. And a request that named a provider's own model, or no model at
all, passed through unchanged, so the alias table described intent without enforcing it.

The alternatives were to keep aliases optional and add a separate allowlist, to attach the allowlist
to accounts, or to make each credential declare the only names it accepts, each mapping to models the
provider has allowed.

Keeping aliases optional leaves two vocabularies a request may use, and every check must consider
both. An account-level allowlist cannot give two credentials of one account different models, which
is the usual reason to issue a second credential. Declaring names per credential makes the credential
the single statement of what a caller may use.

## Decision

A provider lists the upstream models it allows. A model that is not listed cannot be reached through
that provider.

A credential lists its custom models. A custom model has a caller-facing name, unique within the
credential, and at most one target per provider. Each target is an allowed model of a provider the
credential is bound to. Exactly one custom model is the credential's default. A credential holds at
least one and at most a fixed number of custom models, and every custom model has at least one
target. The provider is still chosen by the credential binding and the selection header; a custom
model does not choose it.

After the provider is selected, the gateway freezes the credential's custom models for that provider
into the request context. The adapter outside the proxy core then reads one top-level JSON string
named `model`:

- It names a custom model with a target on this provider: the string is replaced with the target's
  upstream model name.
- It names a custom model with no target on this provider: the request is refused as unavailable.
- It names anything else, including a provider's own model name: the request is refused as not
  allowed.
- It is absent from a JSON object body: the default custom model's upstream name is inserted. A
  default with no target on this provider is refused as unavailable.
- The body is empty: it is forwarded unchanged, because there is no payload to name a model in.
- The body is not a JSON object, or the field is not found inside the bounded prefix: the request is
  refused, because the gateway cannot show that the model is allowed.

A WebSocket text message follows the same rules for a top-level `model` it carries. A message with no
top-level `model`, or that is not a JSON object, is forwarded unchanged and receives no default,
because the messages that follow the first one in a session need not repeat the model. A message
longer than the bounded prefix whose model is still undecided at the end of that prefix is refused.
Binary frames, control frames, and upstream messages are unchanged.

Account-owned aliases are removed without migration.

## Consequences

- The operator controls spend per provider, and each credential states exactly what its caller may
  use.
- Every request carries an allowed upstream name. A client that sends a provider's own model name is
  refused and must use a custom name.
- A credential with no custom model accepts no request, so creating one requires at least one.
- Unbinding a provider or withdrawing an allowed model that a custom model targets is refused until
  the target is removed.
- Inserting the default is the one case where the gateway adds a field. It only adds the `model`
  member and leaves every other byte in place.
- Responses still echo the upstream model name.
