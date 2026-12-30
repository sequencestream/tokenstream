# Model rewrite

## Purpose

Accept only the credential's custom model names, replace the caller's name with the upstream model
the selected provider allows, and supply the credential's default when a request names none.

## Design

The rewrite runs after authentication and route validation and before the proxy
([ADR 0023](../adr/0023-credential-custom-models-over-provider-allowlists.md)). Provider selection is
unchanged: the credential bindings and the dedicated selection header still choose exactly one
provider, and the custom models are not an input to that choice.

Request preparation freezes the credential's custom models for that one provider from the same
consistent configuration view as authentication. The adapter context is separate from the transport
snapshot; transparent forwarding receives no model configuration. A name with a target on the
provider is paired with that target's upstream model name. A name with no target on the provider is
recorded as unavailable. The default is recorded the same way. The table is immutable for the life
of the request; a later edit is visible only to the next request.

Every request is checked, because only declared names are allowed. The adapter looks for a single
top-level JSON string named `model`:

- On HTTP, the search covers a bounded prefix of the request body, and stops as soon as the prefix
  decides the outcome. Each fragment continues from the previous scan position, including inside
  strings and nested values. Total scanning work grows linearly with the prefix and the number of
  fragments. Preparation occupies global connection capacity and has a total deadline
  equal to the configured stream idle timeout; cancellation drops the read. Per-provider and
  per-credential rate allowances are consumed only after preparation succeeds. Bytes after the
  prefix stream through, and the body is never accumulated in full. When the bytes change length,
  the upstream request carries the new exact length when it is known and is otherwise sent without
  a fixed length.
- On WebSocket, the search covers each client text message through the same prefix length. Binary
  frames, control frames, and upstream messages are unchanged. The model name is not on the upgrade
  request, so this happens after the handshake the route requires.

The outcome on HTTP:

| Body | Result |
| --- | --- |
| Top-level `model` names a custom model with a target here | The string is replaced with the upstream name |
| Top-level `model` names a custom model with no target here | Refused as unavailable |
| Top-level `model` names anything else | Refused as not allowed |
| JSON object without a top-level `model` | The default's upstream name is inserted as the first member |
| The default has no target here | Refused as unavailable |
| Empty or only whitespace | Forwarded unchanged |
| Not a JSON object | Refused as not allowed |
| Malformed, ambiguous, or undecided inside the prefix | Refused as invalid |

A WebSocket text message is decided the same way when it carries a top-level `model`. A message with
no top-level `model`, or that is not a JSON object, is forwarded unchanged and never receives the
default, because later messages in a session need not repeat the model. A message longer than the
prefix whose outcome is still undecided at the end of the prefix is refused, because a `model` past
the prefix would escape the check.

Matching is exact on the decoded string. The upstream name is written back as a JSON string,
including the escapes that string requires, and the surrounding bytes stay as they were. A custom
name is resolved once; the upstream name is not itself treated as a custom name.

A nested `model` and a `model` inside a string are not the top-level field. A second top-level
`model`, a top-level `model` that is not a string, or a prefix that ends inside that string is
invalid. The walk follows strings and container nesting. It does not validate numbers, literals, or
nested keys.

The adapter does not rewrite responses and does not contact an upstream. The proxy core still does
not read application fields; it forwards the bytes the adapter handed it. Neither name is written to
a log, an event, or a metric.

## Core flows

```mermaid
sequenceDiagram
    participant C as Client
    participant A as Authentication
    participant R as Rewrite
    participant P as Proxy
    participant U as Upstream

    C->>A: Credential, provider selector, and body
    A->>R: One provider and its frozen custom models
    alt Custom model with a target here
        R->>P: Model string replaced
    else No model in a JSON object and the default has a target here
        R->>P: Default model inserted
    else Empty body
        R->>P: Original payload
    else Unknown name, no target, not an object, or undecided
        R-->>C: Refuse, payload not forwarded
    end
    P->>U: Relay without reading the model
```

## Invariants

- The adapter runs only after exactly one provider has been resolved, and it never changes that
  provider.
- Every forwarded HTTP request with a payload names an upstream model the provider allows and the
  credential maps.
- At most one top-level `model` string is replaced or inserted.
- A rewrite cannot grow the gateway's memory with the unread remainder of the body.
- Custom model, allowlist, and baseline edits do not change a table that was already frozen.
- Failure before forwarding does not send the caller-facing name upstream.
- Logs, events, and metrics carry neither the custom name nor the upstream model name.

## Failures and bounds

- A name the credential does not declare, and a body that is not a JSON object, fail with
  `model_not_allowed` and `400` on HTTP, before any upstream connection.
- A custom model, or the default, with no target on the selected provider fails with
  `model_unavailable` and `400`.
- A top-level `model` that is not one unambiguous string, a malformed body, and a body whose outcome
  is undecided inside the prefix fail with `invalid_model_field` and `400`.
- On WebSocket the same conditions close the relay without forwarding the message. No error carries
  either name.
- The frozen table is limited by the credential's custom model cap. A read that exceeds the cap
  fails closed instead of dropping names.
- A body that fails while the prefix is being read fails closed before an upstream connection.
  Preparation exceeding its deadline returns the existing sanitized timeout error, releases its
  capacity, and makes no upstream connection.
