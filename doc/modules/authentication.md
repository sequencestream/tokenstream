# Authentication

## Purpose

Verify an account-owned gateway credential, resolve the owning account and exactly one enabled and healthy provider, and produce a request-local immutable snapshot. The credential is never used upstream.

## Design

Global admission precedes credential work ([ADR 0006](../adr/0006-fail-closed-resource-bounds.md)). After validating the header and credential format, authentication rejects new requests with `503 resource_exhausted` when all data-plane hashing slots are occupied. This check precedes any database lookup, including checks of stored credential status. A request holds no hashing slot while reading configuration. It must acquire one without waiting immediately before verification, since capacity may have changed during the read.

Each admitted request looks up its key identifier directly, resolves the owning account and selected provider, verifies the Argon2id hash, and freezes the account, credential, and provider into an immutable snapshot ([ADR 0004](../adr/0004-request-local-immutable-snapshots.md), [ADR 0008](../adr/0008-secret-and-credential-model.md), [ADR 0013](../adr/0013-account-owned-data-plane-credentials.md)). There is no application-level credential cache.

The credential, bounded provider bindings, owning account, selected provider and bounded custom-model projection are read in one short consistent view. Every read uses authentication-reserved capacity, and the complete read, including connection acquisition and transaction completion, shares one execution deadline ([ADR 0021](../adr/0021-consistent-request-preparation-and-recoverable-key-rotation.md)). SQLite uses a read transaction; PostgreSQL explicitly uses a read-only repeatable view. The view is released before hashing, and no database transaction survives into forwarding.

The configuration visibility point is the read view: edits committed before it are observed, while edits concurrent with preparation may be observed by the next request. A disabled or expired credential, disabled account, disabled provider, or isolated or maintained provider fails before upstream contact. Their existing failure precedence is preserved. Already admitted streams retain their snapshots.

Secret-read ownership spans configuration lookup through decryption. Replacing a retiring key generation waits for those bounded preparations; new readers fail busy instead of queueing. During ciphertext migration both generations remain readable and ordinary authentication continues.

The native header is part of routing identity, and it is decided by the provider the request resolved to, not by the credential: OpenAI routes carry `Authorization: Bearer`, Anthropic routes carry `x-api-key`. Duplicate or conflicting credential headers fail here, before upstream contact.

Security invariants for hashing, comparison, decryption, and redaction are in the [architecture document](../architecture.md).

## Core flows

```mermaid
sequenceDiagram
    participant C as Client
    participant Adm as Admission
    participant A as Authentication
    participant S as Configuration store

    C->>Adm: Proxy request
    alt Admission exhausted
        Adm-->>C: 503 connection_limit_reached
    else Admitted
        Adm->>A: Request plus permit
        alt Missing, duplicate, conflicting, or malformed credential
            A-->>C: 401, no upstream
        else Hashing budget already full
            A-->>C: 503 resource_exhausted, no lookup
        else Capacity available
            A->>S: Read credential, owner, bindings, provider and models in one view
            alt Lookup capacity exhausted or deadline missed
                A-->>C: 503 resource_exhausted, no upstream
            else Unknown, disabled or expired credential, or disabled account
                A-->>C: 401, no upstream
            else No provider selected or the selected provider is disabled
                A-->>C: 400 no_provider_selected or 403 provider_disabled, no upstream
            else Selected provider is isolated or in maintenance
                A-->>C: 503 provider_unhealthy, no upstream
            else No hashing slot available after lookup
                A-->>C: 503 resource_exhausted, no upstream
            else Incorrect secret
                A-->>C: 401, no upstream
            else Verified
                A->>A: Decrypt and freeze snapshot
                A-->>A: Hand snapshot to routing
            end
        end
    end
```

The internal request ID is generated before lookup so local failures still correlate. A cancelled caller keeps occupying a hashing slot until the computation finishes, so slow hashing cannot block traffic that is already streaming.

## Provider selection

A credential carries an ordered set of allowed providers and an optional default. A request resolves to exactly one provider, decided only from non-payload inputs:

1. a dedicated provider-selection request header, when it names a member of the allowed set;
2. otherwise the default binding, when the credential has one;
3. otherwise the first allowed binding in its stored preference order; an empty allowed set fails closed.

The selector is read from the header map only. No branch of authentication reads the request body, deserializes anything, or looks for a model name; the allowed set is configuration, not payload ([ADR 0001](../adr/0001-transparent-proxy-core.md)). A credential bound to a single provider needs no selector at all.

The same consistent view also supplies the credential's custom models, resolved for the selected provider, as a separate immutable adapter context. Transparent transport receives only the identity and connection snapshot ([ADR 0023](../adr/0023-credential-custom-models-over-provider-allowlists.md)). The projection is bounded by the credential's custom model cap. The table does not change which provider was selected, and authentication still does not read the body to find a model name.

A selection naming a provider outside the allowed set is rejected as an unknown credential rather than silently falling back, so a misconfigured client fails visibly instead of reaching an unintended upstream.

## Invariants

- Authentication never contacts an upstream.
- Data-plane hashing does not borrow control-plane slots, and the reverse is also true.
- Exhausted hashing, reserved-connection exhaustion, or a lookup deadline is `resource_exhausted`, not `internal_error`.
- A disabled account, a disabled or expired credential, a rotated credential, an edited binding, and an isolated or maintained provider all fail new work only. Already admitted streams keep the snapshot they received, including the health state frozen at admission.
- Routing and proxying consume the snapshot; they never re-read credential, account, provider, or model records for that exchange.
- The snapshot never carries a credential plaintext or secret hash.

## Failures and bounds

- Invalid, unknown, duplicate, or conflicting credentials fail before upstream contact.
- An isolated or maintained provider fails as `provider_unhealthy` before upstream contact.
- Strict length and character limits apply to `<key-id>.<secret>` before any database work.
- Hashing is non-queueing. When the plane's budget is full, the request is rejected rather than waited.
- The allowed provider set of one credential is bounded, so resolving a provider cannot scan an unbounded list.
