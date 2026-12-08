# Providers

## Purpose

Validate and persist provider configuration and the models each provider allows, keep cost ratios against one baseline model, encrypt upstream keys, supply the provider records authentication selects from a credential's bindings, and hold the health state that decides whether a provider is offered new work.

## Design

A provider is the unit of upstream identity: name, protocol type, endpoint, encrypted upstream key, and status. It issues no credentials and holds no credential material ([ADR 0013](../adr/0013-account-owned-data-plane-credentials.md)); a credential refers to a provider through its bindings, and the reference lives on the credential side.

A provider also carries its own admission bounds: a maximum concurrent request count and an optional maximum request rate ([ADR 0015](../adr/0015-layered-transport-admission.md)). Both are optional and both are part of the provider's own configuration, not of any credential bound to it, so an operator can bound an upstream's share of the gateway without touching its callers. An absent bound is unbounded. A bound of zero is refused: it would forbid all traffic to that provider rather than bound it. Persistence records that contain secrets stay internal; administration sees redacted representations ([ADR 0008](../adr/0008-secret-and-credential-model.md)).

There is no application-level credential cache ([ADR 0004](../adr/0004-request-local-immutable-snapshots.md)). Each new request resolves its provider through the credential it presented. Control-plane writes are transactional and never mutate a snapshot already held by an active stream.

A provider lists the upstream models it **allows** ([ADR 0023](../adr/0023-credential-custom-models-over-provider-allowlists.md)). A model that is not listed cannot be reached through the provider, because a credential's custom models may only target listed models and the gateway refuses every other name. An allowed model has an opaque upstream name, unique within its provider, and a cost ratio. Creation requires one to 200 allowed models, committed with the provider. Withdrawing the last model is refused ([ADR 0026](../adr/0026-provider-configuration-tests.md)). Renaming an allowed model changes what every custom model targeting it sends upstream, from the next request on.

A **cost ratio** states how expensive a model is relative to one global **baseline** model ([ADR 0024](../adr/0024-cost-ratios-against-one-baseline-model.md)). It is a positive exact decimal with at most six fractional digits and a fixed upper bound, and it is exchanged as a decimal string so no reader rounds it. Ratios are kept with the allowlist so every provider, model, and ratio is edited in one place. The baseline's ratio is exactly one and cannot be edited. Choosing another baseline divides every ratio by the new baseline's previous ratio, rounding half up, in one transaction; if any result leaves the range, nothing changes. Nothing is computed from the ratios yet.

Allowed models are read by every signed-in account, so a credential owner can pick targets, and written only by an administrator. A model a custom model targets cannot be withdrawn, and the baseline cannot be withdrawn while it is the baseline.

Request logs, credential bindings, and the cost baseline pin providers ([ADR 0010](../adr/0010-dual-storage-and-cursor-lists.md)). References are checked by the application inside the write transaction rather than by database constraints ([ADR 0025](../adr/0025-application-enforced-references.md)). Delete is restricted; disable is the normal retirement. Deleting an unreferenced provider removes the models it allows. HTTPS endpoints are required except in explicit development mode.

SQLite and PostgreSQL must behave equivalently for uniqueness, cursors, and delete restriction.

## Core flows

```mermaid
sequenceDiagram
    participant Admin as Administrator
    participant P as Providers
    participant Store as Store
    participant Auth as Authentication

    Admin->>P: Create
    P->>P: Validate and encrypt the upstream key
    P->>Store: Insert one transaction
    Store-->>P: Persisted row
    P-->>Admin: Redacted provider

    Admin->>P: Edit
    P->>P: Validate, re-encrypt a changed upstream key
    P->>Store: Write only the named fields
    Store-->>P: Reloaded row
    P-->>Admin: Redacted provider
    Note over Auth: New requests see the edit
    Note over Auth: Admitted streams keep their snapshots

    Admin->>P: Delete
    alt Logs, credential bindings, or the cost baseline reference the provider
        P-->>Admin: 409 provider_in_use
    else Unreferenced
        P->>Store: Delete the provider and its allowed models
        Store-->>P: Removed
    end

    Admin->>P: Allow, edit, or withdraw a model
    alt Duplicate name, cap reached, baseline ratio, or targeted model
        P-->>Admin: 409, nothing written
    else Valid
        P->>Store: Write the allowed model
        Store-->>P: Persisted row
    end

    Admin->>P: Choose the baseline
    P->>Store: Rescale every ratio and mark the baseline in one transaction
    alt A ratio leaves the range
        Store-->>Admin: 409 cost_ratio_out_of_range, nothing changed
    else All in range
        Store-->>Admin: The new baseline
    end
```

A provider edit never touches a credential. Rotating a gateway credential is a credential operation owned by the account that holds it, and is described in the [administration design](./administration.md).

Admission bounds are edited like any other provider field. A change is visible to the next request that resolves this provider and cannot reach a stream that was already admitted, because the bound travels in the request snapshot. Lowering a bound below the traffic already in flight does not cancel anything: the excess simply fails to extend.

Health configuration is edited like any other provider field, and a provider edit that removes the probe
path drops the health state it left behind. Setting maintenance is a write to which upstreams the
gateway trusts, so it is administrator-only, and it is not a status: a provider in maintenance may also
be enabled or disabled, and the two mean different things — one is an operator's decision about this
gateway, the other is about the credential.

Disable sets status to disabled and commits. A disabled provider is still selectable configuration — a credential bound to it keeps resolving to it, so the failure is `provider_disabled` at authentication time rather than a missing selection. Edit of endpoint or upstream key validates and persists atomically. Existing streams retain the prior snapshot in both cases.

## Online master-key rotation

A rotation has one coordinator and at most two data-key generations
([ADR 0021](../adr/0021-consistent-request-preparation-and-recoverable-key-rotation.md)). Its private
recovery record binds those generations to the configured database without storing the database
connection string in plaintext in that record. PostgreSQL connection credentials and TLS options
do not change that binding; namespace options do. New key state is durably persisted before it becomes
the write generation. A complete record remains available to recover a restart with the immediately
previous external key; an unrelated key or database is refused.

Only one rotation can proceed. Secret-bearing create and edit operations hold a non-queueing writer
permit through persistence. Rotation excludes those writers, settles outstanding storage work from cancelled requests under a
bounded deadline before switching generations, and then migrates bounded pages. This prevents a late
commit from restoring an older generation after the scan. Meanwhile,
readers continue to decrypt both generations. Metadata-only edits and health changes remain independent.
A retiring generation is replaced only after outstanding secret readers have finished; admitted
streams already own decrypted snapshots and need no generation lease.

Each provider migration is independently committed and resumable. Already migrated ciphertext is not
rewritten. Interruption leaves a pending recovery record; retrying with the same key resumes it, while
a different key is refused. Startup resumes pending migration before binding. After successful
migration the completed record is persisted and the ordinary local secret file is updated. Failure of
that last update remains recoverable from the record, and retrying repairs it.

A stale external key must be changed to the current key and the process restarted before starting
another generation. This prevents an unbounded history of recovery keys. Local-secret deployments may
rotate repeatedly. A deployment without durable private secret storage refuses rotation before any
ciphertext changes. Recovery records and temporary secret files share the secret-storage access
restrictions; replacement flushes content and the filesystem metadata required by the host platform.

## Health and isolation

A provider may be probed, and only a provider that names a probe path is ever probed
([ADR 0018](../adr/0018-probe-derived-provider-isolation.md)). The health configuration is a probe path, a
failure threshold, a probe interval, and a probe timeout. A provider with no probe path is never
probed, can never be isolated, and holds no probe registry state — the alternative, a default probe path,
would let a provider be taken out of service by a request against a path that was never the operator's.
A threshold, interval, or timeout that is not a positive value is refused before persistence for the
same reason a bound of zero is.

A probe is a bodyless request the gateway originates itself, aimed at the operator-named path resolved
against the provider's own endpoint origin. It is never a captured business request, never carries a
request body, a client header, a client credential, or the provider's own upstream credential, and is
bounded by the upstream connect deadline and its own configured probe timeout, so a hanging probe costs
one deadline rather than a task that never returns. It carries no credential because the success
criterion below does not need one: a probe refused for credentials is already a success, so attaching
a secret would widen the health subsystem's reach into the secret store without changing a single
observation.

The success criterion is the response status and nothing else, and it is deliberately permissive: any
status below 500 means the upstream answered, and only a transport failure, a deadline, or a status at or above 500
is a failure. An upstream that answers an unknown path with a helpful 404 is healthy, and treating that
as a failure would isolate a provider serving real traffic perfectly well.

## The health state machine

Three members, and the transitions between them are the whole design:

- **Healthy** — the default for a newly created provider. Probes run and are recorded, but nothing is refused.
- **Isolated** — entered when the failure threshold of consecutive failed probes is reached, left as soon as any single probe succeeds.
- **Maintenance** — entered and left only by an administrator. Probes are suppressed while it holds, so a planned upstream change is never recorded as an outage. Maintenance is strictly stronger than isolation: an operator holding a provider expects no probes at all.

There is one threshold and it is a failure threshold. Recovery needs only a single successful probe,
because the permissive success criterion means a recovering upstream is not flickering near a boundary:
it is either refusing connections or answering, and the first answer is real evidence. A recovery
threshold was considered and rejected — it would add a stored setting and a way to leave a provider
isolated because its recovery threshold was set higher than anyone remembered.

The health state is persisted and a newly created provider starts healthy. The state is
the product of a sampled observation, so persisting it is what makes an isolation survive the restart
that often follows an incident; the staleness that motivates an operator to act is answered by the
maintenance window rather than by forgetting the verdict. Every transition is conditional on the state
its writer observed, so a probe and an administrator cannot silently overwrite each other and a
provider deleted mid-probe is not resurrected.

Registry state is bounded by the number of providers configured for probing, not by traffic: an entry
is created on first use and dropped when probing stops, matching the rule that an unbounded entity holds
no counter state. The registry holds opaque provider identifiers, small counters, and timestamps — never
a name, endpoint, key, or secret.

## Invariants

- Ciphertext and password hashes never appear in API responses.
- Decrypted keys exist only in short-lived snapshot wrappers.
- A referenced provider cannot be deleted.
- A provider issues no data-plane credentials. Its upstream credential is encrypted at rest and is never returned by an administration read.
- Name uniqueness is enforced by storage, identically on both engines.
- Only an administrator may write a provider.
- A provider with no probe path is never probed and can never be isolated.
- A probe never carries a gateway credential, an account, a client header, or a request body upstream.
- A newly created provider starts healthy, and every health transition is a recorded, conditional write.
- Only an administrator may read a health state or enter or leave maintenance.

## Failures and bounds

- Invalid protocol types, statuses, or endpoints fail before persistence.
- Uniqueness violations fail the write.
- Encryption runs on the control plane and never inside the data-plane request path.
- A concurrency bound of zero, a rate bound of zero, or a value that is not a positive integer fails before persistence, and storage refuses it too.
- The number of providers bound to one credential is bounded, so resolving a provider is not an unbounded scan.
- Admission counters exist only for a provider that carries a bound, so an unbounded provider holds no per-provider counter state.
- A health threshold of zero, a probe interval of zero, or a value that is not a positive integer fails before persistence, and storage refuses it too.
- A probe path that is not a rooted, dot-free normalized path, or that is not resolvable against the provider's endpoint origin, is refused before persistence.
- Health registry entries exist only for a provider that carries a probe configuration, so a provider that is not probed holds no probe counter state.
