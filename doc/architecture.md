# Tokenstream Architecture

This document is the spine of the Tokenstream design. It defines positioning, principles, constraints, security invariants, route and header policies, the data model, public contracts, and verification. Module designs apply this architecture within their own boundary; they may add procedure, but they must never relax anything defined here. Architecture decision records explain why these rules were chosen among alternatives.

Read this document first, then the [ADR index](./adr/), then the module designs in the order listed in the module map.

## 1. Positioning

Tokenstream is a transparent, account-scoped AI gateway. It terminates downstream connections, authenticates an account-owned gateway credential, resolves exactly one upstream provider, validates the requested route and transport, replaces credentials, and relays HTTP/SSE byte streams and WebSocket messages. The proxy core does not interpret application payloads. A provider allows a list of upstream models, a credential names the only custom models its caller may use, and after a provider is selected a separate adapter replaces the caller's custom model name with that provider's upstream model name ([ADR 0023](./adr/0023-credential-custom-models-over-provider-allowlists.md)).

The gateway is infrastructure, not application logic. It does not select models, transform payloads, choose transports, schedule or bill usage, or make fallback decisions. A credential may be bound to several providers and selects one of them through a dedicated non-payload field; it never selects through the body.

## 2. Core Principles

1. **Payload transparency**: The proxy core never inspects, deserializes, or adapts application payloads. Normal proxy duties — terminating connections, removing hop-by-hop headers, replacing credentials — are not application-protocol conversion. The proxy core never reads or injects fields such as `model`, messages, tool calls, or streaming events. The one exception is the model-rewrite adapter, which replaces or inserts a single top-level `model` string after the provider is already selected, and which lives outside the proxy core ([ADR 0023](./adr/0023-credential-custom-models-over-provider-allowlists.md)).
2. **Loose coupling to upstream versions**: Ordinary application field and event additions pass through without gateway changes. Only changes to paths, authentication, or transport handshakes may require configuration or code changes.
3. **Client-owned fallback**: The WebSocket↔HTTP/SSE fallback decision belongs to the client SDK or CLI. The gateway never converts a WebSocket exchange into an HTTP request or vice versa, and never creates the fallback request. A later HTTP request after a failed WebSocket handshake is an independent request with its own identity and log record.
4. **Performance first**: The gateway is fully asynchronous, built with Rust and Tokio, with bounded streaming and backpressure, no garbage collector, and no full-body buffering. It is built for high-concurrency, long-lived connections whose memory use stays bounded regardless of connection duration.
5. **Identity before everything else**: Every data-plane credential belongs to an account, so traffic always has an owner. Per-user limits, per-user logs, billing, and any future user-named routing attach to that owner rather than inventing a second notion of caller.
6. **Explicit scope discipline**: Tokenstream provides unified multi-provider access, transparent transport, basic configuration, basic observability, and basic upstream health. Scheduling, billing, rate limiting, retries, caching, load balancing, protocol conversion, and token parsing stay out of scope. An unhealthy provider is isolated by refusing new work, not by rerouting it: choosing a different upstream, retrying, or admitting trial traffic is scheduling and stays out of scope ([ADR 0018](./adr/0018-probe-derived-provider-isolation.md)). Any future capability that conflicts with transparency must be a separate adapter built outside the proxy core, approved explicitly rather than folded into the core.

> **Model-selection boundary**: Choosing the provider and falling over to another provider belong to the client. The gateway resolves exactly one provider from the credential and the dedicated selection header, then maps the caller's custom model name to that provider's allowed model. A request that names no model receives the credential's default custom model. A name the credential does not declare is refused; the gateway never forwards an unlisted model.

## 3. Non-Negotiable Constraints

- **Proxy**: The proxy core never reads, injects, or validates application fields. The model-rewrite adapter is outside that core: it reads a bounded prefix of a request to replace or insert one top-level `model` string, and it never buffers the rest of the body. HTTP request and response bodies are streamed with bounded buffers and backpressure, never fully buffered. WebSocket application messages are relayed by the proxy core without deserialization, under configured message and connection bounds. The model check of a client text message runs before that relay and does not apply to binary or control frames or to upstream messages. There is no retry, no reconnect, no protocol conversion, and no load balancing. Client cancellation cancels the associated upstream request. A request addressed to an unhealthy provider is refused before any upstream is contacted, and an exchange already admitted completes under the state it started in ([ADR 0018](./adr/0018-probe-derived-provider-isolation.md)).
- **Logging**: Request logging is best-effort, metadata-only, and must never block proxy traffic. The proxy reports lifecycle facts to a sideband event bus rather than to one log queue ([ADR 0016](./adr/0016-metadata-event-bus.md)). Separately, process diagnostics are one plain line on standard error ([ADR 0022](./adr/0022-syslog-process-diagnostics.md)). A UTC timestamp, the textual level, and the bracketed target introduce the constant sentence; the stable event name and any audited, low-cardinality context fields follow that sentence as `key: value` pairs separated by ` | `. An immutable safety gate admits only the closed set of audited Tokenstream diagnostic events and fields before an operator-selected verbosity filter is applied. Operator settings cannot admit dependency or other unknown events. Process diagnostics never enter the lifecycle bus or request-log database. No event, diagnostic, stored log, or metric carries a credential plaintext or hash, an authentication or cookie value, a database connection string or binding, a path containing private local state, a full URL, a query string, arbitrary underlying error text, or any part of a request or response payload. Metrics carry no key IDs, URLs with query strings, or other high-cardinality secrets.
- **Observability**: The operational exposition is a fixed set of series labelled by at most two dimensions, transport type and a coarse result classification of four members — success, gateway failure, upstream failure, and client cancellation ([ADR 0017](./adr/0017-cardinality-bounded-observability.md)). That classification is a total function over the fine failure-category set a request record and a gateway error use, so nothing falls through unclassified. An exchange is counted once at the point its result is decided, and a request refused before it became work is a rejection with a named layer and reason rather than a failure of a request that never started. Latency percentiles are read from cumulative buckets whose boundaries are fixed at compile time and shared by every series, with an unbounded top bucket so a slow observation is never discarded. The exposition is rendered from compiled closed sets, so its size is a property of the build rather than of traffic, and recording a fact adds no lock and no allocation to the forwarding path. The control plane serves it to an authenticated administrator only, and the data plane serves it at no path. Provider and account dimensions are deliberately excluded until an alert needs them. Upstream health adds probe outcomes over a closed outcome set and a per-state count of providers, which are bounded and carry no provider dimension ([ADR 0018](./adr/0018-probe-derived-provider-isolation.md)).
- **Bounds**: HTTP model preparation is bounded by both the fixed prefix and a total duration equal to the stream idle timeout, while occupying global connection capacity. It does not consume per-provider or per-credential rate allowances before validation. A global semaphore bounds admitted proxy connections. Admission is layered: a global gate, then optional per-provider and per-credential layers that count concurrent requests and request rate, plus a per-credential bound on long-lived WebSocket connections ([ADR 0015](./adr/0015-layered-transport-admission.md)). Every layer decides only from connection-level facts and never reads a payload; every acquisition is non-blocking, so an exhausted layer rejects immediately instead of queueing. No component may accumulate without a bound: WebSocket message sizes and outbound queues, HTTP body buffering, database pool size, every event subscriber queue, and idle HTTP connections retained per upstream origin are all bounded. The subscriber set is fixed before either listener binds and a bus handed to the proxy is sealed by construction, so fan-out reads a fixed collection of bounded queues. Fan-out is per subscriber and is not atomic: a subscriber that is full, closed, or stopped drops that event for itself, counts it under its own name, and starves no other subscriber, because a slow consumer must never become a reason a request fails. Idle connections to an origin expire after an explicit deadline, so a changing endpoint cannot retain sockets indefinitely. Authentication hashing has independent data-plane and control-plane compute budgets inside a process-wide ceiling, and authentication lookups may reserve pooled database connections. Lookup exhaustion and database execution deadlines fail closed with a sanitized gateway error. Upstream connect, response-header, idle, shutdown, and database operation durations are explicit timeouts.

## 4. Security Invariants

- Upstream keys are encrypted at rest with authenticated encryption (AES-256-GCM). Nonce, key version, and ciphertext are stored together. The master key is supplied through an environment secret, a secret manager, or a generated file in the process data directory, and is never stored in the database.
- Online master-key changes persist a private, database-bound recovery record before changing the active write generation. At most two data-key generations are retained; new requests may decrypt either during bounded migration, and secret writes are coordinated with migration. Interrupted migration is resumed before either listener binds. An unrelated configured key fails closed; a previous external key can recover one transition but must be updated before a subsequent rotation retires it. Neither generation is stored in the business database ([ADR 0021](./adr/0021-consistent-request-preparation-and-recoverable-key-rotation.md)).
- Gateway secrets are hashed with a memory-hard password hashing function (Argon2id) and verified with data-independent, constant-time comparison. A secret is returned only at creation or rotation and is never persisted in plaintext.
- `Authorization`, `Proxy-Authorization`, `x-api-key`, cookies, credential values, URL query strings, and application bodies are redacted from logs and error messages.
- A generated bootstrap password is delivered once, only after the bootstrap account is first created, as a dedicated machine-readable credential record on standard output. It never enters standard-error diagnostics. The documented default password and an explicitly supplied password are never emitted.
- APIs never expose ciphertext or password hashes. Provider reads may return non-secret configuration fields and an indication of whether a secret is configured, but never plaintext secrets.
- Control-plane JSON responses forbid shared caching so session material and one-time credentials cannot be retained by intermediaries or the browser HTTP cache.
- Decrypted keys live only in short-lived secret wrappers: they are never logged, serialized, rendered by debug output, or returned by an API.
- The control plane authenticates accounts, not a process-wide passphrase. A session carries the account identity and one of two fixed roles; there is no general permission table.
- Plane separation is absolute: a control-plane session never authenticates data-plane traffic, and a data-plane credential never authenticates a control-plane request.
- A regular user may read and write only its own credentials, including their custom models. It may read provider model allowlists and the cost baseline so it can choose targets, but cannot write providers, allowed models, the baseline, or process settings, cannot manage accounts, and cannot observe another account's credentials.

## 5. Route and Transport Policy

- The gateway runs an explicit allowlist over provider, HTTP method, normalized path, and transport. Every other combination — including a path valid for one provider presented to another — is rejected before any upstream contact.
- Path matching uses the normalized path only. The original query string is forwarded unchanged and is never logged.
- Streaming mode is never inferred from application fields such as a JSON `stream` flag. SSE is simply an upstream HTTP response body and content type, streamed transparently.
- For WebSocket routes, the upstream handshake is established before the downstream upgrade is accepted; an upstream handshake failure — including an invalid upgrade response — becomes a normal downstream HTTP failure so the client can choose its own fallback. The gateway never reconnects an upstream WebSocket.

The route allowlist is:

| Provider | Method | Path | Transport |
| --- | --- | --- | --- |
| `openai` | `POST` | `/v1/chat/completions` | HTTP / SSE |
| `openai` | `POST` | `/v1/responses` | HTTP / SSE |
| `openai` | `GET` | `/v1/responses` | WebSocket |
| `anthropic` | `POST` | `/v1/messages` | HTTP / SSE |

Any addition, removal, or change to an allowed route is an architectural change, not a routine implementation change.

## 6. Header Policy

- The dedicated provider-selection header is the only field besides the credential that may influence routing. It is read before route validation, is accepted only when it names a provider the credential is bound to, and is never logged.
- Remove hop-by-hop headers per RFC connection semantics, including headers nominated by the `Connection` header, and remove `Proxy-Authorization`.
- Require the provider-native downstream credential header (`Authorization: Bearer` for OpenAI, `x-api-key` for Anthropic), replace its gateway key with the upstream key in that same header, and reject duplicate or conflicting credential headers. Set the upstream authority/host from the configured endpoint.
- Replace untrusted inbound forwarding headers with a single value derived from the direct downstream peer, according to one fixed, documented trusted-proxy policy.
- Preserve all other end-to-end headers, including provider version and beta headers and every value of a repeated header in the original order.
- Relay upstream response headers after removing hop-by-hop headers, and never rewrite upstream error bodies.
- The same principles govern the WebSocket handshake, except that required upgrade headers are reconstructed by the WebSocket implementation. A `101` is accepted only after those reconstructed headers, a unique matching accept value, and any selected subprotocol have been verified; unsupported extensions are rejected.

## 7. System Context and Component Boundaries

```mermaid
flowchart LR
    C[Client / SDK / CLI] -->|Account-owned gateway credential| DP[Data-plane API]
    DP --> A[Credential, account, and provider resolution]
    A --> R[Route and transport validation]
    R --> M[Model rewrite]
    M --> H[HTTP / SSE proxy]
    M --> W[WebSocket proxy]
    H --> U[Configured upstream provider]
    W --> U
    H -. non-blocking metadata events .-> EB[Event bus]
    W -. non-blocking metadata events .-> EB
    EB -. bounded per-subscriber queues .-> L[Request-log writer]
    L --> DB[(SQLite / PostgreSQL)]
    UI[Administration UI] --> AP[Administration API]
    AP --> AZ[Account session and role gate]
    AZ --> S[Account, credential, provider, and log services]
    S --> DB
    S --> CS[Configuration snapshots]
    CS --> A
```

The process contains two logical planes:

1. The **data plane** serves proxy traffic. Its hot path performs credential lookup, route validation, header transformation, streaming, and non-blocking lifecycle event emission.
2. The **control plane** serves administration. It authenticates accounts, resolves each session's role once per request, manages accounts, credentials, providers, and process settings, and queries request metadata.

Both planes may ship in one binary. The separation is permanent: separate route trees, separate middleware, and separate authentication that can never be confused.

Further boundaries:

- The proxy core contains no application-payload types. A component that translates application protocols, selects models, or implements fallback is a separate adapter, never an extension of the proxy core.
- Every admitted request or connection holds a request-local, immutable configuration snapshot, created only after credential verification and secret decryption. Account disabling, role changes, credential rotation and disabling, binding edits, and provider edits affect new work only; they never alter a snapshot held by an active stream or connection.
- Control-plane authorization is decided once per request from the session's account and role, before any handler runs. A resource is never reachable because a handler forgot a check.
- A credential selects at most one provider per request, and only from its own bindings and a dedicated non-payload request field. Nothing in the proxy core reads a request body to choose an upstream.
- Proxy modules depend on snapshot lookup and a non-blocking event bus; they never depend on a subscriber and never depend directly on administration handlers. Repository records that contain secrets remain internal, and API responses use separate representations so secrets cannot be serialized accidentally.

## 8. Product Scope

### Included

1. **Native forwarding for three APIs**
   - OpenAI `/v1/chat/completions`: standard HTTP and SSE streaming.
   - OpenAI Responses `/v1/responses`: HTTP (including SSE) and WebSocket, compatible with a client that prefers WebSocket and falls back to HTTP/SSE on its own.
   - Anthropic `/v1/messages`: standard HTTP and SSE streaming.
2. **Streaming proxy**: SSE chunks are forwarded as they arrive. WebSocket messages are relayed bidirectionally without interpreting application payloads.
3. **Multiple upstream providers**: Each provider has an endpoint, protocol type, and encrypted upstream key. The gateway replaces the gateway credential in the provider's native authentication header, preserving the OpenAI Bearer or Anthropic `x-api-key` form. A credential may be bound to several providers and selects exactly one of them per request without reading the body.
4. **Opaque request forwarding**: HTTP bodies and WebSocket application messages pass through the proxy core without inspecting application fields. The caller's custom model name is replaced with the selected provider's upstream model, or the default is inserted, before that core sees the payload. Clients still supply every other field the upstream requires.
5. **Non-blocking asynchronous logging**: Transport-layer metadata only. No payload parsing and no token counting. Log I/O must not block the request path.
6. **A sideband lifecycle event bus**: The proxy reports a closed set of transport facts to a bus with a fixed set of bounded subscribers. Fan-out is per subscriber, a saturated subscriber loses only its own copy, and nothing about a subscriber can change a proxy result. The request-log writer is the first subscriber.
7. **An operational exposition**: Throughput and pass/fail by transport and coarse result, latency percentiles over the whole exchange, HTTP and WebSocket connections in flight, per-subscriber dropped and attempted event counts, and admission refusals by the layer that refused. It is built from compiled closed sets, adds no payload, and counts no token.
8. **Accounts and credentials**: Accounts can be created, enabled, and disabled. Every data-plane credential belongs to an account, is created and rotated by that account, and identifies the account to the gateway. Each request still resolves to exactly one provider.
9. **Two fixed roles**: Administrators manage accounts, credentials, providers with their allowed models, the cost baseline, and process settings. Regular users manage only their own credentials and their custom models. There is no general permission table.
10. **Administration**: Provider create, read, update, disable, and restricted delete; provider model allowlists with cost ratios and the cost baseline; account and credential management, including custom models; request-log queries by increasing ID cursor; process settings with compiled defaults and an operator overlay.
11. **Layered admission**: Optional per-provider and per-credential bounds on concurrent requests and request rate, and a per-credential bound on long-lived WebSocket connections. Each is configured explicitly, applies to new work only, and fails closed with the existing sanitized gateway errors.
12. **Upstream health and isolation**: A provider configured with a probe path is probed on an interval, and consecutive failures past a threshold isolate it, while a single successful probe recovers it. An isolated provider refuses new work before any upstream is contacted and is never rerouted elsewhere. An administrator may hold a provider in manual maintenance, which suppresses probing entirely. Health is persisted, a newly created provider starts healthy, and a health state is read only by an administrator ([ADR 0018](./adr/0018-probe-derived-provider-isolation.md)).
13. **Provider allowlists and credential custom models**: A provider lists the upstream models it allows. A credential declares a bounded set of custom models, each naming at most one allowed model per bound provider, with exactly one default. After the request has resolved to one provider, the gateway freezes that provider's mapping into the request context, replaces a custom name with the upstream name, inserts the default when the model is absent, and refuses any other name. A custom model does not select the provider. Events, logs, and metrics do not carry either name ([ADR 0023](./adr/0023-credential-custom-models-over-provider-allowlists.md)).
14. **Cost ratios**: Every allowed model carries a cost ratio against one global baseline model chosen by an administrator. Moving the baseline rescales every ratio. Ratios are configuration only; nothing is computed from them yet ([ADR 0024](./adr/0024-cost-ratios-against-one-baseline-model.md)).

### Excluded

1. Application-layer protocol conversion, including conversion between WebSocket and SSE.
2. Cluster deployment, weighted traffic routing, and priority routing.
3. Application-layer scheduling: rerouting a request to a different provider, retries, request/response caching, weighted, priority, or latency-based upstream selection, load balancing, half-open trial traffic, proactive upstream termination, and disconnect-loss mitigation. Provider credentials are looked up directly for each new request or connection; there is no application-level credential cache. Admission counting belongs to the transport layer, not here ([ADR 0015](./adr/0015-layered-transport-admission.md)). Upstream health is not scheduling: a probe decides whether a provider is isolated, and isolation refuses new work rather than choosing where that work goes ([ADR 0018](./adr/0018-probe-derived-provider-isolation.md)).
4. Token parsing, usage billing, cost estimation, and reconciliation. A cost ratio is stored configuration, not an estimate.
5. A general role and permission system. Roles are a fixed set, and adding one is an architectural change.
6. Choosing an upstream by a request body field, response model rewriting, and multi-provider failover or retries. Mapping a custom model to the already-selected provider's allowed model, and inserting the credential's default model, are included.
7. A dashboard page, alert rules, notification channels, and a productized tracing exporter. An alert reads the exposition; the gateway does not evaluate or deliver one.
8. Per-provider and per-account metric dimensions, exact percentiles, and any token or usage metric. Provider and account series are a deliberate deferral: the cost when they are needed is series count, not a change in what a series means ([ADR 0017](./adr/0017-cardinality-bounded-observability.md)).
9. Aggregate allowances wider than one credential, monthly token quotas, and any accounting-based allowance. A credential carries the per-caller admission bounds; an account-wide aggregate belongs to the billing stage, which has no measurement to divide ([ADR 0015](./adr/0015-layered-transport-admission.md)).

## 9. Data Model

### Account

An account is the owner of data-plane credentials and the principal that signs into the control plane. It contains its identity, unique name, hashed password, role, enabled status, whether it is the bootstrap administrator, and creation time. Role is either `admin` or `user`. Status is either enabled or disabled.

Exactly one account is the bootstrap administrator. It is created from the configured administrator credentials when no account exists, and it can be neither disabled nor demoted, so a deployment cannot lock itself out of its own accounts.

### API credential

An API credential belongs to exactly one account and is what a data-plane caller presents. It contains its identity, owning account, display name, gateway-key lookup identifier, gateway-secret hash, enabled status, optional expiration, an optional default provider binding, an ordered set of allowed providers, and creation time. Status is either enabled or disabled.

A credential also carries its own admission bounds: a maximum concurrent request count, an optional maximum request rate, and a maximum number of long-lived WebSocket connections. Each is optional, and an absent bound is unbounded rather than zero.

A credential never carries a protocol of its own. The protocol belongs to the provider it resolves to, and the required downstream credential header is chosen from that provider.

### Custom model

A custom model belongs to exactly one credential. It contains a caller-facing name unique within the credential, whether it is the credential's default, and one or more targets. A target names one provider the credential is bound to and one model that provider allows; a provider appears at most once within a custom model. A credential holds at least one and at most 100 custom models, and exactly one is the default. The stored order is for stable round-trips and carries no priority or fallback meaning.

A custom model does not select a provider. A request freezes the credential's custom models for the one provider it already resolved, which bounds the frozen table by the same cap. Request preparation retains that table as a separate adapter context; transparent forwarding receives no model configuration. An allowed model that a custom model targets cannot be withdrawn, and a provider a custom model targets cannot be unbound, while the reference remains.

### Provider model and cost baseline

A provider model is one upstream model a provider allows. It contains an identity, the provider, the opaque upstream model name unique within that provider, a cost ratio, whether it is the baseline, and creation and change times. A provider allows at most 200 models. A model that is not listed cannot be reached through that provider.

A cost ratio is a positive exact decimal with at most six fractional digits, bounded above, measured against one global baseline model. At most one provider model is the baseline, and its ratio is exactly one. Choosing another baseline rescales every ratio atomically; a rescale that would leave the representable range changes nothing ([ADR 0024](./adr/0024-cost-ratios-against-one-baseline-model.md)).

### Provider and request snapshot

A provider record contains its identity, name, protocol type, endpoint, encrypted upstream credential, enabled status, and creation time. Protocol type is either OpenAI or Anthropic. Status is either enabled or disabled. A provider issues no credentials; it is purely an upstream configuration.

A provider also carries its own admission bounds: a maximum concurrent request count and an optional maximum request rate. Each is optional, and an absent bound is unbounded rather than zero. A bound of zero is refused at every layer, because it would forbid all traffic instead of bounding it.

A provider may also carry an optional health configuration: a probe path, a failure threshold, a probe interval, and a probe timeout. Without a probe path there is no probe and no isolation, and the other three are meaningless. A threshold of zero is refused, for the same reason a bound of zero is: it would isolate a provider immediately rather than describe when to isolate it.

Provider health is a state of healthy, isolated, or manual maintenance. It is persisted, so an isolation survives the restart that most often follows an incident, while a newly created provider starts healthy. Every transition is conditional on the state its writer observed, so a probe and an administrator cannot silently overwrite each other. Reading a health state and entering or leaving maintenance are administrator operations.

A new request resolves its credential, bounded bindings, owning account, selected provider, and bounded custom-model projection from one consistent database view, on reserved authentication capacity under one total lookup deadline. The view is released before hashing. A write committed before the view is visible; a concurrent edit may affect the next request. No database transaction is held during hashing or forwarding ([ADR 0021](./adr/0021-consistent-request-preparation-and-recoverable-key-rotation.md)). After credential verification and upstream-key decryption, the gateway creates an immutable, request-local snapshot containing the account identity, the credential identity, exactly one provider with its protocol type, endpoint, decrypted upstream credential and health state, and the admission bounds of both the credential and the selected provider. A request or WebSocket connection retains its snapshot until completion, so later account, credential, role, binding, health, or limit changes never alter admitted work.

### Admission layers

A request passes a global admission gate, then the selected provider's concurrency layer, then the credential's concurrency and rate layers. A WebSocket connection is additionally counted against the credential's long-lived connection bound for the whole connection. Every acquisition is non-blocking: an exhausted layer rejects the request immediately with a sanitized gateway error rather than waiting for capacity, and the rejection happens before any upstream is contacted. Rejected requests release everything already acquired at an earlier layer.

A concurrency layer is held for the whole HTTP/SSE exchange or the whole WebSocket connection and is released on every exit path, including cancellation. A rate layer admits a burst up to one interval's worth of requests and refuses a sustained rate above the bound. Counter state exists only for a provider or credential that carries a bound, so an unbounded dimension holds no per-entity state.

Layers are evaluated after authentication and route resolution, so a rejection costs one credential lookup and no upstream contact.

### Gateway credential

The external credential representation is `<key-id>.<secret>`. `key-id` is a random, non-secret lookup identifier. `secret` has at least 256 bits of entropy, is returned only at creation or rotation, and is never persisted in plaintext.

### Request log

A request-log record contains its identity, unique request ID, account ID, credential ID, provider ID, protocol type, transport type, normalized path without a query string, optional upstream status, start time, optional end time, and an optional sanitized error summary.

An absent end time means that no completion event was persisted; it does not prove that a connection is still active. An absent status means that an upstream HTTP response or WebSocket handshake was not received. Transport type is either HTTP or WebSocket.


### Persistence

Account names, gateway-key lookup identifiers, and request IDs are unique. Account, credential, provider, and request-log primary keys are database-generated, increasing positive integers. The internal request ID is generated before logging and remains separate from the request-log row ID because best-effort logging may drop a row. Request logs retain their account, credential, and provider associations, so a record referenced by logs cannot be deleted; disabling is the normal retirement operation. Lists use an increasing ID cursor, never page numbers or offsets. The schema declares no foreign keys: every reference is checked by the application inside the write transaction, and a delete that would orphan a reference is refused. Every table has a database-generated `id` primary key, and every column that orders rows within a parent is named `order_seq` ([ADR 0025](./adr/0025-application-enforced-references.md)). SQLite and PostgreSQL provide equivalent behavior, and timestamps use UTC. When no database URL is supplied, the process uses SQLite in the process data directory (`~/.tokenstream` unless overridden). The master key and the bootstrap administrator's password hash are files in that directory, not database rows.

## 10. Public Surfaces

### Data-plane API

The public data-plane surface mirrors the supported upstream endpoints:

| Endpoint | Authentication | Behavior |
| --- | --- | --- |
| `POST /v1/chat/completions` | Bearer gateway key | OpenAI HTTP/SSE passthrough |
| `POST /v1/responses` | Bearer gateway key | OpenAI HTTP/SSE passthrough |
| `GET /v1/responses` with WebSocket upgrade | Bearer gateway key | OpenAI bidirectional WebSocket passthrough |
| `POST /v1/messages` | `x-api-key` gateway key | Anthropic HTTP/SSE passthrough |

For successfully contacted upstreams, status, allowed end-to-end headers, and body are passed through. Tokenstream adds `x-request-id` if one is not already supplied by a trusted ingress; otherwise it generates its own internal ID and avoids trusting arbitrary external IDs for uniqueness.

### Administration session API

| Method and path | Purpose |
| --- | --- |
| `POST /admin/api/session` | Authenticate an account and set the session cookie |
| `DELETE /admin/api/session` | Revoke the current session |
| `GET /admin/api/session` | Return the current signed-in account, its role, and the CSRF token |

The sign-in request contains `{ "name": "...", "password": "..." }`. Responses never echo the password. The session response carries the signed-in account's name and role so a client renders only the surfaces that role may reach.

### Account administration API

Administrator only. A regular user receives `403`.

| Method and path | Purpose |
| --- | --- |
| `GET /admin/api/accounts?after_id=&limit=` | List redacted account summaries by increasing ID |
| `POST /admin/api/accounts` | Create an account, optionally with an initial password |
| `GET /admin/api/accounts/{id}` | Read one redacted account |
| `PATCH /admin/api/accounts/{id}` | Change name, password, role, or status |

Account creation returns a generated password only when the request supplied none. A request that sets a role other than the caller's own may not name the bootstrap administrator.

### API credential API

| Method and path | Purpose |
| --- | --- |
| `GET /admin/api/api-keys?after_id=&limit=&account_id=` | List redacted credential summaries by increasing ID |
| `POST /admin/api/api-keys` | Create a credential for an account and return its plaintext once |
| `GET /admin/api/api-keys/{id}` | Read one redacted credential with its bindings |
| `PATCH /admin/api/api-keys/{id}` | Change name, bindings, default provider, custom models, expiration, status, or admission bounds |
| `DELETE /admin/api/api-keys/{id}` | Delete an unreferenced credential; otherwise return `409` |
| `POST /admin/api/api-keys/{id}:rotate` | Replace the secret and return the new credential once |
| `POST /admin/api/api-keys/{id}:debug` | Evaluate one simulated admission for that credential |

A regular user reaches only its own credentials and may name only its own account. An administrator reaches every credential and may disable any of them. Neither can observe a plaintext that was already issued.

A debug check reads the credential, its account, and the bound providers, then applies conditions supplied only for that check. Each condition is `normal`, `network_error`, or `unreachable`. `normal` follows the stored status and health. `unreachable` refuses new work before any upstream contact. `network_error` is a single failed connect, with no retry and no connection. A condition is not written back to the provider. The check never selects a different bound provider when the chosen one is unavailable, and it never returns a credential secret. An optional `provider_id` selects the way a request header would; when it is absent, the credential's default is used, or else its first binding. An optional `message` of at most 4000 Unicode scalar values is the operator's turn. An optional `history` goes with that message and holds earlier user and assistant turns only. When the decision is to forward and a message is present, the control plane makes one non-streaming completion call to the selected provider and returns the model's text in `reply`. That call names the upstream model that the credential's default custom model maps to on the selected provider, as a gateway request without a model would. When the default has no target there, nothing is sent and `upstream_error` is `model_unavailable`. The provider's answer shows whether it accepted the stored upstream credential and the model. A refusal or a simulated network error does not open a connection. The call is not retried. `upstream_status` and `upstream_error` describe that one call; `upstream_error` is safe to show and does not contain a credential. The credential's owner and an administrator may run the check. A check on another account's credential is forbidden.

```json
{
  "provider_id": 1,
  "message": "hello",
  "history": [
    { "role": "user", "content": "earlier" },
    { "role": "assistant", "content": "reply" }
  ],
  "conditions": [
    { "provider_id": 1, "condition": "unreachable" },
    { "provider_id": 2, "condition": "normal" }
  ]
}
```

The response names the selected provider, the decision (`admit` or `refuse`), the data-plane code and status when the gateway itself would answer, and the strategy (`forward`, `refuse_new_work`, `fail_closed_transport`, `refuse_disabled`, `refuse_credential`, or `refuse_selection`). It also names the providers a real attempt would contact. `rerouted` and `persisted` are false. `would_contact_upstream` is true only when a real request would open one connection to the selected provider. `contacted_upstream` is true only when that completion call received a response status. `reply` is the model text from that call, or null when no text was returned.

Create request:

```json
{
  "name": "ci-runner",
  "account_id": 1,
  "provider_ids": [1, 2],
  "default_provider_id": 1,
  "expires_at": null,
  "status": "enabled",
  "models": [
    { "name": "coding", "is_default": true, "provider_model_ids": [11, 21] },
    { "name": "writing", "provider_model_ids": [22] }
  ]
}
```

The create and rotate responses include a one-time field, and later reads omit it:

```json
{
  "api_key": {
    "id": 1,
    "account_id": 1,
    "name": "ci-runner",
    "key_id": "key-id",
    "status": "enabled",
    "expires_at": null,
    "provider_ids": [1, 2],
    "default_provider_id": 1,
    "models": [
      {
        "name": "coding",
        "is_default": true,
        "targets": [
          { "provider_id": 1, "provider_model_id": 11, "upstream_model": "gpt-5.2-codex" },
          { "provider_id": 2, "provider_model_id": 21, "upstream_model": "claude-sonnet-4-5" }
        ]
      }
    ],
    "created_at": "2026-09-29T00:00:00Z"
  },
  "api_key_secret": "key-id.secret"
}
```

`provider_ids` is the allowed set in preference order and must be non-empty. `default_provider_id`, when present, must be a member of that set. A credential with exactly one allowed provider needs no selector.

`models` lists the custom models. Creation requires at least one, with exactly one marked `is_default`. Each names the allowed provider models it maps to, at most one per provider, each on a provider in `provider_ids`. An edit that names `models` replaces the whole set; an edit that changes `provider_ids` must leave every target on a provider that stays bound. A target that is not an allowed model returns `404 provider_model_not_found`, a target on an unbound provider returns `400 model_target_outside_providers`, and any other malformed set returns `400 invalid_request`.

### Provider administration API

| Method and path | Purpose |
| --- | --- |
| `GET /admin/api/providers?after_id=&limit=` | List redacted provider summaries by increasing ID |
| `POST /admin/api/providers` | Create a provider with one to 200 allowed models in one transaction |
| `POST /admin/api/providers/test-model` | Test one draft model with one authenticated completion |
| `GET /admin/api/providers/{id}` | Read redacted provider configuration |
| `PATCH /admin/api/providers/{id}` | Change name, endpoint, upstream key, status, admission bounds, or health configuration |
| `DELETE /admin/api/providers/{id}` | Delete an unreferenced provider; otherwise return `409` |
| `PUT /admin/api/providers/{id}/maintenance` | Enter manual maintenance |
| `DELETE /admin/api/providers/{id}/maintenance` | Leave manual maintenance |

Provider writes and model tests are administrator only. The test accepts the endpoint, protocol type, model, and either an upstream API key or the provider ID for a saved key at its stored endpoint and protocol. The response reports the outcome and upstream HTTP status when available. The console runs these checks sequentially under [ADR 0026](./adr/0026-provider-configuration-tests.md). Withdrawing the final model returns `409 provider_model_required`.

Create request:

```json
{
  "name": "primary-openai",
  "protocol_type": "openai",
  "endpoint": "https://api.openai.com",
  "upstream_api_key": "secret",
  "models": [{"upstream_model": "gpt-4o", "cost_ratio": "1"}],
  "status": "enabled"
}
```

Create response:

```json
{
  "id": 1,
  "name": "primary-openai",
  "protocol_type": "openai",
  "endpoint": "https://api.openai.com",
  "status": "enabled",
  "has_upstream_api_key": true,
  "created_at": "2026-09-27T00:00:00Z"
}
```

An upstream-key update is write-only and never returns the old or new plaintext. A provider is deleted only when no credential binding, custom-model target, request log, or the cost baseline references it; disabling is the normal retirement operation. Deleting a provider also removes the models it allows.

### Provider model and cost baseline API

| Method and path | Purpose |
| --- | --- |
| `GET /admin/api/providers/{id}/models` | List the models a provider allows, in stored order |
| `POST /admin/api/providers/{id}/models` | Allow one more upstream model with its cost ratio |
| `PATCH /admin/api/providers/{id}/models/{model_id}` | Rename an allowed model or change its cost ratio |
| `DELETE /admin/api/providers/{id}/models/{model_id}` | Withdraw an allowed model no custom model targets |
| `GET /admin/api/cost-baseline` | Read `{ "baseline": ... }`, which is `null` until one is chosen |
| `PUT /admin/api/cost-baseline` | Make an allowed model the baseline and rescale every ratio |

Reads are open to every signed-in account so a credential owner can choose targets. Writes are administrator only.

```json
{ "upstream_model": "gpt-5.2-codex", "cost_ratio": "2.5" }
```

A cost ratio is written and read as a decimal string, so it stays exact; a JSON number is also accepted on write. The baseline request is `{ "provider_model_id": 11 }`. A duplicate upstream name on one provider returns `409 provider_model_conflict`, more than the per-provider cap returns `409 provider_model_limit`, changing the baseline's ratio or withdrawing the baseline returns `409 provider_model_baseline`, withdrawing a targeted model returns `409 provider_model_in_use`, and a rescale out of range returns `409 cost_ratio_out_of_range`.

### Process settings API

| Method and path | Purpose |
| --- | --- |
| `GET /admin/api/settings` | List process settings with current values, secret flags, and whether a restart is required |
| `PATCH /admin/api/settings` | Change one or more settings |

Both are administrator only; a regular user receives `403`.

Reads never return secret values. Secret writes are write-only. The administrator password and master key take effect immediately; a master-key change re-encrypts stored upstream secrets. Master-key changes require durable private recovery storage. A pending change may be retried with the same key; another rotation is refused until the pending change or external-key acknowledgement is resolved. A conflicting key or unacknowledged external source returns `409 key_rotation_conflict`. Listen addresses, the database URL, pooling, hashing budgets, and data-plane bounds are persisted and apply on the next start.

### Request log API

`GET /admin/api/request-logs` accepts `after_id`, `limit`, `account_id`, `provider_id`, `transport_type`, `start_time_gte`, and `start_time_lt`. A regular user may read only rows for its own account. Results are ordered by `id ASC` and return rows with `id > after_id`; omit `after_id` to start from the beginning. The response contains `items` and `next_after_id`, set to the last returned ID or `null` when no rows are returned. `limit` defaults to 100 and cannot exceed 100. There are no page numbers, offsets, or total-page counts. The same cursor and limit rules apply to provider lists. Filter values remain fixed while advancing a cursor; callers restart from the beginning when filters change. The cursor is for list navigation, not a guaranteed change feed under concurrent writes.

### Operational exposition

`GET /metrics` on the control plane returns a text exposition of the fixed series described in the
observability constraint: completed exchanges by transport and coarse result, latency histograms with
cumulative buckets and their quantile boundaries, HTTP exchanges and WebSocket connections in flight,
per-subscriber attempted and dropped lifecycle events, and admission refusals by layer and reason.

The exposition is administrator-only. A regular account receives the same refusal it receives for any
other administrator surface, the response is not cacheable, and the data plane serves no metrics path at
all. A quantile over a series with no observation is reported as unknown rather than as zero, because a
zero latency percentile would be a wrong answer rather than an unavailable one, and the quantile series
is declared for every series so the shape of the exposition does not depend on traffic.

The detail of the series set, the label rules, the classification mapping, and where each fact is
recorded are in the [observability design](./modules/observability.md).

### Gateway errors

Gateway-generated failures use a small, stable envelope:

```json
{
  "error": {
    "code": "unsupported_route",
    "message": "The requested route is not available for this provider.",
    "request_id": "request-id"
  }
}
```

Core data-plane error codes are `invalid_gateway_credential`, `provider_disabled`, `provider_unhealthy`, `account_disabled`, `key_expired`, `no_provider_selected`, `model_not_allowed`, `model_unavailable`, `invalid_model_field`, `unsupported_route`, `invalid_upgrade`, `upstream_connect_failed`, `upstream_timeout`, `connection_limit_reached`, `resource_exhausted`, and `internal_error`. `model_not_allowed`, `model_unavailable`, and `invalid_model_field` are `400`. A name the credential does not declare, or a body that is not a JSON object, is not allowed; a custom model, or the default, with no target on the selected provider is unavailable; and a top-level `model` that cannot be read unambiguously, or that is not found inside the bounded prefix, is invalid. Each fails before that payload is forwarded. Invalid or duplicate credentials return `401`, unsupported routes or upgrades return `404` or `400` respectively, an unhealthy provider returns `503`, upstream connection failures return `502`, upstream timeouts return `504`, a full connection limit returns `503`, and exhausted hashing or database capacity for a new request returns `503` with `resource_exhausted`. A credential that resolves to no provider fails closed as `no_provider_selected` before any upstream contact. Provider deletion may additionally return the control-plane error `provider_in_use` with `409`; deleting a referenced account or credential returns `in_use`. Messages are sanitized. Once an upstream HTTP response is received — including a rejected WebSocket handshake — its status and body pass through and are not wrapped in this envelope. Connection failures that produce no upstream response use a sanitized gateway error. Invalid local input fails before upstream contact.

## 11. Module Map

Module designs live under [`modules/`](./modules/). Each document is the living design for one module: why it is shaped this way, core flows with failure branches, and invariants that must remain true. They reference this architecture for shared policy and do not restate it.

Key forks among alternatives are recorded as architecture decision records under [`adr/`](./adr/). A new architectural fork gets an ADR before this document changes. A repair that only enforces an existing decision belongs in the relevant module design.

Production modules have a closed, version-controlled classification and mechanically enforced dependency boundaries. A new, moved, or renamed module must be classified explicitly; an unclassified module, a source outside the declared module tree, an ambiguous internal dependency, or a forbidden dependency fails closed. The enforcement protects the component boundaries in this document rather than imposing a universal layer hierarchy: authentication may use persistence to create a snapshot, and composition may construct concrete services, while proxy forwarding remains independent of administration, request-log consumers, persistence implementations, and application-payload parsing. Lifecycle publication belongs to the event boundary; consumers project those facts without becoming dependencies of the proxy.

| Module | Document | Role |
| --- | --- | --- |
| Decisions | [`adr/`](./adr/) | Why the current rules were chosen among alternatives |
| Process | [`modules/process.md`](./modules/process.md) | Defaulted settings, listener binding, graceful shutdown |
| Authentication | [`modules/authentication.md`](./modules/authentication.md) | Gateway credential verification and immutable snapshots |
| Accounts and credentials | [`modules/credentials.md`](./modules/credentials.md) | Account ownership, credential lifecycle, provider bindings, and custom models |
| Model rewrite | [`modules/model-rewrite.md`](./modules/model-rewrite.md) | Custom-model replacement and default insertion after provider selection |
| Routing | [`modules/routing.md`](./modules/routing.md) | Allowlist decision over provider, method, path, and transport |
| Proxy | [`modules/proxy.md`](./modules/proxy.md) | HTTP/SSE streaming and bidirectional WebSocket relay |
| Providers | [`modules/providers.md`](./modules/providers.md) | Upstream configuration, allowed models and cost ratios, encrypted secrets, health, and online key rotation |
| Events | [`modules/events.md`](./modules/events.md) | The request-lifecycle sideband event bus and its bounded subscribers |
| Logging | [`modules/logging.md`](./modules/logging.md) | Bounded, non-blocking transport-metadata logging |
| Observability | [`modules/observability.md`](./modules/observability.md) | The bounded operational exposition and its result classification |
| Administration | [`modules/administration.md`](./modules/administration.md) | Control-plane session, APIs, administration page, and page presentation |

Recommended reading order after this document: the [ADR index](./adr/), then Process, Authentication, Accounts and credentials, Model rewrite, Routing, Proxy, Providers, Events, Logging, Observability, Administration. Provider health is designed inside the providers document rather than in a document of its own, because a provider's probe configuration, state machine, and invariants are one concern.

## 12. Verification

Transparency and safety are proven by tests, not assumed:

- HTTP/SSE and WebSocket contract tests demonstrate byte-preserving relay across arbitrary chunk fragmentation, unknown application fields, backpressure, cancellation, and abrupt disconnects.
- Security tests assert redaction, fail-closed behavior, and the absence of secrets from logs and API responses.
- Load tests demonstrate stable memory under the documented concurrency profile for mixed short requests and long-lived streams and enforce every queue, buffer, hashing, idle-connection, and semaphore bound.
- Admission tests demonstrate that an over-limit provider or credential is rejected immediately without queueing and without contacting an upstream, that the limit applies to long-lived connections for their whole lifetime, and that editing a limit never reaches work already admitted.
- Observability tests demonstrate that a refused request is recorded once as a rejection naming the layer that refused, that a completed exchange is recorded once under its transport and coarse result, that latency percentiles are derivable from bounded buckets over the whole exchange, and that the exposition carries no credential, account, provider, path, or query string and is refused to a regular account.
- A version-controlled manifest of pinned client and SDK versions, run against a controllable mock upstream, is the release compatibility gate; external live services are never the CI correctness dependency.
- Administration page reachability, sign-in, session restoration, credential handling, expiry, and sign-out are accepted through real browser interaction; a successful page build is never the release substitute for that interaction.
- Architecture checks discover the complete production module tree, reject unclassified or orphaned sources and unsupported internal path forms, and enforce the dependency directions above with deterministic diagnostics. They run locally, in continuous integration, and in the release gate.

A change is complete only when these layers pass:

1. **Architecture and unit tests:** production module discovery and dependency boundaries, credential parsing, hash verification, encryption round trips and tamper rejection, URI joining, route matrix, hop-by-hop header removal, redaction, cursor encoding, and state transitions.
2. **Repository tests:** migrations and identical behavioral tests against SQLite and PostgreSQL, including uniqueness and delete restrictions.
3. **HTTP contract tests:** byte-preserving request and response streams, unknown JSON fields, arbitrary chunk fragmentation, SSE splits, backpressure, cancellation, upstream errors, query preservation, credential replacement, and layered admission rejection before upstream contact.
4. **WebSocket contract tests:** successful and rejected handshakes, text/binary/fragmented messages, ping/pong, simultaneous traffic, close codes, abrupt disconnects, message bounds, and close propagation.
5. **Security tests:** no secrets or bodies in logs or API responses, disabled and rotated keys fail, cross-provider routes are rejected before upstream contact, and error sanitization survives hostile upstream text.
6. **Load tests:** documented default-hashing and declared-admission profiles for mixed short HTTP requests and long-lived HTTP/SSE and WebSocket sessions reach stable memory use, record success and rejection rates, latency percentiles, resident memory, file descriptors, and dropped logs, and respect every queue, buffer, semaphore, hashing, and idle-connection bound. A profile with per-provider and per-credential bounds configured demonstrates that shedding happens at the layer that is full. Raised hashing budgets must not substitute for default-configuration results.
7. **Compatibility gate:** run the version-controlled manifest of exact Codex CLI, OpenAI SDK, and Anthropic SDK versions against a controllable mock upstream. Live-provider smoke tests are optional and never the CI correctness dependency.
8. **Administration page checks:** the page's own logic is exercised directly, covering that a cursor is only ever paired with the conditions that produced it. Page reachability, sign-in, session restoration, credential handling, expiry, and sign-out are additionally accepted through real browser interaction against a running control plane, both with the page served by that plane and with the development server proxying the API. Those interactions are a release check: type checking or a successful build never substitutes for them.

Process-level smoke contracts start the production gateway, configure providers through its administration API, and exercise trusted and rejected certificates, HTTP/SSE, WebSocket, cancellation, overload, and bounded shutdown from both SIGINT and SIGTERM without external upstream services. These supplement the pinned-client and sustained-load gates; they do not replace them.

Module designs may add tests for their own boundary. They may not remove or weaken any of these layers.
