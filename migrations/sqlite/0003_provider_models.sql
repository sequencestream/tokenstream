-- Provider model allowlists, cost ratios, and credential-scoped custom models.
-- Referential integrity moves to the application: tables that carried foreign
-- keys are rebuilt without them, every table gains an auto-increment identity,
-- and ordering columns are named order_seq. Account-owned model aliases are
-- removed without migration.

DROP TABLE ts_model_alias_target;
DROP TABLE ts_model_alias;

CREATE TABLE ts_request_log_rebuilt (
    -- Metadata-only record of one proxy exchange.
    id                INTEGER PRIMARY KEY AUTOINCREMENT, -- Request-log identity.
    request_id        TEXT NOT NULL UNIQUE, -- Unique request identifier.
    account_id        INTEGER NOT NULL, -- Account that owned the credential.
    api_key_id        INTEGER NOT NULL, -- Credential that authenticated the request.
    provider_id       INTEGER NOT NULL, -- Provider that the request resolved to.
    protocol_type     TEXT NOT NULL, -- openai or anthropic.
    transport_type    TEXT NOT NULL, -- http or websocket.
    path              TEXT NOT NULL, -- Normalized path without a query string.
    status_code       INTEGER, -- Optional upstream HTTP status or handshake outcome.
    start_time        INTEGER NOT NULL, -- Start time as Unix milliseconds.
    end_time          INTEGER, -- Optional completion time as Unix milliseconds; absent means no completion was persisted.
    error_msg         TEXT, -- Optional sanitized error summary.
    CONSTRAINT ts_request_log_protocol_type_check CHECK (protocol_type IN ('openai', 'anthropic')),
    CONSTRAINT ts_request_log_transport_type_check CHECK (transport_type IN ('http', 'websocket'))
);
INSERT INTO sqlite_sequence (name, seq)
    SELECT 'ts_request_log_rebuilt', seq FROM sqlite_sequence WHERE name = 'ts_request_log';
INSERT INTO ts_request_log_rebuilt (
    id, request_id, account_id, api_key_id, provider_id, protocol_type, transport_type,
    path, status_code, start_time, end_time, error_msg
)
SELECT id, request_id, account_id, api_key_id, provider_id, protocol_type, transport_type,
       path, status_code, start_time, end_time, error_msg
FROM ts_request_log;
DROP TABLE ts_request_log;
ALTER TABLE ts_request_log_rebuilt RENAME TO ts_request_log;
CREATE INDEX ts_request_log_start_time_idx ON ts_request_log (start_time, id);
CREATE INDEX ts_request_log_provider_id_idx ON ts_request_log (provider_id, id);
CREATE INDEX ts_request_log_account_id_idx ON ts_request_log (account_id, id);
CREATE INDEX ts_request_log_api_key_id_idx ON ts_request_log (api_key_id, id);

CREATE TABLE ts_api_key_provider_rebuilt (
    -- Ordered provider bindings for a credential.
    id            INTEGER PRIMARY KEY AUTOINCREMENT, -- Binding identity.
    api_key_id    INTEGER NOT NULL, -- Bound credential.
    provider_id   INTEGER NOT NULL, -- Bound provider.
    order_seq     INTEGER NOT NULL, -- Order among this credential's bindings.
    UNIQUE (api_key_id, provider_id),
    UNIQUE (api_key_id, order_seq)
);
INSERT INTO ts_api_key_provider_rebuilt (api_key_id, provider_id, order_seq)
SELECT api_key_id, provider_id, position
FROM ts_api_key_provider
ORDER BY api_key_id, position;
DROP TABLE ts_api_key_provider;
ALTER TABLE ts_api_key_provider_rebuilt RENAME TO ts_api_key_provider;
CREATE INDEX ts_api_key_provider_provider_id_idx ON ts_api_key_provider (provider_id);

CREATE TABLE ts_api_key_rebuilt (
    -- Account-owned data-plane credential.
    id                        INTEGER PRIMARY KEY AUTOINCREMENT, -- Credential identity.
    account_id                INTEGER NOT NULL, -- Owning account.
    name                      TEXT NOT NULL, -- Display name.
    key_id                    TEXT NOT NULL UNIQUE, -- Gateway-key lookup identifier.
    secret_hash               TEXT NOT NULL, -- Hash of the gateway secret.
    status                    TEXT NOT NULL, -- enabled or disabled.
    default_provider_id       INTEGER, -- Optional default provider binding.
    expires_at                INTEGER, -- Optional expiration as Unix milliseconds.
    max_concurrent_requests   INTEGER, -- Optional concurrent-request admission bound.
    max_requests_per_second   INTEGER, -- Optional request-rate admission bound.
    max_websockets            INTEGER, -- Optional bound on long-lived WebSocket connections.
    created_at                INTEGER NOT NULL, -- Creation time as Unix milliseconds.
    CONSTRAINT ts_api_key_status_check CHECK (status IN ('enabled', 'disabled')),
    CONSTRAINT ts_api_key_max_concurrent_requests_check CHECK (max_concurrent_requests IS NULL OR max_concurrent_requests > 0),
    CONSTRAINT ts_api_key_max_requests_per_second_check CHECK (max_requests_per_second IS NULL OR max_requests_per_second > 0),
    CONSTRAINT ts_api_key_max_websockets_check CHECK (max_websockets IS NULL OR max_websockets > 0)
);
INSERT INTO sqlite_sequence (name, seq)
    SELECT 'ts_api_key_rebuilt', seq FROM sqlite_sequence WHERE name = 'ts_api_key';
INSERT INTO ts_api_key_rebuilt (
    id, account_id, name, key_id, secret_hash, status, default_provider_id, expires_at,
    max_concurrent_requests, max_requests_per_second, max_websockets, created_at
)
SELECT id, account_id, name, key_id, secret_hash, status, default_provider_id, expires_at,
       max_concurrent_requests, max_requests_per_second, max_websockets, created_at
FROM ts_api_key;
DROP TABLE ts_api_key;
ALTER TABLE ts_api_key_rebuilt RENAME TO ts_api_key;
CREATE INDEX ts_api_key_account_id_idx ON ts_api_key (account_id, id);
CREATE INDEX ts_api_key_default_provider_id_idx ON ts_api_key (default_provider_id);

CREATE TABLE ts_legacy_gateway_key_rebuilt (
    -- Staging for credentials that predate accounts. Empty on a fresh database.
    id                INTEGER PRIMARY KEY AUTOINCREMENT, -- Staged credential identity.
    provider_id       INTEGER NOT NULL UNIQUE, -- Provider the staged credential belonged to.
    key_id            TEXT NOT NULL UNIQUE, -- Gateway-key lookup identifier to preserve.
    secret_hash       TEXT NOT NULL -- Hash of the gateway secret to preserve.
);
INSERT INTO ts_legacy_gateway_key_rebuilt (provider_id, key_id, secret_hash)
SELECT provider_id, key_id, secret_hash FROM ts_legacy_gateway_key ORDER BY provider_id;
DROP TABLE ts_legacy_gateway_key;
ALTER TABLE ts_legacy_gateway_key_rebuilt RENAME TO ts_legacy_gateway_key;

CREATE TABLE ts_provider_model (
    -- Model a provider allows, with its cost ratio against the baseline model.
    id                INTEGER PRIMARY KEY AUTOINCREMENT, -- Provider model identity.
    provider_id       INTEGER NOT NULL, -- Provider that serves the model.
    upstream_model    TEXT NOT NULL, -- Upstream model name sent to the provider.
    cost_ratio_ppm    INTEGER NOT NULL, -- Cost ratio against the baseline model, in millionths.
    is_baseline       INTEGER NOT NULL DEFAULT 0, -- Whether this is the global baseline model.
    order_seq         INTEGER NOT NULL, -- Order among this provider's models.
    created_at        INTEGER NOT NULL, -- Creation time as Unix microseconds.
    updated_at        INTEGER NOT NULL, -- Last change time as Unix microseconds.
    UNIQUE (provider_id, upstream_model),
    UNIQUE (provider_id, order_seq),
    CONSTRAINT ts_provider_model_cost_ratio_ppm_check CHECK (cost_ratio_ppm > 0 AND cost_ratio_ppm <= 1000000000000),
    CONSTRAINT ts_provider_model_is_baseline_check CHECK (is_baseline IN (0, 1)),
    CONSTRAINT ts_provider_model_baseline_ratio_check CHECK (is_baseline = 0 OR cost_ratio_ppm = 1000000)
);

CREATE UNIQUE INDEX ts_provider_model_baseline_idx ON ts_provider_model (is_baseline) WHERE is_baseline = 1;

CREATE TABLE ts_api_key_model (
    -- Caller-facing custom model name configured on a credential.
    id            INTEGER PRIMARY KEY AUTOINCREMENT, -- Custom model identity.
    api_key_id    INTEGER NOT NULL, -- Credential that owns the custom model.
    name          TEXT NOT NULL, -- Caller-facing model name, unique within the credential.
    is_default    INTEGER NOT NULL DEFAULT 0, -- Whether a request without a model uses this one.
    order_seq     INTEGER NOT NULL, -- Order among this credential's custom models.
    created_at    INTEGER NOT NULL, -- Creation time as Unix microseconds.
    UNIQUE (api_key_id, name),
    UNIQUE (api_key_id, order_seq),
    CONSTRAINT ts_api_key_model_is_default_check CHECK (is_default IN (0, 1))
);

CREATE UNIQUE INDEX ts_api_key_model_default_idx ON ts_api_key_model (api_key_id) WHERE is_default = 1;

CREATE TABLE ts_api_key_model_target (
    -- Provider model a custom model resolves to on one provider.
    id                  INTEGER PRIMARY KEY AUTOINCREMENT, -- Target identity.
    api_key_model_id    INTEGER NOT NULL, -- Custom model that owns the target.
    provider_id         INTEGER NOT NULL, -- Provider of the target model; at most one per custom model.
    provider_model_id   INTEGER NOT NULL, -- Provider model the custom model resolves to.
    order_seq           INTEGER NOT NULL, -- Presentation order without routing semantics.
    UNIQUE (api_key_model_id, provider_id),
    UNIQUE (api_key_model_id, order_seq)
);

CREATE INDEX ts_api_key_model_target_provider_model_id_idx ON ts_api_key_model_target (provider_model_id);
CREATE INDEX ts_api_key_model_target_provider_id_idx ON ts_api_key_model_target (provider_id);
