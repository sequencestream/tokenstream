-- Provider model allowlists, cost ratios, and credential-scoped custom models.
-- Referential integrity moves to the application: every foreign key is dropped,
-- every table gains an auto-increment identity, and ordering columns are named
-- order_seq. Account-owned model aliases are removed without migration.

DROP TABLE ts_model_alias_target;
DROP TABLE ts_model_alias;

DO $$
DECLARE
    constraint_row record;
BEGIN
    FOR constraint_row IN
        SELECT c.conrelid::regclass AS table_name, c.conname AS constraint_name
        FROM pg_constraint c
        JOIN pg_class t ON t.oid = c.conrelid
        WHERE c.contype = 'f'
          AND t.relname IN ('ts_api_key', 'ts_api_key_provider', 'ts_request_log', 'ts_legacy_gateway_key')
          AND t.relnamespace = to_regnamespace(current_schema())
    LOOP
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', constraint_row.table_name, constraint_row.constraint_name);
    END LOOP;
END
$$;

CREATE INDEX ts_request_log_api_key_id_idx ON ts_request_log (api_key_id, id);
CREATE INDEX ts_api_key_default_provider_id_idx ON ts_api_key (default_provider_id);

ALTER TABLE ts_api_key_provider DROP CONSTRAINT ts_api_key_provider_pkey;
ALTER TABLE ts_api_key_provider ADD COLUMN id BIGINT GENERATED ALWAYS AS IDENTITY;
ALTER TABLE ts_api_key_provider ADD CONSTRAINT ts_api_key_provider_pkey PRIMARY KEY (id);
ALTER TABLE ts_api_key_provider RENAME COLUMN position TO order_seq;
ALTER TABLE ts_api_key_provider ADD CONSTRAINT ts_api_key_provider_api_key_id_provider_id_key UNIQUE (api_key_id, provider_id);
ALTER TABLE ts_api_key_provider ADD CONSTRAINT ts_api_key_provider_api_key_id_order_seq_key UNIQUE (api_key_id, order_seq);

COMMENT ON COLUMN ts_api_key_provider.id IS 'Binding identity.';
COMMENT ON COLUMN ts_api_key_provider.order_seq IS 'Order among this credential''s bindings.';

ALTER TABLE ts_legacy_gateway_key DROP CONSTRAINT ts_legacy_gateway_key_pkey;
ALTER TABLE ts_legacy_gateway_key ADD COLUMN id BIGINT GENERATED ALWAYS AS IDENTITY;
ALTER TABLE ts_legacy_gateway_key ADD CONSTRAINT ts_legacy_gateway_key_pkey PRIMARY KEY (id);
ALTER TABLE ts_legacy_gateway_key ADD CONSTRAINT ts_legacy_gateway_key_provider_id_key UNIQUE (provider_id);

COMMENT ON COLUMN ts_legacy_gateway_key.id IS 'Staged credential identity.';

CREATE TABLE ts_provider_model (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    provider_id       BIGINT NOT NULL,
    upstream_model    TEXT NOT NULL,
    cost_ratio_ppm    BIGINT NOT NULL,
    is_baseline       BOOLEAN NOT NULL DEFAULT FALSE,
    order_seq         BIGINT NOT NULL,
    created_at        BIGINT NOT NULL,
    updated_at        BIGINT NOT NULL,
    UNIQUE (provider_id, upstream_model),
    UNIQUE (provider_id, order_seq)
);

CREATE UNIQUE INDEX ts_provider_model_baseline_idx ON ts_provider_model ((is_baseline)) WHERE is_baseline = TRUE;

ALTER TABLE ts_provider_model ADD CONSTRAINT ts_provider_model_cost_ratio_ppm_check CHECK (cost_ratio_ppm > 0 AND cost_ratio_ppm <= 1000000000000);
ALTER TABLE ts_provider_model ADD CONSTRAINT ts_provider_model_baseline_ratio_check CHECK (is_baseline = FALSE OR cost_ratio_ppm = 1000000);

COMMENT ON TABLE ts_provider_model IS 'Model a provider allows, with its cost ratio against the baseline model.';
COMMENT ON COLUMN ts_provider_model.id IS 'Provider model identity.';
COMMENT ON COLUMN ts_provider_model.provider_id IS 'Provider that serves the model.';
COMMENT ON COLUMN ts_provider_model.upstream_model IS 'Upstream model name sent to the provider.';
COMMENT ON COLUMN ts_provider_model.cost_ratio_ppm IS 'Cost ratio against the baseline model, in millionths.';
COMMENT ON COLUMN ts_provider_model.is_baseline IS 'Whether this is the global baseline model.';
COMMENT ON COLUMN ts_provider_model.order_seq IS 'Order among this provider''s models.';
COMMENT ON COLUMN ts_provider_model.created_at IS 'Creation time as Unix microseconds.';
COMMENT ON COLUMN ts_provider_model.updated_at IS 'Last change time as Unix microseconds.';

CREATE TABLE ts_api_key_model (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    api_key_id    BIGINT NOT NULL,
    name          TEXT NOT NULL,
    is_default    BOOLEAN NOT NULL DEFAULT FALSE,
    order_seq     BIGINT NOT NULL,
    created_at    BIGINT NOT NULL,
    UNIQUE (api_key_id, name),
    UNIQUE (api_key_id, order_seq)
);

CREATE UNIQUE INDEX ts_api_key_model_default_idx ON ts_api_key_model (api_key_id) WHERE is_default = TRUE;

COMMENT ON TABLE ts_api_key_model IS 'Caller-facing custom model name configured on a credential.';
COMMENT ON COLUMN ts_api_key_model.id IS 'Custom model identity.';
COMMENT ON COLUMN ts_api_key_model.api_key_id IS 'Credential that owns the custom model.';
COMMENT ON COLUMN ts_api_key_model.name IS 'Caller-facing model name, unique within the credential.';
COMMENT ON COLUMN ts_api_key_model.is_default IS 'Whether a request without a model uses this one.';
COMMENT ON COLUMN ts_api_key_model.order_seq IS 'Order among this credential''s custom models.';
COMMENT ON COLUMN ts_api_key_model.created_at IS 'Creation time as Unix microseconds.';

CREATE TABLE ts_api_key_model_target (
    id                  BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    api_key_model_id    BIGINT NOT NULL,
    provider_id         BIGINT NOT NULL,
    provider_model_id   BIGINT NOT NULL,
    order_seq           BIGINT NOT NULL,
    UNIQUE (api_key_model_id, provider_id),
    UNIQUE (api_key_model_id, order_seq)
);

CREATE INDEX ts_api_key_model_target_provider_model_id_idx ON ts_api_key_model_target (provider_model_id);
CREATE INDEX ts_api_key_model_target_provider_id_idx ON ts_api_key_model_target (provider_id);

COMMENT ON TABLE ts_api_key_model_target IS 'Provider model a custom model resolves to on one provider.';
COMMENT ON COLUMN ts_api_key_model_target.id IS 'Target identity.';
COMMENT ON COLUMN ts_api_key_model_target.api_key_model_id IS 'Custom model that owns the target.';
COMMENT ON COLUMN ts_api_key_model_target.provider_id IS 'Provider of the target model; at most one per custom model.';
COMMENT ON COLUMN ts_api_key_model_target.provider_model_id IS 'Provider model the custom model resolves to.';
COMMENT ON COLUMN ts_api_key_model_target.order_seq IS 'Presentation order without routing semantics.';
