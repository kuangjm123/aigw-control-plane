-- Core control-plane schema (Config, Encrypted Secrets, NodeGrants, Revisions)

CREATE TABLE IF NOT EXISTS teams (
    team_id                   TEXT        PRIMARY KEY,
    display_name              TEXT        NOT NULL,
    status                    TEXT        NOT NULL CHECK (status IN ('ACTIVE', 'DISABLED')),
    default_rate_limit_policy TEXT        NOT NULL DEFAULT '',
    default_quota_policy      TEXT        NOT NULL DEFAULT '',
    source                    TEXT        NOT NULL DEFAULT 'UI_API',
    source_ref                TEXT        NOT NULL DEFAULT '',
    version                   BIGINT      NOT NULL DEFAULT 1,
    created_at                TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS team_members (
    team_id    TEXT        NOT NULL REFERENCES teams(team_id) ON DELETE CASCADE,
    member_id  TEXT        NOT NULL,
    user_id    TEXT        NOT NULL DEFAULT '',
    role       TEXT        NOT NULL CHECK (role IN ('ROLE_OWNER', 'ROLE_ADMIN', 'ROLE_MEMBER', 'ROLE_VIEWER')),
    status     TEXT        NOT NULL CHECK (status IN ('STATUS_ACTIVE', 'STATUS_DISABLED')),
    source     TEXT        NOT NULL DEFAULT 'UI_API',
    source_ref TEXT        NOT NULL DEFAULT '',
    version    BIGINT      NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (team_id, member_id)
);

CREATE TABLE IF NOT EXISTS secrets (
    name           TEXT        PRIMARY KEY,
    kind           TEXT        NOT NULL CHECK (kind IN ('GENERIC', 'TLS_CERTIFICATE', 'VALIDATION_CONTEXT')),
    purpose        TEXT        NOT NULL CHECK (purpose IN ('PROVIDER_CREDENTIAL', 'VK_HMAC', 'LISTENER_TLS', 'UPSTREAM_TLS', 'CLIENT_CA')),
    owner_team_id  TEXT        REFERENCES teams(team_id) ON DELETE RESTRICT,
    description    TEXT        NOT NULL DEFAULT '',
    active_version INTEGER     NOT NULL DEFAULT 1,
    source         TEXT        NOT NULL DEFAULT 'UI_API',
    source_ref     TEXT        NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS secret_versions (
    secret_name     TEXT        NOT NULL REFERENCES secrets(name) ON DELETE CASCADE,
    version         INTEGER     NOT NULL CHECK (version >= 1),
    key_id          TEXT        NOT NULL DEFAULT 'v1',
    nonce           BYTEA       NOT NULL,
    ciphertext      BYTEA       NOT NULL,
    payload_sha256  TEXT        NOT NULL,
    cert_not_before TIMESTAMPTZ,
    cert_not_after  TIMESTAMPTZ,
    cert_subject    TEXT        NOT NULL DEFAULT '',
    status          TEXT        NOT NULL CHECK (status IN ('ACTIVE', 'DRAINING', 'REVOKED')),
    created_by      TEXT        NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (secret_name, version)
);
CREATE INDEX IF NOT EXISTS idx_secret_versions_expiry ON secret_versions (cert_not_after) WHERE cert_not_after IS NOT NULL AND status = 'ACTIVE';

CREATE TABLE IF NOT EXISTS clusters (
    name                   TEXT        PRIMARY KEY,
    discovery_type         TEXT        NOT NULL CHECK (discovery_type IN ('STATIC', 'STRICT_DNS', 'EDS')),
    eds_service_name       TEXT        NOT NULL DEFAULT '',
    lb_policy              TEXT        NOT NULL CHECK (lb_policy IN ('ROUND_ROBIN', 'LEAST_REQUEST', 'RANDOM')),
    connect_timeout_ms     INTEGER     NOT NULL DEFAULT 3000 CHECK (connect_timeout_ms > 0),
    max_connections        INTEGER     NOT NULL DEFAULT 1024 CHECK (max_connections > 0),
    max_requests_per_conn  INTEGER     NOT NULL DEFAULT 0 CHECK (max_requests_per_conn >= 0),
    tls_enabled            BOOLEAN     NOT NULL DEFAULT TRUE,
    tls_sni                TEXT        NOT NULL DEFAULT '',
    tls_client_cert_secret TEXT        REFERENCES secrets(name) ON DELETE RESTRICT,
    tls_validation_secret  TEXT        REFERENCES secrets(name) ON DELETE RESTRICT,
    ai_provider            TEXT        NOT NULL DEFAULT '',
    ai_base_url            TEXT        NOT NULL DEFAULT '',
    ai_api_style           TEXT        NOT NULL DEFAULT '',
    ai_supports_streaming  BOOLEAN     NOT NULL DEFAULT TRUE,
    endpoints_json         JSONB       NOT NULL DEFAULT '[]'::jsonb,
    source                 TEXT        NOT NULL DEFAULT 'UI_API',
    source_ref             TEXT        NOT NULL DEFAULT '',
    version                BIGINT      NOT NULL DEFAULT 1,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS provider_pools (
    name          TEXT        PRIMARY KEY CHECK (name LIKE 'pool/%'),
    selection     TEXT        NOT NULL CHECK (selection IN ('TARGET_SELECTION_WEIGHTED_ROUND_ROBIN', 'TARGET_SELECTION_WEIGHTED_RANDOM')),
    targets_json  JSONB       NOT NULL,
    cooldown_json JSONB,
    source        TEXT        NOT NULL DEFAULT 'UI_API',
    source_ref    TEXT        NOT NULL DEFAULT '',
    version       BIGINT      NOT NULL DEFAULT 1,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fallback_policies (
    name                       TEXT      PRIMARY KEY CHECK (name LIKE 'fallback/%'),
    triggers                   TEXT[]    NOT NULL,
    target_refs                TEXT[]    NOT NULL DEFAULT '{}',
    max_attempts               INTEGER   NOT NULL CHECK (max_attempts >= 1),
    total_timeout_ms           BIGINT,
    per_try_timeout_ms         BIGINT,
    respect_retry_after        BOOLEAN   NOT NULL DEFAULT FALSE,
    max_retry_after_ms         BIGINT,
    allow_retry_non_idempotent BOOLEAN   NOT NULL DEFAULT FALSE,
    retriable_status_codes     INTEGER[] NOT NULL DEFAULT '{}',
    source                     TEXT      NOT NULL DEFAULT 'UI_API',
    source_ref                 TEXT      NOT NULL DEFAULT '',
    version                    BIGINT    NOT NULL DEFAULT 1,
    created_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS rate_limit_policies (
    name                 TEXT    PRIMARY KEY CHECK (name LIKE 'ratelimit/%'),
    scope                TEXT    NOT NULL,
    qpm                  BIGINT,
    tpm                  BIGINT,
    concurrency          INTEGER,
    failure_mode         TEXT    NOT NULL CHECK (failure_mode IN ('FAIL_OPEN', 'FAIL_CLOSED')),
    operation_timeout_ms BIGINT,
    estimation           TEXT    NOT NULL DEFAULT 'ESTIMATION_CHARS_DIV_4',
    backend              TEXT    NOT NULL CHECK (backend IN ('BACKEND_REDIS', 'BACKEND_LOCAL')),
    source               TEXT    NOT NULL DEFAULT 'UI_API',
    source_ref           TEXT    NOT NULL DEFAULT '',
    version              BIGINT  NOT NULL DEFAULT 1,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS quota_policies (
    name            TEXT    PRIMARY KEY CHECK (name LIKE 'quota/%'),
    period          TEXT    NOT NULL,
    timezone        TEXT    NOT NULL DEFAULT 'UTC',
    unit            TEXT    NOT NULL,
    currency        TEXT    NOT NULL DEFAULT '',
    hard_limit      BIGINT  NOT NULL CHECK (hard_limit > 0),
    soft_limit      BIGINT,
    max_reservation BIGINT  NOT NULL CHECK (max_reservation > 0),
    failure_mode    TEXT    NOT NULL CHECK (failure_mode IN ('FAIL_OPEN', 'FAIL_CLOSED')),
    source          TEXT    NOT NULL DEFAULT 'UI_API',
    source_ref      TEXT    NOT NULL DEFAULT '',
    version         BIGINT  NOT NULL DEFAULT 1,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS route_configs (
    name               TEXT        PRIMARY KEY,
    virtual_hosts_json JSONB       NOT NULL,
    source             TEXT        NOT NULL DEFAULT 'UI_API',
    source_ref         TEXT        NOT NULL DEFAULT '',
    version            BIGINT      NOT NULL DEFAULT 1,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS virtual_keys (
    key_id               TEXT        PRIMARY KEY CHECK (key_id ~ '^vk_[a-z0-9_]{5,29}$'),
    display_name         TEXT        NOT NULL DEFAULT '',
    team_id              TEXT        NOT NULL,
    member_id            TEXT        NOT NULL,
    status               TEXT        NOT NULL CHECK (status IN ('STATUS_ACTIVE', 'STATUS_DISABLED')),
    verifier_algorithm   TEXT        NOT NULL DEFAULT 'ALGORITHM_HMAC_SHA256',
    verifier_version     INTEGER     NOT NULL DEFAULT 1 CHECK (verifier_version >= 1),
    verifier_secret_name TEXT        NOT NULL REFERENCES secrets(name) ON DELETE RESTRICT,
    verifier_digest      BYTEA       NOT NULL CHECK (octet_length(verifier_digest) = 32),
    allowed_models       TEXT[]      NOT NULL DEFAULT '{}',
    allowed_routes       TEXT[]      NOT NULL DEFAULT '{}',
    rate_limit_policy    TEXT        REFERENCES rate_limit_policies(name) ON DELETE RESTRICT,
    quota_policy         TEXT        REFERENCES quota_policies(name) ON DELETE RESTRICT,
    expires_at           TIMESTAMPTZ,
    version              BIGINT      NOT NULL DEFAULT 1,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (team_id, member_id) REFERENCES team_members(team_id, member_id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_virtual_keys_team ON virtual_keys (team_id, member_id);

CREATE TABLE IF NOT EXISTS node_grants (
    grant_id           TEXT        PRIMARY KEY,
    peer_identity      TEXT        NOT NULL UNIQUE,
    allowed_node_ids   TEXT[]      NOT NULL DEFAULT '{}',
    allowed_teams      TEXT[]      NOT NULL DEFAULT '{}',
    allowed_clusters   TEXT[]      NOT NULL DEFAULT '{}',
    route_config_names TEXT[]      NOT NULL DEFAULT '{ai_routes}',
    listener_secrets   TEXT[]      NOT NULL DEFAULT '{}',
    description        TEXT        NOT NULL DEFAULT '',
    source             TEXT        NOT NULL DEFAULT 'UI_API',
    source_ref         TEXT        NOT NULL DEFAULT '',
    version            BIGINT      NOT NULL DEFAULT 1,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS config_revisions (
    revision   BIGSERIAL   PRIMARY KEY,
    actor      TEXT        NOT NULL,
    source     TEXT        NOT NULL,
    summary    TEXT        NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS node_sync_status (
    node_id          TEXT        PRIMARY KEY,
    node_cluster     TEXT        NOT NULL DEFAULT '',
    peer_identity    TEXT        NOT NULL DEFAULT '',
    cp_instance_id   TEXT        NOT NULL,
    connected        BOOLEAN     NOT NULL DEFAULT FALSE,
    type_states_json JSONB       NOT NULL DEFAULT '{}'::jsonb,
    last_seen_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
