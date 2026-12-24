-- Dynamic downstream ingress listeners compiled to Envoy LDS.

CREATE TABLE IF NOT EXISTS listeners (
    name                       TEXT PRIMARY KEY,
    address                    TEXT        NOT NULL DEFAULT '0.0.0.0',
    port                       INTEGER     NOT NULL,
    protocol                   TEXT        NOT NULL DEFAULT 'HTTP',
    route_config_name          TEXT        NOT NULL,
    server_names               TEXT[]      NOT NULL DEFAULT '{}',
    tls_cert_secret            TEXT,
    client_ca_secret           TEXT,
    require_client_cert        BOOLEAN     NOT NULL DEFAULT FALSE,
    enable_ai_gateway          BOOLEAN     NOT NULL DEFAULT TRUE,
    request_timeout_ms         BIGINT      NOT NULL DEFAULT 60000,
    idle_timeout_ms            BIGINT      NOT NULL DEFAULT 60000,
    max_concurrent_connections INTEGER     NOT NULL DEFAULT 4096,
    source                     TEXT        NOT NULL DEFAULT 'UI_API',
    source_ref                 TEXT        NOT NULL DEFAULT '',
    version                    BIGINT      NOT NULL DEFAULT 1,
    created_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
