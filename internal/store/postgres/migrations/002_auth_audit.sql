-- C3: AuthN, Multi-team RBAC, Audit Logs, and Revision Snapshots for Rollback

CREATE TABLE IF NOT EXISTS cp_users (
    user_id           TEXT        PRIMARY KEY,
    username          TEXT        NOT NULL UNIQUE,
    email             TEXT        NOT NULL UNIQUE,
    password_hash     TEXT        NOT NULL DEFAULT '',
    oidc_subject      TEXT        UNIQUE,
    is_platform_admin BOOLEAN     NOT NULL DEFAULT FALSE,
    status            TEXT        NOT NULL CHECK (status IN ('ACTIVE', 'DISABLED')),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS cp_api_tokens (
    token_id     TEXT        PRIMARY KEY,
    user_id      TEXT        NOT NULL REFERENCES cp_users(user_id) ON DELETE CASCADE,
    name         TEXT        NOT NULL,
    token_hash   BYTEA       NOT NULL UNIQUE,
    scopes       TEXT[]      NOT NULL DEFAULT '{}',
    expires_at   TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
    audit_id      BIGSERIAL   PRIMARY KEY,
    occurred_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_user_id TEXT        NOT NULL,
    actor_type    TEXT        NOT NULL CHECK (actor_type IN ('USER', 'API_TOKEN', 'CRD_CONTROLLER', 'SYSTEM')),
    team_id       TEXT        NOT NULL DEFAULT '',
    action        TEXT        NOT NULL,
    resource_type TEXT        NOT NULL,
    resource_id   TEXT        NOT NULL,
    source_ip     TEXT        NOT NULL DEFAULT '',
    diff_redacted JSONB       NOT NULL DEFAULT '{}'::jsonb,
    result        TEXT        NOT NULL CHECK (result IN ('SUCCESS', 'DENIED', 'FAILED'))
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_time ON audit_logs (occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_team ON audit_logs (team_id, occurred_at DESC);

ALTER TABLE config_revisions
    ADD COLUMN IF NOT EXISTS snapshot_bundle_json JSONB;
