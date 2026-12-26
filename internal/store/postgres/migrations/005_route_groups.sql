-- RouteGroups (intelligent routing groups), Git-style immutable version history,
-- and 7-day decision RouteTrace storage for Live Trace & Historical Replay.

CREATE TABLE IF NOT EXISTS route_groups (
    storage_key TEXT PRIMARY KEY, -- id (platform) or team_id || '/' || id (team-scoped)
    id          TEXT        NOT NULL,
    team_id     TEXT        NOT NULL DEFAULT '',
    spec_json   JSONB       NOT NULL,
    source      TEXT        NOT NULL DEFAULT 'UI_API',
    source_ref  TEXT        NOT NULL DEFAULT '',
    version     BIGINT      NOT NULL DEFAULT 1,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (team_id, id)
);

CREATE TABLE IF NOT EXISTS route_group_history (
    storage_key TEXT        NOT NULL,
    group_id    TEXT        NOT NULL,
    team_id     TEXT        NOT NULL DEFAULT '',
    version     BIGINT      NOT NULL,
    actor       TEXT        NOT NULL DEFAULT '',
    summary     TEXT        NOT NULL DEFAULT '',
    spec_json   JSONB       NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (storage_key, version)
);

CREATE INDEX IF NOT EXISTS idx_route_group_history_created ON route_group_history (storage_key, version DESC);

CREATE TABLE IF NOT EXISTS route_traces (
    seq         BIGSERIAL   PRIMARY KEY,
    trace_id    TEXT        NOT NULL UNIQUE,
    group_id    TEXT        NOT NULL,
    team_id     TEXT        NOT NULL DEFAULT '',
    occurred_at TIMESTAMPTZ NOT NULL,
    trace_json  JSONB       NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_route_traces_group_time ON route_traces (group_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_route_traces_time ON route_traces (occurred_at DESC);
