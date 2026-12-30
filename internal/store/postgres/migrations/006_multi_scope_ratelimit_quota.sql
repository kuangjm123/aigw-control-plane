-- Multi-scope hierarchical rate-limit & quota extensions (v4 Phase 1)

ALTER TABLE teams
    ADD COLUMN IF NOT EXISTS priority            TEXT   NOT NULL DEFAULT 'PRIORITY_P1_NORMAL',
    ADD COLUMN IF NOT EXISTS rate_limit_policies TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS quota_policies      TEXT[] NOT NULL DEFAULT '{}';

ALTER TABLE team_members
    ADD COLUMN IF NOT EXISTS rate_limit_policies TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS quota_policies      TEXT[] NOT NULL DEFAULT '{}';

ALTER TABLE virtual_keys
    ADD COLUMN IF NOT EXISTS rate_limit_policies TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS priority_override   TEXT   NOT NULL DEFAULT '';

ALTER TABLE rate_limit_policies
    ADD COLUMN IF NOT EXISTS burst            BIGINT,
    ADD COLUMN IF NOT EXISTS model_match_json JSONB,
    ADD COLUMN IF NOT EXISTS enforcement_mode TEXT NOT NULL DEFAULT 'ENFORCEMENT_ENFORCE';

ALTER TABLE quota_policies
    ADD COLUMN IF NOT EXISTS enforcement_mode                   TEXT    NOT NULL DEFAULT 'ENFORCEMENT_ENFORCE',
    ADD COLUMN IF NOT EXISTS allow_bounded_overdraft_on_failure BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS total_overdraft_budget             BIGINT;
