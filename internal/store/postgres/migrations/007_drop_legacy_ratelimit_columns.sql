-- Phase 4: Drop deprecated single-value rate-limit/quota columns and RateLimitPolicy.scope.
ALTER TABLE teams
    DROP COLUMN IF EXISTS default_rate_limit_policy,
    DROP COLUMN IF EXISTS default_quota_policy;

ALTER TABLE virtual_keys
    DROP COLUMN IF EXISTS rate_limit_policy,
    DROP COLUMN IF EXISTS quota_policy;

ALTER TABLE rate_limit_policies
    DROP COLUMN IF EXISTS scope;
