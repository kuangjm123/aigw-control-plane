-- Add VirtualKey lifetime budget cap (micros in PricingCatalog base_currency, NULL = unlimited).
ALTER TABLE virtual_keys
    ADD COLUMN IF NOT EXISTS lifetime_budget_micros BIGINT;
