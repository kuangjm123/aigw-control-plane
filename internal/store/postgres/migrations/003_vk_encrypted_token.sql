-- Optional AES-256-GCM encrypted token vault for strict owner self-reveal on
-- the "My Virtual Keys" page. Never pushed to data plane nodes.

ALTER TABLE virtual_keys
    ADD COLUMN IF NOT EXISTS token_key_id     TEXT  NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS token_nonce      BYTEA,
    ADD COLUMN IF NOT EXISTS token_ciphertext BYTEA;
