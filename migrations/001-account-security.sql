-- Additive migration for an existing database; apply once before starting the new server.
-- Existing accounts are intentionally unverified. Users can request a verification link.
-- No existing password or order data is changed, and no emails are sent by this migration.
ALTER TABLE users
  ADD COLUMN email_verified_at DATETIME NULL,
  ADD COLUMN auth_version INT UNSIGNED NOT NULL DEFAULT 0,
  ADD COLUMN reset_token_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
  ADD COLUMN reset_expires_at DATETIME NULL,
  ADD COLUMN verification_token_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
  ADD COLUMN verification_expires_at DATETIME NULL,
  ADD UNIQUE KEY uq_users_reset_token (reset_token_hash),
  ADD UNIQUE KEY uq_users_verification_token (verification_token_hash);
