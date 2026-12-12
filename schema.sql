-- Fresh database schema. Run as a schema administrator, not as the app account.
-- For an existing database, follow HARDENING.md; CREATE IF NOT EXISTS does not migrate it.
CREATE TABLE IF NOT EXISTS users (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(120) NOT NULL,
  email VARCHAR(254) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  email_verified_at DATETIME NULL,
  auth_version INT UNSIGNED NOT NULL DEFAULT 0,
  reset_token_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
  reset_expires_at DATETIME NULL,
  verification_token_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
  verification_expires_at DATETIME NULL,
  UNIQUE KEY uq_users_reset_token (reset_token_hash),
  UNIQUE KEY uq_users_verification_token (verification_token_hash),
  UNIQUE KEY uq_users_email (email)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS orders (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT UNSIGNED NULL,
  total_price DECIMAL(12,2) NOT NULL,
  status VARCHAR(32) NOT NULL,
  stripe_payment_intent_id VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  created_at DATETIME NOT NULL,
  UNIQUE KEY uq_orders_payment (stripe_payment_intent_id),
  CONSTRAINT fk_orders_user FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB;
