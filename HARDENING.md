# Security hardening and deployment

This copy implements the non-optional application hardening checklist. The original ZIP and other workspace projects were not modified. Sentinel SOC is explicitly out of scope and was not accessed or changed. MFA is not implemented.

## Implemented

- Exact configured HTTPS Origin checking on every browser POST, with the request path declared before validation. Only the Stripe webhook is exempt; it requires a valid, timestamp-checked Stripe signature over the untouched request bytes.
- HTTP CSP, no inline JavaScript or HTML event handlers, explicit public-file allowlist, route-specific methods, JSON content types, no-store responses and existing transport/security headers.
- Argon2id with explicit parameters, server-side complexity/length checks, IP and normalized-account throttling, dummy verification for nonexistent accounts, and identical signup responses for new/duplicate emails. These mitigate timing differences; they do not claim constant-time network/database behavior.
- Pwned Passwords range screening: only five SHA-1 hash characters are sent with response padding. Full passwords and hashes are never transmitted. SHA-1 is used only for this lookup; stored passwords use Argon2id. Screening fails closed when unavailable.
- SHA-256-indexed authentication sessions with two-hour absolute and 30-minute idle limits, rotation on login, server-side logout on every page, five sessions per account, a 10,000-session cap and periodic expiry cleanup. Cookie flags are HttpOnly, Secure and SameSite=Strict.
- Request body/header/time limits, bounded rate-limit storage, four concurrent authentication operations, 20 external requests, 100 API operations, 500 server connections and a database pool with 10 connections/50 queued requests. External data fetches have a 10-second total deadline and 1-MiB response cap. Stripe has a 10-second per-request timeout and one retry.
- Checkout/external API throttling, server-side catalog/prices/tax, strict payload validation, Census address validation during PaymentIntent creation, and matching verified ZIP/state/city. The old Nominatim fallback was removed; unverified addresses fail closed. Some legitimate addresses may need correction or a future production-grade address provider.
- Owner-scoped Stripe idempotency keys. The browser retains one attempt ID for the same payload in sessionStorage, including across refreshes. Attempts older than 20 hours stop automatic retries because Stripe idempotency retention is finite. Changed payloads create a new attempt; check Stripe status before retrying an uncertain paid checkout in another tab/device. This is not permanent cross-device purchase deduplication.
- Signed `payment_intent.succeeded` webhooks and the browser completion route share order verification and insertion. Full amount, currency, application metadata and ownership are checked. A mandatory unique payment index prevents duplicate orders under retries/concurrency; duplicate callbacks return the existing order. Webhooks recover completed payments when the browser closes. Database failures return an error for Stripe retry.
- Mandatory credentials, no MySQL root/empty-password fallback, startup checks for full single-column unique indexes on email/payment IDs, case-insensitive NOT NULL emails and nullable guest order owners.
- Structured JSON security events with generated request IDs and process-local pseudonymous source identifiers. Passwords, tokens, emails, addresses, card data, raw payloads and SDK error text are excluded. Stdout buffering is capped by dropping events under backpressure rather than accumulating unbounded memory.
- Dependabot and GitHub Actions configuration for syntax/regression tests, production dependency audit and CodeQL. Repository-level secret scanning/push protection still needs to be enabled in GitHub settings where available. No repository settings were changed.

## Compatibility fixes

The uploaded checkout omitted customer details required by its server. Checkout now sends those details. The server's existing four products at $1.00 each are preserved, and the browser fetches the authoritative catalog. Honey and bee pollen were displayed previously but were not purchasable according to the server; they are now hidden. Set intended prices/add products in `app.js` before real sales. No live payment was created or charged during this work.

The tax CSVs remain the supplied June 2026 ZIP-level estimates. They are not address-level tax compliance data. The UI still describes this as a demo; production tax coverage, product taxability, shipping jurisdiction and refund/fulfillment policies need separate validation.

## Run locally

1. Use Node.js 24 or later and run `npm ci` in this directory.
2. Copy `.env.example` to `.env` and supply credentials. `APP_ORIGIN` must exactly match the browser origin, including a nondefault port, without a trailing slash. Use Stripe test credentials initially. The webhook secret is mandatory.
3. Provision a MySQL database and schema using the following instructions. The application performs checks but never applies schema migrations itself.
4. Provide a locally trusted TLS key/certificate through `SSL_KEY_FILE` and `SSL_CERT_FILE`. Production requires a publicly trusted certificate. Do not disable certificate checks or use `NODE_TLS_REJECT_UNAUTHORIZED=0`.
5. Run `npm test`, `npm run check`, then `npm start`. The default listener is loopback port 8080.
6. In Stripe test mode, register an HTTPS endpoint at `/api/stripe-webhook` for `payment_intent.succeeded`, set its `whsec_...` secret and confirm deliveries succeed. Test guest and signed-in payments, 3-D Secure, declined cards, lost browser responses, replayed webhooks and temporary database failures before launch.

`geoapi` is optional; IP geolocation returns a controlled unavailable response without it. Password screening and address validation require outbound HTTPS to their configured service hosts. No API credentials or certificates are included.

## Database setup and existing-database migration

For a **new database**, review and run `schema.sql` with a schema administrator. For an **existing database**, take an encrypted backup and test restoration first. Run these read-only checks as an administrator:

```sql
SHOW CREATE TABLE users;
SHOW CREATE TABLE orders;
SELECT LOWER(TRIM(email)) AS normalized_email, COUNT(*) AS n
FROM users GROUP BY normalized_email HAVING COUNT(*) > 1;
SELECT stripe_payment_intent_id, COUNT(*) AS n
FROM orders WHERE stripe_payment_intent_id IS NOT NULL
GROUP BY stripe_payment_intent_id HAVING COUNT(*) > 1;
SELECT TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLLATION_NAME
FROM information_schema.COLUMNS
WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ('users', 'orders');
SHOW INDEX FROM users;
SHOW INDEX FROM orders;
```

Resolve duplicate accounts/payments according to your records; do not automatically delete or merge them. Normalize existing emails to lowercase trimmed values after resolving collisions. Make `users.email` a NOT NULL `VARCHAR(254)` using a case-insensitive utf8mb4 collation. Make `orders.user_id` nullable while preserving its existing integer type, signedness and foreign-key compatibility. Keep password_hash large enough for Argon2 encodings. Add these indexes only when equivalent full single-column unique indexes do not already exist:

```sql
ALTER TABLE users ADD UNIQUE KEY uq_users_email (email);
ALTER TABLE orders ADD UNIQUE KEY uq_orders_payment (stripe_payment_intent_id);
```

Do not substitute a composite or prefix index; startup rejects those. Existing null payment identifiers can remain for historical orders, but all new application orders supply an identifier. `schema.sql` does not migrate pre-existing tables. DDL has operational impact and must be reviewed against the actual schema; no live database was available or modified here.

Use a dedicated app account with SELECT/INSERT/UPDATE on `users` and SELECT/INSERT on `orders`; it does not require CREATE, ALTER, DROP, FILE, GRANT OPTION or administrative privileges. Metadata visibility for its tables is needed for startup checks. Use an administrator only for provisioning and migrations. For a remote database, configure verified MySQL TLS before deployment; this code defaults to a local database and does not configure remote database TLS.

## Deployment and monitoring requirements

Run one application process with the current in-memory stores. Restart logs users out; rate limits also reset. Multiple replicas require shared atomic session/rate-limit storage before use. The application deliberately ignores X-Forwarded-For: behind a reverse proxy all clients otherwise share the proxy IP limit. Configure edge throttling and a verified trusted-proxy integration before a multi-user proxy deployment; never blindly trust forwarding headers.

Keep the loopback binding behind a hardened reverse proxy, restrict inbound ports with the host firewall, limit connections/request rates at the edge and run as an unprivileged OS user. Use private networking or verified TLS for database traffic. Existing HSTS includes subdomains; ensure all affected subdomains support HTTPS.

Send JSON stdout to a managed collector or journald/container log driver with bounded retention and rotation. The application does not create its own log files. Configure alerts for repeated `login_failed`, `csrf_rejected`, `rate_limit`, `payment_ownership_rejected`, `webhook_signature_rejected`, `service_error` and missing webhook deliveries. Logs may be dropped if stdout is blocked; monitor collector health. Collector setup, rotation policy, alert routing, backups, credential rotation and firewall changes were not performed. No Sentinel SOC integration is included.

Enable GitHub secret scanning/push protection where supported. The workflow and Dependabot files are ready to run after this directory becomes the repository root; they were not uploaded or enabled remotely. CodeQL availability depends on repository visibility/licensing. Protect the default branch and require the regression job before merging.

## Verification and limits

The automated suite uses fake database/payment/address responses for application-level integration tests, real Argon2 hashing and real Stripe SDK signature generation/verification. It covers session expiry/rotation/caps, rate limits, bounded concurrent work, breached-password screening, CSRF, methods/content types/body size, CSP/static allowlists, signup enumeration, dummy login work, checkout input/ownership/amount validation, payment idempotency and webhook replay.

`npm audit fix --ignore-scripts` updated compatible dependencies, including mysql2 to 3.26.6, and reported zero known vulnerabilities afterward. This is a registry snapshot, not a guarantee of vulnerability-free software. `npm test` and `npm run check` passed after the update. Browser smoke checks confirmed the authoritative storefront prices, add-to-cart, checkout rendering and remove-cart behavior under the HTTP CSP; the preview intentionally had no Stripe credentials. Real MySQL migrations, external-service availability, live/test-mode Stripe checkout, production TLS and reverse-proxy behavior remain deployment validation tasks.

Implementation references: [Stripe Node SDK webhook verification](https://github.com/stripe/stripe-node#webhook-signing), [Pwned Passwords range API](https://haveibeenpwned.com/API/v3#PwnedPasswords), [CodeQL action](https://github.com/github/codeql-action), and [setup-node](https://github.com/actions/setup-node).

## Account recovery update

Password reset and email verification are now implemented; see [ACCOUNT-SECURITY.md](ACCOUNT-SECURITY.md). The app now also requires UPDATE on users, the account-security schema migration, and SMTP settings for account email. The original 18-test count above describes the earlier hardening pass; the expanded suite has 29 tests.
