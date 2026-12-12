# Password reset and email verification

The project now includes forgot-password, reset-password, email-verification and resend-verification pages. Login links to recovery and verification; signup sends an email and takes the customer to the verification page. Sign-in requires a verified email. Existing accounts are not automatically marked verified: their owners must request a verification link.

## Enable email delivery

Configure these values in the project's local `.env` (never commit credentials):

```dotenv
SMTP_HOST=smtp.your-provider.example
SMTP_PORT=587
SMTP_USER=your-smtp-username
SMTP_PASSWORD=your-smtp-credential
MAIL_FROM=accounts@your-verified-domain.example
```

Use a real provider, authorized sender address and SMTP credential. Port 587 requires STARTTLS; 465 uses TLS immediately. Certificate verification is mandatory, TLS 1.2 is the minimum, and connections have bounded timeouts. Sender/domain verification, SPF and DKIM are managed with your email provider. No email is actually sent until the application runs with valid settings and a customer requests the flow.

Without SMTP configuration, signup/reset-email/resend requests return a controlled 503 before inserting a signup. Already-issued reset/verification tokens can still be consumed. Partial SMTP settings fail startup. The browser uses the site's APIs and never sees SMTP credentials.

`APP_ORIGIN` must be your exact, trusted HTTPS browser origin. Links are built from this setting, never from the request Host header. Localhost links only work on the same computer: opening one on a phone will not reach your laptop. A trusted certificate with a matching hostname is required for a working browser flow. Existing missing database, Stripe webhook and origin settings remain separate startup requirements.

## Database

For a new installation, use the updated `schema.sql`. For an existing database, back up the schema/data and apply `migrations/001-account-security.sql` once with a schema administrator. It adds six columns and two unique indexes to `users`; it does not delete records, change existing password hashes, or send emails. Startup checks the required columns and indexes. Do not apply the migration again after it succeeds.

The app account now needs SELECT, INSERT and UPDATE on `users`, and SELECT/INSERT on `orders`, plus metadata visibility. It still must not be root and needs no ALTER/DROP/GRANT/FILE permissions. Schema administrators perform migrations separately. Do not grant broad UPDATE permissions on unrelated tables.

## Security behavior

- Tokens use 32 random bytes; only SHA-256 token hashes are stored in MySQL. Password-reset links expire after 30 minutes; verification links expire after 24 hours. Only the newest link of each type for an account works.
- Token consumption is an atomic conditional UPDATE, checked against database UTC time. It changes account state and erases the token together, so concurrent replay cannot succeed twice. Reset and verification tokens are separate and cannot be interchanged.
- Password reset uses the existing 12–128-character complexity policy, breached-password screening and Argon2id hashing. It does not sign the user in or automatically mark their email verified.
- Reset revokes the account's sessions and increments a database authentication version. Authenticated checkout requests check that version, so a session created from credentials read before a concurrent reset is rejected on subsequent use. Requests already authenticated and in progress may finish.
- Reset sends a password-change notification without the password. Verification does not create a login session. Verification happens only after clicking the explicit button; email scanners opening a GET link do not consume it.
- Tokens are carried in URL fragments rather than query parameters. The page removes the fragment from visible history, holds it only in memory, and sends it in a same-origin POST. Recovery pages have no third-party assets, use a restrictive HTTP CSP, `no-referrer` and `no-store`. Reloading after the fragment is cleared requires reopening the email link.
- Request-email responses are identical for eligible and nonexistent accounts. Background lookup/delivery avoids waiting for SMTP before the response. Existing IP/account limits, an account email limit of three requests per 15 minutes, and a global limit of 30 per minute reduce abuse. The account limit is shared across signup/reset/resend. Correct password login may report that verification is needed.
- At most 20 email jobs are outstanding. Delivery errors are sanitized in security logs; token values, links, email addresses, passwords and provider secrets are excluded. An undelivered link is invalidated without removing a newer token.
- The mail queue is process-local and not durable. A restart can drop queued mail; the customer can request another link. A provider timeout may be ambiguous even if it accepted the message. A production durable queue is a separate improvement. Authentication sessions also remain single-process, as before.

## Validation

`npm test` includes expiry, replay, concurrent reset, token hashing, cross-purpose rejection, password policy, session revocation, authentication-version checks, CSRF, generic responses, missing sender configuration and simulated SMTP failure. It never sends real email. `npm run check` includes the new server/client JavaScript.

A separate local check exercised the SQL and real Argon2 hashing against a temporary MySQL users table without reading or modifying real customer records. SMTP delivery to a real inbox remains unverified until credentials are provided. No GitHub push or live server restart is performed automatically by this feature.

References: [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html) and [Nodemailer SMTP configuration](https://nodemailer.com/smtp).
