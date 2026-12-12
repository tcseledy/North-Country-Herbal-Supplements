'use strict';
const https = require('node:https');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const mysql = require('mysql2/promise');
const argon2 = require('argon2');
const { createApp, ARGON } = require('./app');
const { createMailer } = require('./mailer');

async function verifySchema(db) {
  const [indexes] = await db.execute("SELECT TABLE_NAME, INDEX_NAME, NON_UNIQUE, COLUMN_NAME, SUB_PART FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ('users', 'orders')");
  for (const [table, column] of [['users', 'email'], ['orders', 'stripe_payment_intent_id'], ['users', 'reset_token_hash'], ['users', 'verification_token_hash']]) {
    const groups = new Map();
    for (const row of indexes.filter(r => r.TABLE_NAME === table && Number(r.NON_UNIQUE) === 0)) {
      const list = groups.get(row.INDEX_NAME) || []; list.push(row); groups.set(row.INDEX_NAME, list);
    }
    if (![...groups.values()].some(rows => rows.length === 1 && rows[0].COLUMN_NAME === column && rows[0].SUB_PART === null))
      throw new Error(`Missing full unique index on ${table}.${column}; apply migrations first.`);
  }
  const [columns] = await db.execute("SELECT TABLE_NAME, COLUMN_NAME, IS_NULLABLE, COLLATION_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ('users', 'orders')");
  for (const name of ['email_verified_at', 'auth_version', 'reset_token_hash', 'reset_expires_at', 'verification_token_hash', 'verification_expires_at']) {
    if (!columns.some(c => c.TABLE_NAME === 'users' && c.COLUMN_NAME === name)) throw new Error('Apply migrations/001-account-security.sql before starting the server.');
  }
  if (!columns.some(c => c.TABLE_NAME === 'orders' && c.COLUMN_NAME === 'user_id' && c.IS_NULLABLE === 'YES')) throw new Error('orders.user_id must allow NULL for guest checkout.');
  if (!columns.some(c => c.TABLE_NAME === 'users' && c.COLUMN_NAME === 'email' && c.IS_NULLABLE === 'NO' && /_ci$/.test(c.COLLATION_NAME))) throw new Error('users.email must be NOT NULL with case-insensitive collation.');
}
function configuration(env) {
  for (const key of ['DB_HOST', 'DB_USER', 'DB_PASSWORD', 'DB_NAME', 'APP_ORIGIN', 'STRIPE_SECRET_KEY', 'STRIPE_PUBLISHABLE_KEY']) {
    if (!env[key]?.trim()) throw new Error(`Required configuration missing: ${key}`);
  }
  if (env.DB_USER.trim().toLowerCase() === 'root') throw new Error('Use a dedicated least-privilege database account, not root.');
  const origin = new URL(env.APP_ORIGIN);
  if (origin.protocol !== 'https:' || origin.origin !== env.APP_ORIGIN) throw new Error('APP_ORIGIN must be an exact HTTPS origin without a trailing slash.');
  return { origin: origin.origin, publishableKey: env.STRIPE_PUBLISHABLE_KEY, webhookSecret: env.STRIPE_WEBHOOK_SECRET, geoKey: env.geoapi };
}
async function main() {
  const envFile = path.join(__dirname, '.env');
  if (fs.existsSync(envFile)) process.loadEnvFile(envFile);
  const config = configuration(process.env);
  const sendMail = createMailer(process.env);
  const db = mysql.createPool({ socketPath: process.env.DB_SOCKET || undefined, host: process.env.DB_HOST, user: process.env.DB_USER, password: process.env.DB_PASSWORD, database: process.env.DB_NAME,
    waitForConnections: true, connectionLimit: 10, queueLimit: 50, connectTimeout: 10000, enableKeepAlive: true });
  await verifySchema(db);
  const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY, { timeout: 10000, maxNetworkRetries: 1 });
  const dummyHash = await argon2.hash(crypto.randomBytes(32).toString('hex'), ARGON);
  const app = createApp({ db, stripe, argon2, dummyHash, taxMap: require('./tax'), config, sendMail });
  const server = https.createServer({ key: fs.readFileSync(path.resolve(__dirname, process.env.SSL_KEY_FILE || 'server.key')),
    cert: fs.readFileSync(path.resolve(__dirname, process.env.SSL_CERT_FILE || 'server.crt')), minVersion: 'TLSv1.2', maxHeaderSize: 16384,
    requestTimeout: 30000, headersTimeout: 10000, keepAliveTimeout: 5000 }, app.handler);
  // Preserve up to 101 headers so the application can explicitly reject counts above 100.
  server.maxHeadersCount = 101; server.maxConnections = 500; server.maxRequestsPerSocket = 100;
  server.setTimeout(30000, socket => socket.destroy());
  const cleanup = setInterval(() => app.sessions.prune(), 60000); cleanup.unref();
  server.listen(Number(process.env.PORT || 8080), process.env.BIND_HOST || '127.0.0.1', () => {
    process.stdout.write(JSON.stringify({ timestamp: new Date().toISOString(), event: 'server_started' }) + '\n');
  });
  for (const signal of ['SIGTERM', 'SIGINT']) process.once(signal, () => { server.close(async () => { await app.accounts.drain(); await db.end(); process.exit(0); }); setTimeout(() => process.exit(1), 10000).unref(); });
}
if (require.main === module) main().catch(() => { process.stderr.write('{"event":"startup_failed","severity":"error","message":"Check required configuration, TLS files, database connectivity and schema requirements in HARDENING.md."}\n'); process.exit(1); });
module.exports = { configuration, verifySchema };
