'use strict';
const fs = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const S = require('./security');
const { createAccountSecurity } = require('./account-security');
const PRICES = Object.freeze({
    'Organic Ashwagandha': 999,
    "Lion's Mane Extract": 1250,
    'Herbal Sleep Tea Blend': 1499,
    'Raw Local Propolis': 999,
    'Raw Wildflower Honey': 1499,
    'Organic Bee Pollen': 1999
});
const ROUTES = { '/api/forgot-password': 'POST', '/api/reset-password': 'POST', '/api/resend-verification': 'POST', '/api/verify-email': 'POST', '/api/signup': 'POST', '/api/login': 'POST', '/api/logout': 'POST', '/api/location': 'GET', '/api/calculate-tax': 'POST', '/api/validate-address': 'POST', '/api/stripe-config': 'GET', '/api/catalog': 'GET', '/api/create-payment-intent': 'POST', '/api/place-order': 'POST', '/api/stripe-webhook': 'POST' };
const PUBLIC = new Set(['/', '/home.html', '/index.html', '/login.html', '/signup.html', '/styles.css', '/home.js', '/index.js', '/login.js', '/signup.js', '/forgot-password.html', '/reset-password.html', '/verify-email.html', '/account.js', '/account.css']);
const ARGON = { type: 2, memoryCost: 65536, timeCost: 3, parallelism: 1 };
function json(res, status, data) {
  if (res.destroyed || res.writableEnded) return;
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(data));
}
function createApp({ db, stripe, argon2, dummyHash, taxMap, config, sendMail = null, get = S.externalGet, log = entry => { if (process.stdout.writableLength < 65536) process.stdout.write(JSON.stringify(entry) + '\n'); }, sessions = new S.Sessions() }) {
  const limiter = new S.Limiter();
  const expensive = S.gate(4), outbound = S.gate(20), apiGate = S.gate(100);
  const logKey = crypto.randomBytes(32);
  function audit(req, event, severity = 'info', status) {
    // Allowlisted fields only: never log bodies, addresses, emails, secrets or SDK errors.
    log({ timestamp: new Date().toISOString(), event, severity, requestId: req.requestId,
      source: crypto.createHmac('sha256', logKey).update(req.socket.remoteAddress || '').digest('hex').slice(0, 24), ...(status ? { status } : {}) });
  }
  function rate(req, key, limit, window) {
    if (!limiter.take(key, limit, window)) { audit(req, 'rate_limit', 'warning', 429); S.fail(429, 'Too many requests. Try again later.'); }
  }
  const external = (url, headers) => outbound(() => get(url, headers));
  const accounts = createAccountSecurity({ db, origin: config.origin, sendMail, sessions,
    hashPassword: password => argon2.hash(password, ARGON), checkPassword: password => S.breached(password, external),
    log: (event, severity) => log({ timestamp: new Date().toISOString(), event, severity }) });
  async function authenticatedSession(req) {
    const token = S.cookie(req, 'session_id'), session = sessions.get(token);
    if (!session) return null;
    const [rows] = await db.execute('SELECT auth_version, email_verified_at FROM users WHERE id = ?', [session.userId]);
    if (!rows[0]?.email_verified_at || rows[0].auth_version !== session.authVersion) {
      sessions.remove(token); return null;
    }
    return session;
  }
  async function validateAddress(street, code) {
    const params = new URLSearchParams({ street, zip: code, benchmark: 'Public_AR_Current', format: 'json' });
    let match;
    try {
      const response = JSON.parse(await external(`https://geocoding.geo.census.gov/geocoder/locations/address?${params}`));
      match = response?.result?.addressMatches?.[0];
    } catch { S.fail(503, 'Address validation service unavailable. Try again later.'); }
    const address = match?.addressComponents;
    if (!address || String(address.zip).slice(0, 5) !== code || !address.state || !address.city)
      S.fail(400, 'Street address could not be verified for this ZIP code.');
    const tax = taxMap.get(code);
    if (!tax || address.state.toUpperCase() !== tax.state) S.fail(400, 'Address and tax jurisdiction do not match.');
    return { success: true, matchedAddress: match.matchedAddress, city: address.city, state: address.state.toUpperCase(), zip: code };
  }
  function validatePaid(payment) {
    const m = payment.metadata || {};
    const subtotal = Number(m.subtotal), tax = Number(m.tax);
    if (m.app !== 'north-country-demo' || payment.status !== 'succeeded' || payment.currency !== 'usd' ||
        !Number.isSafeInteger(payment.amount_received) || payment.amount_received <= 0 || payment.amount_received !== payment.amount ||
        !Number.isSafeInteger(subtotal) || subtotal <= 0 || !Number.isSafeInteger(tax) || tax < 0 || subtotal + tax !== payment.amount ||
        !(m.userId && /^[1-9]\d*$/.test(m.userId) && !m.guestHash || !m.userId && /^[a-f0-9]{64}$/.test(m.guestHash || '')))
      S.fail(400, 'Payment verification failed.');
  }
  async function recordOrder(payment) {
    validatePaid(payment);
    const userId = payment.metadata.userId || null;
    try {
      const [result] = await db.execute('INSERT INTO orders (user_id, total_price, status, stripe_payment_intent_id, created_at) VALUES (?, ?, ?, ?, NOW())', [userId, payment.amount_received / 100, 'completed', payment.id]);
      return { success: true, orderId: result.insertId };
    } catch (error) {
      if (error.code !== 'ER_DUP_ENTRY') throw error;
      const [rows] = await db.execute('SELECT id FROM orders WHERE stripe_payment_intent_id = ? AND user_id <=> ?', [payment.id, userId]);
      if (!rows.length) throw error;
      return { success: true, orderId: rows[0].id };
    }
  }
  async function api(req, res, route) {
    const ip = req.socket.remoteAddress || '';
    const isWebhook = route === '/api/stripe-webhook';
    if (!config.webhookSecret && (isWebhook || route === '/api/create-payment-intent')) S.fail(503, 'Payments are not configured yet. Please try again later.');
    if (!isWebhook) rate(req, `all:${ip}`, 180, 60000);
    if (['/api/signup', '/api/login', '/api/forgot-password', '/api/reset-password', '/api/resend-verification', '/api/verify-email'].includes(route)) rate(req, `auth:${ip}`, 20);
    if (['/api/create-payment-intent', '/api/place-order'].includes(route)) rate(req, `checkout:${ip}`, 30);
    if (['/api/location', '/api/validate-address'].includes(route)) rate(req, `external:${ip}`, 20);
    if (route === '/api/create-payment-intent' || route === '/api/validate-address') rate(req, 'address:global', 120, 60000);
    let body = {};
    if (req.method === 'POST') {
      if (!isWebhook && req.headers.origin !== config.origin) { audit(req, 'csrf_rejected', 'warning', 403); S.fail(403, 'Invalid request origin.'); }
      if (!/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(req.headers['content-type'] || '')) S.fail(415, 'Content-Type must be application/json.');
      if (req.headers['content-encoding'] && req.headers['content-encoding'] !== 'identity') S.fail(415, 'Encoded request bodies are not supported.');
      if (Number(req.headers['content-length']) > 65536) S.fail(413, 'Request too large.');
      const raw = await S.readBody(req);
      if (isWebhook) {
        let event;
        try { event = stripe.webhooks.constructEvent(raw, req.headers['stripe-signature'], config.webhookSecret); }
        catch { audit(req, 'webhook_signature_rejected', 'warning', 400); S.fail(400, 'Invalid webhook signature.'); }
        if (event.type === 'payment_intent.succeeded' && event.data.object.metadata?.app === 'north-country-demo') {
          // Retrieve authoritative current state; the unique payment index makes retries/concurrency safe.
          await recordOrder(await stripe.paymentIntents.retrieve(event.data.object.id));
          audit(req, 'webhook_order_recorded');
        }
        return json(res, 200, { received: true });
      }
      try { body = S.object(JSON.parse(raw.toString('utf8'))); }
      catch (error) { S.fail(400, error.status ? error.message : 'Invalid JSON payload.'); }
    }
    if (route === '/api/forgot-password' || route === '/api/resend-verification') {
      const address = S.email(body.email);
      rate(req, `mail-account:${S.hash(address)}`, 3);
      rate(req, 'mail:global', 30, 60000);
      const result = accounts.request(route === '/api/forgot-password' ? 'reset' : 'verify', address);
      audit(req, 'account_email_requested');
      return json(res, 200, result);
    }
    if (route === '/api/verify-email') {
      const result = await accounts.verify(body.token); audit(req, 'email_verified');
      return json(res, 200, result);
    }
    if (route === '/api/reset-password') {
      const result = await expensive(() => accounts.reset(body.token, body.password));
      S.setCookie(res, 'session_id', '', 0); audit(req, 'password_reset');
      return json(res, 200, result);
    }
    if (route === '/api/signup' || route === '/api/login') {
      const address = S.email(body.email);
      rate(req, `account:${S.hash(address)}`, 10);
      if (route === '/api/signup') {
        const name = S.text(body.name, 'name'); S.password(body.password);
        accounts.ensureAvailable();
        rate(req, `mail-account:${S.hash(address)}`, 3);
        rate(req, 'mail:global', 30, 60000);
        await expensive(async () => {
          await S.breached(body.password, external);
          const digest = await argon2.hash(body.password, ARGON);
          // Always do the same hash and INSERT, relying on the mandatory unique email constraint.
          try { await db.execute('INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)', [name, address, digest]); }
          catch (error) { if (error.code !== 'ER_DUP_ENTRY') throw error; }
        });
        accounts.request('verify', address);
        audit(req, 'signup_processed');
        return json(res, 200, { success: true, message: 'If this address is eligible, a verification email will arrive shortly. Verify your email before signing in.' });
      }
      if (typeof body.password !== 'string' || !body.password.length || body.password.length > 128) S.fail(400, 'Invalid login request.');
      const user = await expensive(async () => {
        const [rows] = await db.execute('SELECT id, name, email, password_hash, email_verified_at, auth_version FROM users WHERE email = ?', [address]);
        let match = false;
        try { match = await argon2.verify(rows[0]?.password_hash || dummyHash, body.password); }
        catch { await argon2.verify(dummyHash, body.password); }
        return rows[0] && match ? rows[0] : null;
      });
      if (!user) { audit(req, 'login_failed', 'warning', 401); S.fail(401, 'Invalid email or password.'); }
      if (!user.email_verified_at) S.fail(403, 'Verify your email before signing in. Use the verification link or request a new one.');
      S.setCookie(res, 'session_id', sessions.create(user.id, S.cookie(req, 'session_id'), user.auth_version));
      audit(req, 'login_succeeded');
      return json(res, 200, { success: true, message: 'Authenticated!', user: { name: user.name, email: user.email } });
    }
    if (route === '/api/logout') {
      sessions.remove(S.cookie(req, 'session_id')); S.setCookie(res, 'session_id', '', 0);
      audit(req, 'logout'); return json(res, 200, { success: true });
    }
    if (route === '/api/catalog') return json(res, 200, { products: PRICES });
    if (route === '/api/stripe-config') {
      // Establish guest ownership before payment creation, so a lost response can be retried safely.
      let token = S.cookie(req, 'checkout_id');
      if (!/^[a-f0-9]{64}$/.test(token)) token = crypto.randomBytes(32).toString('hex');
      S.setCookie(res, 'checkout_id', token, 86400);
      return json(res, 200, { publishableKey: config.webhookSecret ? config.publishableKey : null, message: config.webhookSecret ? undefined : 'Payments are not configured yet. Please try again later.' });
    }
    if (route === '/api/location') {
      if (!config.geoKey) S.fail(503, 'Geolocation is unavailable.');
      rate(req, 'geo:global', 60, 60000);
      let data;
      try { data = JSON.parse(await external(`https://api.ipgeolocation.io/ipgeo?apiKey=${encodeURIComponent(config.geoKey)}&ip=${encodeURIComponent(ip.replace('::ffff:', ''))}`)); }
      catch { S.fail(503, 'Geolocation unavailable.'); }
      return json(res, 200, { city: data.city, region_code: data.state_code?.replace('US-', '') || data.state_prov, country_code: data.country_code2 });
    }
    if (route === '/api/calculate-tax') {
      const code = S.zip(body.zipCode ?? body.address), taxDetails = taxMap.get(code);
      if (!taxDetails) S.fail(400, 'ZIP code is not available in the tax dataset.');
      return json(res, 200, { success: true, zipCode: code, taxDetails });
    }
    if (route === '/api/validate-address') return json(res, 200, await validateAddress(S.text(body.street, 'street', 200), S.zip(body.zip)));
    if (route === '/api/create-payment-intent') {
      if (!Array.isArray(body.items) || !body.items.length || body.items.length > 100) S.fail(400, 'Cart must contain 1–100 items.');
      let subtotal = 0;
      for (const item of body.items) {
        if (!item || typeof item.name !== 'string' || !Object.hasOwn(PRICES, item.name)) S.fail(400, 'Invalid product.');
        subtotal += PRICES[item.name];
      }
      if (typeof body.checkoutAttempt !== 'string' || !/^[a-f0-9-]{36}$/.test(body.checkoutAttempt)) S.fail(400, 'Invalid checkout attempt.');
      const customer = S.object(body.customer);
      const contact = { name: S.text(customer.name, 'name'), email: S.email(customer.email), street: S.text(customer.street, 'street', 200), city: S.text(customer.city, 'city'), state: S.text(customer.state, 'state', 50) };
      const code = S.zip(body.zipCode), user = await authenticatedSession(req);
      const token = S.cookie(req, 'checkout_id');
      if (!user && !/^[a-f0-9]{64}$/.test(token)) S.fail(409, 'Reload checkout before starting payment.');
      const owner = user ? { userId: String(user.userId) } : { guestHash: S.hash(token) };
      rate(req, `payment-owner:${Object.values(owner)[0]}`, 15);
      const address = await validateAddress(contact.street, code);
      if (contact.state.toUpperCase() !== address.state || contact.city.toLowerCase() !== address.city.toLowerCase()) S.fail(400, 'City or state does not match the verified address. Recheck the address.');
      const tax = Math.round(subtotal * taxMap.get(code).combinedRate);
      const parameters = { amount: subtotal + tax, currency: 'usd', payment_method_types: ['card'], receipt_email: contact.email,
        shipping: { name: contact.name, address: { line1: contact.street, city: address.city, state: address.state, postal_code: code, country: 'US' } },
        metadata: { ...owner, app: 'north-country-demo', subtotal: String(subtotal), tax: String(tax) } };
      const idempotencyKey = S.hash(JSON.stringify(owner) + ':' + body.checkoutAttempt);
      let payment;
      try { payment = await stripe.paymentIntents.create(parameters, { idempotencyKey }); }
      catch (error) { if (error.type === 'StripeIdempotencyError') S.fail(409, 'Checkout changed. Start a new checkout attempt.'); throw error; }
      audit(req, 'payment_created');
      return json(res, 200, { success: true, clientSecret: payment.client_secret, subtotal: subtotal / 100, tax: tax / 100, total: (subtotal + tax) / 100 });
    }
    if (route === '/api/place-order') {
      if (typeof body.paymentIntentId !== 'string' || !/^pi_[A-Za-z0-9]{1,200}$/.test(body.paymentIntentId)) S.fail(400, 'Invalid payment confirmation.');
      const payment = await stripe.paymentIntents.retrieve(body.paymentIntentId), meta = payment.metadata || {};
      const user = await authenticatedSession(req), token = S.cookie(req, 'checkout_id');
      const owns = meta.userId ? user && String(user.userId) === meta.userId : /^[a-f0-9]{64}$/.test(token) && meta.guestHash === S.hash(token);
      if (meta.app !== 'north-country-demo' || !owns) { audit(req, 'payment_ownership_rejected', 'warning', 403); S.fail(403, 'Payment does not belong to this checkout.'); }
      const result = await recordOrder(payment); audit(req, 'order_recorded'); return json(res, 200, result);
    }
  }
  async function handler(req, res) {
    req.requestId = crypto.randomUUID(); S.headers(res); res.setHeader('X-Request-ID', req.requestId);
    try {
      // Parse before CSRF checks; never trust Host or forwarding headers to establish the allowed origin.
      const route = req.url.split('?')[0];
      if (['/forgot-password.html', '/reset-password.html', '/verify-email.html'].includes(route)) {
        res.setHeader('Referrer-Policy', 'no-referrer');
        res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; script-src-attr 'none'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
      }
      if (req.rawHeaders.length / 2 > 100) S.fail(431, 'Too many headers.');
      if (Object.hasOwn(ROUTES, route)) {
        if (req.method !== ROUTES[route]) { res.setHeader('Allow', ROUTES[route]); S.fail(405, 'Method not allowed.'); }
        return await apiGate(() => api(req, res, route));
      }
      if (!PUBLIC.has(route)) S.fail(404, 'Not found.');
      if (!['GET', 'HEAD'].includes(req.method)) { res.setHeader('Allow', 'GET, HEAD'); S.fail(405, 'Method not allowed.'); }
      const file = route === '/' ? 'home.html' : route.slice(1);
      const content = await fs.readFile(path.join(__dirname, file));
      res.setHeader('Content-Type', { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' }[path.extname(file)]);
      res.end(req.method === 'HEAD' ? undefined : content);
    } catch (error) {
      const status = error.status || 500;
      audit(req, status >= 500 ? 'service_error' : 'request_rejected', status >= 500 ? 'error' : 'warning', status);
      if (status === 429 || status === 503) res.setHeader('Retry-After', status === 429 ? '900' : '30');
      if (status === 413 || status === 431) res.setHeader('Connection', 'close');
      const message = error.status ? error.message : 'Unable to process request.';
      json(res, status, { success: false, error: message, message });
    }
  }
  return { handler, sessions, validateAddress, recordOrder, accounts };
}
module.exports = { createApp, ARGON, PRICES };
