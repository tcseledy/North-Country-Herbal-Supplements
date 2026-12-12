'use strict';
const crypto = require('node:crypto');
const https = require('node:https');
const fail = (status, message) => { throw Object.assign(new Error(message), { status }); };
const hash = value => crypto.createHash('sha256').update(value).digest('hex');
function text(value, label, max = 120) {
  if (typeof value !== 'string' || !value.trim() || value.length > max || /[\x00-\x1f\x7f]/.test(value)) fail(400, `Invalid ${label}.`);
  return value.trim();
}
function email(value) {
  const result = text(value, 'email', 254).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(result)) fail(400, 'Invalid email.');
  return result;
}
function zip(value) {
  if (typeof value !== 'string' || !/^\d{5}(-\d{4})?$/.test(value.trim())) fail(400, 'Invalid ZIP code.');
  return value.trim().slice(0, 5);
}
function password(value) {
  if (typeof value !== 'string' || value.length < 12 || value.length > 128 ||
      !/[a-z]/.test(value) || !/[A-Z]/.test(value) || !/[0-9]/.test(value) || !/[^A-Za-z0-9]/.test(value))
    fail(400, 'Password must be 12–128 characters with uppercase, lowercase, number and special character.');
  return value;
}
function object(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail(400, 'Invalid JSON object.');
  return value;
}
class Limiter {
  constructor(capacity = 10000, now = Date.now) { this.entries = new Map(); this.capacity = capacity; this.now = now; }
  take(key, limit, window = 900000) {
    const now = this.now();
    let entry = this.entries.get(key);
    if (entry && entry.until <= now) { this.entries.delete(key); entry = null; }
    if (!entry) {
      if (this.entries.size >= this.capacity) {
        for (const [k, v] of this.entries) if (v.until <= now) this.entries.delete(k);
        if (this.entries.size >= this.capacity) return false;
      }
      entry = { count: 0, until: now + window }; this.entries.set(key, entry);
    }
    return ++entry.count <= limit;
  }
}
class Sessions {
  constructor({ capacity = 10000, now = Date.now } = {}) { this.entries = new Map(); this.capacity = capacity; this.now = now; }
  prune() { const now = this.now(); for (const [key, s] of this.entries) if (s.expires <= now || s.last + 1800000 <= now) this.entries.delete(key); }
  create(userId, previous, authVersion = 0) {
    this.prune();
    if (previous) this.remove(previous);
    // Bound sessions per account as well as globally; oldest sessions are revoked.
    const own = [...this.entries].filter(([, s]) => s.userId === userId);
    if (own.length >= 5) this.entries.delete(own[0][0]);
    if (this.entries.size >= this.capacity) fail(503, 'Session capacity reached. Try again later.');
    const token = crypto.randomBytes(32).toString('hex');
    this.entries.set(hash(token), { userId, authVersion, expires: this.now() + 7200000, last: this.now() });
    return token;
  }
  get(token) {
    if (!/^[a-f0-9]{64}$/.test(token || '')) return null;
    const s = this.entries.get(hash(token));
    if (!s) return null;
    if (s.expires <= this.now() || s.last + 1800000 <= this.now()) { this.remove(token); return null; }
    s.last = this.now(); return s;
  }
  removeUser(userId) { for (const [key, session] of this.entries) if (String(session.userId) === String(userId)) this.entries.delete(key); }
  remove(token) { if (typeof token === 'string') this.entries.delete(hash(token)); }
}
function gate(max) {
  let active = 0;
  return async operation => {
    if (active >= max) fail(503, 'Service busy. Try again later.');
    active++;
    try { return await operation(); } finally { active--; }
  };
}
function cookie(req, name) {
  const value = (req.headers.cookie || '').split(';').map(s => s.trim()).find(s => s.startsWith(`${name}=`));
  return value ? value.slice(name.length + 1) : '';
}
function setCookie(res, name, value, age = 7200) {
  const cookies = res.getHeader('Set-Cookie') || [];
  res.setHeader('Set-Cookie', [...(Array.isArray(cookies) ? cookies : [cookies]), `${name}=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${age}`]);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []; let bytes = 0; let done = false;
    const abort = error => { if (!done) { done = true; chunks.length = 0; reject(error); } };
    req.on('data', chunk => {
      if (done) return;
      bytes += chunk.length;
      if (bytes > 65536) { abort(Object.assign(new Error('Request too large.'), { status: 413 })); return; }
      chunks.push(chunk);
    });
    req.on('end', () => { if (!done) { done = true; resolve(Buffer.concat(chunks)); } });
    req.on('aborted', () => abort(Object.assign(new Error('Request interrupted.'), { status: 400 })));
    req.on('error', () => abort(Object.assign(new Error('Request interrupted.'), { status: 400 })));
  });
}
function externalGet(url, headers = {}) {
  return new Promise((resolve, reject) => {
    const request = https.get(url, { headers }, response => {
      if (response.statusCode !== 200) { response.resume(); request.destroy(new Error('External service rejected request.')); return; }
      const chunks = []; let bytes = 0;
      response.on('data', chunk => {
        bytes += chunk.length;
        if (bytes > 1048576) { request.destroy(new Error('External response too large.')); return; }
        chunks.push(chunk);
      });
      response.on('error', reject);
      response.on('end', () => { clearTimeout(timer); resolve(Buffer.concat(chunks).toString('utf8')); });
    });
    const timer = setTimeout(() => request.destroy(new Error('External service timed out.')), 10000);
    request.on('error', reject);
    request.on('close', () => clearTimeout(timer));
  });
}
async function breached(password, get = externalGet) {
  const digest = crypto.createHash('sha1').update(password).digest('hex').toUpperCase();
  let response;
  try { response = await get(`https://api.pwnedpasswords.com/range/${digest.slice(0, 5)}`, { 'Add-Padding': 'true' }); }
  catch { fail(503, 'Password screening unavailable. Try again later.'); }
  const lines = response.trim().split(/\r?\n/);
  if (!lines.length || lines.some(line => !/^[A-F0-9]{35}:\d+$/.test(line))) fail(503, 'Password screening unavailable. Try again later.');
  if (lines.some(line => { const [suffix, count] = line.split(':'); return suffix === digest.slice(5) && Number(count) > 0; }))
    fail(400, 'This password has appeared in a breach. Choose a different password.');
}
const CSP = "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js https://js.stripe.com; script-src-attr 'none'; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.googleapis.com; font-src 'self' https://cdnjs.cloudflare.com https://cdn.jsdelivr.net https://fonts.gstatic.com data:; img-src 'self' data: https://*.stripe.com; connect-src 'self' https://api.stripe.com https://*.stripe.com; frame-src https://js.stripe.com https://hooks.stripe.com; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
function headers(res) {
  for (const [k, v] of Object.entries({ 'Content-Security-Policy': CSP, 'Strict-Transport-Security': 'max-age=63072000; includeSubDomains', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'strict-origin-when-cross-origin', 'Permissions-Policy': 'camera=(), microphone=(), geolocation=(self)', 'Cache-Control': 'no-store' })) res.setHeader(k, v);
}
module.exports = { fail, hash, text, email, zip, password, object, Limiter, Sessions, gate, cookie, setCookie, readBody, externalGet, breached, headers };
