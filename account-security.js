'use strict';
const crypto = require('node:crypto');
const S = require('./security');
const GENERIC = 'If this email is eligible, a link will arrive shortly. Check your inbox and spam folder.';
const INVALID = 'This link is invalid or expired. Request a new one.';
function tokenHash(token) {
  if (typeof token !== 'string' || !/^[a-f0-9]{64}$/.test(token)) S.fail(400, INVALID);
  return S.hash(token);
}
function createAccountSecurity({ db, origin, sendMail, hashPassword, checkPassword, sessions, log = () => {} }) {
  const jobs = new Set();
  // Email address lookups and SMTP run after the generic HTTP response path.
  // The bounded queue is deliberately in memory; a restart may require resending a link.
  function ensureAvailable() {
    if (!sendMail) S.fail(503, 'Account email is not configured. Please try again later.');
    if (jobs.size >= 20) S.fail(503, 'Account email is busy. Please try again later.');
  }
  function background(operation, event) {
    const task = Promise.resolve().then(operation).catch(() => log(event, 'error')).finally(() => jobs.delete(task));
    jobs.add(task);
  }
  async function issue(kind, address) {
    const [rows] = await db.execute('SELECT id, email, email_verified_at FROM users WHERE email = ?', [address]);
    const user = rows[0];
    if (!user || (kind === 'verify' && user.email_verified_at)) return;
    const token = crypto.randomBytes(32).toString('hex'), digest = S.hash(token);
    // SQL identifiers and expiry windows come exclusively from this internal branch.
    const prefix = kind === 'reset' ? 'reset' : 'verification';
    const lifetime = kind === 'reset' ? '30 MINUTE' : '24 HOUR';
    const [result] = await db.execute(`UPDATE users SET ${prefix}_token_hash = ?, ${prefix}_expires_at = DATE_ADD(UTC_TIMESTAMP(), INTERVAL ${lifetime}) WHERE id = ?${kind === 'verify' ? ' AND email_verified_at IS NULL' : ''}`, [digest, user.id]);
    if (!result.affectedRows) return;
    const page = kind === 'reset' ? 'reset-password.html' : 'verify-email.html';
    // Fragment tokens never reach access logs, request URLs or Referer headers.
    const link = `${origin}/${page}#token=${token}`;
    const subject = kind === 'reset' ? 'Reset your North Country password' : 'Verify your North Country email';
    const text = kind === 'reset'
      ? `Someone requested a password reset for your North Country account.\n\nOpen this link to choose a new password (expires in 30 minutes):\n${link}\n\nIf you did not request this, ignore this email. Your password has not changed.`
      : `Confirm this email address for your North Country account.\n\nOpen this link and select Verify email (expires in 24 hours):\n${link}\n\nIf you did not create an account, ignore this email.`;
    try { await sendMail({ to: user.email, subject, text }); log('account_email_sent', 'info'); }
    catch (error) {
      // Do not erase a newer link issued by a concurrent request.
      await db.execute(`UPDATE users SET ${prefix}_token_hash = NULL, ${prefix}_expires_at = NULL WHERE id = ? AND ${prefix}_token_hash = ?`, [user.id, digest]);
      throw error;
    }
  }
  function request(kind, address) {
    ensureAvailable();
    if (!['reset', 'verify'].includes(kind)) throw new Error('Invalid internal email action');
    background(() => issue(kind, address), 'account_email_failed');
    return { success: true, message: GENERIC };
  }
  async function verify(token) {
    const digest = tokenHash(token);
    const [result] = await db.execute('UPDATE users SET email_verified_at = UTC_TIMESTAMP(), verification_token_hash = NULL, verification_expires_at = NULL WHERE verification_token_hash = ? AND verification_expires_at > UTC_TIMESTAMP() AND email_verified_at IS NULL', [digest]);
    if (result.affectedRows !== 1) S.fail(400, INVALID);
    return { success: true, message: 'Email verified. You can now sign in.' };
  }
  async function reset(token, password) {
    const digest = tokenHash(token); S.password(password);
    const [rows] = await db.execute('SELECT id, email FROM users WHERE reset_token_hash = ? AND reset_expires_at > UTC_TIMESTAMP()', [digest]);
    const user = rows[0];
    if (!user) S.fail(400, INVALID);
    await checkPassword(password);
    const hashed = await hashPassword(password);
    // A single conditional UPDATE both changes the password and consumes the token.
    // Concurrent requests, expired tokens and replays cannot win this condition twice.
    const [result] = await db.execute('UPDATE users SET password_hash = ?, auth_version = auth_version + 1, reset_token_hash = NULL, reset_expires_at = NULL WHERE id = ? AND reset_token_hash = ? AND reset_expires_at > UTC_TIMESTAMP()', [hashed, user.id, digest]);
    if (result.affectedRows !== 1) S.fail(400, INVALID);
    sessions.removeUser(user.id);
    if (sendMail && jobs.size < 20) background(() => sendMail({to:user.email, subject:'Your North Country password was changed', text:'Your North Country account password was reset. Existing login sessions were revoked. If this was not you, request a password reset immediately and contact the store.'}), 'password_notice_failed');
    return { success: true, message: 'Password updated. Sign in with your new password. If your email is not verified yet, verify it first.' };
  }
  return { ensureAvailable, request, verify, reset, drain: () => Promise.all([...jobs]) };
}
module.exports = { createAccountSecurity, tokenHash, GENERIC };
