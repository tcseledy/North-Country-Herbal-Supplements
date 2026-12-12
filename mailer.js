'use strict';
const nodemailer = require('nodemailer');
const S = require('./security');
function smtpOptions(env) {
  const names = ['SMTP_HOST', 'SMTP_PORT', 'SMTP_USER', 'SMTP_PASSWORD', 'MAIL_FROM'];
  if (!names.some(key => env[key])) return null;
  if (names.some(key => !env[key]?.trim())) throw new Error('Complete all SMTP settings before enabling account email.');
  const port = Number(env.SMTP_PORT);
  if (![465, 587].includes(port)) throw new Error('Use SMTP port 465 (TLS) or 587 (STARTTLS).');
  if (!/^[a-zA-Z0-9.-]+$/.test(env.SMTP_HOST)) throw new Error('Invalid SMTP host.');
  S.email(env.MAIL_FROM);
  return { host: env.SMTP_HOST, port, secure: port === 465, requireTLS: true,
    auth: { user: env.SMTP_USER, pass: env.SMTP_PASSWORD },
    tls: { minVersion: 'TLSv1.2', rejectUnauthorized: true },
    connectionTimeout: 10000, greetingTimeout: 10000, socketTimeout: 20000,
    disableFileAccess: true, disableUrlAccess: true, logger: false, debug: false };
}
function createMailer(env) {
  const options = smtpOptions(env);
  if (!options) return null;
  return async message => {
    // One transport per bounded queue job lets the deadline close just that connection.
    const transport = nodemailer.createTransport(options);
    let timer;
    try {
      return await Promise.race([
        transport.sendMail({ from: env.MAIL_FROM, ...message }),
        new Promise((_, reject) => { timer = setTimeout(() => { transport.close(); reject(new Error('Email delivery timed out.')); }, 30000); })
      ]);
    } finally { clearTimeout(timer); transport.close(); }
  };
}
module.exports = { smtpOptions, createMailer };
