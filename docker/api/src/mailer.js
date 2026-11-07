'use strict';
// Outgoing mail: the two link messages (email verification, password reset) and their transports.
// The raw token only exists inside the link built here; it is never returned by any route.

const nodemailer = require('nodemailer');
const log = require('./log');

const TEXTS = {
  en: {
    verifySubject: 'Confirm your Ice Skating account',
    verifyBody: (username, link, hours) =>
      `Hi ${username},\n\nconfirm your email address to activate your Ice Skating account:\n\n${link}\n\n` +
      `The link expires in ${hours} hours. If you did not create this account, ignore this message.\n`,
    resetSubject: 'Reset your Ice Skating password',
    resetBody: (username, link, minutes) =>
      `Hi ${username},\n\nsomeone asked to reset the password of your Ice Skating account. ` +
      `To choose a new password open:\n\n${link}\n\nThe link expires in ${minutes} minutes and works once. ` +
      `If you did not ask for it, ignore this message: your password does not change.\n`,
  },
  it: {
    verifySubject: 'Conferma il tuo account Ice Skating',
    verifyBody: (username, link, hours) =>
      `Ciao ${username},\n\nconferma il tuo indirizzo email per attivare il tuo account Ice Skating:\n\n${link}\n\n` +
      `Il link scade tra ${hours} ore. Se non hai creato tu questo account, ignora questo messaggio.\n`,
    resetSubject: 'Reimposta la password di Ice Skating',
    resetBody: (username, link, minutes) =>
      `Ciao ${username},\n\nè stato chiesto di reimpostare la password del tuo account Ice Skating. ` +
      `Per sceglierne una nuova apri:\n\n${link}\n\nIl link scade tra ${minutes} minuti e funziona una sola volta. ` +
      `Se non l'hai chiesto tu, ignora questo messaggio: la password non cambia.\n`,
  },
};

function language(lang) {
  return lang === 'it' ? 'it' : 'en';
}

function createMailer(config) {
  const mail = config.mail;
  let transport = null;
  if (mail.transport === 'smtp') {
    transport = nodemailer.createTransport({
      host: mail.host,
      port: mail.port,
      secure: mail.security === 'tls', // implicit TLS (port 465)
      requireTLS: mail.security === 'starttls', // refuse a relay that does not offer STARTTLS
      ignoreTLS: mail.security === 'none',
      auth: mail.username ? { user: mail.username, pass: mail.password } : undefined,
      connectionTimeout: mail.timeoutSeconds * 1000,
      greetingTimeout: mail.timeoutSeconds * 1000,
      socketTimeout: mail.timeoutSeconds * 1000,
      // The relay's certificate is always verified: there is deliberately no switch to disable it.
    });
  }

  async function send(to, subject, text) {
    if (!transport) {
      // MAIL_TRANSPORT=log: development only (enforced by config validation).
      log.info('Mail (log transport)', { to, subject, text });
      return;
    }
    await transport.sendMail({ from: { name: mail.fromName, address: mail.fromAddress }, to, subject, text });
  }

  function link(pathname, token, lang) {
    const url = new URL(pathname, config.publicBaseUrl);
    url.searchParams.set('token', token);
    url.searchParams.set('lang', language(lang));
    return url.toString();
  }

  return {
    async sendVerification(user, token, lang) {
      const t = TEXTS[language(lang)];
      await send(user.email, t.verifySubject, t.verifyBody(user.username, link('/verify-email', token, lang), config.verifyEmailTtlHours));
    },
    async sendPasswordReset(user, token, lang) {
      const t = TEXTS[language(lang)];
      await send(user.email, t.resetSubject, t.resetBody(user.username, link('/password-reset', token, lang), config.passwordResetTtlMinutes));
    },
  };
}

module.exports = { createMailer };
