/**
 * Сессии ProxFly — подписанные HMAC-токены, без состояния на сервере.
 * Формат: base64url(JSON{u: username, exp}) + '.' + hmac
 */
'use strict';

const crypto = require('crypto');
const store = require('./store');

const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 часов

function sign(payload) {
  const secret = store.getSecret();
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(body).digest('base64url');
  return body + '.' + sig;
}

function createSession(username) {
  return sign({ u: username, exp: Date.now() + SESSION_TTL_MS });
}

function verifySession(token) {
  if (!token || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  const secret = store.getSecret();
  const expected = crypto.createHmac('sha256', secret).update(body).digest('base64url');
  try {
    if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString());
    if (payload.exp < Date.now()) return null;
    return store.findUser(payload.u);
  } catch {
    return null;
  }
}

/** Достаёт пользователя из запроса (cookie pf_session или Bearer). */
function userFromRequest(req) {
  const cookie = (req.headers.cookie || '')
    .split(';')
    .map((s) => s.trim())
    .find((s) => s.startsWith('pf_session='));
  const token = cookie
    ? cookie.slice('pf_session='.length)
    : (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  return verifySession(token);
}

module.exports = { createSession, verifySession, userFromRequest, SESSION_TTL_MS };
