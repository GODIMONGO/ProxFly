/**
 * Сессии ProxFly — подписанные HMAC-токены, без состояния на сервере.
 * Формат: base64url(JSON{u: username, exp}) + '.' + hmac
 *
 * Здесь же — двухфакторная авторизация (TOTP, RFC 6238) на встроенном crypto:
 * SHA1, 6 цифр, шаг 30 секунд, окно ±1 шаг на расхождение часов.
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

/* ── Двухфакторная авторизация (TOTP, RFC 6238) ───────────── */

const TOTP_STEP_SEC = 30;   // длина шага
const TOTP_DIGITS = 6;      // сколько цифр в коде
const TOTP_WINDOW = 1;      // допуск ±1 шаг (±30 секунд)
const TOTP_ISSUER = 'ProxFly';
const RECOVERY_CODES = 10;  // сколько одноразовых кодов выдаём при включении

const B32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** Buffer → base32 без padding (как ждут приложения-аутентификаторы). */
function base32Encode(buf) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

/** base32 → Buffer. Регистр, padding и разделители игнорируются. */
function base32Decode(str) {
  const clean = String(str || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  const out = [];
  let bits = 0;
  let value = 0;
  for (const ch of clean) {
    value = (value << 5) | B32_ALPHABET.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** Новый секрет: 20 случайных байт в base32 (160 бит, как рекомендует RFC 4226). */
function generateTotpSecret() {
  return base32Encode(crypto.randomBytes(20));
}

/** Код для конкретного номера шага (HOTP поверх HMAC-SHA1). */
function totpCodeAt(secret, counter) {
  const key = base32Decode(secret);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const digest = crypto.createHmac('sha1', key).update(msg).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const code = (digest.readUInt32BE(offset) & 0x7fffffff) % 10 ** TOTP_DIGITS;
  return String(code).padStart(TOTP_DIGITS, '0');
}

/** Проверка кода с допуском ±window шагов. Сравнение — за постоянное время. */
function verifyTotp(secret, code, window = TOTP_WINDOW) {
  const clean = String(code || '').replace(/\s/g, '');
  if (!secret || !new RegExp(`^\\d{${TOTP_DIGITS}}$`).test(clean)) return false;
  const counter = Math.floor(Date.now() / 1000 / TOTP_STEP_SEC);
  const given = Buffer.from(clean);
  let ok = false;
  // без раннего выхода из цикла — чтобы время ответа не зависело от совпадения
  for (let i = -window; i <= window; i++) {
    const candidate = Buffer.from(totpCodeAt(secret, counter + i));
    if (crypto.timingSafeEqual(candidate, given)) ok = true;
  }
  return ok;
}

/** Ссылка otpauth:// для импорта в приложение-аутентификатор. */
function otpauthUrl(secret, account, issuer = TOTP_ISSUER) {
  const label = encodeURIComponent(`${issuer}:${account}`);
  return `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}` +
    `&algorithm=SHA1&digits=${TOTP_DIGITS}&period=${TOTP_STEP_SEC}`;
}

/** Одноразовые резервные коды вида ABCD-EFGH (40 бит энтропии каждый). */
function generateRecoveryCodes(count = RECOVERY_CODES) {
  const codes = [];
  for (let i = 0; i < count; i++) {
    const raw = base32Encode(crypto.randomBytes(5)); // ровно 8 символов
    codes.push(raw.slice(0, 4) + '-' + raw.slice(4));
  }
  return codes;
}

module.exports = {
  createSession, verifySession, userFromRequest, SESSION_TTL_MS,
  generateTotpSecret, totpCodeAt, verifyTotp, otpauthUrl, generateRecoveryCodes,
  TOTP_STEP_SEC, TOTP_DIGITS, TOTP_WINDOW,
};
