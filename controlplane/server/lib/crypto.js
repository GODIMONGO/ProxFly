/**
 * Криптопримитивы control plane.
 * Ключ шифрования секретов — PROXFLY_SECRET_KEY (32 байта hex).
 * В проде берётся из Vault/SOPS, не из .env в git (карта, п.11,59).
 */
'use strict';

const crypto = require('crypto');

function masterKey() {
  const hex = process.env.PROXFLY_SECRET_KEY;
  if (!hex || hex.length !== 64) {
    throw new Error('PROXFLY_SECRET_KEY должен быть 32-байтным hex (64 символа)');
  }
  return Buffer.from(hex, 'hex');
}

/* ── Шифрование секретов кластеров (AES-256-GCM) ── */
function encryptSecret(plain) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', masterKey(), iv);
  const enc = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, enc]).toString('base64');
}

function decryptSecret(blob) {
  const raw = Buffer.from(blob, 'base64');
  const iv = raw.subarray(0, 12);
  const tag = raw.subarray(12, 28);
  const enc = raw.subarray(28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', masterKey(), iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(enc), decipher.final()]).toString('utf8');
}

/* ── Пароли (scrypt) ── */
function hashPassword(password, salt) {
  salt = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { hash, salt };
}
function verifyPassword(password, hash, salt) {
  const check = crypto.scryptSync(password, salt, 64).toString('hex');
  return check.length === hash.length &&
    crypto.timingSafeEqual(Buffer.from(check), Buffer.from(hash));
}

/* ── JWT (HS256), короткий access-токен (карта, п.57) ── */
function b64url(buf) {
  return Buffer.from(buf).toString('base64url');
}
function jwtSign(payload, ttlSeconds) {
  const secret = process.env.PROXFLY_JWT_SECRET || process.env.PROXFLY_SECRET_KEY || 'dev';
  const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = b64url(JSON.stringify({ ...payload, iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + ttlSeconds }));
  const sig = crypto.createHmac('sha256', secret).update(`${header}.${body}`).digest('base64url');
  return `${header}.${body}.${sig}`;
}
function jwtVerify(token) {
  if (!token || token.split('.').length !== 3) return null;
  const secret = process.env.PROXFLY_JWT_SECRET || process.env.PROXFLY_SECRET_KEY || 'dev';
  const [header, body, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', secret).update(`${header}.${body}`).digest('base64url');
  if (sig.length !== expected.length ||
      !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString());
    if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

/* ── API-ключи и refresh-токены (хешируются перед хранением) ── */
function newApiKey() {
  const key = 'pfk_' + crypto.randomBytes(24).toString('hex');
  return { key, hash: sha256(key) };
}
function newRefreshToken() {
  const token = crypto.randomBytes(32).toString('hex');
  return { token, hash: sha256(token) };
}
function sha256(s) {
  return crypto.createHash('sha256').update(String(s)).digest('hex');
}

module.exports = {
  encryptSecret, decryptSecret,
  hashPassword, verifyPassword,
  jwtSign, jwtVerify,
  newApiKey, newRefreshToken, sha256,
};
