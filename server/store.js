/**
 * Хранилище данных ProxFly — SQLite через встроенный модуль node:sqlite (Node 22.13+).
 * Никаких npm-зависимостей и нативной компиляции: БД лежит в /etc/proxfly/proxfly.db.
 * Содержит: пользователей, API-ключи, привязки VM, флаги блокировки (suspend).
 */
'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

const DATA_DIR = process.env.PROXFLY_DATA_DIR || '/etc/proxfly';
const DB_FILE = path.join(DATA_DIR, 'proxfly.db');

let db = null;

function getDb() {
  if (db) return db;
  fs.mkdirSync(DATA_DIR, { recursive: true });
  db = new DatabaseSync(DB_FILE);
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS settings (
      key   TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS users (
      username   TEXT PRIMARY KEY,
      hash       TEXT NOT NULL,
      salt       TEXT NOT NULL,
      role       TEXT NOT NULL DEFAULT 'user',
      vms        TEXT NOT NULL DEFAULT '[]',
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS api_keys (
      id         TEXT PRIMARY KEY,
      name       TEXT NOT NULL,
      key_hash   TEXT NOT NULL UNIQUE,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS suspended (
      vmid   INTEGER PRIMARY KEY,
      reason TEXT,
      at     TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS os_templates (
      id         TEXT PRIMARY KEY,
      name       TEXT NOT NULL,
      type       TEXT NOT NULL DEFAULT 'qemu',
      archive    TEXT NOT NULL,
      note       TEXT,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS audit (
      id      INTEGER PRIMARY KEY AUTOINCREMENT,
      at      TEXT NOT NULL,
      actor   TEXT NOT NULL,
      action  TEXT NOT NULL,
      vmid    INTEGER,
      details TEXT
    );
    -- Сетевые назначения ВМ: режим 'ports' (порты на общем IP) или 'ip' (выделенный IP)
    CREATE TABLE IF NOT EXISTS vm_net (
      vmid       INTEGER PRIMARY KEY,
      vm_ip      TEXT NOT NULL,          -- внутренний NAT-адрес (10.10.10.x)
      mode       TEXT NOT NULL DEFAULT 'ports',  -- ports | ip
      public_ip  TEXT,                   -- при mode=ip — выделенный публичный адрес
      ssh_port   INTEGER,                -- проброшенный порт → 22 (mode=ports)
      port_base  INTEGER,                -- начало диапазона проброшенных портов
      port_count INTEGER DEFAULT 10
    );
    -- Пул выделенных IP, которые админ докупил у провайдера
    CREATE TABLE IF NOT EXISTS ip_pool (
      address  TEXT PRIMARY KEY,
      status   TEXT NOT NULL DEFAULT 'free',  -- free | assigned
      vmid     INTEGER
    );
    -- Лимиты на сервер (сколько снимков/бекапов может держать клиент)
    CREATE TABLE IF NOT EXISTS vm_limits (
      vmid         INTEGER PRIMARY KEY,
      snap_limit   INTEGER NOT NULL DEFAULT 2,
      backup_limit INTEGER NOT NULL DEFAULT 2
    );
    -- Учёт трафика по месяцам (bytes = in+out)
    CREATE TABLE IF NOT EXISTS vm_traffic (
      vmid   INTEGER NOT NULL,
      month  TEXT NOT NULL,            -- YYYY-MM
      bytes  INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (vmid, month)
    );
    -- Последние кумулятивные счётчики (для вычисления дельты)
    CREATE TABLE IF NOT EXISTS vm_traffic_state (
      vmid       INTEGER PRIMARY KEY,
      last_bytes INTEGER NOT NULL DEFAULT 0,
      shaped     INTEGER NOT NULL DEFAULT 0  -- 1 = скорость урезана из-за квоты
    );
    -- Явно заданный админом тип ОС шаблона кластера. Автоопределение по ostype
    -- конфига работает только если ostype на шаблоне выставлен правильно, а на
    -- собранных вручную Windows-шаблонах это забывают сделать — тогда машина
    -- уезжает в Linux-ветку провижина (root + vendor-сниппет) и не работает.
    -- Запись здесь всегда побеждает автоопределение.
    CREATE TABLE IF NOT EXISTS template_os (
      vmid INTEGER PRIMARY KEY,
      os   TEXT NOT NULL,               -- linux | windows
      at   TEXT NOT NULL
    );
    -- Состояние фоновой установки пароля Administrator через QEMU guest agent.
    -- Windows не принимает пароль от Proxmox через cloud-init, поэтому он ставится
    -- агентом уже после загрузки гостя. Если агент не поднялся — клиент остаётся
    -- без пароля, и об этом обязаны узнать и админ, и клиент (см. server/app.js).
    CREATE TABLE IF NOT EXISTS win_setup (
      vmid       INTEGER PRIMARY KEY,
      status     TEXT NOT NULL,         -- pending | ok | failed
      attempts   INTEGER NOT NULL DEFAULT 0,
      started_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      error      TEXT
    );
  `);
  // Миграция: колонки лимита скорости/квоты в vm_limits (если ещё нет)
  for (const col of ['net_rate INTEGER', 'traffic_gb INTEGER', "over_action TEXT NOT NULL DEFAULT 'shape'"]) {
    try { db.exec(`ALTER TABLE vm_limits ADD COLUMN ${col}`); } catch { /* уже есть */ }
  }
  // Миграция: флаг блокировки интернета из-за квоты
  try { db.exec('ALTER TABLE vm_traffic_state ADD COLUMN blocked INTEGER NOT NULL DEFAULT 0'); } catch { /* уже есть */ }
  // Миграция: проброшенный порт RDP → гость:3389 (для Windows в режиме ports)
  try { db.exec('ALTER TABLE vm_net ADD COLUMN rdp_port INTEGER'); } catch { /* уже есть */ }
  // Миграция: тип ОС выданной машины (linux | windows). Раньше «виндовость» угадывали
  // по наличию rdp_port, но у Windows с ВЫДЕЛЕННЫМ IP порт RDP не пробрасывается —
  // и панель/биллинг показывали такому клиенту строку `ssh root@…`.
  try {
    db.exec('ALTER TABLE vm_net ADD COLUMN os TEXT');
    // Разовый бэкфилл для машин, выданных ДО появления колонки: там единственный
    // след Windows — проброшенный порт RDP (ровно по нему раньше и определяли тип).
    // Без этого у существующих Windows-машин строка подключения откатилась бы
    // на `ssh root@…`. Машинам с выделенным IP восстановить тип неоткуда —
    // они остаются linux, как и вели себя до этой правки.
    db.exec("UPDATE vm_net SET os = 'windows' WHERE os IS NULL AND rdp_port IS NOT NULL");
    db.exec("UPDATE vm_net SET os = 'linux' WHERE os IS NULL");
  } catch { /* уже есть */ }
  // Миграция: двухфакторная авторизация (TOTP) у пользователей
  for (const col of [
    'totp_secret TEXT',                                  // base32-секрет (есть и до включения)
    'totp_enabled INTEGER NOT NULL DEFAULT 0',            // 1 = 2FA требуется при входе
    "totp_recovery TEXT NOT NULL DEFAULT '[]'",           // JSON-массив sha256 резервных кодов
  ]) {
    try { db.exec(`ALTER TABLE users ADD COLUMN ${col}`); } catch { /* уже есть */ }
  }
  try { fs.chmodSync(DB_FILE, 0o600); } catch { /* не критично */ }
  return db;
}

function rowToUser(r) {
  if (!r) return null;
  let recovery = [];
  try { recovery = JSON.parse(r.totp_recovery || '[]'); } catch { /* битый JSON — считаем, что кодов нет */ }
  return {
    ...r,
    vms: JSON.parse(r.vms),
    createdAt: r.created_at,
    totpEnabled: !!r.totp_enabled,
    totpRecovery: Array.isArray(recovery) ? recovery : [],
  };
}

/* ── Секрет для подписи сессий ── */
function getSecret() {
  const d = getDb();
  const row = d.prepare('SELECT value FROM settings WHERE key = ?').get('session_secret');
  if (row) return row.value;
  const secret = crypto.randomBytes(32).toString('hex');
  d.prepare('INSERT INTO settings (key, value) VALUES (?, ?)').run('session_secret', secret);
  return secret;
}

/* ── Пароли ── */
function hashPassword(password, salt) {
  salt = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { hash, salt };
}

function verifyPassword(password, user) {
  const { hash } = hashPassword(password, user.salt);
  return crypto.timingSafeEqual(Buffer.from(hash), Buffer.from(user.hash));
}

/* ── Пользователи ── */
function findUser(username) {
  return rowToUser(getDb().prepare('SELECT * FROM users WHERE username = ?').get(username));
}

function listUsers() {
  return getDb().prepare('SELECT * FROM users ORDER BY created_at').all().map(rowToUser);
}

function countUsers() {
  return getDb().prepare('SELECT COUNT(*) AS n FROM users').get().n;
}

function createUser({ username, password, role = 'user', vms = [] }) {
  if (!/^[a-zA-Z0-9_.-]{2,32}$/.test(username || '')) throw new Error('Недопустимое имя пользователя');
  if (!password || password.length < 6) throw new Error('Пароль минимум 6 символов');
  if (findUser(username)) throw new Error('Пользователь уже существует');
  const { hash, salt } = hashPassword(password);
  getDb().prepare(
    'INSERT INTO users (username, hash, salt, role, vms, created_at) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(username, hash, salt, role, JSON.stringify(vms.map(Number)), new Date().toISOString());
  return findUser(username);
}

function updateUser(username, patch) {
  const user = findUser(username);
  if (!user) throw new Error('Пользователь не найден');
  const d = getDb();
  if (patch.password) {
    if (patch.password.length < 6) throw new Error('Пароль минимум 6 символов');
    const { hash, salt } = hashPassword(patch.password);
    d.prepare('UPDATE users SET hash = ?, salt = ? WHERE username = ?').run(hash, salt, username);
  }
  if (patch.role) {
    d.prepare('UPDATE users SET role = ? WHERE username = ?').run(patch.role, username);
  }
  if (patch.vms) {
    d.prepare('UPDATE users SET vms = ? WHERE username = ?')
      .run(JSON.stringify(patch.vms.map(Number)), username);
  }
  return findUser(username);
}

function deleteUser(username) {
  const res = getDb().prepare('DELETE FROM users WHERE username = ?').run(username);
  if (res.changes === 0) throw new Error('Пользователь не найден');
}

/* ── Двухфакторная авторизация (TOTP) ── */

/** Резервный код к каноническому виду: только буквы/цифры в верхнем регистре. */
function normalizeRecoveryCode(code) {
  return String(code || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}

/** Резервные коды храним только хэшами (энтропии хватает, соль не нужна). */
function hashRecoveryCode(code) {
  return crypto.createHash('sha256').update(normalizeRecoveryCode(code)).digest('hex');
}

/** Сохранить свежий секрет. 2FA при этом остаётся выключенной до подтверждения кодом. */
function setTotpSecret(username, secret) {
  const res = getDb().prepare(
    "UPDATE users SET totp_secret = ?, totp_enabled = 0, totp_recovery = '[]' WHERE username = ?"
  ).run(secret, username);
  if (res.changes === 0) throw new Error('Пользователь не найден');
}

/** Включить 2FA и записать хэши выданных резервных кодов. */
function enableTotp(username, recoveryCodes) {
  const hashes = JSON.stringify((recoveryCodes || []).map(hashRecoveryCode));
  const res = getDb().prepare(
    'UPDATE users SET totp_enabled = 1, totp_recovery = ? WHERE username = ?'
  ).run(hashes, username);
  if (res.changes === 0) throw new Error('Пользователь не найден');
}

/** Выключить 2FA: убрать секрет и все резервные коды. */
function disableTotp(username) {
  getDb().prepare(
    "UPDATE users SET totp_secret = NULL, totp_enabled = 0, totp_recovery = '[]' WHERE username = ?"
  ).run(username);
}

/** Проверить резервный код и сжечь его (одноразовый). */
function useRecoveryCode(username, code) {
  if (!normalizeRecoveryCode(code)) return false;
  const user = findUser(username);
  if (!user || !user.totp_enabled) return false;
  const target = hashRecoveryCode(code);
  const left = user.totpRecovery.filter((h) => h !== target);
  if (left.length === user.totpRecovery.length) return false; // такого кода нет
  getDb().prepare('UPDATE users SET totp_recovery = ? WHERE username = ?')
    .run(JSON.stringify(left), username);
  return true;
}

/* ── API-ключи (для биллинга) ── */
function createApiKey(name) {
  const key = 'pfk_' + crypto.randomBytes(24).toString('hex');
  const keyHash = crypto.createHash('sha256').update(key).digest('hex');
  const id = crypto.randomBytes(6).toString('hex');
  const createdAt = new Date().toISOString();
  getDb().prepare('INSERT INTO api_keys (id, name, key_hash, created_at) VALUES (?, ?, ?, ?)')
    .run(id, name, keyHash, createdAt);
  return { id, name, key, createdAt }; // открытый ключ показывается только один раз
}

function listApiKeys() {
  return getDb().prepare('SELECT id, name, created_at AS createdAt FROM api_keys ORDER BY created_at').all();
}

function verifyApiKey(key) {
  if (!key) return null;
  const keyHash = crypto.createHash('sha256').update(String(key)).digest('hex');
  return getDb().prepare('SELECT id, name FROM api_keys WHERE key_hash = ?').get(keyHash) || null;
}

function deleteApiKey(id) {
  const res = getDb().prepare('DELETE FROM api_keys WHERE id = ?').run(id);
  if (res.changes === 0) throw new Error('Ключ не найден');
}

/* ── Блокировка (suspend) ── */
function suspendVm(vmid, reason) {
  getDb().prepare('INSERT OR REPLACE INTO suspended (vmid, reason, at) VALUES (?, ?, ?)')
    .run(Number(vmid), reason || 'billing', new Date().toISOString());
}

function unsuspendVm(vmid) {
  getDb().prepare('DELETE FROM suspended WHERE vmid = ?').run(Number(vmid));
}

function isSuspended(vmid) {
  return getDb().prepare('SELECT reason, at FROM suspended WHERE vmid = ?').get(Number(vmid)) || null;
}

/* ── Настройки (ключ-значение) ── */
function getSetting(key, def = null) {
  const row = getDb().prepare('SELECT value FROM settings WHERE key = ?').get(key);
  return row ? row.value : def;
}

function setSetting(key, value) {
  getDb().prepare('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)').run(key, String(value ?? ''));
}

/* ── Шаблоны ОС (для переустановки) ── */
function listOsTemplates() {
  return getDb().prepare(
    'SELECT id, name, type, archive, note, created_at AS createdAt FROM os_templates ORDER BY name'
  ).all();
}

function getOsTemplate(id) {
  return getDb().prepare(
    'SELECT id, name, type, archive, note FROM os_templates WHERE id = ?'
  ).get(id) || null;
}

function createOsTemplate({ name, type, archive, note }) {
  if (!name || !archive) throw new Error('Укажите название и архив');
  if (!['qemu', 'lxc'].includes(type)) throw new Error('Тип: qemu или lxc');
  const id = crypto.randomBytes(6).toString('hex');
  getDb().prepare(
    'INSERT INTO os_templates (id, name, type, archive, note, created_at) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(id, name, type, archive, note || null, new Date().toISOString());
  return getOsTemplate(id);
}

function deleteOsTemplate(id) {
  const res = getDb().prepare('DELETE FROM os_templates WHERE id = ?').run(id);
  if (res.changes === 0) throw new Error('Шаблон не найден');
}

/* ── Тип ОС шаблонов кластера (переопределение автоопределения) ── */

const OS_KINDS = ['linux', 'windows'];

/** Карта vmid → 'linux' | 'windows' для всех шаблонов, заданных админом вручную. */
function listTemplateOs() {
  const map = {};
  for (const r of getDb().prepare('SELECT vmid, os FROM template_os').all()) map[r.vmid] = r.os;
  return map;
}

function getTemplateOs(vmid) {
  const r = getDb().prepare('SELECT os FROM template_os WHERE vmid = ?').get(Number(vmid));
  return r ? r.os : null;
}

/** Задать тип ОС шаблона; os = null снимает переопределение (вернётся автоопределение). */
function setTemplateOs(vmid, os) {
  const d = getDb();
  if (os == null || os === '') {
    d.prepare('DELETE FROM template_os WHERE vmid = ?').run(Number(vmid));
    return;
  }
  if (!OS_KINDS.includes(os)) throw new Error('Тип ОС: linux или windows');
  d.prepare('INSERT OR REPLACE INTO template_os (vmid, os, at) VALUES (?, ?, ?)')
    .run(Number(vmid), os, new Date().toISOString());
}

/* ── Установка пароля Administrator на Windows (фоновая, через guest agent) ── */

/**
 * Отметить фазу настройки Windows. status: pending | ok | failed.
 * Пишем при старте фоновой задачи и при каждом её исходе — панель и биллинг
 * читают это, чтобы не показывать клиенту пустое место вместо объяснения.
 */
function setWinSetup(vmid, status, { attempts = 0, error = null } = {}) {
  const d = getDb();
  const now = new Date().toISOString();
  const prev = d.prepare('SELECT started_at FROM win_setup WHERE vmid = ?').get(Number(vmid));
  d.prepare(
    `INSERT OR REPLACE INTO win_setup (vmid, status, attempts, started_at, updated_at, error)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).run(Number(vmid), status, Number(attempts) || 0, (prev && prev.started_at) || now, now, error || null);
}

function getWinSetup(vmid) {
  return getDb().prepare(
    'SELECT vmid, status, attempts, started_at AS startedAt, updated_at AS updatedAt, error FROM win_setup WHERE vmid = ?'
  ).get(Number(vmid)) || null;
}

/** Все машины, где установка пароля Windows провалилась — для плашки админу. */
function listWinSetupFailed() {
  return getDb().prepare(
    "SELECT vmid, status, attempts, updated_at AS updatedAt, error FROM win_setup WHERE status = 'failed' ORDER BY updated_at DESC"
  ).all();
}

function deleteWinSetup(vmid) {
  getDb().prepare('DELETE FROM win_setup WHERE vmid = ?').run(Number(vmid));
}

/* ── Журнал действий ── */
function audit(actor, action, vmid, details) {
  getDb().prepare('INSERT INTO audit (at, actor, action, vmid, details) VALUES (?, ?, ?, ?, ?)')
    .run(new Date().toISOString(), actor, action, vmid ?? null,
      details ? JSON.stringify(details) : null);
}

function listAudit(limit = 200) {
  return getDb().prepare(
    'SELECT at, actor, action, vmid, details FROM audit ORDER BY id DESC LIMIT ?'
  ).all(limit);
}

/* ── Сетевые назначения ВМ ── */
function setVmNet(rec) {
  getDb().prepare(
    `INSERT OR REPLACE INTO vm_net (vmid, vm_ip, mode, public_ip, ssh_port, port_base, port_count, rdp_port, os)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(rec.vmid, rec.vm_ip, rec.mode, rec.public_ip ?? null, rec.ssh_port ?? null, rec.port_base ?? null, rec.port_count ?? 10, rec.rdp_port ?? null, rec.os ?? null);
}
function getVmNet(vmid) {
  return getDb().prepare('SELECT * FROM vm_net WHERE vmid = ?').get(Number(vmid)) || null;
}
function listVmNet() {
  return getDb().prepare('SELECT * FROM vm_net').all();
}
function deleteVmNet(vmid) {
  getDb().prepare('DELETE FROM vm_net WHERE vmid = ?').run(Number(vmid));
}

/* ── Пул выделенных IP ── */
function addPoolIps(addrs) {
  const st = getDb().prepare(`INSERT OR IGNORE INTO ip_pool (address, status) VALUES (?, 'free')`);
  for (const a of addrs) st.run(a);
}
function listPoolIps() {
  return getDb().prepare('SELECT * FROM ip_pool ORDER BY address').all();
}
function claimFreeIp(vmid) {
  const d = getDb();
  const ip = d.prepare(`SELECT address FROM ip_pool WHERE status='free' ORDER BY address LIMIT 1`).get();
  if (!ip) return null;
  d.prepare(`UPDATE ip_pool SET status='assigned', vmid=? WHERE address=?`).run(vmid, ip.address);
  return ip.address;
}
function releasePoolIp(vmid) {
  getDb().prepare(`UPDATE ip_pool SET status='free', vmid=NULL WHERE vmid=?`).run(Number(vmid));
}
function deletePoolIp(address) {
  getDb().prepare('DELETE FROM ip_pool WHERE address = ?').run(address);
}

/* ── Лимиты на сервер (снимки/бекапы/скорость/трафик) ── */
const DEFAULT_LIMITS = { snap_limit: 2, backup_limit: 2, net_rate: null, traffic_gb: null, over_action: 'shape' };
function getLimits(vmid) {
  const row = getDb().prepare('SELECT snap_limit, backup_limit, net_rate, traffic_gb, over_action FROM vm_limits WHERE vmid = ?').get(Number(vmid));
  return row || { ...DEFAULT_LIMITS };
}
function setLimits(vmid, patch) {
  const cur = getLimits(vmid);
  const v = (k) => (patch[k] !== undefined ? patch[k] : cur[k]);
  getDb().prepare(
    `INSERT OR REPLACE INTO vm_limits (vmid, snap_limit, backup_limit, net_rate, traffic_gb, over_action)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).run(Number(vmid),
    v('snap_limit') != null ? Number(v('snap_limit')) : 2,
    v('backup_limit') != null ? Number(v('backup_limit')) : 2,
    v('net_rate') != null && v('net_rate') !== '' ? Number(v('net_rate')) : null,
    v('traffic_gb') != null && v('traffic_gb') !== '' ? Number(v('traffic_gb')) : null,
    v('over_action') || 'shape');
}
function deleteLimits(vmid) {
  const db = getDb();
  db.prepare('DELETE FROM vm_limits WHERE vmid = ?').run(Number(vmid));
  db.prepare('DELETE FROM vm_traffic WHERE vmid = ?').run(Number(vmid));
  db.prepare('DELETE FROM vm_traffic_state WHERE vmid = ?').run(Number(vmid));
}

/* ── Учёт трафика ── */
function addTraffic(vmid, month, deltaBytes) {
  const db = getDb();
  db.prepare('INSERT OR IGNORE INTO vm_traffic (vmid, month, bytes) VALUES (?, ?, 0)').run(Number(vmid), month);
  db.prepare('UPDATE vm_traffic SET bytes = bytes + ? WHERE vmid = ? AND month = ?').run(Math.max(0, Math.round(deltaBytes)), Number(vmid), month);
}
function getTraffic(vmid, month) {
  const r = getDb().prepare('SELECT bytes FROM vm_traffic WHERE vmid = ? AND month = ?').get(Number(vmid), month);
  return r ? r.bytes : 0;
}
function getTrafficState(vmid) {
  return getDb().prepare('SELECT last_bytes, shaped, blocked FROM vm_traffic_state WHERE vmid = ?').get(Number(vmid)) || { last_bytes: 0, shaped: 0, blocked: 0 };
}
function setTrafficState(vmid, lastBytes, shaped, blocked = 0) {
  getDb().prepare('INSERT OR REPLACE INTO vm_traffic_state (vmid, last_bytes, shaped, blocked) VALUES (?, ?, ?, ?)')
    .run(Number(vmid), Math.round(lastBytes), shaped ? 1 : 0, blocked ? 1 : 0);
}
// IP гостей (NAT) с активной блокировкой интернета из-за квоты — для netfwd
function listBlockedVmIps() {
  return getDb().prepare(
    "SELECT n.vm_ip AS ip FROM vm_traffic_state s JOIN vm_net n ON n.vmid = s.vmid WHERE s.blocked = 1 AND n.vm_ip LIKE '10.10.10.%'"
  ).all().map((r) => r.ip);
}

module.exports = {
  getSecret, hashPassword, verifyPassword,
  getSetting, setSetting,
  listOsTemplates, getOsTemplate, createOsTemplate, deleteOsTemplate,
  listTemplateOs, getTemplateOs, setTemplateOs,
  setWinSetup, getWinSetup, listWinSetupFailed, deleteWinSetup,
  audit, listAudit,
  findUser, listUsers, countUsers, createUser, updateUser, deleteUser,
  setTotpSecret, enableTotp, disableTotp, useRecoveryCode,
  createApiKey, listApiKeys, verifyApiKey, deleteApiKey,
  suspendVm, unsuspendVm, isSuspended,
  setVmNet, getVmNet, listVmNet, deleteVmNet,
  addPoolIps, listPoolIps, claimFreeIp, releasePoolIp, deletePoolIp,
  getLimits, setLimits, deleteLimits,
  addTraffic, getTraffic, getTrafficState, setTrafficState, listBlockedVmIps,
};
