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
  `);
  // Миграция: колонки лимита скорости/квоты в vm_limits (если ещё нет)
  for (const col of ['net_rate INTEGER', 'traffic_gb INTEGER', "over_action TEXT NOT NULL DEFAULT 'shape'"]) {
    try { db.exec(`ALTER TABLE vm_limits ADD COLUMN ${col}`); } catch { /* уже есть */ }
  }
  // Миграция: флаг блокировки интернета из-за квоты
  try { db.exec('ALTER TABLE vm_traffic_state ADD COLUMN blocked INTEGER NOT NULL DEFAULT 0'); } catch { /* уже есть */ }
  // Миграция: проброшенный порт RDP → гость:3389 (для Windows в режиме ports)
  try { db.exec('ALTER TABLE vm_net ADD COLUMN rdp_port INTEGER'); } catch { /* уже есть */ }
  try { fs.chmodSync(DB_FILE, 0o600); } catch { /* не критично */ }
  return db;
}

function rowToUser(r) {
  if (!r) return null;
  return { ...r, vms: JSON.parse(r.vms), createdAt: r.created_at };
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
    `INSERT OR REPLACE INTO vm_net (vmid, vm_ip, mode, public_ip, ssh_port, port_base, port_count, rdp_port)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(rec.vmid, rec.vm_ip, rec.mode, rec.public_ip ?? null, rec.ssh_port ?? null, rec.port_base ?? null, rec.port_count ?? 10, rec.rdp_port ?? null);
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
  audit, listAudit,
  findUser, listUsers, countUsers, createUser, updateUser, deleteUser,
  createApiKey, listApiKeys, verifyApiKey, deleteApiKey,
  suspendVm, unsuspendVm, isSuspended,
  setVmNet, getVmNet, listVmNet, deleteVmNet,
  addPoolIps, listPoolIps, claimFreeIp, releasePoolIp, deletePoolIp,
  getLimits, setLimits, deleteLimits,
  addTraffic, getTraffic, getTrafficState, setTrafficState, listBlockedVmIps,
};
