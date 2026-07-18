/**
 * Клиент Proxmox VE API. Аутентификация через API-токен
 * (создаётся установочным скриптом, хранится в config.json).
 */
'use strict';

const https = require('https');
const fs = require('fs');
const path = require('path');

const CONFIG_FILE = process.env.PROXFLY_CONFIG ||
  path.join(process.env.PROXFLY_DATA_DIR || '/etc/proxfly', 'config.json');

let config = null;
function getConfig() {
  if (!config) {
    config = JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8').replace(/^\uFEFF/, ''));
  }
  return config;
}

// Самоподписанный сертификат PVE — проверку отключаем только для этого соединения.
// maxSockets ограничивает параллельные соединения, чтобы не исчерпать воркеры pveproxy.
const agent = new https.Agent({ rejectUnauthorized: false, keepAlive: true, maxSockets: 6 });

// ── Семафор: не больше N одновременных запросов к pveproxy ──
const MAX_INFLIGHT = 6;
let inflight = 0;
const waiters = [];
function acquire() {
  if (inflight < MAX_INFLIGHT) { inflight++; return Promise.resolve(); }
  return new Promise((res) => waiters.push(res));
}
function release() {
  inflight--;
  const next = waiters.shift();
  if (next) { inflight++; next(); }
}

// ── Короткий кэш для «тяжёлых» листингов (снижает нагрузку от автообновления) ──
const cache = new Map(); // key -> { at, data }
const CACHE_TTL = 3000;
function cacheable(apiPath) {
  return apiPath === '/cluster/resources' || apiPath === '/nodes' || apiPath === '/cluster/tasks';
}

/** Запрос к API Proxmox: кэш листингов, семафор, ретрай идемпотентных при обрыве keep-alive. */
async function pve(method, apiPath, params) {
  // Кэш только для листингов без параметров (GET /cluster/resources и т.п.)
  const useCache = method === 'GET' && cacheable(apiPath) && !params;
  if (useCache) {
    const hit = cache.get(apiPath);
    if (hit && Date.now() - hit.at < CACHE_TTL) return hit.data;
  }

  const idempotent = method === 'GET' || method === 'DELETE';
  const tries = idempotent ? 3 : 1;
  let lastErr;
  await acquire();
  try {
    for (let i = 0; i < tries; i++) {
      try {
        const data = await pveOnce(method, apiPath, params);
        if (useCache) cache.set(apiPath, { at: Date.now(), data });
        return data;
      } catch (e) {
        lastErr = e;
        // ретраим только сетевые обрывы, не 4xx/5xx от PVE
        if (!idempotent || !/hang up|ECONNRESET|timeout|socket/i.test(e.message)) throw e;
        await new Promise((r) => setTimeout(r, 200 * (i + 1)));
      }
    }
  } finally {
    release();
  }
  throw lastErr;
}

function pveOnce(method, apiPath, params) {
  const cfg = getConfig();
  let body = '';
  let urlPath = '/api2/json' + apiPath;

  if (params && (method === 'GET' || method === 'DELETE')) {
    const qs = new URLSearchParams(params).toString();
    if (qs) urlPath += '?' + qs;
  } else if (params) {
    body = new URLSearchParams(params).toString();
  }

  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        host: cfg.pveHost || '127.0.0.1',
        port: cfg.pvePort || 8006,
        path: urlPath,
        method,
        agent,
        timeout: 30000,
        headers: {
          Authorization: `PVEAPIToken=${cfg.tokenId}=${cfg.tokenSecret}`,
          'Content-Type': 'application/x-www-form-urlencoded',
          'Content-Length': Buffer.byteLength(body),
        },
      },
      (res) => {
        let raw = '';
        res.on('data', (c) => (raw += c));
        res.on('end', () => {
          if (res.statusCode >= 400) {
            return reject(new Error(`PVE ${res.statusCode}: ${raw.slice(0, 300)}`));
          }
          try {
            resolve(JSON.parse(raw).data);
          } catch {
            reject(new Error('Некорректный ответ PVE API'));
          }
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error('PVE API timeout')));
    req.on('error', reject);
    req.end(body);
  });
}

/** Гостевые машины кластера (VM + LXC), БЕЗ шаблонов — их нельзя показывать как серверы. */
async function listGuests() {
  const resources = await pve('GET', '/cluster/resources', { type: 'vm' });
  return resources.filter((r) => !r.template).map((r) => ({
    vmid: r.vmid,
    name: r.name || String(r.vmid),
    node: r.node,
    type: r.type, // 'qemu' | 'lxc'
    status: r.status,
    cpu: r.cpu || 0,
    maxcpu: r.maxcpu || 0,
    mem: r.mem || 0,
    maxmem: r.maxmem || 0,
    disk: r.maxdisk || 0,
    uptime: r.uptime || 0,
  }));
}

async function findGuest(vmid) {
  const guests = await listGuests();
  return guests.find((g) => g.vmid === Number(vmid)) || null;
}

/** Действие над машиной: start | stop | shutdown | reboot. Возвращает UPID задачи. */
async function guestAction(guest, action) {
  const base = `/nodes/${guest.node}/${guest.type}/${guest.vmid}/status/${action}`;
  return pve('POST', base, {});
}

function vmPath(guest) {
  return `/nodes/${guest.node}/${guest.type}/${guest.vmid}`;
}

/* ── Статистика нагрузки (RRD) ── */
const rrddata = (g, timeframe = 'hour') =>
  pve('GET', `${vmPath(g)}/rrddata`, { timeframe, cf: 'AVERAGE' });

/* ── Снимки ── */
const listSnapshots = (g) => pve('GET', `${vmPath(g)}/snapshot`);
const createSnapshot = (g, name, description) =>
  pve('POST', `${vmPath(g)}/snapshot`, { snapname: name, description: description || '' });
const rollbackSnapshot = (g, name) => pve('POST', `${vmPath(g)}/snapshot/${encodeURIComponent(name)}/rollback`, {});
const deleteSnapshot = (g, name) => pve('DELETE', `${vmPath(g)}/snapshot/${encodeURIComponent(name)}`);

/* ── Бекапы ── */

/** Хранилища узла, поддерживающие бекапы. */
async function backupStorages(node) {
  const list = await pve('GET', `/nodes/${node}/storage`, { content: 'backup' });
  return list.filter((s) => s.active !== 0 && s.enabled !== 0);
}

/** Все архивы бекапов машины по всем backup-хранилищам её узла. */
async function listBackups(guest) {
  const storages = await backupStorages(guest.node);
  const all = [];
  for (const s of storages) {
    const items = await pve('GET', `/nodes/${guest.node}/storage/${s.storage}/content`, {
      content: 'backup', vmid: guest.vmid,
    }).catch(() => []);
    all.push(...items.map((i) => ({ ...i, storage: s.storage })));
  }
  return all.sort((a, b) => (b.ctime || 0) - (a.ctime || 0));
}

/** Создать бекап (vzdump, режим snapshot, zstd). */
async function createBackup(guest, storage) {
  return pve('POST', `/nodes/${guest.node}/vzdump`, {
    vmid: guest.vmid, storage, mode: 'snapshot', compress: 'zstd', remove: 0,
  });
}

/** Удалить бекап-архив по volid. */
function deleteBackup(node, volid) {
  const storage = String(volid).split(':')[0];
  return pve('DELETE', `/nodes/${node}/storage/${storage}/content/${encodeURIComponent(volid)}`);
}

/**
 * Восстановление/переустановка из архива на тот же VMID (перезаписывает машину).
 * KVM (qemu) и LXC поддерживаются; параметры машины берутся из архива.
 */
async function restoreArchive(guest, archive) {
  if (guest.type === 'qemu') {
    return pve('POST', `/nodes/${guest.node}/qemu`, {
      vmid: guest.vmid, archive, force: 1,
    });
  }
  return pve('POST', `/nodes/${guest.node}/lxc`, {
    vmid: guest.vmid, ostemplate: archive, restore: 1, force: 1,
  });
}

/* ── Конфигурация и rescue ── */
const getVmConfig = (g) => pve('GET', `${vmPath(g)}/config`);
const setVmConfig = (g, params) => pve('POST', `${vmPath(g)}/config`, params);

/** Текущий статус (кумулятивные счётчики netin/netout в байтах с момента старта). */
const statusCurrent = (g) => pve('GET', `${vmPath(g)}/status/current`);

/**
 * Лимит скорости сети (Мбит/с) на net0. mbit=null снимает ограничение.
 * PVE `rate` задаётся в МБ/с (= Мбит/8).
 */
async function setNetRate(guest, mbit) {
  const cfg = await getVmConfig(guest);
  let net0 = cfg.net0;
  if (!net0) return null;
  net0 = net0.split(',').filter((p) => !p.startsWith('rate=')).join(',');
  if (mbit != null && Number(mbit) > 0) net0 += `,rate=${(Number(mbit) / 8).toFixed(2)}`;
  return setVmConfig(guest, { net0 });
}

/* ── Смена пароля через QEMU guest agent ── */
async function setGuestPassword(guest, username, password) {
  if (guest.type !== 'qemu') {
    throw new Error('Смена пароля доступна только для KVM с установленным QEMU guest agent');
  }
  return pve('POST', `${vmPath(guest)}/agent/set-user-password`, { username, password });
}

/* ── noVNC ── */
async function vncProxy(guest) {
  // generate-password: одноразовый VNC-пароль сессии (карта, п.38); не переиспользуем тикет
  return pve('POST', `${vmPath(guest)}/vncproxy`, { websocket: 1, 'generate-password': 1 });
}

/* ── Задачи и контент ── */
const taskStatus = (node, upid) => pve('GET', `/nodes/${encodeURIComponent(node)}/tasks/${encodeURIComponent(upid)}/status`);

/** Все backup-архивы кластера (для выбора шаблона ОС админом). */
async function listAllBackupArchives() {
  const nodes = await pve('GET', '/nodes');
  const seen = new Set();
  const all = [];
  for (const n of nodes) {
    const storages = await backupStorages(n.node).catch(() => []);
    for (const s of storages) {
      const items = await pve('GET', `/nodes/${n.node}/storage/${s.storage}/content`, { content: 'backup' })
        .catch(() => []);
      for (const i of items) {
        if (!seen.has(i.volid)) {
          seen.add(i.volid);
          all.push(i);
        }
      }
    }
  }
  return all.sort((a, b) => (b.ctime || 0) - (a.ctime || 0));
}

/** ISO-образы кластера (для rescue). */
async function listIsos() {
  const nodes = await pve('GET', '/nodes');
  const seen = new Set();
  const all = [];
  for (const n of nodes) {
    const storages = await pve('GET', `/nodes/${n.node}/storage`, { content: 'iso' }).catch(() => []);
    for (const s of storages) {
      const items = await pve('GET', `/nodes/${n.node}/storage/${s.storage}/content`, { content: 'iso' })
        .catch(() => []);
      for (const i of items) {
        if (!seen.has(i.volid)) {
          seen.add(i.volid);
          all.push(i);
        }
      }
    }
  }
  return all;
}

/* ── Провижининг из cloud-init шаблона (создание сервера) ── */

/**
 * Автоопределение типа ОС шаблона. Источники по убыванию надёжности:
 *   'ostype' — ostype в конфиге ВМ (win10/win11/win2k22/… → windows). Это то, что
 *              реально влияет на подсовываемые Proxmox дефолты (в т.ч. citype),
 *              но на самосборных шаблонах его часто забывают выставить;
 *   'name'   — подстрока в имени шаблона. Ненадёжно (шаблон «win-test-linux»),
 *              используется только когда ostype пуст или равен дефолтному 'other';
 *   'default'— ничего не известно → linux.
 * Итог всегда можно переопределить вручную (store.template_os, см. server/app.js).
 */
function detectTemplateOs(ostype, name) {
  if (/^win/i.test(ostype || '')) return { os: 'windows', osSource: 'ostype' };
  // l24/l26/solaris/… — заведомо не Windows
  if (ostype && ostype !== 'other') return { os: 'linux', osSource: 'ostype' };
  if (/(^|[^a-z])(win|windows)([^a-z]|$)/i.test(name || '')) return { os: 'windows', osSource: 'name' };
  return { os: 'linux', osSource: ostype ? 'name' : 'default' };
}

/**
 * Шаблоны кластера (VM с флагом template) — доступные ОС для установки.
 * `os` здесь — только ДОГАДКА; финальное значение считает server/app.js с учётом
 * ручного переопределения админом. `ostype`/`osSource` отдаём наружу, чтобы в UI
 * было видно, откуда взялся тип, и админ мог поправить неверный.
 */
async function listTemplates() {
  const res = await pve('GET', '/cluster/resources', { type: 'vm' });
  const tpls = res.filter((r) => r.template);
  return Promise.all(tpls.map(async (r) => {
    const name = r.name || String(r.vmid);
    let ostype = null;
    if (r.type === 'qemu') {
      try {
        const cfg = await pve('GET', `/nodes/${r.node}/qemu/${r.vmid}/config`);
        ostype = cfg.ostype || null;
      } catch { /* конфиг недоступен — останемся на определении по имени */ }
    }
    // LXC Windows не бывает — не гадаем по имени вообще
    const det = r.type === 'qemu' ? detectTemplateOs(ostype, name) : { os: 'linux', osSource: 'default' };
    return { vmid: r.vmid, name, node: r.node, type: r.type, ostype, os: det.os, osSource: det.osSource };
  }));
}

/** Следующий свободный VMID начиная с base (панель использует 300+). */
async function nextVmid(base = 300) {
  const res = await pve('GET', '/cluster/resources', { type: 'vm' });
  const used = new Set(res.map((r) => r.vmid));
  let id = base;
  while (used.has(id)) id++;
  return id;
}

/** Full clone шаблона в новый VMID. Возвращает UPID. */
function cloneTemplate({ node, sourceVmid, newVmid, name, type, storage, format }) {
  const base = type === 'lxc'
    ? `/nodes/${node}/lxc/${sourceVmid}/clone`
    : `/nodes/${node}/qemu/${sourceVmid}/clone`;
  const params = { newid: newVmid, full: 1 };
  if (storage) params.storage = storage;
  if (type === 'qemu') {
    params.name = name;
    // format задаёт вызывающий: qcow2 — снимки на dir-хранилище; для ZFS/LVM формат
    // не передаём (там нативный raw + снапшоты хранилища, а format=qcow2 упадёт).
    if (format) params.format = format;
  } else {
    params.hostname = name;
  }
  return pve('POST', base, params);
}

/** cloud-init: ресурсы, пользователь/пароль, SSH-ключ, статический IP, DNS. */
function configureVm({ node, vmid, type, cores, memory, ciuser, cipassword, sshkeys, ip, gw, vendorSnippet, os }) {
  const p = { cores, memory };
  if (type === 'qemu') {
    const isWin = os === 'windows';
    if (ciuser) p.ciuser = ciuser;
    if (cipassword) p.cipassword = cipassword;
    if (sshkeys && !isWin) p.sshkeys = encodeURIComponent(sshkeys); // автонастройка SSH
    if (ip) p.ipconfig0 = `ip=${ip},gw=${gw}`;
    p.nameserver = '8.8.8.8 1.1.1.1';
    if (isWin) {
      // cloudbase-init читает ConfigDrive2, а НЕ nocloud. Proxmox выбирает citype по
      // ostype, поэтому на шаблоне с забытым/неверным ostype он молча оставит nocloud —
      // и гость не увидит ни пароля, ни статического IP. Задаём явно.
      p.citype = 'configdrive2';
      // vendor-сниппет — чисто линуксовый cloud-config (sshd/apt). Если он остался в
      // конфиге шаблона, cloudbase-init на нём спотыкается: снимаем принудительно.
      p.delete = 'cicustom';
    } else if (vendorSnippet) {
      // vendor-data: включает вход по паролю и ставит guest agent (см. server/cloudinit.js).
      // user-data остаётся сгенерированным Proxmox — ciuser/cipassword не теряем.
      p.cicustom = `vendor=${vendorSnippet}`;
    }
  }
  return pve('POST', `/nodes/${node}/${type}/${vmid}/config`, p);
}

/** Ресайз системного диска до размера тарифа (только вверх). */
function resizeDiskTo({ node, vmid, type, sizeGb }) {
  return pve('PUT', `/nodes/${node}/${type}/${vmid}/resize`, {
    disk: type === 'qemu' ? 'scsi0' : 'rootfs', size: `${sizeGb}G`,
  });
}

/** Полное удаление ВМ (с дисками) — для переустановки на тот же VMID. */
function deleteVm(guest) {
  return pve('DELETE', vmPath(guest), { purge: 1, 'destroy-unreferenced-disks': 1 });
}

module.exports = {
  pve, getConfig, listGuests, findGuest, guestAction, vmPath,
  rrddata,
  listSnapshots, createSnapshot, rollbackSnapshot, deleteSnapshot,
  backupStorages, listBackups, createBackup, deleteBackup, restoreArchive,
  getVmConfig, setVmConfig, statusCurrent, setNetRate, setGuestPassword, vncProxy,
  taskStatus, listAllBackupArchives, listIsos,
  listTemplates, detectTemplateOs, nextVmid, cloneTemplate, configureVm, resizeDiskTo, deleteVm,
};
