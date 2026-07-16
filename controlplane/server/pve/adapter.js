/**
 * PVE Adapter (карта, блок B).
 * Единственная точка, знающая про HTTP к Proxmox. Остальной код зовёт
 * доменные методы: cloneTemplate(), power(), vncproxy(), taskStatus() и т.д.
 *
 * - Аутентификация только API-токенами (п.8), секрет расшифровывается из БД.
 * - Ограниченный пул параллельных запросов на кластер + backoff (п.12).
 * - Version pinning: адаптер знает pveversion кластера (п.13).
 * - Мутации возвращают UPID; успех определяется поллингом статуса (п.17).
 */
'use strict';

const https = require('https');
const db = require('../db');
const { decryptSecret } = require('../lib/crypto');

const MAX_CONCURRENT = parseInt(process.env.PVE_MAX_CONCURRENT || '8', 10);

// Самоподписанные сертификаты нод — соединение только из management-сети.
const agent = new https.Agent({ rejectUnauthorized: false, keepAlive: true, maxSockets: MAX_CONCURRENT });

class PveError extends Error {
  constructor(message, status) { super(message); this.status = status; }
}

/** Простой семафор параллелизма на кластер. */
const semaphores = new Map();
function acquire(clusterId) {
  let sem = semaphores.get(clusterId);
  if (!sem) { sem = { active: 0, queue: [] }; semaphores.set(clusterId, sem); }
  return new Promise((resolve) => {
    const tryRun = () => {
      if (sem.active < MAX_CONCURRENT) {
        sem.active++;
        resolve(() => { sem.active--; if (sem.queue.length) sem.queue.shift()(); });
      } else {
        sem.queue.push(tryRun);
      }
    };
    tryRun();
  });
}

/** Загрузка и кэш конфигурации кластера из БД. */
const clusterCache = new Map();
async function getCluster(clusterId) {
  if (clusterCache.has(clusterId)) return clusterCache.get(clusterId);
  const row = await db.one('SELECT * FROM clusters WHERE id = $1', [clusterId]);
  if (!row) throw new PveError('Кластер не найден', 404);
  const cfg = {
    id: row.id,
    host: row.api_host,
    port: row.api_port,
    tokenId: row.token_id,
    tokenSecret: decryptSecret(row.token_secret_enc),
    version: row.pve_version,
  };
  clusterCache.set(clusterId, cfg);
  return cfg;
}
function invalidateCluster(clusterId) { clusterCache.delete(clusterId); }

/** Низкоуровневый запрос к PVE API одного кластера. */
async function request(clusterId, method, apiPath, params) {
  const cfg = await getCluster(clusterId);
  const release = await acquire(clusterId);
  try {
    return await rawRequest(cfg, method, apiPath, params);
  } finally {
    release();
  }
}

function rawRequest(cfg, method, apiPath, params) {
  let body = '';
  let urlPath = '/api2/json' + apiPath;
  if (params && (method === 'GET' || method === 'DELETE')) {
    const qs = new URLSearchParams(params).toString();
    if (qs) urlPath += '?' + qs;
  } else if (params) {
    body = new URLSearchParams(params).toString();
  }
  return new Promise((resolve, reject) => {
    const req = https.request({
      host: cfg.host, port: cfg.port, path: urlPath, method, agent, timeout: 30000,
      headers: {
        Authorization: `PVEAPIToken=${cfg.tokenId}=${cfg.tokenSecret}`,
        'Content-Type': 'application/x-www-form-urlencoded',
        'Content-Length': Buffer.byteLength(body),
      },
    }, (res) => {
      let raw = '';
      res.on('data', (c) => (raw += c));
      res.on('end', () => {
        if (res.statusCode >= 400) return reject(new PveError(`PVE ${res.statusCode}: ${raw.slice(0, 300)}`, res.statusCode));
        try { resolve(JSON.parse(raw).data); }
        catch { reject(new PveError('Некорректный ответ PVE', 502)); }
      });
    });
    req.on('timeout', () => req.destroy(new PveError('PVE timeout', 504)));
    req.on('error', (e) => reject(new PveError(e.message, 502)));
    req.end(body);
  });
}

/* ── Ретрай с экспоненциальным backoff для идемпотентных GET ── */
async function withRetry(fn, tries = 3) {
  let lastErr;
  for (let i = 0; i < tries; i++) {
    try { return await fn(); }
    catch (e) {
      lastErr = e;
      if (e.status && e.status < 500 && e.status !== 504) throw e; // 4xx не ретраим
      await new Promise((r) => setTimeout(r, 300 * 2 ** i));
    }
  }
  throw lastErr;
}

/* ══════════════ Доменные методы ══════════════ */

const api = {
  PveError,
  invalidateCluster,

  /** Данные соединения кластера для WSS-прокси консоли (host/port/token). */
  clusterConn: (clusterId) => getCluster(clusterId),

  async version(clusterId) {
    const v = await withRetry(() => request(clusterId, 'GET', '/version'));
    return v.version;
  },

  listNodes: (clusterId) => withRetry(() => request(clusterId, 'GET', '/nodes')),

  /** Все гости кластера (KVM + LXC). */
  async listGuests(clusterId) {
    const res = await withRetry(() => request(clusterId, 'GET', '/cluster/resources', { type: 'vm' }));
    return res.map((r) => ({
      vmid: r.vmid, name: r.name || String(r.vmid), node: r.node, type: r.type,
      status: r.status, cpu: r.cpu || 0, maxcpu: r.maxcpu || 0,
      mem: r.mem || 0, maxmem: r.maxmem || 0, disk: r.maxdisk || 0, uptime: r.uptime || 0,
    }));
  },

  guest(clusterId, node, type, vmid) {
    return `/nodes/${node}/${type}/${vmid}`;
  },

  /** Клон template в новый VMID (full clone — карта, п.25). Возвращает UPID. */
  cloneTemplate(clusterId, { node, sourceVmid, newVmid, name, storage, type }) {
    const base = type === 'lxc'
      ? `/nodes/${node}/lxc/${sourceVmid}/clone`
      : `/nodes/${node}/qemu/${sourceVmid}/clone`;
    // qemu-клон принимает `name`, lxc-клон — `hostname` (разные схемы параметров)
    const params = { newid: newVmid, full: 1, storage };
    if (type === 'lxc') params.hostname = name; else params.name = name;
    return request(clusterId, 'POST', base, params);
  },

  /** Применить cloud-init и ресурсы тарифа к KVM-машине (карта, п.22,27). */
  async configureVm(clusterId, { node, vmid, type, vcpu, memMb, cpuWeight, ciuser, cipassword, sshkeys, ipconfig, netRate }) {
    const p = { cores: vcpu, memory: memMb };
    if (type === 'qemu') {
      if (cpuWeight) p.cpuunits = cpuWeight;
      if (ciuser) p.ciuser = ciuser;
      if (cipassword) p.cipassword = cipassword; // хеш SHA-512 crypt, не открытый текст
      if (sshkeys) p.sshkeys = encodeURIComponent(sshkeys);
      if (ipconfig) p.ipconfig0 = ipconfig;
      if (netRate) p.net0 = `virtio,bridge=vmbr0,rate=${netRate}`;
    } else {
      if (cpuWeight) p.cpuunits = cpuWeight;
    }
    return request(clusterId, 'POST', `/nodes/${node}/${type}/${vmid}/config`, p);
  },

  resizeDisk(clusterId, { node, vmid, type, disk, sizeGb }) {
    return request(clusterId, 'PUT', `/nodes/${node}/${type}/${vmid}/resize`, {
      disk: disk || (type === 'qemu' ? 'scsi0' : 'rootfs'), size: `${sizeGb}G`,
    });
  },

  /** Управление питанием: start|stop|shutdown|reboot. Возвращает UPID. */
  power(clusterId, { node, vmid, type, action }) {
    return request(clusterId, 'POST', `/nodes/${node}/${type}/${vmid}/status/${action}`, {});
  },

  async status(clusterId, { node, vmid, type }) {
    return request(clusterId, 'GET', `/nodes/${node}/${type}/${vmid}/status/current`);
  },

  deleteVm(clusterId, { node, vmid, type }) {
    return request(clusterId, 'DELETE', `/nodes/${node}/${type}/${vmid}`, { purge: 1, 'destroy-unreferenced-disks': 1 });
  },

  /** Статус PVE-таска по UPID (карта, п.17). */
  taskStatus(clusterId, node, upid) {
    return request(clusterId, 'GET', `/nodes/${node}/tasks/${encodeURIComponent(upid)}/status`);
  },

  /* Снимки */
  listSnapshots: (clusterId, g) => request(clusterId, 'GET', `${g}/snapshot`),
  createSnapshot: (clusterId, g, name, description) => request(clusterId, 'POST', `${g}/snapshot`, { snapname: name, description: description || '' }),
  rollbackSnapshot: (clusterId, g, name) => request(clusterId, 'POST', `${g}/snapshot/${encodeURIComponent(name)}/rollback`, {}),
  deleteSnapshot: (clusterId, g, name) => request(clusterId, 'DELETE', `${g}/snapshot/${encodeURIComponent(name)}`),

  /* Бэкапы (карта, п.43: /cluster/backup для джобов; здесь разовый vzdump) */
  createBackup: (clusterId, { node, vmid, storage }) =>
    request(clusterId, 'POST', `/nodes/${node}/vzdump`, { vmid, storage, mode: 'snapshot', compress: 'zstd' }),

  /* Консоль: vncproxy с генерацией пароля (карта, п.36,38 — не переиспользуем тикет) */
  vncproxy(clusterId, { node, vmid, type }) {
    return request(clusterId, 'POST', `/nodes/${node}/${type}/${vmid}/vncproxy`, {
      websocket: 1, 'generate-password': 1,
    });
  },

  /* Живая миграция (карта, п.47) */
  migrate(clusterId, { node, vmid, type, target }) {
    return request(clusterId, 'POST', `/nodes/${node}/${type}/${vmid}/migrate`, {
      target, online: 1, 'with-local-disks': 1,
    });
  },
};

module.exports = api;
