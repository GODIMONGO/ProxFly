#!/usr/bin/env node
/**
 * ProxFly — панель управления Proxmox VE с биллинг-API и многопользовательностью.
 * Zero-dependency Node.js сервер (Node 18+).
 *
 * Переменные окружения:
 *   PORT              — порт панели (по умолчанию 8787)
 *   BIND              — адрес привязки (по умолчанию 0.0.0.0)
 *   PROXFLY_DATA_DIR  — каталог данных (по умолчанию /etc/proxfly)
 */
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const tls = require('tls');
const crypto = require('crypto');

const store = require('./store');
const auth = require('./auth');
const pveApi = require('./pve');
const netfwd = require('./netfwd');
const { pve, listGuests, findGuest, guestAction } = pveApi;

const PORT = parseInt(process.env.PORT || '8787', 10);
const BIND = process.env.BIND || '0.0.0.0';
const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.json': 'application/json; charset=utf-8',
};

/* ── Утилиты HTTP ─────────────────────────────────────────── */

function send(res, code, body, headers = {}) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', ...headers });
  res.end(JSON.stringify(body));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > 1e6) return reject(new Error('body too large'));
      chunks.push(c);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString();
      if (!raw) return resolve({});
      try { resolve(JSON.parse(raw)); } catch { reject(new Error('invalid JSON')); }
    });
    req.on('error', reject);
  });
}

function publicUser(u) {
  return { username: u.username, role: u.role, vms: u.vms || [], createdAt: u.createdAt };
}

/** Может ли пользователь управлять этой машиной. */
function canManage(user, vmid) {
  return user.role === 'admin' || (user.vms || []).includes(Number(vmid));
}

/* ── Маршруты панели (сессия) ─────────────────────────────── */

const routes = [];
function route(method, pattern, handler) {
  // pattern: '/api/vms/:vmid/action' → регулярка с именованными группами
  const names = [];
  const rx = new RegExp('^' + pattern.replace(/:[a-zA-Z]+/g, (m) => {
    names.push(m.slice(1));
    return '([^/]+)';
  }) + '$');
  routes.push({ method, rx, names, handler });
}

function matchRoute(method, urlPath) {
  for (const r of routes) {
    if (r.method !== method) continue;
    const m = urlPath.match(r.rx);
    if (m) {
      const params = {};
      for (let i = 0; i < r.names.length; i++) {
        let v;
        try { v = decodeURIComponent(m[i + 1]); }
        catch { throw httpError(400, 'Некорректный URL'); }
        // %2F/%5C-протаскивание: параметр не должен содержать слэш (иначе инъекция в путь PVE)
        if (v.includes('/') || v.includes('\\')) throw httpError(400, 'Недопустимый параметр');
        params[r.names[i]] = v;
      }
      return { handler: r.handler, params };
    }
  }
  return null;
}

/* ── Аутентификация и настройка ── */

route('GET', '/api/setup/status', async () => ({
  needsSetup: store.countUsers() === 0,
}));

route('POST', '/api/setup', async (ctx) => {
  if (store.countUsers() > 0) throw httpError(403, 'Настройка уже выполнена');
  const { username, password } = ctx.body;
  store.createUser({ username, password, role: 'admin' });
  return { ok: true };
});

// Реальный IP клиента за Cloudflare/reverse-proxy. Прямой доступ к :8787 закрыт
// файрволом (только localhost), поэтому заголовкам от Caddy/фронта можно доверять.
function clientIp(req) {
  return req.headers['cf-connecting-ip'] ||
    (req.headers['x-forwarded-for'] || '').split(',')[0].trim() ||
    req.socket.remoteAddress || '?';
}

// Защита от перебора: 10 попыток входа с IP за 10 минут
const loginAttempts = new Map();
function checkLoginRate(ip) {
  const now = Date.now();
  const rec = loginAttempts.get(ip);
  if (rec && now < rec.resetAt && rec.count >= 10) {
    throw httpError(429, 'Слишком много попыток входа. Подождите 10 минут.');
  }
  if (!rec || now >= rec.resetAt) {
    loginAttempts.set(ip, { count: 1, resetAt: now + 10 * 60 * 1000 });
  } else {
    rec.count++;
  }
}

route('POST', '/api/login', async (ctx) => {
  const ip = clientIp(ctx.req);
  checkLoginRate(ip);
  const { username, password } = ctx.body;
  const user = store.findUser(username || '');
  if (!user || !store.verifyPassword(password || '', user)) {
    store.audit(username || '?', 'login.fail', null, { ip });
    throw httpError(401, 'Неверный логин или пароль');
  }
  loginAttempts.delete(ip);
  store.audit(user.username, 'login.ok', null, { ip });
  const token = auth.createSession(user.username);
  ctx.res.setHeader('Set-Cookie',
    `pf_session=${token}; HttpOnly; Secure; Path=/; Max-Age=${auth.SESSION_TTL_MS / 1000}; SameSite=Strict`);
  return { user: publicUser(user) };
});

route('POST', '/api/logout', async (ctx) => {
  ctx.res.setHeader('Set-Cookie', 'pf_session=; HttpOnly; Path=/; Max-Age=0');
  return { ok: true };
});

route('GET', '/api/me', async (ctx) => ({ user: publicUser(requireUser(ctx)) }));

/* ── Машины ── */

route('GET', '/api/vms', async (ctx) => {
  const user = requireUser(ctx);
  let guests = await listGuests();
  if (user.role !== 'admin') {
    guests = guests.filter((g) => (user.vms || []).includes(g.vmid));
  }
  return guests.map((g) => ({ ...g, suspended: store.isSuspended(g.vmid) }));
});

route('POST', '/api/vms/:vmid/action', async (ctx) => {
  const user = requireUser(ctx);
  const vmid = Number(ctx.params.vmid);
  const { action } = ctx.body;
  if (!['start', 'stop', 'shutdown', 'reboot'].includes(action)) {
    throw httpError(400, 'Недопустимое действие');
  }
  if (!canManage(user, vmid)) throw httpError(403, 'Нет доступа к этой машине');
  if (store.isSuspended(vmid) && user.role !== 'admin') {
    throw httpError(423, 'Сервер заблокирован (не оплачен). Обратитесь в поддержку.');
  }
  const guest = await findGuest(vmid);
  if (!guest) throw httpError(404, 'Машина не найдена');
  const upid = await guestAction(guest, action);
  store.audit(user.username, 'vm.' + action, vmid);
  return { ok: true, upid };
});

/* ── Доступ к машине: владелец или админ; заблокированные — только админ ── */
async function accessGuest(ctx, { allowSuspended = false } = {}) {
  const user = requireUser(ctx);
  const vmid = Number(ctx.params.vmid);
  if (!canManage(user, vmid)) throw httpError(403, 'Нет доступа к этой машине');
  if (!allowSuspended && store.isSuspended(vmid) && user.role !== 'admin') {
    throw httpError(423, 'Сервер заблокирован (не оплачен). Обратитесь в поддержку.');
  }
  const guest = await findGuest(vmid);
  if (!guest) throw httpError(404, 'Машина не найдена');
  return { user, guest };
}

/* ── Снимки (snapshots) ── */

route('GET', '/api/vms/:vmid/snapshots', async (ctx) => {
  const { guest } = await accessGuest(ctx, { allowSuspended: true });
  const snaps = await pveApi.listSnapshots(guest);
  // 'current' — это псевдозапись «текущее состояние», отфильтровываем
  return snaps.filter((s) => s.name !== 'current');
});

route('POST', '/api/vms/:vmid/snapshots', async (ctx) => {
  const { user, guest } = await accessGuest(ctx);
  const name = String(ctx.body.name || '').trim();
  if (!/^[a-zA-Z][a-zA-Z0-9_-]{1,39}$/.test(name)) {
    throw httpError(400, 'Имя снимка: латиница/цифры/дефис, начинается с буквы (2–40 символов)');
  }
  // лимит снимков на сервер (админ без ограничений)
  if (user.role !== 'admin') {
    const used = (await pveApi.listSnapshots(guest)).filter((s) => s.name !== 'current').length;
    const lim = store.getLimits(guest.vmid).snap_limit;
    if (used >= lim) throw httpError(403, `Достигнут лимит снимков (${lim}). Удалите старый снимок.`);
  }
  const upid = await pveApi.createSnapshot(guest, name, ctx.body.description);
  store.audit(user.username, 'snapshot.create', guest.vmid, { name });
  return { ok: true, upid };
});

route('POST', '/api/vms/:vmid/snapshots/:name/rollback', async (ctx) => {
  const { user, guest } = await accessGuest(ctx);
  const upid = await pveApi.rollbackSnapshot(guest, ctx.params.name);
  store.audit(user.username, 'snapshot.rollback', guest.vmid, { name: ctx.params.name });
  return { ok: true, upid };
});

route('DELETE', '/api/vms/:vmid/snapshots/:name', async (ctx) => {
  const { user, guest } = await accessGuest(ctx);
  const upid = await pveApi.deleteSnapshot(guest, ctx.params.name);
  store.audit(user.username, 'snapshot.delete', guest.vmid, { name: ctx.params.name });
  return { ok: true, upid };
});

/* ── Бекапы ── */

route('GET', '/api/vms/:vmid/backups', async (ctx) => {
  const { guest } = await accessGuest(ctx, { allowSuspended: true });
  return pveApi.listBackups(guest);
});

route('GET', '/api/vms/:vmid/backup-storages', async (ctx) => {
  const { guest } = await accessGuest(ctx, { allowSuspended: true });
  const storages = await pveApi.backupStorages(guest.node);
  return storages.map((s) => ({
    storage: s.storage,
    availGb: s.avail ? Math.round(s.avail / 1e9) : null,
  }));
});

route('POST', '/api/vms/:vmid/backups', async (ctx) => {
  const { user, guest } = await accessGuest(ctx);
  // лимит бекапов на сервер (админ без ограничений)
  if (user.role !== 'admin') {
    const used = (await pveApi.listBackups(guest)).length;
    const lim = store.getLimits(guest.vmid).backup_limit;
    if (used >= lim) throw httpError(403, `Достигнут лимит бекапов (${lim}). Удалите старый бекап.`);
  }
  let storage = ctx.body.storage;
  if (!storage) {
    const list = await pveApi.backupStorages(guest.node);
    if (!list.length) throw httpError(400, 'Нет хранилища для бекапов');
    storage = list[0].storage;
  }
  const upid = await pveApi.createBackup(guest, storage);
  store.audit(user.username, 'backup.create', guest.vmid, { storage });
  return { ok: true, upid };
});

// Удаление бекапа (владелец/админ)
route('POST', '/api/vms/:vmid/backups/delete', async (ctx) => {
  const { user, guest } = await accessGuest(ctx);
  const volid = String(ctx.body.volid || '');
  const backups = await pveApi.listBackups(guest);
  if (!backups.some((b) => b.volid === volid)) throw httpError(400, 'Архив не найден у этой машины');
  await pveApi.deleteBackup(guest.node, volid);
  store.audit(user.username, 'backup.delete', guest.vmid, { volid });
  return { ok: true };
});

// Статистика нагрузки (RRD) — владелец видит свой сервер
route('GET', '/api/vms/:vmid/stats', async (ctx) => {
  const { guest } = await accessGuest(ctx, { allowSuspended: true });
  const tf = new URL(ctx.req.url, 'http://x').searchParams.get('timeframe') || 'hour';
  const rrd = await pveApi.rrddata(guest, ['hour', 'day', 'week', 'month', 'year'].includes(tf) ? tf : 'hour').catch(() => []);
  return {
    current: { status: guest.status, cpu: guest.cpu, maxcpu: guest.maxcpu, mem: guest.mem, maxmem: guest.maxmem, disk: guest.disk, uptime: guest.uptime },
    rrd,
  };
});

function curMonth() { return new Date().toISOString().slice(0, 7); }

// Лимиты снимков/бекапов/скорости/трафика на сервер
route('GET', '/api/vms/:vmid/limits', async (ctx) => {
  const { guest } = await accessGuest(ctx, { allowSuspended: true });
  const lim = store.getLimits(guest.vmid);
  const snapUsed = (await pveApi.listSnapshots(guest)).filter((s) => s.name !== 'current').length;
  const backupUsed = (await pveApi.listBackups(guest)).length;
  const trafficUsedGb = +(store.getTraffic(guest.vmid, curMonth()) / 1e9).toFixed(2);
  const netBlocked = !!store.getTrafficState(guest.vmid).blocked;
  return { ...lim, snap_used: snapUsed, backup_used: backupUsed, traffic_used_gb: trafficUsedGb, net_blocked: netBlocked };
});
route('PUT', '/api/vms/:vmid/limits', async (ctx) => {
  requireAdmin(ctx);
  const vmid = Number(ctx.params.vmid);
  const prev = store.getLimits(vmid);
  store.setLimits(vmid, ctx.body);
  // применить лимит скорости к ВМ, если изменился
  if ('net_rate' in ctx.body) {
    const guest = await findGuest(vmid);
    if (guest) {
      const st = store.getTrafficState(vmid);
      await pveApi.setNetRate(guest, ctx.body.net_rate || null).catch(() => {});
      if (st.shaped) store.setTrafficState(vmid, st.last_bytes, false); // сняли ручной лимит — сбрасываем флаг шейпа
    }
  }
  return { ok: true };
});

route('POST', '/api/vms/:vmid/restore', async (ctx) => {
  const { user, guest } = await accessGuest(ctx);
  const volid = String(ctx.body.volid || '');
  // Восстанавливать можно только собственные архивы этой машины
  const backups = await pveApi.listBackups(guest);
  if (!backups.some((b) => b.volid === volid)) throw httpError(400, 'Архив не найден у этой машины');
  const upid = await pveApi.restoreArchive(guest, volid);
  store.audit(user.username, 'backup.restore', guest.vmid, { volid });
  return { ok: true, upid };
});

/* ── Переустановка ОС из шаблона ── */

route('GET', '/api/ostemplates', async (ctx) => {
  const user = requireUser(ctx);
  const list = store.listOsTemplates();
  if (user.role === 'admin') return list;
  // клиентам не показываем внутренние пути архивов
  return list.map(({ id, name, type, note }) => ({ id, name, type, note }));
});

/**
 * Переустановка ОС: стереть машину и заклонировать выбранный шаблон
 * на ТОТ ЖЕ VMID, сохранив сетевые настройки (IP/порты). Данные теряются.
 */
async function doReinstall(actor, guest, { templateVmid, password, sshkeys }) {
  if (!password || password.length < 8) throw httpError(400, 'Пароль root минимум 8 символов');
  const templates = await pveApi.listTemplates();
  const tpl = templates.find((t) => t.vmid === Number(templateVmid));
  if (!tpl) throw httpError(400, 'Шаблон ОС не найден');
  if (tpl.type !== guest.type) {
    throw httpError(400, `Шаблон — для ${tpl.type === 'qemu' ? 'KVM' : 'LXC'}, а машина — ${guest.type === 'qemu' ? 'KVM' : 'LXC'}`);
  }
  // сохранить текущие ресурсы и сеть
  const cfg = await pveApi.getVmConfig(guest).catch(() => ({}));
  const cores = cfg.cores || 1;
  const memory = cfg.memory || 1024;
  const dm = String(cfg.scsi0 || cfg.virtio0 || cfg.rootfs || '').match(/size=(\d+)G/);
  const diskGb = dm ? Number(dm[1]) : 10;
  const isWin = tpl.os === 'windows';
  const netRec = store.getVmNet(guest.vmid);
  const vmIp = netRec ? netRec.vm_ip : `10.10.10.${100 + (guest.vmid % 150)}`;
  const p = netfwd.allocatePorts(guest.vmid);
  // назначить/обновить сеть; RDP-порт добавляем только для Windows (в режиме ports)
  const mode = netRec ? netRec.mode : 'ports';
  if (mode === 'ports') {
    store.setVmNet({
      vmid: guest.vmid, vm_ip: vmIp, mode: 'ports',
      ssh_port: netRec ? netRec.ssh_port : p.ssh_port,
      port_base: netRec ? netRec.port_base : p.port_base,
      port_count: netRec ? netRec.port_count : p.port_count,
      rdp_port: isWin ? (netRec && netRec.rdp_port ? netRec.rdp_port : p.rdp_port) : null,
    });
  }

  // надёжно остановить и удалить → заклонировать на тот же VMID
  await destroyGuest(guest);
  await provisionOntoVmid({ vmid: guest.vmid, tpl, name: guest.name, cores, memory, diskGb, password, sshkeys, vmIp });
  await netfwd.apply().catch(() => {});
  store.audit(actor, 'vm.reinstall', guest.vmid, { template: tpl.name });

  const wan = netfwd.wanIp();
  const net = store.getVmNet(guest.vmid);
  const netInfo = net.mode === 'ip'
    ? { mode: 'ip', public_ip: net.public_ip, os: tpl.os }
    : { mode: 'ports', ssh_port: net.ssh_port, port_base: net.port_base, port_count: net.port_count, rdp_port: net.rdp_port, os: tpl.os };
  return { ok: true, vmid: guest.vmid, template: tpl.name, net: netInfo, wan, ssh: connString(netInfo, wan) };
}

route('POST', '/api/vms/:vmid/reinstall', async (ctx) => {
  const { user, guest } = await accessGuest(ctx);
  return doReinstall(user.username, guest, ctx.body);
});

/* ── Rescue-режим (KVM): загрузка с спасательного ISO ── */

route('POST', '/api/vms/:vmid/rescue', async (ctx) => {
  requireAdmin(ctx); // rescue меняет конфиг/загрузку — только админ
  const { user, guest } = await accessGuest(ctx);
  if (guest.type !== 'qemu') throw httpError(400, 'Rescue доступен только для KVM');
  const enable = !!ctx.body.enable;
  const prevKey = `rescue_prev_${guest.vmid}`;

  // Остановить и дождаться полной остановки (иначе смена конфига упрётся в lock)
  const stopAndWait = async () => {
    const cur = await pveApi.statusCurrent(guest).catch(() => ({ status: guest.status }));
    if (cur.status === 'running') {
      const upid = await pveApi.guestAction(guest, 'stop').catch(() => null);
      if (upid) await waitTask(guest.node, upid).catch(() => {});
    }
    for (let i = 0; i < 15; i++) {
      const st = await pveApi.statusCurrent(guest).catch(() => null);
      if (!st || st.status === 'stopped') return;
      await new Promise((r) => setTimeout(r, 1000));
    }
  };
  // Смена конфига с ретраем на блокировку файла конфигурации
  const setConfig = async (params) => {
    for (let i = 0; i < 6; i++) {
      try { return await pveApi.setVmConfig(guest, params); }
      catch (e) {
        if (/lock|got timeout/i.test(e.message) && i < 5) { await new Promise((r) => setTimeout(r, 2000)); continue; }
        throw e;
      }
    }
  };

  if (enable) {
    const iso = store.getSetting('rescue_iso');
    if (!iso) throw httpError(400, 'Rescue ISO не настроен (админ: Настройки шаблонов)');
    if (store.getSetting(prevKey)) throw httpError(400, 'Rescue уже включён');
    const cfg = await pveApi.getVmConfig(guest);
    // Rescue-ISO вешаем на ide0 (ide2 занят cloud-init диском — не трогаем его)
    store.setSetting(prevKey, JSON.stringify({ boot: cfg.boot || '', ide0: cfg.ide0 || null }));
    await stopAndWait();
    // грузимся с ide0 (спасательный ISO) в первую очередь, диск — как запасной
    await setConfig({ ide0: `${iso},media=cdrom`, boot: 'order=ide0;scsi0' });
    const upid = await pveApi.guestAction(guest, 'start');
    store.audit(user.username, 'rescue.on', guest.vmid);
    return { ok: true, rescue: true, upid };
  }

  const prevRaw = store.getSetting(prevKey);
  if (!prevRaw) throw httpError(400, 'Rescue не был включён');
  const prev = JSON.parse(prevRaw);
  const params = { boot: prev.boot || 'order=scsi0' };
  if (prev.ide0) params.ide0 = prev.ide0;
  else params.delete = 'ide0';
  await stopAndWait();
  await setConfig(params);
  store.setSetting(prevKey, '');
  const upid = await pveApi.guestAction(guest, 'start');
  store.audit(user.username, 'rescue.off', guest.vmid);
  return { ok: true, rescue: false, upid };
});

route('GET', '/api/vms/:vmid/rescue', async (ctx) => {
  const { guest } = await accessGuest(ctx, { allowSuspended: true });
  return { rescue: !!store.getSetting(`rescue_prev_${guest.vmid}`) };
});

/* ── Быстрая смена пароля (QEMU guest agent) ── */

async function doSetPassword(actor, guest, username, password) {
  if (!password || password.length < 8) throw httpError(400, 'Пароль минимум 8 символов');
  await pveApi.setGuestPassword(guest, username || 'root', password);
  store.audit(actor, 'vm.password', guest.vmid, { user: username || 'root' });
  return { ok: true };
}

route('POST', '/api/vms/:vmid/password', async (ctx) => {
  const { user, guest } = await accessGuest(ctx);
  return doSetPassword(user.username, guest, ctx.body.username, ctx.body.password);
});

/* ── Консоль noVNC ── */

// Одноразовые токены консоли: token -> { guest, port, ticket, expires }
const consoleTokens = new Map();

route('POST', '/api/vms/:vmid/console', async (ctx) => {
  const { user, guest } = await accessGuest(ctx);
  const data = await pveApi.vncProxy(guest);
  const token = crypto.randomBytes(24).toString('hex');
  consoleTokens.set(token, {
    guest, port: data.port, ticket: data.ticket, expires: Date.now() + 60000,
  });
  store.audit(user.username, 'console.open', guest.vmid);
  // password — одноразовый VNC-пароль для RFB-авторизации в браузере
  return { token, vmid: guest.vmid, name: guest.name, password: data.password };
});

/* ── Создание сервера из cloud-init шаблона (установка ОС) ── */

/** Дождаться завершения PVE-таска по UPID. */
async function waitTask(node, upid, timeoutMs = 5 * 60 * 1000) {
  if (!upid) return;
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const st = await pveApi.taskStatus(node, upid).catch(() => null);
    if (st && st.status !== 'running') {
      if (st.exitstatus && st.exitstatus !== 'OK') throw httpError(500, 'PVE: ' + st.exitstatus);
      return;
    }
    await new Promise((r) => setTimeout(r, 1500));
  }
  throw httpError(504, 'Задача PVE не завершилась вовремя');
}

// Доступные ОС для установки (шаблоны кластера)
route('GET', '/api/os-images', async (ctx) => {
  requireUser(ctx);
  return pveApi.listTemplates();
});

/** Надёжно остановить и удалить ВМ (с ретраем на «is running»/lock). */
async function destroyGuest(guest) {
  if (guest.status === 'running') {
    const u = await guestAction(guest, 'stop').catch(() => null);
    if (u) await waitTask(guest.node, u).catch(() => {});
  }
  // Дождаться ФАКТИЧЕСКОЙ остановки (свежезапущенная ВМ иначе роняет delete «is running»)
  for (let i = 0; i < 20; i++) {
    const st = await pveApi.statusCurrent(guest).catch(() => null);
    if (!st || st.status === 'stopped') break;
    await new Promise((r) => setTimeout(r, 1500));
  }
  for (let i = 0; i < 8; i++) {
    try {
      const upid = await pveApi.deleteVm(guest);
      await waitTask(guest.node, upid).catch(() => {});
      // Дождаться исчезновения конфига (реинсталл клонит на ТОТ ЖЕ VMID → иначе «config file already exists»)
      for (let j = 0; j < 20; j++) {
        const still = await pveApi.statusCurrent(guest).catch(() => null);
        if (!still) break;
        await new Promise((r) => setTimeout(r, 1000));
      }
      return;
    } catch (e) {
      if (/is running|lock|got timeout/i.test(e.message) && i < 7) {
        await pveApi.guestAction(guest, 'stop').catch(() => {}); // добить стопом
        await new Promise((r) => setTimeout(r, 2500));
        continue;
      }
      throw e;
    }
  }
}

/** Клон cloud-init шаблона на VMID → конфиг → ресайз → старт. Общий код create/reinstall. */
async function provisionOntoVmid({ vmid, tpl, name, cores, memory, diskGb, password, sshkeys, vmIp }) {
  const isWin = tpl.os === 'windows';
  // Диски VDS кладём на отдельное хранилище (по умолчанию 'vds' — большой пул под клиентов).
  // Формат: 'auto' — нативный формат целевого хранилища (ZFS/LVM → raw со снапшотами);
  // 'qcow2' — для dir-хранилища; настраивается в Настройках шаблонов.
  const vdsStorage = store.getSetting('vds_storage', 'vds');
  const vdsFormat = store.getSetting('vds_format', 'auto');
  let upid = await pveApi.cloneTemplate({
    node: tpl.node, sourceVmid: tpl.vmid, newVmid: vmid, name, type: tpl.type,
    storage: vdsStorage, format: vdsFormat && vdsFormat !== 'auto' ? vdsFormat : null,
  });
  await waitTask(tpl.node, upid);
  await pveApi.configureVm({
    node: tpl.node, vmid, type: tpl.type,
    cores: Number(cores) || 1, memory: Number(memory) || 1024,
    // Windows: cloudbase-init создаёт учётку Administrator; SSH-ключ неприменим
    ciuser: isWin ? 'Administrator' : 'root',
    cipassword: password, sshkeys: isWin ? undefined : (sshkeys || undefined),
    ip: vmIp + '/24', gw: '10.10.10.1',
  });
  await pveApi.resizeDiskTo({ node: tpl.node, vmid, type: tpl.type, sizeGb: Number(diskGb) || 10 }).catch(() => {});
  await pveApi.guestAction({ node: tpl.node, vmid, type: tpl.type }, 'start');
  // Windows: cloudbase-init поднимает сеть/hostname, но пароль на Proxmox не применяет —
  // ставим Administrator-пароль через QEMU guest agent, как только гость загрузится (фоном).
  if (isWin) applyWindowsPassword({ node: tpl.node, vmid, type: tpl.type }, password);
}

/** Фоновая установка пароля Administrator через guest agent (ждём загрузки Windows). */
async function applyWindowsPassword(guest, password, username = 'Administrator') {
  for (let i = 0; i < 45; i++) {
    await new Promise((r) => setTimeout(r, 12000));
    try {
      await pveApi.setGuestPassword(guest, username, password);
      store.audit('system', 'vm.winpassword', guest.vmid, { ok: true, tries: i + 1 });
      return;
    } catch { /* агент ещё не поднялся — повторим */ }
  }
  store.audit('system', 'vm.winpassword', guest.vmid, { ok: false });
}

/** Строка подключения по данным сети (SSH для Linux, RDP для Windows). */
function connString(netInfo, wan) {
  if (netInfo.os === 'windows') {
    const host = netInfo.mode === 'ip' ? netInfo.public_ip : `${wan}:${netInfo.rdp_port}`;
    return `RDP ${host} (Administrator)`;
  }
  return netInfo.mode === 'ip'
    ? `ssh root@${netInfo.public_ip}`
    : `ssh root@${wan} -p ${netInfo.ssh_port}`;
}

// Сериализация создания ВМ: два одновременных create не должны получить один VMID (гонка nextVmid)
let _vmCreateChain = Promise.resolve();
function serializeVmCreate(fn) {
  const p = _vmCreateChain.then(fn, fn);
  _vmCreateChain = p.then(() => {}, () => {});
  return p;
}

// Создать сервер: клон шаблона → сеть → cloud-init → старт (+ назначение владельцу)
async function createServer(actorName, body) {
  const { templateVmid, hostname, password, cores, memory, diskGb, sshkeys, netMode, ownerUsername } = body;
  if (!password || password.length < 8) throw httpError(400, 'Пароль root минимум 8 символов');
  return serializeVmCreate(async () => {
  const templates = await pveApi.listTemplates();
  const tpl = templates.find((t) => t.vmid === Number(templateVmid));
  if (!tpl) throw httpError(400, 'Шаблон ОС не найден');

  const isWin = tpl.os === 'windows';
  const newVmid = await pveApi.nextVmid(300);
  const name = (hostname || `vm-${newVmid}`).replace(/[^a-zA-Z0-9-]/g, '-').slice(0, 40) || `vm-${newVmid}`;
  const vmIp = `10.10.10.${100 + (newVmid % 150)}`;

  // сеть: выделенный IP или порты (для Windows пробрасываем и RDP-порт)
  let netInfo;
  if (netMode === 'ip') {
    const pub = store.claimFreeIp(newVmid);
    if (!pub) throw httpError(400, 'Нет свободных выделенных IP в пуле (добавьте в разделе «IP-адреса»)');
    store.setVmNet({ vmid: newVmid, vm_ip: vmIp, mode: 'ip', public_ip: pub });
    netInfo = { mode: 'ip', public_ip: pub, os: tpl.os };
  } else {
    const p = netfwd.allocatePorts(newVmid);
    store.setVmNet({ vmid: newVmid, vm_ip: vmIp, mode: 'ports', ssh_port: p.ssh_port, port_base: p.port_base, port_count: p.port_count, rdp_port: isWin ? p.rdp_port : null });
    netInfo = { mode: 'ports', ...p, rdp_port: isWin ? p.rdp_port : undefined, os: tpl.os };
  }
  await netfwd.apply().catch((e) => console.error('[netfwd]', e.message));

  await provisionOntoVmid({ vmid: newVmid, tpl, name, cores, memory, diskGb, password, sshkeys, vmIp });

  // назначить владельцу (клиенту)
  if (ownerUsername) {
    const owner = store.findUser(ownerUsername);
    if (owner && !(owner.vms || []).includes(newVmid)) {
      store.updateUser(ownerUsername, { vms: [...(owner.vms || []), newVmid] });
    }
  }
  store.audit(actorName, 'vm.create', newVmid, { template: tpl.name, net: netInfo.mode, owner: ownerUsername || null });

  const wan = netfwd.wanIp();
  return { ok: true, vmid: newVmid, name, vmIp, wan, net: netInfo, ssh: connString(netInfo, wan) };
  }); // serializeVmCreate
}

route('POST', '/api/vms/create', async (ctx) => {
  const user = requireAdmin(ctx);
  return createServer(user.username, ctx.body);
});

// Биллинг: создать VDS по API-ключу (для авто-выдачи по заказу из биллинга)
route('POST', '/api/billing/vms/create', async (ctx) => {
  const key = requireApiKey(ctx);
  return createServer('apikey:' + key.name, ctx.body);
});

// Публичный IP хоста (авто с сетевой карты) — для интерфейса
route('GET', '/api/wan', async (ctx) => {
  requireUser(ctx);
  return { wan: netfwd.wanIp() };
});

// Сетевые данные машины (для показа строки подключения)
route('GET', '/api/vms/:vmid/network', async (ctx) => {
  await accessGuest(ctx, { allowSuspended: true });
  const net = store.getVmNet(ctx.params.vmid);
  return { net, wan: netfwd.wanIp() };
});

// Редактирование сервера (только админ): ресурсы + владелец
route('PUT', '/api/vms/:vmid', async (ctx) => {
  const user = requireAdmin(ctx);
  const vmid = Number(ctx.params.vmid);
  const guest = await findGuest(vmid);
  if (!guest) throw httpError(404, 'Сервер не найден');
  const { cores, memory, diskGb, ownerUsername } = ctx.body;

  const params = {};
  if (cores) params.cores = Number(cores);
  if (memory) params.memory = Number(memory);
  if (Object.keys(params).length) await pveApi.setVmConfig(guest, params);
  if (diskGb) {
    // диск можно только увеличивать; PVE вернёт ошибку при уменьшении — глушим
    await pveApi.resizeDiskTo({ node: guest.node, vmid, type: guest.type, sizeGb: Number(diskGb) }).catch(() => {});
  }
  if (ownerUsername !== undefined) {
    // отвязать от прежних владельцев, назначить нового (или никому)
    for (const u of store.listUsers()) {
      if ((u.vms || []).includes(vmid) && u.username !== ownerUsername) {
        store.updateUser(u.username, { vms: u.vms.filter((v) => v !== vmid) });
      }
    }
    if (ownerUsername) {
      const owner = store.findUser(ownerUsername);
      if (owner && !(owner.vms || []).includes(vmid)) {
        store.updateUser(ownerUsername, { vms: [...(owner.vms || []), vmid] });
      }
    }
  }
  store.audit(user.username, 'vm.edit', vmid, { cores, memory, diskGb, owner: ownerUsername });
  // cores/RAM применятся после перезагрузки сервера
  return { ok: true, rebootRequired: !!(cores || memory) };
});

// Удаление сервера (только админ): снести ВМ + освободить IP/порты + отвязать от клиентов
route('DELETE', '/api/vms/:vmid', async (ctx) => {
  const user = requireAdmin(ctx);
  const vmid = Number(ctx.params.vmid);
  const guest = await findGuest(vmid);
  if (guest) await destroyGuest(guest);
  store.releasePoolIp(vmid);
  store.deleteVmNet(vmid);
  store.unsuspendVm(vmid);
  for (const u of store.listUsers()) {
    if ((u.vms || []).includes(vmid)) store.updateUser(u.username, { vms: u.vms.filter((v) => v !== vmid) });
  }
  await netfwd.apply().catch(() => {});
  store.audit(user.username, 'vm.delete', vmid);
  return { ok: true };
});

/* ── Пул выделенных IP (админ докупает у провайдера) ── */
route('GET', '/api/ippool', async (ctx) => {
  requireAdmin(ctx);
  return store.listPoolIps();
});
route('POST', '/api/ippool', async (ctx) => {
  requireAdmin(ctx);
  const addrs = String(ctx.body.addresses || '').split(/[\s,]+/).filter((s) => /^\d+\.\d+\.\d+\.\d+$/.test(s));
  if (!addrs.length) throw httpError(400, 'Укажите IP-адреса');
  store.addPoolIps(addrs);
  return { ok: true, added: addrs.length };
});
route('DELETE', '/api/ippool/:address', async (ctx) => {
  requireAdmin(ctx);
  store.deletePoolIp(ctx.params.address);
  return { ok: true };
});

/* ── Статус задачи PVE (для прогресса длинных операций) ── */

route('GET', '/api/tasks/:node/:upid/status', async (ctx) => {
  requireUser(ctx);
  return pveApi.taskStatus(ctx.params.node, ctx.params.upid);
});

/* ── Обзор кластера (только админ) ── */

route('GET', '/api/nodes', async (ctx) => {
  requireAdmin(ctx);
  return pve('GET', '/nodes');
});

route('GET', '/api/storage', async (ctx) => {
  requireAdmin(ctx);
  return pve('GET', '/cluster/resources', { type: 'storage' });
});

route('GET', '/api/tasks', async (ctx) => {
  requireAdmin(ctx);
  return pve('GET', '/cluster/tasks');
});

/* ── Управление пользователями (только админ) ── */

route('GET', '/api/users', async (ctx) => {
  requireAdmin(ctx);
  return store.listUsers().map(publicUser);
});

route('POST', '/api/users', async (ctx) => {
  requireAdmin(ctx);
  const { username, password, role, vms } = ctx.body;
  const user = store.createUser({
    username, password,
    role: role === 'admin' ? 'admin' : 'user',
    vms: (vms || []).map(Number),
  });
  return publicUser(user);
});

route('PUT', '/api/users/:username', async (ctx) => {
  requireAdmin(ctx);
  const user = store.updateUser(ctx.params.username, ctx.body);
  return publicUser(user);
});

route('DELETE', '/api/users/:username', async (ctx) => {
  const admin = requireAdmin(ctx);
  if (admin.username === ctx.params.username) throw httpError(400, 'Нельзя удалить себя');
  store.deleteUser(ctx.params.username);
  return { ok: true };
});

/* ── API-ключи (только админ) ── */

route('GET', '/api/apikeys', async (ctx) => {
  requireAdmin(ctx);
  return store.listApiKeys();
});

route('POST', '/api/apikeys', async (ctx) => {
  requireAdmin(ctx);
  const { name } = ctx.body;
  if (!name) throw httpError(400, 'Укажите название ключа');
  const rec = store.createApiKey(name);
  return { id: rec.id, name: rec.name, key: rec.key, createdAt: rec.createdAt };
});

route('DELETE', '/api/apikeys/:id', async (ctx) => {
  requireAdmin(ctx);
  store.deleteApiKey(ctx.params.id);
  return { ok: true };
});

/* ── Шаблоны ОС и настройки (только админ) ── */

route('POST', '/api/ostemplates', async (ctx) => {
  requireAdmin(ctx);
  const { name, type, archive, note } = ctx.body;
  return store.createOsTemplate({ name, type: type || 'qemu', archive, note });
});

route('DELETE', '/api/ostemplates/:id', async (ctx) => {
  requireAdmin(ctx);
  store.deleteOsTemplate(ctx.params.id);
  return { ok: true };
});

route('GET', '/api/pve/archives', async (ctx) => {
  requireAdmin(ctx);
  return pveApi.listAllBackupArchives();
});

route('GET', '/api/pve/isos', async (ctx) => {
  requireAdmin(ctx);
  return pveApi.listIsos();
});

route('GET', '/api/settings', async (ctx) => {
  requireAdmin(ctx);
  return {
    rescue_iso: store.getSetting('rescue_iso') || '',
    vds_storage: store.getSetting('vds_storage', 'vds'),
    vds_format: store.getSetting('vds_format', 'auto'),
  };
});

route('PUT', '/api/settings', async (ctx) => {
  requireAdmin(ctx);
  if ('rescue_iso' in ctx.body) store.setSetting('rescue_iso', ctx.body.rescue_iso || '');
  if ('vds_storage' in ctx.body) {
    store.setSetting('vds_storage', String(ctx.body.vds_storage || 'vds').trim() || 'vds');
  }
  if ('vds_format' in ctx.body) {
    const f = ['auto', 'raw', 'qcow2'].includes(ctx.body.vds_format) ? ctx.body.vds_format : 'auto';
    store.setSetting('vds_format', f);
  }
  return { ok: true };
});

route('GET', '/api/audit', async (ctx) => {
  requireAdmin(ctx);
  return store.listAudit(300);
});

/* ── Блокировка из панели (только админ) ── */

route('POST', '/api/vms/:vmid/suspend', async (ctx) => {
  requireAdmin(ctx);
  return doSuspend(Number(ctx.params.vmid), ctx.body.reason);
});

route('POST', '/api/vms/:vmid/unsuspend', async (ctx) => {
  requireAdmin(ctx);
  return doUnsuspend(Number(ctx.params.vmid), ctx.body.start !== false);
});

/* ── Биллинг-API (аутентификация по X-API-Key) ─────────────
 * Предназначен для интеграции с внешним биллингом (WHMCS и т.п.):
 *   GET    /api/billing/vms                     — список машин со статусами
 *   GET    /api/billing/vms/:vmid               — статус одной машины
 *   POST   /api/billing/vms/:vmid/suspend       — остановить и заблокировать
 *   POST   /api/billing/vms/:vmid/unsuspend     — разблокировать (+запустить)
 *   POST   /api/billing/vms/:vmid/start|stop|reboot
 *   POST   /api/billing/users                   — создать пользователя { username, password }
 *   POST   /api/billing/vms/:vmid/assign        — привязать машину { username }
 */

route('GET', '/api/billing/vms', async (ctx) => {
  requireApiKey(ctx);
  const guests = await listGuests();
  return guests.map((g) => ({ ...g, suspended: store.isSuspended(g.vmid) }));
});

route('GET', '/api/billing/vms/:vmid', async (ctx) => {
  requireApiKey(ctx);
  const guest = await findGuest(ctx.params.vmid);
  if (!guest) throw httpError(404, 'Машина не найдена');
  return { ...guest, suspended: store.isSuspended(guest.vmid) };
});

// Сетевые данные машины для БИЛЛИНГА (строка подключения в карточке сервера).
// То же, что GET /api/vms/:vmid/network, но под API-ключом: биллинг ходит сюда без
// пользовательской сессии. Без этого карточка VDS после покупки показывала блок
// «Доступ к серверу» с пустыми полями — клиенту не к чему было подключаться.
// ssh_port проброшен DNAT на vm_ip:22 (см. netfwd), поэтому строка = wan:ssh_port.
route('GET', '/api/billing/vms/:vmid/network', async (ctx) => {
  requireApiKey(ctx);
  const vmid = Number(ctx.params.vmid);
  const guest = await findGuest(vmid);
  if (!guest) throw httpError(404, 'Машина не найдена');
  return { vmid, net: store.getVmNet(vmid), wan: netfwd.wanIp() };
});

route('POST', '/api/billing/vms/:vmid/suspend', async (ctx) => {
  requireApiKey(ctx);
  return doSuspend(Number(ctx.params.vmid), ctx.body.reason);
});

route('POST', '/api/billing/vms/:vmid/unsuspend', async (ctx) => {
  requireApiKey(ctx);
  return doUnsuspend(Number(ctx.params.vmid), ctx.body.start !== false);
});

for (const action of ['start', 'stop', 'reboot']) {
  route('POST', `/api/billing/vms/:vmid/${action}`, async (ctx) => {
    requireApiKey(ctx);
    const guest = await findGuest(ctx.params.vmid);
    if (!guest) throw httpError(404, 'Машина не найдена');
    const upid = await guestAction(guest, action);
    return { ok: true, upid };
  });
}

// Идемпотентно. Для клиентских аккаунтов (role='user') биллинг — источник
// истины по паролю: если передан password — синхронизируем (детерминированный
// пароль из биллинга всегда совпадает с тем, что показан клиенту). Админские
// аккаунты не трогаем. vms доливаем.
route('POST', '/api/billing/users', async (ctx) => {
  requireApiKey(ctx);
  const { username, password, vms } = ctx.body;
  const list = (vms || []).map(Number).filter(Boolean);
  const existing = store.findUser(username || '');
  if (existing) {
    const patch = {};
    const merged = [...new Set([...(existing.vms || []), ...list])];
    if (merged.length !== (existing.vms || []).length) patch.vms = merged;
    if (password && existing.role === 'user') patch.password = password;
    if (Object.keys(patch).length) store.updateUser(existing.username, patch);
    return { ...publicUser(store.findUser(existing.username)), created: false, passwordSynced: !!patch.password };
  }
  const user = store.createUser({ username, password, role: 'user', vms: list });
  return { ...publicUser(user), created: true };
});

route('GET', '/api/billing/ostemplates', async (ctx) => {
  requireApiKey(ctx);
  return store.listOsTemplates().map(({ id, name, type, note }) => ({ id, name, type, note }));
});

// Список ОС-шаблонов кластера (vmid/имя/os) — биллинг маппит выбор ОС → templateVmid
route('GET', '/api/billing/os-images', async (ctx) => {
  requireApiKey(ctx);
  return pveApi.listTemplates();
});

// Терминация услуги: снести VDS + освободить IP/порты + отвязать (для биллинга при закрытии заказа)
route('POST', '/api/billing/vms/:vmid/terminate', async (ctx) => {
  const key = requireApiKey(ctx);
  const vmid = Number(ctx.params.vmid);
  const guest = await findGuest(vmid);
  if (guest) await destroyGuest(guest);
  store.releasePoolIp(vmid);
  store.deleteVmNet(vmid);
  store.unsuspendVm(vmid);
  for (const u of store.listUsers()) {
    if ((u.vms || []).includes(vmid)) store.updateUser(u.username, { vms: u.vms.filter((v) => v !== vmid) });
  }
  await netfwd.apply().catch(() => {});
  store.audit('apikey:' + key.name, 'vm.terminate', vmid);
  return { ok: true };
});

route('POST', '/api/billing/vms/:vmid/reinstall', async (ctx) => {
  const key = requireApiKey(ctx);
  const guest = await findGuest(ctx.params.vmid);
  if (!guest) throw httpError(404, 'Машина не найдена');
  return doReinstall('apikey:' + key.name, guest, ctx.body);
});

route('POST', '/api/billing/vms/:vmid/password', async (ctx) => {
  const key = requireApiKey(ctx);
  const guest = await findGuest(ctx.params.vmid);
  if (!guest) throw httpError(404, 'Машина не найдена');
  return doSetPassword('apikey:' + key.name, guest, ctx.body.username, ctx.body.password);
});

route('POST', '/api/billing/vms/:vmid/assign', async (ctx) => {
  requireApiKey(ctx);
  const { username } = ctx.body;
  const user = store.findUser(username || '');
  if (!user) throw httpError(404, 'Пользователь не найден');
  const vmid = Number(ctx.params.vmid);
  if (!(user.vms || []).includes(vmid)) {
    store.updateUser(username, { vms: [...(user.vms || []), vmid] });
  }
  return { ok: true };
});

/* ── Общая логика suspend/unsuspend ── */

async function doSuspend(vmid, reason) {
  const guest = await findGuest(vmid);
  if (!guest) throw httpError(404, 'Машина не найдена');
  store.suspendVm(vmid, reason);
  let upid = null;
  if (guest.status === 'running') {
    upid = await guestAction(guest, 'stop');
  }
  return { ok: true, suspended: true, upid };
}

async function doUnsuspend(vmid, start) {
  const guest = await findGuest(vmid);
  if (!guest) throw httpError(404, 'Машина не найдена');
  store.unsuspendVm(vmid);
  let upid = null;
  if (start && guest.status !== 'running') {
    upid = await guestAction(guest, 'start');
  }
  return { ok: true, suspended: false, upid };
}

/* ── Guard-хелперы ── */

function httpError(code, message) {
  const e = new Error(message);
  e.statusCode = code;
  return e;
}

function requireUser(ctx) {
  const user = auth.userFromRequest(ctx.req);
  if (!user) throw httpError(401, 'Требуется вход');
  return user;
}

function requireAdmin(ctx) {
  const user = requireUser(ctx);
  if (user.role !== 'admin') throw httpError(403, 'Только для администратора');
  return user;
}

function requireApiKey(ctx) {
  const rec = store.verifyApiKey(ctx.req.headers['x-api-key']);
  if (!rec) throw httpError(401, 'Неверный API-ключ');
  return rec;
}

/* ── Статика ─────────────────────────────────────────────── */

function serveStatic(req, res) {
  let urlPath;
  try { urlPath = decodeURIComponent(req.url.split('?')[0]); }
  catch { return send(res, 400, { error: 'bad request' }); }
  if (urlPath === '/') urlPath = '/index.html';
  const filePath = path.normalize(path.join(PUBLIC_DIR, urlPath));
  if (!filePath.startsWith(PUBLIC_DIR)) return send(res, 403, { error: 'forbidden' });

  fs.readFile(filePath, (err, data) => {
    if (err) {
      return fs.readFile(path.join(PUBLIC_DIR, 'index.html'), (e2, index) => {
        if (e2) return send(res, 404, { error: 'not found' });
        res.writeHead(200, { 'Content-Type': MIME['.html'] });
        res.end(index);
      });
    }
    const ext = path.extname(filePath).toLowerCase();
    // Код панели (html/js/css) — без кэша, чтобы обновления подхватывались сразу.
    // Только vendor-библиотеки (Vue/Vuetify/noVNC) кэшируем надолго — они не меняются.
    const isVendor = filePath.includes(path.sep + 'vendor' + path.sep);
    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Cache-Control': isVendor ? 'public, max-age=604800' : 'no-cache, must-revalidate',
    });
    res.end(data);
  });
}

/* ── HTTP-сервер ─────────────────────────────────────────── */

const server = http.createServer(async (req, res) => {
  const urlPath = req.url.split('?')[0];

  if (urlPath === '/healthz') return send(res, 200, { ok: true });

  if (urlPath.startsWith('/api/')) {
    try {
      const match = matchRoute(req.method, urlPath);
      if (!match) return send(res, 404, { error: 'Неизвестный маршрут' });
      const body = ['POST', 'PUT', 'PATCH'].includes(req.method) ? await readBody(req) : {};
      const result = await match.handler({ req, res, params: match.params, body });
      if (!res.headersSent) send(res, 200, result);
    } catch (err) {
      const code = err.statusCode || 500;
      if (code >= 500) console.error(`[error] ${req.method} ${urlPath}:`, err.message);
      // 5xx — не раскрываем детали PVE/внутренних ошибок наружу (M4)
      if (!res.headersSent) send(res, code, { error: code >= 500 ? 'Внутренняя ошибка сервера' : err.message });
    }
    return;
  }

  return serveStatic(req, res);
});

/* ── WebSocket-прокси для noVNC ────────────────────────────
 * Браузер подключается к ws://панель/ws/console/<token>;
 * мы открываем TLS-сокет к PVE, передаём рукопожатие с токен-авторизацией
 * и дальше прозрачно гоняем байты в обе стороны.
 */
server.on('upgrade', (req, socket, head) => {
  const m = (req.url || '').match(/^\/ws\/console\/([a-f0-9]{48})$/);
  const entry = m && consoleTokens.get(m[1]);
  if (!entry || entry.expires < Date.now()) {
    socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
    return socket.destroy();
  }
  consoleTokens.delete(m[1]); // токен одноразовый

  const cfg = pveApi.getConfig();
  const { guest, port, ticket } = entry;
  const upstream = tls.connect({
    host: cfg.pveHost || '127.0.0.1',
    port: cfg.pvePort || 8006,
    rejectUnauthorized: false,
  }, () => {
    const wsPath = `/api2/json/nodes/${guest.node}/${guest.type}/${guest.vmid}/vncwebsocket` +
      `?port=${port}&vncticket=${encodeURIComponent(ticket)}`;
    const lines = [
      `GET ${wsPath} HTTP/1.1`,
      `Host: ${cfg.pveHost}:${cfg.pvePort}`,
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Key: ${req.headers['sec-websocket-key']}`,
      'Sec-WebSocket-Version: 13',
      `Authorization: PVEAPIToken=${cfg.tokenId}=${cfg.tokenSecret}`,
    ];
    // subprotocol (binary) пробрасываем, extensions — нет (иначе рассинхрон сжатия)
    if (req.headers['sec-websocket-protocol']) {
      lines.push(`Sec-WebSocket-Protocol: ${req.headers['sec-websocket-protocol']}`);
    }
    upstream.write(lines.join('\r\n') + '\r\n\r\n');
    if (head && head.length) upstream.write(head);
    socket.pipe(upstream);
    upstream.pipe(socket);
  });

  const kill = () => { socket.destroy(); upstream.destroy(); };
  upstream.on('error', kill);
  socket.on('error', kill);
  upstream.on('end', kill);
  socket.on('end', kill);
  socket.setNoDelay(true);
});

// Периодическая чистка протухших токенов консоли
setInterval(() => {
  const now = Date.now();
  for (const [t, e] of consoleTokens) if (e.expires < now) consoleTokens.delete(t);
}, 30000).unref();

/* ── Учёт трафика и enforcement квоты ── */
async function accountTraffic() {
  const month = curMonth();
  for (const n of store.listVmNet()) {
    const guest = await findGuest(n.vmid).catch(() => null);
    if (!guest) continue;
    let cur;
    try { cur = await pveApi.statusCurrent(guest); } catch { continue; }
    const total = (cur.netin || 0) + (cur.netout || 0);
    const st = store.getTrafficState(n.vmid);
    let delta = total - st.last_bytes;
    if (delta < 0) delta = total; // ребут/сброс счётчика
    if (delta > 0) store.addTraffic(n.vmid, month, delta);

    const lim = store.getLimits(n.vmid);
    const usedGb = store.getTraffic(n.vmid, month) / 1e9;
    let shaped = !!st.shaped;
    let blocked = !!st.blocked;
    const over = lim.traffic_gb && usedGb >= lim.traffic_gb;
    if (over && !shaped && !blocked) {
      if (lim.over_action === 'suspend') {
        store.suspendVm(n.vmid, 'traffic');
        if (guest.status === 'running') await guestAction(guest, 'stop').catch(() => {});
        shaped = true;
      } else if (lim.over_action === 'block') {
        // глушим интернет гостю (ВМ продолжает работать)
        blocked = true;
        store.setTrafficState(n.vmid, total, shaped, blocked);
        await netfwd.apply().catch(() => {});
      } else {
        await pveApi.setNetRate(guest, 1).catch(() => {}); // урезаем до ~1 Мбит/с
        shaped = true;
      }
      store.audit('system', 'traffic.over', n.vmid, { usedGb: usedGb.toFixed(1), action: lim.over_action });
    } else if (!over && (shaped || blocked)) {
      // квота больше не превышена (новый месяц / увеличили квоту) — снять ограничения
      if (blocked) { blocked = false; store.setTrafficState(n.vmid, total, shaped, blocked); await netfwd.apply().catch(() => {}); }
      await pveApi.setNetRate(guest, lim.net_rate || null).catch(() => {});
      if (store.isSuspended(n.vmid)) { store.unsuspendVm(n.vmid); await guestAction(guest, 'start').catch(() => {}); }
      shaped = false;
    }
    store.setTrafficState(n.vmid, total, shaped, blocked);
  }
}

// Одиночная необработанная ошибка в обработчике запроса не должна ронять панель (C1)
process.on('unhandledRejection', (e) => console.error('[unhandledRejection]', e && e.message));

server.listen(PORT, BIND, () => {
  console.log(`ProxFly запущен: http://${BIND}:${PORT}`);
  // Восстановить проброс портов/1:1 NAT из БД (переживает перезагрузку)
  netfwd.apply().then(() => console.log('[netfwd] правила сети применены'))
    .catch((e) => console.error('[netfwd] ошибка применения:', e.message));
  // Учёт трафика каждые 2 минуты
  setInterval(() => accountTraffic().catch((e) => console.error('[traffic]', e.message)), 120000);
  setTimeout(() => accountTraffic().catch(() => {}), 15000);
});
