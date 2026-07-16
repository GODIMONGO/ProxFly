/**
 * ProxFly Control Plane — API-gateway (карта, блок A: API-first, stateless).
 * Всё, что делает UI, проходит через этот REST. Состояние — только в БД/очереди.
 *
 * Аутентификация: JWT (короткий access) + refresh-токен с ротацией (п.57).
 * RBAC: admin | reseller | support | client. Изоляция арендаторов через
 * owner_id в каждом запросе к услугам (п.55).
 * Внешний биллинг: X-API-Key со scope-проверкой.
 */
'use strict';

const http = require('http');
const crypto = require('crypto');
const db = require('./db');
const cx = require('./lib/crypto');
const { audit, emitEvent } = require('./lib/events');
const { createRouter, readBody, httpError } = require('./http/router');
const pve = require('./pve/adapter');

const PORT = parseInt(process.env.API_PORT || '8080', 10);
const BIND = process.env.BIND || '0.0.0.0';
const ACCESS_TTL = 15 * 60;               // 15 минут
const REFRESH_TTL = 30 * 24 * 3600;       // 30 дней

const r = createRouter();

/* ── Хелперы ── */
function send(res, code, body, headers = {}) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', ...headers });
  res.end(JSON.stringify(body));
}
function pubUser(u) {
  return { id: u.id, username: u.username, email: u.email, role: u.role, parent_id: u.parent_id, has2fa: !!u.totp_secret };
}

async function userFromReq(req) {
  const auth = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  const cookie = (req.headers.cookie || '').split(';').map((s) => s.trim()).find((s) => s.startsWith('pf_at='));
  const token = auth || (cookie ? cookie.slice('pf_at='.length) : '');
  const payload = cx.jwtVerify(token);
  if (!payload) return null;
  return db.one('SELECT * FROM users WHERE id = $1 AND status = $2', [payload.sub, 'active']);
}
function requireUser(ctx) {
  if (!ctx.user) throw httpError(401, 'Требуется вход');
  return ctx.user;
}
function requireRole(ctx, ...roles) {
  const u = requireUser(ctx);
  if (!roles.includes(u.role)) throw httpError(403, 'Недостаточно прав');
  return u;
}
async function requireApiKey(ctx, scope) {
  const key = ctx.req.headers['x-api-key'];
  if (!key) throw httpError(401, 'Требуется API-ключ');
  const rec = await db.one('SELECT * FROM api_keys WHERE key_hash = $1', [cx.sha256(key)]);
  if (!rec) throw httpError(401, 'Неверный API-ключ');
  if (scope && rec.scopes !== '*' && !rec.scopes.split(',').includes(scope)) {
    throw httpError(403, 'Ключ не имеет scope: ' + scope);
  }
  await db.query('UPDATE api_keys SET last_used = CURRENT_TIMESTAMP WHERE id = $1', [rec.id]);
  return rec;
}

/** Доступ к услуге с проверкой владения (изоляция арендаторов, п.55). */
async function accessService(ctx, id) {
  const u = requireUser(ctx);
  const svc = await db.one('SELECT * FROM services WHERE id = $1', [id]);
  if (!svc) throw httpError(404, 'Услуга не найдена');
  if (u.role === 'admin' || u.role === 'support') return { u, svc };
  if (svc.owner_id === u.id) return { u, svc };
  // реселлер видит услуги своих суб-клиентов
  if (u.role === 'reseller') {
    const owner = await db.one('SELECT parent_id FROM users WHERE id = $1', [svc.owner_id]);
    if (owner && owner.parent_id === u.id) return { u, svc };
  }
  throw httpError(403, 'Нет доступа к этой услуге');
}

/** Постановка задачи в очередь + событие — атомарно (transactional outbox, п.19). */
async function enqueue(kind, { serviceId, clusterId, payload, idemKey }) {
  return db.tx(async (t) => {
    if (idemKey) {
      const existing = await t.one('SELECT * FROM tasks WHERE idem_key = $1', [idemKey]);
      if (existing) return existing; // идемпотентность: повтор не создаёт вторую задачу
    }
    const rows = await t.query(
      `INSERT INTO tasks (idem_key, kind, service_id, cluster_id, payload)
       VALUES ($1,$2,$3,$4,$5) RETURNING *`,
      [idemKey || null, kind, serviceId ?? null, clusterId ?? null, JSON.stringify(payload || {})]
    );
    return rows[0];
  });
}

/* ══════════════ Настройка и аутентификация ══════════════ */

r.get('/api/setup/status', async () => ({
  needsSetup: (await db.one('SELECT COUNT(*) AS n FROM users', []))?.n == 0,
}));

r.post('/api/setup', async (ctx) => {
  if ((await db.one('SELECT COUNT(*) AS n FROM users', [])).n != 0) throw httpError(403, 'Уже настроено');
  const { username, password } = ctx.body;
  if (!username || !password || password.length < 8) throw httpError(400, 'Логин и пароль (мин. 8) обязательны');
  const { hash, salt } = cx.hashPassword(password);
  await db.query('INSERT INTO users (username, pass_hash, pass_salt, role) VALUES ($1,$2,$3,$4)',
    [username, hash, salt, 'admin']);
  return { ok: true };
});

async function issueTokens(res, user) {
  const access = cx.jwtSign({ sub: user.id, role: user.role }, ACCESS_TTL);
  const { token, hash } = cx.newRefreshToken();
  await db.query('INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1,$2,$3)',
    [user.id, hash, new Date(Date.now() + REFRESH_TTL * 1000).toISOString()]);
  res.setHeader('Set-Cookie', [
    `pf_at=${access}; HttpOnly; Path=/; Max-Age=${ACCESS_TTL}; SameSite=Strict`,
    `pf_rt=${token}; HttpOnly; Path=/api/auth; Max-Age=${REFRESH_TTL}; SameSite=Strict`,
  ]);
  return { access, refresh: token };
}

const loginRate = new Map();
r.post('/api/login', async (ctx) => {
  const ip = ctx.req.socket.remoteAddress || '?';
  const rec = loginRate.get(ip);
  if (rec && Date.now() < rec.until && rec.n >= 10) throw httpError(429, 'Слишком много попыток. Подождите.');
  const { username, password } = ctx.body;
  const user = await db.one('SELECT * FROM users WHERE username = $1', [username || '']);
  if (!user || !cx.verifyPassword(password || '', user.pass_hash, user.pass_salt)) {
    const cur = loginRate.get(ip) || { n: 0, until: Date.now() + 600000 };
    cur.n++; loginRate.set(ip, cur);
    await audit(username || '?', 'login.fail', { ip });
    throw httpError(401, 'Неверный логин или пароль');
  }
  loginRate.delete(ip);
  const tokens = await issueTokens(ctx.res, user);
  await audit(user.username, 'login.ok', { ip });
  return { user: pubUser(user), ...tokens };
});

r.post('/api/auth/refresh', async (ctx) => {
  const cookie = (ctx.req.headers.cookie || '').split(';').map((s) => s.trim()).find((s) => s.startsWith('pf_rt='));
  const raw = ctx.body.refresh || (cookie ? cookie.slice('pf_rt='.length) : '');
  const rec = await db.one('SELECT * FROM refresh_tokens WHERE token_hash = $1 AND revoked = $2', [cx.sha256(raw), false]);
  if (!rec || new Date(rec.expires_at) < new Date()) throw httpError(401, 'Refresh истёк');
  // Ротация: старый refresh инвалидируем, выдаём новый (п.57)
  await db.query('UPDATE refresh_tokens SET revoked = $1 WHERE id = $2', [true, rec.id]);
  const user = await db.one('SELECT * FROM users WHERE id = $1', [rec.user_id]);
  const tokens = await issueTokens(ctx.res, user);
  return { user: pubUser(user), ...tokens };
});

r.post('/api/logout', async (ctx) => {
  ctx.res.setHeader('Set-Cookie', ['pf_at=; Path=/; Max-Age=0', 'pf_rt=; Path=/api/auth; Max-Age=0']);
  return { ok: true };
});

r.get('/api/me', async (ctx) => ({ user: pubUser(requireUser(ctx)) }));

/* ══════════════ Кластеры (admin) ══════════════ */

r.get('/api/clusters', async (ctx) => {
  requireRole(ctx, 'admin', 'support');
  const rows = await db.query('SELECT id,name,region,api_host,api_port,pve_version,status,last_seen FROM clusters ORDER BY id', []);
  return rows;
});

r.post('/api/clusters', async (ctx) => {
  requireRole(ctx, 'admin');
  const { name, region, api_host, api_port, token_id, token_secret } = ctx.body;
  if (!name || !api_host || !token_id || !token_secret) throw httpError(400, 'name, api_host, token_id, token_secret обязательны');
  const enc = cx.encryptSecret(token_secret);
  const rows = await db.query(
    `INSERT INTO clusters (name, region, api_host, api_port, token_id, token_secret_enc)
     VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
    [name, region || 'default', api_host, api_port || 8006, token_id, enc]
  );
  await audit(ctx.user.username, 'cluster.add', { clusterId: rows[0].id, details: { name } });
  return { id: rows[0].id };
});

r.get('/api/clusters/:id/nodes', async (ctx) => {
  requireRole(ctx, 'admin', 'support');
  return db.query('SELECT name,status,maxcpu,maxmem,cpu,mem,updated_at FROM nodes WHERE cluster_id=$1 ORDER BY name', [ctx.params.id]);
});

/* ══════════════ Тарифы и шаблоны ══════════════ */

r.get('/api/tariffs', async (ctx) => {
  requireUser(ctx);
  return db.query('SELECT * FROM tariffs WHERE enabled = $1 ORDER BY vcpu, mem_mb', [true]);
});
r.post('/api/tariffs', async (ctx) => {
  requireRole(ctx, 'admin');
  const b = ctx.body;
  const rows = await db.query(
    `INSERT INTO tariffs (name,kind,vcpu,cpu_weight,mem_mb,disk_gb,storage_type,net_rate_mbps,traffic_gb,snapshot_limit,ha)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`,
    [b.name, b.kind || 'qemu', b.vcpu, b.cpu_weight || 1024, b.mem_mb, b.disk_gb,
     b.storage_type || 'local-lvm', b.net_rate_mbps || null, b.traffic_gb || null, b.snapshot_limit || 3, !!b.ha]
  );
  return { id: rows[0].id };
});

r.get('/api/os-templates', async (ctx) => {
  requireUser(ctx);
  return db.query('SELECT id,cluster_id,display_name,kind,icon FROM os_templates WHERE enabled = $1 ORDER BY display_name', [true]);
});
r.post('/api/os-templates', async (ctx) => {
  requireRole(ctx, 'admin');
  const b = ctx.body;
  const rows = await db.query(
    `INSERT INTO os_templates (cluster_id,name,display_name,kind,source_vmid,cloudinit,icon)
     VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
    [b.cluster_id, b.name, b.display_name, b.kind || 'qemu', b.source_vmid, b.cloudinit !== false, b.icon || null]
  );
  return { id: rows[0].id };
});

/* ══════════════ Услуги (лайфцикл, карта блок I) ══════════════ */

r.get('/api/services', async (ctx) => {
  const u = requireUser(ctx);
  const sel = `SELECT s.*, a.address AS ip FROM services s LEFT JOIN ip_addresses a ON a.id = s.ip_address_id`;
  let rows;
  if (u.role === 'admin' || u.role === 'support') {
    rows = await db.query(`${sel} ORDER BY s.id DESC`, []);
  } else if (u.role === 'reseller') {
    rows = await db.query(
      `${sel} JOIN users o ON o.id = s.owner_id
       WHERE s.owner_id = $1 OR o.parent_id = $1 ORDER BY s.id DESC`, [u.id]);
  } else {
    rows = await db.query(`${sel} WHERE s.owner_id = $1 ORDER BY s.id DESC`, [u.id]);
  }
  return rows;
});

r.get('/api/services/:id', async (ctx) => (await accessService(ctx, ctx.params.id)).svc);

/** Заказ услуги → создание записи (ordered) + постановка саги provision. */
r.post('/api/services', async (ctx) => {
  const u = requireRole(ctx, 'admin', 'reseller');
  const b = ctx.body;
  const owner = b.owner_id || u.id;
  const tariff = await db.one('SELECT * FROM tariffs WHERE id = $1', [b.tariff_id]);
  if (!tariff) throw httpError(400, 'Тариф не найден');
  const created = await db.tx(async (t) => {
    const rows = await t.query(
      `INSERT INTO services (owner_id, cluster_id, tariff_id, template_id, external_ref, hostname, state, power)
       VALUES ($1,$2,$3,$4,$5,$6,'ordered','stopped') RETURNING *`,
      [owner, b.cluster_id, b.tariff_id, b.template_id || null, b.external_ref || null, b.hostname || null]
    );
    const svc = rows[0];
    await emitEvent(t, 'service.ordered', { serviceId: svc.id });
    return svc;
  });
  await enqueue('provision', {
    serviceId: created.id, clusterId: b.cluster_id,
    payload: { ciuser: b.ciuser || 'root', cipassword: b.cipassword, sshkeys: b.sshkeys },
    idemKey: `provision:${created.id}`,
  });
  await audit(u.username, 'service.order', { serviceId: created.id });
  return { id: created.id, state: 'ordered' };
});

/** Питание: start|stop|shutdown|reboot. */
r.post('/api/services/:id/power', async (ctx) => {
  const { u, svc } = await accessService(ctx, ctx.params.id);
  const action = ctx.body.action;
  if (!['start', 'stop', 'shutdown', 'reboot'].includes(action)) throw httpError(400, 'Недопустимое действие');
  if (svc.state === 'suspended' && u.role !== 'admin') throw httpError(423, 'Услуга приостановлена');
  if (svc.state !== 'active' && u.role !== 'admin') throw httpError(409, 'Услуга не активна');
  const task = await enqueue('power', { serviceId: svc.id, clusterId: svc.cluster_id, payload: { action } });
  await audit(u.username, 'service.power.' + action, { serviceId: svc.id });
  return { taskId: task.id };
});

/* Снимки и бэкапы — постановка задач */
r.post('/api/services/:id/snapshots', async (ctx) => {
  const { u, svc } = await accessService(ctx, ctx.params.id);
  const name = String(ctx.body.name || '').trim();
  if (!/^[a-zA-Z][a-zA-Z0-9_-]{1,39}$/.test(name)) throw httpError(400, 'Имя снимка: латиница, с буквы, 2–40');
  const task = await enqueue('snapshot', { serviceId: svc.id, clusterId: svc.cluster_id, payload: { op: 'create', name, description: ctx.body.description } });
  await audit(u.username, 'snapshot.create', { serviceId: svc.id, details: { name } });
  return { taskId: task.id };
});
r.post('/api/services/:id/snapshots/:name/rollback', async (ctx) => {
  const { u, svc } = await accessService(ctx, ctx.params.id);
  const task = await enqueue('snapshot', { serviceId: svc.id, clusterId: svc.cluster_id, payload: { op: 'rollback', name: ctx.params.name } });
  await audit(u.username, 'snapshot.rollback', { serviceId: svc.id, details: { name: ctx.params.name } });
  return { taskId: task.id };
});
r.del('/api/services/:id/snapshots/:name', async (ctx) => {
  const { u, svc } = await accessService(ctx, ctx.params.id);
  const task = await enqueue('snapshot', { serviceId: svc.id, clusterId: svc.cluster_id, payload: { op: 'delete', name: ctx.params.name } });
  return { taskId: task.id };
});
r.post('/api/services/:id/backups', async (ctx) => {
  const { u, svc } = await accessService(ctx, ctx.params.id);
  const task = await enqueue('backup', { serviceId: svc.id, clusterId: svc.cluster_id, payload: { storage: ctx.body.storage } });
  await audit(u.username, 'backup.create', { serviceId: svc.id });
  return { taskId: task.id };
});

/* ══════════════ Консоль noVNC (карта, блок F) ══════════════ */

const consoleTokens = new Map();
r.post('/api/services/:id/console', async (ctx) => {
  const { u, svc } = await accessService(ctx, ctx.params.id);
  if (!svc.vmid || !svc.node) throw httpError(409, 'ВМ ещё не создана');
  const template = svc.template_id ? await db.one('SELECT kind FROM os_templates WHERE id=$1', [svc.template_id]) : null;
  const type = template?.kind || 'qemu';
  // vncproxy с generate-password (не переиспользуем тикет — карта, п.38)
  const data = await pve.vncproxy(svc.cluster_id, { node: svc.node, vmid: svc.vmid, type });
  const token = crypto.randomBytes(24).toString('hex');
  consoleTokens.set(token, {
    clusterId: svc.cluster_id, node: svc.node, vmid: svc.vmid, type,
    port: data.port, ticket: data.ticket, expires: Date.now() + 30000,
  });
  await audit(u.username, 'console.open', { serviceId: svc.id });
  // password — одноразовый VNC-пароль (generate-password), нужен браузеру для RFB-авторизации
  return { token, name: svc.hostname || `vm-${svc.vmid}`, password: data.password };
});

/* ══════════════ Задачи (статус) ══════════════ */
r.get('/api/tasks/:id', async (ctx) => {
  requireUser(ctx);
  const t = await db.one('SELECT id,kind,state,step,error,attempts,created_at,updated_at FROM tasks WHERE id=$1', [ctx.params.id]);
  if (!t) throw httpError(404, 'Задача не найдена');
  return t;
});

/* ══════════════ Аудит (admin) ══════════════ */
r.get('/api/audit', async (ctx) => {
  requireRole(ctx, 'admin');
  return db.query('SELECT at,actor,action,service_id,cluster_id,ip,details FROM audit_log ORDER BY id DESC LIMIT 300', []);
});

/* ══════════════ API-ключи (admin) ══════════════ */
r.get('/api/apikeys', async (ctx) => {
  requireRole(ctx, 'admin');
  return db.query('SELECT id,name,scopes,created_at,last_used FROM api_keys ORDER BY id', []);
});
r.post('/api/apikeys', async (ctx) => {
  requireRole(ctx, 'admin');
  const { key, hash } = cx.newApiKey();
  const rows = await db.query('INSERT INTO api_keys (name, key_hash, scopes) VALUES ($1,$2,$3) RETURNING id',
    [ctx.body.name || 'key', hash, ctx.body.scopes || 'billing']);
  return { id: rows[0].id, key };
});

/* ══════════════ Биллинг-API (X-API-Key) ══════════════ */

r.get('/api/billing/services', async (ctx) => {
  await requireApiKey(ctx, 'billing');
  return db.query('SELECT id,external_ref,vmid,state,power,cluster_id FROM services ORDER BY id', []);
});

r.post('/api/billing/services/:id/suspend', async (ctx) => {
  await requireApiKey(ctx, 'billing');
  const svc = await db.one('SELECT * FROM services WHERE id=$1', [ctx.params.id]);
  if (!svc) throw httpError(404, 'Услуга не найдена');
  const task = await enqueue('suspend', { serviceId: svc.id, clusterId: svc.cluster_id, payload: { reason: ctx.body.reason || 'billing' } });
  await audit('apikey', 'billing.suspend', { serviceId: svc.id });
  return { taskId: task.id };
});
r.post('/api/billing/services/:id/unsuspend', async (ctx) => {
  await requireApiKey(ctx, 'billing');
  const svc = await db.one('SELECT * FROM services WHERE id=$1', [ctx.params.id]);
  if (!svc) throw httpError(404, 'Услуга не найдена');
  const task = await enqueue('unsuspend', { serviceId: svc.id, clusterId: svc.cluster_id, payload: { start: ctx.body.start } });
  await audit('apikey', 'billing.unsuspend', { serviceId: svc.id });
  return { taskId: task.id };
});
r.post('/api/billing/services/:id/terminate', async (ctx) => {
  await requireApiKey(ctx, 'billing');
  const svc = await db.one('SELECT * FROM services WHERE id=$1', [ctx.params.id]);
  if (!svc) throw httpError(404, 'Услуга не найдена');
  const task = await enqueue('terminate', { serviceId: svc.id, clusterId: svc.cluster_id, payload: { backup: ctx.body.backup, storage: ctx.body.storage } });
  await audit('apikey', 'billing.terminate', { serviceId: svc.id });
  return { taskId: task.id };
});
r.post('/api/billing/services', async (ctx) => {
  await requireApiKey(ctx, 'provision');
  const b = ctx.body;
  // создаём клиента при необходимости + заказ услуги
  let owner = await db.one('SELECT * FROM users WHERE username = $1', [b.username]);
  if (!owner && b.username && b.password) {
    const { hash, salt } = cx.hashPassword(b.password);
    const rows = await db.query('INSERT INTO users (username, pass_hash, pass_salt, role) VALUES ($1,$2,$3,$4) RETURNING *',
      [b.username, hash, salt, 'client']);
    owner = rows[0];
  }
  if (!owner) throw httpError(400, 'Нужен существующий или новый клиент (username+password)');
  const created = await db.tx(async (t) => {
    const rows = await t.query(
      `INSERT INTO services (owner_id,cluster_id,tariff_id,template_id,external_ref,hostname,state,power)
       VALUES ($1,$2,$3,$4,$5,$6,'ordered','stopped') RETURNING *`,
      [owner.id, b.cluster_id, b.tariff_id, b.template_id || null, b.external_ref || null, b.hostname || null]);
    await emitEvent(t, 'service.ordered', { serviceId: rows[0].id });
    return rows[0];
  });
  await enqueue('provision', { serviceId: created.id, clusterId: b.cluster_id,
    payload: { ciuser: b.ciuser || 'root', cipassword: b.cipassword, sshkeys: b.sshkeys }, idemKey: `provision:${created.id}` });
  return { id: created.id, external_ref: b.external_ref, state: 'ordered' };
});

/* ══════════════ HTTP-сервер ══════════════ */

function createServer(staticHandler) {
  const server = http.createServer(async (req, res) => {
    const urlPath = req.url.split('?')[0];
    if (urlPath === '/healthz') return send(res, 200, { ok: true });

    if (urlPath.startsWith('/api/')) {
      const m = r.match(req.method, urlPath);
      if (!m) return send(res, 404, { error: 'Неизвестный маршрут' });
      try {
        const body = ['POST', 'PUT', 'PATCH'].includes(req.method) ? await readBody(req) : {};
        const user = await userFromReq(req);
        const result = await m.handler({ req, res, params: m.params, body, user });
        if (!res.headersSent) send(res, 200, result);
      } catch (err) {
        const code = err.statusCode || 500;
        if (code === 500) console.error(`[api] ${req.method} ${urlPath}:`, err.message);
        if (!res.headersSent) send(res, code, { error: err.message });
      }
      return;
    }
    if (staticHandler) return staticHandler(req, res);
    send(res, 404, { error: 'not found' });
  });
  return { server, consoleTokens };
}

module.exports = { createServer, consoleTokens, enqueue };
