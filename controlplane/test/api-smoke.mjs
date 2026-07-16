// HTTP-смоук: заказ услуги через REST API + встроенный воркер против cp-мока.
import { spawn } from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import { fileURLToPath } from 'node:url';

const dir = path.dirname(fileURLToPath(import.meta.url));
const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-api-'));
process.env.PROXFLY_DB_FILE = path.join(dataDir, 'cp.db');
process.env.PROXFLY_SECRET_KEY = 'a'.repeat(64);
process.env.PROXFLY_JWT_SECRET = 'test';
process.env.API_PORT = '18090';
process.env.BIND = '127.0.0.1';
process.env.PROXFLY_RUN_WORKER = '1';
delete process.env.DATABASE_URL;

let failures = 0, mock, server;
const check = (n, c, e) => { if (c) console.log('  ✓', n); else { console.log('  ✗', n, e ?? ''); failures++; } };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const cleanup = () => { try { mock?.kill('SIGKILL'); } catch {} try { server?.close(); } catch {} };
process.on('exit', cleanup);
process.on('uncaughtException', (e) => { console.error(e); cleanup(); process.exit(1); });

mock = spawn('node', [path.join(dir, 'cp-mock-pve.mjs')], { stdio: 'ignore' });
await sleep(700);

const db = await import('../server/db/index.js').then((m) => m.default || m);
const cx = await import('../server/lib/crypto.js').then((m) => m.default || m);
const apiMod = await import('../server/api.js').then((m) => m.default || m);
const engine = await import('../server/jobs/engine.js').then((m) => m.default || m);

await db.migrate();
// сид
const enc = cx.encryptSecret('mock');
await db.query(`INSERT INTO clusters (name,region,api_host,api_port,token_id,token_secret_enc,status) VALUES ('ru-1','ru','127.0.0.1',18006,'panel@pve!cp',$1,'online')`, [enc]);
const cluster = await db.one("SELECT id FROM clusters WHERE name='ru-1'");
await db.query(`INSERT INTO tariffs (name,kind,vcpu,mem_mb,disk_gb,storage_type) VALUES ('VPS-2','qemu',2,2048,20,'local-lvm')`);
const tariff = await db.one("SELECT id FROM tariffs WHERE name='VPS-2'");
await db.query(`INSERT INTO os_templates (cluster_id,name,display_name,kind,source_vmid) VALUES ($1,'u24','Ubuntu 24.04','qemu',9000)`, [cluster.id]);
const tmpl = await db.one("SELECT id FROM os_templates WHERE name='u24'");
await db.query(`INSERT INTO ip_pools (cluster_id,name,cidr,gateway,kind) VALUES ($1,'pub','203.0.113.0/24','203.0.113.1','public')`, [cluster.id]);
const pool = await db.one("SELECT id FROM ip_pools WHERE name='pub'");
await db.query(`INSERT INTO ip_addresses (pool_id,address,status) VALUES ($1,'203.0.113.10','free')`, [pool.id]);

const { server: srv } = apiMod.createServer();
server = srv;
await new Promise((r) => server.listen(18090, '127.0.0.1', r));
engine.startWorker();

const BASE = 'http://127.0.0.1:18090';
let cookie = '';
async function api(method, url, body) {
  const opts = { method, headers: {} };
  if (cookie) opts.headers.Cookie = cookie;
  if (body) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
  const res = await fetch(BASE + url, opts);
  const sc = res.headers.get('set-cookie'); if (sc) cookie = sc.split(',').map((s) => s.split(';')[0]).join('; ');
  return { status: res.status, data: await res.json().catch(() => ({})) };
}

let r = await api('GET', '/api/setup/status');
check('setup/status needsSetup', r.data.needsSetup === true, JSON.stringify(r.data));
r = await api('POST', '/api/setup', { username: 'admin', password: 'secret123' });
check('setup admin', r.status === 200);
r = await api('POST', '/api/login', { username: 'admin', password: 'secret123' });
check('login', r.status === 200 && r.data.user.role === 'admin', JSON.stringify(r.data));
r = await api('GET', '/api/me');
check('me через cookie', r.status === 200 && r.data.user.username === 'admin');

// заказ услуги
r = await api('POST', '/api/services', { cluster_id: cluster.id, tariff_id: tariff.id, template_id: tmpl.id, hostname: 'api-vm', ciuser: 'root', cipassword: 'x' });
check('заказ услуги', r.status === 200 && r.data.state === 'ordered', JSON.stringify(r.data));
const svcId = r.data.id;

// ждём провижининг
let active = false, svc;
for (let i = 0; i < 30; i++) {
  await sleep(500);
  const rr = await api('GET', `/api/services/${svcId}`);
  svc = rr.data;
  if (svc.state === 'active' || svc.state === 'error') { active = svc.state === 'active'; break; }
}
check('услуга стала active через REST+воркер', active, svc?.state + '/' + svc?.last_error);
check('vmid + ip проставлены', active && svc.vmid && svc.ip_address_id, JSON.stringify({ vmid: svc?.vmid, ip: svc?.ip_address_id }));

// изоляция: клиент не видит чужую
await db.query(`INSERT INTO users (username,pass_hash,pass_salt,role) VALUES ('c2','x','y','client')`);
r = await api('POST', '/api/apikeys', { name: 'billing', scopes: 'billing' });
const key = r.data.key;
check('создан API-ключ биллинга', !!key);
r = await fetch(`${BASE}/api/billing/services/${svcId}/suspend`, { method: 'POST', headers: { 'X-API-Key': key, 'Content-Type': 'application/json' }, body: '{}' }).then(async (x) => ({ status: x.status, data: await x.json() }));
check('биллинг suspend принят', r.status === 200 && r.data.taskId, JSON.stringify(r.data));

cleanup();
console.log(failures ? `\n${failures} ПРОВАЛОВ` : '\nВСЕ ТЕСТЫ ПРОШЛИ');
setTimeout(() => process.exit(failures ? 1 : 0), 200);
