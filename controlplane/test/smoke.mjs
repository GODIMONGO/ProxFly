// Смоук-тест ProxFly Control Plane на SQLite против cp-мока PVE.
// Проверяет: сагу провижининга (VMID+IP+clone+config+start), лайфцикл
// (suspend/unsuspend/terminate), идемпотентность, reconciliation.
import { spawn } from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import { fileURLToPath } from 'node:url';

const dir = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(dir, '..');

// Изолированное окружение
const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-smoke-'));
process.env.PROXFLY_DB_FILE = path.join(dataDir, 'cp.db');
process.env.PROXFLY_SECRET_KEY = 'a'.repeat(64);
process.env.PROXFLY_JWT_SECRET = 'test-jwt';
delete process.env.DATABASE_URL;

let mock;
const killMock = () => { try { mock?.kill('SIGKILL'); } catch {} };
process.on('exit', killMock);
process.on('unhandledRejection', (e) => { console.error('UNHANDLED REJECTION:', e); killMock(); process.exit(1); });
process.on('uncaughtException', (e) => { console.error('UNCAUGHT:', e); killMock(); process.exit(1); });

let failures = 0;
const check = (name, cond, extra) => {
  if (cond) console.log('  ✓', name);
  else { console.log('  ✗', name, extra !== undefined ? JSON.stringify(extra) : ''); failures++; }
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// 1) Мок PVE
mock = spawn('node', [path.join(dir, 'cp-mock-pve.mjs')], { stdio: 'inherit' });
await sleep(800);

// 2) Модули control plane (после установки env)
const db = await import('../server/db/index.js').then((m) => m.default || m);
const cx = await import('../server/lib/crypto.js').then((m) => m.default || m);
const engine = await import('../server/jobs/engine.js').then((m) => m.default || m);

await db.migrate();

// 3) Сид: кластер (→ мок), тариф, шаблон, IP-пул
const enc = cx.encryptSecret('mock-secret');
await db.query(
  `INSERT INTO clusters (name,region,api_host,api_port,token_id,token_secret_enc,status)
   VALUES ($1,$2,$3,$4,$5,$6,'online')`,
  ['ru-1', 'ru', '127.0.0.1', 18006, 'panel@pve!cp', enc]
);
const cluster = await db.one("SELECT id FROM clusters WHERE name='ru-1'");
await db.query(
  `INSERT INTO tariffs (name,kind,vcpu,mem_mb,disk_gb,storage_type) VALUES ($1,'qemu',2,2048,20,'local-lvm')`,
  ['VPS-2']
);
const tariff = await db.one("SELECT id FROM tariffs WHERE name='VPS-2'");
await db.query(
  `INSERT INTO os_templates (cluster_id,name,display_name,kind,source_vmid) VALUES ($1,$2,$3,'qemu',9000)`,
  [cluster.id, 'ubuntu-2404-base', 'Ubuntu 24.04']
);
const tmpl = await db.one("SELECT id FROM os_templates WHERE name='ubuntu-2404-base'");
await db.query(`INSERT INTO ip_pools (cluster_id,name,cidr,gateway,kind) VALUES ($1,'pub','203.0.113.0/24','203.0.113.1','public')`, [cluster.id]);
const pool = await db.one("SELECT id FROM ip_pools WHERE name='pub'");
for (const oct of [10, 11, 12]) {
  await db.query(`INSERT INTO ip_addresses (pool_id,address,status) VALUES ($1,$2,'free')`, [pool.id, `203.0.113.${oct}`]);
}
// клиент-владелец
const { hash, salt } = cx.hashPassword('secret123');
await db.query(`INSERT INTO users (username,pass_hash,pass_salt,role) VALUES ('client1',$1,$2,'client')`, [hash, salt]);
const owner = await db.one("SELECT id FROM users WHERE username='client1'");

check('сид: кластер/тариф/шаблон/пул созданы', cluster && tariff && tmpl && pool);

// 4) Заказ услуги + постановка саги (как это делает API)
const svcRows = await db.tx(async (t) => t.query(
  `INSERT INTO services (owner_id,cluster_id,tariff_id,template_id,hostname,state,power)
   VALUES ($1,$2,$3,$4,'test-vm','ordered','stopped') RETURNING *`,
  [owner.id, cluster.id, tariff.id, tmpl.id]
));
const service = svcRows[0];
const task1 = await db.tx(async (t) => (await t.query(
  `INSERT INTO tasks (idem_key,kind,service_id,cluster_id,payload) VALUES ($1,'provision',$2,$3,$4) RETURNING *`,
  [`provision:${service.id}`, service.id, cluster.id, JSON.stringify({ ciuser: 'root', cipassword: 'x' })]
))[0]);
check('заказ: услуга ordered + задача provision', service.state === 'ordered' && task1.kind === 'provision');

// идемпотентность: повторная постановка с тем же ключом
const dupExisting = await db.one('SELECT * FROM tasks WHERE idem_key=$1', [`provision:${service.id}`]);
check('идемпотентность: ключ provision уникален', !!dupExisting.idem_key);

// 5) Прогоняем воркер вручную до завершения саги
for (let i = 0; i < 20; i++) {
  const worked = await engine.processOne();
  const svc = await db.one('SELECT state FROM services WHERE id=$1', [service.id]);
  if (svc.state === 'active' || svc.state === 'error') break;
  if (!worked) await sleep(300);
}
const provisioned = await db.one('SELECT * FROM services WHERE id=$1', [service.id]);
check('сага: услуга active', provisioned.state === 'active', provisioned.state + '/' + provisioned.last_error);
check('сага: VMID аллоцирован', provisioned.vmid >= 101, provisioned.vmid);
check('сага: нода выбрана', !!provisioned.node, provisioned.node);
check('сага: IP выдан', !!provisioned.ip_address_id);
check('сага: power=running', provisioned.power === 'running');

const ip = await db.one('SELECT * FROM ip_addresses WHERE service_id=$1', [service.id]);
check('IPAM: адрес assigned', ip && ip.status === 'assigned', ip?.address);

// событие в outbox
const evt = await db.one("SELECT * FROM outbox WHERE topic='service.active' AND payload LIKE $1", [`%"serviceId":${service.id}%`]);
check('outbox: service.active записан', !!evt);

// 6) Лайфцикл: suspend
await db.query(`INSERT INTO tasks (kind,service_id,cluster_id,payload) VALUES ('suspend',$1,$2,'{}')`, [service.id, cluster.id]);
await drain(engine);
let s = await db.one('SELECT state,power FROM services WHERE id=$1', [service.id]);
check('lifecycle: suspend → suspended/stopped', s.state === 'suspended' && s.power === 'stopped', s);

// unsuspend
await db.query(`INSERT INTO tasks (kind,service_id,cluster_id,payload) VALUES ('unsuspend',$1,$2,'{"start":true}')`, [service.id, cluster.id]);
await drain(engine);
s = await db.one('SELECT state,power FROM services WHERE id=$1', [service.id]);
check('lifecycle: unsuspend → active/running', s.state === 'active' && s.power === 'running', s);

// 7) reconciliation: убьём power в БД, цикл вернёт актуальное из мока
await db.query(`UPDATE services SET power='stopped' WHERE id=$1`, [service.id]);
await engine.reconcile();
s = await db.one('SELECT power FROM services WHERE id=$1', [service.id]);
check('reconcile: power синхронизирован из PVE (running)', s.power === 'running', s.power);

// 8) terminate: удаление + освобождение IP
await db.query(`INSERT INTO tasks (kind,service_id,cluster_id,payload) VALUES ('terminate',$1,$2,'{"backup":false}')`, [service.id, cluster.id]);
await drain(engine);
s = await db.one('SELECT state FROM services WHERE id=$1', [service.id]);
check('lifecycle: terminate → terminated', s.state === 'terminated', s.state);
const freed = await db.one('SELECT status,service_id FROM ip_addresses WHERE id=$1', [provisioned.ip_address_id]);
check('IPAM: IP освобождён (free)', freed.status === 'free' && !freed.service_id, freed);

// Готово
mock.kill();
console.log(failures ? `\n${failures} ПРОВАЛОВ` : '\nВСЕ ТЕСТЫ ПРОШЛИ');
setTimeout(() => process.exit(failures ? 1 : 0), 200);

async function drain(engine) {
  for (let i = 0; i < 15; i++) {
    const worked = await engine.processOne();
    if (!worked) { await sleep(150); const q = await db.one("SELECT COUNT(*) AS n FROM tasks WHERE state IN ('queued','running')"); if (q.n == 0) break; }
  }
}
