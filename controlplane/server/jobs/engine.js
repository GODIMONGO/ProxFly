/**
 * Job-engine (карта, блок C).
 * - claim задачи атомарно (SKIP LOCKED / транзакция);
 * - диспетчер по kind → обработчик;
 * - pollUpid: успех операции = таск PVE в состоянии stopped/OK (п.17);
 * - падение → backoff и ретрай до max_attempts, потом failed;
 * - reconciliation loop сверяет desired (БД) и actual (PVE) (п.18);
 * - доставка outbox-событий в вебхуки (п.19,53).
 */
'use strict';

const crypto = require('crypto');
const db = require('../db');
const pve = require('../pve/adapter');
const { HANDLERS } = require('./handlers');

const WORKER_ID = `${process.pid}-${crypto.randomBytes(3).toString('hex')}`;
const POLL_INTERVAL = 1000;

let running = false;

/** Поллинг PVE-таска до завершения. Бросает при exitstatus != OK. */
async function pollUpid(clusterId, node, upid, timeoutMs = 15 * 60 * 1000) {
  if (!upid) return;
  const deadline = Date.now() + timeoutMs;
  // сохраним текущий UPID для наблюдаемости
  while (Date.now() < deadline) {
    const st = await pve.taskStatus(clusterId, node, upid).catch(() => null);
    if (st && st.status !== 'running') {
      if (st.exitstatus && st.exitstatus !== 'OK') {
        throw new Error(`PVE task failed: ${st.exitstatus}`);
      }
      return;
    }
    await sleep(2000);
  }
  throw new Error('PVE task timeout');
}

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function processOne() {
  const nowIso = new Date().toISOString();
  const task = await db.claimTask(WORKER_ID, nowIso);
  if (!task) return false;

  task.payloadObj = safeJson(task.payload);
  const handler = HANDLERS[task.kind];

  try {
    if (!handler) throw new Error('Неизвестный тип задачи: ' + task.kind);
    if (task.pve_upid) {
      // Возобновление: была мутация, ответ мог потеряться — досмотрим таск (идемпотентность, п.16)
      const svc = task.service_id ? await db.one('SELECT node, cluster_id FROM services WHERE id=$1', [task.service_id]) : null;
      if (svc) await pollUpid(svc.cluster_id, svc.node, task.pve_upid).catch(() => {});
    }
    await handler({ task, pollUpid: wrapPoll(task) });
    await db.query(`UPDATE tasks SET state='done', step='done', updated_at=CURRENT_TIMESTAMP WHERE id=$1`, [task.id]);
  } catch (err) {
    const failed = task.attempts >= task.max_attempts;
    const backoffMs = Math.min(60000, 2000 * 2 ** task.attempts);
    const runAfter = new Date(Date.now() + backoffMs).toISOString();
    await db.query(
      `UPDATE tasks SET state=$2, error=$3, run_after=$4, locked_by=NULL, updated_at=CURRENT_TIMESTAMP WHERE id=$1`,
      [task.id, failed ? 'failed' : 'queued', String(err.message).slice(0, 500), runAfter]
    );
    console.error(`[job ${task.id}/${task.kind}] ${failed ? 'FAILED' : 'retry'}: ${err.message}`);
  }
  return true;
}

/** Оборачивает pollUpid, попутно сохраняя текущий UPID в задаче. */
function wrapPoll(task) {
  return async (clusterId, node, upid) => {
    if (upid) await db.query('UPDATE tasks SET pve_upid=$1 WHERE id=$2', [upid, task.id]);
    await pollUpid(clusterId, node, upid);
    await db.query('UPDATE tasks SET pve_upid=NULL WHERE id=$1', [task.id]);
  };
}

function safeJson(s) { try { return JSON.parse(s || '{}'); } catch { return {}; } }

/* ── Reconciliation loop (desired vs actual) ── */
async function reconcile() {
  const clusters = await db.query(`SELECT id FROM clusters WHERE status != 'offline'`);
  for (const c of clusters) {
    let guests;
    try { guests = await pve.listGuests(c.id); }
    catch { continue; } // недоступный кластер пропускаем (health-check пометит offline)
    const byVmid = new Map(guests.map((g) => [g.vmid, g]));

    const services = await db.query(
      `SELECT id, vmid, power, state FROM services WHERE cluster_id=$1 AND state IN ('active','suspended')`, [c.id]
    );
    for (const s of services) {
      const actual = byVmid.get(s.vmid);
      if (!actual) {
        // ВМ пропала из PVE (удалили руками) — фиксируем дрейф
        await db.query(`UPDATE services SET state='error', last_error='ВМ отсутствует в кластере (дрейф)', updated_at=CURRENT_TIMESTAMP WHERE id=$1`, [s.id]);
        continue;
      }
      // Синхронизируем реальное состояние питания в БД (для UI/биллинга)
      const realPower = actual.status === 'running' ? 'running' : 'stopped';
      if (realPower !== s.power && s.state === 'active') {
        await db.query('UPDATE services SET power=$2, updated_at=CURRENT_TIMESTAMP WHERE id=$1', [s.id, realPower]);
      }
    }
  }
}

/* ── Health-check кластеров (карта, п.64) ── */
async function healthCheck() {
  const clusters = await db.query('SELECT id FROM clusters');
  for (const c of clusters) {
    try {
      const version = await pve.version(c.id);
      const nodes = await pve.listNodes(c.id);
      await db.query(`UPDATE clusters SET status='online', last_seen=CURRENT_TIMESTAMP, pve_version=$2 WHERE id=$1`, [c.id, version]);
      pve.invalidateCluster(c.id);
      for (const n of nodes) {
        await db.query(
          `INSERT INTO nodes (cluster_id, name, status, maxcpu, maxmem, cpu, mem, updated_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,CURRENT_TIMESTAMP)
           ON CONFLICT (cluster_id, name) DO UPDATE SET
             status=$3, maxcpu=$4, maxmem=$5, cpu=$6, mem=$7, updated_at=CURRENT_TIMESTAMP`,
          [c.id, n.node, n.status || 'unknown', n.maxcpu || 0, n.maxmem || 0, n.cpu || 0, n.mem || 0]
        ).catch(async () => {
          // SQLite fallback без ON CONFLICT UPSERT формы
          const ex = await db.one('SELECT id FROM nodes WHERE cluster_id=$1 AND name=$2', [c.id, n.node]);
          if (ex) await db.query('UPDATE nodes SET status=$3, maxcpu=$4, maxmem=$5, cpu=$6, mem=$7, updated_at=CURRENT_TIMESTAMP WHERE id=$8',
            [c.id, n.node, n.status || 'unknown', n.maxcpu || 0, n.maxmem || 0, n.cpu || 0, n.mem || 0, ex.id]);
          else await db.query('INSERT INTO nodes (cluster_id,name,status,maxcpu,maxmem,cpu,mem) VALUES ($1,$2,$3,$4,$5,$6,$7)',
            [c.id, n.node, n.status || 'unknown', n.maxcpu || 0, n.maxmem || 0, n.cpu || 0, n.mem || 0]);
        });
      }
    } catch {
      await db.query(`UPDATE clusters SET status='offline', last_seen=CURRENT_TIMESTAMP WHERE id=$1`, [c.id]);
    }
  }
}

/* ── Доставка outbox → вебхуки ── */
async function deliverOutbox() {
  const events = await db.query(`SELECT * FROM outbox WHERE delivered = $1 ORDER BY id LIMIT 20`, [false]);
  if (!events.length) return;
  const hooks = await db.query(`SELECT * FROM webhooks WHERE enabled = $1`, [true]);
  for (const ev of events) {
    for (const hook of hooks) {
      if (hook.topics !== '*' && !hook.topics.split(',').includes(ev.topic)) continue;
      await postWebhook(hook, ev).catch(() => {});
    }
    await db.query('UPDATE outbox SET delivered = $1 WHERE id = $2', [true, ev.id]);
  }
}

function postWebhook(hook, ev) {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify({ topic: ev.topic, payload: safeJson(ev.payload), at: ev.created_at });
    const sig = crypto.createHmac('sha256', hook.secret).update(body).digest('hex');
    const u = new URL(hook.url);
    const mod = u.protocol === 'https:' ? require('https') : require('http');
    const req = mod.request(u, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-ProxFly-Signature': sig, 'Content-Length': Buffer.byteLength(body) },
      timeout: 10000,
    }, (res) => { res.resume(); res.statusCode < 400 ? resolve() : reject(new Error('hook ' + res.statusCode)); });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('hook timeout')));
    req.end(body);
  });
}

/* ── Запуск воркера ── */
async function startWorker() {
  running = true;
  console.log(`[worker ${WORKER_ID}] запущен`);
  loop(processLoop, POLL_INTERVAL);
  loop(deliverOutbox, 3000);
  loop(reconcile, 30000);
  loop(healthCheck, 20000);
  healthCheck().catch(() => {});
}

async function processLoop() {
  // выгребаем задачи, пока есть
  let worked = true;
  while (running && worked) worked = await processOne().catch(() => false);
}

function loop(fn, interval) {
  const tick = async () => {
    if (!running) return;
    try { await fn(); } catch (e) { console.error('[loop]', e.message); }
    if (running) setTimeout(tick, interval);
  };
  setTimeout(tick, interval);
}

function stopWorker() { running = false; }

module.exports = { startWorker, stopWorker, processOne, reconcile, healthCheck, deliverOutbox, pollUpid, WORKER_ID };
