/**
 * ProxFly Control Plane — воркер job-engine (отдельный процесс).
 * Stateless: всё состояние в БД. Можно запускать N воркеров (карта, п.65).
 */
'use strict';

const db = require('./db');
const { startWorker, stopWorker } = require('./jobs/engine');

async function main() {
  await db.migrate();
  startWorker();
}

process.on('SIGTERM', () => { stopWorker(); process.exit(0); });
process.on('SIGINT', () => { stopWorker(); process.exit(0); });

main().catch((e) => { console.error('[worker] фатальная ошибка:', e); process.exit(1); });
