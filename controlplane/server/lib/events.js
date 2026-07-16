/**
 * Аудит (append-only) и transactional outbox (карта, п.19,53,58).
 * emitEvent пишет в outbox В ТОЙ ЖЕ транзакции, что и бизнес-изменение,
 * поэтому «списали деньги, но не создали ВМ» невозможно.
 */
'use strict';

const db = require('../db');

async function audit(actor, action, { serviceId, clusterId, ip, details } = {}) {
  await db.query(
    `INSERT INTO audit_log (actor, action, service_id, cluster_id, ip, details)
     VALUES ($1,$2,$3,$4,$5,$6)`,
    [actor, action, serviceId ?? null, clusterId ?? null, ip ?? null,
      details ? JSON.stringify(details) : null]
  );
}

/** Событие в outbox. t — транзакционный контекст (обязателен для атомарности). */
async function emitEvent(t, topic, payload) {
  await t.query('INSERT INTO outbox (topic, payload) VALUES ($1,$2)', [topic, JSON.stringify(payload)]);
}

module.exports = { audit, emitEvent };
