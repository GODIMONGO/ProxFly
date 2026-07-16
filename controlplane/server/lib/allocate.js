/**
 * Централизованная аллокация ресурсов (карта, п.20,21,26,30).
 * VMID и IP выдаются атомарно в транзакции — два параллельных заказа
 * не схватят один и тот же ресурс.
 */
'use strict';

/** Следующий свободный VMID кластера из собственного счётчика (не из PVE). */
async function allocateVmid(t, clusterId) {
  await t.query(
    `INSERT INTO vmid_sequences (cluster_id, last_vmid) VALUES ($1, 100)
     ON CONFLICT (cluster_id) DO NOTHING`, [clusterId]
  ).catch(async () => {
    // SQLite не всегда поддерживает ON CONFLICT DO NOTHING в этой форме — фолбэк
    const exists = await t.one('SELECT cluster_id FROM vmid_sequences WHERE cluster_id=$1', [clusterId]);
    if (!exists) await t.query('INSERT INTO vmid_sequences (cluster_id, last_vmid) VALUES ($1, 100)', [clusterId]);
  });
  await t.query('UPDATE vmid_sequences SET last_vmid = last_vmid + 1 WHERE cluster_id = $1', [clusterId]);
  const row = await t.one('SELECT last_vmid FROM vmid_sequences WHERE cluster_id = $1', [clusterId]);
  return row.last_vmid;
}

/** Зарезервировать свободный IP из пулов кластера под услугу. */
async function allocateIp(t, clusterId, serviceId, kind = 'public') {
  const ip = await t.one(
    `SELECT a.id, a.address, p.gateway, p.cidr FROM ip_addresses a
     JOIN ip_pools p ON p.id = a.pool_id
     WHERE p.cluster_id = $1 AND p.kind = $2 AND a.status = 'free'
     ORDER BY a.id LIMIT 1`, [clusterId, kind]
  );
  if (!ip) return null; // нет свободных — сага решит, критично это или нет
  await t.query(
    `UPDATE ip_addresses SET status='assigned', service_id=$1, updated_at=CURRENT_TIMESTAMP WHERE id=$2`,
    [serviceId, ip.id]
  );
  return ip;
}

/** Освободить IP (компенсация саги / терминация услуги). */
async function releaseIp(t, ipAddressId) {
  if (!ipAddressId) return;
  await t.query(
    `UPDATE ip_addresses SET status='free', service_id=NULL, updated_at=CURRENT_TIMESTAMP WHERE id=$1`,
    [ipAddressId]
  );
}

module.exports = { allocateVmid, allocateIp, releaseIp };
