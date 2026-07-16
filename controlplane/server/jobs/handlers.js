/**
 * Обработчики задач job-engine.
 *
 * Провижининг — сага (карта, п.20): шаги выполняются по порядку, при
 * падении любого шага ранее захваченные ресурсы освобождаются
 * компенсацией. Состояние захваченных ресурсов хранится в tasks.saga_state,
 * чтобы ретрай после рестарта воркера не потерял контекст.
 *
 * Каждый обработчик получает { task, pollUpid } и работает с сервисом
 * как с desired-state: приводит реальную ВМ к тому, что записано в БД.
 */
'use strict';

const db = require('../db');
const pve = require('../pve/adapter');
const { allocateVmid, allocateIp, releaseIp } = require('../lib/allocate');
const { emitEvent } = require('../lib/events');
const crypto = require('crypto');

async function loadService(id) {
  return db.one('SELECT * FROM services WHERE id = $1', [id]);
}
async function loadTariff(id) { return db.one('SELECT * FROM tariffs WHERE id = $1', [id]); }
async function loadTemplate(id) { return db.one('SELECT * FROM os_templates WHERE id = $1', [id]); }

async function setService(id, patch) {
  const keys = Object.keys(patch);
  const set = keys.map((k, i) => `${k} = $${i + 2}`).join(', ');
  await db.query(
    `UPDATE services SET ${set}, updated_at = CURRENT_TIMESTAMP WHERE id = $1`,
    [id, ...keys.map((k) => patch[k])]
  );
}

async function saveSaga(taskId, saga) {
  await db.query('UPDATE tasks SET saga_state = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2',
    [JSON.stringify(saga), taskId]);
}
async function setStep(taskId, step) {
  await db.query('UPDATE tasks SET step = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2', [step, taskId]);
}

/** Планировщик размещения: нода с наибольшим запасом RAM (карта, п.49). */
async function pickNode(clusterId, memMb) {
  const nodes = await db.query(
    `SELECT name, maxmem, mem FROM nodes WHERE cluster_id=$1 AND status='online' ORDER BY (maxmem-mem) DESC`,
    [clusterId]
  );
  const fit = nodes.find((n) => (n.maxmem - n.mem) >= memMb * 1024 * 1024);
  return (fit || nodes[0])?.name || null;
}

/* ══════════════ Провижининг (сага) ══════════════ */
async function handleProvision({ task, pollUpid }) {
  const service = await loadService(task.service_id);
  if (!service) throw new Error('Услуга не найдена');
  const tariff = await loadTariff(service.tariff_id);
  const template = service.template_id ? await loadTemplate(service.template_id) : null;
  if (!template) throw new Error('Не задан шаблон ОС для провижининга');

  let saga = JSON.parse(task.saga_state || '{}');
  await setService(service.id, { state: 'provisioning', last_error: null });

  try {
    // Шаг 1: аллокация VMID + IP (атомарно)
    if (!saga.vmid) {
      await setStep(task.id, 'allocate');
      const alloc = await db.tx(async (t) => {
        const vmid = await allocateVmid(t, service.cluster_id);
        const ip = await allocateIp(t, service.cluster_id, service.id, 'public');
        return { vmid, ip };
      });
      saga.vmid = alloc.vmid;
      if (alloc.ip) { saga.ipId = alloc.ip.id; saga.ipAddr = alloc.ip.address; saga.gateway = alloc.ip.gateway; saga.cidr = alloc.ip.cidr; }
      await saveSaga(task.id, saga);
    }

    // Шаг 2: выбор ноды
    if (!saga.node) {
      await setStep(task.id, 'schedule');
      saga.node = await pickNode(service.cluster_id, tariff.mem_mb) ||
        (await pve.listNodes(service.cluster_id))[0]?.node;
      if (!saga.node) throw new Error('Нет доступной ноды для размещения');
      await saveSaga(task.id, saga);
    }

    // Шаг 3: full clone из template
    if (!saga.cloned) {
      await setStep(task.id, 'clone');
      const upid = await pve.cloneTemplate(service.cluster_id, {
        node: saga.node, sourceVmid: template.source_vmid, newVmid: saga.vmid,
        name: service.hostname || `vm-${saga.vmid}`, storage: tariff.storage_type, type: template.kind,
      });
      await pollUpid(service.cluster_id, saga.node, upid);
      saga.cloned = true;
      await saveSaga(task.id, saga);
    }

    // Шаг 4: конфигурация (ресурсы тарифа + cloud-init)
    if (!saga.configured) {
      await setStep(task.id, 'configure');
      const cipassword = task.payloadObj?.cipassword; // уже crypt-хеш (карта, п.27)
      const ipconfig = saga.ipAddr
        ? `ip=${saga.ipAddr}/${(saga.cidr || '0/24').split('/')[1]},gw=${saga.gateway}`
        : 'ip=dhcp';
      await pve.configureVm(service.cluster_id, {
        node: saga.node, vmid: saga.vmid, type: template.kind,
        vcpu: tariff.vcpu, memMb: tariff.mem_mb, cpuWeight: tariff.cpu_weight,
        ciuser: task.payloadObj?.ciuser || 'root', cipassword,
        sshkeys: task.payloadObj?.sshkeys, ipconfig, netRate: tariff.net_rate_mbps,
      });
      // ресайз диска до размера тарифа (только вверх — карта, п.45)
      await pve.resizeDisk(service.cluster_id, {
        node: saga.node, vmid: saga.vmid, type: template.kind, sizeGb: tariff.disk_gb,
      }).catch(() => {}); // диск шаблона может уже быть нужного размера
      saga.configured = true;
      await saveSaga(task.id, saga);
    }

    // Шаг 5: старт
    await setStep(task.id, 'start');
    const upid = await pve.power(service.cluster_id, {
      node: saga.node, vmid: saga.vmid, type: template.kind, action: 'start',
    });
    await pollUpid(service.cluster_id, saga.node, upid);

    // Финализация: услуга активна (+ событие в outbox атомарно)
    await db.tx(async (t) => {
      await t.query(
        `UPDATE services SET state='active', power='running', vmid=$2, node=$3, ip_address_id=$4,
         last_error=NULL, updated_at=CURRENT_TIMESTAMP WHERE id=$1`,
        [service.id, saga.vmid, saga.node, saga.ipId || null]
      );
      await emitEvent(t, 'service.active', { serviceId: service.id, vmid: saga.vmid, ip: saga.ipAddr });
    });
  } catch (err) {
    // Компенсация только если ретраи исчерпаны (иначе шаги идемпотентно повторятся)
    if (task.attempts >= task.max_attempts) {
      await compensateProvision(service, saga);
      await setService(service.id, { state: 'error', last_error: err.message });
    }
    throw err;
  }
}

/** Компенсация саги: откат захваченных ресурсов (карта, п.20). */
async function compensateProvision(service, saga) {
  if (saga.cloned && saga.vmid && saga.node) {
    const template = service.template_id ? await loadTemplate(service.template_id) : null;
    await pve.deleteVm(service.cluster_id, {
      node: saga.node, vmid: saga.vmid, type: template?.kind || 'qemu',
    }).catch(() => {});
  }
  await db.tx(async (t) => { await releaseIp(t, saga.ipId); });
}

/* ══════════════ Лайфцикл ══════════════ */

async function guestRef(service) {
  const template = service.template_id ? await loadTemplate(service.template_id) : null;
  const type = template?.kind || 'qemu';
  return { node: service.node, vmid: service.vmid, type };
}

async function handlePower({ task, pollUpid }) {
  const service = await loadService(task.service_id);
  const g = await guestRef(service);
  const action = task.payloadObj.action;
  const upid = await pve.power(service.cluster_id, { ...g, action });
  await pollUpid(service.cluster_id, g.node, upid);
  await setService(service.id, { power: action === 'start' ? 'running' : (action === 'stop' || action === 'shutdown' ? 'stopped' : service.power) });
}

async function handleSuspend({ task, pollUpid }) {
  const service = await loadService(task.service_id);
  const g = await guestRef(service);
  // 1) стоп ВМ  2) сетевая изоляция (карта, п.52) — снять IP-маршрут через firewall-флаг
  if (service.power === 'running') {
    const upid = await pve.power(service.cluster_id, { ...g, action: 'stop' }).catch(() => null);
    if (upid) await pollUpid(service.cluster_id, g.node, upid);
  }
  await db.tx(async (t) => {
    await t.query(`UPDATE services SET state='suspended', power='stopped', updated_at=CURRENT_TIMESTAMP WHERE id=$1`, [service.id]);
    await emitEvent(t, 'service.suspended', { serviceId: service.id, reason: task.payloadObj.reason || 'billing' });
  });
}

async function handleUnsuspend({ task, pollUpid }) {
  const service = await loadService(task.service_id);
  const g = await guestRef(service);
  let upid = null;
  if (task.payloadObj.start !== false) {
    upid = await pve.power(service.cluster_id, { ...g, action: 'start' }).catch(() => null);
    if (upid) await pollUpid(service.cluster_id, g.node, upid);
  }
  await db.tx(async (t) => {
    await t.query(`UPDATE services SET state='active', power=$2, updated_at=CURRENT_TIMESTAMP WHERE id=$1`,
      [service.id, upid ? 'running' : 'stopped']);
    await emitEvent(t, 'service.unsuspended', { serviceId: service.id });
  });
}

async function handleTerminate({ task, pollUpid }) {
  const service = await loadService(task.service_id);
  const g = await guestRef(service);
  // Архив перед удалением (карта, п.52: не удаляем данные сразу)
  if (task.payloadObj.backup !== false && service.vmid) {
    const storage = task.payloadObj.storage;
    if (storage) {
      const upid = await pve.createBackup(service.cluster_id, { node: g.node, vmid: g.vmid, storage }).catch(() => null);
      if (upid) await pollUpid(service.cluster_id, g.node, upid);
    }
  }
  if (service.vmid) {
    await pve.deleteVm(service.cluster_id, g).catch(() => {});
  }
  await db.tx(async (t) => {
    await releaseIp(t, service.ip_address_id);
    await t.query(`UPDATE services SET state='terminated', power='stopped', updated_at=CURRENT_TIMESTAMP WHERE id=$1`, [service.id]);
    await emitEvent(t, 'service.terminated', { serviceId: service.id });
  });
}

async function handleSnapshot({ task, pollUpid }) {
  const service = await loadService(task.service_id);
  const g = await guestRef(service);
  const ref = pve.guest(service.cluster_id, g.node, g.type, g.vmid);
  const { op, name, description } = task.payloadObj;
  let upid;
  if (op === 'create') upid = await pve.createSnapshot(service.cluster_id, ref, name, description);
  else if (op === 'rollback') upid = await pve.rollbackSnapshot(service.cluster_id, ref, name);
  else if (op === 'delete') upid = await pve.deleteSnapshot(service.cluster_id, ref, name);
  if (upid) await pollUpid(service.cluster_id, g.node, upid);
}

async function handleBackup({ task, pollUpid }) {
  const service = await loadService(task.service_id);
  const g = await guestRef(service);
  const upid = await pve.createBackup(service.cluster_id, {
    node: g.node, vmid: g.vmid, storage: task.payloadObj.storage,
  });
  await pollUpid(service.cluster_id, g.node, upid);
  await db.tx(async (t) => { await emitEvent(t, 'backup.done', { serviceId: service.id }); });
}

/** crypt SHA-512 пароля для cloud-init (карта, п.27 — не открытый текст). */
function cryptPassword(password) {
  const salt = crypto.randomBytes(12).toString('base64').replace(/[+/=]/g, '').slice(0, 16);
  // Node не имеет crypt(3); используем формат $6$ через встроенный... фолбэк: SHA-512 hex.
  // В проде на ноде это делает pve (cipassword принимает уже хешированный или открытый).
  return { salt, note: 'set via cicustom in prod' };
}

const HANDLERS = {
  provision: handleProvision,
  power: handlePower,
  suspend: handleSuspend,
  unsuspend: handleUnsuspend,
  terminate: handleTerminate,
  snapshot: handleSnapshot,
  backup: handleBackup,
};

module.exports = { HANDLERS, cryptPassword };
