#!/usr/bin/env node
/**
 * ProxFly Control Plane — CLI для бутстрапа и администрирования.
 *
 *   node server/cli.js create-admin <username> <password>
 *   node server/cli.js add-cluster <name> <host> <port> <tokenId> <tokenSecret> [region]
 *   node server/cli.js add-tariff <name> <kind> <vcpu> <memMb> <diskGb> <storageType>
 *   node server/cli.js add-template <clusterName> <name> <displayName> <kind> <sourceVmid>
 *   node server/cli.js add-ippool <clusterName> <name> <cidr> <gateway> <kind>
 *   node server/cli.js add-ip <poolName> <address> [address...]
 *   node server/cli.js list
 */
'use strict';

const db = require('./db');
const cx = require('./lib/crypto');

async function main() {
  await db.migrate();
  const [cmd, ...a] = process.argv.slice(2);

  switch (cmd) {
    case 'create-admin': {
      const [username, password] = a;
      if (!username || !password) return usage();
      const existing = await db.one('SELECT id FROM users WHERE username=$1', [username]);
      const { hash, salt } = cx.hashPassword(password);
      if (existing) {
        await db.query('UPDATE users SET pass_hash=$1, pass_salt=$2, role=$3 WHERE id=$4', [hash, salt, 'admin', existing.id]);
        console.log('Админ обновлён:', username);
      } else {
        await db.query('INSERT INTO users (username,pass_hash,pass_salt,role) VALUES ($1,$2,$3,$4)', [username, hash, salt, 'admin']);
        console.log('Админ создан:', username);
      }
      break;
    }
    case 'add-cluster': {
      const [name, host, port, tokenId, tokenSecret, region] = a;
      if (!name || !host || !tokenId || !tokenSecret) return usage();
      const enc = cx.encryptSecret(tokenSecret);
      await db.query(
        `INSERT INTO clusters (name,region,api_host,api_port,token_id,token_secret_enc) VALUES ($1,$2,$3,$4,$5,$6)`,
        [name, region || 'default', host, parseInt(port || '8006', 10), tokenId, enc]
      );
      console.log('Кластер добавлен:', name, '→', host + ':' + (port || 8006));
      break;
    }
    case 'add-tariff': {
      const [name, kind, vcpu, memMb, diskGb, storageType] = a;
      await db.query(
        `INSERT INTO tariffs (name,kind,vcpu,mem_mb,disk_gb,storage_type) VALUES ($1,$2,$3,$4,$5,$6)`,
        [name, kind || 'qemu', +vcpu, +memMb, +diskGb, storageType || 'local-lvm']
      );
      console.log('Тариф добавлен:', name);
      break;
    }
    case 'add-template': {
      const [clusterName, name, displayName, kind, sourceVmid] = a;
      const c = await db.one('SELECT id FROM clusters WHERE name=$1', [clusterName]);
      if (!c) throw new Error('Кластер не найден: ' + clusterName);
      await db.query(
        `INSERT INTO os_templates (cluster_id,name,display_name,kind,source_vmid) VALUES ($1,$2,$3,$4,$5)`,
        [c.id, name, displayName, kind || 'qemu', +sourceVmid]
      );
      console.log('Шаблон добавлен:', displayName);
      break;
    }
    case 'add-ippool': {
      const [clusterName, name, cidr, gateway, kind] = a;
      const c = await db.one('SELECT id FROM clusters WHERE name=$1', [clusterName]);
      if (!c) throw new Error('Кластер не найден: ' + clusterName);
      await db.query(
        `INSERT INTO ip_pools (cluster_id,name,cidr,gateway,kind) VALUES ($1,$2,$3,$4,$5)`,
        [c.id, name, cidr, gateway, kind || 'public']
      );
      console.log('IP-пул добавлен:', name, cidr);
      break;
    }
    case 'add-ip': {
      const [poolName, ...addrs] = a;
      const p = await db.one('SELECT id FROM ip_pools WHERE name=$1', [poolName]);
      if (!p) throw new Error('Пул не найден: ' + poolName);
      for (const addr of addrs) {
        await db.query(`INSERT INTO ip_addresses (pool_id,address,status) VALUES ($1,$2,'free')`, [p.id, addr]);
      }
      console.log(`Добавлено адресов: ${addrs.length} в пул ${poolName}`);
      break;
    }
    case 'list': {
      const clusters = await db.query('SELECT id,name,api_host,api_port,status FROM clusters', []);
      const tariffs = await db.query('SELECT name,kind,vcpu,mem_mb,disk_gb FROM tariffs', []);
      const tmpls = await db.query('SELECT display_name,kind,source_vmid FROM os_templates', []);
      const users = await db.query('SELECT username,role FROM users', []);
      console.log('Кластеры:', JSON.stringify(clusters, null, 2));
      console.log('Тарифы:', JSON.stringify(tariffs, null, 2));
      console.log('Шаблоны:', JSON.stringify(tmpls, null, 2));
      console.log('Пользователи:', JSON.stringify(users, null, 2));
      break;
    }
    default:
      usage();
  }
  process.exit(0);
}

function usage() {
  console.log(require('fs').readFileSync(__filename, 'utf8').split('\n').slice(2, 14).join('\n').replace(/\*|\//g, ''));
  process.exit(1);
}

main().catch((e) => { console.error('Ошибка:', e.message); process.exit(1); });
