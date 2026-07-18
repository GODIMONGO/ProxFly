/**
 * Управление сетью ВМ через iptables.
 * Два режима на машину:
 *   - 'ports' — общий публичный IP, машине пробрасывается SSH-порт + диапазон портов;
 *   - 'ip'    — выделенный публичный IP (1:1 NAT), все порты уходят на машину.
 *
 * Все правила живут в кастомных цепочках PROXFLY / PROXFLY_SNAT и
 * ПОЛНОСТЬЮ перегенерируются из БД (идемпотентно). apply() вызывается
 * при создании ВМ и при старте панели (переживает перезагрузку).
 */
'use strict';

const { execFile } = require('child_process');
const store = require('./store');

const WAN_IFACE = process.env.PROXFLY_WAN_IFACE || 'ens1';
const NAT_SUBNET = '10.10.10.0/24';

function sh(script) {
  return new Promise((resolve, reject) => {
    execFile('bash', ['-c', script], { timeout: 20000 }, (err, stdout, stderr) => {
      if (err) reject(new Error(stderr || err.message));
      else resolve(stdout);
    });
  });
}

const isNatIp = (s) => /^10\.10\.10\.\d{1,3}$/.test(s || '');
const isIp = (s) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s || '');
const isPort = (n) => Number.isInteger(n) && n > 0 && n < 65536;

function buildScript() {
  const nets = store.listVmNet();
  const L = [
    'set +e',
    'iptables -t nat -N PROXFLY 2>/dev/null',
    'iptables -t nat -F PROXFLY',
    'iptables -t nat -C PREROUTING -j PROXFLY 2>/dev/null || iptables -t nat -A PREROUTING -j PROXFLY',
    'iptables -t nat -N PROXFLY_SNAT 2>/dev/null',
    'iptables -t nat -F PROXFLY_SNAT',
    'iptables -t nat -C POSTROUTING -j PROXFLY_SNAT 2>/dev/null || iptables -t nat -I POSTROUTING 1 -j PROXFLY_SNAT',
    `iptables -C FORWARD -d ${NAT_SUBNET} -j ACCEPT 2>/dev/null || iptables -A FORWARD -d ${NAT_SUBNET} -j ACCEPT`,
    `iptables -C FORWARD -s ${NAT_SUBNET} -j ACCEPT 2>/dev/null || iptables -A FORWARD -s ${NAT_SUBNET} -j ACCEPT`,
    // Docker управляет FORWARD через nftables с policy drop — пропускаем нашу подсеть
    // через штатную точку расширения DOCKER-USER (идемпотентно).
    `if nft list chain ip filter DOCKER-USER >/dev/null 2>&1; then`,
    `  nft list chain ip filter DOCKER-USER | grep -q "daddr ${NAT_SUBNET} accept" || nft insert rule ip filter DOCKER-USER ip daddr ${NAT_SUBNET} accept`,
    `  nft list chain ip filter DOCKER-USER | grep -q "saddr ${NAT_SUBNET} accept" || nft insert rule ip filter DOCKER-USER ip saddr ${NAT_SUBNET} accept`,
    `fi`,
    // Форвардинг. net.ipv4.ip_forward=1 (== conf.all.forwarding) НЕ гарантирует
    // форвардинг на конкретном интерфейсе: dhcpcd/ifupdown при переподнятии WAN-моста
    // сбрасывают conf.<iface>.forwarding в 0, и тогда весь ВХОДЯЩИЙ трафик к ВМ
    // молча умирает после DNAT (в FORWARD он уже не попадает), а исходящий работает —
    // диагностируется крайне тяжело. Поэтому явно ставим и per-interface.
    'sysctl -qw net.ipv4.ip_forward=1',
    `sysctl -qw net.ipv4.conf.${WAN_IFACE}.forwarding=1 2>/dev/null`,
    'sysctl -qw net.ipv4.conf.vmbr2.forwarding=1 2>/dev/null',
    // Блокировка интернета гостям с превышенной квотой (over_action='block').
    // Цепочка PROXFLY_BLOCK стоит первой в FORWARD — DROP до Docker/ACCEPT-правил.
    'iptables -N PROXFLY_BLOCK 2>/dev/null',
    'iptables -F PROXFLY_BLOCK',
    'iptables -C FORWARD -j PROXFLY_BLOCK 2>/dev/null || iptables -I FORWARD 1 -j PROXFLY_BLOCK',
  ];
  for (const ip of store.listBlockedVmIps()) {
    if (!isNatIp(ip)) continue;
    L.push(`iptables -A PROXFLY_BLOCK -s ${ip} -j DROP`);
    L.push(`iptables -A PROXFLY_BLOCK -d ${ip} -j DROP`);
  }
  for (const n of nets) {
    if (!isNatIp(n.vm_ip)) continue;
    if (n.mode === 'ip' && isIp(n.public_ip)) {
      // выделенный IP: поднять на интерфейсе + 1:1 NAT в обе стороны
      L.push(`ip addr add ${n.public_ip}/32 dev ${WAN_IFACE} 2>/dev/null`);
      L.push(`iptables -t nat -A PROXFLY -d ${n.public_ip} -j DNAT --to-destination ${n.vm_ip}`);
      L.push(`iptables -t nat -A PROXFLY_SNAT -s ${n.vm_ip} -j SNAT --to-source ${n.public_ip}`);
    } else {
      // порты на общем IP
      if (isPort(n.ssh_port)) {
        L.push(`iptables -t nat -A PROXFLY -p tcp --dport ${n.ssh_port} -j DNAT --to-destination ${n.vm_ip}:22`);
      }
      // RDP (Windows): проброс выделенного порта → гость:3389
      if (isPort(n.rdp_port)) {
        L.push(`iptables -t nat -A PROXFLY -p tcp --dport ${n.rdp_port} -j DNAT --to-destination ${n.vm_ip}:3389`);
        L.push(`iptables -t nat -A PROXFLY -p udp --dport ${n.rdp_port} -j DNAT --to-destination ${n.vm_ip}:3389`);
      }
      if (isPort(n.port_base) && n.port_count > 0) {
        const end = n.port_base + n.port_count - 1;
        L.push(`iptables -t nat -A PROXFLY -p tcp --dport ${n.port_base}:${end} -j DNAT --to-destination ${n.vm_ip}`);
        L.push(`iptables -t nat -A PROXFLY -p udp --dport ${n.port_base}:${end} -j DNAT --to-destination ${n.vm_ip}`);
      }
    }
  }
  // Общий MASQUERADE для режима 'ports' — ПОСЛЕДНИМ правилом цепочки: машины с
  // выделенным IP уже вышли по своему -j SNAT выше, остальным нужен общий WAN-IP,
  // иначе исходящий трафик уходит с приватным src и интернета у гостя просто нет.
  L.push(`iptables -t nat -A PROXFLY_SNAT -s ${NAT_SUBNET} ! -d ${NAT_SUBNET} -o ${WAN_IFACE} -j MASQUERADE`);
  return L.join('\n');
}

async function apply() {
  return sh(buildScript());
}

/** Детерминированное распределение портов по VMID (без коллизий). */
function allocatePorts(vmid) {
  const seq = vmid >= 300 ? vmid - 300 : vmid % 200;
  // ssh 22000+seq, rdp 23000+seq (без пересечения с ssh и диапазоном 30000+)
  return { ssh_port: 22000 + seq, rdp_port: 23000 + seq, port_base: 30000 + seq * 10, port_count: 10 };
}

/** Публичный IP хоста: настройка → env → автоопределение с сетевой карты. */
let wanIpCache = null;
function wanIp() {
  const configured = store.getSetting('wan_ip', process.env.PROXFLY_WAN_IP || '');
  if (configured) return configured;
  if (wanIpCache) return wanIpCache;
  wanIpCache = detectWanIp();
  return wanIpCache;
}

/** Автоопределение публичного IPv4 с интерфейса WAN (синхронно, при старте кэшируется). */
function detectWanIp() {
  const { execFileSync } = require('child_process');
  const run = (cmd, args) => {
    try { return execFileSync(cmd, args, { timeout: 4000 }).toString(); } catch { return ''; }
  };
  // 1) адрес на WAN-интерфейсе
  const out = run('ip', ['-4', '-o', 'addr', 'show', WAN_IFACE]);
  const m = out.match(/inet\s+(\d+\.\d+\.\d+\.\d+)/);
  if (m && !m[1].startsWith('10.10.10.') && !m[1].startsWith('127.')) return m[1];
  // 2) адрес источника дефолтного маршрута
  const route = run('ip', ['route', 'get', '1.1.1.1']);
  const rm = route.match(/src\s+(\d+\.\d+\.\d+\.\d+)/);
  if (rm) return rm[1];
  return '';
}

module.exports = { apply, buildScript, allocatePorts, wanIp, WAN_IFACE };
