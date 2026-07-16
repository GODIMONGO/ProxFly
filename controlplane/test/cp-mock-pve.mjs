// Мок Proxmox VE под control plane: version, nodes, resources, clone,
// config, resize, status, power, tasks, vncproxy. HTTPS self-signed.
import https from 'https';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const dir = path.dirname(fileURLToPath(import.meta.url));
const GB = 1024 ** 3;

const nodes = [
  { node: 'pve1', status: 'online', cpu: 0.20, maxcpu: 16, mem: 20 * GB, maxmem: 64 * GB, disk: 100 * GB, maxdisk: 480 * GB, uptime: 8640000 },
  { node: 'pve2', status: 'online', cpu: 0.35, maxcpu: 8, mem: 12 * GB, maxmem: 32 * GB, disk: 200 * GB, maxdisk: 960 * GB, uptime: 3600000 },
];
// шаблон 9000 (KVM). Клиентские ВМ создаются клоном.
const vms = new Map([
  [9000, { vmid: 9000, name: 'ubuntu-2404-tmpl', node: 'pve1', type: 'qemu', status: 'stopped', template: 1, cpu: 0, maxcpu: 1, mem: 0, maxmem: 1 * GB, maxdisk: 10 * GB, uptime: 0 }],
]);
let upidCounter = 0;
const upid = (node, t, id) => `UPID:${node}:0000${(++upidCounter).toString(16).padStart(4, '0').toUpperCase()}:000B:68000000:${t}:${id}:panel@pve!cp:`;

function readBody(req) {
  return new Promise((res) => { let d = ''; req.on('data', (c) => (d += c)); req.on('end', () => res(new URLSearchParams(d))); });
}

const server = https.createServer({
  key: fs.readFileSync(path.join(dir, 'mock-key.pem')),
  cert: fs.readFileSync(path.join(dir, 'mock-cert.pem')),
}, async (req, res) => {
  const u = new URL(req.url, 'https://x');
  const p = u.pathname.replace('/api2/json', '');
  const parts = p.split('/').filter(Boolean);
  const body = req.method === 'POST' || req.method === 'PUT' ? await readBody(req) : new URLSearchParams();
  let data;

  if (p === '/version') data = { version: '9.2.1', release: '9.2' };
  else if (p === '/nodes') data = nodes;
  else if (p === '/cluster/resources') {
    data = u.searchParams.get('type') === 'vm'
      ? [...vms.values()].map((v) => ({ ...v })) : [];
  }
  // clone: /nodes/{node}/{type}/{vmid}/clone
  else if (parts[0] === 'nodes' && parts[4] === 'clone' && req.method === 'POST') {
    const src = vms.get(Number(parts[3]));
    const newid = Number(body.get('newid'));
    vms.set(newid, {
      vmid: newid, name: body.get('hostname') || body.get('name') || `vm-${newid}`,
      node: parts[1], type: parts[2], status: 'stopped', template: 0,
      cpu: 0, maxcpu: 1, mem: 0, maxmem: (src?.maxmem || GB), maxdisk: (src?.maxdisk || 10 * GB), uptime: 0,
    });
    data = upid(parts[1], 'qmclone', newid);
  }
  // статус таска: /nodes/{node}/tasks/{upid}/status
  else if (parts[0] === 'nodes' && parts[2] === 'tasks' && parts[4] === 'status') {
    data = { status: 'stopped', exitstatus: 'OK', upid: parts[3] };
  }
  // config POST/GET, resize PUT, status, power, vncproxy
  else if (parts[0] === 'nodes' && parts.length >= 5) {
    const vmid = Number(parts[3]);
    const vm = vms.get(vmid);
    const rest = parts.slice(4);
    if (rest[0] === 'config') data = req.method === 'GET' ? { cores: vm?.maxcpu, memory: 1024 } : null;
    else if (rest[0] === 'resize') data = null;
    else if (rest[0] === 'status' && rest[1] === 'current') data = { status: vm?.status || 'stopped', vmid };
    else if (rest[0] === 'status' && req.method === 'POST') {
      const action = rest[1];
      if (vm) {
        if (action === 'start') { vm.status = 'running'; vm.uptime = 5; }
        if (action === 'stop' || action === 'shutdown') { vm.status = 'stopped'; vm.uptime = 0; }
      }
      data = upid(parts[1], 'qm' + action, vmid);
    }
    else if (rest[0] === 'vncproxy') data = { port: '5901', ticket: 'PVEVNC:MOCK', password: 'genpass' };
    else if (parts[2] === 'tasks' && rest[2] === 'status') data = { status: 'stopped', exitstatus: 'OK', upid: parts[3] };
  }
  // DELETE vm
  else if (parts[0] === 'nodes' && parts.length === 4 && req.method === 'DELETE') {
    vms.delete(Number(parts[3]));
    data = upid(parts[1], 'qmdestroy', parts[3]);
  }

  res.writeHead(data === undefined ? 404 : 200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ data: data === undefined ? null : data }));
});

server.listen(18006, '127.0.0.1', () => console.log('cp-mock PVE on :18006'));
