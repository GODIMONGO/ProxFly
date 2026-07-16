/**
 * ProxFly Control Plane — точка входа API-gateway.
 * Запускает миграции, HTTP API и WSS-прокси noVNC-консоли.
 * Воркер запускается отдельным процессом (worker.js) либо в этом же
 * процессе при PROXFLY_RUN_WORKER=1 (удобно для dev/демо).
 */
'use strict';

const fs = require('fs');
const path = require('path');
const tls = require('tls');
const db = require('./db');
const { createServer, consoleTokens } = require('./api');
const pve = require('./pve/adapter');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

/** Статика (опционально): отдаём консоль noVNC и будущий UI. */
function staticHandler(req, res) {
  let urlPath = decodeURIComponent(req.url.split('?')[0]);
  if (urlPath === '/') urlPath = '/index.html';
  const filePath = path.normalize(path.join(PUBLIC_DIR, urlPath));
  if (!filePath.startsWith(PUBLIC_DIR)) { res.writeHead(403); return res.end(); }
  fs.readFile(filePath, (err, data) => {
    if (err) { res.writeHead(404, { 'Content-Type': 'application/json' }); return res.end('{"error":"not found"}'); }
    const ext = path.extname(filePath).toLowerCase();
    const mime = { '.html': 'text/html; charset=utf-8', '.js': 'application/javascript', '.css': 'text/css' }[ext] || 'application/octet-stream';
    res.writeHead(200, { 'Content-Type': mime });
    res.end(data);
  });
}

async function main() {
  await db.migrate();
  console.log('[api] миграции применены (' + (db.USE_PG ? 'PostgreSQL' : 'SQLite') + ')');

  const { server } = createServer(staticHandler);

  /* ── WSS-прокси noVNC (карта, блок F): браузер ↔ панель ↔ нода PVE ── */
  server.on('upgrade', async (req, socket, head) => {
    const m = (req.url || '').match(/^\/ws\/console\/([a-f0-9]{48})$/);
    const entry = m && consoleTokens.get(m[1]);
    if (!entry || entry.expires < Date.now()) {
      socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
      return socket.destroy();
    }
    consoleTokens.delete(m[1]); // одноразовость (карта, п.37)
    let cfg;
    try { cfg = await pve.clusterConn(entry.clusterId); }
    catch { socket.write('HTTP/1.1 502 Bad Gateway\r\n\r\n'); return socket.destroy(); }

    const upstream = tls.connect({ host: cfg.host, port: cfg.port, rejectUnauthorized: false }, () => {
      const wsPath = `/api2/json/nodes/${entry.node}/${entry.type}/${entry.vmid}/vncwebsocket` +
        `?port=${entry.port}&vncticket=${encodeURIComponent(entry.ticket)}`;
      const lines = [
        `GET ${wsPath} HTTP/1.1`,
        `Host: ${cfg.host}:${cfg.port}`,
        'Upgrade: websocket', 'Connection: Upgrade',
        `Sec-WebSocket-Key: ${req.headers['sec-websocket-key']}`,
        'Sec-WebSocket-Version: 13',
        `Authorization: PVEAPIToken=${cfg.tokenId}=${cfg.tokenSecret}`,
      ];
      if (req.headers['sec-websocket-protocol']) lines.push(`Sec-WebSocket-Protocol: ${req.headers['sec-websocket-protocol']}`);
      upstream.write(lines.join('\r\n') + '\r\n\r\n');
      if (head && head.length) upstream.write(head);
      socket.pipe(upstream);
      upstream.pipe(socket);
    });
    const kill = () => { socket.destroy(); upstream.destroy(); };
    upstream.on('error', kill); socket.on('error', kill);
    upstream.on('end', kill); socket.on('end', kill);
    socket.setNoDelay(true);
  });

  // чистка протухших токенов консоли
  setInterval(() => {
    const now = Date.now();
    for (const [t, e] of consoleTokens) if (e.expires < now) consoleTokens.delete(t);
  }, 30000).unref();

  const PORT = parseInt(process.env.API_PORT || '8080', 10);
  const BIND = process.env.BIND || '0.0.0.0';
  server.listen(PORT, BIND, () => console.log(`[api] ProxFly Control Plane на http://${BIND}:${PORT}`));

  // Встроенный воркер для dev/демо
  if (process.env.PROXFLY_RUN_WORKER === '1') {
    require('./jobs/engine').startWorker();
  }
}

main().catch((e) => { console.error('[api] фатальная ошибка:', e); process.exit(1); });
