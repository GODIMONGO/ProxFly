/**
 * Минималистичный роутер поверх http (без зависимостей).
 * Паттерны вида '/api/services/:id/power' → именованные параметры.
 */
'use strict';

function createRouter() {
  const routes = [];

  function add(method, pattern, handler) {
    const names = [];
    const rx = new RegExp('^' + pattern.replace(/:[a-zA-Z]+/g, (m) => {
      names.push(m.slice(1));
      return '([^/]+)';
    }) + '$');
    routes.push({ method, rx, names, handler });
  }

  function match(method, urlPath) {
    for (const r of routes) {
      if (r.method !== method) continue;
      const m = urlPath.match(r.rx);
      if (m) {
        const params = {};
        r.names.forEach((n, i) => (params[n] = decodeURIComponent(m[i + 1])));
        return { handler: r.handler, params };
      }
    }
    return null;
  }

  const api = {
    get: (p, h) => add('GET', p, h),
    post: (p, h) => add('POST', p, h),
    put: (p, h) => add('PUT', p, h),
    del: (p, h) => add('DELETE', p, h),
    match,
  };
  return api;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => { size += c.length; if (size > 1e6) reject(new Error('body too large')); else chunks.push(c); });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString();
      if (!raw) return resolve({});
      try { resolve(JSON.parse(raw)); } catch { reject(httpError(400, 'invalid JSON')); }
    });
    req.on('error', reject);
  });
}

function httpError(code, message) {
  const e = new Error(message);
  e.statusCode = code;
  return e;
}

module.exports = { createRouter, readBody, httpError };
