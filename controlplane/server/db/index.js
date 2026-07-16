/**
 * Слой БД control plane с двумя драйверами:
 *   - PostgreSQL (прод) — если задан DATABASE_URL (пакет `pg`);
 *   - SQLite (dev/тесты) — встроенный node:sqlite, если DATABASE_URL пуст.
 *
 * Запросы пишутся на портируемом SQL с плейсхолдерами $1,$2 (стиль pg).
 * Для SQLite плейсхолдеры и типы схемы транслируются автоматически.
 * Времена для backoff вычисляются в JS (не через SQL interval) — ради переносимости.
 */
'use strict';

const fs = require('fs');
const path = require('path');

const USE_PG = !!process.env.DATABASE_URL;

/* ── Трансляция схемы PostgreSQL → SQLite ── */
function pgSchemaToSqlite(sql) {
  return sql
    .replace(/BIGSERIAL PRIMARY KEY/gi, 'INTEGER PRIMARY KEY AUTOINCREMENT')
    .replace(/\bBIGSERIAL\b/gi, 'INTEGER')
    .replace(/\bBIGINT\b/gi, 'INTEGER')
    .replace(/\bTIMESTAMPTZ\b/gi, 'TEXT')
    .replace(/\bDOUBLE PRECISION\b/gi, 'REAL')
    .replace(/\bBOOLEAN\b/gi, 'INTEGER')
    .replace(/DEFAULT\s+now\(\)/gi, 'DEFAULT CURRENT_TIMESTAMP')
    .replace(/DEFAULT\s+true\b/gi, 'DEFAULT 1')
    .replace(/DEFAULT\s+false\b/gi, 'DEFAULT 0');
}

/* ── Плейсхолдеры $1.. → ? (с сохранением порядка и повторов) ── */
function toSqliteParams(sql, params) {
  const out = [];
  const text = sql.replace(/\$(\d+)/g, (_, n) => {
    out.push(params[Number(n) - 1]);
    return '?';
  });
  // SQLite не знает boolean/Date — приводим
  const bound = out.map((v) => {
    if (typeof v === 'boolean') return v ? 1 : 0;
    if (v instanceof Date) return v.toISOString();
    return v;
  });
  return { text, bound };
}

/* ══════════════════════ PostgreSQL ══════════════════════ */
class PgDriver {
  constructor() {
    const { Pool } = require('pg');
    // Пул соединений (карта, п.12) — общий на control plane; к PVE отдельный.
    this.pool = new Pool({
      connectionString: process.env.DATABASE_URL,
      max: parseInt(process.env.DB_POOL_MAX || '10', 10),
    });
  }
  async query(sql, params = []) {
    const res = await this.pool.query(sql, params);
    return res.rows;
  }
  async one(sql, params) { return (await this.query(sql, params))[0] || null; }
  async tx(fn) {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const api = {
        query: async (s, p = []) => (await client.query(s, p)).rows,
        one: async (s, p = []) => (await client.query(s, p)).rows[0] || null,
      };
      const result = await fn(api);
      await client.query('COMMIT');
      return result;
    } catch (e) {
      await client.query('ROLLBACK');
      throw e;
    } finally {
      client.release();
    }
  }
  /** Атомарный захват задачи (карта, п.15: FOR UPDATE SKIP LOCKED). */
  async claimTask(workerId, nowIso) {
    const rows = await this.query(
      `UPDATE tasks SET state='running', locked_by=$1, locked_at=now(), attempts=attempts+1, updated_at=now()
       WHERE id = (
         SELECT id FROM tasks
         WHERE state='queued' AND run_after <= $2
         ORDER BY id
         FOR UPDATE SKIP LOCKED
         LIMIT 1
       ) RETURNING *`,
      [workerId, nowIso]
    );
    return rows[0] || null;
  }
  async init(schemaSql) { await this.pool.query(schemaSql); }
}

/* ══════════════════════ SQLite ══════════════════════ */
class SqliteDriver {
  constructor(file) {
    const { DatabaseSync } = require('node:sqlite');
    fs.mkdirSync(path.dirname(file), { recursive: true });
    this.db = new DatabaseSync(file);
    this.db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
  }
  async query(sql, params = []) {
    const { text, bound } = toSqliteParams(sql, params);
    const stmt = this.db.prepare(text);
    if (/^\s*(SELECT|WITH)/i.test(text) || /RETURNING/i.test(text)) return stmt.all(...bound);
    stmt.run(...bound);
    return [];
  }
  async one(sql, params) { return (await this.query(sql, params))[0] || null; }
  async tx(fn) {
    // node:sqlite синхронный; в dev воркер один — эмулируем транзакцию.
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const api = { query: (s, p) => this.query(s, p), one: (s, p) => this.one(s, p) };
      const result = await fn(api);
      this.db.exec('COMMIT');
      return result;
    } catch (e) {
      this.db.exec('ROLLBACK');
      throw e;
    }
  }
  async claimTask(workerId, nowIso) {
    return this.tx(async (t) => {
      const job = (await t.query(
        `SELECT * FROM tasks WHERE state='queued' AND run_after <= $1 ORDER BY id LIMIT 1`, [nowIso]
      ))[0];
      if (!job) return null;
      await t.query(
        `UPDATE tasks SET state='running', locked_by=$1, locked_at=$2, attempts=attempts+1, updated_at=$2 WHERE id=$3`,
        [workerId, nowIso, job.id]
      );
      return { ...job, state: 'running', locked_by: workerId, attempts: job.attempts + 1 };
    });
  }
  async init(schemaSql) { this.db.exec(pgSchemaToSqlite(schemaSql)); }
}

const driver = USE_PG
  ? new PgDriver()
  : new SqliteDriver(process.env.PROXFLY_DB_FILE ||
      path.join(process.env.PROXFLY_DATA_DIR || '/var/lib/proxfly', 'cp.db'));

async function migrate() {
  const schema = fs.readFileSync(path.join(__dirname, '..', '..', 'db', 'schema.sql'), 'utf8');
  await driver.init(schema);
}

module.exports = {
  driver,
  migrate,
  query: (s, p) => driver.query(s, p),
  one: (s, p) => driver.one(s, p),
  tx: (fn) => driver.tx(fn),
  claimTask: (w, n) => driver.claimTask(w, n),
  USE_PG,
};
