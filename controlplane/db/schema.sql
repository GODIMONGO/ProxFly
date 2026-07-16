-- ProxFly Control Plane — схема БД (PostgreSQL 15+).
-- Портируемый SQL: те же DDL прогоняются на SQLite в dev-режиме
-- через слой совместимости (server/db/index.js), где типы маппятся.
--
-- Принципы карты: мультикластер (cluster_id/region_id в ключах),
-- услуга как источник истины (desired state), задачи с идемпотентностью,
-- IPAM, реселлерская иерархия, append-only аудит.

-- ─────────────────────────────────────────────────────────────
-- Пользователи и RBAC (иерархия: admin → reseller → client)
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS users (
  id           BIGSERIAL PRIMARY KEY,
  username     TEXT NOT NULL UNIQUE,
  email        TEXT,
  pass_hash    TEXT NOT NULL,
  pass_salt    TEXT NOT NULL,
  role         TEXT NOT NULL DEFAULT 'client'   -- admin | reseller | support | client
                 CHECK (role IN ('admin','reseller','support','client')),
  parent_id    BIGINT REFERENCES users(id) ON DELETE SET NULL,  -- реселлер-владелец
  totp_secret  TEXT,                            -- 2FA (base32), NULL = выключено
  status       TEXT NOT NULL DEFAULT 'active'   -- active | blocked
                 CHECK (status IN ('active','blocked')),
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_users_parent ON users(parent_id);

-- Refresh-токены сессий (короткий access-JWT + ротируемый refresh)
CREATE TABLE IF NOT EXISTS refresh_tokens (
  id          BIGSERIAL PRIMARY KEY,
  user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash  TEXT NOT NULL UNIQUE,
  expires_at  TIMESTAMPTZ NOT NULL,
  revoked     BOOLEAN NOT NULL DEFAULT false,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_refresh_user ON refresh_tokens(user_id);

-- API-ключи для внешнего биллинга (scope-ограниченные)
CREATE TABLE IF NOT EXISTS api_keys (
  id          BIGSERIAL PRIMARY KEY,
  name        TEXT NOT NULL,
  key_hash    TEXT NOT NULL UNIQUE,
  scopes      TEXT NOT NULL DEFAULT 'billing',  -- CSV: billing,provision,readonly
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_used   TIMESTAMPTZ
);

-- ─────────────────────────────────────────────────────────────
-- Кластеры Proxmox (data plane). Секрет токена — в отдельном
-- шифрованном поле; ключ шифрования — из окружения (Vault/SOPS в проде).
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS clusters (
  id            BIGSERIAL PRIMARY KEY,
  name          TEXT NOT NULL UNIQUE,
  region        TEXT NOT NULL DEFAULT 'default',
  api_host      TEXT NOT NULL,                  -- management-адрес (не публичный)
  api_port      INTEGER NOT NULL DEFAULT 8006,
  token_id      TEXT NOT NULL,                  -- panel@pve!token
  token_secret_enc TEXT NOT NULL,               -- AES-256-GCM(секрет)
  pve_version   TEXT,                           -- кэш pveversion для version pinning
  status        TEXT NOT NULL DEFAULT 'unknown' -- online | offline | maintenance | unknown
                  CHECK (status IN ('online','offline','maintenance','unknown')),
  last_seen     TIMESTAMPTZ,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Ноды кластеров (кэш health-check для планировщика размещения)
CREATE TABLE IF NOT EXISTS nodes (
  id           BIGSERIAL PRIMARY KEY,
  cluster_id   BIGINT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  name         TEXT NOT NULL,
  status       TEXT NOT NULL DEFAULT 'unknown', -- online | offline | maintenance
  maxcpu       INTEGER DEFAULT 0,
  maxmem       BIGINT DEFAULT 0,
  cpu          DOUBLE PRECISION DEFAULT 0,      -- 0..1 текущая утилизация
  mem          BIGINT DEFAULT 0,
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (cluster_id, name)
);

-- ─────────────────────────────────────────────────────────────
-- Шаблоны ОС (golden images / cloud-init templates)
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS os_templates (
  id           BIGSERIAL PRIMARY KEY,
  cluster_id   BIGINT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  name         TEXT NOT NULL,                   -- ubuntu-2404-base-20260701
  display_name TEXT NOT NULL,                   -- «Ubuntu 24.04 LTS»
  kind         TEXT NOT NULL DEFAULT 'qemu'     -- qemu (KVM) | lxc | openvz-legacy
                 CHECK (kind IN ('qemu','lxc')),
  source_vmid  INTEGER NOT NULL,                -- VMID template-машины для клона
  cloudinit    BOOLEAN NOT NULL DEFAULT true,
  icon         TEXT,
  enabled      BOOLEAN NOT NULL DEFAULT true,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ─────────────────────────────────────────────────────────────
-- Тарифы = конфигурации ВМ (vCPU/RAM/диск/трафик/лимиты)
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS tariffs (
  id             BIGSERIAL PRIMARY KEY,
  name           TEXT NOT NULL,
  kind           TEXT NOT NULL DEFAULT 'qemu' CHECK (kind IN ('qemu','lxc')),
  vcpu           INTEGER NOT NULL,
  cpu_weight     INTEGER NOT NULL DEFAULT 1024, -- cpuunits (overcommit fairness)
  mem_mb         INTEGER NOT NULL,
  disk_gb        INTEGER NOT NULL,
  storage_type   TEXT NOT NULL DEFAULT 'local-lvm', -- ceph-rbd | local-zfs | local-lvm
  net_rate_mbps  INTEGER,                        -- шейпинг, NULL = без лимита
  traffic_gb     INTEGER,                        -- квота трафика/мес, NULL = безлимит
  snapshot_limit INTEGER NOT NULL DEFAULT 3,
  ha             BOOLEAN NOT NULL DEFAULT false, -- HA-группа (cloud-тариф)
  enabled        BOOLEAN NOT NULL DEFAULT true,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ─────────────────────────────────────────────────────────────
-- IPAM: пулы и адреса
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS ip_pools (
  id          BIGSERIAL PRIMARY KEY,
  cluster_id  BIGINT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  name        TEXT NOT NULL,
  cidr        TEXT NOT NULL,                     -- 203.0.113.0/24
  gateway     TEXT NOT NULL,
  kind        TEXT NOT NULL DEFAULT 'public' CHECK (kind IN ('public','private')),
  vlan        INTEGER,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ip_addresses (
  id          BIGSERIAL PRIMARY KEY,
  pool_id     BIGINT NOT NULL REFERENCES ip_pools(id) ON DELETE CASCADE,
  address     TEXT NOT NULL,                     -- 203.0.113.42
  status      TEXT NOT NULL DEFAULT 'free'       -- free | reserved | assigned
                CHECK (status IN ('free','reserved','assigned')),
  service_id  BIGINT,                            -- заполняется при выдаче (сага)
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (pool_id, address)
);
CREATE INDEX IF NOT EXISTS idx_ip_status ON ip_addresses(pool_id, status);

-- ─────────────────────────────────────────────────────────────
-- Услуги — центральный объект (desired state услуги = ВМ)
-- Явная state-machine: ordered→provisioning→active→suspended→terminated
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS services (
  id            BIGSERIAL PRIMARY KEY,
  owner_id      BIGINT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  cluster_id    BIGINT NOT NULL REFERENCES clusters(id) ON DELETE RESTRICT,
  tariff_id     BIGINT NOT NULL REFERENCES tariffs(id) ON DELETE RESTRICT,
  template_id   BIGINT REFERENCES os_templates(id) ON DELETE SET NULL,
  external_ref  TEXT,                            -- id услуги в биллинге (для сверки)
  vmid          INTEGER,                         -- аллоцируется сагой
  node          TEXT,                            -- нода размещения (планировщик)
  hostname      TEXT,
  ip_address_id BIGINT REFERENCES ip_addresses(id) ON DELETE SET NULL,
  state         TEXT NOT NULL DEFAULT 'ordered'
                  CHECK (state IN ('ordered','provisioning','active','suspended','terminated','error')),
  power         TEXT NOT NULL DEFAULT 'stopped', -- running | stopped (desired)
  last_error    TEXT,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (cluster_id, vmid)
);
CREATE INDEX IF NOT EXISTS idx_services_owner ON services(owner_id);
CREATE INDEX IF NOT EXISTS idx_services_state ON services(state);

-- ─────────────────────────────────────────────────────────────
-- VMID-аллокатор: централизованная выдача (карта, п.26)
-- Строка на кластер, last_vmid инкрементируется в транзакции.
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS vmid_sequences (
  cluster_id  BIGINT PRIMARY KEY REFERENCES clusters(id) ON DELETE CASCADE,
  last_vmid   INTEGER NOT NULL DEFAULT 100
);

-- ─────────────────────────────────────────────────────────────
-- Job-engine: очередь задач с идемпотентностью и отслеживанием UPID
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS tasks (
  id            BIGSERIAL PRIMARY KEY,
  idem_key      TEXT UNIQUE,                     -- ключ идемпотентности (повтор → та же задача)
  kind          TEXT NOT NULL,                  -- provision | suspend | unsuspend | terminate | power | snapshot | backup | reinstall
  service_id    BIGINT REFERENCES services(id) ON DELETE CASCADE,
  cluster_id    BIGINT REFERENCES clusters(id) ON DELETE SET NULL,
  payload       TEXT NOT NULL DEFAULT '{}',      -- JSON-параметры
  state         TEXT NOT NULL DEFAULT 'queued'   -- queued | running | done | failed
                  CHECK (state IN ('queued','running','done','failed')),
  step          TEXT,                            -- текущий шаг саги (для наблюдаемости)
  saga_state    TEXT NOT NULL DEFAULT '{}',      -- JSON: захваченные ресурсы для компенсации
  pve_upid      TEXT,                            -- отслеживаемый таск Proxmox
  attempts      INTEGER NOT NULL DEFAULT 0,
  max_attempts  INTEGER NOT NULL DEFAULT 5,
  run_after     TIMESTAMPTZ NOT NULL DEFAULT now(), -- backoff
  locked_by     TEXT,                            -- id воркера-владельца
  locked_at     TIMESTAMPTZ,
  error         TEXT,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_tasks_claim ON tasks(state, run_after);
CREATE INDEX IF NOT EXISTS idx_tasks_service ON tasks(service_id);

-- Transactional outbox: события панели → вебхуки биллинга/бота (карта, п.19,53)
CREATE TABLE IF NOT EXISTS outbox (
  id          BIGSERIAL PRIMARY KEY,
  topic       TEXT NOT NULL,                     -- service.active | service.suspended | backup.done
  payload     TEXT NOT NULL,
  delivered   BOOLEAN NOT NULL DEFAULT false,
  attempts    INTEGER NOT NULL DEFAULT 0,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_outbox_undelivered ON outbox(delivered, created_at);

-- Вебхук-подписки (куда доставлять события)
CREATE TABLE IF NOT EXISTS webhooks (
  id          BIGSERIAL PRIMARY KEY,
  url         TEXT NOT NULL,
  secret      TEXT NOT NULL,                     -- HMAC-подпись доставки
  topics      TEXT NOT NULL DEFAULT '*',
  enabled     BOOLEAN NOT NULL DEFAULT true,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ─────────────────────────────────────────────────────────────
-- Append-only аудит (иммутабельный: только INSERT)
-- ─────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS audit_log (
  id          BIGSERIAL PRIMARY KEY,
  at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  actor       TEXT NOT NULL,                     -- username | apikey:name | system
  action      TEXT NOT NULL,
  service_id  BIGINT,
  cluster_id  BIGINT,
  ip          TEXT,
  details     TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_service ON audit_log(service_id);

-- Ключ-значение настроек control plane
CREATE TABLE IF NOT EXISTS settings (
  key    TEXT PRIMARY KEY,
  value  TEXT NOT NULL
);
