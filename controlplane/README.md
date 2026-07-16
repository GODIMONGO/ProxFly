# ProxFly Control Plane

Control plane поверх Proxmox VE (аналог VMmanager / SolusVM / Virtualizor). Панель — это **control plane** (API + оркестратор + БД), а Proxmox-кластеры — **data plane**, к которому клиент напрямую не ходит.

## Что реализовано (MVP: блоки B + C + D + F + I)

- **PVE-адаптер** (`server/pve/adapter.js`) — доменные методы над `api2/json`, аутентификация **API-токенами** (не тикетами), пул параллельных запросов с backoff, version pinning, отслеживание UPID.
- **Job-engine** (`server/jobs/`) — очередь задач в БД (`FOR UPDATE SKIP LOCKED` на Postgres), **идемпотентность** по `idem_key`, **сага провижининга** с компенсациями, **reconciliation loop** (desired vs actual), **transactional outbox** для вебхуков, health-check кластеров.
- **Провижининг** — централизованная аллокация VMID, IPAM (пулы/выдача/возврат), full clone из template, cloud-init, планировщик размещения по свободной RAM.
- **Лайфцикл услуги** — state-machine `ordered → provisioning → active → suspended → terminated`; suspend вместо delete при неоплате; архив перед терминацией.
- **Консоль noVNC** — WSS-реверс-прокси (`server/index.js`), `vncproxy` с `generate-password`, одноразовые токены (учёт PSA-2026-00014-1).
- **Мультитенантность** — RBAC (admin/reseller/support/client), изоляция по `owner_id`, реселлерская иерархия, JWT (короткий access + ротируемый refresh), append-only аудит.
- **Биллинг-API** — `X-API-Key` со scope; suspend/unsuspend/terminate/заказ услуги; вебхуки на события.

Полный тест лайфцикла: `npm test` (SQLite + мок PVE, 15 проверок).

## Стек и хранилище

- **Node.js ≥ 22.13**, без обязательных npm-зависимостей в dev (встроенный `node:sqlite`).
- **Прод: PostgreSQL** (драйвер `pg`); **dev/демо: SQLite** — выбирается по наличию `DATABASE_URL`. SQL портируемый, схема одна (`db/schema.sql`).
- Роадмап-путь масштабирования: тяжёлые воркеры на Go, API на FastAPI — интерфейс задач в БД от языка не зависит.

## Установка в один клик (Postgres + Docker)

```bash
bash install.sh                      # ставит Docker, генерит секреты, поднимает контур
docker compose exec api node server/cli.js create-admin admin '<пароль>'
```

API поднимается на `127.0.0.1:8090` — проксируйте наружу через nginx/caddy с TLS.

## Подключение кластера Proxmox

На ноде PVE заведите сервисного пользователя с минимальной ролью и **privsep-токеном** (никогда не root):

```bash
pveum role add ProxFly -privs "VM.Allocate VM.Clone VM.Config.Disk VM.Config.CPUsers VM.Config.Memory VM.Config.Network VM.Config.Options VM.PowerMgmt VM.Console VM.Snapshot VM.Backup Datastore.AllocateSpace Datastore.Audit SDN.Use Sys.Audit"
pveum user add panel@pve
pveum aclmod / -user panel@pve -role ProxFly
pveum user token add panel@pve cp --privsep 1
```

Секрет токена показывается один раз. Затем:

```bash
docker compose exec api node server/cli.js add-cluster ru-1 <pve-host> 8006 'panel@pve!cp' '<secret>' ru
docker compose exec api node server/cli.js add-tariff  VPS-2 qemu 2 2048 20 local-lvm
docker compose exec api node server/cli.js add-template ru-1 ubuntu-2404-base 'Ubuntu 24.04' qemu 9000
docker compose exec api node server/cli.js add-ippool   ru-1 pub 203.0.113.0/24 203.0.113.1 public
docker compose exec api node server/cli.js add-ip       pub 203.0.113.10 203.0.113.11
```

## API (основное)

| Метод | Путь | Назначение |
|---|---|---|
| POST | `/api/login`, `/api/auth/refresh` | вход, ротация refresh |
| GET  | `/api/services` | список услуг (с изоляцией арендатора) |
| POST | `/api/services` | заказ услуги → сага провижининга |
| POST | `/api/services/:id/power` | start/stop/shutdown/reboot |
| POST | `/api/services/:id/snapshots` `/backups` | снимки, бэкапы |
| POST | `/api/services/:id/console` | одноразовый токен noVNC |
| POST | `/api/billing/services/:id/{suspend,unsuspend,terminate}` | биллинг (X-API-Key) |

## Безопасность (data plane не публичен)

Ноды PVE (`:8006`), PBS (`:8007`), SSH — только из management-сети/VPN. Наружу торчит лишь control-plane API и reverse-proxy консоли. Секреты — в Vault/SOPS. См. дорожную карту (блоки J, K) для anti-abuse, метрик, DR.
