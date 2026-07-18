# 🚀 ProxFly `v1.2`

Лёгкая и красивая панель управления **Proxmox VE** с многопользовательностью и API для интеграции с биллингом. Бэкенд — Node.js без npm-зависимостей со встроенным SQLite (`node:sqlite`); фронтенд — **Vue 3 + Vuetify 3** (библиотеки лежат локально в `public/vendor`, сборка не нужна, панель работает без доступа в интернет).

> В репозитории также лежит [`controlplane/`](controlplane/) — отдельный, более тяжёлый control-plane (мульти-кластер, job-engine, сага провижининга, IPAM, реселлерская иерархия). Это самостоятельный проект со своим `README`, `install.sh` и тестами; основной ProxFly (корень репозитория) — простая однонодовая панель. Выбирайте вариант под задачу.

## Возможности

- **Тёмный современный интерфейс на Vuetify** — обзор кластера, машины (VM/LXC), хранилища, задачи, автообновление каждые 5 секунд.
- **Многопользовательность** — роли «администратор» и «клиент»; клиент видит и управляет только своими машинами.
- **Биллинг-API** — приостановка (suspend) и восстановление серверов, создание клиентов, привязка машин — всё по API-ключу. Заблокированную машину клиент запустить не может.
- **Установка в один клик** — скрипт сам ставит Node.js, создаёт API-токен Proxmox и systemd-сервис.

## Установка (на узле Proxmox VE)

```bash
curl -fsSL https://raw.githubusercontent.com/YOURNAME/proxfly/main/install.sh | bash
```

или из клонированного репозитория:

```bash
bash install.sh
```

После установки откройте `http://<IP-сервера>:8787` и создайте администратора (мастер первого запуска).

Порт можно поменять: `PROXFLY_PORT=9000 bash install.sh`.

> ⚠️ Панель работает по HTTP. Для доступа из интернета поставьте её за reverse-proxy с TLS (nginx / caddy) или ограничьте доступ файрволом.

## Архитектура

```
/opt/proxfly            — код панели (server/ + public/)
/etc/proxfly/config.json — подключение к PVE (API-токен root@pam!proxfly)
/etc/proxfly/proxfly.db  — SQLite: пользователи, API-ключи, блокировки
systemd: proxfly.service — автозапуск, journalctl -u proxfly -f
```

Бэкенд обращается к Proxmox API (`https://127.0.0.1:8006`) через API-токен, который создаёт установочный скрипт. Права пользователей панель контролирует сама.

## Биллинг-API

Аутентификация: заголовок `X-API-Key: pfk_…`. Ключ создаётся в панели: **API-ключи → Создать ключ** (показывается один раз).

| Метод | Путь | Описание |
|---|---|---|
| GET | `/api/billing/vms` | Список всех машин со статусами и флагом `suspended` |
| GET | `/api/billing/vms/{vmid}` | Статус одной машины |
| POST | `/api/billing/vms/{vmid}/suspend` | Остановить и заблокировать. Тело: `{"reason": "Не оплачено"}` |
| POST | `/api/billing/vms/{vmid}/unsuspend` | Разблокировать и запустить. Тело: `{"start": false}` — не запускать |
| POST | `/api/billing/vms/{vmid}/start` | Запустить |
| POST | `/api/billing/vms/{vmid}/stop` | Жёстко остановить |
| POST | `/api/billing/vms/{vmid}/reboot` | Перезагрузить |
| POST | `/api/billing/users` | Создать клиента: `{"username", "password", "vms": [100]}` |
| POST | `/api/billing/vms/{vmid}/assign` | Привязать машину к клиенту: `{"username": "client1"}` |

Примеры:

```bash
# Клиент не оплатил — блокируем сервер
curl -X POST http://panel:8787/api/billing/vms/100/suspend \
  -H "X-API-Key: pfk_ВАШКЛЮЧ" -H "Content-Type: application/json" \
  -d '{"reason": "Просрочен платёж"}'

# Оплата пришла — восстанавливаем (машина запустится сама)
curl -X POST http://panel:8787/api/billing/vms/100/unsuspend \
  -H "X-API-Key: pfk_ВАШКЛЮЧ"

# Новый заказ: создаём клиента и выдаём ему VM 105
curl -X POST http://panel:8787/api/billing/users \
  -H "X-API-Key: pfk_ВАШКЛЮЧ" -H "Content-Type: application/json" \
  -d '{"username": "client7", "password": "s3cret77", "vms": [105]}'
```

Ответы — JSON. Действия над машинами возвращают `{"ok": true, "upid": "UPID:…"}` (идентификатор задачи Proxmox). Ошибки: `401` неверный ключ, `404` машина не найдена, `423` машина заблокирована.

## Разработка

```bash
# конфиг подключения к PVE
mkdir -p ./devdata
cat > ./devdata/config.json <<EOF
{"pveHost": "192.168.1.10", "pvePort": 8006,
 "tokenId": "root@pam!proxfly", "tokenSecret": "..."}
EOF

PROXFLY_DATA_DIR=./devdata PORT=8787 node server/app.js
```

Требуется Node.js ≥ 22.13 (встроенный `node:sqlite`).

## Безопасность

- Секреты (пароль БД, ключ шифрования, JWT-секрет) генерируются установочным скриптом через `openssl rand`/`crypto.randomBytes`, в репозитории не хранятся. `.env`/`config.json` — только локально, в `.gitignore`.
- Панель по умолчанию слушает HTTP — для внешнего доступа обязателен reverse-proxy с TLS (nginx/caddy) или ограничение доступа файрволом.
- API-ключи биллинга (`pfk_…`) показываются один раз при создании и хранятся в БД хешированными.

## Control Plane

Для мультикластерных инсталляций и более сложного лайфцикла услуг (провижининг, IPAM, реселлеры, RBAC) см. отдельный проект [`controlplane/README.md`](controlplane/README.md).

## Лицензия

MIT
