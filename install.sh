#!/usr/bin/env bash
#
# ProxFly — установка в один клик на узле Proxmox VE.
#
#   curl -fsSL https://raw.githubusercontent.com/YOURNAME/proxfly/main/install.sh | bash
#
# Или из клонированного репозитория:  bash install.sh
#
set -euo pipefail

REPO_URL="${PROXFLY_REPO:-https://github.com/YOURNAME/proxfly}"
INSTALL_DIR="/opt/proxfly"
DATA_DIR="/etc/proxfly"
PORT="${PROXFLY_PORT:-8787}"
NODE_MAJOR=22

C_GREEN='\033[0;32m'; C_YELLOW='\033[1;33m'; C_RED='\033[0;31m'; C_BLUE='\033[0;34m'; C_OFF='\033[0m'
info()  { echo -e "${C_BLUE}[*]${C_OFF} $*"; }
ok()    { echo -e "${C_GREEN}[✓]${C_OFF} $*"; }
warn()  { echo -e "${C_YELLOW}[!]${C_OFF} $*"; }
fail()  { echo -e "${C_RED}[✗]${C_OFF} $*"; exit 1; }

echo -e "${C_BLUE}"
cat <<'BANNER'
   ___                 ___ _
  / _ \_ __ _____  __ / __\ |_   _
 / /_)/ '__/ _ \ \/ // _\ | | | | |
/ ___/| | | (_) >  </ /   | | |_| |
\/    |_|  \___/_/\_\/    |_|\__, |
                             |___/
BANNER
echo -e "${C_OFF}  Панель управления Proxmox VE\n"

# ── Проверки окружения ──────────────────────────────────────
[[ $EUID -eq 0 ]] || fail "Запустите от root: bash install.sh"
command -v pveum >/dev/null 2>&1 || fail "Это не узел Proxmox VE (pveum не найден)"
ok "Proxmox VE: $(pveversion 2>/dev/null | head -1)"

# ── Node.js 22 (нужен node:sqlite) ─────────────────────────
node_ok() {
  command -v node >/dev/null 2>&1 || return 1
  local v; v="$(node -e 'console.log(process.versions.node.split(".").map(Number).join(" "))')"
  read -r major minor _ <<<"$v"
  # node:sqlite доступен без флага с 22.13
  (( major > 22 )) || { (( major == 22 && minor >= 13 )); }
}

if node_ok; then
  ok "Node.js уже установлен: $(node -v)"
else
  info "Устанавливаю Node.js ${NODE_MAJOR} LTS (NodeSource)…"
  apt-get update -qq
  apt-get install -y -qq curl ca-certificates gnupg >/dev/null
  mkdir -p /etc/apt/keyrings
  curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key \
    | gpg --dearmor --yes -o /etc/apt/keyrings/nodesource.gpg
  echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_${NODE_MAJOR}.x nodistro main" \
    > /etc/apt/sources.list.d/nodesource.list
  apt-get update -qq
  apt-get install -y -qq nodejs >/dev/null
  node_ok || fail "Не удалось установить Node.js ≥ 22.13"
  ok "Node.js установлен: $(node -v)"
fi

# ── Файлы панели ────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-.}")" 2>/dev/null && pwd || echo "")"
mkdir -p "$INSTALL_DIR"

if [[ -n "$SCRIPT_DIR" && -f "$SCRIPT_DIR/server/app.js" ]]; then
  info "Копирую файлы из $SCRIPT_DIR…"
  cp -r "$SCRIPT_DIR/server" "$SCRIPT_DIR/public" "$INSTALL_DIR/"
else
  info "Скачиваю ProxFly из $REPO_URL…"
  command -v git >/dev/null 2>&1 || apt-get install -y -qq git >/dev/null
  rm -rf /tmp/proxfly-src
  git clone --depth 1 "$REPO_URL" /tmp/proxfly-src
  cp -r /tmp/proxfly-src/server /tmp/proxfly-src/public "$INSTALL_DIR/"
  rm -rf /tmp/proxfly-src
fi
ok "Файлы установлены в $INSTALL_DIR"

# ── API-токен Proxmox ───────────────────────────────────────
mkdir -p "$DATA_DIR"
chmod 700 "$DATA_DIR"

if [[ -f "$DATA_DIR/config.json" ]]; then
  ok "Конфигурация уже существует — оставляю без изменений"
else
  info "Создаю API-токен Proxmox (root@pam!proxfly)…"
  pveum user token remove root@pam proxfly >/dev/null 2>&1 || true
  TOKEN_JSON="$(pveum user token add root@pam proxfly --privsep 0 --output-format json)"
  TOKEN_SECRET="$(node -e "console.log(JSON.parse(process.argv[1]).value)" "$TOKEN_JSON")"
  [[ -n "$TOKEN_SECRET" ]] || fail "Не удалось получить секрет токена"

  cat > "$DATA_DIR/config.json" <<EOF
{
  "pveHost": "127.0.0.1",
  "pvePort": 8006,
  "tokenId": "root@pam!proxfly",
  "tokenSecret": "$TOKEN_SECRET"
}
EOF
  chmod 600 "$DATA_DIR/config.json"
  ok "API-токен создан и сохранён"
fi

# ── systemd-сервис ──────────────────────────────────────────
info "Настраиваю systemd-сервис…"
cat > /etc/systemd/system/proxfly.service <<EOF
[Unit]
Description=ProxFly — панель управления Proxmox VE
After=network.target pveproxy.service

[Service]
Type=simple
ExecStart=/usr/bin/node $INSTALL_DIR/server/app.js
Environment=PORT=$PORT
Environment=PROXFLY_DATA_DIR=$DATA_DIR
Restart=always
RestartSec=3
# Безопасность
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=$DATA_DIR
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable -q proxfly
systemctl restart proxfly

sleep 1
systemctl is-active -q proxfly || {
  journalctl -u proxfly -n 20 --no-pager
  fail "Сервис не запустился — смотрите лог выше"
}

IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo
ok "Готово! ProxFly работает."
echo
echo -e "  ${C_GREEN}➜  Откройте:  http://${IP:-<IP-сервера>}:${PORT}${C_OFF}"
echo -e "     При первом входе создайте администратора."
echo
echo -e "  Управление сервисом:  systemctl {status|restart|stop} proxfly"
echo -e "  Лог:                  journalctl -u proxfly -f"
echo
