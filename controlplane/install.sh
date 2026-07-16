#!/usr/bin/env bash
#
# ProxFly Control Plane — установка в один клик.
# Ставит Docker (если нет), генерирует секреты, поднимает Postgres+API+воркеры,
# создаёт администратора. Запускать на control-plane хосте (не на ноде PVE).
#
#   curl -fsSL https://raw.githubusercontent.com/YOURNAME/proxfly/main/controlplane/install.sh | bash
#   или:  bash install.sh
#
set -euo pipefail

C_G='\033[0;32m'; C_Y='\033[1;33m'; C_R='\033[0;31m'; C_B='\033[0;34m'; C_0='\033[0m'
info() { echo -e "${C_B}[*]${C_0} $*"; }
ok()   { echo -e "${C_G}[✓]${C_0} $*"; }
fail() { echo -e "${C_R}[✗]${C_0} $*"; exit 1; }

echo -e "${C_B}ProxFly Control Plane — установка${C_0}\n"
[[ $EUID -eq 0 ]] || fail "Запустите от root"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-.}")" && pwd)"
cd "$SCRIPT_DIR"

# ── Docker ──
if ! command -v docker >/dev/null 2>&1; then
  info "Устанавливаю Docker…"
  curl -fsSL https://get.docker.com | sh
fi
docker compose version >/dev/null 2>&1 || fail "docker compose не найден"
ok "Docker готов"

# ── Секреты (.env) ──
if [[ ! -f .env ]]; then
  info "Генерирую секреты в .env…"
  cat > .env <<EOF
DB_PASSWORD=$(openssl rand -hex 16)
PROXFLY_SECRET_KEY=$(openssl rand -hex 32)
PROXFLY_JWT_SECRET=$(openssl rand -hex 32)
EOF
  chmod 600 .env
  ok "Секреты сгенерированы (.env, 0600). В проде храните в Vault/SOPS."
else
  ok ".env уже существует — оставляю"
fi

# ── Подъём ──
info "Собираю и поднимаю контур…"
docker compose up -d --build

info "Жду готовности API…"
for i in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8090/healthz >/dev/null 2>&1; then ok "API отвечает"; break; fi
  sleep 2
  [[ $i -eq 30 ]] && fail "API не поднялся — смотрите: docker compose logs"
done

# ── Администратор ──
if [[ "${1:-}" == "--admin" && -n "${2:-}" && -n "${3:-}" ]]; then
  docker compose exec -T api node server/cli.js create-admin "$2" "$3"
  ok "Администратор создан: $2"
else
  echo
  info "Создайте администратора:"
  echo "   docker compose exec api node server/cli.js create-admin <login> <пароль>"
fi

echo
ok "Готово. API: http://127.0.0.1:8090 (проксируйте через nginx/caddy с TLS)"
echo -e "   Подключите кластер:  docker compose exec api node server/cli.js add-cluster <name> <pve-host> 8006 'panel@pve!cp' <secret>"
echo -e "   Управление:          docker compose {ps|logs -f|down}"
