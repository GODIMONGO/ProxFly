#!/usr/bin/env bash
#
# ProxFly — сборка cloud-init golden-шаблонов ОС на ноде Proxmox VE.
# Запускать НА НОДЕ Proxmox от root. Требует PVE 8+/9+ и доступ в интернет.
#
# Шаблоны кладутся на TPL_STORAGE (зеркало 480 ГБ). Диски самих VDS панель
# будет клонировать на своё хранилище (Настройки → «Хранилище дисков VDS», напр. vds).
#
#   bash build-templates.sh                       # собрать всё (уже собранные — пропустит)
#   TPL_STORAGE=local-zfs bash build-templates.sh # указать где лежат шаблоны
#   ONLY="ubuntu-2404 debian-12" bash build-templates.sh   # выборочно, по slug
#
set -uo pipefail

# ── Настройки ────────────────────────────────────────────────
TPL_STORAGE="${TPL_STORAGE:-local-zfs}"   # storage под ШАБЛОНЫ (зеркало 480 ГБ)
BRIDGE="${BRIDGE:-vmbr0}"                  # мост, к которому цепляем net0
CACHE="/var/lib/vz/template/cache"
mkdir -p "$CACHE"

command -v qm >/dev/null || { echo "✗ qm не найден — это не нода Proxmox VE"; exit 1; }
pvesm status --storage "$TPL_STORAGE" >/dev/null 2>&1 || {
  echo "✗ storage '$TPL_STORAGE' не найден. Укажите: TPL_STORAGE=<имя> bash $0"; exit 1; }

# ── Таблица шаблонов: vmid | slug | имя | ostype | url ───────
# ostype l26 = Linux 2.6+/современный. Windows собирается ОТДЕЛЬНО (см. конец файла).
TEMPLATES=(
  "9001|ubuntu-2004|Ubuntu 20.04 LTS|l26|https://cloud-images.ubuntu.com/releases/20.04/release/ubuntu-20.04-server-cloudimg-amd64.img"
  "9002|ubuntu-2204|Ubuntu 22.04 LTS|l26|https://cloud-images.ubuntu.com/releases/22.04/release/ubuntu-22.04-server-cloudimg-amd64.img"
  "9003|ubuntu-2404|Ubuntu 24.04 LTS|l26|https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-amd64.img"
  "9004|ubuntu-2604|Ubuntu 26.04 LTS|l26|https://cloud-images.ubuntu.com/releases/26.04/release/ubuntu-26.04-server-cloudimg-amd64.img"
  "9006|debian-10|Debian 10 (buster)|l26|https://cloud.debian.org/images/cloud/buster/latest/debian-10-genericcloud-amd64.qcow2"
  "9007|debian-11|Debian 11 (bullseye)|l26|https://cloud.debian.org/images/cloud/bullseye/latest/debian-11-genericcloud-amd64.qcow2"
  "9008|debian-12|Debian 12 (bookworm)|l26|https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2"
  "9009|debian-13|Debian 13 (trixie)|l26|https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2"
  "9010|alma-8|AlmaLinux 8|l26|https://repo.almalinux.org/almalinux/8/cloud/x86_64/images/AlmaLinux-8-GenericCloud-latest.x86_64.qcow2"
  "9011|alma-9|AlmaLinux 9|l26|https://repo.almalinux.org/almalinux/9/cloud/x86_64/images/AlmaLinux-9-GenericCloud-latest.x86_64.qcow2"
  "9012|alma-10|AlmaLinux 10|l26|https://repo.almalinux.org/almalinux/10/cloud/x86_64/images/AlmaLinux-10-GenericCloud-latest.x86_64.qcow2"
)
# ⚠ НЕ включены — нет официального cloud-образа:
#   • Debian 9 (stretch)  — EOL, снят с cloud.debian.org (только архив OpenStack, собирать вручную).
#   • AlmaLinux 7         — не существует (AlmaLinux начинается с 8). Если нужен «CentOS 7» —
#                           добавьте строку с образом cloud.centos.org/centos/7/images/…GenericCloud….qcow2

build() {
  local vmid="$1" slug="$2" name="$3" ostype="$4" url="$5"
  if qm status "$vmid" &>/dev/null; then echo "  = [$vmid] $name — уже существует, пропуск"; return; fi
  local img="$CACHE/pf-$slug.img"
  echo "  ↓ качаю: $name"
  wget -c -q -O "$img" "$url" || { echo "  ✗ не скачался ($url) — пропуск"; return; }
  echo "  + создаю шаблон [$vmid] $name на $TPL_STORAGE"
  qm create "$vmid" --name "pf-$slug" --memory 2048 --cores 2 --cpu host \
     --net0 "virtio,bridge=$BRIDGE" --ostype "$ostype" --scsihw virtio-scsi-single \
     --agent enabled=1 --serial0 socket || { echo "  ✗ qm create упал"; return; }
  # PVE 8+: импорт диска сразу в scsi0 на нужном хранилище (discard/ssd — для NVMe+ZFS-thin)
  qm set "$vmid" --scsi0 "$TPL_STORAGE:0,import-from=$img,discard=on,ssd=1" >/dev/null || { echo "  ✗ import-from упал"; return; }
  qm set "$vmid" --ide2 "$TPL_STORAGE:cloudinit" >/dev/null   # диск cloud-init (панель пишет туда ip/пароль)
  qm set "$vmid" --boot "order=scsi0" >/dev/null
  qm template "$vmid" >/dev/null
  echo "  ✓ готов: $name (VMID $vmid)"
}

echo "ProxFly · ПАРАЛЛЕЛЬНАЯ сборка шаблонов на storage '$TPL_STORAGE'"
n=0
for row in "${TEMPLATES[@]}"; do
  IFS='|' read -r vmid slug name ostype url <<< "$row"
  if [ -n "${ONLY:-}" ] && [[ " $ONLY " != *" $slug "* ]]; then continue; fi
  # каждый шаблон — своим фоновым процессом, свой лог
  build "$vmid" "$slug" "$name" "$ostype" "$url" >"/root/tpl-$slug.log" 2>&1 &
  n=$((n+1))
done
echo "запущено параллельно: $n сборок (логи: /root/tpl-<slug>.log)"
wait
echo
echo "=== ВСЕ СБОРКИ ЗАВЕРШЕНЫ ==="
echo "готовые шаблоны:"; qm list 2>/dev/null | awk 'NR==1 || /pf-/'
echo "Панель подхватит их автоматически (Образ в «Создать сервер» / «Переустановка»)."
echo "Windows Server 2019/2022/2025 — отдельно (ISO + autounattend), см. комментарий ниже."

# ═══════════════════════════════════════════════════════════════════════════
# WINDOWS SERVER (2019 / 2022 / 2025) — вручную, cloud-образа нет.
# ───────────────────────────────────────────────────────────────────────────
# Панель определяет Windows по ostype win* в конфиге шаблона и после клона
# ставит пароль Administrator через QEMU guest agent (applyWindowsPassword),
# а cloudbase-init поднимает сеть/hostname. Значит в ШАБЛОНЕ должны быть:
#   • VirtIO-драйверы (диск/сеть),  • QEMU guest agent,  • cloudbase-init (sysprep).
#
# Коротко:
#   1) qm create 9101 --name pf-win2025 --ostype win11 --memory 4096 --cores 4 \
#        --cpu host --machine q35 --bios ovmf --efidisk0 $TPL_STORAGE:1 \
#        --scsihw virtio-scsi-single --scsi0 $TPL_STORAGE:60 \
#        --ide2 <ISO Windows>,media=cdrom --ide3 <ISO virtio-win>,media=cdrom \
#        --net0 virtio,bridge=$BRIDGE --agent enabled=1 --tpmstate0 $TPL_STORAGE:1,version=v2.0
#      (ostype: win10=2019/2022, win11=2022/2025 — на выбор; главное префикс win*)
#   2) Установить Windows (VirtIO-драйвер storage подгрузить из ide3).
#   3) Внутри гостя: поставить virtio-win гостевые драйверы + guest-agent,
#      установить cloudbase-init (https://cloudbase.it/cloudbase-init/),
#      настроить его на метаданные ConfigDrive/NoCloud и смену пароля.
#   4) qm set 9101 --ide2 none --ide3 none ; выполнить sysprep /generalize /oobe /shutdown.
#   5) qm set 9101 --ide2 $TPL_STORAGE:cloudinit ; qm template 9101
# ═══════════════════════════════════════════════════════════════════════════
