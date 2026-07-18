/**
 * cloud-init vendor-data для выдаваемых VDS.
 *
 * Зачем: облачные образы (Ubuntu/Debian cloud images) поставляются с
 * `PasswordAuthentication no` и без qemu-guest-agent. Proxmox через ciuser/cipassword
 * заводит root с паролем, но в sshd вход по паролю остаётся запрещён — клиент получает
 * в панели строку `ssh root@IP -p PORT` и пароль, которым НЕВОЗМОЖНО войти.
 *
 * Чиним один раз для всех машин: подкладываем статический vendor-data сниппет
 * (`cicustom: vendor=...`). Он не трогает сгенерированный Proxmox user-data
 * (там остаются ciuser/cipassword/сеть), а только:
 *   - включает вход по паролю (ssh_pwauth + собственный sshd_config.d);
 *   - ставит qemu-guest-agent (нужен для смены пароля из панели и корректного reboot).
 *
 * Windows (cloudbase-init) сниппет игнорирует — там пароль ставится через guest agent.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const { execFile, execFileSync } = require('child_process');

const SNIPPET_NAME = 'proxfly-vendor.yaml';

const VENDOR_YAML = `#cloud-config
# Сгенерировано ProxFly (server/cloudinit.js) — не редактировать вручную,
# файл перезаписывается при старте панели.
ssh_pwauth: true
disable_root: false
package_update: true
packages:
  - qemu-guest-agent
write_files:
  - path: /etc/ssh/sshd_config.d/00-proxfly.conf
    permissions: "0644"
    content: |
      # ProxFly: клиенту выдаётся root + пароль, вход по паролю обязан работать.
      # Имя файла начинается с 00-, чтобы выиграть у 60-cloudimg-settings.conf
      # (sshd берёт ПЕРВОЕ вхождение директивы).
      PasswordAuthentication yes
      PermitRootLogin yes
      KbdInteractiveAuthentication no
runcmd:
  - [ rm, -f, /etc/ssh/sshd_config.d/60-cloudimg-settings.conf ]
  - [ sh, -c, "systemctl enable --now qemu-guest-agent 2>/dev/null || true" ]
  - [ sh, -c, "systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true" ]
`;

/** Хранилище со сниппетами: настройка → 'local'. */
function snippetStorage(store) {
  return store.getSetting('ci_snippet_storage', 'local') || 'local';
}

/** Каталог хранилища на диске (у dir-storage путь берём из pvesm). */
function storagePath(storage) {
  try {
    const out = execFileSync('pvesm', ['path', `${storage}:snippets/x`], { timeout: 5000 }).toString().trim();
    return path.dirname(out);
  } catch {
    return storage === 'local' ? '/var/lib/vz/snippets' : null;
  }
}

/** Включить content=snippets на хранилище (идемпотентно, ошибки не критичны). */
function enableSnippetsContent(storage) {
  try {
    const cfg = fs.readFileSync('/etc/pve/storage.cfg', 'utf8');
    const block = cfg.split(/\n(?=\S)/).find((b) => b.includes(`: ${storage}\n`) || b.startsWith(`dir: ${storage}`));
    if (block && /content\s+([^\n]*)/.test(block)) {
      const content = block.match(/content\s+([^\n]*)/)[1];
      if (content.split(',').includes('snippets')) return;
      execFileSync('pvesm', ['set', storage, '--content', `${content},snippets`], { timeout: 8000 });
    }
  } catch { /* нет прав / не PVE — просто пропускаем */ }
}

/**
 * Создать/обновить сниппет на диске. Возвращает ссылку вида
 * `local:snippets/proxfly-vendor.yaml` либо null, если положить не удалось.
 */
function ensureVendorSnippet(store) {
  const storage = snippetStorage(store);
  try {
    enableSnippetsContent(storage);
    const dir = storagePath(storage);
    if (!dir) return null;
    fs.mkdirSync(dir, { recursive: true });
    const file = path.join(dir, SNIPPET_NAME);
    const cur = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : null;
    if (cur !== VENDOR_YAML) fs.writeFileSync(file, VENDOR_YAML, { mode: 0o644 });
    return `${storage}:snippets/${SNIPPET_NAME}`;
  } catch (e) {
    console.error('[cloudinit] не удалось положить vendor-сниппет:', e.message);
    return null;
  }
}

/** Кэш ссылки на сниппет — считаем один раз при старте. */
let cached;
function vendorRef(store) {
  if (cached === undefined) cached = ensureVendorSnippet(store);
  return cached;
}

module.exports = { ensureVendorSnippet, vendorRef, VENDOR_YAML, SNIPPET_NAME };
