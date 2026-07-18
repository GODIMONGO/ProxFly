/* ProxFly — Vue 3 + Vuetify 3 */
'use strict';

const { createApp } = Vue;
const { createVuetify } = Vuetify;

const vuetify = createVuetify({
  theme: {
    defaultTheme: 'dark',
    themes: {
      dark: {
        dark: true,
        colors: {
          background: '#0d1117',
          surface: '#161b22',
          'surface-variant': '#1c2333',
          primary: '#4f8cff',
          secondary: '#7c5cff',
          success: '#3fb950',
          warning: '#d29922',
          error: '#f85149',
        },
      },
    },
  },
});

async function api(method, url, body) {
  const opts = { method, headers: {} };
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(url, opts);
  } catch {
    // сетевой обрыв (Failed to fetch) — понятный текст, наверх
    const e = new Error('Нет связи с сервером');
    e.network = true;
    throw e;
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `HTTP ${res.status}`);
    err.status = res.status;
    err.data = data; // доп. поля ответа (например, twofa_required)
    throw err;
  }
  return data;
}

const TITLES = {
  guests: 'Мои серверы', servers: 'Серверы', server: 'Сервер',
  tasks: 'Задачи', users: 'Пользователи', apikeys: 'API-ключи',
  templates: 'Шаблоны ОС', audit: 'Журнал', ippool: 'IP-адреса',
  profile: 'Профиль и безопасность',
};

createApp({
  data: () => ({
    user: null,
    booting: true,
    needsSetup: false,
    route: 'guests',
    search: '',

    // Страница управления одним сервером (#server/<vmid>)
    serverVmid: null,
    serverLoaded: false,
    serverStats: null,
    serverTf: 'hour',
    serverConn: null,
    serverTab: 'info',

    loginForm: { username: '', password: '', password2: '', code: '' },
    loginError: '',
    loginBusy: false,
    loginTwofa: false,     // показан шаг ввода кода подтверждения
    loginRecovery: false,  // вместо кода из приложения вводят резервный код

    // Двухфакторная авторизация в профиле
    twofa: null,               // { enabled, pending, recoveryLeft }
    twofaBusy: false,
    twofaSetup: null,          // { secret, otpauth } — ждёт подтверждения кодом
    twofaCode: '',
    twofaDisableCode: '',
    twofaRecoveryCodes: null,  // выданные коды: показываем один раз

    // Создание сервера (установка ОС)
    createDialog: false,
    createBusy: false,
    osImages: [],
    createForm: { templateVmid: null, hostname: 'my-server', cores: 1, memory: 1024, diskGb: 10, password: '', show: false, sshkeys: '', netMode: 'ports', ownerUsername: null },
    createResult: null,

    // Переустановка ОС
    reinstallDialog: false, reinstallBusy: false, reinstallTarget: null,
    reinstallForm: { templateVmid: null, password: '', sshkeys: '', show: false },
    // Данные подключения
    connDialog: false, connInfo: null,
    // Смена пароля
    passwordDialog: false, passwordBusy: false, passwordTarget: null,
    passwordForm: { username: 'root', password: '', show: false },
    // Редактирование сервера
    editDialog: false, editBusy: false, editTarget: null,
    editForm: { cores: 1, memory: 1024, diskGb: 10, ownerUsername: null, net_rate: null, traffic_gb: null, over_action: 'shape', snap_limit: 2, backup_limit: 2 },
    // Быстрое назначение владельца
    assignDialog: false, assignTarget: null, assignOwner: null,

    guests: [],
    nodes: [],
    storages: [],
    tasks: [],
    users: [],
    apiKeys: [],
    busyVm: null,
    refreshTimer: null,

    suspendDialog: false,
    suspendTarget: null,
    suspendReason: 'Не оплачено',

    userDialog: false,
    userForm: { isNew: true, username: '', password: '', role: 'user', vms: '' },
    roleItems: [
      { title: 'Клиент', value: 'user' },
      { title: 'Администратор', value: 'admin' },
    ],

    keyDialog: false,
    keyName: '',
    keyShowDialog: false,
    createdKey: '',

    confirmDialog: false,
    confirmText: '',
    confirmAction: null,

    // Диалог управления машиной
    vmDialog: false,
    vmTab: 'monitor',
    vmTarget: null,
    vmBusy: false,
    vmTaskRunning: false,
    vmStats: null,
    vmLimits: null,
    statsTimeframe: 'hour',
    limitsDialog: false,
    limitsForm: { snap_limit: 2, backup_limit: 2, net_rate: null, traffic_gb: null, over_action: 'shape' },
    snapshots: [],
    snapForm: { name: '', description: '' },
    backups: [],
    backupStorages: [],
    backupStorage: null,
    osTemplates: [],
    reinstallTpl: null,
    rescueActive: false,
    passForm: { username: 'root', password: '', show: false },

    // Шаблоны ОС (админ)
    tplDialog: false,
    tplForm: { name: '', type: 'qemu', archive: '', note: '' },
    archives: [],
    isos: [],
    // Windows-машины, где фоновая установка пароля Administrator провалилась
    winFailed: [],
    settings: { rescue_iso: '', vds_storage: 'vds', vds_format: 'auto' },
    auditLog: [],
    ipPool: [],
    ipPoolInput: '',
    serverIp: '',

    snack: { show: false, text: '', color: 'primary' },
  }),

  computed: {
    isAdmin() { return this.user && this.user.role === 'admin'; },
    // QR со ссылкой otpauth:// для приложения-аутентификатора.
    // Уровень коррекции M и светлое поле в 4 модуля — без quiet zone сканеры часто не читают.
    // Возвращает { src, px }: px подбирается так, чтобы модуль занимал целое число
    // пикселей (иначе при масштабировании соседние модули «слипаются»), а сам код
    // выходил примерно 280 px — этого хватает, чтобы навести телефон на экран.
    twofaQr() {
      if (!this.twofaSetup || !this.twofaSetup.otpauth) return null;
      const url = this.twofaSetup.otpauth;
      const border = 4;
      try {
        const dim = QR.encode(url, { ec: 'M' }).size + border * 2;
        const scale = Math.max(4, Math.round(280 / dim));
        return { src: QR.toDataUrl(url, { ec: 'M', border, scale }), px: dim * scale };
      } catch (e) {
        console.error('Не удалось построить QR', e);
        return null; // не страшно: ниже остаётся секрет для ручного ввода
      }
    },
    pageTitle() {
      if (this.route === 'server' && this.currentServer) return this.currentServer.name;
      return TITLES[this.route] || 'ProxFly';
    },
    // Выбранный сервер для страницы #server/<vmid>
    currentServer() {
      return (this.guests || []).find((g) => g.vmid === this.serverVmid) || null;
    },
    // Основные пункты — видны всем
    navMain() {
      return [
        { route: 'guests', title: 'Мои серверы', icon: 'mdi-server' },
        { route: 'profile', title: 'Профиль', icon: 'mdi-account-cog' },
      ];
    },
    // Админские разделы — в отдельном подменю «Админка»
    navAdmin() {
      if (!this.isAdmin) return [];
      return [
        { route: 'servers', title: 'Серверы', icon: 'mdi-server-plus' },
        { route: 'tasks', title: 'Задачи', icon: 'mdi-clock-outline' },
        { route: 'templates', title: 'Шаблоны ОС', icon: 'mdi-harddisk' },
        { route: 'ippool', title: 'IP-адреса', icon: 'mdi-ip-network' },
        { route: 'users', title: 'Пользователи', icon: 'mdi-account-group' },
        { route: 'apikeys', title: 'API-ключи', icon: 'mdi-key-variant' },
        { route: 'audit', title: 'Журнал', icon: 'mdi-text-box-search' },
      ];
    },
    clientOptions() {
      return (this.users || []).filter((u) => u.role === 'user').map((u) => ({ title: u.username, value: u.username }));
    },
    anyBusy() {
      return this.busyVm != null || this.createBusy || this.reinstallBusy || this.passwordBusy || this.editBusy || this.vmBusy || this.vmTaskRunning;
    },
    filteredGuests() {
      const q = (this.search || '').toLowerCase();
      const list = [...this.guests].sort((a, b) => a.vmid - b.vmid);
      if (!q) return list;
      return list.filter((g) => g.name.toLowerCase().includes(q) || String(g.vmid).includes(q));
    },
    dashStats() {
      const running = this.guests.filter((g) => g.status === 'running').length;
      const suspended = this.guests.filter((g) => g.suspended).length;
      return [
        { label: 'Узлов', value: this.nodes.length, color: '' },
        { label: 'Машин всего', value: this.guests.length, color: '' },
        { label: 'Запущено', value: running, color: '#3fb950' },
        { label: 'Заблокировано', value: suspended, color: suspended ? '#f85149' : '' },
      ];
    },
    guestHeaders() {
      return [
        { title: 'Машина', key: 'name', sortable: true },
        { title: 'Статус', key: 'status', sortable: true },
        { title: 'CPU', key: 'cpu', sortable: true },
        { title: 'RAM', key: 'mem', sortable: true },
        { title: 'Диск', key: 'disk', sortable: true },
        { title: 'Аптайм', key: 'uptime', sortable: true },
        { title: '', key: 'actions', sortable: false, align: 'end' },
      ];
    },
    taskHeaders() {
      return [
        { title: 'Тип', key: 'type' },
        { title: 'Объект', key: 'id' },
        { title: 'Узел', key: 'node' },
        { title: 'Пользователь', key: 'user' },
        { title: 'Начало', key: 'starttime' },
        { title: 'Статус', key: 'status' },
      ];
    },
    userHeaders() {
      return [
        { title: 'Пользователь', key: 'username' },
        { title: 'Роль', key: 'role' },
        { title: '2FA', key: 'totpEnabled' },
        { title: 'Машины (VMID)', key: 'vms', sortable: false },
        { title: 'Создан', key: 'createdAt' },
        { title: '', key: 'actions', sortable: false, align: 'end' },
      ];
    },
    keyHeaders() {
      return [
        { title: 'Название', key: 'name' },
        { title: 'ID', key: 'id' },
        { title: 'Создан', key: 'createdAt' },
        { title: '', key: 'actions', sortable: false, align: 'end' },
      ];
    },
    tplHeaders() {
      return [
        { title: 'Название', key: 'name' },
        { title: 'Тип', key: 'type' },
        { title: 'Архив', key: 'archive', sortable: false },
        { title: 'Примечание', key: 'note', sortable: false },
        { title: '', key: 'actions', sortable: false, align: 'end' },
      ];
    },
    auditHeaders() {
      return [
        { title: 'Когда', key: 'at' },
        { title: 'Кто', key: 'actor' },
        { title: 'Действие', key: 'action' },
        { title: 'VM', key: 'vmid' },
        { title: 'Детали', key: 'details', sortable: false },
      ];
    },
    compatibleTemplates() {
      if (!this.vmTarget) return [];
      return this.osTemplates.filter((t) => t.type === this.vmTarget.type);
    },
    backupStorageItems() {
      return this.backupStorages.map((s) => ({
        title: s.storage + (s.availGb != null ? ` (свободно ${s.availGb} ГБ)` : ''),
        value: s.storage,
      }));
    },
    archiveItems() {
      return this.archives
        .filter((a) => {
          const isLxc = /^vzdump-lxc/.test((a.volid || '').split('/').pop() || '');
          return this.tplForm.type === 'lxc' ? isLxc : !isLxc;
        })
        .map((a) => ({
          title: (a.volid || '').split('/').pop() + ` · ${this.fmtBytes(a.size)}`,
          value: a.volid,
        }));
    },
    isoItems() {
      return this.isos.map((i) => ({ title: (i.volid || '').split('/').pop(), value: i.volid }));
    },
  },

  async mounted() {
    try {
      const setup = await api('GET', '/api/setup/status');
      this.needsSetup = setup.needsSetup;
      if (!this.needsSetup) {
        const me = await api('GET', '/api/me').catch(() => null);
        if (me && me.user) this.enter(me.user);
      }
    } catch { /* сервер недоступен — останемся на логине */ }
    finally { this.booting = false; }
    window.addEventListener('hashchange', () => {
      if (this.user) this.navigate(location.hash.slice(1), false);
    });
    window.addEventListener('resize', () => {
      if (this.vmDialog && this.vmTab === 'monitor') this.renderCharts();
      if (this.route === 'server') this.renderServerCharts();
    });
  },

  watch: {
    vmDialog(open) {
      if (!open) { this.stopMonitor(); this.destroyCharts(); }
    },
    vmTab(tab) {
      if (tab === 'monitor') this.$nextTick(() => this.renderCharts());
      else this.destroyCharts();
    },
    route(nv, ov) {
      if (ov === 'server' && nv !== 'server') { this.stopServerMonitor(); this.destroyServerCharts(); }
      if (nv === 'server') this.initServerStats();
    },
  },

  methods: {
    /* ── Создание сервера (установка ОС) ── */
    osImgIcon(name) {
      const n = (name || '').toLowerCase();
      if (n.includes('ubuntu')) return 'mdi-ubuntu';
      if (n.includes('debian')) return 'mdi-debian';
      if (n.includes('cent') || n.includes('alma') || n.includes('rocky')) return 'mdi-redhat';
      if (n.includes('win')) return 'mdi-microsoft-windows';
      return 'mdi-linux';
    },
    osPretty(name) {
      const n = (name || '').toLowerCase();
      let m;
      if (n.includes('ubuntu')) {
        m = n.match(/(\d{2})[.\-]?(\d{2})/); // 2004 / 20-04 / 20.04 → 20.04
        return m ? `Ubuntu ${m[1]}.${m[2]}` : 'Ubuntu';
      }
      if (n.includes('debian')) {
        m = n.match(/(\d{1,2})/);
        return m ? `Debian ${m[1]}` : 'Debian';
      }
      if (n.includes('alma')) {
        m = n.match(/(\d{1,2})/);
        return m ? `AlmaLinux ${m[1]}` : 'AlmaLinux';
      }
      if (n.includes('rocky')) {
        m = n.match(/(\d{1,2})/);
        return m ? `Rocky Linux ${m[1]}` : 'Rocky Linux';
      }
      if (n.includes('cent')) {
        m = n.match(/(\d{1,2})/);
        return m ? `CentOS ${m[1]}` : 'CentOS';
      }
      if (n.includes('win')) {
        m = n.match(/(20\d{2})/); // winserver2019/2022/2025
        if (m) return `Windows Server ${m[1]}`;
        if (n.includes('11')) return 'Windows 11';
        if (n.includes('10')) return 'Windows 10';
        return 'Windows';
      }
      return name;
    },
    genPass() {
      const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
      const arr = new Uint32Array(16); crypto.getRandomValues(arr);
      return [...arr].map((x) => chars[x % chars.length]).join('');
    },
    async loadOsImages() {
      await this.guarded(async () => { this.osImages = await api('GET', '/api/os-images'); });
    },
    async openCreateDialog() {
      this.createForm = { templateVmid: null, hostname: 'my-server', cores: 1, memory: 1024, diskGb: 10, password: this.genPass(), show: true, sshkeys: '', netMode: 'ports', ownerUsername: null };
      this.createDialog = true;
      if (!this.users.length) this.guarded(async () => { this.users = await api('GET', '/api/users'); });
      await this.loadOsImages();
      if (this.osImages.length) this.createForm.templateVmid = this.osImages[0].vmid;
    },
    /* ── Переустановка / подключение / пароль ── */
    async openReinstallDialog(item) {
      this.reinstallTarget = item;
      this.reinstallForm = { templateVmid: null, password: this.genPass(), sshkeys: '', show: true };
      this.reinstallDialog = true;
      await this.loadOsImages();
      const same = this.osImages.filter((o) => o.type === item.type);
      if (same.length) this.reinstallForm.templateVmid = same[0].vmid;
    },
    submitReinstall() {
      const f = this.reinstallForm;
      if (!f.templateVmid) return this.toast('Выберите ОС', 'error');
      if (!f.password || f.password.length < 8) return this.toast('Пароль минимум 8 символов', 'error');
      this.confirmText = `Переустановить ОС на «${this.reinstallTarget.name}»? Все данные будут удалены.`;
      this.confirmAction = async () => {
        this.reinstallBusy = true;
        await this.guarded(async () => {
          const res = await api('POST', `/api/vms/${this.reinstallTarget.vmid}/reinstall`,
            { templateVmid: f.templateVmid, password: f.password, sshkeys: f.sshkeys });
          this.reinstallDialog = false;
          this.connInfo = { ssh: res.ssh, net: res.net, wan: res.wan };
          this.connDialog = true;
          this.toast('Сервер переустанавливается…', 'success');
          this.loadRoute(true);
        });
        this.reinstallBusy = false;
      };
      this.confirmDialog = true;
    },
    async openConnDialog(item) {
      this.connInfo = null;
      this.connDialog = true;
      await this.guarded(async () => {
        const r = await api('GET', `/api/vms/${item.vmid}/network`);
        const net = r.net;
        const isWin = !!(net && net.os === 'windows');
        const info = net
          ? (net.mode === 'ip'
            ? { mode: 'ip', public_ip: net.public_ip, os: net.os }
            : { mode: 'ports', ssh_port: net.ssh_port, port_base: net.port_base, port_count: net.port_count, rdp_port: net.rdp_port, os: net.os })
          : null;
        let ssh;
        if (!info) ssh = '—';
        else if (isWin) ssh = info.mode === 'ip' ? `RDP ${info.public_ip} · Administrator` : `RDP ${r.wan}:${info.rdp_port} · Administrator`;
        else ssh = info.mode === 'ip' ? `ssh root@${info.public_ip}` : `ssh root@${r.wan} -p ${info.ssh_port}`;
        this.connInfo = { ssh, net: info, wan: r.wan, isWin, winSetup: r.winSetup || null };
      });
    },
    openPasswordDialog(item) {
      // на странице Windows-сервера по умолчанию пользователь Administrator
      const win = !!(this.serverConn && this.serverConn.isWin && this.currentServer && this.currentServer.vmid === item.vmid)
        || !!(this.connInfo && this.connInfo.isWin && this.connInfo.net);
      this.passwordTarget = item;
      this.passwordForm = { username: win ? 'Administrator' : 'root', password: this.genPass(), show: true };
      this.passwordDialog = true;
    },
    async openEditDialog(item) {
      this.editTarget = item;
      if (!this.users.length) await this.guarded(async () => { this.users = await api('GET', '/api/users'); });
      const owner = this.users.find((u) => (u.vms || []).includes(item.vmid));
      this.editForm = {
        cores: item.maxcpu || 1,
        memory: Math.round((item.maxmem || 0) / 1048576) || 1024,
        diskGb: Math.round((item.disk || 0) / 1073741824) || 10,
        ownerUsername: owner ? owner.username : null,
        net_rate: null, traffic_gb: null, over_action: 'shape', snap_limit: 2, backup_limit: 2,
      };
      this.editDialog = true;
      await this.guarded(async () => {
        const l = await api('GET', `/api/vms/${item.vmid}/limits`);
        this.editForm.net_rate = l.net_rate ?? null;
        this.editForm.traffic_gb = l.traffic_gb ?? null;
        this.editForm.over_action = l.over_action || 'shape';
        this.editForm.snap_limit = l.snap_limit ?? 2;
        this.editForm.backup_limit = l.backup_limit ?? 2;
      });
    },
    async submitEdit() {
      const f = this.editForm;
      this.editBusy = true;
      await this.guarded(async () => {
        const res = await api('PUT', `/api/vms/${this.editTarget.vmid}`, {
          cores: f.cores, memory: f.memory, diskGb: f.diskGb, ownerUsername: f.ownerUsername || '',
        });
        // лимиты (скорость/трафик/снимки/бекапы) — тем же сохранением
        await api('PUT', `/api/vms/${this.editTarget.vmid}/limits`, {
          net_rate: f.net_rate, traffic_gb: f.traffic_gb, over_action: f.over_action,
          snap_limit: f.snap_limit, backup_limit: f.backup_limit,
        });
        this.editDialog = false;
        this.toast(res.rebootRequired ? 'Сохранено. vCPU/RAM применятся после перезагрузки' : 'Сохранено', 'success');
        this.loadRoute(true);
      });
      this.editBusy = false;
    },
    deleteServer(item) {
      this.confirmText = `Удалить сервер «${item.name}» (#${item.vmid}) НАВСЕГДА? Данные, IP и порты будут освобождены.`;
      this.confirmAction = () => this.guarded(async () => {
        this.busyVm = item.vmid;
        await api('DELETE', `/api/vms/${item.vmid}`);
        this.busyVm = null;
        this.toast(`Сервер #${item.vmid} удалён`, 'success');
        // если удаляли со страницы сервера — вернуться к списку
        if (this.route === 'server') this.navigate(this.isAdmin ? 'servers' : 'guests');
        else this.loadRoute(true);
      });
      this.confirmDialog = true;
    },
    async submitPassword() {
      const f = this.passwordForm;
      if (!f.password || f.password.length < 8) return this.toast('Пароль минимум 8 символов', 'error');
      this.passwordBusy = true;
      await this.guarded(async () => {
        await api('POST', `/api/vms/${this.passwordTarget.vmid}/password`, { username: f.username, password: f.password });
        this.passwordDialog = false;
        this.toast('Пароль изменён', 'success');
      });
      this.passwordBusy = false;
    },
    async createServer() {
      const f = this.createForm;
      if (!f.templateVmid) return this.toast('Выберите ОС', 'error');
      if (!f.password || f.password.length < 8) return this.toast('Пароль минимум 8 символов', 'error');
      this.createBusy = true;
      await this.guarded(async () => {
        const res = await api('POST', '/api/vms/create', {
          templateVmid: f.templateVmid, hostname: f.hostname,
          cores: f.cores, memory: f.memory, diskGb: f.diskGb, password: f.password,
          sshkeys: f.sshkeys, netMode: f.netMode, ownerUsername: f.ownerUsername,
        });
        this.createDialog = false;
        this.createResult = res; // покажем данные подключения
        this.loadRoute(true);
      });
      this.createBusy = false;
    },
    copyText(t) {
      navigator.clipboard?.writeText(t).then(() => this.toast('Скопировано', 'success')).catch(() => {});
    },
    // Владелец сервера по VMID (для админ-списка)
    ownerOf(vmid) {
      const u = (this.users || []).find((x) => (x.vms || []).includes(vmid));
      return u ? u.username : null;
    },
    // Прямая ссылка на страницу управления сервером (требует входа в панель)
    copyServerLink(item) {
      const url = `${location.origin}/#server/${item.vmid}`;
      this.copyText(url);
    },
    // Быстрое назначение владельца (админ)
    async openAssignDialog(item) {
      this.assignTarget = item;
      if (!this.users.length) await this.guarded(async () => { this.users = await api('GET', '/api/users'); });
      const owner = this.users.find((u) => (u.vms || []).includes(item.vmid));
      this.assignOwner = owner ? owner.username : null;
      this.assignDialog = true;
    },
    async submitAssign() {
      await this.guarded(async () => {
        await api('PUT', `/api/vms/${this.assignTarget.vmid}`, { ownerUsername: this.assignOwner || '' });
        this.assignDialog = false;
        this.toast(this.assignOwner ? `Сервер назначен ${this.assignOwner}` : 'Владелец снят', 'success');
        this.loadRoute(true);
      });
    },
    async addIps() {
      await this.guarded(async () => {
        const r = await api('POST', '/api/ippool', { addresses: this.ipPoolInput });
        this.toast(`Добавлено адресов: ${r.added}`, 'success');
        this.ipPoolInput = '';
        this.loadRoute(true);
      });
    },
    delIp(addr) {
      this.confirmText = `Удалить IP ${addr} из пула?`;
      this.confirmAction = () => this.guarded(async () => {
        await api('DELETE', `/api/ippool/${encodeURIComponent(addr)}`);
        this.loadRoute(true);
      });
      this.confirmDialog = true;
    },

    /* ── Утилиты ── */
    fmtBytes(b) {
      if (!b) return '0';
      const units = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'];
      let i = 0;
      while (b >= 1024 && i < units.length - 1) { b /= 1024; i++; }
      return b.toFixed(b >= 100 ? 0 : 1) + ' ' + units[i];
    },
    fmtUptime(sec) {
      if (!sec) return '—';
      const d = Math.floor(sec / 86400);
      const h = Math.floor((sec % 86400) / 3600);
      const m = Math.floor((sec % 3600) / 60);
      if (d > 0) return `${d}д ${h}ч`;
      if (h > 0) return `${h}ч ${m}м`;
      return `${m}м`;
    },
    statusRu(s) {
      return { running: 'работает', stopped: 'остановлена', paused: 'пауза' }[s] || s;
    },
    meterColor(pct) {
      return pct > 90 ? 'error' : pct > 75 ? 'warning' : 'primary';
    },
    nodeMeters(n) {
      const pct = (a, b) => (b ? Math.round((a / b) * 100) : 0);
      return [
        { label: `CPU (${n.maxcpu || '?'} ядер)`, pct: Math.round((n.cpu || 0) * 100),
          text: Math.round((n.cpu || 0) * 100) + '%' },
        { label: 'RAM', pct: pct(n.mem, n.maxmem),
          text: `${this.fmtBytes(n.mem)} / ${this.fmtBytes(n.maxmem)} · ${pct(n.mem, n.maxmem)}%` },
        { label: 'Диск (root)', pct: pct(n.disk, n.maxdisk),
          text: `${this.fmtBytes(n.disk)} / ${this.fmtBytes(n.maxdisk)} · ${pct(n.disk, n.maxdisk)}%` },
      ];
    },
    toast(text, color = 'primary') {
      this.snack = { show: true, text, color };
    },
    async guarded(fn, silent = false) {
      try {
        await fn();
      } catch (err) {
        if (err.status === 401 && this.user) return this.forceLogout();
        if (!silent) this.toast(err.message, 'error');
      }
    },

    /* ── Вход/выход ── */
    async doLogin() {
      this.loginError = '';
      this.loginBusy = true;
      try {
        const { username, password, password2, code } = this.loginForm;
        if (this.needsSetup) {
          if (password !== password2) throw new Error('Пароли не совпадают');
          await api('POST', '/api/setup', { username, password });
          this.needsSetup = false;
        }
        const payload = { username, password };
        // Второй шаг: код из приложения либо резервный код
        if (this.loginTwofa && (code || '').trim()) {
          if (this.loginRecovery) payload.recovery = code.trim();
          else payload.code = code.trim();
        }
        const { user } = await api('POST', '/api/login', payload);
        this.resetLoginForm();
        this.enter(user);
      } catch (err) {
        const needsCode = !!(err.data && err.data.twofa_required);
        if (needsCode && !this.loginTwofa) {
          // пароль верный, но нужен второй фактор — переходим ко второму шагу молча
          this.loginTwofa = true;
          this.loginForm.code = '';
        } else {
          this.loginError = err.message;
          if (needsCode) this.loginForm.code = '';
        }
      } finally {
        this.loginBusy = false;
      }
    },
    resetLoginForm() {
      this.loginForm = { username: '', password: '', password2: '', code: '' };
      this.loginTwofa = false;
      this.loginRecovery = false;
      this.loginError = '';
    },
    // «Назад» со второго шага — вернуться к вводу логина и пароля
    cancelTwofaLogin() {
      this.resetLoginForm();
    },
    enter(user) {
      this.user = user;
      this.navigate(location.hash.slice(1) || 'guests');
      clearInterval(this.refreshTimer);
      this.refreshTimer = setInterval(() => { if (!document.hidden) this.loadRoute(true); }, 10000);
      api('GET', '/api/wan').then((r) => { this.serverIp = r.wan; }).catch(() => {});
    },
    async doLogout() {
      await api('POST', '/api/logout').catch(() => {});
      this.forceLogout();
    },
    forceLogout() {
      clearInterval(this.refreshTimer);
      this.stopServerMonitor();
      this.destroyServerCharts();
      this.user = null;
      this.resetLoginForm();
      this.twofa = null;
      this.twofaSetup = null;
      this.twofaRecoveryCodes = null;
      this.twofaCode = '';
      this.twofaDisableCode = '';
    },

    /* ── Навигация и данные ── */
    navigate(raw, push = true) {
      const parts = String(raw || '').split('/');
      let routeName = parts[0];
      if (!TITLES[routeName]) routeName = 'guests';
      // клиенту доступны только «Мои серверы», профиль и страница его сервера
      if (!this.isAdmin && !['guests', 'server', 'profile'].includes(routeName)) routeName = 'guests';
      if (routeName === 'server') {
        const id = Number(parts[1]);
        if (id) this.serverVmid = id;
        if (!this.serverVmid) routeName = 'guests'; // нет vmid — на список
        else this.serverLoaded = false;
      }
      this.route = routeName;
      if (push) location.hash = routeName === 'server' ? `server/${this.serverVmid}` : routeName;
      this.loadRoute();
    },
    // Открыть страницу управления конкретным сервером
    openServer(item) {
      this.serverVmid = item.vmid;
      this.navigate(`server/${item.vmid}`);
    },
    // Инициализация страницы сервера: статистика сразу + данные подключения + автообновление
    initServerStats() {
      this.serverStats = null;
      this.serverConn = null;
      this.serverTf = 'hour';
      this.serverTab = 'info';
      this.vmLimits = null;
      this.loadServerStats();
      this.loadServerConn();
      this.loadServerLimits();
      this.startServerMonitor();
    },
    async loadServerLimits() {
      if (!this.serverVmid) return;
      await this.guarded(async () => {
        this.vmLimits = await api('GET', `/api/vms/${this.serverVmid}/limits`);
      }, true);
    },
    // Переключение вкладок страницы сервера — ленивая загрузка данных
    onServerTab(tab) {
      if (tab === 'info') { this.$nextTick(() => this.renderServerCharts()); return; }
      this.destroyServerCharts();
      if (tab === 'reinstall') this.prepServerReinstall();
      else if (tab === 'backups') this.loadServerBackups();
    },
    async prepServerReinstall() {
      if (!this.currentServer) return;
      this.reinstallTarget = this.currentServer;
      this.reinstallForm = { templateVmid: null, password: this.genPass(), sshkeys: '', show: true };
      await this.loadOsImages();
      const same = this.osImages.filter((o) => o.type === this.currentServer.type);
      if (same.length) this.reinstallForm.templateVmid = same[0].vmid;
    },
    async loadServerBackups() {
      if (!this.serverVmid) return;
      this.vmTarget = this.currentServer;
      await this.guarded(async () => {
        const [snaps, backups, storages, limits] = await Promise.all([
          api('GET', `/api/vms/${this.serverVmid}/snapshots`),
          api('GET', `/api/vms/${this.serverVmid}/backups`),
          api('GET', `/api/vms/${this.serverVmid}/backup-storages`),
          api('GET', `/api/vms/${this.serverVmid}/limits`),
        ]);
        this.snapshots = snaps.sort((a, b) => (b.snaptime || 0) - (a.snaptime || 0));
        this.backups = backups;
        this.backupStorages = storages;
        if (!this.backupStorage && storages.length) this.backupStorage = storages[0].storage;
        this.vmLimits = limits;
      });
    },
    async loadServerStats(silent = false) {
      if (!this.serverVmid) return;
      await this.guarded(async () => {
        this.serverStats = await api('GET', `/api/vms/${this.serverVmid}/stats?timeframe=${this.serverTf}`);
        if (this.route === 'server' && this.serverTab === 'info') this.$nextTick(() => this.renderServerCharts());
      }, silent);
    },
    async loadServerConn() {
      if (!this.serverVmid) return;
      await this.guarded(async () => {
        const r = await api('GET', `/api/vms/${this.serverVmid}/network`);
        const net = r.net;
        let ipv4 = null; let port = null; let mode = null; let rdpPort = null;
        // Тип ОС берём из vm_net (пишется при провижине). По наличию rdp_port судить
        // нельзя: у Windows с ВЫДЕЛЕННЫМ IP порт RDP не пробрасывается вовсе, и такой
        // машине панель показывала строку `ssh root@…`, которой там неоткуда взяться.
        const isWin = !!(net && net.os === 'windows');
        if (net) {
          mode = net.mode;
          if (net.mode === 'ip') { ipv4 = net.public_ip; } else { ipv4 = r.wan; port = net.ssh_port; rdpPort = net.rdp_port; }
        }
        let ssh;
        if (!net) ssh = '—';
        else if (isWin) ssh = mode === 'ip' ? `RDP ${ipv4} · Administrator` : `RDP ${ipv4}:${rdpPort} · Administrator`;
        else ssh = mode === 'ip' ? `ssh root@${ipv4}` : `ssh root@${ipv4} -p ${port}`;
        this.serverConn = {
          ssh, ipv4, port, rdpPort, mode, isWin,
          user: isWin ? 'Administrator' : 'root', wan: r.wan,
          // pending/failed установки пароля Administrator — показываем прямо в карточке
          winSetup: r.winSetup || null,
        };
      }, true);
    },
    renderServerCharts() {
      if (typeof uPlot === 'undefined') return;
      const rrd = (this.serverStats && this.serverStats.rrd) || [];
      if (!rrd.length) { this.destroyServerCharts(); return; }
      const t = rrd.map((r) => Math.round(r.time));
      const col = (k, mul = 1) => rrd.map((r) => (r[k] != null ? r[k] * mul : null));
      const fb = (v) => (v == null ? '--' : this.fmtBytes(v));
      const specs = [
        { ref: 'srvCpuChart', data: [t, col('cpu', 100)],
          series: [{ label: 'CPU', stroke: '#4f8cff', fill: 'rgba(79,140,255,.13)', value: (u, v) => (v == null ? '--' : v.toFixed(1) + ' %') }],
          yfmt: (v) => Math.round(v) + '%' },
        { ref: 'srvMemChart', data: [t, col('mem'), col('maxmem')],
          series: [{ label: 'RAM', stroke: '#7c5cff', fill: 'rgba(124,92,255,.13)', value: (u, v) => fb(v) },
                   { label: 'Максимум', stroke: '#6e7681', dash: [4, 4], value: (u, v) => fb(v) }],
          yfmt: fb },
        { ref: 'srvNetChart', data: [t, col('netin'), col('netout')],
          series: [{ label: 'Входящий', stroke: '#3fb950', fill: 'rgba(63,185,80,.10)', value: (u, v) => fb(v) + '/с' },
                   { label: 'Исходящий', stroke: '#d29922', value: (u, v) => fb(v) + '/с' }],
          yfmt: fb },
      ];
      if (!this._srvCharts) this._srvCharts = {};
      for (const s of specs) {
        let el = this.$refs[s.ref];
        el = Array.isArray(el) ? el[0] : el;
        if (!el) continue;
        const width = el.clientWidth || 520;
        const cur = this._srvCharts[s.ref];
        if (cur && this._srvChartTf === this.serverTf) { cur.setData(s.data); cur.setSize({ width, height: 150 }); continue; }
        if (cur) { try { cur.destroy(); } catch (e) { /* ignore */ } }
        const axis = { stroke: '#8b949e', grid: { stroke: 'rgba(255,255,255,.06)' }, ticks: { stroke: 'rgba(255,255,255,.09)' }, font: '11px sans-serif' };
        const opts = {
          width, height: 150,
          cursor: { y: false, points: { size: 6 } },
          legend: { live: true },
          scales: { x: { time: true } },
          axes: [axis, { ...axis, size: 62, values: (u, ticks) => ticks.map(s.yfmt) }],
          series: [
            { value: (u, ts) => (ts == null ? '--' : new Date(ts * 1000).toLocaleString('ru-RU')) },
            ...s.series.map((x) => ({ width: 2, points: { show: false }, ...x })),
          ],
        };
        this._srvCharts[s.ref] = new uPlot(opts, s.data, el);
      }
      this._srvChartTf = this.serverTf;
    },
    destroyServerCharts() {
      if (this._srvCharts) { for (const k in this._srvCharts) { try { this._srvCharts[k].destroy(); } catch (e) { /* ignore */ } } }
      this._srvCharts = {};
      this._srvChartTf = null;
    },
    startServerMonitor() {
      this.stopServerMonitor();
      this._srvMonitorTimer = setInterval(() => {
        if (document.hidden || this.route !== 'server') return;
        this.loadServerStats(true);
      }, 8000);
    },
    stopServerMonitor() { clearInterval(this._srvMonitorTimer); this._srvMonitorTimer = null; },
    async loadRoute(silent = false) {
      await this.guarded(async () => {
        switch (this.route) {
          // (обработка маршрутов ниже)
          case 'guests':
            this.guests = await api('GET', '/api/vms');
            break;
          case 'server': {
            // Страница одного сервера: обновляем список (для метрик/статуса) + владельцев (админу)
            this.guests = await api('GET', '/api/vms');
            if (this.isAdmin && !this.users.length) {
              this.users = await api('GET', '/api/users').catch(() => []);
            }
            this.serverLoaded = true;
            this.vmTarget = this.currentServer;
            if (this.serverStats && this.serverTab === 'info') this.$nextTick(() => this.renderServerCharts());
            break;
          }
          case 'servers': {
            // Админ: все ВМ + пользователи (для назначения владельца)
            const [guests, users] = await Promise.all([api('GET', '/api/vms'), api('GET', '/api/users')]);
            this.guests = guests;
            this.users = users;
            break;
          }
          case 'tasks':
            this.tasks = (await api('GET', '/api/tasks')).slice(0, 100);
            break;
          case 'users':
            this.users = await api('GET', '/api/users');
            break;
          case 'profile':
            this.twofa = await api('GET', '/api/2fa/status');
            break;
          case 'apikeys':
            this.apiKeys = await api('GET', '/api/apikeys');
            break;
          case 'templates': {
            // Кластерные шаблоны ОС (Ubuntu/Debian/Windows) + ISO для Rescue
            const [osImages, isos, settings, winFailed] = await Promise.all([
              api('GET', '/api/os-images'),
              api('GET', '/api/pve/isos'),
              api('GET', '/api/settings'),
              api('GET', '/api/winsetup/failed').catch(() => []),
            ]);
            this.osImages = osImages;
            this.isos = isos;
            this.settings = settings;
            this.winFailed = winFailed;
            break;
          }
          case 'audit':
            this.auditLog = await api('GET', '/api/audit');
            break;
          case 'ippool':
            this.ipPool = await api('GET', '/api/ippool');
            break;
        }
      }, silent);
    },

    /* ── Машины ── */
    async guestAction(item, action) {
      this.busyVm = item.vmid;
      const label = { start: 'Запуск', stop: 'Остановка', shutdown: 'Выключение', reboot: 'Перезагрузка' }[action] || action;
      const wantRunning = action === 'start';
      const wantStopped = action === 'stop' || action === 'shutdown';
      await this.guarded(async () => {
        await api('POST', `/api/vms/${item.vmid}/action`, { action });
        this.toast(`${label} сервера #${item.vmid}…`, 'primary');
        // ждём реальную смену статуса (для reboot — фиксированную паузу)
        for (let i = 0; i < 12; i++) {
          await new Promise((r) => setTimeout(r, 2000));
          await this.loadRoute(true);
          const g = this.guests.find((x) => x.vmid === item.vmid);
          if (action === 'reboot') { if (i >= 2) break; continue; }
          if (g && wantRunning && g.status === 'running') break;
          if (g && wantStopped && g.status === 'stopped') break;
        }
        this.toast(`Готово: ${label.toLowerCase()} #${item.vmid}`, 'success');
      });
      this.busyVm = null;
    },
    confirmStop(item) {
      this.confirmText = `Жёстко остановить ${item.name} (#${item.vmid})? Это как выдернуть шнур питания.`;
      this.confirmAction = () => this.guestAction(item, 'stop');
      this.confirmDialog = true;
    },
    confirmYes() {
      this.confirmDialog = false;
      if (this.confirmAction) this.confirmAction();
    },
    openSuspendDialog(item) {
      this.suspendTarget = item;
      this.suspendReason = 'Не оплачено';
      this.suspendDialog = true;
    },
    async suspend() {
      const vmid = this.suspendTarget.vmid;
      this.suspendDialog = false;
      await this.guarded(async () => {
        await api('POST', `/api/vms/${vmid}/suspend`, { reason: this.suspendReason });
        this.toast(`Машина #${vmid} заблокирована`, 'success');
        this.loadRoute(true);
      });
    },
    async unsuspend(item) {
      await this.guarded(async () => {
        await api('POST', `/api/vms/${item.vmid}/unsuspend`, {});
        this.toast(`Машина #${item.vmid} разблокирована и запускается`, 'success');
        this.loadRoute(true);
      });
    },

    /* ── Диалог управления машиной ── */
    osIcon(name) {
      const n = (name || '').toLowerCase();
      if (n.includes('ubuntu')) return 'mdi-ubuntu';
      if (n.includes('debian')) return 'mdi-debian';
      if (n.includes('cent') || n.includes('alma') || n.includes('rocky') || n.includes('rhel')) return 'mdi-redhat';
      if (n.includes('windows')) return 'mdi-microsoft-windows';
      if (n.includes('arch')) return 'mdi-arch';
      if (n.includes('fedora')) return 'mdi-fedora';
      return 'mdi-linux';
    },
    openConsole(item) {
      window.open(`/console.html?vmid=${item.vmid}`, '_blank', 'noopener');
    },
    async openVmDialog(item) {
      this.vmTarget = item;
      this.vmTab = 'monitor';
      this.reinstallTpl = null;
      this.snapshots = [];
      this.backups = [];
      this.vmStats = null;
      this.vmLimits = null;
      this.statsTimeframe = 'hour';
      this.passForm = { username: 'root', password: '', show: false };
      this.vmDialog = true;
      await this.loadVmData();
      this.$nextTick(() => this.renderCharts());
      this.startMonitor();
    },
    async loadVmData() {
      const vmid = this.vmTarget.vmid;
      await this.guarded(async () => {
        const [snaps, backups, storages, rescue, limits, stats] = await Promise.all([
          api('GET', `/api/vms/${vmid}/snapshots`),
          api('GET', `/api/vms/${vmid}/backups`),
          api('GET', `/api/vms/${vmid}/backup-storages`),
          (this.vmTarget.type === 'qemu' && this.isAdmin) ? api('GET', `/api/vms/${vmid}/rescue`) : Promise.resolve({ rescue: false }),
          api('GET', `/api/vms/${vmid}/limits`),
          api('GET', `/api/vms/${vmid}/stats?timeframe=${this.statsTimeframe}`),
        ]);
        this.snapshots = snaps.sort((a, b) => (b.snaptime || 0) - (a.snaptime || 0));
        this.backups = backups;
        this.backupStorages = storages;
        if (!this.backupStorage && storages.length) this.backupStorage = storages[0].storage;
        this.rescueActive = rescue.rescue;
        this.vmLimits = limits;
        this.vmStats = stats;
      });
    },
    async loadStats(silent = false) {
      await this.guarded(async () => {
        this.vmStats = await api('GET', `/api/vms/${this.vmTarget.vmid}/stats?timeframe=${this.statsTimeframe}`);
        if (this.vmTab === 'monitor') this.$nextTick(() => this.renderCharts());
      }, silent);
    },
    /* ── Интерактивные графики (uPlot): CPU / RAM / сеть ── */
    renderCharts() {
      if (typeof uPlot === 'undefined') return;
      const rrd = (this.vmStats && this.vmStats.rrd) || [];
      if (!rrd.length) { this.destroyCharts(); return; }
      const t = rrd.map((r) => Math.round(r.time));
      const col = (k, mul = 1) => rrd.map((r) => (r[k] != null ? r[k] * mul : null));
      const fb = (v) => (v == null ? '--' : this.fmtBytes(v));
      const specs = [
        { ref: 'cpuChart', tf: this.statsTimeframe, data: [t, col('cpu', 100)],
          series: [{ label: 'CPU', stroke: '#4f8cff', fill: 'rgba(79,140,255,.13)', value: (u, v) => (v == null ? '--' : v.toFixed(1) + ' %') }],
          yfmt: (v) => Math.round(v) + '%' },
        { ref: 'memChart', tf: this.statsTimeframe, data: [t, col('mem'), col('maxmem')],
          series: [{ label: 'RAM', stroke: '#7c5cff', fill: 'rgba(124,92,255,.13)', value: (u, v) => fb(v) },
                   { label: 'Максимум', stroke: '#6e7681', dash: [4, 4], value: (u, v) => fb(v) }],
          yfmt: fb },
        { ref: 'netChart', tf: this.statsTimeframe, data: [t, col('netin'), col('netout')],
          series: [{ label: 'Входящий', stroke: '#3fb950', fill: 'rgba(63,185,80,.10)', value: (u, v) => fb(v) + '/с' },
                   { label: 'Исходящий', stroke: '#d29922', value: (u, v) => fb(v) + '/с' }],
          yfmt: fb },
      ];
      if (!this._charts) this._charts = {};
      for (const s of specs) {
        let el = this.$refs[s.ref];
        el = Array.isArray(el) ? el[0] : el;
        if (!el) continue;
        const width = el.clientWidth || 520;
        const cur = this._charts[s.ref];
        if (cur && this._chartTf === s.tf) { cur.setData(s.data); cur.setSize({ width, height: 150 }); continue; }
        if (cur) { try { cur.destroy(); } catch (e) { /* ignore */ } }
        const axis = { stroke: '#8b949e', grid: { stroke: 'rgba(255,255,255,.06)' }, ticks: { stroke: 'rgba(255,255,255,.09)' }, font: '11px sans-serif' };
        const opts = {
          width, height: 150,
          cursor: { y: false, points: { size: 6 } },
          legend: { live: true },
          scales: { x: { time: true } },
          axes: [axis, { ...axis, size: 62, values: (u, ticks) => ticks.map(s.yfmt) }],
          series: [
            { value: (u, ts) => (ts == null ? '--' : new Date(ts * 1000).toLocaleString('ru-RU')) },
            ...s.series.map((x) => ({ width: 2, points: { show: false }, ...x })),
          ],
        };
        this._charts[s.ref] = new uPlot(opts, s.data, el);
      }
      this._chartTf = this.statsTimeframe;
    },
    destroyCharts() {
      if (this._charts) { for (const k in this._charts) { try { this._charts[k].destroy(); } catch (e) { /* ignore */ } } }
      this._charts = {};
      this._chartTf = null;
    },
    startMonitor() {
      this.stopMonitor();
      this._monitorTimer = setInterval(() => {
        if (document.hidden || !this.vmDialog || this.vmTab !== 'monitor') return;
        this.loadStats(true);
      }, 7000);
    },
    stopMonitor() { clearInterval(this._monitorTimer); this._monitorTimer = null; },
    deleteBk(b) {
      this.confirmText = `Удалить бекап ${(b.volid || '').split('/').pop()}?`;
      this.confirmAction = () => this.vmOp(
        () => api('POST', `/api/vms/${this.vmTarget.vmid}/backups/delete`, { volid: b.volid }).then(() => ({})),
        'Бекап удалён'
      );
      this.confirmDialog = true;
    },
    openLimitsDialog() {
      const l = this.vmLimits || {};
      this.limitsForm = {
        snap_limit: l.snap_limit ?? 2, backup_limit: l.backup_limit ?? 2,
        net_rate: l.net_rate ?? null, traffic_gb: l.traffic_gb ?? null, over_action: l.over_action || 'shape',
      };
      this.limitsDialog = true;
    },
    async submitLimits() {
      await this.guarded(async () => {
        await api('PUT', `/api/vms/${this.vmTarget.vmid}/limits`, this.limitsForm);
        this.limitsDialog = false;
        this.toast('Лимиты сохранены', 'success');
        this.loadVmData();
      });
    },
    /** Дождаться завершения задачи PVE и обновить данные диалога. */
    async waitTask(upid) {
      if (!upid || !this.vmTarget) return;
      this.vmTaskRunning = true;
      const node = this.vmTarget.node;
      for (let i = 0; i < 150; i++) {
        await new Promise((r) => setTimeout(r, 2000));
        const st = await api('GET', `/api/tasks/${node}/${encodeURIComponent(upid)}/status`).catch(() => null);
        if (!st || st.status !== 'running') {
          this.vmTaskRunning = false;
          if (st && st.exitstatus && st.exitstatus !== 'OK') {
            this.toast('Задача завершилась с ошибкой: ' + st.exitstatus, 'error');
          }
          if (this.vmDialog) this.loadVmData();
          else if (this.route === 'server') this.loadServerBackups();
          return;
        }
      }
      this.vmTaskRunning = false;
    },
    async vmOp(fn, okMsg) {
      this.vmBusy = true;
      let upid = null;
      await this.guarded(async () => {
        const res = await fn();
        upid = res.upid;
        if (okMsg) this.toast(okMsg, 'success');
      });
      this.vmBusy = false;
      if (upid) this.waitTask(upid);
    },
    createSnap() {
      const { name, description } = this.snapForm;
      if (!name) return this.toast('Укажите имя снимка', 'error');
      this.vmOp(
        () => api('POST', `/api/vms/${this.vmTarget.vmid}/snapshots`, { name, description }),
        `Снимок «${name}» создаётся`
      ).then(() => { this.snapForm = { name: '', description: '' }; });
    },
    rollbackSnap(s) {
      this.confirmText = `Откатить машину к снимку «${s.name}»? Текущее состояние будет потеряно.`;
      this.confirmAction = () => this.vmOp(
        () => api('POST', `/api/vms/${this.vmTarget.vmid}/snapshots/${encodeURIComponent(s.name)}/rollback`, {}),
        'Откат запущен'
      );
      this.confirmDialog = true;
    },
    deleteSnap(s) {
      this.confirmText = `Удалить снимок «${s.name}»?`;
      this.confirmAction = () => this.vmOp(
        () => api('DELETE', `/api/vms/${this.vmTarget.vmid}/snapshots/${encodeURIComponent(s.name)}`),
        'Снимок удаляется'
      );
      this.confirmDialog = true;
    },
    createBk() {
      this.vmOp(
        () => api('POST', `/api/vms/${this.vmTarget.vmid}/backups`, { storage: this.backupStorage }),
        'Бекап запущен'
      );
    },
    restoreBk(b) {
      this.confirmText = `Восстановить машину из бекапа ${(b.volid || '').split('/').pop()}? Текущие данные будут заменены.`;
      this.confirmAction = () => this.vmOp(
        () => api('POST', `/api/vms/${this.vmTarget.vmid}/restore`, { volid: b.volid }),
        'Восстановление запущено'
      );
      this.confirmDialog = true;
    },
    confirmReinstall() {
      const tpl = this.osTemplates.find((t) => t.id === this.reinstallTpl);
      this.confirmText = `Переустановить систему на «${tpl?.name}»? ВСЕ ДАННЫЕ машины будут удалены безвозвратно.`;
      this.confirmAction = () => this.vmOp(
        () => api('POST', `/api/vms/${this.vmTarget.vmid}/reinstall`, { templateId: this.reinstallTpl }),
        'Переустановка запущена'
      );
      this.confirmDialog = true;
    },
    toggleRescue(enable) {
      const run = () => this.vmOp(
        () => api('POST', `/api/vms/${this.vmTarget.vmid}/rescue`, { enable }),
        enable ? 'Rescue включается: машина перезагружается с ISO' : 'Выход из rescue: обычная загрузка'
      ).then(() => { this.rescueActive = enable; });
      if (enable) {
        this.confirmText = 'Машина будет перезагружена со спасательного ISO. Продолжить?';
        this.confirmAction = run;
        this.confirmDialog = true;
      } else run();
    },
    genPassword() {
      const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%+=';
      const arr = new Uint32Array(16);
      crypto.getRandomValues(arr);
      this.passForm.password = [...arr].map((x) => chars[x % chars.length]).join('');
      this.passForm.show = true;
    },
    async setPassword() {
      await this.guarded(async () => {
        this.vmBusy = true;
        await api('POST', `/api/vms/${this.vmTarget.vmid}/password`, {
          username: this.passForm.username, password: this.passForm.password,
        });
        this.toast('Пароль изменён', 'success');
      });
      this.vmBusy = false;
    },

    /* ── Шаблоны ОС (админ) ── */

    // Откуда взялся тип ОС шаблона — админу важно отличать «задано вручную» от догадки
    osSourceLabel(src) {
      return { manual: 'задано вручную', ostype: 'по ostype', name: 'по имени', default: 'по умолчанию' }[src] || src || '';
    },
    // Догадка по имени/умолчанию ненадёжна: подсвечиваем, чтобы админ подтвердил тип
    osSourceWeak(os) {
      return os.osSource === 'name' || os.osSource === 'default';
    },
    /**
     * Задать тип ОС шаблона. От него зависит ВЕСЬ провижин: Windows получает
     * Administrator + проброс RDP + пароль через guest agent, Linux — root + SSH +
     * vendor-сниппет cloud-init. Неверный тип = неработающая машина у клиента.
     */
    async setTemplateOs(os, value) {
      await this.guarded(async () => {
        await api('PUT', `/api/os-images/${os.vmid}/os`, { os: value || '' });
        this.toast(value
          ? `Шаблон #${os.vmid}: тип ОС — ${value === 'windows' ? 'Windows' : 'Linux'}`
          : `Шаблон #${os.vmid}: вернулось автоопределение`, 'success');
        this.loadRoute(true);
      });
    },
    openTplDialog() {
      this.tplForm = { name: '', type: 'qemu', archive: '', note: '' };
      this.tplDialog = true;
    },
    async saveTpl() {
      await this.guarded(async () => {
        await api('POST', '/api/ostemplates', this.tplForm);
        this.tplDialog = false;
        this.toast('Шаблон добавлен', 'success');
        this.loadRoute(true);
      });
    },
    deleteTpl(t) {
      this.confirmText = `Удалить шаблон «${t.name}»?`;
      this.confirmAction = () => this.guarded(async () => {
        await api('DELETE', `/api/ostemplates/${t.id}`);
        this.toast('Шаблон удалён', 'success');
        this.loadRoute(true);
      });
      this.confirmDialog = true;
    },
    async saveSettings() {
      await this.guarded(async () => {
        await api('PUT', '/api/settings', {
          rescue_iso: this.settings.rescue_iso || '',
          vds_storage: this.settings.vds_storage || 'vds',
          vds_format: this.settings.vds_format || 'auto',
        });
        this.toast('Настройки сохранены', 'success');
      });
    },

    /* ── Двухфакторная авторизация (профиль) ── */
    // Шаг 1: получить секрет. 2FA включится только после подтверждения кодом.
    async startTwofa() {
      this.twofaCode = '';
      this.twofaRecoveryCodes = null;
      this.twofaBusy = true;
      await this.guarded(async () => {
        this.twofaSetup = await api('POST', '/api/2fa/setup');
      });
      this.twofaBusy = false;
    },
    cancelTwofa() {
      this.twofaSetup = null;
      this.twofaCode = '';
    },
    // Шаг 2: подтвердить код и получить резервные коды
    async confirmTwofa() {
      const code = (this.twofaCode || '').trim();
      if (!/^\d{6}$/.test(code)) return this.toast('Введите 6 цифр из приложения', 'error');
      this.twofaBusy = true;
      await this.guarded(async () => {
        const res = await api('POST', '/api/2fa/enable', { code });
        this.twofaSetup = null;
        this.twofaCode = '';
        this.twofaRecoveryCodes = res.recovery;
        this.toast('Двухфакторная авторизация включена', 'success');
        await this.loadRoute(true);
      });
      this.twofaBusy = false;
    },
    // Выключение: 6 цифр — код из приложения, иначе считаем резервным кодом
    async disableTwofa() {
      const raw = (this.twofaDisableCode || '').trim();
      if (!raw) return this.toast('Введите код из приложения или резервный код', 'error');
      const payload = /^\d{6}$/.test(raw) ? { code: raw } : { recovery: raw };
      this.twofaBusy = true;
      await this.guarded(async () => {
        await api('POST', '/api/2fa/disable', payload);
        this.twofaDisableCode = '';
        this.twofaRecoveryCodes = null;
        this.toast('Двухфакторная авторизация выключена', 'success');
        await this.loadRoute(true);
      });
      this.twofaBusy = false;
    },
    copyRecoveryCodes() {
      this.copyText((this.twofaRecoveryCodes || []).join('\n'));
    },
    // Админ: снять 2FA клиенту, потерявшему телефон
    resetUserTwofa(u) {
      this.confirmText = `Сбросить двухфакторную авторизацию у «${u.username}»? ` +
        'После этого вход будет только по паролю, пока клиент не включит 2FA заново.';
      this.confirmAction = () => this.guarded(async () => {
        await api('POST', `/api/users/${encodeURIComponent(u.username)}/2fa/reset`);
        this.toast(`2FA у ${u.username} сброшена`, 'success');
        this.loadRoute(true);
      });
      this.confirmDialog = true;
    },

    /* ── Пользователи ── */
    openUserDialog(u) {
      this.userForm = u
        ? { isNew: false, username: u.username, password: '', role: u.role, vms: (u.vms || []).join(', ') }
        : { isNew: true, username: '', password: '', role: 'user', vms: '' };
      this.userDialog = true;
    },
    async saveUser() {
      const f = this.userForm;
      const vms = (f.vms || '').split(',').map((s) => Number(s.trim())).filter(Boolean);
      await this.guarded(async () => {
        if (f.isNew) {
          await api('POST', '/api/users', { username: f.username, password: f.password, role: f.role, vms });
        } else {
          const payload = { role: f.role, vms };
          if (f.password) payload.password = f.password;
          await api('PUT', `/api/users/${encodeURIComponent(f.username)}`, payload);
        }
        this.userDialog = false;
        this.toast('Сохранено', 'success');
        this.loadRoute(true);
      });
    },
    deleteUser(u) {
      this.confirmText = `Удалить пользователя ${u.username}?`;
      this.confirmAction = () => this.guarded(async () => {
        await api('DELETE', `/api/users/${encodeURIComponent(u.username)}`);
        this.toast('Пользователь удалён', 'success');
        this.loadRoute(true);
      });
      this.confirmDialog = true;
    },

    /* ── API-ключи ── */
    async createKey() {
      await this.guarded(async () => {
        const rec = await api('POST', '/api/apikeys', { name: (this.keyName || '').trim() });
        this.keyDialog = false;
        this.keyName = '';
        this.createdKey = rec.key;
        this.keyShowDialog = true;
        this.loadRoute(true);
      });
    },
    copyKey() {
      navigator.clipboard?.writeText(this.createdKey)
        .then(() => this.toast('Скопировано', 'success'))
        .catch(() => {});
    },
    deleteKey(k) {
      this.confirmText = `Отозвать ключ «${k.name}»? Интеграция перестанет работать.`;
      this.confirmAction = () => this.guarded(async () => {
        await api('DELETE', `/api/apikeys/${k.id}`);
        this.toast('Ключ отозван', 'success');
        this.loadRoute(true);
      });
      this.confirmDialog = true;
    },
  },
})
  .use(vuetify)
  .mount('#app');
