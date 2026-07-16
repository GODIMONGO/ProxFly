/* ProxFly Cloud — минимальный UI control plane (vanilla). */
'use strict';
const $ = (s) => document.querySelector(s);
const state = { user: null, services: [], templates: [], tariffs: [], timer: null };

async function api(method, url, body) {
  const o = { method, headers: {} };
  if (body !== undefined) { o.headers['Content-Type'] = 'application/json'; o.body = JSON.stringify(body); }
  const res = await fetch(url, o);
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && !url.endsWith('/login') && !url.endsWith('/me')) { showLogin(); throw new Error('Сессия истекла'); }
  if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
  return data;
}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function toast(msg, kind='') { const e=document.createElement('div'); e.className='toast '+kind; e.textContent=msg; $('#toast-root').appendChild(e); setTimeout(()=>e.remove(),4000); }
function osIcon(name){const n=(name||'').toLowerCase();if(n.includes('ubuntu'))return '🟠';if(n.includes('debian'))return '🔴';return '🐧';}

function showLogin(){ clearInterval(state.timer); $('#app').classList.add('hidden'); $('#login').classList.remove('hidden'); }
function showApp(){ $('#login').classList.add('hidden'); $('#app').classList.remove('hidden'); $('#who').textContent=state.user.username+' · '+state.user.role; load(); state.timer=setInterval(load,5000); }

$('#login-form').addEventListener('submit', async (e)=>{
  e.preventDefault(); const err=$('#lerr'); err.classList.add('hidden');
  try{ const {user}=await api('POST','/api/login',{username:$('#lu').value.trim(),password:$('#lp').value}); state.user=user; showApp(); }
  catch(ex){ err.textContent=ex.message; err.classList.remove('hidden'); }
});
$('#logout').addEventListener('click', async ()=>{ await api('POST','/api/logout').catch(()=>{}); state.user=null; showLogin(); });
$('#new-vm').addEventListener('click', openCreate);

async function load(){
  try{
    const [svcs,tmpls,tariffs]=await Promise.all([api('GET','/api/services'),api('GET','/api/os-templates'),api('GET','/api/tariffs')]);
    state.services=svcs; state.templates=tmpls; state.tariffs=tariffs; render();
  }catch{}
}

function stateBadge(s){
  if(s.state==='active') return s.power==='running'?'<span class="badge b-run">работает</span>':'<span class="badge b-stop">остановлен</span>';
  if(s.state==='provisioning'||s.state==='ordered') return '<span class="badge b-prov"><span class="spin"></span> установка ОС…</span>';
  if(s.state==='suspended') return '<span class="badge b-err">заблокирован</span>';
  if(s.state==='error') return '<span class="badge b-err">ошибка</span>';
  if(s.state==='terminated') return '<span class="badge b-stop">удалён</span>';
  return '<span class="badge b-stop">'+esc(s.state)+'</span>';
}

function render(){
  const list=state.services.filter(s=>s.state!=='terminated');
  if(!list.length){ $('#list').innerHTML='<div class="empty"><div class="big">☁️</div>Серверов пока нет — нажмите «Создать сервер»</div>'; return; }
  const tmap=Object.fromEntries(state.templates.map(t=>[t.id,t]));
  $('#list').innerHTML='<div class="grid">'+list.map(s=>{
    const tpl=tmap[s.template_id];
    const os=tpl?tpl.display_name:'—';
    const running=s.state==='active'&&s.power==='running';
    const busy=s.state==='provisioning'||s.state==='ordered';
    let acts='';
    if(s.state==='active'){
      acts=running
        ? `<button class="btn btn-sm" data-pw="stop" data-id="${s.id}">⏻ Стоп</button>
           <button class="btn btn-sm" data-pw="reboot" data-id="${s.id}">↻ Ребут</button>
           <button class="btn btn-sm btn-p" data-con="${s.id}">🖥 Консоль</button>`
        : `<button class="btn btn-sm btn-p" data-pw="start" data-id="${s.id}">▶ Запустить</button>`;
    }
    return `<div class="vm">
      <h3>${osIcon(os)} ${esc(s.hostname||('vm-'+(s.vmid||'')))}</h3>
      <div class="meta">${esc(os)} · ${s.vmid?('#'+s.vmid):'—'} ${s.node?('· '+esc(s.node)):''}</div>
      <div>${stateBadge(s)}</div>
      <div class="meta" style="margin-top:10px">IP: <span class="mono">${esc(s.ip||'—')}</span></div>
      ${s.state==='error'?`<div class="meta" style="color:var(--rd)">${esc(s.last_error||'')}</div>`:''}
      <div class="acts">${acts||(busy?'<span class="meta">ВМ создаётся, обычно меньше минуты…</span>':'')}</div>
    </div>`;
  }).join('')+'</div>';

  document.querySelectorAll('[data-pw]').forEach(b=>b.addEventListener('click',async()=>{
    b.disabled=true;
    try{ await api('POST',`/api/services/${b.dataset.id}/power`,{action:b.dataset.pw}); toast('Команда отправлена','ok'); setTimeout(load,1500);}catch(e){toast(e.message,'er');b.disabled=false;}
  }));
  document.querySelectorAll('[data-con]').forEach(b=>b.addEventListener('click',()=>{
    window.open('/console.html?id='+b.dataset.con,'_blank','noopener');
  }));
}
function openCreate(){
  const tmpls=state.templates, tariffs=state.tariffs;
  if(!tmpls.length||!tariffs.length){ toast('Нет доступных ОС или тарифов','er'); return; }
  let selTpl=tmpls[0].id;
  const root=$('#modal-root');
  root.innerHTML=`<div class="ov"><div class="card modal">
    <h2 style="font-size:18px;margin-bottom:16px">Новый сервер</h2>
    <div class="field"><label>Операционная система</label>
      <div class="os" id="os-opts">${tmpls.map(t=>`<div class="opt${t.id===selTpl?' sel':''}" data-t="${t.id}"><span class="ic">${osIcon(t.display_name)}</span>${esc(t.display_name)}</div>`).join('')}</div>
    </div>
    <div class="field"><label>Тариф</label><select id="c-tariff">${tariffs.map(t=>`<option value="${t.id}">${esc(t.name)} — ${t.vcpu} vCPU / ${t.mem_mb}МБ / ${t.disk_gb}ГБ</option>`).join('')}</select></div>
    <div class="field"><label>Имя хоста</label><input id="c-host" value="my-server" placeholder="my-server"></div>
    <div class="field"><label>Пароль root (мин. 8)</label><input id="c-pass" type="text" value=""></div>
    <div style="display:flex;gap:10px;justify-content:flex-end;margin-top:6px">
      <button class="btn" id="c-cancel">Отмена</button>
      <button class="btn btn-p" id="c-ok">Создать и установить</button>
    </div>
  </div></div>`;
  root.querySelectorAll('.opt').forEach(o=>o.addEventListener('click',()=>{selTpl=+o.dataset.t;root.querySelectorAll('.opt').forEach(x=>x.classList.toggle('sel',x===o));}));
  root.querySelector('#c-cancel').onclick=()=>root.innerHTML='';
  root.querySelector('#c-ok').onclick=async()=>{
    const tpl=tmpls.find(t=>t.id===selTpl);
    const pass=root.querySelector('#c-pass').value;
    if(pass.length<8){toast('Пароль минимум 8 символов','er');return;}
    try{
      await api('POST','/api/services',{cluster_id:tpl.cluster_id,tariff_id:+root.querySelector('#c-tariff').value,template_id:selTpl,hostname:root.querySelector('#c-host').value.trim(),ciuser:'root',cipassword:pass});
      root.innerHTML=''; toast('Сервер создаётся, ОС устанавливается…','ok'); load();
    }catch(e){toast(e.message,'er');}
  };
}

(async function(){
  try{
    const setup=await api('GET','/api/setup/status');
    if(setup.needsSetup){ $('#login-sub').textContent='Первый запуск — создайте администратора'; $('#lbtn').textContent='Создать администратора';
      $('#login-form').onsubmit=async(e)=>{e.preventDefault();try{await api('POST','/api/setup',{username:$('#lu').value.trim(),password:$('#lp').value});const {user}=await api('POST','/api/login',{username:$('#lu').value.trim(),password:$('#lp').value});state.user=user;showApp();}catch(ex){$('#lerr').textContent=ex.message;$('#lerr').classList.remove('hidden');}};
      return showLogin();
    }
    const me=await api('GET','/api/me').catch(()=>null);
    if(me&&me.user){state.user=me.user;return showApp();}
  }catch{}
  showLogin();
})();
