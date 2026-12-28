/* Parent controller: all persisted state comes from the authenticated server. */
const wsClient = new WSClient(APP_CONFIG.PARENT_WS_URL, 0);
const $ = id => document.getElementById(id);
const STATUS_LABELS = {eating:'Đang ăn',sleeping:'Đang ngủ',playing:'Đang chơi',studying:'Đang học',outside:'Ra ngoài',online:'Chưa cập nhật',offline:'Chưa cập nhật'};
const CATEGORY_LABELS = {educational:'Giáo dục',entertainment:'Giải trí',social:'Mạng xã hội',games:'Trò chơi',age_restricted:'Không phù hợp lứa tuổi',unclassified:'Chưa phân loại'};
const APP_GROUP_LABELS = {study:'Học tập',games:'Trò chơi',general:'Chung'};
const DAYS_OF_WEEK = ['T2', 'T3', 'T4', 'T5', 'T6', 'T7', 'CN'];
let kids = [];
let selectedPolicy = null;
let scheduleMatrix = Array.from({length: 7}, () => Array(48).fill(false));
let restrictedSites = [];
let appRules = [];
let policyLoadId = 0;
const selectedId = () => Number($('selected-child').value) || null;
const action = task => async event => {
  const button = event?.currentTarget;
  if (button?.tagName === 'BUTTON') button.disabled = true;
  try { await task(event); } catch (error) { showErrorAlert(error.message); }
  finally { if (button?.tagName === 'BUTTON') button.disabled = false; }
};
function childRequired() {
  const id = selectedId();
  if (!id) throw new Error('Hãy thêm hoặc chọn trẻ trước.');
  return id;
}
function appendEmpty(list, text = 'Chưa có dữ liệu.') { list.replaceChildren(Family.node('li', text)); }
function fillChildren(select, all = false) {
  const previous = select.value;
  select.replaceChildren();
  if (all) { const option = Family.node('option', 'Tất cả'); option.value = 'all'; select.append(option); }
  kids.forEach(kid => { const option = Family.node('option', kid.name); option.value = kid.id; select.append(option); });
  if ([...select.options].some(option => option.value === previous)) select.value = previous;
}
window.renderKidCards = function (data) {
  kids = data.filter(kid => Number.isInteger(kid.id) && kid.id > 0);
  const previous = selectedId();
  for (const id of ['msg-targets', 'selected-child', 'sched-kid-select']) fillChildren($(id));
  fillChildren($('new-site-kid'), true);
  if (previous && kids.some(k => k.id === previous)) $('selected-child').value = previous;
  $('sched-kid-select').value = $('selected-child').value;
  const grid = $('kid-cards-grid'); grid.replaceChildren();
  if (!kids.length) grid.append(Family.node('p', 'Chưa có trẻ. Thêm trẻ, tạo mã ghép rồi chạy agent để bắt đầu.'));
  kids.forEach(kid => {
    const card = Family.node('article', undefined, 'kid-card'); card.dataset.kidId = kid.id;
    const head = Family.node('div', undefined, 'kid-card-header'); head.append(Family.node('h3', kid.name));
    const status = Family.node('span', kid.online ? '● Trực tuyến' : '○ Ngoại tuyến', `status-pill ${kid.online ? 'online' : 'offline'}`); status.id = `kid-online-${kid.id}`; head.append(status);
    const badge = Family.node('div', '', 'restricted-badge hidden'); badge.id = `badge-restricted-${kid.id}`;
    const body = Family.node('div', undefined, 'kid-card-body');
    const state = Family.node('p', STATUS_LABELS[kid.status] || kid.status || 'Chưa cập nhật'); state.id = `kid-status-${kid.id}`;
    const activity = Family.node('p', [kid.activity, kid.domain].filter(Boolean).join(' · ') || 'Chưa có hoạt động'); activity.id = `kid-activity-${kid.id}`;
    const usage = Family.node('p', `Hôm nay: ${Family.minutes(kid.used_sec)}`); usage.id = `kid-quota-text-${kid.id}`;
    body.append(state, activity, usage);
    const controls = Family.node('div', undefined, 'kid-emergency-controls');
    [['Nhắn tin', () => targetKidInComposer(kid.id)], ['SOS', () => sendDirectKidSOS(kid.id)], ['Khóa ngay', () => sendQuickCommand(kid.id, 'lock')], ['Mở khóa', () => sendQuickCommand(kid.id, 'unlock')], ['+15 phút', () => sendQuickCommand(kid.id, 'add_time')]].forEach(([label, fn], index) => {
      const button = Family.node('button', label, 'btn btn-sm btn-light'); button.type = 'button';
      if (index === 0) button.id = `btn-msg-${kid.id}`;
      if (index === 1) button.id = `btn-sos-${kid.id}`;
      button.addEventListener('click', action(fn)); controls.append(button);
    });
    card.append(head, badge, body, controls); grid.append(card);
  });
  if (selectedId() && !selectedPolicy) refreshSelectedPolicy().catch(error => showErrorAlert(error.message));
};
window.updateKidStatus = function (id, status, online) {
  const element = $(`kid-status-${id}`); if (element && !['online','offline'].includes(status)) element.textContent = STATUS_LABELS[status] || status || 'Chưa cập nhật';
  if (online !== undefined || ['online', 'offline'].includes(status)) {
    const connected = online ?? status === 'online'; const pill = $(`kid-online-${id}`);
    if (pill) { pill.textContent = connected ? '● Trực tuyến' : '○ Ngoại tuyến'; pill.className = `status-pill ${connected ? 'online' : 'offline'}`; }
    if (connected) refreshDevices().catch(() => {});
  }
};
window.updateKidActivity = function (id, app, domain, used) {
  const element = $(`kid-activity-${id}`); if (element) element.textContent = [app, domain].filter(Boolean).join(' · ') || 'Không có hoạt động';
  if (used !== undefined && $(`kid-quota-text-${id}`)) $(`kid-quota-text-${id}`).textContent = `Hôm nay: ${Family.minutes(used)}`;
};
window.showRestrictedAlert = (id, domain) => {
  const badge = $(`badge-restricted-${id}`); if (badge) { badge.textContent = `Đã chặn: ${domain}`; badge.classList.remove('hidden'); }
  Family.banner(`Trẻ #${id}: truy cập ${domain} bị chặn theo chính sách.`);
};
window.showQuotaWarning = (id,data) => Family.banner(`Trẻ #${id}: ${data.message || 'Sắp hết hạn mức. Em cần lưu bài.'}`);
window.showErrorAlert = message => Family.banner(message || 'Thao tác chưa hoàn tất.', true);
window.showIncomingMessage = (id, text) => {
  const li = Family.node('li', `${id === 0 ? 'Phụ huynh' : `Trẻ #${id}`}: ${text}`);
  $('message-history').prepend(li);
};
window.showSOSAlert = id => {
  Family.banner(`🚨 SOS từ ${id === 0 ? 'phụ huynh' : `trẻ #${id}`}. Hãy liên lạc ngay.`, true);
  document.body.classList.add('sos-active');
  try { const context = new (window.AudioContext || window.webkitAudioContext)(); const tone = context.createOscillator(); tone.connect(context.destination); tone.frequency.value = 660; tone.start(); tone.stop(context.currentTime + 0.5); tone.onended = () => context.close(); } catch { /* The visual alert remains when the browser blocks sound. */ }
  setTimeout(() => document.body.classList.remove('sos-active'), 7000);
};
function targetKidInComposer(id) {
  [...$('msg-targets').options].forEach(option => { option.selected = Number(option.value) === id; }); $('msg-text').focus();
}
async function sendDirectKidSOS(id) { const result=await Family.api('/messages/sos', {method:'POST', body:{to:[id]}}); Family.banner(result.delivered>0?'Đã chuyển SOS tới trẻ được chọn.':'Thiết bị đang ngoại tuyến; chưa nhận được SOS. Hãy liên lạc trực tiếp.',result.delivered===0); }
async function sendQuickCommand(id, kind) {
  await Family.api('/commands', {method:'POST', body:{child_id:id,kind,data:kind === 'add_time' ? {seconds:900} : {}}});
  Family.banner('Đã xếp lệnh vào hàng đợi. Agent sẽ xác nhận khi áp dụng; thiết bị ngoại tuyến nhận lại khi kết nối.');
}
function initScheduleMatrix() {
  const table = $('schedule-matrix-table'); table.replaceChildren();
  const header = document.createElement('tr'); header.append(Family.node('th', 'Ngày'));
  for (let slot=0;slot<48;slot++) header.append(Family.node('th', slot%2===0 ? `${slot/2}h` : '30'));
  table.append(header);
  DAYS_OF_WEEK.forEach((day, row) => {
    const tr = document.createElement('tr'); tr.append(Family.node('th', day));
    for (let slot=0;slot<48;slot++) {
      const td = document.createElement('td'); td.className = `slot-cell ${scheduleMatrix[row][slot] ? 'allowed' : ''}`;
      const button = Family.node('button', scheduleMatrix[row][slot] ? '✓' : '·', 'schedule-toggle'); button.type='button';
      button.setAttribute('aria-label', `${day} ${String(Math.floor(slot/2)).padStart(2,'0')}:${slot%2 ? '30':'00'}`);
      button.setAttribute('aria-pressed', String(Boolean(scheduleMatrix[row][slot])));
      button.addEventListener('click', () => { scheduleMatrix[row][slot] = !scheduleMatrix[row][slot]; td.classList.toggle('allowed',scheduleMatrix[row][slot]); button.textContent=scheduleMatrix[row][slot]?'✓':'·'; button.setAttribute('aria-pressed',String(scheduleMatrix[row][slot])); });
      td.append(button); tr.append(td);
    }
    table.append(tr);
  });
}
function applySchedulePreset(mode) {
  scheduleMatrix = Array.from({length:7}, () => Array.from({length:48}, (_,slot) => mode === 'allow_all' || (mode === 'study_evening' && slot >= 38 && slot < 42)));
  initScheduleMatrix();
}
window.refreshSelectedPolicy = async function () {
  const id = selectedId(); if (!id) return;
  const sequence = ++policyLoadId; const result = await Family.api(`/policy?child_id=${id}`);
  if (sequence !== policyLoadId || id !== selectedId()) return;
  selectedPolicy = result.policy; scheduleMatrix = selectedPolicy.schedule.map(row => row.map(Boolean));
  $('quota-weekday').value = selectedPolicy.quota_weekday_min; $('quota-weekend').value = selectedPolicy.quota_weekend_min;
  $('quiet-start').value=selectedPolicy.quiet_hours.start;$('quiet-end').value=selectedPolicy.quiet_hours.end;
  const budgets = selectedPolicy.app_group_budgets_min || {};
  $('budget-study').value = budgets.study ?? '';
  $('budget-games').value = budgets.games ?? '';
  appRules = [...selectedPolicy.app_rules]; initScheduleMatrix(); renderApps();
  $('sched-kid-select').value = id;
};
function parseBudget(id) {
  const raw = $(id).value.trim();
  if (!raw) return null;
  const num = Number(raw);
  if (!Number.isInteger(num) || num < 0 || num > 1440) throw new Error('Ngân sách nhóm phải là số nguyên 0–1440 hoặc để trống.');
  return num;
}
async function savePolicy() {
  const id = childRequired(); if (!selectedPolicy) throw new Error('Chính sách đang tải. Hãy thử lại.');
  const payload = {...selectedPolicy, schedule:scheduleMatrix,app_rules:appRules,app_group_budgets_min:{study:parseBudget('budget-study'),games:parseBudget('budget-games')},quiet_hours:{start:$('quiet-start').value,end:$('quiet-end').value},quota_weekday_min:Number($('quota-weekday').value),quota_weekend_min:Number($('quota-weekend').value)};
  const managedDomains = new Set(restrictedSites.filter(site=>site.child_id===null || site.child_id===id).map(site=>site.domain));
  payload.restricted_sites = payload.restricted_sites.filter(domain=>!managedDomains.has(domain));
  delete payload.child_id; delete payload.version;
  const result = await Family.api(`/policy/${id}`, {method:'PUT',body:payload}); selectedPolicy=result.policy;
  Family.banner(`Đã lưu chính sách phiên bản ${selectedPolicy.version}. Agent nhận trong vòng 60 giây khi trực tuyến.`);
}
function renderApps() {
  const tbody = $('app-rules-tbody'); tbody.replaceChildren();
  appRules.forEach((rule,index) => {
    const tr = document.createElement('tr'); [rule.name,rule.action==='block'?'Chặn':'Cho phép',APP_GROUP_LABELS[rule.group || 'general'] || rule.group || 'Chung',rule.sha256].forEach(text=>tr.append(Family.node('td',text)));
    const td=document.createElement('td');const button=Family.node('button','Xóa','btn btn-sm btn-light');button.addEventListener('click',action(async()=>{appRules.splice(index,1);await savePolicy();renderApps();}));td.append(button);tr.append(td);tbody.append(tr);
  });
}
async function refreshSites() {
  restrictedSites = await Family.api('/restricted-sites'); const tbody=$('restricted-sites-tbody');tbody.replaceChildren();
  restrictedSites.forEach(site=>{
    const tr=document.createElement('tr'); [site.domain,CATEGORY_LABELS[site.category] || site.category,site.child_id === null ? 'Tất cả' : String(site.child_id)].forEach(text=>tr.append(Family.node('td',text)));
    const td=document.createElement('td');
    const edit=Family.node('button','Sửa','btn btn-sm btn-light');edit.addEventListener('click',action(async()=>{
      const domain=prompt('Tên miền mới (không nhập đường dẫn URL)',site.domain); if (!domain) return;
      await Family.api(`/restricted-sites/${site.id}`,{method:'PUT',body:{child_id:site.child_id,domain:domain.trim(),category:site.category}});await refreshSites();await refreshSelectedPolicy();
    }));
    const remove=Family.node('button','Xóa','btn btn-sm btn-light');remove.addEventListener('click',action(async()=>{await Family.api(`/restricted-sites/${site.id}`,{method:'DELETE'});await refreshSites();await refreshSelectedPolicy();}));td.append(edit,remove);tr.append(td);tbody.append(tr);
  });
}
window.refreshRequests = async function () {
  const requests=await Family.api('/requests');const target=$('kid-requests-list');target.replaceChildren();
  $('req-count-badge').textContent=requests.filter(row=>row.status==='pending').length;
  if (!requests.length) target.append(Family.node('p','Chưa có yêu cầu.'));
  requests.forEach(request=>{
    const item=Family.node('div',undefined,'request-item');item.append(Family.node('p',`Trẻ #${request.child_id} · ${request.created_at} · ${request.status}`));
    if(request.status==='pending') [true,false].forEach(approved=>{
      const button=Family.node('button',approved?'Cộng 15 phút':'Từ chối','btn btn-sm btn-light');button.addEventListener('click',action(async()=>{await Family.api(`/requests/${request.id}/resolve`,{method:'POST',body:{approved,seconds:900}});await refreshRequests();}));item.append(button);
    });target.append(item);
  });
};
window.renderReports = data => {
  $('rep-total-today').textContent=Family.minutes(data.total_today_sec);$('rep-total-week').textContent=Family.minutes(data.total_week_sec);$('rep-blocked-count').textContent=`${data.blocked_count || 0} lần`;
  const chart=$('weekly-bar-chart');chart.replaceChildren();const daily=data.daily || [];const max=Math.max(1,...daily.map(row=>row.duration_sec));
  daily.forEach(row=>{
    const col=Family.node('div',undefined,'bar-col');const bar=Family.node('div',Family.minutes(row.duration_sec),'bar-fill');bar.style.height=`${Math.max(2,row.duration_sec/max*100)}%`;bar.title=`${row.date}: ${Family.minutes(row.duration_sec)}`;col.append(bar,Family.node('span',row.date.slice(5)));chart.append(col);
  });
  for(const [id,rows,isDomain] of [['top10-apps-list',data.top_apps,false],['top10-domains-list',data.top_domains,true]]) {
    const list=$(id);list.replaceChildren();(rows || []).slice(0,10).forEach(row=>list.append(Family.node('li',`${row.subject} · ${isDomain?`${row.count} lượt`:Family.minutes(row.duration_sec)}`)));if(!list.children.length)appendEmpty(list);
  }
};
window.renderAuditLogs = logs => {
  const list=$('audit-log-list');list.replaceChildren();logs.forEach(row=>{
    const li=Family.node('li',`[${row.ts}] ${row.actor} · ${row.ip} · ${row.action}`);
    const details=document.createElement('details');details.append(Family.node('summary','Giá trị trước và sau'),Family.node('pre',JSON.stringify({old:row.old,new:row.new},null,2)));li.append(details);list.append(li);
  });if(!logs.length)appendEmpty(list);
};
async function refreshReports() { const id=selectedId();if(!id)return;const [report,audit]=await Promise.all([Family.api(`/reports?child_id=${id}&days=7`),Family.api(`/audit?child_id=${id}`)]);if(id===selectedId()){renderReports(report);renderAuditLogs(audit);} }
async function refreshDevices() {
  const list=$('device-list');list.replaceChildren();const devices=await Family.api('/devices');
  devices.forEach(device=>{const suffix = [device.revoked ? '(đã thu hồi)' : '', device.purge_pending ? '(đang chờ xóa bộ đệm)' : ''].filter(Boolean).join(' '); const li=Family.node('li',`Trẻ #${device.child_id} · ${device.id}${suffix ? ' ' + suffix : ''}`);if(!device.revoked){const button=Family.node('button','Thu hồi thiết bị','btn btn-sm btn-light');button.addEventListener('click',action(async()=>{await Family.api(`/devices/${device.id}/revoke`,{method:'POST',body:{}});await refreshDevices();}));li.append(button);}list.append(li);});
  if(!devices.length)appendEmpty(list,'Chưa có thiết bị được ghép.');
}
async function loadKids() { const children=await Family.api('/children');renderKidCards(children);if(wsClient.isConnected)wsClient.call('get_all_kids',{}); }
function setupTabs() { document.querySelectorAll('.tab-btn').forEach(button=>button.addEventListener('click',action(async()=>{document.querySelectorAll('.tab-btn').forEach(tab=>tab.classList.toggle('active',tab===button));document.querySelectorAll('.tab-content').forEach(tab=>tab.classList.toggle('active',tab.id===button.dataset.tab));if(button.dataset.tab==='tab-reports')await refreshReports();if(button.dataset.tab==='tab-requests')await refreshRequests();}))); }
document.addEventListener('DOMContentLoaded',async()=>{
  try {
    const session=await Family.loadSession();if(!['parent','admin'].includes(session.role)){location.href='kid.html';return;}
    const history=document.createElement('ul');history.id='message-history';history.setAttribute('aria-live','polite');$('msg-text').parentElement.parentElement.append(history);
    setupTabs();initScheduleMatrix();wsClient.connect();
    $('btn-logout').addEventListener('click',action(()=>Family.logout()));
    $('selected-child').addEventListener('change',action(async()=>{selectedPolicy=null;await Promise.all([refreshSelectedPolicy(),refreshReports()]);}));
    $('sched-kid-select').addEventListener('change',action(async()=>{$('selected-child').value=$('sched-kid-select').value;selectedPolicy=null;await refreshSelectedPolicy();}));
    $('child-form').addEventListener('submit',action(async event=>{event.preventDefault();await Family.api('/children',{method:'POST',body:{name:$('new-child-name').value.trim()}});$('new-child-name').value='';await loadKids();Family.banner('Đã thêm trẻ. Chọn trẻ rồi tạo mã ghép đôi.');}));
    $('child-account-form').addEventListener('submit',action(async event=>{event.preventDefault();await Family.api(`/children/${childRequired()}/account`,{method:'POST',body:{username:$('child-account-username').value.trim(),password:$('child-account-password').value}});$('child-account-password').value='';Family.banner('Đã tạo tài khoản chỉ xem dữ liệu của trẻ này.');}));
    $('btn-enroll-code').addEventListener('click',action(async()=>{const result=await Family.api('/enroll/code',{method:'POST',body:{child_id:childRequired()}});$('enroll-result').textContent=`Mã ghép đôi: ${result.code} · hết hạn ${new Date(result.expires_at).toLocaleString('vi-VN')}. Chỉ cung cấp cho agent trên máy trẻ.`;}));
    $('btn-select-all').addEventListener('click',()=>{[...$('msg-targets').options].forEach(option=>{option.selected=true;});});
    $('btn-send-msg').addEventListener('click',action(async()=>{const to=[...$('msg-targets').selectedOptions].map(option=>Number(option.value));const text=$('msg-text').value.trim();if(!to.length||!text)throw new Error('Chọn trẻ nhận và nhập lời nhắn.');if(wsClient.call('send_message',{to,text})){$('msg-text').value='';Family.banner('Đã gửi yêu cầu chuyển lời nhắn. Cảnh báo sẽ xuất hiện nếu trẻ ngoại tuyến.');}}));
    $('btn-broadcast-sos').addEventListener('click',()=>wsClient.call('broadcast_sos',{}));
    $('btn-add-site').addEventListener('click',action(async()=>{await Family.api('/restricted-sites',{method:'POST',body:{domain:$('new-site-domain').value.trim(),child_id:$('new-site-kid').value==='all'?null:Number($('new-site-kid').value),category:$('new-site-category').value}});$('new-site-domain').value='';await refreshSites();await refreshSelectedPolicy();}));
    $('btn-add-app').addEventListener('click',action(async()=>{childRequired();const name=$('new-app-name').value.trim();const sha256=$('new-app-sha').value.trim().toLowerCase();if(!name||!/^([a-f0-9]{64})$/.test(sha256))throw new Error('Nhập tên tiến trình và SHA-256 đủ 64 ký tự thập lục phân.');appRules.push({name,sha256,action:$('new-app-rule').value,group:$('new-app-group').value});await savePolicy();renderApps();$('new-app-name').value='';$('new-app-sha').value='';}));
    $('btn-save-budgets').addEventListener('click',action(savePolicy));
    document.querySelectorAll('[data-schedule-preset]').forEach(btn=>btn.addEventListener('click',()=>applySchedulePreset(btn.dataset.schedulePreset)));
    $('default-categories-box')?.addEventListener('toggle',action(async()=>{if(!$('default-categories-box').open)return;const rows=await Family.api('/categories');const counts={};rows.forEach(r=>{const key=`${CATEGORY_LABELS[r.category]||r.category} (${r.default_action==='block'?'chặn':'cho phép'})`;counts[key]=(counts[key]||0)+1;});$('default-categories-summary').textContent=`Tổng ${rows.length} miền: `+Object.entries(counts).map(([k,v])=>`${k}: ${v}`).join(' · ');}));
    $('btn-save-schedule').addEventListener('click',action(savePolicy));
    $('btn-export-csv').addEventListener('click',action(async()=>{location.href=`/reports/export?child_id=${childRequired()}`;}));
    $('btn-delete-all-data').addEventListener('click',action(async()=>{const id=childRequired();if(!confirm('Xóa toàn bộ lịch sử của trẻ này trên server và hàng đợi agent? Hành động này không thể hoàn tác.'))return;const result=await Family.api(`/children/${id}/data`,{method:'DELETE'});const extra=result.revoked_devices_require_local_erasure?` (${result.revoked_devices_require_local_erasure} thiết bị đã thu hồi cần xóa cục bộ thủ công.)`:'';Family.banner(`Đã xóa dữ liệu trên server. ${result.pending_devices ?? 0} thiết bị đang chờ xác nhận xóa bộ đệm khi kết nối.${extra}`);$('message-history').replaceChildren();await Promise.all([refreshReports(),refreshDevices()]);}));
    await Promise.all([loadKids(),refreshSites(),refreshRequests(),refreshDevices()]);
    const messages=await Family.api('/messages');messages.forEach(row=>showIncomingMessage(row.sender_id,row.text));
  } catch(error){showErrorAlert(error.message);}
});
window.addEventListener('pagehide',()=>wsClient.close());
