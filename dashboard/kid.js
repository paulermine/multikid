/* The native bridge owns device authentication. Browser child-view uses a scoped cookie. */
const nativeMode = new URLSearchParams(location.search).get('agent') === '1';
let wsClient = null;
let kidId = null;
let nativeReady = false;
let pollTimer = null;
let requestTimer = null;
let quietHours = null;
const $ = id => document.getElementById(id);
const router = new WSClient(APP_CONFIG.PARENT_WS_URL, 0, 'child-view');
window.refreshSelectedPolicy = () => runKid(async()=>{if(!nativeMode && kidId)quietHours=(await Family.api(`/policy?child_id=${kidId}`)).policy.quiet_hours;});
window.showRequestResolved = data => Family.banner(data.approved?'Bố mẹ đã đồng ý cộng giờ. Đồng hồ sẽ cập nhật khi agent áp dụng.':'Bố mẹ chưa đồng ý cộng thêm giờ lần này. Em có thể trao đổi bằng lời nhắn.');
window.showErrorAlert = message => Family.banner(message || 'Thao tác chưa hoàn tất.', true);
async function sendKid(func, data = {}) {
  if (nativeMode) {
    if (!nativeReady) throw new Error('Ứng dụng đang kết nối dịch vụ cục bộ.');
    const result = await window.pywebview.api.send_rpc(func, data);
    if (!result?.ok) throw new Error(result?.message || 'Chưa gửi được yêu cầu. Hãy thử lại khi kết nối.');
    return true;
  }
  if (!wsClient?.call(func, data)) throw new Error('Mất kết nối. Yêu cầu chưa gửi; em hãy thử lại sau.');
  return true;
}
async function runKid(task) { try { await task(); } catch(error) { showErrorAlert(error.message); } }
function reportKidStatus(status) { runKid(async()=>{await sendKid('status_update',{status});Family.banner('Đã gửi trạng thái của em tới bố mẹ.');}); }
function messageSound() {
  if (Family.inQuietHours(quietHours)) return;
  try { const context=new(window.AudioContext||window.webkitAudioContext)();const tone=context.createOscillator();const gain=context.createGain();gain.gain.value=0.08;tone.frequency.value=520;tone.connect(gain);gain.connect(context.destination);tone.start();tone.stop(context.currentTime+0.15);tone.onended=()=>context.close(); } catch { /* Visual message remains available. */ }
}
window.showIncomingMessage = (id, text) => {
  messageSound();
  const box=$('parent-messages');box.querySelector('.empty-msg')?.remove();
  const bubble=Family.node('div',undefined,'msg-bubble from-parent');bubble.append(Family.node('strong',id===0?'Bố mẹ: ':`Trẻ #${id}: `),Family.node('span',text));box.prepend(bubble);
};
window.showSOSAlert = id => {
  Family.banner(`🚨 SOS từ ${id===0?'bố mẹ':`trẻ #${id}`}. Hãy liên lạc ngay.`,true);
  document.body.classList.add('sos-active');setTimeout(()=>document.body.classList.remove('sos-active'),7000);
  try {const context=new(window.AudioContext||window.webkitAudioContext)();const tone=context.createOscillator();tone.connect(context.destination);tone.start();tone.stop(context.currentTime+0.5);tone.onended=()=>context.close();}catch { /* Visual alert is always available. */ }
};
window.showBlockExplanation = (subject, reason) => {
  $('block-banner-title').textContent=subject ? `🛡️ ${subject}` : '🛡️ Thông báo chính sách';
  $('block-banner-reason').textContent=reason || 'Đã chặn theo chính sách bố mẹ đã đặt. Em có thể xin thêm giờ bên dưới.';
  $('block-explanation-banner').classList.remove('hidden');
};
window.renderQuota = data => {
  if(data.quiet_hours)quietHours=data.quiet_hours;
  if(!Number.isFinite(data.remaining_sec) || !Number.isFinite(data.quota_sec))return;
  $('remaining-time-display').textContent=Family.minutes(Math.max(0,data.remaining_sec));
  const groups=[];
  if(data.group_budgets){for(const [k,label] of [['study','Học tập'],['games','Trò chơi']]){if(k in data.group_budgets){const used=Family.minutes(data.group_used?.[k]||0);const limit=data.group_budgets[k]===null?'không giới hạn':`${data.group_budgets[k]} phút`;groups.push(`${label}: ${used}/${limit}`);}}}
  const suffix=groups.length?` · ${groups.join(' · ')}`:'';
  $('kid-quota-label').textContent=`Hạn mức hôm nay: ${Family.minutes(data.quota_sec)} · Đã dùng ${Family.minutes(data.used_sec)}${suffix}`;
  $('kid-time-bar').style.width=`${data.quota_sec>0?Math.max(0,Math.min(100,data.remaining_sec/data.quota_sec*100)):0}%`;
};
window.renderKidUsage = data => {
  const list=$('kid-usage-list');list.replaceChildren();
  const summary=Family.node('li',`Hôm nay em dùng máy ${Family.minutes(data.total_today_sec)}. Tuần này: ${Family.minutes(data.total_week_sec)}.`);list.append(summary);
  (data.top_apps || []).forEach(row=>list.append(Family.node('li',`💻 ${row.subject}: ${Family.minutes(row.duration_sec)}`)));
  (data.top_domains || []).forEach(row=>list.append(Family.node('li',`🌐 ${row.subject}: ${row.count} lần tra cứu tên miền`)));
  list.append(Family.node('li',`🛡️ Số lần chặn trong báo cáo: ${data.blocked_count || 0}. Bố mẹ nhìn thấy cùng dữ liệu này.`));
};
window.renderKidAuditLogs = logs => {
  const list=$('kid-audit-list');list.replaceChildren();
  logs.forEach(row=>{
    const li=Family.node('li',`[${row.ts}] ${row.actor}: ${row.action} · ${row.ip}`);
    const details=document.createElement('details');details.append(Family.node('summary','Xem thay đổi'),Family.node('pre',JSON.stringify({old:row.old,new:row.new},null,2)));li.append(details);list.append(li);
  });
  if(!logs.length)list.append(Family.node('li','Chưa có thay đổi trong nhật ký.'));
};
window.clearKidDeletedData = () => {
  $('parent-messages').replaceChildren(Family.node('p', 'Chưa có tin nhắn mới...', 'empty-msg'));
  runKid(refreshTransparency);
  Family.banner('Dữ liệu hoạt động đã được xóa theo yêu cầu của bố mẹ.');
};
async function nativePoll() {
  if (!nativeReady) { pollTimer=setTimeout(nativePoll,700); return; }
  try {
    const state=await window.pywebview.api.read_events();kidId=state.kid_id;
    $('kid-name-display').textContent=state.child_name || (kidId ? `Người bạn đồng hành · Trẻ #${kidId}` : 'Người bạn đồng hành');
    router.updateStatusUI(Boolean(state.connected));
    for(const event of state.events || [])router.handleIncoming(event);
    if(state.quota)renderQuota(state.quota);
  } catch(error) { router.updateStatusUI(false);showErrorAlert('Chưa liên lạc được với dịch vụ cục bộ.'); }
  pollTimer=setTimeout(nativePoll,700);
}
async function refreshTransparency() {await sendKid('get_reports',{});await sendKid('get_audit',{});}
async function startNative() {
  if(nativeReady)return;nativeReady=true;
  nativePoll();
  runKid(refreshTransparency);
  requestTimer=setInterval(()=>runKid(refreshTransparency),30000);
}
document.addEventListener('DOMContentLoaded',async()=>{
  $('btn-close-block-banner')?.addEventListener('click',()=>$('block-explanation-banner').classList.add('hidden'));
  document.querySelectorAll('[data-status]').forEach(btn=>btn.addEventListener('click',()=>reportKidStatus(btn.dataset.status)));
  $('btn-sos-emergency').addEventListener('click',()=>runKid(async()=>{await sendKid('sos',{});Family.banner('Đã gửi yêu cầu SOS tới bố mẹ. Nếu cần giúp đỡ ngay, hãy gọi người lớn ở gần em.');}));
  $('btn-request-time').addEventListener('click',()=>runKid(async()=>{await sendKid('unlock_request',{});Family.banner('Đã gửi yêu cầu xin thêm giờ. Bố mẹ sẽ xem và trả lời.');}));
  $('kid-message-form').addEventListener('submit',event=>{event.preventDefault();runKid(async()=>{const text=$('kid-message-text').value.trim();if(!text)throw new Error('Em hãy nhập lời nhắn.');await sendKid('send_message',{to:[0],text});$('kid-message-text').value='';Family.banner('Đã gửi yêu cầu chuyển lời nhắn tới bố mẹ.');});});
  if(nativeMode) {
    if(window.pywebview?.api)startNative();else window.addEventListener('pywebviewready',startNative,{once:true});
    return;
  }
  try {
    const session=await Family.loadSession();
    if(session.role!=='child-view'){location.href='index.html';return;}
    if(!Number.isInteger(session.child_id)||session.child_id<1)throw new Error('Tài khoản chưa được gắn với trẻ.');
    kidId=session.child_id;quietHours=(await Family.api(`/policy?child_id=${kidId}`)).policy.quiet_hours;$('kid-name-display').textContent=`Người bạn đồng hành · Trẻ #${kidId}`;
    const logout=Family.node('button','Đăng xuất','btn btn-primary');logout.addEventListener('click',()=>runKid(()=>Family.logout()));$('kid-name-display').parentElement.append(logout);
    wsClient=new WSClient(APP_CONFIG.PARENT_WS_URL,kidId,'child-view');wsClient.connect();
    $('remaining-time-display').textContent='Xem đồng hồ trên máy của em';
    $('kid-quota-label').textContent='Trang minh bạch chỉ đọc báo cáo; bộ đếm do agent trên Windows cung cấp.';
    requestTimer=setInterval(()=>{if(wsClient.isConnected)runKid(refreshTransparency);},30000);
  } catch(error) {showErrorAlert(error.message);}
});
window.addEventListener('pagehide',()=>{clearTimeout(pollTimer);clearInterval(requestTimer);nativeReady=false;wsClient?.close();});
