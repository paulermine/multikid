/** Version 1 compatibility envelope; sender identity is verified by the server. */
class WSClient {
  constructor(url, senderId = 0, role = 'parent') {
    this.url = url;
    this.senderId = senderId;
    this.role = role;
    this.ws = null;
    this.isConnected = false;
    this.closed = false;
    this.reconnectTimer = null;
  }
  connect() {
    if (this.closed) return;
    this.ws = new WebSocket(this.url);
    this.ws.onopen = () => {
      this.isConnected = true;
      this.updateStatusUI(true);
      this.call('hello', {role: this.role, csrf_token: Family.session?.csrf_token});
      if (this.role === 'parent') this.call('get_all_kids', {});
      else { this.call('get_reports', {}); this.call('get_audit', {}); }
    };
    this.ws.onmessage = event => this.handleIncoming(event.data);
    this.ws.onerror = () => this.ws.close();
    this.ws.onclose = event => {
      this.isConnected = false;
      this.updateStatusUI(false);
      if (event?.code === 1008) { Family.banner('Phiên kết nối không còn hợp lệ. Hãy đăng nhập lại.', true); Family.loadSession().catch(() => {}); }
      if (!this.closed) this.reconnectTimer = setTimeout(() => this.connect(), 3000);
    };
  }
  close() { this.closed = true; clearTimeout(this.reconnectTimer); this.ws?.close(); }
  call(func, data = {}) {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      if (window.showErrorAlert) window.showErrorAlert('Chưa kết nối. Lời nhắn chưa được gửi; hãy thử lại sau khi kết nối.');
      return false;
    }
    this.ws.send(JSON.stringify({id: this.senderId, func, data}));
    return true;
  }
  handleIncoming(raw) {
    let msg;
    try { msg = typeof raw === 'string' ? JSON.parse(raw) : raw; } catch { return; }
    if (!msg || !Number.isInteger(msg.id) || typeof msg.func !== 'string' || msg.data === null || typeof msg.data !== 'object') return;
    const {id, func, data} = msg;
    const run = (name, ...args) => { if (typeof window[name] === 'function') window[name](...args); };
    switch (func) {
      case 'error_alert': if (id === -1) run('showErrorAlert', data.message); break;
      case 'all_kids_data': if (Array.isArray(data)) run('renderKidCards', data); break;
      case 'status_changed': run('updateKidStatus', id, data.status, data.online); break;
      case 'kid_activity': run('updateKidActivity', id, data.app, data.domain, data.used_sec); break;
      case 'restricted_alert': run('showRestrictedAlert', id, data.domain); break;
      case 'incoming_message': run('showIncomingMessage', id, data.text); break;
      case 'sos_alert': run('showSOSAlert', id); break;
      case 'reports_data': run('renderReports', data); run('renderKidUsage', data); break;
      case 'audit_data': run('renderAuditLogs', data); run('renderKidAuditLogs', data); break;
      case 'quota_state': run('renderQuota', data); break;
      case 'block_explanation': run('showBlockExplanation', data.subject, data.reason); break;
      case 'quota_warning': run('showQuotaWarning', id, data); run('showBlockExplanation', 'Thời gian sử dụng', data.message || 'Sắp hết giờ; em hãy lưu bài.'); break;
      case 'request_added': run('refreshRequests'); break;
      case 'request_resolved': run('showRequestResolved', data); run('refreshRequests'); break;
      case 'policy_changed': run('refreshSelectedPolicy'); break;
      case 'data_deleted': run('clearKidDeletedData'); break;
    }
  }
  updateStatusUI(connected) {
    const dot = document.getElementById('conn-status-dot');
    const text = document.getElementById('conn-status-text');
    if (dot) dot.className = `status-dot ${connected ? 'green' : 'red'}`;
    if (text) text.textContent = connected ? 'Đã kết nối' : 'Mất kết nối · đang thử lại';
  }
}
