/* One origin for HTTPS, cookie sessions, and WSS. Device secrets never enter a URL. */
const APP_CONFIG = Object.freeze({
  API_BASE_URL: '',
  PARENT_WS_URL: `${location.protocol === 'https:' ? 'wss:' : 'ws:'}//${location.host}/ws`,
});
const Family = {
  session: null,
  async api(path, options = {}) {
    const method = options.method || 'GET';
    const headers = {...options.headers};
    if (options.body !== undefined) headers['Content-Type'] = 'application/json';
    if (!['GET', 'HEAD'].includes(method) && this.session?.csrf_token) headers['X-CSRF-Token'] = this.session.csrf_token;
    const response = await fetch(APP_CONFIG.API_BASE_URL + path, {...options, method, headers, credentials: 'same-origin', body: options.body === undefined ? undefined : JSON.stringify(options.body)});
    if (response.status === 401 && path !== '/auth/login') {
      location.href = 'login.html';
      throw new Error('Phiên đã hết hạn. Vui lòng đăng nhập lại.');
    }
    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      throw new Error(typeof data.detail === 'string' ? data.detail : 'Yêu cầu chưa thực hiện được. Hãy kiểm tra dữ liệu và thử lại.');
    }
    return response.status === 204 ? null : response.json();
  },
  async loadSession() { this.session = await this.api('/auth/me'); return this.session; },
  async logout() { await this.api('/auth/logout', {method: 'POST', body: {}}); location.href = 'login.html'; },
  inQuietHours(hours, date = new Date()) {
    if (!hours || !/^\d{2}:\d{2}$/.test(hours.start) || !/^\d{2}:\d{2}$/.test(hours.end)) return true;
    const minute = value => { const [hour, min] = value.split(':').map(Number); return hour * 60 + min; };
    const now = date.getHours() * 60 + date.getMinutes(); const start = minute(hours.start); const end = minute(hours.end);
    return start === end || (start < end ? now >= start && now < end : now >= start || now < end);
  },
  minutes(seconds) { return `${Math.round(Number(seconds || 0) / 6) / 10} phút`; },
  node(tag, text, className) {
    const element = document.createElement(tag);
    if (text !== undefined) element.textContent = text;
    if (className) element.className = className;
    return element;
  },
  banner(message, error = false) {
    const target = document.getElementById('system-banner');
    if (target) { target.textContent = message; target.classList.remove('hidden'); target.classList.toggle('error', error); }
  },
};
