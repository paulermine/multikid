# Dashboard and child transparency view

Run the FastAPI server from the project README and open `/dashboard/login.html` on that same HTTPS origin. A parent session loads the dashboard. A scoped child-view account loads `/dashboard/kid.html`. Parent accounts are created by the server seed command; parents can create a child's read-only account from the family setup panel.

The native Windows companion opens `kid.html?agent=1` and uses `pywebview.api.read_events()` and `send_rpc()`. The agent holds its own device credentials. Child identity is supplied by the authenticated session or native bridge, never by an editable URL parameter.

All displayed records come from the server or local agent. There is no mock fallback. An offline request is reported as undelivered. The parent view supports family messaging and SOS, enrollment, device revocation, weekday/weekend quotas, the keyboard-accessible 7×48 schedule, executable SHA-256 rules, restricted domains, extra-time requests, CSV export, reports and the shared audit log. The child view supports messages, status updates, SOS, requests and the same report/audit records. Ordinary incoming-message sounds respect quiet hours; SOS and mandatory policy explanations remain visible.

Credentials use HttpOnly server sessions. HTTP writes and WebSocket authentication use the session's CSRF token recovered through `/auth/me`. No device token is stored in browser storage. Untrusted names, messages, domains and audit values are rendered with `textContent`.

## Verified locally, 2026-11-14

- `node tests/test_dashboard.js`: 13 protocol and authentication boundary regression cases passed.
- JavaScript syntax checks passed for all five scripts.
- Real browser against disposable loopback FastAPI preview: parent login/logout, child creation, eight-character enrollment code, restricted-domain creation, quota save and reload, report and audit rendering passed.
- Child-view login/logout, own usage/audit display, status update, extra-time request, redirect away from the parent page, and denial of parent-only `/children` passed.
- Targeted SOS to an offline child reports that no client received it.
- Parent and child phone layouts were checked at a 390-pixel viewport; no body horizontal overflow. The schedule uses its own horizontal scrolling area.
- No JavaScript console errors occurred in those flows.

The native Windows service/tray, TLS deployment and actual DNS/application enforcement are separate target-environment checks. Browser verification does not establish those outcomes.
