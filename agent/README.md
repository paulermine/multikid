# Windows companion — installation and technical notes

For the beginner Windows 10 setup, follow the root [README](../README.md). These notes describe the Windows companion for maintainers and testers.

Requirements: Python 3.11 or newer, Windows 10 x64, and Edge WebView2. Python must be installed **for all users**, normally under `C:\Program Files`; a per-user Python under `C:\Users\<name>\AppData` cannot be used by the LocalSystem service or a different child login. The installer checks for this and stops with an explanation. This implementation deliberately does **not** collect browser URLs, page paths, window titles, screenshots, or keystrokes. DNS activity reports only a registrable domain; foreground reports only executable basename.

## Install with a parent present

1. Put the project in a dedicated administrator-controlled folder, e.g. `C:\multikid`. Follow the root README to install Python for all users, create `.venv`, and install `requirements-dev.txt`. Do not run from a ZIP or VirtualBox shared folder.
2. Obtain the server CA certificate and its SHA-256 **leaf certificate** fingerprint over a trusted channel. Do not accept a fingerprint fetched from an untrusted connection. The server certificate must include the hostname used in `--server`.
3. Parent creates a child and a pairing code (8 characters, ten minutes) on the dashboard.

```powershell
.\.venv\Scripts\python.exe -m agent.main enroll --server https://SERVER:8000 --ca C:\MultiKidCerts\ca.crt --pin THE_64_HEX_LEAF_CERT_PIN --code ABCD1234
.\agent\install.ps1 -ConfigureDns
```

`--dns-upstream IPv4_OR_IPv6` and `--dns-upstream-port PORT` optionally set the resolver used for allowed queries. Without an explicit resolver, the agent uses the saved adapter DNS when available, then falls back to `1.1.1.1`.

4. Sign in as the child (standard user, **not Administrator**) and start the visible companion:

```powershell
.\.venv\Scripts\python.exe -m agent.main ui
```

The logon task starts it on later logins. The Windows Service runs as LocalSystem with recovery restarts. The child window runs as the user, serves only the dashboard files through pywebview's built-in loopback HTTP server, exchanges only a bounded sample over `127.0.0.1:8766` with a random local token, and exposes a limited pywebview bridge. Config/cache live in `%ProgramData%\MultiKid`; only SYSTEM/Administrators may write. The IPC token alone is readable by Users; it cannot authorize policy changes or parent actions. The install script restricts the entire dedicated source folder to read/execute for Users.

`python -m agent.main serve` runs the service interactively for diagnostics. Never run both the installed service and this command together.

## Visible operation

The window says what is collected, shows remaining time, messages, block reasons, requests, usage and audit. A visible tray icon is implemented; it opens the window and displays connection/quota status and alerts. The child window must remain open. Closing it or losing its heartbeat for ten seconds stops activity collection, application control and the local DNS listener. This follows the assignment's no-hidden-agent rule. The service restores the administrator-recorded adapter DNS when the window disappears and on service shutdown/startup recovery, then closes the listener. When the visible window returns, it restarts the listener before configuring loopback DNS. If Windows refuses an adapter change, a parent-readable error is shown and the Windows lab checklist requires checking the adapter manually.

A child who controls their account can close the visible UI or spoof the loopback sample after reading the IPC token. That limitation follows the explicit anti-stalkerware requirement and is included in the threat model; OS administration is required for stronger process authenticity. Never install on an adult's computer without informed consent.

## Implemented behavior

- Server-bound enrollment, expiring access and rotating refresh tokens; normal TLS CA/hostname validation **plus** mandatory leaf certificate pin, checked before sending HTTP authorization or WebSocket hello.
- HMAC-SHA256 verification on canonical JSON, child binding and rollback rejection before caching policies. Seven-day offline fail-closed choice. Across an offline reboot, retain the cached trusted calendar and used quota; continuously running monotonic time can advance a new day, while authenticated server time corrects it on reconnect. Moving the wall clock cannot create a new budget.
- One-second monotonic actual-use counter; locked desktop or idle >=300s does not consume quota. Separate weekday/weekend quotas; 7×48 schedule; warnings at 10/5/1 minutes, then 60-second save-work grace before quota lock. Schedule/parent lock has no quota grace and is checked every second. Service disconnects the interactive session to lock it. Physical Windows verification is still required.
- Foreground executable samples from the visible user session; elapsed app chunks every 30s. App blocking checks executable SHA-256 even if renamed. An allow list requires name **and** hash; background system components are excluded from allow-list termination. Blocks produce a child-readable reason before termination.
- Loopback UDP/TCP DNS proxy, suffix matching, six-category CSV defaults, SafeSearch CNAME answers and NXDOMAIN for known DoH endpoints/canary. `-ConfigureDns` records adapter DNS and configures loopback. System administration, browser DoH policy and VPN controls remain necessary against bypasses. No HTTPS URL interception.
- SQLite WAL encrypted local events and state using AES-GCM; machine key DPAPI-protected on Windows. Retry uses a durable batch UUID and identical payload until acknowledged. Delete command clears encrypted queue/history before acknowledgement and before uploads resume. Acknowledged commands are deduplicated so reconnect cannot add time twice. Local usage counters are retained for enforcement, but application/domain history is deleted.
- Heartbeat every 60 seconds, urgent commands over authenticated WebSocket; reconnect processes deletion before uploading events. Server aggregate screen time enforces shared child quota across devices online; simultaneous offline devices remain a documented limitation.
- If the server rejects the refresh token (revoked device or expired enrollment), the agent erases cached activity, credentials and policy, restores adapter DNS and stops monitoring. Revoked/offline machines cannot confirm a wipe to the server until an administrator checks them; the dashboard must keep that status pending.
- Ninety-day automatic local event retention. WebSocket status, parent messages, SOS, requests and transparent reports/audit pass through the shared UI bridge.

## Legitimate uninstall

Elevated PowerShell on the child's machine:

```powershell
.\agent\uninstall.ps1
```

Enter the owning parent's username/password locally. The pinned server verifies ownership, revokes tokens and audits uninstall before local service removal. The script restores saved adapter DNS, removes the logon task and deletes local cache. An offline administrator can always remove software through Windows; no anti-removal stealth is provided.

## Tests and target checks

`python -m unittest tests.test_agent -v` runs the core tests. Windows service startup/recovery, ACLs, idle/locked input desktop, session lock, executable termination, native UI and DNS adapter changes still require the Windows lab. Core test results alone do not prove Windows acceptance. See `docs/WINDOWS_ACCEPTANCE.md` for evidence to collect.

For a safe DNS demo after installation, open the visible child window and use `nslookup blocked-test.example 127.0.0.1`, `nslookup www.google.com 127.0.0.1`, and the supplied safe CSV suites. Never use real adult domains as test data.
