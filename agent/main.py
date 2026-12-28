"""Windows enrollment CLI and explicit visible child companion UI."""
import argparse
import hashlib
import http.client
import ipaddress
import json
import logging
import os
from pathlib import Path
import platform
import secrets
import threading

from .foreground import sample_user_session
from .ipc import IPCServer
from .runtime import Runtime
from .store import Store
from .transport import Transport
from .tray import TrayIcon

ROOT = Path(__file__).resolve().parent.parent


def default_state_dir():
    return Path(os.getenv('PROGRAMDATA', str(ROOT / '.agent-state'))) / 'MultiKid'


def load_config(directory):
    config = json.loads((directory / 'config.json').read_text(encoding='utf-8-sig'))
    return Transport(config['server_url'], config['certificate_sha256'], ca_file=config.get('ca_file'))


def load_dns_upstream(directory):
    config = json.loads((directory / 'config.json').read_text(encoding='utf-8-sig'))
    return config.get('dns_upstream')


def load_dns_upstream_port(directory):
    config = json.loads((directory / 'config.json').read_text(encoding='utf-8-sig'))
    return config.get('dns_upstream_port', 53)


def serve(directory, stop_event=None):
    """LocalSystem service backend. It remains idle until the child UI is visible."""
    store = Store(directory)
    runtime = Runtime(store, load_config(directory), dns_upstream=load_dns_upstream(directory),
                      dns_upstream_port=load_dns_upstream_port(directory))
    token_file = directory / 'ipc-token.txt'
    if not token_file.exists():
        token_file.write_text(secrets.token_urlsafe(32), encoding='ascii')
    ipc = IPCServer(runtime, token_file.read_text(encoding='ascii').strip())
    runtime.start()
    ipc.start()
    try:
        (stop_event or threading.Event()).wait()
    except KeyboardInterrupt:
        pass
    finally:
        ipc.stop()
        runtime.stop()
        store.close()


class Api:
    def __init__(self, directory, tray=None):
        self.token = (directory / 'ipc-token.txt').read_text(encoding='ascii').strip()
        self.window = None
        self.tray = tray
        self.visible = False

    def _request(self, path, data):
        connection = http.client.HTTPConnection('127.0.0.1', 8766, timeout=3)
        try:
            connection.request('POST', path, json.dumps(data).encode(), {
                'Authorization': 'Bearer ' + self.token, 'Content-Type': 'application/json'})
            response = connection.getresponse()
            if response.status != 200:
                raise OSError('Local companion service unavailable')
            return json.loads(response.read(1024 * 1024))
        finally:
            connection.close()

    def _surface_alert(self, title, message):
        if self.tray:
            self.tray.notify(title, message)
        if self.window:
            try:
                self.window.restore()
                self.window.on_top = True
                self.window.on_top = False
            except Exception:
                pass

    def open_window(self):
        if self.window:
            try:
                self.window.restore()
                self.window.show()
                self.window.on_top = True
                self.window.on_top = False
            except Exception:
                pass

    def request_exit(self):
        self.visible = False
        if self.window:
            try:
                self.window.destroy()
            except Exception:
                pass

    def read_events(self):
        if not self.visible:
            return {'connected': False, 'sharing': False, 'events': []}
        try:
            data = self._request('/tick', sample_user_session())
            for event in data.get('events') or ():
                func = event.get('func')
                payload = event.get('data') or {}
                if func == 'quota_state' and self.tray:
                    self.tray.update(payload.get('remaining_sec'), data.get('connected', False))
                elif func == 'block_explanation':
                    subject = payload.get('subject') or 'Thông báo MultiKid'
                    self._surface_alert(subject, payload.get('reason') or '')
                elif func == 'quota_warning':
                    self._surface_alert('Cảnh báo thời gian sử dụng', payload.get('message') or 'Sắp hết thời gian.')
            return data
        except Exception:
            return {'connected': False, 'sharing': False, 'events': [
                {'id': -1, 'func': 'error_alert', 'data': {'message': 'Không kết nối được dịch vụ đồng hành. Theo dõi đã tạm dừng.'}}]}

    def send_rpc(self, func, data):
        try:
            return self._request('/rpc', {'func': func, 'data': data})
        except OSError:
            return {'ok': False, 'message': 'Dịch vụ đồng hành chưa hoạt động.'}

    def _shown(self):
        self.visible = True

    def _closed(self):
        self.visible = False


def main():
    parser = argparse.ArgumentParser(description='MultiKid visible Windows companion (DoAn01)')
    parser.add_argument('--state-dir', type=Path, default=default_state_dir())
    sub = parser.add_subparsers(dest='command', required=True)
    enroll = sub.add_parser('enroll', help='Run elevated, with parent present')
    enroll.add_argument('--server', required=True)
    enroll.add_argument('--pin', required=True, help='Trusted certificate SHA-256 fingerprint')
    enroll.add_argument('--ca', type=Path, required=True)
    enroll.add_argument('--code', required=True)
    enroll.add_argument('--dns-upstream', help='Optional IPv4 or IPv6 upstream DNS server')
    enroll.add_argument('--dns-upstream-port', type=int, default=53, help='Upstream DNS port (default: 53)')
    sub.add_parser('serve', help='Foreground service process for lab diagnostics')
    sub.add_parser('ui', help='Start visible child user window')
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    directory = args.state_dir.resolve()
    if args.command == 'enroll':
        if len(args.code) != 8:
            parser.error('Enrollment code must contain 8 characters')
        if not 1 <= args.dns_upstream_port <= 65535:
            parser.error('DNS upstream port must be from 1 to 65535')
        if args.dns_upstream:
            try:
                dns_address = ipaddress.ip_address(args.dns_upstream)
                args.dns_upstream = str(dns_address)
            except ValueError:
                parser.error('--dns-upstream must be an IPv4 or IPv6 address')
            mapped_loopback = (dns_address.version == 6 and dns_address.ipv4_mapped
                               and dns_address.ipv4_mapped.is_loopback)
            if (dns_address.is_loopback or mapped_loopback) and args.dns_upstream_port == 53:
                parser.error('Loopback upstream DNS must use a non-53 port because the proxy listens on port 53')
        transport = Transport(args.server, args.pin, ca_file=str(args.ca.resolve()))
        # Fingerprint is a one-way hash; no raw hardware identifiers are sent.
        fingerprint = hashlib.sha256((platform.node() + ':' + str(__import__('uuid').getnode())).encode()).hexdigest()
        credentials = transport.request('POST', '/enroll', {'code': args.code, 'fingerprint': fingerprint}, authenticated=False)
        directory.mkdir(parents=True, exist_ok=True)
        store = Store(directory)
        # Clear stale cached policy/events if re-enrolling on a previously used machine.
        store.invalidate_enrollment()
        store.set('credentials', credentials)
        store.close()
        config = {'server_url': args.server, 'certificate_sha256': args.pin,
                  'ca_file': str(args.ca.resolve()), 'dns_upstream_port': args.dns_upstream_port}
        if args.dns_upstream:
            config['dns_upstream'] = args.dns_upstream
        (directory / 'config.json').write_text(json.dumps(config, indent=2), encoding='utf-8')
        (directory / 'ipc-token.txt').write_text(secrets.token_urlsafe(32), encoding='ascii')
        print('Enrolled device', credentials['device_id'], 'for child', credentials['child_id'])
    elif args.command == 'serve':
        serve(directory)
    else:
        if os.name != 'nt':
            parser.error('The child companion requires Windows')
        import webview
        page = ROOT / 'dashboard' / 'kid.html'
        if not page.is_file():
            raise FileNotFoundError(f'Child companion page is missing: {page}')
        # Pass an absolute local path without file:// so pywebview serves it over
        # loopback and scopes its static root to the dashboard directory.
        api = Api(directory)
        tray = TrayIcon(on_open=api.open_window, on_exit=api.request_exit)
        try:
            tray.start()
        except Exception as exc:
            logging.error('Cannot display visible tray icon; refusing hidden mode: %s', exc)
            raise SystemExit(1)
        api.tray = tray
        api.window = webview.create_window('MultiKid · Đồng hành minh bạch', str(page) + '?agent=1', js_api=api,
                                           width=1000, height=800, min_size=(420, 600))
        api.window.events.shown += api._shown
        api.window.events.closed += api._closed
        try:
            webview.start(gui='edgechromium', debug=False)
        finally:
            api.visible = False
            tray.stop()


if __name__ == '__main__':
    main()
