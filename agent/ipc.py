"""Loopback HTTP IPC. Every operation requires a machine generated local token.

Only two safe user-facing operations exist. Arbitrary enforcement changes,
configuration writes and parent commands are deliberately unavailable here.
"""
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading


class IPCServer:
    def __init__(self, runtime, token, port=8766):
        self.runtime, self.token = runtime, token
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                # Never trust browser-origin requests to the local bridge.
                if self.headers.get('Origin') or self.headers.get('Host') != f'127.0.0.1:{port}':
                    self.send_error(403)
                    return
                provided = self.headers.get('Authorization', '')
                if not hmac.compare_digest(provided, 'Bearer ' + owner.token):
                    self.send_error(403)
                    return
                try:
                    length = int(self.headers.get('Content-Length', '0'))
                    if not 0 < length <= 8192:
                        raise ValueError('Invalid body size')
                    payload = json.loads(self.rfile.read(length))
                    if not isinstance(payload, dict):
                        raise ValueError('Expected object')
                    if self.path == '/tick':
                        result = owner.runtime.ui_tick(payload)
                    elif self.path == '/rpc':
                        result = owner.runtime.send_rpc(payload.get('func'), payload.get('data', {}))
                    else:
                        self.send_error(404)
                        return
                    body = json.dumps(result, ensure_ascii=False).encode()
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json; charset=utf-8')
                    self.send_header('Content-Length', str(len(body)))
                    self.send_header('Cache-Control', 'no-store')
                    self.end_headers()
                    self.wfile.write(body)
                except (ValueError, TypeError, KeyError):
                    self.send_error(400)
                except Exception:
                    self.send_error(503)

        self.server = ThreadingHTTPServer(('127.0.0.1', port), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True, name='local-ipc')

    def start(self):
        self.thread.start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
