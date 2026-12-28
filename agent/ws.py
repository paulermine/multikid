"""Authenticated reconnecting WebSocket. No tokens are transmitted before pin validation."""
import json
import logging
import queue
import threading

LOG = logging.getLogger(__name__)


class WSClient:
    def __init__(self, transport, credentials, on_message, *, on_auth_error=None):
        self.transport, self.credentials, self.on_message = transport, credentials, on_message
        self.on_auth_error = on_auth_error
        self.stop_event = threading.Event()
        self.outbox = queue.Queue(maxsize=64)
        self.connected = False
        self.thread = None

    def start(self):
        self.thread = threading.Thread(target=self._run, daemon=True, name='agent-websocket')
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout=3)

    def send(self, func, data):
        if not self.connected:
            return False
        try:
            self.outbox.put_nowait({'id': self.credentials()['child_id'], 'func': func, 'data': data})
            return True
        except queue.Full:
            return False

    def _run(self):
        from websockets.exceptions import ConnectionClosed
        from websockets.sync.client import connect
        backoff = 2.0
        while not self.stop_event.is_set():
            token_used = self.transport.access_token
            auth_failed = False
            try:
                with connect(self.transport.ws_url, ssl=self.transport.context, open_timeout=5,
                             close_timeout=1, proxy=None, max_size=1_000_000) as stream:
                    self.transport.verify_socket(stream.socket)
                    creds = self.credentials()
                    token_used = self.transport.access_token
                    stream.send(json.dumps({'id': creds['child_id'], 'func': 'hello', 'data': {
                        'role': 'kid', 'device_id': creds['device_id'], 'token': token_used}}))
                    ack = json.loads(stream.recv(timeout=5))
                    if not isinstance(ack, dict) or ack.get('func') != 'hello_ack':
                        auth_failed = True
                        raise ValueError('WebSocket hello was not acknowledged')
                    self.connected = True
                    backoff = 2.0
                    while not self.stop_event.is_set():
                        try:
                            message = self.outbox.get_nowait()
                        except queue.Empty:
                            message = None
                        if message:
                            stream.send(json.dumps(message, ensure_ascii=False))
                        try:
                            raw = stream.recv(timeout=0.2)
                        except TimeoutError:
                            continue
                        value = json.loads(raw)
                        if isinstance(value, dict) and type(value.get('id')) is int and isinstance(value.get('func'), str):
                            self.on_message(value)
            except ConnectionClosed as error:
                rcvd = getattr(error, 'rcvd', None)
                if rcvd and rcvd.code == 1008:
                    auth_failed = True
                LOG.info('WebSocket closed (%s)', rcvd.code if rcvd else 'eof')
            except Exception as error:
                LOG.info('WebSocket disconnected (%s)', type(error).__name__)
            finally:
                self.connected = False
                while not self.outbox.empty():
                    try:
                        self.outbox.get_nowait()
                    except queue.Empty:
                        break
            if self.stop_event.is_set():
                break
            if auth_failed and self.on_auth_error:
                try:
                    self.on_auth_error(token_used)
                    if not self.stop_event.is_set():
                        self.stop_event.wait(0.5)
                        backoff = 2.0
                        continue
                except Exception as error:
                    LOG.info('WebSocket credential refresh deferred (%s)', type(error).__name__)
            self.stop_event.wait(backoff)
            backoff = min(backoff * 2.0, 10.0)
