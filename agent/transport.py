"""TLS 1.2+ with normal CA/hostname validation AND mandatory certificate SHA-256 pin."""
import hashlib
import hmac
import http.client
import json
import ssl
from urllib.parse import urlsplit


class APIError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class Transport:
    def __init__(self, base_url, pin, *, ca_file=None):
        self.parsed = urlsplit(base_url.rstrip('/'))
        if (self.parsed.scheme != 'https' or not self.parsed.hostname or self.parsed.username or
                self.parsed.password or self.parsed.path not in {'', '/'} or self.parsed.query or self.parsed.fragment):
            raise ValueError('Agent requires HTTPS server origin without credentials or path')
        self.base_url = base_url.rstrip('/')
        self.pin = pin.replace(':', '').lower()
        if len(self.pin) != 64 or any(c not in '0123456789abcdef' for c in self.pin):
            raise ValueError('Supply trusted certificate SHA-256 pin (64 hexadecimal characters)')
        self.context = ssl.create_default_context(cafile=ca_file)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.access_token = None

    def verify_socket(self, socket):
        actual = hashlib.sha256(socket.getpeercert(binary_form=True)).hexdigest()
        if not hmac.compare_digest(actual, self.pin):
            raise ssl.SSLCertVerificationError('Pinned certificate mismatch')

    def request(self, method, path, data=None, *, authenticated=True):
        connection = http.client.HTTPSConnection(self.parsed.hostname, self.parsed.port or 443,
                                                  timeout=8, context=self.context)
        try:
            # Pin before the HTTP headers (including Authorization) leave the host.
            connection.connect()
            self.verify_socket(connection.sock)
            headers = {'Content-Type': 'application/json', 'Accept': 'application/json'}
            if authenticated:
                if not self.access_token:
                    raise APIError(401, 'Device not enrolled')
                headers['Authorization'] = 'Bearer ' + self.access_token
            payload = json.dumps(data, ensure_ascii=False).encode() if data is not None else None
            connection.request(method, path, body=payload, headers=headers)
            response = connection.getresponse()
            raw = response.read(2 * 1024 * 1024 + 1)
            if len(raw) > 2 * 1024 * 1024:
                raise APIError(502, 'Response too large')
            value = json.loads(raw) if raw else {}
            if response.status >= 400:
                raise APIError(response.status, str(value.get('detail', 'Request rejected')))
            return value
        finally:
            connection.close()

    @property
    def ws_url(self):
        return 'wss://' + self.parsed.netloc + '/ws'
