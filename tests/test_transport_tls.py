"""Actual local TLS handshakes; no external service and no Windows acceptance claim."""
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import ssl
import subprocess
import sys
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from agent.transport import Transport
from server.__main__ import tls_context_factory


@pytest.fixture(scope='module')
def tls_server(tmp_path_factory):
    root = Path(__file__).resolve().parent.parent
    directory = tmp_path_factory.mktemp('lab-certs')
    result = subprocess.run([sys.executable, str(root / 'scripts/create_lab_certificate.py'),
                             '--host', '127.0.0.1', '--host', 'localhost', '--out', str(directory)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    cert = x509.load_pem_x509_certificate((directory / 'server.crt').read_bytes())
    pin = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    received = []
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            received.append(self.headers.get('Authorization'))
            raw = json.dumps({'status': 'ok'}).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
    class TLSServer(ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            # Wrong-pin clients deliberately close before HTTP begins. Suppress
            # that expected network disconnect, while surfacing unrelated errors.
            if not isinstance(sys.exception(), (ConnectionResetError, BrokenPipeError, ssl.SSLError)):
                super().handle_error(request, client_address)
    server = TLSServer(('127.0.0.1', 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(directory / 'server.crt'), str(directory / 'server.key'))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f'https://127.0.0.1:{server.server_address[1]}', pin, directory, received
    server.shutdown()
    server.server_close()
    thread.join(3)


def test_real_tls_valid_ca_and_pin_send_authorized_request(tls_server):
    url, pin, directory, received = tls_server
    transport = Transport(url, pin, ca_file=str(directory / 'ca.crt'))
    transport.access_token = 'synthetic-device-token'
    assert transport.request('GET', '/health') == {'status': 'ok'}
    assert received[-1] == 'Bearer synthetic-device-token'
    assert transport.context.minimum_version == ssl.TLSVersion.TLSv1_2


def test_real_tls_wrong_pin_rejects_before_token_transmission(tls_server):
    url, _, directory, received = tls_server
    before = len(received)
    transport = Transport(url, '0' * 64, ca_file=str(directory / 'ca.crt'))
    transport.access_token = 'must-never-be-transmitted'
    with pytest.raises(ssl.SSLCertVerificationError, match='Pinned certificate mismatch'):
        transport.request('GET', '/health')
    assert len(received) == before


def test_real_tls_untrusted_ca_fails(tls_server):
    url, pin, _, received = tls_server
    before = len(received)
    transport = Transport(url, pin)
    with pytest.raises(ssl.SSLCertVerificationError):
        transport.request('GET', '/health', authenticated=False)
    assert len(received) == before


def test_certificate_helper_refuses_overwrite(tls_server):
    _, _, directory, _ = tls_server
    root = Path(__file__).resolve().parent.parent
    before = (directory / 'server.key').read_bytes()
    result = subprocess.run([sys.executable, str(root / 'scripts/create_lab_certificate.py'), '--host', 'localhost', '--out', str(directory)], capture_output=True)
    assert result.returncode != 0
    assert (directory / 'server.key').read_bytes() == before
    if sys.platform != 'win32':
        assert (directory / 'server.key').stat().st_mode & 0o777 == 0o600


def test_certificate_helper_restricts_windows_key_directory(monkeypatch, tmp_path):
    from types import SimpleNamespace
    from scripts import create_lab_certificate

    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(stdout='LABPC\\parent\n')

    monkeypatch.setattr(create_lab_certificate.sys, 'platform', 'win32')
    monkeypatch.setattr(create_lab_certificate.subprocess, 'run', fake_run)

    create_lab_certificate._restrict_windows_directory(tmp_path)

    assert calls[0][0] == ['whoami.exe']
    acl_command = calls[1][0]
    assert acl_command[0:2] == ['icacls.exe', str(tmp_path)]
    assert '/inheritance:r' in acl_command and '/T' in acl_command and '/C' in acl_command
    assert 'LABPC\\parent:(OI)(CI)F' in acl_command
    assert '*S-1-5-18:(OI)(CI)F' in acl_command
    assert '*S-1-5-32-544:(OI)(CI)F' in acl_command


def test_uvicorn_tls_context_factory_enforces_tls12_minimum():
    context = tls_context_factory(None, lambda: ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
