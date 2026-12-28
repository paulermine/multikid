"""Live localhost coverage for the agent DNS proxy and configurable upstream."""
import json
import socket
import struct
import threading

import pytest

from agent.dns_proxy import DNSProxy, default_upstream, dns_name


def query(domain):
    return struct.pack('!6H', 913, 0x0100, 1, 0, 0, 0) + dns_name(domain) + struct.pack('!HH', 1, 1)


class LocalDnsUpstream:
    """Small local resolver that can force a UDP truncation/TCP retry."""

    def __init__(self, *, truncate_udp=False, host='127.0.0.1', family=socket.AF_INET):
        self.truncate_udp = truncate_udp
        self.host, self.family = host, family
        self.stop = threading.Event()
        self.udp = socket.socket(family, socket.SOCK_DGRAM)
        bind_address = (host, 0) if family == socket.AF_INET else (host, 0, 0, 0)
        self.udp.bind(bind_address)
        self.port = self.udp.getsockname()[1]
        self.udp.settimeout(0.2)
        self.tcp = socket.socket(family, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp_address = (host, self.port) if family == socket.AF_INET else (host, self.port, 0, 0)
        self.tcp.bind(tcp_address)
        self.tcp.listen(4)
        self.tcp.settimeout(0.2)
        self.threads = [threading.Thread(target=self._serve_udp, daemon=True),
                        threading.Thread(target=self._serve_tcp, daemon=True)]
        for thread in self.threads:
            thread.start()

    @staticmethod
    def _answer(packet, *, truncated=False):
        flags = 0x8380 if truncated else 0x8180
        return packet[:2] + struct.pack('!5H', flags, 1, 0, 0, 0) + packet[12:]

    def _serve_udp(self):
        while not self.stop.is_set():
            try:
                packet, address = self.udp.recvfrom(4096)
                self.udp.sendto(self._answer(packet, truncated=self.truncate_udp), address)
            except socket.timeout:
                continue
            except OSError:
                return

    @staticmethod
    def _read_exact(stream, size):
        result = b''
        while len(result) < size:
            chunk = stream.recv(size - len(result))
            if not chunk:
                raise OSError('upstream closed')
            result += chunk
        return result

    def _serve_tcp(self):
        while not self.stop.is_set():
            try:
                stream, _ = self.tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with stream:
                stream.settimeout(1)
                try:
                    size = struct.unpack('!H', self._read_exact(stream, 2))[0]
                    packet = self._read_exact(stream, size)
                    answer = self._answer(packet)
                    stream.sendall(struct.pack('!H', len(answer)) + answer)
                except OSError:
                    continue

    def close(self):
        self.stop.set()
        self.udp.close()
        self.tcp.close()
        for thread in self.threads:
            thread.join(timeout=1)


def udp_query(host, port, packet, family=socket.AF_INET):
    with socket.socket(family, socket.SOCK_DGRAM) as client:
        client.settimeout(2)
        client.sendto(packet, (host, port))
        return client.recvfrom(4096)[0]


def tcp_query(host, port, packet, family=socket.AF_INET):
    if family == socket.AF_INET:
        client = socket.create_connection((host, port), timeout=2)
    else:
        client = socket.socket(family, socket.SOCK_STREAM)
        client.settimeout(2)
        client.connect((host, port, 0, 0))
    with client:
        client.sendall(struct.pack('!H', len(packet)) + packet)
        length = struct.unpack('!H', DNSProxy._read_exact(client, 2))[0]
        return DNSProxy._read_exact(client, length)


def test_localhost_udp_and_tcp_proxy_forward_and_retry_truncated_upstream():
    upstream = LocalDnsUpstream(truncate_udp=True)
    proxy = DNSProxy(upstream='127.0.0.1', upstream_port=upstream.port, port=0, bind_v6=True)
    try:
        proxy.start()
        assert proxy.udp_port == proxy.tcp_port
        request = query('example.com')
        for response in (udp_query('127.0.0.1', proxy.udp_port, request),
                         tcp_query('127.0.0.1', proxy.tcp_port, request)):
            assert response[:2] == request[:2]
            assert struct.unpack('!H', response[2:4])[0] & 0x8000
            assert struct.unpack('!H', response[2:4])[0] & 0x0200 == 0
        if socket.has_ipv6:
            for response in (udp_query('::1', proxy.udp_port, request, socket.AF_INET6),
                             tcp_query('::1', proxy.tcp_port, request, socket.AF_INET6)):
                assert response[:2] == request[:2]
                assert struct.unpack('!H', response[2:4])[0] & 0x8000
    finally:
        proxy.stop()
        upstream.close()


def test_configured_and_saved_ipv6_upstream_are_supported(tmp_path):
    configured = '2001:4860:4860::8888'
    assert default_upstream(configured=configured) == configured
    assert default_upstream(configured='127.0.0.1') == '127.0.0.1'
    DNSProxy(upstream='127.0.0.1', upstream_port=5353, port=53)
    with pytest.raises(ValueError, match='point back'):
        DNSProxy(upstream='::ffff:127.0.0.1', upstream_port=53, port=53)
    (tmp_path / 'dns-original.json').write_text(json.dumps([
        {'AddressFamily': 23, 'ServerAddresses': ['2001:4860:4860::8844']}
    ]), encoding='utf-8')
    assert default_upstream(tmp_path) == '2001:4860:4860::8844'


def test_ipv6_localhost_upstream_forwards_udp_and_tcp_queries():
    if not socket.has_ipv6:
        pytest.skip('IPv6 sockets are not available')
    try:
        upstream = LocalDnsUpstream(truncate_udp=True, host='::1', family=socket.AF_INET6)
    except OSError as error:
        pytest.skip(f'IPv6 loopback is unavailable: {error}')
    proxy = DNSProxy(upstream='::1', upstream_port=upstream.port, port=0)
    try:
        proxy.start()
        request = query('example.net')
        for response in (udp_query('127.0.0.1', proxy.udp_port, request),
                         tcp_query('127.0.0.1', proxy.tcp_port, request)):
            assert response[:2] == request[:2]
            assert struct.unpack('!H', response[2:4])[0] & 0x8000
    finally:
        proxy.stop()
        upstream.close()


def test_dns_proxy_rejects_invalid_upstream_address():
    with pytest.raises(ValueError):
        DNSProxy(upstream='not-an-ip')
    with pytest.raises(ValueError, match='Configured DNS upstream'):
        default_upstream(configured='not-an-ip')


def test_scoped_ipv6_upstream_preserves_interface_scope_id():
    proxy = DNSProxy(upstream='fe80::1%12', upstream_port=5353, port=53)
    assert proxy._upstream_sockaddr() == ('fe80::1', 5353, 0, 12)


def test_windows_site_local_ipv6_placeholder_skipped_and_ipv4_preferred(tmp_path):
    (tmp_path / 'dns-original.json').write_text(json.dumps([
        {'AddressFamily': 23, 'ServerAddresses': ['fec0:0:0:ffff::1', 'fec0:0:0:ffff::2']},
        {'AddressFamily': 2, 'ServerAddresses': '10.0.2.3'},
    ]), encoding='utf-8')
    assert default_upstream(tmp_path) == '10.0.2.3'
    (tmp_path / 'dns-original.json').write_text(json.dumps([
        {'AddressFamily': 23, 'ServerAddresses': ['fec0:0:0:ffff::1']},
        {'AddressFamily': 2, 'ServerAddresses': []},
    ]), encoding='utf-8')
    assert default_upstream(tmp_path) == '1.1.1.1'
