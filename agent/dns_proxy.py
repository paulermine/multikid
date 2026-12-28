"""Small UDP/TCP DNS proxy with bounded messages, exact/suffix rules and SafeSearch.

Bind is loopback-only. Upstream queries never include page paths. Logs contain
only a registrable domain. There is no HTTPS interception or browsing-history API.
"""
import csv
import ipaddress
import json
import socket
import struct
import threading
from pathlib import Path

from .matcher import matches, normalize_domain


_WINDOWS_SITE_LOCAL_DNS = ipaddress.IPv6Network('fec0:0:0:ffff::/64')


def _usable_upstream(addr):
    try:
        address = ipaddress.ip_address(addr)
    except ValueError:
        return None
    if address.is_loopback or (address.version == 6 and address.ipv4_mapped and address.ipv4_mapped.is_loopback):
        return None
    if address.version == 6 and address in _WINDOWS_SITE_LOCAL_DNS:
        return None
    return str(address)


def default_upstream(state_directory=None, configured=None):
    """Prefer an explicit IP, then saved IPv4 DNS, then saved IPv6 DNS, else Cloudflare IPv4."""
    if configured:
        try:
            address = ipaddress.ip_address(configured)
            return str(address)
        except ValueError as error:
            raise ValueError('Configured DNS upstream must be an IPv4 or IPv6 address') from error
    if state_directory:
        backup = Path(state_directory) / 'dns-original.json'
        if backup.exists():
            try:
                items = json.loads(backup.read_text(encoding='utf-8-sig'))
                if isinstance(items, dict):
                    items = [items]
                for preferred_family in ((2, None), (23,)):
                    for item in items:
                        if item.get('AddressFamily') in preferred_family:
                            raw_addrs = item.get('ServerAddresses')
                            addrs = [raw_addrs] if isinstance(raw_addrs, str) else (raw_addrs or [])
                            for addr in addrs:
                                usable = _usable_upstream(addr)
                                if usable:
                                    return usable
            except (OSError, ValueError):
                pass
    return '1.1.1.1'

DOH_NAMES = {'dns.google', 'cloudflare-dns.com', 'mozilla.cloudflare-dns.com', 'dns.quad9.net',
             'doh.opendns.com', 'dns.nextdns.io', 'use-application-dns.net'}
SAFESEARCH = {'google.com': 'forcesafesearch.google.com', 'www.google.com': 'forcesafesearch.google.com',
              'google.com.vn': 'forcesafesearch.google.com', 'www.google.com.vn': 'forcesafesearch.google.com',
              'bing.com': 'strict.bing.com', 'www.bing.com': 'strict.bing.com',
              'youtube.com': 'restrict.youtube.com', 'www.youtube.com': 'restrict.youtube.com',
              'm.youtube.com': 'restrict.youtube.com', 'youtubei.googleapis.com': 'restrict.youtube.com',
              'youtube.googleapis.com': 'restrict.youtube.com', 'www.youtube-nocookie.com': 'restrict.youtube.com'}


def dns_name(name):
    return b''.join(bytes([len(x)]) + x.encode('ascii') for x in name.split('.')) + b'\x00'


def read_name(packet, offset=12, depth=0):
    if depth > 10:
        raise ValueError('DNS compression loop')
    labels, end = [], None
    for _ in range(128):
        if offset >= len(packet):
            raise ValueError('Truncated DNS name')
        length = packet[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError('Truncated DNS pointer')
            target = ((length & 0x3F) << 8) | packet[offset + 1]
            suffix, _ = read_name(packet, target, depth + 1)
            labels.append(suffix)
            end = offset + 2
            break
        if length & 0xC0 or length > 63:
            raise ValueError('Invalid DNS label')
        offset += 1
        if length == 0:
            end = offset
            break
        if offset + length > len(packet):
            raise ValueError('Truncated DNS label')
        labels.append(packet[offset:offset + length].decode('ascii').lower())
        offset += length
    if end is None:
        raise ValueError('DNS name too long')
    return '.'.join(labels), end


def parse_question(packet):
    if len(packet) < 12 or len(packet) > 65535:
        raise ValueError('Invalid DNS packet size')
    _, flags, count, _, _, _ = struct.unpack('!6H', packet[:12])
    if flags & 0x8000 or flags & 0x7800 or count != 1:
        raise ValueError('Only standard single-question DNS queries accepted')
    domain, end = read_name(packet)
    if end + 4 > len(packet):
        raise ValueError('Truncated DNS question')
    qtype, qclass = struct.unpack('!HH', packet[end:end + 4])
    return domain, qtype, qclass, end + 4


def reply(packet, *, rcode=0, cname=None):
    _, _, _, end = parse_question(packet)
    flags = 0x8080 | (struct.unpack('!H', packet[2:4])[0] & 0x0100) | rcode
    answer = b''
    if cname:
        target = dns_name(cname)
        answer = b'\xc0\x0c' + struct.pack('!HHIH', 5, 1, 300, len(target)) + target
    return packet[:2] + struct.pack('!5H', flags, 1, int(bool(answer)), 0, 0) + packet[12:end] + answer


class DNSProxy:
    def __init__(self, restricted=lambda: [], event=lambda *args: None, *,
                 categories=None, upstream='1.1.1.1', upstream_port=53, port=53, bind_v6=True):
        try:
            upstream_address = ipaddress.ip_address(upstream)
        except ValueError as error:
            raise ValueError('DNS upstream must be an IPv4 or IPv6 address') from error
        if type(upstream_port) is not int or not 1 <= upstream_port <= 65535:
            raise ValueError('DNS upstream port must be from 1 to 65535')
        if type(port) is not int or not 0 <= port <= 65535:
            raise ValueError('DNS listen port must be from 0 to 65535')
        mapped_loopback = (upstream_address.version == 6 and upstream_address.ipv4_mapped
                           and upstream_address.ipv4_mapped.is_loopback)
        if (upstream_address.is_loopback or mapped_loopback) and upstream_port == port and port != 0:
            raise ValueError('DNS upstream cannot point back at the proxy listener')
        self.upstream_address = upstream_address
        self.upstream, self.upstream_family, self.upstream_port = str(upstream_address), upstream_address.version, upstream_port
        self.port, self.bind_v6 = port, bind_v6
        self.udp_port = port
        self.tcp_port = port
        self.restricted, self.event = restricted, event
        self.categories = {}
        self.stop_event = threading.Event()
        self.sockets, self.threads = [], []
        path = Path(categories or Path(__file__).resolve().parent.parent / 'data' / 'categories.csv')
        if path.exists():
            with path.open(encoding='utf-8-sig', newline='') as source:
                for item in csv.DictReader(source):
                    domain = normalize_domain(item.get('domain'))
                    if domain:
                        self.categories[domain] = item.get('default_action') == 'block'

    def decision(self, domain):
        domain = normalize_domain(domain)
        if not domain:
            return 'allow'
        if any(matches(domain, name) for name in DOH_NAMES):
            return 'block'
        if any(matches(domain, name) for name in self.restricted()):
            return 'block'
        match = next((name for name in sorted(self.categories, key=len, reverse=True) if matches(domain, name)), None)
        if match and self.categories[match]:
            return 'block'
        if domain in SAFESEARCH:
            return 'safesearch'
        return 'allow'

    def _upstream_sockaddr(self):
        if self.upstream_family == 4:
            return self.upstream, self.upstream_port
        scope = self.upstream_address.scope_id
        if scope is None:
            scope_id = 0
        else:
            try:
                scope_id = int(scope)
            except ValueError:
                scope_id = socket.if_nametoindex(scope)
        host = ipaddress.IPv6Address(int(self.upstream_address)).compressed
        return host, self.upstream_port, 0, scope_id

    def handle(self, packet):
        domain, qtype, qclass, end = parse_question(packet)
        if qclass != 1:
            return reply(packet, rcode=4)
        decision = self.decision(domain)
        if decision == 'block':
            self.event('blocked_domain', domain, 0)
            return reply(packet, rcode=3)
        if decision == 'safesearch' and qtype in {1, 28, 5, 65}:
            self.event('domain_query', domain, 0)
            return reply(packet, cname=SAFESEARCH[domain])
        self.event('domain_query', domain, 0)
        try:
            family = socket.AF_INET6 if self.upstream_family == 6 else socket.AF_INET
            address = self._upstream_sockaddr()
            with socket.socket(family, socket.SOCK_DGRAM) as upstream:
                upstream.settimeout(2)
                upstream.connect(address)
                upstream.send(packet)
                answer = upstream.recv(65535)
            if answer[:2] != packet[:2] or answer[12:end].lower() != packet[12:end].lower():
                return reply(packet, rcode=2)
            if len(answer) < 12 or not answer[2] & 0x80:
                return reply(packet, rcode=2)
            if answer[2] & 2:  # TC: retry full response over TCP.
                stream = socket.socket(family, socket.SOCK_STREAM)
                stream.settimeout(2)
                with stream:
                    stream.connect(address)
                    stream.sendall(struct.pack('!H', len(packet)) + packet)
                    size = struct.unpack('!H', self._read_exact(stream, 2))[0]
                    answer = self._read_exact(stream, size)
                if answer[:2] != packet[:2] or answer[12:end].lower() != packet[12:end].lower():
                    return reply(packet, rcode=2)
            return answer
        except (OSError, ValueError, struct.error):
            return reply(packet, rcode=2)

    @staticmethod
    def _read_exact(stream, size):
        result = b''
        while len(result) < size:
            chunk = stream.recv(size - len(result))
            if not chunk:
                raise OSError('DNS stream closed')
            result += chunk
        return result

    def start(self):
        self.stop_event.clear()
        udp, tcp = None, None
        extra_sockets, extra_threads = [], []
        try:
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.bind(('127.0.0.1', self.port))
            udp.settimeout(0.5)
            listen_port = udp.getsockname()[1]
            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp.bind(('127.0.0.1', listen_port))
            tcp.listen(8)
            tcp.settimeout(0.5)
            self.udp_port = listen_port
            self.tcp_port = tcp.getsockname()[1]
            self.sockets = [udp, tcp]
            self.threads = [threading.Thread(target=self._udp, args=(udp,), daemon=True, name='dns-udp'),
                            threading.Thread(target=self._tcp, args=(tcp,), daemon=True, name='dns-tcp')]
            if self.bind_v6 and socket.has_ipv6:
                udp6, tcp6 = None, None
                try:
                    udp6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                    extra_sockets.append(udp6)
                    udp6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                    udp6.bind(('::1', self.udp_port))
                    udp6.settimeout(0.5)
                    tcp6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                    extra_sockets.append(tcp6)
                    tcp6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                    tcp6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    tcp6.bind(('::1', self.tcp_port))
                    tcp6.listen(8)
                    tcp6.settimeout(0.5)
                    extra_sockets = [udp6, tcp6]
                    extra_threads = [threading.Thread(target=self._udp, args=(udp6,), daemon=True, name='dns-udp6'),
                                     threading.Thread(target=self._tcp, args=(tcp6,), daemon=True, name='dns-tcp6')]
                except OSError:
                    for item in (udp6, tcp6):
                        if item:
                            item.close()
                    extra_sockets = []
                    extra_threads = []
            self.sockets.extend(extra_sockets)
            self.threads.extend(extra_threads)
        except OSError:
            for item in (udp, tcp, *extra_sockets):
                if item:
                    item.close()
            raise
        for thread in self.threads:
            thread.start()

    def stop(self):
        self.stop_event.set()
        for stream in self.sockets:
            stream.close()
        for thread in self.threads:
            thread.join(timeout=3)
        self.sockets, self.threads = [], []

    def _udp(self, server):
        while not self.stop_event.is_set():
            try:
                packet, sender = server.recvfrom(4096)
                server.sendto(self.handle(packet), sender)
            except (ValueError, UnicodeError, struct.error, socket.timeout):
                continue
            except OSError:
                if not self.stop_event.is_set():
                    continue
                return

    def _tcp(self, server):
        while not self.stop_event.is_set():
            try:
                stream, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            # Bounded sequential connections; each gets at most two seconds.
            with stream:
                stream.settimeout(2)
                try:
                    length = struct.unpack('!H', self._read_exact(stream, 2))[0]
                    answer = self.handle(self._read_exact(stream, length))
                    stream.sendall(struct.pack('!H', len(answer)) + answer)
                except (OSError, ValueError, UnicodeError, struct.error):
                    continue
