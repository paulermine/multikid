"""Acceptance measurement tools must not turn network failures into passes."""
import csv
import struct
from types import SimpleNamespace

import pytest

from scripts import measure_performance


class FakeDnsSocket:
    def __init__(self, *, wrong_question=False):
        self.wrong_question = wrong_question
        self.connected_to = None
        self.query = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def settimeout(self, _):
        pass

    def connect(self, address):
        self.connected_to = address

    def send(self, packet):
        self.query = packet

    def recv(self, _):
        query = self.query[12:]
        if self.wrong_question:
            query = query.replace(b"example", b"another")
        header = struct.pack("!6H", 913, 0x8180, 1, 0, 0, 0)
        return header + query + b"extra response data"


def test_dns_query_uses_selected_resolver_and_checks_question(monkeypatch):
    sock = FakeDnsSocket()
    monkeypatch.setattr(measure_performance.secrets, "randbelow", lambda _: 913)
    monkeypatch.setattr(measure_performance.socket, "socket", lambda *_: sock)

    latency, rcode = measure_performance.dns_query("Example.com", "127.0.0.1", 53, 1)

    assert sock.connected_to == ("127.0.0.1", 53)
    assert latency >= 0
    assert rcode == 0


def test_dns_query_rejects_a_response_for_a_different_question(monkeypatch):
    sock = FakeDnsSocket(wrong_question=True)
    monkeypatch.setattr(measure_performance.secrets, "randbelow", lambda _: 913)
    monkeypatch.setattr(measure_performance.socket, "socket", lambda *_: sock)

    with pytest.raises(ValueError, match="does not match"):
        measure_performance.dns_query("example.com", "127.0.0.1", 53, 1)


def test_dns_acceptance_does_not_count_servfail_as_an_allowed_education_site(tmp_path, monkeypatch):
    monkeypatch.setattr(measure_performance, "dns_query", lambda *_: (1.0, 3 if "age-restricted" in _[0] else 2))
    args = SimpleNamespace(resolver="127.0.0.1", port=53, timeout=1, output=tmp_path / "dns.csv")

    result = measure_performance.measure_dns_acceptance(args)

    assert result is False
    with args.output.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    education = next(row for row in rows if row["group"] == "education20")
    assert education["rcode"] == "2"
    assert education["passed"] == "False"


def test_latency_client_does_not_retry_mutating_requests_after_socket_errors(monkeypatch):
    instances = []

    class BrokenConnection:
        def __init__(self, *_args, **_kwargs):
            self.requests = 0
            instances.append(self)

        def request(self, *_args, **_kwargs):
            self.requests += 1
            raise OSError("connection dropped after send")

        def close(self):
            pass

    monkeypatch.setattr(measure_performance.http.client, "HTTPConnection", BrokenConnection)
    call, _, close = measure_performance._http_client("http://localhost:8000", None)
    try:
        with pytest.raises(OSError):
            call("POST", "/commands", {"kind": "unlock"})
    finally:
        close()

    assert len(instances) == 1
    assert instances[0].requests == 1
