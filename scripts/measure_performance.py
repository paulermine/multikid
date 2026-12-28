#!/usr/bin/env python3
"""Collect actual M4 & DNS acceptance samples. Never fills missing measurements with assumed values."""
import argparse
import csv
from getpass import getpass
import http.client
import http.cookies
import json
import math
import os
from pathlib import Path
import secrets
import socket
import ssl
import statistics
import struct
import sys
import time
from urllib.parse import urlsplit


def percentiles(values):
    ordered = sorted(values)
    return {"samples": len(values), "p50": statistics.median(values), "p95": ordered[max(0, math.ceil(.95 * len(ordered)) - 1)], "max": max(values)}


def write_rows(path, rows):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def dns_query(domain, resolver, port, timeout):
    txid = secrets.randbelow(65536)
    normalized_domain = domain.rstrip(".").encode("idna").decode("ascii").lower()
    encoded = normalized_domain.encode("ascii").split(b".")
    if any(not label or len(label) > 63 for label in encoded):
        raise ValueError("Invalid DNS label")
    if len(normalized_domain) > 253:
        raise ValueError("DNS name is too long")
    packet = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x for x in encoded) + b"\0\0\1\0\1"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        # Connected UDP accepts replies only from the selected resolver.
        sock.connect((resolver, port))
        start = time.perf_counter_ns()
        sock.send(packet)
        while True:
            response = sock.recv(65535)
            if len(response) >= 12 and struct.unpack("!H", response[:2])[0] == txid:
                flags, questions = struct.unpack("!HH", response[2:6])
                question = packet[12:]
                if (not flags & 0x8000 or questions != 1 or len(response) < 12 + len(question) or
                        response[12:12 + len(question)] != question):
                    raise ValueError("DNS response does not match the query")
                latency = (time.perf_counter_ns() - start) / 1_000_000
                return latency, response[3] & 15


def measure_dns(args):
    with open(args.domains, encoding="utf-8-sig") as stream:
        domains = [row["domain"] for row in csv.DictReader(stream)]
    if not domains:
        raise SystemExit("No domains in input CSV")
    rows = []
    for i in range(args.samples):
        domain = domains[i % len(domains)]
        try:
            latency, rcode = dns_query(domain, args.resolver, args.port, args.timeout)
            error = ""
        except (OSError, ValueError) as exc:
            latency, rcode, error = "", "", type(exc).__name__
        rows.append({"sample": i + 1, "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "resolver": args.resolver, "port": args.port, "domain": domain, "latency_ms": latency, "rcode": rcode, "error": error, "cache_label": args.cache})
    write_rows(args.output, rows)
    valid = [row["latency_ms"] for row in rows if row["latency_ms"] != ""]
    print(json.dumps({"output": str(args.output), "requested": args.samples, "timeouts_or_errors": len(rows) - len(valid), "latency_ms": percentiles(valid) if valid else None}, indent=2))
    return bool(valid) and len(valid) == args.samples


def measure_dns_acceptance(args):
    root = Path(__file__).resolve().parents[1]
    rows = []
    blocked_ok, edu_false_pos = 0, 0
    for csv_path, group in [(root / "data/dns_blocked50.csv", "blocked50"), (root / "data/dns_education20.csv", "education20")]:
        with csv_path.open(encoding="utf-8-sig") as stream:
            for item in csv.DictReader(stream):
                domain = item["domain"]
                try:
                    latency, rcode = dns_query(domain, args.resolver, args.port, args.timeout)
                    error = ""
                except (OSError, ValueError) as exc:
                    latency, rcode, error = "", "", type(exc).__name__
                expected = item["expected"].strip().lower()
                if expected not in {"block", "allow"}:
                    raise ValueError(f"Unsupported DNS expectation for {domain}: {expected}")
                passed = rcode == (3 if expected == "block" else 0)
                if group == "blocked50" and passed:
                    blocked_ok += 1
                if group == "education20" and not passed:
                    edu_false_pos += 1
                rows.append({"group": group, "domain": domain, "expected": item["expected"], "rcode": rcode, "latency_ms": latency, "passed": passed, "error": error})
    write_rows(args.output, rows)
    summary = {"output": str(args.output), "blocked_passed": f"{blocked_ok}/50", "education_false_positives": f"{edu_false_pos}/20"}
    print(json.dumps(summary, indent=2))
    return blocked_ok >= 48 and edu_false_pos == 0


def measure_resources(args):
    try:
        import psutil
    except ImportError:
        raise SystemExit("Install psutil in the project environment first")
    process = psutil.Process(args.pid)
    rows = []
    for i in range(args.samples):
        cpu = process.cpu_percent(interval=args.interval)
        rss = process.memory_info().rss
        rows.append({"sample": i + 1, "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "pid": args.pid, "label": args.label, "interval_sec": args.interval, "cpu_percent": cpu, "rss_bytes": rss})
    write_rows(args.output, rows)
    print(json.dumps({"output": str(args.output), "cpu_percent": percentiles([r["cpu_percent"] for r in rows]), "rss_bytes": percentiles([r["rss_bytes"] for r in rows])}, indent=2))
    return True


def _http_client(base_url, ca_file):
    parsed = urlsplit(base_url.rstrip("/"))
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Server URL must use http or https with a hostname")
    ctx = None
    if parsed.scheme == "https":
        ctx = ssl.create_default_context(cafile=str(ca_file)) if ca_file else ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    cookies = {}
    csrf = ""
    conn = None

    def connect():
        if parsed.scheme == "https":
            return http.client.HTTPSConnection(parsed.hostname, port, timeout=10, context=ctx)
        return http.client.HTTPConnection(parsed.hostname, port, timeout=10)

    def call(method, path, payload=None):
        nonlocal conn
        headers = {"Accept": "application/json", "Connection": "keep-alive"}
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode("utf-8")
        if method not in ("GET", "HEAD") and csrf:
            headers["X-CSRF-Token"] = csrf
        if cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        full_path = parsed.path.rstrip("/") + path
        # Retrying a mutating request after an ambiguous socket failure can
        # duplicate a command or increment a policy version twice.
        attempts = 2 if method.upper() in {"GET", "HEAD", "OPTIONS"} else 1
        for attempt in range(attempts):
            if conn is None:
                conn = connect()
            try:
                conn.request(method, full_path, body=body, headers=headers)
                resp = conn.getresponse()
                raw = resp.read()
                break
            except (http.client.HTTPException, OSError):
                if conn is not None:
                    conn.close()
                    conn = None
                if attempt + 1 == attempts:
                    raise
        for header_val in resp.headers.get_all("Set-Cookie") or []:
            parsed_cookie = http.cookies.SimpleCookie()
            parsed_cookie.load(header_val)
            for name, morsel in parsed_cookie.items():
                if morsel["max-age"] == "0" or not morsel.value:
                    cookies.pop(name, None)
                else:
                    cookies[name] = morsel.value
        if resp.status >= 400:
            detail = raw.decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {resp.status} {path}: {detail}")
        return json.loads(raw) if raw else {}

    def set_csrf(token):
        nonlocal csrf
        csrf = token

    def close():
        nonlocal conn
        if conn is not None:
            conn.close()
            conn = None

    return call, set_csrf, close


def measure_latency(args):
    password = os.environ.get(args.password_env, "") if args.password_env else getpass("Parent password: ")
    call, set_csrf, close = _http_client(args.server, args.ca)
    try:
        login = call("POST", "/auth/login", {"username": args.username, "password": password})
        set_csrf(login["csrf_token"])
        managed_domains = set()
        if args.kind == "policy":
            managed_domains = {
                s["domain"]
                for s in call("GET", "/restricted-sites")
                if s.get("child_id") in (None, args.child_id)
            }
        rows = []
        limit_sec = 60.0 if args.kind == "policy" else 5.0
        for i in range(args.samples):
            if args.kind == "policy":
                current = call("GET", f"/policy?child_id={args.child_id}")["policy"]
                target_version = current["version"] + 1
                payload = {k: v for k, v in current.items() if k not in {"child_id", "version"}}
                payload["restricted_sites"] = [d for d in payload.get("restricted_sites", []) if d not in managed_domains]
                payload["expires_days"] = 8 if payload.get("expires_days", 7) == 7 else 7
                start = time.monotonic()
                call("PUT", f"/policy/{args.child_id}", payload)
                elapsed = None
                while time.monotonic() - start <= args.timeout:
                    status = call("GET", f"/devices/{args.device_id}/status")
                    if status["policy_version"] >= target_version:
                        elapsed = time.monotonic() - start
                        break
                    time.sleep(0.05)
            else:
                start = time.monotonic()
                queued = call("POST", "/commands", {"child_id": args.child_id, "kind": "unlock", "data": {}})
                matches = [c["id"] for c in queued.get("commands", [])]
                if not matches:
                    raise SystemExit("No active enrolled device for child")
                cmd_id = None
                if len(matches) == 1:
                    cmd_id = matches[0]
                else:
                    for candidate_id in matches:
                        info = call("GET", f"/commands/{candidate_id}")
                        if info["device_id"] == args.device_id:
                            cmd_id = candidate_id
                            break
                    if cmd_id is None:
                        raise SystemExit(f"Device {args.device_id} is not an active enrolled device for child {args.child_id}")
                elapsed = None
                while time.monotonic() - start <= args.timeout:
                    status = call("GET", f"/commands/{cmd_id}")
                    if status["acknowledged"]:
                        elapsed = time.monotonic() - start
                        break
                    time.sleep(0.05)
            rows.append({"sample": i + 1, "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "kind": args.kind, "latency_sec": round(elapsed, 4) if elapsed is not None else "", "within_limit": elapsed is not None and elapsed <= limit_sec, "timeout": elapsed is None})
    finally:
        try:
            call("POST", "/auth/logout", {})
        except Exception:
            pass
        close()
    write_rows(args.output, rows)
    valid = [r["latency_sec"] for r in rows if r["latency_sec"] != ""]
    print(json.dumps({"output": str(args.output), "kind": args.kind, "limit_sec": limit_sec, "passed": sum(1 for r in rows if r["within_limit"]), "requested": args.samples, "latency_sec": percentiles(valid) if valid else None}, indent=2))
    return all(r["within_limit"] for r in rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    dns = sub.add_parser("dns")
    dns.add_argument("--resolver", required=True, help="Resolver IP permitted by the lab operator")
    dns.add_argument("--port", type=int, default=53)
    dns.add_argument("--domains", required=True)
    dns.add_argument("--timeout", type=float, default=2)
    dns.add_argument("--cache", choices=["warm", "cold", "unspecified"], default="unspecified")
    acc = sub.add_parser("dns-acceptance", help="Run the 50 safe blocked + 20 educational DNS checks via proxy")
    acc.add_argument("--resolver", default="127.0.0.1")
    acc.add_argument("--port", type=int, default=53)
    acc.add_argument("--timeout", type=float, default=2)
    acc.add_argument("--output", required=True)
    resources = sub.add_parser("resources")
    resources.add_argument("--pid", required=True, type=int)
    resources.add_argument("--label", required=True, choices=["idle", "busy"])
    resources.add_argument("--interval", type=float, default=1)
    latency = sub.add_parser("latency", help="Measure >=30 policy or urgent command round-trips to agent ACK")
    latency.add_argument("--server", required=True)
    latency.add_argument("--ca", type=Path)
    latency.add_argument("--username", default="parent")
    latency.add_argument("--password-env")
    latency.add_argument("--child-id", type=int, required=True)
    latency.add_argument("--device-id", required=True)
    latency.add_argument("--kind", choices=["policy", "urgent"], required=True)
    latency.add_argument("--timeout", type=float, default=65.0)
    for command in [dns, resources, latency]:
        command.add_argument("--samples", type=int, default=30)
        command.add_argument("--output", required=True)
    args = parser.parse_args()
    if args.mode in ("dns", "resources", "latency") and args.samples < 30:
        parser.error("DoAn01 M4 requires at least 30 samples for each condition")
    if args.mode == "resources" and args.interval <= 0:
        parser.error("interval must be positive")
    runners = {"dns": measure_dns, "dns-acceptance": measure_dns_acceptance, "resources": measure_resources, "latency": measure_latency}
    return 0 if runners[args.mode](args) else 1


if __name__ == "__main__":
    sys.exit(main())
