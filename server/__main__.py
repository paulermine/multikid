"""TLS runner with a fixed TLS1.2 minimum and one process for WebSocket routing."""
import argparse
import os
import ssl
import uvicorn
from .server import create_app


def tls_context_factory(_config, default_factory):
    """Enforce TLS 1.2+ regardless of platform OpenSSL default security level."""
    ctx = default_factory()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--cert")
    parser.add_argument("--key")
    parser.add_argument("--lab-http", action="store_true", help="Loopback-only development; no real children or LAN traffic")
    args = parser.parse_args()
    if args.lab_http:
        if args.host not in {"127.0.0.1", "localhost", "::1"}:
            parser.error("Lab HTTP is restricted to loopback")
        os.environ["MULTIKID_LAB_HTTP"] = "1"
    elif not args.cert or not args.key:
        parser.error("TLS certificate and private key are required")
    uvicorn.run(create_app(), host=args.host, port=args.port, ssl_certfile=args.cert, ssl_keyfile=args.key,
                ssl_version=ssl.PROTOCOL_TLS_SERVER, ssl_ciphers="ECDHE+AESGCM:ECDHE+CHACHA20",
                ssl_context_factory=None if args.lab_http else tls_context_factory,
                ws_max_size=64000, proxy_headers=False)


if __name__ == "__main__":
    main()
