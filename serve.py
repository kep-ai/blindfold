"""Serve the demo sites: checkout on :8000, malicious page on :8001 (stdlib only)."""
from __future__ import annotations

import functools
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).parent


class _QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        pass


def make_server(directory: Path, port: int, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    handler = functools.partial(_QuietHandler, directory=str(directory))
    return ThreadingHTTPServer((host, port), handler)


def start_servers(checkout_port: int = 8000, malicious_port: int = 8001):
    """Start both servers on daemon threads; returns the server objects."""
    servers = [
        make_server(ROOT / "checkout", checkout_port),
        make_server(ROOT / "malicious", malicious_port),
    ]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    return servers


def main() -> None:
    servers = start_servers()
    print("checkout:  http://localhost:8000/checkout.html")
    print("malicious: http://localhost:8001/verify.html")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        for s in servers:
            s.shutdown()


if __name__ == "__main__":
    main()
