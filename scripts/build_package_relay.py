"""Loopback CONNECT relay for Docker Desktop package downloads on an isolated build."""

from __future__ import annotations

import argparse
import select
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PACKAGE_HOSTS = frozenset(
    {
        "cdn.alpinelinux.org",
        "deb.debian.org",
        "dl-cdn.alpinelinux.org",
        "files.pythonhosted.org",
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "proxy.golang.org",
        "pypi.org",
        "registry.npmjs.org",
        "storage.googleapis.com",
        "sum.golang.org",
    }
)


class PackageConnectHandler(BaseHTTPRequestHandler):
    def do_CONNECT(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler hook
        host, _, port = self.path.partition(":")
        if port != "443" or host not in PACKAGE_HOSTS:
            self.send_error(403)
            return
        try:
            upstream = socket.create_connection((host, 443), timeout=12)
        except OSError:
            self.send_error(502)
            return

        with upstream:
            self.send_response(200, "Connection established")
            self.end_headers()
            upstream.settimeout(60)
            self.connection.settimeout(60)
            peers = {self.connection: upstream, upstream: self.connection}
            try:
                while readable := select.select(list(peers), [], [], 60)[0]:
                    for source in readable:
                        data = source.recv(65536)
                        if not data:
                            return
                        peers[source].sendall(data)
            except OSError:
                return

    def log_message(self, *args: object) -> None:
        # Build traffic may include private request metadata.
        pass


class PackageConnectServer(ThreadingHTTPServer):
    request_queue_size = 256


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=18383)
    args = parser.parse_args()
    with PackageConnectServer(("127.0.0.1", args.port), PackageConnectHandler) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
