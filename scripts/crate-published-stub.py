#!/usr/bin/env python3
"""crates.io-shaped stub. 403 unless the User-Agent is exeat-release."""

import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        ua = self.headers.get("User-Agent", "")
        if "exeat-release" not in ua:
            self.send_response(403)
        elif self.path.endswith("/exeat-core/0.1.0"):
            self.send_response(200)
        elif self.path.endswith("/missing/9.9.9"):
            self.send_response(404)
        elif self.path.endswith("/boom/1.0.0"):
            self.send_response(500)
        else:
            self.send_response(404)
        self.end_headers()

    def log_message(self, fmt, *args):
        return


def main():
    port = int(sys.argv[1])
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
