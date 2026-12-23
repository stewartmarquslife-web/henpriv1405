#!/usr/bin/env python3
"""Static host for the root-only MERIDIAN PoC, with /result logging and /hang.

Serves this directory on 0.0.0.0:<port> (default 8080), records POST /result
beacons to results.log and request lines to access.log. The /hang endpoint is
the bfcache-blocking subresource used by the chain.

Usage: python serve.py [port]
Then open http://<host-ip>:<port>/index.html on the PS4 browser.
"""
import datetime
import http.server
import os
import socketserver
import sys
import time
import urllib.parse

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(HERE)
RESULTS = os.path.join(HERE, "results.log")
ACCESS = os.path.join(HERE, "access.log")


def stamp():
    return datetime.datetime.now().isoformat(timespec="seconds")


def append(path, text):
    with open(path, "a", encoding="utf-8") as f:
        f.write(text)
        f.flush()


class Handler(http.server.SimpleHTTPRequestHandler):
    extensions_map = dict(http.server.SimpleHTTPRequestHandler.extensions_map)
    extensions_map.update({
        ".js": "text/javascript",
        ".mjs": "text/javascript",
        ".ttf": "font/ttf",
        ".html": "text/html; charset=utf-8",
    })

    def end_headers(self):
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        super().end_headers()

    def no_content(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        if self.path.startswith("/result"):
            append(RESULTS, "\n===== %s  RESULT  from %s =====\n%s\n" %
                   (stamp(), self.client_address[0], body))
            print("[%s] RESULT from %s (%d bytes)" %
                  (stamp(), self.client_address[0], len(body)))
        self.no_content()

    def do_GET(self):
        if self.path.startswith("/hang"):
            self.send_response(200)
            self.send_header("Content-Type", "image/gif")
            self.send_header("Content-Length", "1048576")
            self.end_headers()
            try:
                self.wfile.write(b"GIF89a\x01\x00\x01\x00")
                self.wfile.flush()
                for _ in range(720):
                    time.sleep(5)
                    self.wfile.write(b"\x00")
                    self.wfile.flush()
            except Exception:
                pass
            return
        if self.path.startswith("/ping"):
            q = urllib.parse.urlparse(self.path).query
            append(RESULTS, "\n===== %s  PING  from %s =====\n%s\n" %
                   (stamp(), self.client_address[0], q))
            return self.no_content()
        return super().do_GET()

    def log_message(self, fmt, *args):
        line = "%s %s %s\n" % (stamp(), self.client_address[0], fmt % args)
        append(ACCESS, line)
        sys.stdout.write(line)
        sys.stdout.flush()


if __name__ == "__main__":
    socketserver.TCPServer.allow_reuse_address = True
    with http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler) as httpd:
        print("Serving %s on 0.0.0.0:%d" % (HERE, PORT))
        print("PS4 browser -> http://<host-ip>:%d/index.html" % PORT)
        httpd.serve_forever()
