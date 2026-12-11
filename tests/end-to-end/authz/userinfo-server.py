#!/usr/bin/env python3
"""Minimal HTTPS OIDC userinfo endpoint for the tests of userinfo_endpoint in
the SciTokens module (see userinfo.bats).

Usage: userinfo-server.py <cert> <key> <bodyfile> <portfile> <pidfile>

Binds a free port on localhost, writes it to <portfile>, then detaches like
udp-collector.py. A GET with a bearer token answers the JSON of <bodyfile>;
without a token it answers 401, and while <bodyfile> is missing 503."""

import http.server
import os
import ssl
import sys

cert, key, body_file, portfile, pidfile = sys.argv[1:6]


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if not self.headers.get("Authorization", "").startswith("Bearer "):
            self.send_response(401)
            self.end_headers()
            return
        try:
            with open(body_file, "rb") as f:
                data = f.read()
        except OSError:
            self.send_response(503)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
server.socket = ctx.wrap_socket(server.socket, server_side=True)

with open(portfile, "w") as f:
    f.write("%d\n" % server.server_address[1])

if os.fork() != 0:
    os._exit(0)
os.setsid()

# Close the descriptors of the caller, which BATS reads until all holders close them
devnull = os.open(os.devnull, os.O_RDWR)
for fd in (0, 1, 2):
    os.dup2(devnull, fd)
os.closerange(3, server.fileno())
os.closerange(server.fileno() + 1, 1024)

with open(pidfile, "w") as f:
    f.write("%d\n" % os.getpid())

server.serve_forever()
