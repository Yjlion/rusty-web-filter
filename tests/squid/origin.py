"""Test origin for the Squid ICAP stack (tests/squid/run.sh).

Serves the same handlers on :80 and on :443 (certificate from the test CA).
    /echo         any method: "method=M len=N sha=S" for the request body
    /swear        HTML with a word the profanity censor replaces
    /swear-gz     the same, gzip-encoded
    /forbidden    blocked by the test policy's URL rule
    /big?n=N      N bytes of HTML-free text with Content-Length
    /bigchunk?n=N the same, chunked (no length known up front)
    /bightml?n=N  N bytes of text/html (the text filter wants the body)
Any response carries X-Origin: 1 so the client can tell it reached here.
"""

import gzip
import hashlib
import http.server
import ssl
import threading
from urllib.parse import parse_qs, urlsplit

SWEAR = b"<html lang=\"en\"><head><title>t</title></head><body><p>what the fuck is this</p></body></html>"


def filler(n: int) -> bytes:
    line = b"0123456789abcdefghijklmnopqrstuvwxyz ABCDEFGHIJKLMNOPQRSTUVWXYZ\n"
    return (line * (n // len(line) + 1))[:n]


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def body(self) -> bytes:
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            out = b""
            while True:
                size = int(self.rfile.readline().split(b";")[0], 16)
                if size == 0:
                    while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                        pass
                    return out
                out += self.rfile.read(size)
                self.rfile.readline()
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def send(self, code, ctype, data, extra=(), chunked=False):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("X-Origin", "1")
        self.send_header("X-Sha", hashlib.sha256(data).hexdigest()[:16])
        for k, v in extra:
            self.send_header(k, v)
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command == "HEAD":
            return
        if chunked:
            for i in range(0, len(data), 16384):
                part = data[i:i + 16384]
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
            self.wfile.write(b"0\r\n\r\n")
        else:
            self.wfile.write(data)

    def handle_any(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        n = int(q.get("n", ["0"])[0])
        req = self.body()
        if u.path == "/echo":
            msg = f"method={self.command} len={len(req)} sha={hashlib.sha256(req).hexdigest()[:16]} host={self.headers.get('Host')}"
            self.send(200, "text/plain", msg.encode())
        elif u.path == "/swear":
            self.send(200, "text/html; charset=utf-8", SWEAR)
        elif u.path == "/swear-gz":
            self.send(200, "text/html; charset=utf-8", gzip.compress(SWEAR), [("Content-Encoding", "gzip")])
        elif u.path == "/forbidden":
            self.send(200, "text/plain", b"should have been blocked")
        elif u.path in ("/big", "/bigchunk"):
            self.send(200, "application/octet-stream", filler(n), chunked=u.path == "/bigchunk")
        elif u.path == "/bightml":
            self.send(200, "text/html", b"<html><body><pre>" + filler(n) + b"</pre></body></html>", chunked="chunked" in q)
        else:
            self.send(404, "text/plain", b"not found")

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = handle_any


def serve(port, tls):
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", port), H)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("/pki/origin.pem", "/pki/origin.key")
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


threading.Thread(target=serve, args=(443, True), daemon=True).start()
serve(80, False)
