"""Origin side of the QEMU capture test (runs in the `origin` netns).

- HTTP on :80 and HTTPS on :443 (certificate from the test origin CA) for
  every test name; /echo answers "origin method=M host=H tls=0|1 peer=IP".
- A DNS server on UDP :53 answering A/AAAA for the test names, so clients
  resolve through the network (the NFQUEUE backend learns from the answers).
- A UDP :443 sink counting datagrams into /run/wftest/quic-count (QUIC drop
  check).

Usage: origin.py PKI_DIR
"""

import http.server
import os
import socket
import ssl
import struct
import sys
import threading

PKI = sys.argv[1]
NAMES = {
    "allowed.test": ("10.90.2.10", "fd90:2::10"),
    "blocked.test": ("10.90.2.11", "fd90:2::11"),
    "bank.test": ("10.90.2.12", "fd90:2::12"),
}


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def handle_any(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        tls = isinstance(self.connection, ssl.SSLSocket)
        msg = f"origin method={self.command} host={self.headers.get('Host')} tls={int(tls)} peer={self.client_address[0]}"
        data = msg.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_HEAD = do_POST = handle_any


class Server(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


def serve(port, tls):
    srv = Server(("::", port), H)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(f"{PKI}/origin.pem", f"{PKI}/origin.key")
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


def dns_answer(q: bytes) -> bytes | None:
    if len(q) < 12:
        return None
    qid, _flags, qd = struct.unpack("!HHH", q[:6])
    if qd != 1:
        return None
    pos, labels = 12, []
    while pos < len(q) and q[pos]:
        n = q[pos]
        labels.append(q[pos + 1:pos + 1 + n].decode(errors="replace").lower())
        pos += 1 + n
    pos += 1
    qtype, _qclass = struct.unpack("!HH", q[pos:pos + 4])
    question = q[12:pos + 4]
    name = ".".join(labels)
    base = name[4:] if name.startswith("www.") else name
    addrs = NAMES.get(base)
    answers = b""
    count = 0
    if addrs and qtype in (1, 28):
        fam, text = (socket.AF_INET, addrs[0]) if qtype == 1 else (socket.AF_INET6, addrs[1])
        rdata = socket.inet_pton(fam, text)
        answers = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 30, len(rdata)) + rdata
        count = 1
    rcode = 0 if addrs else 3
    hdr = struct.pack("!HHHHHH", qid, 0x8180 | rcode, 1, count, 0, 0)
    return hdr + question + answers


def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 53))
    while True:
        q, peer = s.recvfrom(1500)
        a = dns_answer(q)
        if a:
            s.sendto(a, peer)


def quic_sink():
    os.makedirs("/run/wftest", exist_ok=True)
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", 443))
    n = 0
    open("/run/wftest/quic-count", "w").write("0")
    while True:
        s.recvfrom(1500)
        n += 1
        open("/run/wftest/quic-count", "w").write(str(n))


for target in (dns, quic_sink):
    threading.Thread(target=target, daemon=True).start()
threading.Thread(target=serve, args=(443, True), daemon=True).start()
serve(80, False)
