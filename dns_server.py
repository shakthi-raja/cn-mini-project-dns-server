# dns_server.py — UDP + DNS-over-TLS server
# Logs prefixed [UDP] or [DoT] on every line.
# Usage: python dns_server.py [--host 0.0.0.0] [--udp-port 5353] [--tls-port 8853] [--cert server.crt] [--key server.key]

import argparse
import logging
import re
import signal
import socket
import ssl
import struct
import sys
import threading
import time

from dns_packet import (
    RCODE_FORMERR,
    RCODE_NOTIMP,
    RCODE_SERVFAIL,
    build_error,
    build_response,
    parse_header,
    parse_question,
)
from dns_resolver import ZONE, forward_to_upstream, lookup_local

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(message)s",
    datefmt="%H:%M:%S",
    handlers=[logging.StreamHandler(sys.stdout), logging.FileHandler("dns_server.log")],
)
log = logging.getLogger("dns")

LABEL = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$|^[a-zA-Z0-9]$")


def valid(d):
    return (
        bool(d)
        and len(d) <= 253
        and all(ord(c) >= 32 for c in d)
        and all(LABEL.match(l) for l in d.rstrip(".").split(".") if l)
    )


def handle_query(pkt, ip, tr, stats):
    stats["total"] += 1
    t0 = time.perf_counter()
    try:
        h = parse_header(pkt)
        if h["qr"]:
            return None
        if h["opcode"]:
            return build_error(h["id"], RCODE_NOTIMP)
        if not h["qdcount"]:
            return build_error(h["id"], RCODE_FORMERR)
        domain, qtype, qclass, _ = parse_question(pkt, 12)
        if not valid(domain):
            log.warning(f"{tr} REJECTED {ip}: {domain!r}")
            stats["errors"] += 1
            return build_error(h["id"], RCODE_FORMERR)
        log.info(f"{tr} QUERY   {ip:<15} {domain:<28} type={qtype}")
        rdata, ttl = lookup_local(domain, qtype)  # local zone first
        if rdata is not None:
            ms = (time.perf_counter() - t0) * 1000
            log.info(
                f"{tr} LOCAL   {domain} -> {ZONE[domain.lower()]['value']}  ({ms:.1f}ms)"
            )
            stats["local"] += 1
            return build_response(
                h["id"], h["rd"], domain, qtype, qclass, rdata=rdata, ttl=ttl, aa=1
            )
        resp = forward_to_upstream(pkt)  # upstream forward
        if resp:
            log.info(
                f"{tr} FORWARD {domain} -> 8.8.8.8  ({(time.perf_counter()-t0)*1000:.1f}ms)"
            )
            stats["forwarded"] += 1
            return resp
        stats["errors"] += 1  # both failed
        return build_response(
            h["id"], h["rd"], domain, qtype, qclass, rcode=RCODE_SERVFAIL
        )
    except ValueError as e:
        log.warning(f"{tr} BAD PKT {ip}: {e}")
        stats["errors"] += 1
        try:
            return build_error(struct.unpack("!H", pkt[:2])[0], RCODE_FORMERR)
        except:
            return None


class DNSServer:
    def __init__(self, host, udp_port, tls_port, cert, key):
        self.host = host
        self.udp_port = udp_port
        self.tls_port = tls_port
        self.cert = cert
        self.key = key
        self.running = False
        self.stats = {"total": 0, "local": 0, "forwarded": 0, "errors": 0}
        self.lock = threading.Lock()

    def _q(self, pkt, ip, tr):
        with self.lock:
            return handle_query(pkt, ip, tr, self.stats)

    def run_udp(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((self.host, self.udp_port))
            s.settimeout(1.0)
            log.info(f"[UDP] listening on :{self.udp_port}")
            while self.running:
                try:
                    pkt, addr = s.recvfrom(512)

                    def reply(p, a):
                        r = self._q(p, a[0], "[UDP]")
                        if r:
                            s.sendto(r, a)

                    threading.Thread(
                        target=reply, args=(pkt, addr), daemon=True
                    ).start()
                except socket.timeout:
                    continue

    def run_dot(self):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(self.cert, self.key)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
        except FileNotFoundError:
            log.warning("[DoT] Certs missing — run ./generate_certs.sh")
            return
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp.bind((self.host, self.tls_port))
            tcp.listen(64)
            tcp.settimeout(1.0)
            with ctx.wrap_socket(tcp, server_side=True) as tls:
                log.info(f"[DoT] listening on :{self.tls_port}")
                while self.running:
                    try:
                        conn, addr = tls.accept()
                        threading.Thread(
                            target=self._dot_client, args=(conn, addr[0]), daemon=True
                        ).start()
                    except socket.timeout:
                        continue
                    except ssl.SSLError as e:
                        log.warning(f"[DoT] TLS error: {e}")

    def _dot_client(self, conn, ip):
        # RFC 7858: 2-byte length prefix before each DNS message
        try:
            with conn:
                conn.settimeout(10.0)
                while True:
                    lb = _recv(conn, 2)
                    if not lb:
                        break
                    pkt = _recv(conn, struct.unpack("!H", lb)[0])
                    if not pkt:
                        break
                    resp = self._q(pkt, ip, "[DoT]")
                    if resp:
                        conn.sendall(struct.pack("!H", len(resp)) + resp)
        except (ssl.SSLError, OSError):
            pass

    def start(self):
        self.running = True
        threading.Thread(target=self.run_udp, daemon=True).start()
        threading.Thread(target=self.run_dot, daemon=True).start()
        log.info("Server started. Ctrl+C to stop.")
        signal.signal(
            signal.SIGINT, lambda s, f: (setattr(self, "running", False), print())
        )
        signal.signal(signal.SIGTERM, lambda s, f: setattr(self, "running", False))
        while self.running:
            time.sleep(1)
        s = self.stats
        log.info(
            f"STATS total={s['total']} local={s['local']} forwarded={s['forwarded']} errors={s['errors']}"
        )


def _recv(conn, n):
    buf = b""
    while len(buf) < n:
        c = conn.recv(n - len(buf))
        if not c:
            return None
        buf += c
    return buf


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--udp-port", default=5353, type=int)
    p.add_argument("--tls-port", default=8853, type=int)
    p.add_argument("--cert", default="server.crt")
    p.add_argument("--key", default="server.key")
    a = p.parse_args()
    DNSServer(a.host, a.udp_port, a.tls_port, a.cert, a.key).start()
