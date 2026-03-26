# dns_client.py — test client: UDP and DNS-over-TLS, all record types
#
# Usage:
#   python dns_client.py example.local
#   python dns_client.py example.local --type AAAA
#   python dns_client.py mail.example.local --type MX
#   python dns_client.py example.local --dot
#   python dns_client.py --batch

import argparse
import random
import socket
import ssl
import struct
import time

from dns_packet import TYPE_MAP, encode_name, parse_response

SERVER = ("127.0.0.1", 5353)
DOT = ("127.0.0.1", 8853)


def build_query(domain, qtype):
    txid = random.randint(0, 65535)
    return (
        struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
        + encode_name(domain)
        + struct.pack("!HH", qtype, 1)
    )


def query_udp(domain, qtype, server=SERVER):
    pkt = build_query(domain, qtype)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3.0)
        t0 = time.perf_counter()
        s.sendto(pkt, server)
        resp, _ = s.recvfrom(4096)
    return parse_response(resp), (time.perf_counter() - t0) * 1000


def query_dot(domain, qtype, server=DOT):
    pkt = build_query(domain, qtype)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection(server, timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=server[0]) as tls:
            t0 = time.perf_counter()
            tls.sendall(struct.pack("!H", len(pkt)) + pkt)
            ln = struct.unpack("!H", _recv(tls, 2))[0]
            resp = _recv(tls, ln)
    return parse_response(resp), (time.perf_counter() - t0) * 1000


def _recv(conn, n):
    buf = b""
    while len(buf) < n:
        c = conn.recv(n - len(buf))
        buf += c if c else (_ for _ in ()).throw(ConnectionError())
    return buf


def show(domain, qtype_name, result, ms, transport):
    print(
        f"\n  [{transport}] {domain}  type={qtype_name}  status={result['rcode']}  ({ms:.1f}ms)"
    )
    for a in result["answers"]:
        print(f"    {a['type']}  {a['name']} -> {a['value']}  (TTL {a['ttl']}s)")
    if not result["answers"]:
        print("    (no answers)")


BATCH = [
    ("example.local", "A"),
    ("ipv6.example.local", "AAAA"),
    ("www.example.local", "CNAME"),
    ("mail.example.local", "MX"),
    ("google.com", "A"),
    ("gmail.com", "MX"),
    ("nonexistent.invalid", "A"),
]

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("domain", nargs="?", default="example.local")
    ap.add_argument("--type", default="A", choices=list(TYPE_MAP))
    ap.add_argument("--server", default="127.0.0.1")
    ap.add_argument("--udp-port", default=5353, type=int)
    ap.add_argument("--dot-port", default=8853, type=int)
    ap.add_argument("--dot", action="store_true", help="Use DNS-over-TLS")
    ap.add_argument("--batch", action="store_true", help="Run batch test")
    a = ap.parse_args()

    udp_srv = (a.server, a.udp_port)
    dot_srv = (a.server, a.dot_port)

    if a.batch:
        print(f"\n  Batch test -> {a.server}")
        for domain, t in BATCH:
            try:
                fn = query_dot if a.dot else query_udp
                srv = dot_srv if a.dot else udp_srv
                res, ms = fn(domain, TYPE_MAP[t], srv)
                ans = res["answers"][0]["value"] if res["answers"] else "-"
                print(f"  {domain:<30} {t:<6} {res['rcode']:<10} {ans:<35} {ms:.1f}ms")
            except Exception as e:
                print(f"  {domain:<30} ERROR: {e}")
    else:
        try:
            fn = query_dot if a.dot else query_udp
            srv = dot_srv if a.dot else udp_srv
            res, ms = fn(a.domain, TYPE_MAP[a.type], srv)
            show(a.domain, a.type, res, ms, "DoT" if a.dot else "UDP")
        except socket.timeout:
            print("  ERROR: timeout")
        except Exception as e:
            print(f"  ERROR: {e}")
