# performance_test.py — concurrent DNS load test
#
# Usage:
#   python performance_test.py
#   python performance_test.py --dot
#   python performance_test.py --clients 20 --queries 100

import argparse
import random
import socket
import ssl
import statistics
import struct
import threading
import time

from dns_packet import encode_name

SERVER = "127.0.0.1"
UDP_PORT = 5353
DOT_PORT = 8853

DOMAINS = [
    "example.local",
    "web.example.local",
    "api.example.local",
    "test.local",
    "google.com",
    "nonexistent.invalid",
]


def build_query(domain):
    return (
        struct.pack("!HHHHHH", random.randint(0, 65535), 0x0100, 1, 0, 0, 0)
        + encode_name(domain)
        + struct.pack("!HH", 1, 1)
    )


def send_udp(sock, domain):
    t0 = time.perf_counter()
    sock.sendto(build_query(domain), (SERVER, UDP_PORT))
    sock.recvfrom(4096)
    return (time.perf_counter() - t0) * 1000


def send_dot(domain):
    pkt = build_query(domain)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    t0 = time.perf_counter()
    with socket.create_connection((SERVER, DOT_PORT), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=SERVER) as tls:
            tls.sendall(struct.pack("!H", len(pkt)) + pkt)
            ln = struct.unpack("!H", _recv(tls, 2))[0]
            _recv(tls, ln)
    return (time.perf_counter() - t0) * 1000


def _recv(conn, n):
    buf = b""
    while len(buf) < n:
        buf += conn.recv(n - len(buf))
    return buf


def worker(n_queries, use_dot, results, lock):
    times = []
    fails = 0
    sock = None if use_dot else socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if sock:
        sock.settimeout(2.0)
    for _ in range(n_queries):
        try:
            ms = (
                send_dot(random.choice(DOMAINS))
                if use_dot
                else send_udp(sock, random.choice(DOMAINS))
            )
            times.append(ms)
        except:
            fails += 1
    if sock:
        sock.close()
    with lock:
        results["times"].extend(times)
        results["fails"] += fails


def run_test(clients, queries, use_dot):
    total = clients * queries
    transport = "DoT" if use_dot else "UDP"
    print(f"\n  [{transport}] {clients} clients x {queries} queries = {total} total...")

    results = {"times": [], "fails": 0}
    lock = threading.Lock()
    threads = [
        threading.Thread(target=worker, args=(queries, use_dot, results, lock))
        for _ in range(clients)
    ]
    t0 = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    wall = time.perf_counter() - t0

    times = results["times"]
    fails = results["fails"]
    qps = len(times) / wall if wall > 0 else 0

    print(
        f"  Sent/Received : {total} / {len(times)}  ({len(times)/total*100:.1f}% success)"
    )
    print(f"  Failures      : {fails}")
    print(f"  Time taken    : {wall:.2f}s")
    print(f"  Queries/sec   : {qps:.1f}")
    if times:
        print(f"  Min latency   : {min(times):.2f}ms")
        print(f"  Avg latency   : {statistics.mean(times):.2f}ms")
        print(f"  Max latency   : {max(times):.2f}ms")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--clients", default=10, type=int)
    ap.add_argument("--queries", default=50, type=int)
    ap.add_argument("--dot", action="store_true")
    a = ap.parse_args()
    print(f"\n  DNS Performance Test -> {SERVER}")
    run_test(a.clients, a.queries, a.dot)
    print()
