# dns_resolver.py — local zone database and upstream forwarding

import logging
import socket

from dns_packet import TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_MX

logger = logging.getLogger("dns")
UPSTREAM = ("8.8.8.8", 53)

# Local zone — add your records here
ZONE = {
    "example.local": {"type": TYPE_A, "value": "192.168.1.10", "ttl": 300},
    "web.example.local": {"type": TYPE_A, "value": "192.168.1.30", "ttl": 300},
    "api.example.local": {"type": TYPE_A, "value": "192.168.1.40", "ttl": 300},
    "test.local": {"type": TYPE_A, "value": "127.0.0.1", "ttl": 30},
    "ipv6.example.local": {"type": TYPE_AAAA, "value": "::1", "ttl": 300},
    "mail.example.local": {
        "type": TYPE_MX,
        "value": (10, "smtp.example.local"),
        "ttl": 300,
    },
    "www.example.local": {"type": TYPE_CNAME, "value": "web.example.local", "ttl": 300},
}


def lookup_local(domain, qtype):
    rec = ZONE.get(domain.lower())
    if rec is None or rec["type"] != qtype:
        return None, None
    return _encode_rdata(rec["type"], rec["value"]), rec["ttl"]


def _encode_rdata(rtype, value):
    if rtype == TYPE_A:
        return socket.inet_aton(value)
    if rtype == TYPE_AAAA:
        return socket.inet_pton(socket.AF_INET6, value)
    if rtype == TYPE_MX:
        priority, host = value
        name = b"".join(bytes([len(l)]) + l.encode() for l in host.split(".")) + b"\x00"
        return bytes([0, priority]) + name
    if rtype == TYPE_CNAME:
        return (
            b"".join(bytes([len(l)]) + l.encode() for l in value.split(".")) + b"\x00"
        )


def forward_to_upstream(raw_query):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(3.0)
            s.sendto(raw_query, UPSTREAM)
            resp, _ = s.recvfrom(4096)
            return resp
    except socket.timeout:
        logger.warning("Upstream timed out")
    except OSError as e:
        logger.error(f"Upstream error: {e}")
    return None
