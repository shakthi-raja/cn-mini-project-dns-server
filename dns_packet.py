# dns_packet.py — parse and build raw DNS packets

import socket
import struct

# Record types
TYPE_A = 1
TYPE_NS = 2
TYPE_CNAME = 5
TYPE_MX = 15
TYPE_AAAA = 28
TYPE_ANY = 255
CLASS_IN = 1

# Response codes
RCODE_OK = 0
RCODE_FORMERR = 1
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
RCODE_NOTIMP = 4

RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP"}
TYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 15: "MX", 28: "AAAA", 255: "ANY"}
TYPE_MAP = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "AAAA": 28, "ANY": 255}


def encode_name(domain):
    out = b""
    for label in domain.rstrip(".").split("."):
        enc = label.encode("ascii")
        out += bytes([len(enc)]) + enc
    return out + b"\x00"


def decode_name(data, offset, depth=0):
    # Reads a DNS wire-format name. Handles compression pointers.
    if depth > 10:
        raise ValueError("Pointer loop")
    labels = []
    while offset < len(data):
        n = data[offset]
        if n == 0:  # end of name
            offset += 1
            break
        if (n & 0xC0) == 0xC0:  # compression pointer
            ptr = ((n & 0x3F) << 8) | data[offset + 1]
            if ptr >= offset:
                raise ValueError("Bad pointer")
            rest, _ = decode_name(data, ptr, depth + 1)
            if rest:
                labels.append(rest)
            return ".".join(labels), offset + 2
        end = offset + 1 + n
        labels.append(data[offset + 1 : end].decode("ascii"))
        offset = end
    return ".".join(labels).lower(), offset


def parse_header(data):
    if len(data) < 12:
        raise ValueError("Too short")
    txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    return {
        "id": txid,
        "qr": (flags >> 15) & 1,
        "opcode": (flags >> 11) & 0xF,
        "aa": (flags >> 10) & 1,
        "rd": (flags >> 8) & 1,
        "rcode": flags & 0xF,
        "qdcount": qd,
        "ancount": an,
    }


def parse_question(data, offset):
    domain, offset = decode_name(data, offset)
    if offset + 4 > len(data):
        raise ValueError("Truncated question")
    qtype, qclass = struct.unpack("!HH", data[offset : offset + 4])
    return domain, qtype, qclass, offset + 4


def build_response(
    txid, rd, domain, qtype, qclass, rdata=None, ttl=300, rcode=RCODE_OK, aa=0
):
    ancount = 1 if rdata else 0
    flags = 0x8000 | (rd << 8) | 0x0080 | (aa << 10) | rcode
    header = struct.pack("!HHHHHH", txid, flags, 1, ancount, 0, 0)
    q = encode_name(domain) + struct.pack("!HH", qtype, qclass)
    ans = (
        (
            encode_name(domain)
            + struct.pack("!HHIH", qtype, CLASS_IN, ttl, len(rdata))
            + rdata
        )
        if rdata
        else b""
    )
    return header + q + ans


def build_error(txid, rcode):
    return struct.pack("!HHHHHH", txid, 0x8000 | rcode, 0, 0, 0, 0)


def parse_response(data):
    hdr = parse_header(data)
    offset = 12
    for _ in range(hdr["qdcount"]):
        _, offset = decode_name(data, offset)
        offset += 4
    answers = []
    for _ in range(hdr["ancount"]):
        name, offset = decode_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _, ttl, rdlen = struct.unpack("!HHIH", data[offset : offset + 10])
        offset += 10
        rdata = data[offset : offset + rdlen]
        offset += rdlen
        # Decode rdata based on type
        if rtype == TYPE_A and rdlen == 4:
            val = socket.inet_ntoa(rdata)
        elif rtype == TYPE_AAAA and rdlen == 16:
            val = socket.inet_ntop(socket.AF_INET6, rdata)
        elif rtype in (TYPE_CNAME, TYPE_NS):
            val, _ = decode_name(data, offset - rdlen)
        elif rtype == TYPE_MX:
            pref = struct.unpack("!H", rdata[:2])[0]
            mxname, _ = decode_name(data, offset - rdlen + 2)
            val = f"priority={pref} server={mxname}"
        else:
            val = rdata.hex()
        answers.append(
            {
                "name": name,
                "type": TYPE_NAMES.get(rtype, str(rtype)),
                "ttl": ttl,
                "value": val,
            }
        )
    return {
        "rcode": RCODE_NAMES.get(hdr["rcode"], str(hdr["rcode"])),
        "ancount": hdr["ancount"],
        "answers": answers,
    }
