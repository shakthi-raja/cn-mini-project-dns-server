# Custom DNS Server

### Computer Networks Socket Programming Mini Project — Team 01

## Overview

This project implements a **custom DNS server from scratch in Python** using low-level socket programming. The server listens for DNS queries over **UDP** and also supports **DNS-over-TLS (DoT)** for encrypted DNS communication.

When a DNS request arrives, the server parses the raw DNS packet, validates the domain name, and checks a **local DNS zone database** for matching records. If the domain exists locally, the server responds with an **authoritative answer**. If it is not found locally, the request is **forwarded to an upstream resolver (Google DNS – 8.8.8.8)** and the response is relayed back to the client.

---

# High Level System Architecture

```
                +-----------------------+
                |       DNS Client      |
                +-----------+-----------+
                            |
                            |
                     UDP / TLS Query
                            |
                            v
                +-----------------------+
                |       DNS Server      |
                |                       |
                |  UDP Listener :5353   |
                |  TLS Listener :8853   |
                |                       |
                |  Query Handler        |
                +-----------+-----------+
                            |
                    +-------+-------+
                    |               |
                    v               v
             Local Zone DB     Upstream DNS
                                (8.8.8.8)
```

---

# Query Processing Flow

```
  Client Request
        |
        v
 Receive DNS packet
        |
 Validate DNS header
        |
Parse question section
        |
  Check local zone
    /         \
   /           \
 Hit           Miss
  |             |
  v             v
Return      Forward to
local       upstream DNS
response
```

---

## Project Structure

```
cn-mini-project-dns-server/
├── dns_packet.py        # Parse and build raw DNS packets
├── dns_resolver.py      # Local zone database + upstream forwarding
├── dns_server.py        # UDP listener + DoT listener + query handler
├── dns_client.py        # Test client - UDP and DoT, all record types
├── performance_test.py  # Concurrent load tester
├── generate_certs.sh    # Creates self-signed TLS certificate
└── README.md
```

---

## Log Output — UDP vs DoT

Every log line starts with **[UDP]** or **[DoT]** so you can always tell
which transport a query arrived on:

```
12:01:05 [UDP] Listening on 0.0.0.0:5353
12:01:05 [DoT] Listening on 0.0.0.0:8853
12:01:10 [UDP] QUERY   127.0.0.1        example.local                  type=1
12:01:10 [UDP] LOCAL   example.local                  -> 192.168.1.10  (1.2ms)
12:01:11 [DoT] QUERY   127.0.0.1        google.com                     type=1
12:01:11 [DoT] FORWARD google.com                     -> 8.8.8.8       (38.4ms)
12:01:12 [UDP] QUERY   127.0.0.1        mail.example.local             type=15
12:01:12 [UDP] LOCAL   mail.example.local             -> (10, smtp...) (0.8ms)
12:01:13 [UDP] REJECTED invalid domain from 127.0.0.1: 'bad..domain'
12:01:43 --- STATS: total=4  local=2  forwarded=1  errors=1 ---
```

---

## Supported Record Types

| Type  | Number | RDATA format      | Example               |
| ----- | ------ | ----------------- | --------------------- |
| A     | 1      | 4-byte IPv4       | 192.168.1.10          |
| NS    | 2      | Domain name       | ns1.example.com       |
| CNAME | 5      | Domain name       | web.example.local     |
| MX    | 15     | Priority + domain | 10 smtp.example.local |
| AAAA  | 28     | 16-byte IPv6      | ::1                   |
| ANY   | 255    | Wildcard          | returns all records   |

---

## Security Checks

| Check                      | Where                   | What it does                           |
| -------------------------- | ----------------------- | -------------------------------------- |
| Minimum packet size        | `parse_header()`        | Rejects anything under 12 bytes        |
| Null bytes / control chars | `is_valid_domain()`     | Rejects domains with ASCII < 32        |
| Label too long             | `is_valid_domain()`     | Each label ≤ 63 chars                  |
| Name too long              | `is_valid_domain()`     | Domain ≤ 253 chars                     |
| Bad label characters       | `is_valid_domain()`     | Only letters, digits, hyphens          |
| Pointer loops              | `decode_name()`         | Depth limit prevents compression loops |
| Upstream timeout           | `forward_to_upstream()` | Timeout returns SERVFAIL               |
| TLS version                | `run_dot()`             | Minimum TLSv1.2                        |
| Stats race condition       | `handle_query()`        | Protected using `threading.Lock()`     |

---

## Requirements

- Python 3.10 or newer
- OpenSSL command-line tool (for certificate generation)
- No third-party libraries required

---

## Setup

### Step 1 — Clone the repository

```
git clone https://github.com/shakthi-raja/cn-mini-project-dns-server.git
cd cn-mini-project-dns-server
```

### Step 2 — Generate TLS certificate

```
chmod +x generate_certs.sh
./generate_certs.sh
```

This creates:

```
server.crt
server.key
```

### Step 3 — Start the server

```
python dns_server.py
```

---

## Server Options

```
python dns_server.py [OPTIONS]

--host      IP address to bind on         default: 0.0.0.0
--udp-port  UDP port for DNS              default: 5353
--tls-port  TCP port for DNS-over-TLS     default: 8853
--cert      TLS certificate file          default: server.crt
--key       TLS private key               default: server.key
```

---

## Client Usage

```
python dns_client.py [DOMAIN] [OPTIONS]
```

Examples:

```
python dns_client.py example.local
python dns_client.py ipv6.example.local --type AAAA
python dns_client.py mail.example.local --type MX
python dns_client.py www.example.local --type CNAME
python dns_client.py google.com
python dns_client.py example.local --dot
python dns_client.py --batch
```

---

## Performance Test

Run concurrent DNS workload tests.

```
python performance_test.py
```

Examples:

```
python performance_test.py --clients 50 --queries 100
python performance_test.py --dot
```

Metrics reported:

- Query throughput (QPS)
- Average latency
- Min latency
- Max latency
- Success rate

---

## Using dig to Test

```
dig @127.0.0.1 -p 5353 example.local
dig @127.0.0.1 -p 5353 ipv6.example.local AAAA
dig @127.0.0.1 -p 5353 mail.example.local MX
dig @127.0.0.1 -p 5353 www.example.local CNAME
dig @127.0.0.1 -p 5353 google.com
```

---

## Adding Local Records

Edit the `ZONE` dictionary inside `dns_resolver.py`:

```python
ZONE = {
    "myserver.local":  {"type": TYPE_A, "value": "192.168.1.100", "ttl": 300},
    "myv6.local":      {"type": TYPE_AAAA, "value": "::1", "ttl": 300},
    "mymail.local":    {"type": TYPE_MX, "value": (10, "smtp.mymail.local"), "ttl": 300},
    "alias.local":     {"type": TYPE_CNAME, "value": "myserver.local", "ttl": 60},
}
```

TTL is the **time-to-live in seconds** for caching.
