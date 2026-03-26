#!/bin/bash
# generate_certs.sh — creates a self-signed TLS certificate for DNS-over-TLS.

set -e

openssl req -x509 -newkey rsa:2048 \
  -keyout server.key \
  -out    server.crt \
  -days   365 -nodes \
  -subj   "/C=IN/ST=Karnataka/L=Bengaluru/O=DNSProject/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

echo "Created: server.crt and server.key"
echo "Run:     python dns_server.py"
