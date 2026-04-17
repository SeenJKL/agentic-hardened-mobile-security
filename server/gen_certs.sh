#!/bin/bash
# gen_certs.sh — generate self-signed TLS cert for VulnLab server

set -e


echo "Generating self-signed certificate"
openssl req -x509 \
    -newkey rsa:2048 \
    -keyout key.pem \
    -out cert.pem \
    -days 365 \
    -subj "/CN=vulnlab.local"\
    -addext "subjectAltName=IP:127.0.0.1,IP:10.0.2.2"

echo "Extracting SHA-256 certificate pin"
PIN=$(openssl x509 -in cert.pem -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary \
  | base64)

echo "Certificate pin (sha256):"
echo "  sha256/$PIN"
