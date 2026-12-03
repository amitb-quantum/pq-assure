#!/usr/bin/env bash
# Configuration checks of the calibration server with OpenSSL itself (not pq-assure). Each run
# makes exactly one TLS (Transport Layer Security) handshake per case: five in all. Record the
# output in SETUP-CHECKS.md. -brief prints no session secrets.
set -u

NAME=pq.quantum-clarity.com
OPENSSL=/usr/bin/openssl
CLASSICAL=x25519:secp256r1:secp384r1:secp521r1:x448:brainpoolP256r1tls13:brainpoolP384r1tls13:brainpoolP512r1tls13:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192

check() {
    local label=$1
    shift
    printf '== %s\n   options: %s\n' "$label" "$*"
    env OPENSSL_CONF=/dev/null LC_ALL=C timeout 30 "$OPENSSL" s_client -4 \
        -connect "$NAME:443" -servername "$NAME" -brief -verify_return_error "$@" </dev/null 2>&1
    printf '   exit status: %s\n' "$?"
}

date -u '+run at %Y-%m-%dT%H:%M:%SZ'
"$OPENSSL" version
check "A: X25519MLKEM768 only" -groups X25519MLKEM768
check "B: classical groups only" -groups "$CLASSICAL"
check "C: TLS 1.2 only" -tls1_2
check "D: SecP256r1MLKEM768 only" -groups SecP256r1MLKEM768
check "E: SecP384r1MLKEM1024 only" -groups SecP384r1MLKEM1024
