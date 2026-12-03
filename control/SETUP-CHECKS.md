# Setup checks

## Plain Language Summary

Before the real test, we checked that the server is configured as intended, using the OpenSSL
program directly and one web browser. It accepted each of the three post-quantum hybrid methods,
refused the older methods, and refused the older protocol version. The connection checks held no
surprise. One logging setting was changed afterwards, and one thing is unexplained (both below). **These are configuration checks, not the pq-assure result.**

This is Quantum-Clarity's own calibration server, not a finding about any other organisation.

## Results

Target `pq.quantum-clarity.com`, port 443, on 2026-12-03, from WSL (Windows Subsystem for Linux)
over IPv4 (Internet Protocol version 4). Client: `/usr/bin/openssl` 3.5.5. TLS means Transport
Layer Security; ML-KEM means Module-Lattice-Based Key-Encapsulation Mechanism.

| Case | Offered | Expected | Seen | Handshakes made |
|------|---------|----------|------|-----------------|
| A | `X25519MLKEM768` only | completes with that group | completed, TLS 1.3, `X25519MLKEM768` | 1 |
| B | classical groups only (16) | fails at the handshake | alert 40, handshake failure | 1 |
| C | TLS 1.2 only | fails | alert 70, protocol version | 1 |
| D | `SecP256r1MLKEM768` only | completes with that group | completed, TLS 1.3, `SecP256r1MLKEM768` | 1 |
| E | `SecP384r1MLKEM1024` only | completes with that group | completed, TLS 1.3, `SecP384r1MLKEM1024` | 1 |

The limit was three handshakes per case; one was used for each.

## Browser

Google Chrome 158.0.8127.91 on Windows, run once without a window (`--headless=new`) and with an
empty temporary profile, at 2026-12-03T21:48:38Z. The page loaded and reported group
`X25519MLKEM768`, version `TLSv1.3`. No browser without post-quantum key exchange was tried, so
the page's statement that such browsers fail rests on case B.

## Other checks (no handshake with port 443)

- nginx 1.28.3, "built with OpenSSL 3.5.5", linked to the system's libraries.
- `openssl list -tls-groups` on the server lists all three hybrid groups.
- Port 80 answers with a redirect to `https://pq.quantum-clarity.com`; a missing certificate
  challenge file gives "404 not found".

## What was wrong, and what was changed

nginx's error log, at its default level, recorded the visitor's address for each failed request,
while the page says the server keeps no log of page visits. The error log level was raised to
critical errors only, before the pre-registered run. No TLS setting changed, so cases A to E were
not repeated.

## Unexplained

While that log was still on: 33 seconds after one of our port 80 requests for a made-up path, a
second, unrelated address requested the same path. We do not know why. Plain HTTP (Hypertext
Transfer Protocol) on port 80 is not encrypted. The adjudicated connections are TLS on port 443,
and the predictions include a check that they reach the server holding this certificate's key.

## Certificate renewal

`certbot renew --dry-run --run-deploy-hooks` succeeded, and the nginx reload hook ran.

## Raw output of `control/check.sh`

```
run at 2026-12-03T21:48:30Z
OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026)
== A: X25519MLKEM768 only
   options: -groups X25519MLKEM768
Connecting to 192.155.85.186
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN=pq.quantum-clarity.com
Hash used: SHA256
Signature type: ecdsa_secp256r1_sha256
Verification: OK
Negotiated TLS1.3 group: X25519MLKEM768
DONE
   exit status: 0
== B: classical groups only
   options: -groups x25519:secp256r1:secp384r1:secp521r1:x448:brainpoolP256r1tls13:brainpoolP384r1tls13:brainpoolP512r1tls13:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
Connecting to 192.155.85.186
40B74260D17D0000:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:../ssl/record/rec_layer_s3.c:918:SSL alert number 40
   exit status: 1
== C: TLS 1.2 only
   options: -tls1_2
Connecting to 192.155.85.186
40A7519DB57C0000:error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:../ssl/record/rec_layer_s3.c:918:SSL alert number 70
   exit status: 1
== D: SecP256r1MLKEM768 only
   options: -groups SecP256r1MLKEM768
Connecting to 192.155.85.186
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN=pq.quantum-clarity.com
Hash used: SHA256
Signature type: ecdsa_secp256r1_sha256
Verification: OK
Negotiated TLS1.3 group: SecP256r1MLKEM768
DONE
   exit status: 0
== E: SecP384r1MLKEM1024 only
   options: -groups SecP384r1MLKEM1024
Connecting to 192.155.85.186
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN=pq.quantum-clarity.com
Hash used: SHA256
Signature type: ecdsa_secp256r1_sha256
Verification: OK
Negotiated TLS1.3 group: SecP384r1MLKEM1024
DONE
   exit status: 0
```
