# The calibration server

## Plain Language Summary

This folder rebuilds one small public server, `pq.quantum-clarity.com`, that Quantum-Clarity
owns. It is set up to accept only post-quantum hybrid key exchange, so every check pq-assure
adjudicates should pass. It is a known-good sample for testing the tool. **It is not a finding
about any customer or other organisation.**

Authentication on this server is still classical: its certificate is not post-quantum.

## What is here

| File | What it is |
|------|------------|
| [HOSTING.md](HOSTING.md) | Provider, cost, address, host key fingerprint, hardening |
| [harden.sh](harden.sh) | Administrator account, SSH (Secure Shell) lockdown, firewall, updates |
| [setup.sh](setup.sh) | nginx, certificate, page |
| [nginx/nginx.conf](nginx/nginx.conf) | Port 80: certificate challenges and a redirect |
| [nginx/tls.conf](nginx/tls.conf) | Port 443: the settings under test |
| [www/index.html](www/index.html) | The one page |
| [SETUP-CHECKS.md](SETUP-CHECKS.md) | Configuration checks made before the adjudicated run |

## Rebuild

1. Create and harden the server as in [HOSTING.md](HOSTING.md).
2. Point the DNS (Domain Name System) `A` record for `pq` at it. Add no `AAAA` record.
3. From the repository on your own machine:

```bash
tar -cf - control/setup.sh control/nginx control/www | ssh -i ~/.ssh/pq_control pqadmin@pq.quantum-clarity.com 'tar -xf - && sudo ./control/setup.sh'
```

No secret is stored here. The certificate's private key is made on the server and stays there.

## The settings under test

TLS (Transport Layer Security), served by nginx with the system's OpenSSL (3.5.5 when built):

- `ssl_protocols TLSv1.3;`
- `ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024;`, all three being
  hybrids with ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism). No classical group is
  offered on its own.

## Choices made here

- **IPv4 (Internet Protocol version 4) only.** nginx does not listen on IPv6, and the name has no
  IPv6 record. IPv6 is therefore not tested.
- **No log of page visits.** nginx's access log is off, and its error log records critical errors
  only. A critical error can still include the address of the connection that caused it.
- **Certificate:** Let's Encrypt, with an ECDSA (Elliptic Curve Digital Signature Algorithm) key,
  proved over HTTP-01 (a file served on port 80). `certbot.timer` renews it, and a hook reloads
  nginx afterwards. No email address was given to Let's Encrypt, so it sends no warnings.
- **Connection counters, for the operator only.** nginx `stub_status` listens on
  `127.0.0.1:8080`, so it cannot be reached from outside the machine, and has no log of its own.
  It shows totals since nginx last restarted (open connections, connections accepted and handled,
  requests), with no address, time or path. Read them over SSH:

```bash
ssh -i ~/.ssh/pq_control pqadmin@pq.quantum-clarity.com 'curl -s http://127.0.0.1:8080/stub_status'
```

  The first time you connect by name, compare the host key fingerprint with
  [HOSTING.md](HOSTING.md) before you accept it.

- **Session tickets are off**, so that visits do not resume earlier sessions.
- Certificate logs are public, so the name is visible to anyone watching them.

## When it is no longer needed

Delete the server at the provider (powering it off does not stop the charge), remove the `pq`
record, and delete `~/.ssh/pq_control`.
