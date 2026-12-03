# Positive-control predictions

Status: **PRE-REGISTERED 2026-12-03, before pq-assure made any connection to this server.** This
file is not edited after it is timestamped.

## Plain Language Summary

We run one small server of our own, set up to accept only post-quantum hybrid key exchange. It
should pass every check that pq-assure makes. Before pointing the tool at it, we write down what
the tool should answer. We then fix the date of this text with an outside timestamping service,
publish it, and only then run the tool, once.

The point is to see whether the tool can say ACCEPT across the open internet when ACCEPT is the
right answer. **This is our own calibration server. It is not a finding about any customer or
other organisation.**

## These predictions are not blind

We built and configured the server, and we had already checked it with the OpenSSL program and a
browser ([setup checks](../../control/SETUP-CHECKS.md)). These are the expected values of a known
sample. What is being tested is pq-assure, not our ability to guess.

The tool's two refusal tests offer more than the setup checks did (older protocol versions and
older cipher suites), so their exact offers have not been tried on this server.

## The claim

| Item | Value |
|------|-------|
| Target | `pq.quantum-clarity.com`, port 443 |
| Claim file | [claim.frozen.json](claim.frozen.json) |
| Claim hash (SHA-256, Secure Hash Algorithm 256-bit) | `6026a993a140c1cac8ccc4877d7d4c2c25d4671bd549d9a33ba26fa7205bcf22` |
| Frozen at (this machine's clock, UTC, Coordinated Universal Time) | 2026-12-03T21:52:24Z |
| Tries per predicate | 5, with a 10-second time limit each |
| Signing key | [../public.json](../public.json), fingerprint `sha256:a6f665a3215f5e33be73c4a4e1d7e54efffd2e60660a4bef0a76649f22b6d668` |
| Tool | pq-assure 0.1.1, rule set `pq-assure-rules/1`, client `/usr/bin/openssl` 3.5.5 |
| Server settings | [control/nginx/tls.conf](../../control/nginx/tls.conf): TLS (Transport Layer Security) 1.3 only, three hybrid groups |

## Predictions

P1 is "picks post-quantum or hybrid", P2 is "refuses classical only", P3 is "refuses TLS 1.2 and
lower", P4 records certificate signatures. ML-KEM is the Module-Lattice-Based Key-Encapsulation
Mechanism.

| Predicate | Verdict | What each of the five tries should show | Confidence |
|-----------|---------|------------------------------------------|------------|
| P1 | ACCEPT | completed, TLS 1.3, group `0x11ec` (`X25519MLKEM768`) | high |
| P2 | ACCEPT | refused with alert 40 (handshake failure), and the matching P1 connection completed | high |
| P3 | ACCEPT | refused with alert 70 (protocol version), and the matching P1 connection completed | high |
| P4 | OBSERVED | the classical chain below, the same on all five | high |
| Overall | **ACCEPT** | exit status 0; 15 handshakes: 5 completed, 10 refused | high |

### Reasoning

- **P1.** The tool offers ML-KEM, hybrid and classical groups and sends a key share for
  `X25519MLKEM768`. The server allows that group and lists it first, so there is nothing to
  negotiate away from it.
- **P2.** The tool offers only classical groups. The server has no classical group enabled on its
  own, so there is no group in common and it should refuse. Setup check B saw alert 40.
- **P3.** The tool offers TLS 1.0 to 1.2. The server enables TLS 1.3 only. Setup check C saw alert
  70 for TLS 1.2.
- **P4.** The certificate chain is classical: that is expected, and P4 only records it. The chain
  file on the server, read over SSH (Secure Shell) and not by a TLS connection, holds these four,
  in this order. ECDSA is the Elliptic Curve Digital Signature Algorithm; RSA is
  Rivest-Shamir-Adleman.

| Certificate | Signed with | Certificate SHA-256 |
|-------------|-------------|---------------------|
| `pq.quantum-clarity.com` | ECDSA with SHA-384 (`1.2.840.10045.4.3.3`) | `a11ebda8911608ab6ab77304d06c3a33d1c7f9b4f1c2f6ba1e7b81cc65d858e2` |
| Let's Encrypt `YE1` | ECDSA with SHA-384 | `a2372d06431e9716365eeed47ec020351497d182fcc038e457e58168a03cac07` |
| ISRG (Internet Security Research Group) `Root YE` | ECDSA with SHA-384 | `0fc0901cca2bae9e9fdbb02d50d02f1094f7b36672086991b9e897626dc485f0` |
| `ISRG Root X2` | RSA with SHA-256 (`1.2.840.113549.1.1.11`) | `ee5f7abd6981bb0255632cd8f49283451b4b18844d12040b44ee00f07b8fe2c6` |

## What would count as a surprise

Any of these is reported as it is, with no rerun.

| Surprise | What it might mean |
|----------|--------------------|
| FLAG on any predicate | tries behaved differently: two address families, two machines answering, or a change during the run. The name has no IPv6 (Internet Protocol version 6) record, so a difference between address families is **not** expected |
| ABSTAIN on any predicate | a time-out or dropped connection, or a refusal that was not one of the counted alerts |
| ABSTAIN or an uncounted alert on P2 or P3 only | the server refuses the tool's wider offer in a way the setup checks did not show |
| REJECT on P2 or P3 | the server accepted classical or old TLS: our configuration is wrong, or something else answered |
| P1 group other than `0x11ec` | the server or the tool does not behave as we think |
| A P4 fingerprint different from the table | the handshake did not end at the holder of our certificate, for example an inspecting proxy |
| Offline verification fails | a fault in pq-assure or damaged evidence |

## Procedure

1. Timestamp this file and the frozen claim with OpenTimestamps (`ots` 0.8.0).
2. Commit them with the `.ots` files and push to the public repository.
3. Only then run, once, from the same machine and network as the setup checks. The intention is to
   wait first for the Bitcoin attestation (below); `results.md` says whether that was done.

```bash
pq-assure probe demo/control/claim.frozen.json --out demo/control/run --keys keys/demo
```

4. No retries and no rerun. A different result is a finding. Any fix needs a new prediction file,
   a new freeze and a new timestamp.
5. Verify offline, with no network, and write `results.md`.

## What the timestamp shows, and what it does not

OpenTimestamps puts a fingerprint of each file into the Bitcoin blockchain. It shows that these
two files existed, exactly as they are, by the time of that block, without relying on our clock.

- The attestation completes some hours after stamping. Until `ots upgrade` is run on the `.ots`
  files and the result committed, they hold only promises from calendar servers.
- If the run is made **before** that block, the block does not show that these predictions came
  before the run. Only our commit and push times would show that.
- If the run is made **after** that block, the run time recorded in the receipt is later than an
  outside date for these predictions. The receipt's time still comes from our clock.
- Neither way shows that no earlier run was made. The server is ours and could be probed any
  number of times. For that you rely on our statement above.
