# Demo results

## Plain Language Summary

We wrote down what we expected for three public websites, saved that, and then tested each one
once. All the guesses turned out right. Two sites chose a post-quantum method when offered one.
All three still accepted older methods when offered only those. These organisations never made
the claims we tested; we wrote the claims to exercise the tool, so REJECT is not a fault found in
anyone.

## What was done

- Predictions and frozen claims committed and pushed before any connection to the targets:
  commit `83476eccbefee53e0f27bf90c11f6786a2902a68`, 2026-12-03 17:46:58 UTC (Coordinated
  Universal Time). See [predictions.md](predictions.md).
- One run per target on 2026-12-03, from 17:47:06 to 17:47:13 UTC. 15 handshakes each, 45 in
  total. No retries and no repeat runs.
- Client: `/usr/bin/openssl`, OpenSSL 3.5.5, from a single network location.
- Evidence and signed receipts are in [evidence/](evidence/).

## Predicted and actual

P1 is "picks post-quantum or hybrid", P2 is "refuses classical only", P3 is "refuses TLS
(Transport Layer Security) 1.2 and lower", P4 records certificate signatures.

| Target | | P1 | P2 | P3 | P4 | Overall |
|--------|---|----|----|----|----|---------|
| `www.cloudflare.com` | predicted | ACCEPT | REJECT | REJECT | OBSERVED | REJECT |
| | actual | ACCEPT | REJECT | REJECT | OBSERVED | REJECT |
| `www.google.com` | predicted | ACCEPT | REJECT | REJECT | OBSERVED | REJECT |
| | actual | ACCEPT | REJECT | REJECT | OBSERVED | REJECT |
| `github.com` | predicted | REJECT | REJECT | REJECT | OBSERVED | REJECT |
| | actual | REJECT | REJECT | REJECT | OBSERVED | REJECT |

**Two counts, both with no misses.**

- **Nine predicted verdicts, all matched:** P1, P2 and P3 for each of the three targets. This is
  the count to quote. The one marked low confidence in advance (P1 for `github.com`) held.
- **Fifteen predicted values in the table, all matched:** the nine verdicts, plus three overall
  verdicts and three P4 observations.

The other six are not independent tests: each overall verdict follows from the verdicts beside
it, and the P4 observations were near certain. Choosing to quote nine was decided after the run;
the table and the predictions are unchanged.

A clean sweep says more about how predictable these targets are than about the tool. Most verdicts
were ones any informed person would have guessed.

## What was observed

Every split below was 5 of 5. No repetition was inconclusive.

| Target | Ordinary offer (`h1`) | Classical only (`h2`) | TLS 1.2 and lower (`h3`) | Addresses reached: all 15 tries (ordinary 5) |
|--------|----------------------|----------------------|--------------------------|-------------------|
| `www.cloudflare.com` | TLS 1.3, X25519MLKEM768 | TLS 1.3, X25519 | TLS 1.2 completed | 2 (2) |
| `www.google.com` | TLS 1.3, X25519MLKEM768 | TLS 1.3, X25519 | TLS 1.2 completed | 6 (4) |
| `github.com` | TLS 1.3, X25519 | TLS 1.3, X25519 | TLS 1.2 completed | 4 (3) |

- **`github.com`** was offered post-quantum and hybrid groups, with a key share for
  X25519MLKEM768, and chose the classical X25519 on all five tries, at the three addresses those tries reached.
- **P3** shows that TLS 1.2 was accepted. The server picked the highest version offered, so this
  says nothing about whether TLS 1.1 or 1.0 would also be accepted.
- **P4:** every certificate signature recorded on all three chains was classical, either ECDSA
  (Elliptic Curve Digital Signature Algorithm) or RSA (Rivest-Shamir-Adleman). A hybrid key
  agreement came with classical authentication.

## Cross-check

Verdicts are computed from the message dumps only. As an independent comparison, the version and
group in each of the 45 outcomes were compared with the summary OpenSSL itself printed. There
were no disagreements. All three receipts verified offline, inside a network namespace with no
network, against the pre-registered claim hashes.

## What this demo did not exercise

All 45 handshakes completed. So the public targets never tested how a refusal, a timeout or a
disagreement between back ends is read, and produced no ACCEPT for P2 or P3, no FLAG and no
ABSTAIN. Those paths have been tested only against local servers.

It also shows nothing about other regions, other host names of the same organisations, browsers,
HTTP/3 (Hypertext Transfer Protocol version 3), or how these servers behave later.

The order "predictions first" rests on a commit time from the operator's machine and a push made
while the repository was still private, so outsiders could not watch it happen.

## Check it yourself

```bash
pq-assure verify demo/evidence/cloudflare/receipt.json --evidence demo/evidence/cloudflare/evidence --public-key demo/public.json --expect-claim-sha256 a00e72dd98121245fc7089ea81f71e87ad69596a6a2c127d009a86e71f089bd0
```

```bash
pq-assure verify demo/evidence/google/receipt.json --evidence demo/evidence/google/evidence --public-key demo/public.json --expect-claim-sha256 c3a5ddd77f6e68844e9f60de8f42030b67660a03f690c3ff5455e009a5767ce3
```

```bash
pq-assure verify demo/evidence/github/receipt.json --evidence demo/evidence/github/evidence --public-key demo/public.json --expect-claim-sha256 1bc6efcef2129dbcbe31e21e3943e35234fcce35a5642d2dbe887ead6747ad12
```

`demo/public.json` ships beside the receipts, so by itself this shows they are consistent, not
who made them.

## Session secrets in this folder

The `.out` text files of the TLS 1.2 handshakes contain master keys of these test connections.
The connections carried no application data and are over, but secret scanners may flag them. The
`.msg` dumps do not contain those keys. The files stay unchanged because the receipts hold their
hashes. Later versions do not store them.
