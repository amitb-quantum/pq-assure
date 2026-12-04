# Positive-control results

## Plain Language Summary

We run one small server of our own, set up to accept only post-quantum hybrid key exchange. We
wrote down what pq-assure should answer, had that text dated by an outside timestamping service,
and then ran the tool once. It answered ACCEPT on all three pass-or-fail checks and ACCEPT
overall, as predicted. This shows that the tool can say ACCEPT across the open internet for a
known-good sample.

**This is our own calibration server. It is not a finding about any customer or other
organisation.** The server's certificate, which proves its identity, still uses classical
(not post-quantum) signatures.

## What was done

All dates below are in UTC (Coordinated Universal Time). Pacific time is eight hours earlier.

| When (UTC) | What | Whose clock |
|------------|------|-------------|
| 2026-12-03 21:52:24 | claim frozen | ours |
| 2026-12-03 21:53 | predictions and claim timestamped with OpenTimestamps; committed and pushed (commit `e26d0b6`) | ours |
| 2026-12-04 00:00:44 | Bitcoin block 978677, which holds both fingerprints | the miner's |
| 2026-12-04 01:13 | attestation checked, written here, committed and pushed (commit `10e3c05`) | ours |
| 2026-12-04 01:13:40 to 01:13:41 | the one run: 15 handshakes | ours |

- We waited for the Bitcoin attestation before the run, as
  [predictions.md](predictions.md) said we intended to.
- One run. No retries and no repeat run.
- Client: `/usr/bin/openssl`, OpenSSL 3.5.5, with pq-assure 0.1.1, from the same machine and
  network as the setup checks.
- Before the run, over SSH (Secure Shell) and without connecting to the web server: the three
  configuration files matched the repository, and the certificate was the one predicted.
- Evidence and the signed receipt are in [run/](run/); the tool's printed output is in
  [run.probe.log](run.probe.log).

## Predicted and actual

P1 is "picks post-quantum or hybrid", P2 is "refuses classical only", P3 is "refuses TLS
(Transport Layer Security) 1.2 and lower", P4 records certificate signatures.

| Item | Predicted | Actual | Match |
|------|-----------|--------|-------|
| P1 | ACCEPT: TLS 1.3, group `0x11ec` (`X25519MLKEM768`), 5 of 5 | ACCEPT: the same, 5 of 5 | yes |
| P2 | ACCEPT: alert 40, with the P1 connection completed, 5 of 5 | ACCEPT: the same, 5 of 5 | yes |
| P3 | ACCEPT: alert 70, with the P1 connection completed, 5 of 5 | ACCEPT: the same, 5 of 5 | yes |
| P4 | OBSERVED: the four-certificate classical chain, 5 of 5 | OBSERVED: all four fingerprints and signature types as listed, 5 of 5 | yes |
| Overall | ACCEPT, exit status 0 | ACCEPT, exit status 0 | yes |
| Handshakes | 15: 5 completed, 10 refused | 15: 5 completed, 10 refused | yes |

**No misses, so there is none to explain.** None of the surprises listed in advance occurred.

These predictions were not blind: we built the server and had checked it before. The match is
evidence about the tool on a known sample, not about our ability to predict.

## Cross-check

Verdicts are computed from the message dumps only. As a comparison, the summaries that OpenSSL
itself printed were read afterwards: `X25519MLKEM768` and TLS 1.3 on the five ordinary tries,
alert 40 on the five classical-only tries, alert 70 on the five old-version tries, and no cipher
agreed on any of those ten. All 15 reached the same IPv4 (Internet Protocol version 4) address.
There were no disagreements.

The receipt verified offline, in a network namespace with no network, against the
pre-registered claim hash.

## What this does not show

- **One vantage point.** One network, one machine. Another region or network may see something
  else.
- **One time.** About one second on one day. It says nothing about how the server behaves later.
- **Our own server.** We chose the settings, so that it would pass. It is no evidence about how
  common such settings are, or about anyone else's server.
- **Classical authentication.** The certificate and the handshake signature are classical. P4
  records this and does not pass or fail it.
- **One implementation at both ends.** The server is nginx using OpenSSL 3.5.5, and the client is
  OpenSSL 3.5.5. Other server software may refuse in ways the tool reads differently.
- **IPv4 only, and not a browser.** IPv6 (Internet Protocol version 6) was not tested.
- **Not every verdict.** This run exercised ACCEPT. It exercised no FLAG, REJECT or ABSTAIN, no
  time-out and no disagreement between machines.
- **Unauthenticated refusals.** The ten refusal messages arrive before encryption starts, so
  something on the network path could have forged them.
- **Not that no earlier run was made.** The server is ours and could be probed any number of
  times. For that you rely on our statement above.

See also [Limitations](../../docs/LIMITATIONS.md).

## Check it yourself

From the top folder of the repository, with the `pq-assure` environment active:

```bash
pq-assure verify demo/control/run/receipt.json --evidence demo/control/run/evidence --public-key demo/public.json --expect-claim-sha256 6026a993a140c1cac8ccc4877d7d4c2c25d4671bd549d9a33ba26fa7205bcf22
```

The same with the network cut off (Linux):

```bash
unshare --user --map-root-user --net pq-assure verify demo/control/run/receipt.json --evidence demo/control/run/evidence --public-key demo/public.json --expect-claim-sha256 6026a993a140c1cac8ccc4877d7d4c2c25d4671bd549d9a33ba26fa7205bcf22
```

`demo/public.json` ships beside the receipt, so by itself this shows they are consistent, not who
made them.

## Check the timestamp

SHA-256 is the 256-bit Secure Hash Algorithm.

| Item | Value |
|------|-------|
| Bitcoin block height | 978677 |
| Block time (set by the miner) | 2026-12-04T00:00:44Z |
| Block hash | `000000000000000000016d2779c608b2f8645cb13edf85db662850f6f685f26e` |
| Merkle root (one fingerprint of all the block's transactions) | `265ba8d89c5f8e59f5315052d90b845adfd7433d96afeb1296592085064dc812` |
| Transaction holding the fingerprint | `76acb39b5da9d0155329002c74411883e39336c7c2a09a58d62260651a5ad07c` |
| `predictions.md` SHA-256 | `3f1f723102a00f5cdeeddb75298376add9dc0f9e00d899156101421bccd7f3e5` |
| `claim.frozen.json` SHA-256 | `df382aa8663fb833565b5f4eb48e0f7041e77935be538e87679063c1dba1551e` |

**How it was checked, before the run** (6 confirmations at the time). `ots upgrade` completed both
proofs. The merkle root was recomputed from each file's own bytes and compared with the header of
block 978677 as served by two public block explorers,
[blockstream.info](https://blockstream.info/block-height/978677) and
[mempool.space](https://mempool.space/block/978677). All matched. `ots verify` was not run: it
needs a Bitcoin node, and this machine has none. The check therefore trusts the two explorers to
report the real chain.

These print each file's fingerprint and the block that holds it:

```bash
ots info demo/control/predictions.md.ots
```

```bash
ots info demo/control/claim.frozen.json.ots
```

```bash
sha256sum demo/control/predictions.md demo/control/claim.frozen.json
```

The block shows that these two files existed by 00:00:44 on 4 December. That the run came after
it rests on the run time in the receipt, which is from our clock.
