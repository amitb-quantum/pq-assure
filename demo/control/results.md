# Positive-control results

## Plain Language Summary

The run has not been made yet. This first version records that the outside timestamp on our
predictions is complete, and is published before the tool is pointed at the server.

## Timestamp attestation, recorded before the run

OpenTimestamps put a fingerprint of [predictions.md](predictions.md) and of
[claim.frozen.json](claim.frozen.json) into the Bitcoin blockchain. Both proofs end in the same
block. SHA-256 is the 256-bit Secure Hash Algorithm; UTC is Coordinated Universal Time.

| Item | Value |
|------|-------|
| Bitcoin block height | 978677 |
| Block time (set by the miner) | 2026-12-04T00:00:44Z (3 December, 16:00:44 Pacific time) |
| Block hash | `000000000000000000016d2779c608b2f8645cb13edf85db662850f6f685f26e` |
| Merkle root (one fingerprint of all the block's transactions) | `265ba8d89c5f8e59f5315052d90b845adfd7433d96afeb1296592085064dc812` |
| Transaction holding the fingerprint | `76acb39b5da9d0155329002c74411883e39336c7c2a09a58d62260651a5ad07c` |
| `predictions.md` SHA-256 | `3f1f723102a00f5cdeeddb75298376add9dc0f9e00d899156101421bccd7f3e5` |
| `claim.frozen.json` SHA-256 | `df382aa8663fb833565b5f4eb48e0f7041e77935be538e87679063c1dba1551e` |
| Confirmations when checked (2026-12-04T01:13Z) | 6 |

**How it was checked.** `ots upgrade` completed both proofs. The merkle root was then recomputed
from each file's own bytes and compared with the header of block 978677 as served by two public
block explorers, [blockstream.info](https://blockstream.info/block-height/978677) and
[mempool.space](https://mempool.space/block/978677). All matched. `ots verify` was not run: it
needs a Bitcoin node, and this machine has none. The check therefore trusts the two explorers to
report the real chain.

To look yourself:

```bash
ots info demo/control/predictions.md.ots
```
