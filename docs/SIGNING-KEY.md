# Signing key

## Plain Language Summary

Every pq-assure receipt is signed. The signing key has a short identifier, called a fingerprint.
Quantum-Clarity publishes the fingerprint of its key here and, separately, on
[quantum-clarity.com](https://www.quantum-clarity.com). If a receipt names that fingerprint and
passes verification, it was signed with Quantum-Clarity's key. That does not show that the
server really sent what the receipt records.

## The fingerprint

SHA-256 is the 256-bit Secure Hash Algorithm.

```
sha256:a6f665a3215f5e33be73c4a4e1d7e54efffd2e60660a4bef0a76649f22b6d668
```

It identifies the pair of public keys in [demo/public.json](../demo/public.json): Ed25519
(Edwards-curve signature) and ML-DSA-65 (Module-Lattice Digital Signature Algorithm). The four
published receipts name it: three in [demo/evidence/](../demo/evidence/) and one in
[demo/control/run/](../demo/control/run/).

## Check a receipt

1. Read the fingerprint on [quantum-clarity.com](https://www.quantum-clarity.com), not from this
   repository.
2. See which fingerprint the receipt names. It must be the same.

```bash
grep -oE '"signer": ?"sha256:[0-9a-f]{64}"' demo/control/run/receipt.json | sort -u
```

3. Verify the receipt. `verify` fails if the key file does not match the fingerprint the receipt
   names, or if either signature is wrong.

```bash
pq-assure verify demo/control/run/receipt.json --evidence demo/control/run/evidence --public-key demo/public.json --expect-claim-sha256 6026a993a140c1cac8ccc4877d7d4c2c25d4671bd549d9a33ba26fa7205bcf22
```

## What a match does not show

- **That the evidence is genuine.** Whoever runs the tool controls the machine and could write
  false evidence and sign it.
- **That no other runs were made.**
- **That the key is still private.** It is kept as an unencrypted file, and pq-assure has no way
  to revoke a key. If it is replaced or exposed, this page and the website will say so.

See also [Limitations](LIMITATIONS.md).
