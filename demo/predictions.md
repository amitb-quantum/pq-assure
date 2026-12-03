# Demo predictions

Status: **PRE-REGISTERED 2026-12-03, before any connection to these targets.** Predictions are
unchanged from the reviewed draft and are not edited after this commit.

## Plain Language Summary

Before testing three public websites, we write down what we expect the tool to answer for each,
and why. Afterwards we publish what it actually answered, including every wrong guess.

## How these were written

From the background knowledge of an AI (artificial intelligence) assistant, current to about
June 2026. No search and no connection to the targets was made. These are guesses, and the
"classical-only" one is the least certain.

## Procedure

- One run per target, five repetitions, no retries: 15 handshakes per target (five ordinary,
  five offering only classical choices, five offering only TLS (Transport Layer Security) 1.2
  and lower).
- Claims are in [claims/](claims/). Each is frozen, and its claim hash is added below and
  committed, before its first handshake.
- A result that looks wrong is reported and explained, not rerun.

## Predictions

P1 is "picks post-quantum or hybrid", P2 is "refuses classical only", P3 is "refuses TLS 1.2 and
lower", P4 records certificate signatures.

| Target | Why chosen | P1 | P2 | P3 | P4 | Overall | Confidence |
|--------|------------|----|----|----|----|---------|------------|
| `www.cloudflare.com` | Large CDN (Content Delivery Network) | ACCEPT | REJECT | REJECT | OBSERVED | REJECT | P1, P2 high; P3 moderate |
| `www.google.com` | Major site | ACCEPT | REJECT | REJECT | OBSERVED | REJECT | high |
| `github.com` | Expected classical only | REJECT | REJECT | REJECT | OBSERVED | REJECT | P1 low; P2, P3 high |

### Reasoning

- **www.cloudflare.com.** Cloudflare has supported X25519MLKEM768 across its network for some
  time, so P1 should pass. A public website must serve older clients, so it should accept
  classical groups (P2 fails) and TLS 1.2 (P3 fails).
- **www.google.com.** Google deployed hybrid key agreement for its own services and for Chrome.
  It also keeps wide compatibility with old clients, so P2 and P3 should fail.
- **github.com.** I recall GitHub announcing post-quantum key agreement for SSH (Secure Shell)
  but not for its website, so I guess P1 fails. This may well be out of date.

## What this demo cannot show

All three are expected to be REJECT overall, because none is expected to refuse older clients.
The demo therefore shows P1 passing and the "no classical fallback" claim failing on real
servers. It does not show a real server passing P2 or P3; only local test servers do that.

## Claim hashes

| Target | Claim file | Claim hash (SHA-256, Secure Hash Algorithm 256-bit) |
|--------|-----------|------------|
| `www.cloudflare.com` | [demo-cloudflare.frozen.json](claims/demo-cloudflare.frozen.json) | `a00e72dd98121245fc7089ea81f71e87ad69596a6a2c127d009a86e71f089bd0` |
| `www.google.com` | [demo-google.frozen.json](claims/demo-google.frozen.json) | `c3a5ddd77f6e68844e9f60de8f42030b67660a03f690c3ff5455e009a5767ce3` |
| `github.com` | [demo-github.frozen.json](claims/demo-github.frozen.json) | `1bc6efcef2129dbcbe31e21e3943e35234fcce35a5642d2dbe887ead6747ad12` |

Signing key: [public.json](public.json), fingerprint `sha256:a6f665a3215f5e33be73c4a4e1d7e54efffd2e60660a4bef0a76649f22b6d668`.
