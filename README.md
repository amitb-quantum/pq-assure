# pq-assure

**Read first: [Limitations](docs/LIMITATIONS.md).** This is a research prototype, version 0.1.

## Plain Language Summary

When two computers set up a private connection, they first agree on a secret key. A large
enough quantum computer in the future could break the common way of agreeing on that key, so
organisations are switching to newer methods. Saying "we switched" is easy. This tool checks it.

You first write down exactly what you claim about one server, and what counts as pass or fail.
That text is locked before any testing. The tool then connects to the server a few times, saves
what was said on the wire, and gives one of four answers:

- **ACCEPT**: every try supported the claim.
- **REJECT**: every try went against the claim.
- **FLAG**: some tries supported it and some went against it.
- **ABSTAIN**: there was not enough clear evidence to say.

The result is signed. Anyone holding the saved files can redo the working without contacting the
server. It shows what one server did, when asked from one place, at one time. It does not show
that an organisation is safe.

## What it does

pq-assure adjudicates narrow claims about the TLS (Transport Layer Security) key agreement of one
named server:

| Claim | In words |
|-------|----------|
| `P1_PQ_HYBRID_NEGOTIATED` | Offered both kinds, the server picks ML-KEM (Module-Lattice Key Encapsulation Mechanism) or a hybrid that includes it. |
| `P2_CLASSICAL_ONLY_REFUSED` | Offered only the older methods, the server refuses. |
| `P3_TLS13_ONLY` | The server refuses TLS 1.2 and lower. |
| `P4_CERT_SIGNATURE_RECORDED` | Records how the server's certificates are signed. Never a pass or fail. |

PQ means post-quantum, and classical means the older methods. The exact rules are in
[SPEC.md](SPEC.md).

- The claim and its rule set are hashed and signed before any connection.
- Verdicts come from the recorded protocol messages, not from a tool's printed summary.
- "The connection failed" is not treated as "the server refused". Only a specific refusal
  message counts, and only when an ordinary connection to the same server worked.
- Receipts carry two signatures that must both verify: Ed25519 (Edwards-curve signature) and
  ML-DSA-65 (Module-Lattice Digital Signature Algorithm).
- `verify` recomputes every verdict from the saved files with no network access.

## What it does not do

- It is not a crypto inventory scanner and produces no CBOM (Cryptographic Bill of Materials).
- It gives no readiness score.
- It does not show that anything is "quantum-safe".
- It does not check certificates or server identity, and says nothing about post-quantum
  authentication.
- It does not cover SSH (Secure Shell), QUIC (used by HTTP/3, Hypertext Transfer Protocol
  version 3), source code, stored data or certificate migration.
- It makes no production, audit or FIPS (Federal Information Processing Standards) validation
  claim.

## How it differs from scanners

Scanners and pq-assure answer different questions. Neither replaces the other. The column for
scanners describes the category in general; individual products were not evaluated.

| | Inventory scanners | pq-assure |
|---|---|---|
| Question | What cryptography do we have? | Is this specific claim about this endpoint borne out? |
| Breadth | Many systems | One host and port per claim |
| Output | Lists, reports, sometimes scores | ACCEPT, REJECT, FLAG or ABSTAIN |
| Pass or fail rule | Set by the tool | Written and frozen by you before probing |
| Rechecking later | Usually by scanning again | Recomputed offline from the saved messages |
| Use together | Finds what to make claims about | Adjudicates a claim; can attach a scan as secondary evidence |

## Public demo

Three public websites were tested once each on 2026-12-03, after predictions were committed:
[predictions](demo/predictions.md), [results](demo/results.md), and the signed receipts with
their evidence in [demo/evidence/](demo/evidence/). All completed handshakes, so the demo did not
exercise refusals; those are tested only against local servers.

**Session secrets in the v0.1 evidence.** The `.out` text files of the TLS 1.2 handshakes in
`demo/evidence/` contain master keys. They belong to short test connections that carried no
application data and are over. The files are left as they are because the signed receipts hold
their hashes. From version 0.1.1 the prober stores only a short summary of that text, with no
keys (SPEC.md, Amendment 3).

## Positive control

The demo produced no overall ACCEPT, so we set up a known-good sample:
[pq.quantum-clarity.com](https://pq.quantum-clarity.com), a server of our own that accepts only
post-quantum hybrid key exchange. **It is our own calibration server, not a finding about anyone
else.** After predictions dated by a Bitcoin timestamp, one run on 2026-12-04 UTC (Coordinated
Universal Time) gave ACCEPT, as predicted: [predictions](demo/control/predictions.md),
[results](demo/control/results.md). Its certificate is still classical. How the server is built
is in [control/](control/README.md).

## Quick start

Needs Linux, Conda, and an OpenSSL 3.5 or newer with ML-KEM groups at `/usr/bin/openssl`
(developed and tested on Ubuntu 26.04 under Windows Subsystem for Linux). `probe` and the tests
check this first and stop with one message if it is not met.

```bash
conda env create -f environment/environment.yml
```

```bash
conda activate pq-assure && pip install -e ".[dev]"
```

Start a local test server in a second terminal:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /tmp/pq.key -out /tmp/pq.crt -days 2 -subj /CN=localhost
```

```bash
/usr/bin/openssl s_server -accept 127.0.0.1:8443 -cert /tmp/pq.crt -key /tmp/pq.key -tls1_3 -groups X25519MLKEM768 -www -quiet
```

Then freeze, probe and verify:

```bash
pq-assure keygen --out keys
```

```bash
pq-assure freeze examples/local-claim.json --keys keys --out runs/local.frozen.json
```

```bash
pq-assure probe runs/local.frozen.json --keys keys --out runs/local
```

```bash
pq-assure verify runs/local/receipt.json --evidence runs/local/evidence --public-key keys/public.json
```

That server offers only a hybrid group over TLS 1.3, so the expected result is ACCEPT.
`probe` exits with 0 for ACCEPT, 10 for REJECT, 11 for FLAG, 12 for ABSTAIN and 1 if it refused
or failed.

Probing sends deliberately outdated connection requests. Only probe servers where that is
acceptable.

## Checks

```bash
pytest && ruff check . && ruff format --check . && mypy
```

```bash
python tools/mutate.py
```

The second command plants faults in a copy of the code and confirms the tests notice them; see
[docs/test-the-tests.md](docs/test-the-tests.md).

## Reused code

Three modules in `src/pq_assure/_vendor/proofgate/` are copied unchanged from proofgate-pq by the
same author, with its MIT (Massachusetts Institute of Technology) licence beside them. No licence
has been chosen for pq-assure itself.
