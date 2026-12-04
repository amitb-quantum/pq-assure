# pq-assure

## Plain Language Summary

**A claim is not evidence.** Saying "we switched to post-quantum encryption" is easy. pq-assure
checks one such claim about one server and keeps a record that others can recompute.

When two computers set up a private connection, they first agree on a secret key. A large
enough quantum computer in the future could break the common way of agreeing on that key, so
organisations are switching to newer methods.

You first write down exactly what you claim about the server, and what counts as pass or fail.
That text is locked before any testing. The tool then connects to the server a few times, saves
what was said on the wire, and gives one of four answers:

- **ACCEPT**: every try supported the claim.
- **REJECT**: every try went against the claim.
- **FLAG**: some tries supported it and some went against it.
- **ABSTAIN**: there was not enough clear evidence to say.

The result is signed. Anyone holding the saved files can redo the working without contacting the
server. It shows what one server did, when asked from one place, at one time. It does not show
that an organisation is safe.

**Status:** research prototype, version 0.1.1, by Quantum-Clarity LLC (Limited Liability
Company). Not independently audited. **Read first: [Limitations](docs/LIMITATIONS.md).**

[Results](#results-so-far) · [Calibration server](https://pq.quantum-clarity.com) ·
[Specification](SPEC.md) · [Limitations](docs/LIMITATIONS.md) · [Signing key](docs/SIGNING-KEY.md)

## How it works

TLS (Transport Layer Security) is the protocol behind private web connections. ML-KEM
(Module-Lattice Key Encapsulation Mechanism) is a post-quantum way to agree a key, and a hybrid
combines it with an older, "classical" one. Receipts carry two signatures: Ed25519
(Edwards-curve signature, classical) and ML-DSA-65 (Module-Lattice Digital Signature Algorithm,
post-quantum).

```mermaid
flowchart TD
    A["1. Freeze the claim<br/>hash and sign it"] --> B
    subgraph B["2. Probe the server (5 tries each by default)"]
        direction LR
        B1["Offer post-quantum,<br/>hybrid and classical"]
        B2["Offer<br/>classical only"]
        B3["Offer TLS 1.2<br/>and lower only"]
    end
    B --> C["3. Apply the frozen rules<br/>to the recorded messages"]
    C --> D["ACCEPT, REJECT, FLAG or ABSTAIN"]
    D --> E["4. Signed receipt<br/>Ed25519 + ML-DSA-65"]
    E --> F["5. Anyone recomputes<br/>the verdict offline"]
```

To show others that a claim came before the test, publish it before you probe. The tool locks
the claim; it does not publish it for you.

## What it checks

pq-assure adjudicates narrow claims about the TLS connection setup of one named server:

| Claim | In words |
|-------|----------|
| `P1_PQ_HYBRID_NEGOTIATED` | Offered both kinds, the server picks ML-KEM or a hybrid that includes it. |
| `P2_CLASSICAL_ONLY_REFUSED` | Offered only the older methods, the server refuses. |
| `P3_TLS13_ONLY` | The server refuses TLS 1.2 and lower. |
| `P4_CERT_SIGNATURE_RECORDED` | Records how the server's certificates are signed. Never a pass or fail. |

PQ means post-quantum. The exact rules are in [SPEC.md](SPEC.md).

- The claim and its rule set are hashed and signed before any connection.
- Verdicts come from the recorded protocol messages, not from a tool's printed summary.
- "The connection failed" is not treated as "the server refused". Only a specific refusal
  message counts, and only when an ordinary connection to the same server worked.
- `verify` recomputes every verdict from the saved files with no network access.

It looks at what a server shows from outside, so it needs no access to anyone's internal
systems. It does send deliberately outdated connection requests: only probe servers where that
is acceptable.

## Results so far

One run per server, five tries per predicate, from a single network location. Dates are in UTC
(Coordinated Universal Time).

| Server | Date | Picks post-quantum or hybrid (P1) | Refuses classical only (P2) | Refuses TLS 1.2 and lower (P3) | Overall |
|--------|------|------|------|------|------|
| `www.cloudflare.com` | 2026-12-03 | ACCEPT | REJECT | REJECT | REJECT |
| `www.google.com` | 2026-12-03 | ACCEPT | REJECT | REJECT | REJECT |
| `github.com` | 2026-12-03 | REJECT | REJECT | REJECT | REJECT |
| `pq.quantum-clarity.com` (**our own**) | 2026-12-04 | ACCEPT | ACCEPT | ACCEPT | ACCEPT |

**These organisations never made the claims tested. We wrote the claims to exercise the tool, so
REJECT is not a fault found in anyone.** These are observations of particular server names, not
assessments of any organisation's security. Certificate signatures on all four were classical.

### Three public websites

Predictions were committed before the run, and all nine predicted pass-or-fail verdicts
matched. Most were ones an informed person would have guessed. See the
[predictions](demo/predictions.md), [results](demo/results.md) and signed receipts with their
evidence in [demo/evidence/](demo/evidence/). All handshakes completed, so these runs did not
exercise refusals.

### Our calibration server

The websites produced no overall ACCEPT, so we set up a known-good sample:
[pq.quantum-clarity.com](https://pq.quantum-clarity.com), which accepts only post-quantum hybrid
key exchange. **It is our own server, not a finding about anyone else.** We built it, so the
prediction was not blind. One run gave ACCEPT, as predicted:
[predictions](demo/control/predictions.md), [results](demo/control/results.md). A timestamp in
the Bitcoin blockchain dates the prediction files. The time of the run itself comes from our
clock. How the server is built is in [control/](control/README.md).

The page shows which key exchange your own browser used. Browsers without hybrid support fail to
connect, by design.

## What a receipt shows, and what it does not

| `verify` shows | It does not show |
|----------------|------------------|
| The saved files, the verdicts and the signatures agree | That the server really sent those messages: whoever runs the tool could write false evidence and sign it |
| The receipt was signed with the key you supplied | Whose key that is. For ours, see [Signing key](docs/SIGNING-KEY.md) |
| The verdicts follow from the evidence under the frozen rules | That no other runs were made |

The tool does not check certificates or server identity.

**Session secrets in the v0.1 evidence.** The `.out` text files of the TLS 1.2 handshakes in
`demo/evidence/` contain master keys. They belong to short test connections that carried no
application data and are over. The files are left as they are because the signed receipts hold
their hashes. From version 0.1.1 the prober stores only a short summary of that text, with no
keys (SPEC.md, Amendment 3).

## How the tool is tested

- 560 automated tests.
- A separate run plants 65 faults in a copy of the code, one at a time. The tests catch all 65.
  That run uses 555 of the tests, leaving out five that check project rules. See
  [docs/test-the-tests.md](docs/test-the-tests.md).
- **The limit of this:** the same AI (artificial intelligence) assistant wrote the code, the
  tests and the list of faults, from one specification. There has been no independent code review
  or security audit.

## What it does not do

- It is not a crypto inventory scanner and produces no CBOM (Cryptographic Bill of Materials).
- It gives no readiness score.
- It does not show that anything is "quantum-safe".
- It says nothing about how strong a cryptographic method is, only which one was used.
- It says nothing about post-quantum authentication of a server.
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

## Checks

```bash
pytest && ruff check . && ruff format --check . && mypy
```

```bash
python tools/mutate.py
```

The second command plants faults in a copy of the code and confirms the tests notice them.

## Reused code

Three modules in `src/pq_assure/_vendor/proofgate/` are copied unchanged from proofgate-pq by the
same author, with its MIT (Massachusetts Institute of Technology) licence beside them. No licence
has been chosen for pq-assure itself.
