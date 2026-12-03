# pq-assure v0.1 specification

Status: **approved 2026-12-03, with Amendment 1** (section 14). Implemented in version 0.1.
Rule set identifier: `pq-assure-rules/1`. Date: 2026-12-03.

## 1. Plain Language Summary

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
server.

It does **not** show that an organisation is safe. It shows what one server did, when asked from
one place, at one time. It checks how the secret key is agreed, not how the server proves who it
is.

## 2. Terms

- TLS (Transport Layer Security): the protocol that protects most internet connections.
- PQ (post-quantum): designed to resist attack by a quantum computer.
- ML-KEM (Module-Lattice Key Encapsulation Mechanism): the NIST (National Institute of Standards
  and Technology) post-quantum method for agreeing on a key.
- Hybrid: a classical method and ML-KEM used together.
- Classical: ECDH (Elliptic Curve Diffie-Hellman), finite-field DH (Diffie-Hellman) or RSA
  (Rivest-Shamir-Adleman) key agreement, without ML-KEM.
- ML-DSA (Module-Lattice Digital Signature Algorithm): the NIST post-quantum signature method.
- SNI (Server Name Indication): the server name the client states when it connects.
- JSON (JavaScript Object Notation): the text format of every record here.
- SHA-256 (Secure Hash Algorithm, 256-bit): the fingerprint function used for files and claims.
- CLI (command-line interface): the `pq-assure` command.
- Handshake: the opening exchange of a TLS connection.
- ClientHello / ServerHello: the first message from the client and from the server.
- Alert: a TLS message reporting an error or closure.

## 3. Review notes: where this draft differs from or adds to the brief

Each row is a way the brief's wording, implemented literally, could return a wrong ACCEPT or a
misleading result. D1 and D3 to D6 were reproduced with `/usr/bin/openssl` 3.5.5 against local
test servers; the others come from design reasoning. Please accept or overrule each.

| # | Observation or risk | Rule in this draft |
|---|---------------------|--------------------|
| D1 | "The handshake fails" is also true of a closed port, a silent server or a dropped connection. | A refusal counts only if the server sends a specific alert before any ServerHello (section 8). |
| D2 | A server may refuse everything (wrong SNI, outage), which looks like refusing classical. | Refusal supports a claim only if the control handshake with the same index completed. |
| D3 | A server whose only classical group was `secp384r1` refused an offer of just `x25519` and `secp256r1`. | P2 offers every classical group listed in section 7, not only the two in the brief. |
| D4 | A TLS 1.2 server using RSA key transport (no group at all) refused a TLS 1.3-only classical offer. | P2 offers TLS 1.0 through 1.3, including RSA key transport suites. |
| D5 | Without lowering the local security level, the client itself aborts a TLS 1.0 connection. | P2 and P3 use `ALL:@SECLEVEL=0`; a client-side abort never counts as a refusal. |
| D6 | A TLS 1.2 mutual-authentication server sent alert 40 *after* agreeing classical parameters. | An alert after a ServerHello is never a refusal. |
| D7 | With round-robin back ends, running the three handshake types in turn can send each type to the same back end every time. | Handshakes run in blocks: all of one type, then all of the next. |
| D8 | A claim with only the observational predicate would pass "all predicates ACCEPT" vacuously. | Such a claim is invalid; an empty set of adjudicated verdicts is ABSTAIN. |
| D9 | A receipt signed with any key verifies against the key inside it. | `verify` requires `--public-key` supplied by the auditor. |
| D10 | Rules could be changed after a claim is frozen. | The claim names the rule set, so the claim hash covers it. |
| D11 | OpenSSL's printed summary can sit beside text the server controls (certificate names). | Verdicts are computed only from the protocol message dump (`-msgfile`). |

## 4. Scope

In scope: TLS over TCP (Transmission Control Protocol) to one named host and port per claim.

Out of scope in v0.1: SSH (Secure Shell), QUIC (the transport under HTTP/3, Hypertext Transfer
Protocol version 3), source code, data at rest, certificate migration, post-quantum
authentication, inventory scanning, CBOM (Cryptographic Bill of Materials) generation, numeric
scoring, GPU (graphics processing unit) work and paid services.

The tool adjudicates narrow frozen claims about specific endpoints. It does not establish that
an organisation, system or endpoint is "quantum-safe", and makes no production, audit or FIPS
(Federal Information Processing Standards) validation claim.

## 5. MigrationClaim

Schema file: [schemas/claim.schema.json](schemas/claim.schema.json). Example:
[examples/claim.json](examples/claim.json). The implementation adds a pydantic model that must
agree with the schema file; a test checks both against the same accept and reject cases.

| Field | Type and limits |
|-------|-----------------|
| `schema` | `pq-assure/claim/v1` |
| `claim_id` | 1 to 64 of `a-z 0-9 . _ -`, starting with a letter or digit |
| `author` | 1 to 128 printable ASCII (American Standard Code for Information Interchange) characters |
| `created_at` | UTC (Coordinated Universal Time), `YYYY-MM-DDTHH:MM:SSZ` |
| `ruleset` | `pq-assure-rules/1` |
| `target.host` | DNS (Domain Name System) name or IPv4 (Internet Protocol version 4) address |
| `target.port` | 1 to 65535 |
| `target.sni` | DNS name, always sent |
| `probe.repetitions` | integer N, 3 to 20, default 5 |
| `probe.timeout_seconds` | integer, 1 to 60, default 10, applies to each handshake |
| `predicates` | 1 to 4 distinct identifiers, at least one of which is P1, P2 or P3 |

Unknown fields are rejected. Defaults are written into the frozen claim, so the hash covers the
values actually used. IPv6 literal addresses are not accepted as `target.host` in v0.1.

| Predicate | Meaning |
|-----------|---------|
| `P1_PQ_HYBRID_NEGOTIATED` | When offered ML-KEM, hybrid and classical choices, the server selects ML-KEM or a hybrid. |
| `P2_CLASSICAL_ONLY_REFUSED` | When offered only classical choices, the server refuses. This is the "no classical fallback" claim. Many servers today will not satisfy it, and the verdict says so. |
| `P3_TLS13_ONLY` | The server refuses TLS 1.2 and lower. |
| `P4_CERT_SIGNATURE_RECORDED` | **Observational only.** Records certificate chain signature algorithms. It is never ACCEPT in v0.1 and never affects the overall verdict. |

## 6. Encoding, hashing, keys and signatures

Canonical form is PGJ-1 (ProofGate JSON canonicalisation, version 1), vendored from
proofgate-pq: keys sorted, no insignificant spaces, printable ASCII strings only, integers only
(no fractions), no duplicate keys, 1 MiB (mebibyte) limit.

- `claim_sha256` = SHA-256 of the canonical bytes of the claim, with no trailing newline and no
  prefix. For a freeze record this can be rechecked with
  `jq -cSj .claim claim.frozen.json | sha256sum`.
- `freeze_sha256` = SHA-256 of the canonical bytes of the whole freeze record.
- Record files are the canonical bytes followed by one newline. `verify` rejects any other
  encoding of the same content.
- File hashes are SHA-256 of the raw file bytes.

Signature suite: `ed25519-mldsa65-v1`, meaning an Ed25519 (Edwards-curve signature) signature
**and** an ML-DSA-65 signature over the same message. Both must verify. The verifier requires
this suite name as a constant and never chooses a suite from the document, so removing one half
or renaming the suite fails.

Signed message: `"pq-assure/v1/" + kind + 0x00 + canonical({suite, signer, body})`, where `kind`
is `freeze` or `receipt`, `body` is the record without its `signatures`, `suite` and `signer`.
The vendored `crypto.sign` and `crypto.verify` take these bytes; the vendored `crypto.message`
and `canonical.digest` carry ProofGate prefixes and are not used.

`signer` = `sha256:` followed by the SHA-256 of the canonical public key object.

`keygen` writes `private.json` (owner read and write only) and `public.json` into `keys/`, which
is excluded from Git. It refuses to overwrite. Private keys are stored unencrypted in v0.1.

## 7. Handshakes

Each repetition index `r` from 1 to N has up to three handshakes:

| Kind | Used by | Run when | TLS versions offered |
|------|---------|----------|----------------------|
| `h1` | P1, P4, and as the control for P2 and P3 | always | 1.2 to 1.3 |
| `h2` | P2 | claim includes P2 | 1.0 to 1.3 |
| `h3` | P3 | claim includes P3 | 1.0 to 1.2 |

Order: all N `h1`, then all N `h2`, then all N `h3`, one connection at a time. A claim with P1,
P2 and P3 and N = 5 therefore makes exactly 15 handshakes. There are no retries.

Command, run without a shell, standard input empty, environment reduced to
`OPENSSL_CONF=/dev/null`, `LC_ALL=C` and a fixed `PATH`:

```
<openssl> s_client -connect <host>:<port> -servername <sni> -msg -msgfile <file>.msg <offer>
```

`<openssl>` is an absolute path (default `/usr/bin/openssl`), never found by search.

Offers:

- `PQ_NAMES` = `*X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM768:MLKEM1024:MLKEM512`
- `CLASSICAL` = `x25519:secp256r1:secp384r1:secp521r1:x448:brainpoolP256r1tls13:brainpoolP384r1tls13:brainpoolP512r1tls13:brainpoolP256r1:brainpoolP384r1:brainpoolP512r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192`

| Kind | Offer arguments |
|------|-----------------|
| `h1` | `-min_protocol TLSv1.2 -max_protocol TLSv1.3 -groups PQ_NAMES:*CLASSICAL -no_rx_cert_comp` |
| `h2` | `-min_protocol TLSv1 -max_protocol TLSv1.3 -groups CLASSICAL -cipher ALL:@SECLEVEL=0` |
| `h3` | `-min_protocol TLSv1 -max_protocol TLSv1.2 -groups CLASSICAL -cipher ALL:@SECLEVEL=0` |

A `*` asks OpenSSL to send a key share for that group. `h1` sends shares for X25519MLKEM768 and
x25519.

What must appear in the first ClientHello (group numbers are from the IANA (Internet Assigned
Numbers Authority) TLS registry, in hexadecimal, and were read from the wire):

| Kind | `supported_groups`, in order | `supported_versions` | Key shares |
|------|------------------------------|----------------------|------------|
| `h1` | 11ec 11eb 11ed 0201 0202 0200 001d 0017 0018 0019 001e 001f 0020 0021 001a 001b 001c 0100 0101 0102 0103 0104 | 0304 0303 | 11ec 001d |
| `h2` | 001d 0017 0018 0019 001e 001f 0020 0021 001a 001b 001c 0100 0101 0102 0103 0104 | 0304 0303 0302 0301 | 001d |
| `h3` | 001d 0017 0018 0019 001e 001a 001b 001c | extension absent; legacy version 0303 | extension absent |

For all kinds the SNI must equal `target.sni`. For `h2` and `h3` the cipher suites must include
the RSA key transport suites 009c, 009d, 002f and 0035.

The **PQ set** is 11ec, 11eb, 11ed, 0201, 0202, 0200.

## 8. Reading one handshake

The only input is the `.msg` file. Record header and inner content entries are ignored. Each
handshake gets exactly one outcome:

**COMPLETED(version, group)**: the first ClientHello matches the table above; a ServerHello that
is not a HelloRetryRequest was received; both a server Finished was received and a client
Finished was sent; and no fatal alert was received before both. `version` comes from the
ServerHello. For TLS 1.3, `group` is the ServerHello key share group and must be one that was
offered. Below TLS 1.3 no group is recorded. An alert after completion (for example, a TLS 1.3 server requiring a client
certificate) does not change the outcome.

**REFUSED(alert)**: the first ClientHello matches; the first message received from the server is
a fatal alert; and no handshake message was received from the server at all.

**INCONCLUSIVE(reason)**: everything else, with one reason. A file that cannot be read in the
expected form is `MALFORMED`; otherwise the first matching reason in this table applies.

| Reason | When |
|--------|------|
| `NO_CLIENT_HELLO` | nothing was sent: connection refused, name lookup failure, local tool error, missing local ML-KEM support |
| `OFFER_MISMATCH` | the ClientHello differs from the required offer |
| `NO_RESPONSE` | ClientHello sent, nothing received (includes timeout) |
| `INCOMPLETE_AFTER_SERVER_HELLO` | the server began to negotiate but the handshake did not complete |
| `NOT_AN_ALERT` | anything else was received first, for example plain text or a warning-level alert |
| `MALFORMED` | the file does not follow the expected form, or the selected group was not offered |

A refusal alert is not by itself support. Section 9 lists which alert numbers count.

## 9. Verdicts (rule set `pq-assure-rules/1`)

For repetition `r`, **control(r)** means `h1` of index `r` is COMPLETED. Each predicate gives each
repetition one value: *supports*, *contradicts* or *inconclusive*.

| Predicate | Supports | Contradicts | Otherwise |
|-----------|----------|-------------|-----------|
| P1 (on `h1`) | COMPLETED, TLS 1.3, group in the PQ set | COMPLETED with any other version or group | inconclusive, including any refusal |
| P2 (on `h2`) | REFUSED with alert 40 (handshake_failure) or 71 (insufficient_security), and control(r) | COMPLETED | inconclusive |
| P3 (on `h3`) | REFUSED with alert 70 (protocol_version), 40 or 71, and control(r) | COMPLETED | inconclusive |

Contradiction needs no control: a completed forbidden handshake speaks for itself.

With `s` supporting, `c` contradicting and N repetitions, apply the first matching line:

1. `s == N` → **ACCEPT**
2. `c == N` → **REJECT**
3. `s > 0` and `c > 0` → **FLAG** (report the split)
4. otherwise → **ABSTAIN**

So a mix of disagreement and timeouts is FLAG, while agreement with even one inconclusive
repetition is ABSTAIN.

**Overall**, over the P1, P2 and P3 predicates in the claim, first match:

1. none → ABSTAIN
2. all ACCEPT → ACCEPT
3. any REJECT → REJECT
4. any FLAG → FLAG
5. otherwise → ABSTAIN

Fail closed: ACCEPT is produced only by lines that positively require it. An unknown outcome,
reason, alert number, group, predicate or rule set can never become ACCEPT. An unknown predicate
or rule set is an error.

**P4** reports `OBSERVED` or `NOT_OBSERVED`, never a verdict. From each completed `h1` it records,
for each certificate in the order sent, the SHA-256 of the certificate and the OID (object
identifier) of its signature algorithm. Different chains across repetitions are all listed. The
chain is not validated.

## 10. Freeze

`pq-assure freeze claim.json` validates the claim, applies defaults, computes `claim_sha256`,
and writes a signed freeze record ([schemas/freeze.schema.json](schemas/freeze.schema.json))
containing the whole claim. The input file may be laid out freely, but duplicate keys and
fractional numbers are rejected. It makes no network connection and no name lookup, and refuses to
overwrite an existing record.

`pq-assure probe claim.frozen.json` must, **before any network activity**, refuse to run unless:

1. the input is a valid freeze record (a bare claim is refused);
2. the embedded claim hashes to `claim_sha256`;
3. both signatures verify against the local public key and `signer` matches it;
4. the rule set is known;
5. the output directory does not exist or is empty;
6. the OpenSSL binary and the lockfile can be read and hashed.

Any edit to a claim needs a new freeze and gives a new hash. The receipt carries the freeze
record, so every result refers to exactly one claim.

## 11. Evidence

Layout:

```
<out>/receipt.json
<out>/evidence/h1-r01.msg  h1-r01.out  h1-r01.err   (and so on)
<out>/evidence/secondary-01.json                    (only if imported)
```

`.msg` is the protocol dump and the only verdict input. `.out` and `.err` are OpenSSL's text
output, kept for human diagnosis. All three exist for every handshake, possibly empty, and all
are hashed. The receipt is written last; an interrupted run leaves no receipt. The dumps include
session secrets of these test connections, which carry no application data.

Recorded tool facts: OpenSSL absolute path, `openssl version` line and SHA-256 of the binary;
Python version; `cryptography` version; `pq-assure` version; SHA-256 of the package's
`requirements.lock`.

**Secondary evidence.** An adapter interface `SecondaryEvidenceAdapter` accepts a file produced
by another tool (for example pqaudit or Quantum Scan). In v0.1 only a stub exists that checks
the file is JSON, copies it into the evidence folder and records its adapter name, size and hash.
It does not interpret any third-party format. Up to eight such files may be attached. The verdict function does not receive secondary
evidence as an argument, so it cannot produce or change any verdict.

## 12. Receipt

Schema: [schemas/receipt.schema.json](schemas/receipt.schema.json). The receipt is a canonical
JSON object signed with `ed25519-mldsa65-v1`, containing: `claim_sha256`; the whole freeze
record and `freeze_sha256`; `ruleset`; tool facts; run start and finish times; for each
handshake its kind, index, times, outcome and file names, sizes and hashes; secondary evidence
entries; per-predicate verdicts with the support, contradiction and inconclusive counts and the
per-repetition values; P4 observations; and the overall verdict.

## 13. Offline recompute

`pq-assure verify receipt.json --evidence <dir> --public-key <public.json>` uses no network and
does not run OpenSSL. It fails unless **all** of these hold:

1. The receipt is canonical, within size limits and matches the schema.
2. Both receipt signatures and both freeze signatures verify with the supplied public key, and
   both `signer` values match it.
3. `claim_sha256` and `freeze_sha256` recompute, and the rule set agrees everywhere.
4. The evidence directory holds exactly the listed files: none missing, none extra, no links, no
   path separators in names. Each size and hash matches.
5. The set of handshakes is exactly what the claim requires (each kind and index once).
6. No two handshakes share a ClientHello random value, and no two share a ServerHello random
   value (a copied transcript cannot stand in for a second try).
7. Every outcome, per-repetition value, count, verdict, P4 observation and the overall verdict,
   recomputed from the `.msg` files, equals what the receipt states.
8. `created_at` is not after `frozen_at`, which is not after the run start, which is not after
   the run finish (self-reported times; see section 15).

Each failure prints a stable error code and exits non-zero. An optional
`--expect-claim-sha256 <hex>` also requires the claim the auditor was given.

## 14. CLI

| Command | Effect |
|---------|--------|
| `pq-assure keygen [--out keys/]` | create the dual key pair |
| `pq-assure freeze claim.json [--keys keys/] [--out claim.frozen.json]` | write the freeze record |
| `pq-assure probe claim.frozen.json --out <dir> [--keys keys/] [--openssl PATH] [--secondary FILE]` | probe and write the receipt |
| `pq-assure verify receipt.json --evidence <dir> --public-key FILE [--expect-claim-sha256 HEX]` | recompute offline |

Exit codes. `probe`: 0 ACCEPT, 10 REJECT, 11 FLAG, 12 ABSTAIN, 1 refused or failed, 2 wrong
usage. `verify`: 0 verified (whatever the verdict, which is printed), 1 verification failed, 2
wrong usage.

### Amendment 1 (added with the tests, after spec approval)

This fixes details that tests need. It changes no verdict rule.

**Correction to section 13, rule 6.** A HelloRetryRequest is sent in the form of a ServerHello
whose random value is a constant fixed by the TLS 1.3 standard. That constant is not counted.
Without this, honest receipts from such servers would be rejected.

**Change to the `h1` command (section 7).** `h1` adds `-no_rx_cert_comp`. By default the client
offers TLS 1.3 certificate compression, and a server that uses it would leave P4 with nothing it
can read.

**Added rules.** `freeze` refuses a claim whose `created_at` is later than the current time
(`TIME_ORDER`), because its receipt could never verify. A dump or text file longer than 1 MiB is
cut to 1 MiB before it is hashed.

**Key files.** `private.json` and `public.json` each hold the canonical object
`{"ed25519": <base64>, "ml-dsa-65": <base64>}`.

**Output.** A successful `probe` or `verify` prints to standard output `claim_sha256: <hex>`, one
`<predicate id>: <verdict or observation status>` line per claimed predicate, and
`overall: <verdict>`. A failure prints `pq-assure: error: <CODE>` to standard error.

**Error codes.** The first failing check, in the order of sections 10 and 13, gives the code.

| Code | Meaning |
|------|---------|
| `FILE_UNREADABLE` | an input file is missing or cannot be read |
| `MALFORMED_JSON`, `DUPLICATE_JSON_KEY`, `DOCUMENT_TOO_LARGE`, `CANONICAL_NUMBER`, `CANONICAL_STRING`, `CANONICAL_INTEGER`, `CANONICAL_DEPTH` | from PGJ-1 decoding of an input |
| `RECEIPT_ENCODING` | a record is not in canonical record form |
| `SCHEMA_INVALID` | a claim, freeze record or receipt does not match its schema |
| `KEY_INVALID` | a key file cannot be used |
| `FREEZE_REQUIRED` | `probe` was given something that is not a freeze record |
| `SIGNER_MISMATCH` | `signer` is not the fingerprint of the supplied key |
| `SIGNATURE_INVALID` | a signature does not verify |
| `HASH_MISMATCH` | `claim_sha256` or `freeze_sha256` does not recompute |
| `OUTPUT_EXISTS`, `OUTPUT_NOT_EMPTY` | refusing to overwrite |
| `OPENSSL_UNAVAILABLE`, `LOCKFILE_UNAVAILABLE` | required tool fact cannot be recorded |
| `OPENSSL_UNSUPPORTED` | the client is too old or lacks ML-KEM groups (Amendment 2) |
| `SECONDARY_INVALID` | a secondary evidence file is not acceptable |
| `EVIDENCE_SET` | files missing, extra, linked or oddly named |
| `EVIDENCE_HASH` | size or hash differs |
| `HANDSHAKE_SET` | handshakes are not exactly those the claim requires |
| `TRANSCRIPT_REPLAY` | a random value appears twice |
| `RECOMPUTE_MISMATCH` | a recomputed value differs from the receipt |
| `TIME_ORDER` | times are out of order |
| `CLAIM_UNEXPECTED` | the claim is not the one given by `--expect-claim-sha256` |

### Amendment 2 (pq-assure 0.1.1, after the v0.1 review)

This changes no verdict rule, schema or receipt format. The rule set stays `pq-assure-rules/1`.

**Client precondition.** The client must be OpenSSL 3.5 or newer and must list all six groups of
`PQ_NAMES` in `openssl list -tls-groups`. `probe` checks this with the other refusals of section
10, before any network activity, and the test suite checks `/usr/bin/openssl` once when a session
starts. A client that fails gives code `OPENSSL_UNSUPPORTED`, and the code is followed by one
message:

```
pq-assure: error: OPENSSL_UNSUPPORTED: requires OpenSSL ≥ 3.5 with ML-KEM groups at <path>; found <what>
```

`<what>` is the version line, followed by the missing group names if the version is new enough.
A client that cannot be run at all is still `OPENSSL_UNAVAILABLE`.

### Amendment 3 (pq-assure 0.1.1): text output is reduced before it is stored

**Why.** OpenSSL's standard output prints session secrets: the master key of each completed TLS
1.2 handshake, and resumption keys when a TLS 1.3 session ticket arrives. Verdicts never use it.
This corrects the last sentence of section 11: in the v0.1 demo the master keys are in `.out`
files, not in the `.msg` dumps.

**Change to section 11.** The prober reads standard output into an unnamed temporary file and
writes to `.out` only the whole lines that match one of these forms, in their original order.
Everything else is dropped.

| Kept line |
|-----------|
| `CONNECTED(<8 hex digits>)` |
| `New, <version>, Cipher is <name>` |
| `Protocol: TLS<version>` |
| `Negotiated TLS1.3 group: <name>` |
| `Peer Temp Key: <description>` |
| `Peer signature type: <name>` |
| `SSL handshake has read <n> bytes and written <n> bytes` |
| `Verify return code: <n> (<text>)` |

The list names what is kept, not what is removed, so a secret OpenSSL prints under a new label is
dropped too. The kept lines still allow the comparison with OpenSSL's own summary that limitation
12 asks for. `.msg` and `.err` are stored as before.

**Not an evidence format change.** The same three files exist per handshake, the receipt schema
is unchanged, and `verify` only hashes `.out`. Receipts made by 0.1.0 verify unchanged, and 0.1.0
can verify receipts made by 0.1.1.

## 15. Threat model and limitations

What a verified receipt shows: the holder of the signing key states that, for this frozen claim,
these message dumps were collected, and the stated verdicts follow from them under the stated
rules.

What it does not show:

1. **One vantage point.** A probe shows only what that network location saw.
2. **Variation.** A server can behave differently by region, client fingerprint, address family,
   or time. OpenSSL's ClientHello is not a browser's. A different offer order or key share
   choice can get a different group.
3. **Not the future.** A signature identifies who adjudicated. It says nothing about whether the
   server stays configured that way.
4. **Small samples.** With back ends chosen independently at random, where a share `p` behaves
   differently, N tries miss it entirely with probability `(1 - p)^N`. For N = 5: p = 50% → 3%;
   p = 20% → 33%; p = 10% → 59%; p = 5% → 77%. ACCEPT means "5 of 5 observed", not "every back
   end". Sticky load balancing can make this worse.
5. **Cherry-picking.** Nothing stops an operator running many times and keeping one receipt.
6. **Fabrication.** The operator controls the machine and could write false dumps and sign them.
   `verify` establishes internal consistency, not that the server sent those bytes.
7. **Ordering in time.** Times come from the operator's clock. Hash binding shows which claim a
   receipt refers to, not that the claim was fixed before the operator learned the answer. To
   show that, publish `claim_sha256` somewhere dated before probing.
8. **The network path.** A firewall, interception proxy or attacker on the path can change what
   is seen. Refusal alerts sent before the ServerHello are not authenticated, so ACCEPT for P2
   and P3 rests on unauthenticated messages.
9. **Server identity.** Certificate chains and names are not validated in v0.1. A completed
   handshake may be with something other than the intended server.
10. **Coverage of refusal.** P2 and P3 cover only the versions, groups and cipher suites that were
    offered. SSL (Secure Sockets Layer) 2 and 3, client-certificate and pre-shared-key methods,
    static DH, obsolete curves and `secp256k1` are not tested.
11. **Key agreement only.** P1 concerns protection of recorded traffic against later decryption.
    It says nothing about post-quantum authentication of the server.
12. **Shared code.** The prober and verifier use one parser; a parser error would repeat in both.
    Tests must cross-check the parser against OpenSSL's own summary on local servers, and the
    OpenSSL binary itself is trusted.
13. **Keys.** Private keys are unencrypted files with no revocation.
14. **Out of scope.** v0.1 says nothing about data at rest, SSH, source code or certificates.

Conduct: `h2` and `h3` deliberately offer outdated options. Probe only the endpoints in a claim,
only the handshake count above, and only where doing so is acceptable.

## 16. Required test cases (tests are written after this spec is approved)

Local `openssl s_server` instances. Expected verdicts:

| Case | Server | P1 | P2 | P3 |
|------|--------|----|----|----|
| T1 | hybrid and classical | ACCEPT | REJECT | |
| T2 | ML-KEM groups only, TLS 1.3 | ACCEPT | ACCEPT | ACCEPT |
| T3 | classical only | REJECT | | |
| T4 | two servers alternating behind a round-robin proxy | FLAG | | |
| T5 | unreachable port; silent server | ABSTAIN | ABSTAIN | ABSTAIN |
| T6 | TLS 1.2 capable | | | REJECT |
| T7 | accepts only `secp384r1` plus hybrid (D3) | | REJECT | |
| T8 | TLS 1.2, RSA key transport only (D4) | REJECT | REJECT | REJECT |
| T9 | TLS 1.0 only (D5) | | REJECT | REJECT |
| T10 | TLS 1.2 mutual authentication (D6) | ABSTAIN | ABSTAIN | ABSTAIN |
| T11 | closes after ClientHello; replies with plain text | ABSTAIN | ABSTAIN | ABSTAIN |

A blank cell means the case does not assert that predicate. Also required: edit the claim after
freezing; change one byte of an evidence file; change a verdict; remove the ML-DSA signature;
rename the suite; re-sign with another key; copy one transcript over another; add and remove
evidence files; probe without a freeze record; claim with only P4; secondary evidence present
with failing primary evidence. Mutation checks, recorded in `docs/test-the-tests.md`, include
turning FLAG into ACCEPT, counting N−1 as N, dropping the control requirement, accepting any
failure as a refusal, and verifying only one signature.

## 17. Open questions for review

1. Should P1 require a certificate chain valid for the SNI before it can ACCEPT? Draft: no, record
   certificate hashes only. This is the weakest point in the draft (limitation 9).
2. Should the public demo commit each `claim_sha256` with the predictions, before probing? Draft
   recommendation: yes; it partly answers limitation 7.
3. Later version: check the server's TLS 1.3 CertificateVerify signature from the dump. That would
   let a third party confirm that the certificate's key holder signed the handshake containing the
   selected group, which narrows limitation 6 for completed handshakes only. Not in v0.1.
