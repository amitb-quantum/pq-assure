"""SPEC.md section 14."""

import argparse
import sys
from pathlib import Path

from . import assess, records
from ._vendor.proofgate.errors import GateError
from .probe import DEFAULT_OPENSSL, UnsupportedClient, run_probe
from .rules import ABSTAIN, ACCEPT, FLAG, REJECT
from .verify import verify

PROBE_EXIT = {ACCEPT: 0, REJECT: 10, FLAG: 11, ABSTAIN: 12}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pq-assure",
        description="Adjudicate frozen post-quantum migration claims about TLS endpoints.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    keygen = commands.add_parser("keygen", help="create the dual signing key pair")
    keygen.add_argument("--out", type=Path, default=Path("keys"))

    freeze = commands.add_parser("freeze", help="sign and freeze a claim (no network)")
    freeze.add_argument("claim", type=Path)
    freeze.add_argument("--keys", type=Path, default=Path("keys"))
    freeze.add_argument("--out", type=Path, default=Path("claim.frozen.json"))

    probe = commands.add_parser("probe", help="run a frozen claim and write a signed receipt")
    probe.add_argument("frozen", type=Path)
    probe.add_argument("--out", type=Path, required=True)
    probe.add_argument("--keys", type=Path, default=Path("keys"))
    probe.add_argument("--openssl", default=DEFAULT_OPENSSL)
    probe.add_argument("--secondary", type=Path, action="append", default=[])

    check = commands.add_parser("verify", help="recompute a receipt offline")
    check.add_argument("receipt", type=Path)
    check.add_argument("--evidence", type=Path, required=True)
    check.add_argument("--public-key", type=Path, required=True)
    check.add_argument("--expect-claim-sha256")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "keygen":
            print(f"signer: {records.keygen(args.out)}")
        elif args.command == "freeze":
            print(f"claim_sha256: {records.freeze(args.claim, args.keys, args.out)}")
        elif args.command == "probe":
            receipt = run_probe(args.frozen, args.out, args.keys, args.openssl, args.secondary)
            print("\n".join(assess.summary_lines(receipt)))
            return PROBE_EXIT[receipt["overall"]]
        else:
            receipt = verify(args.receipt, args.evidence, args.public_key, args.expect_claim_sha256)
            print("\n".join(assess.summary_lines(receipt)))
    except GateError as exc:
        detail = f": {exc.detail}" if isinstance(exc, UnsupportedClient) else ""
        print(f"pq-assure: error: {exc.code}{detail}", file=sys.stderr)
        return 1
    return 0
