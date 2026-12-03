"""Turn the inspected handshakes of one run into the receipt's findings.

`probe` and `verify` both use this, so a receipt states exactly what a recompute will derive.
"""

import hashlib
from collections.abc import Mapping
from typing import Any

from cryptography import x509

from . import rules
from .transcript import COMPLETED, Inspection, Outcome

Runs = Mapping[tuple[str, int], Inspection]


def required_handshakes(predicates: list[str], repetitions: int) -> list[tuple[str, int]]:
    """In run order: every h1, then every h2, then every h3. h1 is always run."""
    kinds = ["h1"] + [rules.ADJUDICATED[p] for p in (rules.P2, rules.P3) if p in predicates]
    return [(kind, rep) for kind in kinds for rep in range(1, repetitions + 1)]


def outcome_record(outcome: Outcome) -> dict[str, Any]:
    return {
        "status": outcome.status,
        "tls_version": outcome.tls_version,
        "group": outcome.group,
        "alert": outcome.alert,
        "reason": outcome.reason,
    }


def _predicate(predicate: str, runs: Runs, repetitions: int) -> dict[str, Any]:
    values = [
        rules.repetition_value(
            predicate,
            runs[rules.ADJUDICATED[predicate], rep].outcome,
            runs["h1", rep].outcome.status == COMPLETED,
        )
        for rep in range(1, repetitions + 1)
    ]
    return {
        "id": predicate,
        "verdict": rules.predicate_verdict(values, repetitions),
        "supports": values.count(rules.SUPPORTS),
        "contradicts": values.count(rules.CONTRADICTS),
        "inconclusive": values.count(rules.UNCLEAR),
        "repetitions": values,
    }


def _chain(certificates: tuple[bytes, ...]) -> list[dict[str, str]] | None:
    if not 1 <= len(certificates) <= 16:
        return None
    entries = []
    for der in certificates:
        try:
            oid = x509.load_der_x509_certificate(der).signature_algorithm_oid.dotted_string
        except ValueError:
            return None
        entries.append({"sha256": hashlib.sha256(der).hexdigest(), "signature_oid": oid})
    return entries


def _observation(runs: Runs, repetitions: int) -> dict[str, Any]:
    chains: list[dict[str, Any]] = []
    for rep in range(1, repetitions + 1):
        chain = _chain(runs["h1", rep].certificates)
        if chain is None:
            continue
        for seen in chains:
            if seen["certificates"] == chain:
                seen["repetitions"].append(rep)
                break
        else:
            chains.append({"repetitions": [rep], "certificates": chain})
    return {"status": "OBSERVED" if chains else "NOT_OBSERVED", "chains": chains}


def findings(predicates: list[str], runs: Runs, repetitions: int) -> dict[str, Any]:
    adjudicated = [_predicate(p, runs, repetitions) for p in predicates if p in rules.ADJUDICATED]
    return {
        "predicates": adjudicated,
        "certificate_observation": (
            _observation(runs, repetitions) if rules.P4 in predicates else None
        ),
        "overall": rules.overall_verdict([p["verdict"] for p in adjudicated]),
    }


def summary_lines(receipt: dict[str, Any]) -> list[str]:
    adjudicated = {p["id"]: p["verdict"] for p in receipt["predicates"]}
    lines = [f"claim_sha256: {receipt['claim_sha256']}"]
    for predicate in receipt["freeze"]["claim"]["predicates"]:
        value = (
            adjudicated[predicate]
            if predicate in adjudicated
            else receipt["certificate_observation"]["status"]
        )
        lines.append(f"{predicate}: {value}")
    return [*lines, f"overall: {receipt['overall']}"]
