"""SPEC.md section 9, rule set pq-assure-rules/1. Pure functions; fail closed.

Secondary evidence is deliberately not an argument to anything here.
"""

from collections.abc import Sequence

from .transcript import COMPLETED, PQ_SET, REFUSED, TLS13, Outcome

RULESET = "pq-assure-rules/1"

P1 = "P1_PQ_HYBRID_NEGOTIATED"
P2 = "P2_CLASSICAL_ONLY_REFUSED"
P3 = "P3_TLS13_ONLY"
P4 = "P4_CERT_SIGNATURE_RECORDED"

# adjudicated predicate -> handshake kind it reads
ADJUDICATED = {P1: "h1", P2: "h2", P3: "h3"}
_REFUSAL_ALERTS = {P2: frozenset({40, 71}), P3: frozenset({70, 40, 71})}

SUPPORTS = "supports"
CONTRADICTS = "contradicts"
UNCLEAR = "inconclusive"

ACCEPT, REJECT, FLAG, ABSTAIN = "ACCEPT", "REJECT", "FLAG", "ABSTAIN"


def repetition_value(predicate: str, outcome: Outcome, control: bool) -> str:
    if predicate not in ADJUDICATED:
        raise ValueError(f"not an adjudicated predicate: {predicate}")
    if outcome.status == COMPLETED:
        if predicate == P1 and outcome.tls_version == TLS13 and outcome.group in PQ_SET:
            return SUPPORTS
        return CONTRADICTS
    if (
        predicate != P1
        and outcome.status == REFUSED
        and outcome.alert in _REFUSAL_ALERTS[predicate]
        and control
    ):
        return SUPPORTS
    return UNCLEAR


def predicate_verdict(values: Sequence[str], repetitions: int) -> str:
    """`repetitions` is N from the frozen claim; a missing value is not a supporting one."""
    if repetitions < 1 or len(values) > repetitions:
        raise ValueError("more values than repetitions")
    if any(v not in (SUPPORTS, CONTRADICTS, UNCLEAR) for v in values):
        raise ValueError("unknown repetition value")
    supports = values.count(SUPPORTS)
    contradicts = values.count(CONTRADICTS)
    if supports == repetitions:
        return ACCEPT
    if contradicts == repetitions:
        return REJECT
    if supports and contradicts:
        return FLAG
    return ABSTAIN


def overall_verdict(verdicts: Sequence[str]) -> str:
    if any(v not in (ACCEPT, REJECT, FLAG, ABSTAIN) for v in verdicts):
        raise ValueError("unknown verdict")
    if not verdicts:
        return ABSTAIN
    if all(v == ACCEPT for v in verdicts):
        return ACCEPT
    if REJECT in verdicts:
        return REJECT
    if FLAG in verdicts:
        return FLAG
    return ABSTAIN
