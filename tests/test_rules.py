"""SPEC.md section 9."""

import itertools

import pytest
from oracle import P1, P2, P3, P4, PQ_SET

from pq_assure.rules import overall_verdict, predicate_verdict, repetition_value
from pq_assure.transcript import Outcome

pytestmark = pytest.mark.functional

S, C, N = "supports", "contradicts", "inconclusive"
VERDICTS = ["ACCEPT", "REJECT", "FLAG", "ABSTAIN"]


def completed(version: str = "0304", group: str | None = "11ec") -> Outcome:
    return Outcome("COMPLETED", tls_version=version, group=group)


def refused(alert: int) -> Outcome:
    return Outcome("REFUSED", alert=alert)


REASONS = [
    "NO_CLIENT_HELLO",
    "OFFER_MISMATCH",
    "NO_RESPONSE",
    "INCOMPLETE_AFTER_SERVER_HELLO",
    "NOT_AN_ALERT",
    "MALFORMED",
]


@pytest.mark.parametrize("group", PQ_SET)
def test_p1_supports_each_pq_group(group: str) -> None:
    assert repetition_value(P1, completed(group=group), True) == S


@pytest.mark.parametrize(
    "outcome",
    [
        completed(group="001d"),
        completed(group="0018"),
        completed(group="6399"),
        completed("0303", None),
        completed("0301", None),
        completed("0303", "11ec"),
    ],
)
def test_p1_contradicted_by_any_other_completion(outcome: Outcome) -> None:
    assert repetition_value(P1, outcome, True) == C


@pytest.mark.parametrize("alert", range(256))
def test_refusal_alert_numbers(alert: int) -> None:
    assert repetition_value(P1, refused(alert), True) == N
    assert repetition_value(P2, refused(alert), True) == (S if alert in (40, 71) else N)
    assert repetition_value(P3, refused(alert), True) == (S if alert in (70, 40, 71) else N)


@pytest.mark.parametrize("predicate", [P2, P3])
def test_refusal_needs_the_control(predicate: str) -> None:
    assert repetition_value(predicate, refused(40), False) == N


@pytest.mark.parametrize("predicate", [P2, P3])
@pytest.mark.parametrize("control", [True, False])
def test_completion_contradicts_without_needing_control(predicate: str, control: bool) -> None:
    assert repetition_value(predicate, completed("0303", None), control) == C


@pytest.mark.parametrize("predicate", [P1, P2, P3])
@pytest.mark.parametrize("reason", REASONS)
def test_inconclusive_outcomes_never_support_or_contradict(predicate: str, reason: str) -> None:
    assert repetition_value(predicate, Outcome("INCONCLUSIVE", reason=reason), True) == N


@pytest.mark.parametrize("predicate", [P4, "P9_UNKNOWN"])
def test_non_adjudicated_predicate_is_an_error(predicate: str) -> None:
    with pytest.raises(ValueError):
        repetition_value(predicate, completed(), True)


def test_unknown_status_is_not_support() -> None:
    for predicate in (P1, P2, P3):
        assert repetition_value(predicate, Outcome("SOMETHING"), True) == N


def expected(values: tuple[str, ...], n: int) -> str:
    s, c = values.count(S), values.count(C)
    if s == n:
        return "ACCEPT"
    if c == n:
        return "REJECT"
    return "FLAG" if s and c else "ABSTAIN"


@pytest.mark.parametrize("n", [3, 5])
def test_every_value_sequence(n: int) -> None:
    for values in itertools.product([S, C, N], repeat=n):
        assert predicate_verdict(list(values), n) == expected(values, n), values


@pytest.mark.parametrize(
    "values,verdict",
    [
        ([S, S, S, S, S], "ACCEPT"),
        ([S, S, S, S, N], "ABSTAIN"),
        ([S, S, S, S], "ABSTAIN"),
        ([C, C, C, C], "ABSTAIN"),
        ([C, C, C, C, N], "ABSTAIN"),
        ([S, C, N, N, N], "FLAG"),
        ([S, S, S, S, C], "FLAG"),
        ([], "ABSTAIN"),
    ],
)
def test_named_cases_with_five_required(values: list[str], verdict: str) -> None:
    assert predicate_verdict(values, 5) == verdict


@pytest.mark.parametrize("values", [[S, S, "pass"], [S, S, S, S]])
def test_unknown_value_or_too_many_is_an_error(values: list[str]) -> None:
    with pytest.raises(ValueError):
        predicate_verdict(values, 3)


def expected_overall(verdicts: tuple[str, ...]) -> str:
    if not verdicts:
        return "ABSTAIN"
    if set(verdicts) == {"ACCEPT"}:
        return "ACCEPT"
    for first in ("REJECT", "FLAG"):
        if first in verdicts:
            return first
    return "ABSTAIN"


def test_every_overall_combination() -> None:
    for size in range(4):
        for verdicts in itertools.product(VERDICTS, repeat=size):
            assert overall_verdict(list(verdicts)) == expected_overall(verdicts), verdicts


@pytest.mark.parametrize("bad", ["OBSERVED", "PASS", "", "accept"])
def test_unknown_verdict_is_an_error(bad: str) -> None:
    with pytest.raises(ValueError):
        overall_verdict(["ACCEPT", bad])
