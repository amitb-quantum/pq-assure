"""SPEC.md section 9."""

from collections.abc import Sequence

from .transcript import Outcome


def repetition_value(predicate: str, outcome: Outcome, control: bool) -> str:
    raise NotImplementedError


def predicate_verdict(values: Sequence[str], repetitions: int) -> str:
    raise NotImplementedError


def overall_verdict(verdicts: Sequence[str]) -> str:
    raise NotImplementedError
