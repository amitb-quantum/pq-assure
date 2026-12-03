"""SPEC.md section 8."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Outcome:
    status: str
    tls_version: str | None = None
    group: str | None = None
    alert: int | None = None
    reason: str | None = None


def classify(data: bytes, kind: str, sni: str) -> Outcome:
    raise NotImplementedError
