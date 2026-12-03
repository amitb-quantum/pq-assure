"""SPEC.md section 11: secondary evidence from other tools. A stub in v0.1.

An adapter only decides whether a file may be attached. It returns nothing that a verdict
could read.
"""

import json
from typing import Protocol

from ._vendor.proofgate.errors import GateError


class SecondaryEvidenceAdapter(Protocol):
    name: str

    def check(self, data: bytes) -> None:
        """Raise GateError("SECONDARY_INVALID") if the file is not acceptable."""


def _reject(value: str) -> None:
    raise ValueError(value)


class GenericJsonAdapter:
    """Accepts any JSON. No third-party format (pqaudit, Quantum Scan, ...) is interpreted."""

    name = "generic-json"

    def check(self, data: bytes) -> None:
        try:
            json.loads(data.decode("utf-8"), parse_constant=_reject)
        except (ValueError, RecursionError) as exc:
            raise GateError("SECONDARY_INVALID") from exc
