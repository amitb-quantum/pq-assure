# Vendored verbatim from proofgate-pq (same author, MIT license; see LICENSE in this folder).
# Source: src/proofgate/errors.py at commit 95cef8acd647274959f345104485e399f095b5dc
# Do not edit. Adapt behaviour in pq_assure modules, not here.
class GateError(Exception):
    """Stable, non-secret rejection code for untrusted input boundaries."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def require(condition: bool, code: str) -> None:
    if not condition:
        raise GateError(code)
