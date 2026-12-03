"""SPEC.md section 11, secondary evidence."""


class SecondaryEvidenceAdapter:
    name: str


class GenericJsonAdapter(SecondaryEvidenceAdapter):
    def __init__(self) -> None:
        raise NotImplementedError
