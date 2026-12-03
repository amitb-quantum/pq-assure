"""Strict models for the claim, freeze record and receipt. They mirror schemas/*.schema.json."""

from typing import Annotated, Any, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from ._vendor.proofgate import canonical
from ._vendor.proofgate.errors import GateError
from .rules import ADJUDICATED, RULESET

_TIME = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"
_NAME = (
    r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)

Time = Annotated[str, Field(pattern=_TIME)]
Sha = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Name = Annotated[str, Field(pattern=_NAME, max_length=253)]
Ascii = Annotated[str, Field(pattern=r"^[\x20-\x7e]*$")]
Hex4 = Annotated[str, Field(pattern=r"^[0-9a-f]{4}$")]
Count = Annotated[int, Field(ge=0, le=20)]
Rep = Annotated[int, Field(ge=1, le=20)]
Size = Annotated[int, Field(ge=0, le=1_048_576)]
Adjudicated = Literal["P1_PQ_HYBRID_NEGOTIATED", "P2_CLASSICAL_ONLY_REFUSED", "P3_TLS13_ONLY"]
Predicate = Adjudicated | Literal["P4_CERT_SIGNATURE_RECORDED"]
Verdict = Literal["ACCEPT", "REJECT", "FLAG", "ABSTAIN"]
Value = Literal["supports", "contradicts", "inconclusive"]
Suite = Literal["ed25519-mldsa65-v1"]
Ruleset = Literal["pq-assure-rules/1"]
assert RULESET == "pq-assure-rules/1"


class Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


class Target(Strict):
    host: Name
    port: Annotated[int, Field(ge=1, le=65535)]
    sni: Name


class ProbeParameters(Strict):
    repetitions: Annotated[int, Field(ge=3, le=20)] = 5
    timeout_seconds: Annotated[int, Field(ge=1, le=60)] = 10


class MigrationClaim(Strict):
    schema_id: Literal["pq-assure/claim/v1"] = Field(alias="schema")
    claim_id: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]
    author: Annotated[str, Field(pattern=r"^[\x20-\x7e]+$", max_length=128)]
    created_at: Time
    ruleset: Ruleset
    target: Target
    probe: ProbeParameters
    predicates: Annotated[list[Predicate], Field(min_length=1, max_length=4)]

    @model_validator(mode="after")
    def _predicates(self) -> "MigrationClaim":
        if len(set(self.predicates)) != len(self.predicates):
            raise ValueError("duplicate predicate")
        if not set(self.predicates) & set(ADJUDICATED):
            raise ValueError("no adjudicated predicate")
        return self


class Signatures(Strict):
    ed25519: Annotated[str, Field(pattern=r"^[A-Za-z0-9+/]{86}==$")]
    ml_dsa_65: Annotated[str, Field(alias="ml-dsa-65", pattern=r"^[A-Za-z0-9+/]+$")]

    @model_validator(mode="after")
    def _length(self) -> "Signatures":
        if len(self.ml_dsa_65) != 4412:
            raise ValueError("ML-DSA-65 signature length")
        return self


class Signed(Strict):
    suite: Suite
    signer: Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
    signatures: Signatures


class FreezeRecord(Signed):
    schema_id: Literal["pq-assure/freeze/v1"] = Field(alias="schema")
    claim: MigrationClaim
    claim_sha256: Sha
    frozen_at: Time

    @model_validator(mode="after")
    def _materialised(self) -> "FreezeRecord":
        if self.claim.probe.model_fields_set != {"repetitions", "timeout_seconds"}:
            raise ValueError("probe defaults must be written out")
        return self


class Tools(Strict):
    openssl_path: Annotated[str, Field(pattern=r"^/[\x20-\x7e]*$")]
    openssl_version: Ascii
    openssl_sha256: Sha
    python_version: Ascii
    cryptography_version: Ascii
    pq_assure_version: Ascii
    lockfile_sha256: Sha


class OutcomeRecord(Strict):
    status: Literal["COMPLETED", "REFUSED", "INCONCLUSIVE"]
    tls_version: Hex4 | None
    group: Hex4 | None
    alert: Annotated[int, Field(ge=0, le=255)] | None
    reason: (
        Literal[
            "NO_CLIENT_HELLO",
            "OFFER_MISMATCH",
            "NO_RESPONSE",
            "INCOMPLETE_AFTER_SERVER_HELLO",
            "NOT_AN_ALERT",
            "MALFORMED",
        ]
        | None
    )

    @model_validator(mode="after")
    def _consistent(self) -> "OutcomeRecord":
        present = (self.tls_version, self.group, self.alert, self.reason)
        version, group, alert, reason = (item is not None for item in present)
        ok = {
            "COMPLETED": version and not alert and not reason,
            "REFUSED": alert and not version and not group and not reason,
            "INCONCLUSIVE": reason and not version and not group and not alert,
        }[self.status]
        if not ok:
            raise ValueError("inconsistent outcome")
        return self


class FileEntry(Strict):
    name: Annotated[str, Field(pattern=r"^h[123]-r(0[1-9]|1[0-9]|20)\.(msg|out|err)$")]
    bytes: Size
    sha256: Sha


class Handshake(Strict):
    kind: Literal["h1", "h2", "h3"]
    rep: Rep
    started_at: Time
    finished_at: Time
    outcome: OutcomeRecord
    files: Annotated[list[FileEntry], Field(min_length=3, max_length=3)]


class SecondaryEntry(Strict):
    adapter: Annotated[str, Field(pattern=r"^[a-z0-9-]{1,32}$")]
    name: Annotated[str, Field(pattern=r"^secondary-0[1-8]\.json$")]
    bytes: Size
    sha256: Sha


class PredicateResult(Strict):
    id: Adjudicated
    verdict: Verdict
    supports: Count
    contradicts: Count
    inconclusive: Count
    repetitions: Annotated[list[Value], Field(min_length=3, max_length=20)]


class CertificateEntry(Strict):
    sha256: Sha
    signature_oid: Annotated[str, Field(pattern=r"^[0-9]+(\.[0-9]+)+$")]


class Chain(Strict):
    repetitions: Annotated[list[Rep], Field(min_length=1)]
    certificates: Annotated[list[CertificateEntry], Field(min_length=1, max_length=16)]


class Observation(Strict):
    status: Literal["OBSERVED", "NOT_OBSERVED"]
    chains: Annotated[list[Chain], Field(max_length=20)]


class Receipt(Signed):
    schema_id: Literal["pq-assure/receipt/v1"] = Field(alias="schema")
    claim_sha256: Sha
    freeze: FreezeRecord
    freeze_sha256: Sha
    ruleset: Ruleset
    tools: Tools
    started_at: Time
    finished_at: Time
    handshakes: Annotated[list[Handshake], Field(min_length=3, max_length=60)]
    secondary_evidence: Annotated[list[SecondaryEntry], Field(max_length=8)]
    predicates: Annotated[list[PredicateResult], Field(min_length=1, max_length=3)]
    certificate_observation: Observation | None
    overall: Verdict


Model = TypeVar("Model", bound=BaseModel)


def validate(model: type[Model], value: Any) -> Model:
    try:
        return model.model_validate(value)
    except ValidationError as exc:
        raise GateError("SCHEMA_INVALID") from exc


def parse_claim(data: bytes) -> MigrationClaim:
    return validate(MigrationClaim, canonical.decode(data))
