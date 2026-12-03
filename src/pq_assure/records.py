"""SPEC.md sections 6 and 10: record files, hashes, keys, signatures and freezing."""

import hashlib
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ._vendor.proofgate import canonical, crypto
from ._vendor.proofgate.errors import GateError, require
from .models import FreezeRecord, parse_claim, validate

SUITE = "ed25519-mldsa65-v1"
_UNSIGNED = ("signatures", "suite", "signer")


def now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest(value: Any) -> str:
    return sha256(canonical.canonical(value))


def read_file(path: Path) -> bytes:
    """Read a regular input file, bounded."""
    try:
        require(path.is_file(), "FILE_UNREADABLE")
        return canonical.read(path)
    except OSError as exc:
        raise GateError("FILE_UNREADABLE") from exc


def require_canonical(data: bytes, value: Any) -> None:
    require(data == canonical.canonical(value) + b"\n", "RECEIPT_ENCODING")


def write_new(path: Path, data: bytes, mode: int = 0o644) -> None:
    """Create a file; never overwrite."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    except FileExistsError as exc:
        raise GateError("OUTPUT_EXISTS") from exc
    except OSError as exc:
        raise GateError("FILE_UNREADABLE") from exc
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)


def _record_bytes(value: Any) -> bytes:
    return canonical.canonical(value) + b"\n"


def keygen(directory: Path) -> str:
    private_path, public_path = directory / "private.json", directory / "public.json"
    require(not private_path.exists() and not public_path.exists(), "OUTPUT_EXISTS")
    private, public = crypto.generate(SUITE)
    write_new(private_path, _record_bytes(private), 0o600)
    write_new(public_path, _record_bytes(public))
    return fingerprint(public)


def _key_object(path: Path) -> dict[str, str]:
    data = read_file(path)
    try:
        value = canonical.decode(data)
    except GateError as exc:
        raise GateError("KEY_INVALID") from exc
    require(
        isinstance(value, dict) and all(isinstance(item, str) for item in value.values()),
        "KEY_INVALID",
    )
    result: dict[str, str] = value
    return result


def load_public(path: Path) -> dict[str, str]:
    public = _key_object(path)
    try:
        crypto.check_public(SUITE, public)
    except GateError as exc:
        raise GateError("KEY_INVALID") from exc
    return public


def load_keys(directory: Path) -> tuple[dict[str, str], dict[str, str]]:
    return _key_object(directory / "private.json"), load_public(directory / "public.json")


def fingerprint(public: dict[str, str]) -> str:
    return "sha256:" + digest(public)


def _signed_bytes(kind: str, record: dict[str, Any]) -> bytes:
    body = {key: value for key, value in record.items() if key not in _UNSIGNED}
    return (
        f"pq-assure/v1/{kind}".encode("ascii")
        + b"\0"
        + canonical.canonical({"suite": record["suite"], "signer": record["signer"], "body": body})
    )


def seal(
    kind: str, body: dict[str, Any], private: dict[str, str], public: dict[str, str]
) -> dict[str, Any]:
    record = {**body, "suite": SUITE, "signer": fingerprint(public)}
    record["signatures"] = crypto.sign(SUITE, private, _signed_bytes(kind, record))
    # a private key that does not belong to this public key must not produce a record
    check_seal(kind, record, public)
    return record


def check_seal(kind: str, record: dict[str, Any], public: dict[str, str]) -> None:
    require(record["signer"] == fingerprint(public), "SIGNER_MISMATCH")
    try:
        # the suite is a constant here, never taken from the record
        crypto.verify(SUITE, public, record["signatures"], _signed_bytes(kind, record))
    except GateError as exc:
        if exc.code == "PROVIDER_UNAVAILABLE":
            raise
        raise GateError("SIGNATURE_INVALID") from exc


def freeze(claim_path: Path, keys_directory: Path, out: Path) -> str:
    """Write a signed freeze record. Uses no network."""
    claim = parse_claim(read_file(claim_path)).model_dump(mode="json", by_alias=True)
    frozen_at = now()
    require(claim["created_at"] <= frozen_at, "TIME_ORDER")
    private, public = load_keys(keys_directory)
    body = {
        "schema": "pq-assure/freeze/v1",
        "claim": claim,
        "claim_sha256": digest(claim),
        "frozen_at": frozen_at,
    }
    write_new(out, _record_bytes(seal("freeze", body, private, public)))
    return str(body["claim_sha256"])


def load_freeze(path: Path, public: dict[str, str]) -> dict[str, Any]:
    """SPEC.md section 10, checks 1 to 4."""
    data = read_file(path)
    value = canonical.decode(data)
    require(
        isinstance(value, dict) and value.get("schema") == "pq-assure/freeze/v1",
        "FREEZE_REQUIRED",
    )
    require_canonical(data, value)
    validate(FreezeRecord, value)
    record: dict[str, Any] = value
    require(digest(record["claim"]) == record["claim_sha256"], "HASH_MISMATCH")
    check_seal("freeze", record, public)
    return record
