"""SPEC.md section 13: offline recompute. Opens no network connection and runs no program."""

from pathlib import Path
from typing import Any

from . import assess, records
from ._vendor.proofgate import canonical
from ._vendor.proofgate.errors import GateError, require
from .models import Receipt, validate
from .transcript import Inspection, inspect


def _load(path: Path) -> dict[str, Any]:
    data = records.read_file(path)
    value = canonical.decode(data)
    records.require_canonical(data, value)
    validate(Receipt, value)
    receipt: dict[str, Any] = value
    return receipt


def _evidence(receipt: dict[str, Any], directory: Path) -> dict[str, bytes]:
    entries = [entry for handshake in receipt["handshakes"] for entry in handshake["files"]]
    entries += receipt["secondary_evidence"]
    names = [entry["name"] for entry in entries]
    try:
        require(directory.is_dir(), "EVIDENCE_SET")
        present = {path.name for path in directory.iterdir()}
        require(len(set(names)) == len(names) and present == set(names), "EVIDENCE_SET")
        contents = {}
        for entry in entries:
            path = directory / entry["name"]
            require(not path.is_symlink() and path.is_file(), "EVIDENCE_SET")
            require(path.stat().st_size == entry["bytes"], "EVIDENCE_HASH")
            data = canonical.read(path)
            require(records.sha256(data) == entry["sha256"], "EVIDENCE_HASH")
            contents[entry["name"]] = data
    except OSError as exc:
        raise GateError("FILE_UNREADABLE") from exc
    return contents


def verify(
    receipt_path: Path, evidence: Path, public_path: Path, expected_claim: str | None = None
) -> dict[str, Any]:
    # 1. form
    receipt = _load(receipt_path)
    # 2. signatures
    public = records.load_public(public_path)
    freeze = receipt["freeze"]
    records.check_seal("receipt", receipt, public)
    records.check_seal("freeze", freeze, public)
    # 3. hashes and rule set
    claim = freeze["claim"]
    claim_sha256 = records.digest(claim)
    require(claim_sha256 == freeze["claim_sha256"] == receipt["claim_sha256"], "HASH_MISMATCH")
    require(records.digest(freeze) == receipt["freeze_sha256"], "HASH_MISMATCH")
    require(receipt["ruleset"] == claim["ruleset"], "HASH_MISMATCH")
    require(expected_claim in (None, claim_sha256), "CLAIM_UNEXPECTED")
    # 4. evidence files
    contents = _evidence(receipt, evidence)
    # 5. exactly the handshakes the claim requires, each with its own files
    repetitions = claim["probe"]["repetitions"]
    required = assess.required_handshakes(claim["predicates"], repetitions)
    listed = [(h["kind"], h["rep"]) for h in receipt["handshakes"]]
    require(sorted(listed) == sorted(required), "HANDSHAKE_SET")
    for handshake in receipt["handshakes"]:
        stem = f"{handshake['kind']}-r{handshake['rep']:02d}"
        names = [entry["name"] for entry in handshake["files"]]
        require(names == [f"{stem}.msg", f"{stem}.out", f"{stem}.err"], "HANDSHAKE_SET")
    # 6. no transcript stands in for two tries
    runs: dict[tuple[str, int], Inspection] = {}
    for handshake in receipt["handshakes"]:
        data = contents[handshake["files"][0]["name"]]
        index = handshake["kind"], handshake["rep"]
        runs[index] = inspect(data, handshake["kind"], claim["target"]["sni"])
    client = [r.client_random for r in runs.values() if r.client_random is not None]
    require(len(set(client)) == len(client), "TRANSCRIPT_REPLAY")
    server = [random for r in runs.values() for random in set(r.server_randoms)]
    require(len(set(server)) == len(server), "TRANSCRIPT_REPLAY")
    # 7. recompute everything
    for handshake in receipt["handshakes"]:
        recomputed = runs[handshake["kind"], handshake["rep"]].outcome
        require(handshake["outcome"] == assess.outcome_record(recomputed), "RECOMPUTE_MISMATCH")
    for key, value in assess.findings(claim["predicates"], runs, repetitions).items():
        require(receipt[key] == value, "RECOMPUTE_MISMATCH")
    # 8. times
    times = [claim["created_at"], freeze["frozen_at"], receipt["started_at"]]
    times.append(receipt["finished_at"])
    require(times == sorted(times), "TIME_ORDER")
    return receipt
