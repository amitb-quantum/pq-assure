"""SPEC.md section 13: offline recompute, and every way of altering a receipt."""

import base64
import json
import os
import re
import shutil
import socket
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from conftest import Keys, Run, claim_dict, cli, probe, verify
from oracle import P1, P2, P3, canon, sha256, sign, write_record
from servers import SECP384_ONLY, s_server

Receipt = dict[str, Any]
Capture = pytest.CaptureFixture[str]


def reseal(
    run: Run, keys: Keys, change: Callable[[Receipt], object], freeze_too: bool = False
) -> None:
    """Edit a receipt the way a key holder could: re-sign so only deeper checks can catch it."""
    receipt = run.receipt
    change(receipt)
    if freeze_too:
        sign(receipt["freeze"], "freeze", keys.private)
        receipt["freeze_sha256"] = sha256(canon(receipt["freeze"]))
    sign(receipt, "receipt", keys.private)
    write_record(run.receipt_file, receipt)


def replace_file(run: Run, keys: Keys, name: str, data: bytes) -> None:
    (run.evidence / name).write_bytes(data)

    def change(receipt: Receipt) -> None:
        for handshake in receipt["handshakes"]:
            for entry in handshake["files"]:
                if entry["name"] == name:
                    entry.update(bytes=len(data), sha256=sha256(data))

    reseal(run, keys, change)


def rejects(run: Run, keys: Keys, code: str, capsys: Capture, *extra: object) -> None:
    capsys.readouterr()
    assert verify(run, keys, *extra) == 1
    captured = capsys.readouterr()
    assert captured.err == f"pq-assure: error: {code}\n"
    assert "overall" not in captured.out


@pytest.mark.functional
def test_good_receipt_verifies_and_resealing_unchanged_still_does(
    copy_run: Run, keys: Keys
) -> None:
    assert verify(copy_run, keys) == 0
    reseal(copy_run, keys, lambda r: None, freeze_too=True)
    assert verify(copy_run, keys) == 0


@pytest.mark.functional
def test_verify_is_offline_and_runs_nothing(
    copy_run: Run, keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("network or process use")

    for name in ("socket", "create_connection", "getaddrinfo"):
        monkeypatch.setattr(socket, name, forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    for name in ("system", "posix_spawn", "fork", "execv", "execve"):
        monkeypatch.setattr(os, name, forbidden)
    before = {p: p.read_bytes() for p in copy_run.out.rglob("*") if p.is_file()}
    assert verify(copy_run, keys) == 0
    assert before == {p: p.read_bytes() for p in copy_run.out.rglob("*") if p.is_file()}


@pytest.mark.functional
def test_receipt_signatures_checked_independently(hybrid_run: Run, keys: Keys) -> None:
    from oracle import check_signatures

    receipt = hybrid_run.receipt
    check_signatures(receipt, "receipt", keys.public)
    check_signatures(receipt["freeze"], "freeze", keys.public)
    assert receipt["freeze_sha256"] == sha256(canon(receipt["freeze"]))


@pytest.mark.functional
def test_retry_request_servers_verify(
    certs: dict[str, tuple[Path, Path]], keys: Keys, tmp_path: Path
) -> None:
    """The fixed HelloRetryRequest random must not count as a replay."""
    with s_server(SECP384_ONLY, certs["ec"]) as port:
        run = probe(tmp_path, keys, claim_dict(port, [P1, P2]))
    assert run.verdicts() == {P1: "REJECT", P2: "REJECT"}
    assert verify(run, keys) == 0


@pytest.mark.tamper
@pytest.mark.parametrize("suffix", ["msg", "out", "err"])
def test_one_byte_of_evidence(suffix: str, copy_run: Run, keys: Keys, capsys: Capture) -> None:
    path = copy_run.evidence / f"h1-r02.{suffix}"
    data = bytearray(path.read_bytes() or b" ")
    data[len(data) // 2] ^= 1
    path.write_bytes(bytes(data))
    rejects(copy_run, keys, "EVIDENCE_HASH", capsys)


@pytest.mark.tamper
@pytest.mark.parametrize("what", ["extra", "missing", "symlink", "directory"])
def test_evidence_set(
    what: str, copy_run: Run, keys: Keys, tmp_path: Path, capsys: Capture
) -> None:
    target = copy_run.evidence / "h1-r01.msg"
    if what == "extra":
        (copy_run.evidence / "h1-r09.msg").write_bytes(b"")
    elif what == "missing":
        target.unlink()
    elif what == "symlink":
        outside = tmp_path / "outside.msg"
        shutil.copyfile(target, outside)
        target.unlink()
        target.symlink_to(outside)
    else:
        (copy_run.evidence / "more").mkdir()
    rejects(copy_run, keys, "EVIDENCE_SET", capsys)


def set_path(*path: str | int) -> Callable[[object], Callable[[Receipt], None]]:
    def with_value(value: object) -> Callable[[Receipt], None]:
        def change(receipt: Receipt) -> None:
            node: Any = receipt
            for part in path[:-1]:
                node = node[part]
            assert node[path[-1]] != value, "the edit must change something"
            node[path[-1]] = value

        return change

    return with_value


FORGERIES = {
    "overall": set_path("overall")("REJECT"),
    "verdict": set_path("predicates", 0, "verdict")("FLAG"),
    "supports": set_path("predicates", 0, "supports")(3),
    "contradicts": set_path("predicates", 0, "contradicts")(1),
    "inconclusive": set_path("predicates", 0, "inconclusive")(1),
    "repetitions": set_path("predicates", 0, "repetitions", 2)("contradicts"),
    "predicate-id": set_path("predicates", 0, "id")(P3),
    "outcome-group": set_path("handshakes", 0, "outcome", "group")("001d"),
    "certificate": set_path("certificate_observation", "chains", 0, "certificates", 0,
                            "signature_oid")("1.2.3"),
    "no-observation": set_path("certificate_observation")(None),
}  # fmt: skip


@pytest.mark.tamper
@pytest.mark.parametrize("name", FORGERIES)
def test_forged_value_without_resigning(
    name: str, copy_run: Run, keys: Keys, capsys: Capture
) -> None:
    receipt = copy_run.receipt
    FORGERIES[name](receipt)
    write_record(copy_run.receipt_file, receipt)
    rejects(copy_run, keys, "SIGNATURE_INVALID", capsys)


@pytest.mark.tamper
@pytest.mark.parametrize("name", FORGERIES)
def test_forged_value_resigned_by_the_key_holder(
    name: str, copy_run: Run, keys: Keys, capsys: Capture
) -> None:
    reseal(copy_run, keys, FORGERIES[name])
    rejects(copy_run, keys, "RECOMPUTE_MISMATCH", capsys)


@pytest.mark.tamper
@pytest.mark.parametrize("edit", ["drop-finished", "empty"])
def test_transcript_rewritten_and_resigned(
    edit: str, copy_run: Run, keys: Keys, capsys: Capture
) -> None:
    text = (copy_run.evidence / "h1-r02.msg").read_text()
    if edit == "empty":
        new = ""
    else:
        new, count = re.subn(r"^>>> [^\n]*, Finished\n(    [^\n]*\n)+", "", text, flags=re.M)
        assert count == 1
    replace_file(copy_run, keys, "h1-r02.msg", new.encode())
    rejects(copy_run, keys, "RECOMPUTE_MISMATCH", capsys)


@pytest.mark.tamper
def test_one_transcript_copied_over_another(copy_run: Run, keys: Keys, capsys: Capture) -> None:
    data = (copy_run.evidence / "h1-r01.msg").read_bytes()
    replace_file(copy_run, keys, "h1-r02.msg", data)
    rejects(copy_run, keys, "TRANSCRIPT_REPLAY", capsys)


def new_random(data: bytes, message: str) -> bytes:
    """Change one byte of the random value inside a ClientHello or ServerHello block."""
    lines = data.decode().splitlines()
    at = next(i for i, line in enumerate(lines) if line.endswith(f", {message}"))
    end = at + 1
    while end < len(lines) and lines[end].startswith("    "):
        end += 1
    octets = " ".join(lines[at + 1 : end]).split()
    octets[10] = f"{int(octets[10], 16) ^ 1:02x}"
    wrapped = ["    " + " ".join(octets[i : i + 16]) for i in range(0, len(octets), 16)]
    return ("\n".join(lines[: at + 1] + wrapped + lines[end:]) + "\n").encode()


@pytest.mark.tamper
@pytest.mark.parametrize("changed", ["ClientHello", "ServerHello"])
def test_copy_with_one_random_changed(
    changed: str, copy_run: Run, keys: Keys, capsys: Capture
) -> None:
    data = (copy_run.evidence / "h1-r01.msg").read_bytes()
    replace_file(copy_run, keys, "h1-r02.msg", new_random(data, changed))
    rejects(copy_run, keys, "TRANSCRIPT_REPLAY", capsys)


@pytest.mark.tamper
@pytest.mark.parametrize("how", ["dropped", "relabelled", "files-swapped", "extra-kind"])
def test_handshake_set(how: str, copy_run: Run, keys: Keys, capsys: Capture) -> None:
    def change(receipt: Receipt) -> None:
        handshakes = receipt["handshakes"]
        if how == "dropped":
            for entry in handshakes.pop()["files"]:
                (copy_run.evidence / entry["name"]).unlink()
        elif how == "relabelled":
            handshakes[2]["rep"] = 2
        elif how == "files-swapped":
            handshakes[0]["files"], handshakes[1]["files"] = (
                handshakes[1]["files"],
                handshakes[0]["files"],
            )
        else:
            added = json.loads(json.dumps(handshakes[0]))
            added["kind"] = "h2"
            for entry in added["files"]:
                old = entry["name"]
                entry["name"] = "h2" + old[2:]
                shutil.copyfile(copy_run.evidence / old, copy_run.evidence / entry["name"])
            handshakes.append(added)

    reseal(copy_run, keys, change)
    rejects(copy_run, keys, "HANDSHAKE_SET", capsys)


@pytest.mark.tamper
@pytest.mark.parametrize("field", ["claim_sha256", "freeze_sha256"])
def test_wrong_hash(field: str, copy_run: Run, keys: Keys, capsys: Capture) -> None:
    reseal(copy_run, keys, set_path(field)("0" * 64))
    rejects(copy_run, keys, "HASH_MISMATCH", capsys)


@pytest.mark.tamper
def test_claim_edited_inside_the_receipt(copy_run: Run, keys: Keys, capsys: Capture) -> None:
    change = set_path("freeze", "claim", "author")("Someone Else")
    receipt = copy_run.receipt
    change(receipt)
    write_record(copy_run.receipt_file, receipt)
    rejects(copy_run, keys, "SIGNATURE_INVALID", capsys)
    # receipt re-signed, freeze record not: the freeze signature must still be checked
    sign(receipt, "receipt", keys.private)
    receipt["freeze_sha256"] = sha256(canon(receipt["freeze"]))
    sign(receipt, "receipt", keys.private)
    write_record(copy_run.receipt_file, receipt)
    rejects(copy_run, keys, "SIGNATURE_INVALID", capsys)
    # both re-signed but the claim hash left stale
    reseal(copy_run, keys, lambda r: None, freeze_too=True)
    rejects(copy_run, keys, "HASH_MISMATCH", capsys)


def later_claim(receipt: Receipt) -> None:
    receipt["freeze"]["claim"]["created_at"] = "2999-01-01T00:00:00Z"
    digest = sha256(canon(receipt["freeze"]["claim"]))
    receipt["freeze"]["claim_sha256"] = receipt["claim_sha256"] = digest


TIMES = {
    "finish-before-start": set_path("finished_at")("2000-01-01T00:00:00Z"),
    "frozen-after-start": set_path("freeze", "frozen_at")("2999-01-01T00:00:00Z"),
    "created-after-frozen": later_claim,
}


@pytest.mark.tamper
@pytest.mark.parametrize("name", TIMES)
def test_time_order(name: str, copy_run: Run, keys: Keys, capsys: Capture) -> None:
    reseal(copy_run, keys, TIMES[name], freeze_too=True)
    rejects(copy_run, keys, "TIME_ORDER", capsys)


def corrupt(value: str) -> str:
    return ("B" if value[0] == "A" else "A") + value[1:]


@pytest.mark.tamper
@pytest.mark.parametrize("record", ["receipt", "freeze"])
@pytest.mark.parametrize("algorithm", ["ed25519", "ml-dsa-65"])
def test_each_of_the_four_signatures_is_checked(
    record: str, algorithm: str, copy_run: Run, keys: Keys, capsys: Capture
) -> None:
    receipt = copy_run.receipt
    holder = receipt if record == "receipt" else receipt["freeze"]
    holder["signatures"][algorithm] = corrupt(holder["signatures"][algorithm])
    if record == "freeze":
        receipt["freeze_sha256"] = sha256(canon(receipt["freeze"]))
        sign(receipt, "receipt", keys.private)
    write_record(copy_run.receipt_file, receipt)
    rejects(copy_run, keys, "SIGNATURE_INVALID", capsys)


@pytest.mark.tamper
@pytest.mark.parametrize("record", ["receipt", "freeze"])
@pytest.mark.parametrize("how", ["strip-ml-dsa", "strip-and-rename-suite", "rename-suite"])
def test_no_downgrade(record: str, how: str, copy_run: Run, keys: Keys, capsys: Capture) -> None:
    receipt = copy_run.receipt
    holder = receipt if record == "receipt" else receipt["freeze"]
    if how != "rename-suite":
        del holder["signatures"]["ml-dsa-65"]
    if how != "strip-ml-dsa":
        holder["suite"] = "ed25519-v1"
    write_record(copy_run.receipt_file, receipt)
    rejects(copy_run, keys, "SCHEMA_INVALID", capsys)


@pytest.mark.tamper
def test_resigned_by_another_key(
    copy_run: Run, keys: Keys, other_keys: Keys, capsys: Capture
) -> None:
    receipt = copy_run.receipt
    sign(receipt, "receipt", other_keys.private)
    write_record(copy_run.receipt_file, receipt)
    rejects(copy_run, keys, "SIGNATURE_INVALID", capsys)
    from oracle import fingerprint

    for holder, kind in ((receipt["freeze"], "freeze"), (receipt, "receipt")):
        holder["signer"] = fingerprint(other_keys.public)
        if kind == "receipt":
            receipt["freeze_sha256"] = sha256(canon(receipt["freeze"]))
        sign(holder, kind, other_keys.private)
    write_record(copy_run.receipt_file, receipt)
    # self-consistent under the attacker's key, so only the auditor's key exposes it
    assert verify(copy_run, other_keys) == 0
    rejects(copy_run, keys, "SIGNER_MISMATCH", capsys)


@pytest.mark.tamper
def test_unusable_public_key(copy_run: Run, tmp_path: Path, capsys: Capture) -> None:
    bad = tmp_path / "public.json"
    bad.write_text('{"ed25519":"AAAA"}\n')
    keys = Keys(tmp_path, {}, {})
    rejects(copy_run, keys, "KEY_INVALID", capsys)


@pytest.mark.tamper
@pytest.mark.parametrize(
    "how,code",
    [
        ("pretty", "RECEIPT_ENCODING"),
        ("no-newline", "RECEIPT_ENCODING"),
        ("extra-newline", "RECEIPT_ENCODING"),
        ("duplicate-key", "DUPLICATE_JSON_KEY"),
        ("garbage", "MALFORMED_JSON"),
        ("extra-field", "SCHEMA_INVALID"),
        ("unknown-verdict", "SCHEMA_INVALID"),
        ("ruleset", "SCHEMA_INVALID"),
        ("absent", "FILE_UNREADABLE"),
    ],
)
def test_receipt_form(how: str, code: str, copy_run: Run, keys: Keys, capsys: Capture) -> None:
    path, data = copy_run.receipt_file, copy_run.receipt_file.read_bytes()
    if how == "pretty":
        path.write_text(json.dumps(copy_run.receipt, indent=2) + "\n")
    elif how == "no-newline":
        path.write_bytes(data[:-1])
    elif how == "extra-newline":
        path.write_bytes(data + b"\n")
    elif how == "duplicate-key":
        path.write_bytes(b'{"overall":"REJECT",' + data[1:])
    elif how == "garbage":
        path.write_bytes(b"{")
    elif how == "extra-field":
        reseal(copy_run, keys, lambda r: r.update(note="x"))
    elif how == "unknown-verdict":
        reseal(copy_run, keys, set_path("overall")("PASS"))
    elif how == "ruleset":
        reseal(copy_run, keys, set_path("ruleset")("pq-assure-rules/2"))
    else:
        path.unlink()
    rejects(copy_run, keys, code, capsys)


@pytest.mark.functional
def test_expected_claim(copy_run: Run, keys: Keys, capsys: Capture) -> None:
    right = copy_run.receipt["claim_sha256"]
    assert verify(copy_run, keys, "--expect-claim-sha256", right) == 0
    rejects(copy_run, keys, "CLAIM_UNEXPECTED", capsys, "--expect-claim-sha256", "0" * 64)


@pytest.mark.functional
def test_public_key_is_required(copy_run: Run) -> None:
    assert cli("verify", copy_run.receipt_file, "--evidence", copy_run.evidence) == 2


@pytest.mark.tamper
def test_signature_check_ignores_the_suite_a_record_names(keys: Keys) -> None:
    """Behind the schema check: a single-algorithm record must not pass on its own say-so."""
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from oracle import fingerprint, signed_message

    from pq_assure._vendor.proofgate.errors import GateError
    from pq_assure.records import check_seal

    private = ed25519.Ed25519PrivateKey.from_private_bytes(
        base64.b64decode(keys.private["ed25519"])
    )
    public = {"ed25519": keys.public["ed25519"]}
    record: Receipt = {"suite": "ed25519-v1", "signer": fingerprint(public), "note": "x"}
    signature = private.sign(signed_message(record, "receipt"))
    record["signatures"] = {"ed25519": base64.b64encode(signature).decode()}
    with pytest.raises(GateError, match="SIGNATURE_INVALID"):
        check_seal("receipt", record, public)
