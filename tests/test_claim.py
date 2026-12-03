"""SPEC.md sections 5, 6, 10: claim, keys and freeze."""

import json
import re
import socket
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest
from conftest import Keys, claim_dict, cli, freeze
from jsonschema import Draft202012Validator
from oracle import (
    P1,
    P2,
    P3,
    P4,
    ROOT,
    SUITE,
    canon,
    check_signatures,
    fingerprint,
    read_record,
    sha256,
)
from referencing import Registry, Resource

from pq_assure._vendor.proofgate.errors import GateError
from pq_assure.models import parse_claim

pytestmark = pytest.mark.functional

SCHEMAS = {
    n: json.loads((ROOT / "schemas" / f"{n}.schema.json").read_text())
    for n in ("claim", "freeze", "receipt")
}
REGISTRY: Registry = Registry().with_resources(
    [(s["$id"], Resource.from_contents(s)) for s in SCHEMAS.values()]
)


def schema_ok(name: str, value: object) -> bool:
    return Draft202012Validator(SCHEMAS[name], registry=REGISTRY).is_valid(value)


def model_ok(value: object) -> bool:
    try:
        parse_claim(json.dumps(value).encode())
    except GateError:
        return False
    return True


def base() -> dict[str, Any]:
    return claim_dict(443, [P1, P2, P3, P4])


def edit(path: str, value: object) -> dict[str, Any]:
    claim = base()
    node = claim
    *parents, last = path.split(".")
    for part in parents:
        node = node[part]
    if value is DELETE:
        del node[last]
    else:
        node[last] = value
    return claim


DELETE = object()

VALID = {
    "base": base(),
    "empty-probe": edit("probe", {}),
    "n-20": edit("probe.repetitions", 20),
    "one-predicate": edit("predicates", [P3]),
}
INVALID = {
    "no-probe": edit("probe", DELETE),
    "only-p4": edit("predicates", [P4]),
    "none": edit("predicates", []),
    "twice": edit("predicates", [P1, P1]),
    "unknown-predicate": edit("predicates", [P1, "P9"]),
    "extra-field": edit("extra", 1),
    "extra-target-field": edit("target.path", "/"),
    "ruleset": edit("ruleset", "pq-assure-rules/2"),
    "schema": edit("schema", "pq-assure/claim/v2"),
    "claim-id-upper": edit("claim_id", "Test"),
    "author-empty": edit("author", ""),
    "author-non-ascii": edit("author", "Zoë"),
    "created-offset": edit("created_at", "2026-01-01T00:00:00+00:00"),
    "host-dash": edit("target.host", "-help"),
    "host-space": edit("target.host", "a b"),
    "host-ipv6": edit("target.host", "::1"),
    "port-0": edit("target.port", 0),
    "port-high": edit("target.port", 65536),
    "port-string": edit("target.port", "443"),
    "sni-missing": edit("target.sni", DELETE),
    "n-2": edit("probe.repetitions", 2),
    "n-21": edit("probe.repetitions", 21),
    "n-string": edit("probe.repetitions", "5"),
    "n-bool": edit("probe.repetitions", True),
    "timeout-0": edit("probe.timeout_seconds", 0),
    "timeout-61": edit("probe.timeout_seconds", 61),
}


@pytest.mark.parametrize("name", VALID)
def test_schema_and_model_both_accept(name: str) -> None:
    assert schema_ok("claim", VALID[name])
    assert model_ok(VALID[name])


@pytest.mark.parametrize("name", INVALID)
def test_schema_and_model_both_reject(name: str) -> None:
    assert not schema_ok("claim", INVALID[name])
    assert not model_ok(INVALID[name])


@pytest.mark.parametrize("path", ["target.host", "target.sni", "claim_id", "created_at"])
def test_model_rejects_trailing_newline(path: str) -> None:
    value = {"target.host": "a", "target.sni": "a", "claim_id": "a"}.get(
        path, "2026-01-01T00:00:00Z"
    )
    assert not model_ok(edit(path, value + "\n"))


def test_defaults() -> None:
    claim = parse_claim(json.dumps(edit("probe", {})).encode())
    assert (claim.probe.repetitions, claim.probe.timeout_seconds) == (5, 10)


def test_example_claim_is_valid() -> None:
    assert model_ok(json.loads((ROOT / "examples" / "claim.json").read_text()))


def test_keygen(keys: Keys, capsys: pytest.CaptureFixture[str]) -> None:
    mode = stat.S_IMODE((keys.directory / "private.json").stat().st_mode)
    assert mode == 0o600
    for name, value in (("private.json", keys.private), ("public.json", keys.public)):
        assert set(value) == {"ed25519", "ml-dsa-65"}
        assert (keys.directory / name).read_bytes() == canon(value) + b"\n"
    before = (keys.directory / "private.json").read_bytes()
    assert cli("keygen", "--out", keys.directory) == 1
    assert "OUTPUT_EXISTS" in capsys.readouterr().err
    assert (keys.directory / "private.json").read_bytes() == before


def test_freeze_record(keys: Keys, tmp_path: Path) -> None:
    claim = edit("probe", {})
    frozen = freeze(tmp_path, keys, claim)
    record = read_record(frozen)
    assert frozen.read_bytes() == canon(record) + b"\n"
    assert schema_ok("freeze", record)
    assert record["claim"] == {**claim, "probe": {"repetitions": 5, "timeout_seconds": 10}}
    assert record["claim_sha256"] == sha256(canon(record["claim"]))
    assert record["suite"] == SUITE
    assert record["signer"] == fingerprint(keys.public)
    check_signatures(record, "freeze", keys.public)


def test_claim_hash_matches_the_jq_recipe(keys: Keys, tmp_path: Path) -> None:
    frozen = freeze(tmp_path, keys, base())
    done = subprocess.run(
        ["/usr/bin/jq", "-cSj", ".claim", str(frozen)], check=True, capture_output=True
    )
    assert sha256(done.stdout) == read_record(frozen)["claim_sha256"]


def test_freeze_uses_no_network(
    keys: Keys, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("network or process use")

    for name in ("socket", "create_connection", "getaddrinfo"):
        monkeypatch.setattr(socket, name, forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    freeze(tmp_path, keys, edit("target.host", "does-not-resolve.invalid"))


def test_freeze_does_not_overwrite(
    keys: Keys, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    frozen = freeze(tmp_path, keys, base())
    before = frozen.read_bytes()
    code = cli("freeze", tmp_path / "claim.json", "--keys", keys.directory, "--out", frozen)
    assert code == 1
    assert "OUTPUT_EXISTS" in capsys.readouterr().err
    assert frozen.read_bytes() == before


@pytest.mark.parametrize(
    "text,code",
    [
        ('{"schema":"a","schema":"b"}', "DUPLICATE_JSON_KEY"),
        ('{"probe":{"repetitions":5.0}}', "CANONICAL_NUMBER"),
        ("{", "MALFORMED_JSON"),
        (json.dumps(INVALID["only-p4"]), "SCHEMA_INVALID"),
    ],
)
def test_freeze_refuses_bad_input(
    text: str, code: str, keys: Keys, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source, out = tmp_path / "c.json", tmp_path / "f.json"
    source.write_text(text)
    assert cli("freeze", source, "--keys", keys.directory, "--out", out) == 1
    assert re.search(rf"pq-assure: error: {code}\b", capsys.readouterr().err)
    assert not out.exists()


def test_freeze_refuses_a_claim_from_the_future(
    keys: Keys, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source, out = tmp_path / "c.json", tmp_path / "f.json"
    source.write_text(json.dumps(edit("created_at", "2999-01-01T00:00:00Z")))
    assert cli("freeze", source, "--keys", keys.directory, "--out", out) == 1
    assert "TIME_ORDER" in capsys.readouterr().err
    assert not out.exists()
