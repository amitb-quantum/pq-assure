import json
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from oracle import OPENSSL, P1, P4, read_record
from servers import HYBRID, make_cert, s_server

from pq_assure.cli import main
from pq_assure.probe import openssl_problem


def pytest_sessionstart(session: object) -> None:
    """One message instead of a hundred failures: stop, do not skip."""
    problem = openssl_problem(OPENSSL)
    if problem:
        pytest.exit(problem, returncode=3)


def cli(*args: object) -> int:
    try:
        return main([str(a) for a in args])
    except SystemExit as exc:
        return int(exc.code or 0)


@pytest.fixture(scope="session")
def certs(tmp_path_factory: pytest.TempPathFactory) -> dict[str, tuple[Path, Path]]:
    directory = tmp_path_factory.mktemp("certs")
    return {
        "ec": make_cert(directory, "ec", ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]),
        "rsa": make_cert(directory, "rsa", ["-newkey", "rsa:2048"]),
    }


@dataclass
class Keys:
    directory: Path
    private: dict[str, str]
    public: dict[str, str]

    @property
    def public_file(self) -> Path:
        return self.directory / "public.json"


def _keys(directory: Path) -> Keys:
    assert cli("keygen", "--out", directory) == 0
    return Keys(
        directory,
        json.loads((directory / "private.json").read_bytes()),
        json.loads((directory / "public.json").read_bytes()),
    )


@pytest.fixture(scope="session")
def keys(tmp_path_factory: pytest.TempPathFactory) -> Keys:
    return _keys(tmp_path_factory.mktemp("keys") / "k")


@pytest.fixture(scope="session")
def other_keys(tmp_path_factory: pytest.TempPathFactory) -> Keys:
    return _keys(tmp_path_factory.mktemp("other") / "k")


def claim_dict(port: int, predicates: list[str], **changes: Any) -> dict[str, Any]:
    probe = {
        "repetitions": changes.pop("repetitions", 3),
        "timeout_seconds": changes.pop("timeout_seconds", 3),
    }
    claim: dict[str, Any] = {
        "schema": "pq-assure/claim/v1",
        "claim_id": "test-claim",
        "author": "Test Author",
        "created_at": "2026-01-01T00:00:00Z",
        "ruleset": "pq-assure-rules/1",
        "target": {"host": "127.0.0.1", "port": port, "sni": "localhost"},
        "probe": probe,
        "predicates": predicates,
    }
    claim.update(changes)
    return claim


def freeze(directory: Path, keys: Keys, claim: dict[str, Any], name: str = "claim") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    source = directory / f"{name}.json"
    source.write_text(json.dumps(claim, indent=2))
    frozen = directory / f"{name}.frozen.json"
    assert cli("freeze", source, "--keys", keys.directory, "--out", frozen) == 0
    return frozen


@dataclass
class Run:
    code: int
    out: Path

    @property
    def receipt_file(self) -> Path:
        return self.out / "receipt.json"

    @property
    def evidence(self) -> Path:
        return self.out / "evidence"

    @property
    def receipt(self) -> dict[str, Any]:
        return read_record(self.receipt_file)

    def verdicts(self) -> dict[str, str]:
        return {p["id"]: p["verdict"] for p in self.receipt["predicates"]}


def probe(directory: Path, keys: Keys, claim: dict[str, Any], *extra: object) -> Run:
    frozen = freeze(directory, keys, claim)
    out = directory / "run"
    code = cli("probe", frozen, "--out", out, "--keys", keys.directory, *extra)
    return Run(code, out)


def verify(run: Run, keys: Keys, *extra: object) -> int:
    return cli(
        "verify",
        run.receipt_file,
        "--evidence",
        run.evidence,
        "--public-key",
        keys.public_file,
        *extra,
    )


@pytest.fixture(scope="session")
def hybrid_run(
    tmp_path_factory: pytest.TempPathFactory,
    keys: Keys,
    certs: dict[str, tuple[Path, Path]],
) -> Run:
    """One good run (P1 ACCEPT, with certificate observation). Tests copy it before editing."""
    with s_server(HYBRID, certs["ec"]) as port:
        run = probe(
            tmp_path_factory.mktemp("hybrid"), keys, claim_dict(port, [P1, P4], repetitions=4)
        )
    assert run.code == 0
    return run


@pytest.fixture
def copy_run(hybrid_run: Run, tmp_path: Path) -> Run:
    target = tmp_path / "copy"
    shutil.copytree(hybrid_run.out, target, symlinks=True)
    return Run(hybrid_run.code, target)
