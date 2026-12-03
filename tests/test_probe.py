"""SPEC.md sections 7, 10 and 11: refusals before any network use, and how probing behaves."""

import json
import platform
import socket
import subprocess
import sys
import time
from importlib.metadata import version
from pathlib import Path
from typing import Any

import pytest
from conftest import Keys, Run, claim_dict, cli, freeze, probe, verify
from oracle import (
    CLIENT_ENV,
    OFFERS,
    OPENSSL,
    P1,
    P2,
    P3,
    ROOT,
    canon,
    read_record,
    sha256,
    sign,
    write_record,
)
from servers import CLASSICAL_ONLY, HYBRID, fake_openssl, free_port, s_server

pytestmark = pytest.mark.functional

Certs = dict[str, tuple[Path, Path]]


def calls(openssl: Path) -> list[dict[str, Any]]:
    log = openssl.parent / "log"
    return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


def test_exact_commands_order_and_environment(
    keys: Keys, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPENSSL_MODULES", "/tmp/elsewhere")
    monkeypatch.setenv("PQ_ASSURE_LEAK", "1")
    openssl = fake_openssl(tmp_path / "bin")
    run = probe(tmp_path, keys, claim_dict(8443, [P1, P2, P3]), "--openssl", openssl)
    log = calls(openssl)
    names = [f"{k}-r{r:02d}" for k in ("h1", "h2", "h3") for r in (1, 2, 3)]
    assert len(log) == 9, "one call per handshake: no retries"
    for entry, name in zip(log, names, strict=True):
        argv = entry["argv"]
        assert argv[:7] == [
            "s_client",
            "-connect",
            "127.0.0.1:8443",
            "-servername",
            "localhost",
            "-msg",
            "-msgfile",
        ]
        assert Path(argv[7]) == run.evidence.resolve() / f"{name}.msg"
        assert argv[8:] == OFFERS[name[:2]]
        assert set(entry["env"]) == set(CLIENT_ENV)
        assert entry["env"]["OPENSSL_CONF"] == "/dev/null"
        assert entry["env"]["LC_ALL"] == "C"
        assert entry["stdin"] == ""
    assert [f"{h['kind']}-r{h['rep']:02d}" for h in run.receipt["handshakes"]] == names
    for name in names:
        for suffix in ("msg", "out", "err"):
            assert (run.evidence / f"{name}.{suffix}").is_file()


@pytest.mark.parametrize(
    "predicates,kinds",
    [([P1], ["h1"]), ([P2], ["h1", "h2"]), ([P3], ["h1", "h3"])],
)
def test_only_needed_handshakes_and_always_the_control(
    predicates: list[str], kinds: list[str], keys: Keys, tmp_path: Path
) -> None:
    openssl = fake_openssl(tmp_path / "bin")
    run = probe(tmp_path, keys, claim_dict(8443, predicates), "--openssl", openssl)
    assert [h["kind"] for h in run.receipt["handshakes"]] == [k for k in kinds for _ in range(3)]


def test_client_that_cannot_send_the_offer_abstains(keys: Keys, tmp_path: Path) -> None:
    openssl = fake_openssl(tmp_path / "bin")
    run = probe(tmp_path, keys, claim_dict(8443, [P1, P2, P3]), "--openssl", openssl)
    assert run.code == 12
    assert set(run.verdicts().values()) == {"ABSTAIN"}
    assert {h["outcome"]["reason"] for h in run.receipt["handshakes"]} == {"NO_CLIENT_HELLO"}
    tools = run.receipt["tools"]
    assert tools["openssl_path"] == str(openssl)
    assert tools["openssl_version"] == "OpenSSL 9.9.9 fake"
    assert tools["openssl_sha256"] == sha256(openssl.read_bytes())
    assert verify(run, keys) == 0


def test_timeout_applies_to_each_handshake(keys: Keys, tmp_path: Path) -> None:
    openssl = fake_openssl(tmp_path / "bin", "hang")
    started = time.monotonic()
    claim = claim_dict(8443, [P1], timeout_seconds=1)
    run = probe(tmp_path, keys, claim, "--openssl", openssl)
    assert 3 <= time.monotonic() - started < 15
    assert run.code == 12
    assert len(calls(openssl)) == 3


def test_interrupted_run_leaves_no_receipt(keys: Keys, tmp_path: Path) -> None:
    openssl = fake_openssl(tmp_path / "bin", "kill-parent-on-third")
    frozen = freeze(tmp_path, keys, claim_dict(8443, [P1]))
    done = subprocess.run(
        [str(Path(sys.executable).parent / "pq-assure"), "probe", str(frozen)]
        + ["--out", str(tmp_path / "run"), "--keys", str(keys.directory)]
        + ["--openssl", str(openssl)],
        capture_output=True,
        timeout=60,
    )
    assert done.returncode == -9
    assert not (tmp_path / "run" / "receipt.json").exists()


def test_oversized_output_is_cut_before_hashing(keys: Keys, tmp_path: Path) -> None:
    openssl = fake_openssl(tmp_path / "bin", "huge")
    run = probe(tmp_path, keys, claim_dict(8443, [P1]), "--openssl", openssl)
    entry = run.receipt["handshakes"][0]["files"][2]
    assert entry["name"] == "h1-r01.err"
    assert entry["bytes"] == (run.evidence / "h1-r01.err").stat().st_size == 1_048_576
    assert (run.evidence / "h1-r01.out").read_bytes() == b""
    assert verify(run, keys) == 0


@pytest.mark.tamper
def test_private_key_must_match_before_any_probe(
    keys: Keys, other_keys: Keys, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    frozen = freeze(tmp_path, keys, claim_dict(8443, [P1]))
    mixed = tmp_path / "mixed"
    mixed.mkdir()
    (mixed / "public.json").write_bytes(keys.public_file.read_bytes())
    (mixed / "private.json").write_bytes((other_keys.directory / "private.json").read_bytes())
    openssl = fake_openssl(tmp_path / "bin")
    code = cli(
        "probe", frozen, "--out", tmp_path / "run", "--keys", mixed, "--openssl", openssl
    )  # fmt: skip
    assert code == 1
    assert "SIGNATURE_INVALID" in capsys.readouterr().err
    assert calls(openssl) == []
    assert not (tmp_path / "run").exists()


def test_probe_itself_resolves_and_connects_to_nothing(
    keys: Keys, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("network use outside the openssl client")

    for name in ("socket", "create_connection", "getaddrinfo"):
        monkeypatch.setattr(socket, name, forbidden)
    claim = claim_dict(8443, [P1])
    claim["target"]["host"] = "does-not-resolve.invalid"
    openssl = fake_openssl(tmp_path / "bin")
    assert probe(tmp_path, keys, claim, "--openssl", openssl).code == 12


def test_real_tool_facts(certs: Certs, keys: Keys, tmp_path: Path) -> None:
    with s_server(HYBRID, certs["ec"]) as port:
        run = probe(tmp_path, keys, claim_dict(port, [P1]))
    tools = run.receipt["tools"]
    lock = ROOT / "src" / "pq_assure" / "requirements.lock"
    assert tools["openssl_path"] == OPENSSL
    assert tools["openssl_version"].startswith("OpenSSL 3.")
    assert tools["openssl_sha256"] == sha256(Path(OPENSSL).read_bytes())
    assert tools["python_version"] == platform.python_version()
    assert tools["cryptography_version"] == "49.0.0"
    assert tools["pq_assure_version"] == version("pq-assure")
    assert tools["lockfile_sha256"] == sha256(lock.read_bytes())
    pins = dict(
        line.split("==") for line in lock.read_text().splitlines() if line and line[0] != "#"
    )
    assert pins["cryptography"] == "49.0.0"
    assert pins["pydantic"] == "2.12.5"
    for package, pinned in pins.items():
        assert version(package) == pinned


# ---- freeze order: every refusal happens before the client is ever run ----


@pytest.mark.tamper
class TestRefusals:
    @pytest.fixture
    def frozen(self, keys: Keys, tmp_path: Path) -> Path:
        return freeze(tmp_path, keys, claim_dict(8443, [P1]))

    def refuse(
        self,
        source: Path,
        code: str,
        keys: Keys,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        out: Path | None = None,
        openssl: str | None = None,
    ) -> None:
        fake = fake_openssl(tmp_path / "bin")
        out = out or tmp_path / "run"
        existed = out.exists()
        capsys.readouterr()
        result = cli(
            "probe",
            source,
            "--out",
            out,
            "--keys",
            keys.directory,
            "--openssl",
            openssl if openssl is not None else fake,
        )
        assert result == 1
        assert f"pq-assure: error: {code}\n" in capsys.readouterr().err
        assert calls(fake) == []
        assert not (out / "receipt.json").exists()
        assert out.exists() == existed

    def edit(self, frozen: Path, change: Any) -> Path:
        record = read_record(frozen)
        change(record)
        write_record(frozen, record)
        return frozen

    def test_bare_claim(
        self, frozen: Path, keys: Keys, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        self.refuse(tmp_path / "claim.json", "FREEZE_REQUIRED", keys, tmp_path, capsys)

    def test_missing_file(
        self, keys: Keys, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        self.refuse(tmp_path / "no.json", "FILE_UNREADABLE", keys, tmp_path, capsys)

    def test_claim_edited_after_freezing(
        self, frozen: Path, keys: Keys, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        self.edit(frozen, lambda r: r["claim"]["target"].update(port=9443))
        self.refuse(frozen, "HASH_MISMATCH", keys, tmp_path, capsys)

    def test_claim_edited_and_rehashed(
        self, frozen: Path, keys: Keys, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        def change(record: dict[str, Any]) -> None:
            record["claim"]["target"]["port"] = 9443
            record["claim_sha256"] = sha256(canon(record["claim"]))

        self.refuse(self.edit(frozen, change), "SIGNATURE_INVALID", keys, tmp_path, capsys)

    def test_frozen_with_another_key(
        self,
        other_keys: Keys,
        keys: Keys,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        theirs = freeze(tmp_path / "theirs", other_keys, claim_dict(8443, [P1]))
        self.refuse(theirs, "SIGNER_MISMATCH", keys, tmp_path, capsys)

    def test_signed_by_another_key_but_labelled_ours(
        self,
        frozen: Path,
        keys: Keys,
        other_keys: Keys,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        self.edit(frozen, lambda r: sign(r, "freeze", other_keys.private))
        self.refuse(frozen, "SIGNATURE_INVALID", keys, tmp_path, capsys)

    def test_ml_dsa_half_removed(
        self, frozen: Path, keys: Keys, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        self.edit(frozen, lambda r: r["signatures"].pop("ml-dsa-65"))
        self.refuse(frozen, "SCHEMA_INVALID", keys, tmp_path, capsys)

    @pytest.mark.parametrize("algorithm", ["ed25519", "ml-dsa-65"])
    def test_one_signature_corrupted(
        self,
        algorithm: str,
        frozen: Path,
        keys: Keys,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        def change(record: dict[str, Any]) -> None:
            value = record["signatures"][algorithm]
            record["signatures"][algorithm] = ("B" if value[0] == "A" else "A") + value[1:]

        self.refuse(self.edit(frozen, change), "SIGNATURE_INVALID", keys, tmp_path, capsys)

    def test_not_canonical(
        self, frozen: Path, keys: Keys, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        frozen.write_text(json.dumps(read_record(frozen), indent=2))
        self.refuse(frozen, "RECEIPT_ENCODING", keys, tmp_path, capsys)

    def test_output_not_empty(
        self, frozen: Path, keys: Keys, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        out = tmp_path / "old"
        out.mkdir()
        (out / "earlier").write_text("x")
        self.refuse(frozen, "OUTPUT_NOT_EMPTY", keys, tmp_path, capsys, out=out)

    @pytest.mark.parametrize("openssl", ["openssl", "/nonexistent/openssl"])
    def test_openssl_must_be_an_existing_absolute_path(
        self,
        openssl: str,
        frozen: Path,
        keys: Keys,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        self.refuse(frozen, "OPENSSL_UNAVAILABLE", keys, tmp_path, capsys, openssl=openssl)

    def test_lockfile_missing(
        self,
        frozen: Path,
        keys: Keys,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr("pq_assure.probe.LOCKFILE", tmp_path / "none.lock")
        self.refuse(frozen, "LOCKFILE_UNAVAILABLE", keys, tmp_path, capsys)

    @pytest.mark.parametrize("content", [b"not json", b"", None])
    def test_bad_secondary_evidence(
        self,
        content: bytes | None,
        frozen: Path,
        keys: Keys,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        fake = fake_openssl(tmp_path / "bin")
        secondary = tmp_path / "s.json"
        if content is not None:
            secondary.write_bytes(content)
        code = "FILE_UNREADABLE" if content is None else "SECONDARY_INVALID"
        capsys.readouterr()
        result = cli(
            "probe", frozen, "--out", tmp_path / "run", "--keys", keys.directory,
            "--openssl", fake, "--secondary", secondary,
        )  # fmt: skip
        assert result == 1
        assert code in capsys.readouterr().err
        assert calls(fake) == []


def test_more_than_eight_secondary_files(
    keys: Keys, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secondary = tmp_path / "s.json"
    secondary.write_text("{}")
    openssl = fake_openssl(tmp_path / "bin")
    frozen = freeze(tmp_path, keys, claim_dict(8443, [P1]))
    extra = ["--secondary", secondary] * 9
    code = cli(
        "probe", frozen, "--out", tmp_path / "run", "--keys", keys.directory,
        "--openssl", openssl, *extra,
    )  # fmt: skip
    assert code == 1
    assert "SECONDARY_INVALID" in capsys.readouterr().err
    assert calls(openssl) == []


GLOWING = b'{"tool": "pqaudit", "verdict": "ACCEPT", "score": 99.5, "group": "X25519MLKEM768"}'


@pytest.mark.parametrize("reachable,verdict", [(True, "REJECT"), (False, "ABSTAIN")])
def test_secondary_evidence_never_changes_a_verdict(
    reachable: bool, verdict: str, certs: Certs, keys: Keys, tmp_path: Path
) -> None:
    secondary = tmp_path / "scan.json"
    secondary.write_bytes(GLOWING)
    claim_args = ("--secondary", secondary)
    if reachable:
        with s_server(CLASSICAL_ONLY, certs["ec"]) as port:
            run: Run = probe(tmp_path, keys, claim_dict(port, [P1]), *claim_args)
    else:
        run = probe(tmp_path, keys, claim_dict(free_port(), [P1]), *claim_args)
    assert run.receipt["overall"] == verdict
    assert run.receipt["secondary_evidence"] == [
        {
            "adapter": "generic-json",
            "name": "secondary-01.json",
            "bytes": len(GLOWING),
            "sha256": sha256(GLOWING),
        }
    ]
    assert (run.evidence / "secondary-01.json").read_bytes() == GLOWING
    assert verify(run, keys) == 0
    (run.evidence / "secondary-01.json").write_bytes(GLOWING + b" ")
    assert verify(run, keys) == 1


def test_adapter_stub() -> None:
    from pq_assure.secondary import GenericJsonAdapter, SecondaryEvidenceAdapter

    adapter: SecondaryEvidenceAdapter = GenericJsonAdapter()
    assert adapter.name == "generic-json"
    adapter.check(GLOWING)
