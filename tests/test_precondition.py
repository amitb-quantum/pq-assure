"""SPEC.md Amendment 2: an unsuitable client is refused with one clear message."""

from pathlib import Path

import conftest
import pytest
from conftest import Keys, claim_dict, cli, freeze
from oracle import OPENSSL, P1
from servers import LISTED_GROUPS, fake_openssl
from test_probe import calls

OLD = "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)"
NEW = "OpenSSL 3.5.0 8 Apr 2025 (Library: OpenSSL 3.5.0 8 Apr 2025)"
NEEDS = "requires OpenSSL ≥ 3.5 with ML-KEM groups at"


def refused(openssl: Path, keys: Keys, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> str:
    frozen = freeze(tmp_path, keys, claim_dict(8443, [P1]))
    out = tmp_path / "run"
    capsys.readouterr()
    assert cli("probe", frozen, "--out", out, "--keys", keys.directory, "--openssl", openssl) == 1
    assert calls(openssl) == [], "refused before the client is run against anything"
    assert not out.exists()
    return capsys.readouterr().err


@pytest.mark.functional
@pytest.mark.parametrize(
    "version",
    [OLD, "OpenSSL 3.4.9 1 Jan 2025", "OpenSSL 1.1.1w  11 Sep 2023", "LibreSSL 3.9.0"],
)
def test_old_client_is_refused_with_one_message(
    version: str, keys: Keys, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    openssl = fake_openssl(tmp_path / "bin", version=version)
    err = refused(openssl, keys, tmp_path, capsys)
    assert err == f"pq-assure: error: OPENSSL_UNSUPPORTED: {NEEDS} {openssl}; found {version}\n"


@pytest.mark.functional
@pytest.mark.parametrize("missing", ["X25519MLKEM768", "MLKEM512", "SecP384r1MLKEM1024"])
def test_client_lacking_one_ml_kem_group_is_refused(
    missing: str, keys: Keys, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    groups = ":".join(g for g in LISTED_GROUPS.split(":") if g != missing)
    openssl = fake_openssl(tmp_path / "bin", version=NEW, groups=groups)
    err = refused(openssl, keys, tmp_path, capsys)
    assert err == (
        f"pq-assure: error: OPENSSL_UNSUPPORTED: {NEEDS} {openssl}; found {NEW} without {missing}\n"
    )


@pytest.mark.functional
@pytest.mark.parametrize("version", [NEW, "OpenSSL 3.6.0 1 Oct 2025", "OpenSSL 4.0.0 fake"])
def test_new_enough_client_is_accepted(version: str, keys: Keys, tmp_path: Path) -> None:
    openssl = fake_openssl(tmp_path / "bin", version=version)
    frozen = freeze(tmp_path, keys, claim_dict(8443, [P1]))
    code = cli(
        "probe", frozen, "--out", tmp_path / "run", "--keys", keys.directory, "--openssl", openssl
    )
    assert code == 12  # the fake never connects
    assert len(calls(openssl)) == 3


@pytest.mark.functional
def test_session_start_stops_with_the_same_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    openssl = fake_openssl(tmp_path / "bin", version=OLD)
    monkeypatch.setattr(conftest, "OPENSSL", str(openssl))
    with pytest.raises(pytest.exit.Exception) as stop:
        conftest.pytest_sessionstart(None)
    assert str(stop.value.msg) == f"{NEEDS} {openssl}; found {OLD}"
    assert stop.value.returncode != 0


@pytest.mark.functional
def test_session_start_with_no_client_at_all(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = str(tmp_path / "openssl")
    monkeypatch.setattr(conftest, "OPENSSL", missing)
    with pytest.raises(pytest.exit.Exception) as stop:
        conftest.pytest_sessionstart(None)
    assert str(stop.value.msg) == f"{NEEDS} {missing}; found no runnable client"


@pytest.mark.functional
def test_session_start_passes_here() -> None:
    assert OPENSSL == "/usr/bin/openssl"
    conftest.pytest_sessionstart(None)
