"""SPEC.md section 16: end-to-end verdicts against local servers."""

import socket
from pathlib import Path
from typing import Any

import pytest
from conftest import Keys, Run, claim_dict, cli, freeze, probe, verify
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from oracle import P1, P2, P3, P4, canon, sha256
from servers import (
    CLASSICAL_ONLY,
    HYBRID,
    MTLS12,
    PQ_ONLY,
    RSA_KX_ONLY,
    SECP384_PLUS_HYBRID,
    TLS10_ONLY,
    TLS12,
    closes,
    free_port,
    plain_text,
    round_robin,
    s_server,
    silent,
    tcp_server,
)
from test_claim import schema_ok

pytestmark = pytest.mark.functional

Certs = dict[str, tuple[Path, Path]]
EXIT = {"ACCEPT": 0, "REJECT": 10, "FLAG": 11, "ABSTAIN": 12}
A, R, X = "ACCEPT", "REJECT", "ABSTAIN"


def check(run: Run, keys: Keys, expected: dict[str, str], overall: str) -> None:
    verdicts = run.verdicts()
    assert {k: verdicts[k] for k in expected} == expected
    assert run.receipt["overall"] == overall
    assert run.code == EXIT[overall]
    assert schema_ok("receipt", run.receipt)
    assert run.receipt_file.read_bytes() == canon(run.receipt) + b"\n"
    assert verify(run, keys) == 0


@pytest.mark.parametrize(
    "server,cert,expected,overall",
    [
        pytest.param(HYBRID, "ec", {P1: A, P2: R}, R, id="T1-hybrid"),
        pytest.param(PQ_ONLY, "ec", {P1: A, P2: A, P3: A}, A, id="T2-pq-only"),
        pytest.param(CLASSICAL_ONLY, "ec", {P1: R}, R, id="T3-classical"),
        pytest.param(TLS12, "ec", {P3: R}, R, id="T6-tls12"),
        pytest.param(SECP384_PLUS_HYBRID, "ec", {P2: R}, R, id="T7-secp384r1"),
        pytest.param(RSA_KX_ONLY, "rsa", {P1: R, P2: R, P3: R}, R, id="T8-rsa-kx"),
        pytest.param(TLS10_ONLY, "ec", {P2: R, P3: R}, R, id="T9-tls10"),
        pytest.param(MTLS12, "ec", {P1: X, P2: X, P3: X}, X, id="T10-mtls12"),
    ],
)
def test_server_cases(
    server: list[str],
    cert: str,
    expected: dict[str, str],
    overall: str,
    certs: Certs,
    keys: Keys,
    tmp_path: Path,
) -> None:
    with s_server(server, certs[cert]) as port:
        run = probe(tmp_path, keys, claim_dict(port, [P1, P2, P3], repetitions=5))
    check(run, keys, expected, overall)
    assert len(run.receipt["handshakes"]) == 15


def test_T4_flapping_is_flag_with_the_split(certs: Certs, keys: Keys, tmp_path: Path) -> None:
    with s_server(HYBRID, certs["ec"]) as a, s_server(CLASSICAL_ONLY, certs["ec"]) as b:
        with tcp_server(round_robin([a, b])) as port:
            run = probe(tmp_path, keys, claim_dict(port, [P1], repetitions=5))
    check(run, keys, {P1: "FLAG"}, "FLAG")
    (p1,) = run.receipt["predicates"]
    assert (p1["supports"], p1["contradicts"], p1["inconclusive"]) == (3, 2, 0)
    assert p1["repetitions"] == ["supports", "contradicts"] * 2 + ["supports"]


def test_T4_blocks_stop_aliasing_with_two_backends(
    certs: Certs, keys: Keys, tmp_path: Path
) -> None:
    """D7: interleaved order would send every h1 to the hybrid back end."""
    with s_server(HYBRID, certs["ec"]) as a, s_server(CLASSICAL_ONLY, certs["ec"]) as b:
        with tcp_server(round_robin([a, b])) as port:
            run = probe(tmp_path, keys, claim_dict(port, [P1, P2], repetitions=4))
    assert run.verdicts()[P1] == "FLAG"


ALL = [P1, P2, P3, P4]


def abstains(run: Run, keys: Keys, reason: str) -> None:
    check(run, keys, {P1: X, P2: X, P3: X}, X)
    assert {h["outcome"]["reason"] for h in run.receipt["handshakes"]} == {reason}
    assert run.receipt["certificate_observation"] == {"status": "NOT_OBSERVED", "chains": []}


def test_T5_unreachable(keys: Keys, tmp_path: Path) -> None:
    run = probe(tmp_path, keys, claim_dict(free_port(), ALL))
    abstains(run, keys, "NO_CLIENT_HELLO")


@pytest.mark.parametrize(
    "behaviour,reason",
    [
        pytest.param(silent, "NO_RESPONSE", id="T5-silent"),
        pytest.param(closes, "NO_RESPONSE", id="T11-closes"),
        pytest.param(plain_text, "NOT_AN_ALERT", id="T11-text"),
    ],
)
def test_T5_T11_broken_peers(behaviour: Any, reason: str, keys: Keys, tmp_path: Path) -> None:
    with tcp_server(behaviour) as port:
        run = probe(tmp_path, keys, claim_dict(port, ALL, timeout_seconds=1))
    abstains(run, keys, reason)


def always_handshake_failure(connection: socket.socket) -> None:
    connection.recv(100_000)
    connection.sendall(bytes.fromhex("15030300020228"))  # fatal handshake_failure
    connection.close()


def test_refusals_without_a_control_do_not_support(keys: Keys, tmp_path: Path) -> None:
    """D2: a server that refuses everything must not look like it refuses classical."""
    with tcp_server(always_handshake_failure) as port:
        run = probe(tmp_path, keys, claim_dict(port, [P1, P2, P3]))
    assert {h["outcome"]["alert"] for h in run.receipt["handshakes"]} == {40}
    check(run, keys, {P1: X, P2: X, P3: X}, X)


def certificate_facts(path: Path) -> dict[str, str]:
    cert = x509.load_pem_x509_certificate(path.read_bytes())
    der = cert.public_bytes(serialization.Encoding.DER)
    return {"sha256": sha256(der), "signature_oid": cert.signature_algorithm_oid.dotted_string}


@pytest.mark.parametrize("server,name", [(HYBRID, "ec"), (TLS12, "rsa")])
def test_p4_observes_and_never_adjudicates(
    server: list[str], name: str, certs: Certs, keys: Keys, tmp_path: Path
) -> None:
    with s_server(server, certs[name]) as port:
        run = probe(tmp_path, keys, claim_dict(port, [P1, P4]))
    assert [p["id"] for p in run.receipt["predicates"]] == [P1]
    assert run.receipt["certificate_observation"] == {
        "status": "OBSERVED",
        "chains": [{"repetitions": [1, 2, 3], "certificates": [certificate_facts(certs[name][0])]}],
    }
    assert run.receipt["overall"] == run.verdicts()[P1]


def test_p4_lists_different_chains(certs: Certs, keys: Keys, tmp_path: Path) -> None:
    with s_server(HYBRID, certs["ec"]) as a, s_server(HYBRID, certs["rsa"]) as b:
        with tcp_server(round_robin([a, b])) as port:
            run = probe(tmp_path, keys, claim_dict(port, [P1, P4]))
    chains = run.receipt["certificate_observation"]["chains"]
    assert [c["repetitions"] for c in chains] == [[1, 3], [2]]
    assert run.verdicts()[P1] == A


def test_p4_survives_a_server_that_compresses_certificates(
    certs: Certs, keys: Keys, tmp_path: Path
) -> None:
    with s_server([*HYBRID, "-cert_comp"], certs["ec"]) as port:
        run = probe(tmp_path, keys, claim_dict(port, [P1, P4]))
    (chain,) = run.receipt["certificate_observation"]["chains"]
    assert chain["certificates"] == [certificate_facts(certs["ec"][0])]


def test_p4_absent_when_not_claimed(certs: Certs, keys: Keys, tmp_path: Path) -> None:
    with s_server(HYBRID, certs["ec"]) as port:
        run = probe(tmp_path, keys, claim_dict(port, [P1]))
    assert run.receipt["certificate_observation"] is None


def test_printed_output(
    certs: Certs, keys: Keys, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with s_server(HYBRID, certs["ec"]) as port:
        frozen = freeze(tmp_path, keys, claim_dict(port, [P1, P4]))
        capsys.readouterr()
        out = tmp_path / "run"
        code = cli("probe", frozen, "--out", out, "--keys", keys.directory)
    probe_output = capsys.readouterr().out.splitlines()
    run = Run(code, out)
    expected = [
        f"claim_sha256: {run.receipt['claim_sha256']}",
        f"{P1}: ACCEPT",
        f"{P4}: OBSERVED",
        "overall: ACCEPT",
    ]
    assert probe_output == expected
    assert verify(run, keys) == 0
    assert capsys.readouterr().out.splitlines() == expected
