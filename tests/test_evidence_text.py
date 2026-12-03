"""SPEC.md Amendment 3: no session secret is stored, and old receipts still verify."""

import subprocess
from pathlib import Path

import pytest
from conftest import Keys, claim_dict, cli, probe, verify
from oracle import CLIENT_ENV, OFFERS, OPENSSL, P1, P3, ROOT
from servers import HYBRID, TLS12, s_server

from pq_assure.probe import reduce_output

Certs = dict[str, tuple[Path, Path]]
SECRET_LABELS = [b"Master-Key", b"Resumption PSK", b"TLS session ticket", b"SECRET"]


@pytest.mark.functional
def test_the_raw_output_really_does_hold_a_secret(certs: Certs) -> None:
    """Control for the next test: without it, finding no secret would show nothing."""
    with s_server(TLS12, certs["ec"]) as port:
        done = subprocess.run(
            [OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "localhost"]
            + OFFERS["h3"],
            env=CLIENT_ENV,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
        )
    assert b"Master-Key: " in done.stdout


@pytest.mark.functional
@pytest.mark.parametrize(
    "server,line",
    [
        (TLS12, b"New, TLSv1.2, Cipher is "),
        (HYBRID, b"Negotiated TLS1.3 group: X25519MLKEM768"),
    ],
)
def test_no_evidence_file_holds_a_session_secret(
    server: list[str], line: bytes, certs: Certs, keys: Keys, tmp_path: Path
) -> None:
    with s_server(server, certs["ec"]) as port:
        run = probe(tmp_path, keys, claim_dict(port, [P1, P3]))
    for path in run.evidence.iterdir():
        data = path.read_bytes()
        assert [label for label in SECRET_LABELS if label in data] == [], path.name
    assert line in (run.evidence / "h1-r01.out").read_bytes()
    assert verify(run, keys) == 0


KEPT = [
    b"CONNECTED(00000004)",
    b"New, TLSv1.2, Cipher is ECDHE-ECDSA-CHACHA20-POLY1305",
    b"New, (NONE), Cipher is (NONE)",
    b"Protocol: TLSv1.3",
    b"Negotiated TLS1.3 group: X25519MLKEM768",
    b"Peer Temp Key: ECDH, prime256v1, 256 bits",
    b"Peer signature type: ecdsa_secp256r1_sha256",
    b"SSL handshake has read 2967 bytes and written 420 bytes",
    b"Verify return code: 18 (self-signed certificate)",
]
DROPPED = [
    b"    Master-Key: 0123456789ABCDEF",
    b"Master-Key: 0123456789ABCDEF",
    b"    Resumption PSK: 0123456789ABCDEF",
    b"    TLS session ticket:",
    b"    0000 - 01 23 45 67 89 ab cd ef",
    b"    Protocol  : TLSv1.2",
    b"SERVER_HANDSHAKE_TRAFFIC_SECRET aa bb",
    b"Some label added by a later version: 0123456789ABCDEF",
    b"Protocol: TLSv1.3 Master-Key: 0123",
    b" Negotiated TLS1.3 group: X25519",
    b"subject=CN=www.example.test",
]


@pytest.mark.functional
def test_only_whole_lines_of_the_listed_forms_are_kept() -> None:
    mixed = [item for pair in zip(DROPPED, KEPT + KEPT[:2], strict=True) for item in pair]
    assert reduce_output(b"\n".join(mixed) + b"\n") == b"".join(
        line + b"\n" for line in KEPT + KEPT[:2]
    )
    assert reduce_output(b"") == b""
    assert reduce_output(b"\xff\xfe\x00 binary") == b""


@pytest.mark.functional
@pytest.mark.parametrize(
    "target,claim",
    [
        ("cloudflare", "a00e72dd98121245fc7089ea81f71e87ad69596a6a2c127d009a86e71f089bd0"),
        ("google", "c3a5ddd77f6e68844e9f60de8f42030b67660a03f690c3ff5455e009a5767ce3"),
        ("github", "1bc6efcef2129dbcbe31e21e3943e35234fcce35a5642d2dbe887ead6747ad12"),
    ],
)
def test_published_v01_receipts_still_verify(
    target: str, claim: str, capsys: pytest.CaptureFixture[str]
) -> None:
    run = ROOT / "demo" / "evidence" / target
    code = cli(
        "verify", run / "receipt.json", "--evidence", run / "evidence",
        "--public-key", ROOT / "demo" / "public.json", "--expect-claim-sha256", claim,
    )  # fmt: skip
    assert code == 0
    assert "overall: REJECT" in capsys.readouterr().out
