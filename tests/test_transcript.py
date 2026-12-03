"""SPEC.md sections 7 and 8: reading one handshake from its message dump."""

import re
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest
from oracle import CLASSICAL, CLIENT_ENV, OFFERS, OPENSSL
from servers import (
    CLASSICAL_ONLY,
    HYBRID,
    MTLS12,
    MTLS13,
    PQ_ONLY,
    SECP384_ONLY,
    TLS10_ONLY,
    TLS12,
    closes,
    free_port,
    plain_text,
    record,
    s_server,
    silent,
    tcp_server,
)

from pq_assure.probe import reduce_output
from pq_assure.transcript import Outcome, classify

pytestmark = pytest.mark.functional

Certs = dict[str, tuple[Path, Path]]


def live(
    args: list[str], certs: Certs, kind: str, tmp: Path, extra: list[str] | None = None
) -> bytes:
    with s_server(args, certs["ec"]) as port:
        return record(kind, port, tmp, extra)


def read(data: bytes, kind: str, sni: str = "localhost") -> Outcome:
    return classify(data, kind, sni)


@pytest.mark.parametrize(
    "server,kind,expected",
    [
        (HYBRID, "h1", Outcome("COMPLETED", tls_version="0304", group="11ec")),
        (HYBRID, "h2", Outcome("COMPLETED", tls_version="0304", group="001d")),
        (HYBRID, "h3", Outcome("COMPLETED", tls_version="0303")),
        (PQ_ONLY, "h2", Outcome("REFUSED", alert=40)),
        (PQ_ONLY, "h3", Outcome("REFUSED", alert=70)),
        (CLASSICAL_ONLY, "h1", Outcome("COMPLETED", tls_version="0304", group="001d")),
        (TLS12, "h1", Outcome("COMPLETED", tls_version="0303")),
        (TLS10_ONLY, "h2", Outcome("COMPLETED", tls_version="0301")),
        (TLS10_ONLY, "h3", Outcome("COMPLETED", tls_version="0301")),
        # HelloRetryRequest first, then a completed handshake
        (SECP384_ONLY, "h1", Outcome("COMPLETED", tls_version="0304", group="0018")),
        # alert after completion does not undo it
        (MTLS13, "h1", Outcome("COMPLETED", tls_version="0304", group="11ec")),
        # alert 40 after a ServerHello is not a refusal
        (MTLS12, "h2", Outcome("INCONCLUSIVE", reason="INCOMPLETE_AFTER_SERVER_HELLO")),
    ],
)
def test_real_handshakes(
    server: list[str], kind: str, expected: Outcome, certs: Certs, tmp_path: Path
) -> None:
    assert read(live(server, certs, kind, tmp_path), kind) == expected


def test_fatal_unrecognised_name_is_a_refusal_with_its_own_number(
    certs: Certs, tmp_path: Path
) -> None:
    cert, key = certs["ec"]
    args = ["-servername", "other.example", "-servername_fatal", "-cert2", str(cert)]
    data = live([*args, "-key2", str(key)], certs, "h2", tmp_path)
    assert read(data, "h2") == Outcome("REFUSED", alert=112)


def test_nothing_listening(tmp_path: Path) -> None:
    data = record("h2", free_port(), tmp_path)
    assert read(data, "h2") == Outcome("INCONCLUSIVE", reason="NO_CLIENT_HELLO")


@pytest.mark.parametrize(
    "behaviour,reason",
    [(silent, "NO_RESPONSE"), (closes, "NO_RESPONSE"), (plain_text, "NOT_AN_ALERT")],
)
def test_broken_peers(behaviour: object, reason: str, tmp_path: Path) -> None:
    with tcp_server(behaviour) as port:  # type: ignore[arg-type]
        data = record("h2", port, tmp_path)
    assert read(data, "h2") == Outcome("INCONCLUSIVE", reason=reason)


def replaced(kind: str, flag: str, value: str) -> list[str]:
    offer = list(OFFERS[kind])
    offer[offer.index(flag) + 1] = value
    return offer


WEAKENED = {
    # D3: only two classical groups
    "narrow-groups": ("h2", replaced("h2", "-groups", "x25519:secp256r1")),
    # D4: TLS 1.3 only
    "tls13-only": ("h2", replaced("h2", "-min_protocol", "TLSv1.3")),
    # no RSA key transport suites
    "no-rsa-kx": ("h2", replaced("h2", "-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384:@SECLEVEL=0")),
    "no-pq": ("h1", replaced("h1", "-groups", CLASSICAL)),
    "one-key-share": ("h1", replaced("h1", "-groups", "*X25519MLKEM768:" + CLASSICAL)),
}


@pytest.mark.parametrize("name", WEAKENED)
def test_weakened_offer_is_a_mismatch(name: str, certs: Certs, tmp_path: Path) -> None:
    kind, offer = WEAKENED[name]
    data = live(HYBRID, certs, kind, tmp_path, offer)
    assert read(data, kind) == Outcome("INCONCLUSIVE", reason="OFFER_MISMATCH")


def test_dump_cannot_pass_as_another_kind_or_name(certs: Certs, tmp_path: Path) -> None:
    data = live(HYBRID, certs, "h2", tmp_path)
    mismatch = Outcome("INCONCLUSIVE", reason="OFFER_MISMATCH")
    assert read(data, "h1") == mismatch
    assert read(data, "h3") == mismatch
    assert read(data, "h2", "other.example") == mismatch


# ---- edited dumps: blocks are (header line, hex lines) ----


def blocks(data: bytes) -> list[list[str]]:
    result: list[list[str]] = []
    for line in data.decode().splitlines():
        if line.startswith((">>>", "<<<")):
            result.append([line])
        else:
            result[-1].append(line)
    return result


def join(items: list[list[str]]) -> bytes:
    return "".join(line + "\n" for block in items for line in block).encode()


def find(items: list[list[str]], direction: str, what: str) -> int:
    return next(
        i
        for i, block in enumerate(items)
        if block[0].startswith(direction) and block[0].endswith(what)
    )


def alert(direction: str, level: int, number: int) -> list[str]:
    return [f"{direction} TLS 1.3, Alert [length 0002], x", f"    {level:02x} {number:02x}"]


@pytest.fixture(scope="module")
def good(certs: Certs, tmp_path_factory: pytest.TempPathFactory) -> Iterator[list[list[str]]]:
    data = live(HYBRID, certs, "h1", tmp_path_factory.mktemp("good"))
    yield blocks(data)


def outcome_of(items: list[list[str]]) -> Outcome:
    return read(join(items), "h1")


INCOMPLETE = Outcome("INCONCLUSIVE", reason="INCOMPLETE_AFTER_SERVER_HELLO")
MALFORMED = Outcome("INCONCLUSIVE", reason="MALFORMED")


def test_unedited_round_trip(good: list[list[str]]) -> None:
    assert outcome_of(good).status == "COMPLETED"


@pytest.mark.parametrize("direction", ["<<<", ">>>"])
def test_both_finished_messages_required(good: list[list[str]], direction: str) -> None:
    items = list(good)
    del items[find(items, direction, "Finished")]
    assert outcome_of(items) == INCOMPLETE


def test_fatal_alert_before_completion(good: list[list[str]]) -> None:
    at = find(good, "<<<", "Finished")
    assert outcome_of(good[:at] + [alert("<<<", 2, 40)] + good[at:]) == INCOMPLETE


def test_client_abort_after_server_hello_is_not_a_refusal(good: list[list[str]]) -> None:
    upto = find(good, "<<<", "ServerHello") + 1
    assert outcome_of(good[:upto] + [alert(">>>", 2, 70)]) == INCOMPLETE


def test_client_alert_with_nothing_received(good: list[list[str]]) -> None:
    upto = find(good, ">>>", "ClientHello") + 1
    result = outcome_of(good[:upto] + [alert(">>>", 2, 50)])
    assert result == Outcome("INCONCLUSIVE", reason="NO_RESPONSE")


@pytest.mark.parametrize("level,expected", [(2, "REFUSED"), (1, "INCONCLUSIVE")])
def test_only_a_fatal_alert_refuses(good: list[list[str]], level: int, expected: str) -> None:
    upto = find(good, ">>>", "ClientHello") + 1
    result = outcome_of(good[:upto] + [alert("<<<", level, 40)])
    assert result.status == expected
    if level == 1:
        assert result.reason == "NOT_AN_ALERT"


def test_selected_group_must_have_been_offered(good: list[list[str]]) -> None:
    at = find(good, "<<<", "ServerHello")
    hex_text = " ".join(line.strip() for line in good[at][1:])
    # key_share extension: type 0033, length, group 11ec
    edited, count = re.subn(r"(00 33 .. .. )11 ec", r"\g<1>63 99", hex_text)
    assert count == 1
    items = list(good)
    items[at] = [good[at][0], "    " + edited]
    assert outcome_of(items) == MALFORMED


@pytest.mark.parametrize("junk", ["Negotiated TLS1.3 group: X25519MLKEM768", "    zz 00", "    0"])
def test_unexpected_text_is_malformed(good: list[list[str]], junk: str) -> None:
    assert outcome_of(good + [[junk]]) == MALFORMED


@pytest.mark.parametrize("data", [b"\xff\xfe", b"    00 01\n"])
def test_unreadable_files_are_malformed(data: bytes) -> None:
    assert read(data, "h1") == MALFORMED


def test_truncated_client_hello_is_malformed(good: list[list[str]]) -> None:
    at = find(good, ">>>", "ClientHello")
    assert outcome_of(good[:at] + [good[at][:3]]) == MALFORMED


def test_empty_file() -> None:
    assert read(b"", "h1") == Outcome("INCONCLUSIVE", reason="NO_CLIENT_HELLO")


# ---- limitation 12: compare the parser with OpenSSL's own summary ----

NAMES = {"X25519MLKEM768": "11ec", "MLKEM768": "0201", "X25519": "001d", "secp384r1": "0018"}


@pytest.mark.parametrize("server", [HYBRID, PQ_ONLY, CLASSICAL_ONLY, TLS12])
@pytest.mark.parametrize("kind", ["h1", "h2", "h3"])
def test_agrees_with_openssl_summary(
    server: list[str], kind: str, certs: Certs, tmp_path: Path
) -> None:
    msg = tmp_path / "x.msg"
    with s_server(server, certs["ec"]) as port:
        done = subprocess.run(
            [OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "localhost"]
            + ["-msg", "-msgfile", str(msg), *OFFERS[kind]],
            env=CLIENT_ENV,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
        )
    result = read(msg.read_bytes(), kind)
    kept = reduce_output(done.stdout).decode()
    summary = re.search(r"^New, (TLSv[0-9.]+|\(NONE\)),", kept, re.M)
    assert summary is not None
    versions = {"TLSv1.3": "0304", "TLSv1.2": "0303", "TLSv1": "0301", "(NONE)": None}
    assert result.tls_version == versions[summary[1]]
    assert (result.status == "COMPLETED") == (summary[1] != "(NONE)")
    if result.tls_version == "0304":
        named = re.search(r"Negotiated TLS1\.3 group: (\S+)", kept)
        temp = re.search(r"Peer Temp Key: (X25519)", kept)
        name = named[1] if named else (temp[1] if temp else None)
        assert name is not None, kept
        assert result.group == NAMES[name]


def test_alert_followed_by_a_handshake_message_is_not_a_refusal(good: list[list[str]]) -> None:
    after_hello = find(good, ">>>", "ClientHello") + 1
    items = good[:after_hello] + [alert("<<<", 2, 40)] + good[after_hello:]
    assert outcome_of(items) == INCOMPLETE


@pytest.mark.parametrize("what", ["RecordHeader", "ChangeCipherSpec"])
def test_every_block_must_have_its_stated_length(good: list[list[str]], what: str) -> None:
    """A dump cut short inside any block is not readable evidence."""
    at = next(i for i, block in enumerate(good) if what in block[0])
    items = list(good)
    items[at] = [good[at][0], good[at][1] + " 00"]
    assert outcome_of(items) == MALFORMED
