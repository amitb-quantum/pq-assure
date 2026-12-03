"""SPEC.md sections 7 and 8: read one handshake from an OpenSSL `-msgfile` dump.

The dump holds only protocol messages as hexadecimal. Anything else in the file makes it
MALFORMED. Nothing here reads OpenSSL's printed summary.
"""

import re
import struct
from dataclasses import dataclass

COMPLETED = "COMPLETED"
REFUSED = "REFUSED"
INCONCLUSIVE = "INCONCLUSIVE"

TLS13 = "0304"
PQ_SET = frozenset({"11ec", "11eb", "11ed", "0201", "0202", "0200"})

_CLASSICAL = (
    "001d 0017 0018 0019 001e 001f 0020 0021 001a 001b 001c 0100 0101 0102 0103 0104".split()
)
_RSA_KEY_TRANSPORT = frozenset({"009c", "009d", "002f", "0035"})

# kind -> (supported_groups, supported_versions, key shares, required cipher suites)
OFFER_ON_WIRE: dict[str, tuple[list[str], list[str] | None, list[str] | None, frozenset[str]]] = {
    "h1": (
        "11ec 11eb 11ed 0201 0202 0200".split() + _CLASSICAL,
        ["0304", "0303"],
        ["11ec", "001d"],
        frozenset(),
    ),
    "h2": (_CLASSICAL, ["0304", "0303", "0302", "0301"], ["001d"], _RSA_KEY_TRANSPORT),
    "h3": (
        "001d 0017 0018 0019 001e 001a 001b 001c".split(),
        None,
        None,
        _RSA_KEY_TRANSPORT,
    ),
}

# The random value that marks a ServerHello as a HelloRetryRequest (RFC 8446).
_RETRY_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

_HEADER = re.compile(r"(>>>|<<<) (.*)")
_HEX = re.compile(r"    [0-9a-f]{2}(?: [0-9a-f]{2})* *")
_LENGTH = re.compile(r"\[length ([0-9a-f]{4,})\]")

_CLIENT_HELLO, _SERVER_HELLO, _CERTIFICATE, _FINISHED = 1, 2, 11, 20


@dataclass(frozen=True)
class Outcome:
    status: str
    tls_version: str | None = None
    group: str | None = None
    alert: int | None = None
    reason: str | None = None


@dataclass(frozen=True)
class Inspection:
    outcome: Outcome
    client_random: bytes | None = None
    server_randoms: tuple[bytes, ...] = ()
    certificates: tuple[bytes, ...] = ()


class _Malformed(Exception):
    pass


@dataclass
class _Message:
    sent: bool
    kind: str  # "handshake", "alert" or "other"
    data: bytes

    @property
    def handshake_type(self) -> int | None:
        return self.data[0] if self.kind == "handshake" else None


@dataclass
class _Hello:
    legacy_version: str
    random: bytes
    ciphers: list[str]
    extensions: dict[int, bytes]


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 0

    def take(self, count: int) -> bytes:
        if self.at + count > len(self.data):
            raise _Malformed
        value = self.data[self.at : self.at + count]
        self.at += count
        return value

    def number(self, count: int) -> int:
        return int.from_bytes(self.take(count), "big")

    def vector(self, length_bytes: int) -> bytes:
        return self.take(self.number(length_bytes))

    def done(self) -> bool:
        return self.at == len(self.data)


def _words(data: bytes) -> list[str]:
    if len(data) % 2:
        raise _Malformed
    return [f"{word:04x}" for (word,) in struct.iter_unpack(">H", data)]


def _messages(data: bytes) -> list[_Message]:
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise _Malformed from exc
    blocks: list[tuple[str, str, bytearray]] = []
    for line in text.split("\n"):
        if header := _HEADER.fullmatch(line):
            blocks.append((header[1], header[2], bytearray()))
        elif blocks and _HEX.fullmatch(line):
            blocks[-1][2].extend(bytes.fromhex(line))
        elif line:
            raise _Malformed
    messages = []
    for direction, label, body in blocks:
        length = _LENGTH.search(label)
        if length is None or int(length[1], 16) != len(body):
            raise _Malformed
        if "RecordHeader" in label or "InnerContent" in label:
            continue
        if ", Handshake [length" in label:
            if len(body) < 4 or int.from_bytes(body[1:4], "big") != len(body) - 4:
                raise _Malformed
            kind = "handshake"
        elif ", Alert [length" in label:
            if len(body) != 2:
                raise _Malformed
            kind = "alert"
        else:
            kind = "other"
        messages.append(_Message(direction == ">>>", kind, bytes(body)))
    return messages


def _hello(message: _Message) -> _Hello:
    reader = _Reader(message.data[4:])
    legacy = reader.take(2).hex()
    random = reader.take(32)
    reader.vector(1)  # session id
    if message.handshake_type == _CLIENT_HELLO:
        ciphers = _words(reader.vector(2))
        reader.vector(1)  # compression methods
    else:
        ciphers = [reader.take(2).hex()]
        reader.take(1)
    extensions: dict[int, bytes] = {}
    if not reader.done():
        block = _Reader(reader.vector(2))
        while not block.done():
            number = block.number(2)
            if number in extensions:
                raise _Malformed
            extensions[number] = block.vector(2)
    if not reader.done():
        raise _Malformed
    return _Hello(legacy, random, ciphers, extensions)


def _server_name(hello: _Hello) -> str | None:
    if 0 not in hello.extensions:
        return None
    entries = _Reader(_Reader(hello.extensions[0]).vector(2))
    if entries.number(1) != 0:
        return None
    return entries.vector(2).decode("ascii", errors="replace")


def _offer(hello: _Hello) -> tuple[list[str], list[str] | None, list[str] | None]:
    extensions = hello.extensions
    groups = _words(_Reader(extensions[10]).vector(2)) if 10 in extensions else []
    versions = _words(_Reader(extensions[43]).vector(1)) if 43 in extensions else None
    shares = None
    if 51 in extensions:
        entries = _Reader(_Reader(extensions[51]).vector(2))
        shares = []
        while not entries.done():
            shares.append(entries.take(2).hex())
            entries.vector(2)
    return groups, versions, shares


def _offer_matches(hello: _Hello, kind: str, sni: str) -> bool:
    groups, versions, shares, suites = OFFER_ON_WIRE[kind]
    return (
        hello.legacy_version == "0303"
        and _server_name(hello) == sni
        and _offer(hello) == (groups, versions, shares)
        and suites <= set(hello.ciphers)
    )


def _selected(hello: _Hello) -> tuple[str, str | None]:
    """The version and, for TLS 1.3, the key share group a ServerHello selected."""
    version = hello.extensions[43].hex() if 43 in hello.extensions else hello.legacy_version
    group = None
    if version == TLS13 and 51 in hello.extensions:
        group = _Reader(hello.extensions[51]).take(2).hex()
    return version, group


def _certificates(message: _Message, version: str) -> tuple[bytes, ...]:
    reader = _Reader(message.data[4:])
    if version == TLS13:
        reader.vector(1)  # request context
    entries = _Reader(reader.vector(3))
    found = []
    while not entries.done():
        found.append(entries.vector(3))
        if version == TLS13:
            entries.vector(2)  # per-certificate extensions
    return tuple(found)


def _inconclusive(reason: str) -> Outcome:
    return Outcome(INCONCLUSIVE, reason=reason)


def _classify(messages: list[_Message], kind: str, sni: str) -> Inspection:
    first = messages[0] if messages else None
    if first is None or not first.sent or first.handshake_type != _CLIENT_HELLO:
        return Inspection(_inconclusive("NO_CLIENT_HELLO"))
    client = _hello(first)

    server_hello: _Hello | None = None
    server_randoms: list[bytes] = []
    for message in messages:
        if not message.sent and message.handshake_type == _SERVER_HELLO:
            hello = _hello(message)
            if hello.random != _RETRY_RANDOM:
                server_hello = hello
                server_randoms.append(hello.random)

    def result(outcome: Outcome, certificates: tuple[bytes, ...] = ()) -> Inspection:
        return Inspection(outcome, client.random, tuple(server_randoms), certificates)

    if not _offer_matches(client, kind, sni):
        return result(_inconclusive("OFFER_MISMATCH"))
    received = [m for m in messages if not m.sent]
    if not received:
        return result(_inconclusive("NO_RESPONSE"))
    server_spoke = any(m.kind == "handshake" for m in received)
    if received[0].kind == "alert" and received[0].data[0] == 2 and not server_spoke:
        return result(Outcome(REFUSED, alert=received[0].data[1]))

    server_finished = client_finished = False
    certificate: _Message | None = None
    for message in messages:
        if message.kind == "alert" and message.data[0] == 2:
            if not (server_finished and client_finished):
                break
        elif message.handshake_type == _FINISHED:
            if message.sent:
                client_finished = True
            else:
                server_finished = True
        elif message.handshake_type == _CERTIFICATE and not message.sent:
            certificate = message

    if server_hello is not None and server_finished and client_finished:
        version, group = _selected(server_hello)
        if version == TLS13 and group not in _offer(client)[0]:
            return result(_inconclusive("MALFORMED"))
        chain = _certificates(certificate, version) if certificate else ()
        return result(Outcome(COMPLETED, tls_version=version, group=group), chain)
    if server_spoke:
        return result(_inconclusive("INCOMPLETE_AFTER_SERVER_HELLO"))
    return result(_inconclusive("NOT_AN_ALERT"))


def inspect(data: bytes, kind: str, sni: str) -> Inspection:
    try:
        return _classify(_messages(data), kind, sni)
    except _Malformed:
        return Inspection(_inconclusive("MALFORMED"))


def classify(data: bytes, kind: str, sni: str) -> Outcome:
    return inspect(data, kind, sni).outcome
