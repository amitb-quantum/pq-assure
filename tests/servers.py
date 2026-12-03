"""Local TLS (Transport Layer Security) servers and fakes used as test fixtures."""

import itertools
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from oracle import CLIENT_ENV, OFFERS, OPENSSL

HYBRID = ["-groups", "X25519MLKEM768:X25519:secp256r1"]
PQ_ONLY = ["-tls1_3", "-groups", "MLKEM768:MLKEM1024:X25519MLKEM768"]
CLASSICAL_ONLY = ["-groups", "X25519:secp256r1"]
TLS12 = ["-no_tls1_3"]
SECP384_PLUS_HYBRID = ["-groups", "X25519MLKEM768:secp384r1"]
SECP384_ONLY = ["-groups", "secp384r1"]
RSA_KX_ONLY = ["-no_tls1_3", "-cipher", "AES256-GCM-SHA384"]
TLS10_ONLY = ["-min_protocol", "TLSv1", "-max_protocol", "TLSv1", "-cipher", "ALL:@SECLEVEL=0"]
MTLS12 = ["-no_tls1_3", "-Verify", "1", "-verify_return_error"]
MTLS13 = ["-Verify", "1", "-verify_return_error"]


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
        return port


def make_cert(directory: Path, name: str, newkey: list[str]) -> tuple[Path, Path]:
    cert, key = directory / f"{name}.crt.pem", directory / f"{name}.key.pem"
    subprocess.run(
        [OPENSSL, "req", "-x509", *newkey, "-nodes", "-keyout", str(key), "-out", str(cert)]
        + ["-days", "2", "-subj", "/CN=localhost"],
        check=True,
        capture_output=True,
        env=CLIENT_ENV,
    )
    return cert, key


@contextmanager
def s_server(args: list[str], cert: tuple[Path, Path]) -> Iterator[int]:
    port = free_port()
    process = subprocess.Popen(
        [OPENSSL, "s_server", "-accept", f"127.0.0.1:{port}", "-cert", str(cert[0])]
        + ["-key", str(cert[1]), "-www", "-quiet", *args],
        env=CLIENT_ENV,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 10
        while True:
            assert process.poll() is None, f"s_server exited: {args}"
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                break
            except OSError:
                assert time.monotonic() < deadline, "s_server did not start"
                time.sleep(0.05)
        yield port
    finally:
        process.kill()
        process.wait()


@contextmanager
def tcp_server(handle: Callable[[socket.socket], None]) -> Iterator[int]:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(64)
    held: list[socket.socket] = []

    def accept() -> None:
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            held.append(connection)
            threading.Thread(target=handle, args=(connection,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    try:
        yield listener.getsockname()[1]
    finally:
        listener.close()
        for connection in held:
            connection.close()


def silent(connection: socket.socket) -> None:
    """Accept and say nothing."""


def closes(connection: socket.socket) -> None:
    connection.recv(100_000)
    connection.close()


def plain_text(connection: socket.socket) -> None:
    connection.recv(100_000)
    connection.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
    connection.close()


def _pipe(source: socket.socket, sink: socket.socket) -> None:
    try:
        while data := source.recv(65536):
            sink.sendall(data)
        sink.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def round_robin(backends: list[int]) -> Callable[[socket.socket], None]:
    cycle = itertools.cycle(backends)
    lock = threading.Lock()

    def handle(connection: socket.socket) -> None:
        with lock:
            backend = next(cycle)
        upstream = socket.create_connection(("127.0.0.1", backend))
        threading.Thread(target=_pipe, args=(upstream, connection), daemon=True).start()
        _pipe(connection, upstream)

    return handle


def record(kind: str, port: int, directory: Path, extra: list[str] | None = None) -> bytes:
    """One real handshake using the spec's offer; returns the message dump."""
    msg = directory / f"record-{kind}-{port}-{time.monotonic_ns()}.msg"
    msg.write_bytes(b"")
    try:
        subprocess.run(
            [OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "localhost"]
            + ["-msg", "-msgfile", str(msg), *(OFFERS[kind] if extra is None else extra)],
            env=CLIENT_ENV,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=3,
        )
    except subprocess.TimeoutExpired:
        pass
    return msg.read_bytes()


FAKE = """#!{python}
import json, os, signal, sys, time
here = os.path.dirname(os.path.abspath(__file__))
mode = open(os.path.join(here, "mode")).read()
def reply(name, default):
    path = os.path.join(here, name)
    return open(path).read() if os.path.exists(path) else default
if sys.argv[1] == "version":
    print(reply("version", "OpenSSL 9.9.9 fake"))
    sys.exit(0)
if sys.argv[1] == "list":
    print(reply("groups", "{groups}"))
    sys.exit(0)
entry = {{"argv": sys.argv[1:], "env": dict(os.environ), "stdin": sys.stdin.read()}}
with open(os.path.join(here, "log"), "a") as log:
    log.write(json.dumps(entry) + "\\n")
count = len(open(os.path.join(here, "log")).read().splitlines())
if mode == "kill-parent-on-third" and count == 3:
    os.kill(os.getppid(), signal.SIGKILL)
if mode == "huge":
    sys.stdout.write("x" * (2 * 1024 * 1024))
    sys.stderr.write("x" * (2 * 1024 * 1024))
    sys.exit(0)
if mode == "hang":
    time.sleep(30)
sys.stderr.write("Call to SSL_CONF_cmd(-groups) failed\\n")
sys.exit(1)
"""


LISTED_GROUPS = (
    "secp256r1:x25519:MLKEM512:MLKEM768:MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768:"
    "SecP384r1MLKEM1024"
)


def fake_openssl(
    directory: Path,
    mode: str = "no-mlkem",
    version: str | None = None,
    groups: str | None = None,
) -> Path:
    """A stand-in client that logs how it was called and never connects."""
    directory.mkdir(parents=True, exist_ok=True)
    script = directory / "openssl"
    script.write_text(FAKE.format(python=sys.executable, groups=LISTED_GROUPS))
    script.chmod(0o755)
    (directory / "mode").write_text(mode)
    for name, text in (("version", version), ("groups", groups)):
        if text is not None:
            (directory / name).write_text(text)
    return script
