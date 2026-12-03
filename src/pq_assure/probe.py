"""SPEC.md sections 7, 10 and 11: run the frozen handshakes and write the receipt."""

import os
import platform
import re
import subprocess
import tempfile
from importlib.metadata import version
from pathlib import Path
from typing import Any

from . import __version__, assess, records
from ._vendor.proofgate import canonical
from ._vendor.proofgate.errors import GateError, require
from .models import Receipt, validate
from .secondary import GenericJsonAdapter
from .transcript import inspect

LOCKFILE = Path(__file__).with_name("requirements.lock")
DEFAULT_OPENSSL = "/usr/bin/openssl"
CLIENT_ENV = {"OPENSSL_CONF": "/dev/null", "LC_ALL": "C", "PATH": "/usr/bin:/bin"}
MAX_FILE = canonical.MAX_BYTES
MAX_SECONDARY = 8

_PQ_NAMES = "*X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM768:MLKEM1024:MLKEM512"
_CLASSICAL = (
    "x25519:secp256r1:secp384r1:secp521r1:x448:brainpoolP256r1tls13:brainpoolP384r1tls13:"
    "brainpoolP512r1tls13:brainpoolP256r1:brainpoolP384r1:brainpoolP512r1:ffdhe2048:ffdhe3072:"
    "ffdhe4096:ffdhe6144:ffdhe8192"
)
_OUTDATED = ["-groups", _CLASSICAL, "-cipher", "ALL:@SECLEVEL=0"]
OFFERS = {
    "h1": ["-min_protocol", "TLSv1.2", "-max_protocol", "TLSv1.3"]
    + ["-groups", f"{_PQ_NAMES}:*{_CLASSICAL}", "-no_rx_cert_comp"],
    "h2": ["-min_protocol", "TLSv1", "-max_protocol", "TLSv1.3", *_OUTDATED],
    "h3": ["-min_protocol", "TLSv1", "-max_protocol", "TLSv1.2", *_OUTDATED],
}


class UnsupportedClient(GateError):
    """The one refusal that carries a message (SPEC.md Amendment 2)."""

    def __init__(self, detail: str) -> None:
        super().__init__("OPENSSL_UNSUPPORTED")
        self.detail = detail


def _ask(openssl: str, *words: str) -> str:
    """Ask the client about itself. No network."""
    done = subprocess.run(
        [openssl, *words],
        env=CLIENT_ENV,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=10,
        check=False,
    )
    return done.stdout.decode("ascii") if done.returncode == 0 else ""


def openssl_problem(openssl: str) -> str | None:
    """None if the client can make the offers; otherwise the message to show."""
    try:
        found = _ask(openssl, "version").splitlines()[0]
        number = re.match(r"OpenSSL (\d+)\.(\d+)\.", found)
        if number and (int(number[1]), int(number[2])) >= (3, 5):
            listed = set(_ask(openssl, "list", "-tls-groups").strip().split(":"))
            missing = [g for g in _PQ_NAMES.replace("*", "").split(":") if g not in listed]
            if not missing:
                return None
            found = f"{found} without {', '.join(missing)}"
    except (OSError, subprocess.SubprocessError, UnicodeError, IndexError):
        found = "no runnable client"
    return f"requires OpenSSL ≥ 3.5 with ML-KEM groups at {openssl}; found {found}"


def _tools(openssl: str) -> dict[str, str]:
    path = Path(openssl)
    require(path.is_absolute() and path.is_file() and os.access(path, os.X_OK),
            "OPENSSL_UNAVAILABLE")  # fmt: skip
    try:
        done = subprocess.run(
            [openssl, "version"],
            env=CLIENT_ENV,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
            check=True,
        )
        line = done.stdout.decode("ascii").splitlines()[0]
        binary = records.sha256(path.read_bytes())
    except (OSError, subprocess.SubprocessError, UnicodeError, IndexError) as exc:
        raise GateError("OPENSSL_UNAVAILABLE") from exc
    problem = openssl_problem(openssl)
    if problem:
        raise UnsupportedClient(problem)
    try:
        lock = records.sha256(LOCKFILE.read_bytes())
    except OSError as exc:
        raise GateError("LOCKFILE_UNAVAILABLE") from exc
    return {
        "openssl_path": openssl,
        "openssl_version": line,
        "openssl_sha256": binary,
        "python_version": platform.python_version(),
        "cryptography_version": version("cryptography"),
        "pq_assure_version": __version__,
        "lockfile_sha256": lock,
    }


# SPEC.md Amendment 3: the only lines of standard output that are stored. Naming what is kept,
# not what is removed, means a secret printed under an unfamiliar label is dropped as well.
_KEPT = re.compile(
    rb"CONNECTED\([0-9A-F]{8}\)"
    rb"|New, [A-Za-z0-9.()]+, Cipher is [A-Za-z0-9_()-]+"
    rb"|Protocol: TLSv[0-9.]+"
    rb"|Negotiated TLS1\.3 group: [A-Za-z0-9_<>-]+"
    rb"|Peer Temp Key: [A-Za-z0-9_, ()-]+"
    rb"|Peer signature type: [A-Za-z0-9_+.-]+"
    rb"|SSL handshake has read [0-9]+ bytes and written [0-9]+ bytes"
    rb"|Verify return code: [0-9]+ \([A-Za-z0-9 ,.'()-]+\)"
)


def reduce_output(data: bytes) -> bytes:
    return b"".join(line + b"\n" for line in data.split(b"\n") if _KEPT.fullmatch(line))


def _read_bounded(path: Path) -> bytes:
    """Read an evidence file, cutting it to the size limit before it is hashed."""
    if path.stat().st_size > MAX_FILE:
        os.truncate(path, MAX_FILE)
    return path.read_bytes()


def _entry(path: Path) -> dict[str, Any]:
    data = _read_bounded(path)
    return {"name": path.name, "bytes": len(data), "sha256": records.sha256(data)}


def _handshake(
    openssl: str, target: dict[str, Any], kind: str, rep: int, evidence: Path, timeout: int
) -> dict[str, Any]:
    msg, out, err = (evidence / f"{kind}-r{rep:02d}.{suffix}" for suffix in ("msg", "out", "err"))
    msg.write_bytes(b"")
    command = [openssl, "s_client", "-connect", f"{target['host']}:{target['port']}"]
    command += ["-servername", target["sni"], "-msg", "-msgfile", str(msg), *OFFERS[kind]]
    started = records.now()
    # the raw standard output holds session secrets, so it never gets a name on disk
    with tempfile.TemporaryFile() as stdout, err.open("wb") as stderr:
        try:
            subprocess.run(
                command,
                env=CLIENT_ENV,
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            pass  # whatever reached the dump is the evidence
        except OSError as exc:
            raise GateError("OPENSSL_UNAVAILABLE") from exc
        stdout.seek(0)
        out.write_bytes(reduce_output(stdout.read(MAX_FILE)))
    return {
        "kind": kind,
        "rep": rep,
        "started_at": started,
        "finished_at": records.now(),
        "files": [_entry(msg), _entry(out), _entry(err)],
    }


def _secondary(paths: list[Path]) -> list[bytes]:
    require(len(paths) <= MAX_SECONDARY, "SECONDARY_INVALID")
    adapter = GenericJsonAdapter()
    contents = []
    for path in paths:
        data = records.read_file(path)
        adapter.check(data)
        contents.append(data)
    return contents


def run_probe(
    frozen: Path, out: Path, keys: Path, openssl: str, secondary: list[Path]
) -> dict[str, Any]:
    # every refusal below happens before the client is run against anything
    private, public = records.load_keys(keys)
    freeze = records.load_freeze(frozen, public)
    require(not out.exists() or (out.is_dir() and not any(out.iterdir())), "OUTPUT_NOT_EMPTY")
    tools = _tools(openssl)
    attached = _secondary(secondary)
    # prove the private key signs for this public key before touching the network
    records.seal("receipt", {"preflight": True}, private, public)

    claim = freeze["claim"]
    repetitions = claim["probe"]["repetitions"]
    evidence = out.resolve() / "evidence"
    evidence.mkdir(parents=True)

    started = records.now()
    handshakes, runs = [], {}
    for kind, rep in assess.required_handshakes(claim["predicates"], repetitions):
        handshake = _handshake(
            openssl,
            claim["target"],
            kind,
            rep,
            evidence,
            claim["probe"]["timeout_seconds"],
        )
        inspection = inspect(
            (evidence / handshake["files"][0]["name"]).read_bytes(), kind, claim["target"]["sni"]
        )
        runs[kind, rep] = inspection
        handshake["outcome"] = assess.outcome_record(inspection.outcome)
        handshakes.append(handshake)

    attachments = []
    for number, data in enumerate(attached, start=1):
        path = evidence / f"secondary-{number:02d}.json"
        records.write_new(path, data)
        attachments.append({"adapter": GenericJsonAdapter.name, **_entry(path)})

    body = {
        "schema": "pq-assure/receipt/v1",
        "claim_sha256": freeze["claim_sha256"],
        "freeze": freeze,
        "freeze_sha256": records.digest(freeze),
        "ruleset": claim["ruleset"],
        "tools": tools,
        "started_at": started,
        "finished_at": records.now(),
        "handshakes": handshakes,
        "secondary_evidence": attachments,
        **assess.findings(claim["predicates"], runs, repetitions),
    }
    receipt = records.seal("receipt", body, private, public)
    validate(Receipt, receipt)
    partial = out / "receipt.json.partial"
    records.write_new(partial, canonical.canonical(receipt) + b"\n")
    partial.rename(out / "receipt.json")
    return receipt
