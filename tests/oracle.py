"""Test-side reading of SPEC.md. Written from the spec; imports nothing from pq_assure."""

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

ROOT = Path(__file__).resolve().parents[1]
SUITE = "ed25519-mldsa65-v1"
OPENSSL = "/usr/bin/openssl"
CLIENT_ENV = {"OPENSSL_CONF": "/dev/null", "LC_ALL": "C", "PATH": "/usr/bin:/bin"}

P1 = "P1_PQ_HYBRID_NEGOTIATED"
P2 = "P2_CLASSICAL_ONLY_REFUSED"
P3 = "P3_TLS13_ONLY"
P4 = "P4_CERT_SIGNATURE_RECORDED"

PQ_NAMES = "*X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM768:MLKEM1024:MLKEM512"
CLASSICAL = (
    "x25519:secp256r1:secp384r1:secp521r1:x448:brainpoolP256r1tls13:brainpoolP384r1tls13:"
    "brainpoolP512r1tls13:brainpoolP256r1:brainpoolP384r1:brainpoolP512r1:ffdhe2048:ffdhe3072:"
    "ffdhe4096:ffdhe6144:ffdhe8192"
)
OFFERS = {
    "h1": ["-min_protocol", "TLSv1.2", "-max_protocol", "TLSv1.3"]
    + ["-groups", f"{PQ_NAMES}:*{CLASSICAL}", "-no_rx_cert_comp"],
    "h2": ["-min_protocol", "TLSv1", "-max_protocol", "TLSv1.3"]
    + ["-groups", CLASSICAL, "-cipher", "ALL:@SECLEVEL=0"],
    "h3": ["-min_protocol", "TLSv1", "-max_protocol", "TLSv1.2"]
    + ["-groups", CLASSICAL, "-cipher", "ALL:@SECLEVEL=0"],
}
PQ_SET = ["11ec", "11eb", "11ed", "0201", "0202", "0200"]


def canon(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fingerprint(public: dict[str, str]) -> str:
    return "sha256:" + sha256(canon(public))


def signed_message(record: dict[str, Any], kind: str) -> bytes:
    body = {k: v for k, v in record.items() if k not in ("signatures", "suite", "signer")}
    return (
        f"pq-assure/v1/{kind}".encode()
        + b"\0"
        + canon({"suite": record["suite"], "signer": record["signer"], "body": body})
    )


def sign(record: dict[str, Any], kind: str, private: dict[str, str]) -> None:
    data = signed_message(record, kind)
    ed = ed25519.Ed25519PrivateKey.from_private_bytes(base64.b64decode(private["ed25519"]))
    ml = mldsa.MLDSA65PrivateKey.from_seed_bytes(base64.b64decode(private["ml-dsa-65"]))
    record["signatures"] = {
        "ed25519": base64.b64encode(ed.sign(data)).decode(),
        "ml-dsa-65": base64.b64encode(ml.sign(data)).decode(),
    }


def check_signatures(record: dict[str, Any], kind: str, public: dict[str, str]) -> None:
    data = signed_message(record, kind)
    sigs = record["signatures"]
    ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(public["ed25519"])).verify(
        base64.b64decode(sigs["ed25519"]), data
    )
    mldsa.MLDSA65PublicKey.from_public_bytes(base64.b64decode(public["ml-dsa-65"])).verify(
        base64.b64decode(sigs["ml-dsa-65"]), data
    )


def read_record(path: Path) -> dict[str, Any]:
    value: dict[str, Any] = json.loads(path.read_bytes())
    return value


def write_record(path: Path, value: Any) -> None:
    path.write_bytes(canon(value) + b"\n")
