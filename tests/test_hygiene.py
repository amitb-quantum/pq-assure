"""Project rules: wording, vendored code, and agreement between spec and tests."""

import re
from pathlib import Path

import pytest
from oracle import CLASSICAL, OFFERS, PQ_NAMES, ROOT, sha256

pytestmark = pytest.mark.functional

BANNED = [a + b for a, b in (("quantum-", "proof"), ("unbreak", "able"))] + [
    a + b for a, b in (("guaran", "tee"), ("certifi", "ed"))
]
SKIP = {".git", "__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache", "keys", "runs"}


def texts() -> list[Path]:
    suffixes = {".md", ".py", ".json", ".toml", ".yml", ".txt"}
    return [
        p
        for p in ROOT.rglob("*")
        if p.is_file()
        and p.suffix in suffixes
        and not SKIP & set(p.relative_to(ROOT).parts)
        and not any(part.endswith(".egg-info") for part in p.parts)
        and p.relative_to(ROOT).parts[:2] != ("demo", "evidence")
    ]


def test_no_overclaiming_words() -> None:
    hits = [(str(p), w) for p in texts() for w in BANNED if w in p.read_text().lower()]
    assert hits == []


VENDORED = {
    "canonical.py": "6b1f95ec1637b6147a11a1d015a3d7b928b418a00727124cf02717b991a38da9",
    "crypto.py": "045ae9b578d5929aa348adf529e891d0ee3f6e52151895104b070c2f9a007158",
    "errors.py": "d0a71e22363a80d0b9734c84b94abeb67a2731c958b20c9def6b5b2834bedaf5",
}


@pytest.mark.parametrize("name", VENDORED)
def test_vendored_modules_are_unchanged(name: str) -> None:
    lines = (ROOT / "src/pq_assure/_vendor/proofgate" / name).read_bytes().split(b"\n")
    assert lines[1].endswith(b"at commit 95cef8acd647274959f345104485e399f095b5dc")
    assert sha256(b"\n".join(lines[3:])) == VENDORED[name]


def test_test_offers_match_the_spec() -> None:
    spec = (ROOT / "SPEC.md").read_text()
    assert f"`PQ_NAMES` = `{PQ_NAMES}`" in spec
    assert f"`CLASSICAL` = `{CLASSICAL}`" in spec
    for kind, offer in OFFERS.items():
        row = re.search(rf"\| `{kind}` \| `(-min_protocol[^`]+)` \|", spec)
        assert row is not None
        words = [
            w.replace("PQ_NAMES", PQ_NAMES).replace("*CLASSICAL", "*" + CLASSICAL)
            for w in row[1].split()
        ]
        words = [CLASSICAL if w == "CLASSICAL" else w for w in words]
        assert words == offer
