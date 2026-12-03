"""Test the tests: plant one fault at a time in a copy of the code and require a failure.

    python tools/mutate.py            # writes docs/test-the-tests.md

Each mutant runs in its own temporary copy. tests/test_hygiene.py is left out, because its
check that the vendored files are unchanged would "catch" any edit to them without testing
behaviour. A control run of the unchanged copy must pass first.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
R, A, T = "rules.py", "assess.py", "transcript.py"
V, K, P, M = "verify.py", "records.py", "probe.py", "models.py"
C = "_vendor/proofgate/crypto.py"

# (name, file under src/pq_assure, exact text to find once, replacement)
MUTANTS: list[tuple[str, str, str, str]] = [
    # verdict logic
    ("FLAG becomes ACCEPT", R, "        return FLAG\n    return ABSTAIN\n\n\ndef overall",
     "        return ACCEPT\n    return ABSTAIN\n\n\ndef overall"),
    ("N-1 supporting counts as N", R, "if supports == repetitions:",
     "if supports >= repetitions - 1:"),
    ("N-1 contradicting counts as N", R, "if contradicts == repetitions:",
     "if contradicts >= repetitions - 1:"),
    ("undecided predicate defaults to ACCEPT", R,
     "        return FLAG\n    return ABSTAIN\n\n\ndef overall",
     "        return FLAG\n    return ACCEPT\n\n\ndef overall"),
    ("control requirement dropped (rules)", R, "        and control\n", ""),
    ("control always true (assessment)", A,
     'runs["h1", rep].outcome.status == COMPLETED,', "True,"),
    ("any refusal alert number counts", R,
     "        and outcome.alert in _REFUSAL_ALERTS[predicate]\n", ""),
    ("alert 80 added to P2 refusals", R, "P2: frozenset({40, 71})", "P2: frozenset({40, 71, 80})"),
    ("any inconclusive result supports P2 and P3", R, "        return SUPPORTS\n    return UNCLEAR",
     "        return SUPPORTS\n    return SUPPORTS if predicate != P1 else UNCLEAR"),
    ("P1 ignores the TLS version", R, "outcome.tls_version == TLS13 and ", ""),
    ("P1 ignores the group", R, " and outcome.group in PQ_SET", ""),
    ("no adjudicated verdicts gives ACCEPT", R, "    if not verdicts:\n        return ABSTAIN\n",
     ""),
    ("one ACCEPT is enough overall", R, "if all(v == ACCEPT", "if any(v == ACCEPT"),
    ("overall FLAG outranks REJECT", R, "if REJECT in verdicts:\n        return REJECT",
     "if REJECT in verdicts and FLAG not in verdicts:\n        return REJECT"),
    ("handshakes interleaved instead of blocks", A,
     "for kind in kinds for rep in range(1, repetitions + 1)",
     "for rep in range(1, repetitions + 1) for kind in kinds"),
    # reading a handshake
    ("alert after ServerHello counts as refusal", T, " and not server_spoke:", ":"),
    ("any received fatal alert counts as refusal", T,
     'if received[0].kind == "alert" and received[0].data[0] == 2 and not server_spoke:\n'
     "        return result(Outcome(REFUSED, alert=received[0].data[1]))",
     'if fatal := [m for m in received if m.kind == "alert" and m.data[0] == 2]:\n'
     "        return result(Outcome(REFUSED, alert=fatal[0].data[1]))"),
    ("warning alert counts as refusal", T, " and received[0].data[0] == 2", ""),
    ("silence counts as refusal", T, 'return result(_inconclusive("NO_RESPONSE"))',
     "return result(Outcome(REFUSED, alert=40))"),
    ("offer not checked", T, "if not _offer_matches(client, kind, sni):", "if False:"),
    ("SNI not checked", T, "and _server_name(hello) == sni", "and True"),
    ("RSA suites not required", T, "and suites <= set(hello.ciphers)", "and True"),
    ("server Finished not required", T,
     "server_hello is not None and server_finished and client_finished",
     "server_hello is not None and client_finished"),
    ("client Finished not required", T,
     "server_hello is not None and server_finished and client_finished",
     "server_hello is not None and server_finished"),
    ("fatal alert before completion ignored", T,
     "if not (server_finished and client_finished):\n                break",
     "if not (server_finished and client_finished):\n                continue"),
    ("unoffered group accepted", T, "group not in _offer(client)[0]", "False"),
    ("unexpected text ignored", T, "        elif line:\n            raise _Malformed\n", ""),
    ("block length not checked", T, "if length is None or int(length[1], 16) != len(body):",
     "if length is None:"),
    ("retry-request random counted", T, "if hello.random != _RETRY_RANDOM:", "if True:"),
    # offline recompute
    ("findings not recomputed", V, 'require(receipt[key] == value, "RECOMPUTE_MISMATCH")', "pass"),
    ("outcomes not recomputed", V,
     'require(handshake["outcome"] == assess.outcome_record(recomputed), "RECOMPUTE_MISMATCH")',
     "pass"),
    ("ClientHello replay not checked", V,
     'require(len(set(client)) == len(client), "TRANSCRIPT_REPLAY")', "pass"),
    ("ServerHello replay not checked", V,
     'require(len(set(server)) == len(server), "TRANSCRIPT_REPLAY")', "pass"),
    ("evidence hashes not checked", V,
     'require(records.sha256(data) == entry["sha256"], "EVIDENCE_HASH")', "pass"),
    ("extra evidence files allowed", V, "present == set(names)", "set(names) <= present"),
    ("links allowed in evidence", V, "not path.is_symlink() and ", ""),
    ("handshake set not checked", V,
     'require(sorted(listed) == sorted(required), "HANDSHAKE_SET")', "pass"),
    ("file names not tied to handshake", V,
     'require(names == [f"{stem}.msg", f"{stem}.out", f"{stem}.err"], "HANDSHAKE_SET")', "pass"),
    ("claim hash not checked", V,
     'require(claim_sha256 == freeze["claim_sha256"] == receipt["claim_sha256"], "HASH_MISMATCH")',
     "pass"),
    ("freeze hash not checked", V,
     'require(records.digest(freeze) == receipt["freeze_sha256"], "HASH_MISMATCH")', "pass"),
    ("receipt signature not checked", V, '    records.check_seal("receipt", receipt, public)\n',
     ""),
    ("freeze signature not checked", V, '    records.check_seal("freeze", freeze, public)\n', ""),
    ("time order not checked", V, 'require(times == sorted(times), "TIME_ORDER")', "pass"),
    ("expected claim ignored", V,
     'require(expected_claim in (None, claim_sha256), "CLAIM_UNEXPECTED")', "pass"),
    ("canonical form not required", V, "    records.require_canonical(data, value)\n", ""),
    # signatures and freeze
    ("only Ed25519 verified", C,
     "for algorithm in components(suite):\n            signature = unbase64",
     "for algorithm in components(suite)[:1]:\n            signature = unbase64"),
    ("only ML-DSA verified", C,
     "for algorithm in components(suite):\n            signature = unbase64",
     "for algorithm in components(suite)[1:]:\n            signature = unbase64"),
    ("suite read from the record", K, 'crypto.verify(SUITE, public, record["signatures"]',
     'crypto.verify(record["suite"], public, record["signatures"]'),
    ("signer name not checked", K,
     '    require(record["signer"] == fingerprint(public), "SIGNER_MISMATCH")\n', ""),
    ("probe accepts an edited claim hash", K,
     '    require(digest(record["claim"]) == record["claim_sha256"], "HASH_MISMATCH")\n', ""),
    ("probe skips the freeze signature", K, '    check_seal("freeze", record, public)\n    return',
     "    return"),
    ("probe accepts a bare claim as frozen", K, '        "FREEZE_REQUIRED",\n    )',
     '        "FREEZE_REQUIRED",\n    ) if False else None'),
    ("freeze accepts a future claim", K,
     '    require(claim["created_at"] <= frozen_at, "TIME_ORDER")\n', ""),
    # probe and claim
    ("caller environment leaks to client", P, "                env=CLIENT_ENV,\n",
     "                env={**os.environ, **CLIENT_ENV},\n"),
    ("old output overwritten", P,
     'require(not out.exists() or (out.is_dir() and not any(out.iterdir())), "OUTPUT_NOT_EMPTY")',
     "pass"),
    ("secondary evidence upgrades the verdict", P,
     "        **assess.findings(claim[\"predicates\"], runs, repetitions),\n",
     "        **assess.findings(claim[\"predicates\"], runs, repetitions),\n"
     '        **({"overall": "ACCEPT"} if attached else {}),\n'),
    ("key pair not checked before probing", P,
     '    records.seal("receipt", {"preflight": True}, private, public)\n', ""),
    ("oversized files not cut", P, "        os.truncate(path, MAX_FILE)\n", "        pass\n"),
    ("client version not checked", P, "(int(number[1]), int(number[2])) >= (3, 5)", "True"),
    ("missing ML-KEM groups ignored", P, "            if not missing:\n", "            if True:\n"),
    ("unsuitable client probes anyway", P, "        raise UnsupportedClient(problem)\n",
     "        pass\n"),
    ("raw output stored", P, "out.write_bytes(reduce_output(stdout.read(MAX_FILE)))",
     "out.write_bytes(stdout.read(MAX_FILE))"),
    ("partial lines kept", P, "if _KEPT.fullmatch(line))", "if _KEPT.search(line))"),
    ("claim with only P4 allowed", M,
     '            raise ValueError("no adjudicated predicate")', "            pass"),
    ("two repetitions allowed", M, "Field(ge=3, le=20)] = 5", "Field(ge=2, le=20)] = 5"),
]  # fmt: skip


def run(mutant: tuple[str, str, str, str] | None) -> tuple[str, int, str]:
    with tempfile.TemporaryDirectory() as temporary:
        copy = Path(temporary) / "copy"
        shutil.copytree(
            ROOT,
            copy,
            ignore=shutil.ignore_patterns(
                ".git", "__pycache__", "*.egg-info", ".*_cache", "keys", "runs", "private"
            ),
        )
        name = "control (no change)"
        if mutant:
            name, file, old, new = mutant
            path = copy / "src" / "pq_assure" / file
            text = path.read_text()
            if text.count(old) != 1:
                return name, -1, f"pattern found {text.count(old)} times"
            path.write_text(text.replace(old, new))
        env = {**os.environ, "PYTHONPATH": str(copy / "src")}
        loaded = subprocess.run(
            [sys.executable, "-c", "import pq_assure; print(pq_assure.__file__)"],
            cwd=copy, env=env, capture_output=True, text=True, check=True,
        ).stdout  # fmt: skip
        if not loaded.startswith(str(copy)):
            return name, -1, "the copy was not the code imported"
        done = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
            + ["--ignore=tests/test_hygiene.py", f"--basetemp={temporary}/pytest"],
            cwd=copy, env=env, capture_output=True, text=True, timeout=900,
        )  # fmt: skip
        failed = re.findall(r"^(?:FAILED|ERROR) (\S+)", done.stdout, re.M)
        tail = done.stdout.strip().splitlines()[-1] if done.stdout.strip() else done.stderr[-200:]
        if mutant is None or not failed:
            return name, len(failed) if done.returncode in (0, 1) else -1, tail
        return name, len(failed), failed[0].split(" - ")[0]


def main() -> int:
    control = run(None)
    print(control)
    if control[1] != 0 or "failed" in control[2] or "passed" not in control[2]:
        return 1
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(run, MUTANTS))
    caught = [r for r in results if r[1] > 0]
    other = [r for r in results if r[1] <= 0]
    lines = [
        "# Test the tests",
        "",
        "The first run, on 2026-12-03, caught 54 of 57. The three survivors each showed a missing",
        "test (an alert followed by a handshake message; a block shorter than it states; the",
        "signature suite behind the schema check). Those tests were added, with one blunter fault.",
        "",
        "Generated by `python tools/mutate.py`. Each row plants one fault in a temporary copy of",
        "the code and runs the suite. A fault is caught when at least one test fails.",
        "",
        f"- Control run, no change: {control[2]}",
        f"- Faults planted: {len(results)}",
        f"- Caught: {len(caught)}",
        f"- Not caught or not run: {len(other)}",
        "",
        "| # | Planted fault | Failing tests | First failing test, or note |",
        "|---|---------------|---------------|-----------------------------|",
    ]
    for number, (name, count, note) in enumerate(results, start=1):
        shown = str(count) if count >= 0 else "not run"
        lines.append(f"| {number} | {name} | {shown} | `{note}` |")
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "docs" / "test-the-tests.md").write_text("\n".join(lines) + "\n")
    print(f"caught {len(caught)} of {len(results)}")
    for item in other:
        print("NOT CAUGHT:", item)
    return 0


if __name__ == "__main__":
    sys.exit(main())
