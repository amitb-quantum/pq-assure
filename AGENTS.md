# pq-assure execution environment

Primary project: /home/manager/pq-assure (~/pq-assure), WSL (Windows Subsystem for Linux) Ubuntu-26.04.
Dedicated Conda environment: pq-assure, existing ~/miniforge3.
Activate: source ~/miniforge3/etc/profile.d/conda.sh && conda activate pq-assure.
Python 3.12 matches proofgate-pq. System Python and Conda base Python are not project interpreters.

No global packages. Do not modify base, proofgate-pq, ibm, tn or any other environment.
No driver changes, no GPU (graphics processing unit) work. No paid services, with one exception
approved on 2026-12-03: the calibration server in control/HOSTING.md, with no paid add-ons.

## OpenSSL

The probe uses the system binary /usr/bin/openssl (3.5.5 on 2026-12-03, with the ML-KEM
(Module-Lattice Key Encapsulation Mechanism) TLS (Transport Layer Security) groups).
Always call it by explicit path: inside the activated environment, `openssl` on PATH is a
different binary (the environment's own 3.6.x). The probe records path, version and file hash.
If no suitable binary exists, stop and report; never substitute or simulate.

## Rules

- SPEC.md is the contract. Write tests from the spec before implementation.
- After any change to verdict logic or checks, run tools/mutate.py; every planted fault must be caught.
- src/pq_assure/_vendor/proofgate/ is copied verbatim from proofgate-pq. Do not edit it.
- Quality gates before any milestone tag: pytest, ruff check, ruff format --check, mypy.
- Never mark a step done with a failing or unexplained skipped test.
- Public endpoints: only pre-registered runs, after the predictions are committed and pushed.
  Exception: our own calibration server may also receive the setup checks of control/ (at most
  3 handshakes per case), recorded in control/SETUP-CHECKS.md.
- Repository is public (AB's decision, 2026-12-03). Commit nothing that cannot be published.
- Private keys live in keys/ (gitignored) and are never committed.
- No production, audit or validation claims. Verdicts only; no scores.
- Expand every acronym on first use in every document.
