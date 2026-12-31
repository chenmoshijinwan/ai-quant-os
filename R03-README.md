# V4.5-SYNTHETIC-RC2-R03 — Research evidence and provenance integrity

Base `78888f0557c03dc7bbcde75f7e24702f4be2c30b` (R02). No real data, real models, broker, accounts, production deployment or actual orders. Legacy RC1/E01–E05 code and artifacts remain byte-identical; the old acceptance APIs remain executable for historical replay and are not trusted RC2 entry points.

## Semantic evidence
`rc2_research.legacy_candidates()` traverses every train/validation score for all three candidates in each fold; duplicate candidate/path pairs are reused only within that invocation. It independently implements the specified shortlist/tie-break selection, using original E04 execution for the historical score arithmetic. `verify_legacy()` compares every score and freeze, then verifies the immutable original E04 report. A changed losing candidate is rejected even if the caller rebuilds the journal and replaces its head. This is independent recomputation from inputs, not a separately implemented legacy exchange simulator.

`registration()` freezes the R03 source inventory, interpreter identity/version, SQLite version, E04 protocol, model and R02 policy, fixed R01 coverage and 24 generated scenario archive digests. The inventory is a conservative superset of project-local imports: every top-level Python file (including tests/probes), `synthetic.json` and `H3-VM-PLAN.json`. This covers all local Python files in this package, including indirect and dynamic imports, but is **not** OS/stdlib/OpenSSL/library/supply-chain attestation. It assumes a trusted interpreter and supervisor, a fresh extracted package with no stale bytecode, and no arbitrary code execution. The registration pin must be separately retained by the operator before the experiment. Same-host fixture-generated pins are not external data-origin certification or an external time proof. The module-origin check and inventory comparison are not an OS sandbox.

New research `path()` uses an actual R01 Source, verifies exact morning and close envelopes, restricts the E03 adapter to the exact morning snapshot, commits intents to the registration, data and policy pins, then executes only through R02 Portfolio. R02 audits all events and enforces T+1, price bounds, three-state risk and accounting. Candidate scores are re-run under this new policy, never treated as old scores. The complete new experiment uses the original logical folds and ten arms, including ablations; E03 responses are **in-process deterministic fixtures**, not real model inference or verified isolated calls. Every new path uses continuous five-session NAV and audit records; separate synthetic paths do not share cash. New report records descriptive net P&L/fill counts; risk-matched statistical inference and transport attestation are R04 tasks (A07/A10 remain unresolved). No new AI profitability claim.

The run persists the registration document before calculating scores and writes a four-stage SQLite evidence journal after successful computation. Read-only `audit()` requires independent registration and head pins, recomputes all legacy and new candidates and the entire new experiment, compares content byte-canonically, and checks registration again. Partial runs are not accepted as completed. All pins are local reference custody, not H4 external witness deployment. A fully compromised interpreter/supervisor or simultaneous replacement of all trust roots is outside scope. Do not use mutable in-memory APIs as an independent trust boundary.

## Reproduction (dedicated Linux synthetic environment)
```
python -B rc2_research.py --prepare > /tmp/r03-registration.json
# Record the canonical JSON digest independently BEFORE running. Do not hash the newline.
python -B -c 'import json,rc2_research as r;print(r.digest(json.load(open("/tmp/r03-registration.json"))))'
python -B rc2_research.py --registration /tmp/r03-registration.json --pin <registration-pin> --output /tmp/r03-new
python -B rc2_research.py --audit --registration /tmp/r03-registration.json --pin <registration-pin> --head <checkpoint> --output /tmp/r03-new
python -B r03_probes.py
python -B -m unittest -v test_rc2_research
python -B -m unittest -v
```
The registration and reports are tied to the execution environment; new hardware/runtime requires a new registration, not overriding a mismatched pin. R01/R02 legacy interfaces remain for replay; R05 must enforce a final release boundary. Mac ARM64 VM, external custody, actual isolated batch model calls, independent third-party review, cloud CI and independent signing are not verified. Real-data/model/trading and production gates remain NO-GO.
