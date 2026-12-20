# Phase 88 replication guide

This package includes all 24 original phase archives, unchanged, plus the manuscript, integration specification, audit script and fresh verification receipts. Work in an isolated scratch directory. Do not overwrite archives or alter pinned trust/runtime to force a test pass.

## Archive audit

Run `python audit.py archives > fresh-audit.json`. It checks ZIP CRCs and enclosing SHA-256 manifests and records full archive digests, summary paths and two uncovered nested manifests. These are consistency checks, not independently trusted timestamps or authenticated historical measurements. Compare archive digests against `audit.json` from this release. `claims.csv` maps the principal manuscript claims to original archive-relative paths or fresh logs. Archived summaries may reflect inherited results; read phase README and benchmark scope before pooling results.

## Fresh native SDK replay

Prerequisites: C++20 compiler, ar, OpenSSL, json-c, SQLite development libraries, threads, and the exact pinned CPython executable. Read the Phase 80 README and `parent/v1/context.json` from the extracted package. The original experiment used `/opt/pyvenv/bin/python`. A different executable hash is a legitimate failure, not a reason to modify the trust pin.

```sh
mkdir replay80
unzip -q archives/phase80_unified_native_sdk.zip -d replay80
cd replay80/phase80
g++ -std=c++20 -O2 -c sdk.cpp -o sdk.o
ar rcs libmn_sdk.a sdk.o
g++ -std=c++20 -O2 qualify.cpp libmn_sdk.a -lcrypto -ljson-c -lsqlite3 -pthread -o qualify
./qualify /opt/pyvenv/bin/python > test.log
python verify.py
```

Ensure the qualification program exits successfully before running `verify.py`. The fresh `test.log` is required: `verify.py` reads its timing and lifecycle count. Check that fresh `summary.json` reports 24 lifecycle checks, 84 independent decisions and generation 34, and that the log explicitly reports the 512 concurrent replays and activation race. Latency need not match the original run. P88 logs are `sdk_execution.log`, `sdk_independent_replay.log`, `sdk_replay_summary.json`.

## Audio evidence replay

From the package root, extract `archives/phase87_multimodal_evidence.zip` to a new directory and run the extracted `phase87/verify.py` using Python 3. This verifies archived WAV data, receipt identities, scalar metrics, graph edges and database fingerprint using stdlib. It is not a new audio benchmark. To rerun audio timing, follow the Phase 87 README in a new directory with its required pinned dependencies. `audio_replay.log` records the P88 read-only verification.

## Paper

`pdflatex manuscript.tex` twice creates the PDF with cross-reference resolution. The PDF is an internal draft; author, affiliation, licensing and venue decisions remain open. Review the references and expand related work before public submission. No original files, fleet endpoints or production systems were modified in Phase 88.
