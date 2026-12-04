# V4.5-SYNTHETIC-RC2-R05 — FINAL SYSTEM ACCEPTANCE & RELEASE INTEGRITY

Base R04: 68ddddcdfd72b4fd37e17fa060bdfdc6316b0f28. Synthetic research only. New supported CLI `rc2_release.py` admits `prepare`, `run`, `audit`, and `verify-release`; rejects legacy command routes and real-world flags. It requires an independently retained registration pin before research. R04 executes all model slots in its supervised Linux worker; R01 source and R02 portfolios and R03 candidate recomputation are retained through the R04 strict entry. Historical code is preserved for regression and dependency compatibility: direct imports and direct invocation of old modules are not prevented by the OS. Do not expose the source tree as a general execution service; only the R05 entrypoint is supported. Trusted local operator, filesystem and interpreter are assumptions, not a boundary against malicious root or arbitrary Python.

`run` uses an exclusive cooperative sibling lock and a private temporary staging directory. Only after semantic audit and a four-stage SQLite journal is complete is the entire directory renamed into its final path. A failed operation removes its partial staging directory; a fresh run is required, never resuming partially trusted responses. A process killed outside Python cleanup may leave a lock/staging directory; verify no process is active before manual quarantine, or select a new output path. Existing output is not overwritten. No external witness, trusted timestamp or crash/power-loss durability certification. Keep the returned anchor separately; the local pins file is not its own trust root. `audit` checks exact inventory, independently supplied anchor, recomputed journal and full R04 semantic audit; uses immutable read-only SQLite and never rewrites the original evidence. Historical R04 registration is valid only in the original R04 source tree. R05 uses newly frozen source inventory and new signed receipts; random nonces/signatures differ across live runs. Reproducible build means byte-identical ZIP from identical fixed inputs, same Python/zlib; not bit-identical fresh experiment executions.

In dedicated existing privileged Linux synthetic test environment only:
```
python3 -B rc2_release.py prepare > registration.json
# independently retain registration_pin from registration.json
python3 -B rc2_release.py run --output /tmp/rc2-new --registration-pin <pin>
# retain the returned anchor object separately as anchor.json
python3 -B rc2_release.py audit --output /tmp/rc2-new --anchor anchor.json
python3 -B -m unittest -v
```

`verify-release` checks external Ed25519 envelope and key pins, exact archive file SHA-256 inventory, duplicate/path/symlink/special-member denial and bounded ZIP member sizes. External release envelope and public key are detached, avoid circular manifest hashing; local ephemeral signing key is excluded. Trust pins must be held separately, not trusted merely because delivered beside the archive. This is local release integrity, not independent signer identity or third-party certification; verification code itself must come from a trusted source. Verify before extraction/run. Host/kernel/stdlib/cryptographic tooling are outside project-source freeze. No broker, real accounts, real models, market imports or production deployment. No AI alpha claimed; comparison gate may legitimately deny zero exposure.
