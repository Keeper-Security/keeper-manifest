# `tests/fixtures/keepercmd_rehearsal/` — smoke fixture

This directory contains a minimal keeperCMD run-dir fixture for the **Tier 1
offline smoke harness** (`tests/test_keepercmd_import_smoke.py`).

**Status:** scaffold present; awaiting the real D1 fixture from upstream.
When D1 arrives, replace the stub files here with real anonymized rehearsal-16 data.

## Directory layout

```
keepercmd_rehearsal/
  audit.log           ← valid chain, 3+ records, MIGRATION_START + per-record + MIGRATION_END
  manifest.csv        ← 3-5 rows, all dsk_adoptable=true, 2 shared folders
  manifest.csv.sha256 ← SHA256 sidecar (v1.1 OUTPUT_CONTRACT)
  inventory.json      ← full structured export (schema_version 1.0)
  SHA256SUMS.txt      ← per-record digests (optional; leave placeholder if no record exports)
  target_state.json   ← keeper-migrate verify target-state shape
```

## Fixture requirements (for D1 replacement)

- 3-5 records minimum (enough to exercise CSV parsing)
- 2 distinct shared folders (exercises multi-SF manifest emit)
- At least one record with `dsk_adoptable=false` (exercises skip logic)
- Valid audit chain: each event has `prev_hash` matching SHA256 of prior event
- `manifest.csv.sha256` must match actual SHA256 of `manifest.csv`
- No real tenant UIDs or credentials — anonymize all UIDs (any opaque string is fine)

## Smoke test coverage (when fixture is present)

The harness will test:
1. `keeper-manifest import-from-keepercmd <fixture_dir>` exits 0
2. Output directory contains at least one `*.yaml` manifest
3. `keeper-manifest plan` on the output manifests exits 0 or 2 (not 3/4/5)
4. `AuditChainCorrupt` exception is raised when audit.log is tampered (separate test)
5. `SHA256SUMS` check aborts on tampered record file (separate test)
6. `manifest.csv.sha256` check aborts on tampered manifest.csv (separate test)
