# Live-proof artifacts

Sanitized machine-readable transcripts of `keeper-manifest` runs against a real
Keeper tenant. Used to back `x-keeper-live-proof` annotations on schema files.

## Conventions

- File names: `<family>.<run-id>.<kind>.sanitized.json`, where:
  - `family` is the manifest family (e.g. `keeper-pam-environment.v1`).
  - `run-id` is an opaque short identifier for the smoke-matrix run.
  - `kind` distinguishes evidence types (`machine`, `rbi`, etc.).
- Templates: `<family>.sanitized.template.json` — structural shape with a
  top-level `"template": true` flag and no tenant data.
- Every sanitized JSON file MUST include a `"family"` key whose value starts
  with `"keeper-"`. Tests in `tests/test_live_proof_artifacts.py` enforce this.

## Sanitization

Live-proof transcripts are emitted by `scripts/smoke/scenarios.py` and run
through `keeper-manifest export --sanitize` before commit. Tenant identifiers,
record UIDs, gateway hostnames, and credential blobs are redacted.

## Initial release

This directory ships with templates only. Full sanitized run transcripts are
not committed in the initial release; they will be added as live-smoke runs
land against the released CI tenant.
