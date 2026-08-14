# Live-proof artifacts

Sanitized machine-readable transcripts of `keeper-manifest` runs against a real
Keeper tenant. These transcripts back `x-keeper-live-proof` annotations on schema files.

## Conventions

- File names: `<family>.<run-id>.<kind>.sanitized.json`, where:
  - `family` is the manifest family (e.g. `keeper-pam-environment.v1`).
  - `run-id` is an opaque short identifier for the smoke-matrix run.
  - `kind` distinguishes evidence types (`machine`, `rbi`, etc.).
- Templates: `<family>.sanitized.template.json` - structural shape with a
  top-level `"template": true` flag and no tenant data.
- Every sanitized JSON file MUST include a `"family"` key whose value starts
  with `"keeper-"`. Tests in `tests/test_live_proof_artifacts.py` enforce this.

## Sanitization

Live-proof transcripts are emitted by `scripts/smoke/scenarios.py` and run
through `keeper-manifest export --sanitize` before commit. Tenant identifiers,
record UIDs, gateway hostnames, and credential blobs are redacted.

## Initial release

This directory ships with templates plus sanitized evidence summaries. Full
machine-readable sanitized run transcripts will be added as live-smoke runs
land against the released CI tenant.

## Evidence summaries

| File | Scope |
|---|---|
| [`2026-06-03-lab-live-proof.md`](./2026-06-03-lab-live-proof.md) | Lab tenant evidence for vault-record-types plan, live test surfaces, enterprise online validate, workflow create/delete, and the SaaS rotation PAM-user gap. |
| [`2026-06-03-msp-live-proof.md`](./2026-06-03-msp-live-proof.md) | MSP tenant apply-level evidence for `msp-environment.v1` create/verify/surgical teardown, plus plan-level evidence for `msp-target-admin-bootstrap.v1`. |
| [`2026-07-08-commander-18.0.11-pedm-lab-smoke.md`](./2026-07-08-commander-18.0.11-pedm-lab-smoke.md) | PEDM / `epm-policy.v1` live add-list-delete pytest on a redacted lab tenant; Commander 18.0.11; auth-path split (KSM apply vs password plan discovery). |
| [`2026-07-08-commander-18.0.11-uss-lab-smoke.md`](./2026-07-08-commander-18.0.11-uss-lab-smoke.md) | USS / `keeper-secrets-sync.v1` live discovery pytest + plan on a redacted lab tenant; empty-list parsing + policy discovery hydration fixes. |
| [`2026-07-08-commander-18.0.11-uss-policy-smoke.md`](./2026-07-08-commander-18.0.11-uss-policy-smoke.md) | Short plan-only capture for `keeper-policy.v1` and `keeper-secrets-sync.v1` (superseded in detail by the USS + PEDM reports above). |
