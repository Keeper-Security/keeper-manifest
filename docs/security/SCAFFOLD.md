# SCAFFOLD — `docs/security/`

## Purpose

Security posture for Keeper Manifest: threat model, signature verification flow, and resource-limits audit.

## Files

| File | Role |
|---|---|
| `threat-model.md` | Trust boundaries, in-scope assets, attacker capabilities, and mitigations per surface (CLI, MCP server, WebUI, providers). |
| `minisign-integration-flow.md` | How signed-output bundles are produced, verified, and rotated; key-management notes. |
| `resource-limits-audit.md` | Bounds for plan/diff/apply operations (max manifest size, max records, IO timeouts) and where they are enforced. |
| `credential-handling.md` | Three-tier credential model (Tier 0 `generate: true`, Tier 1 sealed seed, Tier 2 `password_ksm_ref` / `*_env_ref`). Describes `--ack-sealed` apply gate, redaction allow-list for ref keys, and `keeper-manifest migrate` automation for legacy codebases. |

## Where new work lands

| Change | Land here |
|---|---|
| New attack vector or mitigation | extend `threat-model.md`; cross-link the test that proves the mitigation. |
| New signed artifact type | extend `minisign-integration-flow.md`; mirror in `../operations/output-contract-runbook.md`. |
| New resource limit | `resource-limits-audit.md` and the enforcement code; add a regression test in `tests/security/`. |

## Sibling pointers

- Parent: [`../reference/SCAFFOLD.md`](../reference/SCAFFOLD.md)
- Operations contract: [`../operations/output-contract-runbook.md`](../operations/output-contract-runbook.md)
- Security code: [`../../keeper_manifest/security/SCAFFOLD.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/keeper_manifest/security/SCAFFOLD.md)
- Security tests: [`../../tests/security/SCAFFOLD.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/tests/security/SCAFFOLD.md)
- Decisions: [`../adr/SCAFFOLD.md`](../adr/SCAFFOLD.md)

## Reasoning notes

The threat model is the load-bearing artefact for external review. Every "available" status in `threat-model.md` must point to runnable evidence (test, signed artefact, or runbook). Avoid promissory language; if a mitigation is partial, mark it so explicitly.
