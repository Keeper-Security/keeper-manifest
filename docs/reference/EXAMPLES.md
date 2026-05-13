# Examples index

This document explains a Keeper Manifest capability, workflow, or maintenance boundary for first-time readers.

This repository ships **many YAML manifests** under `examples/` so you can copy a shape that matches your goal, run `keeper-manifest validate`, then iterate.

All files under `examples/**/*.yaml` are checked in CI: every one must pass **JSON Schema validation** (`tests/test_examples_validate.py`). Root-level `examples/*.yaml` are also run through **`keeper-manifest plan` with the mock provider** in CI so copy-paste samples stay compatible with the planner.

---

## Start here

| Goal | Start with | Command |
|------|------------|---------|
| Verify a keeperCMD run-dir in 5 minutes | [`examples/01-verify-existing-rundir/`](../../examples/01-verify-existing-rundir/) | `keeper-manifest import-from-keepercmd ... --dry-run --verbose` |
| Convert keeperCMD output to a Keeper Manifest manifest | [`examples/02-import-from-keepercmd/`](../../examples/02-import-from-keepercmd/) | `keeper-manifest import-from-keepercmd ... --output /tmp/keepercmd-imported.yaml --dry-run` |
| Compare rehearsal, dry-run, and apply boundaries | [`examples/03-rehearse-vs-apply/`](../../examples/03-rehearse-vs-apply/) | `keeper-manifest --provider mock plan /tmp/rehearsed-vault.yaml --json` |
| Smallest PAM stack (gateway + config) | [`QUICK_START.md`](../start/QUICK_START.md) — same YAML as README | `keeper-manifest --provider mock validate pam-minimal.yaml` |
| One vault login record | [`examples/vault/login-record.yaml`](../../examples/vault/login-record.yaml) | `keeper-manifest --provider mock validate examples/vault/login-record.yaml` |
| Full PAM lab shape | [`examples/pam/pam-environment.yaml`](../../examples/pam/pam-environment.yaml) | `keeper-manifest validate …` then `keeper-manifest --provider mock plan … --json` |
| MSP managed companies (schema / planning) | [`examples/msp/02-with-modules.yaml`](../../examples/msp/02-with-modules.yaml) | Validate + plan; live apply has tenant caveats — see [`MSP_FAMILY_DESIGN.md`](../families/MSP_FAMILY_DESIGN.md) |

---

## Browse by folder

| Folder | What it illustrates |
|--------|---------------------|
| [`examples/pam/`](../../examples/pam/) | PAM environment variants: extended resources, Terraform mapping notes, K8s ESO-related shapes |
| [`examples/vault/`](../../examples/vault/) | Vault L1 / sharing-oriented samples |
| [`examples/msp/`](../../examples/msp/) | MSP environment manifests |
| [`examples/templates/`](../../examples/templates/README.md) | Starter templates (minimal lab, AWS-style, enterprise-shaped) — read the README in that folder |
| [`examples/jit/`](../../examples/jit/), [`examples/rotation/`](../../examples/rotation/), [`examples/compliance/`](../../examples/compliance/), … | Policy and compliance-oriented families (many are **schema + plan** surfaces; live writes follow [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)) |

Root-level files such as [`examples/pamMachine.yaml`](../../examples/pamMachine.yaml) are intentionally **tiny** single-resource references.

---

## Terraform and other orchestrators

Keeper Manifest is **not** the Terraform Provider for Commander. It complements Terraform (and similar tools): Terraform often provisions cloud infrastructure and can inject secrets; Keeper Manifest describes **Keeper tenant intent** (PAM rows, vault records, markers) in YAML and runs `validate → plan → apply`.

- **Concepts:** [`TERRAFORM_INTEGRATION.md`](../integrations/TERRAFORM_INTEGRATION.md) — boundary table and day-2 workflow.
- **Bridge module:** [`terraform/README.md`](../../terraform/README.md) — wraps `keeper-manifest` from Terraform (`terraform/examples/acme-lab/` is a runnable sample layout).
- **Official Commander Terraform provider** (read secrets / manage some Keeper resources in Terraform state): [Terraform Registry — Keeper Security Commander provider](https://registry.terraform.io/providers/Keeper-Security/commander/latest/docs).

---

## Automated testing

Example YAML files are part of the regression suite (see `tests/test_examples_validate.py` and CI jobs `examples` / `examples-validate`). Feature-level behaviour is covered by thousands of **offline unit tests** under `tests/`; live tenant checks use the harness in `scripts/smoke/` when credentials are available ([`LIVE_TEST_RUNBOOK.md`](../operations/LIVE_TEST_RUNBOOK.md)).
