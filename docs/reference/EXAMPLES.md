# Examples index

This repository ships **many YAML manifests** under `examples/` so you can copy a shape that matches your goal, run `keeper-manifest validate`, then iterate.

All files under `examples/**/*.yaml` are checked in CI: every one must pass **JSON Schema validation** (`src/tests/test_examples_validate.py`). Root-level `examples/*.yaml` are also run through **`keeper-manifest plan` with the mock provider** in CI so copy-paste samples stay compatible with the planner.

---

## Start here

| Goal | Start with | Command |
|------|------------|---------|
| Verify a legacy migration run-dir in 5 minutes | [`examples/01-verify-existing-rundir/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/01-verify-existing-rundir/) | `keeper-manifest adopt ... --dry-run --verbose` |
| Convert legacy migration output to a Keeper Manifest manifest | [`examples/02-adopt-manifest/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/02-adopt-manifest/) | `keeper-manifest adopt ... --output /tmp/adopt-imported.yaml --dry-run` |
| Compare rehearsal, dry-run, and apply boundaries | [`examples/03-rehearse-vs-apply/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/03-rehearse-vs-apply/) | `keeper-manifest --provider mock plan /tmp/rehearsed-vault.yaml --json` |
| Smallest PAM stack | [`examples/templates/minimal-lab.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/templates/minimal-lab.yaml) | `keeper-manifest --provider mock validate examples/templates/minimal-lab.yaml` |
| One vault login record | [`examples/vault/login-record.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/vault/login-record.yaml) | `keeper-manifest --provider mock validate examples/vault/login-record.yaml` |
| Full PAM lab shape | [`examples/pam/pam-environment.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/pam/pam-environment.yaml) | `keeper-manifest validate ...` then `keeper-manifest --provider mock plan ... --json` |
| MSP managed companies (schema / planning) | [`examples/msp/02-with-modules.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/msp/02-with-modules.yaml) | Validate + plan; live apply has tenant caveats - see [Capability status](../capabilities/CAPABILITY_STATUS.md) |

---

## Browse by folder

| Folder | What it illustrates |
|--------|---------------------|
| [`examples/pam/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/pam/) | PAM environment variants: extended resources, Terraform mapping notes, K8s ESO-related shapes |
| [`examples/vault/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/vault/) | Vault L1 / sharing-oriented samples |
| [`examples/msp/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/msp/) | MSP environment manifests |
| [`examples/templates/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/templates/README.md) | Starter templates (minimal lab, AWS-style, enterprise-shaped) - read the README in that folder |
| [`examples/jit/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/jit/), [`examples/rotation/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/rotation/), [`examples/compliance/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/compliance/), ... | Policy and compliance-oriented families (many are **schema + plan** surfaces; live writes follow [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)) |

Root-level files such as [`examples/pamMachine.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/pamMachine.yaml) are intentionally **tiny** single-resource references.

---

## Live-smoke reference set

These examples mirror the lab smoke harness. They are useful when you want the smallest manifest that still maps to a real Commander/PAM path.

| Scenario | Example | Offline command |
|---|---|---|
| PAM machine | [`examples/pamMachine.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/pamMachine.yaml) | `keeper-manifest --provider mock plan examples/pamMachine.yaml` |
| PAM database | [`examples/pamDatabase.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/pamDatabase.yaml) | `keeper-manifest --provider mock plan examples/pamDatabase.yaml` |
| PAM directory | [`examples/pamDirectory.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/pamDirectory.yaml) | `keeper-manifest --provider mock plan examples/pamDirectory.yaml` |
| PAM remote browser | [`examples/pamRemoteBrowser.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/pamRemoteBrowser.yaml) | `keeper-manifest --provider mock plan examples/pamRemoteBrowser.yaml` |
| Full PAM lab shape | [`examples/pam/pam-environment.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/pam/pam-environment.yaml) | `keeper-manifest --provider mock plan examples/pam/pam-environment.yaml --json` |

Live smoke stays opt-in because it mutates a tenant. Lab owners can run `python3 scripts/smoke/smoke.py --dry-run --profile lab --log-level INFO` first, then `python3 scripts/smoke/smoke.py --profile lab --log-level INFO` after confirming the Keeper lab credentials and lab tunnel are ready. The sanitized 2026-05-26 result is in [`LIVE_TEST_RESULTS.md`](../capabilities/LIVE_TEST_RESULTS.md).

---

## Terraform and other coordination tools

Keeper Manifest is **not** the Terraform Provider for Commander. It complements Terraform (and similar tools): Terraform often provisions cloud infrastructure and can inject secrets; Keeper Manifest describes **Keeper tenant intent** (PAM rows, vault records, markers) in YAML and runs `validate → plan → apply`.

- **Concepts:** [`TERRAFORM_INTEGRATION.md`](../integrations/TERRAFORM_INTEGRATION.md) - boundary table and day-2 workflow.
- **Bridge module:** [`integrations/terraform/README.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/integrations/terraform/README.md) - wraps `keeper-manifest` from Terraform (`integrations/terraform/examples/acme-lab/` is a runnable sample layout).
- **Official Commander Terraform provider** (create and manage Keeper enterprise, MSP, and sharing resources in Terraform): [Terraform Registry - Keeper Security Commander provider](https://registry.terraform.io/providers/Keeper-Security/commander/latest/docs).

---

## Automated testing

Example YAML files are part of the regression suite (see `src/tests/test_examples_validate.py` and CI jobs `examples` / `examples-validate`). Feature-level behaviour is covered by thousands of **offline unit tests** under `src/tests/`; live tenant checks use the harness in `scripts/smoke/` when credentials are available ([Testing notes](../operations/testing.md)).
