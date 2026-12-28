# Snapshotting an Existing Keeper Tenant

This note is the pragmatic **day-zero** playbook: capture what already exists inside Keeper (especially Keeper PAM), express it as Keeper Manifest YAML, iterate safely, then promote changes through `plan`/`apply`.

## 1 - Capture Commander-shaped PAM JSON

When you lack a live export, rehearse the CLI loop against [`examples/use-cases/pam-administrator/acme-pam-baseline.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/pam-administrator/acme-pam-baseline.yaml) (and sibling persona folders under [`examples/use-cases/`](../use-cases/README.md)) so path handling and exit codes match this documentation before you point at production JSON.

Export or synthesize `pam-project.json` from an authenticated Keeper Commander session connected to the right enterprise or managed-company scope. Keeper Manifest assumes the canonical shape consumed by [`src/keeper_manifest/core/normalize.py`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper_manifest/core/normalize.py). If your Commander drop lacks `pam project export`, rely on synthesized inventory paths summarized in [`../capabilities/COMMANDER_COVERAGE.md`](../capabilities/COMMANDER_COVERAGE.md).

## 2 - Produce declarative YAML

```
python3 -P -m keeper_manifest.cli export pam-project.json -o current-state.yaml
```

`export` always renders YAML (`--format` flags are unnecessary). Inspect `current-state.yaml` in Git; redact tenant-specific identifiers before committing outside trusted systems.

## 3 - Isolate unmanaged adoption skeletons (optional adoption prep)

```
python3 -P -m keeper_manifest.cli discover --input pam-project.json -o unmanaged.yaml
```

`discover` never queries Commander alone - it parses the JSON offline and skips rows that already bear Keeper Manifest ownership markers (`manager` metadata).

## 4 - Adoption dry-run (`import`)

`import` attaches ownership markers to matching live rows after prompts (or `--auto-approve` only when policy allows):

```
python3 -P -m keeper_manifest.cli import current-state.yaml --dry-run
python3 -P -m keeper_manifest.cli import current-state.yaml
```

Treat `--dry-run` as mandatory rehearsal for production tenants.

## 5 - Schema + graph validation

```
python3 -P -m keeper_manifest.cli validate current-state.yaml
```

Add `--online --provider commander` when you require live diff smoke tests against Commander inventory (see `--help` for stage coverage).

## 6 - Mutation loop with guardrails

Edit the YAML (titles, JIT JSON, SaaS payloads, MSP rows, vault pointers). Then rerun:

```
python3 -P -m keeper_manifest.cli validate current-state.yaml --provider commander --online
python3 -P -m keeper_manifest.cli plan current-state.yaml --provider commander --json
python3 -P -m keeper_manifest.cli apply current-state.yaml --provider commander --dry-run
python3 -P -m keeper_manifest.cli plan current-state.yaml --provider commander --json --out plan.json
python3 -P -m keeper_manifest.cli apply current-state.yaml --provider commander --plan plan.json --expected-plan-sha256 <plan_sha256> --auto-approve
```

Interpret exit codes via [`../reference/VALIDATION_STAGES.md`](../reference/VALIDATION_STAGES.md). Capability skips return exit `5` with `next_action` text pointing to [`../capabilities/CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md).

## FAQ - `discover --provider commander` errors

Seeing `keeper-manifest discover does not query Commander directly` is **expected**. Export JSON first (`keeper_manifest export` prerequisites), then rerun discover against the `--input` file. This guard prevents partial scans that omit ownership marker context.

## Where this plugs into personas

Broad guidance continues in [`../use-cases/README.md`](../use-cases/README.md) - pick the persona that matches your organisational hat (MSP, Vault, Compliance, AI, etc.). Each persona reiterates the honest slice of Keeper Manifest that applies beyond PAM snapshots.
