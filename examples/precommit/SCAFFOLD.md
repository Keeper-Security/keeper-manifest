# SCAFFOLD — `examples/precommit/`

## Purpose

Sample artefacts for the `keeper-manifest pre-commit` workflow (Capability 5). Used as a documentation reference and as input to validate-only tests.

## Files

| File | Role |
|---|---|
| `sample-finding.yaml` | Skeleton manifest emitted by `keeper-manifest pre-commit emit-manifest`. Two `keeper-vault.v1` records demonstrating the standard remediation pattern (replace literal → store in Keeper → reference via KSM notation). |

## How to use

```bash
keeper-manifest validate examples/precommit/sample-finding.yaml
```

For the full pre-commit flow:

```bash
keeper-manifest pre-commit install
keeper-manifest pre-commit scan
keeper-manifest pre-commit emit-manifest > my-finding.yaml
```

## Where to land new work

| Change | Land here |
|---|---|
| New finding pattern example | new `<pattern>-finding.yaml` file; reference from `docs/integrations/PRE_COMMIT_INTERCEPT.md`. |
| New remediation guidance | comment block at the top of the example file; do not embed in source code. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Pre-commit subpackage: [`../../keeper_manifest/cli/_precommit/SCAFFOLD.md`](../../keeper_manifest/cli/_precommit/SCAFFOLD.md)
- Pre-commit doc: [`../../docs/integrations/PRE_COMMIT_INTERCEPT.md`](../../docs/integrations/PRE_COMMIT_INTERCEPT.md)

## Reasoning notes

Examples here are intentionally `validate`-only — they cannot apply because the secret values are placeholders. This keeps the corpus safe to commit while still proving the schema is wired up correctly.
