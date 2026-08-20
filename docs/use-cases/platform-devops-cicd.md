---
description: Run Keeper changes through pull requests and CI.
---

# Platform / DevOps

## Platform / DevOps - Keeper changes as pull requests

**Who this is for:** platform and DevOps engineers who already run infrastructure as code.

**What you get:** every Keeper change becomes a reviewed diff. CI blocks bad changes before merge.

### The pattern

* **On pull request:** run `validate` and `plan`.
* **On merge to main:** run `apply --auto-approve` against the real tenant.

Use [Validation stages and exit codes](../reference/VALIDATION_STAGES.md) so pull requests, drift checks, and applies can branch predictably.

### GitHub Actions example

```yaml
name: keeper-manifest
on:
  pull_request:
  push:
    branches: [main]

jobs:
  plan:
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: uv pip install 'keeper-manifest==X.Y.Z'
      - run: keeper-manifest validate manifests/prod-pam.yaml
      - run: keeper-manifest plan manifests/prod-pam.yaml --provider mock

  apply:
    if: github.event_name == 'push'
    runs-on: ubuntu-latest
    env:
      KEEPER_MANIFEST_KSM_CONFIG: ${{ secrets.KSM_CONFIG }}
      KEEPER_MANIFEST_KSM_CREDS_RECORD_UID: ${{ secrets.KSM_CREDS_UID }}
    steps:
      - uses: actions/checkout@v4
      - run: uv pip install 'keeper-manifest==X.Y.Z'
      - run: keeper-manifest apply manifests/prod-pam.yaml --provider commander --auto-approve
```

The pull request job uses `mock`. No credentials. No risk. The merge job uses KSM-backed authentication.

### Generate CI config

Keeper Manifest can scaffold pipeline snippets for you:

```bash
keeper-manifest generate-workflow --help
```

There are also `generate-compose` and `generate-k8s-externalsecret` helpers for Docker and Kubernetes secret delivery.

### Keep secrets out of the pipeline

* Authenticate with KSM login.
* Use `run` to inject `ksm://` references into job environments.
* Add the pre-commit hook so hardcoded secrets never reach the repo.

See [Authentication](../start/LOGIN.md) and [Pre-commit Hook](../integrations/pre-commit-hook.md).

### Gotchas

* Pin the Keeper Manifest release you validated in CI; use its `pyproject.toml` Commander dependency and confirm runtime versions with `keeper-manifest doctor`.
* Exit code `2` is normal for a pull request that intentionally changes state.
* Use `apply --dry-run` in staging before real `--auto-approve` applies.

### See also

* [GitHub Actions integration](../integrations/GITHUB_ACTIONS.md)
