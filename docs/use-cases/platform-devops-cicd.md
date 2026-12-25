---
description: Run Keeper changes through pull requests and CI.
---

# Platform / DevOps

## Platform / DevOps - Keeper changes as pull requests

**Who this is for:** platform and DevOps engineers who already run infrastructure as code.

**What you get:** every Keeper change becomes a reviewed diff. CI blocks bad changes before merge.

### The pattern

* **On pull request:** run `validate` and `plan`.
* **On merge to main:** review drift on a protected branch; run a separately
  approved live apply only with scoped credentials and an explicit target UID.

Use [Validation stages and exit codes](../reference/VALIDATION_STAGES.md) so pull requests, drift checks, and applies can branch predictably.

### GitHub Actions example

```yaml
name: keeper-manifest
on:
  pull_request:
permissions:
  contents: read

jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - uses: actions/setup-python@5fda3b95a4ea91299a34e894583c3862153e4b97
        with: {python-version: '3.11'}
      - run: pip install --require-hashes -r keeper-manifest-requirements.lock
      - run: keeper-manifest validate manifests/prod-pam.yaml
      - run: keeper-manifest plan manifests/prod-pam.yaml --provider mock
```

This pull-request job uses `mock` and receives no Keeper credentials. For live
drift checks, use the generated protected-branch workflow below; keep any
auto-approved apply behind a separate protected deployment environment.

### Generate CI config

Keeper Manifest can scaffold pipeline snippets for you:

```bash
keeper-manifest generate-workflow --help
keeper-manifest generate-workflow --platform github --manifest manifests/prod-pam.yaml
```

The credentialed generated job runs on `main` only and refuses to start without
a pinned folder UID, scoped KSM credentials, and a reviewed
`keeper-manifest-requirements.lock` containing exact versions and hashes. PR
validation should use `--provider mock` without live credentials.

There are also `generate-compose` and `generate-k8s-externalsecret` helpers for Docker and Kubernetes secret delivery.

### Keep secrets out of the pipeline

* Authenticate with KSM login.
* Fetch job secrets with a KSM integration for your CI platform.
* Add the pre-commit hook so hardcoded secrets never reach the repo.

See [Authentication](../start/LOGIN.md) and [Pre-commit Hook](../integrations/pre-commit-hook.md).

### Gotchas

* Pin the reviewed Keeper Manifest release and every dependency by hash in
  `keeper-manifest-requirements.lock`; confirm runtime versions with
  `keeper-manifest doctor`.
* Exit code `2` is normal for a pull request that intentionally changes state.
* Use `apply --dry-run` in staging before real `--auto-approve` applies.

### See also

* [GitHub Actions integration](../integrations/GITHUB_ACTIONS.md)
