---
description: Block hardcoded secrets before they reach Git.
---

# Pre-commit Hook

## Pre-commit hook — stop secrets before they reach Git

`keeper-manifest pre-commit` installs a git hook that intercepts hardcoded secrets in a commit and blocks it.

```bash
keeper-manifest pre-commit install
```

### What it does

* Scans staged changes for hardcoded secrets on `git commit`.
* Blocks the commit with exit code `1` if it finds one.
* Can emit a `precommit-secret-policy.v1` policy.

### Typical flow

```bash
keeper-manifest pre-commit install
git commit -m "add config"
```

If a secret is detected, the commit is refused. Move the value into KSM and reference it instead.

### Safety

* The hook refuses to overwrite a pre-existing hook it did not install.
* Pair it with `migrate` to relocate secrets already in your codebase.

### Gotchas

* A hook is local to each clone.
* Also run secret scanning in CI for shared-branch protection.
