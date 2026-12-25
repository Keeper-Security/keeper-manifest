---
description: Block hardcoded secrets before they reach Git.
---

# Pre-commit Hook

## Pre-commit hook - stop secrets before they reach Git

`keeper-manifest pre-commit` installs a git hook that intercepts hardcoded secrets in a commit and blocks it.

```bash
keeper-manifest pre-commit install
```

### What it does

* Scans staged changes for hardcoded secrets on `git commit`.
* Blocks the commit with exit code `1` if it finds one.
* Can draft a `keeper-vault.v1` manifest for a secret it finds, with `pre-commit emit-manifest`.

### Typical flow

```bash
keeper-manifest pre-commit install
git commit -m "add config"
```

If a secret is detected, the commit is refused. Move the value into KSM and reference it instead.

### Safety

* The hook refuses to overwrite a pre-existing hook it did not install.
* `pre-commit scan` invokes `git diff` with deterministic flags (`--no-pager`, `-c core.fsmonitor=false`, `--no-ext-diff`, `--no-textconv`, `--text`, `--no-color`, explicit `a/` and `b/` prefixes, and a `--` terminator), and rejects `--from`/`--to` values starting with `-`.
* Because `--text` inspects binary blobs as text (roughly 1.00× diff size for typical images), staged diffs above the 10 MiB scan limit fail closed with exit code `1`. Typical assets under ~9.96 MiB remain under the limit.
* Pair it with `migrate` to relocate secrets already in your codebase.

### Gotchas

* A hook is local to each clone.
* Also run secret scanning in CI for shared-branch protection.
