---
title: Quick start
description: Get Keeper Manifest running in under three minutes on macOS, Linux, or Windows.
---

# Quick Start

Go from a clean terminal to your first live Keeper Manifest apply in under 3 minutes.

Need full install layouts or service-account login helpers? See [Installation](INSTALLATION.md) and [Authentication](LOGIN.md).

## 1. Install

Pick one installer (Python 3.11+):

```bash
# Isolated CLI (recommended — exposes both `keeper-manifest` and `keeper`):
uv tool install --with-executables-from keepercommander keeper-manifest

# Or with pip (inside a venv or user environment):
pip install keeper-manifest

# Or with pipx (--include-deps puts `keeper` on PATH):
pipx install --include-deps keeper-manifest
```

Verify:

```bash
keeper-manifest doctor
```

All rows should show **ok**.

## 2. One `keeper shell` session

Log in once, enable persistent login, create a folder, and copy its **22-character folder UID**:

```bash
keeper shell
```

Inside `keeper shell`:

```text
this-device persistent-login on
mkdir -uf my-first-project
ls -l -f
quit
```

Copy the 22-character UID printed next to `my-first-project`.

> **Where `config.json` is saved:** `keeper shell` writes `config.json` to `~/.keeper/config.json` **or** the current working directory. Keeper Manifest autodiscovers `~/.keeper/config.json` automatically. If `config.json` was saved elsewhere, set `KEEPER_CONFIG` to its absolute path (leading `/` on Linux/macOS, drive letter `C:\` or `D:\` on Windows).

## 3. Write your first manifest

Create `my-first-manifest.yaml`:

```yaml
schema: keeper-vault.v1

records:
  - uid_ref: rec.my-first-secret
    type: login
    title: "My First Secret"
    fields:
      - type: login
        value: ["admin@example.com"]
      - type: password
        generate: true
```

`generate: true` tells Keeper to mint a strong password at apply time. No secret goes in the file.

## 4. Preview offline (safe default)

```bash
keeper-manifest --provider mock plan my-first-manifest.yaml
```

`mock` runs against an empty in-memory tenant without touching your live vault, so it always shows creates. See [Provider Modes](../concepts/provider-modes.md).

## 5. Apply to your live Keeper vault

Set your 22-character folder UID (and `KEEPER_CONFIG` only if `config.json` is outside `~/.keeper/config.json`):

```bash
# macOS / Linux (bash / zsh)
export KEEPER_DECLARATIVE_FOLDER="<22-char-folder-uid>"
# Optional: export KEEPER_CONFIG="/abs/path/to/config.json"
```

```bat
:: Windows (cmd.exe)
set "KEEPER_DECLARATIVE_FOLDER=<22-char-folder-uid>"
:: Optional: set "KEEPER_CONFIG=D:\path\to\config.json"
```

```powershell
# Windows (PowerShell)
$env:KEEPER_DECLARATIVE_FOLDER = "<22-char-folder-uid>"
# Optional: $env:KEEPER_CONFIG = "D:\path\to\config.json"
```

Review the live plan, then apply interactively (type `yes` when prompted):

```bash
keeper-manifest plan my-first-manifest.yaml --provider commander
keeper-manifest apply my-first-manifest.yaml --provider commander
```

(`--folder-uid <uid>` is also accepted before or after `validate`, `plan`, `diff`, and `apply`.)

### In CI / unattended runs

Non-mock `--auto-approve` requires a saved plan artifact and its canonical SHA-256 digest (`plan_sha256` is printed on `plan --json` stdout; the `plan.json` file itself stores `origin_digest`):

```bash
keeper-manifest plan my-first-manifest.yaml --provider commander --json --out plan.json
keeper-manifest apply my-first-manifest.yaml --provider commander \
  --plan plan.json \
  --expected-plan-sha256 "<plan_sha256-from-stdout>" \
  --auto-approve
```

## 6. Handy day-1 commands

```bash
# Ad-hoc Commander passthrough (`--provider commander` MUST precede `keeper-run`):
keeper-manifest --provider commander keeper-run ls -l

# Live NHI audit (default `mock` returns 0 NHIs):
keeper-manifest audit nhi --provider commander
```

On Windows, `keeper-run` uses `shlex.split(..., posix=False)` to preserve backslashes.

### Hit an error?

- **Missing folder UID:** Live vault/sharing `validate --online`, `plan`, `diff`, and `apply` fail closed without an owned 22-character folder UID. Set `KEEPER_DECLARATIVE_FOLDER` or pass `--folder-uid <22-char-uid>` (copied from `ls -l -f` in `keeper shell`).
- **`records[].folder_ref` mismatch:** `records[].folder_ref` is a cross-family symbolic reference (`keeper-vault-sharing:folders:<uid_ref>`), **not** a 22-character Keeper folder UID or folder name. Use `KEEPER_DECLARATIVE_FOLDER` / `--folder-uid` to pin the live folder; see [Combining Manifest Families](../guides/COMBINING_FAMILIES.md).
- **`KEEPER_CONFIG` path rejected or login prompt:** Always pass an absolute path — leading `/` on macOS/Linux (`"/abs/path/to/config.json"`) or drive letter on Windows (`"D:\path\to\config.json"`). Surrounding whitespace and one pair of outer quotes are stripped automatically.
- **`audit nhi` returned 0 rows:** Default `--provider mock` queries an empty in-memory tenant. Re-run with `keeper-manifest audit nhi --provider commander`.

## Next steps

* Learn the model in [Concepts](../concepts/mental-model.md).
* Combine multiple families in [Combining Manifest Families](../guides/COMBINING_FAMILIES.md).
* Pick a role guide in [Use Cases](../use-cases/README.md).
* Explore family tiers in [Family maturity](../concepts/family-maturity.md).
