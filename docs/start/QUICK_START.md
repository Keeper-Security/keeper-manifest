---
title: Quick start
description: Get Keeper Manifest running in under five minutes.
---

# Quick Start

Get Keeper Manifest running in under 5 minutes.

Need installation or login details first? See [Installation and Setup](INSTALLATION.md) and [Authentication](LOGIN.md).

## 1: Install

```bash
uv tool install --with-executables-from keepercommander keeper-manifest
```

If that package is not available in your environment yet, install from a source checkout - see [Installation](INSTALLATION.md).

Verify:

```bash
keeper-manifest doctor
```

All rows should show **ok**.

### 2: Log in to your Keeper account

```bash
keeper shell
```

Log in with your email and master password, then type `quit`.

### 3: Write your first manifest

Create a file called `my-first-manifest.yaml`:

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

`generate: true` means Keeper creates a strong password at apply time. Nothing sensitive goes in the file.

### 4: Preview the changes

```bash
keeper-manifest --provider mock plan my-first-manifest.yaml
```

You will see a table showing what would be created. Nothing has changed yet. Note: with `--provider mock` the plan runs against an empty in-memory tenant, so it always shows creates. The apply step in the next section shows the real diff against your live tenant.

`mock` is the safe default. It validates structure without touching your tenant. See [Provider Modes](../concepts/provider-modes.md).

### 5: Pin an owned folder UID and apply

Live vault discovery and apply require an explicit owned folder UID so Keeper Manifest never selects a folder by name. Create or look up a folder UID in Commander first:

```bash
keeper shell
# Inside keeper shell:
mkdir -uf my-first-project
ls -l
quit
```

Pin that 22-character folder UID via `KEEPER_DECLARATIVE_FOLDER` (or `--folder-uid`, accepted before or after `plan`/`apply`), set `KEEPER_CONFIG` if `keeper shell` saved `config.json` outside `~/.keeper/config.json`, generate a saved plan, and apply it with the returned SHA-256 digest:

```bash
export KEEPER_DECLARATIVE_FOLDER="<22-char-folder-uid>"
# If keeper shell saved config.json outside ~/.keeper/config.json:
# export KEEPER_CONFIG="/path/to/config.json"
keeper-manifest --provider commander plan --json --out plan.json my-first-manifest.yaml
keeper-manifest --provider commander apply --plan plan.json \
  --expected-plan-sha256 "<sha256-printed-by-plan>" \
  my-first-manifest.yaml
```

For ad-hoc Commander passthrough commands, place `--provider commander` before `keeper-run` and pass arguments unquoted:

```bash
keeper-manifest --provider commander keeper-run ls -l
```

For interactive confirmation without a saved plan, omit `--plan` / `--expected-plan-sha256`, review the displayed plan, and type `yes`. Open your Keeper Vault. "My First Secret" is now inside your pinned folder.

### Next steps

* Learn the model in [Concepts](../concepts/mental-model.md).
* Pick a path in [Use Cases](../use-cases/README.md).
* Managing PAM instead of vault records? See [PAM administrator](../use-cases/pam-administrator.md).
* Explore family tiers in [Family maturity](../concepts/family-maturity.md).
