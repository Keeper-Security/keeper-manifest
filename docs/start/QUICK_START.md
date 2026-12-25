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

This installs `keeper-manifest` and the `keeper` command from Keeper Commander, which you need in the next step. If you do not use `uv`, run `pip install keeper-manifest` in a virtual environment. See [Installation](INSTALLATION.md).

Verify:

```bash
keeper-manifest doctor
```

The Python, `keepercommander`, and version rows should show **ok**. Rows marked `unset`, `off`, or `optional` are fine.

## 2: Log in to your Keeper account

```bash
keeper shell
```

Log in with your email and master password. Then register this device so later commands can reuse the login, and type `quit`:

```text
this-device register
this-device persistent-login on
quit
```

If your organization blocks persistent login, set the environment variables in [Authentication](LOGIN.md) instead.

## 3: Write your first manifest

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

## 4: Preview the changes

```bash
keeper-manifest plan my-first-manifest.yaml --provider mock
```

You will see a table showing what would be created. Nothing has changed yet. Note: with `--provider mock` the plan runs against an empty in-memory tenant, so it always shows creates. To see the real difference before you apply, run the same command with `--provider commander`.

The command exits with code `2` when there are changes to make. That is expected.

`mock` is the safe default. It validates structure without touching your tenant. See [Provider Modes](../concepts/provider-modes.md).

## 5: Apply to your account

```bash
keeper-manifest apply my-first-manifest.yaml --provider commander
```

Review the plan and type `yes` to confirm. Open your Keeper Vault. "My First Secret" is now there.

## Next steps

* Not sure this is the right tool? See [Which Tool When](../integrations/WHICH_TOOL_WHEN.md).
* Learn the model in [Concepts](../concepts/mental-model.md).
* Pick a path in [Use Cases](../use-cases/README.md).
* Managing PAM instead of vault records? See [PAM administrator](../use-cases/pam-administrator.md).
* Explore family tiers in [Family maturity](../concepts/family-maturity.md).
