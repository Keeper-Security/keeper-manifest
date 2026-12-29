---
description: Choose the backend Keeper Manifest runs against.
---

# Provider Modes

## Provider modes - where your changes run

Every Keeper Manifest command runs against a **provider**. Same manifest, different backend. Choose with `--provider` or the `KEEPER_MANIFEST_PROVIDER` environment variable.

![Choose mock, commander, or service provider mode](../assets/keeper-manifest-provider-mode-decision.svg)

Read [Mental Model](mental-model.md) first if you want the bigger picture.

### Happy path

#### `mock` (default) - safe sandbox

Simulates a Keeper tenant entirely in memory. No network, no credentials, nothing touched.

```bash
keeper-manifest plan my-setup.yaml --provider mock
keeper-manifest apply my-setup.yaml --provider mock
```

Use it for learning, writing manifests, and CI checks that do not need the real tenant. If a command works in `mock`, your YAML is structurally sound.

#### `commander` - your real tenant

Wraps [Keeper Commander](https://docs.keeper.io/en/keeperpam/commander-cli) to make real changes. Requires a logged-in Keeper session.

```bash
export KEEPER_DECLARATIVE_FOLDER="<22-char-folder-uid>"
keeper-manifest plan --provider commander --json --out plan.json my-setup.yaml
keeper-manifest apply --provider commander --folder-uid "$KEEPER_DECLARATIVE_FOLDER" --plan plan.json --expected-plan-sha256 <plan_sha256> --auto-approve my-setup.yaml
```

Use it for real applies from your desktop. Start with [Authentication](../start/LOGIN.md).

### Advanced: Service Mode

`service` talks to a running Commander Service Mode daemon over HTTP. It supports a narrower, verified subset of basic record CRUD in an explicit folder. Credentials, PAM configuration/gateway lifecycle, relationships and advanced settings require `commander`. See [Service Mode limits](../capabilities/COMMANDER_SERVICE_MODE.md).

```bash
export KEEPER_MANIFEST_PROVIDER=service
keeper-manifest --folder-uid FOLDER_UID plan basic-records.yaml
```

Use it only when that daemon is already part of your setup.

> Service mode uses one API key against one session. It is not a multi-tenant control plane, and per-customer credential scoping is not available today.

Authentication for service mode lives with the daemon. For CI and headless login patterns, see [Authentication](../start/LOGIN.md).

### Which do I pick?

```
Just trying it / CI structural check?  → mock
Making real changes from my machine?    → commander
A Commander daemon is already running?  → service
```

### Gotchas

* `mock` is the default. If a real apply did nothing, check `--provider commander`.
* Not every family is fully writable through Commander yet.
* Unsupported capabilities show up as **conflicts** in the plan instead of failing silently.

Next: use [Quick Start](../start/QUICK_START.md) for a first run, or go to [GitHub Actions integration](../integrations/GITHUB_ACTIONS.md) for automation.
