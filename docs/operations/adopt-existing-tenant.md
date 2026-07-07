---
description: Export, review, and import live resources under manifest management.
---

# Adopt an Existing Tenant

## Adopt an existing tenant — you do not have to start over

If you already have a Keeper tenant full of hand-made records, gateways, and PAM configs, you do not rebuild it. You turn it into manifests and adopt it.

```
export        →   edit / review   →   import
(tenant → YAML)   (in Git)            (adopt live records, write ownership markers)
```

`discover` helps you find what is not under management yet.

### Step 1 — turn your live PAM into a manifest

Export a Commander-shaped PAM project JSON into a manifest. Credential values are redacted to `generate: true`.

```bash
keeper-manifest export project.json -o manifests/prod-pam.yaml
```

Options:

* `--name NAME` — manifest name.
* `-o, --output FILE` — write YAML to a file.
* `--split-sealed` — produce a commit-safe file and a one-time seed file.

```bash
keeper-manifest export project.json --split-sealed -o manifests/prod-pam.yaml
```

### Step 2 — review and validate

```bash
keeper-manifest validate manifests/prod-pam.yaml
keeper-manifest --provider commander validate manifests/prod-pam.yaml --online
```

### Step 3 — adopt the live records

`import` finds live records that match your manifest and writes ownership markers.

```bash
keeper-manifest --provider commander import manifests/prod-pam.yaml --dry-run
keeper-manifest --provider commander import manifests/prod-pam.yaml
```

`import` accepts `--auto-approve` and `--dry-run`. It does not take `--uid-ref`.

> Use `import` for everyday adoption of existing live records. `adopt` is a separate command for ingesting an external migration run directory.

### Finding what is not managed yet

`discover` scans the live tenant for unmanaged PAM resources and emits ready-to-edit manifest stubs.

```bash
keeper-manifest discover -o manifests/unmanaged-stubs.yaml
keeper-manifest discover --resource-types pamMachine,pamDatabase --json
```

### The whole flow

```bash
keeper-manifest export project.json -o manifests/prod-pam.yaml
keeper-manifest discover -o manifests/unmanaged-stubs.yaml
keeper-manifest --provider commander import manifests/prod-pam.yaml --dry-run
keeper-manifest --provider commander import manifests/prod-pam.yaml
keeper-manifest --provider commander plan manifests/prod-pam.yaml
```

### Gotchas

* Nothing changes until you run `import`.
* `--split-sealed` seed files hold real secrets. Use them once, then delete them.
* Ownership markers define the boundary of management.

### See also

* [Snapshot](../command-reference/snapshot)
* [Migrate](../command-reference/migrate)
