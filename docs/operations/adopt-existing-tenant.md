---
description: Export, review, and import live resources under manifest management.
---

# Adopt an Existing Tenant

## Adopt an existing tenant - you do not have to start over

If you already have a Keeper tenant full of hand-made records, gateways, and PAM configs, you do not rebuild it. You turn it into manifests and adopt it.

```
export        →   edit / review   →   import
(tenant → YAML)   (in Git)            (adopt live records, write ownership markers)
```

`discover` helps you find what is not under management yet.

### Step 1 - turn your live tenant or PAM JSON into manifests

**Whole-tenant export (Python-only in this release):** write read-only manifests without secret values into a clean directory for vault, PAM, sharing, KSM, enterprise, and MSP families:

```bash
keeper-manifest --provider commander export --tenant -o manifests/adopted/
```

Or export a single Commander-shaped PAM project JSON into a manifest (credential values are redacted to `generate: true`):

```bash
keeper-manifest export project.json -o manifests/prod-pam.yaml
```

Options:

* `--name NAME` - manifest name.
* `-o, --output FILE` - write YAML to a file.
* `--split-sealed` - produce a commit-safe file and a one-time seed file.

```bash
keeper-manifest export project.json --split-sealed -o manifests/prod-pam.yaml
```

### Step 2 - review and validate

```bash
keeper-manifest validate manifests/prod-pam.yaml
keeper-manifest --provider commander validate manifests/prod-pam.yaml --online
```

### Step 3 - adopt the live records

`import` records ownership of existing live objects that match your manifest (or every manifest in a folder) across vault, PAM, sharing, KSM, enterprise, and MSP (**ownership-only; Python-only in this release**). It changes nothing else:

```bash
keeper-manifest --provider commander import manifests/adopted/ --dry-run
keeper-manifest --provider commander import manifests/adopted/
```

Rust `v0.2.0` (`keeper-manifest-rs`) does not yet implement whole-tenant `export --tenant` or 6-family `import`.

`import` accepts `--auto-approve` and `--dry-run`. It does not take `--uid-ref`.

> Use `import` for everyday adoption of existing live records. `adopt` is a separate command for ingesting an external migration run directory.

### Finding what is not managed yet

`discover` converts a previously exported, live-shaped PAM JSON file into manifest stubs. It runs offline with the mock provider; it does not scan a live tenant. Export your PAM project first using the Commander export workflow.

```bash
keeper-manifest --provider mock discover --input project.json --output manifests/unmanaged-stubs.yaml
```

### The whole flow

```bash
keeper-manifest export project.json -o manifests/prod-pam.yaml
keeper-manifest --provider mock discover --input project.json --output manifests/unmanaged-stubs.yaml
keeper-manifest --provider commander import manifests/prod-pam.yaml --dry-run
keeper-manifest --provider commander import manifests/prod-pam.yaml
keeper-manifest --provider commander plan manifests/prod-pam.yaml
```

### Gotchas

* Nothing changes until you run `import`.
* `--split-sealed` seed files hold real secrets. Use them once, then delete them.
* Ownership markers define the boundary of management.

### See also

* [Snapshot](../start/snapshot-existing-tenant.md)
* [Migrate](../start/MIGRATION.md)
