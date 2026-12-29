# Manifests in the Vault - author-once / edit-anywhere

This example shows how to store Keeper Manifest YAML documents as
clear-text records in the Keeper Vault, edit them in place via the Web
Vault UI, and pull the live YAML back to disk.

The full family contract lives in
[`docs/families/keeper-manifest-spec.v1.md`](../../../docs/families/keeper-manifest-spec.v1.md).

## Files

- [`specs.yaml`](./specs.yaml) - two spec entries (an `ai-token.v1`
  policy and a `rotation-policy.v1` policy) that the family will store
  as two records in your Keeper Vault.

## Try it offline

```bash
# Schema validation
keeper-manifest validate examples/use-cases/manifests-in-vault/specs.yaml

# Plan against the in-memory mock provider
keeper-manifest plan examples/use-cases/manifests-in-vault/specs.yaml \
    --provider mock

# Apply against the mock provider (deterministic, no network)
keeper-manifest apply examples/use-cases/manifests-in-vault/specs.yaml \
    --provider mock --dry-run
```

## Pull live YAML back

After applying against a live tenant and editing the `manifest_yaml`
field in the Vault browser:

```bash
keeper-manifest pull examples/use-cases/manifests-in-vault/specs.yaml \
    --provider commander --json
```

For live `--provider commander` runs, pin an owned 22-character folder UID via `KEEPER_DECLARATIVE_FOLDER` or `--folder-uid`, and set `KEEPER_CONFIG` (leading `/` on POSIX, drive letter on Windows) if `config.json` is outside `~/.keeper/config.json`. See [`../README.md`](../README.md).

The command writes each entry's live YAML body to its declared
`source_path`. Drift versus the manifest's pinned SHA-256 is logged
WARN (not error - the operator may have intentionally edited).

## How operators read the Vault browser surface

Each record's title shows up in the operator's vault tree (default
folder name: `keeper-manifest-specs`). Clicking the record reveals:

- a multiline `manifest_yaml` field with the full YAML body -
  edit-in-place via the textarea;
- text fields `manifest_family`, `source_path`, `sha256`,
  `last_synced` - the metadata that ``keeper-manifest pull`` reads
  back;
- the standard ownership marker custom field - same convention every
  other Keeper Manifest family uses, so existing audit tooling
  recognises the records as managed.

## Lock composition

Locks compose with the family the same way they do everywhere else.
The family-level `lock:` block seals every entry; a per-entry
`lock:` block overrides for one record. See the family brief for the
full surface.
