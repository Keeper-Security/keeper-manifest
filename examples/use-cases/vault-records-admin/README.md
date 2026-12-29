# Vault / Records Admin - sharing + login records

- **`acme-vault-sharing.yaml`** - `keeper-vault-sharing.v1` shared folder + grantees (`alice@acme.com`, `bob@acme.com`).
- **`acme-vault-records.yaml`** - `keeper-vault.v1` login rows referencing `keeper-vault-sharing:folders:acme.sf.devops`.

## Commands

Validate / plan / apply the sharing manifest **before** records if you mirror Commander ordering in live runs.
Offline CLI accepts either order.

```bash
python3 -P -m keeper_manifest.cli validate acme-vault-sharing.yaml
python3 -P -m keeper_manifest.cli plan acme-vault-sharing.yaml --provider mock --json
python3 -P -m keeper_manifest.cli apply acme-vault-sharing.yaml --provider mock --dry-run
```

For live `--provider commander` runs, pin your 22-character owned folder UID via `KEEPER_DECLARATIVE_FOLDER` or `--folder-uid` (distinct from `records[].folder_ref`, which is the symbolic cross-family reference `keeper-vault-sharing:folders:<uid_ref>`), and set `KEEPER_CONFIG` if `config.json` is outside `~/.keeper/config.json`. See [`../README.md`](../README.md) for POSIX/Windows examples and saved-plan `apply`.

## Evidence

Per-file transcripts under `evidence/`. Canonical `validate.txt` / `plan.json` / `apply-dry-run.txt` follow the **sharing** manifest.
