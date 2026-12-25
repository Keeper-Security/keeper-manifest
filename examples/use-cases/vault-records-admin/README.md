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

## Evidence

Per-file transcripts under `evidence/`. Canonical `validate.txt` / `plan.json` / `apply-dry-run.txt` follow the **sharing** manifest.
