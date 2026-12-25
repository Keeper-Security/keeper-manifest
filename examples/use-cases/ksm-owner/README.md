# KSM Owner - ACME automation app

- **`acme-ksm-apps.yaml`** - `keeper-ksm.v1` app, record shares, token, and config output paths using ACME uid_refs.

## Commands

```bash
python3 -P -m keeper_manifest.cli validate acme-ksm-apps.yaml
python3 -P -m keeper_manifest.cli plan acme-ksm-apps.yaml --provider mock --json
python3 -P -m keeper_manifest.cli apply acme-ksm-apps.yaml --provider mock --dry-run
```

`bootstrap-ksm` CLI help (no live tenant) is captured in `evidence/bootstrap-help.txt`.

## Evidence

Mock `plan` / `apply --dry-run` exit `2` in this capture - the graph proposes creates against an empty mock inventory.
