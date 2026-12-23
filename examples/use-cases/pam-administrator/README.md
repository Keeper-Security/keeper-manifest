# PAM Administrator - ACME baseline

- **`acme-pam-baseline.yaml`** - `pam-environment.v1` gateway + configuration + bastion (`res.acme.bastion`).
- **`acme-jit-access.yaml`** - `jit-access.v1` policy bound to that bastion uid_ref.
- **`acme-rotation-policy.yaml`** - `rotation-policy.v1` nightly rotation intent.

## Commands

```bash
python3 -P -m keeper_manifest.cli validate acme-pam-baseline.yaml
python3 -P -m keeper_manifest.cli plan acme-pam-baseline.yaml --provider mock --json
python3 -P -m keeper_manifest.cli apply acme-pam-baseline.yaml --provider mock --dry-run
```

Repeat for the JIT and rotation files (separate schemas - one document per file).

## Evidence snapshot

Captured **2026-05-14** under `evidence/`: `validate*.txt` exit `0`; `plan*.json` / `apply-dry-run*.txt`
exit `2` for mock ("pending mutations") on the PAM / JIT / rotation manifests - expected for greenfield graphs.

See canonical filenames `validate.txt`, `plan.json`, `apply-dry-run.txt` (copied from the baseline run).
