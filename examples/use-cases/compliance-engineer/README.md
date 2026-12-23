# Compliance Engineer - policy + Keeper Drive stub

Full **`compliance-bundle.v1`** / **`continuous-evidence-stream.v1`** schemas are absent from this lightweight checkout,
so this persona folder uses packaged substitutes that still validate offline:

- **`acme-compliance-policy.yaml`** - `keeper-policy.v1` password posture row (non-audit enforcement narrative).
- **`acme-drive-evidence-stub.yaml`** - empty `keeper-drive.v1` envelope for "evidence folder" discussions; apply remains preview/private.

## Commands

```bash
python3 -P -m keeper_manifest.cli validate acme-compliance-policy.yaml
python3 -P -m keeper_manifest.cli plan acme-compliance-policy.yaml --provider mock --json
python3 -P -m keeper_manifest.cli apply acme-compliance-policy.yaml --provider mock --dry-run
```

Repeat for the Keeper Drive stub - mock plan/apply stay `0` when no folders/files are declared.

## Evidence

Policy manifest: validate `0`, mock plan/dry-run `2` (pending Commander mutations). Drive stub: `plan` and `apply --dry-run` both `0`.
