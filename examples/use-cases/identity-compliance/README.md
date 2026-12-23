# Identity / Compliance - enterprise + SCIM

- **`acme-enterprise.yaml`** - `keeper-enterprise.v1` node / user / role / team slice.
- **`acme-scim.yaml`** - `keeper-scim.v1` with **`source: record`** push endpoint (matches offline fixtures).

## Commands

```bash
python3 -P -m keeper_manifest.cli validate acme-enterprise.yaml
python3 -P -m keeper_manifest.cli plan acme-enterprise.yaml --provider mock --json
python3 -P -m keeper_manifest.cli apply acme-enterprise.yaml --provider mock --dry-run
```

Repeat for `acme-scim.yaml`.

## Evidence

Validate exit `0`. Mock plan / dry-run exit `2` for both manifests in this capture (pending mutations).
