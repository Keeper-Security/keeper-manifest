# MSP Administrator - ACME topology + bootstrap

- **`acme-msp-topology.yaml`** - `msp-environment.v1` with three managed companies (HQ, West, East).
- **`acme-msp-admin-bootstrap.yaml`** - `msp-target-admin-bootstrap.v1` targeting **`acme-west`** with `admin@acme.com`.

## Commands

```bash
python3 -P -m keeper_manifest.cli validate acme-msp-topology.yaml
python3 -P -m keeper_manifest.cli plan acme-msp-topology.yaml --provider mock --json
python3 -P -m keeper_manifest.cli apply acme-msp-topology.yaml --provider mock --dry-run
```

Swap `--provider commander` only inside an authenticated MSP session once policy allows.

## Evidence

`evidence/` transcripts: validate `0`; mock `plan` / `apply --dry-run` exit `2` (pending mutations) for topology + bootstrap in this capture. Paths scrubbed to `<repo>/`.
