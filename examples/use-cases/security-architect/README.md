# Security Architect - refusal + pam rehearsal

- **`acme-refusal-pack.yaml`** - small `pam-environment.v1` graph for `keeper-manifest refusal`.

## Commands

```bash
python3 -P -m keeper_manifest.cli refusal acme-refusal-pack.yaml
python3 -P -m keeper_manifest.cli validate acme-refusal-pack.yaml
python3 -P -m keeper_manifest.cli plan acme-refusal-pack.yaml --provider mock --json
python3 -P -m keeper_manifest.cli apply acme-refusal-pack.yaml --provider mock --dry-run
```

## Evidence

`refusal-eval.txt` exit `0` (clean). `plan` / `apply --dry-run` exit `2` in the mock capture - pending PAM mutations.
