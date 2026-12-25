# Continuous evidence stream (`continuous-evidence-stream.v1`)

> **Preview.** This family validates and plans offline. Check [Capability status](../capabilities/CAPABILITY_STATUS.md) before you rely on it.

`continuous-evidence-stream.v1` describes which reports to collect, how often, and where to store them.

## Example

```yaml
schema: continuous-evidence-stream.v1
name: acme-evidence
schedule: daily
storage:
  backend: s3
  bucket: acme-compliance-evidence
entries:
  - control_id: AC-2
    description: "Account management review"
    report: compliance-report
    evidence_file_prefix: ac-2-account-mgmt
```

## What works today

- `validate`, offline `plan`, and `apply --dry-run`, which prints the export instructions.
- A live apply is refused. Keeper Manifest does not run the schedule or upload files for you.

To collect evidence on a schedule now, run [`keeper-manifest bundle`](COMPLIANCE_BUNDLE.md) from CI and store its output.
