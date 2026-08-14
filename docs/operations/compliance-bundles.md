---
description: Generate auditor-ready evidence bundles from manifest definitions.
---

# Compliance Bundles

## Compliance bundles - auditor-ready evidence in one command

`keeper-manifest bundle` turns a `compliance-bundle.v1` manifest into a structured evidence directory.

```bash
keeper-manifest bundle acme-soc2-bundle.yaml --output-dir ./evidence-2026Q3
```

### What it does

You describe which evidence you need in a manifest. `bundle` runs the underlying read-only reports and writes structured JSON files into an output directory.

### Preview first

```bash
keeper-manifest bundle acme-soc2-bundle.yaml --dry-run
```

### Options

| Option             | Meaning                                           |
| ------------------ | ------------------------------------------------- |
| `--dry-run`        | Show what would be generated                      |
| `--output-dir DIR` | Override the output directory set in the manifest |

### Related compliance profiles

* `cmmc-profile.v1` - CMMC mapping report.
* `dora-profile.v1` - DORA mapping report.
* `continuous-evidence-stream.v1` - scheduled export pattern.

### Gotchas

* Bundles generate evidence. They do not write attestation records.
* Report data is redacted and safe to share.
* Keep bundle manifests in Git so evidence stays reproducible.
