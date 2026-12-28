---
description: Inspect apply audit logs and verify migration run directories.
---

# Audit & Verify

## Audit & verify - prove what happened

Two forensic helpers: `audit` explains past apply logs, and `verify` checks the integrity of a migration run directory.

> For how audited changes tie into secret safety, see Security.

### `audit` - explain the apply log

Every apply writes a hash-chained audit log. `audit explain` walks it line by line and verifies the SHA256 chain.

```bash
keeper-manifest audit explain audit.log
keeper-manifest audit explain audit.log --summary
```

There is also a capability-gap helper:

```bash
keeper-manifest audit capability-gap
keeper-manifest audit capability-gap --only-gaps
```

### `verify` - check migration run-directory integrity

If you received output from the external tenant migration tool, `verify` checks it without importing anything or writing markers.

```bash
keeper-manifest verify ./migration-run-dir
```

Optional strict flags:

| Option                         | Meaning                                   |
| ------------------------------ | ----------------------------------------- |
| `--strict`                     | Require all migration integrity artifacts |
| `--require-output-signature`   | Require `SHA256SUMS.txt.minisig`          |
| `--signature-pubkey FILE`      | Public key used to verify the signature   |

```bash
keeper-manifest verify ./migration-run-dir --require-output-signature --signature-pubkey keeper.pub
```

### Gotchas

* `verify` is read-only.
* Use `adopt` to ingest a verified migration run directory.
* The audit chain is only complete if you run changes through Keeper Manifest.
