---
description: Run read-only reports against your Keeper tenant.
---

# Reports

## Reports - read-only insight into your tenant

`keeper-manifest report` runs read-only Commander reports and prints a redacted JSON envelope. Nothing changes.

```bash
keeper-manifest report password-report --sanitize-uids
```

### Available reports

| Report                  | What it shows                                     |
| ----------------------- | ------------------------------------------------- |
| `password-report`       | Weak, old, or reused passwords across the tenant  |
| `compliance-report`     | Compliance posture, scoped by node, user, or team |
| `security-audit-report` | Security audit findings                           |
| `ksm-usage`             | Keeper Secrets Manager app usage; runtime probes use native `secrets-manager usage --format json` when present, with the older app-list path as fallback |

### Examples

```bash
keeper-manifest report password-report --sanitize-uids
keeper-manifest report compliance-report --node "Acme Corp" --username alice --username bob
keeper-manifest report password-report --policy 16,1,1,1,1
```

### Redaction and sharing

* Output is a redacted JSON envelope.
* A leak check fails the command if secret-bearing content would be printed.
* `--sanitize-uids` fingerprints `record_uid` values.
* Stronger full-field sanitization fingerprints UID-like substrings in every string field.

### Gotchas

* Reports are read-only.
* They need a live Commander session.
* For packaged evidence, use compliance bundles.
