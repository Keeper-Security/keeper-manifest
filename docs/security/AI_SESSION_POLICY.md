# AI session policy (`keeper-ai-policy.v1`)

> **Preview.** This family validates and plans offline. Check [Capability status](../capabilities/CAPABILITY_STATUS.md) before you rely on it.

`keeper-ai-policy.v1` describes how privileged sessions should be monitored and what should happen when something looks wrong.

## Example

```yaml
schema: keeper-ai-policy.v1
name: prod-session-monitoring
policies:
  - name: prod-monitoring
    applies_to_pam_config_uid_refs: [cfg.aws-prod]
    recording_required: true
    anomaly_rules:
      - name: geo-terminate
        pattern: geo_anomaly
        sensitivity: medium
        actions: [alert, terminate]
```

## Anomaly patterns

| Pattern | What it describes |
|---|---|
| `unusual_hour` | Access outside normal working hours |
| `high_command_rate` | An unusually high rate of commands |
| `sensitive_data_access` | Access to flagged paths or data patterns |
| `geo_anomaly` | Sign-in from an unusual location |
| `credential_stuffing` | Rapid repeated credential attempts |

Actions are `alert`, `terminate`, `record`, and `notify_approver`.

## What works today

- `validate` and offline `plan`.
- Live apply goes to a REST endpoint that you configure with `KEEPER_MANIFEST_KEEPER_AI_POLICY_ENDPOINT_BASE`. Without it, apply stops with a capability error.
