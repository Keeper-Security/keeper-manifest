# Keeper Manifest - AI Session Policy (`keeper-ai-policy.v1`)

Status: Preview design. Review support status before treating this as a committed feature.

## The problem

PAM session recording generates enormous data. Security teams cannot manually
review all sessions. AI-powered anomaly detection is the only scalable approach -
but it must be configurable, auditable, and GitOps-native.

## Keeper Manifest solution

`keeper-ai-policy.v1` declares AI session monitoring rules as code:

```yaml
schema: keeper-ai-policy.v1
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

Policy changes are PRs. Anomaly rules are code-reviewed. Audit trail is automatic.

## Anomaly patterns

| Pattern | What it detects |
|---|---|
| `unusual_hour` | Access outside normal working hours |
| `high_command_rate` | Unusually high command execution rate |
| `sensitive_data_access` | Access to flagged file paths or data patterns |
| `geo_anomaly` | Login from unusual geographic location |
| `credential_stuffing` | Rapid credential rotation attempts |

## Actions

`alert` · `terminate` · `record` · `notify_approver`

## Competitive moat

Idira (formerly CyberArk) EPV and BeyondTrust Smart Rules are UI-configured, not GitOps-native.
Keeper Manifest: anomaly rules as PRs, version-controlled, CI-validated.

## Status

`preview-gated` - models validate offline. Apply path pending platform GA for declarative apply.
