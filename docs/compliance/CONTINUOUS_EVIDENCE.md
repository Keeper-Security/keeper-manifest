# Keeper Manifest - Continuous Evidence Stream (`continuous-evidence-stream.v1`)

Status: Preview design. Review support status before treating this as a committed feature.

## The problem

Point-in-time evidence snapshots (like `keeper-manifest bundle`) are brittle - a single stale
snapshot can fail an audit. SOC2 automation research (2026): teams with continuous
compliance tooling see **86% less effort** and **$10k/year savings** vs. manual
evidence collection.

## Keeper Manifest solution

`continuous-evidence-stream.v1` declares a streaming daemon that:

- Samples Keeper Manifest reports on a schedule (hourly/daily/weekly/cron)
- Ships time-stamped evidence to S3, GCS, or Azure Blob Storage
- Alerts on collection failures via drift-watch channels

```yaml
schema: continuous-evidence-stream.v1
schedule: daily
storage:
  backend: s3
  bucket: acme-compliance-evidence
entries:
  - control_id: AC-2
    report: compliance-report
    evidence_file_prefix: ac-2-account-mgmt   # → ac-2-account-mgmt-2026-05-01T03:00Z.json
```

Auditors get always-fresh evidence. No more "we'll collect that next audit season."

## Competitive moat

No PAM vendor ships a continuous evidence streaming daemon.
Compliance tools (Vanta, Drata) pull snapshots via API. Keeper Manifest: push-based,
GitOps-governed, Keeper-native.
