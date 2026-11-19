# SIEM integration manifests - audit-alert webhook routing (`keeper-siem.v1`)

**Integration target:** Security analytics platforms (Splunk HEC, Microsoft Sentinel, PagerDuty, generic HTTPS ingest) modeled declaratively inside Keeper manifests
**Support classification:** **Commander audit-alert wired** - [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) lists `keeper-siem.v1` with Commander `audit-alert` CRUD and webhook recipient wiring.

`keeper-siem.v1` routes audit events to any HTTP webhook via Commander audit-alert rules (`AuditAlertAdd` / `AuditAlertEdit` / `AuditAlertRecipients`). It supports Splunk, Microsoft Sentinel, PagerDuty, or any custom webhook.

## What this gives you

Capture **`sinks[]` + `routes[]`** declaring where Keeper-classified audit events should fan out (`batch_size`, `flush_interval_sec`, `event_type_patterns` tokens). `alerts[]` and `type: webhook` `sinks[]` compile to live Keeper audit-alert rules (`AuditAlertAdd` / `AuditAlertEdit` / `AuditAlertDelete` / `AuditAlertRecipients`), mapping `frequency`, `active`, `audit_events` / `include_events` / `filter.event_types`, and webhook recipient `http_body`, `cert_errors`, and `generate_token`. Non-webhook `sinks[]` (`splunk`, `datadog`, `elk`, `s3`) and `routes[]` validate, plan, and mock-apply as declaration-only catalogue entries. Controls that Commander 18.1.9 cannot persist or enforce on live audit-alert rules (custom webhook `token` / `auth_header`, `severity` / `severity_min`, `exclude_events`, non-default `batch_size` / `flush_interval_sec` / `flush_interval_seconds`, or `tls_verify: false`) fail closed with `CapabilityError` before any Commander writes execute. Secrets stay vault references (`keeper-vault:records:<uid_ref>`) instead of inlined tokens.

`alerts[]` flows compile to Keeper audit-alert rules plus webhook recipients. Keeper Manifest owns the routing intent; SIEM-side parsing, index selection, and dashboard setup stay in the destination platform.

## When you'd reach for it

Architecture reviews consolidating SIEM ingestion policies alongside Keeper manifests, especially when drafting compliance bundles that need audit-event routing alongside tenant controls.

Operational automation uses Commander-backed audit-alert rules now. Vendor-specific SIEM packaging remains an integration layer on top of the generic webhook route.

## Shape

Representative ingest profile:

```yaml
schema: keeper-siem.v1
version: "1"
name: acme-critical-auth-splunk
manager: keeper-manifest

sinks:
  - uid_ref: sink.acme.splunk.security
    name: acme-splunk-security-hec
    type: splunk
    endpoint: https://splunk.acme.example:8088/services/collector/event
    token: keeper-vault:records:vault.rec.acme.splunk.hec
    filter:
      event_types:
        - login_failure
        - pam_rotation_failure
      severity_min: medium
routes:
  - uid_ref: route.acme.breakglass
    event_type_patterns:
      - login_*
      - pam_rotation_*
    sink_uid_refs:
      - sink.acme.splunk.security
```

## What's supported today

- `keeper-manifest validate` honours schema semantics.
- Offline diff helpers (`src/keeper_manifest/core/siem_diff.py`) produce deterministic audit-route plans.
- Commander apply creates/edits/deletes `alerts[]` audit-alert rules and `type: webhook` `sinks[]` via `AuditAlertAdd` / `AuditAlertEdit` / `AuditAlertDelete` / `AuditAlertRecipients`, and preflight-refuses unsupported SIEM controls (`token`/`auth_header`, `severity`/`exclude_events`, non-default batching/flush intervals, `tls_verify: false`) before writes.
- Non-webhook `sinks[]` and `routes[]` are retained in plan/apply output as declaration-only catalogue rows; no live Keeper sink/route lifecycle API is claimed.

[`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) marks `apply(commander)=yes` and `discover=partial` for this row.

## What's still upstream

Stable event catalogue enumerations, live sink/route lifecycle APIs, complete round-trip `discover` for every audit-alert field, sanitized transcripts validating secret resolution without leaking bearer-token logs.

Hosted multi-tenant throttling safeguards.

## How it combines

- Pair with `compliance-bundle`/`continuous-evidence-stream` previews under [`docs/families/`](../families/) when auditors expect streaming contracts co-authored with SIEM sections.
- Use persona [`compliance-engineer.md`](../use-cases/compliance-engineer.md) + [`security-architect.md`](../use-cases/security-architect.md) walkthroughs.

## Try it

```bash
keeper-manifest --provider mock validate manifests/acme-siem-routing.yaml
keeper-manifest --provider mock plan manifests/acme-siem-routing.yaml --json
keeper-manifest --provider mock apply manifests/acme-siem-routing.yaml --dry-run
```

For live routing, run `keeper-manifest --provider commander apply ...` from a Commander session with audit-alert privileges.

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/compliance-engineer.md`](../use-cases/compliance-engineer.md), [`docs/use-cases/security-architect.md`](../use-cases/security-architect.md)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#preview)
- **Capability matrix:** [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)

## Design notes

`event_type_patterns` remain declarative tokens - provider code does **not** execute wildcard matching offline. Document sink-specific payload contracts (Splunk `event` JSON vs Sentinel/PagerDuty webhook fields) at the receiver. Maintain secret records with rotation policies tying into vault governance (`keeper-vault` adoption docs).
