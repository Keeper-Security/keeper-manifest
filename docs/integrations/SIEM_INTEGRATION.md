### SIEM integration manifests — routed audit exports (`keeper-siem.v1`)

**Integration target:** Security analytics platforms (Splunk HEC, Datadog logs, Elastic webhooks, generic HTTPS ingest, S3 sinks) modeled declaratively inside Keeper manifests  
**Support classification:** **upstream-gap for Commander-backed apply** — [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) (**Not planned**) lists **`keeper-siem.v1`** with **`SiemProvider`** (REST/env-driven; no **`_commander_mixins`** hooks). Treat **`plan`/`apply --provider commander`** as **`CapabilityError`** until upstream contracts land.

### What this gives you

Capture **`sinks[]` + `routes[]`** declaring where Keeper-classified audit events fan out (`batch_size`, `flush_interval_sec`, **`event_type_patterns` placeholders). Secrets stay vault references (**`keeper-vault:records:<uid_ref>`**) instead of inlined tokens.

Flows are declarative scaffolding + offline validation today; deterministic execution remains external.

### When you'd reach for it

Architecture reviews consolidating SIEM ingestion policies alongside Keeper manifests—particularly when drafting compliance bundles aligning evidence streaming with Capability Status honesty.

Operational automation waits for Capability Status affirmation + proof harnesses wiring REST endpoints.

### Shape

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

### What's supported today

- **`keeper-manifest validate`** honours schema semantics.
- Offline diff helpers (**`keeper_manifest/core/siem_diff.py`**) usable in unit tests tooling.

CLI **`plan`/`apply`** return **`upstream-gap` CapabilityError posture** aligning with Capability Status excerpt.

[`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) row marks **`warning`** on **`apply(commander)`**.

### What's still upstream

Public Keeper SIEM mutation APIs bridging manifests to enforced routes, stable event catalogue enumerations, round-trip **`discover`** for live tenants, sanitized transcripts validating secret resolution without leaking bearer tokens logs.

Hosted multi-tenant throttling safeguards.

### How it combines

- Pair with **`compliance-bundle`**/`continuous-evidence-stream` previews under [`docs/families/`](../families/) when auditors expect streaming contracts co-authored with SIEM sections.
- Use persona [`compliance-engineer.md`](../use-cases/compliance-engineer.md) + [`security-architect.md`](../use-cases/security-architect.md) walkthroughs.

### Try it

```bash
keeper-manifest --provider mock validate manifests/acme-siem-routing.yaml
keeper-manifest --provider mock plan manifests/acme-siem-routing.yaml --json
keeper-manifest --provider mock apply manifests/acme-siem-routing.yaml --dry-run
```

Expect `CapabilityError` / upstream-gap exit semantics on `plan` and `apply` until product wiring lands (**`CAPABILITY_STATUS.md`**).

### Where to go next

- **Persona walkthrough:** [`docs/use-cases/compliance-engineer.md`](../use-cases/compliance-engineer.md), [`docs/use-cases/security-architect.md`](../use-cases/security-architect.md)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#not-planned-upstream-gap)
- **Capability matrix:** [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)

### Design notes

`event_type_patterns` remain declarative tokens—provider code does **not** execute wildcard matching offline. Document sink-specific payload contracts (Splunk **`event`** JSON vs Datadog **`ddsource`/`ddtags`**) where automation eventually serializes payloads. Maintain secret records with rotation policies tying into vault governance (`keeper-vault` adoption docs).

