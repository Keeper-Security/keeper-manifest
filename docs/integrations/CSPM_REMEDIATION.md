# CSPM remediation bridge - findings into manifest intents

**Integration target:** Cloud security posture scanners (Webhook-style ingress) emitting remediations modeled as Keeper Manifest families  
**Support classification:** **preview / upstream-gap** - `cspm-remediation.v1` row in [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) shows mocks with `warning` `apply(commander)`; **`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) lacks a Supported bullet for CSPM bridging.

## What this gives you

Describe how external CSPM findings map to Keeper-side fixes (privileged gateways, tightened PAM resources, rotations) declaratively instead of ticketing-only workflows. Keeper Manifest validates + previews today; webhook bridges and PR bots remain integration exercises you tailor per vendor.

Flows are ingest → normalization → templated manifests → Git review (**not** autonomous apply unless you knowingly wire that downstream).

## When you'd reach for it

Operationalize once security engineering wants repeatable manifest skeletons emitted from CSPM payloads so platform teams converge tenant posture through the same `validate → plan → apply` guardrails Keeper Manifest already mandates.

Defer production promises until Capability Status cites live proof transcripts.

## Shape

Webhook listener + declarative routing (conceptual excerpt):

```yaml
schema: cspm-remediation.v1
version: "1"
name: acme-cspm-bridge
manager: keeper-manifest

rules:
  - finding_type: EXPOSED_VM_PUBLIC_EXAMPLE_NORMALIZED_TO_VENDOR
    min_severity: high
    action: add_pam_gateway
    create_pr: true

webhooks:
  - path: /cspm/vendor-acme-ingest
    hmac_secret_env: ACME_CSPM_BRIDGE_HMAC
    port_env: CSPM_BRIDGE_PORT
```

Tune `finding_type` strings to CSPM payloads you normalize.

## What's supported today

- Schema scaffolding + deterministic validation tests for `cspm-remediation.v1` (matrix row `yes` for validate/plan mock path).
- Offline webhook handler (`keeper_manifest.integrations.cspm_bridge.handle_webhook`) verifies `CSPM_WEBHOOK_SECRET` HMAC, normalizes Wiz / Orca / generic payloads, and returns remediation manifest stubs with `exit_code=2` when remediations are pending. If `CSPM_WEBHOOK_SECRET` is unset, the bridge refuses the payload.
- Design contracts for branching automation (skeleton manifest generation feeding GitOps tooling already described in companion docs [`GITHUB_ACTIONS.md`](./GITHUB_ACTIONS.md)).

## What's still upstream

Vendor-certified connectors, sanitized live transcripts, deterministic mapping tables per CSPM SKU, guarded apply hooks ensuring rotation policies align with Keeper Commander capabilities enumerated in `CAPABILITY_STATUS.md`.

## How it combines

- Pair **`drift-watch` / planner jobs** (`GITHUB_ACTIONS.md`) once manifests land in Git.
- Cross-link `secret-scanner-bridge` for Git-hosted secret alerts vs infra CSPM (`SECRET_SCANNER_BRIDGE.md`).
- Route human approvals via `slack-approval-gate.v1` before automated applies touch production manifests.

## Try it

```bash
keeper-manifest --provider mock validate manifests/acme-cspm-rules.yaml \
  || echo "supply a conforming scaffold first"
keeper-manifest --provider mock plan manifests/acme-cspm-rules.yaml --json | jq '.summary[:5]'
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/security-architect.md`](../use-cases/security-architect.md), [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md)
- **Capability matrix:** [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)

## Design notes

The bridge must sit behind HTTPS (prefer mutual TLS upstream) and verify HMAC before YAML synthesis. Maintain strict allowlists for CSPM payloads; LLM-augmented findings never flow straight into manifests without deterministic transforms. Correlate `create_pr` output with ticketing IDs so SOC can trace merges to CSPM detector IDs.
