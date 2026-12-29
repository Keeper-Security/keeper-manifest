# Secret scanner bridge - GitHub Advanced Security findings into Keeper rotation intent

**Integration target:** [GitHub secret scanning alerts](https://docs.github.com/en/code-security/secret-scanning/) webhooks routed through `secret-scanner-bridge.v1` implementations
**Support classification:** **planned / Commander upstream-gap** - matrix lists `secret-scanner-bridge.v1` with **`apply(commander)` planned**. **`CAPABILITY_STATUS.md` Supported** excludes this lane; deployments cite matrix + Capability Status downstream before promising automated rotation.

## What this gives you

Map repository / secret-type tuples to Keeper record `uid_ref`, severity-aware handling, webhook verification (HMAC), optional automation toggles (`dry_run_mode`, ticket-only rotations), aligning GHAS ingestion with Keeper Manifest manifests before `keeper-manifest apply`.

Flows are ingest → normalization → deterministic action summaries your automation passes into rotation providers.

## When you'd reach for it

Operationalize GHAS-heavy orgs bridging secret leak detection straight into Keeper rotation recipes while retaining manifest review windows.

Maintain `dry_run_mode: true` in staging until Capability Status aligns with unattended applies.

## Shape

Worked example cited in-repository:

```
examples/secret-scanner/acme-secret-scanner-bridge.yaml
```

Structural excerpt:

```yaml
schema: secret-scanner-bridge.v1
version: "1"
name: acme-ghas-rotation
manager: keeper-manifest

repos:
  - full_name: acme-corp/billing-service
    default_rotation_policy_uid_ref: pol.acme.credential-hygiene

mappings:
  - secret_type: github_pat
    keeper_uid_ref: vault.rec.acme.ci.github.pat.infra-bot
    min_severity: high
    auto_rotate: false

webhook:
  path: /webhooks/ghas
  hmac_secret_env: ACME_SECRET_SCANNER_WEBHOOK_SECRET
```

## What's supported today

- JSON Schema validation + pydantic models (`src/keeper_manifest/core/models_secret_scanner.py`).
- Helpers normalizing payloads + verifying `sha256=` prefixed HMAC bodies when `hmac_secret_env` resolves to a configured secret ([`src/keeper_manifest/integrations/secret_scanner_bridge.py`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper_manifest/integrations/secret_scanner_bridge.py)). Missing or unset webhook secrets fail closed.
- **`auto_rotate` fails closed:** both live and dry-run `auto_rotate` return `action: "rotation_unsupported"` because the bridge does not trigger immediate rotations. Perform immediate credential rotation explicitly with `keeper pam action rotate -r <UID>`.

## What's still upstream

Capability Status affirmation, live MSP/lab transcripts proving unattended rotations honour dual-control approvals, deterministic mapping backlog for GHAS `secret_type` expansions GitHub publishes.

Hosted multi-tenant secret fan-out safeguards (per-org signing keys rotation).

## How it combines

- `PRE_COMMIT_INTERCEPT.md` for developer-local interception vs webhook-driven incident response bridging here.
- `GITHUB_ACTIONS.md` for supplementary CI scans verifying manifests referencing rotation policies.
- Persona playbook [`ksm-owner.md`](../use-cases/ksm-owner.md) + [`security-architect.md`](../use-cases/security-architect.md).

## Try it

```bash
keeper-manifest --provider mock validate examples/secret-scanner/acme-secret-scanner-bridge.yaml
keeper-manifest --provider mock plan examples/secret-scanner/acme-secret-scanner-bridge.yaml --json | jq '.summary'
```

Wire production automation only after validating HMAC verification and reconciling Capability Status posture for any rotation families you invoke.

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/ksm-owner.md`](../use-cases/ksm-owner.md), [`docs/use-cases/security-architect.md`](../use-cases/security-architect.md)
- **Capability matrix:** [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)

## Design notes

`dry_run_mode` must short-circuit live rotation hooks while still emitting structured summaries for ticketing; in current builds, both live and dry-run `auto_rotate` return `rotation_unsupported`, and immediate rotation requires `keeper pam action rotate -r <UID>`. Maintain mapping tables under version control with PR review akin to firewall policy updates. Preserve raw webhook envelopes only in SOC-approved stores with redaction tooling; default bridge logs omit secret literals.
