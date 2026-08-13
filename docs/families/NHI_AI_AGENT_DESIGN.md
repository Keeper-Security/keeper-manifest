# NHI and AI agent manifests - identities before live writers land

**Family schema:** `nhi-agent.v1`, `ai-agent.v1`  
**Support classification:** upstream-gap for Commander-backed `plan`/`apply` - see [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) (**`nhi-agent.v1` and `ai-agent.v1` plan/apply:** roadmap-aligned, but waiting on Keeper lifecycle writers). [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) lists both families with **`apply(commander)` planned** and mock rehearsal.
**Recheck trigger:** Commander ships NHI lifecycle commands and Keeper/Commander ships AI Agent lifecycle writer/readback commands.

## What this gives you

Declare service accounts, automation identities, and AI agents with stable `uid_ref` handles, scopes, allowed tools, optional expiry, and future credential binding references. Offline validation and typed loading work today so teams can review YAML before any live API exists.

## When you'd reach for it

Reach for this when platform engineering wants Git-reviewed identity intent alongside PAM and vault manifests, while clearly labeling apply as mock-only until `CAPABILITY_STATUS.md` announces GA writers. The schema is not a guess; it is the declarative authoring layer that can line up with Keeper's NHI inventory and AI governance roadmap.

## Shape

```yaml
schema: nhi-agent.v1
version: "1"
name: acme-nhi-lab
manager: keeper-manifest

resources:
  - uid_ref: nhi.acme.ci-runner
    name: "ACME CI Runner"
    type: automation
    purpose: "Build and release automation"
    scope:
      - vault:read
      - pam:connect
    allowed_tools:
      - github-actions
    expiration: "2026-12-31"
```

```yaml
schema: ai-agent.v1
version: "1"
name: acme-ai-agent
manager: keeper-manifest

resources:
  - uid_ref: nhi.acme.copilot
    name: "ACME Copilot Agent"
    purpose: "Assisted change management with human review"
    scope:
      - vault:read
    allowed_tools:
      - internal-mcp
```

## What's supported today

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) places **`nhi-agent.v1` / `ai-agent.v1` plan/apply** under **Gap** until Commander or product APIs expose lifecycle writers - that is the authoritative sentence for customer-facing honesty. Matrix rows still show offline `validate/plan/apply(mock)` **yes** with Commander column **planned**; use both together: roadmap alignment yes, rehearsal yes, Commander convergence not yet.

## What's still upstream

Live mutation, credential ref resolution, and `guardian_policy` enforcement called out in the original design (`models_nhi.py`, `models_ai_agent.py`) wait until Commander ships NHI lifecycle commands and Keeper/Commander ships AI Agent lifecycle writer/readback commands.

## How it combines

- Example graph: [`examples/use-cases/ai-agent-platform/acme-nhi-governance.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ai-agent-platform/acme-nhi-governance.yaml).
- Pair with `mcp-server-allowlist.v1` in [`acme-mcp-allowlist.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ai-agent-platform/acme-mcp-allowlist.yaml) for tool governance rehearsal (allowlist itself is mock/preview per matrix).
- Read [`NHI_GOVERNANCE.md`](NHI_GOVERNANCE.md) for program framing.

## Try it

```
keeper-manifest validate examples/use-cases/ai-agent-platform/acme-nhi-governance.yaml
keeper-manifest --provider mock plan examples/use-cases/ai-agent-platform/acme-nhi-governance.yaml --json
keeper-manifest --provider mock apply examples/use-cases/ai-agent-platform/acme-nhi-governance.yaml --dry-run
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/ai-agent-platform.md`](../use-cases/ai-agent-platform.md)
- **Example folder:** [`examples/use-cases/ai-agent-platform/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ai-agent-platform/)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#upstream-gaps)

## Design notes

`credential_ref` convention is `keeper-ksm:apps:<uid_ref>` or `keeper-vault:records:<uid_ref>` for future resolver work. Schema files live under `keeper_manifest/core/schemas/**`. Keep personas honest: mock `apply` success does not imply tenants mutated - refer skeptics to status markdown, not roadmap slides.
