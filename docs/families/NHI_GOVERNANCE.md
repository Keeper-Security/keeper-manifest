# NHI governance program - why manifests matter for non-human identities

**Family schema:** `nhi-agent.v1`, `ai-agent.v1` (program overview)  
**Support classification:** upstream-gap for Commander `plan`/`apply` per [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) (**`nhi-agent.v1` and `ai-agent.v1` plan/apply:** roadmap-aligned, but waiting on Keeper lifecycle writers).
**Recheck trigger:** Commander ships NHI lifecycle commands and Keeper/Commander ships AI Agent lifecycle writer/readback commands.

## What this gives you

A customer-facing frame for treating AI agents, CI identities, and automation principals as first-class resources in version control. You can validate and rehearse today; live lifecycle hooks follow the API story in status, while the schema model stays aligned with Keeper's NHI inventory and AI governance roadmap.

The framing aligns security, platform, and AI leads on one vocabulary - who owns which `uid_ref`, what “scope” means in review - without implying undeclared Commander verbs are already wired.

## When you'd reach for it

Reach for this when security and platform teams need a shared vocabulary: which agent can touch which `uid_ref`, what scopes mean, and how manifests sit beside PAM and vault files - without implying production provisioning is already on Commander apply.

## Shape

Use the concrete schemas in [`NHI_AI_AGENT_DESIGN.md`](NHI_AI_AGENT_DESIGN.md). Minimal illustration:

```yaml
schema: nhi-agent.v1
version: "1"
name: acme-nhi-lab
manager: keeper-manifest

resources:
  - uid_ref: nhi.acme.deploy-bot
    name: "ACME Deploy Bot"
    type: automation
    purpose: "Change-window deployments with approvals"
    scope:
      - pam:connect
```

## What's supported today

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) is explicit: **`plan/apply` for `nhi-agent.v1` and `ai-agent.v1` are pending lifecycle writers**. Offline `validate` and mock provider loops remain valuable - and matrix rows show **`validate/plan/apply(mock)` yes** - but Commander column stays `planned`.

## What's still upstream

Everything that touches live NHI creation, rotation, and readback in Commander waits for NHI lifecycle commands; AI Agent apply waits for Keeper/Commander lifecycle writer/readback commands. Roadmap alignment does not by itself make a live `apply(commander)` claim.

## How it combines

- `ai-agent-platform` persona examples for YAML + MCP allowlists.
- `keeper-manifest run` ([`KEEPER_MANIFEST_RUN.md`](KEEPER_MANIFEST_RUN.md)) when identities are backed by `ai-token.v1` (itself upstream-gap on Commander per status).
- Optional future `drift-watch` ([`DRIFT_WATCH.md`](DRIFT_WATCH.md)) once previews graduate to claimed automation.

## Try it

```
keeper-manifest validate examples/use-cases/ai-agent-platform/acme-nhi-governance.yaml
keeper-manifest --provider mock plan examples/use-cases/ai-agent-platform/acme-nhi-governance.yaml --json
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/ai-agent-platform.md`](../use-cases/ai-agent-platform.md)
- **Example folder:** [`examples/use-cases/ai-agent-platform/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ai-agent-platform/)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#upstream-gaps)

## Design notes

`CAPABILITY_STATUS.md` is the externally safe statement of record. KeeperAI joint demos belong in product marketing, not in capability claims, until writers are tracked in status. Use refusal packs and drift tooling where they already exist, without implying undeclared Commander verbs.

Educate executives with matrix excerpts, not speculative timelines - [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) makes the mock vs Commander divide audit-friendly.

Workshop format: start from [`acme-nhi-governance.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ai-agent-platform/acme-nhi-governance.yaml), run mock `plan`, then walk the [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) paragraph verbatim so legal hears the upstream-gap wording from the source doc, not a reinterpretation.

RACI guidance: platform maintains example YAML, security approves scope strings, and AppSec signs off before decks use “pilot in prod” language - those roles map directly to manifest review duties.

Program metrics should track manifest count, mock vs Commander replay cadence, and open upstream-gap issues - vanity counts of “AI agents declared” mislead leadership if apply remains blocked.

Executive summaries should mention [`JIT_ROTATION_LINK.md`](JIT_ROTATION_LINK.md) only when discussing preview linkages - do not conflate JIT rotation joins with GA apply.

Board-readout talking points should separate “declarations in Git” from “Commander convergence this quarter” - those are different milestones with different audit implications.

Escalations belong in [`docs/use-cases/ai-agent-platform.md`](../use-cases/ai-agent-platform.md) with cross-links back here - avoid duplicating persona guidance in this memo.

When unsure, quote [`NHI_AI_AGENT_DESIGN.md`](NHI_AI_AGENT_DESIGN.md) for schema tables - this file stays narrative to prevent double-maintenance of field lists.
