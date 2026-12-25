# NHI governance program - why manifests matter for non-human identities

**Family schema:** `nhi-agent.v1`, `ai-agent.v1` (program overview)  
**Support classification:** `nhi-agent.v1` is Preview and `ai-agent.v1` is Roadmap, per [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md).
**Recheck trigger:** Commander ships NHI lifecycle commands and Keeper/Commander ships AI Agent lifecycle writer/readback commands.

## What this gives you

A customer-facing frame for treating AI agents, CI identities, and automation principals as governed resources in version control. You can validate and rehearse today; live lifecycle hooks follow the API story in status, while the schema model stays aligned with Keeper's NHI inventory and AI governance roadmap.

The framing aligns security, platform, and AI leads on one vocabulary - who owns which `uid_ref`, what "scope" means in review - without implying undeclared Commander verbs are already wired.

## When you'd reach for it

Reach for this when security and platform teams need a shared vocabulary: which agent can touch which `uid_ref`, what scopes mean, and how manifests sit beside PAM and vault files - without implying production provisioning is already on Commander apply.

## Shape

Minimal example:

```yaml
schema: nhi-agent.v1

resources:
  - uid_ref: nhi.acme.deploy-bot
    name: "ACME Deploy Bot"
    type: automation
    purpose: "Change-window deployments with approvals"
    scope:
      - pam:connect
```

## What's supported today

`nhi-agent.v1` validates and plans, and its inventory can be compared with Keeper. Updates and deletes that lack a stable identity are refused. `ai-agent.v1` works offline only.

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

## Before you rely on it

Keep two things apart when you report progress: what you have **declared** in Git, and what Keeper **enforces**. Today these manifests give you reviewed declarations and an inventory. They do not limit what an agent can do.

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) is the statement to quote.
