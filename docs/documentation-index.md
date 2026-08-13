# Documentation index

A short routing page. **The mkdocs left-hand nav** is the canonical map of every doc in the corpus - this page is for "I have a goal, where do I start?"

For the site home, see [`index.md`](index.md).

---

## I just want to try it

1. [Quick Start](./start/QUICK_START.md) - five-minute mock-provider loop.
2. [Installation](./start/INSTALLATION.md) - Python version, extras, Commander pin.
3. [Hands-on demo](./start/DEMO.md) - full demo bundle on a single laptop.

## I'm choosing whether to adopt Keeper Manifest

- [Capability tour](./capabilities/TOUR.md) - guided walk through what the product does today, grouped by what you're trying to manage.
- [Capability status](./capabilities/CAPABILITY_STATUS.md) - public support contract: which families are live, preview-gated, or upstream-gap.
- [Per-family capability matrix](./capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) - raw family × verb staging.
- [Use cases by persona](./use-cases/README.md) - nine role-based walkthroughs.

## I want to drive it from somewhere

Pick **how** you'll run Keeper Manifest before drilling into families:

- [Modes](./start/MODES.md) - CLI · Web UI · MCP · `run` broker, side by side.
- [CLI reference](./reference/CLI_REFERENCE.md) - every top-level command, grouped by purpose.
- [MCP server](./mcp/MCP_SERVER.md) - read+propose tools for AI assistants.
- [Web UI walkthrough](https://github.com/Keeper-Security/keeper-manifest/blob/main/keeper-manifest-webui/README.md) - local FastAPI dashboard.

## I want to write or edit a manifest

- [Quick Start](./start/QUICK_START.md) for the minimal shape.
- [Examples index](./reference/EXAMPLES.md) - copy-paste manifests grouped by goal.
- Per-family briefs live in [`families/`](./families/) (see mkdocs nav: **Manifest families** section).
- [Validation stages & exit codes](./reference/VALIDATION_STAGES.md) - what `validate` actually checks.
- [`migrate` and `ksm-ref` reference](./reference/MIGRATE.md) - for converting legacy codebases.

## I care about security or compliance

- [Threat model](./security/threat-model.md) - the load-bearing security doc.
- [Credential handling](./security/credential-handling.md) - three-tier credential model (commit-safe → sealed → ref-resolved).
- [Control mapping](./compliance/control-mapping.md) - Keeper Manifest controls vs. external frameworks.
- Compliance profiles (drafts): [CMMC](./compliance/CMMC_PROFILE.md) · [DORA](./compliance/DORA_PROFILE.md) · [EU AI Act](./compliance/AI_ACT_PROFILE.md).
- Full security catalogue lives in [`security/`](./security/) (see mkdocs nav: **Security** section).

## I'm integrating Keeper Manifest with something

- [Integration roadmap](./integrations/INTEGRATION_ROADMAP.md) - which integrations are supported vs. preview.
- Bridges and frameworks live in [`integrations/`](./integrations/) (see mkdocs nav: **Integrations** section).
- [GitOps integration](./integrations/GITOPS_INTEGRATION.md) and [GitHub Actions](./integrations/GITHUB_ACTIONS.md) are the common starting points.
- [Terraform integration](./integrations/TERRAFORM_INTEGRATION.md) for HCL-first teams.

## I'm running Keeper Manifest in production

- [Releasing](./operations/RELEASING.md) - release cadence and procedure.
- [Live test runbook](./operations/LIVE_TEST_RUNBOOK.md) - operator-gated smoke tests against a real tenant.
- [Routine verification](./operations/runbooks/01-routine-verification.md), [incident suspect-marker handling](./operations/runbooks/02-incident-suspect-marker.md), [rollback after failed import](./operations/runbooks/03-rollback-after-failed-import.md).
- [Observability](./operations/observability.md) for logging, metrics, and audit-chain integrity.

## I'm contributing code

- [Engineer onboarding](./start/onboarding.md) - repo layout, adapters, testing, release.
- [Agent runbook](./start/AGENT_RUNBOOK.md) - workflows for autonomous agents working in this repo.
- [Library API](./reference/LIBRARY_API.md) - Tier 1 / 2 / 3 surfaces.
- [Architecture overview](./architecture/overview.md) and the [ADRs](./adr/) for design decisions.
- [Quality posture](./quality/) - coverage, typing, fuzz, dependency hygiene.

## Reference and architecture

- [CLI reference](./reference/CLI_REFERENCE.md)
- [Library API](./reference/LIBRARY_API.md)
- [Validation stages](./reference/VALIDATION_STAGES.md)
- [Migrate reference](./reference/MIGRATE.md)
- [Examples index](./reference/EXAMPLES.md)
- [API stability tiers (JSON output)](./api/stability.md)
- [Glossary](./glossary.md)
- [Intent vs reality](./architecture/intent-vs-reality.md) - design intent compared to shipped state.

## Positioning

- [Pitch](./about/PITCH.md) · [Executive summary](./about/PITCH_EXEC_SUMMARY.md) · [Positioning](./about/POSITIONING.md) · [Market research](./about/MARKET_RESEARCH.md) · [Ecosystem roadmap](./about/ECOSYSTEM_ROADMAP.md).
