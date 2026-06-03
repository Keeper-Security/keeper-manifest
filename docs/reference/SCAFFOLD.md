# SCAFFOLD - docs/reference

This scaffold explains documentation layout after the subdirectory split (`2026-05`).

## Purpose

Technical reference artefacts for Keeper Manifest docs live here (`VALIDATION_STAGES`, examples index). High-level routing is [`../README.md`](../README.md). Cross-cutting glossary remains [`../glossary.md`](../glossary.md).

## Key files (this folder)

| File | Role |
|---|---|
| [`VALIDATION_STAGES.md`](VALIDATION_STAGES.md) | Binding contract for validate stages and exit codes. |
| [`CLI_REFERENCE.md`](CLI_REFERENCE.md) | Short CLI exit-code reference for operators. |
| [`LIBRARY_API.md`](LIBRARY_API.md) | Pointer to the canonical Tier-1 Python API contract. |
| [`EXAMPLES.md`](EXAMPLES.md) | Indexed tour of packaged example manifests. |
| [`mcp-config-example.json`](mcp-config-example.json) | Sample MCP-oriented JSON for local tooling copy-paste. |

## Where topics moved

| Topic | Folder |
|---|---|
| Capability status / Commander / roadmap | [`../capabilities/`](../capabilities/) |
| Per-family designs | [`../families/`](../families/) |
| External integrations | [`../integrations/`](../integrations/) |
| MCP | [`../mcp/`](../mcp/) |
| Security posture | [`../security/`](../security/) |
| Compliance profiles | [`../compliance/`](../compliance/) |
| Releases and live-smoke notes | [`../operations/`](../operations/) |
| Pitch / positioning | [`../about/`](../about/) |
| Onboarding, quick starts, demos | [`../start/`](../start/) |

## Subdirectory scaffolds

| Path | Scaffold | Audience |
|---|---|---|
| `docs/adr/` | [`adr/SCAFFOLD.md`](../adr/SCAFFOLD.md) | Reviewers + maintainers (decision history). |
| `docs/api/` | [`api/SCAFFOLD.md`](../api/SCAFFOLD.md) | Library consumers (Tier 1 stability). |
| `docs/architecture/` | [`architecture/SCAFFOLD.md`](../architecture/SCAFFOLD.md) | Reviewers + new contributors. |
| `docs/canvases/` | [`canvases/SCAFFOLD.md`](../canvases/SCAFFOLD.md) | Demo + screenshot assets. |
| `docs/compliance/` | [`compliance/SCAFFOLD.md`](../compliance/SCAFFOLD.md) | External reviewers. |
| `docs/live-proof/` | [`live-proof/SCAFFOLD.md`](../live-proof/SCAFFOLD.md) | Live-proof transcript authors. |
| `docs/msp/` | [`msp/SCAFFOLD.md`](../msp/SCAFFOLD.md) | MSP operators. |
| `docs/operations/` | [`operations/SCAFFOLD.md`](../operations/SCAFFOLD.md) | On-call operators. |
| `docs/operations/runbooks/` | [`operations/runbooks/SCAFFOLD.md`](../operations/runbooks/SCAFFOLD.md) | On-call operators. |
| `docs/quality/` | [`quality/SCAFFOLD.md`](../quality/SCAFFOLD.md) | Maintainers + reviewers. |
| `docs/security/` | [`security/SCAFFOLD.md`](../security/SCAFFOLD.md) | Reviewers + security auditors. |

## Entry points for agents

When you need exit-code semantics → [`VALIDATION_STAGES.md`](VALIDATION_STAGES.md).

When you need support status → [`../capabilities/CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md).

When you need Commander integration → [`../capabilities/COMMANDER.md`](../capabilities/COMMANDER.md).

When you need architecture rationale → [`../adr/README.md`](../adr/README.md).
