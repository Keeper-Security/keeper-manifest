# SCAFFOLD - docs/adr

This scaffold explains what this directory contains and where related work should land.

## Purpose

This folder stores architecture decision records for choices that should survive beyond a release cycle: model design, subprocess boundaries, MCP tier placement, Library-provider gating, and audit safety.

## Key files

| File | Role |
|---|---|
| `README.md` | ADR index and reading order. |
| `ADR-0001-pydantic-vault-models.md` | Decision for Pydantic vault models. |
| `ADR-0002-subprocess-commander-operations.md` | Commander subprocess boundary rationale. |
| `ADR-0003-tier-placement-guidance.md` | Trusted vs untrusted MCP placement. |
| `ADR-0004-library-provider-gate.md` | Library-provider promotion gate. |
| `ADR-0005-fail-closed-suspect-markers.md` | Suspect marker handling. |
| `ADR-0006-per-agent-mcp-tokens.md` | Per-agent token decision. |
| `ADR-0007-audit-log-sha256-chain.md` | Audit log hash-chain decision. |

## Relationships

**Imported by:** contributors, agents planning refactors, Keeper Manifest/MCP integration docs, and release reviewers.

**Imports from:** code behavior, threat models, live evidence, and operator decisions captured outside product docs.

## Entry points for agents

When you need to challenge an architecture boundary -> read the matching ADR before editing code.

When a new durable decision is made -> add the next numbered ADR and update `README.md`.

## Do NOT touch without review

- ADR conclusions - changing one means superseding or amending the decision.
- Numbering order - append-only sequence keeps references stable.
- Security-related ADRs - require threat-model review.

## Design requirements check

| Requirement | Status | Notes |
|---|---|---|
| Durable decisions captured | PASS | Seven ADRs exist. |
| Refactor guidance discoverable | PASS | Decision titles map to code boundaries. |
| Append-only history | PASS | Supersede rather than rewrite when possible. |

## Reasoning notes

ADR files are not a backlog. They preserve why a constraint exists so agents do not "simplify" away safety boundaries such as subprocess isolation, untrusted MCP limits, or Library-provider gates.
