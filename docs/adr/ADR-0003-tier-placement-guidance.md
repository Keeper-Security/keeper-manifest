# ADR-0003: Why tier-placement explicit comments in MCP server

This ADR records a Keeper Manifest design decision and the practical consequences for maintainers.
- Status: Accepted
- Date: 2026-05-09
- Deciders: maintainers

## Context

The Keeper Manifest ecosystem has two MCP surfaces: an untrusted agent-safe server in
`keeper-manifest-mcp-server`, and trusted Keeper-Manifest-local MCP tooling in the main `keeper-manifest` repo.
Migrate-family tools blur the boundary because read-only checks, dry-run
previews, and mutating apply operations can look similar at the command name
level.

## Decision

Encode the tier-placement rule directly beside the `keeper_migrate` tool code.
The comment block names three cases: read-only tools belong in the untrusted
tier; mutating tools belong only in the trusted tier; dry-run-only mid-tier
tools may stay untrusted only with forced flags, no arbitrary argv passthrough,
TOCTOU-safe handling, and invariant tests.

## Consequences

Future contributors see the safety rule at the point where a new tool would be
added. This reduces review ambiguity and makes grep-based CI gates practical.
The tradeoff is that prose comments must stay synchronized with docs and tests.

## Alternatives considered

- Keep the rule only in external docs: easy to miss during implementation.
- Put every migrate wrapper in trusted tier: safest but less useful for agent
  review workflows.
- Allow generic argv passthrough: rejected because it makes the trust tier
  meaningless.

## See also

- [Threat model](../security/threat-model.md) for untrusted-agent tool risks.
- [Resource limits audit](../security/resource-limits-audit.md) for MCP input bounds.
- [ADR index](README.md) for related accepted decisions.
