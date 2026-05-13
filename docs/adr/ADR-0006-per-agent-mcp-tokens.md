# ADR-0006: Why per-agent tokens for MCP server

This ADR records a Keeper Manifest design decision and the practical consequences for maintainers.
- Status: Accepted
- Date: 2026-05-09
- Deciders: maintainers

## Context

A multi-tenant MCP server giving multiple agent workflows access to shared inbox, journal, and task operations cannot be safely backed by a single shared bearer token. A shared token makes rotation and attribution difficult and increases blast radius if one client configuration leaks.

## Decision

Use per-agent MCP bearer tokens. Store them in Keeper KSM records, deploy them
as separate server-side environment entries, and reject the legacy shared token.

## Consequences

Tokens can be rotated independently and requests can be attributed to an agent.
The operational cost is slightly higher deployment/configuration complexity.
The pattern also becomes a reference for future Keeper Manifest MCP token handling.

## Alternatives considered

- Keep one shared token: simpler but weak attribution and rotation.
- Use no bearer token on a controlled network: unacceptable for remote MCP.
- Full OAuth immediately: stronger but disproportionate for the current server.

## See also

- [MCP server](../mcp/MCP_SERVER.md) for Keeper Manifest-side MCP entry points.
- [Threat model](../security/threat-model.md) for token spoofing and custody risks.
- [ADR index](README.md) for related accepted decisions.
