# Architecture Decision Records

This directory captures accepted architectural decisions that matter for Keeper Manifest
review, security audit, and long-term maintenance.

| ADR | Title | Status |
|---|---|---|
| [ADR-0001](ADR-0001-pydantic-vault-models.md) | Why Pydantic for vault models | Accepted |
| [ADR-0002](ADR-0002-subprocess-commander-operations.md) | Why subprocess for some Commander operations vs all-Python-SDK | Accepted |
| [ADR-0003](ADR-0003-tier-placement-guidance.md) | Why tier-placement explicit comments in MCP server | Accepted |
| [ADR-0004](ADR-0004-library-provider-gate.md) | Why Library-provider is gated behind `KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE` | Accepted |
| [ADR-0005](ADR-0005-fail-closed-suspect-markers.md) | Why fail-closed on suspect markers | Accepted |
| [ADR-0006](ADR-0006-per-agent-mcp-tokens.md) | Why per-agent tokens for MCP server | Accepted |
| [ADR-0007](ADR-0007-audit-log-sha256-chain.md) | Why audit log uses SHA256 chain and proposed minisign signature | Accepted |
| [ADR-0008](ADR-0008-service-mode-transport-seam.md) | Why Service Mode is a transport seam, not the product seam | Accepted |

ADRs are immutable once accepted except for typo fixes and links to later ADRs.
If a decision changes, add a new ADR that supersedes the earlier one.
