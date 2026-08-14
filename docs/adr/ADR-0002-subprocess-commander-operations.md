# ADR-0002: Why subprocess for some Commander operations vs all-Python-SDK

This ADR records a Keeper Manifest design decision and the practical consequences for maintainers.
- Status: Accepted
- Date: 2026-05-09
- Deciders: maintainers

## Context

Keeper Manifest integrates with Keeper Commander 18.0.0. Some Commander operations have
stable command-line behavior before they have a direct, documented Python SDK
surface. Migration tooling also lives behind command invocations such as
`keeper-migrate verify`, `structure`, and `audit-verify`.

## Decision

Use subprocess wrappers for Commander operations where the CLI is the stable
contract or where the operation is already owned by legacy migration. Use structured
argv lists, fixed timeouts, redaction, explicit allowlists, and no shell=True.
Keep provider interfaces abstract so direct library calls can replace subprocess
paths later.

## Consequences

Subprocess wrappers preserve compatibility with the actual operator surface and
reduce assumptions about controlled Commander internals. They require careful
resource limits, timeout handling, and output parsing. The pattern is acceptable
only when wrappers keep argv bounded and tests assert failure behavior.

## Alternatives considered

- All-Python-SDK immediately: cleaner long term, but premature for surfaces not
  yet stable or documented.
- Reimplement Commander behavior in Keeper Manifest: creates divergence and support risk.
- Only manual operator steps: safer but blocks automation and CI evidence.

## See also

- [Commander coverage](../capabilities/COMMANDER_COVERAGE.md) for the current subprocess surface inventory.
- Library-provider gating is tracked in the current implementation notes for the gated library-provider path.
- [ADR index](README.md) for related accepted decisions.
