# ADR-0004: Why Library-provider is gated behind `KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE`

This ADR records a Keeper Manifest design decision and the practical consequences for maintainers.

- Status: Accepted
- Date: 2026-05-09
- Deciders: maintainers

## Context

Library-provider introduces a direct `CommanderLibraryProvider` path intended to reduce
subprocess dependency over time. The direct provider is strategically useful,
but promotion affects live Keeper operations and cross-product support
expectations.

## Decision

Keep Library-provider behind `KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE=1` until an explicit
operator approval message authorizes promotion. Default production provider behavior
must not change as part of scaffolding, docs, or opportunistic refactors.

## Consequences

The project can build and test the new provider without surprising operators or
invalidating existing rehearsal evidence. The cost is temporary duplication:
subprocess/service provider paths remain while the library provider matures.

## Alternatives considered

- Promote as soon as tests pass: rejected because live semantics need operator
  and legacy migration coordination.
- Keep Library-provider purely in design docs: slows down interface validation.
- Make Library-provider opt-out instead of opt-in: too risky for an external
  review baseline.

## See also

- Library-provider gating is tracked in the current implementation notes.
- [ADR index](README.md) for related accepted decisions.
