# ADR-0001: Why Pydantic for vault models

This ADR records a Keeper Manifest design decision and the practical consequences for maintainers.
- Status: Accepted
- Date: 2026-05-09
- Deciders: maintainers

## Context

Keeper Manifest models Keeper vault records, PAM resources, KSM objects, policy manifests,
and migration outputs. The vault surface has many optional fields, typed record
families, custom record types, and compatibility aliases from legacy migration output.
The project needed validation that is strict enough for CI and external review
but still friendly to operators authoring YAML.

## Decision

Use Pydantic models for vault and manifest families. Keep schema-facing models
typed, validate unknown fields according to each family policy, and use model
round-trips as part of regression coverage.

## Consequences

Pydantic gives Keeper Manifest a single place for type coercion, validation errors, JSON
Schema generation, and testable model invariants. It also lets Keeper Manifest express
compatibility aliases without pushing ad hoc shape checks into every command.
The cost is dependency weight and the need to track Pydantic version behavior.

## Alternatives considered

- Plain dataclasses plus manual validation: lower dependency cost, higher drift.
- JSON Schema only: good external contract, weak Python ergonomics.
- Dynamic dictionaries: fastest initially, not maintainable at scale.

## See also

- [API stability](../api/stability.md) for the public/internal boundary.
- [Threat model](../security/threat-model.md) for schema validation risks.
- [ADR index](README.md) for related accepted decisions.
