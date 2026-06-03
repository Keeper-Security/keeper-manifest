# ADR-0005: Why fail-closed on suspect markers

This ADR records a Keeper Manifest design decision and the practical consequences for maintainers.
- Status: Accepted
- Date: 2026-05-09
- Deciders: maintainers

## Context

Keeper Manifest adoption writes ownership markers so future mutations touch only records
Keeper Manifest owns. Legacy migration adopt consumes exported record JSON and `manifest.csv`
pairing rows. An attacker or broken export can hide a marker, corrupt a JSON
record, or present ambiguous ownership state.

## Decision

Treat unreadable or corrupt marker-bearing evidence as suspect. With the default
suspect threshold of zero, the importer aborts instead of adopting records
whose ownership cannot be proved cleanly.

## Consequences

This protects against marker-forgery and marker-hiding attacks. It also means
some malformed inputs fail even if the operator believes they are benign. That
is intentional: ambiguous ownership needs manual review, not silent adoption.

## Alternatives considered

- Ignore corrupt record exports: creates a bypass for ownership checks.
- Warn and continue by default: convenient but unsafe for automated imports.
- Require live Keeper lookup for every row: stronger but not available in all
  offline rehearsal and review workflows.

## See also

- [Incident suspect-marker runbook](../operations/runbooks/02-incident-suspect-marker.md) for operator response.
- [Threat model](../security/threat-model.md) for the spoofing and tampering cases.
- [ADR index](README.md) for related accepted decisions.
