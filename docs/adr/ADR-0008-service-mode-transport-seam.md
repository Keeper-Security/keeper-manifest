# ADR-0008: Why Service Mode is a transport seam, not the product seam

This ADR records a Keeper Manifest design decision and the practical consequences for maintainers.

- Status: Accepted
- Date: 2026-06-10
- Deciders: maintainers

## Context

Keeper Manifest can execute through the local Commander CLI or through
Commander Service Mode. Service Mode is useful when a Commander daemon already
runs as a sidecar or local service, but it accepts one API key for one Commander
session and exposes the same Commander command surface.

The product question is whether Keeper Manifest should fold into Commander CLI
itself, depend on Service Mode as the primary product boundary, or remain a
standalone package that can use Service Mode as a transport.

## Decision

Keep Keeper Manifest as a standalone package over Commander-backed transports.
Use Service Mode REST as a transport seam for environments that already run the
daemon. Keep Commander CLI commands as discoverability sugar and operational
escape hatches, not as the only product shape.

## Consequences

Keeper Manifest keeps its schema registry, planner, redaction, artifact, MCP,
and multi-context ownership contracts independent of Commander release cadence.
Service Mode can improve deployment ergonomics without implying extra write
coverage, per-MC scoping, or a separate live-support claim.

Maintainers must label Service Mode evidence as transport evidence. A family is
not promoted merely because the same Commander command can be submitted over
HTTP.

## Alternatives considered

- Fold into Commander as `commander declarative`: attractive for discovery, but
  couples the manifest contract to Commander release cadence and narrows MCP,
  WebUI, and artifact workflows.
- Make Service Mode the primary seam: improves sidecar deployment, but overstates
  what one API-key daemon can safely model for MSP or persona-scoped workflows.
- Keep only local CLI execution: simplest, but misses the deployment pattern
  used by Service Mode sidecars and Terraform-adjacent operators.

## See also

- [Commander Service Mode](../capabilities/COMMANDER_SERVICE_MODE.md)
- [Which tool when](../integrations/WHICH_TOOL_WHEN.md)
- [ADR index](README.md)
