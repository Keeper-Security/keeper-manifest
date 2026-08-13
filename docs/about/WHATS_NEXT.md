# What's next for Keeper Manifest

Customer-facing product direction. Technical capability status remains in
[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md).

Keeper Manifest treats your YAML as the source of truth: **plan** shows the
delta, **apply** makes it real, and ownership markers keep the tool from editing
records it does not manage. The work below builds on that - safer deletes,
clearer impact analysis, and cleaner adoption of new Keeper capabilities.

## Safer change and recovery

- **Stable identity when something is recreated.** If a managed record is
  removed and applied again, operators get a clear map from the logical name in
  the manifest (`uid_ref`) to the previous and new Keeper record IDs, plus a
  warning when recreate would break anything that still points at the old ID.
- **Richer impact analysis before delete or rotate.** Beyond “what else in this
  manifest depends on this item,” impact analysis surfaces live consumers -
  shares, Secrets Manager apps, and related links - so high-risk deletes are
  visible before you confirm them.
- **Delete remains opt-in.** Destructive apply continues to require
  `--allow-delete`; unmarked or foreign-managed objects stay out of scope.

## Clearer day-2 operations

- **Domain and email aliases that plan cleanly.** After aliases are applied,
  plan/apply can confirm they already match the tenant (fewer noisy false
  “change” rows).
- **Honest guidance when the platform cannot read something back.** Where Keeper
  does not yet return a setting in inventory (for example some enterprise policy
  fields), the plan output says so and points to the supported workaround instead
  of implying perpetual drift.
- **Adoption after external imports.** For migrations such as CyberArk or
  password-manager imports done in Commander first, the supported path is:
  import in Commander → `discover` / `import` with Keeper Manifest so ownership
  is explicit and reviewable. See
  [`safer-change-and-migrations.md`](../operations/safer-change-and-migrations.md).

## Broader platform coverage (as Keeper ships APIs)

- Nested shared folders, CNAPP/CSPM remediation, and richer Secrets Manager
  inventory - wired when design and stable readback exist.
- AI/NHI agent lifecycle, JIT release hooks, MCP policy enforcement, and
  Slack-backed approval unlocks - available in manifests for validation today;
  live apply when Keeper exposes the matching control plane.
- Multi-tenant service-mode scoping for MSPs - when Commander can separate
  credentials per managed company / persona.

## Quality and packaging

- Current Commander pin and recent capability wiring packaged for release.
- Fresh live-lab proofs against the current Commander line.
- Optional machine-readable output envelope for CI and automation, without
  breaking existing scripts.

## Platform alignment (maintainer)

Track Commander tags vs `upstream/release`, NSF/MCP/Terraform readiness, and
dogfood attach points in
[`ALIGNMENT_REGISTRY.md`](../capabilities/ALIGNMENT_REGISTRY.md). Post-tag
Commander commits that are not yet on the published pin live in
[`COMMANDER_RELEASE_BRANCH_DELTA.md`](../capabilities/COMMANDER_RELEASE_BRANCH_DELTA.md).

## Recommended near-term focus

Safer recreate messaging and stronger pre-delete impact analysis - the changes
that reduce operational surprise when records must be replaced.
