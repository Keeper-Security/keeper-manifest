# v2 — full-Commander coverage: decision record

This document freezes the answers to the six open questions surfaced by the
2026-04-26 full-Commander-coverage roadmap. Revisit only on explicit
re-decision.

## Q1 — Schema family naming

**Decision: N small families, one schema file per family, namespaced under
`keeper_manifest/core/schemas/<family>/<family>.v1.schema.json`.**

Rationale: a single mega-schema would push past the JSON-Schema mental
budget for plan/diff (vault records alone add ~30+ record types via
Commander's `recordv3.py`). Per-family files let users import only what they
need and let Keeper Manifest ship families independently.

Naming + ownership:

| Family | First version | First-class blocks (top-level keys) |
|---|---|---|
| `pam-environment` | `v1` (already available) | `projects`, `shared_folders`, `gateways`, `pam_configurations`, `resources`, `users` |
| `keeper-vault` | `v1` | `records`, `record_types`, `attachments`, `keeper_fill` |
| `keeper-vault-sharing` | `v1` | `folders`, `shared_folders`, `share_records`, `share_folders` |
| `keeper-enterprise` | `v1` | `nodes`, `users`, `roles`, `teams`, `enforcements`, `aliases` |
| `keeper-integrations-identity` | `v1` | `domains`, `scim_endpoints`, `email_configs` |
| `keeper-integrations-events` | `v1` | `automator_endpoints`, `audit_alerts`, `api_keys` |
| `keeper-ksm` | `v1` | `ksm_apps`, `ksm_clients`, `ksm_shares` |
| `keeper-pam-extended` | `v1` | `gateway_configs`, `rotation_schedules`, `discovery_rules`, `service_mappings`, `saas_mappings` |
| *Security / posture reports* | — | shipped as `keeper-manifest report` verbs (Q3); **no** `schema:` family |
| `keeper-epm` | `v1` | `epm_deployments`, `epm_agents`, `epm_policies`, `epm_collections` |

Manifests declare `schema: <family>.<version>` at the top — same shape as
existing `pam-environment.v1`. Cross-family references use
`<family>:<key>:<lookup>` form (e.g. `keeper-enterprise:teams:eng-team`)
so a vault-share can target an enterprise-team without bundling them in
one document.

### Q1 amendment — 2026-04-26: `keeper-integrations` → N=2 families

The 2026-04-26 schema-design memo for integrations recommended splitting
declarative-friendly identity surfaces (domains, SCIM, outbound email) from
one-shot / webhook-heavy surfaces (automator, audit alerts, API keys). The
monolithic `keeper-integrations.v1` scaffold is **removed**; manifests MUST
use `keeper-integrations-identity.v1` and/or `keeper-integrations-events.v1`.
Cross-refs between halves use the same `family:key:lookup` grammar (e.g.
events-side `keeper-vault:records:` for key material).

### Q1 amendment — 2026-04-26: posture manifests rejected; report verbs instead

The 2026-04-26 design memo concluded that the posture surface (BreachWatch,
compliance, security-audit, weak-password / reused-password / expired-record
reports) is intrinsically read-only and one-shot — a poor fit for idempotent
declarative manifests.

Those surfaces ship as `keeper-manifest report` runtime verbs per Q3. From
**2026-05-14** onward the exploratory posture manifest registration was
**removed entirely** from `SCHEMA_RESOURCE_BY_FAMILY` (no placeholder family in
introspection or validation — operators use report verbs directly).

Replacement verbs (already enumerated in Q3): `compliance-report`,
`security-audit-report`, `password-report`, `breachwatch-list`,
`record-totp`, `enterprise-reports`.

## Q2 — Back-compat policy when Commander deprecates a flag Keeper Manifest relies on

**Decision: 2-version overlap window. When upstream deprecates, Keeper Manifest keeps
the old behaviour for at least 2 Commander pin bumps (typically ~6-12
weeks) under a `deprecated_in: <commander-sha>` annotation in the matrix.**

Mechanism:

1. `sync_upstream.py --check` flags removed flags as `WARNING (deprecated)`
   for the first pin-bump cycle, `ERROR (removed)` from the third bump
   onward.
2. Each schema field with a deprecated upstream backing carries
   `"x-keeper-deprecated": {"since-pin": "<sha>", "remove-after-pin":
   "<sha>", "reason": "..."}` in the schema JSON. `keeper-manifest validate`
   emits a warning stage-3 message; `keeper-manifest plan` emits a comment
   in the diff.
3. Hard removals require a new schema major (`v2`) + 12-week deprecation
   notice in `CHANGELOG.md` + a `migrate <from> <to>` CLI helper.

## Q3 — Which runtime-only categories get `keeper-manifest` passthrough surface

**Decision: ship `keeper-manifest run <commander-cmd>` (single passthrough verb) AND
`keeper-manifest report <commander-cmd>` (read-with-redaction verb). NOT a per-command
verb each.**

Two verbs because their semantics differ:

| Verb | Wraps | Output | Redaction | Examples |
|---|---|---|---|---|
| `keeper-manifest run` | runtime/session commands that mutate / launch / open | streams to TTY, exit code passed through | minimal — caller asked for it | `connect`, `tunnel start/stop`, `pam launch`, `supershell`, `ssh-agent`, `service start` |
| `keeper-manifest report` | read-only commands that emit JSON or report tables | captured, parsed, redacted, printed | full — strip secret fields, mask UIDs in `--quiet` | `aram audit-report`, `compliance-report`, `security-audit-report`, `password-report`, `record-totp`, `enterprise-reports`, `device-management list` |

Out of scope for both: anything in the dropped-design column (msp,
distributor, two_fa enrollment, verify_records, convert) — those need a
product decision before any wrapper ships. `pam_debug` stays out;
debug surfaces are not for end users.

## Q4 — Live-proof per phase or batched at v2.0

**Decision: per-family, gated by the schema-family declaration.**

Each `<family>.<version>` schema must carry one of:

```jsonc
"x-keeper-live-proof": {
 "status": "supported" | "preview-gated" | "upstream-gap",
 "evidence": "<path to live-proof transcript or 'pending'>",
 "since-pin": "<commander-sha>"
}
```

Rationale: batching at v2.0 means no public release for the entire
duration of the rollout (likely 6+ months of work). Per-family keeps the
release cadence small and makes regressions caught at the family
boundary, not at v2.0 RC.

Each family lands with a `proof-transcript.md` referenced from the
schema's `evidence` field.

## Q5 — MSP and EPM in product scope

**Decision:**

- **MSP** → ~~**dropped-design (watch-only).**~~ **In-scope.** Un-drop
  triggers fired:
  - (a) MSP test tenant available with a stable read-only smoke harness
    (typed `NotMspLicensed` sub-status, FD-based KSM creds handoff,
    `tenant_is_msp_licensed` envelope flag, 10/10 unit tests).
  - (b) Customer demand for declarative MSP confirmed.
  - First-slice target: **`msp-add-mc`** (add managed company) full
    lifecycle — validate / plan / diff / apply — under a new schema
    family **`msp-environment.v1`**. Mirrors `pam-environment.v1`'s
    first slice scope (one canonical write verb wired end-to-end through
    the Commander provider) rather than vault.v1's read-many-write-few
    shape.
  - Design memo: `docs/families/MSP_FAMILY_DESIGN.md`.
- **EPM (PEDM)** → **scope kept.** Triggers for actual implementation:
  (a) `pedm_admin.py` source audit lands a capability snapshot, (b) at
  least one EPM customer of Keeper Manifest exists, (c) CI runs a fresh
  PEDM-licensed tenant smoke. Until all three, EPM is a watchlist row
  only — no schema until the audit lands.

The asymmetry: MSP requires a special tenant license that needs explicit
provisioning; EPM is part of standard enterprise tenants we already test
against, so the audit is cheap and the schema work has a defensible ROI.

## Q6 — Definition of "all of Commander"

**Decision: 137 statically registered command roots, machine-counted via
the `register_commands` family of functions across the Commander tree.**

This is the unit of coverage maintained by `scripts/sync_upstream.py`. The
extractor counts:

- `keepercommander.commands.base.commands[<name>]` registrations in every
  `register_*_commands` function.
- Nested `GroupCommand` trees expanded one level (so `pam connection edit`
  counts as a leaf, not as `pam connection`).
- External register paths: `keepercommander.importer.commands.register_commands`,
  `keepercommander.plugins.commands.register_commands`,
  `keepercommander.rsync.command.register_commands`,
  `keepercommander.commands.pedm.pedm_admin.register_pedm_commands`,
  `keepercommander.commands.workflow.registry.register_commands`.

Out of count:

- helpers/ + subpackage internals (e.g. `pam/config_helper.py`).
- `start_service` Slack/Teams setup is one root, not multiple.
- alias registrations (`commander.aliases[...]`) are tracked separately
  in the matrix but do not increase the coverage denominator.

`docs/capabilities/CAPABILITY_MATRIX.md` carries the per-bump count with the canonical
denominator. A coverage cell reads `<supported>/<total>` (e.g. `27/137`)
and the CI drift check fails if the denominator drops without a
matching `--allow-pin-shrink` flag (avoids accidental upstream deletion
masking as coverage progress).

## Out-of-scope

Authentication factor enrollment (`two_fa add/delete`), record format
conversion (`convert`), record repair (`verify_records`), debug
graph/ACL writers (`pam_debug`) remain dropped-design with un-drop
triggers documented separately. These are explicit non-goals for v2.0
and beyond.

## Cross-references

- Schema scaffolding: `keeper_manifest/core/schemas/<family>/`.
- Live-proof field schema: `keeper_manifest/core/schemas/_meta/x-keeper-live-proof.schema.json`.
