# PAM parity program — when a family is “ready”, not scaffolded

PAM parity acceptance criteria are tracked alongside this document;
delivery cadence is not part of the public SDK.

**Last updated:** 2026-05-14 (`msp-target-admin-bootstrap.v1` G4 live apply
documented in the MSP lab evidence index narrative).
Inventory rows for `keeper-enterprise.v1`, `msp-environment.v1`,
and `msp-target-admin-bootstrap.v1` reconciled against live evidence at
[`demo/msp-lab/evidence/INDEX.md`](../live-proof/README.md).

This document defines what **“supported like PAM”** means in *this* repo, why the
README must **not** claim universal GA until those gates pass, and the phased
work to lift each manifest family from **schema-only** to **production**.

## The PAM bar (Definition of Done)

Treat `pam-environment.v1` + `CommanderCliProvider` + `MockProvider` as the
reference. A manifest family **F** clears the PAM bar only when **all** of the
following are true:

1. **Schema** — Packaged JSON Schema under `keeper_manifest/core/schemas/` with
   `x-keeper-live-proof.status: supported` (or `preview-gated` with explicit
   scope in `CHANGELOG.md`), not `scaffold-only` / `upstream-gap` / `dropped-design`.
2. **Validation** — `keeper-manifest validate` loads **F**’s schema by manifest `schema:` key
   (yes **Phase 0 implemented:** `keeper_manifest/core/schema.py` registry +
   `resolve_manifest_family`; legacy PAM uses `version`+`name` without `schema`.)
3. **Typed core** — Pydantic (or equivalent) models round-trip the manifest and
   are used in plan/diff, not “dict-only” passthrough for **F**.
4. **Discover** — Commander-backed discovery returns `LiveRecord` shapes that
   `compute_diff` understands for **F** (folder scope, ownership markers or
   agreed substitute).
5. **Plan / apply** — `keeper-manifest plan` / `keeper-manifest apply` invoke the correct Commander
   surfaces for **F** with the same exit-code contract as PAM; deletes remain
   gated and marker-aware where applicable.
6. **Tests** — Offline tests cover validate → plan → apply (mock) and
   contract tests for Commander payloads; no family ships on schema CI alone.
7. **Live proof** — Sanitized transcript under `docs/live-proof/` referenced
   from the schema’s `x-keeper-live-proof.evidence`, with live smoke on a
   lab tenant (per `docs/v2-roadmap-decisions.md` Q4).
8. **Matrix** — `docs/capabilities/CAPABILITY_MATRIX.md` / snapshot row shows **F** as
   supported, not “scaffold-only”.

Until **all eight** hold, the family is **not** “GA like PAM” regardless of how
complete the JSON file looks.

## Current inventory (honest snapshot)

| Family | Packaged schema | Wired into `keeper-manifest` core + Commander provider | Typical `x-keeper-live-proof` |
|--------|-----------------|------------------------------------------|--------------------------------|
| `pam-environment.v1` | yes (`pam-environment.v1.schema.json`) | **yes** | `supported` on proven paths |
| `keeper-vault.v1` | yes | **partial** — `keeper-manifest validate` (offline + `--online` Commander + folder), `plan` / `diff` / `apply` on mock + Commander L1 **`login`** (create + **v3 JSON UPDATE** via `RecordEditCommand` + `return_result` guard, marker refresh, `rm`); `compute_vault_diff` semantic scalar **login** compare (manifest `fields[]` vs flattened live — see [`VAULT_L1_DESIGN.md`](../families/VAULT_L1_DESIGN.md) §4); matrix + `supported` live proof still **G6 / V8** | `scaffold-only` |
| `keeper-vault-sharing.v1` | yes | **no** | `scaffold-only` |
| `keeper-enterprise.v1` | yes | **partial** — typed models, `compute_enterprise_diff` (Phase F primary `uid_ref` + secondary `email` match — `keeper_manifest/core/enterprise_diff.py`), Commander apply via `_with_mc_context(target_mc, …)` SwitchToMc/SwitchToMsp wrap (`enterprise.py:609-617`), plan-time `discover_enterprise_for_target_mc(...)` (Phase E framing-fix). Live: 5/5 invite **CREATE** apply 2026-05-14T11:23-11:31Z (evidence INDEX rows 16; summary `17-phase-d-apply-summary-…`); 5/5 cohort plan smoke post-Phase-F (INDEX rows 26 + 28-31; summary `32-…`). UPDATE / role-attach live apply **NOT YET** — gated on operator invite-accept clicks (operator-vs-schema detail tracked in this inventory narrative). Schema `x-keeper-live-proof.status` still reads `preview-gated` while CREATE-only evidence leads the honest snapshot row. | partial (CREATE live-proven; UPDATE evidence pending) |
| `msp-environment.v1` | yes | **yes** — typed models, drift-normalising diff (file_plan slug → `MSP_FILE_PLANS`; plan-tier auto-bundles tolerated; `mc_enterprise_id` excluded — R2 patches), Commander apply via `MSPAddCommand` / `MSPUpdateCommand` / `MSPRemoveCommand`, `import` via `adopt_managed_companies` on KSM mixin. Live: 5-MC create apply 2026-05-14T10:13Z (evidence INDEX row 04); idempotent 5×noop replan post-R2 (INDEX row 08). Schema `x-keeper-live-proof.status` still reads `scaffold-only` despite live apply + replan evidence (tracked in honesty caveats on this row). | live-proven on `validate` + `plan` + `apply` + `import` (`adopt_managed_companies`); schema marker stale |
| `msp-target-admin-bootstrap.v1` | yes (G1 commit `425d0fe`) | **yes** — same core as partial row pre-G4, plus **G4 live apply 2026-05-14** on MSP lab managed companies **acme-corp** (`329108`) and **acme-pam** (`329110`) using fresh disposable `admin+*@acme.com` plus-address emails (ephemeral `/tmp` manifests per lab procedure). `keeper-manifest --provider commander apply` exit 0; idle re-plan `summary.create=0` (NOOP reconciliation may still serialize one `noop` JSON row — zero actionable deltas). 60 offline family tests unchanged. Schema `x-keeper-live-proof.status`: **`supported`** with `since_pin: 7395c34`. | live plan + live apply proven (G4) |
| `keeper-integrations-identity.v1` | yes | **no** | scaffold-only |
| `keeper-integrations-events.v1` | yes | **no** | scaffold-only |
| `keeper-ksm.v1` | yes | **no** (KSM bootstrap + helpers are separate CLI/SDK paths) | scaffold / partial |
| `keeper-pam-extended.v1` | yes | **no** | scaffold-only / stubs |
| `keeper-epm.v1` | yes | **no** | watchlist (V2 Q5) |

Runtime verbs (`keeper-manifest report`, future `keeper-manifest run`) are **not** manifest families; they
have their own redaction + argv bars (`docs/v2-roadmap-decisions.md` Q3).

The eight-item PAM bar evaluated against the rows updated above. `✓` = met with
cited evidence; `partial` = partially met (qualifier); `no` = not met; `[VERIFY]`
= evidence path not yet established.

| PAM bar item | `keeper-enterprise.v1` | `msp-environment.v1` | `msp-target-admin-bootstrap.v1` |
|---|---|---|---|
| 1. Schema (`x-keeper-live-proof.status` honest) | partial (schema marker reads `preview-gated`; honest snapshot is "live CREATE proven, UPDATE pending") | partial (schema marker still reads `scaffold-only`; reality is live-proven; caveat called out in the inventory row narrative) | ✓ **`supported`** + `since_pin` (G4 2026-05-14) |
| 2. Validation (registry + `keeper-manifest validate`) | ✓ ([`keeper_manifest/core/schema.py:148`](../../keeper_manifest/core/schema.py)) | ✓ (`keeper_manifest/core/schema.py:162`) | ✓ (`keeper_manifest/core/schema.py:163-165`; G1 smoke INDEX row 34) |
| 3. Typed core (models in plan/diff) | ✓ (`keeper_manifest/core/enterprise_diff.py`; Phase F `_index_users_by_email`) | ✓ (drift-normalised diff for plan/addons/file_plan) | ✓ (`keeper_manifest/core/models_msp_target_admin_bootstrap.py`; `core/msp_target_admin_bootstrap_diff.py`) |
| 4. Discover (Commander returns `LiveRecord`-shape) | ✓ (Phase E `_PamCoreMixin.discover_enterprise_for_target_mc`; INDEX row 19 — 8→0 MSP-parent skip rows) | ✓ (`discover_managed_companies` round-trip on MSP scope) | ✓ (delegates to enterprise discover via `target_mc`; INDEX row 36/37) |
| 5. Plan / apply (correct Commander surfaces + exit codes) | partial — CREATE apply ✓ (`EnterpriseUserCommand --add --invite`; 5/5 INDEX row 16); UPDATE apply wire ✓ in source (`enterprise.py:858-913`) but no live UPDATE apply evidence yet (operator-gate) | ✓ (`MSPAddCommand`/`MSPUpdateCommand`/`MSPRemoveCommand`; INDEX row 04; idempotent INDEX row 08) | ✓ — live `CreateEnterpriseUserCommand` apply inside `_with_mc_context` (G4 2026-05-14); `plan` exit 2 on first CREATE manifest is `EXIT_CHANGES` (normal) |
| 6. Tests (offline + contract) | ✓ (`tests/test_enterprise_apply.py`, `tests/test_enterprise_user_apply.py`; Phase F +7, Option-3 +13, Phase E +4) | ✓ (`tests/test_msp_*.py`; R2 drift patches under test) | ✓ (60 tests: schema/model 21 + diff 13 + discovery 6 + apply 12 + redaction 8) |
| 7. Live proof (sanitized transcript under `docs/live-proof/`) | partial — multi-phase Commander evidence under `demo/msp-lab/evidence/` (rows 04, 14-19, 23, 24-32). Sanitized transcript under `docs/live-proof/` **not** regenerated; PAM-bar §7 cites that path specifically. **[VERIFY]** for §7 strict interpretation. | partial — live evidence under `demo/msp-lab/evidence/04` + `08` (apply + idempotent replan). Same `docs/live-proof/` gap as enterprise row. **[VERIFY]** for §7 strict interpretation. | partial — MSP lab operator audit narrative for G4 + historical plan smoke INDEX 36/37. Same `docs/live-proof/` relocation **[VERIFY]** as other MSP-lab-backed rows unless a customer-surface transcript is copied there. |
| 8. Matrix ([`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](./KEEPER_MANIFEST_CAPABILITY_MATRIX.md) row) | row exists; `apply(commander): yes`. Honesty caveat (CREATE only) belongs in row notes. | row exists; `apply(commander): yes`, `import: yes`. Aligned with reality. | row exists; **`apply(commander): yes`** after G4 2026-05-14. |

PAM bar §7 specifically calls out the `docs/live-proof/` location with the
schema's `x-keeper-live-proof.evidence` pointer. The MSP lab evidence under
`demo/msp-lab/evidence/` is multi-phase Commander-backed and considerably
richer than what a `docs/live-proof/` transcript would carry, but the PAM-bar
language has a specific path. `[VERIFY]` flags above are honest about that
strict-interpretation gap, not the existence of evidence.

## Phased plan to earn a “everything GA” README

Workstreams are ordered so each unlocks honest README tightening without lying
about Commander coverage.

### Phase 0 — Registry and honesty (foundation)

**Implemented (2026-04-26):**

- `keeper_manifest/core/schema.py`: `SCHEMA_RESOURCE_BY_FAMILY`, `resolve_manifest_family`,
  `load_schema_for_family`, `packaged_schema_families`; `validate_manifest` resolves
  family + rejects `dropped-design` families before instance validation.
- Optional `schema: pam-environment.v1` on PAM manifests (JSON Schema + canonicalise).
- `keeper_manifest/core/manifest.py`: `read_manifest_document`; `load_manifest` refuses
  non-PAM typed loads with a clear `ManifestError`.
- `keeper-manifest validate`: JSON Schema for any packaged family. **`pam-environment.v1`**
  runs uid_ref graph offline and full stages 4–5 with `--online`. **`keeper-vault.v1`**
  runs `build_vault_graph` offline (stages 1–3 analogue) and stages 4–5 with
  `--online` + Commander + folder scope (no PAM gateway probe).

**Still open in later phases:**

- Typed models + Commander/provider slices for non-PAM families that are still
  **no** or **scaffold-only** in the [inventory table](#current-inventory-honest-snapshot)
  below (excluding the **`keeper-vault.v1` L1 partial** row, which already has models + graph + mock + Commander slice — **G6/V8** + §7 remain).
- README hero stays PAM-first until those land.

### Phase 1 — Vault + sharing (highest agent value)

**1a (available incrementally):** `examples/scaffold_only/*.yaml` samples; CI
validates them; `keeper-manifest validate --json` exposes `schema_only`, `pam_full`,
`vault_offline`, and `vault_online` (latter requires Commander + folder) for
agents.

- **`keeper-vault.v1` L1 (on `main`):** typed models (`vault_models.py`), graph
  (`vault_graph.py`), `compute_vault_diff` + mock round-trip, Commander discover
  (`login` filter) + apply (create, **v3** `RecordEditCommand` UPDATE + `return_result`
  guard, marker, `rm`), `keeper-manifest validate --online`, semantic scalar `login` diff — see
  [`VAULT_L1_DESIGN.md`](../families/VAULT_L1_DESIGN.md) §4. **PAM-bar closure** still needs
  live proof + matrix + `VAULT_L1_DESIGN` §7 and
  `docs/live-proof/README.md` (regenerated against a live tenant; not in this initial drop).
- **`keeper-vault-sharing.v1`:** typed models + graph + mock + Commander + live
  proof (reuse vault patterns).

### Phase 2 — Enterprise + integrations

- Enterprise nodes/users/roles/teams: align payloads to pinned Commander;
  graduate matrix rows from “scaffold-only” only after live proof slices.
- Split integrations families: identity vs events; respect `uid_ref` grammar
  from `keeper_manifest/core/schemas/CONVENTIONS.md`.

### Phase 3 — KSM + pam-extended

- `keeper-ksm.v1`: connect schema to existing bootstrap / share flows where
  declarative; avoid duplicating `keeper-manifest bootstrap-ksm` semantics in two ways.
- `keeper-pam-extended.v1`: lift `maxItems: 0` stubs when Commander paths exist;
  mark `upstream-gap` until Commander exposes stable idempotent writers.

### Phase 4 — EPM and posture

- **EPM**: only after V2 Q5 triggers (audit + customer + licensed smoke).
- **Posture**: no manifest family; expand `keeper-manifest report` with memos .
  README “all GA” explicitly **excludes** dropped-design posture-as-manifest.

### Phase 5 — README top-level GA refresh

When **every non-dropped family** that remains in product scope hits the PAM bar,
update the `README.md` hero paragraph to state **multi-family GA** and link this
file as retired / archived. Until then, the README stays **PAM-first** with a
clear per-family table.

**Phase 5 is NOT cleared for universal README GA** (`keeper-enterprise.v1`,
`msp-environment.v1`; plus umbrella README wording) as of 2026-05-14. The gating bar
where still applicable is **live `apply` evidence** for scopes that advertise
mutation parity.

**`msp-target-admin-bootstrap.v1` — Phase-5 scoped closure for this family:** G4 live
apply + idle re-plan on MSP lab MCs documented 2026-05-14
(via MSP lab INDEX + manifests narrative).

Detailed row notes:

- `keeper-enterprise.v1` — CREATE / invite apply is live-proven (5/5 invitations
  emitted 2026-05-14T11:23-11:31Z, INDEX row 16). UPDATE / role-attach apply is
  **not yet** live-proven — gated on operator invite-accept clicks for invite-path cohorts (**admin-bootstrap avoids that gate** via `CreateEnterpriseUserCommand`).
  Plan-only evidence is meaningful but does not promote broader enterprise UA claims.
- `msp-environment.v1` — live apply + idempotent replan **are** proven (INDEX
  rows 04, 08). Phase 5 promotion is closer here than `keeper-enterprise` invite-gated deltas, but the schema's `x-keeper-live-proof.status` marker still reads `scaffold-only`
  on disk (see honesty caveats in the inventory row above).

In short: live plan exercises the diff engine and discovery framing; live apply
exercises the actual Commander writers, idempotency, and observable-state
round-trip. Phase 5 umbrella README language still awaits the consolidated sweep.

## Devil’s-advocate guardrails

- **No README marketing ahead of Phase 0–1** — scaffold JSON is not “available”
  capability; it is design and CI surface only.
- **Spikes do not clear the bar** — a demo script does not replace live proof +
  matrix + tests.
- **V2 boundaries stay explicit** — MSP, `convert`, `pam_debug`, etc. remain out
  of declarative scope until product re-opens them; the README can still say
  “platform GA for Keeper Manifest” while listing those as Commander-direct by design.

## Owners

- **Product** — live tenant, pin bumps, customer priority, which family
  is next after vault L1.
- **Implementers** — registry + per-family provider slices + tests + proof
  transcripts.
- **Docs** — README readiness table + `CAPABILITY_MATRIX.md` stay mechanically
  aligned with `x-keeper-live-proof` and this program.
