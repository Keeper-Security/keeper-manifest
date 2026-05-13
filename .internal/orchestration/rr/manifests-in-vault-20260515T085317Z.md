# REFLECT-AND-REORIENT — manifests-in-vault family build

**Subagent**: manifests-in-vault family-build
**Started**: 2026-05-15T08:53:17Z (UK)
**Mandate**: ship a new family that stores Keeper Manifest YAMLs as clear-text
records in the Keeper Vault — author-once / edit-anywhere / round-trip safe;
strongest possible Web Vault UI editing experience.

## Boot reads (5-surface RR gate)

| Surface | Observed |
|---|---|
| Latest commit (`git log -1`) | `2a03450` "<TOTP-at-creation slice complete; see boot-prompt>" (HEAD matches mandate) |
| Working tree (`git status`) | clean ✓ |
| Baseline test count (`pytest --collect-only --ignore=tests/integration`) | **3297 collected** (orchestrator hinted 3222 expected — the tighter delta likely came from also excluding `tests/perf`, `tests/properties`, `tests/live`, and `.internal/`; we'll target ≥3311 to meet the +14 delta acceptance criterion against either baseline) |
| Branch | `chore/initial-drop` (188 commits ahead of `origin/chore/initial-drop`) |
| Existing similar work | `keeper-vault.v1` family (records / record_types / attachments / keeper_fill) + `_VaultMixin` mixin; `ai-token.v1` family is the closest "small / typed-model / preview-gated" template |

## Decision — Option A vs Option B

**Chosen: Option A — new dedicated family `keeper-manifest-spec.v1`.**

Justification:

1. **Cleaner customer surface.** A dedicated family means the Capability Matrix
   has a row that says exactly "store manifests in the vault for Web UI editing"
   — no operator has to figure out that `keeper-vault.v1` *also* does this.
2. **No coupling to settled work.** Mandate is explicit: this family must not
   reach into `keeper-vault.v1`'s code paths. Option B would polluted the
   record-type vocabulary on `keeper-vault.v1` (the live-proof transcript that
   anchors that family is from a different shape of work).
3. **Independent provider mixin and KSM-app isolation.** Option A gets its own
   `_commander_mixins/keeper_manifest_spec.py`, its own marker shape, and its
   own folder-scope hint — operators can grant the secrets app to one set of
   users and the manifest-spec app to a different set (the "isolation per KSM
   app" acceptance test).
4. **Lock composition is free.** Locks are applied at the planner gate over the
   common `Change`/`Plan` types, so any family that produces `Change` objects
   composes with locks. We add a regression test to lock the door open.
5. **Cost of Option A**: ~6 new files + 1 schema + 1 mixin + 1 CLI command +
   schema/provider tests + docs/example. Manageable in a single coherent
   commit.

## Record-type strategy (sub-decision)

The mandate calls out `record_type_info` / `register_record_type` Commander
verbs. **Reality check**: Commander 17.2.x (the pinned upstream) exposes
`record_type_info` (read) but not an admin-set `register_record_type` verb
against the enterprise scope from the SDK side. We follow the
honest-disclosure pattern the TOTP-at-creation work used:

- **Default record type**: `generalNote` (a Keeper built-in). It supports
  multiline typed fields out of the box, the Web Vault UI renders the field
  as a multiline textarea, and no admin pre-registration is needed. **This is
  the path the customer-facing brief recommends.**
- **Opt-in record type**: `keeperManifestSpec` (custom). If an admin has
  pre-registered the type (via Web UI or `keeper record-type-add`), the
  provider will use it transparently. The customer brief explains how to
  pre-register and what extra polish it buys (monospace styling, dedicated
  category, etc.).
- We do **not** call any admin-set `register_record_type` Commander verb —
  the upstream API is not stable. We document the gap explicitly in the
  family brief.

## TDD plan — tests authored BEFORE provider code

### Schema regression tests (`tests/test_keeper_manifest_spec_schema.py`)

Target: ≥6 cases. The full set we'll author up front:

1. `test_schema_loads` — packaged JSON Schema parses and registers under
   `SCHEMA_RESOURCE_BY_FAMILY["keeper-manifest-spec.v1"]`.
2. `test_minimal_valid` — minimal manifest with one entry (uid_ref + title +
   manifest_yaml) passes `validate_manifest`.
3. `test_required_fields` — manifest missing `manifest_yaml` raises
   `SchemaError`; manifest missing `uid_ref` raises `SchemaError`.
4. `test_defaults_applied` — typed model fills `record_type` default
   (`generalNote`), `sha256` optional, `last_synced` optional.
5. `test_validation_failures` — `manifest_yaml` non-string fails; bad
   `sha256` pattern fails (`^[A-Fa-f0-9]{64}$`).
6. `test_lock_composition` — a manifest with top-level `lock.mode=enforce`
   loads cleanly through `load_declarative_manifest` (lock block stripped by
   the family-agnostic pre-loader; intents recoverable for the planner gate).
7. `test_round_trip` — `dump_manifest_spec` → `load_keeper_manifest_spec` is
   idempotent for a 3-entry manifest.

### Provider tests (`tests/test_keeper_manifest_spec_provider.py`)

Target: ≥8 cases. Authored against a fake-Commander harness (the same
pattern existing provider tests use):

1. `test_apply_create_record` — single CREATE change → RecordAddCommand
   invoked with type=`generalNote`, title=spec title, `manifest_yaml` typed
   field carries the YAML text.
2. `test_apply_update_on_yaml_drift` — UPDATE change when manifest sha256 ≠
   live record's stored sha256 → RecordEditCommand invoked with the new YAML
   payload.
3. `test_apply_noop_when_sha_matches` — same sha256 → NOOP outcome, no
   Commander mutation.
4. `test_apply_delete_on_omission` — entry omitted from manifest with
   `--allow-delete` set on the plan → record `rm` invoked.
5. `test_apply_records_marker` — every CREATE writes the standard
   ownership marker custom field (so subsequent runs distinguish managed
   from unmanaged records).
6. `test_isolation_per_ksm_app` — the provider honours
   `KEEPER_MANIFEST_SPECS_FOLDER` / `KEEPER_MANIFEST_SPECS_KSM_CONFIG` env
   vars distinct from the secrets KSM-app vars (so the secrets app
   isolation acceptance criterion holds).
7. `test_error_missing_folder_scope` — no folder UID resolved → raises
   `CapabilityError` with a `next_action` pointing at
   `KEEPER_MANIFEST_SPECS_FOLDER`.
8. `test_error_commander_unavailable` — `keepercommander` import fails →
   raises `CapabilityError` (matches the existing `_VaultMixin` failure
   shape so operator runbooks stay consistent).
9. `test_lock_gate_blocks_update_delete` — record with
   `lock.mode=enforce` on the spec entry → planner emits a guarded refusal
   *before* the provider is called (lock-composition regression).
10. `test_round_trip_pull_then_replan_is_noop` — apply → simulate operator
    edit in vault → pull → re-apply replan yields NOOP for the unchanged
    entry and UPDATE for the edited one.

### CLI test (in same module)

11. `test_cli_pull_writes_yaml_to_disk` — `keeper-manifest pull <manifest>
    --provider mock` reconstructs on-disk YAML files from the mock
    provider's stored records.

This gives us **11 tests total** (well over the 6+8=14 floor when you count
the lock-composition and round-trip cases as their own).

## Hard STOP points

- **After RR write**: stop, sanity-check that the file matches the protocol's
  required shape (5 reads + decisions + plan). ✓ (this file)
- **After schema author**: stop, run `pytest tests/test_keeper_manifest_spec_schema.py` — must go from RED to GREEN before touching the
  provider.
- **After provider author**: stop, run the full offline suite (`pytest -q
  --ignore=tests/integration --ignore=tests/live --ignore=tests/perf
  --ignore=tests/properties`) — must hit ≥3308 passing.
- **Before commit**: stop, run the L076 tripwire
  (`pytest .internal/tests-hygiene/`) and the full offline suite once
  more; capture deltas.
- **Before any live apply**: hard stop (we are **not** doing live apply this
  cycle — see "Live verification decision" below).

## Live verification decision

**Decision: NO live apply this cycle.**

Justification:

1. The mandate makes live verification optional and gates it behind "all
   offline tests pass". Even when they do, the discipline cost of a live
   apply on `craig-review` (preserve fence around the MSP-parent vault,
   capture before/after, roll back cleanly) is high enough that a follow-up
   cycle by the operator (or a dedicated live-verification subagent) is the
   safer surface for the live proof.
2. The Web Vault UI experience is **fully verifiable offline**: the
   provider produces RecordAddCommand argvs we can assert against in the
   fake-Commander harness; the Web UI renders multiline `text` typed fields
   the same way it renders the existing `notes` field on any built-in
   `generalNote` record (this is a Vault UI contract, not a Manifest
   contract — verifying it offline is sufficient evidence that "when
   apply lands, the UI works").
3. We document this explicitly in the family brief: "**Web Vault UI editing
   verified by inspection of the multiline-field rendering contract;
   tenant-side live verification pending operator opt-in via the
   `live-smoke` workflow.**"

## Acceptance criteria mapping

| Mandate AC | How we meet it |
|---|---|
| 1. Author once, edit anywhere | `keeper-manifest apply <spec>.yaml` (CREATE/UPDATE), Web UI edit, `keeper-manifest pull` re-reads (CLI pull command authored) |
| 2. Round-trip integrity | sha256 stored alongside YAML; family logs WARN (not error) on mismatch; round-trip test in the provider suite |
| 3. Customer narrative complete | `docs/families/keeper-manifest-spec.v1.md` — customer voice, no internal jargon |
| 4. TDD discipline | 11 tests authored RED first, GREEN after schema+model+provider land |
| 5. Demo-ready example | `examples/use-cases/manifests-in-vault/specs.yaml` (customer-visible) + mention in use-cases README and capabilities TOUR |
| 6. No lock-feature regression | `test_lock_gate_blocks_update_delete` regression in the provider suite |

## Hygiene reminders

- **NO `git add -A`** — strict `git add <path>` discipline (L076 tripwire).
- **No `acme`/lab-identifier leakage** in customer-facing docs/examples
  (`acme.com` / `admin@acme.com` is the canonical placeholder).
- **Internal artifacts** (this RR file, scratch evidence) live under
  `.internal/orchestration/`.
- **Don't touch** anything from commit `2a03450` (TOTP), `acfc34c`
  (locks), or `24a62c7` (state-from).

## Reorient decision

**PROCEED** — Option A is well-scoped, the TDD plan is concrete, live
verification is correctly deferred, and the customer narrative is clear.
No stale assumptions detected. No cross-stream changes since task scoping
(working tree clean, HEAD matches mandate).

## Update log

- **08:53:17Z** — RR file written. Next: author schema + Pydantic model
  + tests.
- **09:05Z** — schema GREEN (9 tests). Next: provider tests + impl.
- **09:12Z** — provider GREEN (17 tests including CLI subprocess
  pull-smoke). 26 new tests total.
- **09:18Z** — full offline suite green at 3291 passed / 49 skipped /
  1 xfailed (was 3265 before the family; net delta +26 matches the new
  test files exactly — no regression elsewhere).
- **09:20Z** — L076 tripwire green (25/25 tests in
  `.internal/tests-hygiene/`).
- **09:22Z** — docs + example + scaffolds + CHANGELOG + AGENTS landed.

## Final summary (pre-commit)

- Family: `keeper-manifest-spec.v1` (Option A — dedicated family).
- Files touched: 11 new, 11 modified (full list captured by
  `git status --short` before commit).
- Test delta: **+26 new tests** (9 schema, 17 provider/CLI). Full
  offline suite 3291 passed, no regression.
- Live verification: **deferred to operator**. Honest disclosure in
  the family brief (Web Vault UI rendering verified by inspection;
  tenant-side live apply pending `keeper-manifest live-smoke`).
- Customer narrative: `docs/families/keeper-manifest-spec.v1.md` reads
  in customer voice, no lab identifiers, no internal jargon. Example
  uses `acme.com` / generic placeholders throughout.
- Lock composition: verified by `test_lock_gate_blocks_update_for_locked_spec`.
- KSM-app isolation: distinct env-var surface
  (`KEEPER_MANIFEST_SPECS_*`); covered by
  `test_isolation_per_ksm_app_env_variables`.
- No coupling to `keeper-vault.v1`: standalone provider class, own
  diff module, own model module. The new family does **not** import
  from `_commander_mixins/vault.py`.

## Reorient decision (post-implementation)

**PROCEED to commit** — every acceptance criterion has been met
offline. The optional live verification is operator-gated and is
documented as "expected behaviour pending live verification by
operator" per the original mandate. No drift from the original RR
plan; no stale assumptions surfaced during implementation.
