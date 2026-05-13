# G1 — `msp-target-admin-bootstrap.v1` schema + Pydantic model + family registry

**Date:** 2026-05-14
**Phase:** G1 of the admin-bootstrap migration (post strategic-pivot at 14:02 UTC+1).
**Status:** GREEN. Schema validated, typed model wired, registry recognises the family,
parent CLI `validate` exits 0 on a minimal manifest and exit 2 on a malformed one.

This evidence accompanies the single commit landing G1. Investigation context:
[`33-create-user-admin-bootstrap-investigation-2026-05-14.md`](33-create-user-admin-bootstrap-investigation-2026-05-14.md).
Reference implementation: [`examples/05-msp-target-admin-bootstrap/bootstrap.py`](../../../examples/05-msp-target-admin-bootstrap/bootstrap.py).

---

## §1 What landed

| Artefact | Path | Purpose |
|----------|------|---------|
| JSON Schema | `keeper_manifest/core/schemas/msp-target-admin-bootstrap/msp-target-admin-bootstrap.v1.schema.json` | Draft-2020-12 schema. Envelope: `schema`, `target_mc`, optional `metadata`, `rows[]` (minItems 1). Row: `uid_ref` (`^[a-z][a-z0-9_-]*$`), `email`, optional `name`/`node`/`folder`/`verbose`. `additionalProperties: false` everywhere. |
| Pydantic models | `keeper_manifest/core/models_msp_target_admin_bootstrap.py` | `MspTargetAdminBootstrapRow` (manifest + observable-state) and `MspTargetAdminBootstrapManifestV1` (envelope). `model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, populate_by_name=True)`. Loader `load_msp_target_admin_bootstrap_manifest(document)` wraps Pydantic `ValidationError` in `SchemaError`. |
| Schema registry | `keeper_manifest/core/schema.py` | New constant `MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY` + entry in `SCHEMA_RESOURCE_BY_FAMILY`. |
| Typed loader dispatch | `keeper_manifest/core/manifest.py` | New branch in `load_declarative_manifest_string` returning the typed family model. |
| Tests | `tests/test_msp_target_admin_bootstrap_v1.py` | 21 new tests covering schema validation (9), typed model (6), registry/loader (4), CLI integration (2). |

## §2 RED → GREEN evidence (3 representative)

All three failed on first run before any implementation existed; pasted verbatim from the
pytest output captured during the RED phase.

**Test 1 — `test_minimal_valid_manifest_loads`** (`tests/test_msp_target_admin_bootstrap_v1.py:108`)

```text
>       parsed = load_msp_target_admin_bootstrap_manifest(doc)
E       NotImplementedError: stub
keeper_manifest/core/models_msp_target_admin_bootstrap.py:17: NotImplementedError
```

Fix: real loader + envelope model land in
`keeper_manifest/core/models_msp_target_admin_bootstrap.py`.

**Test 2 — `test_model_rejects_password_field_in_manifest`** (`tests/test_msp_target_admin_bootstrap_v1.py:237`)

```text
>           MspTargetAdminBootstrapRow.model_validate(
E           AttributeError: type object 'MspTargetAdminBootstrapRow' has no attribute 'model_validate'
tests/test_msp_target_admin_bootstrap_v1.py:237: AttributeError
```

Fix: replace stub class with a real Pydantic `BaseModel` subclass with
`extra="forbid"`.

**Test 3 — `test_validate_cli_recognizes_new_family`** (`tests/test_msp_target_admin_bootstrap_v1.py:297`)

```text
>       assert result.exit_code == EXIT_OK, result.output
E       AssertionError: validation failed: Unknown manifest family 'msp-target-admin-bootstrap.v1'. ...
E       assert 2 == 0
tests/test_msp_target_admin_bootstrap_v1.py:297: AssertionError
```

Fix: register the family in `SCHEMA_RESOURCE_BY_FAMILY` (`keeper_manifest/core/schema.py`).
The CLI validate path needed no source change — once the family is registered, the
existing schema-only fall-through emits `ok: schema-valid (...)` and exits 0.

## §3 Test count delta

| Phase | Total collected |
|-------|----------------|
| Baseline (pre-G1) | 3008 |
| After G1 | 3029 |
| Delta | **+21** |

Full-suite result: `2953 passed, 75 skipped, 1 xfailed, 32 warnings in 19.04s`.
No regressions. (Pre-existing skipped + xfailed counts unchanged.)

## §4 Lint results

- `python3 -m ruff check keeper_manifest/ tests/test_msp_target_admin_bootstrap_v1.py` → **All checks passed!**
- `python3 -m ruff format --check keeper_manifest/ tests/test_msp_target_admin_bootstrap_v1.py` → **247 files already formatted**

## §5 Smoke validation (Block 4)

Manifest authored at `/tmp/g1-smoke-bootstrap.yaml`:

```yaml
schema: msp-target-admin-bootstrap.v1
target_mc: 329108
rows:
  - uid_ref: acme-corp-admin
    email: msawczyn+acme-corp-admin@augenblik.eu
    name: Acme Corp Admin
```

Command + result (captured in `34-g1-validate-smoke-2026-05-14.log` / `.err`):

```
$ python3 -m keeper_manifest.cli.main validate /tmp/g1-smoke-bootstrap.yaml
ok: schema-valid (msp-target-admin-bootstrap.v1); uid_ref graph + online stages skipped (PAM-only until docs/PAM_PARITY_PROGRAM.md provider slices land).
exit=0
```

JSON mode (also captured in `34-g1-validate-smoke-2026-05-14.log`):

```json
{
  "ok": true,
  "family": "msp-target-admin-bootstrap.v1",
  "mode": "schema_only",
  "manifest_path": "/private/tmp/g1-smoke-bootstrap.yaml",
  "stages_completed": ["json_schema", "semantic_rules"]
}
```

Negative-case smoke (uppercase `uid_ref` + malformed `email`): exits 2 with
`validation failed: manifest failed schema: value at rows/0/email failed pattern validation.`

## §6 Files changed + line deltas

| File | Δ | Notes |
|------|---|-------|
| `keeper_manifest/core/schemas/msp-target-admin-bootstrap/msp-target-admin-bootstrap.v1.schema.json` | +77 (new) | JSON Schema draft-2020-12. |
| `keeper_manifest/core/models_msp_target_admin_bootstrap.py` | +170 (new) | Typed models + loader. |
| `tests/test_msp_target_admin_bootstrap_v1.py` | +322 (new) | 21 tests. |
| `keeper_manifest/core/schema.py` | +4 | Registry entry + family constant. |
| `keeper_manifest/core/manifest.py` | +6 | Typed-loader dispatch branch. |
| **Total** | **+579 / -0** | All additive — no other family touched. |

## §7 Defence-in-depth on `temp_password`

The Pydantic model has **no** `password`, `temp_password`, or `master_password` field, and
the JSON Schema has **no** such property in `$defs.msp_target_admin_bootstrap_row`. With
`additionalProperties: false` (schema) + `extra="forbid"` (model), any manifest that
declares one of those fields is rejected at validate time before the apply path can
touch it. The temp master password is generated by Commander server-side
(`EnterpriseUsersProvision.authVerifier` + `encryptionParams`, see investigation §4)
and read back from the stashed vault record by the apply path (G2). It never flows
through a manifest or git history. The dedicated test
`test_model_rejects_password_field_in_manifest` parametrises over all three forbidden
field names and asserts `ValidationError`; `test_unknown_field_rejected_extra_forbid`
provides additional regression coverage for the same `extra="forbid"` posture.

## §8 What's NOT done yet

| Slice | Scope | Status |
|-------|-------|--------|
| G2 | Provider apply wire — `providers/_commander_mixins/...` integration with `CreateEnterpriseUserCommand`, identity-match (email-key) diff engine, `keeper_uid`/`stashed_record_uid` population. | **Not started.** Constraints: no `providers/` writes happened in G1. |
| G3 | Demo manifests under `demo/msp-lab/manifests/` for the lab tenants (acme-corp, etc.). | **Not started.** Constraints: no `demo/msp-lab/manifests/` writes happened in G1. |
| G4 | Live smoke — `keeper-manifest live-smoke` (or equivalent) against the lab tenant; evidence file + audit chain entry. | **Not started.** Requires G2 + G3. |

## §9 Surprises / divergence-from-spec to flag for review

1. **Envelope field name.** The G1 task spec calls the envelope identifier
   `family:` (and a separate `version:` const-1 field). The existing codebase
   convention — every one of the 40+ packaged families — uses
   **`schema:` as a single string** (e.g. `schema: keeper-enterprise.v1`),
   resolved by `resolve_manifest_family(document)` in
   `keeper_manifest/core/schema.py:255-285`. Adding a divergent envelope shape
   would have required forking the registry. To match convention (and because
   the task explicitly says "Match its top-level structure" against
   `keeper-enterprise.v1`, and "If you find the family registry mechanism
   doesn't exist yet ... follow the existing pattern"), I used
   `schema: msp-target-admin-bootstrap.v1` and **omitted** the separate
   `version:` field. The implicit version is encoded in the family name's
   `.v1` suffix — same as every other family. **Tests guard this** with
   `test_envelope_family_version_strict` which rejects
   `msp-target-admin-bootstrap.v2` and `MSP-target-admin-bootstrap.v1`.
2. **`rows[]` is unusual.** Neighbouring families use named collections
   (`keeper-enterprise.v1` → `users`/`roles`/`teams`/...,
   `msp-environment.v1` → `managed_companies[]`). The G1 spec calls for
   `rows[]`, which I have used as-is. This is fine for a single-resource-type
   family but G2 should consider whether the diff engine wants the same name
   or a more descriptive one (e.g. `admin_bootstraps[]`). Flag for review
   before G2 freezes the diff API. **Tests fix the current name** so any
   later rename will be a deliberate breaking change with regression
   coverage.
3. **`target_mc` is permissive.** The G1 spec says "integer OR string
   `'msp'`". I used `oneOf: int | non-empty string`, matching
   `keeper-enterprise.v1` envelope `target_mc` semantics (`int | string |
   null`, where the string may be an MC name *or* the literal `'msp'`).
   `null` is **disallowed** here because every bootstrap row must resolve to
   a target MC; admin-bootstrap into a not-yet-known MC has no useful
   meaning. **Tests cover** `int 329108`, `int 123456`, and `'msp'`.
4. **No CLI dispatch branch needed.** Because every other "schema-only"
   family flows through the existing fall-through at
   `keeper_manifest/cli/main.py:1338-1362`, I did **not** add a dedicated CLI
   branch. The fall-through emits
   `ok: schema-valid (msp-target-admin-bootstrap.v1); ...` and JSON mode emits
   `mode: schema_only`. The richer `mode: msp_target_admin_bootstrap_offline`
   shape (with `bootstrap_count`, etc.) would naturally land alongside G2's
   diff engine.
5. **Family registry is one big dict, not auto-discovery.** The repo
   centralises family registration in
   `keeper_manifest/core/schema.py::SCHEMA_RESOURCE_BY_FAMILY`. Adding a row
   was sufficient. No `__init_subclass__`-style discovery anywhere.

## §10 GO/HOLD for G2

**GO.**

- Family is registered, typed, and validated end-to-end (schema + model + registry + CLI).
- 21 new tests including defence-in-depth on operator-supplied passwords.
- Full suite passes (`2953 passed, 75 skipped, 1 xfailed`).
- No regressions, no other family touched.
- Ruff clean.

Recommended next step (G2 owner): wire `CreateEnterpriseUserCommand` into
`keeper_manifest/providers/_commander_mixins/` against the typed model. Reuse the email-as-secondary-key
identity match pattern from `keeper_manifest/core/enterprise_diff.py`. Populate
`row.keeper_uid` and `row.stashed_record_uid` post-apply. **Do not** add a
`password`/`temp_password` field to schema or model — read from the stashed
record uid instead.
