# Agent runbook - Keeper Manifest

Onboarding and safe defaults for autonomous agents and new contributors.

## 1. Quick orientation (~3 minutes)

### What this repo is

**Keeper Manifest** (package `keeper-manifest`) is a Python SDK and CLI that turns YAML/JSON **manifests** into a deterministic lifecycle for Keeper tenants: declarative description of PAM environments, vault records, sharing, MSP companies, KSM apps, enterprise snapshots, and many additional **schema families** (policy, workflow, compliance-oriented manifests). It ships a **mock** provider for offline work and a **commander** provider that drives the `keepercommander` / `keeper` CLI surfaces against a live tenant.

### Mental model

```text
manifest  →  validate  →  plan  →  apply
                 │           │
                 │           └── diff (same plan, field-level view)
                 └── import / export where supported
```

- The manifest is the **source of truth** for resources the SDK **owns** (ownership markers).
- **plan** compares manifest to discovered live state; **apply** executes the plan via the selected provider.

### File tree (key paths)

| Path | Role |
|------|------|
| `src/keeper_manifest/core/` | Manifest schema registry, models, graph, diff, planner, preview gates, redact |
| `src/keeper_manifest/providers/` | `MockProvider`, `CommanderCliProvider`, `CommanderServiceProvider` (basic records over Service Mode), `CommanderLibraryProvider` (experimental; not used by default) |
| `src/keeper_manifest/cli/` | `keeper-manifest` Click entrypoint, Rich rendering, report/live helpers |
| `src/tests/` | Unit and integration tests (use `KEEPER_MANIFEST_PREVIEW=1` when preview families are involved) |
| `examples/` | Example manifests |
| `docs/` | User and agent docs, capability status, validation stages |
| `scripts/smoke/` | Committed live-smoke harness - preferred path for tenant mutation proof |

### Exit codes (binding)

These codes are a public contract:

| Code | Meaning | Action |
|------|---------|--------|
| 0 | success / clean plan | continue |
| 1 | unexpected error | inspect stderr; retry once, then report |
| 2 | schema invalid (`validate`) **or** changes present (`plan` / `diff`) | disambiguate by subcommand |
| 3 | unresolved `uid_ref` / cycle | fix manifest links |
| 4 | plan has conflicts | `plan --json` → inspect `changes[*].reason` |
| 5 | provider / capability error | stderr carries `next_action` |

Exit **2** is **intentionally overloaded** - see [`VALIDATION_STAGES.md`](../reference/VALIDATION_STAGES.md).

---

## 2. Boot checklist (start of session)

1. Read [`CONTRIBUTING.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/CONTRIBUTING.md) before you change anything.
2. **Run product smoke** (from repo root):
   ```bash
   keeper-manifest doctor && keeper-manifest validate examples/pamMachine.yaml
   ```
   Confirm green before large edits; contributor quality gates live in [`../operations/testing.md`](../operations/testing.md).
3. **`git status` and `git log --oneline -5`** - know your branch and recent commits.
4. **Read [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)** - each capability: supported / preview-gated / upstream-gap.
5. **Read [`CAPABILITY_MATRIX.md`](../capabilities/CAPABILITY_MATRIX.md)** - per-family Commander command inventory (generated; do not hand-edit).

---

## 3. Development workflow

### Adding a new manifest family

1. **Model** - Add or extend a typed model under `src/keeper_manifest/core/models_*.py` (or `vault_models.py` / `msp_models.py` as appropriate); follow neighbouring patterns.
2. **Schema** - Add the family schema under `src/keeper_manifest/core/schemas/` (or project convention).
3. **Registration** - Add the family key to `SCHEMA_RESOURCE_BY_FAMILY` in `src/keeper_manifest/core/schema.py`; if controlled/preview-only, add to `PRIVATE_FAMILIES` and wire `_private_families` if needed.
4. **Loader** - Extend `load_declarative_manifest` / `_load_private_manifest` in `src/keeper_manifest/core/manifest.py` when the family returns a typed object for planning.
5. **Tests** - Offline round-trips, schema validation, and planner tests mirroring similar families.
6. **Examples** - One minimal manifest under `examples/` if useful to humans/agents.
7. **Docs** - Update [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) classification; regenerate CAPABILITY_MATRIX when Commander inventory changes (`scripts/sync_upstream.py` per that file's header).

### Adding Commander apply support

1. **Discover API** - Confirm Commander verb exists; use [`COMMANDER.md`](../capabilities/COMMANDER.md) and [`CAPABILITY_MATRIX.md`](../capabilities/CAPABILITY_MATRIX.md).
2. **Provider** - Implement discovery/apply in `src/keeper_manifest/providers/commander_cli.py` (or specialised module it calls); keep mutations behind `apply_plan` / family-specific hooks.
3. **Tests** - Mock subprocess / provider unit tests; optional `src/tests/live/` per [Testing notes](../operations/testing.md).
4. **Capability docs** - Update [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) and regenerate [`CAPABILITY_MATRIX.md`](../capabilities/CAPABILITY_MATRIX.md) when upstream tracking changes.

### Fixing a `CapabilityError`

1. Read `reason` and `next_action` on stderr (exit 5).
2. If `next_action` names a missing Commander hook → classify **upstream-gap** in CAPABILITY_STATUS.md; do not "paper over" with silent retries.
3. If the hook exists but provider code is missing → implement in `commander_cli.py` and tests.
4. If preview-gated manifest keys are involved → `KEEPER_MANIFEST_PREVIEW=1` in test env; see [`VALIDATION_STAGES.md`](../reference/VALIDATION_STAGES.md) / preview module.

### Running live smoke

- **When** - After changes that touch commander provider, discovery, or apply paths; before claiming live proof.
- **How** - Use committed `scripts/smoke/smoke.py` (and `keeper-manifest live-smoke` only via the supported runbook); see [`scripts/smoke/README.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/scripts/smoke/README.md) and [Testing notes](../operations/testing.md).
- **Env** - KSM-backed or Commander session per runbook; **never** print secrets, `KEEPER_*` passwords, TOTP seeds, or tokens in logs.
- **Interpret** - Non-zero exit + stderr `next_action`; smoke transcripts must pass leak checks.

---

## 4. Common agent pitfalls

- **Mock enterprise IDs** - Never treat **MockProvider**'s stable `mc_id` (hash-derived) as a real Commander enterprise / managed-company ID for live calls.
- **Subprocess tests + env** - Always call `strip_keeper_env(monkeypatch)` (or equivalent) in tests that mock Commander; real `KEEPER_*` vars on the host otherwise leak into fake Commander sessions.
- **`validate --online` + provider** - Online tenant checks require `--provider commander` where documented; with `mock`, discovery is in-memory - not a live tenant (see `keeper-manifest validate` behaviour for vault/enterprise).
- **Preview families** - Set `KEEPER_MANIFEST_PREVIEW=1` for tests/examples that use preview-gated manifest keys (see `keeper_manifest.core.preview`).

---

## 5. Provider quick reference

| Provider | What it does | When to use | Env / config |
|----------|--------------|-------------|----------------|
| **mock** | In-memory state; deterministic; stable fake IDs | CI, offline development, unit tests | None required |
| **commander** | Live tenant via `keepercommander` / session | `plan` / `apply` / `validate --online` against real tenant | `KEEPER_EMAIL`, `KEEPER_PASSWORD`, `KEEPER_TOTP_SECRET` (optional pattern), `KEEPER_CONFIG`, `KEEPER_DECLARATIVE_FOLDER` (vault/sharing scope), etc. - see [`LOGIN.md`](LOGIN.md) |
| **service** | Commander Service Mode over HTTP | Basic records in one folder. See [Service Mode limits](../capabilities/COMMANDER_SERVICE_MODE.md) | `KEEPER_SERVICE_URL`, `KEEPER_SERVICE_API_KEY` |

---

## 6. Manifest families

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) lists every family with its support tier and limits. To list the registered families from code:

```bash
python -c "from keeper_manifest.core.schema import SCHEMA_RESOURCE_BY_FAMILY as f; print(*sorted(f), sep='\n')"
```

---

## 7. Adopt what already exists

Bring objects that were created by hand under Keeper Manifest ownership.

1. **Export the tenant.** This only reads, and never writes secret values:

   ```bash
   keeper-manifest --provider commander export --tenant -o tenant/
   ```

2. **Review** `tenant/export-index.yaml` with a person. `not_exported` lists what was left out and why.
3. **Preview the import**, then let a person run it without `--dry-run`:

   ```bash
   keeper-manifest --provider commander --folder-uid PRIVATE_FOLDER_UID import tenant/ --dry-run
   ```

4. **Run `plan`** on the imported manifests. It should be clean.

If all you have is a Commander PAM project file, use `keeper-manifest export project.json -o env.yaml`, or `keeper-manifest --provider mock discover --input project.json -o discovered.yaml` for unmanaged rows only. Full steps: [Adopt an existing tenant](../operations/adopt-existing-tenant.md).

---

## See also

- [`CLI_REFERENCE.md`](../reference/CLI_REFERENCE.md) - every command
- [`VALIDATION_STAGES.md`](../reference/VALIDATION_STAGES.md) - what `validate` stages mean
- `keeper-manifest orient` - compact CLI orientation
- `keeper-manifest doctor` - environment and dependency sanity checks
