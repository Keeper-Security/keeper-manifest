# LLM SCAFFOLD — keeper-manifest

> Primary continuity document for AI agents working on this codebase. Reflects state at **v0.1.0**.
> Re-read at the start of every session. Write new lessons to `.internal/LESSONS.md`.

---

## 0. TL;DR for agents

**keeper-manifest** (`pip install -e ".[dev]"` from a git clone; not yet on PyPI) is a declarative IaC tool for Keeper PAM, KSM,
vault records, enterprise governance, and MSP management. The operator writes desired state as YAML;
the tool `plan`s and `apply`s deltas against Keeper's live state.

Think: "Terraform for Keeper — vault, PAM, MSP, enterprise policy, KSM, and AI agent credentials."

**Three execution modes:**

1. `--provider commander` (DEFAULT / LIVE) — calls `keepercommander` in-process; needs `KEEPER_CONFIG`
2. `--provider mock` — offline schema validation and planning; no network required
3. `--provider service` — webhook-driven apply for automation pipelines

**Critical:** Pass `--provider mock` for offline and CI work. The default `commander` provider uses
live discovery and requires credentials.

---

## 1. Repository layout

```
keeper-manifest-staging/
├── keeper_manifest/                  Core Python package (installed as `keeper-manifest`)
│   ├── cli/
│   │   ├── main.py                   Entry-point for all CLI commands (~2960 lines)
│   │   ├── cmd_audit.py              `audit` subcommand
│   │   ├── cmd_bundle.py             `bundle` subcommand
│   │   ├── cmd_drift_watch.py        `drift-watch` preview daemon
│   │   ├── cmd_import_from_keepercmd.py  `import` subcommand
│   │   ├── cmd_ksm_ref.py            `ksm-ref` subcommand
│   │   ├── cmd_migrate.py            `migrate` subcommand
│   │   ├── cmd_pull.py               `pull` subcommand
│   │   ├── cmd_scan.py               `scan` subcommand
│   │   ├── cmd_shim_info.py          `shim-info` subcommand
│   │   ├── cmd_verify.py             `verify` subcommand
│   │   └── _precommit/               Git pre-commit hook installer
│   ├── core/
│   │   ├── diff.py                   `Change`, `ChangeKind`, `compute_diff` — core diff engine
│   │   ├── manifest.py               YAML loading, family detection, `strip_sealed_key`
│   │   ├── models.py                 Base `Manifest` dataclass
│   │   ├── planner.py                `Plan` class, `execution_order`
│   │   ├── interfaces.py             `Provider`, `LiveRecord`, `ApplyOutcome` protocols
│   │   ├── errors.py                 `CapabilityError`, `CollisionError`, `OwnershipError`, …
│   │   ├── schema.py                 JSON Schema registry — `SCHEMA_RESOURCE_BY_FAMILY` (52 registered families, 51 packaged schemas)
│   │   ├── enterprise_diff.py        Enterprise diff with node-ref normalization
│   │   ├── enterprise_graph.py       Enterprise apply order
│   │   ├── models_enterprise.py      `EnterpriseManifestV1`, `ENTERPRISE_FAMILY`
│   │   ├── models_workflow_gate.py   `WorkflowGateManifestV1`
│   │   ├── models_privileged_access.py `PrivilegedAccessManifestV1`
│   │   ├── vault_models.py           `VaultManifestV1`, record types
│   │   ├── sealed.py                 Sealed manifest detection
│   │   ├── redact.py                 CLI + MCP output redactor
│   │   └── models_*.py               One models file per schema family
│   ├── providers/
│   │   ├── commander_cli.py          `CommanderCliProvider` — main live provider (~2000 lines)
│   │   ├── _commander_mixins/        Mixin modules composed into CommanderCliProvider
│   │   │   ├── transport.py          Auth, session refresh, MC context switch (~1200 lines)
│   │   │   ├── pam_core.py           PAM discover, apply, `_apply_with_checkpoint` (~1950 lines)
│   │   │   ├── vault.py              Vault record discover, marker read/write
│   │   │   ├── sharing.py            Vault sharing apply
│   │   │   ├── ksm.py                KSM app lifecycle
│   │   │   ├── msp.py                MSP managed-company apply
│   │   │   ├── msp_target_admin_bootstrap.py  MC admin bootstrap
│   │   │   ├── enterprise.py         Enterprise roles, nodes, users, enforcements
│   │   │   ├── rotation.py           Rotation policy apply
│   │   │   ├── workflow_epm.py       Workflow, EPM, SaaS rotation, connection profile,
│   │   │   │                         privileged access; contains `_run_commander_verb` (~1150 lines)
│   │   │   └── keeper_drive.py       Drive folder/file apply
│   │   ├── mock.py                   `MockProvider` — in-memory, no network
│   │   └── k8s_eso_provider.py       `K8sEsoProvider` — kubectl shim
│   ├── governance/                   Proposal/receipt/blast-radius governance façade
│   ├── migrate/                      `keeper-manifest migrate` — credential scanner + migrator
│   ├── auth/                         Login helper (KSM + env-based TOTP)
│   ├── secrets/                      KSM bootstrap helper
│   └── shim/                         Shim descriptor (in-process apply wire)
├── keeper-manifest-mcp-server/       Sibling package: MCP stdio server
│   └── tests/                        MCP server tests
├── tests/                            Main test suite (3765 tests)
├── docs/
│   ├── capabilities/
│   │   ├── KEEPER_MANIFEST_CAPABILITY_MATRIX.md   Per-family validate/plan/diff/apply status
│   │   ├── CAPABILITY_STATUS.md                   User-facing support contract
│   │   └── TOUR.md                                Narrative capability walk
│   └── reference/                    Reference docs
├── examples/
│   └── msp-demo/                     MSP demo manifests (18 MCs, 5 industry PAM packs)
├── .internal/
│   ├── LLM_SCAFFOLD.md               THIS FILE
│   └── LESSONS.md                    Cross-session lessons (L073–L098)
└── pyproject.toml                    Package metadata (name: keeper-manifest, version: 0.1.0)
```

---

## 2. Architecture overview

### Request flow — plan / diff

```
CLI argv
  → main.py::plan / diff
  → _load_plan_context()    parses YAML, validates schema, detects family, calls provider.discover()
  → _build_plan()           calls compute_*_diff() for the detected family
  → _dispatch_plan()        renders Rich table, exits 0/2/4
```

### Request flow — apply

```
CLI argv
  → main.py::apply
  → _load_plan_context()
  → _build_plan()
  → provider.apply_plan(plan, dry_run=False)
  → _apply_with_checkpoint()    wraps apply_*_plan(), clears checkpoint on success
    → apply_*_plan()            dispatches to the correct mixin method
      → _run_commander_verb()   lazy-imports Commander command class, executes, wraps errors
```

### Family detection

`_load_plan_context()` in `main.py` loads the YAML, calls `validate_manifest()` (JSON Schema against
`SCHEMA_RESOURCE_BY_FAMILY`), and inspects the `schema: <family>.v1` field to detect the family
(with legacy PAM fallback).
The family key routes to a family-specific diff function and model class. All routing is explicit
`if/elif` chains — there is no dynamic dispatch registry for `plan`.

### Provider composition

`CommanderCliProvider` uses Python multiple-inheritance MRO to compose capabilities from named mixins:

```python
class CommanderCliProvider(
    _TransportMixin,                   # auth, session, MC context switch
    _PamCoreMixin,                     # PAM discover + apply_plan dispatch
    _VaultMixin,                       # vault discover + apply
    _SharingMixin,                     # vault sharing apply
    _KsmMixin,                         # KSM app lifecycle
    _MspMixin,                         # MSP managed-company apply
    _MspTargetAdminBootstrapMixin,     # MC admin bootstrap
    _EnterpriseMixin,                  # enterprise roles/nodes/users/enforcements
    _RotationMixin,                    # rotation policy apply
    _WorkflowEpmMixin,                 # workflow, EPM, SaaS rotation, connection profile,
                                       # privileged access
    _KeeperDriveMixin,                 # drive folder/file apply
    Provider,
):
```

Each mixin lives in `keeper_manifest/providers/_commander_mixins/`.

The `apply_plan` dispatch in `pam_core.py` is an `if _manifest_source_is_*()` chain that routes to
the appropriate `apply_*_plan` method provided by the correct mixin.

---

## 3. Key source files

| File | Lines | Purpose |
|------|-------|---------|
| `keeper_manifest/cli/main.py` | ~2960 | All CLI commands; `_load_plan_context`, `_build_plan`, `_dispatch_plan`; module docstring has a full subcommand index |
| `keeper_manifest/providers/commander_cli.py` | ~2000 | `CommanderCliProvider` class definition, `apply_plan` dispatch, `_apply_with_checkpoint` wrapper |
| `keeper_manifest/providers/_commander_mixins/pam_core.py` | ~1950 | PAM discover, gateway/config lookup, resources apply, checkpoint pattern |
| `keeper_manifest/providers/_commander_mixins/workflow_epm.py` | ~1150 | Workflow, EPM policy, SaaS rotation, connection profile, privileged access apply; defines `_run_commander_verb` |
| `keeper_manifest/providers/_commander_mixins/transport.py` | ~1200 | `_get_keeper_params`, `_with_keeper_session_refresh`, `_with_mc_context`, `_active_params` |
| `keeper_manifest/core/diff.py` | ~1000 | `Change`, `ChangeKind`, `compute_diff` — PAM/vault diff engine |
| `keeper_manifest/core/enterprise_diff.py` | ~600 | `compute_enterprise_diff`, `_build_node_ref_remap` (node UID normalization), `_ENTERPRISE_DEFAULT_FALSE_FIELDS` |
| `keeper_manifest/core/errors.py` | ~150 | `CapabilityError`, `CollisionError`, `OwnershipError`, `RefError`, `SchemaError` |
| `keeper_manifest/core/schema.py` | ~559 | `SCHEMA_RESOURCE_BY_FAMILY` (52 registered families, 51 packaged schemas), `validate_manifest` |
| `keeper_manifest/core/manifest.py` | ~500 | YAML loading, family detection, `strip_sealed_key` |
| `keeper_manifest/core/metadata.py` | ~100 | `MANAGER_NAME`, `MARKER_FIELD_LABEL`, marker encode/decode |
| `keeper_manifest/core/planner.py` | ~300 | `Plan`, `execution_order`, `Plan.changes` |
| `keeper_manifest/core/interfaces.py` | ~100 | `Provider`, `LiveRecord`, `ApplyOutcome` protocols |
| `keeper_manifest/core/sealed.py` | ~80 | Sealed manifest detection |

---

## 4. Provider model

### MockProvider (`--provider mock`)

- All `discover()` calls return an empty list — no network I/O.
- `apply_plan()` records what would happen but performs no writes.
- Safe for CI, schema validation, and offline development.
- **Limitation:** Everything appears as `+N create` because live state is always empty.
- `apply(mock)` is pure in-memory for `keeper-k8s-eso.v1` and `keeper-terraform.v1` (no `kubectl`/
  `terraform` invocation when `--provider mock`).

### CommanderCliProvider (`--provider commander`)

- Connects to Keeper Commander **in-process** (not subprocess) via `_get_keeper_params()`.
- Authenticates using `KEEPER_CONFIG=<path-to-commander-config.json>`.
- Discovery: lists folder UIDs, fetches records via `keeper get --format json`, decodes ownership markers.
- Apply: lazy-imports Commander command classes, executes with `cls().execute(params, **kwargs)`.
- Session management: `_with_keeper_session_refresh(fn)` catches `session_token_expired` and retries.
- MC scope: `_with_mc_context(mc_id, fn)` calls `SwitchToMcCommand` before `fn()`, then
  `SwitchToMspCommand` to restore parent scope.
- Active params: `_active_params()` returns MC params when inside an MC context, MSP params otherwise.
- **Minimum Commander version:** 18.0.0 (enforced by `_ensure_keepercommander_version_for_apply()`).

### Service provider (`--provider service`)

- Webhook-driven apply for automation pipelines.
- Sends plans to a Keeper Service Mode endpoint; polls for completion.
- Not the primary apply path for this codebase.

### K8sEsoProvider / TerraformProvider (`cli-shim`)

- Shell out to `kubectl` / `terraform` CLI for apply.
- `apply(mock)` is pure in-memory — no CLI invocation with `--provider mock`.

---

## 5. Resource families (52 registered in `SCHEMA_RESOURCE_BY_FAMILY`; 51 with packaged schemas)

### Fully supported — `apply(commander)` = yes (13 families)

| Family | Commander surface |
|--------|-------------------|
| `pam-environment.v1` | `pam project import` / `extend`; in-process PAM command classes |
| `keeper-vault.v1` | `RecordAddCommand`, `RecordEditCommand` |
| `keeper-vault-sharing.v1` | `mkdir`, `mv`, `share-folder`, `share-record` |
| `keeper-ksm.v1` | `add_new_v5_app`, `remove_v5_app`, `update_app_share` |
| `msp-environment.v1` | `msp-add`, `msp-update`, `msp-remove` |
| `msp-target-admin-bootstrap.v1` | `CreateEnterpriseUserCommand` in `_with_mc_context` |
| `keeper-enterprise.v1` | `EnterpriseRoleCommand`, `EnterpriseUserCommand`, `EnterpriseNodeCommand` |
| `keeper-scim.v1` | `ScimPushCommand` |
| `keeper-policy.v1` | `EnterpriseRoleCommand --enforcement` (non-audit rows only) |
| `rotation-policy.v1` | `PAMCreateRecordRotationCommand` |
| `jit-access.v1` | `pam project import` JIT settings |
| `keeper-workflow.v1` | `WorkflowCreateCommand`, `WorkflowUpdateCommand` |
| `keeper-saas-rotation.v1` | `pam saas config / set / update` |

### Partial — apply wire exists with documented limitation (6 families)

| Family | Limitation |
|--------|-----------|
| `keeper-drive.v1` | Folder CREATE live-proven; file CREATE wired but not live-proven; no live readback — diff always emits CREATE (no list-folders API in Commander 18.0.0) |
| `keeper-pam-extended.v1` | `discovery_rules` wired via `PAMGatewayActionDiscoverRuleAddCommand`; `rotation_schedules` upstream-gap (raises `CapabilityError`) |
| `epm-policy.v1` | Apply wired to `PedmPolicyAddCommand` / `PedmPolicyDeleteCommand`; not yet live-proven against a PEDM tenant |
| `workflow-gate.v1` | Apply wired to `WorkflowCreateCommand` / `WorkflowUpdateCommand` / `WorkflowDeleteCommand`; not live-proven |
| `pam-connection-profile.v1` | Apply wired to `PAMConnectionEditCommand`; not live-proven |
| `keeper-privileged-access.v1` | Apply wired to `PAMAccessUserProvisionCommand` / `Deprovision` / `GroupAdd` / `GroupRemove`; requires `pam_config_uid` on each user; not live-proven |

### REST-only — 5 families
`ai-token.v1`, `keeper-ai-policy.v1`, `keeper-integrations-events.v1`,
`keeper-integrations-identity.v1`, `keeper-siem.v1` — no Commander mixin; mock plan/apply work.

### CLI-shim — 2 families
`keeper-k8s-eso.v1` (`kubectl`), `keeper-terraform.v1` (`terraform`).

### Planned — 26 families
Mock plan/apply work; `apply(commander)` raises `CapabilityError`. Full list in capability matrix.

See `docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md` for the complete per-family table.

---

## 6. Common code patterns

### Pattern A — `_run_commander_verb` (lazy-import + session-refresh + error-wrap)

Defined at **module level** in `workflow_epm.py` (not a mixin method). Every wired-but-unproven apply
verb in `_WorkflowEpmMixin` uses this helper to avoid repeating the 30-line boilerplate. It was
extracted after the pattern appeared more than 3 times, reducing `workflow_epm.py` by ~740 lines.

```python
def _run_commander_verb(
    session_refresh_fn,    # self._with_keeper_session_refresh
    get_params_fn,         # self._get_keeper_params or self._active_params
    *,
    command_module,        # e.g. "keepercommander.commands.workflow.config_commands"
    command_name,          # e.g. "WorkflowCreateCommand"
    kwargs,                # dict passed to cls().execute(params, **kwargs)
    change,                # the Change being applied (for error context)
    cache,                 # dict shared across the apply loop to avoid re-importing
    cache_key,             # key in cache dict for this command class
    failure_label,         # short string for error messages
    next_action,           # operator hint string in CapabilityError
) -> None:
    import importlib
    _ensure_keepercommander_version_for_apply()
    if cache_key not in cache:
        try:
            cls = getattr(importlib.import_module(command_module), command_name)
        except (ImportError, AttributeError) as exc:
            raise CapabilityError(...)  from exc
        cache[cache_key] = cls

    cls = cache[cache_key]   # ← MUST capture before closure, NOT inside it

    def _run():
        return cls().execute(get_params_fn(), **kwargs)

    try:
        session_refresh_fn(_run)
    except CapabilityError:
        raise
    except Exception as exc:
        raise CapabilityError(...) from exc
```

**Key rule:** Capture `cls = cache[cache_key]` *before* defining `_run()`. Referencing
`cache[cache_key]` inside the closure causes Python late-binding: if `cache_key` is reassigned in a
loop, the closure captures the variable name, not the current value.

### Pattern B — `_apply_with_checkpoint` (apply + checkpoint clear)

Defined in `pam_core.py`, called from `apply_plan` in `commander_cli.py`:

```python
def _apply_with_checkpoint(self, fn, plan, *, dry_run, checkpoint):
    result = fn(plan, dry_run=dry_run)
    if checkpoint:
        checkpoint.clear()
    return result
```

`apply_plan` uses an explicit `if _manifest_source_is_*()` dispatch chain to route to the right
`apply_*_plan` method, then wraps it with `_apply_with_checkpoint`.

### Pattern C — MC context for enterprise writes

All Commander writes targeting a managed-company tenant must use `_active_params()` (inside an MC
context), not `_get_keeper_params()` (MSP parent context):

```python
# MUST use _active_params() here — this role belongs to an MC tenant
def _run():
    cls().execute(self._active_params(), role_id=..., enforcement=...)
self._with_keeper_session_refresh(_run)
```

Use `_with_mc_context(mc_id, fn)` to switch scope for the duration of the call. Using the wrong
context produces "not found" errors even when plan resolves correctly.

### Pattern D — `workflow_uid_by_ref` index for approver changes

`workflow_approver` resource changes do not carry the parent workflow UID. Build the index before
the apply loop by scanning workflow_config changes:

```python
workflow_uid_by_ref: dict[str, str] = {}
for ch in plan_changes:
    if ch.resource_type in _WORKFLOW_RESOURCE_TYPES:
        uid = ch.keeper_uid or ch.after.get("record_uid_ref") or ...
        if uid and ch.uid_ref:
            workflow_uid_by_ref[ch.uid_ref] = _ref_leaf(uid, "keeper-vault:records:")
```

Then resolve the parent UID for each approver change using this dict.

### Pattern E — ownership marker

Every record managed by keeper-manifest carries a custom field `keeper_declarative_manager`:

```json
{
  "manager": "keeper-manifest",
  "uid_ref": "res.lab.webui-msp",
  "resource_type": "pamRemoteBrowser",
  "manifest": "lab-access-pam",
  "version": "1"
}
```

`compute_diff` only generates DELETE changes for records whose ownership marker matches
`MANAGER_NAME`. Do NOT manually remove markers — they are proof of managed ownership.

### Pattern F — node UID normalization before enterprise diff

`keeper-enterprise.v1` roles carry `node_uid_ref` as a numeric live UID (e.g. `1234567`) but
manifests use symbolic references (e.g. `hc-root`). Apply `_build_node_ref_remap` + `_apply_node_ref_remap`
in `enterprise_diff.py` to normalize the live snapshot before field delta comparison, keeping
`_field_delta` pure and testable.

---

## 7. CLI commands reference

`main.py` exposes 30 top-level commands and registers extracted subcommands via `main.add_command(cmd)`. Subcommands already extracted to
`cmd_*.py` modules: `audit`, `bundle`, `drift-watch`, `import`, `ksm-ref`, `migrate`, `pull`, `scan`,
`shim-info`, `verify`. Core verbs (`plan`, `apply`, `diff`, `validate`, `export`, `discover`,
`report`) remain in `main.py`.

```bash
keeper-manifest validate <manifest>           JSON Schema only; no network
keeper-manifest plan <manifest>               Compute + render plan
keeper-manifest diff <manifest>               Plan + field-level comparison
keeper-manifest apply <manifest>              Execute plan
  --auto-approve                              Skip interactive confirm
  --ack-sealed                                Required for sealed manifests with plain-text creds
  --dry-run                                   Apply path, no writes
keeper-manifest import <manifest>             Adopt unmanaged records, write markers
keeper-manifest export <manifest>             Commander JSON → declarative YAML
keeper-manifest discover                      Unmanaged PAM resources → skeleton YAML
keeper-manifest doctor                        Version checks, env var audit
keeper-manifest orient                        Compact agent orientation
keeper-manifest report <subcommand>           Read-only Commander reports (JSON, redacted)
keeper-manifest ksm-ref list|show|scan|inject KSM reference helpers
keeper-manifest migrate scan|plan|apply|inject-sdk  Credential migration
keeper-manifest mcp serve                     Start MCP stdio server (preview)
keeper-manifest bundle                        Manifest bundle helpers
keeper-manifest scan                          Secret scan / scope analyser
keeper-manifest audit                         Cryptographic audit chain
keeper-manifest pre-commit                    Git hook installer
keeper-manifest run                           AI agent identity broker
keeper-manifest live-smoke                    Bootstrap → login → apply → diff smoke test
keeper-manifest drift-watch                   Long-running drift detector (preview-gated)
keeper-manifest spiffe-verify                 Validate JWT-SVID against spiffe-binding.v1
```

**Exit codes:** `0` clean, `1` unexpected error, `2` validation error or changes present,
`3` unresolved uid_ref/cycle, `4` plan conflicts, `5` capability/provider error.

---

## 8. Authentication & live sessions

### Standard invocations

```bash
# Plan (real live state)
KEEPER_CONFIG=~/.keeper/msp-commander-config.json \
  keeper-manifest --provider commander plan <manifest.yaml>

# Apply
KEEPER_CONFIG=~/.keeper/msp-commander-config.json \
  keeper-manifest --provider commander apply --auto-approve <manifest.yaml>

# Apply sealed manifest (plain-text creds in YAML)
KEEPER_CONFIG=~/.keeper/msp-commander-config.json \
  keeper-manifest --provider commander apply --ack-sealed --auto-approve <manifest.yaml>

# Idempotency check — expect +0 create, !0 conflict
KEEPER_CONFIG=~/.keeper/msp-commander-config.json \
  keeper-manifest --provider commander plan <manifest.yaml>
```

### Config file

`KEEPER_CONFIG` points to a Commander persistent-login JSON file produced by `keeper login`.
The file stores an encrypted session token; no master password is needed at runtime unless the
session has expired.

### Lab accounts

| Role | Config |
|------|--------|
| MSP Parent (`msawczyn+msplab@acme-demo.com`) | `~/.keeper/msp-commander-config.json` |
| Lab tenant (`msawczyn+lab@acme-demo.com`) | Separate config or same file |

### Session management in code

| Helper | Purpose |
|--------|---------|
| `_get_keeper_params()` | Authenticate once and cache; returns MSP parent params |
| `_with_keeper_session_refresh(fn)` | Retry `fn` on `session_token_expired` |
| `_with_mc_context(mc_id, fn)` | `SwitchToMcCommand` → `fn()` → `SwitchToMspCommand` |
| `_active_params()` | Returns MC params when inside MC context, parent params otherwise |

### In-process Python usage (for debugging / scripting)

```python
import os, logging
logging.disable(logging.WARNING)   # suppress Commander's noisy logs

from keeper_manifest.providers.commander_cli import CommanderCliProvider

p = CommanderCliProvider(
    config_file=os.path.expanduser("~/.keeper/msp-commander-config.json"),
    manifest_source=yaml_dict,
)
p._get_keeper_params()       # authenticate
live = p.discover()          # fetch live records
```

---

## 9. Test suite

```bash
# Run main suite (3765 tests)
pytest -q tests/

# Run MCP server tests (offline only)
pytest -q keeper-manifest-mcp-server/tests/ -k 'not live'

# Run a specific file
pytest -v tests/test_enterprise_apply.py
```

### Key test files

| File | Coverage |
|------|----------|
| `test_cli.py` | CLI integration — Click `CliRunner`, all major commands |
| `test_commander_cli.py` | `CommanderCliProvider` unit tests |
| `test_enterprise_apply.py` | Enterprise family apply |
| `test_workflow_gate_apply.py` | Workflow gate wiring |
| `test_privileged_access_apply.py` | Privileged access wiring (5 cases) |
| `test_pam_extended_apply.py` | PAM extended apply |
| `test_connection_profile_apply.py` | Connection profile wiring |
| `test_sealed_manifest.py` | Sealed manifest gate (118 cases) |
| `test_credential_refs.py` | KSM/env credential references (56 cases) |
| `test_migrate.py` | Credential migration (58 cases) |
| `test_diff.py` | Core diff engine |
| `test_lock_planner_gate.py` | Locked manifest gate |
| `test_pam_generate_password.py` | `generate: true` field-level codegen (30 cases) |
| `test_msp_target_admin_bootstrap_apply.py` | MC admin bootstrap apply |

### New-family test checklist

When wiring a new schema family, the minimum bar is:

1. Schema tripwire test (e.g., `test_<family>_schema_tripwire.py`) — validates `x-keeper-live-proof.status` literal.
2. CLI dispatch test — proves `apply` CLI branch reaches the provider mock; do NOT test the shim alone.
3. Apply mock test — exercises `apply_*_plan` with a mock plan and mock Commander classes.

---

## 10. Known limitations

### Write-only PAM fields (perpetual drift)

Some PAM configuration fields are applied via Commander but not returned by `get --format json`:

- `pam_settings.connection.autofill_targets` — applied via `pam rbi edit`; not in readback
- `ssl_verification` on PAM configs

Effect: `plan` always shows `~N update` for these fields even after a successful apply. This is
**expected behavior**, not a bug — the PAM settings ARE applied. Re-applying is idempotent.

### Enforcement readback gap

`keeper-enterprise.v1` enforcements are written via `EnterpriseRoleCommand --enforcement key:value`
but Commander's `/enterprise` API does not return per-role enforcement data in
`params.enterprise['roles']`. Result: `plan` always shows enforcement fields as a diff after apply.
Re-applying is safe (idempotent on Commander's side). Do not attempt to fake the readback.

### KeeperDrive readback

`keeper-drive.v1` diff always emits CREATE because `keepercommander.keeper_drive` has no
list-folders API and `KeeperParams` has no drive folder cache. Use `keeper_uid:` field references
to track existing folder UIDs manually. Re-apply is safe.

### Cross-enterprise gateway lookup

`pam gateway list` only shows gateways in the authenticated session's enterprise. Gateways in a
different enterprise (e.g., a lab-tenant gateway when authenticated as MSP parent) will not appear.

**Workaround:** Use `mode: reference_existing` + `keeper_uid: <UID>` on the PAM config to bypass
`pam gateway list` name lookup entirely.

### Discovery rule UPDATE unachievable

`PAMGatewayActionDiscoverRuleUpdateCommand` requires `--rule-id`, which is auto-generated at ADD
time and not stored in the manifest. UPDATE is not wireable without live readback that retrieves
the live rule ID.

### `pamRemoteBrowser.url` post-create mutation

No `pam rbi edit --url` verb in Commander 18.0.0. A remote-browser record's URL cannot be changed
after creation via keeper-manifest.

### Audit-policy enforcement rows

`keeper-policy.v1` audit enforcement rows raise `CapabilityError` — no Commander write verb is
available for these rows.

### Multi-user manifest auth split

Manifests that mix MSP-admin PAM configuration operations with non-admin vault record writes require
two separate auth contexts. Currently causes silent write failures. Not planned for v0.1.0.

---

## 11. v0.1.0 status

### Live-proven (apply works end-to-end)

- **PAM** — full `pam-environment.v1` lifecycle (gateways, configs, resources, users, PAM settings).
- **Vault** — `keeper-vault.v1` login record CRUD; `keeper-vault-sharing.v1` shared-folder intent.
- **KSM** — `keeper-ksm.v1` app lifecycle.
- **MSP** — `msp-environment.v1` managed-company CRUD; `msp-target-admin-bootstrap.v1` MC admin
  user creation.
- **Enterprise** — `keeper-enterprise.v1` role enforcement, visible_below, user role-attach, node
  CREATE. Enforcement readback gap documented and expected.
- **Governance** — `keeper-scim.v1`, `keeper-policy.v1` (non-audit rows), `rotation-policy.v1`,
  `jit-access.v1`, `keeper-workflow.v1`, `keeper-saas-rotation.v1`.
- **Drive** — `keeper-drive.v1` folder CREATE.

### Wired but not yet live-proven

Apply code path exists and tests pass; these have not been run against a live Commander session
that exercises the specific command:

- `epm-policy.v1` — `PedmPolicyAddCommand` / `PedmPolicyDeleteCommand`
- `workflow-gate.v1` — `WorkflowCreateCommand` / `WorkflowUpdateCommand` / `WorkflowDeleteCommand`
- `pam-connection-profile.v1` — `PAMConnectionEditCommand`
- `keeper-privileged-access.v1` — `PAMAccessUserProvisionCommand` / Deprovision / GroupAdd / GroupRemove
- `keeper-pam-extended.v1` discovery rules — `PAMGatewayActionDiscoverRuleAddCommand`
- `keeper-drive.v1` file record CREATE — `create_record_v3`

### Planned (not yet built)

26 families — mock plan/apply work; `apply(commander)` raises `CapabilityError`. See capability
matrix for the full list.

### Credential handling model (three tiers)

| Tier | Mechanism | Description |
|------|-----------|-------------|
| 0 | `generate: true` | Strong value generated by provider at apply time |
| 1 | `sealed: true` + `--ack-sealed` | Manifest carries plain-text creds; apply gate requires flag |
| 2 | `value_ksm_ref`, `value_env_ref`, `password_ksm_ref`, … | Reference resolved at apply time |

### Sibling distributions

| Directory | Install command | Purpose |
|-----------|----------------|---------|
| `.` (repo root) | `pip install -e .` | Main SDK + CLI |
| `keeper-manifest-mcp-server/` | `pip install -e keeper-manifest-mcp-server/` | MCP stdio server |

---

## 12. What agents should know

1. **Pass `--provider mock` for offline work.** Default `commander` uses live discovery and needs
   Keeper credentials.

2. **Test suite is the gate.** Before committing, run `pytest -q tests/`. Target: 0 failures.
   New families require: schema tripwire + CLI dispatch test + apply mock test.

3. **The enforcement readback gap is expected.** `keeper-enterprise.v1` enforcements always show
   as diff after apply. Re-apply is safe. Do not fake readback — document the gap.

4. **Write-only PAM fields create perpetual drift.** `pam_settings.connection.autofill_targets`
   and `ssl_verification` always show `~N update` after apply. This is correct behavior.

5. **MC context correctness is critical.** Commander writes targeting a managed-company tenant must
   use `_active_params()` inside `_with_mc_context()`. Using parent params produces "not found"
   errors. Mark MC-scoped writes with `# MUST use _active_params() here`.

6. **New subcommands go in `cmd_*.py` modules.** `main.py` registers via `main.add_command(cmd)`.
   Keep `main.py` as a thin assembler. Extract subcommands to their own `cli/cmd_*.py` file.

7. **Use `_run_commander_verb` for new Commander verbs.** The helper in `workflow_epm.py` eliminates
   the 30-line lazy-import + session-refresh + error-wrap boilerplate.

8. **Capture the command class before the closure.** Always write
   `cls = cache[cache_key]; def _run(): return cls().execute(...)`. Never reference
   `cache[cache_key]` inside the closure — Python late-binding will capture the variable name, not
   the value, causing incorrect behavior in loops.

9. **Ownership markers prove managed records.** Do NOT manually delete `keeper_declarative_manager`
   custom fields. `compute_diff` uses them to restrict DELETE to managed records.

10. **Cross-enterprise resources need `mode: reference_existing` + `keeper_uid`.** When referencing
    a gateway or config that lives in a different enterprise, bypass `pam gateway list` by providing
    the `keeper_uid` directly.

11. **Commander 18.0.0 is the minimum supported version.** Key command modules available:
    `keepercommander.commands.pedm.pedm_admin` (PEDM), `keepercommander.commands.workflow.config_commands`
    (Workflow CREATE/UPDATE/DELETE + approver add/delete), `keepercommander.commands.tunnel_and_connections`
    (Connection profile), `keepercommander.commands.pam_cloud.pam_privileged_access` (PAM access user
    provision/deprovision + group add/remove), `keepercommander.commands.workflow.requester_commands`
    (WorkflowStartCommand, WorkflowEndCommand).

12. **Public docs must be version-neutral.** `CAPABILITY_MATRIX.md` and `CAPABILITY_STATUS.md`
    are user-facing. Replace session numbers, BUG-XX tickets, and implementation dates with
    version-neutral language (`supported in v0.1.0`, `wired`, `upstream gap`). Internal notes
    belong in `.internal/` only.

13. **MCP server is a sibling pyproject.** `keeper-manifest-mcp-server/` is a separate installable
    package that imports from the main SDK. Run its tests separately:
    `pytest -q keeper-manifest-mcp-server/tests/ -k 'not live'`.

14. **`_with_mc_context` uses numeric MC IDs.** When switching to an MC context, pass the numeric
    `mc_enterprise_id`, not the MC name. The `params.enterprise['managed_companies']` list provides
    the mapping from name to ID.

15. **Inspect Commander modules before concluding a verb is unavailable.** Use
    `getattr(importlib.import_module(module_path), class_name)` from an authenticated session.
    Commander 18.0.0 already ships PEDM, Workflow, Connection, and Privileged Access commands —
    do not assume a "planned" family has no Commander surface until you have inspected the installed
    package.
