# Maintainability and Readability Review

Scope: `keeper_manifest/cli/main.py`, `keeper_manifest/providers/commander_cli.py`,
`keeper_manifest/providers/_commander_mixins/pam_core.py`, adjacent Commander
mixins, and CLI command modules.

## Findings

### MAINT-001

- **File path and line number:** `keeper_manifest/cli/main.py:1500`
- **Severity:** High
- **Description:** `_load_plan_context()` is 606 lines and owns four separate
  responsibilities: manifest loading/fallback validation, family type fan-out,
  `manifest_name`/apply-order derivation, provider construction, and live-state
  discovery. The function now mirrors the manifest family registry by hand, so
  each new family has to touch many distant `elif` chains and the final
  `PlanLoadBundle` constructor.
- **Recommended fix:** Extract a `cli/plan_context.py` module with a
  `PlanFamilySpec` registry. Each spec should declare model type, bundle attr,
  display name function, apply-order function, provider manifest serialization,
  discovery strategy, and diff/apply hooks. Keep `main.py` as the Click
  composition layer and have `_build_plan()` call a small
  `load_plan_context(ctx, path)`.

### MAINT-002

- **File path and line number:** `keeper_manifest/cli/main.py:903`
- **Severity:** Medium
- **Description:** Plan dispatch is only half table-driven. `_PLAN_DISPATCH`
  handles simple families, but `_dispatch_plan_changes()` still carries
  hard-coded special cases for PAM, vault, MSP, sharing, EPM, admin bootstrap,
  Terraform, Kubernetes ESO, rotation, and JIT. `_dispatch_apply_plan()` repeats
  a second table plus more special casing at `keeper_manifest/cli/main.py:1020`.
- **Recommended fix:** Promote dispatch to a single typed registry, for example
  `FamilyRuntimeSpec(plan_handler, apply_handler, state_attr, allow_delete,
  apply_method, provider_override)`. Special cases can still be functions, but
  they should live in the registry instead of in a long conditional body.

### MAINT-003

- **File path and line number:** `keeper_manifest/cli/main.py:1186` and
  `keeper_manifest/cli/cmd_apply.py:96`
- **Severity:** High
- **Description:** Apply logic exists in two parallel bodies:
  `_run_apply_command_body()` for the in-process shim and `cmd_apply.apply()` for
  the Click command. The test at
  `tests/test_cli_apply_admin_bootstrap_dispatch.py:3` documents a real drift
  incident where one path knew about `msp-target-admin-bootstrap.v1` and the
  other fell through to generic `provider.apply_plan()`.
- **Recommended fix:** Make one shared `run_apply(ctx, manifest_path, options) ->
  int` service that never calls `sys.exit()`. Both the Click command and shim
  should call it. Keep Click-only prompt/echo wiring at the edge.

### MAINT-004

- **File path and line number:** `keeper_manifest/cli/cmd_plan.py:9`,
  `keeper_manifest/cli/cmd_apply.py:9`, `keeper_manifest/cli/cmd_validate.py:9`
- **Severity:** Medium
- **Description:** Command modules are thin wrappers that `import *` from
  `main.py`, then trampoline back into `cli_main` internals. This reduces the
  value of the `cmd_*.py` split because `main.py` remains the dependency hub and
  command modules cannot be reasoned about independently.
- **Recommended fix:** Invert the dependency. Move shared planning/provider
  helpers out of `main.py` into explicit modules such as `cli/planning.py`,
  `cli/provider_factory.py`, and `cli/exit_codes.py`. Then let `main.py` import
  command objects only. Remaining commands still in `main.py` are good extraction
  candidates: `live-smoke` (`main.py:2583`), `refusal` (`main.py:2809`), and
  `panic-revoke` (`main.py:2902`).

### MAINT-005

- **File path and line number:** `keeper_manifest/providers/commander_cli.py:1935`
  and `keeper_manifest/providers/_commander_mixins/pam_core.py:48`
- **Severity:** High
- **Description:** `commander_cli.py` imports mixins near the bottom, while mixins
  import many helpers back from `commander_cli.py`. This circular helper
  ownership is fragile and makes `commander_cli.py` a 2,032-line helper hub even
  after mixin extraction.
- **Recommended fix:** Move pure helpers from `commander_cli.py` into helper
  modules that do not import mixins: `providers/_commander/manifest_source.py`
  (`_manifest_source_is_*`), `providers/_commander/pam_tuning.py`
  (`_resolve_post_import_tuning_argvs`), `providers/_commander/rotation_refs.py`
  (`_RotationRefResolver`), `providers/_commander/pam_argv.py`
  (`_build_pam_connection_edit_argv`, `_build_pam_rbi_edit_argv`),
  `providers/_commander/db_proxy.py`, and
  `providers/_commander/capabilities.py`.

### MAINT-006

- **File path and line number:** `keeper_manifest/providers/commander_cli.py:608`
- **Severity:** Medium
- **Description:** Manifest-source predicates repeat the same normalization block
  eight times (`_manifest_source_is_vault`, `_manifest_source_is_sharing`,
  `_manifest_source_is_workflow`, and so on). This is easy to extend
  inconsistently.
- **Recommended fix:** Add one `manifest_source_schema(source) -> str | None`
  helper plus a small predicate wrapper only where readability needs it. Reuse
  that from CLI and mixins.

### MAINT-007

- **File path and line number:** `keeper_manifest/providers/_commander_mixins/pam_core.py:904`
- **Severity:** High
- **Description:** `_PamCoreMixin.apply_plan()` is 501 lines. It handles family
  dispatch, checkpointing, unsupported-capability checks, PAM import/extend JSON
  generation, scaffold resolution, post-import discovery, marker writes, rotation
  settings, rotation scripts, attachment upload, SaaS plugin writes, gateway
  deletes, record deletes, and fallthrough outcomes.
- **Recommended fix:** Split into explicit steps: `dispatch_non_pam_family()`,
  `partition_pam_changes()`, `apply_gateway_changes()`,
  `build_pam_project_command()`, `run_pam_project_import_or_extend()`,
  `verify_and_mark_pam_records()`, `apply_post_import_hooks()`, and
  `apply_delete_changes()`. Keep `apply_plan()` as a readable orchestration
  method.

### MAINT-008

- **File path and line number:** `keeper_manifest/providers/_commander_mixins/pam_core.py:718`
- **Severity:** Medium
- **Description:** `_apply_gateway_lifecycle_changes()` is 170 lines and repeats
  create/update/delete dry-run and live-apply outcome construction inline.
  `check_tenant_bindings()` at `pam_core.py:574` is another 143-line method with
  multiple binding checks in one body.
- **Recommended fix:** Use one handler per `ChangeKind` for gateway lifecycle.
  Split tenant binding checks into focused helpers such as
  `_check_gateway_bindings`, `_check_pam_configuration_bindings`,
  `_check_ksm_app_bindings`, and `_check_folder_bindings`.

### MAINT-009

- **File path and line number:** `keeper_manifest/providers/_commander_mixins/workflow_epm.py:367`
- **Severity:** Medium
- **Description:** `_WorkflowEpmMixin` carries workflow, workflow-gate,
  connection-profile, SaaS rotation, EPM policy, policy, privileged access, AI
  agent, and NHI apply paths. `apply_workflow_plan()` alone is 195 lines
  (`workflow_epm.py:380`). The file name no longer describes the whole surface.
- **Recommended fix:** Split into smaller mixins or modules:
  `workflow.py`, `workflow_gate.py`, `connection_profile.py`,
  `saas_rotation.py`, `epm_policy.py`, `policy_apply.py`, and
  `privileged_access.py`. Share `_run_commander_verb()` and outcome helpers from
  a local helper module.

### MAINT-010

- **File path and line number:** `keeper_manifest/providers/commander_cli.py:1950`
- **Severity:** Medium
- **Description:** The mixin MRO is documented in `SCAFFOLD.md`, but the source
  has no enforceable contract for which mixin provides which method. Several
  mixins call methods from sibling mixins (`_with_mc_context`, `_apply_vault_plan`,
  `_share_folder_to_ksm_app`, `_apply_role_enforcements`) and rely on MRO
  assembly to be correct.
- **Recommended fix:** Add narrow `Protocol` classes for cross-mixin contracts
  (`CommanderTransportOps`, `CommanderVaultOps`, `CommanderSharingOps`,
  `CommanderMspContextOps`, `CommanderEnterpriseOps`). Use them in helper
  signatures and add one test that asserts `CommanderCliProvider` satisfies the
  expected composed protocols.

### MAINT-011

- **File path and line number:** `keeper_manifest/providers/_commander_mixins/pam_core.py:125`
- **Severity:** Medium
- **Description:** Cross-mixin type hints are local `if TYPE_CHECKING` stubs and
  many use `*a: Any, **kw: Any`. Similar patterns appear in
  `vault.py:82`, `workflow_epm.py:370`, and `msp_target_admin_bootstrap.py:325`.
  This satisfies `disallow_untyped_defs` but does not give reviewers or mypy a
  useful contract.
- **Recommended fix:** Replace local ad hoc stubs with shared Protocols and
  typed parameter objects. Reserve `Any` for Commander library objects that lack
  stubs.

### MAINT-012

- **File path and line number:** `keeper_manifest/cli/main.py:575` and
  `keeper_manifest/core/interfaces.py:55`
- **Severity:** Medium
- **Description:** Return annotations are present in the reviewed files, but
  `dict[str, Any]` is heavily used at module boundaries. Counts from this review:
  `main.py` has 26 `dict[str, Any]` occurrences, `commander_cli.py` has 11,
  `pam_core.py` has 20, and `workflow_epm.py` has 22. Important shapes such as
  `live_ksm`, `live_enterprise`, sharing rows, manifest source, command kwargs,
  and `ApplyOutcome.details` remain unstructured.
- **Recommended fix:** Add `TypedDict` or dataclass shapes for stable payloads:
  `LiveKsmState`, `LiveEnterpriseSnapshot`, `SharingRowsByType`,
  `ManifestSourceDict`, `CommanderCommandKwargs`, and common
  `ApplyOutcome.details` variants. Keep arbitrary dicts only at raw Commander
  JSON boundaries.

### MAINT-013

- **File path and line number:** `keeper_manifest/providers/commander_cli.py:1966`
- **Severity:** Low
- **Description:** `CommanderCliProvider.__init__()` is the only substantial
  method left on the concrete class, but it still mixes constructor args, env var
  defaults, service-mode config, cached state, and executable discovery.
- **Recommended fix:** Introduce `CommanderProviderConfig.from_env(...)` and
  `CommanderProviderState` dataclasses. The constructor should assign config and
  initialize state, not parse every env/default inline.

### MAINT-014

- **File path and line number:** `keeper_manifest/providers/_commander_mixins/transport.py:1131`
- **Severity:** Medium
- **Description:** There are no bare `except:` handlers in the reviewed target
  files, and most provider errors are wrapped as `CapabilityError` with useful
  `next_action` text. However broad `except Exception` is common in transport
  and bootstrap paths. In some places it is appropriate, but in others it hides
  actionable detail, for example feature probes in `commander_cli.py:530` return
  `False` on any exception, and TOTP fallback paths in
  `msp_target_admin_bootstrap.py:1002` log only the exception class.
- **Recommended fix:** Centralize Commander exception translation in a helper
  such as `capability_error_from_commander(exc, command, next_action)`. For
  intentional fallback paths, return safe structured details
  (`error_class`, redacted `error_message`, `fallback_used`) so operators can
  diagnose without reading logs.

### MAINT-015

- **File path and line number:** `keeper_manifest/providers/_commander_mixins/msp_target_admin_bootstrap.py:718`
- **Severity:** Medium
- **Description:** `_maybe_enrol_totp_on_stash_record()` is 158 lines and embeds
  several sub-flows: seed generation, auth-as-user enrolment, stash rewriting,
  fallback reporting, and outcome shaping. This file is already 1,510 lines and
  combines user creation, TOTP, stash record mutation, and role attachment.
- **Recommended fix:** Split TOTP enrollment into a dedicated helper module or
  service object with explicit result types (`TotpEnrollResult`,
  `TotpSeedSource`). Keep the mixin focused on applying one admin-bootstrap row.

### READ-001

- **File path and line number:** `keeper_manifest/providers/_commander_mixins/pam_core.py:1748`
- **Severity:** High
- **Description:** `_resolve_pam_config_by_keeper_uid()` returns at `pam_core.py:1731`,
  then contains an unreachable triple-quoted block and duplicate gateway-listing
  code from `pam_core.py:1748` to `pam_core.py:1774`. This is dead code and will
  not be caught by normal readability review unless someone notices the
  indentation.
- **Recommended fix:** Delete the unreachable block. If any of it was intended
  as documentation, move it to `_pam_gateway_rows()` where the live code starts
  at `pam_core.py:1776`.

### READ-002

- **File path and line number:** `keeper_manifest/cli/main.py:2801`
- **Severity:** Low
- **Description:** `if __name__ == "__main__": main()` appears before the
  `refusal` and `panic-revoke` command definitions. Console-script imports will
  register those commands, but direct execution of this file would call `main()`
  before those decorators run.
- **Recommended fix:** Move the `__main__` guard to the end of the file after all
  command registration, or remove it if the package entry point is the only
  supported invocation path.

### READ-003

- **File path and line number:** `keeper_manifest/cli/main.py:593`
- **Severity:** Low
- **Description:** Several bundle fields use a `_m` suffix
  (`connection_profile_m`, `tunnel_m`, `compliance_m`, `keeper_drive_m`,
  `agent_kit_m`) while adjacent fields use direct family names. The suffix reads
  like a temporary collision workaround and makes dispatch tables harder to scan.
- **Recommended fix:** Prefer clear names (`connection_profile`,
  `tunnel_manifest`, `compliance_bundle`, `keeper_drive`, `agent_kit`). If a
  rename is too invasive, document the suffix once in `PlanLoadBundle`.

### READ-004

- **File path and line number:** `keeper_manifest/providers/_commander_mixins/transport.py:119`
- **Severity:** Low
- **Description:** Several operational constants are inline: `timeout=60`
  (`transport.py:119`), retry count `range(2)` (`transport.py:319`), output
  slices `stdout[-6000:]` / `stderr[-4000:]` (`transport.py:343`), and the seat
  sentinel `2147483646` (`commander_cli.py:282`). Some have nearby comments, but
  the values are not named.
- **Recommended fix:** Lift them to named constants:
  `ENTERPRISE_INFO_TIMEOUT_SECONDS`, `COMMAND_RETRY_ATTEMPTS`,
  `STDOUT_CONTEXT_CHARS`, `STDERR_CONTEXT_CHARS`, and
  `COMMANDER_UNLIMITED_SEATS_SENTINEL`.

### READ-005

- **File path and line number:** `keeper_manifest/providers/_commander_mixins/msp_target_admin_bootstrap.py:1297`
- **Severity:** Low
- **Description:** Several comments preserve sprint/phase history or line-number
  references instead of current intent. Examples include "Y2.2 closure of the
  placeholder block at lines 437-442" (`msp_target_admin_bootstrap.py:1297`),
  "Phase A.3" comments around TOTP (`msp_target_admin_bootstrap.py:793`), and
  `BUG-21` comments in PAM apply (`pam_core.py:1063`). Some bug-context comments
  explain useful why, but phase labels and old line references will decay.
- **Recommended fix:** Keep comments that explain current invariants. Move sprint
  labels, evidence IDs, and old line-number history into tests, ADRs, or commit
  messages.

### READ-006

- **File path and line number:** `keeper_manifest/cli/main.py:2556`
- **Severity:** Low
- **Description:** `_plan_to_dict()` returns bare `dict` while neighboring helper
  signatures use parameterized types. This is small, but it stands out because
  plan JSON is a public machine-readable contract.
- **Recommended fix:** Return `dict[str, Any]` immediately, then consider a
  `TypedDict` for the plan JSON envelope once the dispatch registry work starts.

## Commander CLI Method and Helper Inventory

`commander_cli.py` has one concrete provider method and a small resolver class;
most code is module-level helper logic imported by mixins.

| Definition | Lines | Approx. length |
| --- | ---: | ---: |
| `_NestedRotationUserTargets.__init__` | 996-998 | 3 |
| `_RotationRefResolver.__init__` | 1202-1218 | 17 |
| `_RotationRefResolver.resolve` | 1220-1248 | 29 |
| `_RotationRefResolver._resolve_live_ref` | 1250-1257 | 8 |
| `_RotationRefResolver._resolve_live_title` | 1259-1271 | 13 |
| `CommanderCliProvider.__init__` | 1966-2024 | 59 |

Significant module-level helpers that should be considered for extraction:

| Helper group | Current lines | Extraction target |
| --- | ---: | --- |
| service/env helpers | 124-178 | `_commander/service_helpers.py` |
| MSP row normalization | 273-303 | `_commander/msp_rows.py` |
| SaaS plugin argv builders | 380-486 | `_commander/saas_plugins.py` |
| version/capability probes | 509-604 | `_commander/version_support.py` |
| manifest-source predicates | 608-712 | `_commander/manifest_source.py` |
| post-import tuning | 775-947 | `_commander/pam_tuning.py` |
| rotation ref resolver | 1201-1271 | `_commander/rotation_refs.py` |
| connection/RBI argv builders | 1301-1438 | `_commander/pam_argv.py` |
| model/manifest dict helpers | 1469-1558 | `_commander/manifest_source.py` |
| rotation edit argv builder | 1561-1618 | `_commander/rotation_argv.py` |
| DB proxy helpers | 1625-1704 | `_commander/db_proxy.py` |
| unsupported-capability detection | 1708-1813 | `_commander/capabilities.py` |

## Long Functions Observed

| File | Function | Lines | Approx. length |
| --- | --- | ---: | ---: |
| `keeper_manifest/cli/main.py` | `_load_plan_context` | 1500-2105 | 606 |
| `keeper_manifest/providers/_commander_mixins/pam_core.py` | `apply_plan` | 904-1404 | 501 |
| `keeper_manifest/providers/_commander_mixins/workflow_epm.py` | `apply_workflow_plan` | 380-574 | 195 |
| `keeper_manifest/providers/_commander_mixins/pam_core.py` | `_apply_gateway_lifecycle_changes` | 718-887 | 170 |
| `keeper_manifest/providers/_commander_mixins/msp_target_admin_bootstrap.py` | `_maybe_enrol_totp_on_stash_record` | 718-875 | 158 |
| `keeper_manifest/providers/_commander_mixins/pam_core.py` | `check_tenant_bindings` | 574-716 | 143 |
| `keeper_manifest/providers/_commander_mixins/transport.py` | `_run_cmd` | 215-354 | 140 |
| `keeper_manifest/cli/main.py` | `_dispatch_plan_changes` | 903-1005 | 103 |

## Overall Recommendation

Highest-value sequence:

1. Extract `PlanLoadBundle` creation and dispatch metadata into a typed
   `PlanFamilySpec` registry.
2. Collapse Click apply and shim apply into one implementation.
3. Move `commander_cli.py` helper groups into `_commander/*` modules so mixins no
   longer import back from the concrete provider module.
4. Split `_PamCoreMixin.apply_plan()` into orchestration plus focused steps.
5. Add Protocols for cross-mixin contracts before adding more mixins.
