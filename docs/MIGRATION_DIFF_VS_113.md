# Migration Diff vs 1.1.3 (Security & Architecture Hardening)

This document tracks every intentional security break vs `1.1.3` and every module migrated onto the six single-owner boundary modules under `src/keeper_manifest/core/boundaries/`.

Zero-waiver AST enforcement is run with:

```bash
python3 scripts/security/core_boundary_gate.py --root . --modules <paths...> --print-summary
```

## Intentional Security Breaks & Removed Stubs

| Surface | Change vs 1.1.3 | Reason | Operator Replacement |
|---|---|---|---|
| `src/keeper_manifest/core/ir_adapters.py` | Removed `schedule_rotation` and `AsyncRotationStub` | Dead offline stub that looked like rotation scheduling without touching Keeper | Schedule real rotations via Keeper Commander (`pam action rotate`) |
| `src/keeper_manifest/secrets/bus.py` | Removed `_KsmBusNotImplementedError` dual-inheritance stub | Standardize unconfigured bus errors on `CapabilityError` | Construct `KsmBus`/`BusClient` with a `KsmSecretStore` and bus record UID |
| `src/keeper_manifest/providers/_commander_handlers/_vault_records.py` | `vault_apply_keeper_fill_create` / `vault_apply_keeper_fill_update` remain explicit `CapabilityError` refusals | No typed Commander writer exists for `keeper_fill` | Remove `keeper_fill` block from manifest |
| `src/keeper_manifest/cli/_run/acquire.py` | Removed `KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH=1` escape hatch | Unscoped credential passthrough violated scope/TTL guarantees | Use `--dry-run` or inject explicitly scoped credentials via an orchestrator secret broker |
| `src/keeper_manifest/cli/cmd_panic_revoke.py` | `panic-revoke` now always exits non-zero (`1`) with a deprecation refusal; never writes manifest comments | Comments in YAML do not revoke live credentials | `keeper pam action rotate -r <uid>` or `keeper enterprise-user --lock <email>` |
| `src/keeper_manifest/providers/_commander_mixins/policy_artifacts.py` | Live persistence (`dry_run=False, validate_only=False`) for `agentic-skill-policy.v1`, `mcp-server-allowlist.v1`, `secret-scanner-bridge.v1`, and `cspm-remediation.v1` Vault policy blobs raises `CapabilityError` | `enforcement: false` Vault blobs do not enforce policy | Keep read-only discovery, `--dry-run`, and offline SARIF/proposal converters; configure native policies directly |

## Single-Owner Core Boundary Modules

Added zero-bypass wrapper modules under `src/keeper_manifest/core/boundaries/` and copied `scripts/security/core_boundary_gate.py` (zero waivers):

- `fs.py`: mandatory typed roots (`WorkspaceRoot`, `OperatorOutputRoot`, `PrivateTempRoot`), no `root=None` fallback, `dir_fd` + `O_NOFOLLOW`, atomic `0600` writes, exclusive `flock`.
- `exec.py`: `TrustedToolExec` (private `0700` cwd, allowlisted env, `-I -P` for Python) and `UserCommandExec` (resolves/audits executable before secret acquisition, `shell=False`).
- `env_export.py`: single-owner re-export of `core/env_export.py` plus `render_posix_export_line`.
- `identity.py`: `VerifiedTarget` (numeric-ID-first unique lookup) and private-token single-use `WriteLease` / `CreateLease`.
- `output.py`: `UntrustedText` typed encoders (terminal, Rich, Markdown span/fence, Slack mrkdwn, CSV cell, shell arg hint) plus safe emitters.
- `untrusted_input.py`: bounded YAML/JSON readers, audit-chain verifier, canonical SHA-256 helper, and `PreparedPlan` write/verify requiring an **external** approval digest (never trusting an embedded self-hash) and enforcing `delete_count <= max_deletes`.

Architecture contracts enforced across migrated modules:
- **`migrate` / rewriter approval binding**: non-dry-run `migrate apply` must require an external approval digest (`--expected-plan-sha256`), never an embedded self-hash, and refuse empty/incomplete UID maps in notation mode.
- **`bundle` cross-entry uniqueness**: normalize all evidence paths with `unicodedata.normalize("NFKC", ...).casefold()` before running reports or writing files, and refuse collisions across entries or with `bundle-index.json`.

## Migrated Modules & `core_boundary_gate.py` Status

| Group | Module(s) | Status | Gate Result | Intentional Breaks |
|---|---|---|---|---|
| 1. `env` & `generate-compose` | `src/keeper_manifest/cli/cmd_env.py`, `src/keeper_manifest/cli/cmd_generate_compose.py` | Migrated | 0 violations (zero waivers) | Routed POSIX export/eval emission and terminal/stderr output through `core.boundaries.{env_export,output}`; added `render_posix_eval_command` |
| 2. `migrate` | `src/keeper_manifest/cli/cmd_migrate.py`, `src/keeper_manifest/migrate/plan.py`, `src/keeper_manifest/migrate/transformers/dotenv.py`, `src/keeper_manifest/migrate/transformers/shell.py` | Migrated | 0 violations (zero waivers) | Routed Rich/terminal output through `core.boundaries.output` (added `emit_rich_segments`, optional table title/header style) and env export/eval rendering in `dotenv.py`/`shell.py` through `core.boundaries.env_export`; generated `ksm-env.sh` calls `render_posix_export_line`; preserved external `--expected-plan-sha256` binding and strict `notation` UID map refusal |
| 3. `run` | `src/keeper_manifest/cli/_run/exec_child.py`, `src/keeper_manifest/cli/_run/acquire.py` | Migrated | 0 violations (zero waivers) | Routed `resolve_safe_keeper_executable` in `exec_child.py` through `core.boundaries.exec`; `acquire.py` fails closed (unscoped passthrough removed) |
| 4. `plan`, `diff`, `apply` | `src/keeper_manifest/cli/cmd_plan.py`, `src/keeper_manifest/cli/_apply/flow.py` | Migrated | 0 violations (zero waivers) | Routed captured manifest temp write through `core.boundaries.fs`, `RunJournal` open through `core.boundaries.untrusted_input`, and terminal/stderr output through `core.boundaries.output`. Added `--plan`, `--expected-plan-sha256`, and `--max-deletes` to `apply`; live (non-mock) `--auto-approve` now requires `--plan` + external `--expected-plan-sha256` or a verified `PreparedPlan`, and `--max-deletes` caps deletions |
| 5. `adopt`, `pull`, `bundle`, `snapshot` | `src/keeper_manifest/core/adoption/engine.py`, `src/keeper_manifest/cli/cmd_pull.py`, `src/keeper_manifest/cli/cmd_bundle.py`, `src/keeper_manifest/cli/cmd_snapshot.py` | Migrated | 0 violations (zero waivers) | Routed `cmd_bundle` report exec through `core.boundaries.exec.TrustedToolExec.run_python` (`-I -P`), `cmd_pull` atomic `dir_fd` write through `core.boundaries.fs.write_text_atomic`, and all Rich/terminal/stderr output through `core.boundaries.output`; preserved NFKC+casefold cross-entry bundle collision refusal |
| 6. `drift-watch` & `precommit` | `src/keeper_manifest/cli/cmd_drift_watch.py`, `src/keeper_manifest/cli/_precommit/scan.py` | Migrated | 0 violations (zero waivers) | Routed git config/gitdir/commondir reads and private hooks tempdir through `core.boundaries.fs`, git execution through `core.boundaries.exec.RepoToolExec`, and stderr output through `core.boundaries.output` |
| 7. `ksm-ref` | `src/keeper_manifest/cli/cmd_ksm_ref.py` | Migrated | 0 violations (zero waivers) | Routed all Rich tables/lines and CLI error/hint output through `core.boundaries.output` |
| 8. `mcp` | `src/keeper-manifest-mcp-server/keeper_manifest_mcp_server/` | Migrated | 0 violations (zero waivers) | Routed `mock_provider` sample read, `paths.stage_safe_manifest_snapshot`, and `tools/km_describe_family` example scan through `core.boundaries.fs` (pinned `dir_fd`), and `providers_gate.run_cli_bounded` through `core.boundaries.exec.run_bounded_popen_with_drain` |
| 9. Full-repo migration | All non-backing production Python modules under `src/keeper_manifest/`, `src/keeper-manifest-mcp-server/keeper_manifest_mcp_server/`, and `src/keeper-manifest-drift-watch/keeper_manifest_drift_watch/` (excluding only the 6 `core/boundaries/*` + 6 backing modules) | Migrated | 0 violations (zero waivers) | Removed legacy `subprocess.run`/`Popen` sinks in favor of `core.boundaries.exec`. Added descriptor-anchored `RunJournal.open_in_root` / `ApplyStateRegistry.load_in_root`, full provenance tuple binding on `issue_write_lease` & `WriteLease.consume`/`CreateLease.consume`, `keeper pam action rotate -r <uid>` guidance, strict Jira `ticket_id` regex, fail-closed Slack reaction timeout, and provider-only `issue_provider_evidence` + `WriteLease`/`CreateLease` mutation gates. |
