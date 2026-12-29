"""Apply command flow extracted from ``cli.main``."""

from __future__ import annotations

import contextlib
import hashlib
import os
import sys
from pathlib import Path
from typing import Any

import click

from keeper_manifest.core.apply_state import DurableContextIdentity
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.boundaries import untrusted_input as km_untrusted
from keeper_manifest.core.interfaces import ContextIdentity
from keeper_manifest.core.outcome_helpers import assert_outcomes_postconditions
from keeper_manifest.core.planner import Plan, PreparedPlan, plan_intent_matches


def _check_prebuilt_conflicts(runtime: Any, ctx: click.Context, prebuilt: Any) -> None:
    if isinstance(prebuilt, (Plan, PreparedPlan)) and prebuilt.conflicts:
        for conflict in prebuilt.conflicts:
            km_output.emit_err(f"conflict: {getattr(conflict, 'reason', None) or conflict}")
        km_output.emit_err(f"{len(prebuilt.conflicts)} conflict(s) must be resolved first.")
        sys.exit(runtime.EXIT_CONFLICT)


def _verified_scope_binding(
    ctx: Any,
    provider_name: str,
    family: str,
    manifest_name: str,
) -> tuple[str | None, dict[str, str] | None]:
    """Derive scope_key and scope_context strictly from a verified context identity."""
    if provider_name == "mock" or not manifest_name:
        return None, None
    ident = ctx.obj.get("_apply_plan_context_identity")
    if ident is None or getattr(ident, "account_binding_verified", False) is not True:
        return None, None
    ident_provider = str(getattr(ident, "provider", "") or "").strip()
    tenant_id = str(getattr(ident, "tenant_id", "") or "").strip()
    principal = str(getattr(ident, "principal", "") or "").strip()
    mc_context_id = str(getattr(ident, "target_mc", "") or "").strip()
    if not (ident_provider and tenant_id and principal) or ident_provider != provider_name:
        return None, None
    scope_context = {
        "provider": provider_name,
        "tenant_id": tenant_id,
        "mc_context_id": mc_context_id,
        "principal": principal,
    }
    scope_key = f"{provider_name}|{tenant_id}|{mc_context_id}|{principal}|{family}|{manifest_name}"
    return scope_key, scope_context


def _has_plan_approval_args(options: Any) -> bool:
    return (
        getattr(options, "plan_file", None) is not None
        or getattr(options, "expected_plan_sha256", None) is not None
    )


def _verify_plan_file_approval(
    runtime: Any,
    ctx: click.Context,
    options: Any,
    plan_obj: Plan,
) -> tuple[Any, Any]:
    """Verify external --plan artifact and --expected-plan-sha256 against *plan_obj*."""
    max_deletes = getattr(options, "max_deletes", None)
    plan_file = getattr(options, "plan_file", None)
    expected_sha = getattr(options, "expected_plan_sha256", None)
    if plan_file is None and expected_sha is not None:
        raise runtime.CapabilityError(
            reason="--expected-plan-sha256 requires --plan <file>",
            next_action="pass the approved PreparedPlan JSON artifact via --plan",
        )
    if plan_file is None:
        return plan_file, expected_sha
    if not expected_sha:
        raise runtime.CapabilityError(
            reason="--plan requires external --expected-plan-sha256 <64-hex>",
            next_action="pass the approved 64-hex SHA-256 digest via --expected-plan-sha256",
        )
    plan_path = Path(plan_file).expanduser()
    provider_name = str(ctx.obj.get("provider", "mock"))
    ctx_identity = ctx.obj.get("_apply_plan_context_identity")
    if provider_name != "mock":
        ident_provider = str(getattr(ctx_identity, "provider", "") or "").strip()
        ident_tenant = str(getattr(ctx_identity, "tenant_id", "") or "").strip()
        ident_principal = str(getattr(ctx_identity, "principal", "") or "").strip()
        if (
            not isinstance(ctx_identity, (ContextIdentity, DurableContextIdentity))
            or getattr(ctx_identity, "account_binding_verified", False) is not True
            or not ident_tenant
            or not ident_principal
            or ident_provider != provider_name
        ):
            raise runtime.CapabilityError(
                reason=(
                    "live plan approval requires a provider-verified tenant and principal context"
                )
            )
        expected_tenant_id = ident_tenant
        expected_mc_context_id = str(getattr(ctx_identity, "target_mc", "") or "").strip() or None
    else:
        expected_tenant_id = str(
            getattr(ctx_identity, "tenant_id", "") or ctx.obj.get("tenant_id") or "mock"
        )
        expected_mc_context_id = (
            str(getattr(ctx_identity, "target_mc", "") or ctx.obj.get("mc_context_id") or "")
            or None
        )
    current_prepared = (
        plan_obj
        if isinstance(plan_obj, PreparedPlan)
        else PreparedPlan.from_plan(
            plan_obj,
            context=(
                ctx_identity
                if isinstance(ctx_identity, (ContextIdentity, DurableContextIdentity))
                else None
            ),
        )
    )
    current_ops = km_untrusted.prepared_plan_operations(current_prepared)
    source_digest = ctx.obj.get("_apply_source_digest") or getattr(plan_obj, "_source_digest", None)
    expected_manifest_sha = (
        source_digest.strip().lower()
        if isinstance(source_digest, str) and source_digest.strip()
        else None
    )
    try:
        with km_fs.WorkspaceRoot(plan_path.parent) as plan_root:
            payload = km_untrusted.verify_prepared_plan_file(
                plan_root,
                plan_path.name,
                expected_sha256=expected_sha,
                expected_tenant_id=expected_tenant_id,
                expected_intent_digest=current_prepared.intent_digest,
                expected_origin_digest=current_prepared.origin_digest,
                expected_manifest_sha256=expected_manifest_sha,
                expected_operations=current_ops,
                expected_mc_context_id=expected_mc_context_id,
                max_deletes=max_deletes,
            )
    except (OSError, ValueError) as exc:
        raise runtime.CapabilityError(
            reason=f"prepared plan verification failed: {exc}",
            next_action="regenerate the plan and pass its external SHA-256 digest",
        ) from exc
    payload_ctx = payload.get("context")
    if provider_name != "mock":
        if not isinstance(payload_ctx, dict) or not payload_ctx:
            raise runtime.CapabilityError(
                reason="verified --plan context is missing or empty for live apply"
            )
        if payload_ctx.get("account_binding_verified") is not True:
            raise runtime.CapabilityError(
                reason=(
                    "verified --plan context.account_binding_verified must be true for live apply"
                )
            )
        for key in ("provider", "tenant_id", "target_mc", "principal"):
            p_val = str(payload_ctx.get(key) or "").strip()
            c_val = str(getattr(ctx_identity, key, "") or "").strip()
            if key == "target_mc":
                if (p_val or c_val) and p_val != c_val:
                    raise runtime.CapabilityError(
                        reason=(
                            f"verified --plan context.{key} does not match active execution context"
                        )
                    )
            elif not p_val or p_val != c_val:
                raise runtime.CapabilityError(
                    reason=(
                        f"verified --plan context.{key} does not match active execution context"
                    )
                )
    elif isinstance(payload_ctx, dict) and ctx_identity is not None:
        for key in ("provider", "tenant_id", "target_mc", "principal"):
            p_val = str(payload_ctx.get(key) or "").strip()
            c_val = str(getattr(ctx_identity, key, "") or "").strip()
            if (p_val or c_val) and p_val != c_val:
                raise runtime.CapabilityError(
                    reason=(
                        f"verified --plan context.{key} does not match active execution context"
                    )
                )
    if payload.get("manifest_name") != plan_obj.manifest_name:
        raise runtime.CapabilityError(
            reason="verified --plan manifest_name does not match the current manifest"
        )
    if int(payload.get("delete_count", -1)) != len(plan_obj.deletes):
        raise runtime.CapabilityError(
            reason="verified --plan delete_count drifted from the current plan"
        )
    return plan_file, expected_sha


def _enforce_plan_approval_and_delete_cap(
    runtime: Any,
    ctx: click.Context,
    options: Any,
    plan_obj: Plan,
) -> None:
    """Enforce delete caps, external --plan digest verification, and live --auto-approve binding."""
    max_deletes = getattr(options, "max_deletes", None)
    allow_empty_delete = bool(getattr(options, "allow_empty_delete", False))
    if (
        plan_obj.deletes
        and not plan_obj.creates
        and not plan_obj.updates
        and not plan_obj.noops
        and not allow_empty_delete
        and max_deletes is None
    ):
        raise runtime.CapabilityError(
            reason=(
                f"refusing to delete 100% of owned resources "
                f"({len(plan_obj.deletes)} delete(s), 0 retained)"
            ),
            next_action="pass --allow-empty-delete or an explicit --max-deletes <N> to confirm",
        )
    if max_deletes is not None and len(plan_obj.deletes) > max_deletes:
        raise runtime.CapabilityError(
            reason=(
                f"plan delete count ({len(plan_obj.deletes)}) exceeds --max-deletes={max_deletes}"
            ),
            next_action="reduce deletions or raise --max-deletes explicitly",
        )
    plan_file, expected_sha = _verify_plan_file_approval(runtime, ctx, options, plan_obj)
    if (
        getattr(options, "auto_approve", False)
        and not getattr(options, "dry_run", False)
        and str(ctx.obj.get("provider", "mock")) != "mock"
    ):
        has_prepared = isinstance(getattr(options, "prebuilt_plan", None), PreparedPlan)
        has_verified_file = plan_file is not None and bool(expected_sha)
        if not (has_prepared or has_verified_file):
            raise runtime.CapabilityError(
                reason=(
                    "live --auto-approve requires --plan with --expected-plan-sha256 "
                    "or a verified PreparedPlan"
                ),
                next_action=(
                    "review the plan first, then re-run with --plan <file> "
                    "--expected-plan-sha256 <64-hex> or interactive confirmation"
                ),
            )


def _select_prebuilt_plan(
    runtime: Any, ctx: click.Context, options: Any, expected_plan: Plan
) -> Plan | PreparedPlan:
    prebuilt = getattr(options, "prebuilt_plan", None)
    if prebuilt is None:
        return expected_plan
    _check_prebuilt_conflicts(runtime, ctx, prebuilt)
    try:
        result: Plan | PreparedPlan
        if isinstance(prebuilt, PreparedPlan):
            bundle = ctx.obj.get("_plan_bundle")
            context_fn = getattr(
                getattr(bundle, "provider", None), "_context_identity_for_params", None
            )
            active = (
                context_fn()
                if callable(context_fn)
                else ContextIdentity(
                    provider=str(ctx.obj.get("provider", "mock")),
                    folder_uid=str(ctx.obj.get("folder_uid") or ""),
                )
            )
            prebuilt.assert_ready_for_apply(
                dry_run=options.dry_run,
                expected_manifest_name=expected_plan.manifest_name,
                expected_context=active,
                expected_plan=expected_plan,
            )
            result = prebuilt
        else:
            if not isinstance(prebuilt, Plan) or not plan_intent_matches(prebuilt, expected_plan):
                raise runtime.CapabilityError(
                    reason="supplied plan intent does not match the target manifest"
                )
            result = prebuilt
        prebuilt_plan_obj = result.to_plan() if isinstance(result, PreparedPlan) else result
        if not options.allow_delete and (
            getattr(prebuilt_plan_obj, "allow_delete", False) or prebuilt_plan_obj.deletes
        ):
            raise runtime.CapabilityError(
                reason=(
                    "supplied plan authorizes DELETE operations, which requires --allow-delete"
                ),
                next_action="re-run with --allow-delete or rebuild the plan without deletes",
            )
        runtime._enforce_lock_gate(
            ctx,
            prebuilt_plan_obj,
            Path(ctx.obj.get("_prebuilt_manifest_path", ".")),
        )
        return result
    except runtime.CapabilityError as exc:
        runtime._echo_capability_error("provider error", exc)
        sys.exit(runtime.EXIT_CAPABILITY)


def _capture_apply_source(runtime: Any, paths: Any) -> Any:
    """Capture exactly the bounded bytes consumed by the existing merge loader."""
    import hashlib
    import json

    from keeper_manifest.core.manifest_loader import _MANIFEST_INPUTS

    raw = runtime.merge_manifest_documents(paths)
    document, locks = runtime.read_and_merge_manifest_documents_with_locks(paths)
    operation = _MANIFEST_INPUTS.get()
    assert operation is not None
    inputs = [
        {
            "path": str(path.expanduser().resolve()),
            "sha256": hashlib.sha256(operation.parsed[path.absolute()][0].raw).hexdigest(),
        }
        for path in paths
    ]
    digest = (
        inputs[0]["sha256"]
        if len(inputs) == 1
        else hashlib.sha256(
            json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
    )
    return raw, document, locks, inputs, digest


def run_apply_command_body(
    runtime: Any,
    ctx: Any,
    manifest_path: Any,
    options: Any,
    *,
    state_from: Any = None,
    manifest_workdir: Any = None,
) -> Any:
    """Own one original-source lock before any fresh write planning or recovery."""
    import json

    import yaml

    from keeper_manifest.core.apply_state import (
        ApplyStateRegistry,
        DurableContextIdentity,
        _apply_namespace,
    )
    from keeper_manifest.core.checkpoint import ApplyRunSession, RunJournal
    from keeper_manifest.core.lock import ApplyLockError, FileLock
    from keeper_manifest.core.manifest_loader import manifest_input_operation

    if options.dry_run:
        return _run_apply_body(
            runtime,
            ctx,
            manifest_path,
            options,
            state_from=state_from,
            manifest_workdir=manifest_workdir,
        )
    paths = tuple(
        Path(p).expanduser() for p in (ctx.obj.get("_manifest_include_paths") or (manifest_path,))
    )
    canonical_paths = tuple(p.resolve() for p in paths)
    canonical = canonical_paths[0]
    saved = dict(ctx.obj)
    try:
        with (
            contextlib.ExitStack() as include_stack,
            km_fs.WorkspaceRoot(canonical.parent) as workspace_root,
            FileLock.in_root(workspace_root, canonical.name),
            manifest_input_operation(),
            km_fs.private_temp_root(prefix=".km-apply-") as tmp_root,
        ):
            pinned_entries: list[tuple[km_fs.WorkspaceRoot, Path, bytes, Any]] = []
            roots_by_parent: dict[Path, km_fs.WorkspaceRoot] = {canonical.parent: workspace_root}
            if os.name == "posix" and workspace_root.dir_fd is not None:
                try:
                    for inc_canon in canonical_paths:
                        inc_root = roots_by_parent.get(inc_canon.parent)
                        if inc_root is None:
                            inc_root = include_stack.enter_context(
                                km_fs.WorkspaceRoot(inc_canon.parent)
                            )
                            roots_by_parent[inc_canon.parent] = inc_root
                        km_fs.assert_path_matches_root(
                            inc_root, inc_canon.parent, label="apply workspace"
                        )
                        inc_bytes, inc_stat = km_fs.read_bytes_with_stat(
                            inc_root,
                            inc_canon.name,
                            max_bytes=20 * 1024 * 1024,
                            label="manifest",
                        )
                        pinned_entries.append((inc_root, inc_canon, inc_bytes, inc_stat))
                except (OSError, ValueError) as exc:
                    raise ApplyLockError(
                        f"Apply workspace directory changed during lock acquisition: {exc}"
                    ) from exc
            raw, document, locks, inputs, digest = _capture_apply_source(runtime, paths)
            if os.name == "posix" and workspace_root.dir_fd is not None:
                try:
                    for idx, (inc_root, inc_canon, inc_bytes, inc_stat) in enumerate(
                        pinned_entries
                    ):
                        km_fs.assert_path_matches_root(
                            inc_root, inc_canon.parent, label="apply workspace"
                        )
                        km_fs.assert_path_matches_entry(
                            inc_root,
                            inc_canon.name,
                            paths[idx],
                            expected_stat=inc_stat,
                            label="manifest",
                        )
                        if (
                            inc_bytes is not None
                            and hashlib.sha256(inc_bytes).hexdigest() != inputs[idx]["sha256"]
                        ):
                            raise ValueError(
                                f"captured manifest bytes do not match pinned source for include {idx}"
                            )
                except (OSError, ValueError) as exc:
                    raise ApplyLockError(
                        f"Apply source identity changed during capture: {exc}"
                    ) from exc
            provider_name = str(ctx.obj.get("provider", "mock"))
            family = _apply_namespace(str(document.get("schema") or "pam-environment.v1"))
            # Implicit name-based cross-path scope lookup is disabled until
            # explicit operator-initiated relocation exists; rely strictly on
            # primary path-<sha256(canonical_str)>.json authority.
            scope_key, scope_context = None, None
            if getattr(options, "reconcile_journal", False):
                reconciled = RunJournal.reconcile_in_root(
                    workspace_root,
                    canonical.name,
                    clear_stale=True,
                    scope_key=scope_key,
                    scope_context=scope_context,
                )
                if reconciled.get("reconciled"):
                    km_output.emit_err(
                        f"reconciled {reconciled['reconciled']} unresolved journal operation(s)."
                    )
            journal = km_untrusted.open_run_journal(
                workspace_root,
                canonical.name,
                digest,
                source_inputs=inputs,
                scope_key=scope_key,
                scope_context=scope_context,
            )
            registry = ApplyStateRegistry.load_in_root(
                workspace_root, canonical.name + ".keeper-manifest-state"
            )
            if journal.unresolved and not (
                document.get("schema") == "gateway-ha.v1" and ctx.obj.get("provider") == "commander"
            ):
                raise runtime.CapabilityError(
                    reason="unresolved prior mutation requires fresh scoped/manual reconciliation before apply"
                )
            if not journal.unresolved:
                journal._start_run()
            context = DurableContextIdentity(provider=provider_name)
            session = ApplyRunSession(journal, registry, canonical, digest, context, family)
            rendered_raw = (
                json.dumps(raw)
                if canonical.suffix.lower() == ".json"
                else yaml.safe_dump(raw, sort_keys=False)
            )
            captured = km_fs.write_text_atomic(
                tmp_root,
                canonical.name,
                rendered_raw,
                mode=0o600,
                label="captured manifest",
            )
            ctx.obj.update(
                {
                    "_apply_run_session": session,
                    "_apply_state_registry": registry.for_scope(context, family),
                    "_apply_source_digest": digest,
                    "_merged_manifest_base_path": canonical,
                    "_merged_manifest_document": document,
                    "_merged_lock_intents": locks,
                    "_manifest_workdir": canonical.parent,
                }
            )
            try:
                _run_apply_body(
                    runtime,
                    ctx,
                    captured,
                    options,
                    state_from=state_from,
                    manifest_workdir=manifest_workdir or canonical.parent,
                )
            except SystemExit as exc:
                if exc.code in (None, 0):
                    journal.finish_run()
                raise
            else:
                journal.finish_run()
                return None
    except runtime.SchemaError as exc:
        if getattr(options, "as_json", False):
            km_output.emit_json(
                {
                    "ok": False,
                    "error_kind": "schema_error",
                    "error": str(exc),
                    "exit_code": runtime.EXIT_SCHEMA,
                },
                indent=2,
            )
        else:
            km_output.emit_err(f"validation failed: {exc}")
        sys.exit(runtime.EXIT_SCHEMA)
    except (ApplyLockError, ValueError, OSError, runtime.CapabilityError) as exc:
        if getattr(options, "as_json", False):
            km_output.emit_json(
                {
                    "ok": False,
                    "error_kind": "apply_error",
                    "error": str(exc),
                    "exit_code": runtime.EXIT_CAPABILITY,
                },
                indent=2,
            )
        else:
            km_output.emit_err(f"apply failed: {exc}")
        sys.exit(runtime.EXIT_CAPABILITY)
    finally:
        ctx.obj.clear()
        ctx.obj.update(saved)


def _run_apply_body(
    runtime: Any,
    ctx: click.Context,
    manifest_path: Path,
    options: Any,
    *,
    state_from: Path | None = None,
    manifest_workdir: Path | None = None,
) -> None:
    """Shared body between the apply Click command and shim entry point."""
    _check_prebuilt_conflicts(runtime, ctx, getattr(options, "prebuilt_plan", None))
    parent = ctx.obj.get("_apply_run_session")
    policy_path = parent.source_path if parent is not None else manifest_path
    ctx.obj["_prebuilt_manifest_path"] = policy_path
    try:
        typed_early = runtime.load_declarative_manifest(manifest_path)
    except Exception:
        typed_early = None
    if isinstance(typed_early, runtime.ApplyEnvelopeManifestV1):
        runtime._apply_envelope_manifest(
            ctx,
            manifest_path,
            envelope=typed_early,
            options=options,
            state_from=state_from,
        )
        sys.exit(runtime.EXIT_OK)
    try:
        is_sealed = runtime._enforce_plaintext_credentials_allowed(
            manifest_path,
            allow_plaintext_credentials=options.allow_plaintext_credentials,
        )
    except runtime.CapabilityError as exc:
        runtime._echo_capability_error("security error", exc)
        sys.exit(runtime.EXIT_CAPABILITY)
    if is_sealed and not options.ack_sealed and not options.dry_run:
        runtime._emit_sealed_manifest_ack_required()
        sys.exit(runtime.EXIT_GENERIC)

    source_path = manifest_path
    source_workdir = manifest_workdir or source_path.parent
    resolved_document: dict[str, Any] | None = None
    canonical_resolved: dict[str, Any] | None = None
    if not options.dry_run and str(ctx.obj.get("provider", "mock")) != "mock":
        resolved_document = runtime._resolve_credential_refs_in_memory(manifest_path)
    if parent is not None or resolved_document is not None:
        # Keep bounded captured/resolved bytes distinct from canonical policy identity.
        from keeper_manifest.core.manifest_loader import (
            _canonical_document_with_locks,
            read_manifest_document,
        )

        ctx.obj["_merged_manifest_base_path"] = policy_path
        if resolved_document is not None:
            canonical_resolved, resolved_locks = _canonical_document_with_locks(resolved_document)
            ctx.obj["_merged_manifest_document"] = canonical_resolved
            if parent is None:
                ctx.obj["_merged_lock_intents"] = resolved_locks
        else:
            ctx.obj["_merged_manifest_document"] = read_manifest_document(manifest_path)

    try:
        typed_early = (
            runtime.load_declarative_manifest_document(canonical_resolved)
            if canonical_resolved is not None
            else runtime.load_declarative_manifest(manifest_path)
        )
    except Exception:
        typed_early = None
    if isinstance(typed_early, runtime.KeeperManifestSpecManifestV1):
        _apply_spec(runtime, ctx, source_path, typed_early, options, state_from=state_from)
        return

    if not getattr(options, "as_json", False):
        runtime.warn_if_mock_provider_skips_discovery(ctx.obj.get("provider", "mock"))
    runtime._maybe_seed_mock_from_state_manifest(ctx, state_from, source_path)

    expected_plan = runtime._build_plan(ctx, policy_path, allow_delete=options.allow_delete)
    provider_name = str(ctx.obj.get("provider", "mock"))
    tracked_commander_providers: dict[int, Any] = {}

    def _track_commander_provider(prov: Any) -> None:
        if provider_name == "commander" and prov is not None:
            tracked_commander_providers[id(prov)] = prov

    def _cleanup_commander_providers() -> None:
        ctx.obj.pop("_reusable_commander_provider", None)
        final_bundle = ctx.obj.get("_plan_bundle")
        if final_bundle is not None:
            _track_commander_provider(getattr(final_bundle, "provider", None))
        for prov in tracked_commander_providers.values():
            close_fn = getattr(prov, "close", None)
            if callable(close_fn):
                with contextlib.suppress(Exception):
                    close_fn()
        tracked_commander_providers.clear()

    initial_bundle = ctx.obj.get("_plan_bundle")
    if initial_bundle is not None:
        _track_commander_provider(getattr(initial_bundle, "provider", None))

    try:
        parent = ctx.obj.get("_apply_run_session")
        if parent is not None:
            from keeper_manifest.providers._commander.provider_helpers import (
                _durable_context_for_bundle,
            )

            admitted_bundle = ctx.obj["_plan_bundle"]
            _track_commander_provider(getattr(admitted_bundle, "provider", None))
            identity = _durable_context_for_bundle(
                admitted_bundle.provider,
                admitted_bundle,
                provider_name,
                workdir=source_workdir,
            )
            from keeper_manifest.core.apply_state import _apply_namespace

            namespace = _apply_namespace(admitted_bundle, parent.family)
            view = parent.registry.for_scope(identity, namespace)
            active = _select_prebuilt_plan(runtime, ctx, options, expected_plan)
            if parent.journal.unresolved:
                _reconcile_pending_gateways(parent, admitted_bundle, active, identity, view)
            ctx.obj["_apply_plan_context_identity"] = identity
            ctx.obj["_apply_state_registry"] = view
            if len(view):
                admitted_provider = admitted_bundle.provider
                reused_slot_set = False
                if (
                    provider_name == "commander"
                    and admitted_provider is not None
                    and getattr(identity, "account_binding_verified", False) is True
                ):
                    from keeper_manifest.providers._commander.provider_helpers import (
                        _bundle_target_mc,
                    )

                    raw_target_mc = _bundle_target_mc(admitted_bundle)
                    target_mc = str(raw_target_mc) if raw_target_mc not in (None, "") else None
                    effective_folder_uid = getattr(
                        admitted_provider,
                        "_folder_uid",
                        ctx.obj.get("folder_uid") or os.environ.get("KEEPER_DECLARATIVE_FOLDER"),
                    )
                    ctx.obj["_reusable_commander_provider"] = (
                        admitted_provider,
                        {
                            "provider_name": provider_name,
                            "account_binding_verified": True,
                            "identity_key": identity.key(),
                            "manifest_path": policy_path,
                            "folder_uid": effective_folder_uid,
                            "target_mc": target_mc,
                        },
                    )
                    reused_slot_set = True
                try:
                    expected_plan = runtime._build_plan(
                        ctx, policy_path, allow_delete=options.allow_delete
                    )
                finally:
                    if reused_slot_set:
                        ctx.obj.pop("_reusable_commander_provider", None)
                rebuilt_bundle = ctx.obj.get("_plan_bundle")
                if rebuilt_bundle is not None:
                    _track_commander_provider(getattr(rebuilt_bundle, "provider", None))
                if reused_slot_set and rebuilt_bundle is not None:
                    rebuilt_identity = _durable_context_for_bundle(
                        rebuilt_bundle.provider,
                        rebuilt_bundle,
                        provider_name,
                        workdir=source_workdir,
                    )
                    if (
                        rebuilt_identity.account_binding_verified is not True
                        or rebuilt_identity.key() != identity.key()
                    ):
                        raise runtime.CapabilityError(
                            reason="account/tenant/MC context changed during plan rebuild"
                        )
        apply_plan_obj = _select_prebuilt_plan(runtime, ctx, options, expected_plan)
        plan_obj = (
            apply_plan_obj.to_plan() if isinstance(apply_plan_obj, PreparedPlan) else apply_plan_obj
        )
        bundle = ctx.obj["_plan_bundle"]
        _track_commander_provider(getattr(bundle, "provider", None))
        as_json = bool(getattr(options, "as_json", False))

        def _emit_apply_json(
            *,
            ok: bool,
            outcomes_list: list[Any],
            clean: bool = False,
            error: str | None = None,
        ) -> None:

            from keeper_manifest.cli._envelope import plan_summary
            from keeper_manifest.core.redact import redact

            payload: dict[str, Any] = {
                "ok": ok,
                "manifest_name": redact(plan_obj.manifest_name),
                "dry_run": bool(options.dry_run),
                "clean": clean,
                "summary": plan_summary(plan_obj),
                "outcomes": [
                    {
                        "uid_ref": redact(o.uid_ref),
                        "keeper_uid": redact(o.keeper_uid),
                        "action": o.action,
                        "accepted": getattr(o, "accepted", True),
                        "observed": getattr(o, "observed", True),
                        "verification_state": getattr(o, "verification_state", "verified"),
                        "details": redact(getattr(o, "details", {}) or {}),
                    }
                    for o in outcomes_list
                ],
            }
            if error is not None:
                payload["error"] = redact(error)
            km_output.emit_json(payload, indent=2)

        if options.dry_run:
            if _has_plan_approval_args(options):
                had_context_id = "_apply_plan_context_identity" in ctx.obj
                prev_context_id = ctx.obj.get("_apply_plan_context_identity")
                try:
                    if (
                        parent is None
                        and prev_context_id is None
                        and bundle is not None
                        and getattr(bundle, "provider", None) is not None
                    ):
                        from keeper_manifest.providers._commander.provider_helpers import (
                            _durable_context_for_bundle,
                        )

                        ctx.obj["_apply_plan_context_identity"] = _durable_context_for_bundle(
                            bundle.provider,
                            bundle,
                            provider_name,
                            workdir=source_workdir,
                        )
                    _verify_plan_file_approval(runtime, ctx, options, plan_obj)
                except runtime.CapabilityError as exc:
                    if as_json:
                        _emit_apply_json(ok=False, outcomes_list=[], clean=False, error=str(exc))
                    else:
                        runtime._echo_capability_error("provider error", exc)
                    sys.exit(runtime.EXIT_CAPABILITY)
                finally:
                    if had_context_id:
                        ctx.obj["_apply_plan_context_identity"] = prev_context_id
                    else:
                        ctx.obj.pop("_apply_plan_context_identity", None)
            if as_json:
                _emit_apply_json(
                    ok=not plan_obj.conflicts, outcomes_list=[], clean=plan_obj.is_clean
                )
            else:
                km_output.emit_terminal_raw(ctx.obj["renderer"].render_plan(plan_obj))
                _run_delivery_dry_run(runtime, ctx, bundle, plan_obj, manifest_path)
            sys.exit(runtime._exit_from_plan(plan_obj))
        if not as_json:
            km_output.emit_terminal_raw(ctx.obj["renderer"].render_plan(plan_obj))
        if plan_obj.is_clean:
            if as_json:
                _emit_apply_json(ok=True, outcomes_list=[], clean=True)
            else:
                click.echo("nothing to do.")
            sys.exit(runtime.EXIT_OK)
        if plan_obj.conflicts:
            if as_json:
                _emit_apply_json(
                    ok=False,
                    outcomes_list=[],
                    clean=False,
                    error=f"{len(plan_obj.conflicts)} conflict(s) must be resolved first.",
                )
            else:
                for conflict in plan_obj.conflicts:
                    if conflict.reason:
                        km_output.emit_err(f"conflict: {conflict.reason}")
                km_output.emit_err(f"{len(plan_obj.conflicts)} conflict(s) must be resolved first.")
            sys.exit(runtime.EXIT_CONFLICT)
        try:
            _enforce_plan_approval_and_delete_cap(runtime, ctx, options, plan_obj)
        except runtime.CapabilityError as exc:
            if as_json:
                _emit_apply_json(ok=False, outcomes_list=[], clean=False, error=str(exc))
            else:
                runtime._echo_capability_error("provider error", exc)
            sys.exit(runtime.EXIT_CAPABILITY)
        if not options.auto_approve and not options.dry_run:
            if options.confirm is not None:
                if not options.confirm("Proceed?"):
                    raise click.Abort()
            else:
                click.confirm("Proceed?", abort=True)
        provider_obj = bundle.provider
        stdout_guard = (
            contextlib.redirect_stdout(sys.stderr) if as_json else contextlib.nullcontext()
        )
        outcomes: list[Any] = []
        try:
            with stdout_guard:
                outcomes = runtime._dispatch_apply_plan(
                    bundle,
                    provider_obj,
                    apply_plan_obj,
                    provider_name=provider_name,
                    manifest_path=manifest_path,
                    dry_run=options.dry_run,
                    allow_terraform_execution=bool(
                        ctx.obj.get("_allow_terraform_execution", False)
                    ),
                    manifest_workdir=source_workdir,
                )
            assert_outcomes_postconditions(outcomes, dry_run=options.dry_run)
        except runtime.CapabilityError as exc:
            failed_outcomes = outcomes or list(getattr(exc, "outcomes", ()) or ())
            if as_json:
                _emit_apply_json(
                    ok=False, outcomes_list=failed_outcomes, clean=False, error=str(exc)
                )
            else:
                runtime._echo_capability_error("provider error", exc)
            sys.exit(runtime.EXIT_CAPABILITY)
        if as_json:
            _emit_apply_json(ok=True, outcomes_list=outcomes, clean=False)
            return
        km_output.emit_terminal_raw(ctx.obj["renderer"].render_outcomes(outcomes))
        from keeper_manifest.core.uid_continuity import (
            apply_uid_continuity,
            format_uid_continuity_human,
        )

        continuity_text = format_uid_continuity_human(apply_uid_continuity(plan_obj, outcomes))
        if continuity_text:
            km_output.emit_err_raw(continuity_text)
        sys.exit(runtime.EXIT_OK)
    finally:
        _cleanup_commander_providers()


def _reconcile_pending_gateways(
    session: Any, bundle: Any, plan: Any, identity: Any, registry: Any
) -> Any:
    """Recover only a known controller under the same consumed source/context.

    Gateway HA consumes no secret fields: the newly captured validated source
    supplies max_instances, while the old operation supplies the stable UID.
    Other pilot ambiguities require manual recovery, never a no-op shortcut.
    """
    import time

    from keeper_manifest.core.checkpoint import _gateway_recovery_intent_digest
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.core.interfaces import RecoveryObservation, VerifiedOutcome
    from keeper_manifest.providers._commander_handlers.gateway_ha import _unsupported_field

    if getattr(bundle, "gateway_ha", None) is None or not identity.account_binding_verified:
        raise CapabilityError(
            reason="unbound or unsupported prior operation requires manual reconciliation"
        )
    provider = bundle.provider
    handler = provider._gateway_ha_handler()
    handler._invalidate_caches()
    snapshot = handler.discover_gateway_ha_snapshot(
        None, observed_at_monotonic=time.monotonic(), ttl_seconds=30.0
    )
    current = provider._context_identity_for_params()
    changes = list(plan.changes if plan.changes is not None else plan.steps)
    for event in list(session.journal.unresolved):
        target = event.get("keeper_uid") or event["target_uid"]
        desired = next(
            (
                c
                for c in changes
                if c.uid_ref == event["uid_ref"] and c.resource_type == "gateway_ha_cluster"
            ),
            None,
        )
        if (
            event["namespace"] != "gateway-ha:clusters"
            or event["context_key"] != identity.key()
            or event["action"] not in {"create", "update"}
            or not target
            or desired is None
            or desired.keeper_uid != target
            or _unsupported_field(desired.after or {})
            or event.get("recovery_intent_digest") != _gateway_recovery_intent_digest(desired)
        ):
            raise CapabilityError(
                reason="prior gateway intent/target/source cannot be reconciled automatically"
            )
        row = next(
            (
                r
                for r in snapshot.items.values()
                if str(r.get("uid") or r.get("gateway_uid") or "") == target
            ),
            None,
        )
        outcome = VerifiedOutcome(
            event["uid_ref"], target, event["action"], {"dry_run": False, "reconciled": True}
        )
        evidence = RecoveryObservation(
            identity.key(),
            event["namespace"],
            snapshot,
            target,
            bool(row and snapshot.context == current),
            bool(row and row.get("max_instances") == (desired.after or {}).get("max_instances")),
            outcome,
        )
        from keeper_manifest.providers._commander.provider_helpers import (
            _durable_context_for_provider,
        )

        if _durable_context_for_provider(provider, "commander").key() != identity.key():
            raise CapabilityError(
                reason="gateway account identity changed during recovery observation"
            )
        recovered = session.journal.reconcile(
            event["operation_id"], lambda _e: evidence, current_context=current
        )
        registry.record_outcome(recovered)
        registry.save(str(session.source_path) + ".keeper-manifest-state")
        click.echo("reconciled prior gateway operation by fresh scoped UID readback.")


def _spec_session_binding(ctx: Any, provider: Any) -> Any:
    from contextlib import contextmanager

    from keeper_manifest.core.checkpoint import ApplyRunSession

    @contextmanager
    def binding() -> Any:
        parent = ctx.obj.get("_apply_run_session")
        old = getattr(provider, "_apply_run_session", None)
        try:
            if parent is not None and ctx.obj.get("provider") != "mock":
                identity = provider._durable_context_identity()
                namespace = "keeper-manifest-spec:specs"
                provider._apply_run_session = ApplyRunSession(
                    parent.journal,
                    parent.registry.for_scope(identity, namespace),
                    parent.source_path,
                    parent.source_digest,
                    identity,
                    namespace,
                    runtime_context=provider._runtime_context_identity(),
                    _identity_resolver=provider._durable_context_identity,
                    _runtime_resolver=provider._runtime_context_identity,
                )
            yield
        finally:
            provider._apply_run_session = old

    return binding()


def _apply_spec(
    runtime: Any,
    ctx: click.Context,
    source_path: Path,
    manifest: Any,
    options: Any,
    *,
    state_from: Path | None,
) -> None:
    """Compose spec record planning with the same gates as other manifest writes."""
    from keeper_manifest.cli._plan_context_helpers import _read_plan_lock_intents
    from keeper_manifest.core.lock import ApplyLockError
    from keeper_manifest.providers.keeper_manifest_spec_provider import spec_provider_for_cli

    parent = ctx.obj.get("_apply_run_session")
    try:
        state_manifest = runtime.load_declarative_manifest(state_from) if state_from else None
        provider = spec_provider_for_cli(
            provider_name=ctx.obj.get("provider", "mock"),
            manifest_name=manifest.name,
            folder_uid=ctx.obj.get("folder_uid"),
            state_manifest=state_manifest,
        )
        prebuilt = getattr(options, "prebuilt_plan", None)
        if isinstance(prebuilt, PreparedPlan) and any(
            step.bound_target_uid for step in prebuilt.steps
        ):
            raise runtime.CapabilityError(
                reason="spec Plan bridge cannot enforce prepared bound target UIDs; refusing before effects"
            )
        with _spec_session_binding(ctx, provider):
            plan = provider.plan(manifest, allow_delete=options.allow_delete)
            if isinstance(prebuilt, PreparedPlan):
                _check_prebuilt_conflicts(runtime, ctx, prebuilt)
                prebuilt.assert_ready_for_apply(
                    dry_run=options.dry_run,
                    expected_manifest_name=plan.manifest_name,
                    expected_context=provider._runtime_context_identity(),
                )
                selected: Plan | PreparedPlan = prebuilt
            else:
                selected = _select_prebuilt_plan(runtime, ctx, options, plan)
            plan = selected.to_plan() if isinstance(selected, PreparedPlan) else selected
            _read_plan_lock_intents(ctx, source_path, use_merged_document=False)
            runtime._enforce_lock_gate(
                ctx, plan, parent.source_path if parent is not None else source_path
            )
            if options.dry_run:
                if _has_plan_approval_args(options):
                    had_context_id = "_apply_plan_context_identity" in ctx.obj
                    prev_context_id = ctx.obj.get("_apply_plan_context_identity")
                    try:
                        if prev_context_id is None:
                            spec_durable_fn = getattr(provider, "_durable_context_identity", None)
                            if callable(spec_durable_fn):
                                ctx.obj["_apply_plan_context_identity"] = spec_durable_fn()
                            elif callable(getattr(provider, "_runtime_context_identity", None)):
                                ctx.obj["_apply_plan_context_identity"] = (
                                    provider._runtime_context_identity()
                                )
                        _verify_plan_file_approval(runtime, ctx, options, plan)
                    finally:
                        if had_context_id:
                            ctx.obj["_apply_plan_context_identity"] = prev_context_id
                        else:
                            ctx.obj.pop("_apply_plan_context_identity", None)
                km_output.emit_terminal_raw(ctx.obj["renderer"].render_plan(plan))
                sys.exit(runtime._exit_from_plan(plan))
            km_output.emit_terminal_raw(ctx.obj["renderer"].render_plan(plan))
            if plan.conflicts:
                sys.exit(runtime.EXIT_CONFLICT)
            if plan.is_clean:
                click.echo("nothing to do.")
                sys.exit(runtime.EXIT_OK)
            spec_durable_fn = getattr(provider, "_durable_context_identity", None)
            if callable(spec_durable_fn):
                ctx.obj["_apply_plan_context_identity"] = spec_durable_fn()
            elif callable(getattr(provider, "_runtime_context_identity", None)):
                ctx.obj["_apply_plan_context_identity"] = provider._runtime_context_identity()
            _enforce_plan_approval_and_delete_cap(runtime, ctx, options, plan)
            if not options.auto_approve:
                if options.confirm is not None:
                    if not options.confirm("Proceed?"):
                        raise click.Abort()
                else:
                    click.confirm("Proceed?", abort=True)
            outcomes = provider.apply_plan(plan)
            assert_outcomes_postconditions(outcomes, dry_run=options.dry_run)
            km_output.emit_terminal_raw(ctx.obj["renderer"].render_outcomes(outcomes))
            sys.exit(runtime.EXIT_OK)
    except (runtime.CapabilityError, ApplyLockError) as exc:
        km_output.emit_err(f"spec apply failed: {exc}")
        sys.exit(runtime.EXIT_CAPABILITY)


def apply_envelope_manifest(
    runtime: Any,
    ctx: click.Context,
    manifest_path: Path,
    *,
    envelope: Any,
    options: Any,
    state_from: Path | None,
) -> None:
    provider_name = str(ctx.obj.get("provider", "mock"))
    if getattr(options, "prebuilt_plan", None) is not None:
        raise runtime.CapabilityError(reason="supplied plans require a single manifest context")
    overrides = runtime._resolve_envelope_overrides(ctx, options)
    runtime._ensure_envelope_overrides(envelope, overrides, provider_name)
    envelope_lock_intents = dict(ctx.obj.get("_merged_lock_intents") or {})
    entries: list[Any] = []
    cleanup_dirs: list[Path] = []
    cleanup_files: list[Path] = []
    try:
        for context in runtime.ordered_contexts(envelope.contexts):
            override = overrides.get(context.name)
            ctx.obj.pop("_reusable_commander_provider", None)
            runtime._reset_envelope_provider_cache(ctx)
            with runtime.apply_context_env(override):
                context_manifest_path = runtime.materialize_context_manifest(manifest_path, context)
                cleanup_dirs.append(context_manifest_path.parent)
                is_sealed = runtime._enforce_plaintext_credentials_allowed(
                    context_manifest_path,
                    allow_plaintext_credentials=options.allow_plaintext_credentials,
                )
                if is_sealed and not options.ack_sealed and not options.dry_run:
                    runtime._emit_sealed_manifest_ack_required()
                    sys.exit(runtime.EXIT_GENERIC)
                if not options.dry_run and provider_name != "mock":
                    resolved_document = runtime._resolve_credential_refs_in_memory(
                        context_manifest_path
                    )
                    if resolved_document is not None:
                        from keeper_manifest.core.manifest_loader import (
                            register_in_memory_manifest,
                        )

                        register_in_memory_manifest(context_manifest_path, resolved_document)
                resolved_path = context_manifest_path
                if state_from is not None and context.name == "vault":
                    runtime._maybe_seed_mock_from_state_manifest(ctx, state_from, resolved_path)
                # Reset per-context lock intents so resource intents from a prior
                # context never leak into the next one, while preserving strictest
                # manifest-level lock mode (enforce > warn > off).
                ctx.obj["_merged_lock_intents"] = dict(envelope_lock_intents)
                plan_obj = runtime._build_plan(
                    ctx, resolved_path, allow_delete=options.allow_delete
                )
                if envelope_lock_intents:
                    _mode_rank = {"off": 0, "warn": 1, "enforce": 2}
                    merged_after = dict(ctx.obj.get("_merged_lock_intents") or {})
                    for lock_key, env_intent in envelope_lock_intents.items():
                        cur_intent = merged_after.get(lock_key)
                        if cur_intent is None:
                            merged_after[lock_key] = env_intent
                        else:
                            env_mode = str(getattr(env_intent, "mode", "off"))
                            cur_mode = str(getattr(cur_intent, "mode", "off"))
                            if _mode_rank.get(env_mode, 0) > _mode_rank.get(cur_mode, 0):
                                merged_after[lock_key] = env_intent
                    ctx.obj["_merged_lock_intents"] = merged_after
                bundle = ctx.obj["_plan_bundle"]
                entries.append(
                    runtime._EnvelopePlanEntry(
                        context=context,
                        manifest_path=resolved_path,
                        plan=plan_obj,
                        bundle=bundle,
                        override=override,
                    )
                )

        overall_exit = runtime.EXIT_OK
        for entry in entries:
            km_output.emit_terminal_raw(f"\nContext: {entry.context.name}")
            km_output.emit_terminal_raw(ctx.obj["renderer"].render_plan(entry.plan))
            overall_exit = max(overall_exit, runtime._exit_from_plan(entry.plan))
        if options.dry_run:
            sys.exit(overall_exit)

        if all(entry.plan.is_clean for entry in entries):
            click.echo("nothing to do.")
            sys.exit(runtime.EXIT_OK)
        for entry in entries:
            if entry.plan.conflicts:
                for conflict in entry.plan.conflicts:
                    if conflict.reason:
                        km_output.emit_err(f"conflict: {conflict.reason}")
                km_output.emit_err(
                    f"{len(entry.plan.conflicts)} conflict(s) must be resolved first."
                )
                sys.exit(runtime.EXIT_CONFLICT)

        outcomes: list[Any] = []
        completed_producers: list[Any] = []
        for entry in entries:
            with runtime.apply_context_env(entry.override):
                from keeper_manifest.providers._commander.provider_helpers import (
                    _durable_context_for_bundle,
                )

                parent = ctx.obj.get("_apply_run_session")
                identity = _durable_context_for_bundle(
                    entry.bundle.provider, entry.bundle, provider_name
                )
                from keeper_manifest.core.apply_state import (
                    _admit_completed_producers,
                    _apply_namespace,
                )
                from keeper_manifest.core.manifest import read_manifest_document

                namespace = _apply_namespace(entry.bundle)
                scoped = (
                    parent.registry.for_scope(identity, namespace) if parent is not None else None
                )
                if scoped is not None:
                    _admit_completed_producers(
                        scoped, completed_producers, read_manifest_document(entry.manifest_path)
                    )
                    ctx.obj["_apply_state_registry"] = scoped
                ctx.obj["_apply_plan_context_identity"] = identity
                ctx.obj.pop("_reusable_commander_provider", None)
                runtime._reset_envelope_provider_cache(ctx)
                fresh_plan = runtime._build_plan(
                    ctx, entry.manifest_path, allow_delete=options.allow_delete
                )
                fresh_bundle = ctx.obj["_plan_bundle"]
                if fresh_plan.conflicts:
                    click.echo("fresh context plan has conflicts; refusing mutation", err=True)
                    sys.exit(runtime.EXIT_CONFLICT)
                fresh_identity = _durable_context_for_bundle(
                    fresh_bundle.provider, fresh_bundle, provider_name
                )
                if identity.key() != fresh_identity.key():
                    raise runtime.CapabilityError(
                        reason="envelope account/context changed after admission"
                    )
                if fresh_plan.is_clean:
                    continue
                if not options.auto_approve:
                    if options.confirm is not None:
                        if not options.confirm(f"Proceed with {entry.context.name} context?"):
                            raise click.Abort()
                    else:
                        click.confirm(f"Proceed with {entry.context.name} context?", abort=True)
                chunk = runtime._dispatch_apply_plan(
                    fresh_bundle,
                    fresh_bundle.provider,
                    fresh_plan,
                    provider_name=provider_name,
                    manifest_path=entry.manifest_path,
                    manifest_workdir=manifest_path.parent,
                    dry_run=options.dry_run,
                    allow_terraform_execution=bool(
                        ctx.obj.get("_allow_terraform_execution", False)
                    ),
                )
                assert_outcomes_postconditions(chunk, dry_run=options.dry_run)
                if scoped is not None:
                    scoped.record_outcomes(chunk)
                    scoped.save(str(parent.source_path) + ".keeper-manifest-state")
                    from keeper_manifest.core.interfaces import VerifiedOutcome
                    from keeper_manifest.core.outcome_helpers import is_outcome_checkpointable

                    if (
                        identity.account_binding_verified
                        and chunk
                        and all(
                            isinstance(o, VerifiedOutcome) and is_outcome_checkpointable(o)
                            for o in chunk
                        )
                    ):
                        completed_producers.append((identity, namespace))
            for outcome in chunk:
                outcome.details.setdefault("context", entry.context.name)
            outcomes.extend(chunk)

        km_output.emit_terminal_raw(ctx.obj["renderer"].render_outcomes(outcomes))
        sys.exit(runtime.EXIT_OK)
    finally:
        for path in cleanup_files:
            try:
                with km_fs.WorkspaceRoot(path.parent, label="apply cleanup") as cleanup_root:
                    km_fs.unlink_if_exists(cleanup_root, path.name, label="apply cleanup")
            except FileNotFoundError:
                pass
        for path in cleanup_dirs:
            km_fs.rmtree_no_follow(path, ignore_errors=True)


def _run_delivery_dry_run(
    runtime: Any,
    ctx: click.Context,
    bundle: Any,
    plan_obj: Any,
    manifest_path: Path,
) -> None:
    del ctx, plan_obj, manifest_path
    if bundle.k8s_eso is not None or bundle.terraform is not None:
        sys.exit(runtime.EXIT_OK)
