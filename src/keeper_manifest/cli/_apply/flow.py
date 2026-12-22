"""Apply command flow extracted from ``cli.main``."""

from __future__ import annotations

import contextlib
import shutil
import sys
from pathlib import Path
from typing import Any

import click

from keeper_manifest.core.interfaces import ContextIdentity
from keeper_manifest.core.outcome_helpers import assert_outcomes_postconditions
from keeper_manifest.core.planner import Plan, PreparedPlan


def _check_prebuilt_conflicts(runtime: Any, ctx: click.Context, prebuilt: Any) -> None:
    if isinstance(prebuilt, (Plan, PreparedPlan)) and prebuilt.conflicts:
        for conflict in prebuilt.conflicts:
            click.echo(f"conflict: {getattr(conflict, 'reason', None) or conflict}", err=True)
        click.echo(f"{len(prebuilt.conflicts)} conflict(s) must be resolved first.", err=True)
        sys.exit(runtime.EXIT_CONFLICT)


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
            )
            result = prebuilt
        else:
            if (
                not isinstance(prebuilt, Plan)
                or prebuilt.manifest_name != expected_plan.manifest_name
            ):
                raise runtime.CapabilityError(
                    reason="supplied plan manifest identity does not match"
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
    import tempfile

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
    canonical = paths[0].resolve()
    saved = dict(ctx.obj)
    try:
        with (
            FileLock(str(canonical)),
            manifest_input_operation(),
            tempfile.TemporaryDirectory(prefix=".km-apply-") as directory,
        ):
            raw, document, locks, inputs, digest = _capture_apply_source(runtime, paths)
            if getattr(options, "reconcile_journal", False):
                reconciled = RunJournal.reconcile_file(canonical, clear_stale=True)
                if reconciled.get("reconciled"):
                    click.echo(
                        f"reconciled {reconciled['reconciled']} unresolved journal operation(s).",
                        err=True,
                    )
            journal = RunJournal.open(canonical, digest, source_inputs=inputs)
            if journal.unresolved and not (
                document.get("schema") == "gateway-ha.v1" and ctx.obj.get("provider") == "commander"
            ):
                raise runtime.CapabilityError(
                    reason="unresolved prior mutation requires fresh scoped/manual reconciliation before apply"
                )
            if not journal.unresolved:
                journal._start_run()
            registry = ApplyStateRegistry.load(str(canonical) + ".keeper-manifest-state")
            context = DurableContextIdentity(provider=str(ctx.obj.get("provider", "mock")))
            family = _apply_namespace(str(document.get("schema") or "pam-environment.v1"))
            session = ApplyRunSession(journal, registry, canonical, digest, context, family)
            captured = Path(directory) / canonical.name
            captured.write_text(
                json.dumps(raw)
                if captured.suffix.lower() == ".json"
                else yaml.safe_dump(raw, sort_keys=False),
                encoding="utf-8",
            )
            captured.chmod(0o600)
            ctx.obj.update(
                {
                    "_apply_run_session": session,
                    "_apply_state_registry": registry.for_scope(context, family),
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
            click.echo(
                json.dumps(
                    {
                        "ok": False,
                        "error_kind": "schema_error",
                        "error": str(exc),
                        "exit_code": runtime.EXIT_SCHEMA,
                    },
                    indent=2,
                )
            )
        else:
            click.echo(f"validation failed: {exc}", err=True)
        sys.exit(runtime.EXIT_SCHEMA)
    except (ApplyLockError, ValueError, OSError, runtime.CapabilityError) as exc:
        if getattr(options, "as_json", False):
            click.echo(
                json.dumps(
                    {
                        "ok": False,
                        "error_kind": "apply_error",
                        "error": str(exc),
                        "exit_code": runtime.EXIT_CAPABILITY,
                    },
                    indent=2,
                )
            )
        else:
            click.echo(f"apply failed: {exc}", err=True)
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
    parent = ctx.obj.get("_apply_run_session")
    if parent is not None:
        from keeper_manifest.providers._commander.provider_helpers import (
            _durable_context_for_bundle,
        )

        admitted_bundle = ctx.obj["_plan_bundle"]
        identity = _durable_context_for_bundle(
            admitted_bundle.provider,
            admitted_bundle,
            str(ctx.obj.get("provider", "mock")),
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
            expected_plan = runtime._build_plan(ctx, policy_path, allow_delete=options.allow_delete)
    apply_plan_obj = _select_prebuilt_plan(runtime, ctx, options, expected_plan)
    plan_obj = (
        apply_plan_obj.to_plan() if isinstance(apply_plan_obj, PreparedPlan) else apply_plan_obj
    )
    bundle = ctx.obj["_plan_bundle"]
    as_json = bool(getattr(options, "as_json", False))

    def _emit_apply_json(
        *,
        ok: bool,
        outcomes_list: list[Any],
        clean: bool = False,
        error: str | None = None,
    ) -> None:
        import json as _json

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
        click.echo(_json.dumps(payload, indent=2))

    if options.dry_run:
        if as_json:
            _emit_apply_json(ok=not plan_obj.conflicts, outcomes_list=[], clean=plan_obj.is_clean)
        else:
            click.echo(ctx.obj["renderer"].render_plan(plan_obj))
            _run_delivery_dry_run(runtime, ctx, bundle, plan_obj, manifest_path)
        sys.exit(runtime._exit_from_plan(plan_obj))
    if not as_json:
        click.echo(ctx.obj["renderer"].render_plan(plan_obj))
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
                    click.echo(f"conflict: {conflict.reason}", err=True)
            click.echo(f"{len(plan_obj.conflicts)} conflict(s) must be resolved first.", err=True)
        sys.exit(runtime.EXIT_CONFLICT)
    if not options.auto_approve and not options.dry_run:
        if options.confirm is not None:
            if not options.confirm("Proceed?"):
                raise click.Abort()
        else:
            click.confirm("Proceed?", abort=True)
    provider_obj = bundle.provider
    stdout_guard = contextlib.redirect_stdout(sys.stderr) if as_json else contextlib.nullcontext()
    outcomes: list[Any] = []
    try:
        with stdout_guard:
            outcomes = runtime._dispatch_apply_plan(
                bundle,
                provider_obj,
                apply_plan_obj,
                provider_name=str(ctx.obj.get("provider", "mock")),
                manifest_path=manifest_path,
                dry_run=options.dry_run,
                manifest_workdir=source_workdir,
            )
        assert_outcomes_postconditions(outcomes, dry_run=options.dry_run)
    except runtime.CapabilityError as exc:
        failed_outcomes = outcomes or list(getattr(exc, "outcomes", ()) or ())
        if as_json:
            _emit_apply_json(ok=False, outcomes_list=failed_outcomes, clean=False, error=str(exc))
        else:
            runtime._echo_capability_error("provider error", exc)
        sys.exit(runtime.EXIT_CAPABILITY)
    if as_json:
        _emit_apply_json(ok=True, outcomes_list=outcomes, clean=False)
        return
    click.echo(ctx.obj["renderer"].render_outcomes(outcomes))
    from keeper_manifest.core.uid_continuity import (
        apply_uid_continuity,
        format_uid_continuity_human,
    )

    continuity_text = format_uid_continuity_human(apply_uid_continuity(plan_obj, outcomes))
    if continuity_text:
        click.echo(continuity_text, err=True)
    sys.exit(runtime.EXIT_OK)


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
            click.echo(ctx.obj["renderer"].render_plan(plan))
            if options.dry_run:
                sys.exit(runtime._exit_from_plan(plan))
            if plan.conflicts:
                sys.exit(runtime.EXIT_CONFLICT)
            if plan.is_clean:
                click.echo("nothing to do.")
                sys.exit(runtime.EXIT_OK)
            if not options.auto_approve:
                if options.confirm is not None:
                    if not options.confirm("Proceed?"):
                        raise click.Abort()
                else:
                    click.confirm("Proceed?", abort=True)
            outcomes = provider.apply_plan(plan)
            assert_outcomes_postconditions(outcomes, dry_run=options.dry_run)
            click.echo(ctx.obj["renderer"].render_outcomes(outcomes))
            sys.exit(runtime.EXIT_OK)
    except (runtime.CapabilityError, ApplyLockError) as exc:
        click.echo(f"spec apply failed: {exc}", err=True)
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
            click.echo(f"\nContext: {entry.context.name}")
            click.echo(ctx.obj["renderer"].render_plan(entry.plan))
            overall_exit = max(overall_exit, runtime._exit_from_plan(entry.plan))
            if options.dry_run:
                if entry.bundle.k8s_eso is not None and provider_name != "mock":
                    runtime.K8sEsoProvider().apply_plan(entry.plan, dry_run=True)
                if entry.bundle.terraform is not None and provider_name != "mock":
                    runtime.TerraformProvider(workdir=manifest_path.parent).apply_plan(
                        entry.plan, dry_run=True
                    )
        if options.dry_run:
            sys.exit(overall_exit)

        if all(entry.plan.is_clean for entry in entries):
            click.echo("nothing to do.")
            sys.exit(runtime.EXIT_OK)
        for entry in entries:
            if entry.plan.conflicts:
                for conflict in entry.plan.conflicts:
                    if conflict.reason:
                        click.echo(f"conflict: {conflict.reason}", err=True)
                click.echo(
                    f"{len(entry.plan.conflicts)} conflict(s) must be resolved first.",
                    err=True,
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

        click.echo(ctx.obj["renderer"].render_outcomes(outcomes))
        sys.exit(runtime.EXIT_OK)
    finally:
        for path in cleanup_files:
            try:
                path.unlink()
            except FileNotFoundError:
                pass
        for path in cleanup_dirs:
            shutil.rmtree(path, ignore_errors=True)


def _run_delivery_dry_run(
    runtime: Any,
    ctx: click.Context,
    bundle: Any,
    plan_obj: Any,
    manifest_path: Path,
) -> None:
    if bundle.k8s_eso is not None:
        if ctx.obj.get("provider") != "mock":
            try:
                runtime.K8sEsoProvider().apply_plan(plan_obj, dry_run=True)
            except runtime.CapabilityError as exc:
                runtime._echo_capability_error("provider error", exc)
                sys.exit(runtime.EXIT_CAPABILITY)
        sys.exit(runtime.EXIT_OK)
    if bundle.terraform is not None:
        if ctx.obj.get("provider") != "mock":
            try:
                runtime.TerraformProvider(workdir=manifest_path.parent).apply_plan(
                    plan_obj, dry_run=True
                )
            except runtime.CapabilityError as exc:
                runtime._echo_capability_error("provider error", exc)
                sys.exit(runtime.EXIT_CAPABILITY)
        sys.exit(runtime.EXIT_OK)
