"""Handler for ``gateway-ha.v1`` Commander integration."""

from __future__ import annotations

import base64
import importlib
import json
import time
import types
from collections.abc import Callable, Mapping
from typing import Any

from keeper_manifest.core.checkpoint import ApplyCheckpoint
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import (
    ApplyOutcome,
    ContextIdentity,
    ObservedSnapshot,
    VerifiedOutcome,
)
from keeper_manifest.core.outcome_helpers import (
    outcome,
    reason_conflict_outcome,
    skipped_kind_outcome,
)
from keeper_manifest.core.planner import Plan, PreparedPlan
from keeper_manifest.providers._commander_mixins._shared import (
    _build_context_identity_for_params,
    _ensure_keepercommander_version_for_apply,
)

_COMMAND = "pam gateway set-max-instances"
_LIST_COMMAND = "pam gateway list"
_COMMAND_MODULE = "keepercommander.commands.discoveryrotation"
_COMMAND_NAME = "PAMSetMaxInstancesCommand"
_LIST_COMMAND_NAME = "PAMGatewayListCommand"
_UPGRADE_NEXT_ACTION = "upgrade keepercommander to a build with gateway HA verbs"
_UNSUPPORTED_NEXT_ACTION = "monitor Keeper Gateway HA API - no release date confirmed"
_DISCOVER_NEXT_ACTION = "verify Keeper authentication and PAM gateway permissions"
_ALLOWED_FIELDS = frozenset(
    {
        "uid_ref",
        "gateway",
        "gateway_uid",
        "gateway_uid_ref",
        "max_instances",
        "name",
    }
)
_IGNORED_DEFAULTS: dict[str, Any] = {
    "strategy": "active_passive",
    "members": [],
    "health_check": {
        "interval_seconds": 30,
        "timeout_seconds": 10,
        "failure_threshold": 3,
        "recovery_threshold": 2,
    },
    "failover_delay_seconds": 0,
    "session_persistence": False,
}

GetKeeperParams = Callable[[], Any]
SessionRefresh = Callable[[Callable[[], Any]], Any]
EnsureCommanderVersion = Callable[[], None]
InvalidateGatewayCache = Callable[[], None]
ResolveContextIdentity = Callable[[Any], ContextIdentity | None]

_GATEWAY_HELPER_CACHE_OWNER: ContextIdentity | None = None


class _ScopedGatewayHelperProxy:
    def __init__(self, helper_module: Any, verified_setter: Callable[..., Any]) -> None:
        self._helper_module = helper_module
        self._verified_setter = verified_setter

    def __getattr__(self, name: str) -> Any:
        if name == "set_gateway_max_instances":
            return self._verified_setter
        return getattr(self._helper_module, name)


class GatewayHaHandler:
    """Commander discover/apply for ``gateway-ha.v1`` max-instance support."""

    def __init__(
        self,
        *,
        get_keeper_params: GetKeeperParams,
        with_keeper_session_refresh: SessionRefresh | None = None,
        ensure_keepercommander_version_for_apply: EnsureCommanderVersion = (
            _ensure_keepercommander_version_for_apply
        ),
        invalidate_gateway_cache: InvalidateGatewayCache | None = None,
        resolve_context: ResolveContextIdentity | None = None,
        ensure_vault_synced: Callable[[Any], Any] | None = None,
    ) -> None:
        self._get_keeper_params = get_keeper_params
        self._with_keeper_session_refresh = with_keeper_session_refresh
        self._ensure_keepercommander_version_for_apply = ensure_keepercommander_version_for_apply
        self._invalidate_gateway_cache = invalidate_gateway_cache
        self._resolve_context = resolve_context
        self._ensure_vault_synced = ensure_vault_synced
        self._last_observation: ObservedSnapshot[dict[str, Any]] | None = None

    @property
    def last_observation(self) -> ObservedSnapshot[dict[str, Any]] | None:
        """Return the most recent ``ObservedSnapshot`` recorded by ``discover_gateway_ha_snapshot``."""
        return self._last_observation

    def _effective_context_for_params(
        self,
        params: Any,
        explicit_context: ContextIdentity | None = None,
    ) -> ContextIdentity | None:
        if explicit_context is not None:
            return explicit_context
        if self._resolve_context is not None:
            resolved = self._resolve_context(params)
            if resolved is not None:
                return resolved
        if params is None:
            return None
        return _build_context_identity_for_params(params)

    def discover_gateway_ha_snapshot(
        self,
        manifest_source: Any,
        *,
        context: ContextIdentity | None = None,
        observed_at_monotonic: float | None = None,
        ttl_seconds: float | None = 300.0,
    ) -> ObservedSnapshot[dict[str, Any]]:
        """Discover live gateway HA state wrapped in a typed ``ObservedSnapshot``."""
        try:
            discovered = self.discover_gateway_ha(manifest_source, context=context)
        except CapabilityError as exc:
            self._last_observation = ObservedSnapshot(
                items={},
                status="failed",
                verified_empty=False,
                context=context,
                observed_at_monotonic=observed_at_monotonic,
                ttl_seconds=ttl_seconds,
                reason=exc.reason,
                degraded_sources=("commander:gateway_ha",),
                source="commander:gateway_ha",
            )
            raise
        except Exception as exc:
            self._last_observation = ObservedSnapshot(
                items={},
                status="failed",
                verified_empty=False,
                context=context,
                observed_at_monotonic=observed_at_monotonic,
                ttl_seconds=ttl_seconds,
                reason=f"{type(exc).__name__}: {exc}",
                degraded_sources=("commander:gateway_ha",),
                source="commander:gateway_ha",
            )
            raise
        bound_ctx = context
        if bound_ctx is None and self._resolve_context is not None:
            try:
                bound_ctx = self._resolve_context(self._get_keeper_params())
            except Exception:  # noqa: BLE001
                bound_ctx = None
        snap = ObservedSnapshot(
            items=discovered,
            status="complete",
            verified_empty=(len(discovered) == 0),
            context=bound_ctx,
            observed_at_monotonic=observed_at_monotonic,
            ttl_seconds=ttl_seconds,
            source="commander:gateway_ha",
        )
        self._last_observation = snap
        return snap

    def discover_gateway_ha(
        self,
        manifest_source: Any,
        *,
        context: ContextIdentity | None = None,
    ) -> dict[str, Any]:
        """Return live gateway HA configuration from PAM module."""
        global _GATEWAY_HELPER_CACHE_OWNER  # noqa: PLW0603
        _validate_manifest_source_for_live(manifest_source)
        try:
            params = self._get_keeper_params()
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="gateway-ha.v1",
                command=_LIST_COMMAND,
                reason=(
                    f"gateway-ha.v1 live discovery failed to initialize session: "
                    f"{type(exc).__name__}: {exc}"
                ),
                resource_type="gateway_ha_cluster",
                next_action=_DISCOVER_NEXT_ACTION,
                exc=exc,
            ) from exc

        # Prefer direct protobuf readback via gateway_helper.get_all_gateways(params)
        # which exposes PAMController.maxInstanceCount (set by PAMSetMaxInstancesCommand).
        get_all_gateways: Callable[[Any], Any] | None = None
        gh_module: Any = None
        try:
            from keeper_manifest.providers._commander_facade import (
                import_commander_attr,  # noqa: PLC0415
            )

            gateway_helper = import_commander_attr("keepercommander.commands.pam", "gateway_helper")

            gh_module = gateway_helper
            candidate = getattr(gateway_helper, "get_all_gateways", None)
            if callable(candidate):
                get_all_gateways = candidate
        except (ImportError, AttributeError):
            get_all_gateways = None

        if get_all_gateways is not None:
            active_ctx = self._effective_context_for_params(params, context)
            invalidate_helper_cache = getattr(gh_module, "invalidate_gateway_cache", None)
            if callable(invalidate_helper_cache) and (
                _GATEWAY_HELPER_CACHE_OWNER is None
                or active_ctx is None
                or _GATEWAY_HELPER_CACHE_OWNER != active_ctx
            ):
                invalidate_helper_cache()
                _GATEWAY_HELPER_CACHE_OWNER = None
            try:
                raw_controllers = get_all_gateways(params)
            except CapabilityError:
                _GATEWAY_HELPER_CACHE_OWNER = None
                raise
            except Exception as exc:
                _GATEWAY_HELPER_CACHE_OWNER = None
                raise CapabilityError.from_command(
                    family="gateway-ha.v1",
                    command=_LIST_COMMAND,
                    reason=(f"gateway-ha.v1 live discovery failed: {type(exc).__name__}: {exc}"),
                    resource_type="gateway_ha_cluster",
                    next_action=_DISCOVER_NEXT_ACTION,
                    exc=exc,
                ) from exc

            controllers: list[Any] | None = None
            if raw_controllers is not None and not isinstance(
                raw_controllers, (Mapping, str, bytes, bytearray, set, frozenset)
            ):
                try:
                    if hasattr(raw_controllers, "__len__"):
                        controllers = list(raw_controllers)
                except TypeError:
                    controllers = None
            if controllers is None:
                _GATEWAY_HELPER_CACHE_OWNER = None
                raise CapabilityError.from_command(
                    family="gateway-ha.v1",
                    command=_LIST_COMMAND,
                    reason=(
                        "gateway-ha.v1 live discovery returned missing or malformed controller list "
                        f"(got {type(raw_controllers).__name__})"
                    ),
                    resource_type="gateway_ha_cluster",
                    next_action=_DISCOVER_NEXT_ACTION,
                )
            _GATEWAY_HELPER_CACHE_OWNER = None

            discovered: dict[str, Any] = {}
            seen_aliases: set[str] = set()
            for idx, ctrl in enumerate(controllers):
                key, row = _normalize_protobuf_controller(ctrl, idx)
                _add_controller_row(discovered, seen_aliases, key, row, idx)
            _GATEWAY_HELPER_CACHE_OWNER = active_ctx
            return discovered

        _GATEWAY_HELPER_CACHE_OWNER = None
        try:
            discovery_mod = importlib.import_module(_COMMAND_MODULE)
            list_cmd_cls = getattr(discovery_mod, _LIST_COMMAND_NAME)
        except (ImportError, AttributeError) as exc:
            raise CapabilityError.from_command(
                family="gateway-ha.v1",
                command=_LIST_COMMAND,
                reason=f"Commander {_LIST_COMMAND_NAME} is unavailable: {exc}",
                resource_type="gateway_ha_cluster",
                next_action=_UPGRADE_NEXT_ACTION,
                exc=exc,
            ) from exc

        try:
            raw_result = list_cmd_cls().execute(params, format="json")
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="gateway-ha.v1",
                command=_LIST_COMMAND,
                reason=f"gateway-ha.v1 live discovery failed: {type(exc).__name__}: {exc}",
                resource_type="gateway_ha_cluster",
                next_action=_DISCOVER_NEXT_ACTION,
                exc=exc,
            ) from exc

        gateway_rows = _extract_gateway_list_rows(raw_result)
        fallback_discovered: dict[str, Any] = {}
        seen_aliases = set()
        for idx, gw in enumerate(gateway_rows):
            if not isinstance(gw, Mapping):
                raise CapabilityError.from_command(
                    family="gateway-ha.v1",
                    command=_LIST_COMMAND,
                    reason=(
                        f"gateway-ha.v1 live discovery row {idx} must be a mapping, "
                        f"got {type(gw).__name__}"
                    ),
                    resource_type="gateway_ha_cluster",
                    next_action=_DISCOVER_NEXT_ACTION,
                )
            key, row = _normalize_mapping_controller(gw, idx)
            _add_controller_row(fallback_discovered, seen_aliases, key, row, idx)
        return fallback_discovered

    def prepare_gateway_ha_plan(self, plan: Plan, *, dry_run: bool = False) -> PreparedPlan:
        """Validate every row and observe every target before the first write."""
        return self._prepare_gateway_ha_targets(plan, dry_run=dry_run)[0]

    def _prepare_gateway_ha_targets(
        self, plan: Plan, *, dry_run: bool = False
    ) -> tuple[PreparedPlan, dict[int, str]]:
        """Prepare intent and retain each target's observed stable identity."""
        changes = _plan_changes(plan)
        target_uids: dict[int, str] = {}
        plan_index_by_id = {id(c): idx for idx, c in enumerate(plan.changes)}
        plan_target_uids: dict[int, str] = {}
        first_actionable: Change | None = None
        for change in changes:
            if change.kind in (ChangeKind.CONFLICT, ChangeKind.SKIP):
                continue

            if change.kind is ChangeKind.NOOP:
                unsupported = _unsupported_field(change.after)
                if unsupported:
                    raise CapabilityError.from_command(
                        family="gateway-ha.v1",
                        command=_COMMAND,
                        reason=f"gateway-ha.v1 field '{unsupported}' has no Commander verb",
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action=_UNSUPPORTED_NEXT_ACTION,
                    )
                continue

            if change.kind is ChangeKind.DELETE:
                raise CapabilityError.from_command(
                    family="gateway-ha.v1",
                    command=_COMMAND,
                    reason="gateway-ha.v1 DELETE has no Commander verb",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action=_UNSUPPORTED_NEXT_ACTION,
                )

            payload = _change_payload(change)
            unsupported = _unsupported_field(payload)
            if unsupported:
                raise CapabilityError.from_command(
                    family="gateway-ha.v1",
                    command=_COMMAND,
                    reason=f"gateway-ha.v1 field '{unsupported}' has no Commander verb",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action=_UNSUPPORTED_NEXT_ACTION,
                )

            _gateway_selector(change, payload)
            _max_instances(change, payload)
            if first_actionable is None:
                first_actionable = change

        if not dry_run and first_actionable is not None:
            self._command_class(first_actionable)
            snap = self.discover_gateway_ha_snapshot(None)
            for index, change in enumerate(changes):
                if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE):
                    continue
                gateway = _gateway_selector(change, _change_payload(change))
                pre_row = _find_gateway_row(snap.items, gateway)
                if pre_row is None:
                    raise CapabilityError(
                        reason="gateway-ha.v1 target controller is missing from live discovery",
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                    )
                resolved_uid = str(
                    pre_row.get("uid") or pre_row.get("gateway_uid") or change.keeper_uid or ""
                ).strip()
                target_uids[index] = resolved_uid
                if resolved_uid and id(change) in plan_index_by_id:
                    plan_target_uids[plan_index_by_id[id(change)]] = resolved_uid
                dispatch_selector = resolved_uid or gateway.strip()
                for other_row in snap.items.values():
                    if not isinstance(other_row, Mapping) or other_row is pre_row:
                        continue
                    other_uid = str(
                        other_row.get("uid") or other_row.get("gateway_uid") or ""
                    ).strip()
                    other_name = str(other_row.get("name") or "").strip()
                    if resolved_uid and other_uid == resolved_uid:
                        continue
                    if other_uid == dispatch_selector or (
                        other_name and other_name.lower() == dispatch_selector.lower()
                    ):
                        raise CapabilityError(
                            reason="gateway-ha.v1 target controller selector is ambiguous for native dispatch",
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                        )
            return (
                PreparedPlan.from_plan(
                    plan,
                    context=snap.context,
                    observation_status=snap.status,
                    target_uids=plan_target_uids,
                ),
                target_uids,
            )
        return PreparedPlan.from_plan(
            plan, context=None, observation_status="complete"
        ), target_uids

    def apply_gateway_ha_plan(
        self,
        plan: Plan | PreparedPlan,
        *,
        dry_run: bool = False,
        checkpoint: ApplyCheckpoint | None = None,
    ) -> list[ApplyOutcome]:
        """Apply frozen intent and verify fresh readback before checkpointing."""
        supplied = plan if isinstance(plan, PreparedPlan) else None
        supplied_bound_uids: dict[int, str] = {}
        if supplied is not None:
            supplied.assert_ready_for_apply(dry_run=dry_run)
            plan = supplied.to_plan()
            supplied_ordered_actionable = iter(
                s
                for s in supplied.steps
                if s.kind in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE)
            )
            for index, change in enumerate(_plan_changes(plan)):
                if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
                    step = next(supplied_ordered_actionable)
                    bound_uid = str(step.bound_target_uid or step.keeper_uid or "").strip()
                    if bound_uid:
                        supplied_bound_uids[index] = bound_uid
        assert isinstance(plan, Plan)
        prepared_plan, target_uids = self._prepare_gateway_ha_targets(plan, dry_run=dry_run)
        # Dry-run conflict rows remain renderable diagnostics; live intent and
        # supplied prepared plans must always pass the readiness gate.
        if not (dry_run and supplied is None and prepared_plan.conflicts):
            prepared_plan.assert_ready_for_apply(dry_run=dry_run)
        if supplied is not None:
            supplied.assert_ready_for_apply(dry_run=dry_run, expected_context=prepared_plan.context)
        changes = _plan_changes(plan) if dry_run else _plan_changes(prepared_plan.to_plan())
        if not dry_run:
            for index, bound_uid in supplied_bound_uids.items():
                if bound_uid and target_uids.get(index, "") != bound_uid:
                    change_row = changes[index]
                    raise CapabilityError(
                        reason="gateway-ha.v1 prepared target controller identity changed before apply",
                        uid_ref=change_row.uid_ref,
                        resource_type=change_row.resource_type,
                    )
        prepared = [
            (_gateway_selector(c, _change_payload(c)), _max_instances(c, _change_payload(c)))
            if c.kind in (ChangeKind.CREATE, ChangeKind.UPDATE)
            else None
            for c in changes
        ]
        first_actionable = next(
            (c for c in changes if c.kind in (ChangeKind.CREATE, ChangeKind.UPDATE)), None
        )
        command_cls = (
            self._command_class(first_actionable) if not dry_run and first_actionable else None
        )

        outcomes: list[ApplyOutcome] = []
        mutated = False
        try:
            for index, (change, spec) in enumerate(zip(changes, prepared, strict=True)):
                if spec is None:
                    if change.kind is ChangeKind.CONFLICT:
                        outcomes.append(reason_conflict_outcome(change))
                    else:
                        outcomes.append(skipped_kind_outcome(change, dry_run))
                    continue

                gateway, max_instances = spec
                commander_argv = _argv(gateway, max_instances)

                if dry_run:
                    outcomes.append(
                        outcome(
                            change,
                            change.kind.value,
                            {
                                "dry_run": True,
                                "command": _COMMAND,
                                "commander_argv": commander_argv,
                            },
                            uid_ref=change.uid_ref or gateway,
                        )
                    )
                    continue

                assert command_cls is not None
                expected_uid = target_uids.get(index, "")
                dispatch_gateway = expected_uid or gateway
                call_kwargs = {"gateway": dispatch_gateway, "max_instances": max_instances}
                requested_kwargs = {"gateway": gateway, "max_instances": max_instances}
                actual_write_uids: list[str] = []

                def _run(cmd_cls: Any = command_cls, call_kwargs: Any = call_kwargs) -> Any:
                    helper_module: Any = None
                    try:
                        from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
                            import_commander_attr,
                        )

                        gateway_helper = import_commander_attr(
                            "keepercommander.commands.pam", "gateway_helper"
                        )

                        helper_module = gateway_helper
                    except (ImportError, AttributeError):
                        pass
                    cmd_instance = cmd_cls()
                    params = self._get_keeper_params()
                    if self._ensure_vault_synced is not None and not getattr(
                        params, "record_cache", None
                    ):
                        self._ensure_vault_synced(params)
                    bound_execute = getattr(cmd_instance, "execute", None)
                    raw_fn = getattr(bound_execute, "__func__", None)
                    if (
                        helper_module is None
                        or not callable(getattr(helper_module, "set_gateway_max_instances", None))
                        or not isinstance(raw_fn, types.FunctionType)
                        or raw_fn.__globals__.get("gateway_helper") is not helper_module
                    ):
                        return cmd_instance.execute(params, **call_kwargs)

                    def verified_set(p: Any, gw_uid: Any, count: Any) -> Any:
                        assert helper_module is not None
                        actual_uid = _decode_controller_uid(
                            gw_uid.strip() if isinstance(gw_uid, str) else gw_uid
                        ).strip()
                        if expected_uid and actual_uid != expected_uid:
                            raise CapabilityError(
                                reason="gateway-ha.v1 native setter resolved unexpected controller identity",
                                uid_ref=change.uid_ref,
                                resource_type=change.resource_type,
                            )
                        actual_write_uids.append(actual_uid)
                        return helper_module.set_gateway_max_instances(p, gw_uid, count)

                    scoped_globals = dict(raw_fn.__globals__)
                    scoped_globals["gateway_helper"] = _ScopedGatewayHelperProxy(
                        helper_module, verified_set
                    )
                    scoped_execute = types.FunctionType(
                        raw_fn.__code__,
                        scoped_globals,
                        name=raw_fn.__name__,
                        argdefs=raw_fn.__defaults__,
                        closure=raw_fn.__closure__,
                    )
                    if raw_fn.__kwdefaults__ is not None:
                        scoped_execute.__kwdefaults__ = dict(raw_fn.__kwdefaults__)
                    return scoped_execute(cmd_instance, params, **call_kwargs)

                from dataclasses import replace

                from keeper_manifest.providers._commander.provider_helpers import _pilot_session

                session = _pilot_session(self)
                journal_change = replace(change, keeper_uid=expected_uid or change.keeper_uid)
                if session is not None:
                    session._assert_identity()
                if session is not None and session.journal.unresolved:
                    from keeper_manifest.core.checkpoint import (
                        _consumed_intent_digest,
                        _gateway_recovery_intent_digest,
                    )
                    from keeper_manifest.core.interfaces import RecoveryObservation

                    pending = session.journal.unresolved
                    matches = [
                        e
                        for e in pending
                        if e["context_key"] == session.context.key()
                        and e["namespace"] == session.family
                        and e["uid_ref"] == journal_change.uid_ref
                        and e["intent_digest"] == _consumed_intent_digest(journal_change)
                        and e.get("recovery_intent_digest")
                        == _gateway_recovery_intent_digest(journal_change)
                        and (e.get("keeper_uid") or e["target_uid"]) == expected_uid
                    ]
                    if (
                        len(matches) != 1
                        or not session.context.account_binding_verified
                        or not expected_uid
                    ):
                        raise CapabilityError(
                            reason="gateway uncertainty has no matching trusted bound intent; manual reconciliation required"
                        )
                    self._invalidate_caches()
                    recovered_snapshot = self.discover_gateway_ha_snapshot(
                        None, observed_at_monotonic=time.monotonic(), ttl_seconds=30.0
                    )
                    recovered_row = _find_gateway_row_by_uid(recovered_snapshot.items, expected_uid)
                    recovered = VerifiedOutcome(
                        journal_change.uid_ref or "",
                        expected_uid,
                        journal_change.kind.value,
                        {"dry_run": False, "reconciled": True},
                    )
                    evidence = RecoveryObservation(
                        session.context.key(),
                        session.family,
                        recovered_snapshot,
                        expected_uid,
                        bool(recovered_row and recovered_snapshot.context == prepared_plan.context),
                        bool(recovered_row and recovered_row.get("max_instances") == max_instances),
                        recovered,
                    )
                    session._assert_identity()
                    result = session.journal.reconcile(
                        matches[0]["operation_id"],
                        lambda _event: evidence,
                        current_context=prepared_plan.context,
                    )
                    session._record_verified_mapping(result)
                    session._ordinal += 1
                    outcomes.append(result)
                    continue
                operation = (
                    session.begin(journal_change, runtime_context=prepared_plan.context)
                    if session is not None
                    else None
                )
                try:
                    if self._with_keeper_session_refresh is not None:
                        self._with_keeper_session_refresh(_run)
                    else:
                        _run()
                    mutated = True
                    if session is not None:
                        session.journal.record_returned(
                            operation,
                            keeper_uid=expected_uid
                            or (actual_write_uids[-1] if actual_write_uids else None),
                        )
                    self._invalidate_caches()
                    post_snap = self.discover_gateway_ha_snapshot(
                        None, observed_at_monotonic=time.monotonic(), ttl_seconds=30.0
                    )
                    if post_snap.status != "complete":
                        raise CapabilityError(
                            reason="gateway-ha.v1 post-write observation is incomplete"
                        )
                    if (
                        prepared_plan.context is not None
                        and post_snap.context != prepared_plan.context
                    ):
                        raise CapabilityError(
                            reason="gateway-ha.v1 post-write execution context changed"
                        )
                    effective_uid = expected_uid or (
                        actual_write_uids[-1] if actual_write_uids else ""
                    )
                    if effective_uid:
                        observed_row = _find_gateway_row_by_uid(post_snap.items, effective_uid)
                        selected_row = (
                            _find_gateway_row(post_snap.items, gateway)
                            if gateway != effective_uid
                            else None
                        )
                        if (
                            observed_row is None
                            or (actual_write_uids and actual_write_uids[-1] != effective_uid)
                            or (
                                selected_row is not None
                                and selected_row is not observed_row
                                and str(
                                    selected_row.get("uid") or selected_row.get("gateway_uid") or ""
                                ).strip()
                                != effective_uid
                            )
                        ):
                            raise CapabilityError(
                                reason="gateway-ha.v1 post-write controller identity did not match preflight target",
                                uid_ref=change.uid_ref,
                                resource_type=change.resource_type,
                            )
                    else:
                        observed_row = _find_gateway_row(post_snap.items, gateway)
                    observed_max = (
                        observed_row.get("max_instances") if observed_row is not None else None
                    )
                    if observed_row is None or observed_max != max_instances:
                        raise CapabilityError(
                            reason=(
                                "gateway-ha.v1 max_instances readback did not match requested value "
                                f"(expected={max_instances}, observed={observed_max})"
                            ),
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                            context={
                                "expected_max_instances": max_instances,
                                "observed_max_instances": observed_max,
                            },
                        )
                except KeyboardInterrupt:
                    if session is not None:
                        session.journal.record_uncertain(
                            operation, reason="interrupted gateway call"
                        )
                    raise
                except CapabilityError as exc:
                    if session is not None:
                        session.journal.record_uncertain(
                            operation, reason="gateway observation refused"
                        )
                    if not outcomes:
                        raise
                    merged_ctx = dict(exc.context or {})
                    merged_ctx["completed_uid_refs"] = [o.uid_ref for o in outcomes]
                    merged_ctx["completed_outcomes"] = [
                        {"uid_ref": o.uid_ref, "action": o.action} for o in outcomes
                    ]
                    raise CapabilityError(
                        reason=exc.reason,
                        uid_ref=exc.uid_ref if exc.uid_ref is not None else change.uid_ref,
                        resource_type=(
                            exc.resource_type
                            if exc.resource_type is not None
                            else change.resource_type
                        ),
                        live_identifier=exc.live_identifier,
                        next_action=exc.next_action,
                        context=merged_ctx,
                    ) from exc
                except Exception as exc:
                    if session is not None:
                        session.journal.record_uncertain(
                            operation, reason="gateway remote call uncertain"
                        )
                    err_context: dict[str, Any] = {"kwargs": requested_kwargs}
                    if outcomes:
                        err_context["completed_uid_refs"] = [o.uid_ref for o in outcomes]
                        err_context["completed_outcomes"] = [
                            {"uid_ref": o.uid_ref, "action": o.action} for o in outcomes
                        ]
                    raise CapabilityError.from_command(
                        family="gateway-ha.v1",
                        command=_COMMAND,
                        reason=(
                            f"gateway-ha.v1 max_instances apply failed: {type(exc).__name__}: {exc}"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action="inspect Commander output and retry",
                        context=err_context,
                        exc=exc,
                    ) from exc

                ver = VerifiedOutcome(
                    uid_ref=change.uid_ref or gateway,
                    keeper_uid=str(observed_row.get("uid") or change.keeper_uid or ""),
                    action=change.kind.value,
                    details={"dry_run": False, "command": _COMMAND, "kwargs": requested_kwargs},
                    accepted=True,
                    observed=True,
                    verification_state="verified",
                )
                if session is not None:
                    from keeper_manifest.core.interfaces import RecoveryObservation

                    evidence = RecoveryObservation(
                        session.context.key(),
                        session.family,
                        post_snap,
                        ver.keeper_uid,
                        bool(
                            expected_uid
                            and ver.keeper_uid == expected_uid
                            and post_snap.context == prepared_plan.context
                        ),
                        observed_row.get("max_instances") == max_instances,
                        ver,
                    )
                    session.complete(operation, ver, evidence)
                if checkpoint is not None:
                    checkpoint.record_outcome(ver)
                outcomes.append(ver)
        finally:
            if mutated:
                self._invalidate_caches()

        return outcomes

    def _invalidate_caches(self) -> None:
        global _GATEWAY_HELPER_CACHE_OWNER  # noqa: PLW0603
        _GATEWAY_HELPER_CACHE_OWNER = None
        try:
            from keeper_manifest.providers._commander_facade import (
                import_commander_attr,  # noqa: PLC0415
            )

            gateway_helper = import_commander_attr("keepercommander.commands.pam", "gateway_helper")

            inv = getattr(gateway_helper, "invalidate_gateway_cache", None)
            if callable(inv):
                inv()
        except (ImportError, AttributeError, TypeError):
            pass

        if self._invalidate_gateway_cache is not None:
            self._invalidate_gateway_cache()

    def _command_class(self, change: Change) -> type[Any]:
        self._ensure_keepercommander_version_for_apply()
        try:
            module = importlib.import_module(_COMMAND_MODULE)
            command_cls = getattr(module, _COMMAND_NAME)
        except (ImportError, AttributeError) as exc:
            raise CapabilityError.from_command(
                family="gateway-ha.v1",
                command=_COMMAND,
                reason=f"Commander {_COMMAND_NAME} is unavailable: {exc}",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=_UPGRADE_NEXT_ACTION,
                exc=exc,
            ) from exc
        return command_cls


def _find_gateway_row(items: Mapping[str, Any], gateway: str) -> Mapping[str, Any] | None:
    selector = gateway.strip()
    for key, row in items.items():
        if isinstance(row, Mapping) and selector in {
            str(key).strip(),
            str(row.get("uid") or "").strip(),
            str(row.get("gateway_uid") or "").strip(),
            str(row.get("name") or "").strip(),
        }:
            return row
    return None


def _find_gateway_row_by_uid(
    items: Mapping[str, Any], expected_uid: str
) -> Mapping[str, Any] | None:
    for key, row in items.items():
        if (
            isinstance(row, Mapping)
            and str(row.get("uid") or row.get("gateway_uid") or key).strip() == expected_uid
        ):
            return row
    return None


def _validate_manifest_source_for_live(manifest_source: Any) -> None:
    if manifest_source is None:
        return
    if isinstance(manifest_source, Mapping):
        clusters = manifest_source.get("clusters") or ()
        manifest_name = str(manifest_source.get("name") or "gateway-ha")
    else:
        clusters = getattr(manifest_source, "clusters", None) or ()
        manifest_name = str(getattr(manifest_source, "name", None) or "gateway-ha")

    for idx, cluster in enumerate(clusters):
        if hasattr(cluster, "model_dump"):
            payload = cluster.model_dump(mode="python", exclude_none=True, exclude_defaults=True)
            max_val = getattr(cluster, "max_instances", None)
            uid_ref_val = getattr(cluster, "uid_ref", None)
        elif isinstance(cluster, Mapping):
            payload = dict(cluster)
            max_val = cluster.get("max_instances")
            uid_ref_val = cluster.get("uid_ref")
        else:
            continue

        uid_ref = str(uid_ref_val) if uid_ref_val is not None else f"{manifest_name}.clusters.{idx}"
        unsupported = _unsupported_field(payload)
        if unsupported:
            raise CapabilityError.from_command(
                family="gateway-ha.v1",
                command=_COMMAND,
                reason=f"gateway-ha.v1 field '{unsupported}' has no Commander verb",
                uid_ref=uid_ref,
                resource_type="gateway_ha_cluster",
                next_action=_UNSUPPORTED_NEXT_ACTION,
            )
        if max_val is None:
            raise CapabilityError.from_command(
                family="gateway-ha.v1",
                command=_COMMAND,
                reason="gateway-ha.v1 Commander apply supports only max_instances",
                uid_ref=uid_ref,
                resource_type="gateway_ha_cluster",
                next_action=_UNSUPPORTED_NEXT_ACTION,
            )


def _decode_controller_uid(raw_uid: Any) -> str:
    if isinstance(raw_uid, (bytes, bytearray)) and raw_uid:
        return base64.urlsafe_b64encode(bytes(raw_uid)).decode("ascii").rstrip("=")
    return str(raw_uid or "")


def _parse_observed_max_instances(
    raw_value: Any,
    *,
    zero_means_default_one: bool = False,
) -> int | None:
    if raw_value is None:
        return None
    if isinstance(raw_value, bool):
        raise CapabilityError.from_command(
            family="gateway-ha.v1",
            command=_LIST_COMMAND,
            reason="gateway-ha.v1 live discovery reported invalid boolean max_instances",
            resource_type="gateway_ha_cluster",
            next_action=_DISCOVER_NEXT_ACTION,
        )
    try:
        parsed = int(raw_value)
    except (TypeError, ValueError) as exc:
        raise CapabilityError.from_command(
            family="gateway-ha.v1",
            command=_LIST_COMMAND,
            reason=(
                f"gateway-ha.v1 live discovery reported non-integer max_instances: {raw_value!r}"
            ),
            resource_type="gateway_ha_cluster",
            next_action=_DISCOVER_NEXT_ACTION,
            exc=exc,
        ) from exc
    if parsed == 0 and zero_means_default_one:
        # Proto3 unset scalar default for PAMController.maxInstanceCount means single-instance (1).
        return 1
    if parsed < 1:
        raise CapabilityError.from_command(
            family="gateway-ha.v1",
            command=_LIST_COMMAND,
            reason=f"gateway-ha.v1 live discovery reported max_instances < 1: {parsed}",
            resource_type="gateway_ha_cluster",
            next_action=_DISCOVER_NEXT_ACTION,
        )
    return parsed


def _controller_identity(raw_uid: Any, raw_name: Any, idx: int) -> tuple[str, str]:
    if (
        not isinstance(raw_uid, (bytes, bytearray, str))
        or not isinstance(raw_name, str)
        or not ((raw_uid.strip() if isinstance(raw_uid, str) else raw_uid) or raw_name.strip())
    ):
        raise CapabilityError.from_command(
            family="gateway-ha.v1",
            command=_LIST_COMMAND,
            reason=f"gateway-ha.v1 live discovery returned malformed controller identity at row {idx}",
            resource_type="gateway_ha_cluster",
            next_action=_DISCOVER_NEXT_ACTION,
        )
    uid = _decode_controller_uid(raw_uid.strip() if isinstance(raw_uid, str) else raw_uid)
    return uid, raw_name.strip()


def _add_controller_row(
    discovered: dict[str, Any],
    seen_aliases: set[str],
    key: str,
    row: dict[str, Any],
    idx: int,
) -> None:
    # The public lookup matches keys, UIDs and names after stripping text. Any
    # shared alias between different rows makes that lookup ambiguous.
    aliases = {key.strip(), row["uid"].strip(), row["name"].strip()} - {""}
    if aliases & seen_aliases:
        raise CapabilityError.from_command(
            family="gateway-ha.v1",
            command=_LIST_COMMAND,
            reason=f"gateway-ha.v1 live discovery returned ambiguous controller identity at row {idx}",
            resource_type="gateway_ha_cluster",
            next_action=_DISCOVER_NEXT_ACTION,
        )
    seen_aliases.update(aliases)
    discovered[key] = row


def _normalize_protobuf_controller(ctrl: Any, idx: int) -> tuple[str, dict[str, Any]]:
    uid, name = _controller_identity(
        getattr(ctrl, "controllerUid", b""), getattr(ctrl, "controllerName", ""), idx
    )
    max_inst = _parse_observed_max_instances(
        getattr(ctrl, "maxInstanceCount", None),
        zero_means_default_one=True,
    )
    key = uid or name
    row: dict[str, Any] = {
        "uid": uid,
        "gateway_uid": uid,
        "name": name,
    }
    if max_inst is not None:
        row["max_instances"] = max_inst
    return key, row


def _normalize_mapping_controller(gw: Mapping[str, Any], idx: int) -> tuple[str, dict[str, Any]]:
    raw_uid = next(
        (gw[k] for k in ("uid", "gateway_uid", "controllerUid") if gw.get(k) not in (None, "")),
        "",
    )
    raw_name = next(
        (gw[k] for k in ("name", "gateway_name", "controllerName") if gw.get(k) not in (None, "")),
        "",
    )
    uid, name = _controller_identity(raw_uid, raw_name, idx)
    max_raw = (
        gw.get("max_instances")
        if gw.get("max_instances") is not None
        else gw.get("maxInstanceCount")
    )
    max_inst = _parse_observed_max_instances(max_raw, zero_means_default_one=False)
    key = uid or name
    row: dict[str, Any] = {
        "uid": uid,
        "gateway_uid": uid,
        "name": name,
    }
    if max_inst is not None:
        row["max_instances"] = max_inst
    return key, row


def _extract_gateway_list_rows(raw_result: Any) -> list[Any]:
    if raw_result is None:
        raise CapabilityError.from_command(
            family="gateway-ha.v1",
            command=_LIST_COMMAND,
            reason=(
                "gateway-ha.v1 live discovery returned no payload "
                "(router unavailable or command failed)"
            ),
            resource_type="gateway_ha_cluster",
            next_action=_DISCOVER_NEXT_ACTION,
        )
    parsed: Any = raw_result
    if isinstance(raw_result, str):
        stripped = raw_result.strip()
        if not stripped:
            raise CapabilityError.from_command(
                family="gateway-ha.v1",
                command=_LIST_COMMAND,
                reason="gateway-ha.v1 live discovery returned blank output",
                resource_type="gateway_ha_cluster",
                next_action=_DISCOVER_NEXT_ACTION,
            )
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise CapabilityError.from_command(
                family="gateway-ha.v1",
                command=_LIST_COMMAND,
                reason=f"gateway-ha.v1 live discovery returned invalid JSON: {exc}",
                resource_type="gateway_ha_cluster",
                next_action=_DISCOVER_NEXT_ACTION,
                exc=exc,
            ) from exc
    if isinstance(parsed, list):
        return parsed
    if isinstance(parsed, Mapping):
        for key in ("gateways", "controllers"):
            if key in parsed and isinstance(parsed[key], list):
                return parsed[key]
        raise CapabilityError.from_command(
            family="gateway-ha.v1",
            command=_LIST_COMMAND,
            reason=(
                "gateway-ha.v1 live discovery mapping is missing a list "
                "'gateways' or 'controllers' key"
            ),
            resource_type="gateway_ha_cluster",
            next_action=_DISCOVER_NEXT_ACTION,
        )
    raise CapabilityError.from_command(
        family="gateway-ha.v1",
        command=_LIST_COMMAND,
        reason=(
            f"gateway-ha.v1 live discovery returned unexpected payload type {type(parsed).__name__}"
        ),
        resource_type="gateway_ha_cluster",
        next_action=_DISCOVER_NEXT_ACTION,
    )


def _plan_changes(plan: Plan) -> list[Change]:
    # Keep diagnostic slots in source order while mutations follow dependencies.
    actionable = (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE)
    ordered = iter(change for change in plan.ordered() if change.kind in actionable)
    return [next(ordered) if change.kind in actionable else change for change in plan.changes]


def _change_payload(change: Change) -> dict[str, Any]:
    return change.before if change.kind is ChangeKind.DELETE else change.after


def _unsupported_field(payload: Mapping[str, Any]) -> str | None:
    for field, value in payload.items():
        if field in _ALLOWED_FIELDS:
            continue
        if field in _IGNORED_DEFAULTS and value == _IGNORED_DEFAULTS[field]:
            continue
        if value in (None, "", [], {}):
            continue
        return field
    return None


def _gateway_selector(change: Change, payload: Mapping[str, Any]) -> str:
    value = (
        payload.get("gateway")
        or payload.get("gateway_uid")
        or payload.get("gateway_uid_ref")
        or change.keeper_uid
        or payload.get("name")
        or change.title
        or change.uid_ref
    )
    if not value:
        raise CapabilityError.from_command(
            family="gateway-ha.v1",
            command=_COMMAND,
            reason="gateway-ha.v1 max_instances apply requires a gateway name or UID",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="set gateway/name on the gateway-ha.v1 row",
        )
    return str(value)


def _max_instances(change: Change, payload: Mapping[str, Any]) -> int:
    raw = payload.get("max_instances")
    if raw is None:
        raise CapabilityError.from_command(
            family="gateway-ha.v1",
            command=_COMMAND,
            reason="gateway-ha.v1 Commander apply supports only max_instances",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=_UNSUPPORTED_NEXT_ACTION,
        )
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise CapabilityError.from_command(
            family="gateway-ha.v1",
            command=_COMMAND,
            reason="gateway-ha.v1 max_instances must be an integer >= 1",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="set max_instances to an integer >= 1",
            exc=exc,
        ) from exc
    if value < 1:
        raise CapabilityError.from_command(
            family="gateway-ha.v1",
            command=_COMMAND,
            reason="gateway-ha.v1 max_instances must be an integer >= 1",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="set max_instances to an integer >= 1",
        )
    return value


def _argv(gateway: str, max_instances: int) -> list[str]:
    return [
        "pam",
        "gateway",
        "set-max-instances",
        "--gateway",
        gateway,
        "--max-instances",
        str(max_instances),
    ]


__all__ = [
    "_COMMAND",
    "_UNSUPPORTED_NEXT_ACTION",
    "_UPGRADE_NEXT_ACTION",
    "GatewayHaHandler",
    "_argv",
    "_change_payload",
    "_gateway_selector",
    "_max_instances",
    "_plan_changes",
    "_unsupported_field",
    "importlib",
]
