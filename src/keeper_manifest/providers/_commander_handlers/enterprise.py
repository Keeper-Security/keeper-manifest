"""Handler for the enterprise Commander resource families.

Holds the Commander-touching enterprise logic previously carried by
``keeper_manifest.providers._commander_mixins.enterprise._EnterpriseMixin``
(``keeper-enterprise.v1`` / ``keeper-scim.v1`` apply, governance ownership
transfer, role-enforcement writes, SCIM endpoint discovery, and device
approval). All provider state and cross-method dispatch is constructor-
injected as callables so class- or instance-level monkeypatches on
``CommanderCliProvider`` keep working exactly as before the extraction.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import (
    outcome,
    reason_conflict_outcome,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_facade import (
    enterprise_node_command_class,
    enterprise_role_command_class,
    enterprise_team_command_class,
    enterprise_user_command_class,
    keeper_api_module,
    scim_push_command_class,
)
from keeper_manifest.providers._commander_facade import (
    scim_list_command_class as scim_list_command_class,
)
from keeper_manifest.providers._commander_facade import (
    share_record_command_class as share_record_command_class,
)
from keeper_manifest.providers._commander_handlers._enterprise_apply import (
    _EnterpriseApplyMixin,
)
from keeper_manifest.providers._commander_handlers._enterprise_discover import (
    _EnterpriseDiscoverMixin,
)
from keeper_manifest.providers._commander_handlers._enterprise_helpers import (
    _ENTERPRISE_NODE_REF_PREFIX,
    _ENTERPRISE_ROLE_REF_PREFIX,
    _ENTERPRISE_TEAM_REF_PREFIX,
    _ENTERPRISE_USER_REF_PREFIX,
    _apply_enterprise_user_account_state_kwargs,
    _build_enforcement_flags,
    _build_enterprise_role_command_kwargs,
    _build_scim_role_command_kwargs,
    _build_scim_user_invite_kwargs,
    _enterprise_user_alias_diff,
    _enterprise_user_membership_kwargs,
    _enterprise_user_update_plan,
    _EnterpriseApplyCtx,
    _raise_if_scim_role_legacy_enforcement_flags,
    _raise_if_scim_user_role_team_refs,
    _resolve_enterprise_alias_payload,
    _resolve_external_node_uid_refs,
    _resolve_external_role_uid_refs,
    _resolve_node_ref_to_display_name,
    _resolve_role_label,
    _resolve_user_email,
    _row_field,
    _strip_node_ref,
    _strip_role_ref,
    _strip_team_ref,
    _strip_user_ref,
    _team_create_execute_kwargs,
    _team_update_execute_kwargs,
)
from keeper_manifest.providers._commander_handlers._enterprise_mutations import (
    EnterpriseMutationMixin,
)

if TYPE_CHECKING:
    pass


def _strict_scim_positive_int(value: Any) -> int | None:
    if type(value) is int:
        return value if value > 0 else None
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.isascii() and stripped.isdecimal():
            parsed = int(stripped)
            return parsed if parsed > 0 else None
    return None


def _ensure_enterprise_snapshot_for_role_enforcement(
    params: Any,
    *,
    uid_ref: str = "",
    resource_type: str = "enterprise_role",
) -> None:
    """Hydrate ``params.enterprise`` before Commander role-enforcement writes."""
    from keeper_manifest.providers._commander.enterprise import (
        _ensure_enterprise_snapshot_for_role_enforcement_impl,
    )

    _ensure_enterprise_snapshot_for_role_enforcement_impl(
        params,
        api_getter=keeper_api_module,
        uid_ref=uid_ref,
        resource_type=resource_type,
    )


GetKeeperParams = Callable[[], Any]
SessionRefresh = Callable[[Callable[[], Any]], Any]
WithMcContext = Callable[[Any, Callable[[Any], Any]], Any]
ApplyEnterprisePlanInner = Callable[..., list[ApplyOutcome]]
ApplyRoleEnforcements = Callable[[str, list[str]], None]
EnsureCommanderVersion = Callable[[], None]


class EnterpriseHandler(EnterpriseMutationMixin, _EnterpriseApplyMixin, _EnterpriseDiscoverMixin):
    """Commander apply/discover for the enterprise resource families.

    Cross-method dispatch (e.g. ``apply_role_enforcements`` from
    ``apply_scim_plan`` or ``apply_enterprise_plan_inner`` from
    ``apply_enterprise_plan``) routes through injected provider-bound
    callables so monkeypatched provider methods stay effective, mirroring
    the historical mixin's dynamic ``self`` dispatch.
    """

    def __init__(
        self,
        *,
        get_keeper_params: GetKeeperParams,
        with_keeper_session_refresh: SessionRefresh,
        with_mc_context: WithMcContext,
        apply_enterprise_plan_inner: ApplyEnterprisePlanInner,
        apply_role_enforcements: ApplyRoleEnforcements,
        ensure_keepercommander_version_for_apply: EnsureCommanderVersion,
    ) -> None:
        self._get_keeper_params = get_keeper_params
        self._with_keeper_session_refresh = with_keeper_session_refresh
        self._with_mc_context = with_mc_context
        self._apply_enterprise_plan_inner = apply_enterprise_plan_inner
        self._apply_role_enforcements = apply_role_enforcements
        self._ensure_keepercommander_version_for_apply = ensure_keepercommander_version_for_apply

    def _validate_scim_push_source_creds(
        self,
        change: Change,
        *,
        source: str,
        creds_record_uid: Any,
        uid_key: str,
    ) -> None:
        if source == "google":
            if not creds_record_uid:
                raise CapabilityError.from_command(
                    family="keeper-scim.v1",
                    command="scim push",
                    reason=(
                        "keeper-scim.v1 apply: source=google requires creds_record_uid - "
                        "bind endpoints[].creds_record_uid to the vault record that holds "
                        "Google Workspace SCIM configuration (login + credentials.json "
                        "attachment per Commander scim push)"
                    ),
                    uid_ref=uid_key,
                    resource_type=change.resource_type,
                    next_action=(
                        "set creds_record_uid on the endpoint row (Commander: scim push "
                        "--source google --record <uid>)"
                    ),
                )
        elif source == "ad":
            if not creds_record_uid:
                raise CapabilityError.from_command(
                    family="keeper-scim.v1",
                    command="scim push",
                    reason=(
                        "keeper-scim.v1 apply: source=ad requires creds_record_uid - "
                        "bind endpoints[].creds_record_uid to the vault record that holds "
                        "Active Directory SCIM configuration for Commander scim push"
                    ),
                    uid_ref=uid_key,
                    resource_type=change.resource_type,
                    next_action=(
                        "set creds_record_uid on the endpoint row (Commander: scim push "
                        "--source ad --record <uid>)"
                    ),
                )

    def _apply_scim_push_change(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        uid_key = change.uid_ref or ""
        after = change.after or {}
        push_type = after.get("push_type", "all")
        source = after.get("source", "record")
        planned_scim_raw = (
            change.keeper_uid if change.keeper_uid not in (None, "") else after.get("scim_id")
        )
        if dry_run:
            return outcome(
                change,
                "update",
                {"dry_run": True, "push_type": push_type, "source": source},
                uid_ref=uid_key,
                keeper_uid=str(planned_scim_raw or after.get("node_id") or ""),
            )
        node_id = after.get("node_id")
        if not node_id:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="scim push",
                reason=(
                    "keeper-scim.v1 apply: node_id required on scim_push plan row - "
                    "set endpoints[].node_id (see scim list / scim create --node)"
                ),
                uid_ref=uid_key,
                resource_type=change.resource_type,
                next_action=(
                    "add node_id to the manifest endpoint or align the push change payload"
                ),
            )
        node_id_int = _strict_scim_positive_int(node_id)
        if node_id_int is None:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="scim push",
                reason="keeper-scim.v1 apply: scim_push node_id must be a positive integer",
                uid_ref=uid_key,
                resource_type=change.resource_type,
                next_action="set endpoints[].node_id to the numeric enterprise node ID",
            )
        creds_record_uid = after.get("creds_record_uid")
        self._validate_scim_push_source_creds(
            change,
            source=str(source),
            creds_record_uid=creds_record_uid,
            uid_key=uid_key,
        )
        scim_id_int = _strict_scim_positive_int(planned_scim_raw)
        if scim_id_int is None:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="scim push",
                reason=(
                    "keeper-scim.v1 apply: scim_push requires a planned native SCIM endpoint ID "
                    "(keeper_uid); node_id alone cannot select a SCIM endpoint"
                ),
                uid_ref=uid_key,
                resource_type=change.resource_type,
                next_action=(
                    "discover live SCIM endpoints before planning so change.keeper_uid carries "
                    "the exact numeric scim_id"
                ),
            )
        before_node_raw = (change.before or {}).get("node_id")
        if before_node_raw not in (None, "") and (
            _strict_scim_positive_int(before_node_raw) != node_id_int
        ):
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="scim push",
                reason="keeper-scim.v1 apply: planned SCIM endpoint node_id does not match before state",
                uid_ref=uid_key,
                resource_type=change.resource_type,
                next_action="re-plan against fresh SCIM endpoint discovery before applying",
            )
        self._ensure_keepercommander_version_for_apply()
        started = False

        def _run_push(
            creds_record_uid: Any = creds_record_uid,
            node_id_int: int = node_id_int,
            scim_id_int: int = scim_id_int,
            source: Any = source,
        ) -> Any:
            nonlocal started
            if started:
                raise CapabilityError.from_command(
                    family="keeper-scim.v1",
                    command="scim push",
                    reason="SCIM push result is uncertain; automatic replay refused",
                    uid_ref=uid_key,
                    resource_type=change.resource_type,
                    next_action="inspect target SCIM endpoint state and re-plan before retrying",
                )
            scim_push_command_cls = scim_push_command_class()
            params = self._get_keeper_params()
            try:
                _km_api = keeper_api_module()
            except CapabilityError:
                _km_api = None
            if _km_api is not None:
                sync_fn = getattr(_km_api, "sync_down", None)
                if callable(sync_fn):
                    try:
                        sync_fn(params)
                    except Exception:  # noqa: BLE001 - best-effort vault cache warmup
                        pass
                qe_fn = getattr(_km_api, "query_enterprise", None)
                if callable(qe_fn) and (
                    getattr(_km_api, "__file__", None) is None
                    or hasattr(params, "enterprise_loader")
                ):
                    qe_fn(params)

            ent = getattr(params, "enterprise", None)
            scims = ent.get("scims") if isinstance(ent, Mapping) else None
            if not isinstance(scims, list) or any(not isinstance(row, Mapping) for row in scims):
                raise CapabilityError.from_command(
                    family="keeper-scim.v1",
                    command="scim push",
                    reason=(
                        "keeper-scim.v1 apply: authoritative enterprise SCIM endpoint readback "
                        "is unavailable"
                    ),
                    uid_ref=uid_key,
                    resource_type=change.resource_type,
                    next_action="ensure Commander enterprise admin session can query SCIM endpoints",
                )
            exact_matches = [
                row for row in scims if _strict_scim_positive_int(row.get("scim_id")) == scim_id_int
            ]
            if len(exact_matches) != 1:
                raise CapabilityError.from_command(
                    family="keeper-scim.v1",
                    command="scim push",
                    reason=(
                        "keeper-scim.v1 apply: planned SCIM endpoint ID is missing or ambiguous "
                        "in enterprise readback"
                    ),
                    uid_ref=uid_key,
                    resource_type=change.resource_type,
                    next_action="re-discover SCIM endpoints and re-plan before pushing",
                )
            matched_scim = exact_matches[0]
            if _strict_scim_positive_int(matched_scim.get("node_id")) != node_id_int:
                raise CapabilityError.from_command(
                    family="keeper-scim.v1",
                    command="scim push",
                    reason=(
                        "keeper-scim.v1 apply: planned SCIM endpoint ID is bound to a different "
                        "enterprise node than declared"
                    ),
                    uid_ref=uid_key,
                    resource_type=change.resource_type,
                    next_action="verify endpoints[].node_id and re-plan against live SCIM state",
                )
            if any(
                row is not matched_scim
                and (
                    _strict_scim_positive_int(row.get("node_id")) == node_id_int
                    or _strict_scim_positive_int(row.get("scim_id")) == scim_id_int
                    or _strict_scim_positive_int(row.get("node_id")) == scim_id_int
                )
                for row in scims
            ):
                raise CapabilityError.from_command(
                    family="keeper-scim.v1",
                    command="scim push",
                    reason=(
                        "keeper-scim.v1 apply: SCIM endpoint ID collides with another endpoint "
                        "or node_id in Commander mixed lookup"
                    ),
                    uid_ref=uid_key,
                    resource_type=change.resource_type,
                    next_action="resolve colliding SCIM endpoints in Keeper Admin Console before pushing",
                )

            cmd = scim_push_command_cls()
            exec_kwargs: dict[str, Any] = {
                "source": str(source),
                "dry_run": False,
                "auto_approve": "off",
            }
            if creds_record_uid:
                exec_kwargs["record"] = str(creds_record_uid)
            started = True
            return cmd.execute(
                params,
                target=str(scim_id_int),
                **exec_kwargs,
            )

        try:
            self._with_keeper_session_refresh(_run_push)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family=change.resource_type,
                command="scim push",
                exc=exc,
                reason=f"SCIM push failed: {type(exc).__name__}: {exc}",
                uid_ref=uid_key,
                next_action=(
                    "verify SCIM endpoint vault record (URL + Bearer token), "
                    "source (google|ad|record), and scim push prerequisites"
                ),
            ) from exc
        return outcome(
            change,
            "update",
            {"push_type": push_type, "source": source},
            uid_ref=uid_key,
            keeper_uid=str(scim_id_int),
        )

    def _apply_scim_node_change(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        rt = change.resource_type
        payload_after = dict(change.after) if change.after else {}
        node_name = str(payload_after.get("name") or change.uid_ref or "")
        parent_ref = str(payload_after.get("parent_uid_ref") or "").strip()
        if parent_ref.casefold() == "node.root":
            parent_ref = ""
        if dry_run:
            return outcome(
                change,
                "create" if change.kind == ChangeKind.CREATE else "update",
                {"dry_run": True, "node_name": node_name},
            )
        if change.kind is not ChangeKind.CREATE:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="enterprise-node",
                reason="keeper-scim.v1 node update is not wired to Commander yet",
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "manage node renames/moves via Keeper Admin Console or "
                    "Commander enterprise-node verbs"
                ),
            )
        try:
            enterprise_node_command_cls = enterprise_node_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="enterprise-node",
                exc=exc,
                reason=("keeper-scim.v1 node create requires Commander EnterpriseNodeCommand"),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.enterprise.EnterpriseNodeCommand"
                ),
            ) from exc
        self._ensure_keepercommander_version_for_apply()
        scim_node_kwargs: dict[str, Any] = {
            "node": [node_name],
            "add": True,
            "name": node_name,
            "force": True,
        }
        if parent_ref:
            scim_node_kwargs["parent"] = parent_ref

        def _run_scim_node_op(
            _scim_node_kwargs: Any = scim_node_kwargs,
            change: Any = change,
            enterprise_node_command_cls: Any = enterprise_node_command_cls,
            rt: Any = rt,
        ) -> Any:
            _api_scim_node_qe = keeper_api_module()
            _params = self._get_keeper_params()
            _api_scim_node_qe.query_enterprise(_params)
            _ent_snapshot = getattr(_params, "enterprise", None)
            if not isinstance(_ent_snapshot, dict):
                raise CapabilityError.from_command(
                    family="keeper-scim.v1",
                    command="enterprise-node",
                    reason=(
                        "keeper-scim.v1 node create requires Commander enterprise snapshot "
                        "(params.enterprise unset after api.query_enterprise)"
                    ),
                    uid_ref=change.uid_ref or "",
                    resource_type=rt,
                    next_action=(
                        "ensure login is enterprise administrator and rerun sync "
                        "(Commander enterprise-node prerequisites)"
                    ),
                )
            _cmd = enterprise_node_command_cls()
            return _cmd.execute(_params, **_scim_node_kwargs)

        try:
            self._with_keeper_session_refresh(_run_scim_node_op)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-node",
                exc=exc,
                reason=f"SCIM node create failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                next_action="verify Commander enterprise admin permissions, then retry",
            ) from exc
        return outcome(change, "create", {"node_name": node_name, "commander": "enterprise-node"})

    def _apply_scim_team_change(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        rt = change.resource_type
        payload_after = dict(change.after) if change.after else {}
        team_name = str(payload_after.get("name") or change.uid_ref or change.title or "")
        if dry_run:
            return outcome(
                change,
                "create" if change.kind == ChangeKind.CREATE else "update",
                {"dry_run": True, "team_name": team_name},
            )
        try:
            enterprise_team_command_cls = enterprise_team_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="enterprise-team",
                exc=exc,
                reason=("keeper-scim.v1 team apply requires Commander EnterpriseTeamCommand"),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.enterprise.EnterpriseTeamCommand"
                ),
            ) from exc
        self._ensure_keepercommander_version_for_apply()
        is_scim_team_create = change.kind is ChangeKind.CREATE

        team_exec_kwargs = (
            _team_create_execute_kwargs(team_name, payload_after)
            if is_scim_team_create
            else _team_update_execute_kwargs(change, team_name, payload_after)
        )

        def _run_scim_team_op() -> Any:
            _params = self._get_keeper_params()
            _cmd = enterprise_team_command_cls()
            return self._execute_enterprise_checked(
                _params, lambda: _cmd.execute(_params, **team_exec_kwargs)
            )

        try:
            self._with_keeper_session_refresh(_run_scim_team_op)
        except CapabilityError:
            raise
        except Exception as exc:
            op = "create" if is_scim_team_create else "update"
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-team",
                exc=exc,
                reason=f"SCIM team {op} failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                next_action="verify Commander enterprise admin permissions, then retry",
            ) from exc
        return outcome(
            change,
            "create" if is_scim_team_create else "update",
            {"team_name": team_name, "commander": "enterprise-team"},
        )

    def _apply_scim_role_change(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        rt = change.resource_type
        payload_after = dict(change.after) if change.after else {}
        role_name = str(payload_after.get("name") or change.title or change.uid_ref or "")
        node_ref = str(payload_after.get("node_uid_ref") or "")
        if dry_run:
            return outcome(
                change,
                "create" if change.kind == ChangeKind.CREATE else "update",
                {"dry_run": True, "role_name": role_name},
            )
        _raise_if_scim_role_legacy_enforcement_flags(change, payload_after)
        try:
            enterprise_role_command_cls = enterprise_role_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="enterprise-role",
                exc=exc,
                reason=("keeper-scim.v1 role apply requires Commander EnterpriseRoleCommand"),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.enterprise.EnterpriseRoleCommand"
                ),
            ) from exc
        self._ensure_keepercommander_version_for_apply()
        is_scim_role_create = change.kind is ChangeKind.CREATE
        scim_role_kwargs = _build_scim_role_command_kwargs(
            change,
            payload_after,
            role_name=role_name,
            node_ref=node_ref,
        )

        def _run_scim_role_op(
            _scim_role_kwargs: Any = scim_role_kwargs,
            enterprise_role_command_cls: Any = enterprise_role_command_cls,
        ) -> Any:
            _params = self._get_keeper_params()
            _cmd = enterprise_role_command_cls()
            return _cmd.execute(_params, **_scim_role_kwargs)

        try:
            self._with_keeper_session_refresh(_run_scim_role_op)
        except CapabilityError:
            raise
        except Exception as exc:
            op = "create" if is_scim_role_create else "update"
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-role",
                exc=exc,
                reason=f"SCIM role {op} failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                next_action="verify Commander enterprise admin permissions, then retry",
            ) from exc

        self._apply_scim_role_enforcements_if_needed(change, payload_after, role_name)

        return outcome(
            change,
            "create" if is_scim_role_create else "update",
            {"role_name": role_name, "commander": "enterprise-role"},
        )

    def _apply_scim_role_enforcements_if_needed(
        self,
        change: Change,
        payload_after: dict[str, Any],
        role_name: str,
    ) -> None:
        desired_enf = payload_after.get("enforcements") or {}
        before_enf = (change.before or {}).get("enforcements") or {}
        if not desired_enf and not before_enf:
            return
        enf_flags = _build_enforcement_flags(desired_enf, before_enf)
        if enf_flags:
            self._apply_role_enforcements(role_name, enf_flags)

    def _apply_scim_user_change(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        rt = change.resource_type
        payload_after = dict(change.after) if change.after else {}
        email = str(payload_after.get("email") or change.uid_ref or "")
        if dry_run:
            return outcome(
                change,
                "create" if change.kind == ChangeKind.CREATE else "update",
                {"dry_run": True, "email": email},
            )
        _raise_if_scim_user_role_team_refs(change, payload_after)
        if change.kind is not ChangeKind.CREATE:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="enterprise-user",
                reason="keeper-scim.v1 user update is not wired to Commander yet",
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=("use `keeper enterprise-user` management verbs or Admin Console"),
            )
        try:
            enterprise_user_command_cls = enterprise_user_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="enterprise-user",
                exc=exc,
                reason=("keeper-scim.v1 user invite requires Commander EnterpriseUserCommand"),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.enterprise.EnterpriseUserCommand"
                ),
            ) from exc
        self._ensure_keepercommander_version_for_apply()
        scim_user_kwargs = _build_scim_user_invite_kwargs(payload_after, email=email)

        def _run_scim_user_invite(
            _scim_user_kwargs: Any = scim_user_kwargs,
            enterprise_user_command_cls: Any = enterprise_user_command_cls,
        ) -> Any:
            _params = self._get_keeper_params()
            _cmd = enterprise_user_command_cls()
            return _cmd.execute(_params, **_scim_user_kwargs)

        try:
            self._with_keeper_session_refresh(_run_scim_user_invite)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-user",
                exc=exc,
                reason=f"SCIM user invite failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                next_action="verify Commander enterprise admin permissions, then retry",
            ) from exc
        return outcome(change, "create", {"email": email, "commander": "enterprise-user"})

    def _apply_scim_unsupported_change(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        if dry_run:
            return outcome(
                change,
                "create" if change.kind == ChangeKind.CREATE else "update",
                {"dry_run": True},
            )
        raise CapabilityError.from_command(
            family="keeper-scim.v1",
            reason=(
                f"keeper-scim.v1 apply: unsupported resource_type {change.resource_type!r} "
                "for CommanderCliProvider.apply_scim_plan"
            ),
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action=(
                "limit manifest rows to scim_push and structural scim_* kinds, "
                "or extend CommanderCliProvider.apply_scim_plan"
            ),
        )

    def _scim_apply_handlers(self) -> dict[str, Callable[..., ApplyOutcome]]:
        return {
            "scim_push": self._apply_scim_push_change,
            "scim_node": self._apply_scim_node_change,
            "scim_team": self._apply_scim_team_change,
            "scim_role": self._apply_scim_role_change,
            "scim_user": self._apply_scim_user_change,
        }

    def apply_scim_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``keeper-scim.v1`` - SCIM sync via Commander :class:`ScimPushCommand`.

        Declarative ``endpoints[]`` rows become ``resource_type=scim_push`` plan changes.
        Each live apply calls ``scim push`` (full user/group/membership sync for that node).

        Structural ``nodes`` / ``roles`` / ``teams`` / ``users`` rows map to Commander
        ``enterprise-node`` / ``enterprise-role`` / ``enterprise-team`` / ``enterprise-user``
        (in-process), mirroring :meth:`apply_enterprise_plan` where shapes align. Role
        enforcement flags and user role/team membership lists are not wired on live apply
        yet and raise :class:`~keeper_manifest.core.errors.CapabilityError` with the missing hook.
        """
        outcomes: list[ApplyOutcome] = []
        handlers = self._scim_apply_handlers()
        for change in plan.changes:
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(reason_conflict_outcome(change))
                continue
            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE):
                continue
            handler = handlers.get(change.resource_type)
            if handler is not None:
                outcomes.append(handler(change, dry_run=dry_run))
                continue
            outcomes.append(self._apply_scim_unsupported_change(change, dry_run=dry_run))
        return outcomes


__all__ = [
    "_ENTERPRISE_NODE_REF_PREFIX",
    "_ENTERPRISE_ROLE_REF_PREFIX",
    "_ENTERPRISE_TEAM_REF_PREFIX",
    "_ENTERPRISE_USER_REF_PREFIX",
    "EnterpriseHandler",
    "_EnterpriseApplyCtx",
    "_apply_enterprise_user_account_state_kwargs",
    "_build_enforcement_flags",
    "_build_enterprise_role_command_kwargs",
    "_build_scim_role_command_kwargs",
    "_build_scim_user_invite_kwargs",
    "_ensure_enterprise_snapshot_for_role_enforcement",
    "_enterprise_user_alias_diff",
    "_enterprise_user_membership_kwargs",
    "_enterprise_user_update_plan",
    "_raise_if_scim_role_legacy_enforcement_flags",
    "_raise_if_scim_user_role_team_refs",
    "_resolve_enterprise_alias_payload",
    "_resolve_external_node_uid_refs",
    "_resolve_external_role_uid_refs",
    "_resolve_node_ref_to_display_name",
    "_resolve_role_label",
    "_resolve_user_email",
    "_row_field",
    "_strip_node_ref",
    "_strip_role_ref",
    "_strip_team_ref",
    "_strip_user_ref",
    "_team_create_execute_kwargs",
    "_team_update_execute_kwargs",
]
