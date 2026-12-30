"""Verified native enterprise mutations, separated from resource dispatch."""

from __future__ import annotations

import contextlib
import io
import logging
import threading
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import mismatch_outcome, outcome
from keeper_manifest.core.redact import redact
from keeper_manifest.providers._commander_handlers._enterprise_helpers import (
    _build_enforcement_flags,
    _build_enterprise_role_command_kwargs,
    _EnterpriseApplyCtx,
    _live_role_displayname,
    _require_enterprise_ownership,
    _resolve_and_verify_enterprise_node_target,
    _resolve_and_verify_enterprise_role_target,
    _resolve_node_ref_to_display_name,
    _row_field,
    _strip_role_ref,
    _verify_enterprise_team_target,
    _verify_enterprise_user_target,
    _verify_role_live_identity_and_placement,
    _verify_role_users_for_admin_grant,
)


def _runtime() -> Any:
    # Resolve the public handler's imported seams lazily so historical patches
    # remain effective without an eager circular import.
    from keeper_manifest.providers._commander_handlers import enterprise

    return enterprise


def keeper_api_module() -> Any:
    return _runtime().keeper_api_module()


def enterprise_team_command_class() -> Any:
    return _runtime().enterprise_team_command_class()


def enterprise_user_command_class() -> Any:
    return _runtime().enterprise_user_command_class()


def enterprise_role_command_class() -> Any:
    return _runtime().enterprise_role_command_class()


def enterprise_node_command_class() -> Any:
    return _runtime().enterprise_node_command_class()


_ENTERPRISE_RESULT_LOCK = threading.RLock()


def _verify_enterprise_delete_target(
    enterprise: Any,
    *,
    kind: str,
    identifier: str,
    uid_ref: str | None,
) -> None:
    """Verify exact UID existence and absence of UID/name collisions before delete."""
    if kind == "team":
        _verify_enterprise_team_target(enterprise, identifier, uid_ref=uid_ref)
        return

    if not isinstance(enterprise, Mapping):
        raise CapabilityError(
            reason="enterprise delete authoritative readback is unavailable",
            uid_ref=uid_ref,
        )

    folded = identifier.casefold()
    if kind == "node":
        nodes = enterprise.get("nodes")
        if not isinstance(nodes, list) or any(not isinstance(row, Mapping) for row in nodes):
            raise CapabilityError(
                reason="node deletion requires complete child and membership readback",
                uid_ref=uid_ref,
            )
        matches = [row for row in nodes if str(row.get("node_id") or "") == identifier]
        if len(matches) != 1 or not matches[0].get("parent_id"):
            raise CapabilityError(
                reason="root or unverified enterprise node cannot be deleted",
                uid_ref=uid_ref,
            )
        if any(
            str(row.get("node_id") or "") != identifier
            and str((row.get("data") or {}).get("displayname") or row.get("name") or "").casefold()
            == folded
            for row in nodes
            if row.get("data") is None or isinstance(row.get("data"), Mapping)
        ):
            raise CapabilityError(
                reason="enterprise node native ID is ambiguous with another node name",
                uid_ref=uid_ref,
            )
        if any(str(row.get("parent_id")) == identifier for row in nodes) or any(
            str(row.get("node_id")) == identifier
            for collection_key in ("users", "teams", "roles")
            for row in enterprise.get(collection_key, [])
            if isinstance(row, Mapping)
        ):
            raise CapabilityError(
                reason="nonempty enterprise node has child objects or memberships",
                uid_ref=uid_ref,
            )
        return

    if kind == "role":
        roles = enterprise.get("roles")
        if not isinstance(roles, list) or any(
            not isinstance(row, Mapping)
            or (row.get("data") is not None and not isinstance(row.get("data"), Mapping))
            for row in roles
        ):
            raise CapabilityError(
                reason="enterprise role native ID readback is unavailable",
                uid_ref=uid_ref,
            )
        if sum(str(row.get("role_id") or "") == identifier for row in roles) != 1:
            raise CapabilityError(
                reason="enterprise role native ID is missing or ambiguous",
                uid_ref=uid_ref,
            )
        if any(
            str(row.get("role_id") or "") != identifier
            and str((row.get("data") or {}).get("displayname") or row.get("name") or "").casefold()
            == folded
            for row in roles
        ):
            raise CapabilityError(
                reason="enterprise role native ID is ambiguous with another role name",
                uid_ref=uid_ref,
            )
        return

    if kind == "user":
        users = enterprise.get("users")
        aliases = enterprise.get("user_aliases", [])
        if (
            not isinstance(users, list)
            or not isinstance(aliases, list)
            or any(not isinstance(row, Mapping) for row in [*users, *aliases])
        ):
            raise CapabilityError(
                reason="enterprise user native ID readback is unavailable",
                uid_ref=uid_ref,
            )
        if sum(str(row.get("enterprise_user_id") or "") == identifier for row in users) != 1:
            raise CapabilityError(
                reason="enterprise user native ID is missing or ambiguous",
                uid_ref=uid_ref,
            )
        if any(
            str(row.get("enterprise_user_id") or "") != identifier
            and str(row.get("username") or "").casefold() == folded
            for row in [*users, *aliases]
        ):
            raise CapabilityError(
                reason="enterprise user native ID is ambiguous with another username or alias",
                uid_ref=uid_ref,
            )
        return


class EnterpriseMutationMixin:
    """Keep native result validation and exact identity checks with mutations."""

    if TYPE_CHECKING:
        _with_keeper_session_refresh: Callable[[Callable[[], Any]], Any]
        _ensure_keepercommander_version_for_apply: Callable[[], None]

    def _execute_enterprise_checked(self, params: Any, operation: Callable[[], Any]) -> Any:
        """Observe native batch failures even when Commander logs and returns None."""
        api: Any = keeper_api_module()
        original: Any = getattr(api, "execute_batch", None)
        failures: list[dict[str, Any]] = []
        diagnostic = io.StringIO()
        root = logging.getLogger()
        with _ENTERPRISE_RESULT_LOCK:
            previous_handlers = root.handlers[:]
            root.handlers = [logging.StreamHandler(diagnostic)]

            def execute_batch(active: Any, *args: Any, **kwargs: Any) -> Any:
                result = original(active, *args, **kwargs)
                if active is params and isinstance(result, list):
                    failures.extend(
                        dict(row)
                        for row in result
                        if isinstance(row, Mapping) and row.get("result") not in (None, "success")
                    )
                return result

            if callable(original):
                api.execute_batch = execute_batch
            try:
                result = operation()
                if failures:
                    raise CapabilityError(
                        reason="native enterprise batch failed: "
                        + "; ".join(
                            str(row.get("message") or row.get("result_code") or row.get("result"))
                            for row in failures
                        ),
                        context={"stderr": redact(diagnostic.getvalue())[-400:]},
                        next_action="verify permissions and rediscover actual state before retrying",
                    )
                return result
            finally:
                if callable(original):
                    api.execute_batch = original
                root.handlers = previous_handlers

    def _apply_enterprise_delete(self, change: Change, ctx: _EnterpriseApplyCtx) -> ApplyOutcome:
        """Delete only the planned enterprise object using Commander's delete switch."""
        if (change.before or {}).get("external") or (change.uid_ref or "") in (
            ctx.external_node_uids | ctx.external_role_uids
        ):
            raise CapabilityError(
                reason="external enterprise objects cannot be deleted", uid_ref=change.uid_ref
            )
        kind = change.resource_type.removeprefix("enterprise_")
        commands = {
            "team": (enterprise_team_command_class, "team"),
            "user": (enterprise_user_command_class, "email"),
            "role": (enterprise_role_command_class, "role"),
            "node": (enterprise_node_command_class, "node"),
        }
        command_class, key = commands[kind]
        if not change.keeper_uid:
            raise CapabilityError(
                reason="enterprise deletion requires an exact verified native UID",
                uid_ref=change.uid_ref,
            )
        identifier = str(change.keeper_uid).strip()
        if not identifier or identifier.startswith("@"):
            raise CapabilityError(
                reason="enterprise delete requires an existing object identifier",
                uid_ref=change.uid_ref,
            )
        if kind == "node" and not ctx.dry_run:
            _verify_enterprise_delete_target(
                getattr(ctx.active_params(), "enterprise", None),
                kind="node",
                identifier=identifier,
                uid_ref=change.uid_ref,
            )
        if ctx.dry_run:
            return outcome(change, "delete", {"dry_run": True, "identifier": identifier})
        self._ensure_keepercommander_version_for_apply()
        command = command_class()()
        started = False

        def run_delete() -> None:
            nonlocal started
            if started:
                raise CapabilityError(
                    reason="enterprise delete result is uncertain; automatic replay refused",
                    uid_ref=change.uid_ref,
                )
            params = ctx.active_params()
            keeper_api_module().query_enterprise(params)
            _verify_enterprise_delete_target(
                getattr(params, "enterprise", None),
                kind=kind,
                identifier=identifier,
                uid_ref=change.uid_ref,
            )
            block_for_delete = {
                "node": "nodes",
                "role": "roles",
                "team": "teams",
                "user": "users",
            }.get(kind)
            if block_for_delete:
                _require_enterprise_ownership(
                    params,
                    ctx,
                    block=block_for_delete,
                    keeper_uid=identifier,
                    change=change,
                    allow_adoption=False,
                )
            started = True
            self._execute_enterprise_checked(
                params,
                lambda: command.execute(
                    params, **{key: [identifier], "delete": True, "force": True}
                ),
            )
            keeper_api_module().query_enterprise(params)
            collection, id_field = {
                "team": ("teams", "team_uid"),
                "user": ("users", "enterprise_user_id"),
                "role": ("roles", "role_id"),
                "node": ("nodes", "node_id"),
            }[kind]
            enterprise = getattr(params, "enterprise", None)
            if not isinstance(enterprise, dict) or not any(
                k in enterprise for k in ("nodes", "roles", "users", "teams", "enterprise_name")
            ):
                raise CapabilityError(
                    reason="enterprise delete authoritative readback is unavailable",
                    uid_ref=change.uid_ref,
                )
            rows = enterprise.get(collection)
            if rows is not None and not isinstance(rows, list):
                raise CapabilityError(
                    reason="enterprise delete authoritative readback is unavailable",
                    uid_ref=change.uid_ref,
                )
            if any(str(row.get(id_field)) == identifier for row in (rows or [])):
                raise CapabilityError(
                    reason="enterprise delete readback: exact planned UID is still present",
                    uid_ref=change.uid_ref,
                )
            if kind == "team":
                queued_rows = enterprise.get("queued_teams") or []
                if isinstance(queued_rows, list) and any(
                    isinstance(row, Mapping) and str(row.get("team_uid")) == identifier
                    for row in queued_rows
                ):
                    raise CapabilityError(
                        reason="enterprise delete readback: exact planned UID is still present",
                        uid_ref=change.uid_ref,
                    )

        self._with_keeper_session_refresh(run_delete)
        return outcome(change, "delete", {"identifier": identifier})

    def _reconcile_enterprise_team_memberships(
        self, change: Change, ctx: _EnterpriseApplyCtx
    ) -> None:
        payload = change.after or {}
        declared = [field for field in ("user_uid_refs", "role_uid_refs") if field in payload]
        if not declared or ctx.dry_run:
            return
        target_team_uid = str(
            change.keeper_uid or ctx.created_team_uids.get(str(change.uid_ref or ""), "") or ""
        ).strip()
        if not target_team_uid:
            raise CapabilityError(
                reason="team membership requires a planned or freshly created native UID",
                uid_ref=change.uid_ref,
            )
        params = ctx.active_params()
        keeper_api_module().query_enterprise(params)
        enterprise = getattr(params, "enterprise", None)
        if not isinstance(enterprise, dict):
            raise CapabilityError(
                reason="team membership requires native enterprise readback",
                uid_ref=change.uid_ref,
            )
        _verify_enterprise_team_target(enterprise, target_team_uid, uid_ref=change.uid_ref)
        _require_enterprise_ownership(
            params,
            ctx,
            block="teams",
            keeper_uid=target_team_uid,
            change=change,
            allow_adoption=True,
        )
        team_uid = target_team_uid
        kwargs: dict[str, Any] = {"team": [team_uid], "force": True}
        expected: dict[str, set[str]] = {}
        for field, collection, id_field, joins, join_id, option in (
            (
                "user_uid_refs",
                "users",
                "enterprise_user_id",
                "team_users",
                "enterprise_user_id",
                "user",
            ),
            ("role_uid_refs", "roles", "role_id", "role_teams", "role_id", "role"),
        ):
            if field not in payload:
                continue
            has_ent_tree = any(
                k in enterprise for k in ("nodes", "roles", "users", "teams", "enterprise_name")
            )
            if joins not in enterprise and not has_ent_tree:
                raise CapabilityError(
                    reason=f"complete {joins} readback is unavailable", uid_ref=change.uid_ref
                )
            join_rows = enterprise.get(joins) or []
            if not isinstance(join_rows, list):
                raise CapabilityError(
                    reason=f"complete {joins} readback is unavailable", uid_ref=change.uid_ref
                )
            desired_ids: set[str] = set()
            for reference in payload[field] or []:
                leaf = str(reference).removeprefix(f"keeper-enterprise:{collection}:")
                if collection == "roles":
                    verified_role_id = _resolve_and_verify_enterprise_role_target(
                        enterprise,
                        str(reference),
                        manifest=ctx.manifest,
                        role_uid_to_keeper_uid=ctx.role_uid_to_keeper_uid,
                        role_uid_to_planned_admin=ctx.role_uid_to_planned_admin,
                        is_add=True,
                        uid_ref=change.uid_ref,
                    )
                    desired_ids.add(verified_role_id)
                    continue
                manifest_rows = (
                    getattr(ctx.manifest, collection, None)
                    if not isinstance(ctx.manifest, Mapping)
                    else ctx.manifest.get(collection)
                )
                declared_rows = [
                    row for row in manifest_rows or [] if _row_field(row, "uid_ref") == leaf
                ]
                if len(declared_rows) == 1:
                    label = str(_row_field(declared_rows[0], "email") or "").strip()
                    matched_user = _verify_enterprise_user_target(
                        enterprise,
                        label,
                        keeper_uid=None,
                        is_create=False,
                        uid_ref=change.uid_ref,
                    )
                    if matched_user is None or not str(matched_user.get(id_field) or "").strip():
                        raise CapabilityError(
                            reason=f"membership reference {reference!r} has no unique native identity",
                            uid_ref=change.uid_ref,
                        )
                    desired_ids.add(str(matched_user[id_field]))
                    continue
                matches = [
                    row
                    for row in enterprise.get(collection, [])
                    if str(row.get(id_field)) == leaf
                    or str(row.get("username") or "").casefold() == leaf.casefold()
                ]
                if len(matches) != 1:
                    raise CapabilityError(
                        reason=f"membership reference {reference!r} has no unique native identity",
                        uid_ref=change.uid_ref,
                    )
                desired_ids.add(str(matches[0][id_field]))
            current_ids = {
                str(row[join_id]) for row in join_rows if str(row.get("team_uid")) == team_uid
            }
            expected[joins] = desired_ids
            if desired_ids != current_ids:
                member_rows = enterprise.get(collection)
                if not isinstance(member_rows, list) or any(
                    not isinstance(row, Mapping)
                    or (
                        collection == "roles"
                        and row.get("data") is not None
                        and not isinstance(row.get("data"), Mapping)
                    )
                    for row in member_rows
                ):
                    raise CapabilityError(
                        reason=f"native {collection} identity readback is unavailable",
                        uid_ref=change.uid_ref,
                    )
                for identifier in desired_ids | current_ids:
                    exact = [
                        row for row in member_rows if str(row.get(id_field) or "") == identifier
                    ]
                    aliases = [
                        row
                        for row in member_rows
                        if str(row.get(id_field) or "") != identifier
                        and str(
                            row.get("username")
                            if collection == "users"
                            else (row.get("data") or {}).get("displayname") or row.get("name")
                        ).casefold()
                        == identifier.casefold()
                    ]
                    if len(exact) != 1 or aliases:
                        raise CapabilityError(
                            reason=f"native {collection} member ID is missing or ambiguous",
                            uid_ref=change.uid_ref,
                        )
            if desired_ids - current_ids:
                kwargs[f"add_{option}"] = sorted(desired_ids - current_ids)
            if current_ids - desired_ids:
                kwargs[f"remove_{option}"] = sorted(current_ids - desired_ids)
        if payload.get("hide_shared_folders") is not None and "add_user" in kwargs:
            kwargs["hide_shared_folders"] = "on" if payload["hide_shared_folders"] else "off"
        if len(kwargs) == 2:
            return
        if team_uid in ctx.adopted_ids_by_block.get("teams", set()):
            raise CapabilityError(
                reason=(
                    "adoption of an unmanaged enterprise_team is marker-only; "
                    "refusing membership mutations during adoption"
                ),
                uid_ref=change.uid_ref,
            )
        command = enterprise_team_command_class()()
        # The apply loop wraps reconciliation in one session-refresh attempt.
        # Do not nest a second retry after target verification on this params.
        command.execute(params, **kwargs)
        keeper_api_module().query_enterprise(params)
        for joins, desired_ids in expected.items():
            id_field = "enterprise_user_id" if joins == "team_users" else "role_id"
            observed = {
                str(row[id_field])
                for row in params.enterprise.get(joins, [])
                if str(row.get("team_uid")) == team_uid
            }
            if observed != desired_ids:
                raise CapabilityError(
                    reason="team membership readback does not match requested IDs",
                    uid_ref=change.uid_ref,
                    next_action="inspect member eligibility and permissions before retrying",
                )

    def _apply_enterprise_role_enforcements_inline(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        payload_after: dict[str, Any],
        *,
        role_target: str,
        enterprise_role_command_cls: Any,
        rt: str,
        observed_params: list[Any] | None = None,
    ) -> None:
        desired_enf: dict[str, Any] = payload_after.get("enforcements") or {}
        before_enf: dict[str, Any] = (change.before or {}).get("enforcements") or {}
        if not desired_enf and not before_enf:
            return
        enforcement_flags = _build_enforcement_flags(desired_enf, before_enf)
        if not enforcement_flags:
            return
        enf_role_target = role_target
        enf_flags_copy = list(enforcement_flags)

        def _run_role_enf(
            _enf_flags_copy: Any = enf_flags_copy,
            _enf_role_target: Any = enf_role_target,
            change: Any = change,
            enterprise_role_command_cls: Any = enterprise_role_command_cls,
            rt: Any = rt,
        ) -> Any:
            _params = ctx.active_params()
            if observed_params is not None:
                observed_params.append(_params)
            _runtime()._ensure_enterprise_snapshot_for_role_enforcement(
                _params,
                uid_ref=change.uid_ref or "",
                resource_type=rt,
            )
            _cmd = enterprise_role_command_cls()
            with contextlib.redirect_stdout(io.StringIO()):
                return _cmd.execute(
                    _params,
                    role=[_enf_role_target],
                    enforcements=_enf_flags_copy,
                    force=True,
                )

        try:
            self._with_keeper_session_refresh(_run_role_enf)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-role --enforcement",
                exc=exc,
                reason=f"role enforcement update failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                next_action="verify Commander session has enforcement-edit permissions",
            ) from exc

    def _apply_enterprise_role_managed_nodes_and_privileges_inline(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        payload_after: dict[str, Any],
        *,
        role_target: str,
        enterprise_role_command_cls: Any,
        rt: str,
        observed_params: list[Any] | None = None,
    ) -> None:
        """Apply ``managed_node_uid_refs``, ``cascade_node_management``, and ``privileges``."""
        manifest_role: Any = None
        if ctx.manifest is not None and change.uid_ref:
            for item in getattr(ctx.manifest, "roles", None) or []:
                if str(_row_field(item, "uid_ref") or "") == str(change.uid_ref):
                    manifest_role = item
                    break

        has_nodes_delta = "managed_node_uid_refs" in payload_after
        explicit_cascade_after = (
            payload_after.get("cascade_node_management")
            if "cascade_node_management" in payload_after
            else None
        )
        has_cascade_delta = isinstance(explicit_cascade_after, bool)
        has_privs_delta = "privileges" in payload_after
        if not (has_nodes_delta or has_cascade_delta or has_privs_delta):
            return

        def _resolve_node_target(ref: str) -> str:
            ent_snap = getattr(ctx.active_params(), "enterprise", None)
            if not isinstance(ent_snap, Mapping) or not isinstance(ent_snap.get("nodes"), list):
                raise CapabilityError(
                    reason="enterprise node native ID readback is unavailable",
                    uid_ref=change.uid_ref,
                )
            return _resolve_and_verify_enterprise_node_target(
                ent_snap,
                ref,
                manifest=ctx.manifest,
                node_uid_to_keeper_uid=ctx.node_uid_to_keeper_uid,
                uid_ref=change.uid_ref,
            )

        ent_live = getattr(ctx.active_params(), "enterprise", None)
        if not isinstance(ent_live, Mapping):
            raise CapabilityError(
                reason="enterprise managed_nodes/role_privileges readback is unavailable",
                uid_ref=change.uid_ref,
            )
        if "managed_nodes" not in ent_live or ent_live.get("managed_nodes") is None:
            raise CapabilityError(
                reason="enterprise managed_nodes readback is unavailable",
                uid_ref=change.uid_ref,
            )
        raw_managed_rows = ent_live.get("managed_nodes")
        if not isinstance(raw_managed_rows, list) or any(
            not isinstance(row, Mapping) for row in raw_managed_rows
        ):
            raise CapabilityError(
                reason="enterprise managed_nodes readback is malformed",
                uid_ref=change.uid_ref,
            )
        if "role_privileges" not in ent_live or ent_live.get("role_privileges") is None:
            raise CapabilityError(
                reason="enterprise role_privileges readback is unavailable",
                uid_ref=change.uid_ref,
            )
        raw_priv_rows = ent_live.get("role_privileges")
        if not isinstance(raw_priv_rows, list) or any(
            not isinstance(row, Mapping) for row in raw_priv_rows
        ):
            raise CapabilityError(
                reason="enterprise role_privileges readback is malformed",
                uid_ref=change.uid_ref,
            )

        role_id_str = str(role_target).strip()
        live_managed_map: dict[str, bool] = {}
        duplicate_cascade_nodes: set[str] = set()
        for row in raw_managed_rows:
            if str(row.get("role_id") or "").strip() != role_id_str:
                continue
            mn_id = row.get("managed_node_id")
            if mn_id is None:
                continue
            mn_id_str = str(mn_id).strip()
            raw_cascade = row.get("cascade_node_management", False)
            cascade_val = (
                raw_cascade
                if isinstance(raw_cascade, bool)
                else str(raw_cascade).strip().lower() in {"1", "true", "yes", "on"}
                if isinstance(raw_cascade, str)
                else bool(raw_cascade)
            )
            if mn_id_str in live_managed_map:
                if live_managed_map[mn_id_str] != cascade_val:
                    duplicate_cascade_nodes.add(mn_id_str)
                live_managed_map[mn_id_str] = live_managed_map[mn_id_str] or cascade_val
            else:
                live_managed_map[mn_id_str] = cascade_val

        if duplicate_cascade_nodes:
            raise CapabilityError(
                reason=(
                    f"refusing flat role-level update on role {role_id_str!r}: "
                    f"duplicate managed_nodes rows with conflicting cascade_node_management "
                    f"on node(s) {', '.join(sorted(duplicate_cascade_nodes))}"
                ),
                uid_ref=change.uid_ref,
            )

        live_privs_by_node: dict[str, set[str]] = {nid: set() for nid in live_managed_map}
        has_unscoped_live_priv = False
        has_orphan_live_priv = False
        for row in raw_priv_rows:
            if str(row.get("role_id") or "").strip() != role_id_str:
                continue
            priv = str(row.get("privilege") or "").strip().lower()
            if not priv:
                continue
            mn_id = row.get("managed_node_id")
            if mn_id is None:
                has_unscoped_live_priv = True
                continue
            mn_id_str = str(mn_id).strip()
            if mn_id_str not in live_managed_map:
                has_orphan_live_priv = True
            live_privs_by_node.setdefault(mn_id_str, set()).add(priv)

        if (has_privs_delta or has_nodes_delta) and has_orphan_live_priv:
            raise CapabilityError(
                reason=(
                    f"refusing flat role-level privilege/managed_node update on role "
                    f"{role_id_str!r} with heterogeneous/orphan role_privileges rows outside "
                    f"managed_nodes"
                ),
                uid_ref=change.uid_ref,
            )

        # Defense-in-depth / TOCTOU / saved --plan guard on heterogeneous multi-node roles.
        if len(live_managed_map) > 1:
            privs_differ = (
                len({frozenset(live_privs_by_node.get(nid, set())) for nid in live_managed_map}) > 1
                or has_unscoped_live_priv
            )
            if (has_privs_delta or has_nodes_delta) and privs_differ:
                raise CapabilityError(
                    reason=(
                        f"refusing flat role-level privilege/managed_node update on role "
                        f"{role_id_str!r} with heterogeneous per-node privileges across "
                        f"{len(live_managed_map)} managed nodes"
                    ),
                    uid_ref=change.uid_ref,
                )
            cascade_differ = len(set(live_managed_map.values())) > 1
            if (has_cascade_delta or has_nodes_delta) and cascade_differ:
                raise CapabilityError(
                    reason=(
                        f"refusing flat role-level cascade/managed_node update on role "
                        f"{role_id_str!r} with heterogeneous per-node cascade_node_management "
                        f"across {len(live_managed_map)} managed nodes"
                    ),
                    uid_ref=change.uid_ref,
                )

        raw_desired_nodes: list[str]
        if has_nodes_delta:
            raw_desired_nodes = [
                str(ref) for ref in (payload_after.get("managed_node_uid_refs") or []) if ref
            ]
        elif manifest_role is not None:
            raw_desired_nodes = [
                str(ref)
                for ref in (_row_field(manifest_role, "managed_node_uid_refs") or [])
                if ref
            ]
        else:
            raw_desired_nodes = []

        if raw_desired_nodes:
            desired_node_ids = {_resolve_node_target(ref) for ref in raw_desired_nodes}
        elif not has_nodes_delta and manifest_role is None:
            desired_node_ids = set(live_managed_map)
        else:
            desired_node_ids = set()

        genuinely_new_node_ids = sorted(desired_node_ids - set(live_managed_map))
        genuinely_new_node_id_set = set(genuinely_new_node_ids)
        remove_admin_targets = (
            sorted(set(live_managed_map) - desired_node_ids) if has_nodes_delta else []
        )

        if has_cascade_delta:
            cascade_flag = bool(explicit_cascade_after)
        elif manifest_role is not None:
            cascade_flag = bool(_row_field(manifest_role, "cascade_node_management"))
        else:
            cascade_flag = False

        add_admin_targets = list(genuinely_new_node_ids)
        if has_cascade_delta:
            for nid in sorted(desired_node_ids & set(live_managed_map)):
                if live_managed_map[nid] != cascade_flag:
                    add_admin_targets.append(nid)
        add_admin_targets = sorted(set(add_admin_targets))

        if has_privs_delta:
            raw_desired_privs = [
                str(p).strip().lower() for p in (payload_after.get("privileges") or []) if p
            ]
        elif genuinely_new_node_ids and has_nodes_delta and manifest_role is not None:
            raw_desired_privs = [
                str(p).strip().lower() for p in (_row_field(manifest_role, "privileges") or []) if p
            ]
        else:
            raw_desired_privs = []

        raw_before_privs = [
            str(p).strip().lower() for p in ((change.before or {}).get("privileges") or []) if p
        ]
        desired_priv_set = set(raw_desired_privs)
        before_priv_set = set(raw_before_privs)
        requested_add_privs = (desired_priv_set - before_priv_set) if has_privs_delta else set()
        requested_remove_privs = (before_priv_set - desired_priv_set) if has_privs_delta else set()

        per_node_priv_ops: dict[str, tuple[list[str], list[str]]] = {}
        for nid in sorted(desired_node_ids):
            if nid in genuinely_new_node_id_set:
                add_privs = (
                    sorted(desired_priv_set) if has_nodes_delta else sorted(requested_add_privs)
                )
                remove_privs: list[str] = []
            else:
                node_live_privs = live_privs_by_node.get(nid, set())
                add_privs = sorted(requested_add_privs - node_live_privs)
                remove_privs = sorted(requested_remove_privs & node_live_privs)
            if add_privs or remove_privs:
                per_node_priv_ops[nid] = (add_privs, remove_privs)

        grant_admin_or_privs = bool(add_admin_targets) or any(
            bool(add_list) for add_list, _ in per_node_priv_ops.values()
        )
        has_any_mutation = bool(add_admin_targets or remove_admin_targets or per_node_priv_ops)

        if has_any_mutation:
            _ent_check_params = ctx.active_params()
            _ent_check_snap = getattr(_ent_check_params, "enterprise", None)
            if not isinstance(_ent_check_snap, Mapping):
                raise CapabilityError(
                    reason="enterprise role native ID readback is unavailable",
                    uid_ref=change.uid_ref,
                )
            _require_enterprise_ownership(
                _ent_check_params,
                ctx,
                block="roles",
                keeper_uid=role_target,
                change=change,
                allow_adoption=False,
            )
            _verify_role_live_identity_and_placement(
                _ent_check_snap,
                target_role_id=role_target,
                change=change,
                ctx=ctx,
                payload_after=payload_after,
            )
            if grant_admin_or_privs:
                if ctx.manifest is None:
                    raise CapabilityError(
                        reason=(
                            "refusing admin/privilege grant without an authoritative manifest binding"
                        ),
                        uid_ref=change.uid_ref,
                    )
                if manifest_role is None:
                    raise CapabilityError(
                        reason="refusing admin/privilege grant for role missing from manifest",
                        uid_ref=change.uid_ref,
                    )
                declared_managed_refs = [
                    str(ref)
                    for ref in (_row_field(manifest_role, "managed_node_uid_refs") or [])
                    if ref
                ]
                declared_managed_ids = {_resolve_node_target(ref) for ref in declared_managed_refs}
                for target_nid in add_admin_targets:
                    if target_nid not in declared_managed_ids:
                        raise CapabilityError(
                            reason=(
                                f"refusing unplanned add_admin on node_id {target_nid!r} "
                                f"for role {role_target!r}"
                            ),
                            uid_ref=change.uid_ref,
                        )
                declared_privs = {
                    str(p).strip().lower()
                    for p in (_row_field(manifest_role, "privileges") or [])
                    if p
                }
                requested_privs = {
                    priv for add_list, _ in per_node_priv_ops.values() for priv in add_list
                }
                unplanned_privs = sorted(requested_privs - declared_privs)
                if unplanned_privs:
                    raise CapabilityError(
                        reason=(
                            f"refusing unplanned add_privilege {unplanned_privs} "
                            f"for role {role_target!r}"
                        ),
                        uid_ref=change.uid_ref,
                    )
                _verify_role_users_for_admin_grant(
                    _ent_check_snap,
                    target_role_id=role_target,
                    change=change,
                    ctx=ctx,
                )

        if add_admin_targets or remove_admin_targets:
            admin_kwargs: dict[str, Any] = {
                "role": [role_target],
                "force": True,
            }
            if add_admin_targets:
                admin_kwargs["add_admin"] = add_admin_targets
                admin_kwargs["cascade"] = "on" if cascade_flag else "off"
            if remove_admin_targets:
                admin_kwargs["remove_admin"] = remove_admin_targets

            def _run_role_admin(
                _admin_kwargs: Any = admin_kwargs,
                enterprise_role_command_cls: Any = enterprise_role_command_cls,
            ) -> Any:
                _params = ctx.active_params()
                if observed_params is not None:
                    observed_params.append(_params)
                _cmd = enterprise_role_command_cls()
                return self._execute_enterprise_checked(
                    _params, lambda: _cmd.execute(_params, **_admin_kwargs)
                )

            try:
                self._with_keeper_session_refresh(_run_role_admin)
            except CapabilityError:
                raise
            except Exception as exc:
                raise CapabilityError.from_command(
                    family=rt,
                    command="enterprise-role --add-admin/--remove-admin",
                    exc=exc,
                    reason=f"role managed-node update failed: {type(exc).__name__}: {exc}",
                    uid_ref=change.uid_ref or "",
                    next_action="verify Commander session has role-admin permissions and target nodes exist",
                ) from exc

        for nid, (add_privs, remove_privs) in per_node_priv_ops.items():
            priv_kwargs: dict[str, Any] = {
                "role": [role_target],
                "node": nid,
                "force": True,
            }
            if add_privs:
                priv_kwargs["add_privilege"] = add_privs
            if remove_privs:
                priv_kwargs["remove_privilege"] = remove_privs

            def _run_role_privs(
                _priv_kwargs: Any = priv_kwargs,
                enterprise_role_command_cls: Any = enterprise_role_command_cls,
            ) -> Any:
                _params = ctx.active_params()
                if observed_params is not None:
                    observed_params.append(_params)
                _cmd = enterprise_role_command_cls()
                return self._execute_enterprise_checked(
                    _params, lambda: _cmd.execute(_params, **_priv_kwargs)
                )

            try:
                self._with_keeper_session_refresh(_run_role_privs)
            except CapabilityError:
                raise
            except Exception as exc:
                raise CapabilityError.from_command(
                    family=rt,
                    command="enterprise-role --add-privilege/--remove-privilege",
                    exc=exc,
                    reason=f"role privilege update failed: {type(exc).__name__}: {exc}",
                    uid_ref=change.uid_ref or "",
                    next_action="verify Commander session holds the target role privileges and retry",
                ) from exc

    @staticmethod
    def _verify_enterprise_role_postcondition(
        change: Change,
        params: Any,
        payload_after: dict[str, Any],
        *,
        role_name: str,
        manifest: Any = None,
        node_uid_to_keeper_uid: Mapping[str, str] | None = None,
    ) -> tuple[str | None, list[str]]:
        """Verify declared role fields materialized per-node in ``params.enterprise``."""
        if params is None:
            return None, []
        enterprise = getattr(params, "enterprise", None)
        if not isinstance(enterprise, dict):
            return None, []
        roles = enterprise.get("roles")
        if not isinstance(roles, list) or not roles:
            return None, []

        matched_role: dict[str, Any] | None = None
        keeper_uid_str = str(change.keeper_uid or "").strip()
        for row in roles:
            if not isinstance(row, dict):
                continue
            rid = str(row.get("role_id") or "")
            if keeper_uid_str and rid == keeper_uid_str:
                matched_role = row
                break
        if matched_role is None:
            wanted = role_name.strip().casefold()
            for row in roles:
                if not isinstance(row, dict):
                    continue
                raw_data = row.get("data")
                data = raw_data if isinstance(raw_data, dict) else {}
                disp = str(data.get("displayname") or row.get("name") or "").strip().casefold()
                if wanted and disp == wanted:
                    matched_role = row
                    break
        if matched_role is None:
            return None, []

        resolved_role_id = str(matched_role.get("role_id") or "")
        missing: list[str] = []

        desired_enf = payload_after.get("enforcements")
        if isinstance(desired_enf, dict) and desired_enf:
            live_enf_map: dict[str, Any] = {}
            for row in enterprise.get("role_enforcements") or []:
                if isinstance(row, dict) and str(row.get("role_id") or "") == resolved_role_id:
                    raw_enfs = row.get("enforcements")
                    if isinstance(raw_enfs, dict):
                        live_enf_map = {str(k).lower(): v for k, v in raw_enfs.items()}
                    break
            for key, val in desired_enf.items():
                if val is None or val is False:
                    continue
                if str(key).lower() not in live_enf_map:
                    missing.append(f"enforcements.{key}")

        live_managed_by_node: dict[str, bool] = {}
        for row in enterprise.get("managed_nodes") or []:
            if isinstance(row, dict) and str(row.get("role_id") or "") == resolved_role_id:
                mn_id = row.get("managed_node_id")
                if mn_id is not None:
                    live_managed_by_node[str(mn_id).strip()] = bool(
                        row.get("cascade_node_management")
                    )

        live_privs_by_node: dict[str, set[str]] = {nid: set() for nid in live_managed_by_node}
        for row in enterprise.get("role_privileges") or []:
            if isinstance(row, dict) and str(row.get("role_id") or "") == resolved_role_id:
                mn_id = row.get("managed_node_id")
                priv = str(row.get("privilege") or "").strip().lower()
                if mn_id is not None and priv:
                    live_privs_by_node.setdefault(str(mn_id).strip(), set()).add(priv)

        manifest_role: Any = None
        if manifest is not None and change.uid_ref:
            for item in getattr(manifest, "roles", None) or []:
                if str(_row_field(item, "uid_ref") or "") == str(change.uid_ref):
                    manifest_role = item
                    break

        has_nodes_delta = "managed_node_uid_refs" in payload_after
        if has_nodes_delta:
            desired_node_refs = [
                str(ref) for ref in (payload_after.get("managed_node_uid_refs") or []) if ref
            ]
        elif manifest_role is not None:
            desired_node_refs = [
                str(ref)
                for ref in (_row_field(manifest_role, "managed_node_uid_refs") or [])
                if ref
            ]
        else:
            desired_node_refs = []

        def _post_node_id(ref: str) -> str:
            if isinstance(enterprise.get("nodes"), list):
                return _resolve_and_verify_enterprise_node_target(
                    enterprise,
                    ref,
                    manifest=manifest,
                    node_uid_to_keeper_uid=node_uid_to_keeper_uid or {},
                    uid_ref=change.uid_ref,
                )
            slug = ref.removeprefix("keeper-enterprise:nodes:")
            return slug.removeprefix("node.")

        if desired_node_refs:
            desired_node_ids = {_post_node_id(ref) for ref in desired_node_refs}
        elif not has_nodes_delta and manifest_role is None:
            desired_node_ids = set(live_managed_by_node)
        else:
            desired_node_ids = set()

        explicit_cascade_after = (
            payload_after.get("cascade_node_management")
            if "cascade_node_management" in payload_after
            else None
        )
        has_cascade_delta = isinstance(explicit_cascade_after, bool)
        has_privs_delta = "privileges" in payload_after

        desired_privs = (
            [str(p).strip().lower() for p in (payload_after.get("privileges") or []) if p]
            if has_privs_delta
            else (
                [
                    str(p).strip().lower()
                    for p in (_row_field(manifest_role, "privileges") or [])
                    if p
                ]
                if (has_nodes_delta and manifest_role is not None)
                else []
            )
        )
        before_priv_set = {
            str(p).strip().lower() for p in ((change.before or {}).get("privileges") or []) if p
        }
        removed_privs = sorted(before_priv_set - set(desired_privs)) if has_privs_delta else []

        if has_nodes_delta:
            for unexpected_nid in sorted(set(live_managed_by_node) - desired_node_ids):
                missing.append(f"managed_node_removed.{unexpected_nid}")

        for nid in sorted(desired_node_ids):
            if nid not in live_managed_by_node:
                missing.append(f"managed_node_uid_refs.{nid}")
                continue
            if has_cascade_delta and live_managed_by_node[nid] != explicit_cascade_after:
                missing.append(f"cascade_node_management.{nid}")
            node_privs = live_privs_by_node.get(nid, set())
            for priv in desired_privs:
                if priv not in node_privs:
                    missing.append(f"privileges.{nid}.{priv}")
            for priv in removed_privs:
                if priv in node_privs:
                    missing.append(f"privileges_still_present.{nid}.{priv}")

        return resolved_role_id or None, missing

    def _apply_enterprise_role_change(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        payload_after: dict[str, Any],
    ) -> ApplyOutcome:
        if change.kind is ChangeKind.DELETE:
            return self._apply_enterprise_delete(change, ctx)
        rt = change.resource_type
        is_external_role = (
            bool(payload_after.get("external")) or (change.uid_ref or "") in ctx.external_role_uids
        )
        if is_external_role:
            return outcome(
                change,
                "adopt",
                {"dry_run": ctx.dry_run, "external": True, "resource_type": rt},
            )
        role_name = str(payload_after.get("name") or change.title or change.uid_ref or "")
        node_ref = _resolve_node_ref_to_display_name(
            ctx.manifest,
            str(payload_after.get("node_uid_ref") or ""),
            node_map=ctx.node_uid_to_name,
        )
        if ctx.dry_run:
            return outcome(
                change,
                "create" if change.kind is ChangeKind.CREATE else "update",
                {"dry_run": True, "role_name": role_name},
            )
        try:
            enterprise_role_command_cls = enterprise_role_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise.v1",
                command="enterprise-role",
                exc=exc,
                reason=("keeper-enterprise.v1 role apply requires Commander EnterpriseRoleCommand"),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.enterprise.EnterpriseRoleCommand"
                ),
            ) from exc
        self._ensure_keepercommander_version_for_apply()
        is_role_create = change.kind is ChangeKind.CREATE
        role_kwargs = _build_enterprise_role_command_kwargs(
            change,
            payload_after,
            role_name=role_name,
            node_ref=node_ref,
        )
        has_core_role_mutation = is_role_create or any(
            k in role_kwargs for k in ("node", "name", "visible_below", "new_user")
        )
        observed_params: list[Any] = []
        pre_role_ids_holder: list[set[str] | None] = [None]
        role_name_folded = role_name.strip().casefold()

        def _preflight_role_update_target(target_id: str) -> None:
            api_mod = keeper_api_module()
            _params = ctx.active_params()
            if callable(getattr(api_mod, "query_enterprise", None)):
                api_mod.query_enterprise(_params)
            ent = getattr(_params, "enterprise", None)
            if not isinstance(ent, Mapping) or not isinstance(ent.get("roles"), list):
                raise CapabilityError(
                    reason="enterprise role native ID readback is unavailable",
                    uid_ref=change.uid_ref,
                )
            live_roles = ent["roles"]
            if any(
                not isinstance(r, Mapping)
                or (r.get("data") is not None and not isinstance(r.get("data"), Mapping))
                for r in live_roles
            ):
                raise CapabilityError(
                    reason="enterprise role native ID readback is unavailable",
                    uid_ref=change.uid_ref,
                )
            if not target_id:
                raise CapabilityError(
                    reason="enterprise role update requires a verified native role_id",
                    uid_ref=change.uid_ref,
                )
            if sum(str(r.get("role_id") or "").strip() == target_id for r in live_roles) != 1:
                raise CapabilityError(
                    reason=f"enterprise role native ID {target_id!r} is missing or ambiguous",
                    uid_ref=change.uid_ref,
                )
            if any(
                str(r.get("role_id") or "").strip() != target_id
                and _live_role_displayname(r).casefold() == target_id.casefold()
                for r in live_roles
            ):
                raise CapabilityError(
                    reason=f"enterprise role native ID {target_id!r} collides with another role displayname",
                    uid_ref=change.uid_ref,
                )
            _require_enterprise_ownership(
                _params,
                ctx,
                block="roles",
                keeper_uid=target_id,
                change=change,
                allow_adoption=True,
            )
            _verify_role_live_identity_and_placement(
                ent,
                target_role_id=target_id,
                change=change,
                ctx=ctx,
                payload_after=payload_after,
            )
            new_name_raw = str(payload_after.get("name") or "").strip()
            if new_name_raw:
                new_name_cf = new_name_raw.casefold()
                for r in live_roles:
                    rid = str(r.get("role_id") or "").strip()
                    if rid == target_id:
                        continue
                    rname = _live_role_displayname(r)
                    if rid and rid.casefold() == new_name_cf:
                        raise CapabilityError(
                            reason=(
                                f"refusing to rename enterprise role to {new_name_raw!r} "
                                f"colliding with existing role_id {rid!r}"
                            ),
                            uid_ref=change.uid_ref,
                        )
                    if rname and rname.casefold() == new_name_cf:
                        raise CapabilityError(
                            reason=(
                                f"refusing to rename enterprise role to {new_name_raw!r} "
                                "colliding with existing role displayname"
                            ),
                            uid_ref=change.uid_ref,
                        )

        if not is_role_create:
            update_target_id = str(change.keeper_uid or "").strip()
            self._with_keeper_session_refresh(
                lambda: _preflight_role_update_target(update_target_id)
            )
            if update_target_id in ctx.adopted_ids_by_block.get("roles", set()):
                before_map = change.before if isinstance(change.before, Mapping) else {}
                before_enfs = before_map.get("enforcements") or {}
                after_enfs = payload_after.get("enforcements") or {}
                has_enf_delta = bool(_build_enforcement_flags(after_enfs, before_enfs))
                has_priv_or_node_delta = (
                    set(str(r) for r in (payload_after.get("managed_node_uid_refs") or []))
                    != set(str(r) for r in (before_map.get("managed_node_uid_refs") or []))
                    or set(str(p).strip().lower() for p in (payload_after.get("privileges") or []))
                    != set(str(p).strip().lower() for p in (before_map.get("privileges") or []))
                    or (
                        "cascade_node_management" in payload_after
                        and bool(payload_after.get("cascade_node_management"))
                        != bool(before_map.get("cascade_node_management"))
                    )
                )
                has_attr_delta = (
                    "name" in role_kwargs
                    or (
                        "visible_below" in payload_after
                        and bool(payload_after.get("visible_below"))
                        != bool(before_map.get("visible_below"))
                    )
                    or (
                        "new_user_inherit" in payload_after
                        and bool(payload_after.get("new_user_inherit"))
                        != bool(before_map.get("new_user_inherit"))
                    )
                )
                if has_enf_delta or has_priv_or_node_delta or has_attr_delta:
                    raise CapabilityError(
                        reason=(
                            "adoption of an unmanaged enterprise_role is marker-only; "
                            "refusing privilege, enforcement, or attribute mutations during adoption"
                        ),
                        uid_ref=change.uid_ref,
                    )
                return outcome(
                    change,
                    "update",
                    {"adoption": True, "role_name": role_name},
                    keeper_uid=update_target_id,
                )

        if has_core_role_mutation:

            def _run_role_op_with_node() -> Any:
                _params = ctx.active_params()
                observed_params.append(_params)
                api_mod = keeper_api_module()
                raw_node_ref = str(payload_after.get("node_uid_ref") or "").strip()
                exec_role_kwargs = dict(role_kwargs)
                if callable(getattr(api_mod, "query_enterprise", None)):
                    api_mod.query_enterprise(_params)
                ent_cur = getattr(_params, "enterprise", None)
                if (
                    raw_node_ref
                    and isinstance(ent_cur, Mapping)
                    and isinstance(ent_cur.get("nodes"), list)
                ):
                    exec_role_kwargs["node"] = _resolve_and_verify_enterprise_node_target(
                        ent_cur,
                        raw_node_ref,
                        manifest=ctx.manifest,
                        node_uid_to_keeper_uid=ctx.node_uid_to_keeper_uid,
                        uid_ref=change.uid_ref,
                    )
                if is_role_create:
                    if not isinstance(ent_cur, Mapping) or not isinstance(
                        ent_cur.get("roles"), list
                    ):
                        raise CapabilityError(
                            reason="enterprise role native ID readback is unavailable before CREATE",
                            uid_ref=change.uid_ref,
                        )
                    live_roles_before = ent_cur["roles"]
                    if any(
                        not isinstance(r, Mapping)
                        or (r.get("data") is not None and not isinstance(r.get("data"), Mapping))
                        for r in live_roles_before
                    ):
                        raise CapabilityError(
                            reason="enterprise role native ID readback is unavailable",
                            uid_ref=change.uid_ref,
                        )
                    pre_ids = {
                        str(r.get("role_id") or "").strip()
                        for r in live_roles_before
                        if str(r.get("role_id") or "").strip()
                    }
                    pre_role_ids_holder[0] = pre_ids
                    for r in live_roles_before:
                        rid = str(r.get("role_id") or "").strip()
                        rname = _live_role_displayname(r).strip()
                        if rid and rid.casefold() == role_name_folded:
                            raise CapabilityError(
                                reason=(
                                    f"refusing to create enterprise role with name "
                                    f"{role_name!r} colliding with existing role_id {rid!r}"
                                ),
                                uid_ref=change.uid_ref,
                            )
                        if rname and rname.casefold() == role_name_folded:
                            raise CapabilityError(
                                reason=(
                                    f"refusing to create enterprise role with name "
                                    f"{role_name!r} colliding with existing role displayname"
                                ),
                                uid_ref=change.uid_ref,
                            )
                _cmd = enterprise_role_command_cls()
                res = self._execute_enterprise_checked(
                    _params, lambda: _cmd.execute(_params, **exec_role_kwargs)
                )
                if is_role_create and callable(getattr(api_mod, "query_enterprise", None)):
                    api_mod.query_enterprise(_params)
                return res

            try:
                self._with_keeper_session_refresh(_run_role_op_with_node)
            except CapabilityError:
                raise
            except Exception as exc:
                op = "create" if is_role_create else "update"
                raise CapabilityError.from_command(
                    family=rt,
                    command="enterprise-role",
                    exc=exc,
                    reason=f"Enterprise role {op} failed: {type(exc).__name__}: {exc}",
                    uid_ref=change.uid_ref or "",
                    next_action="verify Commander enterprise admin permissions, then retry",
                ) from exc

        role_target = role_name if is_role_create else str(change.keeper_uid or role_name).strip()
        if is_role_create:
            if not observed_params:
                raise CapabilityError(
                    reason="enterprise role post-CREATE readback is unavailable",
                    uid_ref=change.uid_ref,
                )
            ent_after = getattr(observed_params[-1], "enterprise", None)
            if not isinstance(ent_after, Mapping) or not isinstance(ent_after.get("roles"), list):
                raise CapabilityError(
                    reason="enterprise role post-CREATE native ID readback is unavailable",
                    uid_ref=change.uid_ref,
                )
            live_roles_after = ent_after["roles"]
            pre_ids = pre_role_ids_holder[0]
            new_matches = [
                r
                for r in live_roles_after
                if isinstance(r, Mapping)
                and (pre_ids is None or str(r.get("role_id") or "").strip() not in pre_ids)
                and _live_role_displayname(r).casefold() == role_name_folded
            ]
            if len(new_matches) != 1:
                raise CapabilityError(
                    reason=(
                        f"newly created enterprise role {role_name!r} matched "
                        f"{len(new_matches)} live roles (expected exactly 1)"
                    ),
                    uid_ref=change.uid_ref,
                )
            new_role_id = str(new_matches[0].get("role_id") or "").strip()
            if not new_role_id:
                raise CapabilityError(
                    reason=f"newly created enterprise role {role_name!r} has empty role_id",
                    uid_ref=change.uid_ref,
                )
            if any(
                isinstance(r, Mapping)
                and str(r.get("role_id") or "").strip() != new_role_id
                and _live_role_displayname(r).casefold() == new_role_id.casefold()
                for r in live_roles_after
            ):
                raise CapabilityError(
                    reason=(
                        f"newly created enterprise role ID {new_role_id!r} collides with "
                        "another role displayname"
                    ),
                    uid_ref=change.uid_ref,
                )
            if change.uid_ref:
                ctx.role_uid_to_keeper_uid[_strip_role_ref(str(change.uid_ref))] = new_role_id
            ctx.created_ids_by_block.setdefault("roles", set()).add(new_role_id)
            role_target = new_role_id
        self._apply_enterprise_role_managed_nodes_and_privileges_inline(
            change,
            ctx,
            payload_after,
            role_target=role_target,
            enterprise_role_command_cls=enterprise_role_command_cls,
            rt=rt,
            observed_params=observed_params,
        )
        self._apply_enterprise_role_enforcements_inline(
            change,
            ctx,
            payload_after,
            role_target=role_target,
            enterprise_role_command_cls=enterprise_role_command_cls,
            rt=rt,
            observed_params=observed_params,
        )
        action = "create" if is_role_create else "update"
        resolved_role_id, missing_fields = self._verify_enterprise_role_postcondition(
            change,
            observed_params[-1] if observed_params else None,
            payload_after,
            role_name=role_name,
            manifest=ctx.manifest,
            node_uid_to_keeper_uid=ctx.node_uid_to_keeper_uid,
        )
        if missing_fields:
            return mismatch_outcome(
                change,
                action,
                {
                    "role_name": role_name,
                    "unapplied_fields": missing_fields,
                    "reason": (
                        "declared enterprise_role fields did not materialize in "
                        "Commander enterprise readback: " + ", ".join(missing_fields)
                    ),
                },
                keeper_uid=resolved_role_id,
            )
        return outcome(
            change,
            action,
            {"role_name": role_name},
            keeper_uid=resolved_role_id,
        )
