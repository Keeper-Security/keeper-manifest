"""Verified native enterprise mutations, separated from resource dispatch."""

from __future__ import annotations

import io
import logging
import threading
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import Change
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import outcome
from keeper_manifest.core.redact import redact
from keeper_manifest.providers._commander_handlers._enterprise_helpers import (
    _EnterpriseApplyCtx,
    _row_field,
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
        identifier = str(
            change.keeper_uid
            or (change.before or {}).get("email" if kind == "user" else "name")
            or change.title
            or ""
        )
        if not identifier:
            raise CapabilityError(
                reason="enterprise delete requires an existing object identifier",
                uid_ref=change.uid_ref,
            )
        if kind == "node" and not ctx.dry_run:
            enterprise = getattr(ctx.active_params(), "enterprise", None)
            if not isinstance(enterprise, dict) or not isinstance(enterprise.get("nodes"), list):
                raise CapabilityError(
                    reason="node deletion requires complete child and membership readback",
                    uid_ref=change.uid_ref,
                )
            nodes = enterprise["nodes"]
            matches = [row for row in nodes if str(row.get("node_id")) == identifier]
            if len(matches) != 1 or not matches[0].get("parent_id"):
                raise CapabilityError(
                    reason="root or unverified enterprise node cannot be deleted",
                    uid_ref=change.uid_ref,
                )
            if any(str(row.get("parent_id")) == identifier for row in nodes) or any(
                str(row.get("node_id")) == identifier
                for key in ("users", "teams", "roles")
                for row in enterprise.get(key, [])
            ):
                raise CapabilityError(
                    reason="nonempty enterprise node has child objects or memberships",
                    uid_ref=change.uid_ref,
                )
        if ctx.dry_run:
            return outcome(change, "delete", {"dry_run": True, "identifier": identifier})
        self._ensure_keepercommander_version_for_apply()
        command = command_class()()

        def run_delete() -> None:
            params = ctx.active_params()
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
            has_ent_tree = isinstance(enterprise, dict) and any(
                k in enterprise for k in ("nodes", "roles", "users", "teams", "enterprise_name")
            )
            if not has_ent_tree:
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

        self._with_keeper_session_refresh(run_delete)
        return outcome(change, "delete", {"identifier": identifier})

    def _reconcile_enterprise_team_memberships(
        self, change: Change, ctx: _EnterpriseApplyCtx
    ) -> None:
        payload = change.after or {}
        declared = [field for field in ("user_uid_refs", "role_uid_refs") if field in payload]
        if not declared or ctx.dry_run:
            return
        params = ctx.active_params()
        keeper_api_module().query_enterprise(params)
        enterprise = getattr(params, "enterprise", None)
        if not isinstance(enterprise, dict):
            raise CapabilityError(
                reason="team membership requires native enterprise readback", uid_ref=change.uid_ref
            )
        target_team_uid = str(
            change.keeper_uid
            or ctx.created_team_uids.get(str(change.uid_ref or ""), "")
            or ""
        ).strip()
        if target_team_uid:
            teams = [
                row
                for row in enterprise.get("teams", [])
                if str(row.get("team_uid")) == target_team_uid
            ]
        else:
            target_name = str(payload.get("name") or change.title or "").strip()
            teams = [
                row
                for row in enterprise.get("teams", [])
                if str(row.get("name") or "").strip().casefold() == target_name.casefold()
            ]
        if len(teams) != 1:
            raise CapabilityError(
                reason="team membership target identity is ambiguous or unavailable",
                uid_ref=change.uid_ref,
            )
        team_uid = str(teams[0]["team_uid"])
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
                manifest_rows = (
                    getattr(ctx.manifest, collection, None)
                    if not isinstance(ctx.manifest, Mapping)
                    else ctx.manifest.get(collection)
                )
                declared_rows = [
                    row for row in manifest_rows or [] if _row_field(row, "uid_ref") == leaf
                ]
                label = (
                    _row_field(declared_rows[0], "email" if collection == "users" else "name")
                    if len(declared_rows) == 1
                    else leaf
                )
                matches = [
                    row
                    for row in enterprise.get(collection, [])
                    if str(row.get(id_field)) == leaf
                    or str(
                        row.get("username")
                        if collection == "users"
                        else row.get("data", {}).get("displayname") or row.get("name")
                    ).casefold()
                    == str(label).casefold()
                ]
                if len(matches) != 1:
                    raise CapabilityError(
                        reason=f"membership reference {reference!r} has no unique native identity",
                        uid_ref=change.uid_ref,
                    )
                desired_ids.add(str(matches[0][id_field]))
            current_ids = {
                str(row[join_id])
                for row in join_rows
                if str(row.get("team_uid")) == team_uid
            }
            expected[joins] = desired_ids
            if desired_ids - current_ids:
                kwargs[f"add_{option}"] = sorted(desired_ids - current_ids)
            if current_ids - desired_ids:
                kwargs[f"remove_{option}"] = sorted(current_ids - desired_ids)
        if "hide_shared_folders" in payload and "add_user" in kwargs:
            kwargs["hide_shared_folders"] = "on" if payload["hide_shared_folders"] else "off"
        if len(kwargs) == 2:
            return
        command = enterprise_team_command_class()()
        self._with_keeper_session_refresh(lambda: command.execute(params, **kwargs))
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
