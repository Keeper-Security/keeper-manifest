"""Handler for ``keeper-automator.v1`` Commander integration."""

from __future__ import annotations

import importlib
import json
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)

_RESOURCE_TYPE = "automator"
_AUTOMATOR_MODULE = "keepercommander.commands.automator"

GetKeeperParams = Callable[[], Any]
SessionRefresh = Callable[[Callable[[], Any]], Any]
EnsureCommanderVersion = Callable[[], None]


class AutomatorHandler:
    """Commander discovery and apply for Automator rows."""

    def __init__(
        self,
        *,
        get_keeper_params: GetKeeperParams,
        with_keeper_session_refresh: SessionRefresh,
        ensure_keepercommander_version_for_apply: EnsureCommanderVersion = (
            _ensure_keepercommander_version_for_apply
        ),
    ) -> None:
        self._get_keeper_params = get_keeper_params
        self._with_keeper_session_refresh = with_keeper_session_refresh
        self._ensure_keepercommander_version_for_apply = ensure_keepercommander_version_for_apply

    def discover_automators(self) -> list[dict[str, Any]]:
        """Return Commander ``automator list --format json`` rows."""
        try:
            module = importlib.import_module(_AUTOMATOR_MODULE)
            automator_list_command = getattr(module, "AutomatorListCommand")
        except (ImportError, AttributeError) as exc:
            raise CapabilityError.from_command(
                family="keeper-automator.v1",
                command="AutomatorListCommand",
                reason="keeper-automator.v1 discovery requires AutomatorListCommand",
                next_action=(
                    "upgrade keepercommander to a release that provides "
                    "keepercommander.commands.automator.AutomatorListCommand"
                ),
                exc=exc,
            ) from exc

        def _run_list() -> Any:
            return automator_list_command().execute(self._get_keeper_params(), format="json")

        try:
            result = self._with_keeper_session_refresh(_run_list)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-automator.v1",
                command="AutomatorListCommand",
                reason=f"automator list failed: {type(exc).__name__}: {exc}",
                resource_type=_RESOURCE_TYPE,
                next_action="verify Commander enterprise admin permissions, then retry",
                exc=exc,
            ) from exc
        return _normalise_list_result(result)

    def apply_automator_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply automator CREATE/UPDATE/DELETE rows via Commander."""
        changes = _automator_plan_changes(plan)
        outcomes: list[ApplyOutcome] = []
        for change in changes:
            if change.kind in (ChangeKind.NOOP, ChangeKind.SKIP):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid or "",
                        action="noop",
                        details={"dry_run": dry_run, "skipped": change.kind.value},
                    )
                )
                continue
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid or "",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            if change.kind is ChangeKind.CREATE:
                outcomes.append(self.apply_automator_create(change, dry_run=dry_run))
                continue
            if change.kind is ChangeKind.UPDATE:
                outcomes.append(self.apply_automator_update(change, dry_run=dry_run))
                continue
            if change.kind is ChangeKind.DELETE:
                outcomes.append(self.apply_automator_delete(change, dry_run=dry_run))
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="noop",
                    details={"skipped": change.kind.value, "dry_run": dry_run},
                )
            )
        return outcomes

    def apply_automator_create(
        self,
        change: Change,
        *,
        dry_run: bool,
    ) -> ApplyOutcome:
        payload = dict(change.after or {})
        name = str(payload.get("name") or change.title or change.uid_ref or "")
        node_id = payload.get("node_id")
        url = payload.get("url")
        skills = list(payload.get("skills") or [])
        enabled = bool(payload.get("enabled", True))
        if dry_run:
            return ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid="",
                action="create",
                details={"dry_run": True, "name": name, "node_id": node_id},
            )
        self._ensure_keepercommander_version_for_apply()
        self._run_command(
            command_name="AutomatorCreateCommand",
            kwargs={"name": name, "node": str(node_id)},
            change=change,
            failure_label="keeper-automator.v1 create",
        )
        if url or skills:
            edit_kwargs: dict[str, Any] = {"target": name}
            if url:
                edit_kwargs["url"] = url
            if skills:
                edit_kwargs["skill"] = skills
            self._run_command(
                command_name="AutomatorEditCommand",
                kwargs=edit_kwargs,
                change=change,
                failure_label="keeper-automator.v1 edit after create",
            )
        if not enabled:
            self._run_command(
                command_name="AutomatorActionCommand",
                kwargs={"target": name, "action": "disable"},
                change=change,
                failure_label="keeper-automator.v1 disable after create",
            )
        return ApplyOutcome(
            uid_ref=change.uid_ref or "",
            keeper_uid="",
            action="create",
            details={"name": name, "node_id": node_id},
        )

    def apply_automator_update(
        self,
        change: Change,
        *,
        dry_run: bool,
    ) -> ApplyOutcome:
        payload = dict(change.after or {})
        keeper_uid = str(change.keeper_uid or "")
        target = keeper_uid or str(payload.get("name") or change.title or change.uid_ref or "")
        url = payload.get("url")
        skills = list(payload.get("skills") or [])
        enabled_desired = bool(payload.get("enabled", True))
        enabled_live = bool((change.before or {}).get("enabled", True))
        if dry_run:
            return ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid=keeper_uid,
                action="update",
                details={"dry_run": True, "target": target},
            )
        self._ensure_keepercommander_version_for_apply()
        edit_kwargs: dict[str, Any] = {"target": target}
        if url:
            edit_kwargs["url"] = url
        if skills:
            edit_kwargs["skill"] = skills
        if len(edit_kwargs) > 1:
            self._run_command(
                command_name="AutomatorEditCommand",
                kwargs=edit_kwargs,
                change=change,
                failure_label="keeper-automator.v1 edit",
            )
        if enabled_desired != enabled_live:
            action = "enable" if enabled_desired else "disable"
            self._run_command(
                command_name="AutomatorActionCommand",
                kwargs={"target": target, "action": action},
                change=change,
                failure_label=f"keeper-automator.v1 {action}",
            )
        return ApplyOutcome(
            uid_ref=change.uid_ref or "",
            keeper_uid=keeper_uid,
            action="update",
            details={"target": target},
        )

    def apply_automator_delete(
        self,
        change: Change,
        *,
        dry_run: bool,
    ) -> ApplyOutcome:
        keeper_uid = str(change.keeper_uid or "")
        target = keeper_uid or str((change.before or {}).get("name") or change.uid_ref or "")
        if dry_run:
            return ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid=keeper_uid,
                action="delete",
                details={"dry_run": True, "target": target},
            )
        self._ensure_keepercommander_version_for_apply()
        self._run_command(
            command_name="AutomatorDeleteCommand",
            kwargs={"target": target, "force": True},
            change=change,
            failure_label="keeper-automator.v1 delete",
        )
        return ApplyOutcome(
            uid_ref=change.uid_ref or "",
            keeper_uid=keeper_uid,
            action="delete",
            details={"target": target},
        )

    def _run_command(
        self,
        *,
        command_name: str,
        kwargs: dict[str, Any],
        change: Change,
        failure_label: str,
    ) -> Any:
        return _run_command(
            get_keeper_params=self._get_keeper_params,
            with_keeper_session_refresh=self._with_keeper_session_refresh,
            command_name=command_name,
            kwargs=kwargs,
            change=change,
            failure_label=failure_label,
        )


def _automator_plan_changes(plan: Plan) -> list[Change]:
    ordered = plan.ordered()
    seen = {id(change) for change in ordered}
    return ordered + [change for change in plan.changes if id(change) not in seen]


def _normalise_list_result(result: Any) -> list[dict[str, Any]]:
    if isinstance(result, str):
        text = result.strip()
        if not text:
            return []
        try:
            parsed: Any = json.loads(text)
        except ValueError:
            return []
    else:
        parsed = result

    if isinstance(parsed, Mapping):
        for key in ("automators", "rows", "result"):
            rows = parsed.get(key)
            if isinstance(rows, Sequence) and not isinstance(rows, str | bytes | bytearray):
                return [_normalise_row(r) for r in rows if isinstance(r, Mapping)]
        return []
    if isinstance(parsed, Sequence) and not isinstance(parsed, str | bytes | bytearray):
        return [_normalise_row(r) for r in parsed if isinstance(r, Mapping)]
    return []


def _normalise_row(row: Any) -> dict[str, Any]:
    if not isinstance(row, Mapping):
        return {}
    automator_id = (
        row.get("automator_id") or row.get("automatorId") or row.get("id") or row.get("uid")
    )
    node_id = row.get("node_id") or row.get("nodeId")
    name = row.get("name") or ""
    skills_raw = row.get("skills") or row.get("automatorSkills") or []
    skills: list[str] = []
    skill_aliases = {
        "device approval": "device",
        "team approval": "team",
        "team for user approval": "team_for_user",
        "device": "device",
        "team": "team",
        "team_for_user": "team_for_user",
        "device_approval": "device",
        "team_approval": "team",
        "team_for_user_approval": "team_for_user",
    }
    for item in skills_raw:
        if isinstance(item, str):
            alias = skill_aliases.get(item.strip().lower(), item.strip().lower())
            if alias:
                skills.append(alias)
        elif isinstance(item, Mapping):
            skill_type = (
                str(item.get("skillType") or item.get("skill_type") or item.get("name") or "")
                .strip()
                .lower()
            )
            alias = skill_aliases.get(skill_type, skill_type)
            if alias:
                skills.append(alias)
    return {
        "automator_id": str(automator_id or ""),
        "name": str(name),
        "node_id": int(node_id) if node_id is not None else 0,
        "url": row.get("url"),
        "enabled": bool(row.get("enabled", True)),
        "skills": sorted(set(skills)),
    }


def _run_command(
    *,
    get_keeper_params: GetKeeperParams,
    with_keeper_session_refresh: SessionRefresh,
    command_name: str,
    kwargs: dict[str, Any],
    change: Change,
    failure_label: str,
) -> Any:
    try:
        module = importlib.import_module(_AUTOMATOR_MODULE)
        command_cls = getattr(module, command_name)
    except (ImportError, AttributeError) as exc:
        raise CapabilityError.from_command(
            family="keeper-automator.v1",
            command=command_name,
            reason=f"{failure_label} requires Commander {_AUTOMATOR_MODULE}.{command_name}",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action=(
                "upgrade keepercommander to a release that provides "
                f"keepercommander.commands.automator.{command_name}"
            ),
            exc=exc,
        ) from exc

    def _run() -> Any:
        return command_cls().execute(get_keeper_params(), **kwargs)

    try:
        return with_keeper_session_refresh(_run)
    except CapabilityError:
        raise
    except Exception as exc:
        raise CapabilityError.from_command(
            family="keeper-automator.v1",
            command=command_name,
            reason=f"{failure_label} failed: {type(exc).__name__}: {exc}",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="verify Commander enterprise admin permissions, then retry",
            exc=exc,
        ) from exc


__all__ = [
    "AutomatorHandler",
    "_AUTOMATOR_MODULE",
    "_RESOURCE_TYPE",
    "_automator_plan_changes",
    "_normalise_list_result",
    "_normalise_row",
    "_run_command",
    "importlib",
]
