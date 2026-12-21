"""Handler for ``keeper-automator.v1`` Commander integration."""

from __future__ import annotations

import importlib
import json
import sys
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.automation.models_automator import normalise_automator_id
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import (
    noop_outcome,
    outcome,
    reason_conflict_outcome,
    skipped_kind_outcome,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_enterprise_session_queried,
    _ensure_keepercommander_version_for_apply,
)

_RESOURCE_TYPE = "automator"
_AUTOMATOR_MODULE = "keepercommander.commands.automator"
_ENTERPRISE_PREREQ_MODULE = "keepercommander.commands.enterprise"

GetKeeperParams = Callable[[], Any]
SessionRefresh = Callable[[Callable[[], Any]], Any]
EnsureCommanderVersion = Callable[[], None]


def _load_automator_command_class(
    command_name: str,
    *,
    failure_label: str = "keeper-automator.v1",
    uid_ref: str = "",
    resource_type: str | None = None,
) -> Any:
    """Resolve an Automator command class safely on cold Python processes.

    ``keepercommander.commands.automator`` and ``keepercommander.commands.enterprise``
    import one another at module import time. Importing ``enterprise`` first when
    ``automator`` is not yet in ``sys.modules`` avoids cold-process circular
    ``ImportError`` failures while leaving ``sys.modules`` test stubs untouched.
    """
    if _AUTOMATOR_MODULE not in sys.modules:
        try:
            importlib.import_module(_ENTERPRISE_PREREQ_MODULE)
        except ImportError:
            pass

    try:
        module = importlib.import_module(_AUTOMATOR_MODULE)
    except ImportError as exc:
        raise CapabilityError.from_command(
            family="keeper-automator.v1",
            command=command_name,
            reason=f"{failure_label} could not import {_AUTOMATOR_MODULE}: {type(exc).__name__}: {exc}",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action=(
                "verify keepercommander installation and dependencies so "
                f"{_AUTOMATOR_MODULE}.{command_name} can be imported"
            ),
            exc=exc,
        ) from exc

    command_cls = getattr(module, command_name, None)
    if command_cls is None:
        raise CapabilityError.from_command(
            family="keeper-automator.v1",
            command=command_name,
            reason=f"Commander module {_AUTOMATOR_MODULE!r} does not expose {command_name}",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action=(
                "upgrade keepercommander to a release that provides "
                f"keepercommander.commands.automator.{command_name}"
            ),
        )
    return command_cls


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
        automator_list_command = _load_automator_command_class(
            "AutomatorListCommand",
            failure_label="keeper-automator.v1 discovery",
        )

        def _run_list() -> Any:
            params = self._get_keeper_params()
            _ensure_enterprise_session_queried(params)
            return automator_list_command().execute(params, format="json")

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
        rows = _normalise_list_result(result)
        _reject_ambiguous_live_automators(rows)
        return rows

    def apply_automator_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply automator CREATE/UPDATE/DELETE rows via Commander."""
        changes = _automator_plan_changes(plan)
        if (
            not dry_run
            and any(change.kind is ChangeKind.DELETE for change in changes)
            and getattr(plan, "allow_delete", False) is not True
        ):
            raise CapabilityError.from_command(
                family="keeper-automator.v1",
                reason="keeper-automator.v1 DELETE requires explicit allow_delete=True",
                resource_type=_RESOURCE_TYPE,
                next_action="re-plan with allow_delete=True before deleting automators",
            )
        outcomes: list[ApplyOutcome] = []
        for change in changes:
            if change.kind in (ChangeKind.NOOP, ChangeKind.SKIP):
                outcomes.append(skipped_kind_outcome(change, dry_run))
                continue
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(reason_conflict_outcome(change))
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
                noop_outcome(change, {"skipped": change.kind.value, "dry_run": dry_run})
            )
        return outcomes

    def apply_automator_create(
        self,
        change: Change,
        *,
        dry_run: bool,
    ) -> ApplyOutcome:
        payload = dict(change.after or {})
        if payload.get("automator_id") is not None:
            raise CapabilityError.from_command(
                family="keeper-automator.v1",
                command="AutomatorCreateCommand",
                reason="keeper-automator.v1 CREATE must not carry an existing automator_id pin",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="remove automator_id for new automators or re-plan against live state",
            )
        name = str(payload.get("name") or change.title or change.uid_ref or "").strip()
        if not name:
            raise CapabilityError.from_command(
                family="keeper-automator.v1",
                command="AutomatorCreateCommand",
                reason="keeper-automator.v1 CREATE requires a non-empty name",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="set automators[].name before applying",
            )
        node_id = payload.get("node_id")
        url = payload.get("url")
        skills = list(payload.get("skills") or [])
        enabled = bool(payload.get("enabled", True))
        if dry_run:
            return outcome(change, "create", {"dry_run": True, "name": name, "node_id": node_id})
        self._ensure_keepercommander_version_for_apply()
        create_kwargs: dict[str, Any] = {"name": name}
        if node_id is not None:
            create_kwargs["node"] = str(node_id)

        create_cmd_cls = _load_automator_command_class(
            "AutomatorCreateCommand",
            failure_label="keeper-automator.v1 create",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
        )
        list_cmd_cls = _optional_automator_command_class("AutomatorListCommand")
        edit_cmd_cls = (
            _load_automator_command_class(
                "AutomatorEditCommand",
                failure_label="keeper-automator.v1 edit after create",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
            )
            if (url or skills)
            else None
        )
        action_cmd_cls = (
            _load_automator_command_class(
                "AutomatorActionCommand",
                failure_label="keeper-automator.v1 disable after create",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
            )
            if not enabled
            else None
        )

        started = False

        def _run_create_flow() -> str:
            nonlocal started
            if started:
                raise CapabilityError.from_command(
                    family="keeper-automator.v1",
                    command="AutomatorCreateCommand",
                    reason="automator create result is uncertain; automatic replay refused",
                    uid_ref=change.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action="inspect live automators and re-plan before retrying",
                )
            params = self._get_keeper_params()
            _ensure_enterprise_session_queried(params)
            prior_ids: set[str] = set()
            if list_cmd_cls is not None:
                before_rows = _normalise_list_result(list_cmd_cls().execute(params, format="json"))
                _reject_ambiguous_live_automators(before_rows)
                if any(
                    str(row.get("name") or "").strip().casefold() == name.casefold()
                    for row in before_rows
                ):
                    raise CapabilityError.from_command(
                        family="keeper-automator.v1",
                        command="AutomatorCreateCommand",
                        reason=f"automator name {name!r} already exists; re-plan before creating",
                        uid_ref=change.uid_ref or "",
                        resource_type=change.resource_type,
                        next_action="pin automator_id to manage the existing automator or choose a unique name",
                    )
                prior_ids = {
                    str(row["automator_id"]) for row in before_rows if row.get("automator_id")
                }

            started = True
            created_res = create_cmd_cls().execute(params, **create_kwargs)
            created_uid = ""
            if isinstance(created_res, Mapping):
                raw_id = (
                    created_res.get("automator_id")
                    or created_res.get("automatorId")
                    or created_res.get("id")
                    or created_res.get("uid")
                )
                parsed_id = normalise_automator_id(raw_id)
                if parsed_id is not None and str(parsed_id) not in prior_ids:
                    created_uid = str(parsed_id)

            if list_cmd_cls is not None:
                after_rows = _normalise_list_result(list_cmd_cls().execute(params, format="json"))
                _reject_ambiguous_live_automators(after_rows)
                candidates = [
                    row
                    for row in after_rows
                    if row.get("automator_id")
                    and row["automator_id"] not in prior_ids
                    and str(row.get("name") or "").strip().casefold() == name.casefold()
                ]
                if created_uid:
                    if after_rows and not any(
                        row.get("automator_id") == created_uid for row in after_rows
                    ):
                        raise CapabilityError.from_command(
                            family="keeper-automator.v1",
                            command="AutomatorCreateCommand",
                            reason="created automator ID was not observed in post-create readback",
                            uid_ref=change.uid_ref or "",
                            resource_type=change.resource_type,
                            next_action="inspect live automators and re-plan",
                        )
                elif len(candidates) == 1:
                    created_uid = str(candidates[0]["automator_id"])

            if not created_uid and (edit_cmd_cls is not None or action_cmd_cls is not None):
                raise CapabilityError.from_command(
                    family="keeper-automator.v1",
                    command="AutomatorCreateCommand",
                    reason=(
                        "automator created without verifiable native automator_id; "
                        "refusing post-create name targeting"
                    ),
                    uid_ref=change.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action="discover the created automator_id, pin it in the manifest, and re-plan",
                )
            if not created_uid and list_cmd_cls is not None:
                raise CapabilityError.from_command(
                    family="keeper-automator.v1",
                    command="AutomatorCreateCommand",
                    reason="automator create readback did not return a unique new automator_id",
                    uid_ref=change.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action="inspect live automators and re-plan before retrying",
                )

            if edit_cmd_cls is not None:
                if list_cmd_cls is not None:
                    _verify_live_automator_target(
                        list_cmd_cls,
                        params,
                        target_id=created_uid,
                        change=change,
                        command_name="AutomatorEditCommand",
                    )
                edit_kwargs: dict[str, Any] = {"target": created_uid, "name": name}
                if url:
                    edit_kwargs["url"] = url
                if skills:
                    edit_kwargs["skill"] = skills
                edit_cmd_cls().execute(params, **edit_kwargs)

            if action_cmd_cls is not None:
                if list_cmd_cls is not None:
                    _verify_live_automator_target(
                        list_cmd_cls,
                        params,
                        target_id=created_uid,
                        change=change,
                        command_name="AutomatorActionCommand",
                    )
                action_cmd_cls().execute(params, target=created_uid, action="disable")

            return created_uid

        try:
            created_uid = self._with_keeper_session_refresh(_run_create_flow)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-automator.v1",
                command="AutomatorCreateCommand",
                reason=f"keeper-automator.v1 create failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="verify Commander enterprise admin permissions, then retry",
                exc=exc,
            ) from exc
        return outcome(change, "create", {"name": name, "node_id": node_id}, keeper_uid=created_uid)

    def apply_automator_update(
        self,
        change: Change,
        *,
        dry_run: bool,
    ) -> ApplyOutcome:
        payload = dict(change.after or {})
        target_id = _require_verified_automator_update_id(change, payload)
        desired_name = str(payload.get("name") or change.title or "").strip()
        before_name = str((change.before or {}).get("name") or "").strip()
        url = payload.get("url")
        skills = list(payload.get("skills") or [])
        enabled_desired = bool(payload.get("enabled", True))
        enabled_live = bool((change.before or {}).get("enabled", True))
        if dry_run:
            return outcome(
                change, "update", {"dry_run": True, "target": target_id}, keeper_uid=target_id
            )
        self._ensure_keepercommander_version_for_apply()

        edit_kwargs: dict[str, Any] = {"target": target_id}
        if desired_name and desired_name != before_name:
            edit_kwargs["name"] = desired_name
        elif "url" in payload or "skills" in payload:
            # Commander AutomatorEditCommand accesses kwargs['name'] unconditionally!
            edit_kwargs["name"] = desired_name or before_name or None
        if url:
            edit_kwargs["url"] = url
        if skills:
            edit_kwargs["skill"] = skills
        needs_edit = bool(url or skills or (desired_name and desired_name != before_name))
        needs_action = enabled_desired != enabled_live

        edit_cmd_cls = (
            _load_automator_command_class(
                "AutomatorEditCommand",
                failure_label="keeper-automator.v1 edit",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
            )
            if needs_edit
            else None
        )
        action_cmd_cls = (
            _load_automator_command_class(
                "AutomatorActionCommand",
                failure_label="keeper-automator.v1 action",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
            )
            if needs_action
            else None
        )
        list_cmd_cls = _load_automator_command_class(
            "AutomatorListCommand",
            failure_label="keeper-automator.v1 target preflight",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
        )
        started = False

        def _run_update_flow() -> None:
            nonlocal started
            if started:
                raise CapabilityError.from_command(
                    family="keeper-automator.v1",
                    command="AutomatorEditCommand",
                    reason="automator update result is uncertain; automatic replay refused",
                    uid_ref=change.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action="inspect live automators and re-plan before retrying",
                )
            params = self._get_keeper_params()
            _ensure_enterprise_session_queried(params)
            _verify_live_automator_target(
                list_cmd_cls,
                params,
                target_id=target_id,
                change=change,
                command_name="AutomatorEditCommand",
                desired_name=desired_name or None,
            )
            started = True
            if edit_cmd_cls is not None:
                edit_cmd_cls().execute(params, **edit_kwargs)
            if action_cmd_cls is not None:
                if edit_cmd_cls is not None:
                    _verify_live_automator_target(
                        list_cmd_cls,
                        params,
                        target_id=target_id,
                        change=change,
                        command_name="AutomatorActionCommand",
                    )
                action = "enable" if enabled_desired else "disable"
                action_cmd_cls().execute(params, target=target_id, action=action)

        try:
            self._with_keeper_session_refresh(_run_update_flow)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-automator.v1",
                command="AutomatorEditCommand",
                reason=f"keeper-automator.v1 update failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="verify Commander enterprise admin permissions, then retry",
                exc=exc,
            ) from exc
        return outcome(change, "update", {"target": target_id}, keeper_uid=target_id)

    def apply_automator_delete(
        self,
        change: Change,
        *,
        dry_run: bool,
    ) -> ApplyOutcome:
        target_id = _require_verified_automator_delete_id(change)
        if dry_run:
            return outcome(
                change, "delete", {"dry_run": True, "target": target_id}, keeper_uid=target_id
            )
        self._ensure_keepercommander_version_for_apply()
        delete_cmd_cls = _load_automator_command_class(
            "AutomatorDeleteCommand",
            failure_label="keeper-automator.v1 delete",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
        )
        list_cmd_cls = _load_automator_command_class(
            "AutomatorListCommand",
            failure_label="keeper-automator.v1 delete preflight",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
        )
        started = False

        def _run_delete_flow() -> None:
            nonlocal started
            if started:
                raise CapabilityError.from_command(
                    family="keeper-automator.v1",
                    command="AutomatorDeleteCommand",
                    reason="automator delete result is uncertain; automatic replay refused",
                    uid_ref=change.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action="inspect live automators and re-plan before retrying",
                )
            params = self._get_keeper_params()
            _ensure_enterprise_session_queried(params)
            _verify_live_automator_target(
                list_cmd_cls,
                params,
                target_id=target_id,
                change=change,
                command_name="AutomatorDeleteCommand",
            )
            started = True
            delete_cmd_cls().execute(params, target=target_id, force=True)
            after_rows = _normalise_list_result(list_cmd_cls().execute(params, format="json"))
            if any(row.get("automator_id") == target_id for row in after_rows):
                raise CapabilityError.from_command(
                    family="keeper-automator.v1",
                    command="AutomatorDeleteCommand",
                    reason="automator delete readback failed: target automator_id is still present",
                    uid_ref=change.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action="inspect live automators and verify admin delete permissions",
                )

        try:
            self._with_keeper_session_refresh(_run_delete_flow)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-automator.v1",
                command="AutomatorDeleteCommand",
                reason=f"keeper-automator.v1 delete failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="verify Commander enterprise admin permissions, then retry",
                exc=exc,
            ) from exc
        return outcome(change, "delete", {"target": target_id}, keeper_uid=target_id)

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


def _optional_automator_command_class(command_name: str) -> Any | None:
    try:
        return _load_automator_command_class(command_name)
    except CapabilityError:
        return None


def _reject_ambiguous_live_automators(rows: Sequence[Mapping[str, Any]]) -> None:
    seen_ids: set[str] = set()
    seen_names: set[str] = set()
    for row in rows:
        aid = str(row.get("automator_id") or "")
        if not aid:
            raise CapabilityError.from_command(
                family="keeper-automator.v1",
                command="AutomatorListCommand",
                reason="live automator row is missing a valid positive numeric automator_id",
                resource_type=_RESOURCE_TYPE,
                next_action="inspect Commander automator list output before planning or applying",
            )
        if aid in seen_ids:
            raise CapabilityError.from_command(
                family="keeper-automator.v1",
                command="AutomatorListCommand",
                reason=f"duplicate live automator_id {aid!r}; discovery is ambiguous",
                resource_type=_RESOURCE_TYPE,
                next_action="resolve duplicate automator IDs before planning or applying",
            )
        seen_ids.add(aid)
        name_folded = str(row.get("name") or "").strip().casefold()
        if name_folded:
            if name_folded in seen_names:
                raise CapabilityError.from_command(
                    family="keeper-automator.v1",
                    command="AutomatorListCommand",
                    reason="duplicate case-insensitive automator names; target selection is ambiguous",
                    resource_type=_RESOURCE_TYPE,
                    next_action="resolve duplicate automator names in Keeper Admin Console before applying",
                )
            seen_names.add(name_folded)


def _require_verified_automator_update_id(change: Change, payload: Mapping[str, Any]) -> str:
    pin = payload.get("automator_id")
    parsed_pin = normalise_automator_id(pin) if type(pin) is int else None
    parsed_keeper_uid = normalise_automator_id(change.keeper_uid)
    if parsed_pin is None or parsed_keeper_uid is None or parsed_pin != parsed_keeper_uid:
        raise CapabilityError.from_command(
            family="keeper-automator.v1",
            command="AutomatorEditCommand",
            reason=(
                "keeper-automator.v1 UPDATE requires an explicit positive integer automator_id "
                "matching the planned keeper_uid; name targeting is refused"
            ),
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="pin automator_id in the manifest, re-plan, and retry",
        )
    return str(parsed_pin)


def _require_verified_automator_delete_id(change: Change) -> str:
    parsed_keeper_uid = normalise_automator_id(change.keeper_uid)
    if parsed_keeper_uid is None:
        raise CapabilityError.from_command(
            family="keeper-automator.v1",
            command="AutomatorDeleteCommand",
            reason=(
                "keeper-automator.v1 DELETE requires a verified positive numeric keeper_uid; "
                "name targeting is refused"
            ),
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="re-discover live automators so change.keeper_uid carries automator_id",
        )
    return str(parsed_keeper_uid)


def _verify_live_automator_target(
    list_cmd_cls: Any,
    params: Any,
    *,
    target_id: str,
    change: Change,
    command_name: str,
    desired_name: str | None = None,
) -> dict[str, Any]:
    rows = _normalise_list_result(list_cmd_cls().execute(params, format="json"))
    _reject_ambiguous_live_automators(rows)
    matches = [row for row in rows if row.get("automator_id") == target_id]
    if len(matches) != 1:
        raise CapabilityError.from_command(
            family="keeper-automator.v1",
            command=command_name,
            reason=f"planned automator_id {target_id!r} is missing or ambiguous in live readback",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="re-discover live automators and re-plan before applying",
        )
    if any(
        row.get("automator_id") != target_id
        and str(row.get("name") or "").strip().casefold() == target_id.casefold()
        for row in rows
    ):
        raise CapabilityError.from_command(
            family="keeper-automator.v1",
            command=command_name,
            reason=(
                f"planned automator_id {target_id!r} collides with another automator's name "
                "in Commander lookup"
            ),
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="rename colliding automators in Keeper Admin Console before applying",
        )
    if desired_name and any(
        row.get("automator_id") != target_id
        and str(row.get("name") or "").strip().casefold() == desired_name.strip().casefold()
        for row in rows
    ):
        raise CapabilityError.from_command(
            family="keeper-automator.v1",
            command=command_name,
            reason=f"automator rename to {desired_name!r} would collide with an existing automator",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="choose a unique automator name before applying",
        )
    return matches[0]


def _normalise_row(row: Any) -> dict[str, Any]:
    if not isinstance(row, Mapping):
        return {}
    raw_id = row.get("automator_id") or row.get("automatorId") or row.get("id") or row.get("uid")
    parsed_id = normalise_automator_id(raw_id)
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
        "automator_id": str(parsed_id) if parsed_id is not None else "",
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
    command_cls = _load_automator_command_class(
        command_name,
        failure_label=failure_label,
        uid_ref=change.uid_ref or "",
        resource_type=change.resource_type,
    )

    def _run() -> Any:
        params = get_keeper_params()
        _ensure_enterprise_session_queried(params)
        return command_cls().execute(params, **kwargs)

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
    "_AUTOMATOR_MODULE",
    "_RESOURCE_TYPE",
    "AutomatorHandler",
    "_automator_plan_changes",
    "_load_automator_command_class",
    "_normalise_list_result",
    "_normalise_row",
    "_run_command",
    "importlib",
]
