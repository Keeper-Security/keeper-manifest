"""EPM policy discovery helpers for the workflow/EPM Commander mixin.

This module keeps Commander PEDM row parsing and manifest-shape normalization
away from the apply-heavy mixin. It is internal implementation detail only.
"""

from __future__ import annotations

import contextlib
import io
import json
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.epm import (
    _epm_dry_run_outcome,
    _epm_policy_kwargs,
    _epm_policy_target,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
    _hydrate_enterprise_session,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_command import (
    _run_commander_verb,
)
from keeper_manifest.providers.commander_cli import _plan_changes, _source_dict

_EPM_COMMAND_MODULE = "keepercommander.commands.pedm.pedm_admin"
_UPGRADE_KEEPERCOMMANDER = (
    "upgrade keepercommander to 18.0.0+ and verify Commander session permissions"
)


def _hydrate_pedm_session(params: Any) -> None:
    """Ensure ``params.enterprise`` is loaded before PEDM admin commands."""
    _hydrate_enterprise_session(params)


def _epm_policy_rows_from_output(result: Any, stdout: str) -> list[dict[str, Any]]:
    raw = stdout.strip()
    if not raw and result is not None:
        if isinstance(result, str):
            raw = result.strip()
        elif isinstance(result, list):
            return [dict(row) for row in result if isinstance(row, Mapping)]
        elif isinstance(result, Mapping):
            rows = result.get("policies") or result.get("policy") or result.get("rows")
            if isinstance(rows, list):
                return [dict(row) for row in rows if isinstance(row, Mapping)]
            raise CapabilityError(
                reason="Commander PedmPolicyListCommand returned non-list JSON object",
                resource_type="epm_policy",
                next_action="run `pam action pedm policy list --format json` and verify output",
            )
        else:
            raw = json.dumps(result)
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise CapabilityError(
            reason=f"Commander PedmPolicyListCommand returned non-JSON output: {exc.msg}",
            resource_type="epm_policy",
            next_action="run `pam action pedm policy list --format json` and verify Commander 18.0.0+",
            context={"stdout": raw[:500]},
        ) from exc
    if isinstance(parsed, list):
        return [dict(row) for row in parsed if isinstance(row, Mapping)]
    if isinstance(parsed, Mapping):
        rows = parsed.get("policies") or parsed.get("policy") or parsed.get("rows")
        if isinstance(rows, list):
            return [dict(row) for row in rows if isinstance(row, Mapping)]
    raise CapabilityError(
        reason="Commander PedmPolicyListCommand returned JSON without a policy row list",
        resource_type="epm_policy",
        next_action="run `pam action pedm policy list --format json` and verify Commander 18.0.0+",
    )


def _epm_desired_policy_uids_by_name(manifest_source: Any) -> dict[str, str]:
    data = _source_dict(manifest_source)
    policies = data.get("policies") or []
    out: dict[str, str] = {}
    if not isinstance(policies, list):
        return out
    for row in policies:
        if not isinstance(row, Mapping):
            continue
        name = row.get("name")
        if name in (None, ""):
            continue
        uid_ref = row.get("uid_ref") or name
        out[str(name)] = str(uid_ref)
    return out


def _epm_split_list(value: Any) -> list[str]:
    if value in (None, ""):
        return []
    if isinstance(value, list):
        out: list[str] = []
        for item in value:
            for nested in _epm_split_list(item):
                if nested not in out:
                    out.append(nested)
        return out
    text = str(value).replace("\n", ",")
    out = []
    for item in text.split(","):
        stripped = item.strip()
        if stripped and stripped not in out:
            out.append(stripped)
    return out


def _epm_row_value(row: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        value = row.get(key)
        if value not in (None, ""):
            return value
    return None


def _epm_controls_from_row(row: Mapping[str, Any]) -> list[str]:
    raw = _epm_row_value(row, "control", "controls", "Controls")
    controls: list[str] = []
    for item in _epm_split_list(raw):
        value = item.strip().replace("-", "_").lower()
        if value == "elevate":
            value = "allow"
        if value and value not in controls:
            controls.append(value)
    return controls


def _epm_elevation_type_from_row(row: Mapping[str, Any]) -> str:
    controls = set(_epm_controls_from_row(row))
    if "approval" in controls:
        return "approval"
    if "deny" in controls or "denied" in controls:
        return "denied"
    return "auto"


def _epm_policy_uid_ref(row: Mapping[str, Any], desired_by_name: Mapping[str, str]) -> str:
    name = _epm_row_value(row, "policy_name", "name", "PolicyName")
    if name not in (None, "") and str(name) in desired_by_name:
        return desired_by_name[str(name)]
    uid = _epm_row_value(row, "uid_ref", "policy_uid", "policy", "keeper_uid", "id")
    if uid not in (None, ""):
        return str(uid)
    if name not in (None, ""):
        return str(name)
    return "unknown-epm-policy"


def _epm_policy_row_for_manifest(
    row: Mapping[str, Any],
    *,
    desired_by_name: Mapping[str, str],
) -> dict[str, Any]:
    name = _epm_row_value(row, "policy_name", "name", "PolicyName")
    uid = _epm_row_value(row, "policy_uid", "policy", "keeper_uid", "id")
    out: dict[str, Any] = {
        "uid_ref": _epm_policy_uid_ref(row, desired_by_name),
        "name": str(name or uid or "unknown EPM policy"),
        "elevation_type": _epm_elevation_type_from_row(row),
        "target_users": _epm_split_list(_epm_row_value(row, "users", "user_filter", "UserCheck")),
        "target_groups": _epm_split_list(
            _epm_row_value(row, "groups", "collections", "Collections")
        ),
        "application_patterns": _epm_split_list(
            _epm_row_value(row, "applications", "app_filter", "ApplicationCheck")
        ),
    }
    if uid not in (None, ""):
        out["keeper_uid"] = str(uid)
    return out


def _epm_policy_row_for_policy_manifest(
    row: Mapping[str, Any],
    *,
    desired_by_name: Mapping[str, str],
) -> dict[str, Any]:
    name = _epm_row_value(row, "policy_name", "name", "PolicyName")
    uid = _epm_row_value(row, "policy_uid", "policy", "keeper_uid", "id")
    out: dict[str, Any] = {
        "uid_ref": _epm_policy_uid_ref(row, desired_by_name),
        "name": str(name or uid or "unknown EPM policy"),
    }
    if uid not in (None, ""):
        out["keeper_uid"] = str(uid)
    policy_type = _epm_row_value(row, "policy_type", "PolicyType")
    if policy_type not in (None, ""):
        out["policy_type"] = str(policy_type).strip().replace("-", "_").lower()
    controls = _epm_controls_from_row(row)
    if controls:
        out["control"] = controls
        if len(controls) == 1 and controls[0] in {"allow", "deny", "audit"}:
            out["default_effect"] = controls[0]
    status = _epm_row_value(row, "status", "Status")
    if status not in (None, ""):
        normalized_status = str(status).strip().lower()
        if normalized_status == "off":
            out["enable"] = "off"
        else:
            out["status"] = normalized_status
    return out


def discover_epm_policies(
    provider: Any,
    manifest_source: Any,
    params_override: Any | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Read EPM policies via Commander PEDM and normalize for plan diffs."""
    import importlib

    _ensure_keepercommander_version_for_apply()
    try:
        cls = getattr(
            importlib.import_module(_EPM_COMMAND_MODULE),
            "PedmPolicyListCommand",
        )
    except (ImportError, AttributeError) as exc:
        raise CapabilityError(
            reason=f"Commander PedmPolicyListCommand is unavailable: {exc}",
            resource_type="epm_policy",
            next_action=_UPGRADE_KEEPERCOMMANDER,
        ) from exc

    def _run() -> dict[str, list[dict[str, Any]]]:
        params = params_override if params_override is not None else provider._get_keeper_params()
        _hydrate_pedm_session(params)
        buf_out = io.StringIO()
        with contextlib.redirect_stdout(buf_out):
            result = cls().execute(params, format="json")
        rows = _epm_policy_rows_from_output(result, buf_out.getvalue())
        source = _source_dict(manifest_source)
        desired_by_name = _epm_desired_policy_uids_by_name(manifest_source)
        if source.get("schema") == "epm-policy.v1":
            return {
                "policies": [
                    _epm_policy_row_for_policy_manifest(
                        row,
                        desired_by_name=desired_by_name,
                    )
                    for row in rows
                ]
            }
        return {
            "policies": [
                _epm_policy_row_for_manifest(row, desired_by_name=desired_by_name) for row in rows
            ]
        }

    try:
        return provider._with_keeper_session_refresh(_run)
    except CapabilityError:
        raise
    except Exception as exc:
        raise CapabilityError(
            reason=f"EPM policy discovery failed: {type(exc).__name__}: {exc}",
            resource_type="epm_policy",
            next_action=_UPGRADE_KEEPERCOMMANDER,
        ) from exc


def _epm_collection_kwargs(change: Any, *, for_update: bool) -> dict[str, Any]:
    payload = change.after or change.before
    name = str(
        payload.get("name") or change.title or change.uid_ref or "keeper-manifest-epm-collection"
    )
    raw_type = str(payload.get("collection_type") or payload.get("target") or "application").lower()
    entries = _epm_split_list(payload.get("entries") or payload.get("collection_value") or [name])
    kwargs: dict[str, Any] = {
        "collection_type": raw_type,
        "collection_value": entries or [name],
    }
    if for_update:
        target = str(
            change.keeper_uid
            or payload.get("collection")
            or payload.get("collection_uid")
            or change.uid_ref
            or name
        )
        kwargs["collection"] = target
    return kwargs


def apply_epm_policy_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``epm-policy.v1`` / policy & watchlist rows from ``keeper-epm.v1`` through PEDM."""
    outcomes: list[ApplyOutcome] = []
    command_classes: dict[str, Any] = {}
    for change in _plan_changes(plan):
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

        if change.resource_type in {"epm_watchlist", "epm_collection"}:
            if change.kind is ChangeKind.CREATE:
                c_kwargs = _epm_collection_kwargs(change, for_update=False)
                if dry_run:
                    outcomes.append(_epm_dry_run_outcome(change, c_kwargs, "create"))
                    continue
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
                    command_module=_EPM_COMMAND_MODULE,
                    command_name="PedmCollectionAddCommand",
                    kwargs=c_kwargs,
                    change=change,
                    cache=command_classes,
                    cache_key="coll_add",
                    failure_label="EPM watchlist/collection create",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid or "",
                        action="create",
                        details={"dry_run": False, "kwargs": c_kwargs},
                    )
                )
                continue
            if change.kind is ChangeKind.UPDATE:
                c_kwargs = _epm_collection_kwargs(change, for_update=True)
                if dry_run:
                    outcomes.append(_epm_dry_run_outcome(change, c_kwargs, "update"))
                    continue
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
                    command_module=_EPM_COMMAND_MODULE,
                    command_name="PedmCollectionUpdateCommand",
                    kwargs=c_kwargs,
                    change=change,
                    cache=command_classes,
                    cache_key="coll_update",
                    failure_label="EPM watchlist/collection update",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid or str(c_kwargs.get("collection") or ""),
                        action="update",
                        details={"dry_run": False, "kwargs": c_kwargs},
                    )
                )
                continue
            if change.kind is ChangeKind.DELETE:
                target = _epm_policy_target(change)
                c_kwargs = {"collection": [target], "force": True}
                if dry_run:
                    outcomes.append(_epm_dry_run_outcome(change, c_kwargs, "delete"))
                    continue
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
                    command_module=_EPM_COMMAND_MODULE,
                    command_name="PedmCollectionDeleteCommand",
                    kwargs=c_kwargs,
                    change=change,
                    cache=command_classes,
                    cache_key="coll_delete",
                    failure_label="EPM watchlist/collection delete",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid or target,
                        action="delete",
                        details={"dry_run": False, "kwargs": c_kwargs},
                    )
                )
                continue

        if change.resource_type in {"epm_approver", "epm_approval"}:
            payload = change.after or change.before
            approve_uids = _epm_split_list(payload.get("approve") or payload.get("approve_uids"))
            deny_uids = _epm_split_list(payload.get("deny") or payload.get("deny_uids"))
            if approve_uids or deny_uids:
                a_kwargs: dict[str, Any] = {}
                if approve_uids:
                    a_kwargs["approve"] = approve_uids
                if deny_uids:
                    a_kwargs["deny"] = deny_uids
                if dry_run:
                    outcomes.append(_epm_dry_run_outcome(change, a_kwargs, change.kind.value))
                    continue
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    provider._get_keeper_params,
                    command_module=_EPM_COMMAND_MODULE,
                    command_name="PedmApprovalStatusCommand",
                    kwargs=a_kwargs,
                    change=change,
                    cache=command_classes,
                    cache_key="approval_status",
                    failure_label="EPM approval status update",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid or "",
                        action=change.kind.value,
                        details={"dry_run": False, "kwargs": a_kwargs},
                    )
                )
                continue

        if change.resource_type == "epm_default_policy":
            raise CapabilityError(
                reason="epm_default_policy bulk categories are not supported by Commander PEDM",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="declare explicit policies under epm-policy.v1 policies[] instead",
            )

        if change.resource_type not in {"epm_policy", "epm_policy_rule"}:
            details: dict[str, Any] = {"dry_run": dry_run, "skipped": change.resource_type}
            if change.reason is not None:
                details["reason"] = change.reason
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="noop",
                    details=details,
                )
            )
            continue

        if change.kind is ChangeKind.CREATE:
            kwargs = _epm_policy_kwargs(change, for_update=False)
            if dry_run:
                outcomes.append(_epm_dry_run_outcome(change, kwargs, "create"))
                continue
            _run_commander_verb(
                provider._with_keeper_session_refresh,
                provider._get_keeper_params,
                command_module=_EPM_COMMAND_MODULE,
                command_name="PedmPolicyAddCommand",
                kwargs=kwargs,
                change=change,
                cache=command_classes,
                cache_key="add",
                failure_label="EPM policy create",
                next_action=_UPGRADE_KEEPERCOMMANDER,
            )
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="create",
                    details={"dry_run": False, "kwargs": kwargs},
                )
            )
            continue

        if change.kind is ChangeKind.UPDATE:
            kwargs = _epm_policy_kwargs(change, for_update=True)
            if dry_run:
                outcomes.append(_epm_dry_run_outcome(change, kwargs, "update"))
                continue
            _run_commander_verb(
                provider._with_keeper_session_refresh,
                provider._get_keeper_params,
                command_module=_EPM_COMMAND_MODULE,
                command_name="PedmPolicyEditCommand",
                kwargs=kwargs,
                change=change,
                cache=command_classes,
                cache_key="edit",
                failure_label="EPM policy update",
                next_action=_UPGRADE_KEEPERCOMMANDER,
            )
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or _epm_policy_target(change),
                    action="update",
                    details={"dry_run": False, "kwargs": kwargs},
                )
            )
            continue

        if change.kind is ChangeKind.DELETE:
            kwargs = {"policy": [_epm_policy_target(change)], "force": True}
            if dry_run:
                outcomes.append(_epm_dry_run_outcome(change, kwargs, "delete"))
                continue
            _run_commander_verb(
                provider._with_keeper_session_refresh,
                provider._get_keeper_params,
                command_module=_EPM_COMMAND_MODULE,
                command_name="PedmPolicyDeleteCommand",
                kwargs=kwargs,
                change=change,
                cache=command_classes,
                cache_key="delete",
                failure_label="EPM policy delete",
                next_action=_UPGRADE_KEEPERCOMMANDER,
            )
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or kwargs["policy"][0],
                    action="delete",
                    details={"dry_run": False, "kwargs": kwargs},
                )
            )
            continue

        outcomes.append(
            ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid=change.keeper_uid or "",
                action="noop",
                details={"dry_run": dry_run, "skipped": change.kind.value},
            )
        )
    return outcomes
