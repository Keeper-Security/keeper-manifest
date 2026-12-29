"""Module-level pure helpers for workflow/EPM Commander handler."""

from __future__ import annotations

import contextlib
import io
import json
from collections.abc import Callable, Mapping
from typing import Any

from keeper_manifest.core.diff import Change
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.providers._commander.workflow import (
    _workflow_approver_index,
    _workflow_record,
    _workflow_string_list,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_command import _run_commander_verb
from keeper_manifest.providers.commander_cli import _ref_leaf

_UPGRADE_KEEPERCOMMANDER = (
    "upgrade keepercommander to 18.0.0+ and verify Commander session permissions"
)


def _read_workflow_records(
    session_refresh_fn: Any,
    get_params_fn: Any,
    *,
    record_uids: list[str],
    params_override: Any | None,
    resource_type: str,
    failure_label: str,
    ensure_commander_version: Callable[[], None],
) -> dict[str, dict[str, Any]]:
    if not record_uids:
        return {}

    ensure_commander_version()
    try:
        from keeper_manifest.providers._commander_facade import (
            import_commander_attr,  # noqa: PLC0415
        )

        WorkflowReadCommand = import_commander_attr(
            "keepercommander.commands.workflow.config_commands",
            "WorkflowReadCommand",
        )
    except ImportError as exc:
        raise CapabilityError.from_command(
            command="WorkflowReadCommand",
            exc=exc,
            reason=f"Commander WorkflowReadCommand is unavailable: {exc}",
            resource_type=resource_type,
            next_action=_UPGRADE_KEEPERCOMMANDER,
        ) from exc

    def _run() -> dict[str, dict[str, Any]]:
        from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
            _ensure_vault_session_synced,
        )

        params = params_override if params_override is not None else get_params_fn()
        _ensure_vault_session_synced(params)
        discovered: dict[str, dict[str, Any]] = {}
        for record_uid in record_uids:
            buf_out = io.StringIO()
            try:
                with contextlib.redirect_stdout(buf_out):
                    result = WorkflowReadCommand().execute(
                        params,
                        record=record_uid,
                        format="json",
                    )
            except Exception as _wf_exc:
                # Record not found → workflow doesn't exist yet → plan will show CREATE
                _exc_msg = str(_wf_exc).lower()
                if "not found" in _exc_msg or "record" in _exc_msg:
                    continue
                raise
            raw = buf_out.getvalue().strip()
            if not raw and result is not None:
                if isinstance(result, str):
                    raw = result.strip()
                elif isinstance(result, Mapping):
                    discovered[record_uid] = dict(result)
                    continue
                else:
                    raw = json.dumps(result)
            if not raw:
                continue
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise CapabilityError.from_command(
                    command="WorkflowReadCommand",
                    exc=exc,
                    reason=f"Commander WorkflowReadCommand returned non-JSON output: {exc.msg}",
                    resource_type=resource_type,
                    next_action=(
                        "run `pam workflow read --format json <record_uid>` "
                        "and verify Commander 18.0.0+"
                    ),
                    context={"record_uid": record_uid, "stdout": raw[:500]},
                ) from exc
            if not isinstance(parsed, dict):
                raise CapabilityError.from_command(
                    command="WorkflowReadCommand",
                    reason="Commander WorkflowReadCommand returned non-object JSON",
                    resource_type=resource_type,
                    next_action="upgrade keepercommander to 18.0.0+",
                    context={"record_uid": record_uid},
                )
            discovered[record_uid] = parsed
        return discovered

    try:
        return session_refresh_fn(_run)
    except CapabilityError:
        raise
    except Exception as exc:
        raise CapabilityError.from_command(
            command="WorkflowReadCommand",
            exc=exc,
            reason=f"{failure_label} discovery failed: {type(exc).__name__}: {exc}",
            resource_type=resource_type,
            next_action=_UPGRADE_KEEPERCOMMANDER,
        ) from exc


def _workflow_inline_approvers(payload: Mapping[str, Any], source: Any) -> list[str]:
    raw = payload.get("approvers") or []
    index = _workflow_approver_index(source)
    out: list[str] = []
    for item in _workflow_string_list(raw):
        approver = index.get(item, item)
        if approver and approver not in out:
            out.append(approver)
    return out


def _workflow_approver_delta(change: Change, source: Any) -> tuple[list[str], list[str]]:
    before = _workflow_inline_approvers(change.before, source)
    after = _workflow_inline_approvers(change.after, source)
    to_add = [approver for approver in after if approver not in before]
    to_remove = [approver for approver in before if approver not in after]
    return to_add, to_remove


def _workflow_result_uid(result: Any) -> str | None:
    if isinstance(result, Mapping):
        for key in ("record_uid", "workflow_uid", "keeper_uid"):
            value = result.get(key)
            if value not in (None, ""):
                return _ref_leaf(str(value), "keeper-vault:records:")
    return None


def _workflow_synthetic_readback(
    change: Change,
    source: Any,
    command_result: Any,
) -> dict[str, Any]:
    record_uid = _workflow_record(change)
    approver_index = _workflow_approver_index(source)
    approvers: list[str] = []
    for raw in (
        change.after.get("approvers"),
        change.after.get("approver"),
        change.after.get("approver_emails"),
        change.after.get("approver_uid_refs"),
    ):
        for item in _workflow_string_list(raw):
            leaf = _ref_leaf(str(item), "keeper-workflow:approvers:")
            value = approver_index.get(item) or approver_index.get(leaf) or item
            if value and value not in approvers:
                approvers.append(value)

    approvals = change.after.get("approvals_needed")
    if change.after.get("requires_approval") is False:
        approvals = 0
    elif approvals is None and approvers:
        approvals = len(approvers)

    parameters: dict[str, Any] = {}
    if approvals is not None:
        parameters["approvals_needed"] = int(approvals)

    row: dict[str, Any] = {
        "record_uid": record_uid,
        "parameters": parameters,
        "approvers": [{"email": email} for email in sorted(approvers)],
    }
    created_uid = _workflow_result_uid(command_result)
    if not created_uid and isinstance(command_result, Mapping):
        raw_created_uid = command_result.get("created_uid")
        if raw_created_uid not in (None, ""):
            created_uid = str(raw_created_uid)
    if created_uid:
        row["created_uid"] = created_uid
    return row


def _remember_workflow_apply_result(
    get_cache: Callable[[], dict | None],
    set_cache: Callable[[dict], None],
    change: Change,
    source: Any,
    command_result: Any,
) -> None:
    row = _workflow_synthetic_readback(change, source, command_result)
    cache = get_cache()
    if not isinstance(cache, dict):
        cache = {}
        set_cache(cache)
    cache[str(row["record_uid"])] = row


def _workflow_post_pass_uid(change: Change, command_result: Any = None) -> str | None:
    result_uid = _workflow_result_uid(command_result)
    if result_uid:
        return result_uid
    if change.keeper_uid not in (None, ""):
        return _ref_leaf(str(change.keeper_uid), "keeper-vault:records:")
    for payload in (change.after, change.before):
        for key in (
            "record_uid_ref",
            "resource_uid_ref",
            "pam_config_uid_ref",
            "pam_configuration_uid_ref",
            "record_uid",
            "record",
        ):
            value = payload.get(key)
            if value not in (None, ""):
                return _ref_leaf(str(value), "keeper-vault:records:")
    return None


def _workflow_approver_conflict_outcome(change: Change) -> ApplyOutcome:
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=change.keeper_uid or "",
        action="conflict",
        details={
            "reason": "keeper-workflow.v1 approver post-pass requires a resolved workflow UID"
        },
    )


def _workflow_approver_post_pass_outcome(
    change: Change,
    *,
    record_uid: str,
    operation: str,
    kwargs: Mapping[str, Any],
    dry_run: bool,
    result: Any = None,
) -> ApplyOutcome:
    details: dict[str, Any] = {
        "dry_run": dry_run,
        "post_pass": "workflow_approvers",  # nosec B105
        "operation": operation,
        "kwargs": dict(kwargs),
    }
    if isinstance(result, Mapping) and result.get("idempotent") is True:
        details["idempotent"] = True
    if dry_run:
        details["would"] = operation
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=record_uid,
        action="would_apply" if dry_run else "update",
        details=details,
    )


def _workflow_approver_post_pass(
    session_refresh_fn: Any,
    get_params_fn: Any,
    *,
    command_module: str,
    change: Change,
    source: Any,
    command_result: Any,
    dry_run: bool,
    cache: dict[str, Any],
) -> list[ApplyOutcome]:
    to_add, to_remove = _workflow_approver_delta(change, source)
    if not to_add and not to_remove:
        return []

    record_uid = _workflow_post_pass_uid(change, command_result)
    if not record_uid:
        return [_workflow_approver_conflict_outcome(change)]

    outcomes: list[ApplyOutcome] = []
    operations = (
        (
            "add",
            to_add,
            "WorkflowAddApproversCommand",
            "add_approver_post_pass",
            "workflow approver add",
            "upgrade keepercommander to 18.0.0+ with WorkflowAddApproversCommand",
            ("already", "exists", "duplicate"),
        ),
        (
            "delete",
            to_remove,
            "WorkflowDeleteApproversCommand",
            "delete_approver_post_pass",
            "workflow approver delete",
            "upgrade keepercommander to 18.0.0+ with WorkflowDeleteApproversCommand",
            ("missing", "not found", "does not exist", "not configured"),
        ),
    )
    for (
        operation,
        approvers,
        command_name,
        cache_key,
        failure_label,
        next_action,
        hints,
    ) in operations:
        if not approvers:
            continue
        kwargs = {"record": record_uid, "user": approvers}
        result = None
        if not dry_run:
            result = _run_commander_verb(
                session_refresh_fn,
                get_params_fn,
                command_module=command_module,
                command_name=command_name,
                kwargs=kwargs,
                change=change,
                cache=cache,
                cache_key=cache_key,
                failure_label=failure_label,
                next_action=next_action,
                idempotent_error_hints=hints,
            )
        outcomes.append(
            _workflow_approver_post_pass_outcome(
                change,
                record_uid=record_uid,
                operation=operation,
                kwargs=kwargs,
                dry_run=dry_run,
                result=result,
            )
        )
    return outcomes


# ---------------------------------------------------------------------------
