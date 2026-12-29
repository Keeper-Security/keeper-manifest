"""Enterprise governance transfer, role enforcements, and device approval mixin."""

from __future__ import annotations

import contextlib
import io
import json
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.governance import (
    GOVERNANCE_TRANSFER_RESOURCE,
    governance_transfer_from_change,
)
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import (
    noop_outcome,
    outcome,
    reason_conflict_outcome,
    skipped_kind_outcome,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers.commander_cli import (
    _GOVERNANCE_FOLDER_TRANSFER_UNSUPPORTED_REASON,
    _all_plan_changes,
)


def _ensure_enterprise_snapshot_for_role_enforcement(
    params: Any,
    *,
    uid_ref: str = "",
    resource_type: str = "enterprise_role",
) -> None:
    fn = _runtime()._ensure_enterprise_snapshot_for_role_enforcement
    if not uid_ref and resource_type == "enterprise_role":
        fn(params)
    else:
        fn(params, uid_ref=uid_ref, resource_type=resource_type)


def _runtime() -> Any:
    from keeper_manifest.providers._commander_handlers import enterprise

    return enterprise


def keeper_api_module() -> Any:
    return _runtime().keeper_api_module()


def enterprise_role_command_class() -> Any:
    return _runtime().enterprise_role_command_class()


def scim_list_command_class() -> Any:
    return _runtime().scim_list_command_class()


def share_record_command_class() -> Any:
    return _runtime().share_record_command_class()


class _EnterpriseDiscoverMixin:
    """Governance transfer, role enforcements, SCIM endpoints, and device approval methods."""

    _get_keeper_params: Any
    _with_keeper_session_refresh: Any
    _ensure_keepercommander_version_for_apply: Any

    def discover_governance_transfer(self, manifest_source: Any) -> dict[str, Any]:  # noqa: ARG002
        """Commander readback for governance_transfer not yet available."""
        raise CapabilityError.from_command(
            family="keeper-enterprise.v1",
            reason="governance-transfer discover is upstream-gap - no Commander governance-transfer readback API",
            resource_type="keeper-enterprise.v1",
            next_action="manually transfer or review governance ownership until Commander exposes a readback API",
        )

    def apply_governance_transfer_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply governance ownership-transfer rows through Commander."""

        outcomes: list[ApplyOutcome] = []
        for change in _all_plan_changes(plan):
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(reason_conflict_outcome(change))
                continue
            if change.resource_type != GOVERNANCE_TRANSFER_RESOURCE:
                outcomes.append(
                    noop_outcome(change, {"dry_run": dry_run, "skipped": change.resource_type})
                )
                continue
            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(skipped_kind_outcome(change, dry_run))
                continue

            transfer = governance_transfer_from_change(change)
            if transfer.object_type != "record":
                raise CapabilityError.from_command(
                    family="keeper-enterprise.v1",
                    command="share-record --action owner",
                    reason=_GOVERNANCE_FOLDER_TRANSFER_UNSUPPORTED_REASON,
                    uid_ref=change.uid_ref or transfer.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action=(
                        "transfer record ownership with `share-record --action owner`; "
                        "manage folder ownership manually until Commander exposes a folder "
                        "ownership-transfer verb"
                    ),
                )
            if dry_run:
                outcomes.append(
                    outcome(
                        change,
                        "update",
                        {
                            "dry_run": True,
                            "command": [
                                "share-record",
                                "--action",
                                "owner",
                                "--email",
                                transfer.target_user,
                                transfer.object_uid,
                            ],
                        },
                        uid_ref=change.uid_ref or transfer.uid_ref or "",
                        keeper_uid=transfer.object_uid,
                    )
                )
                continue

            try:
                share_record_command_cls = share_record_command_class()
            except CapabilityError as exc:
                raise CapabilityError.from_command(
                    family="keeper-enterprise.v1",
                    command="share-record --action owner",
                    exc=exc,
                    reason=f"Commander ShareRecordCommand is unavailable: {exc}",
                    uid_ref=change.uid_ref or transfer.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action=(
                        "upgrade keepercommander to a version that provides "
                        "keepercommander.commands.register.ShareRecordCommand"
                    ),
                ) from exc

            def _run_transfer(
                change: Any = change,
                share_record_command_cls: Any = share_record_command_cls,
                transfer: Any = transfer,
            ) -> Any:
                params = self._get_keeper_params()
                command = share_record_command_cls()
                if not hasattr(command, "execute"):
                    raise CapabilityError.from_command(
                        family="keeper-enterprise.v1",
                        command="share-record --action owner",
                        reason="Commander ShareRecordCommand has no execute(params, **kwargs) API",
                        uid_ref=change.uid_ref or transfer.uid_ref or "",
                        resource_type=change.resource_type,
                        next_action=(
                            "need ShareRecordCommand.execute(params, record, email, action, force)"
                        ),
                    )
                return command.execute(
                    params,
                    record=transfer.object_uid,
                    email=[transfer.target_user],
                    action="owner",
                    force=True,
                    recursive=transfer.recursive,
                )

            try:
                self._with_keeper_session_refresh(_run_transfer)
            except CapabilityError:
                raise
            except Exception as exc:
                raise CapabilityError.from_command(
                    family=change.resource_type,
                    command="share-record --action owner",
                    exc=exc,
                    reason=f"Governance record ownership transfer failed: {type(exc).__name__}: {exc}",
                    uid_ref=change.uid_ref or transfer.uid_ref or "",
                    next_action=(
                        "verify source ownership/share-admin rights and target user acceptance, "
                        "then retry"
                    ),
                ) from exc

            outcomes.append(
                outcome(
                    change,
                    "update",
                    {"dry_run": False, "target_user": transfer.target_user},
                    uid_ref=change.uid_ref or transfer.uid_ref or "",
                    keeper_uid=transfer.object_uid,
                )
            )
        return outcomes

    def apply_role_enforcements(
        self,
        role_identifier: str,
        enforcement_flags: list[str],
    ) -> None:
        try:
            enterprise_role_command_cls = enterprise_role_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise.v1",
                command="enterprise-role --enforcement",
                exc=exc,
                reason=f"Commander EnterpriseRoleCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "`enterprise-role --enforcement`"
                ),
            ) from exc

        def run_once() -> Any:
            params = self._get_keeper_params()
            _ensure_enterprise_snapshot_for_role_enforcement(params)
            command = enterprise_role_command_cls()
            with contextlib.redirect_stdout(io.StringIO()):
                return command.execute(
                    params,
                    role=[role_identifier],
                    enforcements=list(enforcement_flags),
                    force=True,
                )

        try:
            self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                command="enterprise-role --enforcement",
                exc=exc,
                reason=f"role enforcement apply failed: {type(exc).__name__}: {exc}",
                next_action=(
                    "verify the target role exists and the Commander session can run "
                    "`keeper enterprise-role --enforcement`"
                ),
                context={"role": role_identifier, "enforcements": enforcement_flags},
            ) from exc

    # ------------------------------------------------------------------ #
    # Discover / readback helpers                                          #
    # ------------------------------------------------------------------ #

    def discover_scim_endpoints(self, manifest_source: Any) -> dict[str, Any]:
        """Return live SCIM endpoints keyed by scim_id string.

        Calls ``ScimListCommand(format='json')`` and normalises the response
        into a dict of ``{str(scim_id): endpoint_row}`` for diff comparison.
        """
        _ = manifest_source
        try:
            params = self._get_keeper_params()
            self._ensure_keepercommander_version_for_apply()
            cmd = scim_list_command_class()()
        except (ImportError, AttributeError) as exc:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="scim list",
                exc=exc,
                reason=f"Commander SCIM discovery is unavailable: {exc}",
                next_action="upgrade keepercommander or use --provider mock for offline planning",
            ) from exc
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="scim list",
                exc=exc,
                reason=f"Commander session unavailable for SCIM discovery: {type(exc).__name__}: {exc}",
                next_action="run keeper login or provide a valid Commander/KSM login helper",
            ) from exc

        try:
            self._with_keeper_session_refresh(lambda: None)
            raw = cmd.execute(params, format="json")
            if isinstance(raw, str):
                rows = json.loads(raw)
            elif isinstance(raw, list):
                rows = raw
            else:
                raise ValueError(f"unexpected SCIM list response type {type(raw).__name__}")
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="scim list",
                exc=exc,
                reason=f"Commander SCIM discovery failed: {type(exc).__name__}: {exc}",
                next_action="verify Commander login and SCIM list permissions",
            ) from exc

        result: dict[str, Any] = {}
        for row in rows or []:
            scim_id = row.get("scim_id")
            if scim_id is not None:
                result[str(scim_id)] = row
        return result

    def _discover_scim_structural_state(
        self, *, manifest_name: str | None = None
    ) -> dict[str, list[dict[str, Any]]]:
        """Read fresh enterprise nodes/roles/teams/users bypassing ReadSnapshotCache (C328)."""
        try:
            api_mod = keeper_api_module()
            params = self._get_keeper_params()
            self._with_keeper_session_refresh(lambda: api_mod.query_enterprise(params))
            sync_fn = getattr(api_mod, "sync_down", None)
            if callable(sync_fn) and isinstance(getattr(params, "record_cache", None), Mapping):
                self._with_keeper_session_refresh(lambda: sync_fn(params))
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="query_enterprise",
                exc=exc,
                reason=(
                    f"Commander enterprise structural readback failed: {type(exc).__name__}: {exc}"
                ),
                next_action="verify Commander enterprise admin login and retry plan",
            ) from exc

        ent_snapshot = getattr(params, "enterprise", None)
        if not isinstance(ent_snapshot, dict):
            raise CapabilityError.from_command(
                family="keeper-scim.v1",
                command="query_enterprise",
                reason=(
                    "keeper-scim.v1 structural discovery requires Commander enterprise snapshot "
                    "(params.enterprise unset after api.query_enterprise)"
                ),
                next_action=(
                    "ensure login is enterprise administrator and rerun sync "
                    "(Commander query_enterprise prerequisites)"
                ),
            )
        rows_by_key = {
            key: [dict(row) for row in (ent_snapshot.get(key) or []) if isinstance(row, Mapping)]
            for key in ("nodes", "roles", "teams", "users")
        }
        if isinstance(getattr(params, "record_cache", None), Mapping):
            from keeper_manifest.providers._commander.enterprise import (  # noqa: PLC0415
                _attach_scim_structural_bindings,
            )

            rows_by_key = _attach_scim_structural_bindings(rows_by_key, params, manifest_name or "")
        return rows_by_key

    def apply_device_approval_plan(
        self, plan: Plan, *, dry_run: bool = False
    ) -> list[ApplyOutcome]:
        """Approve pending Keeper devices via ``enterprise/approve_user_devices``.

        Each CREATE change in the plan maps to one or more pending device
        requests for the declared user email.  Dry-run mode logs what would be
        approved without making Commander calls.
        """
        from keeper_manifest.providers._commander_mixins.device_approval import (
            approve_or_deny_notification,
            approve_user_devices,
        )

        outcomes: list[ApplyOutcome] = []
        for change in plan.ordered():
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(reason_conflict_outcome(change))
                continue
            if change.kind is ChangeKind.NOOP:
                outcomes.append(
                    noop_outcome(change, {"reason": change.reason or "already approved"})
                )
                continue
            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.append(noop_outcome(change, {"skipped": change.kind.value}))
                continue

            after_payload = change.after or {}
            email = after_payload.get("email", "")
            device_id_raw = after_payload.get("device_id")
            notification_uid = str(after_payload.get("notification_uid") or "").strip()
            decision_action = str(after_payload.get("action") or "approve").strip().lower()
            decision_reason = after_payload.get("reason")
            if dry_run:
                outcomes.append(
                    outcome(
                        change,
                        "create",
                        {
                            "dry_run": True,
                            "email": email,
                            "notification_uid": notification_uid or None,
                            "family": "device-approval.v1",
                        },
                    )
                )
                continue
            try:
                params = self._get_keeper_params()
                if notification_uid:
                    nc_res = approve_or_deny_notification(
                        params,
                        notification_uid,
                        action=decision_action,
                        reason=str(decision_reason) if decision_reason else None,
                    )
                    outcomes.append(
                        outcome(
                            change,
                            "create",
                            {
                                "approved": nc_res.get("decision") == "approved",
                                "decision": nc_res.get("decision"),
                                "notification_uid": notification_uid,
                                "email": email,
                                "family": "device-approval.v1",
                            },
                            keeper_uid=notification_uid,
                        )
                    )
                else:
                    approve_user_devices(params, email, device_id=device_id_raw)
                    outcomes.append(
                        outcome(
                            change,
                            "create",
                            {"approved": True, "email": email, "family": "device-approval.v1"},
                        )
                    )
            except CapabilityError:
                raise
            except Exception as exc:
                raise CapabilityError.from_command(
                    family="msp-target-admin-bootstrap.v1",
                    exc=exc,
                    reason=f"device-approval apply failed for {email or notification_uid!r}: {type(exc).__name__}: {exc}",
                    next_action="verify enterprise admin role and Commander session",
                ) from exc
        return outcomes

    def discover_device_approval(self, manifest_source: Any) -> dict[str, Any]:  # noqa: ARG002
        """Return live pending device-approval state for the enterprise."""
        from keeper_manifest.providers._commander.enterprise import _discover_device_approval_state

        try:
            return _discover_device_approval_state(self._get_keeper_params(), keeper_api_module())
        except Exception as exc:  # noqa: BLE001
            raise CapabilityError.from_command(
                family="msp-target-admin-bootstrap.v1",
                exc=exc,
                reason=f"discover_device_approval failed: {type(exc).__name__}: {exc}",
                next_action="verify Commander session and enterprise admin role",
            ) from exc
