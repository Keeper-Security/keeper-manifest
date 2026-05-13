"""Mixin — rotation resource family of CommanderCliProvider.

Private implementation module. Not a public API.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.pam_extended import (
    _PAM_EXTENDED_ROTATION_SCHEDULE,
    _PAM_EXTENDED_SUPPORTED_TYPES,
    _pam_extended_change_name,
    _pam_extended_command_spec,
    _pam_extended_plan_changes,
)
from keeper_manifest.providers._commander.rotation import (
    _rotation_change_record_uid,
    _rotation_command_kwargs,
    _rotation_plan_changes,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)

if TYPE_CHECKING:
    pass


class _RotationMixin:
    """Method carrier — rotation resource family."""

    if TYPE_CHECKING:
        # Cross-mixin methods (transport)
        def _get_keeper_params(self) -> Any: ...
        def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any: ...

    def apply_rotation_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``rotation-policy.v1`` rows through ``pam rotation edit``."""
        changes = _rotation_plan_changes(plan)
        outcomes: list[ApplyOutcome] = []
        command_cls: Any | None = None
        for change in changes:
            record_uid_ref = _rotation_change_record_uid(change)

            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or record_uid_ref,
                        keeper_uid=change.keeper_uid or record_uid_ref,
                        action="conflict",
                        details={"reason": change.reason or ""},
                    )
                )
                continue

            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE):
                details: dict[str, Any] = {"dry_run": dry_run}
                if change.reason is not None:
                    details["reason"] = change.reason
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or record_uid_ref,
                        keeper_uid=change.keeper_uid or record_uid_ref,
                        action="noop",
                        details=details,
                    )
                )
                continue

            kwargs = _rotation_command_kwargs(change)
            if dry_run:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or record_uid_ref,
                        keeper_uid=change.keeper_uid or record_uid_ref,
                        action="update",
                        details={"dry_run": True, "kwargs": kwargs},
                    )
                )
                continue

            _ensure_keepercommander_version_for_apply()
            if command_cls is None:
                try:
                    from keepercommander.commands.discoveryrotation import (
                        PAMCreateRecordRotationCommand,
                    )
                except (ImportError, AttributeError) as exc:
                    raise CapabilityError(
                        reason=f"Commander PAMCreateRecordRotationCommand is unavailable: {exc}",
                        uid_ref=change.uid_ref or record_uid_ref,
                        resource_type=change.resource_type,
                        next_action=(
                            "upgrade keepercommander to a version that provides "
                            "keepercommander.commands.discoveryrotation.PAMCreateRecordRotationCommand"
                        ),
                    ) from exc
                command_cls = PAMCreateRecordRotationCommand

            def _run_rotation() -> Any:
                params = self._get_keeper_params()
                command = command_cls()
                if not hasattr(command, "execute"):
                    raise CapabilityError(
                        reason=(
                            "Commander PAMCreateRecordRotationCommand has no "
                            "execute(params, **kwargs) API"
                        ),
                        uid_ref=change.uid_ref or record_uid_ref,
                        resource_type=change.resource_type,
                        next_action=(
                            "need PAMCreateRecordRotationCommand.execute(params, "
                            "record_name, schedule_json_data, schedule_cron_data, on_demand, "
                            "rotation_profile, resource, config, enable, disable, force)"
                        ),
                    )
                return command.execute(params, **kwargs)

            try:
                self._with_keeper_session_refresh(_run_rotation)
            except CapabilityError:
                raise
            except Exception as exc:
                raise CapabilityError(
                    reason=(f"rotation-policy.v1 apply failed: {type(exc).__name__}: {exc}"),
                    uid_ref=change.uid_ref or record_uid_ref,
                    resource_type=change.resource_type,
                    next_action=(
                        "verify the PAM record UID/path, optional resource/config UIDs, "
                        "schedule payload, and Commander session permissions"
                    ),
                    context={"kwargs": kwargs},
                ) from exc

            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or record_uid_ref,
                    keeper_uid=record_uid_ref,
                    action="update",
                    details={"dry_run": False, "kwargs": kwargs},
                )
            )
        return outcomes

    def apply_pam_extended_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply extended PAM manifest discovery rules through Commander.

        ``pam_extended_discovery_rule`` changes are wired to
        ``PAMGatewayActionDiscoverRuleAddCommand`` /
        ``PAMGatewayActionDiscoverRuleRemoveCommand`` from
        ``keepercommander.commands.discoveryrotation`` (Commander 18.0.0), and
        ``PAMGatewayActionDiscoverRuleUpdateCommand`` from
        ``keepercommander.commands.discover.rule_update`` when ``rule_id`` is
        present.

        ``pam_extended_rotation_schedule`` raises :class:`CapabilityError`
        immediately (named rotation-schedule API absent in Commander 18.0.0 —
        ``PAMCreateRecordRotationCommand`` is per-record only).

        Gateway / service-mapping blocks raise for unsupported resource types.
        """
        changes = _pam_extended_plan_changes(plan)

        # Fail-fast: surface rotation_schedule gap before touching any live state
        rotation_changes = [
            c for c in changes
            if c.resource_type == _PAM_EXTENDED_ROTATION_SCHEDULE
            and c.kind in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE)
        ]
        if rotation_changes:
            first = rotation_changes[0]
            raise CapabilityError(
                reason=(
                    "pam_extended_rotation_schedule apply is upstream-gap: "
                    "Commander 18.0.0 PAMCreateRecordRotationCommand is per-record only; "
                    "named rotation-schedule API is absent."
                ),
                uid_ref=first.uid_ref,
                resource_type=first.resource_type,
                next_action=(
                    "Workaround: use 'pam rotation edit <record-uid>' to set per-record "
                    "rotation directly in Commander. Remove rotation_schedules from the "
                    "manifest to apply discovery_rules only."
                ),
            )

        outcomes: list[ApplyOutcome] = []
        version_checked = False
        for change in changes:
            name = _pam_extended_change_name(change)
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or name,
                        keeper_uid=change.keeper_uid or "",
                        action="conflict",
                        details={"reason": change.reason or ""},
                    )
                )
                continue
            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
                details: dict[str, Any] = {"dry_run": dry_run}
                if change.reason is not None:
                    details["reason"] = change.reason
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or name,
                        keeper_uid=change.keeper_uid or "",
                        action="noop",
                        details=details,
                    )
                )
                continue
            if change.resource_type not in _PAM_EXTENDED_SUPPORTED_TYPES:
                raise CapabilityError(
                    reason=(
                        f"{change.resource_type} is not implemented for "
                        "extended PAM manifest Commander apply"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action=(
                        "limit Commander apply to discovery_rules; "
                        "rotation_schedules are upstream-gap"
                    ),
                )

            # _pam_extended_command_spec raises CapabilityError for rotation_schedule
            # (already guarded above) and unsupported types.
            module_name, class_name, kwargs, argv = _pam_extended_command_spec(change)
            if dry_run:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or name,
                        keeper_uid=change.keeper_uid or "",
                        action=change.kind.value,
                        details={
                            "dry_run": True,
                            "kwargs": {k: v for k, v in kwargs.items() if k != "statement" or len(str(v)) < 200},
                            "commander_argv": argv,
                        },
                    )
                )
                continue

            if not version_checked:
                _ensure_keepercommander_version_for_apply()
                version_checked = True
            self._run_pam_discovery_rule_in_process(
                module_name=module_name,
                class_name=class_name,
                kwargs=kwargs,
                change=change,
            )
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or name,
                    keeper_uid=change.keeper_uid or "",
                    action=change.kind.value,
                    details={
                        "dry_run": False,
                        "kwargs": {k: v for k, v in kwargs.items() if k != "statement" or len(str(v)) < 200},
                        "commander_argv": argv,
                    },
                )
            )
        return outcomes

    def _run_pam_discovery_rule_in_process(
        self,
        *,
        module_name: str,
        class_name: str,
        kwargs: dict[str, Any],
        change: Change,
    ) -> None:
        """Execute a PAM discovery rule command in-process.

        The wired classes are:

        * ``PAMGatewayActionDiscoverRuleAddCommand`` — sends the statement to the
          gateway router for validation, then writes the rule into the PAM
          configuration DAG.  Requires the gateway to be online.
        * ``PAMGatewayActionDiscoverRuleRemoveCommand`` — removes by name.
        * ``PAMGatewayActionDiscoverRuleUpdateCommand`` — updates by rule ID.
        """
        import contextlib
        import io
        import logging

        stdout = ""
        stderr = ""

        def run_once() -> Any:
            nonlocal stdout, stderr
            params = self._get_keeper_params()
            try:
                module = importlib.import_module(module_name)
                command_cls = getattr(module, class_name)
            except (ImportError, AttributeError) as exc:
                raise CapabilityError(
                    reason=f"Commander pam discovery rule command {module_name}.{class_name} is unavailable: {exc}",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action=(
                        "upgrade keepercommander to a release that provides the requested "
                        "PAM discovery rule command"
                    ),
                ) from exc

            command = command_cls()
            if not hasattr(command, "execute"):
                raise CapabilityError(
                    reason=f"Commander {class_name} has no execute(params, **kwargs)",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="upgrade keepercommander",
                )

            from keepercommander import api

            buf_out = io.StringIO()
            buf_err = io.StringIO()
            err_log_handler = logging.StreamHandler(buf_err)
            err_log_handler.setLevel(logging.WARNING)
            root_logger = logging.getLogger()
            root_logger.addHandler(err_log_handler)
            try:
                api.sync_down(params)
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    result = command.execute(params, **kwargs)
                    if isinstance(result, (bytes, str, dict, list)):
                        from keeper_manifest.providers._commander_mixins.transport import (
                            _write_command_result,
                        )
                        _write_command_result(buf_out, result)
            finally:
                stdout = buf_out.getvalue()
                stderr = buf_err.getvalue()
                root_logger.removeHandler(err_log_handler)

            # PAMGatewayActionDiscoverRuleAddCommand prints success/failure to stdout
            # rather than raising.  Check for the FAIL colour marker so we surface
            # a clean error instead of silently succeeding.
            combined = (stdout + stderr).lower()
            if "rule was not added" in combined or "could not find the gateway" in combined:
                raise CapabilityError(
                    reason=(
                        f"PAM discovery rule command {class_name} failed — "
                        f"gateway '{kwargs.get('gateway')}': {stdout.strip() or stderr.strip()}"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action=(
                        "verify the gateway is online and the --gateway name/UID matches; "
                        "check discovery rule command help for statement syntax"
                    ),
                    context={"stdout": stdout[-2000:], "stderr": stderr[-1000:]},
                )
            return result

        try:
            self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=(
                    f"PAM discovery rule apply failed via {class_name}: "
                    f"{type(exc).__name__}: {exc}"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=(
                    "verify the gateway is online, the gateway_uid_ref is correct, "
                    "and the statement CIDR is reachable from the gateway"
                ),
                context={"kwargs": {k: v for k, v in kwargs.items() if k != "statement"}, "stdout": stdout[-2000:], "stderr": stderr[-1000:]},
            ) from exc
