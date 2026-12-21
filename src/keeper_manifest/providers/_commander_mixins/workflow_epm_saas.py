"""SaaS rotation discovery and apply helpers for the workflow/EPM mixin."""

from __future__ import annotations

import contextlib
import io
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import extract_structured_secrets, redact_command_output
from keeper_manifest.providers._commander.saas import (
    _require_canonical_saas_uid,
    _saas_config_kwargs,
    _saas_dry_run_outcome,
    _saas_remove_kwargs,
    _saas_set_kwargs,
    _saas_update_kwargs,
    _verify_saas_binding_postcondition,
    _verify_saas_command_output,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _coalesced_sync_down,
    _ensure_keepercommander_version_for_apply,
    _ensure_vault_session_synced,
    _is_live_commander_params,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_command import (
    _run_commander_verb,
)
from keeper_manifest.providers.commander_cli import _plan_changes

_SAAS_CONFIG_COMMAND_MODULE = "keepercommander.commands.pam_saas.config"
_SAAS_SET_COMMAND_MODULE = "keepercommander.commands.pam_saas.set"
_SAAS_UPDATE_COMMAND_MODULE = "keepercommander.commands.pam_saas.update"
_SAAS_REMOVE_COMMAND_MODULE = "keepercommander.commands.pam_saas.remove"
_UPGRADE_KEEPERCOMMANDER = (
    "upgrade keepercommander to 18.0.0+ and verify Commander session permissions"
)


def _preflight_owned_saas_uids(
    provider: Any,
    uids: tuple[str, ...],
    *,
    change: Change,
) -> Any:
    for uid in uids:
        _require_canonical_saas_uid(
            uid,
            field_name="record_uid",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
        )

    def _check() -> Any:
        params = provider._get_keeper_params()
        if _is_live_commander_params(params):
            _coalesced_sync_down(params, force=True)
        owners = getattr(params, "record_owner_cache", None)
        for uid in uids:
            owner_entry = owners.get(uid) if isinstance(owners, Mapping) else None
            if getattr(owner_entry, "owner", None) is not True:
                raise CapabilityError(
                    reason=(
                        f"keeper-saas-rotation.v1 record {uid!r} native ownership is "
                        "unverified in record_owner_cache"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="use PAM user and SaaS configuration records owned by the signed-in account",
                )
        return params

    return provider._with_keeper_session_refresh(_check)


def apply_saas_rotation_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``keeper-saas-rotation.v1`` rows through Commander ``pam action saas``."""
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

        if change.kind is ChangeKind.CREATE and change.resource_type == "saas_rotation_config":
            kwargs = _saas_config_kwargs(change)
            if dry_run:
                outcomes.append(_saas_dry_run_outcome(change, kwargs, "create"))
                continue
            cfg_uids: tuple[str, ...] = ()
            if "configuration_uid" in kwargs:
                cfg_uids = (
                    _require_canonical_saas_uid(
                        kwargs["configuration_uid"],
                        field_name="configuration_uid",
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                    ),
                )
                kwargs["configuration_uid"] = cfg_uids[0]
            verified_params = (
                _preflight_owned_saas_uids(provider, cfg_uids, change=change)
                if cfg_uids
                else provider._with_keeper_session_refresh(provider._get_keeper_params)
            )
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                _run_commander_verb(
                    lambda fn: fn(),
                    lambda verified_params=verified_params: verified_params,
                    command_module=_SAAS_CONFIG_COMMAND_MODULE,
                    command_name="PAMActionSaasConfigCommand",
                    kwargs=kwargs,
                    change=change,
                    cache=command_classes,
                    cache_key="config",
                    failure_label="keeper-saas-rotation.v1 config create",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
            _verify_saas_command_output(
                action="config",
                stdout=buf_out.getvalue(),
                stderr=buf_err.getvalue(),
                command_cls=command_classes.get("config"),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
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

        if change.kind is ChangeKind.CREATE and change.resource_type == "saas_rotation_binding":
            kwargs = _saas_set_kwargs(change)
            if dry_run:
                outcomes.append(_saas_dry_run_outcome(change, kwargs, "set"))
                continue
            verified_params = _preflight_owned_saas_uids(
                provider,
                (str(kwargs["user_uid"]), str(kwargs["config_record_uid"])),
                change=change,
            )
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                _run_commander_verb(
                    lambda fn: fn(),
                    lambda verified_params=verified_params: verified_params,
                    command_module=_SAAS_SET_COMMAND_MODULE,
                    command_name="PAMActionSaasSetCommand",
                    kwargs=kwargs,
                    change=change,
                    cache=command_classes,
                    cache_key="set",
                    failure_label="keeper-saas-rotation.v1 binding set",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
            _verify_saas_command_output(
                action="set",
                stdout=buf_out.getvalue(),
                stderr=buf_err.getvalue(),
                command_cls=command_classes.get("set"),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
            )
            _verify_saas_binding_postcondition(
                verified_params,
                user_uid=str(kwargs["user_uid"]),
                expected_config_uid=str(kwargs["config_record_uid"]),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
            )
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=str(kwargs["user_uid"]),
                    action="create",
                    details={"dry_run": False, "kwargs": kwargs},
                )
            )
            continue

        if change.kind is ChangeKind.UPDATE:
            kwargs = _saas_update_kwargs(change)
            if dry_run:
                outcomes.append(_saas_dry_run_outcome(change, kwargs, "update"))
                continue
            upd_uids = [str(kwargs["config_uid"])]
            if "configuration_uid" in kwargs:
                upd_uids.append(str(kwargs["configuration_uid"]))
            verified_params = _preflight_owned_saas_uids(provider, tuple(upd_uids), change=change)
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                _run_commander_verb(
                    lambda fn: fn(),
                    lambda verified_params=verified_params: verified_params,
                    command_module=_SAAS_UPDATE_COMMAND_MODULE,
                    command_name="PAMActionSaasUpdateCommand",
                    kwargs=kwargs,
                    change=change,
                    cache=command_classes,
                    cache_key="update",
                    failure_label="keeper-saas-rotation.v1 update",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
            _verify_saas_command_output(
                action="update",
                stdout=buf_out.getvalue(),
                stderr=buf_err.getvalue(),
                command_cls=command_classes.get("update"),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
            )
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=str(kwargs["config_uid"]),
                    action="update",
                    details={"dry_run": False, "kwargs": kwargs},
                )
            )
            continue

        if change.kind is ChangeKind.DELETE:
            kwargs = _saas_remove_kwargs(change)
            if dry_run:
                outcomes.append(_saas_dry_run_outcome(change, kwargs, "delete"))
                continue
            rem_uids = [str(kwargs["user_uid"])]
            if "resource_uid" in kwargs:
                rem_uids.append(str(kwargs["resource_uid"]))
            verified_params = _preflight_owned_saas_uids(provider, tuple(rem_uids), change=change)
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                _run_commander_verb(
                    lambda fn: fn(),
                    lambda verified_params=verified_params: verified_params,
                    command_module=_SAAS_REMOVE_COMMAND_MODULE,
                    command_name="PAMActionSaasRemoveCommand",
                    kwargs=kwargs,
                    change=change,
                    cache=command_classes,
                    cache_key="remove",
                    failure_label="keeper-saas-rotation.v1 remove",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
            _verify_saas_command_output(
                action="remove",
                stdout=buf_out.getvalue(),
                stderr=buf_err.getvalue(),
                command_cls=command_classes.get("remove"),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
            )
            _verify_saas_binding_postcondition(
                verified_params,
                user_uid=str(kwargs["user_uid"]),
                expected_config_uid=None,
                resource_uid=str(kwargs["resource_uid"]) if "resource_uid" in kwargs else None,
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
            )
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=str(kwargs["user_uid"]),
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


def discover_saas_rotation(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Return live SaaS rotation configs keyed by config_uid."""
    import importlib
    import json

    try:
        params = provider._get_keeper_params()
        _ensure_keepercommander_version_for_apply()
        if _is_live_commander_params(params) and not bool(getattr(params, "record_cache", None)):
            _ensure_vault_session_synced(params)
        mod = importlib.import_module(_SAAS_CONFIG_COMMAND_MODULE)
        cmd = mod.PAMActionSaasConfigCommand()
    except CapabilityError:
        raise
    except (ImportError, AttributeError) as exc:
        raise CapabilityError(
            reason=f"Commander SaaS rotation discovery is unavailable: {exc}",
            next_action="upgrade keepercommander or use --provider mock for offline planning",
        ) from exc
    except Exception as exc:
        clean_exc = redact_command_output(None, str(exc))
        raise CapabilityError(
            reason=(
                "Commander session unavailable for SaaS rotation discovery: "
                f"{type(exc).__name__}: {clean_exc}"
            ),
            next_action="run keeper login or provide a valid Commander/KSM login helper",
        ) from exc

    result: dict[str, Any] = {}
    if isinstance(manifest_source, dict):
        source_dict = manifest_source
    elif hasattr(manifest_source, "model_dump"):
        source_dict = manifest_source.model_dump(mode="python", exclude_none=True)
    else:
        source_dict = {}

    gateway_values: list[str] = []
    for gw in source_dict.get("gateways") or []:
        if not isinstance(gw, dict):
            continue
        gw_uid = gw.get("gateway_uid") or gw.get("keeper_uid") or gw.get("uid_ref")
        if gw_uid not in (None, ""):
            gateway_values.append(str(gw_uid))
    for rotation in source_dict.get("rotations") or []:
        if not isinstance(rotation, dict):
            continue
        gw_uid = (
            rotation.get("gateway_uid")
            or rotation.get("gateway_uid_ref")
            or rotation.get("gateway")
        )
        if gw_uid not in (None, ""):
            gateway_values.append(str(gw_uid))

    import contextlib  # noqa: PLC0415
    import io  # noqa: PLC0415

    from keeper_manifest.providers._commander.saas import _saas_list_kwargs  # noqa: PLC0415

    for gw_uid in dict.fromkeys(gateway_values):
        if not gw_uid:
            continue
        try:
            list_kwargs = _saas_list_kwargs(gw_uid)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                raw = cmd.execute(params, **list_kwargs)
            if raw is None:
                stdout_text = buf.getvalue().strip()
                if stdout_text:
                    raw = stdout_text
            if isinstance(raw, str):
                data: Any = json.loads(raw)
            elif isinstance(raw, (dict, list)):
                data = raw
            else:
                continue
            if isinstance(data, dict) and data.get("error"):
                # Commander 18.1.11+ (KC-1543) prints {"error": ...} JSON on failed
                # `pam action saas config --format json` lookups instead of plain text.
                # Fail closed rather than treating an error envelope as an empty list.
                err_val = data["error"]
                err_text = (
                    json.dumps(err_val, ensure_ascii=False)
                    if isinstance(err_val, (dict, list))
                    else str(err_val)
                )
                clean_err = redact_command_output(
                    None,
                    err_text,
                    extra_secrets=extract_structured_secrets(source_dict),
                )
                raise CapabilityError(
                    reason=(
                        "Commander SaaS rotation discovery failed for gateway "
                        f"{gw_uid}: {clean_err}"
                    ),
                    next_action=(
                        "verify the gateway UID exists, has a single unambiguous PAM "
                        "configuration, and Commander can list SaaS rotation configs"
                    ),
                    live_identifier=gw_uid,
                )
            rows = data.get("configs") or [] if isinstance(data, dict) else data
            for cfg in rows:
                if not isinstance(cfg, dict):
                    continue
                uid = cfg.get("config_uid") or cfg.get("record_uid") or cfg.get("name")
                if uid:
                    result[str(uid)] = cfg
        except CapabilityError:
            raise
        except Exception as exc:
            clean_exc = redact_command_output(
                None,
                str(exc),
                extra_secrets=extract_structured_secrets(source_dict),
            )
            raise CapabilityError(
                reason=(
                    "Commander SaaS rotation discovery failed for gateway "
                    f"{gw_uid}: {type(exc).__name__}: {clean_exc}"
                ),
                next_action="verify the gateway UID exists and Commander can list SaaS rotation configs",
                live_identifier=gw_uid,
            ) from exc
    return result
