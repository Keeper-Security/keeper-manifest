"""Handler for the rotation resource family of CommanderCliProvider.

Holds the Commander-touching rotation logic previously carried by
``keeper_manifest.providers._commander_mixins.rotation._RotationMixin``. All
provider state and cross-method dispatch is constructor-injected as
callables so class- or instance-level monkeypatches on
``CommanderCliProvider`` keep working exactly as before the extraction.
"""

from __future__ import annotations

import importlib
import re
from collections.abc import Callable, Mapping
from typing import Any

from keeper_manifest.core.canonical_ref import canonical_ref_key
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.indexing import index_unique
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import conflict_outcome, noop_outcome, outcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import (
    extract_structured_secrets,
    redact_command_output,
    scrub_diagnostic_context,
)
from keeper_manifest.providers._commander.pam_extended import (
    _DR_MODULE,
    _DR_REMOVE_CLASS,
    _PAM_EXTENDED_DISCOVERY_RULE,
    _PAM_EXTENDED_ROTATION_SCHEDULE,
    _PAM_EXTENDED_SUPPORTED_TYPES,
    _pam_extended_change_name,
    _pam_extended_clean_ref,
    _pam_extended_command_spec,
    _pam_extended_discovery_gateway,
    _pam_extended_payload_value,
    _pam_extended_plan_changes,
    _pam_extended_schedule_record_uid,
)
from keeper_manifest.providers._commander.rotation import (
    _rotation_change_record_uid,
    _rotation_command_kwargs,
    _rotation_plan_changes,
)
from keeper_manifest.providers._commander_facade import import_commander_module

_CANONICAL_ROTATION_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")


def _require_canonical_rotation_uid(
    value: Any,
    *,
    field_name: str,
    change: Change,
) -> str:
    text = str(value or "").strip()
    if not _CANONICAL_ROTATION_UID_RE.fullmatch(text):
        raise CapabilityError(
            reason=(
                f"rotation apply requires a canonical 22-character Keeper UID for "
                f"{field_name} (got {value!r}); refusing title/path fallback"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=f"set {field_name} to an owned 22-character Keeper record UID",
        )
    return text


def _verify_owned_record_uids(
    params: Any,
    uids: list[tuple[str, str]],
    *,
    change: Change,
) -> None:
    if params is None:
        raise CapabilityError(
            reason="rotation apply requires an authenticated Keeper Commander session",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="authenticate Keeper Commander before running apply",
        )
    record_cache = getattr(params, "record_cache", None)
    owner_cache = getattr(params, "record_owner_cache", None)
    for label, uid in uids:
        owner_entry = owner_cache.get(uid) if isinstance(owner_cache, Mapping) else None
        if (
            not isinstance(record_cache, Mapping)
            or uid not in record_cache
            or getattr(owner_entry, "owner", None) is not True
        ):
            raise CapabilityError(
                reason=(
                    f"rotation apply refused: {label} {uid!r} is missing from record_cache "
                    "or not proven owned by the authenticated account"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=f"verify {label} {uid!r} exists and is owned by the current account",
            )


def _strict_rotation_record_uid(change: Change) -> str:
    after = change.after if isinstance(change.after, Mapping) else {}
    before = change.before if isinstance(change.before, Mapping) else {}
    candidates: set[str] = set()
    for raw in (
        after.get("record_uid_ref"),
        after.get("record_uid"),
        before.get("record_uid_ref"),
        before.get("record_uid"),
        change.keeper_uid,
    ):
        if raw not in (None, ""):
            cleaned = _pam_extended_clean_ref(raw).strip()
            if cleaned:
                candidates.add(cleaned)
    if not candidates:
        raise CapabilityError(
            reason="rotation-policy.v1 apply requires a canonical 22-character record_uid_ref",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="set record_uid_ref to the 22-character PAM record UID",
        )
    if len(candidates) > 1:
        raise CapabilityError(
            reason="rotation-policy.v1 record_uid_ref mismatch between planned keeper_uid and payload",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="re-plan from live state before applying rotation policies",
        )
    return _require_canonical_rotation_uid(
        next(iter(candidates)),
        field_name="record_uid_ref",
        change=change,
    )


def _discovery_rule_target_id(change: Change) -> str:
    after = change.after if isinstance(change.after, Mapping) else {}
    before = change.before if isinstance(change.before, Mapping) else {}
    candidates = {
        str(val).strip()
        for val in (after.get("rule_id"), before.get("rule_id"), change.keeper_uid)
        if val not in (None, "")
    }
    if not candidates:
        raise CapabilityError(
            reason=(
                f"discovery_rule {change.kind.value} requires rule_id in the manifest "
                "(or keeper_uid from live discovery); refusing to target discovery rules by name."
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=(
                "Run 'pam action discover rule list --gateway <gateway>' "
                "to list existing rule IDs, then add rule_id: <id> "
                "to the discovery_rule in your manifest."
            ),
        )
    if len(candidates) > 1:
        raise CapabilityError(
            reason=f"discovery_rule {change.kind.value} has conflicting rule_id values",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="re-plan from live state so keeper_uid and rule_id agree",
        )
    rule_id = next(iter(candidates))
    if not rule_id or rule_id.startswith("-") or "\x00" in rule_id:
        raise CapabilityError(
            reason=f"invalid discovery_rule rule_id {rule_id!r}",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="supply a valid Commander discovery rule ID",
        )
    return rule_id


def _read_gateway_discovery_rules(
    params: Any,
    *,
    gateway: str,
    configuration_uid: str | None,
    change: Change,
) -> list[dict[str, Any]]:
    import contextlib as _ctx
    import io as _io
    import json as _json

    try:
        dr_mod = importlib.import_module(_DR_MODULE)
        list_cls = getattr(dr_mod, "PAMGatewayActionDiscoverRuleListCommand")
    except (ImportError, AttributeError):
        raise CapabilityError(
            reason=(
                "PAM discovery rule apply requires PAMGatewayActionDiscoverRuleListCommand "
                "for preflight and post-mutation readback verification"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="upgrade keepercommander to 18.0.0+ with discovery rule list support",
        ) from None

    list_kwargs: dict[str, Any] = {"gateway": gateway, "format": "json"}
    if configuration_uid:
        list_kwargs["configuration_uid"] = configuration_uid
    buf = _io.StringIO()
    err_buf = _io.StringIO()
    with _ctx.redirect_stdout(buf), _ctx.redirect_stderr(err_buf):
        ret = list_cls().execute(params, **list_kwargs)
    parsed: Any = ret
    if parsed is None:
        raw_out = buf.getvalue().strip()
        if raw_out:
            try:
                parsed = _json.loads(raw_out)
            except ValueError:
                safe_out = redact_command_output(None, raw_out)
                raise CapabilityError(
                    reason=f"PAM discovery rule list readback returned non-JSON output: {safe_out}",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="verify the gateway is online and supports JSON rule readback",
                ) from None
    if isinstance(parsed, Mapping):
        if parsed.get("message") and "rules" not in parsed:
            safe_msg = redact_command_output(None, str(parsed.get("message")))
            raise CapabilityError(
                reason=f"PAM discovery rule list readback failed: {safe_msg}",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="verify the gateway and single PAM configuration UID",
            )
        rules = parsed.get("rules")
        if isinstance(rules, list):
            normalized_rules = [dict(item) for item in rules if isinstance(item, Mapping)]
            index_unique(
                (r for r in normalized_rules if str(r.get("rule_id") or "").strip()),
                key_fn=lambda r: str(r.get("rule_id") or "").strip(),
                error_factory=lambda key, _first, _second: CapabilityError(
                    reason=f"duplicate gateway discovery rule_id {key!r} returned by readback",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="inspect gateway discovery rules in Keeper Commander and deduplicate",
                ),
            )
            return normalized_rules
    raise CapabilityError(
        reason="PAM discovery rule list readback did not return a rules list",
        uid_ref=change.uid_ref,
        resource_type=change.resource_type,
        next_action="verify the gateway is online and PAM discovery rule readback is available",
    )


# ---------------------------------------------------------------------------
# Module-level helpers (moved from the mixin module)
# ---------------------------------------------------------------------------

_SCHEDULE_ALIAS = {
    "MANUAL": "ON_DEMAND",
    "ON-DEMAND": "ON_DEMAND",
    "ON_DEMAND": "ON_DEMAND",
    "ON DEMAND": "ON_DEMAND",
    "ON_USE": "ON_DEMAND",
    "ON-USE": "ON_DEMAND",
}


def _encode_router_uid(km_utils: Any, value: Any) -> str | None:
    """Base64-url-encode a raw router UID; return None for empty values."""
    if value in (None, b"", ""):
        return None
    try:
        return str(km_utils.base64_url_encode(value))
    except Exception:  # noqa: BLE001 - tolerate already-encoded / odd UID shapes
        return str(value) if value else None


def _rotation_readback_schedule_type(value: Any) -> str | None:
    if value in (None, ""):
        return None
    text = str(value).strip().replace("-", "_").replace(" ", "_").upper()
    return _SCHEDULE_ALIAS.get(text, text)


def _rotation_readback_enabled(row: dict[str, Any], schedule_type: str | None) -> bool | None:
    if schedule_type == "ON_DEMAND":
        return False
    disabled = row.get("disabled")
    if isinstance(disabled, bool):
        return not disabled
    return None


def _normalise_rotation_readback(row: dict[str, Any], record_uid: str) -> dict[str, Any]:
    out = dict(row)
    out.setdefault("record_uid_ref", record_uid)
    schedule_type = _rotation_readback_schedule_type(out.get("schedule_type"))
    if schedule_type is None and not out.get("schedule"):
        schedule_type = "ON_DEMAND"
    if schedule_type is not None:
        out["schedule_type"] = schedule_type
    if "enabled" not in out:
        enabled = _rotation_readback_enabled(out, schedule_type)
        if enabled is not None:
            out["enabled"] = enabled
    return out


def _sync_down_with_rotation_cache_stash(params: Any) -> dict[str, dict[str, Any]]:
    """Hydrate Commander rotation cache and return a stable copy of stashed rows."""
    try:
        from keeper_manifest.providers._commander_facade import import_commander_module

        km_api = import_commander_module("keepercommander.api")
        km_utils = import_commander_module("keepercommander.utils")
    except ImportError:
        return {}

    original_communicate_rest = getattr(km_api, "communicate_rest", None)
    if original_communicate_rest is None or not hasattr(km_api, "sync_down"):
        return {}

    stash: dict[str, dict[str, Any]] = {}

    def _encode(value: Any) -> str | None:
        if value in (None, b"", ""):
            return None
        return km_utils.base64_url_encode(value)

    def _patched_communicate_rest(p: Any, request: Any, path: str, **kw: Any) -> Any:
        response = original_communicate_rest(p, request, path, **kw)
        if "sync_down" in path and hasattr(response, "recordRotations"):
            for rotation in response.recordRotations:
                uid = _encode(rotation.recordUid)
                if not uid:
                    continue
                stash[uid] = {
                    "revision": getattr(rotation, "revision", None),
                    "configuration_uid": _encode(getattr(rotation, "configurationUid", None)),
                    "schedule": getattr(rotation, "schedule", None) or None,
                    "pwd_complexity": _encode(getattr(rotation, "pwdComplexity", None)) or "",
                    "disabled": bool(getattr(rotation, "disabled", False)),
                    "resource_uid": _encode(getattr(rotation, "resourceUid", None)),
                }
        return response

    try:
        setattr(km_api, "communicate_rest", _patched_communicate_rest)
        km_api.sync_down(params)
    except Exception:  # noqa: BLE001 - intentional broad catch: rotation cache extraction fallback
        return stash
    finally:
        setattr(km_api, "communicate_rest", original_communicate_rest)

    cache = getattr(params, "record_rotation_cache", None)
    if isinstance(cache, dict):
        cache.update(stash)
    return stash


# ---------------------------------------------------------------------------
# Type aliases for injected callables
# ---------------------------------------------------------------------------

GetKeeperParams = Callable[[], Any]
SessionRefresh = Callable[[Callable[[], Any]], Any]
DiscoverPrivilegedAccess = Callable[[Any], dict[str, Any]]
EnsureCommanderVersion = Callable[[], None]


class RotationHandler:
    """Commander plan/apply + discover helpers for the rotation resource family.

    Cross-method dispatch routes through injected provider-bound callables so
    monkeypatched provider methods stay effective, mirroring the historical
    mixin's dynamic ``self`` dispatch.
    """

    def __init__(
        self,
        *,
        get_keeper_params: GetKeeperParams,
        with_keeper_session_refresh: SessionRefresh,
        discover_privileged_access: DiscoverPrivilegedAccess,
        ensure_keepercommander_version_for_apply: EnsureCommanderVersion,
    ) -> None:
        self._get_keeper_params = get_keeper_params
        self._with_keeper_session_refresh = with_keeper_session_refresh
        self._discover_privileged_access = discover_privileged_access
        self._ensure_keepercommander_version_for_apply = ensure_keepercommander_version_for_apply

    def apply_rotation_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``rotation-policy.v1`` rows through ``pam rotation edit``."""
        changes = _rotation_plan_changes(plan)
        outcomes: list[ApplyOutcome] = []
        command_cls: Any | None = None
        for change in changes:
            record_uid_ref = _rotation_change_record_uid(change)

            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    conflict_outcome(
                        change,
                        details={"reason": change.reason or ""},
                        keeper_uid=change.keeper_uid or record_uid_ref,
                        uid_ref=change.uid_ref or record_uid_ref,
                    )
                )
                continue

            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE):
                details: dict[str, Any] = {"dry_run": dry_run}
                if change.reason is not None:
                    details["reason"] = change.reason
                outcomes.append(
                    noop_outcome(
                        change,
                        details,
                        keeper_uid=change.keeper_uid or record_uid_ref,
                        uid_ref=change.uid_ref or record_uid_ref,
                    )
                )
                continue

            kwargs = _rotation_command_kwargs(change)
            extra_secrets = tuple(extract_structured_secrets([change.before, change.after, kwargs]))
            safe_kwargs = scrub_diagnostic_context(dict(kwargs), extra_secrets=extra_secrets)
            if dry_run:
                outcomes.append(
                    outcome(
                        change,
                        "update",
                        {"dry_run": True, "kwargs": safe_kwargs},
                        keeper_uid=change.keeper_uid or record_uid_ref,
                        uid_ref=change.uid_ref or record_uid_ref,
                    )
                )
                continue

            self._ensure_keepercommander_version_for_apply()
            if command_cls is None:
                try:
                    from keeper_manifest.providers._commander_facade import import_commander_attr

                    PAMCreateRecordRotationCommand = import_commander_attr(
                        "keepercommander.commands.discoveryrotation",
                        "PAMCreateRecordRotationCommand",
                    )
                except (ImportError, AttributeError) as exc:
                    safe_exc = redact_command_output(None, str(exc), extra_secrets=extra_secrets)
                    raise CapabilityError(
                        reason=f"Commander PAMCreateRecordRotationCommand is unavailable: {safe_exc}",
                        uid_ref=change.uid_ref or record_uid_ref,
                        resource_type=change.resource_type,
                        next_action=(
                            "upgrade keepercommander to a version that provides "
                            "keepercommander.commands.discoveryrotation.PAMCreateRecordRotationCommand"
                        ),
                    ) from None
                command_cls = PAMCreateRecordRotationCommand

            canonical_record_uid = _strict_rotation_record_uid(change)
            kwargs = dict(kwargs)
            kwargs["record_name"] = canonical_record_uid
            uids_to_verify: list[tuple[str, str]] = [("record_uid_ref", canonical_record_uid)]
            for kw_key, label in (
                ("resource", "resource_uid_ref"),
                ("config", "config_uid_ref"),
                ("admin", "admin_uid_ref"),
            ):
                if kwargs.get(kw_key) not in (None, ""):
                    cleaned = _pam_extended_clean_ref(kwargs[kw_key]).strip()
                    validated = _require_canonical_rotation_uid(
                        cleaned,
                        field_name=label,
                        change=change,
                    )
                    kwargs[kw_key] = validated
                    uids_to_verify.append((label, validated))
            safe_kwargs = scrub_diagnostic_context(dict(kwargs), extra_secrets=extra_secrets)
            attempted_write = False

            def _run_rotation(
                change: Any = change,
                command_cls: Any = command_cls,
                kwargs: Any = kwargs,
                canonical_record_uid: str = canonical_record_uid,
                uids_to_verify: list[tuple[str, str]] = uids_to_verify,
            ) -> Any:
                nonlocal attempted_write
                if attempted_write:
                    raise CapabilityError(
                        reason=(
                            "rotation-policy.v1 apply cannot be replayed after an uncertain "
                            "write attempt"
                        ),
                        uid_ref=change.uid_ref or canonical_record_uid,
                        resource_type=change.resource_type,
                        next_action="inspect live PAM rotation settings and re-plan before retrying",
                    )
                params = self._get_keeper_params()
                _sync_down_with_rotation_cache_stash(params)
                _verify_owned_record_uids(params, uids_to_verify, change=change)
                command = command_cls()
                if not hasattr(command, "execute"):
                    raise CapabilityError(
                        reason=(
                            "Commander PAMCreateRecordRotationCommand has no "
                            "execute(params, **kwargs) API"
                        ),
                        uid_ref=change.uid_ref or canonical_record_uid,
                        resource_type=change.resource_type,
                        next_action=(
                            "need PAMCreateRecordRotationCommand.execute(params, "
                            "record_name, schedule_json_data, schedule_cron_data, on_demand, "
                            "rotation_profile, resource, config, enable, disable, force)"
                        ),
                    )
                attempted_write = True
                return command.execute(params, **kwargs)

            try:
                self._with_keeper_session_refresh(_run_rotation)
            except CapabilityError:
                raise
            except Exception as exc:
                safe_exc = redact_command_output(None, str(exc), extra_secrets=extra_secrets)
                raise CapabilityError(
                    reason=f"rotation-policy.v1 apply failed: {type(exc).__name__}: {safe_exc}",
                    uid_ref=change.uid_ref or canonical_record_uid,
                    resource_type=change.resource_type,
                    next_action=(
                        "verify the PAM record UID, optional resource/config UIDs, "
                        "schedule payload, and Commander session permissions"
                    ),
                    context={"kwargs": safe_kwargs},
                ) from None

            outcomes.append(
                outcome(
                    change,
                    "update",
                    {"dry_run": False, "kwargs": safe_kwargs},
                    keeper_uid=canonical_record_uid,
                    uid_ref=change.uid_ref or canonical_record_uid,
                )
            )
        return outcomes

    def discover_pam_extended(self, manifest_source: Any) -> dict[str, Any]:
        """Return PAM extended configuration (session policies, approval gates, discovery rules)."""
        try:
            base = self._discover_privileged_access(manifest_source)
            result = dict(base.get("extended", {}))
        except Exception:  # noqa: BLE001
            result = {}

        desired_rules: list[dict[str, Any]] = []
        if hasattr(manifest_source, "model_dump"):
            dumped = manifest_source.model_dump(mode="python", exclude_none=True, by_alias=True)
            desired_rules = [
                dict(r) for r in (dumped.get("discovery_rules") or []) if isinstance(r, Mapping)
            ]
        elif isinstance(manifest_source, Mapping):
            desired_rules = [
                dict(r)
                for r in (manifest_source.get("discovery_rules") or [])
                if isinstance(r, Mapping)
            ]

        if not desired_rules:
            return result

        try:
            import contextlib  # noqa: PLC0415
            import io  # noqa: PLC0415
            import json as _json  # noqa: PLC0415

            from keeper_manifest.providers._commander_facade import commander_attr  # noqa: PLC0415

            PAMGatewayActionDiscoverRuleListCommand = commander_attr(
                "keepercommander.commands.discoveryrotation",
                "PAMGatewayActionDiscoverRuleListCommand",
            )

            params = self._get_keeper_params()
            cmd = PAMGatewayActionDiscoverRuleListCommand()
            rules_by_gw: dict[tuple[str, str], list[dict[str, Any]]] = {}
            for dr in desired_rules:
                gw_raw = dr.get("gateway_uid_ref") or dr.get("gateway_uid") or dr.get("gateway")
                if not gw_raw:
                    continue
                gw = canonical_ref_key(str(gw_raw))
                cfg_raw = (
                    dr.get("config_uid_ref") or dr.get("configuration_uid") or dr.get("config_uid")
                )
                cfg = canonical_ref_key(str(cfg_raw)) if cfg_raw else ""
                key = (gw, cfg)
                if key in rules_by_gw:
                    continue
                buf = io.StringIO()
                kwargs: dict[str, Any] = {"gateway": gw, "format": "json"}
                if cfg:
                    kwargs["configuration_uid"] = cfg
                with contextlib.redirect_stdout(buf):
                    ret = cmd.execute(params, **kwargs)
                parsed: Any = ret
                if parsed is None:
                    raw_out = buf.getvalue().strip()
                    if raw_out:
                        parsed = _json.loads(raw_out)
                if isinstance(parsed, Mapping) and isinstance(parsed.get("rules"), list):
                    rules_by_gw[key] = [
                        dict(item) for item in parsed["rules"] if isinstance(item, Mapping)
                    ]
                else:
                    rules_by_gw[key] = []

            live_discovery_rules: list[dict[str, Any]] = []
            for dr in desired_rules:
                gw_raw = dr.get("gateway_uid_ref") or dr.get("gateway_uid") or dr.get("gateway")
                if not gw_raw:
                    continue
                gw = canonical_ref_key(str(gw_raw))
                cfg_raw = (
                    dr.get("config_uid_ref") or dr.get("configuration_uid") or dr.get("config_uid")
                )
                cfg = canonical_ref_key(str(cfg_raw)) if cfg_raw else ""
                candidates = rules_by_gw.get((gw, cfg), [])
                uid_ref = str(dr.get("uid_ref") or "")
                name = str(dr.get("name") or uid_ref)
                desired_rule_id = str(dr.get("rule_id") or "")
                matched: dict[str, Any] | None = None
                for cand in candidates:
                    cand_id = str(cand.get("rule_id") or "")
                    cand_name = str(cand.get("name") or "")
                    if (desired_rule_id and cand_id == desired_rule_id) or (
                        cand_name and cand_name in {name, uid_ref}
                    ):
                        matched = cand
                        break
                if matched is None:
                    continue
                live_row = {
                    "uid_ref": uid_ref,
                    "name": str(matched.get("name") or name),
                    "gateway_uid_ref": gw_raw,
                }
                if cfg_raw:
                    live_row["config_uid_ref"] = cfg_raw
                statement = str(matched.get("rule") or "")
                cidr_match = re.search(r"\bip\s+in\s*\[\s*['\"]([^'\"]+)['\"]\s*\]", statement)
                if cidr_match:
                    live_row["target_cidr"] = cidr_match.group(1)
                type_match = re.search(r"recordType\s*==\s*['\"]([^'\"]+)['\"]", statement)
                if type_match and dr.get("protocol"):
                    from keeper_manifest.providers._commander.pam_extended import (
                        _PROTOCOL_RECORD_TYPE,
                    )

                    if _PROTOCOL_RECORD_TYPE.get(str(dr["protocol"]).lower()) == type_match.group(
                        1
                    ):
                        live_row["protocol"] = dr["protocol"]
                rule_id_val = str(matched.get("rule_id") or "")
                if rule_id_val:
                    live_row["keeper_uid"] = rule_id_val
                    if "rule_id" in dr:
                        live_row["rule_id"] = rule_id_val
                if "priority" in dr and matched.get("priority") is not None:
                    live_row["priority"] = int(matched["priority"])
                if "rule_action" in dr and matched.get("action"):
                    live_row["rule_action"] = str(matched["action"]).lower()
                live_discovery_rules.append(live_row)

            if live_discovery_rules or "discovery_rules" not in result:
                result["discovery_rules"] = live_discovery_rules
        except (CapabilityError, ImportError, AttributeError, TypeError, ValueError):
            pass

        return result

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
        immediately (named rotation-schedule API absent in Commander 18.0.0 -
        ``PAMCreateRecordRotationCommand`` is per-record only).

        Gateway / service-mapping blocks raise for unsupported resource types.
        """
        changes = _pam_extended_plan_changes(plan)

        # Fail-fast: surface rotation_schedule gap before touching any live state
        rotation_changes = [
            c
            for c in changes
            if c.resource_type == _PAM_EXTENDED_ROTATION_SCHEDULE
            and c.kind in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE)
            and not _pam_extended_schedule_record_uid(c)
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
                    conflict_outcome(
                        change,
                        details={"reason": change.reason or ""},
                        keeper_uid=change.keeper_uid or "",
                        uid_ref=change.uid_ref or name,
                    )
                )
                continue
            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
                details: dict[str, Any] = {"dry_run": dry_run}
                if change.reason is not None:
                    details["reason"] = change.reason
                outcomes.append(
                    noop_outcome(
                        change,
                        details,
                        keeper_uid=change.keeper_uid or "",
                        uid_ref=change.uid_ref or name,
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

            if (
                change.kind is ChangeKind.DELETE
                and not dry_run
                and getattr(plan, "allow_delete", False) is not True
            ):
                raise CapabilityError(
                    reason=(
                        f"{change.resource_type} DELETE requires plan.allow_delete=True "
                        "(--allow-delete)"
                    ),
                    uid_ref=change.uid_ref or name,
                    resource_type=change.resource_type,
                    next_action="re-run plan/apply with --allow-delete before deleting PAM extended rules",
                )

            if change.resource_type == _PAM_EXTENDED_DISCOVERY_RULE and change.kind in (
                ChangeKind.UPDATE,
                ChangeKind.DELETE,
            ):
                verified_rule_id = _discovery_rule_target_id(change)
            else:
                verified_rule_id = ""

            # _pam_extended_command_spec raises CapabilityError for rotation_schedule
            # (already guarded above) and unsupported types.
            module_name, class_name, kwargs, argv = _pam_extended_command_spec(change)
            if (
                change.resource_type == _PAM_EXTENDED_DISCOVERY_RULE
                and change.kind is ChangeKind.DELETE
            ):
                gateway = _pam_extended_discovery_gateway(change)
                cfg_raw = _pam_extended_payload_value(
                    change,
                    "config_uid_ref",
                    "configuration_uid",
                    "config_uid",
                    "pam_configuration_uid",
                    "pam_configuration_uid_ref",
                )
                cfg_clean = (
                    _pam_extended_clean_ref(cfg_raw).strip() if cfg_raw not in (None, "") else None
                )
                kwargs = {"gateway": gateway, "rule_id": verified_rule_id}
                argv = [
                    "pam",
                    "action",
                    "discover",
                    "rule",
                    "remove",
                    "--gateway",
                    gateway,
                    "--rule-id",
                    verified_rule_id,
                ]
                if cfg_clean:
                    kwargs["configuration_uid"] = cfg_clean
                    argv += ["--configuration-uid", cfg_clean]
                module_name = _DR_MODULE
                class_name = _DR_REMOVE_CLASS
            elif (
                change.resource_type == _PAM_EXTENDED_DISCOVERY_RULE
                and change.kind is ChangeKind.UPDATE
            ):
                kwargs = dict(kwargs)
                kwargs["rule_id"] = verified_rule_id

            if dry_run:
                outcomes.append(
                    outcome(
                        change,
                        change.kind.value,
                        {
                            "dry_run": True,
                            "kwargs": {
                                k: v
                                for k, v in kwargs.items()
                                if k != "statement" or len(str(v)) < 200
                            },
                            "commander_argv": argv,
                        },
                        keeper_uid=verified_rule_id or change.keeper_uid or "",
                        uid_ref=change.uid_ref or name,
                    )
                )
                continue

            if not version_checked:
                self._ensure_keepercommander_version_for_apply()
                version_checked = True
            resolved_keeper_uid = self._run_pam_discovery_rule_in_process(
                module_name=module_name,
                class_name=class_name,
                kwargs=kwargs,
                change=change,
            )
            outcomes.append(
                outcome(
                    change,
                    change.kind.value,
                    {
                        "dry_run": False,
                        "kwargs": {
                            k: v for k, v in kwargs.items() if k != "statement" or len(str(v)) < 200
                        },
                        "commander_argv": argv,
                    },
                    keeper_uid=resolved_keeper_uid or verified_rule_id or change.keeper_uid or "",
                    uid_ref=change.uid_ref or name,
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
    ) -> str:
        """Execute a PAM discovery rule (or extended PAM) command in-process with readback."""
        import contextlib
        import io
        import logging

        stdout = ""
        stderr = ""
        extra_secrets = tuple(extract_structured_secrets([change.before, change.after, kwargs]))
        uids_to_verify: list[tuple[str, str]] = []
        for kw_key, label in (
            ("record_name", "record_uid"),
            ("config", "configuration_uid"),
            ("configuration_uid", "configuration_uid"),
            ("machine_uid", "machine_uid_ref"),
            ("user_uid", "user_uid_ref"),
        ):
            if kwargs.get(kw_key) not in (None, ""):
                validated = _require_canonical_rotation_uid(
                    kwargs[kw_key],
                    field_name=label,
                    change=change,
                )
                kwargs[kw_key] = validated
                uids_to_verify.append((label, validated))

        is_discovery_rule = change.resource_type == _PAM_EXTENDED_DISCOVERY_RULE
        attempted_write = False

        def run_once() -> str:
            nonlocal stdout, stderr, attempted_write
            if attempted_write:
                raise CapabilityError(
                    reason=(
                        f"PAM extended apply via {class_name} cannot be replayed after an "
                        "uncertain write attempt"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="inspect live PAM discovery rules / schedules and re-plan before retrying",
                )
            params = self._get_keeper_params()
            try:
                module = importlib.import_module(module_name)
                command_cls = getattr(module, class_name)
            except (ImportError, AttributeError) as exc:
                safe_exc = redact_command_output(None, str(exc), extra_secrets=extra_secrets)
                raise CapabilityError(
                    reason=f"Commander pam discovery rule command {module_name}.{class_name} is unavailable: {safe_exc}",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action=(
                        "upgrade keepercommander to a release that provides the requested "
                        "PAM discovery rule command"
                    ),
                ) from None

            command = command_cls()
            if not hasattr(command, "execute"):
                raise CapabilityError(
                    reason=f"Commander {class_name} has no execute(params, **kwargs)",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="upgrade keepercommander",
                )

            from keeper_manifest.providers._commander_facade import keeper_api_module

            api = keeper_api_module()

            api.sync_down(params)
            if uids_to_verify:
                _verify_owned_record_uids(params, uids_to_verify, change=change)

            prior_rule_ids: set[str] = set()
            if is_discovery_rule:
                before_rules = _read_gateway_discovery_rules(
                    params,
                    gateway=str(kwargs.get("gateway") or ""),
                    configuration_uid=(
                        str(kwargs["configuration_uid"])
                        if kwargs.get("configuration_uid") not in (None, "")
                        else None
                    ),
                    change=change,
                )
                prior_rule_ids = {
                    str(r.get("rule_id") or "").strip()
                    for r in before_rules
                    if str(r.get("rule_id") or "").strip()
                }
                if change.kind in (ChangeKind.UPDATE, ChangeKind.DELETE):
                    target_rule_id = str(kwargs.get("rule_id") or "").strip()
                    if target_rule_id not in prior_rule_ids:
                        raise CapabilityError(
                            reason=(
                                f"PAM discovery rule {target_rule_id!r} was not found on "
                                f"gateway {kwargs.get('gateway')!r} before {change.kind.value}"
                            ),
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                            next_action="re-plan from live gateway discovery rules before applying",
                        )

            buf_out = io.StringIO()
            buf_err = io.StringIO()
            err_log_handler = logging.StreamHandler(buf_err)
            err_log_handler.setLevel(logging.WARNING)
            root_logger = logging.getLogger()
            root_logger.addHandler(err_log_handler)
            attempted_write = True
            try:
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

            combined = (stdout + "\n" + stderr).lower()
            if any(
                marker in combined
                for marker in (
                    "rule was not added",
                    "rule was not removed",
                    "rules have not been removed",
                    "rule was not updated",
                    "could not find the gateway",
                    "multiple configuration",
                    "either --rule-id or --remove-all are required",
                    "rule id does not exist",
                    "is not part of this application/gateway",
                )
            ):
                safe_out = redact_command_output(
                    None, (stdout.strip() or stderr.strip())[-2000:], extra_secrets=extra_secrets
                )
                safe_err = redact_command_output(None, stderr[-1000:], extra_secrets=extra_secrets)
                raise CapabilityError(
                    reason=(
                        f"PAM discovery rule command {class_name} failed - "
                        f"gateway '{kwargs.get('gateway')}': {safe_out}"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action=(
                        "verify the gateway is online and the --gateway / --rule-id values match; "
                        "check discovery rule command help for statement syntax"
                    ),
                    context={"stdout": safe_out, "stderr": safe_err},
                )

            if not is_discovery_rule:
                return str(kwargs.get("record_name") or change.keeper_uid or "")

            after_rules = _read_gateway_discovery_rules(
                params,
                gateway=str(kwargs.get("gateway") or ""),
                configuration_uid=(
                    str(kwargs["configuration_uid"])
                    if kwargs.get("configuration_uid") not in (None, "")
                    else None
                ),
                change=change,
            )
            after_by_id: dict[str, dict[str, Any]] = index_unique(
                (r for r in after_rules if str(r.get("rule_id") or "").strip()),
                key_fn=lambda r: str(r.get("rule_id") or "").strip(),
                error_factory=lambda key, _first, _second: CapabilityError(
                    reason=f"duplicate gateway discovery rule_id {key!r} returned by readback",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="inspect gateway discovery rules in Keeper Commander and deduplicate",
                ),
            )
            if change.kind is ChangeKind.CREATE:
                created_ids = sorted(set(after_by_id) - prior_rule_ids)
                if len(created_ids) != 1:
                    raise CapabilityError(
                        reason=(
                            f"PAM discovery rule CREATE readback failed on gateway "
                            f"{kwargs.get('gateway')!r}: expected 1 new rule_id, found {len(created_ids)}"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action="inspect gateway discovery rules in Keeper Commander and re-plan",
                    )
                return created_ids[0]

            target_rule_id = str(kwargs.get("rule_id") or "").strip()
            if change.kind is ChangeKind.DELETE:
                if target_rule_id in after_by_id:
                    raise CapabilityError(
                        reason=(
                            f"PAM discovery rule DELETE readback failed: rule {target_rule_id!r} "
                            "is still present after remove"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action="inspect gateway discovery rules in Keeper Commander and retry",
                    )
                return target_rule_id

            updated_row = after_by_id.get(target_rule_id)
            if updated_row is None:
                raise CapabilityError(
                    reason=(
                        f"PAM discovery rule UPDATE readback failed: rule {target_rule_id!r} "
                        "missing after update"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="inspect gateway discovery rules in Keeper Commander and re-plan",
                )
            expected_action = str(kwargs.get("rule_action") or "").strip().lower()
            live_action = str(updated_row.get("action") or "").strip().lower()
            if expected_action and live_action and live_action != expected_action:
                raise CapabilityError(
                    reason=(
                        f"PAM discovery rule UPDATE readback mismatch on {target_rule_id!r}: "
                        f"expected action {expected_action!r}, got {live_action!r}"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="inspect gateway discovery rule state in Keeper Commander",
                )
            if kwargs.get("priority") is not None and updated_row.get("priority") is not None:
                if int(updated_row["priority"]) != int(kwargs["priority"]):
                    raise CapabilityError(
                        reason=(
                            f"PAM discovery rule UPDATE readback mismatch on {target_rule_id!r}: "
                            f"expected priority {kwargs['priority']!r}, got {updated_row['priority']!r}"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action="inspect gateway discovery rule state in Keeper Commander",
                    )
            return target_rule_id

        try:
            return str(self._with_keeper_session_refresh(run_once) or "")
        except CapabilityError:
            raise
        except Exception as exc:
            safe_exc = redact_command_output(None, str(exc), extra_secrets=extra_secrets)
            safe_out = redact_command_output(None, stdout[-2000:], extra_secrets=extra_secrets)
            safe_err = redact_command_output(None, stderr[-1000:], extra_secrets=extra_secrets)
            safe_kw = scrub_diagnostic_context(
                {k: v for k, v in kwargs.items() if k != "statement"},
                extra_secrets=extra_secrets,
            )
            raise CapabilityError(
                reason=(
                    f"PAM discovery rule apply failed via {class_name}: "
                    f"{type(exc).__name__}: {safe_exc}"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=(
                    "verify the gateway is online, the gateway_uid_ref is correct, "
                    "and the statement CIDR is reachable from the gateway"
                ),
                context={
                    "kwargs": safe_kw,
                    "stdout": safe_out,
                    "stderr": safe_err,
                },
            ) from None

    # ------------------------------------------------------------------ #
    # Discover / readback helpers                                          #
    # ------------------------------------------------------------------ #

    def discover_rotation_schedules(self, manifest_source: Any) -> dict[str, Any]:  # noqa: ARG002
        """List every tenant rotation schedule via the PAM router primitive.

        Unlike :meth:`discover_rotation_policies` (which reads back per-record
        rotation info for the manifest's ``applies_to`` UIDs), this enumerates
        *all* rotation schedules registered with the router - including records
        not referenced by the manifest. It wraps
        ``router_helper.router_get_rotation_schedules`` with a
        ``PAMGenericUidsRequest`` (the same primitive behind
        ``pam rotation list``). Returns a dict keyed by record UID string.

        Live readback requires a Commander session with a reachable PAM router;
        ``--provider mock`` returns an empty map for offline planning.
        """
        try:
            self._ensure_keepercommander_version_for_apply()
            router_helper = import_commander_module("keepercommander.commands.pam.router_helper")
            pam_pb2 = import_commander_module("keepercommander.proto.pam_pb2")
            km_utils = import_commander_module("keepercommander.utils")
        except (ImportError, AttributeError) as exc:
            safe_exc = redact_command_output(None, str(exc))
            raise CapabilityError.from_command(
                family="rotation-policy.v1",
                reason=f"Commander rotation schedule listing is unavailable: {safe_exc}",
                next_action="upgrade keepercommander or use --provider mock for offline planning",
            ) from None

        try:
            params = self._get_keeper_params()
            request = pam_pb2.PAMGenericUidsRequest()
            response = router_helper.router_get_rotation_schedules(params, request)
        except Exception as exc:
            raise CapabilityError.from_command(
                family="rotation-policy.v1",
                reason=(f"Commander rotation schedule listing failed: {type(exc).__name__}: {exc}"),
                next_action="run keeper login and verify the PAM router is reachable",
                exc=exc,
            ) from exc

        schedules = list(getattr(response, "schedules", []) or []) if response else []
        result: dict[str, Any] = {}
        for entry in schedules:
            record_uid = _encode_router_uid(km_utils, getattr(entry, "recordUid", None))
            if not record_uid:
                continue
            result[record_uid] = {
                "record_uid_ref": record_uid,
                "configuration_uid": _encode_router_uid(
                    km_utils, getattr(entry, "configurationUid", None)
                ),
                "controller_uid": _encode_router_uid(
                    km_utils, getattr(entry, "controllerUid", None)
                ),
                "schedule_data": list(getattr(entry, "scheduleData", []) or []),
                "no_schedule": bool(getattr(entry, "noSchedule", False)),
            }
        return result

    def discover_rotation_policies(self, manifest_source: Any) -> dict[str, Any]:
        """Return live rotation policy info keyed by record_uid string.

        Calls ``PAMRouterGetRotationInfo`` for each ``applies_to`` UID
        declared in the manifest. Raises ``CapabilityError`` when Commander
        discovery is unavailable so planning cannot proceed from empty state.
        """
        import json as _json

        try:
            self._ensure_keepercommander_version_for_apply()
            mod = import_commander_module("keepercommander.commands.discoveryrotation")
            cmd = mod.PAMRouterGetRotationInfo()
        except (ImportError, AttributeError) as exc:
            raise CapabilityError.from_command(
                family="rotation-policy.v1",
                command="PAMRouterGetRotationInfo",
                reason=f"Commander rotation policy discovery is unavailable: {exc}",
                next_action="upgrade keepercommander or use --provider mock for offline planning",
                exc=exc,
            ) from exc

        manifest_dict: dict[str, Any] = {}
        if hasattr(manifest_source, "policies"):
            for policy in manifest_source.policies:
                for uid in getattr(policy, "applies_to", []):
                    manifest_dict[uid] = True
        elif isinstance(manifest_source, dict):
            for pol in manifest_source.get("policies") or []:
                for uid in pol.get("applies_to") or []:
                    manifest_dict[uid] = True

        try:
            params = self._get_keeper_params()
            cache_stash = _sync_down_with_rotation_cache_stash(params)
        except Exception as exc:
            raise CapabilityError.from_command(
                family="rotation-policy.v1",
                reason=f"Commander session unavailable for rotation policy discovery: {type(exc).__name__}: {exc}",
                next_action="run keeper login or provide a valid Commander/KSM login helper",
                exc=exc,
            ) from exc

        result: dict[str, Any] = {}
        for record_uid in manifest_dict:
            try:
                raw = cmd.execute(params, record_uid=record_uid, format="json")
                if isinstance(raw, str):
                    row = _json.loads(raw)
                elif isinstance(raw, dict):
                    row = raw
                else:
                    row = {}
                if not row and record_uid in cache_stash:
                    row = dict(cache_stash[record_uid])
                if not row:
                    continue
                result[record_uid] = _normalise_rotation_readback(row, record_uid)
            except Exception as exc:
                if record_uid in cache_stash:
                    result[record_uid] = _normalise_rotation_readback(
                        dict(cache_stash[record_uid]),
                        record_uid,
                    )
                    continue
                raise CapabilityError(
                    reason=(
                        "Commander rotation policy discovery failed for "
                        f"{record_uid}: {type(exc).__name__}: {exc}"
                    ),
                    next_action="verify the record UID exists and Commander can read PAM rotation info",
                    live_identifier=record_uid,
                ) from exc
        return result


__all__ = [
    "_SCHEDULE_ALIAS",
    "RotationHandler",
    "_encode_router_uid",
    "_normalise_rotation_readback",
    "_rotation_readback_enabled",
    "_rotation_readback_schedule_type",
    "_sync_down_with_rotation_cache_stash",
]
