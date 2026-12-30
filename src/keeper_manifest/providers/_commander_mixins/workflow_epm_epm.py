"""EPM policy discovery helpers for the workflow/EPM Commander mixin.

This module keeps Commander PEDM row parsing and manifest-shape normalization
away from the apply-heavy mixin. It is internal implementation detail only.
"""

from __future__ import annotations

import base64
import contextlib
import io
import json
import logging
import re
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.epm import (
    _epm_canonical_policy_type,
    _epm_dry_run_outcome,
    _epm_policy_kwargs,
    _epm_policy_target,
)
from keeper_manifest.providers._commander_facade import (
    commander_attr,
    commander_module,
    keeper_api_module,
    keeper_utils_module,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
    _hydrate_enterprise_session,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_command import (
    _run_commander_verb,
)
from keeper_manifest.providers.commander_cli import _plan_changes, _source_dict

logger = logging.getLogger(__name__)

_EPM_COMMAND_MODULE = "keepercommander.commands.pedm.pedm_admin"
_UPGRADE_KEEPERCOMMANDER = (
    "upgrade keepercommander to 18.0.0+ and verify Commander session permissions"
)
_POLICY_ID_RE = re.compile(r"Policy ID:\s*([A-Za-z0-9_-]{8,})")
_EPM_MARKER_KEY = "keeper_manifest_marker"

_COLLECTION_TYPE_MAP: dict[str, int] = {
    "os_build": 1,
    "osbuild": 1,
    "application": 2,
    "user_account": 3,
    "group_account": 4,
    "application_name": 5,
    "app_name": 5,
    "user_name": 10,
    "username": 10,
    "custom_app": 102,
    "customapp": 102,
    "custom_app_collection": 102,
    "app": 102,
    "allowlist": 102,
    "blocklist": 102,
    "watchlist": 102,
    "custom_user": 103,
    "customuser": 103,
    "custom_user_collection": 103,
    "user": 103,
    "system_app": 105,
    "os_version": 202,
    "osversion": 202,
}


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


def _epm_manifest_watchlist_name_maps(
    manifest_source: Any,
) -> tuple[dict[str, str], dict[str, str]]:
    """Return ``(uid_ref -> name, name -> uid_ref)`` for declared watchlists."""
    data = _source_dict(manifest_source)
    watchlists = data.get("watchlists") or []
    uid_ref_to_name: dict[str, str] = {}
    name_to_uid_ref: dict[str, str] = {}
    if not isinstance(watchlists, list):
        return uid_ref_to_name, name_to_uid_ref
    for row in watchlists:
        if not isinstance(row, Mapping):
            continue
        name = row.get("name")
        if name in (None, ""):
            continue
        name_str = str(name).strip()
        name_key = name_str.casefold()
        uid_ref = str(row.get("uid_ref") or name_str).strip()
        if name_str:
            if uid_ref:
                if uid_ref in uid_ref_to_name:
                    raise CapabilityError(
                        reason=f"duplicate EPM watchlist uid_ref {uid_ref!r}",
                        resource_type="epm_watchlist",
                        next_action="use unique uid_ref values for EPM watchlists",
                    )
                if name_key in name_to_uid_ref:
                    raise CapabilityError(
                        reason=f"ambiguous duplicate EPM watchlist name {name_str!r}",
                        resource_type="epm_watchlist",
                        next_action="rename or deduplicate EPM watchlists in the manifest",
                    )
                uid_ref_to_name[uid_ref] = name_str
                name_to_uid_ref[name_key] = uid_ref
    return uid_ref_to_name, name_to_uid_ref


def _epm_declared_collections(mapping: Mapping[str, Any]) -> list[str]:
    raw = (
        mapping["collections"]
        if mapping.get("collections") is not None
        else mapping.get("target_groups")
    )
    return _epm_split_list(raw)


def _epm_desired_policy_groups(manifest_source: Any) -> dict[str, set[str]]:
    """Map desired policy name / uid_ref -> declared target_groups/collections tokens."""
    data = _source_dict(manifest_source)
    policies = data.get("policies") or []
    out: dict[str, set[str]] = {}
    if not isinstance(policies, list):
        return out
    for row in policies:
        if not isinstance(row, Mapping):
            continue
        refs = set(_epm_declared_collections(row))
        name = row.get("name")
        uid_ref = row.get("uid_ref")
        if name not in (None, ""):
            out[str(name)] = refs
        if uid_ref not in (None, ""):
            out[str(uid_ref)] = refs
    return out


_PEDM_COLLECTION_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")


def _is_pedm_collection_uid(value: str) -> bool:
    """Return True if *value* is a canonical 22-char 16-byte URL-safe base64 PEDM UID."""
    if (
        not isinstance(value, str)
        or not value
        or value in {"*", "all"}
        or value.startswith("@")
        or not _PEDM_COLLECTION_UID_RE.fullmatch(value)
    ):
        return False
    try:
        raw = base64.urlsafe_b64decode((value + "==").encode("ascii"))
    except (ValueError, TypeError):
        return False
    return len(raw) == 16


def _require_canonical_pedm_uid(
    value: Any,
    *,
    label: str,
    change: Any,
) -> str:
    text = str(value or "").strip()
    if not _is_pedm_collection_uid(text):
        raise CapabilityError(
            reason=(
                f"EPM {label} requires a canonical 22-character PEDM UID; "
                "names, wildcards, and pseudo-selectors (@orphan_resource) are refused"
            ),
            uid_ref=getattr(change, "uid_ref", None),
            resource_type=getattr(change, "resource_type", None),
            next_action=f"pin an exact 22-character PEDM {label} UID with verified ownership marker",
        )
    return text


def _epm_collection_data_name(data: Any) -> str:
    parsed = data
    if isinstance(data, str) and data.strip():
        try:
            parsed = json.loads(data)
        except json.JSONDecodeError:
            return ""
    if isinstance(parsed, Mapping):
        for key in ("Name", "name", "DisplayName", "display_name"):
            val = parsed.get(key)
            if val not in (None, ""):
                return str(val).strip()
    return ""


def _epm_collection_uid_maps(
    params: Any,
    *,
    sync: bool = False,
    raise_on_error: bool = False,
) -> tuple[dict[str, list[str]], dict[str, str]]:
    """Return ``(name -> [collection_uid, ...], collection_uid -> name)`` from live PEDM collections."""
    if params is None or not getattr(params, "session_token", None):
        return {}, {}
    name_to_uids: dict[str, list[str]] = {}
    uid_to_name: dict[str, str] = {}
    plugin_ok = False
    plugin_exc: Exception | None = None
    try:
        admin_plugin = commander_module("keepercommander.pedm.admin_plugin")  # noqa: PLC0415

        plugin = admin_plugin.get_pedm_plugin(params)
        if sync and callable(getattr(plugin, "sync_down", None)):
            plugin.sync_down()
        entities = plugin.collections.get_all_entities()
        for coll in entities:
            uid = str(getattr(coll, "collection_uid", "") or "").strip()
            if not uid:
                continue
            name = _epm_collection_data_name(getattr(coll, "collection_data", None))
            if name:
                bucket = name_to_uids.setdefault(name, [])
                if uid not in bucket:
                    bucket.append(uid)
                uid_to_name[uid] = name
        plugin_ok = True
    except (CapabilityError, ImportError, AttributeError, TypeError, ValueError) as exc:
        plugin_exc = exc

    if name_to_uids:
        return name_to_uids, uid_to_name

    # Fallback: query PedmCollectionListCommand when admin_plugin cache is unavailable.
    import importlib

    cli_ok = False
    cli_exc: Exception | None = None
    try:
        list_cls = getattr(
            importlib.import_module(_EPM_COMMAND_MODULE), "PedmCollectionListCommand"
        )
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            res = list_cls().execute(params, verbose=True, format="json")
        raw = buf.getvalue().strip()
        if not raw and isinstance(res, str):
            raw = res.strip()
        parsed = json.loads(raw) if raw else (res if isinstance(res, list) else [])
        if isinstance(parsed, list):
            for row in parsed:
                if not isinstance(row, Mapping):
                    continue
                uid = str(row.get("collection_uid") or "").strip()
                if not uid:
                    continue
                values = row.get("value")
                name = ""
                if isinstance(values, list):
                    for item in values:
                        text = str(item)
                        if text.startswith("Name="):
                            name = text.split("=", 1)[1].strip()
                            break
                elif isinstance(values, str):
                    for part in values.splitlines():
                        if part.strip().startswith("Name="):
                            name = part.strip().split("=", 1)[1].strip()
                            break
                if name:
                    bucket = name_to_uids.setdefault(name, [])
                    if uid not in bucket:
                        bucket.append(uid)
                    uid_to_name[uid] = name
        cli_ok = True
    except (CapabilityError, ImportError, AttributeError, TypeError, ValueError) as exc:
        cli_exc = exc
    if raise_on_error and not plugin_ok and not cli_ok:
        err = cli_exc or plugin_exc
        if isinstance(err, CapabilityError):
            raise err
        raise CapabilityError(
            reason=(
                "EPM pre-create collection snapshot failed "
                f"({type(err).__name__ if err else 'unknown'})"
            ),
            resource_type="epm_collection",
            next_action=_UPGRADE_KEEPERCOMMANDER,
        ) from err
    return name_to_uids, uid_to_name


def _normalize_discovered_collection_refs(
    raw_refs: list[str],
    *,
    uid_to_name: Mapping[str, str],
    name_to_uid_ref: Mapping[str, str],
    desired_refs: set[str],
) -> list[str]:
    """Translate discovered PEDM collection UIDs back to declared watchlist names/uid_refs."""
    out: list[str] = []
    for ref in raw_refs:
        if ref in {"*", "all"} or ref in desired_refs:
            mapped = ref
        else:
            cname = uid_to_name.get(ref)
            if cname:
                wl_uid_ref = name_to_uid_ref.get(cname) or name_to_uid_ref.get(
                    cname.strip().casefold()
                )
                if wl_uid_ref and wl_uid_ref in desired_refs and cname not in desired_refs:
                    mapped = wl_uid_ref
                else:
                    mapped = cname
            else:
                mapped = ref
        if mapped not in out:
            out.append(mapped)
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
        elif value == "justification":
            value = "justify"
        elif value == "denied":
            value = "deny"
        elif value == "operatorapproval":
            value = "operator_approval"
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


def _epm_marker_matches_manifest(
    marker: Mapping[str, Any] | None,
    *,
    manifest_name: str = "",
    expected_uid_ref: str | None = None,
) -> bool:
    if not isinstance(marker, Mapping) or marker.get("manager") != "keeper-manifest":
        return False
    m_name = str(marker.get("manifest") or "").strip()
    if not m_name:
        return False
    if manifest_name and m_name != manifest_name:
        return False
    if (
        expected_uid_ref
        and marker.get("uid_ref") not in (None, "")
        and str(marker.get("uid_ref")) != str(expected_uid_ref)
    ):
        return False
    return True


def _epm_policy_uid_ref(
    row: Mapping[str, Any],
    desired_by_name: Mapping[str, str],
    *,
    manifest_name: str = "",
) -> str:
    _ = desired_by_name
    marker = _epm_extract_marker_dict(row.get("marker")) or _epm_extract_marker_dict(row)
    if (
        _epm_marker_matches_manifest(marker, manifest_name=manifest_name)
        and isinstance(marker, Mapping)
        and marker.get("uid_ref") not in (None, "")
    ):
        return str(marker["uid_ref"])
    uid = _epm_row_value(row, "policy_uid", "policy", "keeper_uid", "id")
    if uid not in (None, ""):
        return str(uid)
    name = _epm_row_value(row, "policy_name", "name", "PolicyName")
    if name not in (None, ""):
        return str(name)
    return "unknown-epm-policy"


def _epm_extract_marker_dict(value: Any) -> dict[str, Any] | None:
    if isinstance(value, str) and value.strip():
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            return None
    if isinstance(value, Mapping):
        if value.get("manager") == "keeper-manifest" and value.get("manifest"):
            return dict(value)
        nested = value.get(_EPM_MARKER_KEY) or value.get("marker")
        if isinstance(nested, str) and nested.strip():
            try:
                nested = json.loads(nested)
            except json.JSONDecodeError:
                nested = None
        if (
            isinstance(nested, Mapping)
            and nested.get("manager") == "keeper-manifest"
            and nested.get("manifest")
        ):
            return dict(nested)
    return None


def _epm_decode_raw_marker_payload(
    raw: Any,
    *,
    field_name: str,
    policy_uid: str,
    uid_ref: str,
) -> tuple[bool, Mapping[str, Any] | None]:
    """Decode a raw ``admin_data`` or ``data`` payload; raise CapabilityError if malformed."""
    if raw is None:
        return False, None
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CapabilityError(
                reason=f'EPM policy "{policy_uid}" has unreadable {field_name} marker payload',
                uid_ref=uid_ref,
                resource_type="epm_policy",
                next_action="remove or reconcile the existing ownership marker before adopting",
            ) from exc
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return False, None
        try:
            raw = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise CapabilityError(
                reason=(
                    f'EPM policy "{policy_uid}" has unparseable JSON in {field_name}; '
                    "refusing to overwrite"
                ),
                uid_ref=uid_ref,
                resource_type="epm_policy",
                next_action="remove or reconcile the existing ownership marker before adopting",
            ) from exc
    if isinstance(raw, Mapping):
        if not raw:
            return False, None
        return True, raw
    raise CapabilityError(
        reason=(
            f'EPM policy "{policy_uid}" has non-object {field_name} payload; refusing to overwrite'
        ),
        uid_ref=uid_ref,
        resource_type="epm_policy",
        next_action="remove or reconcile the existing ownership marker before adopting",
    )


def _epm_assert_policy_field_marker_compatible(
    raw: Any,
    *,
    field_name: str,
    manifest_name: str,
    policy_uid: str,
    uid_ref: str,
    allow_non_marker_keys: bool,
) -> None:
    """Validate raw ``admin_data`` / ``data`` directly without pre-filtering by manager."""
    has_content, parsed = _epm_decode_raw_marker_payload(
        raw,
        field_name=field_name,
        policy_uid=policy_uid,
        uid_ref=uid_ref,
    )
    if not has_content or parsed is None:
        return

    def _check_candidate(candidate: Any, label: str) -> None:
        has_cand, cand_map = _epm_decode_raw_marker_payload(
            candidate,
            field_name=label,
            policy_uid=policy_uid,
            uid_ref=uid_ref,
        )
        if not has_cand or not _epm_marker_matches_manifest(
            cand_map,
            manifest_name=manifest_name,
        ):
            raise CapabilityError(
                reason=(
                    f'EPM policy "{policy_uid}" already carries an ownership marker '
                    f"in {label} for a different manager or manifest; refusing to overwrite"
                ),
                uid_ref=uid_ref,
                resource_type="epm_policy",
                next_action="remove or reconcile the existing ownership marker before adopting",
            )

    checked_nested = False
    for key in (_EPM_MARKER_KEY, "marker"):
        if key in parsed:
            checked_nested = True
            _check_candidate(parsed[key], f"{field_name}.{key}")

    if "manager" in parsed or (not allow_non_marker_keys and not checked_nested):
        _check_candidate(parsed, field_name)


def _epm_live_markers_by_policy_uid(params: Any) -> dict[str, dict[str, Any]]:
    """Read PEDM policy ownership markers from ``admin_data`` or ``data`` when live."""
    if not getattr(params, "session_token", None):
        return {}
    try:
        admin_plugin = commander_module("keepercommander.pedm.admin_plugin")  # noqa: PLC0415

        plugin = admin_plugin.get_pedm_plugin(params)
        entities = plugin.policies.get_all_entities()
    except Exception:  # noqa: BLE001
        return {}
    markers: dict[str, dict[str, Any]] = {}
    for entity in entities:
        uid = getattr(entity, "policy_uid", None)
        if not uid:
            continue
        marker = _epm_extract_marker_dict(getattr(entity, "admin_data", None))
        if marker is None:
            marker = _epm_extract_marker_dict(getattr(entity, "data", None))
        if marker is not None:
            markers[str(uid)] = marker
    return markers


def _write_epm_policy_marker(
    params: Any,
    policy_uid: str,
    marker: dict[str, Any],
) -> bool:
    """Persist standardized ownership marker into PEDM policy ``plainData`` & ``data``."""
    if not policy_uid or not getattr(params, "session_token", None):
        return False
    manifest_name = str(marker.get("manifest") or "").strip()
    uid_ref = str(marker.get("uid_ref") or "")
    if not manifest_name:
        raise CapabilityError(
            reason=f'EPM policy "{policy_uid}" marker write refused: target manifest name is empty',
            uid_ref=uid_ref,
            resource_type="epm_policy",
            next_action="provide a non-empty manifest name before writing ownership markers",
        )
    try:
        api = keeper_api_module()  # noqa: PLC0415
        crypto = commander_module("keepercommander.crypto")
        utils = keeper_utils_module()  # noqa: PLC0415
        admin_plugin = commander_module("keepercommander.pedm.admin_plugin")
        pedm_pb2 = commander_module("keepercommander.proto.pedm_pb2")

        plugin = admin_plugin.get_pedm_plugin(params)
        plugin.sync_down()
        existing = plugin.policies.get_entity(policy_uid)
        if existing is None:
            return False
        _epm_assert_policy_field_marker_compatible(
            getattr(existing, "admin_data", None),
            field_name="admin_data",
            manifest_name=manifest_name,
            policy_uid=policy_uid,
            uid_ref=uid_ref,
            allow_non_marker_keys=False,
        )
        _epm_assert_policy_field_marker_compatible(
            getattr(existing, "data", None),
            field_name="data",
            manifest_name=manifest_name,
            policy_uid=policy_uid,
            uid_ref=uid_ref,
            allow_non_marker_keys=True,
        )
        rq = pedm_pb2.PolicyRequest()
        pu = pedm_pb2.PolicyUpdate()
        pu.policyUid = utils.base64_url_decode(existing.policy_uid)
        pu.plainData = json.dumps(marker, separators=(",", ":")).encode("utf-8")
        if isinstance(existing.data, Mapping) and getattr(existing, "policy_key", None):
            updated_data = dict(existing.data)
            updated_data[_EPM_MARKER_KEY] = marker
            pu.encryptedData = crypto.encrypt_aes_v2(
                json.dumps(updated_data).encode("utf-8"),
                existing.policy_key,
            )
        rq.updatePolicy.append(pu)
        api.execute_router(params, "pedm/modify_policy", rq, rs_type=pedm_pb2.PedmStatusResponse)
        plugin._need_sync = True
        return True
    except CapabilityError:
        raise
    except Exception as exc:  # noqa: BLE001
        logger.debug("could not persist PEDM ownership marker (%s)", type(exc).__name__)
        return False


_EPM_WIRE_POLICY_TYPES: dict[str, str] = {
    "elevation": "PrivilegeElevation",
    "file_access": "FileAccess",
    "command": "CommandLine",
    "least_privilege": "LeastPrivilege",
    "agentic_privilege_elevation": "AgenticPrivilegeElevation",
    "agentic_ai": "AgenticAi",
    "agentic_access": "AgenticAccess",
    "keeper_update": "KeeperUpdate",
}
_EPM_CLI_LEGACY_POLICY_TYPES = frozenset({"elevation", "file_access", "command", "least_privilege"})
_EPM_CLI_LEGACY_CONTROLS = frozenset(
    {"allow", "deny", "audit", "notify", "mfa", "justify", "approval"}
)
_EPM_DEFAULT_NOTIFICATION_MSG = (
    "A policy has been set to monitor mode.  When this policy is enabled, "
    "[mfa, justification, request] will be required to run this process as an administrator."
)


def _epm_wire_controls(raw_controls: Any) -> list[str]:
    out: list[str] = []
    for ctrl in _epm_split_list(raw_controls):
        norm = ctrl.strip().replace("-", "_").lower()
        if norm == "operator_approval":
            control_code = "OPERATORAPPROVAL"
        else:
            control_code = norm.upper()
        if control_code and control_code not in out:
            out.append(control_code)
    return out


def _epm_should_use_direct_plugin(params: Any, kwargs: Mapping[str, Any]) -> bool:
    if not getattr(params, "session_token", None):
        return False
    policy_type = str(kwargs.get("policy_type") or "elevation")
    if policy_type not in _EPM_CLI_LEGACY_POLICY_TYPES:
        return True
    for ctrl in kwargs.get("control") or ():
        if str(ctrl).strip().lower() not in _EPM_CLI_LEGACY_CONTROLS:
            return True
    return False


def _epm_build_policy_marker(
    provider: Any,
    plan: Any,
    change: Any,
    fallback_name: str,
) -> dict[str, Any]:
    get_src = getattr(provider, "_get_manifest_source", None)
    src_raw = get_src() if callable(get_src) else getattr(provider, "_manifest_source", None)
    src_dict = _source_dict(src_raw)
    marker_manifest_name = str(
        src_dict.get("name") or getattr(plan, "manifest_name", "") or "epm-policy.v1"
    )
    return {
        "manager": "keeper-manifest",
        "manifest": marker_manifest_name,
        "uid_ref": change.uid_ref or fallback_name,
    }


def _epm_default_policy_rules() -> list[dict[str, str]]:
    return [
        {
            "RuleName": "UserCheck",
            "ErrorMessage": "This user is not included in this policy",
            "RuleExpressionType": "BuiltInAction",
            "Expression": "CheckUser()",
        },
        {
            "RuleName": "MachineCheck",
            "ErrorMessage": "This Machine is not included in this policy",
            "RuleExpressionType": "BuiltInAction",
            "Expression": "CheckMachine()",
        },
        {
            "RuleName": "ApplicationCheck",
            "ErrorMessage": "This application is not included in this policy",
            "RuleExpressionType": "BuiltInAction",
            "Expression": "CheckFile(false)",
        },
        {
            "RuleName": "DateCheck",
            "ErrorMessage": "Current date is not covered by this policy",
            "RuleExpressionType": "BuiltInAction",
            "Expression": "CheckDate()",
        },
        {
            "RuleName": "TimeCheck",
            "ErrorMessage": "Current time is not covered by this policy",
            "RuleExpressionType": "BuiltInAction",
            "Expression": "CheckTime()",
        },
        {
            "RuleName": "DayCheck",
            "ErrorMessage": "Today is not included in this policy",
            "RuleExpressionType": "BuiltInAction",
            "Expression": "CheckDay()",
        },
    ]


def _epm_assert_pedm_statuses(
    statuses: Any,
    *,
    action_label: str,
    change: Any,
) -> None:
    for st in statuses or ():
        if hasattr(st, "success") and not st.success:
            raise CapabilityError(
                reason=f'{action_label} failed for "{getattr(st, "entity_uid", "")}": {getattr(st, "message", "unknown error")}',
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="verify PEDM permissions and policy fields",
            )


def _epm_create_policy_direct(
    params: Any,
    kwargs: Mapping[str, Any],
    *,
    change: Any,
    marker: dict[str, Any],
) -> str:
    utils = keeper_utils_module()  # noqa: PLC0415
    PedmPolicyMixin = commander_attr("keepercommander.commands.pedm.pedm_admin", "PedmPolicyMixin")
    admin_plugin = commander_module("keepercommander.pedm.admin_plugin")
    admin_types = commander_module("keepercommander.pedm.admin_types")

    plugin = admin_plugin.get_pedm_plugin(params)
    p_type = str(kwargs.get("policy_type") or "elevation")
    wire_type = _EPM_WIRE_POLICY_TYPES.get(p_type)
    if not wire_type:
        raise CapabilityError(
            reason=f"unsupported EPM policy_type {p_type!r}",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
        )
    policy_uid = utils.generate_uid()
    wire_controls = _epm_wire_controls(kwargs.get("control"))
    status_val = str(kwargs.get("status") or "enforce")
    disabled = str(kwargs.get("enable") or "on").strip().lower() == "off"
    if disabled:
        status_val = "off"
    notification_msg = kwargs.get("notification_message")
    require_ack = kwargs.get("require_acknowledgement")
    policy_data: dict[str, Any] = {
        "PolicyName": str(kwargs.get("policy_name") or ""),
        "PolicyType": wire_type,
        "PolicyId": policy_uid,
        "Status": status_val,
        "Actions": {
            "OnSuccess": {"Controls": wire_controls},
            "OnFailure": {"Command": ""},
        },
        "NotificationMessage": (
            str(notification_msg) if notification_msg is not None else _EPM_DEFAULT_NOTIFICATION_MSG
        ),
        "NotificationRequiresAcknowledge": require_ack == "on"
        if require_ack is not None
        else False,
        "RiskLevel": 50,
        "Operator": "And",
        "Rules": _epm_default_policy_rules(),
        _EPM_MARKER_KEY: marker,
    }
    policy_filter = PedmPolicyMixin.get_policy_filter(plugin, **kwargs)
    if policy_filter:
        policy_data.update(policy_filter)
    collection_defaults = {
        "CommandLine": {"UserCheck": ["*"], "MachineCheck": ["*"], "ApplicationCheck": []},
        "LeastPrivilege": {"UserCheck": [], "MachineCheck": ["*"], "ApplicationCheck": []},
    }.get(wire_type, {"UserCheck": ["*"], "MachineCheck": ["*"], "ApplicationCheck": ["*"]})
    for filter_name, default in {
        **collection_defaults,
        "DateCheck": [],
        "TimeCheck": [],
        "DayCheck": [],
    }.items():
        if policy_data.get(filter_name) is None:
            policy_data[filter_name] = default

    policy_key = utils.generate_aes_key()
    add_policy = admin_types.PedmPolicy(
        policy_uid=policy_uid,
        policy_key=policy_key,
        data=policy_data,
        admin_data=marker,
        disabled=disabled,
    )
    rs = plugin.modify_policies(add_policies=[add_policy])
    _epm_assert_pedm_statuses(
        getattr(rs, "add", None), action_label="EPM policy create", change=change
    )
    _epm_assert_pedm_statuses(
        getattr(rs, "remove", None), action_label="EPM policy create", change=change
    )
    plugin.sync_down()
    return policy_uid


def _epm_expected_manifest_name(provider: Any, plan: Any) -> str:
    get_src = getattr(provider, "_get_manifest_source", None)
    src_raw = get_src() if callable(get_src) else getattr(provider, "_manifest_source", None)
    src_dict = _source_dict(src_raw)
    return str(src_dict.get("name") or getattr(plan, "manifest_name", "") or "").strip()


def _epm_require_owned_policy_entity(
    params: Any,
    target_uid: str,
    *,
    expected_manifest: str,
    change: Any,
) -> tuple[Any, Any]:
    checked_uid = _require_canonical_pedm_uid(target_uid, label="policy", change=change)
    _hydrate_pedm_session(params)
    try:
        admin_plugin = commander_module("keepercommander.pedm.admin_plugin")  # noqa: PLC0415

        plugin = admin_plugin.get_pedm_plugin(params)
    except Exception as exc:
        raise CapabilityError(
            reason=f"EPM policy ownership verification unavailable: {type(exc).__name__}",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=_UPGRADE_KEEPERCOMMANDER,
        ) from exc
    if callable(getattr(plugin, "sync_down", None)):
        plugin.sync_down()
    policies_store = getattr(plugin, "policies", None)
    policy = None
    if policies_store is not None:
        get_entity_fn = getattr(policies_store, "get_entity", None)
        if callable(get_entity_fn):
            policy = get_entity_fn(checked_uid)
        get_all_fn = getattr(policies_store, "get_all_entities", None)
        if policy is None and callable(get_all_fn):
            matches = [
                e for e in get_all_fn() if str(getattr(e, "policy_uid", "") or "") == checked_uid
            ]
            if len(matches) == 1:
                policy = matches[0]
    if policy is None:
        raise CapabilityError(
            reason=f'EPM policy "{checked_uid}" not found in PEDM snapshot',
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="verify policy UID in Keeper EPM and re-plan",
        )
    marker = _epm_extract_marker_dict(
        getattr(policy, "admin_data", None)
    ) or _epm_extract_marker_dict(getattr(policy, "data", None))
    if not _epm_marker_matches_manifest(
        marker,
        manifest_name=expected_manifest,
        expected_uid_ref=change.uid_ref,
    ):
        raise CapabilityError(
            reason=(
                f'EPM policy "{checked_uid}" lacks a verified {_EPM_MARKER_KEY} ownership '
                "marker for this manifest"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="refusing to update or delete unmanaged or foreign-owned EPM policy",
        )
    return plugin, policy


def _epm_require_owned_collection_entity(
    params: Any,
    target_uid: str,
    *,
    expected_manifest: str,
    change: Any,
    require_marker: bool = True,
) -> tuple[Any, Any]:
    checked_uid = _require_canonical_pedm_uid(target_uid, label="collection", change=change)
    _hydrate_pedm_session(params)
    try:
        admin_plugin = commander_module("keepercommander.pedm.admin_plugin")  # noqa: PLC0415

        plugin = admin_plugin.get_pedm_plugin(params)
    except Exception as exc:
        raise CapabilityError(
            reason=f"EPM collection ownership verification unavailable: {type(exc).__name__}",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=_UPGRADE_KEEPERCOMMANDER,
        ) from exc
    if callable(getattr(plugin, "sync_down", None)):
        plugin.sync_down()
    colls_store = getattr(plugin, "collections", None)
    coll = None
    if colls_store is not None:
        get_entity_fn = getattr(colls_store, "get_entity", None)
        if callable(get_entity_fn):
            coll = get_entity_fn(checked_uid)
        get_all_fn = getattr(colls_store, "get_all_entities", None)
        if coll is None and callable(get_all_fn):
            matches = [
                c
                for c in get_all_fn()
                if str(getattr(c, "collection_uid", "") or "") == checked_uid
            ]
            if len(matches) == 1:
                coll = matches[0]
    if coll is None:
        raise CapabilityError(
            reason=f'EPM watchlist/collection "{checked_uid}" not found in PEDM snapshot',
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="verify watchlist UID in Keeper EPM and re-plan",
        )
    if require_marker:
        marker = _epm_extract_marker_dict(getattr(coll, "collection_data", None))
        if not _epm_marker_matches_manifest(
            marker,
            manifest_name=expected_manifest,
            expected_uid_ref=change.uid_ref,
        ):
            raise CapabilityError(
                reason=(
                    f'EPM watchlist/collection "{checked_uid}" lacks a verified '
                    f"{_EPM_MARKER_KEY} ownership marker for this manifest"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="refusing to update or delete unmanaged or foreign-owned EPM collection",
            )
    return plugin, coll


def _epm_delete_policy_direct(
    params: Any,
    target_uid: str,
    *,
    expected_manifest: str,
    change: Any,
) -> str:
    plugin, policy = _epm_require_owned_policy_entity(
        params,
        target_uid,
        expected_manifest=expected_manifest,
        change=change,
    )
    verified_uid = str(policy.policy_uid)
    rs = plugin.modify_policies(remove_policies=[verified_uid])
    remove_statuses = getattr(rs, "remove", None)
    if rs is None or not remove_statuses:
        raise CapabilityError(
            reason=f'EPM policy delete for "{verified_uid}" returned no removal confirmation',
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="verify PEDM permissions and inspect policy state in Keeper EPM",
        )
    _epm_assert_pedm_statuses(remove_statuses, action_label="EPM policy delete", change=change)
    if callable(getattr(plugin, "sync_down", None)):
        plugin.sync_down()
    return verified_uid


def _epm_delete_collection_direct(
    params: Any,
    target_uid: str,
    *,
    expected_manifest: str,
    change: Any,
) -> str:
    plugin, coll = _epm_require_owned_collection_entity(
        params,
        target_uid,
        expected_manifest=expected_manifest,
        change=change,
        require_marker=True,
    )
    verified_uid = str(coll.collection_uid)
    rs = plugin.modify_collections(remove_collections=[verified_uid])
    remove_statuses = getattr(rs, "remove", None)
    if rs is None or not remove_statuses:
        raise CapabilityError(
            reason=(
                f'EPM watchlist/collection delete for "{verified_uid}" '
                "returned no removal confirmation"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="verify PEDM permissions and inspect collection state in Keeper EPM",
        )
    _epm_assert_pedm_statuses(
        remove_statuses, action_label="EPM watchlist/collection delete", change=change
    )
    if callable(getattr(plugin, "sync_down", None)):
        plugin.sync_down()
    return verified_uid


def _epm_update_policy_direct(
    params: Any,
    target: str,
    kwargs: Mapping[str, Any],
    *,
    change: Any,
    marker: dict[str, Any],
    expected_manifest: str = "",
) -> str:
    PedmPolicyMixin = commander_attr("keepercommander.commands.pedm.pedm_admin", "PedmPolicyMixin")
    admin_types = commander_module("keepercommander.pedm.admin_types")

    plugin, policy = _epm_require_owned_policy_entity(
        params,
        target,
        expected_manifest=expected_manifest or str(marker.get("manifest") or ""),
        change=change,
    )
    policy_data = dict(policy.data or {})
    p_type = kwargs.get("policy_type")
    if p_type:
        wire_type = _EPM_WIRE_POLICY_TYPES.get(str(p_type))
        if not wire_type:
            raise CapabilityError(
                reason=f"unsupported EPM policy_type {p_type!r}",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
            )
        policy_data["PolicyType"] = wire_type
    wire_controls = _epm_wire_controls(kwargs.get("control"))
    if wire_controls:
        actions = dict(policy_data.get("Actions") or {})
        on_success = dict(actions.get("OnSuccess") or {})
        on_success["Controls"] = wire_controls
        actions["OnSuccess"] = on_success
        policy_data["Actions"] = actions
    if kwargs.get("policy_name"):
        policy_data["PolicyName"] = str(kwargs["policy_name"])
    policy_filter = PedmPolicyMixin.get_policy_filter(plugin, **kwargs)
    if policy_filter:
        policy_data.update(policy_filter)
    arg_status = kwargs.get("status")
    if isinstance(arg_status, str):
        policy_data["Status"] = arg_status
    if kwargs.get("notification_message") is not None:
        policy_data["NotificationMessage"] = str(kwargs["notification_message"])
    if kwargs.get("require_acknowledgement") is not None:
        policy_data["NotificationRequiresAcknowledge"] = kwargs["require_acknowledgement"] == "on"
    disabled: bool | None = None
    arg_enable = kwargs.get("enable")
    if isinstance(arg_enable, str):
        disabled = arg_enable == "off"
        if disabled:
            policy_data["Status"] = "off"
        elif policy_data.get("Status") == "off":
            policy_data["Status"] = str(arg_status) if isinstance(arg_status, str) else "enforce"
    policy_data[_EPM_MARKER_KEY] = marker
    pu = admin_types.PedmUpdatePolicy(
        policy_uid=policy.policy_uid,
        data=policy_data,
        disabled=disabled,
    )
    rs = plugin.modify_policies(update_policies=[pu])
    _epm_assert_pedm_statuses(
        getattr(rs, "update", None), action_label="EPM policy update", change=change
    )
    plugin.sync_down()
    return str(policy.policy_uid)


def _epm_update_collection_direct(
    params: Any,
    change: Any,
    c_kwargs: Mapping[str, Any],
    *,
    marker: dict[str, Any] | None = None,
    expected_manifest: str = "",
    require_existing_marker: bool = True,
) -> str | None:
    """Update a PEDM collection's full payload (Name/Description/PolicyType/Entries), preserving plaintext UTF-8 for 1000..1999."""
    api = keeper_api_module()  # noqa: PLC0415
    utils = keeper_utils_module()  # noqa: PLC0415
    admin_types = commander_module("keepercommander.pedm.admin_types")
    pedm_pb2 = commander_module("keepercommander.proto.pedm_pb2")

    raw_target = str(c_kwargs.get("collection") or change.keeper_uid or "")
    coll_type = c_kwargs.get("type")
    coll_type_int = int(coll_type) if isinstance(coll_type, int) else None
    plugin, coll = _epm_require_owned_collection_entity(
        params,
        raw_target,
        expected_manifest=expected_manifest or str((marker or {}).get("manifest") or ""),
        change=change,
        require_marker=require_existing_marker,
    )
    payload = change.after or change.before or {}
    coll_info = dict(getattr(coll, "collection_data", None) or {})
    for stale_k in ("name", "description", "policy_type", "entries", "marker"):
        coll_info.pop(stale_k, None)
    name = str(
        c_kwargs.get("name") or payload.get("name") or coll_info.get("Name") or coll.collection_uid
    )
    coll_info["Name"] = name
    if "description" in payload:
        desc = payload.get("description")
        if desc in (None, ""):
            coll_info.pop("Description", None)
        else:
            coll_info["Description"] = str(desc)
    policy_type = payload.get("policy_type")
    if policy_type not in (None, ""):
        coll_info["PolicyType"] = str(policy_type)
    if "entries" in payload or "collection_value" in payload:
        entries = _epm_split_list(payload.get("entries") or payload.get("collection_value") or [])
        coll_info["Entries"] = json.dumps(entries)
    coll_info.setdefault("km_kind", "epm_watchlist")
    if change.uid_ref:
        coll_info["uid_ref"] = change.uid_ref
    if marker is not None:
        coll_info[_EPM_MARKER_KEY] = marker

    resolved_type = int(getattr(coll, "collection_type", coll_type_int or 102))
    serialized = json.dumps(coll_info)
    if 1000 <= resolved_type < 2000:
        crq = pedm_pb2.CollectionRequest()
        cv = pedm_pb2.CollectionValue()
        cv.collectionUid = utils.base64_url_decode(coll.collection_uid)
        cv.collectionType = resolved_type
        cv.encryptedData = serialized.encode("utf-8")
        crq.updateCollection.append(cv)
        rs_proto = api.execute_router(
            params,
            "pedm/modify_collection",
            crq,
            rs_type=pedm_pb2.PedmStatusResponse,
        )
        if rs_proto is None:
            raise CapabilityError(
                reason=(
                    "EPM watchlist/collection update failed: "
                    "empty router response from pedm/modify_collection"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="verify PEDM is enabled on the target tenant and retry",
            )
        status = admin_types.ModifyStatus.from_proto(rs_proto)
        _epm_assert_pedm_statuses(
            status.update, action_label="EPM watchlist/collection update", change=change
        )
    else:
        coll_data = admin_types.CollectionData(
            collection_uid=coll.collection_uid,
            collection_type=resolved_type,
            collection_data=serialized,
        )
        status = plugin.modify_collections(update_collections=[coll_data])
        _epm_assert_pedm_statuses(
            getattr(status, "update", None),
            action_label="EPM watchlist/collection update",
            change=change,
        )
    plugin.sync_down()
    return str(coll.collection_uid)


def _epm_policy_row_for_manifest(
    row: Mapping[str, Any],
    *,
    desired_by_name: Mapping[str, str],
    collection_uid_to_name: Mapping[str, str] | None = None,
    watchlist_name_to_uid_ref: Mapping[str, str] | None = None,
    desired_groups_by_policy: Mapping[str, set[str]] | None = None,
    manifest_name: str = "",
) -> dict[str, Any]:
    name = _epm_row_value(row, "policy_name", "name", "PolicyName")
    uid = _epm_row_value(row, "policy_uid", "policy", "keeper_uid", "id")
    uid_ref = _epm_policy_uid_ref(row, desired_by_name, manifest_name=manifest_name)
    raw_groups = _epm_split_list(_epm_row_value(row, "groups", "collections", "Collections"))
    if collection_uid_to_name:
        desired_refs: set[str] = set()
        if desired_groups_by_policy:
            desired_refs = (
                desired_groups_by_policy.get(uid_ref)
                or (desired_groups_by_policy.get(str(name)) if name not in (None, "") else None)
                or set()
            )
        target_groups = _normalize_discovered_collection_refs(
            raw_groups,
            uid_to_name=collection_uid_to_name,
            name_to_uid_ref=watchlist_name_to_uid_ref or {},
            desired_refs=desired_refs,
        )
    else:
        target_groups = raw_groups
    out: dict[str, Any] = {
        "uid_ref": uid_ref,
        "name": str(name or uid or "unknown EPM policy"),
        "elevation_type": _epm_elevation_type_from_row(row),
        "target_users": _epm_split_list(_epm_row_value(row, "users", "user_filter", "UserCheck")),
        "target_groups": target_groups,
        "application_patterns": _epm_split_list(
            _epm_row_value(row, "applications", "app_filter", "ApplicationCheck")
        ),
    }
    if uid not in (None, ""):
        out["keeper_uid"] = str(uid)
    marker = _epm_extract_marker_dict(row.get("marker"))
    if marker is not None:
        out["marker"] = marker
    return out


def _epm_policy_row_for_policy_manifest(
    row: Mapping[str, Any],
    *,
    desired_by_name: Mapping[str, str],
    collection_uid_to_name: Mapping[str, str] | None = None,
    watchlist_name_to_uid_ref: Mapping[str, str] | None = None,
    desired_groups_by_policy: Mapping[str, set[str]] | None = None,
    manifest_name: str = "",
) -> dict[str, Any]:
    name = _epm_row_value(row, "policy_name", "name", "PolicyName")
    uid = _epm_row_value(row, "policy_uid", "policy", "keeper_uid", "id")
    uid_ref = _epm_policy_uid_ref(row, desired_by_name, manifest_name=manifest_name)
    out: dict[str, Any] = {
        "uid_ref": uid_ref,
        "name": str(name or uid or "unknown EPM policy"),
    }
    if uid not in (None, ""):
        out["keeper_uid"] = str(uid)
    policy_type = _epm_row_value(row, "policy_type", "PolicyType")
    if policy_type not in (None, ""):
        out["policy_type"] = _epm_canonical_policy_type(policy_type)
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
            out["enable"] = "on"
    collections = _epm_split_list(_epm_row_value(row, "collections", "Collections"))
    if collections:
        if collection_uid_to_name:
            desired_refs = set()
            if desired_groups_by_policy:
                desired_refs = (
                    desired_groups_by_policy.get(uid_ref)
                    or (desired_groups_by_policy.get(str(name)) if name not in (None, "") else None)
                    or set()
                )
            collections = _normalize_discovered_collection_refs(
                collections,
                uid_to_name=collection_uid_to_name,
                name_to_uid_ref=watchlist_name_to_uid_ref or {},
                desired_refs=desired_refs,
            )
        out["collections"] = collections
    users = _epm_split_list(_epm_row_value(row, "users", "user_filter", "UserCheck"))
    if users:
        out["target_users"] = users
    apps = _epm_split_list(_epm_row_value(row, "applications", "app_filter", "ApplicationCheck"))
    if apps:
        out["application_patterns"] = apps
    marker = _epm_extract_marker_dict(row.get("marker"))
    if marker is not None:
        out["marker"] = marker
    return out


def _epm_target_mc(source: Any) -> Any:
    if source is None:
        return None
    if hasattr(source, "target_mc"):
        val = getattr(source, "target_mc", None)
        if val not in (None, ""):
            return val
    if isinstance(source, Mapping):
        val = source.get("target_mc")
        if val not in (None, ""):
            return val
    return None


def _epm_discover_watchlists(params: Any, source: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Discover custom PEDM collections matching ``keeper-epm.v1`` watchlists when live."""
    desired_watchlists = source.get("watchlists") or []
    if not isinstance(desired_watchlists, list):
        return []
    if not getattr(params, "session_token", None):
        return []
    from keeper_manifest.core.boundaries.identity import index_unique_by_key  # noqa: PLC0415

    desired_by_name = {
        name: str(w.get("uid_ref") or w.get("name"))
        for name, w in index_unique_by_key(
            (w for w in desired_watchlists if isinstance(w, Mapping) and w.get("name")),
            key=lambda w: str(w.get("name") or ""),
            entity_label="EPM watchlist",
            hint="ensure watchlist names are unique within the manifest",
        ).items()
    }
    try:
        admin_plugin = commander_module("keepercommander.pedm.admin_plugin")  # noqa: PLC0415

        plugin = admin_plugin.get_pedm_plugin(params)
        entities = plugin.collections.get_all_entities()
    except Exception:  # noqa: BLE001
        return []
    out: list[dict[str, Any]] = []
    for coll in entities:
        if getattr(coll, "collection_type", None) not in {102, 103}:
            continue
        data = getattr(coll, "collection_data", None) or {}
        if not isinstance(data, Mapping):
            continue
        name = str(data.get("Name") or data.get("name") or "").strip()
        if not name:
            continue
        if (
            name not in desired_by_name
            and "PolicyType" not in data
            and "policy_type" not in data
            and data.get("km_kind") != "epm_watchlist"
        ):
            continue
        entries_raw = data.get("Entries") if "Entries" in data else data.get("entries")
        entries: list[str] = []
        if isinstance(entries_raw, str) and entries_raw.strip():
            try:
                parsed = json.loads(entries_raw)
                entries = (
                    [str(x) for x in parsed]
                    if isinstance(parsed, list)
                    else _epm_split_list(entries_raw)
                )
            except json.JSONDecodeError:
                entries = _epm_split_list(entries_raw)
        elif isinstance(entries_raw, list):
            entries = [str(x) for x in entries_raw if str(x).strip()]
        marker = _epm_extract_marker_dict(data)
        manifest_name = str(source.get("name") or "").strip()
        verified_uid_ref = (
            str(marker["uid_ref"])
            if _epm_marker_matches_manifest(marker, manifest_name=manifest_name)
            and isinstance(marker, Mapping)
            and marker.get("uid_ref") not in (None, "")
            else str(getattr(coll, "collection_uid", name))
        )
        row: dict[str, Any] = {
            "uid_ref": verified_uid_ref,
            "keeper_uid": str(getattr(coll, "collection_uid", "")),
            "name": name,
            "description": str(data.get("Description") or data.get("description") or ""),
            "policy_type": str(data.get("PolicyType") or data.get("policy_type") or "allowlist"),
            "entries": entries,
        }
        if marker is not None:
            row["marker"] = marker
        out.append(row)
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

    target_mc = _epm_target_mc(manifest_source)

    def _run_with_params(params: Any) -> dict[str, list[dict[str, Any]]]:
        _hydrate_pedm_session(params)
        buf_out = io.StringIO()
        with contextlib.redirect_stdout(buf_out):
            result = cls().execute(params, format="json")
        rows = _epm_policy_rows_from_output(result, buf_out.getvalue())
        live_markers = _epm_live_markers_by_policy_uid(params)
        if live_markers:
            for row in rows:
                uid = _epm_row_value(row, "policy_uid", "policy", "keeper_uid", "id")
                if uid and str(uid) in live_markers and "marker" not in row:
                    row["marker"] = live_markers[str(uid)]
        source = _source_dict(manifest_source)
        manifest_name = str(source.get("name") or "").strip()
        desired_by_name = _epm_desired_policy_uids_by_name(manifest_source)
        _, live_uid_to_name = _epm_collection_uid_maps(params, sync=False)
        _, wl_name_to_uid_ref = _epm_manifest_watchlist_name_maps(manifest_source)
        desired_groups_by_policy = _epm_desired_policy_groups(manifest_source)
        if source.get("schema") == "epm-policy.v1":
            return {
                "policies": [
                    _epm_policy_row_for_policy_manifest(
                        row,
                        desired_by_name=desired_by_name,
                        collection_uid_to_name=live_uid_to_name,
                        watchlist_name_to_uid_ref=wl_name_to_uid_ref,
                        desired_groups_by_policy=desired_groups_by_policy,
                        manifest_name=manifest_name,
                    )
                    for row in rows
                ]
            }
        watchlists = _epm_discover_watchlists(params, source)
        uid_to_name = dict(live_uid_to_name)
        for wl in watchlists:
            wl_uid = str(wl.get("keeper_uid") or "").strip()
            wl_name = str(wl.get("name") or "").strip()
            if wl_uid and wl_name:
                uid_to_name[wl_uid] = wl_name
        snapshot: dict[str, list[dict[str, Any]]] = {
            "policies": [
                _epm_policy_row_for_manifest(
                    row,
                    desired_by_name=desired_by_name,
                    collection_uid_to_name=uid_to_name,
                    watchlist_name_to_uid_ref=wl_name_to_uid_ref,
                    desired_groups_by_policy=desired_groups_by_policy,
                    manifest_name=manifest_name,
                )
                for row in rows
            ]
        }
        if watchlists:
            snapshot["watchlists"] = watchlists
        return snapshot

    def _run() -> dict[str, list[dict[str, Any]]]:
        if params_override is not None:
            return _run_with_params(params_override)
        if target_mc is not None:
            switch = getattr(provider, "_with_mc_context", None)
            if not callable(switch):
                raise CapabilityError(
                    reason=(
                        f"target_mc={target_mc!r} requested for EPM discovery, "
                        "but provider does not support MSP managed company context switching"
                    ),
                    resource_type="epm_policy",
                    next_action=(
                        "run with an MSP Commander session or authenticate directly as the "
                        "target MC admin via KEEPER_COMMANDER_CONFIG and omit target_mc"
                    ),
                )
            return switch(target_mc, _run_with_params)
        return _run_with_params(provider._get_keeper_params())

    try:
        return provider._with_keeper_session_refresh(_run)
    except CapabilityError:
        raise
    except Exception as exc:
        extra_hint = ""
        if target_mc is not None:
            extra_hint = (
                f" (target_mc={target_mc!r}; if Commander SwitchToMcCommand PEDM fails on your "
                "tenant, authenticate directly with the target MC admin config via "
                "KEEPER_COMMANDER_CONFIG and omit target_mc)"
            )
        raise CapabilityError(
            reason=f"EPM policy discovery failed: {type(exc).__name__}: {exc}{extra_hint}",
            resource_type="epm_policy",
            next_action=_UPGRADE_KEEPERCOMMANDER,
        ) from exc


def _resolve_collection_type_int(raw_type: Any) -> int:
    if isinstance(raw_type, int) and raw_type > 0:
        return raw_type
    text = str(raw_type or "custom_app").strip().replace("-", "_").replace(" ", "_").lower()
    if text.isdigit():
        return int(text)
    return _COLLECTION_TYPE_MAP.get(text, 102)


def _epm_collection_kwargs(
    change: Any, *, for_update: bool, marker: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    payload = change.after or change.before
    name = str(
        payload.get("name") or change.title or change.uid_ref or "keeper-manifest-epm-collection"
    )
    raw_type = (
        payload.get("collection_type")
        or payload.get("target")
        or payload.get("policy_type")
        or "custom_app"
    )
    coll_type = _resolve_collection_type_int(raw_type)
    if for_update:
        target = str(
            change.keeper_uid
            or payload.get("collection")
            or payload.get("collection_uid")
            or change.uid_ref
            or name
        )
        return {
            "collection": target,
            "name": name,
            "type": coll_type,
        }
    entries = _epm_split_list(payload.get("entries") or payload.get("collection_value") or [])
    data_pairs: list[str] = [f"Name={name}"]
    description = payload.get("description")
    if description not in (None, ""):
        data_pairs.append(f"Description={description}")
    policy_type = payload.get("policy_type")
    if policy_type not in (None, ""):
        data_pairs.append(f"PolicyType={policy_type}")
    if entries:
        data_pairs.append(f"Entries={json.dumps(entries)}")
    if marker:
        data_pairs.append(f"{_EPM_MARKER_KEY}={json.dumps(dict(marker), separators=(',', ':'))}")
    return {
        "type": coll_type,
        "data": data_pairs,
    }


def _extract_created_policy_uid(result: Any, stdout: str) -> str:
    for text in (result if isinstance(result, str) else "", stdout):
        if not text:
            continue
        match = _POLICY_ID_RE.search(text)
        if match:
            return match.group(1)
    if isinstance(result, Mapping):
        for key in ("policy_uid", "keeper_uid", "PolicyId", "id"):
            val = result.get(key)
            if val not in (None, ""):
                return str(val)
    return ""


def _epm_policy_uid_snapshot(params: Any) -> set[str] | None:
    """Snapshot existing PEDM policy UIDs before policy creation."""
    if params is None:
        return None
    uids: set[str] = set()
    has_session = bool(getattr(params, "session_token", None))
    plugin_ok = False
    plugin_exc: Exception | None = None
    if has_session:
        try:
            admin_plugin = commander_module("keepercommander.pedm.admin_plugin")  # noqa: PLC0415
            plugin = admin_plugin.get_pedm_plugin(params)
            if callable(getattr(plugin, "sync_down", None)):
                plugin.sync_down()
            for entity in plugin.policies.get_all_entities():
                uid = str(getattr(entity, "policy_uid", "") or "").strip()
                if uid:
                    uids.add(uid)
            plugin_ok = True
        except (
            CapabilityError,
            ImportError,
            AttributeError,
            TypeError,
            ValueError,
            RuntimeError,
        ) as exc:
            plugin_exc = exc
            logger.debug("pre-create plugin policy snapshot skipped (%s)", type(exc).__name__)
    import importlib

    cli_missing = False
    cli_ok = False
    cli_exc: Exception | None = None
    list_cls: Any = None
    try:
        list_cls = getattr(importlib.import_module(_EPM_COMMAND_MODULE), "PedmPolicyListCommand")
    except (ImportError, AttributeError) as exc:
        cli_missing = True
        cli_exc = exc

    if not cli_missing and list_cls is not None:
        try:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                res = list_cls().execute(params, format="json")
            rows = _epm_policy_rows_from_output(res, buf.getvalue())
            for row in rows:
                uid = _epm_row_value(row, "policy_uid", "policy", "keeper_uid", "id")
                if uid:
                    uids.add(str(uid))
            cli_ok = True
        except (
            CapabilityError,
            ImportError,
            AttributeError,
            TypeError,
            ValueError,
            RuntimeError,
        ) as exc:
            cli_exc = exc
            logger.debug("pre-create CLI policy snapshot skipped (%s)", type(exc).__name__)

    if has_session:
        if not plugin_ok and not cli_ok:
            err = cli_exc or plugin_exc
            if isinstance(err, CapabilityError):
                raise err
            raise CapabilityError(
                reason=(
                    "EPM pre-create policy snapshot failed "
                    f"({type(err).__name__ if err else 'unknown'})"
                ),
                resource_type="epm_policy",
                next_action=_UPGRADE_KEEPERCOMMANDER,
            ) from err
        return uids

    if not cli_missing and not cli_ok:
        if isinstance(cli_exc, CapabilityError):
            raise cli_exc
        raise CapabilityError(
            reason=(
                "EPM pre-create policy snapshot failed "
                f"({type(cli_exc).__name__ if cli_exc else 'unknown'})"
            ),
            resource_type="epm_policy",
            next_action=_UPGRADE_KEEPERCOMMANDER,
        ) from cli_exc
    return uids if cli_ok else None


def _lookup_policy_uid_by_name(
    params: Any,
    policy_name: str,
    *,
    pre_existing_uids: set[str] | None = None,
    require_pre_snapshot: bool = False,
) -> str:
    import importlib

    try:
        list_cls = getattr(importlib.import_module(_EPM_COMMAND_MODULE), "PedmPolicyListCommand")
    except (ImportError, AttributeError):
        return ""
    try:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            res = list_cls().execute(params, format="json")
        rows = _epm_policy_rows_from_output(res, buf.getvalue())
    except Exception:  # noqa: BLE001
        return ""
    matching_uids: list[str] = []
    for row in rows:
        name = _epm_row_value(row, "policy_name", "name", "PolicyName")
        if name and str(name) == policy_name:
            uid = _epm_row_value(row, "policy_uid", "policy", "keeper_uid", "id")
            if uid and str(uid) not in matching_uids:
                matching_uids.append(str(uid))
    if len(matching_uids) > 1:
        raise CapabilityError(
            reason=(
                f"EPM policy name {policy_name!r} is ambiguous "
                f"({len(matching_uids)} matching policies); refusing display-name fallback"
            ),
            resource_type="epm_policy",
            next_action="disambiguate EPM policy names or pin the exact 22-character policy UID",
        )
    if require_pre_snapshot and pre_existing_uids is None and matching_uids:
        raise CapabilityError(
            reason=(
                f"EPM policy name {policy_name!r} fallback refused because the "
                "pre-create policy UID snapshot was unavailable"
            ),
            resource_type="epm_policy",
            next_action="upgrade keepercommander or provide an explicit policy UID",
        )
    if pre_existing_uids is not None and matching_uids:
        if any(uid in pre_existing_uids for uid in matching_uids):
            raise CapabilityError(
                reason=(
                    f"EPM policy name {policy_name!r} matched a pre-existing policy UID "
                    "instead of a newly created policy; refusing display-name fallback"
                ),
                resource_type="epm_policy",
                next_action="use a unique policy name or import the existing policy with an ownership marker",
            )
    return matching_uids[0] if len(matching_uids) == 1 else ""


def _lookup_collection_uid_by_name(
    params: Any,
    collection_name: str,
    *,
    sync: bool = True,
) -> str:
    if not collection_name:
        return ""
    name_to_uids, _ = _epm_collection_uid_maps(params, sync=sync)
    matches = name_to_uids.get(collection_name, [])
    if len(matches) > 1:
        raise CapabilityError(
            reason=(
                f"EPM watchlist/collection name {collection_name!r} is ambiguous "
                f"({len(matches)} matching collections)"
            ),
            resource_type="epm_watchlist",
            next_action="disambiguate collection names or pin the exact 22-character collection UID",
        )
    return matches[0] if len(matches) == 1 else ""


def _resolve_policy_collections(
    collections: list[str],
    *,
    params: Any,
    batch_collection_uids: Mapping[str, str],
    manifest_source: Any,
    change: Any,
    sync_live: bool = False,
) -> list[str]:
    """Resolve watchlist/collection names and uid_refs to PEDM collection UIDs.

    Preserves ``*`` / ``all`` wildcards and valid literal 16-byte base64url UIDs.
    """
    uid_ref_to_name, _ = _epm_manifest_watchlist_name_maps(manifest_source)
    live_loaded = False
    live_name_to_uids: dict[str, list[str]] = {}
    live_uid_to_name: dict[str, str] = {}

    def _ensure_live() -> None:
        nonlocal live_loaded, live_name_to_uids, live_uid_to_name
        if not live_loaded:
            live_name_to_uids, live_uid_to_name = _epm_collection_uid_maps(params, sync=sync_live)
            live_loaded = True

    def _unique_live_uid(name: str) -> str | None:
        matches = live_name_to_uids.get(name, [])
        if len(matches) > 1:
            raise CapabilityError(
                reason=(
                    f"EPM policy target_groups/collections entry {name!r} is ambiguous "
                    f"({len(matches)} matching PEDM collections)"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="pin the exact 22-character PEDM collection UID instead of a duplicate display name",
            )
        return matches[0] if len(matches) == 1 else None

    resolved: list[str] = []
    for raw in collections:
        token = str(raw).strip()
        if not token:
            continue
        if token in {"*", "all"}:
            target = token
        elif token in batch_collection_uids:
            target = batch_collection_uids[token]
        elif (mapped_name := uid_ref_to_name.get(token)) and mapped_name in batch_collection_uids:
            target = batch_collection_uids[mapped_name]
        else:
            _ensure_live()
            if (matched_uid := _unique_live_uid(token)) is not None:
                target = matched_uid
            elif mapped_name and (matched_uid := _unique_live_uid(mapped_name)) is not None:
                target = matched_uid
            elif token in live_uid_to_name or _is_pedm_collection_uid(token):
                target = token
            else:
                raise CapabilityError(
                    reason=(
                        f"EPM policy target_groups/collections entry {token!r} could not be "
                        "resolved to a PEDM collection UID"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action=(
                        "declare a matching watchlist/collection name or pass a valid "
                        "22-character PEDM collection UID (or '*')"
                    ),
                )
        if target not in resolved:
            resolved.append(target)
    return resolved


def _assign_policy_collections(
    provider: Any,
    get_params_fn: Any,
    *,
    policy_target: str,
    collections: list[str],
    change: Any,
    command_classes: dict[str, Any],
    explicit: bool,
) -> list[str]:
    import importlib

    try:
        getattr(importlib.import_module(_EPM_COMMAND_MODULE), "PedmPolicyAssignCommand")
    except (ImportError, AttributeError):
        if explicit:
            raise CapabilityError(
                reason="Commander PedmPolicyAssignCommand is unavailable for collections assignment",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=_UPGRADE_KEEPERCOMMANDER,
            ) from None
        return []
    _run_commander_verb(
        provider._with_keeper_session_refresh,
        get_params_fn,
        command_module=_EPM_COMMAND_MODULE,
        command_name="PedmPolicyAssignCommand",
        kwargs={"policy": [policy_target], "collection": collections},
        change=change,
        cache=command_classes,
        cache_key="assign",
        failure_label="EPM policy collection assign",
        next_action=_UPGRADE_KEEPERCOMMANDER,
    )
    return collections


def apply_epm_policy_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``epm-policy.v1`` / policy & watchlist rows from ``keeper-epm.v1`` through PEDM."""
    get_src = getattr(provider, "_get_manifest_source", None)
    manifest_src = get_src() if callable(get_src) else getattr(provider, "_manifest_source", None)
    target_mc = _epm_target_mc(manifest_src)
    if target_mc is not None and not dry_run:
        switch = getattr(provider, "_with_mc_context", None)
        if not callable(switch):
            raise CapabilityError(
                reason=(
                    f"target_mc={target_mc!r} requested for EPM apply, "
                    "but provider does not support MSP managed company context switching"
                ),
                resource_type="epm_policy",
                next_action=(
                    "run with an MSP Commander session or authenticate directly as the "
                    "target MC admin via KEEPER_COMMANDER_CONFIG and omit target_mc"
                ),
            )
        return switch(
            target_mc,
            lambda mc_params: _apply_epm_policy_plan_inner(
                provider,
                plan,
                dry_run=dry_run,
                get_params_fn=lambda: mc_params,
            ),
        )
    return _apply_epm_policy_plan_inner(
        provider,
        plan,
        dry_run=dry_run,
        get_params_fn=provider._get_keeper_params,
    )


def _apply_epm_policy_plan_inner(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool,
    get_params_fn: Any,
) -> list[ApplyOutcome]:
    outcomes: list[ApplyOutcome] = []
    command_classes: dict[str, Any] = {}
    batch_collection_uids: dict[str, str] = {}
    created_collection_in_batch = False
    get_src = getattr(provider, "_get_manifest_source", None)
    manifest_src = get_src() if callable(get_src) else getattr(provider, "_manifest_source", None)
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
                coll_payload_pre = change.after or change.before or {}
                coll_name_pre = str(
                    coll_payload_pre.get("name") or change.title or change.uid_ref or ""
                )
                create_marker = _epm_build_policy_marker(
                    provider, plan, change, coll_name_pre or "watchlist"
                )
                c_kwargs = _epm_collection_kwargs(change, for_update=False, marker=create_marker)
                if dry_run:
                    outcomes.append(_epm_dry_run_outcome(change, c_kwargs, "create"))
                    continue
                params_pre = provider._with_keeper_session_refresh(get_params_fn)
                pre_uid_to_name: dict[str, str] = {}
                if getattr(params_pre, "session_token", None):
                    pre_name_to_uids, pre_uid_to_name = _epm_collection_uid_maps(
                        params_pre, sync=True, raise_on_error=True
                    )
                    if coll_name_pre and coll_name_pre in pre_name_to_uids:
                        raise CapabilityError(
                            reason=(
                                f"EPM watchlist/collection CREATE refused: collection {coll_name_pre!r} "
                                "already exists in PEDM; refusing duplicate name or adoption of "
                                "existing collection"
                            ),
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                            next_action=(
                                "pin the existing collection UID with an ownership marker or choose "
                                "a unique watchlist name"
                            ),
                        )
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    get_params_fn,
                    command_module=_EPM_COMMAND_MODULE,
                    command_name="PedmCollectionAddCommand",
                    kwargs=c_kwargs,
                    change=change,
                    cache=command_classes,
                    cache_key="coll_add",
                    failure_label="EPM watchlist/collection create",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                created_collection_in_batch = True
                coll_payload = change.after or change.before or {}
                coll_name = str(coll_payload.get("name") or change.title or change.uid_ref or "")
                params_now = get_params_fn()
                created_coll_uid = ""
                if getattr(params_now, "session_token", None):
                    post_name_to_uids, _ = _epm_collection_uid_maps(
                        params_now, sync=True, raise_on_error=True
                    )
                    matching_uids = post_name_to_uids.get(coll_name, [])
                    new_uids = [uid for uid in matching_uids if uid not in pre_uid_to_name]
                    if len(new_uids) != 1 or len(matching_uids) != 1:
                        raise CapabilityError(
                            reason=(
                                f"EPM watchlist/collection CREATE for {coll_name!r} expected "
                                f"exactly 1 new collection UID after sync (found {len(new_uids)} "
                                f"new, {len(matching_uids)} total)"
                            ),
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                            next_action="inspect PEDM collections for duplicate or missing collection names",
                        )
                    created_coll_uid = new_uids[0]
                    marker_obj = _epm_build_policy_marker(
                        provider,
                        plan,
                        change,
                        coll_name or created_coll_uid,
                    )
                    try:
                        admin_plugin = commander_module("keepercommander.pedm.admin_plugin")  # noqa: PLC0415

                        plugin_inst = admin_plugin.get_pedm_plugin(params_now)
                    except Exception:  # noqa: BLE001
                        plugin_inst = None
                    if plugin_inst is not None and callable(
                        getattr(plugin_inst, "modify_collections", None)
                    ):
                        _epm_update_collection_direct(
                            params_now,
                            change,
                            {
                                "collection": created_coll_uid,
                                "name": coll_name,
                                "type": c_kwargs.get("type"),
                            },
                            marker=marker_obj,
                            require_existing_marker=False,
                        )
                    if coll_name:
                        batch_collection_uids[coll_name] = created_coll_uid
                    if change.uid_ref:
                        batch_collection_uids[change.uid_ref] = created_coll_uid
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=created_coll_uid or change.keeper_uid or "",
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
                coll_target = _require_canonical_pedm_uid(
                    change.keeper_uid
                    or (change.before or {}).get("collection_uid")
                    or (change.after or {}).get("collection_uid"),
                    label="collection",
                    change=change,
                )
                c_kwargs["collection"] = coll_target
                expected_manifest = _epm_expected_manifest_name(provider, plan)
                params_now = provider._with_keeper_session_refresh(get_params_fn)
                marker_obj = _epm_build_policy_marker(
                    provider,
                    plan,
                    change,
                    str(c_kwargs.get("name") or change.uid_ref or ""),
                )
                updated_coll_uid = _epm_update_collection_direct(
                    params_now,
                    change,
                    c_kwargs,
                    marker=marker_obj,
                    expected_manifest=expected_manifest,
                    require_existing_marker=True,
                )
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=updated_coll_uid or coll_target,
                        action="update",
                        details={"dry_run": False, "kwargs": c_kwargs},
                    )
                )
                continue
            if change.kind is ChangeKind.DELETE:
                if getattr(plan, "allow_delete", False) is not True:
                    raise CapabilityError(
                        reason="EPM watchlist/collection DELETE requires --allow-delete",
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action="rerun plan/apply with --allow-delete",
                    )
                raw_target = (
                    change.keeper_uid
                    or (change.before or {}).get("collection_uid")
                    or (change.before or {}).get("collection")
                    or ""
                )
                if dry_run:
                    outcomes.append(
                        _epm_dry_run_outcome(
                            change,
                            {"collection": [str(raw_target or _epm_policy_target(change))]},
                            "delete",
                        )
                    )
                    continue
                target_uid = _require_canonical_pedm_uid(
                    raw_target, label="collection", change=change
                )
                expected_manifest = _epm_expected_manifest_name(provider, plan)
                params_now = provider._with_keeper_session_refresh(get_params_fn)
                deleted_coll_uid = _epm_delete_collection_direct(
                    params_now,
                    target_uid,
                    expected_manifest=expected_manifest,
                    change=change,
                )
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=deleted_coll_uid,
                        action="delete",
                        details={"dry_run": False, "kwargs": {"collection": [deleted_coll_uid]}},
                    )
                )
                continue

        if change.resource_type in {"epm_approver", "epm_approval"}:
            if change.kind is ChangeKind.DELETE:
                if getattr(plan, "allow_delete", False) is not True:
                    raise CapabilityError(
                        reason=f"{change.resource_type} DELETE requires --allow-delete",
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action="rerun plan/apply with --allow-delete",
                    )
                for src_map in (change.after or {}, change.before or {}):
                    if isinstance(src_map, Mapping) and _epm_split_list(
                        src_map.get("approve") or src_map.get("approve_uids")
                    ):
                        raise CapabilityError(
                            reason=(
                                f"{change.resource_type} DELETE cannot dispatch approve_uids; "
                                "approving requests during DELETE is forbidden"
                            ),
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                            next_action="use an explicit deny action instead of deleting an approval row",
                        )
                payload = change.after or {}
            else:
                payload = change.after or change.before or {}
            approve_uids = _epm_split_list(payload.get("approve") or payload.get("approve_uids"))
            deny_uids = _epm_split_list(payload.get("deny") or payload.get("deny_uids"))
            if approve_uids or deny_uids:
                a_kwargs: dict[str, Any] = {}
                if approve_uids:
                    a_kwargs["approve"] = [
                        _require_canonical_pedm_uid(u, label="approval request", change=change)
                        if not dry_run
                        else u
                        for u in approve_uids
                    ]
                if deny_uids:
                    a_kwargs["deny"] = [
                        _require_canonical_pedm_uid(u, label="approval request", change=change)
                        if not dry_run
                        else u
                        for u in deny_uids
                    ]
                if dry_run:
                    outcomes.append(_epm_dry_run_outcome(change, a_kwargs, change.kind.value))
                    continue
                _run_commander_verb(
                    provider._with_keeper_session_refresh,
                    get_params_fn,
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
            payload = change.after or change.before or {}
            target_collections = _epm_declared_collections(payload)
            if dry_run:
                outcomes.append(_epm_dry_run_outcome(change, kwargs, "create"))
                continue
            params_now_pre = get_params_fn()
            direct_created = False
            if _epm_should_use_direct_plugin(params_now_pre, kwargs):
                direct_created = True
                marker_obj = _epm_build_policy_marker(
                    provider,
                    plan,
                    change,
                    str(kwargs.get("policy_name") or change.uid_ref or ""),
                )
                created_uid = _epm_create_policy_direct(
                    params_now_pre,
                    kwargs,
                    change=change,
                    marker=marker_obj,
                )
            else:
                pre_policy_uids = _epm_policy_uid_snapshot(params_now_pre)
                buf_out = io.StringIO()
                with contextlib.redirect_stdout(buf_out):
                    add_result = _run_commander_verb(
                        provider._with_keeper_session_refresh,
                        get_params_fn,
                        command_module=_EPM_COMMAND_MODULE,
                        command_name="PedmPolicyAddCommand",
                        kwargs=kwargs,
                        change=change,
                        cache=command_classes,
                        cache_key="add",
                        failure_label="EPM policy create",
                        next_action=_UPGRADE_KEEPERCOMMANDER,
                    )
                created_uid = _extract_created_policy_uid(add_result, buf_out.getvalue())
                params_now = get_params_fn()
                if not created_uid and kwargs.get("policy_name"):
                    created_uid = _lookup_policy_uid_by_name(
                        params_now,
                        str(kwargs["policy_name"]),
                        pre_existing_uids=pre_policy_uids,
                        require_pre_snapshot=True,
                    )
            params_now = get_params_fn()
            assigned: list[str] = []
            if target_collections:
                if not created_uid:
                    raise CapabilityError(
                        reason=(
                            "EPM policy CREATE did not yield a unique policy_uid; "
                            "refusing display-name fallback for collection assignment"
                        ),
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action="verify Commander PedmPolicyAddCommand output or upgrade keepercommander",
                    )
                resolved_collections = _resolve_policy_collections(
                    target_collections,
                    params=params_now,
                    batch_collection_uids=batch_collection_uids,
                    manifest_source=manifest_src,
                    change=change,
                    sync_live=created_collection_in_batch,
                )
                assigned = _assign_policy_collections(
                    provider,
                    get_params_fn,
                    policy_target=created_uid,
                    collections=resolved_collections,
                    change=change,
                    command_classes=command_classes,
                    explicit=True,
                )
            marker_written = False
            if created_uid:
                if direct_created:
                    marker_written = True
                else:
                    get_src = getattr(provider, "_get_manifest_source", None)
                    src_raw = (
                        get_src()
                        if callable(get_src)
                        else getattr(provider, "_manifest_source", None)
                    )
                    src_dict = _source_dict(src_raw)
                    marker_manifest_name = str(
                        src_dict.get("name") or plan.manifest_name or "epm-policy.v1"
                    )
                    marker_obj = {
                        "manager": "keeper-manifest",
                        "manifest": marker_manifest_name,
                        "uid_ref": change.uid_ref or str(kwargs.get("policy_name") or created_uid),
                    }
                    marker_written = _write_epm_policy_marker(params_now, created_uid, marker_obj)
            details = {"dry_run": False, "kwargs": kwargs}
            if assigned:
                details["collections"] = assigned
            if marker_written:
                details["marker_written"] = True
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=created_uid or change.keeper_uid or "",
                    action="create",
                    details=details,
                )
            )
            continue

        if change.kind is ChangeKind.UPDATE:
            kwargs = _epm_policy_kwargs(change, for_update=True)
            payload = change.after or change.before or {}
            explicit_collections = _epm_declared_collections(payload)
            if dry_run:
                outcomes.append(_epm_dry_run_outcome(change, kwargs, "update"))
                continue
            pol_target_uid = _require_canonical_pedm_uid(
                change.keeper_uid
                or (change.before or {}).get("policy_uid")
                or (change.after or {}).get("policy_uid"),
                label="policy",
                change=change,
            )
            kwargs["policy"] = pol_target_uid
            expected_manifest = _epm_expected_manifest_name(provider, plan)
            params_now_pre = provider._with_keeper_session_refresh(get_params_fn)
            marker_obj = _epm_build_policy_marker(
                provider,
                plan,
                change,
                str(kwargs.get("policy_name") or change.uid_ref or ""),
            )
            if _epm_should_use_direct_plugin(params_now_pre, kwargs):
                target_uid = _epm_update_policy_direct(
                    params_now_pre,
                    pol_target_uid,
                    kwargs,
                    change=change,
                    marker=marker_obj,
                    expected_manifest=expected_manifest,
                )
            else:
                _epm_require_owned_policy_entity(
                    params_now_pre,
                    pol_target_uid,
                    expected_manifest=expected_manifest,
                    change=change,
                )
                _run_commander_verb(
                    lambda fn: fn(),
                    lambda params_now_pre=params_now_pre: params_now_pre,
                    command_module=_EPM_COMMAND_MODULE,
                    command_name="PedmPolicyEditCommand",
                    kwargs=kwargs,
                    change=change,
                    cache=command_classes,
                    cache_key="edit",
                    failure_label="EPM policy update",
                    next_action=_UPGRADE_KEEPERCOMMANDER,
                )
                target_uid = pol_target_uid
            assigned = []
            if explicit_collections and target_uid:
                resolved_collections = _resolve_policy_collections(
                    explicit_collections,
                    params=get_params_fn(),
                    batch_collection_uids=batch_collection_uids,
                    manifest_source=manifest_src,
                    change=change,
                    sync_live=created_collection_in_batch,
                )
                assigned = _assign_policy_collections(
                    provider,
                    get_params_fn,
                    policy_target=target_uid,
                    collections=resolved_collections,
                    change=change,
                    command_classes=command_classes,
                    explicit=True,
                )
            details = {"dry_run": False, "kwargs": kwargs}
            if assigned:
                details["collections"] = assigned
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=target_uid,
                    action="update",
                    details=details,
                )
            )
            continue

        if change.kind is ChangeKind.DELETE:
            if getattr(plan, "allow_delete", False) is not True:
                raise CapabilityError(
                    reason="EPM policy DELETE requires --allow-delete",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="rerun plan/apply with --allow-delete",
                )
            raw_pol_target = (
                change.keeper_uid
                or (change.before or {}).get("policy_uid")
                or (change.before or {}).get("policy")
                or ""
            )
            if dry_run:
                outcomes.append(
                    _epm_dry_run_outcome(
                        change,
                        {"policy": [str(raw_pol_target or _epm_policy_target(change))]},
                        "delete",
                    )
                )
                continue
            pol_target_uid = _require_canonical_pedm_uid(
                raw_pol_target, label="policy", change=change
            )
            expected_manifest = _epm_expected_manifest_name(provider, plan)
            params_now_del = provider._with_keeper_session_refresh(get_params_fn)
            deleted_uid = _epm_delete_policy_direct(
                params_now_del,
                pol_target_uid,
                expected_manifest=expected_manifest,
                change=change,
            )
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=deleted_uid,
                    action="delete",
                    details={"dry_run": False, "kwargs": {"policy": [deleted_uid]}},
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
