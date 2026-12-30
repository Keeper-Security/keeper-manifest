"""General-purpose module-level helpers for ``commander_cli``.

Cosmetic relocation only (P2 #5 / plan item 5): these functions moved verbatim
out of :mod:`keeper_manifest.providers.commander_cli` to keep that module small.
``commander_cli`` re-imports every name so ``commander_cli.<helper>`` and
``from keeper_manifest.providers.commander_cli import <helper>`` keep working.

Everything here is pure or self-contained: no function in this module reads
``commander_cli`` module attributes that tests monkeypatch (``shutil``,
``subprocess``, ``utc_timestamp``, version gates). Helpers that need those
late-bound attributes stay in ``commander_cli`` itself.

Not a public API.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from keeper_manifest.core.boundaries.exec import reject_leading_dash
from keeper_manifest.core.boundaries.identity import select_unique_by_key
from keeper_manifest.core.diff import Change
from keeper_manifest.core.domains.vault.vault_diff import (
    _KEEPER_FILL_RESOURCE_TYPE,
    _KEEPER_FILL_SETTING_RESOURCE_TYPE,
    _KEEPER_FILL_UID_REF,
)
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    positive_int_env,
    read_bytes_limited,
)
from keeper_manifest.providers._commander.msp import (
    _msp_file_plan_slug,
    _msp_plan_slug_from_product_id,
)

_DEFAULT_CHECKPOINT_MANIFEST_MAX_BYTES = 20 * 1024 * 1024

# Commander may expose unlimited seats as -1, 1_000_000_000, or INT32_MAX (2147483647).
_MSP_SEATS_UNLIMITED_SENTINEL = 1_000_000_000
_SESSION_EXPIRED_CODE = "session_token_expired"
_TRUTHY_ENV_VALUES = {"1", "true", "yes", "on"}
_PAM_EXTENDED_FAMILY = "keeper-pam-extended.v1"


# ── CHECKPOINT HELPERS ────────────────────────────────────────────────────────
def _checkpoint_manifest_max_bytes() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_CHECKPOINT_MANIFEST_MAX_BYTES", _DEFAULT_CHECKPOINT_MANIFEST_MAX_BYTES
    )


def _checkpoint_manifest_hash(manifest_path: str) -> str:
    """SHA256 prefix of manifest bytes (aligns with FileLock identity)."""
    try:
        data = read_bytes_limited(
            Path(manifest_path),
            max_bytes=_checkpoint_manifest_max_bytes(),
            label="checkpoint manifest",
            limit_name="KEEPER_MANIFEST_CHECKPOINT_MANIFEST_MAX_BYTES",
        )
        return hashlib.sha256(data).hexdigest()[:12]
    except ResourceLimitError:
        return "unknown"


def _checkpoint_uid(change: Change) -> str:
    return str(change.uid_ref or change.title or "")


def _is_keeper_fill_change(change: Change) -> bool:
    """Detect whether a vault diff Change targets the keeper_fill block.

    Used by ``_apply_vault_plan`` to route create/update through dedicated
    keeper_fill helpers rather than silently using ``_vault_add_login_record``
    (which would drop the keeper_fill payload). See the schema-honesty slice.
    """
    rt = change.resource_type
    if rt in (_KEEPER_FILL_RESOURCE_TYPE, _KEEPER_FILL_SETTING_RESOURCE_TYPE):
        return True
    uid = change.uid_ref or ""
    return uid == _KEEPER_FILL_UID_REF or uid.startswith(_KEEPER_FILL_UID_REF + ":")


# ── ENV AND SERVICE-MODE HELPERS ──────────────────────────────────────────────
def _env_truthy(value: str | None) -> bool:
    return str(value or "").strip().lower() in _TRUTHY_ENV_VALUES


def _env_falsey(value: str | None) -> bool:
    return str(value or "").strip().lower() in {"0", "false", "no", "off"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, str(default)))
    except ValueError:
        return default


def _service_mode_status(payload: Mapping[str, Any]) -> str:
    value = payload.get("status") or payload.get("state") or payload.get("request_status")
    return str(value or "").strip().lower()


def _service_mode_failure_reason(payload: Mapping[str, Any], *, fallback: str) -> str:
    for key in ("reason", "message", "error", "stderr"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return fallback


def _service_mode_output(payload: Any) -> str:
    if isinstance(payload, str):
        return payload
    if isinstance(payload, list):
        return json.dumps(payload)
    if not isinstance(payload, dict):
        return "" if payload is None else str(payload)
    for key in ("stdout", "output", "response"):
        value = payload.get(key)
        if isinstance(value, str):
            return value
        if isinstance(value, (dict, list)):
            return json.dumps(value)
    if payload.get("status") == "success" and "data" in payload:
        value = payload["data"]
        return value if isinstance(value, str) else json.dumps(value)
    if "result" in payload:
        value = payload["result"]
        return value if isinstance(value, str) else json.dumps(value)
    return ""


# ── PLAN AND CHANGE HELPERS ───────────────────────────────────────────────────
def _commander_mc_dict_to_sdk_row(mc: Mapping[str, Any]) -> dict[str, Any]:
    """Normalise one ``params.enterprise['managed_companies']`` row for MSP diff."""
    name = str(mc.get("mc_enterprise_name") or "").strip()
    if not name:
        raise ValueError("managed company missing mc_enterprise_name")
    plan = _msp_plan_slug_from_product_id(mc.get("product_id"))
    if not plan:
        plan = "business"
    seats_raw = int(mc.get("number_of_seats") or 0)
    if seats_raw >= _MSP_SEATS_UNLIMITED_SENTINEL or seats_raw < 0:
        seats_raw = -1
    addons_out: list[dict[str, Any]] = []
    for addon in mc.get("add_ons") or []:
        if not isinstance(addon, dict) or addon.get("name") is None:
            continue
        a_seats = int(addon.get("seats") or 0)
        if a_seats >= _MSP_SEATS_UNLIMITED_SENTINEL or a_seats < 0:
            a_seats = -1
        addons_out.append({"name": str(addon["name"]), "seats": a_seats})
    addons_out.sort(key=lambda x: str(x["name"]).casefold())
    out: dict[str, Any] = {
        "name": name,
        "plan": plan,
        "seats": seats_raw,
        "file_plan": _msp_file_plan_slug(mc.get("file_plan_type")),
        "addons": addons_out,
    }
    raw_users = mc.get("number_of_users")
    if raw_users is None:
        raw_users = mc.get("active_users")
    if raw_users is not None:
        try:
            out["number_of_users"] = int(raw_users)
        except (TypeError, ValueError):
            pass
    eid = mc.get("mc_enterprise_id")
    if eid is not None:
        out["mc_enterprise_id"] = eid
    return out


def _all_plan_changes(plan: Plan) -> list[Change]:
    ordered = plan.ordered()
    seen = {id(change) for change in ordered}
    return ordered + [change for change in plan.changes if id(change) not in seen]


def _plan_changes(plan: Plan) -> list[Change]:
    ordered = plan.ordered()
    seen = {id(change) for change in ordered}
    return ordered + [change for change in plan.changes if id(change) not in seen]


def _source_dict(source: Any) -> dict[str, Any]:
    if source is None:
        return {}
    if hasattr(source, "model_dump"):
        data = source.model_dump(mode="python", exclude_none=True, by_alias=True)
        return dict(data) if isinstance(data, Mapping) else {}
    if hasattr(source, "to_dict"):
        data = source.to_dict()
        return dict(data) if isinstance(data, Mapping) else {}
    if isinstance(source, Mapping):
        return dict(source)
    return {}


# ── LIVE RECORD HELPERS ───────────────────────────────────────────────────────
def _live_keeper_uid_for_manifest_uid_ref(live_records: list[LiveRecord], uid_ref: str) -> str:
    if not uid_ref:
        return ""
    for live in live_records:
        marker = live.marker or {}
        if marker.get("uid_ref") == uid_ref:
            return live.keeper_uid
    return ""


def _resolve_nested_pam_user_live(
    user: Mapping[str, Any],
    live_records: list[LiveRecord],
) -> LiveRecord | None:
    user_uid_ref = _non_empty_str(user.get("uid_ref")) or ""
    user_title = str(user.get("title") or "").strip()
    pam_users = [record for record in live_records if record.resource_type == "pamUser"]
    if user_uid_ref:
        uid_match = select_unique_by_key(
            pam_users,
            key=lambda record: str((record.marker or {}).get("uid_ref") or ""),
            target=user_uid_ref,
            entity_label="pamUser uid_ref",
            hint="deduplicate live ownership markers before retrying",
            error_factory=lambda msg: OwnershipError(reason=msg),
        )
        if uid_match is not None:
            return uid_match
    return select_unique_by_key(
        pam_users,
        key=lambda record: str((record.marker or {}).get("title") or ""),
        target=user_title,
        entity_label="pamUser title",
        hint="pin an explicit uid_ref to disambiguate duplicate titles",
        error_factory=lambda msg: OwnershipError(reason=msg),
    )


def _manifest_parent_resource_for_nested_user(
    manifest: Mapping[str, Any],
    *,
    user_uid_ref: str,
    user_title: str,
) -> dict[str, Any] | None:
    for resource in manifest.get("resources") or []:
        if not isinstance(resource, dict):
            continue
        for cand in resource.get("users") or []:
            if not isinstance(cand, dict) or cand.get("type") != "pamUser":
                continue
            if user_uid_ref and cand.get("uid_ref") == user_uid_ref:
                return resource
            if not user_uid_ref and str(cand.get("title") or "").strip() == user_title:
                return resource
    return None


# ── LIVE RECORD INDEX HELPERS ─────────────────────────────────────────────────
def _index_live_records_for_title_matching(
    live_records: list[LiveRecord],
) -> tuple[dict[tuple[str, str], list[LiveRecord]], dict[str, list[LiveRecord]]]:
    live_by_key: dict[tuple[str, str], list[LiveRecord]] = {}
    live_by_title: dict[str, list[LiveRecord]] = {}
    for live in live_records:
        live_by_key.setdefault((live.resource_type, live.title), []).append(live)
        if live.title:
            live_by_title.setdefault(live.title, []).append(live)
    return live_by_key, live_by_title


def _live_matches_by_identity(
    *,
    live_by_key: dict[tuple[str, str], list[LiveRecord]],
    live_by_title: dict[str, list[LiveRecord]],
    resource_type: str,
    title: str,
) -> list[LiveRecord]:
    exact = live_by_key.get((resource_type, title), [])
    if exact:
        return exact
    return live_by_title.get(title, []) if title else []


# ── COMMANDER PARAM HELPERS ───────────────────────────────────────────────────
def _ref_leaf(ref: Any, prefix: str) -> str:
    value = str(ref or "")
    if value.startswith(prefix):
        return value[len(prefix) :]
    return value


def _commander_on_off(value: bool) -> str:
    return "on" if value else "off"


def _dict_items(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [dict(item) for item in value if isinstance(item, dict)]


# ── MANIFEST-SOURCE INSPECTORS ────────────────────────────────────────────────
def manifest_source_schema(source: Any) -> str | None:
    """Return the ``schema:`` string from a manifest source object or dict.

    Returns ``None`` when *source* is ``None``, not a dict, or has no schema field.
    Use this instead of duplicating the ``model_dump → data.get("schema")`` pattern.
    """
    if source is None:
        return None
    if hasattr(source, "model_dump"):
        data: dict[str, Any] = source.model_dump(mode="python", exclude_none=True, by_alias=True)
    elif isinstance(source, dict):
        data = source
    else:
        return None
    return data.get("schema") or None


def _manifest_source_is_vault(source: Any) -> bool:
    """True when the provider was constructed with a ``keeper-vault.v1`` document."""
    return manifest_source_schema(source) == "keeper-vault.v1"


def _manifest_source_is_sharing(source: Any) -> bool:
    """True when the provider was constructed with a ``keeper-vault-sharing.v1`` document."""
    return manifest_source_schema(source) == "keeper-vault-sharing.v1"


def _manifest_source_is_workflow(source: Any) -> bool:
    """True when the provider was constructed with a ``keeper-workflow.v1`` document."""
    return manifest_source_schema(source) == "keeper-workflow.v1"


def _manifest_source_is_saas_rotation(source: Any) -> bool:
    """True when the provider was constructed with a ``keeper-saas-rotation.v1`` document."""
    return manifest_source_schema(source) == "keeper-saas-rotation.v1"


def _manifest_source_is_pam_extended(source: Any) -> bool:
    """True when the provider was constructed with an extended PAM manifest document."""
    schema = manifest_source_schema(source)
    if schema is not None:
        return schema == _PAM_EXTENDED_FAMILY
    # Fallback: Pydantic alias field name when model_dump uses alias=True
    if hasattr(source, "model_dump"):
        data = source.model_dump(mode="python", exclude_none=True, by_alias=True)
        return data.get("pam_extended_schema") == _PAM_EXTENDED_FAMILY
    return False


def _manifest_source_is_epm(source: Any) -> bool:
    """True when the provider was constructed with a ``keeper-epm.v1`` document."""
    return manifest_source_schema(source) == "keeper-epm.v1"


def _manifest_source_is_epm_policy(source: Any) -> bool:
    """True when the provider was constructed with an ``epm-policy.v1`` document."""
    return manifest_source_schema(source) == "epm-policy.v1"


def _manifest_source_is_privileged_access(source: Any) -> bool:
    """True when the provider was constructed with a ``keeper-privileged-access.v1`` document."""
    return manifest_source_schema(source) == "keeper-privileged-access.v1"


def _manifest_source_is_gateway_ha(source: Any) -> bool:
    """True when the provider was constructed with a ``gateway-ha.v1`` document."""
    return manifest_source_schema(source) == "gateway-ha.v1"


class _KeeperSessionExpiredError(RuntimeError):
    """Refreshable Keeper session-expiry sentinel caught by ``_with_keeper_session_refresh``."""

    result_code = _SESSION_EXPIRED_CODE


# ── COMMANDER SESSION HELPERS ─────────────────────────────────────────────────
def _is_retryable_keeper_session_error(exc: BaseException) -> bool:
    """True when *exc* or its ``__cause__`` chain signals a refreshable session."""
    parts: list[str] = []
    cur: BaseException | None = exc
    for _ in range(8):
        if cur is None:
            break
        result_code = getattr(cur, "result_code", None)
        if isinstance(result_code, str) and result_code in {
            _SESSION_EXPIRED_CODE,
            "bad_session_token",
            "session_token",
        }:
            return True
        parts.append(f"{type(cur).__name__}: {cur}")
        cur = cur.__cause__ or getattr(cur, "original_error", None)
    text = "\n".join(parts).casefold()
    return (
        _SESSION_EXPIRED_CODE in text
        or "bad_session_token" in text
        or "not logged in" in text
        or ("session token" in text and "expired" in text)
    )


def _is_retryable_keeper_session_text(stdout: str | None, stderr: str | None) -> bool:
    text = f"{stdout or ''}\n{stderr or ''}".casefold()
    return _SESSION_EXPIRED_CODE in text or ("session token" in text and "expired" in text)


def _ensure_pam_workflow_config_commands_available() -> None:
    """Fail fast when ``pam workflow`` in-process commands are not packaged."""
    try:
        from keeper_manifest.providers._commander_facade import import_commander_attr

        import_commander_attr(
            "keepercommander.commands.workflow.config_commands", "WorkflowCreateCommand"
        )
        import_commander_attr(
            "keepercommander.commands.workflow.config_commands", "WorkflowUpdateCommand"
        )
    except (ImportError, AttributeError) as exc:
        raise CapabilityError(
            reason=(
                "Commander pam workflow create/update is unavailable in this "
                f"keepercommander install: {exc}"
            ),
            resource_type="capability",
            next_action=(
                "upgrade keepercommander to a build shipping "
                "keepercommander.commands.workflow.config_commands "
                "(WorkflowCreateCommand / WorkflowUpdateCommand); CLI: pam workflow …"
            ),
        ) from exc


# ── MANIFEST DICT HELPERS ─────────────────────────────────────────────────────
def _manifest_source_dict(value: Any) -> dict[str, Any]:
    if hasattr(value, "model_dump"):
        dumped = value.model_dump(mode="python", exclude_none=True)
        return dumped if isinstance(dumped, dict) else {}
    return value if isinstance(value, dict) else {}


def _manifest_resources_by_ref(source: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    resources: dict[str, Mapping[str, Any]] = {}
    for resource in source.get("resources") or []:
        if not isinstance(resource, Mapping):
            continue
        uid_ref = _non_empty_str(resource.get("uid_ref"))
        if uid_ref:
            resources[uid_ref] = resource
    return resources


class _NestedRotationUserTargets:
    def __init__(self, *, refs: set[str], titles: set[str]) -> None:
        self.refs = refs
        self.titles = titles


def _nested_rotation_user_targets(source: Mapping[str, Any]) -> _NestedRotationUserTargets:
    refs: set[str] = set()
    titles: set[str] = set()
    for resource in source.get("resources") or []:
        if not isinstance(resource, Mapping):
            continue
        for user in resource.get("users") or []:
            if (
                not isinstance(user, Mapping)
                or user.get("type") != "pamUser"
                or user.get("rotation_settings") is None
            ):
                continue
            uid_ref = _non_empty_str(user.get("uid_ref"))
            title = _non_empty_str(user.get("title"))
            if uid_ref:
                refs.add(uid_ref)
            if title:
                titles.add(title)
    return _NestedRotationUserTargets(refs=refs, titles=titles)


def _first_present(source: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in source:
            return source[key]
    return None


def _first_non_empty(source: Mapping[str, Any], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = source.get(key)
        if value is None or value == "":
            continue
        return str(value)
    return None


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in _TRUTHY_ENV_VALUES


# ── GENERIC ARGV / MAPPING HELPERS ────────────────────────────────────────────
def _as_mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _on_off(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "on" if value else "off"
    return str(value)


def _inverse_on_off(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "off" if value else "on"
    if value == "on":
        return "off"
    if value == "off":
        return "on"
    return str(value)


_NEGATIVE_INT_RE = re.compile(r"^-\d+$")


def _append_option(argv: list[str], flag: str, value: Any) -> None:
    if value is None:
        return
    rendered = str(value)
    if not rendered:
        return
    if not (
        (isinstance(value, int) and not isinstance(value, bool))
        or _NEGATIVE_INT_RE.fullmatch(rendered.strip())
    ):
        reject_leading_dash(rendered, label=f"option {flag} value")
    elif any(ch in rendered for ch in ("\x00", "\n", "\r")):
        raise ValueError(f"option {flag} value must not contain NUL or newline bytes")
    argv.extend([flag, rendered])


def _append_ref(
    argv: list[str],
    flag: str,
    uid_ref: Any,
    refs: Mapping[str, str],
) -> None:
    if uid_ref is None:
        return
    if not isinstance(uid_ref, str) or not uid_ref:
        return
    resolved = refs.get(uid_ref)
    if not resolved:
        raise ValueError(f"unresolved uid_ref '{uid_ref}' for {flag}")
    argv.extend([flag, resolved])


def _append_repeated(argv: list[str], flag: str, value: Any) -> None:
    if value is None:
        return
    values = [value] if isinstance(value, str) else value
    if not isinstance(values, list | tuple):
        values = [values]
    for item in values:
        rendered = str(item)
        if rendered:
            argv.extend([flag, rendered])


# ── MANIFEST MODEL HELPERS ────────────────────────────────────────────────────
def _model_dump_dict(value: Any) -> dict[str, Any]:
    if hasattr(value, "model_dump"):
        dumped = value.model_dump(mode="python", exclude_none=True)
        return dumped if isinstance(dumped, dict) else {}
    return value if isinstance(value, dict) else {}


def _manifest_dict(value: Any) -> dict[str, Any]:
    data = _model_dump_dict(value)
    if not data:
        raise ValueError("manifest data is required to build pam rotation edit argv")
    return data


def _non_empty_str(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value
    return None


def _reject_top_level_user_rotation(source: Mapping[str, Any]) -> None:
    for user in source.get("users") or []:
        if (
            isinstance(user, Mapping)
            and user.get("type") == "pamUser"
            and user.get("rotation_settings")
        ):
            ident = user.get("uid_ref") or user.get("title") or "<unknown>"
            raise ValueError(
                f"top-level users[].rotation_settings is unsupported for pamUser '{ident}'; "
                "nest the pamUser under resources[].users[] so the parent resource UID can be resolved"
            )


def _has_top_level_user_rotation(source: Mapping[str, Any]) -> bool:
    return any(
        isinstance(user, Mapping)
        and user.get("type") == "pamUser"
        and user.get("rotation_settings") is not None
        for user in source.get("users") or []
    )


def _has_nested_user_rotation(source: Mapping[str, Any]) -> bool:
    for resource in source.get("resources") or []:
        if not isinstance(resource, Mapping):
            continue
        for user in resource.get("users") or []:
            if (
                isinstance(user, Mapping)
                and user.get("type") == "pamUser"
                and user.get("rotation_settings") is not None
            ):
                return True
    return False


def _desired_identity(source: Mapping[str, Any], uid_ref: str) -> tuple[str | None, str | None]:
    for cfg in source.get("pam_configurations") or []:
        if isinstance(cfg, Mapping) and cfg.get("uid_ref") == uid_ref:
            return "pam_configuration", _non_empty_str(cfg.get("title"))
    for resource in source.get("resources") or []:
        if not isinstance(resource, Mapping):
            continue
        if resource.get("uid_ref") == uid_ref:
            return _non_empty_str(resource.get("type")), _non_empty_str(resource.get("title"))
        for user in resource.get("users") or []:
            if isinstance(user, Mapping) and user.get("uid_ref") == uid_ref:
                return _non_empty_str(user.get("type")) or "pamUser", _non_empty_str(
                    user.get("title")
                )
    for user in source.get("users") or []:
        if isinstance(user, Mapping) and user.get("uid_ref") == uid_ref:
            return _non_empty_str(user.get("type")) or "pamUser", _non_empty_str(user.get("title"))
    return None, None


def _has_resource_rotation(source: Mapping[str, Any]) -> bool:
    for resource in source.get("resources") or []:
        if isinstance(resource, Mapping) and resource.get("rotation_settings") is not None:
            return True
    return False


def _contains_key(node: Any, key: str) -> bool:
    if isinstance(node, dict):
        return key in node or any(_contains_key(value, key) for value in node.values())
    if isinstance(node, list):
        return any(_contains_key(item, key) for item in node)
    return False


def _argv_value(argv: list[str], flag: str) -> str | None:
    try:
        index = argv.index(flag)
    except ValueError:
        return None
    if index + 1 >= len(argv):
        return None
    return argv[index + 1]


def _durable_context_for_provider(
    provider: Any,
    provider_name: str = "commander",
    *,
    mc_params: Any = None,
    target_mc: str | int | None = None,
) -> Any:
    """Only an authenticated account UID establishes durable account admission."""
    import base64
    import inspect

    from keeper_manifest.core.apply_state import DurableContextIdentity

    own = getattr(provider, "_durable_context_identity", None)
    if callable(own) and mc_params is None:
        return own()
    if callable(own) and mc_params is not None:
        try:
            inspect.signature(own).bind(mc_params=mc_params)
        except TypeError:
            pass
        else:
            return own(mc_params=mc_params)
    runtime_fn = getattr(provider, "_context_identity_for_params", None)
    params = mc_params
    if params is None:
        getter = getattr(provider, "_get_keeper_params", None)
        if callable(getter) and provider_name == "commander":
            params = getter()
    runtime = None
    if callable(runtime_fn):
        if target_mc is not None:
            try:
                inspect.signature(runtime_fn).bind(params, target_mc=str(target_mc))
            except TypeError:
                pass
            else:
                runtime = runtime_fn(params, target_mc=str(target_mc))
        if runtime is None:
            try:
                inspect.signature(runtime_fn).bind(params)
            except TypeError:
                runtime = runtime_fn()
            else:
                runtime = runtime_fn(params)
    account = getattr(params, "account_uid", None) or getattr(params, "account_uid_bytes", None)
    if isinstance(account, bytes):
        account = base64.urlsafe_b64encode(account).decode().rstrip("=")
    server = str(
        getattr(getattr(params, "rest_context", None), "server_base", "")
        or getattr(params, "server", "")
        or ""
    )
    mc_enterprise_id = ""
    if mc_params is not None:
        enterprise = getattr(mc_params, "enterprise", None)
        if isinstance(enterprise, Mapping):
            raw_eid = enterprise.get("enterprise_id") or enterprise.get("mc_enterprise_id")
            if raw_eid is not None:
                mc_enterprise_id = str(raw_eid)
        if not mc_enterprise_id:
            raw_eid = getattr(mc_params, "enterprise_id", None)
            if raw_eid is not None:
                mc_enterprise_id = str(raw_eid)
    tenant_id = str(getattr(runtime, "tenant_id", "") or mc_enterprise_id or "")
    resolved_target_mc = str(
        getattr(runtime, "target_mc", "")
        or mc_enterprise_id
        or (str(target_mc) if target_mc is not None else "")
        or ""
    )
    scope_seed = server
    if mc_params is not None and (mc_enterprise_id or resolved_target_mc):
        scope_seed = f"{server}|mc:{mc_enterprise_id or resolved_target_mc}"
    return DurableContextIdentity(
        provider=provider_name,
        principal=str(account or ""),
        tenant_id=tenant_id,
        target_mc=resolved_target_mc,
        folder_uid=str(
            getattr(runtime, "folder_uid", None) or getattr(provider, "_folder_uid", "") or ""
        ),
        provider_scope=hashlib.sha256(scope_seed.encode()).hexdigest() if scope_seed else "",
        account_binding_verified=bool(account and server),
    )


def _bind_pilot_handler(handler: Any, provider: Any) -> Any:
    """Attach an explicit instance session at existing provider factory boundaries."""
    handler._apply_run_session = getattr(provider, "_apply_run_session", None)
    return handler


def _pilot_session(owner: Any) -> Any:
    return getattr(owner, "_apply_run_session", None)


def _pilot_begin_bootstrap(owner: Any, plan: Any) -> None:
    """Cover a pre-loop folder bootstrap with the first logical row's intent."""
    from keeper_manifest.core.diff import ChangeKind

    session = _pilot_session(owner)
    if session is None:
        return
    first = next(
        (
            c
            for c in plan.ordered()
            if c.kind in {ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE}
        ),
        None,
    )
    if first is None:
        raise CapabilityError(reason="folder initialization requires an actionable journalled row")
    operation = session.begin(first)
    owner._bootstrap_operation = (first.uid_ref, operation)


def _pilot_bootstrap(owner: Any, plan: Any) -> Any:
    """Retain uncertainty whenever a bootstrap call may have reached a mutation."""
    from contextlib import contextmanager

    @contextmanager
    def boundary() -> Any:
        _pilot_begin_bootstrap(owner, plan)
        try:
            yield
        except BaseException:
            session = _pilot_session(owner)
            pending = getattr(owner, "_bootstrap_operation", None)
            if session is not None and pending is not None:
                session.journal.record_uncertain(
                    pending[1], reason="interrupted folder initialization"
                )
            raise

    return boundary()


def _pilot_runtime_context(session: Any) -> Any:
    from keeper_manifest.core.interfaces import ContextIdentity

    if callable(session._runtime_resolver):
        return session._runtime_resolver()
    return session.runtime_context or ContextIdentity(
        provider=session.context.provider,
        principal=session.context.principal,
        tenant_id=session.context.tenant_id,
        target_mc=session.context.target_mc,
        folder_uid=session.context.folder_uid,
    )


def _pilot_observation(
    session: Any, change: Any, outcome: Any, rows: Any, *, owned: bool, desired: bool
) -> Any:
    import time

    from keeper_manifest.core.interfaces import (
        ObservedSnapshot,
        RecoveryObservation,
        VerifiedOutcome,
    )

    candidate = VerifiedOutcome(
        outcome.uid_ref, outcome.keeper_uid, outcome.action, {**outcome.details, "dry_run": False}
    )
    snapshot = ObservedSnapshot(
        rows,
        "complete",
        verified_empty=not rows,
        context=_pilot_runtime_context(session),
        observed_at_monotonic=time.monotonic(),
        ttl_seconds=30,
    )
    return RecoveryObservation(
        session.context.key(),
        session.family,
        snapshot,
        outcome.keeper_uid,
        owned,
        desired,
        candidate,
    )


def _pilot_row(owner: Any, change: Any, outcomes: list, *, dry_run: bool, observer: Any) -> Any:
    """An explicit logical-row boundary, never an RPC or SDK interceptor."""
    from contextlib import contextmanager

    from keeper_manifest.core.diff import ChangeKind

    @contextmanager
    def boundary() -> Any:
        session = _pilot_session(owner)
        if (
            session is None
            or dry_run
            or change.kind not in {ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE}
        ):
            yield
            return
        bootstrap = getattr(owner, "_bootstrap_operation", None)
        before = getattr(owner, "_journal_preobserve", None)
        if bootstrap is not None and bootstrap[0] == change.uid_ref:
            operation = bootstrap[1]
            owner._bootstrap_operation = None
        else:
            if callable(before):
                before(change)
            operation = session.begin(change)
        count = len(outcomes)
        completed = False
        try:
            if bootstrap is not None and bootstrap[0] == change.uid_ref and callable(before):
                before(change)
            yield
            if len(outcomes) != count + 1:
                raise CapabilityError(reason="journalled row lacks a complete outcome")
            from dataclasses import replace

            result = replace(outcomes[-1], verification_state="accepted_unverified", observed=False)
            outcomes[-1] = result
            session.journal.record_returned(
                operation, keeper_uid=result.keeper_uid or change.keeper_uid
            )
            evidence = observer(change, result)
            if not evidence.ownership_matches or not evidence.desired_state_matches:
                diff_detail = (
                    evidence.outcome.details.get("readback_diff")
                    if isinstance(getattr(evidence.outcome, "details", None), dict)
                    else None
                )
                mismatch_parts: list[str] = []
                if not evidence.ownership_matches:
                    mismatch_parts.append("ownership_matches=False")
                if not evidence.desired_state_matches:
                    mismatch_parts.append("desired_state_matches=False")
                if diff_detail:
                    mismatch_parts.append(f"diff={diff_detail}")
                detail_suffix = f" ({', '.join(mismatch_parts)})" if mismatch_parts else ""
                raise CapabilityError(
                    reason=(
                        "row readback does not prove complete owned desired state; "
                        f"manual reconciliation required{detail_suffix}"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    context={"readback_diff": diff_detail} if diff_detail else {},
                    next_action=(
                        "run `keeper-manifest state reconcile <manifest>` or "
                        "`keeper-manifest apply --reconcile-journal <manifest>` after inspecting live state"
                    ),
                )
            session.complete(operation, evidence.outcome, evidence)
            completed = True
            outcomes[-1] = evidence.outcome
        except BaseException:
            if not completed:
                session.journal.record_uncertain(operation, reason="interrupted logical row")
            raise

    return boundary()


def _pilot_project_batch(
    owner: Any, plan: Any, changes: Any, outcomes: list, *, dry_run: bool
) -> Any:
    """Publish every row's intent before a logical multi-row project RPC."""
    from contextlib import contextmanager
    from dataclasses import replace

    from keeper_manifest.core.checkpoint import ApplyRunSession
    from keeper_manifest.core.diff import ChangeKind

    @contextmanager
    def boundary() -> Any:
        session = _pilot_session(owner)
        if session is None or dry_run:
            yield
            return
        session._assert_identity()
        if session.journal.unresolved:
            raise CapabilityError(
                reason="unresolved project operations require manual reconciliation"
            )
        operations: list[tuple[Any, Any, str]] = []
        for change in changes:
            namespace = (
                "keeper-pam:configs"
                if change.resource_type == "pam_configuration"
                else "keeper-pam:resources"
            )
            view = (
                session.registry.for_scope(session.context, namespace)
                if session.registry is not None
                else None
            )
            child = ApplyRunSession(
                session.journal,
                view,
                session.source_path,
                session.source_digest,
                session.context,
                namespace,
                runtime_context=session.runtime_context,
                _identity_resolver=session._identity_resolver,
                _runtime_resolver=session._runtime_resolver,
            )
            from keeper_manifest.providers._commander_cli_helpers import (
                _secret_str_redacted_default,
            )

            consumed = {
                "kind": change.kind.value,
                "target_uid": change.keeper_uid,
                "before": change.before,
                "after": change.after,
                "manifest": owner._get_manifest_source(),
            }
            digest = hashlib.sha256(
                json.dumps(
                    consumed,
                    sort_keys=True,
                    separators=(",", ":"),
                    default=_secret_str_redacted_default,
                ).encode()
            ).hexdigest()
            operation = session.journal.begin_operation(
                session.context, namespace, change, ordinal=session._ordinal, intent_digest=digest
            )
            session._ordinal += 1
            if session.runtime_context is not None:
                session.journal._runtime_contexts[operation] = session.runtime_context
            operations.append((child, change, operation))
        start = len(outcomes)
        try:
            yield
            rows = outcomes[start:]
            returned = []
            for child, change, operation in operations:
                matched = [
                    r for r in rows if r.uid_ref == change.uid_ref and r.action == change.kind.value
                ]
                if len(matched) != 1:
                    raise CapabilityError(reason="project row lacks a complete returned outcome")
                result = matched[0]
                details = result.details if isinstance(result.details, dict) else {}
                details_uid = str(details.get("keeper_uid") or "")
                uid = result.keeper_uid or change.keeper_uid or ""
                if (
                    not uid
                    and details_uid
                    and (details.get("marker_written") or details.get("reused_existing"))
                ):
                    uid = details_uid
                # A bare title-selected UID without marker/reuse proof is not a creation UID.
                if change.kind is ChangeKind.CREATE and not uid:
                    uid = ""
                result = replace(result, keeper_uid=uid)
                session.journal.record_returned(operation, keeper_uid=uid)
                returned.append((child, change, operation, result))
            prefetched = False
            if len(returned) > 1 and all(
                ch.kind is not ChangeKind.DELETE for _, ch, _, _ in returned
            ):
                try:
                    from keeper_manifest.providers._commander_handlers import pam_core as _pc_mod

                    _pc_mod.keeper_api_module().sync_down(owner._get_keeper_params())
                    _get_attr = getattr(owner, "_get_provider_attr", None)
                    _set_fuid = getattr(owner, "_set_folder_uid", None)
                    if callable(_get_attr) and callable(_set_fuid):
                        _prev_fuid = _get_attr("_folder_uid")
                        try:
                            owner._batch_observed_rows = owner._discover()
                        finally:
                            _set_fuid(_prev_fuid)
                    else:
                        owner._batch_observed_rows = owner._discover()
                    prefetched = True
                except Exception:
                    owner._batch_observed_rows = None
            try:
                # Verify same-batch pam_configuration producers first so their
                # verified UIDs are registered in session.registry before
                # downstream consumer rows check _relation_target(..., preflight=False).
                ordered_returned = sorted(
                    returned,
                    key=lambda item: 0 if item[1].resource_type == "pam_configuration" else 1,
                )
                for child, change, operation, result in ordered_returned:
                    if not result.keeper_uid:
                        raise CapabilityError(
                            reason="project create has no returned stable UID; manual reconciliation required"
                        )
                    session._assert_identity()
                    if child.context.key() == session.context.key():
                        child.runtime_context = session.runtime_context
                    child._assert_identity()
                    evidence = owner._observe_project_row(change, result, session=child)
                    if child.context.key() == session.context.key():
                        session._assert_identity()
                        child.runtime_context = session.runtime_context
                    if not evidence.ownership_matches or not evidence.desired_state_matches:
                        raise CapabilityError(
                            reason="project row requires fresh complete owned desired-state verification"
                        )
                    child.complete(operation, evidence.outcome, evidence)
                    for index in range(start, len(outcomes)):
                        if (
                            outcomes[index].uid_ref == change.uid_ref
                            and outcomes[index].action == change.kind.value
                        ):
                            outcomes[index] = evidence.outcome
                            break
            finally:
                if prefetched:
                    owner._batch_observed_rows = None
        except BaseException:
            for _child, _change, operation in operations:
                session.journal.record_uncertain(operation, reason="interrupted project operation")
            raise

    return boundary()


def _bundle_target_mc(bundle: Any) -> Any:
    from keeper_manifest.core.capabilities import DISPATCH_ATTR_TO_FAMILY

    return next(
        (
            getattr(getattr(bundle, key, None), "target_mc", None)
            for key in DISPATCH_ATTR_TO_FAMILY
            if getattr(getattr(bundle, key, None), "target_mc", None)
        ),
        None,
    )


def _with_resolved_mc(provider: Any, bundle: Any, provider_name: str, operation: Any) -> Any:
    import inspect

    target = _bundle_target_mc(bundle)
    switch = getattr(provider, "_with_mc_context", None)
    if provider_name == "commander" and target is not None:
        if not callable(switch):
            raise CapabilityError(reason="provider cannot establish the requested MC context")
        try:
            inspect.signature(operation).bind(None)
        except TypeError:
            return switch(target, lambda _mc_params=None: operation())
        return switch(target, operation)
    try:
        inspect.signature(operation).bind(None)
    except TypeError:
        return operation()
    return operation(None)


def _is_local_terraform_bundle(provider: Any, bundle: Any) -> bool:
    from keeper_manifest.providers.terraform_provider import TerraformProvider

    if isinstance(provider, TerraformProvider):
        return True
    if getattr(bundle, "terraform", None) is not None:
        from keeper_manifest.core.capabilities import DISPATCH_ATTR_TO_FAMILY

        non_tf = [
            key
            for key in DISPATCH_ATTR_TO_FAMILY
            if key != "terraform" and getattr(bundle, key, None) is not None
        ]
        if not non_tf:
            return True
    return False


def _durable_context_for_bundle(
    provider: Any,
    bundle: Any,
    provider_name: str,
    *,
    workdir: Any = None,
) -> Any:
    if _is_local_terraform_bundle(provider, bundle):
        from pathlib import Path

        from keeper_manifest.core.apply_state import DurableContextIdentity

        effective_workdir = workdir or getattr(provider, "workdir", None) or Path.cwd()
        resolved = str(Path(effective_workdir).expanduser().resolve())
        return DurableContextIdentity(
            provider="terraform",
            principal="local-workspace",
            provider_scope=hashlib.sha256(resolved.encode("utf-8")).hexdigest(),
            account_binding_verified=True,
        )
    target = _bundle_target_mc(bundle)
    return _with_resolved_mc(
        provider,
        bundle,
        provider_name,
        lambda mc_params=None: _durable_context_for_provider(
            provider,
            provider_name,
            mc_params=mc_params,
            target_mc=target,
        ),
    )
