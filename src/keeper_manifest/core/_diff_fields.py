"""Field-level diff and equivalence helpers for declarative resources."""

from __future__ import annotations

import copy
import json
import sys
from collections.abc import Callable, Mapping
from typing import Any

from keeper_manifest.core._unicode17 import casefold_17, nfc_17
from keeper_manifest.core.field_names import (
    canonical_collision_key,
    extract_field_label,
    field_name_matches,
)
from keeper_manifest.core.metadata import (
    MANAGER_NAME as _DEFAULT_MANAGER_NAME,
)
from keeper_manifest.core.metadata import (
    is_accepted_manager,
    is_reserved_system_label,
)
from keeper_manifest.core.normalize import normalize_rbi_repeatable_connection_list


def _get_manager_name() -> str:
    diff_mod = sys.modules.get("keeper_manifest.core.diff")
    if diff_mod is not None and hasattr(diff_mod, "MANAGER_NAME"):
        return str(getattr(diff_mod, "MANAGER_NAME"))
    return _DEFAULT_MANAGER_NAME


# RBI connection keys backed by Commander repeated flags (order-sensitive).
_RBI_REPEATABLE_CONNECTION_KEYS = frozenset(
    {"autofill_targets", "allowed_url_patterns", "allowed_resource_url_patterns"}
)
_RBI_WRITE_ONLY_CONNECTION_KEYS = frozenset(
    {"allow_file_uploads", "allow_file_downloads", "session_persistence"}
)
_PAM_WRITE_ONLY_CONNECTION_KEYS = frozenset(
    {"scrollback", "rotate_on_termination", "clear_launch_user", "ai", "ignore_server_cert"}
)
_PAM_WRITE_ONLY_TOP_LEVEL_FIELDS = frozenset({"ssl_verification"})


_DIFF_IGNORED_FIELDS = frozenset(
    {
        "uid_ref",
        "attachments",
        "scripts",
        "rotation_scripts",
        "script_archive_record_uid",
        "custom_fields",
        "record_uid",
        # ``generate: true`` is create-time credential intent. Providers write
        # the generated secret, but Commander does not read the flag back.
        "generate",
        # Tier-2 credential ref notations are resolved only at apply time and
        # are never echoed back by Commander `get`.
        "password_ksm_ref",
        "password_env_ref",
        "otp_ksm_ref",
        "otp_env_ref",
        "private_key_ksm_ref",
        "private_key_env_ref",
        "private_pem_key_ksm_ref",
        "private_pem_key_env_ref",
        # ``labels`` is a record-add toggle; Commander does not return the
        # create intent through ``get`` after the record exists.
        "labels",
        # SDK-only placement/linkage metadata - not record fields and never
        # observable from Commander `get`. Keep them out of the planner diff so
        # re-plans are clean when fields match.
        "pam_configuration",
        "pam_configuration_uid_ref",
        "shared_folder",
        "subfolder_path",
        "users",
        "gateway",
        "gateway_uid_ref",
        # First-class sidecars planned in ``plan_sidecar_reconciliations_for_provider``.
        "tunnel_settings",
        "workflow_settings",
        # Policy-only governance bindings (no live Keeper record readback).
        "aal_binding",
        "mtls_binding",
        "dpop_binding",
        "nist_identity",
        "rotation_when",
        "secret_class",
    }
)


def _rotation_scripts_readback_available() -> bool:
    try:
        from keeper_manifest.providers.commander_version import supports_rotation_info_json
    except Exception:  # noqa: BLE001 - intentional broad catch: optional Commander feature probe
        return False
    return supports_rotation_info_json()


def compute_overlay_diff(
    live: dict[str, Any],
    desired: dict[str, Any],
    ignored_keys: frozenset[str] | set[str] = frozenset(),
    write_only_keys: frozenset[str] | set[str] = frozenset(),
) -> list[str]:
    """Return keys where desired specifies values not matching live.

    Handles ignored_keys, write_only_keys (absent in live is skipped),
    and recursive nested dictionary comparisons.
    """
    changed: list[str] = []
    for k, want in desired.items():
        if k in ignored_keys or want is None:
            continue
        got = live.get(k)
        if k in write_only_keys and got is None:
            continue
        if isinstance(want, dict):
            if not isinstance(got, dict) or compute_overlay_diff(
                got, want, ignored_keys, write_only_keys
            ):
                changed.append(k)
        elif got != want:
            changed.append(k)
    return changed


def _dict_overlay_matches(live: dict[str, Any], desired: dict[str, Any]) -> bool:
    """True when *live* has the same value as *desired* for every non-``None`` *desired* entry.

    Nested dicts on *desired* are compared recursively. *Live* may contain extra
    keys (Commander / DAG / tunnel merge noise).
    """
    return not bool(compute_overlay_diff(live, desired))


def _strip_unowned_pam_settings_options(
    live_ps: dict[str, Any], desired_ps: dict[str, Any]
) -> dict[str, Any]:
    """Drop Commander-injected ``options`` keys the manifest does not own."""
    desired_options = desired_ps.get("options")
    owned_option_keys = (
        {key for key, value in desired_options.items() if value is not None}
        if isinstance(desired_options, dict)
        else set()
    )
    live_options = live_ps.get("options")
    if not isinstance(live_options, dict):
        return live_ps
    unowned_defaults = {"connections", "rotation"} - owned_option_keys
    if not unowned_defaults or not any(key in live_options for key in unowned_defaults):
        return live_ps
    stripped_options = {k: v for k, v in live_options.items() if k not in unowned_defaults}
    if stripped_options:
        return {**live_ps, "options": stripped_options}
    return {k: v for k, v in live_ps.items() if k != "options"}


def _pam_rotation_enabled_or_plain_equivalent(got: Any, want: Any) -> bool:
    got_norm = _normalize_rotation_enabled(got)
    want_norm = _normalize_rotation_enabled(want)
    if got_norm is not None or want_norm is not None:
        return got_norm == want_norm
    return got == want


def _pam_ai_connection_settings_equivalent(got: Any, want: Mapping[str, Any]) -> bool:
    if not isinstance(got, dict):
        return False
    for ai_key, ai_want in want.items():
        if ai_want is None:
            continue
        ai_got = got.get(ai_key)
        if ai_got is None:
            continue
        if not _pam_rotation_enabled_or_plain_equivalent(ai_got, ai_want):
            return False
    return True


def _pam_write_only_connection_key_equivalent(key: str, got: Any, want: Any) -> bool | None:
    """Return ``None`` when the live value is absent and the key should be skipped."""
    if got is None:
        return None
    if key == "ai" and isinstance(want, dict):
        return _pam_ai_connection_settings_equivalent(got, want)
    return _pam_rotation_enabled_or_plain_equivalent(got, want)


def _port_values_equal(left: Any, right: Any) -> bool:
    """Compare port values where Vault stores numeric strings ('22') and YAML uses ints (22)."""
    if left == right:
        return True
    if left is None or right is None or isinstance(left, bool) or isinstance(right, bool):
        return False
    left_s = str(left).strip()
    right_s = str(right).strip()
    return left_s.isdigit() and right_s.isdigit() and int(left_s) == int(right_s)


def _uid_ref_value_matches(
    live_val: Any,
    want: Any,
    uid_ref_to_keeper_uid: Mapping[str, str] | None,
) -> bool:
    if live_val == want:
        return True
    if (
        uid_ref_to_keeper_uid
        and isinstance(want, str)
        and isinstance(live_val, str)
        and uid_ref_to_keeper_uid.get(want) == live_val
    ):
        return True
    return False


def _pam_connection_section_equivalent(
    live_sec: Mapping[str, Any],
    desired_sec: Mapping[str, Any],
    *,
    uid_ref_to_keeper_uid: Mapping[str, str] | None = None,
) -> bool:
    for k, want in desired_sec.items():
        if want is None:
            continue
        got = live_sec.get(k)
        if k in _PAM_WRITE_ONLY_CONNECTION_KEYS:
            equiv = _pam_write_only_connection_key_equivalent(k, got, want)
            if equiv is None:
                continue
            if not equiv:
                return False
            continue
        if k == "port" and _port_values_equal(got, want):
            continue
        if k.endswith("_uid_ref") and _uid_ref_value_matches(got, want, uid_ref_to_keeper_uid):
            continue
        if got != want:
            return False
    return True


def _pam_resource_section_equivalent(
    section: str,
    live_ps: Mapping[str, Any],
    desired_ps: Mapping[str, Any],
    *,
    skip_absent_sections: bool,
    uid_ref_to_keeper_uid: Mapping[str, str] | None = None,
) -> bool:
    desired_sec = desired_ps.get(section)
    if not isinstance(desired_sec, dict):
        return True
    live_sec = live_ps.get(section)
    if live_sec is None and skip_absent_sections:
        return True
    live_sec = live_sec if isinstance(live_sec, dict) else {}
    if section != "connection":
        return _dict_overlay_matches(live_sec, desired_sec)
    return _pam_connection_section_equivalent(
        live_sec, desired_sec, uid_ref_to_keeper_uid=uid_ref_to_keeper_uid
    )


def _pam_resource_scalar_keys_equivalent(
    live_ps: Mapping[str, Any], desired_ps: Mapping[str, Any]
) -> bool:
    for scalar_key in ("allow_supply_host",):
        if desired_ps.get(scalar_key) is not None and live_ps.get(scalar_key) != desired_ps.get(
            scalar_key
        ):
            return False
    return True


def _pam_resource_settings_equivalent(
    live_ps: Any,
    desired_ps: Any,
    *,
    uid_ref_to_keeper_uid: Mapping[str, str] | None = None,
) -> bool:
    """``pam_settings`` for ``pamMachine`` / ``pamDatabase`` / ``pamDirectory`` - overlay match.

    Commander and TunnelDAG can add tri-states and extra keys under ``options`` / ``connection``;
    matching must require only manifest-owned keys, else post-apply re-plan spuriously updates
    the parent resource (P2.1 / issue #4).
    """
    # Commander get --format json omits pam_settings; it is applied through the PAM Configuration.
    if live_ps is None:
        return True
    if not isinstance(desired_ps, dict):
        return live_ps == desired_ps
    live_ps = live_ps if isinstance(live_ps, dict) else {}
    live_ps = _strip_unowned_pam_settings_options(live_ps, desired_ps)
    # When live_ps is non-empty, absent sub-sections (options/connection/port_forward)
    # indicate Commander only returns a subset of pam_settings - those sections are
    # write-only and not readable back via get --format json.  Skip them.
    # When live_ps is {}, the PAM settings were never applied at all; detect drift normally.
    skip_absent_sections = bool(live_ps)
    for section in ("options", "connection", "port_forward"):
        if not _pam_resource_section_equivalent(
            section,
            live_ps,
            desired_ps,
            skip_absent_sections=skip_absent_sections,
            uid_ref_to_keeper_uid=uid_ref_to_keeper_uid,
        ):
            return False
    return _pam_resource_scalar_keys_equivalent(live_ps, desired_ps)


def _pam_remote_browser_settings_equivalent(
    live_ps: Any,
    desired_ps: Any,
    *,
    uid_ref_to_keeper_uid: Mapping[str, str] | None = None,
) -> bool:
    """True when every ``pam_settings`` option/connection key set on *desired* matches *live*."""
    # Commander get --format json omits pam_settings; it is applied through the PAM Configuration.
    if live_ps is None:
        return True
    if not isinstance(desired_ps, dict):
        return live_ps == desired_ps
    live_ps = live_ps if isinstance(live_ps, dict) else {}
    # Same partial-return logic: skip absent sections only when live_ps is non-empty.
    skip_absent_sections = bool(live_ps)
    for section in ("options", "connection"):
        desired_sec = desired_ps.get(section)
        if not isinstance(desired_sec, dict):
            continue
        live_sec = live_ps.get(section)
        if live_sec is None and skip_absent_sections:
            continue
        live_sec = live_sec if isinstance(live_sec, dict) else {}
        for k, want in desired_sec.items():
            if want is None:
                continue
            live_val = live_sec.get(k)
            if k in _RBI_REPEATABLE_CONNECTION_KEYS:
                norm_want = normalize_rbi_repeatable_connection_list(want)
                # Commander applies the value but doesn't return it in get --format json
                # (e.g. autofill_targets).  Skip comparison only when live is absent AND
                # desired is non-empty - meaning "already applied, just not readable back".
                # If desired is empty ([]), allow drift through so that explicit clearing
                # still produces an UPDATE.
                if live_val is None and norm_want:
                    continue
                if normalize_rbi_repeatable_connection_list(live_val) != norm_want:
                    return False
            elif k in _RBI_WRITE_ONLY_CONNECTION_KEYS:
                # Commander applies these RBI tuning fields but does not round-trip them
                # through get --format json, so a managed record must re-plan clean.
                if live_val is None:
                    continue
                live_norm = _normalize_rotation_enabled(live_val)
                want_norm = _normalize_rotation_enabled(want)
                if live_norm is not None or want_norm is not None:
                    if live_norm != want_norm:
                        return False
                elif live_val != want:
                    return False
            elif k == "allow_supply_user":
                if str(want).strip().lower() == "default" and live_val is None:
                    continue
                if live_val is None:
                    return False
                if _normalize_rotation_enabled(live_val) != _normalize_rotation_enabled(want):
                    return False
            elif k == "clipboard_buffer_size":
                if str(want).strip().lower() == "default" and live_val is None:
                    continue
                if live_val is None:
                    return False
                if _normalize_rbi_clipboard_buffer_size(
                    live_val
                ) != _normalize_rbi_clipboard_buffer_size(want):
                    return False
            elif k.endswith("_uid_ref") and _uid_ref_value_matches(
                live_val, want, uid_ref_to_keeper_uid
            ):
                continue
            elif live_val != want:
                return False
    return True


_RBI_CLIPBOARD_BYTES_MAP: dict[int, str] = {
    262144: "256kb",
    1048576: "1mb",
    10485760: "10mb",
    52428800: "50mb",
}


def _normalize_rbi_clipboard_buffer_size(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, int) and not isinstance(val, bool):
        return _RBI_CLIPBOARD_BYTES_MAP.get(val, str(val))
    s = str(val).strip().lower()
    if s.isdigit() and int(s) in _RBI_CLIPBOARD_BYTES_MAP:
        return _RBI_CLIPBOARD_BYTES_MAP[int(s)]
    return s


_RRS_ENABLED_DIFF = frozenset({"rrs_online", "rrs_success"})
_RRS_DISABLED_DIFF = frozenset(
    {
        "rrs_no_rotation",
        "rrs_offline",
        "rrs_disabled",
        "rrs_failed",
        "rrs_error",
        "rrs_breaking_change",
    }
)


def _normalize_rotation_enabled(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, bool):
        return "on" if val else "off"
    s = str(val).strip().lower()
    if s in ("true", "1", "yes", "on"):
        return "on"
    if s in ("false", "0", "no", "off"):
        return "off"
    if s in _RRS_ENABLED_DIFF:
        return "on"
    if s in _RRS_DISABLED_DIFF:
        return "off"
    if s.startswith("rrs_"):
        return "off"
    return s


def _normalize_cron(expr: str) -> str:
    parts = expr.split()
    if len(parts) == 6 and parts[0] in {"0", "*"}:
        parts = parts[1:]
    return " ".join(parts)


def _normalize_rotation_schedule_tuple(sched: Any) -> tuple[Any, ...]:
    if sched is None:
        return ("",)
    if not isinstance(sched, dict):
        return ("raw", str(sched))
    st = sched.get("type")
    st_s = str(st).strip() if st is not None else ""
    slug = st_s.casefold().replace("_", "-").replace(" ", "")
    if slug == "cron":
        cron = sched.get("cron")
        if cron is None:
            cron = sched.get("expression")
        return ("CRON", _normalize_cron(str(cron or "").strip()))
    rest = {k: v for k, v in sched.items() if k != "type"}
    return (slug or st_s, json.dumps(rest, sort_keys=True) if rest else "")


def _rotation_settings_equivalent(live: Any, desired: Any) -> bool:
    """Semantic equality for Commander vs manifest ``rotation_settings`` shape drift."""
    if live == desired:
        return True
    if not isinstance(desired, dict):
        return live == desired
    live_d = live if isinstance(live, dict) else {}

    def norm(rs: dict[str, Any]) -> tuple[Any, ...]:
        rot = rs.get("rotation")
        en = _normalize_rotation_enabled(rs.get("enabled"))
        sched_t = _normalize_rotation_schedule_tuple(rs.get("schedule"))
        pc = rs.get("password_complexity")
        if isinstance(pc, (dict, list)):
            pc = json.dumps(pc, sort_keys=True)
        else:
            pc = str(pc) if pc is not None else None
        return (rot, en, sched_t, pc)

    return norm(live_d) == norm(desired)


def _trust_missing_rotation_settings_readback(
    live: dict[str, Any],
    desired: dict[str, Any],
    *,
    marker: dict[str, Any] | None,
    uid_ref: str,
) -> bool:
    """Option A: trust SDK-owned pamUser rotation apply when Commander get omits readback.

    Repository fixtures and provider parsers have no proven
    ``keeper get --format json`` typed field for nested user rotation; apply
    writes it through ``pam rotation edit``. Until Commander exposes stable
    readback, a matching SDK marker is the offline proof that suppresses the
    desired-only re-plan drift.
    """
    if "rotation_settings" not in desired or "rotation_settings" in live:
        return False
    if desired.get("rotation_settings") is None:
        return False
    marker_d = marker or {}
    return (
        bool(uid_ref)
        and is_accepted_manager(marker_d.get("manager"), expected=_get_manager_name())
        and marker_d.get("uid_ref") == uid_ref
        and marker_d.get("resource_type") in (None, "pamUser")
    )


def _pam_user_managed_flag_equivalent(live: Any, desired: Any) -> bool:
    """``pamUser.managed`` - compare normalized booleans (Commander readback can skew)."""

    def norm(v: Any) -> bool:
        if v in (None, False, 0, ""):
            return False
        if v in (True, 1, "1"):
            return True
        if isinstance(v, (int, float)) and v == 0.0:
            return False
        s = str(v).strip().lower()
        if s in ("0", "false", "off", "no", "f", "n"):
            return False
        if s in ("1", "true", "on", "yes", "t", "y"):
            return True
        return bool(v)

    return norm(live) == norm(desired)


def _field_diff_pam_user(
    live: dict[str, Any],
    desired: dict[str, Any],
    *,
    marker: dict[str, Any] | None = None,
    uid_ref: str = "",
) -> list[str]:
    keys: set[str] = set(live) | set(desired)
    changed: list[str] = []
    for key in keys:
        if key in _DIFF_IGNORED_FIELDS:
            continue
        if key not in desired:
            continue
        if key == "rotation_settings":
            if _trust_missing_rotation_settings_readback(
                live,
                desired,
                marker=marker,
                uid_ref=uid_ref,
            ):
                continue
            if not _rotation_settings_equivalent(live.get(key), desired.get(key)):
                changed.append(key)
        elif key == "managed":
            if not _pam_user_managed_flag_equivalent(live.get(key), desired.get(key)):
                changed.append(key)
        elif key == "saas_plugins":
            # Commander returns null (None) when no SaaS plugins are configured,
            # while the manifest default is [].  Treat None and [] as equivalent
            # to avoid a spurious UPDATE on every re-plan after a clean apply.
            live_sp = live.get(key) or []
            desired_sp = desired.get(key) or []
            if live_sp != desired_sp:
                changed.append(key)
        elif live.get(key) != desired.get(key):
            changed.append(key)
    return sorted(changed)


def _field_diff_pam_configuration(live: dict[str, Any], desired: dict[str, Any]) -> list[str]:
    """Field diff for ``pam_configuration`` records with overlay semantics on ``options``.

    Uses overlay matching for the top-level ``options`` block so that
    Commander-injected default option flags (e.g. ``connections``,
    ``tunneling``, ``ai_threat_detection``) that are absent from the manifest
    do not cause spurious UPDATE rows.  Every key the manifest *does* declare
    in ``options`` is compared exactly against the live value.

    All other top-level fields (``title``, ``environment``, ``network_id``,
    etc.) are compared with strict equality, identical to :func:`_field_diff`.
    """
    keys: set[str] = set(live) | set(desired)
    changed: list[str] = []
    for key in keys:
        if key in _DIFF_IGNORED_FIELDS:
            continue
        if key not in desired:
            continue
        if key == "options":
            desired_opts = desired.get("options")
            if not isinstance(desired_opts, dict):
                if live.get("options") != desired_opts:
                    changed.append(key)
                continue
            live_opts = live.get("options")
            live_opts = live_opts if isinstance(live_opts, dict) else {}
            if not _dict_overlay_matches(live_opts, desired_opts):
                changed.append(key)
        elif live.get(key) != desired.get(key):
            changed.append(key)
    return sorted(changed)


def _field_diff_pam_remote_browser(
    live: dict[str, Any],
    desired: dict[str, Any],
    *,
    uid_ref_to_keeper_uid: Mapping[str, str] | None = None,
) -> list[str]:
    """Like :func:`_field_diff` but treats ``pam_settings`` as a partial overlay for RBI."""
    keys: set[str] = set(live) | set(desired)
    changed: list[str] = []
    for key in keys:
        if key in _DIFF_IGNORED_FIELDS:
            continue
        if key not in desired:
            continue
        if key == "pam_settings":
            if not _pam_remote_browser_settings_equivalent(
                live.get(key),
                desired.get(key),
                uid_ref_to_keeper_uid=uid_ref_to_keeper_uid,
            ):
                changed.append(key)
        elif key in _PAM_WRITE_ONLY_TOP_LEVEL_FIELDS and live.get(key) is None:
            continue
        elif live.get(key) != desired.get(key):
            changed.append(key)
    return sorted(changed)


def _field_diff_pam_settings_resource(
    live: dict[str, Any],
    desired: dict[str, Any],
    *,
    uid_ref_to_keeper_uid: Mapping[str, str] | None = None,
) -> list[str]:
    """Field diff for PAM resource records whose ``pam_settings`` allows live-side extras."""
    keys: set[str] = set(live) | set(desired)
    changed: list[str] = []
    for key in keys:
        if key in _DIFF_IGNORED_FIELDS:
            continue
        if key not in desired:
            continue
        if key == "pam_settings":
            if not _pam_resource_settings_equivalent(
                live.get(key),
                desired.get(key),
                uid_ref_to_keeper_uid=uid_ref_to_keeper_uid,
            ):
                changed.append(key)
        elif key == "port":
            if not _port_values_equal(live.get(key), desired.get(key)):
                changed.append(key)
        elif key in _PAM_WRITE_ONLY_TOP_LEVEL_FIELDS and live.get(key) is None:
            continue
        elif live.get(key) != desired.get(key):
            changed.append(key)
    return sorted(changed)


_VAULT_FILE_REF_FIELD_TYPES = {"file_ref", "fileref"}


def _vault_normalized_field_type(field_type: Any) -> str:
    return str(field_type or "").replace("_", "").casefold()


def _vault_field_label(entry: Mapping[str, Any]) -> str:
    return extract_field_label(entry) or str(entry.get("type") or "")


def _vault_norm_field_label(entry: Mapping[str, Any]) -> str:
    raw = _vault_field_label(entry)
    key = canonical_collision_key(raw)
    if key:
        return key
    return casefold_17(nfc_17(raw).strip())


# Live values a manifest is not expected to repeat. An update must not drop them
# just because the manifest leaves them out or only says ``generate: true``.
_VAULT_PRESERVED_FIELD_TYPES = frozenset(
    {
        "password",
        "onetimecode",
        "passkey",
        "keypair",
        "keyvaluepairs",
        "pincode",
        "secret",
        "fileref",
    }
)

# Custom field types whose value may appear in a manifest as plain text.
_VAULT_PLAIN_CUSTOM_TYPES = frozenset({"login", "url", "email", "phone", "text", "name", "host"})
# Every field type a manifest can express. Keeper has more, such as one-time codes and dates.
_VAULT_MANIFEST_FIELD_TYPES = (
    _VAULT_PLAIN_CUSTOM_TYPES
    | _VAULT_FILE_REF_FIELD_TYPES
    | {"password", "address", "secretquestion", "securityquestion", "multiline", "secret"}
    | {"pincode", "paymentcard", "bankaccount", "keypair"}
)


def _vault_keep_live_custom_secrets(desired: list[Any], live: list[Any]) -> list[Any]:
    """Fill each secret custom field that the manifest names without a value.

    Such a row means "this secret exists and is not kept in Git", so the live
    value stands. A plain field without a value still means an empty field.
    """
    from keeper_manifest.core.redact import holds_secret  # noqa: PLC0415
    from keeper_manifest.core.sealed import is_secret_label  # noqa: PLC0415

    def key(entry: Mapping[str, Any]) -> tuple[str, str]:
        return _vault_normalized_field_type(entry.get("type")), _vault_norm_field_label(entry)

    def _label_candidates(item: Mapping[str, Any] | None) -> list[str]:
        if item is None:
            return []
        candidates = [
            val
            for attr in ("label", "name", "key")
            if isinstance(val := item.get(attr), str) and val.strip()
        ]
        if not candidates:
            fallback = extract_field_label(item)
            if fallback:
                candidates.append(fallback)
        return candidates

    live_by_key: dict[tuple[str, str], Any] = {}
    live_by_label: dict[str, list[Any]] = {}
    for entry in live:
        if isinstance(entry, Mapping):
            entry_type, entry_label = key(entry)
            live_by_key.setdefault((entry_type, entry_label), entry)
            if entry_label:
                live_by_label.setdefault(entry_label, []).append(entry)
    out: list[Any] = []
    for entry in desired:
        if not isinstance(entry, Mapping):
            out.append(entry)
            continue
        entry_key = key(entry)
        live_entry = live_by_key.get(entry_key)
        used_label_fallback = False
        if live_entry is None and entry_key[1]:
            label_matches = live_by_label.get(entry_key[1], [])
            if len(label_matches) == 1:
                live_entry = label_matches[0]
                used_label_fallback = True
        is_typed = "type" in entry
        field_type = _vault_normalized_field_type(entry.get("type")) if is_typed else ""
        live_is_typed = live_entry is not None and "type" in live_entry
        live_field_type = (
            _vault_normalized_field_type(live_entry.get("type"))
            if live_entry is not None and live_is_typed
            else ""
        )
        is_secret_entry = (
            (is_typed and field_type not in _VAULT_PLAIN_CUSTOM_TYPES)
            or (live_is_typed and live_field_type not in _VAULT_PLAIN_CUSTOM_TYPES)
            or any(
                is_secret_label(c) for c in _label_candidates(entry) + _label_candidates(live_entry)
            )
            or (live_entry is not None and holds_secret(live_entry.get("value")))
        )
        if (
            live_entry is not None
            and not _vault_field_has_value(entry)
            and not entry.get("value_ksm_ref")
            and not entry.get("value_env_ref")
            and is_secret_entry
        ):
            if used_label_fallback:
                if not _vault_field_has_value(live_entry):
                    out.append(entry)
                    continue
                if live_is_typed and str(live_entry.get("type") or "").strip() and not is_typed:
                    out.append(copy.deepcopy(live_entry))
                    continue
                preserved = copy.deepcopy(dict(entry))
                live_val = live_entry.get("value")
                if isinstance(entry.get("value"), list):
                    preserved["value"] = (
                        copy.deepcopy(live_val)
                        if isinstance(live_val, list)
                        else [copy.deepcopy(live_val)]
                    )
                elif isinstance(live_val, list) and len(live_val) == 1:
                    preserved["value"] = copy.deepcopy(live_val[0])
                else:
                    preserved["value"] = copy.deepcopy(live_val)
                out.append(preserved)
            else:
                out.append(copy.deepcopy(live_entry))
        else:
            out.append(entry)
    return out


def _vault_is_preserved_field(entry: Any) -> bool:
    return (
        isinstance(entry, Mapping)
        and _vault_normalized_field_type(entry.get("type")) in _VAULT_PRESERVED_FIELD_TYPES
    )


def _vault_field_has_value(entry: Mapping[str, Any]) -> bool:
    values = entry.get("value")
    if not isinstance(values, list):
        return bool(values)
    return any(v and not (isinstance(v, Mapping) and v.get("generate")) for v in values)


def _vault_preserved_live_index_for_entry(
    live: list[Any],
    entry: Mapping[str, Any],
    matched_indices: set[int],
    *,
    allow_single_type_fallback: bool,
) -> int | None:
    field_type = _vault_normalized_field_type(entry.get("type"))
    same_type = [
        (idx, candidate)
        for idx, candidate in enumerate(live)
        if idx not in matched_indices
        and _vault_is_preserved_field(candidate)
        and _vault_normalized_field_type(candidate.get("type")) == field_type
    ]
    label = _vault_norm_field_label(entry)
    exact = next((idx for idx, cand in same_type if _vault_norm_field_label(cand) == label), None)
    if exact is not None:
        return exact
    if allow_single_type_fallback and len(same_type) == 1:
        return same_type[0][0]
    return None


def _vault_declared_preserved_live_indices(
    live: list[Any],
    desired: list[Any],
) -> set[int]:
    matched: set[int] = set()
    for entry in desired:
        if not isinstance(entry, Mapping) or not _vault_is_preserved_field(entry):
            continue
        idx = _vault_preserved_live_index_for_entry(
            live,
            entry,
            matched,
            allow_single_type_fallback=False,
        )
        if idx is not None:
            matched.add(idx)
    return matched


def _vault_merge_fields_for_update(
    existing: list[Any],
    patch: list[Any],
    *,
    new_password: Callable[[], str] | None = None,
) -> list[Any]:
    """Replace ``fields[]`` with *patch* but keep live credentials it does not set.

    Matches preserved live credentials individually by type+label (with
    single-same-type fallback only for empty/placeholder patch entries) so
    declaring one entry of a type can never wipe unmatched sibling credentials
    of the same type.

    ``new_password`` fills a ``generate: true`` password only when the live record
    has none to keep.
    """
    live = [e for e in existing if _vault_is_preserved_field(e) and _vault_field_has_value(e)]
    matched_live_indices: set[int] = set()
    out: list[Any] = []
    for entry in patch:
        if not isinstance(entry, Mapping):
            out.append(copy.deepcopy(entry))
            continue
        merged = {k: copy.deepcopy(v) for k, v in entry.items() if k != "generate"}
        if _vault_is_preserved_field(entry):
            field_type = _vault_normalized_field_type(entry.get("type"))
            has_value = _vault_field_has_value(entry)
            match_idx = _vault_preserved_live_index_for_entry(
                live,
                entry,
                matched_live_indices,
                allow_single_type_fallback=not has_value,
            )
            if not has_value:
                if match_idx is not None:
                    matched_live_indices.add(match_idx)
                    merged["value"] = copy.deepcopy(live[match_idx]["value"])
                elif entry.get("generate") and field_type == "password" and new_password:
                    merged["value"] = [new_password()]
                else:
                    merged["value"] = []
            elif match_idx is not None:
                matched_live_indices.add(match_idx)
        out.append(merged)
    out.extend(copy.deepcopy(e) for idx, e in enumerate(live) if idx not in matched_live_indices)
    return out


def _vault_canonical_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return tuple(sorted((str(k), _vault_canonical_value(v)) for k, v in value.items()))
    if isinstance(value, list):
        return tuple(_vault_canonical_value(item) for item in value)
    return value


def _vault_canonical_field_entries(entries: Any) -> list[tuple[str, str, Any]]:
    out: list[tuple[str, str, Any]] = []
    if not isinstance(entries, list):
        return out
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        out.append(
            (
                _vault_norm_field_label(entry),
                _vault_normalized_field_type(entry.get("type")),
                _vault_canonical_value(entry.get("value")),
            )
        )
    return sorted(out, key=lambda item: json.dumps(item, sort_keys=True, default=str))


def _vault_field_entries_are_flattenable(entries: Any) -> bool:
    if not isinstance(entries, list):
        return True
    for entry in entries:
        if not isinstance(entry, Mapping):
            return False
        if _vault_normalized_field_type(entry.get("type")) in _VAULT_FILE_REF_FIELD_TYPES:
            return False
        values = entry.get("value")
        if not isinstance(values, list) or len(values) != 1:
            return False
        value = values[0]
        if not isinstance(value, (str, int, float, bool)) and value is not None:
            return False
    return True


def _vault_flatten_login_field_entries(entries: Any) -> dict[str, Any]:
    """Map typed ``fields[]`` entries to a flat ``label -> scalar`` dict (L1 login)."""
    out: dict[str, Any] = {}
    if not isinstance(entries, list):
        return out
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        field_type = entry.get("type")
        values = entry.get("value")
        label = str(entry.get("label") or "")
        if not field_type or not isinstance(values, list) or not values:
            continue
        value = values[0] if len(values) == 1 else values
        if isinstance(value, dict):
            continue
        if isinstance(value, (str, int, float, bool)):
            key = label or str(field_type)
            out[key] = value
    return out


def _vault_norm_login_field_key(key: str) -> str:
    ckey = canonical_collision_key(key)
    if ckey:
        return ckey
    return casefold_17(nfc_17(key).strip())


def _vault_norm_login_field_map(m: dict[str, Any]) -> list[tuple[str, Any]]:
    """Collision-preserving Unicode-safe representation of flattened login fields."""
    items = [(_vault_norm_login_field_key(str(k)), _vault_canonical_value(v)) for k, v in m.items()]
    return sorted(items, key=lambda item: json.dumps(item, sort_keys=True, default=str))


def _vault_flatten_live_login_scalar_map(
    live: dict[str, Any],
    flat_desired: dict[str, Any],
) -> dict[str, Any]:
    """When live has no ``fields[]`` (Commander ``get`` flattening), read scalars by label."""
    out: dict[str, Any] = {}
    for label in flat_desired:
        got = live.get(label)
        if got is None:
            label_ckey = canonical_collision_key(label)
            exact_hits: list[Any] = []
            if label_ckey:
                for lk, lv in live.items():
                    if lk in _DIFF_IGNORED_FIELDS:
                        continue
                    if canonical_collision_key(lk) == label_ckey:
                        exact_hits.append(lv)
            if len(exact_hits) == 1:
                got = exact_hits[0]
            elif len(exact_hits) == 0:
                fuzzy_hits: list[Any] = []
                for lk, lv in live.items():
                    if lk in _DIFF_IGNORED_FIELDS:
                        continue
                    if field_name_matches(lk, label):
                        fuzzy_hits.append(lv)
                if len(fuzzy_hits) == 1:
                    got = fuzzy_hits[0]
        out[label] = got
    return out


def _vault_normalize_custom_identity_token(value: str) -> str:
    normalized = nfc_17(value).strip()
    if not normalized:
        return ""
    ckey = canonical_collision_key(normalized)
    return ckey if ckey else casefold_17(normalized)


def _vault_normalize_custom_entry(entry: dict[str, Any]) -> dict[str, Any]:
    normalised = dict(entry)
    for key in ("key", "label", "name", "type"):
        if isinstance(normalised.get(key), str):
            normalised[key] = _vault_normalize_custom_identity_token(normalised[key])
    return normalised


def _vault_sorted_custom_json(entries: list[dict[str, Any]]) -> str:
    norm = sorted(
        (_vault_normalize_custom_entry(e) for e in entries),
        key=lambda e: json.dumps(
            (
                str(e.get("key") or e.get("label") or e.get("name") or e.get("type") or ""),
                str(e.get("type") or ""),
                _vault_canonical_value(e.get("value")),
            ),
            sort_keys=True,
            default=str,
        ),
    )
    return json.dumps(norm, sort_keys=True)


def _vault_desired_fields_for_login_diff(fields: Any) -> list[Any]:
    """Normalise manifest ``fields[]`` for login diff (``generate: true`` is create-only)."""
    if not isinstance(fields, list):
        return []
    out: list[Any] = []
    for entry in fields:
        if not isinstance(entry, dict):
            out.append(entry)
            continue
        if entry.get("generate"):
            trimmed = {k: v for k, v in entry.items() if k != "generate"}
            trimmed.setdefault("value", [])
            out.append(trimmed)
        else:
            out.append(entry)
    return out


def _field_diff_vault_login(live: dict[str, Any], desired: dict[str, Any]) -> list[str]:
    """Diff ``login`` rows for ``keeper-vault.v1`` vs Commander-shaped live payloads.

    Commander ``get`` merges typed ``fields`` into top-level scalar keys; manifests
    keep ``fields[]``. Compare semantically so matching logins do not churn UPDATE.
    """
    changed: list[str] = []
    for k in ("title", "notes"):
        if k not in desired:
            continue
        if live.get(k) != desired.get(k):
            changed.append(k)

    desired_fields = _vault_desired_fields_for_login_diff(desired.get("fields"))
    if desired_fields:
        live_fields = live.get("fields")
        if isinstance(live_fields, list) and live_fields:
            # Commander in-process RecordGetUidCommand returns write-only fields
            # (type "password", "secret", "pincode") as value:[""] - the vault
            # value is encrypted at rest and is not decrypted for JSON output.
            # Normalise: when a live write-only field has a blank value but the
            # matching desired field has a non-blank value, promote the live field
            # to match desired so the comparison does not flag a spurious UPDATE.
            # Genuine drift (old-secret → new-secret) is still detected because
            # both values are non-blank and differ; field-added / field-removed
            # cases remain detectable because the entry count differs.
            _WRITE_ONLY_FIELD_TYPES = {"password", "secret", "pincode"}

            def _maybe_promote_blank(
                live_entry: dict[str, Any],
                desired_fields: list[Any],
            ) -> dict[str, Any]:
                if not isinstance(live_entry, dict):
                    return live_entry
                ftype = _vault_normalized_field_type(live_entry.get("type"))
                if ftype not in _WRITE_ONLY_FIELD_TYPES:
                    return live_entry
                live_val = live_entry.get("value")
                live_label = _vault_norm_field_label(live_entry)
                for d_entry in desired_fields:
                    if not isinstance(d_entry, dict):
                        continue
                    if (
                        _vault_normalized_field_type(d_entry.get("type")) == ftype
                        and _vault_norm_field_label(d_entry) == live_label
                    ):
                        desired_val = d_entry.get("value")
                        if ftype in _WRITE_ONLY_FIELD_TYPES and desired_val in (
                            [],
                            [""],
                            None,
                        ):
                            # create-time generate intent; live secret is not round-tripped
                            return {**live_entry, "value": []}
                        if not isinstance(live_val, list) or not any(v for v in live_val if v):
                            return {**live_entry, "value": d_entry.get("value", live_val)}
                        return live_entry
                if not isinstance(live_val, list) or any(v for v in live_val if v):
                    return live_entry
                return live_entry

            live_normalised = [
                _maybe_promote_blank(e, desired_fields) if isinstance(e, dict) else e
                for e in live_fields
            ]
            # Filter out live-side extra fields that Commander injects automatically
            # (e.g. fileRef with empty value=[]) when they are not declared in the manifest.
            # A live field that IS declared in the manifest but with a non-empty value is
            # NOT filtered - its absence from desired is meaningful removal drift.
            _desired_keys: set[tuple[str, str]] = {
                (
                    _vault_norm_field_label(e),
                    _vault_normalized_field_type(e.get("type")),
                )
                for e in desired_fields
                if isinstance(e, dict)
            }

            def _is_injected_empty(entry: Any) -> bool:
                if not isinstance(entry, dict):
                    return False
                key = (
                    _vault_norm_field_label(entry),
                    _vault_normalized_field_type(entry.get("type")),
                )
                if key in _desired_keys:
                    return False  # declared in desired - keep for comparison
                vals = entry.get("value")
                return isinstance(vals, list) and not any(vals)

            declared_preserved = _vault_declared_preserved_live_indices(
                live_normalised,
                desired_fields,
            )
            live_filtered = [
                e
                for idx, e in enumerate(live_normalised)
                if not _is_injected_empty(e)
                and not (_vault_is_preserved_field(e) and idx not in declared_preserved)
            ]
            if _vault_canonical_field_entries(live_filtered) != _vault_canonical_field_entries(
                desired_fields
            ):
                changed.append("fields")
        else:
            if not _vault_field_entries_are_flattenable(desired_fields):
                changed.append("fields")
                return sorted(changed)
            flat_d = _vault_flatten_login_field_entries(desired_fields)
            flat_l = _vault_flatten_live_login_scalar_map(live, flat_d)
            if _vault_norm_login_field_map(flat_l) != _vault_norm_login_field_map(flat_d):
                changed.append("fields")

    # Treat missing ``custom`` as [] so live-only custom rows (removals) still
    # surface as UPDATE when manifests omit the key after L2 normalization.
    d_raw = desired.get("custom")
    d_list = [
        e
        for e in (d_raw if isinstance(d_raw, list) else [])
        if isinstance(e, dict) and not is_reserved_system_label(extract_field_label(e))
    ]
    live_custom = live.get("custom")
    l_raw = live_custom if isinstance(live_custom, list) else []
    l_list = [
        e
        for e in l_raw
        if isinstance(e, dict) and not is_reserved_system_label(extract_field_label(e))
    ]
    # A type that no manifest can express is kept by updates, so it is not drift.
    l_list = [
        e
        for e in l_list
        if "type" not in e or _vault_normalized_field_type(e["type"]) in _VAULT_MANIFEST_FIELD_TYPES
    ]
    d_list = _vault_keep_live_custom_secrets(d_list, l_list)
    if _vault_sorted_custom_json(l_list) != _vault_sorted_custom_json(d_list):
        changed.append("custom")

    return sorted(changed)


def _normalize_vault_login_custom_before_after(
    before: dict[str, Any], after: dict[str, Any]
) -> None:
    if "custom" in before and before["custom"] is None:
        before["custom"] = []
    if "custom" in after and after["custom"] is None:
        after["custom"] = []


def _field_diff(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    """Return keys whose value differs. Only compare overlapping canonical keys."""
    keys: set[str] = set(before) | set(after)
    changed: list[str] = []
    for key in keys:
        if key in _DIFF_IGNORED_FIELDS:
            continue
        # only treat a key as changed if the desired side actually set it; this
        # avoids churn on fields the caller doesn't manage.
        if key not in after:
            continue
        if key == "port":
            if not _port_values_equal(before.get(key), after.get(key)):
                changed.append(key)
        elif before.get(key) != after.get(key):
            changed.append(key)
    return sorted(changed)
