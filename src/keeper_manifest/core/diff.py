"""Change classification between desired (manifest) and observed (provider)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol

from keeper_manifest.core.errors import CollisionError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import MANAGER_NAME as _DEFAULT_MANAGER_NAME
from keeper_manifest.core.models import Manifest

ConflictError = CollisionError
MANAGER_NAME = _DEFAULT_MANAGER_NAME


class DiffStrategy(Protocol):
    """Protocol for resource-specific field diffing strategies."""

    def compute_fields(
        self, live: dict[str, Any], desired: dict[str, Any], **kwargs: Any
    ) -> list[str]: ...


class ChangeKind(StrEnum):
    """Classification of a single planned change.

    * ``CREATE`` / ``ADD`` - manifest describes a resource that does not exist in
      the vault yet.
    * ``ADD`` - backwards-compatible alias for ``CREATE`` used by newer
      sibling-block diff helpers.
    * ``UPDATE`` - manifest and vault both carry the resource but their
      fields drift. Only raised when drift is detected on declarative
      (manifest-owned) fields - SDK-internal placement metadata is
      ignored via :data:`_DIFF_IGNORED_FIELDS`.
    * ``DELETE`` - vault carries a record with an ownership marker whose
      ``uid_ref`` is absent from the manifest. Requires
      ``allow_delete=True`` on ``compute_diff``.
    * ``NOOP`` - manifest and vault agree; no action required.
    * ``SKIP`` - a non-actionable observed object is intentionally left
      untouched, usually because it is unmanaged by this SDK or because
      a managed live object is missing from the manifest without
      ``allow_delete``.
    * ``CONFLICT`` - a situation the planner cannot resolve automatically
      (name collision, ambiguous marker, incompatible type). Operator
      must resolve before re-running.
    """

    CREATE = "create"
    ADD = "create"
    UPDATE = "update"
    DELETE = "delete"
    NOOP = "noop"
    SKIP = "skip"
    CONFLICT = "conflict"


@dataclass
class Change:
    """One row of a :class:`Plan`.

    Attributes:
        kind: Classification - see :class:`ChangeKind`.
        uid_ref: Manifest handle. ``None`` only for deletes on records
            that never had a declarative owner (should be rare).
        resource_type: Declarative type (``pamMachine``, ``gateway``, …).
        title: Human-facing identifier used by renderers and by
            Commander ``pam project import`` to match records.
        keeper_uid: Vault UID of the matched live record; ``None`` on
            pure creates.
        before / after: Normalised field dicts for diff rendering.
        reason: Optional human-readable explanation (used for NOOP /
            CONFLICT rows).
        manifest_name: Optional manifest identifier for synthetic rows that
            do not map to a live record marker.
        revision: Optional provider-observed record revision captured at plan time.
    """

    kind: ChangeKind
    uid_ref: str | None
    resource_type: str
    title: str
    keeper_uid: str | None = None
    before: dict[str, Any] = field(default_factory=dict)
    after: dict[str, Any] = field(default_factory=dict)
    reason: str | None = None
    manifest_name: str | None = None
    revision: int | None = None


_MANAGED_TYPES = (
    "gateway",
    "pam_configuration",
    "pamDatabase",
    "pamDirectory",
    "pamRemoteBrowser",
    "pamUser",
    "login",
)


def _desired_objects(
    manifest_or_data: Manifest | dict[str, Any],
) -> list[tuple[str, str, str, dict[str, Any]]]:
    """Yield (uid_ref, resource_type, title, payload) for every managed object."""
    out: list[tuple[str, str, str, dict[str, Any]]] = []
    if isinstance(manifest_or_data, dict):
        data = manifest_or_data
    else:
        data = manifest_or_data.model_dump(mode="python", exclude_none=True)

    for gateway in data.get("gateways") or []:
        if gateway.get("mode") == "create":
            out.append((gateway["uid_ref"], "gateway", gateway.get("name", ""), gateway))
    for cfg in data.get("pam_configurations") or []:
        if cfg.get("mode") == "reference_existing":
            continue  # uid_ref anchor only - not a managed desired object
        title = cfg.get("title") or cfg.get("uid_ref")
        out.append((cfg["uid_ref"], "pam_configuration", title, cfg))
    for res in data.get("resources") or []:
        out.append((res["uid_ref"], res["type"], res.get("title", ""), res))
        for user in res.get("users") or []:
            out.append((user.get("uid_ref") or "", user["type"], user.get("title", ""), user))
    for user in data.get("users") or []:
        out.append((user.get("uid_ref") or "", user["type"], user.get("title", ""), user))
    return out


def compute_diff(
    manifest: Manifest,
    live_records: list[LiveRecord],
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,
    adopt: bool = False,
    pre_marker_uid_refs: frozenset[str] | set[str] | None = None,
) -> list[Change]:
    """Classify desired (manifest) vs observed (live) state.

    Matching rules:
      1. Prefer ``LiveRecord.marker.uid_ref == desired.uid_ref`` when present.
      2. Otherwise match by ``(resource_type, title)``.
      3. Records marked by a *different* manager are flagged as CONFLICT
         and never touched - the SDK owns only what it wrote.

    The function is deliberately a thin orchestrator: the three hard
    sub-problems (duplicate detection, desired-vs-live matching, orphan
    classification) live in private helpers so each can be read + tested
    in isolation.
    """
    manifest_name = manifest_name or manifest.name
    manifest_data = manifest.model_dump(mode="python", exclude_none=True)
    _raise_live_record_collisions(live_records)

    changes, matched = _classify_desired_records(
        _desired_objects(manifest_data),
        live_records,
        manifest_name=manifest_name,
        adopt=adopt,
        pre_marker_uid_refs=pre_marker_uid_refs,
    )

    # Emit a NOOP warning row for every desired pamUser that carries rotation_scripts
    # so the plan surface notes that script attachment cannot be verified (no readback).
    data_for_warn = manifest_data
    for resource in data_for_warn.get("resources") or []:
        if not isinstance(resource, dict):
            continue
        for user in resource.get("users") or []:
            if not isinstance(user, dict):
                continue
            if user.get("type") != "pamUser":
                continue
            scripts = user.get("rotation_scripts") or []
            if not scripts:
                continue
            if _rotation_scripts_readback_available():
                continue
            changes.append(
                Change(
                    kind=ChangeKind.NOOP,
                    uid_ref=user.get("uid_ref") or None,
                    resource_type="pamUser",
                    title=str(user.get("title") or ""),
                    reason=(
                        "rotation_scripts readback warning: attachment will run on apply but "
                        "cannot be verified (no pam rotation info --format=json in "
                        "Commander 17.x)"
                    ),
                    manifest_name=manifest_name,
                )
            )

    reference_only_uid_refs: set[str] = set()
    for cfg in manifest_data.get("pam_configurations") or []:
        if cfg.get("mode") == "reference_existing":
            reference_only_uid_refs.add(cfg["uid_ref"])

    changes.extend(
        _classify_orphans(
            live_records,
            matched=matched,
            manifest_name=manifest_name,
            allow_delete=allow_delete,
            reference_only_uid_refs=reference_only_uid_refs,
        )
    )

    return changes


from ._diff_classify import (  # noqa: E402
    _RESOURCE_DIFF_STRATEGIES,
    DefaultDiffStrategy,
    LoginDiffStrategy,
    PamConfigurationDiffStrategy,
    PamRemoteBrowserDiffStrategy,
    PamSettingsResourceDiffStrategy,
    PamUserDiffStrategy,
    _classify_adoption_or_title_conflict,
    _classify_create_change,
    _classify_desired,
    _classify_desired_records,
    _classify_foreign_marker_conflict,
    _classify_orphans,
    _compute_diff_fields_for_resource,
    _index_live,
    _raise_live_record_collisions,
    _raise_unsupported_marker_version,
    classify_live_item_change,
    extract_live_collection,
    owned_artifact_orphan_changes,
)
from ._diff_fields import (  # noqa: E402
    _DIFF_IGNORED_FIELDS,
    _PAM_WRITE_ONLY_CONNECTION_KEYS,
    _PAM_WRITE_ONLY_TOP_LEVEL_FIELDS,
    _RBI_CLIPBOARD_BYTES_MAP,
    _RBI_REPEATABLE_CONNECTION_KEYS,
    _RBI_WRITE_ONLY_CONNECTION_KEYS,
    _RRS_DISABLED_DIFF,
    _RRS_ENABLED_DIFF,
    _VAULT_FILE_REF_FIELD_TYPES,
    _dict_overlay_matches,
    _field_diff,
    _field_diff_pam_configuration,
    _field_diff_pam_remote_browser,
    _field_diff_pam_settings_resource,
    _field_diff_pam_user,
    _field_diff_vault_login,
    _normalize_cron,
    _normalize_rbi_clipboard_buffer_size,
    _normalize_rotation_enabled,
    _normalize_rotation_schedule_tuple,
    _normalize_vault_login_custom_before_after,
    _pam_ai_connection_settings_equivalent,
    _pam_connection_section_equivalent,
    _pam_remote_browser_settings_equivalent,
    _pam_resource_scalar_keys_equivalent,
    _pam_resource_section_equivalent,
    _pam_resource_settings_equivalent,
    _pam_rotation_enabled_or_plain_equivalent,
    _pam_user_managed_flag_equivalent,
    _pam_write_only_connection_key_equivalent,
    _port_values_equal,
    _rotation_scripts_readback_available,
    _rotation_settings_equivalent,
    _strip_unowned_pam_settings_options,
    _trust_missing_rotation_settings_readback,
    _uid_ref_value_matches,
    _vault_canonical_field_entries,
    _vault_canonical_value,
    _vault_desired_fields_for_login_diff,
    _vault_field_entries_are_flattenable,
    _vault_field_label,
    _vault_flatten_live_login_scalar_map,
    _vault_flatten_login_field_entries,
    _vault_norm_field_label,
    _vault_norm_login_field_map,
    _vault_normalize_custom_entry,
    _vault_normalized_field_type,
    _vault_sorted_custom_json,
    compute_overlay_diff,
)

__all__ = [
    "Change",
    "ChangeKind",
    "CollisionError",
    "ConflictError",
    "DefaultDiffStrategy",
    "DiffStrategy",
    "LoginDiffStrategy",
    "MANAGER_NAME",
    "PamConfigurationDiffStrategy",
    "PamRemoteBrowserDiffStrategy",
    "PamSettingsResourceDiffStrategy",
    "PamUserDiffStrategy",
    "_DIFF_IGNORED_FIELDS",
    "_PAM_WRITE_ONLY_CONNECTION_KEYS",
    "_PAM_WRITE_ONLY_TOP_LEVEL_FIELDS",
    "_RBI_CLIPBOARD_BYTES_MAP",
    "_RBI_REPEATABLE_CONNECTION_KEYS",
    "_RBI_WRITE_ONLY_CONNECTION_KEYS",
    "_RESOURCE_DIFF_STRATEGIES",
    "_RRS_DISABLED_DIFF",
    "_RRS_ENABLED_DIFF",
    "_VAULT_FILE_REF_FIELD_TYPES",
    "_classify_adoption_or_title_conflict",
    "_classify_create_change",
    "_classify_desired",
    "_classify_desired_records",
    "_classify_foreign_marker_conflict",
    "_classify_orphans",
    "_compute_diff_fields_for_resource",
    "_desired_objects",
    "_dict_overlay_matches",
    "_field_diff",
    "_field_diff_pam_configuration",
    "_field_diff_pam_remote_browser",
    "_field_diff_pam_settings_resource",
    "_field_diff_pam_user",
    "_field_diff_vault_login",
    "_index_live",
    "_normalize_cron",
    "_normalize_rbi_clipboard_buffer_size",
    "_normalize_rotation_enabled",
    "_normalize_rotation_schedule_tuple",
    "_normalize_vault_login_custom_before_after",
    "_pam_ai_connection_settings_equivalent",
    "_pam_connection_section_equivalent",
    "_pam_remote_browser_settings_equivalent",
    "_pam_resource_scalar_keys_equivalent",
    "_pam_resource_section_equivalent",
    "_pam_resource_settings_equivalent",
    "_pam_rotation_enabled_or_plain_equivalent",
    "_pam_user_managed_flag_equivalent",
    "_pam_write_only_connection_key_equivalent",
    "_port_values_equal",
    "_raise_live_record_collisions",
    "_raise_unsupported_marker_version",
    "_rotation_scripts_readback_available",
    "_rotation_settings_equivalent",
    "_strip_unowned_pam_settings_options",
    "_trust_missing_rotation_settings_readback",
    "_uid_ref_value_matches",
    "_vault_canonical_field_entries",
    "_vault_canonical_value",
    "_vault_desired_fields_for_login_diff",
    "_vault_field_entries_are_flattenable",
    "_vault_field_label",
    "_vault_flatten_live_login_scalar_map",
    "_vault_flatten_login_field_entries",
    "_vault_norm_field_label",
    "_vault_norm_login_field_map",
    "_vault_normalize_custom_entry",
    "_vault_normalized_field_type",
    "_vault_sorted_custom_json",
    "classify_live_item_change",
    "compute_diff",
    "compute_overlay_diff",
    "extract_live_collection",
    "owned_artifact_orphan_changes",
]
