"""Pure argv/tuning/rotation builders for Commander CLI provider."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any

import keeper_manifest.providers.commander_cli as _cli_mod
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.provider_helpers import (
    _append_option,
    _append_ref,
    _append_repeated,
    _as_mapping,
    _desired_identity,
    _index_live_records_for_title_matching,
    _inverse_on_off,
    _live_keeper_uid_for_manifest_uid_ref,
    _live_matches_by_identity,
    _manifest_dict,
    _manifest_parent_resource_for_nested_user,
    _manifest_resources_by_ref,
    _manifest_source_dict,
    _model_dump_dict,
    _non_empty_str,
    _on_off,
    _reject_top_level_user_rotation,
    _resolve_nested_pam_user_live,
)
from keeper_manifest.providers._commander.rotation import (
    _rotation_admin_uid,
    _rotation_config_ref,
    _rotation_schedule_args,
)
from keeper_manifest.providers._commander.saas import (
    _plugins_removed,
    _saas_plugin_entry_as_dict,
)
from keeper_manifest.providers._gateway.vault_argv_schema import (
    VAULT_VERB_SPECS,
)
from keeper_manifest.providers.pam_workflow_argv import build_pam_workflow_apply_argvs


def _ensure_pam_connection_ai_available() -> None:
    _cli_mod._ensure_pam_connection_ai_available()


def build_pam_user_saas_plugin_set_entries(
    manifest: Mapping[str, Any],
    live_records: list[LiveRecord],
    plan: Plan | None = None,
) -> list[tuple[str, str, list[str]]]:
    """Build pamUser SaaS plugin argv rows as ``(uid_ref, user_keeper_uid, argv)`` tuples.

    When *plan* is provided, only emit entries for ``pamUser`` rows covered by an
    actionable ``CREATE`` or ``UPDATE`` change (matching
    :func:`build_pam_user_saas_plugin_remove_argvs`).
    """

    actionable_uid_refs: set[str] | None = None
    actionable_keeper_uids: set[str] | None = None
    if plan is not None:
        actionable_uid_refs = set()
        actionable_keeper_uids = set()
        for change in plan.ordered():
            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE):
                continue
            if change.resource_type == "pamUser":
                if change.uid_ref:
                    actionable_uid_refs.add(str(change.uid_ref))
                if change.keeper_uid:
                    actionable_keeper_uids.add(str(change.keeper_uid))

    entries: list[tuple[str, str, list[str]]] = []
    for resource in manifest.get("resources") or []:
        if not isinstance(resource, dict):
            continue
        for user in resource.get("users") or []:
            if not isinstance(user, dict) or user.get("type") != "pamUser":
                continue
            plugins = user.get("saas_plugins") or []
            if not plugins:
                continue
            live_user = _resolve_nested_pam_user_live(user, live_records)
            if live_user is None or not live_user.keeper_uid:
                continue
            user_uid = live_user.keeper_uid
            uid_ref_val = str((live_user.marker or {}).get("uid_ref") or user.get("uid_ref") or "")
            if actionable_uid_refs is not None and actionable_keeper_uids is not None:
                if (
                    uid_ref_val not in actionable_uid_refs
                    and user_uid not in actionable_keeper_uids
                ):
                    continue
            for entry in plugins:
                pdata = _saas_plugin_entry_as_dict(entry)
                plugin_name = str(pdata.get("plugin_name") or "").strip()
                if not plugin_name:
                    continue
                cfg_uid = pdata.get("config_record_uid")
                if cfg_uid not in (None, ""):
                    argv = [
                        "pam",
                        "action",
                        "saas",
                        "set",
                        "--user-uid",
                        user_uid,
                        "--config-record-uid",
                        str(cfg_uid),
                    ]
                else:
                    argv = [
                        "pam",
                        "saas",
                        "set",
                        "--user",
                        user_uid,
                        "--plugin",
                        plugin_name,
                        "--json",
                        json.dumps(pdata.get("config") or {}, sort_keys=True, default=str),
                    ]
                entries.append((uid_ref_val, user_uid, argv))
    return entries


def build_pam_user_saas_plugin_remove_argvs(
    plan: Plan,
    manifest: Mapping[str, Any],
    live_records: list[LiveRecord],
) -> list[tuple[str, list[str]]]:
    """When an UPDATE shrinks ``saas_plugins``, yield ``(uid_ref, argv)`` remove rows."""

    rows: list[tuple[str, list[str]]] = []
    for change in plan.updates:
        if change.resource_type != "pamUser":
            continue
        before = change.before or {}
        after = change.after or {}
        if "saas_plugins" not in before and "saas_plugins" not in after:
            continue
        b_plugins = before.get("saas_plugins") or []
        a_plugins = after.get("saas_plugins") or []
        if not _plugins_removed(b_plugins, a_plugins):
            continue
        user_dict = {
            "type": "pamUser",
            "title": change.title,
            "uid_ref": change.uid_ref or "",
        }
        live_user = _resolve_nested_pam_user_live(user_dict, live_records)
        if live_user is None or not live_user.keeper_uid:
            continue
        uid_ref_val = str(change.uid_ref or (live_user.marker or {}).get("uid_ref") or "")
        parent = _manifest_parent_resource_for_nested_user(
            manifest,
            user_uid_ref=str(change.uid_ref or ""),
            user_title=str(change.title or ""),
        )
        if parent is None:
            continue
        parent_kuid = _live_keeper_uid_for_manifest_uid_ref(
            live_records,
            str(parent.get("uid_ref") or ""),
        )
        if not parent_kuid:
            continue
        argv = [
            "pam",
            "action",
            "saas",
            "remove",
            "--user-uid",
            live_user.keeper_uid,
            "--resource-uid",
            parent_kuid,
        ]
        rows.append((uid_ref_val, argv))
    return rows


def build_post_import_tuning_argvs(
    record: str,
    resource: Mapping[str, Any],
    *,
    resolved_refs: Mapping[str, str] | None = None,
    change_kind: ChangeKind | None = None,
    manifest: Mapping[str, Any] | None = None,
) -> list[list[str]]:
    """Build Commander argv for safe post-import tuning fields.

    Pure helper only: it does not resolve refs, inspect live records, or execute
    Commander. ``resolved_refs`` must map manifest ``*_uid_ref`` values to the
    UID/path strings accepted by the target Commander edit command.
    """
    if not record:
        raise ValueError("record is required to build post-import tuning argv")

    refs = resolved_refs or {}
    resource_type = resource.get("type")
    if resource_type == "pamRemoteBrowser":
        argv = _build_pam_rbi_edit_argv(record, resource, refs)
        ai_argv = None
    else:
        argv = _build_pam_connection_edit_argv(record, resource, refs)
        ai_argv = _build_pam_connection_ai_argv(record, resource, refs)
        if (
            ai_argv is not None
            and argv is not None
            and len(argv) == 6
            and argv[:4]
            == [
                "pam",
                "connection",
                "edit",
                "--configuration",
            ]
        ):
            argv = None
    out: list[list[str]] = [] if argv is None else [argv]
    if ai_argv is not None:
        out.append(ai_argv)
    if change_kind is not None:
        out.extend(
            build_pam_workflow_apply_argvs(
                record, resource, change_kind=change_kind, manifest=manifest
            )
        )
    return out


def _resolve_post_import_tuning_argvs(
    manifest: Any,
    *,
    plan: Plan,
    live_records: list[LiveRecord],
    changes: list[Change],
    manifest_name: str | None = None,
    pre_existing_uids: frozenset[str] = frozenset(),
    created_uids_by_ref: Mapping[str, str] | None = None,
) -> dict[str, list[list[str]]]:
    """Resolve and build post-import tuning argv for changed resources.

    Pure resolver: no Commander calls. It requires live rediscovery because
    create rows do not carry Keeper UIDs until after import / extend runs.
    """
    source = _manifest_source_dict(manifest)
    if not source:
        return {}
    resources = _manifest_resources_by_ref(source)
    refs = _RotationRefResolver(
        plan=plan,
        live_records=live_records,
        manifest_name=manifest_name or plan.manifest_name or None,
        pre_existing_uids=pre_existing_uids,
        created_uids_by_ref=created_uids_by_ref,
    )
    argvs_by_ref: dict[str, list[list[str]]] = {}

    for change in changes:
        if not change.uid_ref:
            continue
        resource = resources.get(change.uid_ref)
        if resource is None or not _has_post_import_tuning_fields(resource):
            continue
        try:
            record_uid = refs.resolve(
                uid_ref=change.uid_ref,
                title=change.title,
                resource_type=change.resource_type,
                role="post-import tuning record",
                is_create=(change.kind is ChangeKind.CREATE),
            )
            resolved_refs = _resolve_post_import_tuning_refs(source, resource, refs)
            if change.kind is ChangeKind.CREATE:
                from keeper_manifest.core.boundaries.identity import (
                    select_unique_by_key,  # noqa: PLC0415
                )

                live_match = select_unique_by_key(
                    live_records,
                    key=lambda rec: str((rec.marker or {}).get("uid_ref") or ""),
                    target=str(change.uid_ref or ""),
                    entity_label="post-import tuning record uid_ref",
                    hint="deduplicate live ownership markers before apply",
                )
                if live_match is None:
                    live_match = select_unique_by_key(
                        (rec for rec in live_records if rec.resource_type == change.resource_type),
                        key=lambda rec: str(rec.title or ""),
                        target=str(change.title or ""),
                        entity_label="post-import tuning record title",
                        hint="pin an explicit uid_ref to disambiguate duplicate titles",
                    )
                if live_match is not None and live_match.keeper_uid != record_uid:
                    raise ValueError(
                        f"post-import tuning record match mismatch for '{change.uid_ref}'"
                    )
                if not _needs_post_import_tuning_on_create(resource, live_match):
                    continue
            argvs = build_post_import_tuning_argvs(
                record_uid,
                resource,
                resolved_refs=resolved_refs,
                change_kind=change.kind,
                manifest=source,
            )
        except ValueError as exc:
            text = str(exc)
            is_workflow = "workflow_settings" in text or "approver_uid_ref" in text
            raise CapabilityError(
                reason=text if is_workflow else f"post-import tuning could not resolve refs: {exc}",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=(
                    "fix workflow_settings / approver_uid_refs (manifest must declare pamUser "
                    "login for each approver ref), or ensure every *_uid_ref used by pam_settings "
                    "is declared and visible after import, then re-run apply"
                ),
            ) from exc
        if argvs:
            argvs_by_ref[change.uid_ref] = argvs
    return argvs_by_ref


def _resolve_post_import_tuning_refs(
    source: Mapping[str, Any],
    resource: Mapping[str, Any],
    refs: _RotationRefResolver,
) -> dict[str, str]:
    resolved: dict[str, str] = {}
    for uid_ref in _post_import_tuning_uid_refs(resource):
        resource_type, title = _desired_identity(source, uid_ref)
        resolved[uid_ref] = refs.resolve(
            uid_ref=uid_ref,
            title=title,
            resource_type=resource_type or "resource",
            role="post-import tuning reference",
        )
    return resolved


def _preview_post_import_tuning_argvs(change: Change, manifest: Any) -> list[list[str]]:
    if not change.uid_ref:
        return []
    resource = _manifest_resources_by_ref(_manifest_source_dict(manifest)).get(change.uid_ref)
    if resource is None or not _has_post_import_tuning_fields(resource):
        return []
    resolved_refs = {
        uid_ref: f"<uid_ref:{uid_ref}>" for uid_ref in _post_import_tuning_uid_refs(resource)
    }
    try:
        import sys as _sys

        _cli_mod = _sys.modules.get("keeper_manifest.providers.commander_cli")
        _builder = (
            getattr(_cli_mod, "build_post_import_tuning_argvs", build_post_import_tuning_argvs)
            if _cli_mod is not None
            else build_post_import_tuning_argvs
        )
        return _builder(
            f"<record:{change.uid_ref}>",
            resource,
            resolved_refs=resolved_refs,
            change_kind=change.kind,
            manifest=_manifest_source_dict(manifest),
        )
    except ValueError:
        return []


def _preview_rotation_argvs_by_ref(manifest: Any) -> dict[str, list[list[str]]]:
    source = _manifest_source_dict(manifest)
    if not source:
        return {}
    argvs_by_ref: dict[str, list[list[str]]] = {}
    try:
        _reject_top_level_user_rotation(source)
    except ValueError:
        return {}

    for resource in source.get("resources") or []:
        if not isinstance(resource, Mapping):
            continue
        parent_ref = _non_empty_str(resource.get("uid_ref"))
        parent_title = _non_empty_str(resource.get("title"))
        if not (parent_ref or parent_title):
            continue
        try:
            config_ref, config_title = _rotation_config_ref(source, resource)
        except ValueError:
            continue
        config_uid = _preview_ref(config_ref, config_title, role="config")
        resource_uid = _preview_ref(parent_ref, parent_title, role="resource")

        for user in resource.get("users") or []:
            if (
                not isinstance(user, Mapping)
                or user.get("type") != "pamUser"
                or user.get("rotation_settings") is None
            ):
                continue
            user_ref = _non_empty_str(user.get("uid_ref"))
            user_title = _non_empty_str(user.get("title"))
            if not (user_ref or user_title):
                continue
            argv = _build_pam_rotation_edit_args(
                record_uid=_preview_ref(user_ref, user_title, role="record"),
                settings=user["rotation_settings"],
                resource_uid=resource_uid,
                config_uid=config_uid,
                admin_uid=_preview_rotation_admin_uid(user["rotation_settings"]),
            )
            argvs_by_ref.setdefault(user_ref or user_title or "", []).append(argv)
    return argvs_by_ref


def _preview_ref(uid_ref: str | None, title: str | None, *, role: str) -> str:
    if uid_ref:
        if role == "record":
            return f"<record:{uid_ref}>"
        return f"<uid_ref:{uid_ref}>"
    if title:
        return f"<{role}:{title}>"
    return f"<{role}:unresolved>"


def _preview_rotation_admin_uid(settings: Any) -> str | None:
    data = _model_dump_dict(settings)
    admin_ref = next(
        (
            _non_empty_str(data.get(key))
            for key in (
                "admin_uid_ref",
                "admin_user_uid_ref",
                "administrative_credentials_uid_ref",
            )
            if _non_empty_str(data.get(key))
        ),
        None,
    )
    return f"<uid_ref:{admin_ref}>" if admin_ref else None


# ── TUNING FIELD DETECTION ────────────────────────────────────────────────────
_CONNECTION_TUNING_OPTION_KEYS = frozenset(
    {
        "connections",
        "graphical_session_recording",
        "text_session_recording",
    }
)
_CONNECTION_TUNING_CONNECTION_KEYS = frozenset(
    {
        "administrative_credentials_uid_ref",
        "launch_credentials_uid_ref",
        "clear_launch_user",
        "protocol",
        "port",
        "scrollback",
        "rotate_on_termination",
        "recording_include_keys",
    }
)
_RBI_TUNING_OPTION_KEYS = frozenset(
    {
        "remote_browser_isolation",
        "graphical_session_recording",
    }
)
_RBI_TUNING_CONNECTION_KEYS = frozenset(
    {
        "autofill_credentials_uid_ref",
        "autofill_targets",
        "allow_url_manipulation",
        "allowed_url_patterns",
        "allowed_resource_url_patterns",
        "allow_file_uploads",
        "allow_file_downloads",
        "session_persistence",
        "allow_supply_user",
        "clipboard_buffer_size",
        "recording_include_keys",
        "disable_copy",
        "disable_paste",
        "ignore_server_cert",
    }
)


_EXTEND_HANDLED_CONNECTION_KEYS = frozenset(
    {
        "protocol",
        "port",
        "ignore_server_cert",
        "launch_credentials_uid_ref",
        "administrative_credentials_uid_ref",
    }
)
_EXTEND_HANDLED_RBI_CONNECTION_KEYS = frozenset(
    {
        "protocol",
        "ignore_server_cert",
        "autofill_credentials_uid_ref",
        "autofill_targets",
        "allow_url_manipulation",
    }
)


def _needs_post_import_tuning_on_create(
    resource: Mapping[str, Any],
    live: LiveRecord | None = None,
) -> bool:
    """Return True if a CREATE resource needs post-import ``pam connection/rbi edit``.

    Commander's ``pam project extend`` / ``import`` already writes core connection
    fields (``protocol``, ``port``, ``launch_credentials``, ``administrative_credentials``
    for connection resources; ``autofill_credentials``, ``autofill_targets``,
    ``allow_url_manipulation`` for RBI). Skip redundant post-import edit RPCs on
    CREATE when only those fields are declared and live readback shows no mismatch.
    """
    ws = resource.get("workflow_settings")
    if isinstance(ws, Mapping) and any(v not in (None, [], {}) for v in ws.values()):
        return True

    pam_settings = _as_mapping(resource.get("pam_settings"))
    options = _as_mapping(pam_settings.get("options"))
    if any(value is not None for value in options.values()):
        return True

    connection = _as_mapping(pam_settings.get("connection"))
    ai = _as_mapping(connection.get("ai"))
    if any(value not in (None, [], {}) for value in ai.values()):
        return True

    is_rbi = resource.get("type") == "pamRemoteBrowser"
    handled_keys = (
        _EXTEND_HANDLED_RBI_CONNECTION_KEYS if is_rbi else _EXTEND_HANDLED_CONNECTION_KEYS
    )
    for key, value in connection.items():
        if value is None or key == "ai":
            continue
        if key not in handled_keys:
            return True

    # If live readback includes pam_settings.connection, verify basic fields landed.
    if live is not None and isinstance(live.payload, Mapping):
        live_ps = _as_mapping(live.payload.get("pam_settings"))
        live_conn = _as_mapping(live_ps.get("connection"))
        if live_conn:
            for scalar_key in ("protocol", "port", "allow_url_manipulation"):
                desired_val = connection.get(scalar_key)
                if desired_val is None:
                    continue
                if scalar_key == "protocol" and isinstance(desired_val, str):
                    desired_cmp = (
                        "sql-server"
                        if desired_val.strip().lower() == "mssql"
                        else desired_val.strip().lower()
                    )
                    live_val = str(live_conn.get(scalar_key) or "").strip().lower()
                    if live_val and live_val != desired_cmp:
                        return True
                elif scalar_key in live_conn and str(live_conn[scalar_key]) != str(desired_val):
                    return True

    return False


def _has_post_import_tuning_fields(resource: Mapping[str, Any]) -> bool:
    pam_settings = _as_mapping(resource.get("pam_settings"))
    options = _as_mapping(pam_settings.get("options"))
    connection = _as_mapping(pam_settings.get("connection"))
    if resource.get("type") == "pamRemoteBrowser":
        option_keys = _RBI_TUNING_OPTION_KEYS
        connection_keys = _RBI_TUNING_CONNECTION_KEYS
    else:
        option_keys = _CONNECTION_TUNING_OPTION_KEYS
        connection_keys = _CONNECTION_TUNING_CONNECTION_KEYS
    ai = _as_mapping(connection.get("ai"))
    pam_branch = (
        any(key in options for key in option_keys)
        or any(key in connection for key in connection_keys)
        or any(value not in (None, [], {}) for value in ai.values())
    )
    ws = resource.get("workflow_settings")
    workflow_branch = isinstance(ws, Mapping) and any(v not in (None, [], {}) for v in ws.values())
    return pam_branch or workflow_branch


def _post_import_tuning_uid_refs(resource: Mapping[str, Any]) -> list[str]:
    refs: list[str] = []
    config_ref = _non_empty_str(resource.get("pam_configuration_uid_ref"))
    if config_ref:
        refs.append(config_ref)
    pam_settings = _as_mapping(resource.get("pam_settings"))
    connection = _as_mapping(pam_settings.get("connection"))
    keys: tuple[str, ...]
    if resource.get("type") == "pamRemoteBrowser":
        keys = ("autofill_credentials_uid_ref",)
    else:
        keys = (
            "administrative_credentials_uid_ref",
            "launch_credentials_uid_ref",
        )
    for key in keys:
        uid_ref = _non_empty_str(connection.get(key))
        if uid_ref and uid_ref not in refs:
            refs.append(uid_ref)
    return refs


# ── ROTATION ARGUMENT HELPERS ─────────────────────────────────────────────────
def build_pam_rotation_edit_argvs(
    manifest: Any,
    *,
    plan: Plan | None = None,
    live_records: list[LiveRecord] | None = None,
    manifest_name: str | None = None,
    pre_existing_uids: frozenset[str] = frozenset(),
    created_uids_by_ref: Mapping[str, str] | None = None,
    require_owned: bool = False,
    only_planned_changes: bool = False,
) -> list[list[str]]:
    """Build Commander argv for nested ``pamUser`` rotation settings.

    Pure resolver: it never calls Keeper. Nested users need three proven live
    UIDs before a rotation edit is safe: the user record, the parent resource
    record, and the PAM config.
    """
    source = _manifest_dict(manifest)
    _reject_top_level_user_rotation(source)

    effective_manifest_name = manifest_name or (plan.manifest_name if plan is not None else None)
    refs = _RotationRefResolver(
        plan=plan,
        live_records=live_records or [],
        manifest_name=effective_manifest_name,
        pre_existing_uids=pre_existing_uids,
        created_uids_by_ref=created_uids_by_ref,
        require_owned=require_owned,
    )
    if only_planned_changes and plan is None:
        raise ValueError("plan is required when only_planned_changes=True")
    argvs: list[list[str]] = []
    for resource in source.get("resources") or []:
        if not isinstance(resource, Mapping):
            continue
        rotating_users = [
            user
            for user in resource.get("users") or []
            if isinstance(user, Mapping)
            and user.get("type") == "pamUser"
            and user.get("rotation_settings") is not None
        ]
        if only_planned_changes:
            planned_users: list[Mapping[str, Any]] = []
            for user in rotating_users:
                user_change = refs.plan_change(
                    uid_ref=_non_empty_str(user.get("uid_ref")),
                    title=_non_empty_str(user.get("title")),
                    resource_type="pamUser",
                )
                if user_change is not None and user_change.kind in (
                    ChangeKind.CREATE,
                    ChangeKind.UPDATE,
                ):
                    planned_users.append(user)
            rotating_users = planned_users
        if not rotating_users:
            continue

        parent_ref = _non_empty_str(resource.get("uid_ref"))
        parent_title = _non_empty_str(resource.get("title"))
        parent_type = _non_empty_str(resource.get("type")) or "resource"
        if not parent_ref or not parent_title:
            raise ValueError(
                "resources[].users[].rotation_settings requires a parent resource with uid_ref and title"
            )

        config_ref, config_title = _rotation_config_ref(source, resource)
        config_uid = refs.resolve(
            uid_ref=config_ref,
            title=config_title,
            resource_type="pam_configuration",
            role="PAM configuration",
        )
        resource_uid = refs.resolve(
            uid_ref=parent_ref,
            title=parent_title,
            resource_type=parent_type,
            role="parent resource",
        )

        for user in rotating_users:
            settings = user["rotation_settings"]
            user_ref = _non_empty_str(user.get("uid_ref"))
            user_title = _non_empty_str(user.get("title"))
            user_uid = refs.resolve(
                uid_ref=user_ref,
                title=user_title,
                resource_type="pamUser",
                role="nested pamUser",
            )
            admin_uid = _rotation_admin_uid(settings, refs, source)
            argvs.append(
                _build_pam_rotation_edit_args(
                    record_uid=user_uid,
                    settings=settings,
                    resource_uid=resource_uid,
                    config_uid=config_uid,
                    admin_uid=admin_uid,
                )
            )
    return argvs


class _RotationRefResolver:
    def __init__(
        self,
        *,
        plan: Plan | None,
        live_records: list[LiveRecord],
        manifest_name: str | None = None,
        pre_existing_uids: frozenset[str] = frozenset(),
        created_uids_by_ref: Mapping[str, str] | None = None,
        require_owned: bool = False,
    ) -> None:
        self._manifest_name = _non_empty_str(manifest_name)
        self._pre_existing_uids = frozenset(pre_existing_uids)
        self._created_uids_by_ref: dict[str, str] = dict(created_uids_by_ref or {})
        self._require_owned = require_owned
        self._plan_by_ref: dict[str, list[Change]] = {}
        self._plan_by_title: dict[tuple[str, str], list[Change]] = {}
        if plan is not None:
            for change in plan.changes:
                if change.uid_ref:
                    self._plan_by_ref.setdefault(change.uid_ref, []).append(change)
                self._plan_by_title.setdefault((change.resource_type, change.title), []).append(
                    change
                )

        self._live_by_ref: dict[str, list[LiveRecord]] = {}
        self._live_by_title, self._live_by_any_title = _index_live_records_for_title_matching(
            live_records
        )
        for live in live_records:
            marker_ref = _non_empty_str((live.marker or {}).get("uid_ref"))
            if marker_ref:
                self._live_by_ref.setdefault(marker_ref, []).append(live)

    @staticmethod
    def _unique_plan_change(changes: list[Change], *, ident: str) -> Change | None:
        if len(changes) > 1:
            raise ValueError(f"duplicate plan match for {ident}")
        return changes[0] if changes else None

    def plan_change(
        self,
        *,
        uid_ref: str | None,
        title: str | None,
        resource_type: str,
    ) -> Change | None:
        if uid_ref and uid_ref in self._plan_by_ref:
            return self._unique_plan_change(
                self._plan_by_ref[uid_ref], ident=f"uid_ref={uid_ref!r}"
            )
        if title:
            return self._unique_plan_change(
                self._plan_by_title.get((resource_type, title), []),
                ident=f"title={title!r} ({resource_type})",
            )
        return None

    def _assert_live_record_allowed(
        self,
        rec: LiveRecord,
        *,
        uid_ref: str | None,
        role: str,
        is_create: bool = False,
    ) -> None:
        if rec.owned is not True:
            raise ValueError(
                f"refusing live {role} '{rec.keeper_uid}': native ownership is unverified "
                f"(owned={rec.owned!r})"
            )
        marker = rec.marker or {}
        marker_ref = _non_empty_str(marker.get("uid_ref"))
        marker_manifest = _non_empty_str(marker.get("manifest"))
        if uid_ref and marker_ref and marker_ref != uid_ref:
            raise ValueError(
                f"refusing foreign-marker live {role} '{rec.keeper_uid}' "
                f"(marker uid_ref '{marker_ref}' != '{uid_ref}')"
            )
        if self._manifest_name and marker_manifest and marker_manifest != self._manifest_name:
            raise ValueError(
                f"refusing foreign-manifest live {role} '{rec.keeper_uid}' "
                f"(marker manifest '{marker_manifest}' != '{self._manifest_name}')"
            )
        if is_create:
            if uid_ref and uid_ref in self._created_uids_by_ref:
                if rec.keeper_uid != self._created_uids_by_ref[uid_ref]:
                    raise ValueError(
                        f"refusing live {role} '{rec.keeper_uid}' for CREATE '{uid_ref}': "
                        "does not match newly created UID"
                    )
            elif rec.keeper_uid in self._pre_existing_uids:
                own_marker = bool(
                    uid_ref
                    and marker_ref == uid_ref
                    and (not self._manifest_name or marker_manifest == self._manifest_name)
                )
                if not own_marker:
                    raise ValueError(
                        f"refusing pre-existing live {role} '{rec.keeper_uid}' for CREATE "
                        f"'{uid_ref or rec.title}': import/extend skipped creation"
                    )

    def resolve(
        self,
        *,
        uid_ref: str | None,
        title: str | None,
        resource_type: str,
        role: str,
        is_create: bool | None = None,
    ) -> str:
        effective_is_create = is_create
        if effective_is_create is None:
            matched_change = self.plan_change(
                uid_ref=uid_ref,
                title=title,
                resource_type=resource_type,
            )
            effective_is_create = bool(
                matched_change is not None and matched_change.kind is ChangeKind.CREATE
            )
        if uid_ref:
            uid = self._resolve_live_ref(uid_ref, role, is_create=effective_is_create)
            if uid:
                return uid
            if not self._require_owned:
                change = self._unique_plan_change(
                    self._plan_by_ref.get(uid_ref, []), ident=f"uid_ref={uid_ref!r}"
                )
                if change and change.keeper_uid:
                    return change.keeper_uid

        if title:
            uid = self._resolve_live_title(
                resource_type, title, role, uid_ref=uid_ref, is_create=effective_is_create
            )
            if uid:
                return uid
            if not self._require_owned:
                change = self._unique_plan_change(
                    self._plan_by_title.get((resource_type, title), []),
                    ident=f"title={title!r} ({resource_type})",
                )
                if change and change.keeper_uid:
                    return change.keeper_uid

        ident = f"uid_ref='{uid_ref}'" if uid_ref else f"title='{title}'"
        raise ValueError(
            f"missing live {role} ({ident}, type={resource_type}); "
            "run import/apply first, then pass discovered live records with Keeper UIDs"
        )

    def _resolve_live_ref(self, uid_ref: str, role: str, *, is_create: bool = False) -> str | None:
        matches = self._live_by_ref.get(uid_ref, [])
        if len(matches) > 1:
            raise ValueError(
                f"duplicate live {role} match for uid_ref '{uid_ref}': "
                f"{[item.keeper_uid for item in matches]}"
            )
        if not matches:
            return None
        self._assert_live_record_allowed(
            matches[0], uid_ref=uid_ref, role=role, is_create=is_create
        )
        return matches[0].keeper_uid

    def _resolve_live_title(
        self,
        resource_type: str,
        title: str,
        role: str,
        *,
        uid_ref: str | None = None,
        is_create: bool = False,
    ) -> str | None:
        matches = _live_matches_by_identity(
            live_by_key=self._live_by_title,
            live_by_title=self._live_by_any_title,
            resource_type=resource_type,
            title=title,
        )
        if len(matches) > 1:
            raise ValueError(
                f"duplicate live {role} match for title '{title}' ({resource_type}): "
                f"{[item.keeper_uid for item in matches]}"
            )
        if not matches:
            return None
        self._assert_live_record_allowed(
            matches[0], uid_ref=uid_ref, role=role, is_create=is_create
        )
        return matches[0].keeper_uid


# ── COMMANDER ARGUMENT BUILDERS ───────────────────────────────────────────────
def _build_pam_connection_edit_argv(
    record: str, resource: Mapping[str, Any], refs: Mapping[str, str]
) -> list[str] | None:
    pam_settings = _as_mapping(resource.get("pam_settings"))
    options = _as_mapping(pam_settings.get("options"))
    connection = _as_mapping(pam_settings.get("connection"))

    argv = ["pam", "connection", "edit"]
    _append_ref(argv, "--configuration", resource.get("pam_configuration_uid_ref"), refs)
    _append_option(argv, "--connections", options.get("connections"))
    _append_option(
        argv,
        "--connections-recording",
        options.get("graphical_session_recording"),
    )
    _append_option(argv, "--typescript-recording", options.get("text_session_recording"))
    _append_ref(
        argv,
        "--admin-user",
        connection.get("administrative_credentials_uid_ref"),
        refs,
    )
    if connection.get("clear_launch_user") is True:
        argv.append("--clear-launch-user")
    else:
        _append_ref(argv, "--launch-user", connection.get("launch_credentials_uid_ref"), refs)
    protocol = connection.get("protocol")
    if isinstance(protocol, str) and protocol.strip().lower() == "mssql":
        protocol = "sql-server"
    _append_option(argv, "--protocol", protocol)
    _append_option(argv, "--connections-override-port", connection.get("port"))
    _append_option(argv, "--scrollback", connection.get("scrollback"))
    _append_option(
        argv,
        "--rotate-on-termination",
        _on_off(connection.get("rotate_on_termination")),
    )
    _append_option(argv, "--key-events", _on_off(connection.get("recording_include_keys")))
    _append_option(argv, "--allow-copy", _inverse_on_off(connection.get("disable_copy")))
    _append_option(argv, "--allow-paste", _inverse_on_off(connection.get("disable_paste")))
    _append_option(argv, "--ignore-server-cert", _on_off(connection.get("ignore_server_cert")))
    _append_option(
        argv,
        "--security-mode",
        connection.get("security") or connection.get("security_mode"),
    )
    sftp = _as_mapping(connection.get("sftp"))
    _append_option(argv, "--sftp", _on_off(sftp.get("enable_sftp")))

    if len(argv) == 3:
        return None
    argv.append(record)
    return argv


def _build_pam_connection_ai_argv(
    record: str, resource: Mapping[str, Any], refs: Mapping[str, str]
) -> list[str] | None:
    pam_settings = _as_mapping(resource.get("pam_settings"))
    connection = _as_mapping(pam_settings.get("connection"))
    ai = _as_mapping(connection.get("ai"))
    enabled = _on_off(ai.get("enabled"))
    session_terminate = _on_off(ai.get("session_terminate"))
    if enabled is None and session_terminate is None:
        return None
    _ensure_pam_connection_ai_available()
    argv = ["pam", "connection", "ai", record]
    _append_ref(argv, "--configuration", resource.get("pam_configuration_uid_ref"), refs)
    _append_option(argv, "--enabled", enabled)
    _append_option(argv, "--session-terminate", session_terminate)
    return argv


def _build_pam_rbi_edit_argv(
    record: str, resource: Mapping[str, Any], refs: Mapping[str, str]
) -> list[str] | None:
    pam_settings = _as_mapping(resource.get("pam_settings"))
    options = _as_mapping(pam_settings.get("options"))
    connection = _as_mapping(pam_settings.get("connection"))

    argv = ["pam", "rbi", "edit", "--record", record]
    _append_ref(argv, "--configuration", resource.get("pam_configuration_uid_ref"), refs)
    _append_option(
        argv,
        "--remote-browser-isolation",
        options.get("remote_browser_isolation"),
    )
    _append_option(
        argv,
        "--connections-recording",
        options.get("graphical_session_recording"),
    )
    _append_ref(
        argv,
        "--autofill-credentials",
        connection.get("autofill_credentials_uid_ref"),
        refs,
    )
    _append_repeated(argv, "--autofill-targets", connection.get("autofill_targets"))
    _append_option(
        argv,
        "--allow-url-navigation",
        _on_off(connection.get("allow_url_manipulation")),
    )
    _append_repeated(argv, "--allowed-urls", connection.get("allowed_url_patterns"))
    _append_repeated(
        argv,
        "--allowed-resource-urls",
        connection.get("allowed_resource_url_patterns"),
    )
    _append_option(argv, "--allow-file-uploads", _on_off(connection.get("allow_file_uploads")))
    _append_option(
        argv,
        "--allow-file-downloads",
        _on_off(connection.get("allow_file_downloads")),
    )
    _append_option(argv, "--session-persistence", connection.get("session_persistence"))
    _append_option(argv, "--allow-supply-user", _on_off(connection.get("allow_supply_user")))
    _append_option(argv, "--clipboard-buffer-size", connection.get("clipboard_buffer_size"))
    _append_option(argv, "--key-events", _on_off(connection.get("recording_include_keys")))
    _append_option(argv, "--allow-copy", _inverse_on_off(connection.get("disable_copy")))
    _append_option(argv, "--allow-paste", _inverse_on_off(connection.get("disable_paste")))
    _append_option(argv, "--ignore-server-cert", _on_off(connection.get("ignore_server_cert")))
    _append_option(argv, "--disable-audio", _on_off(connection.get("disable_audio")))
    bit_depth = connection.get("audio_bit_depth")
    if bit_depth is None:
        bit_depth = connection.get("audio_bps")
    if bit_depth is not None:
        argv.extend(["--audio-bit-depth", str(bit_depth)])
    if connection.get("audio_channels") is not None:
        argv.extend(["--audio-channels", str(connection.get("audio_channels"))])
    if connection.get("audio_sample_rate") is not None:
        argv.extend(["--audio-sample-rate", str(connection.get("audio_sample_rate"))])
    _append_option(argv, "--url", resource.get("url"))

    if len(argv) == 5:
        return None
    return argv


def _pam_nested_rotation_schedule_argv(settings: Mapping[str, Any]) -> list[str]:
    """Prefer ``schedule_json`` (``pam rotation edit --schedulejson``) when set.

    Otherwise map the typed ``schedule`` block to ``--schedulecron`` / ``--on-demand``.
    """
    data = _model_dump_dict(settings)
    schedule_json = data.get("schedule_json")
    if schedule_json is not None:
        if isinstance(schedule_json, Mapping):
            return ["--schedulejson", json.dumps(dict(schedule_json), separators=(",", ":"))]
        if isinstance(schedule_json, list):
            return ["--schedulejson", json.dumps(schedule_json, separators=(",", ":"))]
        text = str(schedule_json).strip()
        if text:
            return ["--schedulejson", text]
        return []
    return _rotation_schedule_args(data.get("schedule"))


def _build_pam_rotation_edit_args(
    *,
    record_uid: str,
    settings: Any,
    resource_uid: str | None = None,
    config_uid: str | None = None,
    admin_uid: str | None = None,
    schedule_only: bool = False,
    force: bool = True,
) -> list[str]:
    """Map declarative rotation settings to Commander's `pam rotation edit` argv.

    Pure helper only. `apply_plan` runs nested pamUser rotation by default on
    Commander 18.0.0+ pins; `KEEPER_MANIFEST_EXPERIMENTAL_ROTATION_APPLY=0` remains a
    kill switch for operators who need to disable this slice during triage.
    """
    data = _model_dump_dict(settings)
    args = ["pam", "rotation", "edit", "--record", record_uid]
    if config_uid:
        args += ["--config", config_uid]
    if resource_uid:
        args += ["--resource", resource_uid]
    if admin_uid:
        args += ["--admin-user", admin_uid]
    if data.get("rotation"):
        args += ["--rotation-profile", str(data["rotation"])]
    args += _pam_nested_rotation_schedule_argv(data)
    if data.get("password_complexity"):
        args += ["--complexity", str(data["password_complexity"])]
    enabled = str(data.get("enabled") or "").strip().lower()
    if enabled == "on":
        args.append("--enable")
    elif enabled == "off":
        args.append("--disable")
    if schedule_only:
        args.append("--schedule-only")
    if force:
        args.append("--force")
    VAULT_VERB_SPECS["pam-rotation-edit"].parse_targets(args)
    return args


_VAULT_UID_RE = re.compile(r"^[A-Za-z0-9_\-]{22}$")


# ── DB PROXY HELPERS ──────────────────────────────────────────────────────────
def _db_proxy_tunnel_settings_for_uid_ref(manifest: Any, uid_ref: str) -> dict[str, Any] | None:
    """Return tunnel_settings dict for a pamDatabase resource by uid_ref."""
    source = _manifest_source_dict(manifest)
    for resource in source.get("resources") or []:
        if not isinstance(resource, Mapping):
            continue
        if resource.get("uid_ref") == uid_ref and resource.get("type") == "pamDatabase":
            ts = resource.get("tunnel_settings")
            return dict(ts) if isinstance(ts, Mapping) else None
    return None


def _db_proxy_post_import_argvs(
    manifest: Any,
    pam_creates_updates: list[Change],
    *,
    dry_run: bool,
) -> list[list[str]]:
    """Collect pam tunnel edit --keeper-db-proxy argvs after pam project import.

    - dry_run=True: returns [] (caller adds db_proxy_note to details).
    - db_proxy_uid_ref is a 22-char base64url vault UID: returns tunnel edit argv.
    - db_proxy_uid_ref is a Keeper Manifest symbolic ref (e.g. ref.tunnel.*): raises CapabilityError.
    """
    if dry_run:
        return []
    source = _manifest_source_dict(manifest)
    touched = {
        c.uid_ref for c in pam_creates_updates if c.resource_type == "pamDatabase" and c.uid_ref
    }
    argvs: list[list[str]] = []
    for resource in source.get("resources") or []:
        if not isinstance(resource, Mapping):
            continue
        if resource.get("type") != "pamDatabase":
            continue
        uid_ref = resource.get("uid_ref")
        if uid_ref not in touched:
            continue
        ts = resource.get("tunnel_settings")
        if not isinstance(ts, Mapping) or not ts.get("db_proxy_enabled"):
            continue
        db_proxy_ref = str(ts.get("db_proxy_uid_ref") or "").strip()
        if not db_proxy_ref:
            continue
        ident = uid_ref or resource.get("title") or "<pamDatabase>"
        if _VAULT_UID_RE.match(db_proxy_ref):
            argvs.append(["pam", "tunnel", "edit", db_proxy_ref, "--keeper-db-proxy", "on"])
        else:
            raise CapabilityError(
                reason=(
                    f"pamDatabase '{ident}' sets tunnel_settings.db_proxy_enabled; "
                    "Keeper Manifest does not run pam tunnel edit --keeper-db-proxy during apply"
                ),
                uid_ref=str(uid_ref or ""),
                resource_type="pamDatabase",
                next_action=(
                    "After the database record exists, run manually: "
                    "`keeper pam tunnel edit <pamDatabase-tunnel-record-uid> --keeper-db-proxy` "
                    "(Gateway v1.8.0+). Resolve `tunnel_settings.db_proxy_uid_ref` to the live tunnel "
                    "UID from the vault, or copy the tunnel record UID from Commander."
                ),
            )
    return argvs


def _pam_database_db_proxy_apply_gate(
    manifest: Any,
    pam_creates_updates: list[Change],
    *,
    dry_run: bool,
) -> None:
    """Validate KeeperDB Proxy settings; raises if uid_ref is a Keeper Manifest symbolic ref.

    Commander enables proxy with ``pam tunnel edit --keeper-db-proxy`` on the
    tunnel record; that verb is not part of ``pam project import`` / extend.
    Dry-run always passes. Live apply with 22-char vault UID auto-applies via
    _db_proxy_post_import_argvs after import.
    """
    _db_proxy_post_import_argvs(manifest, pam_creates_updates, dry_run=dry_run)
