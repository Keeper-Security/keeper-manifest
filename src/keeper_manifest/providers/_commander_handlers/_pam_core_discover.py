"""Discovery methods mixin for PamCoreHandler."""

from __future__ import annotations

import contextlib
import json
import unicodedata
from collections import deque
from collections.abc import Iterator, Mapping
from typing import Any

from keeper_manifest.core.boundaries.exec import reject_leading_dash
from keeper_manifest.core.errors import (
    CapabilityError,
    OwnershipError,
    translates_commander_errors,
)
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.redact import redact
from keeper_manifest.core.vault_models import (
    VAULT_SUPPORTED_RECORD_TYPES,
    normalize_vault_record_type,
)
from keeper_manifest.providers._commander.enterprise import (
    _enterprise_manifest_from_commander_rows,
)
from keeper_manifest.providers._commander.rotation import (
    _rotation_settings_from_readback,
)
from keeper_manifest.providers._commander_cli_helpers import (
    _cached_record_revision,
    _load_json,
    _merge_rbi_dag_options_into_pam_settings,
)
from keeper_manifest.providers._commander_facade import (
    commander_module,
    keeper_api_module,
    tunnel_dag_class,
)
from keeper_manifest.providers._commander_handlers._pam_core_helpers import (
    _SUBFOLDER_ENTRY_TYPES,
    _check_pam_config_gateway_linkage,
    _discover_folder_tree_in_memory,
    _is_default_run_cmd_fn,
    _record_from_get,
    _resolve_live_config_row,
    _resolve_live_gateway_row,
)
from keeper_manifest.providers.commander_cli import (
    _KSM_APP_RESOURCE_TYPE,
    _KSM_BLOCKS,
    _commander_mc_dict_to_sdk_row,
    _manifest_source_dict,
    _manifest_source_is_sharing,
    _manifest_source_is_vault,
    _nested_rotation_user_targets,
)


def _known_vault_types(source: Mapping[str, Any]) -> set[str]:
    """Built-in vault types, plus any custom type that the manifest declares."""
    return set(VAULT_SUPPORTED_RECORD_TYPES) | {
        normalize_vault_record_type(row.get("type"))
        for row in source.get("records") or []
        if isinstance(row, Mapping)
    }


def _extract_marker_from_custom_fields(
    custom_fields: Any,
    *,
    is_primary_marker_label: Any,
    decode_marker: Any,
) -> dict[str, Any]:
    if not isinstance(custom_fields, list):
        return {}
    for field in custom_fields:
        if not isinstance(field, Mapping):
            continue
        label = field.get("label") or field.get("name")
        if not is_primary_marker_label(label):
            continue
        value = field.get("value")
        raw_val = value[0] if isinstance(value, list) and value else value
        decoded = decode_marker(raw_val)
        if isinstance(decoded, dict):
            return decoded
    return {}


def _is_valid_trashed_record_uid(uid: str, *, status: str) -> bool:
    if not uid or any(ch.isspace() for ch in uid):
        return False
    if status.casefold() == "folder" and uid.casefold().endswith("record(s)"):
        return False
    return True


def _normalize_trashed_row(
    entry: Mapping[str, Any],
    *,
    is_primary_marker_label: Any,
    decode_marker: Any,
) -> dict[str, Any] | None:
    status = str(entry.get("Status") or entry.get("status") or "").strip()
    keeper_uid = str(
        entry.get("Record UID")
        or entry.get("record_uid")
        or entry.get("keeper_uid")
        or entry.get("uid")
        or ""
    ).strip()
    if not _is_valid_trashed_record_uid(keeper_uid, status=status):
        return None
    title = str(entry.get("Name") or entry.get("title") or entry.get("name") or "")
    record_type = str(
        entry.get("Record Type") or entry.get("record_type") or entry.get("type") or ""
    ).strip()
    deleted_at = entry.get("Deleted At") if "Deleted At" in entry else entry.get("deleted_at")
    folder_uid = str(entry.get("Folder UID") or entry.get("folder_uid") or "").strip()
    marker: dict[str, Any] = {}
    raw_marker = entry.get("marker")
    if isinstance(raw_marker, Mapping):
        marker = dict(raw_marker)
    else:
        for field_list_key in ("custom", "custom_fields"):
            marker = _extract_marker_from_custom_fields(
                entry.get(field_list_key),
                is_primary_marker_label=is_primary_marker_label,
                decode_marker=decode_marker,
            )
            if marker:
                break
    row: dict[str, Any] = {
        "keeper_uid": keeper_uid,
        "title": title,
        "marker": marker,
    }
    if record_type:
        row["record_type"] = record_type
    if status:
        row["status"] = status
    if deleted_at is not None and deleted_at != "":
        row["deleted_at"] = deleted_at
    if folder_uid:
        row["folder_uid"] = folder_uid
    return row


def _trashed_rows_from_cache_map(
    cache: Any,
    *,
    status: str,
    is_primary_marker_label: Any,
    decode_marker: Any,
) -> list[dict[str, Any]]:
    if not isinstance(cache, Mapping):
        return []
    rows: list[dict[str, Any]] = []
    for rec_uid, rec in cache.items():
        if not isinstance(rec, Mapping):
            continue
        keeper_uid = str(rec.get("record_uid") or rec_uid or "").strip()
        if not _is_valid_trashed_record_uid(keeper_uid, status=status):
            continue
        parsed: Mapping[str, Any] = {}
        raw_data = rec.get("data_unencrypted")
        if raw_data:
            try:
                loaded = json.loads(raw_data)
            except (TypeError, ValueError):
                loaded = None
            if isinstance(loaded, Mapping):
                parsed = loaded
        marker = _extract_marker_from_custom_fields(
            parsed.get("custom"),
            is_primary_marker_label=is_primary_marker_label,
            decode_marker=decode_marker,
        ) or _extract_marker_from_custom_fields(
            parsed.get("custom_fields"),
            is_primary_marker_label=is_primary_marker_label,
            decode_marker=decode_marker,
        )
        row: dict[str, Any] = {
            "keeper_uid": keeper_uid,
            "title": str(parsed.get("title") or rec.get("title") or ""),
            "marker": marker,
            "marker_checked": True,
            "status": status,
        }
        record_type = str(parsed.get("type") or rec.get("type") or "").strip()
        if record_type:
            row["record_type"] = record_type
        deleted_at = rec.get("date_deleted")
        if deleted_at:
            row["deleted_at"] = deleted_at
        folder_uid = str(rec.get("folder_uid") or "").strip()
        if folder_uid:
            row["folder_uid"] = folder_uid
        rows.append(row)
    return rows


def _parse_trashed_list_payload(raw: Any) -> list[Mapping[str, Any]]:
    """Validate and extract trashed record rows from ``trash list --format json``."""
    if isinstance(raw, list):
        candidate: Any = raw
    elif isinstance(raw, Mapping):
        key = next((k for k in ("records", "items", "deleted_records") if k in raw), None)
        if key is None:
            raise CapabilityError(
                reason="Commander `trash list --format json` returned an unrecognized object",
                next_action="verify Commander Trash API access and retry",
            )
        candidate = raw[key]
        if not isinstance(candidate, list):
            raise CapabilityError(
                reason=f"Commander `trash list --format json` field {key!r} is not a list",
                next_action="verify Commander Trash API output format and retry",
            )
    else:
        raise CapabilityError(
            reason="Commander `trash list --format json` returned non-array JSON",
            next_action="verify Commander Trash API output format and retry",
        )
    for entry in candidate:
        if not isinstance(entry, Mapping):
            raise CapabilityError(
                reason="Commander `trash list --format json` returned a non-object entry",
                next_action="verify Commander Trash API output format and retry",
            )
    return list(candidate)


def _has_non_empty_session_token(params: Any) -> bool:
    """Return True when *params* carries a non-empty string ``session_token``."""
    session_token = getattr(params, "session_token", None)
    return isinstance(session_token, str) and bool(session_token.strip())


def _discover_trashed_records_in_process_fallback_guard(
    deleted: Any, orphaned: Any, shared_folders: Any
) -> tuple[Any, Any, Any] | None:
    if deleted is not None and not isinstance(deleted, Mapping):
        return None
    if orphaned is not None and not isinstance(orphaned, Mapping):
        return None
    if shared_folders is not None and not isinstance(shared_folders, Mapping):
        return None
    sf_records = shared_folders.get("records") if isinstance(shared_folders, Mapping) else None
    if sf_records is not None and not isinstance(sf_records, Mapping):
        return None
    return deleted, orphaned, sf_records


class _PamCoreDiscoverMixin:
    """Discovery and tenant inspection methods for PamCoreHandler."""

    _discover_enterprise: Any
    _discover_folder_uids: Any
    _discover_sharing_rows: Any
    _enrich_pam_remote_browser_dag_options: Any
    _enrich_pam_user_rotation_settings: Any
    _gateway_bound_app_name: Any
    _get_cached_keeper_params: Any
    _get_keeper_params: Any
    _refresh_tokenless_keeper_params: Any
    _get_manifest_name: Any
    _get_manifest_source: Any
    _get_pam_rotation_state: Any
    _get_provider_attr: Any
    _keeper_uid_reference_pam_config_records: Any
    _ksm_app_marker: Any
    _ksm_app_rows: Any
    _ksm_app_share_rows: Any
    _manifest_has_resource_entries: Any
    _pam_config_rows: Any
    _pam_gateway_rows: Any
    _resolve_pam_configuration_keeper_uid: Any
    _run_cmd: Any
    _run_enterprise_info_cmd: Any
    _set_provider_attr: Any
    _supports_rotation_info_json: Any
    _synthetic_reference_configuration_record: Any
    _with_keeper_session_refresh: Any
    _with_mc_context: Any
    validate_pam_discovery_folders: Any

    @staticmethod
    @contextlib.contextmanager
    def _discover_phase_span() -> Iterator[None]:
        span_cm: Any = None
        try:
            from keeper_manifest import _obs  # noqa: PLC0415

            span_fn = getattr(_obs, "phase_span", None)
            if callable(span_fn):
                span_cm = span_fn("discover")
        except Exception:  # noqa: BLE001
            span_cm = None
        if span_cm is None:
            yield
            return
        with span_cm:
            yield

    def discover(self) -> list[LiveRecord]:
        """Discover live records in the configured Commander folder scope."""
        with self._discover_phase_span():
            if _manifest_source_is_sharing(self._get_manifest_source()):
                return self._discover_sharing_rows()

            source = _manifest_source_dict(self._get_manifest_source())
            folder_uids = self._discover_folder_uids()
            if not folder_uids:
                family = (
                    str(source.get("schema") or "pam-environment.v1")
                    if isinstance(source, Mapping)
                    else "pam-environment.v1"
                )
                raise CapabilityError.from_command(
                    family=family,
                    reason=(
                        f"live discovery for {family} requires an explicit owned folder UID "
                        "(no folder_uid is pinned)"
                    ),
                    next_action=(
                        "create/find an owned folder UID via `keeper shell` -> `mkdir -uf <name>` "
                        '-> `ls -l`, then pass `--folder-uid "<22-char-folder-uid>"` or '
                        '`export KEEPER_DECLARATIVE_FOLDER="<22-char-folder-uid>"`'
                    ),
                )
            if folder_uids == ["/"] and _manifest_source_is_vault(source):
                return self._discover_vault_root(source)
            pam_scope = (
                self.validate_pam_discovery_folders(folder_uids)
                if source and not _manifest_source_is_vault(source)
                else None
            )
            pam_params, verified_folder_uids = pam_scope if pam_scope is not None else (None, ())
            records: list[LiveRecord] = []
            seen_uids: set[str] = set()
            active_params: Any = (
                pam_params
                if pam_params is not None
                else (
                    self._get_cached_keeper_params()
                    or self._get_provider_attr("_last_in_process_params")
                )
            )
            active_params_fast = active_params
            in_memory_records: list[LiveRecord] | None = None
            if (
                active_params_fast is not None
                and not bool(self._get_provider_attr("_service_mode"))
                and not _manifest_source_is_vault(self._get_manifest_source())
                and _is_default_run_cmd_fn(self._get_provider_attr("_run_cmd"))
            ):
                from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
                    _is_live_commander_params,
                )
                from keeper_manifest.providers._commander_pace import (  # noqa: PLC0415
                    sync_down_coalesced,
                )

                if pam_params is None and _is_live_commander_params(active_params_fast):
                    ctx_fn = self._get_provider_attr("_context_identity_for_params")
                    ctx = ctx_fn(active_params_fast) if callable(ctx_fn) else None
                    try:
                        sync_down_coalesced(active_params_fast, context=ctx)
                    except Exception:
                        # Fall back to standard ls/get error-handling path on sync failure.
                        active_params_fast = None
                if active_params_fast is not None:
                    in_memory_records = _discover_folder_tree_in_memory(
                        active_params_fast, folder_uids
                    )

            if in_memory_records is not None:
                records.extend(in_memory_records)
            else:
                folder_queue: deque[str] = deque(folder_uids)
                visited_folders: set[str] = set()
                while folder_queue:
                    folder_uid = folder_queue.popleft()
                    if not folder_uid or folder_uid in visited_folders:
                        continue
                    visited_folders.add(folder_uid)
                    payload = self._run_cmd(["ls", folder_uid, "--format", "json"])
                    entries = _load_json(payload, command="ls --format json")
                    if not isinstance(entries, list):
                        raise CapabilityError.from_command(
                            family="pam-environment.v1",
                            command="ls --format json",
                            reason="Commander returned non-array JSON from `ls --format json`",
                            next_action=(
                                "upgrade Commander to >= 18.0 or verify the folder UID is accessible"
                            ),
                        )
                    folder_records: list[tuple[str, dict[str, Any]]] = []
                    for entry in entries:
                        if not isinstance(entry, dict):
                            continue
                        entry_type = str(entry.get("type") or "")
                        entry_uid = entry.get("uid")
                        if entry_type in _SUBFOLDER_ENTRY_TYPES:
                            if entry_uid:
                                sub_uid = str(entry_uid)
                                if pam_params is not None and sub_uid not in verified_folder_uids:
                                    raise CapabilityError(
                                        reason="PAM discovery child identity is outside verified scope"
                                    )
                                if sub_uid not in visited_folders:
                                    folder_queue.append(sub_uid)
                            continue
                        if entry_type != "record" or not entry_uid:
                            continue
                        keeper_uid = str(entry_uid)
                        if keeper_uid in seen_uids:
                            continue
                        seen_uids.add(keeper_uid)
                        listing_entry = dict(entry)
                        listing_entry.setdefault("folder_uid", folder_uid)
                        folder_records.append((keeper_uid, listing_entry))

                    prebatched_for_folder: frozenset[str] = frozenset()
                    active_params = (
                        pam_params
                        if pam_params is not None
                        else (
                            self._get_cached_keeper_params()
                            or self._get_provider_attr("_last_in_process_params")
                        )
                    )
                    if (
                        folder_records
                        and active_params is not None
                        and not bool(self._get_provider_attr("_service_mode"))
                    ):
                        rec_cache = getattr(active_params, "record_cache", None)
                        if isinstance(rec_cache, dict):
                            uids_missing_shares = [
                                uid
                                for uid, _ in folder_records
                                if isinstance(rec_cache.get(uid), dict)
                                and "shares" not in rec_cache[uid]
                            ]
                            if uids_missing_shares:
                                try:
                                    api = keeper_api_module()
                                    get_shares_fn = getattr(api, "get_record_shares", None)
                                    if callable(get_shares_fn):
                                        from keeper_manifest.providers._commander_handlers import (
                                            pam_core as _pam_core_mod,
                                        )

                                        _pam_core_mod.pace_before_commander_api()
                                        get_shares_fn(active_params, uids_missing_shares)
                                        prebatched_for_folder = frozenset(uids_missing_shares)
                                except CapabilityError:
                                    raise
                                except Exception as exc:
                                    raise CapabilityError.from_command(
                                        family="pam-environment.v1",
                                        command="get --format json",
                                        exc=exc,
                                        reason=(
                                            f"in-process keeper get failed: "
                                            f"{type(exc).__name__}: {exc}"
                                        ),
                                        next_action="inspect the Commander output above and retry",
                                    ) from exc

                    self._set_provider_attr("_active_prebatched_share_uids", prebatched_for_folder)
                    try:
                        for keeper_uid, listing_entry in folder_records:
                            # Capture revision before reading the record body.
                            cached_revision = (
                                _cached_record_revision(active_params, keeper_uid)
                                if active_params is not None
                                and not bool(self._get_provider_attr("_service_mode"))
                                else None
                            )
                            item_payload = self._run_cmd(["get", keeper_uid, "--format", "json"])
                            item = _load_json(item_payload, command="get --format json")
                            if not isinstance(item, dict):
                                raise CapabilityError.from_command(
                                    family="pam-environment.v1",
                                    command="get --format json",
                                    reason=(
                                        "Commander returned non-object JSON from `get --format json`"
                                    ),
                                    next_action=(
                                        "upgrade Commander to >= 18.0 or check that the record UID "
                                        "is correct"
                                    ),
                                )
                            record = _record_from_get(item, listing_entry=listing_entry)
                            if record is not None:
                                owners_map = (
                                    getattr(active_params, "record_owner_cache", None)
                                    if active_params is not None
                                    else None
                                )
                                if isinstance(owners_map, Mapping):
                                    from dataclasses import replace  # noqa: PLC0415

                                    owner_verified = (
                                        getattr(owners_map.get(keeper_uid), "owner", None) is True
                                    )
                                    record = replace(
                                        record,
                                        owned=owner_verified,
                                        revision=cached_revision,
                                        payload={
                                            **record.payload,
                                            "_vault_owner_verified": owner_verified,
                                        },
                                    )
                                elif cached_revision is not None:
                                    from dataclasses import replace  # noqa: PLC0415

                                    record = replace(record, revision=cached_revision)
                                records.append(record)
                    finally:
                        self._set_provider_attr("_active_prebatched_share_uids", frozenset())
            if _manifest_source_is_vault(self._get_manifest_source()):
                known_types = _known_vault_types(source)
                records = [
                    r
                    for r in records
                    if normalize_vault_record_type(r.resource_type) in known_types
                ]
            elif (config_record := self._synthetic_reference_configuration_record()) is not None:
                existing_idx = next(
                    (
                        idx
                        for idx, rec in enumerate(records)
                        if rec.keeper_uid == config_record.keeper_uid
                    ),
                    None,
                )
                if existing_idx is None:
                    owners_map = (
                        getattr(active_params, "record_owner_cache", None)
                        if active_params is not None
                        else None
                    )
                    if isinstance(owners_map, Mapping):
                        from dataclasses import replace  # noqa: PLC0415

                        owner_verified = (
                            getattr(owners_map.get(config_record.keeper_uid), "owner", None) is True
                        )
                        config_record = replace(
                            config_record,
                            owned=owner_verified,
                            payload={
                                **config_record.payload,
                                "_vault_owner_verified": owner_verified,
                            },
                        )
                    records.append(config_record)
                else:
                    from dataclasses import replace  # noqa: PLC0415

                    existing = records[existing_idx]
                    merged_payload = dict(config_record.payload)
                    if "_vault_owner_verified" in existing.payload:
                        merged_payload["_vault_owner_verified"] = existing.payload[
                            "_vault_owner_verified"
                        ]
                    records[existing_idx] = replace(
                        existing,
                        title=config_record.title,
                        resource_type=config_record.resource_type,
                        folder_uid=existing.folder_uid or config_record.folder_uid,
                        payload=merged_payload,
                        marker=existing.marker if existing.marker else config_record.marker,
                        owned=existing.owned,
                    )
            # Inject LiveRecords for pam_configurations with mode=reference_existing + keeper_uid.
            # These do not require a gateway scaffolding pass - the UID is provided directly.
            existing_config_uids = {r.keeper_uid for r in records}
            existing_uid_refs = {(r.marker or {}).get("uid_ref") for r in records if r.marker}
            for ref_rec in self._keeper_uid_reference_pam_config_records():
                ref_marker_uid = (ref_rec.marker or {}).get("uid_ref")
                if (
                    ref_rec.keeper_uid not in existing_config_uids
                    and ref_marker_uid not in existing_uid_refs
                ):
                    records.append(ref_rec)
                    existing_config_uids.add(ref_rec.keeper_uid)
                    if ref_marker_uid:
                        existing_uid_refs.add(ref_marker_uid)
            if any(r.resource_type == "pamRemoteBrowser" for r in records):
                cached = self._get_cached_keeper_params()
                if not _has_non_empty_session_token(cached) and (
                    cached is not None or self._manifest_has_resource_entries()
                ):
                    try:
                        if cached is not None:
                            self._refresh_tokenless_keeper_params()
                        else:
                            self._get_keeper_params()
                    except CapabilityError:
                        if cached is not None:
                            raise
                        # Subprocess-only discover remains valid; TunnelDAG merge is best-effort.
                if self._get_cached_keeper_params() is not None:
                    self._enrich_pam_remote_browser_dag_options(records)
            self._enrich_pam_user_rotation_settings(records)
            return records

    def _discover_trashed_records_in_process(
        self,
        params: Any,
        *,
        is_primary_marker_label: Any,
        decode_marker: Any,
    ) -> list[dict[str, Any]] | None:
        """Read decrypted Trash entries via Commander's ``TrashMixin`` (no 100-char truncation)."""
        try:
            record_mod = commander_module("keepercommander.commands.record")
            trash_mixin = getattr(record_mod, "TrashMixin", None)
            if trash_mixin is None:
                return None
            deleted = trash_mixin.get_deleted_records(params)
            orphaned = trash_mixin.get_orphaned_records(params)
            shared_folders = trash_mixin.get_shared_folders(params)
        except (
            CapabilityError,
            AttributeError,
            KeyError,
            OSError,
            RuntimeError,
            TypeError,
            ValueError,
        ):
            return None
        validated = _discover_trashed_records_in_process_fallback_guard(
            deleted, orphaned, shared_folders
        )
        if validated is None:
            return None
        deleted_map, orphaned_map, sf_records = validated
        rows: list[dict[str, Any]] = []
        seen_uids: set[str] = set()
        for status_label, cache in (
            ("Record", deleted_map),
            ("Share", orphaned_map),
            ("Folder", sf_records),
        ):
            for row in _trashed_rows_from_cache_map(
                cache,
                status=status_label,
                is_primary_marker_label=is_primary_marker_label,
                decode_marker=decode_marker,
            ):
                uid = row["keeper_uid"]
                if uid in seen_uids:
                    continue
                seen_uids.add(uid)
                rows.append(row)
        return rows

    def _discover_trashed_records(self) -> list[dict[str, Any]]:
        """Read Keeper Trash entries for missing managed uid_ref checks (fail-closed)."""
        from keeper_manifest.core.metadata import decode_marker, is_primary_marker_label

        get_attr = getattr(self, "_get_provider_attr", None)
        get_cached = getattr(self, "_get_cached_keeper_params", None)
        service_mode = bool(get_attr("_service_mode")) if callable(get_attr) else False
        run_cmd_attr = get_attr("_run_cmd") if callable(get_attr) else None
        active_params = (get_cached() if callable(get_cached) else None) or (
            get_attr("_last_in_process_params") if callable(get_attr) else None
        )
        if (
            active_params is not None
            and not service_mode
            and _is_default_run_cmd_fn(run_cmd_attr)
            and getattr(active_params, "session_token", None)
        ):
            in_process_rows = self._discover_trashed_records_in_process(
                active_params,
                is_primary_marker_label=is_primary_marker_label,
                decode_marker=decode_marker,
            )
            if in_process_rows is not None:
                return in_process_rows

        try:
            payload = self._run_cmd(["trash", "list", "--format", "json"])
            raw = _load_json(payload, command="trash list --format json")
        except CapabilityError as exc:
            safe_reason = str(redact(str(exc.reason or exc)))
            raise CapabilityError(
                reason=f"Commander Trash discovery failed: {safe_reason}",
                next_action=exc.next_action or "verify Commander Trash API access and retry",
            ) from exc
        except (OSError, TypeError, ValueError) as exc:
            safe_reason = str(redact(str(exc))) or type(exc).__name__
            raise CapabilityError(
                reason=f"Commander Trash discovery failed: {type(exc).__name__}: {safe_reason}",
                next_action="verify Commander Trash API access and retry",
            ) from exc
        items = _parse_trashed_list_payload(raw)
        rows: list[dict[str, Any]] = []
        for entry in items:
            row = _normalize_trashed_row(
                entry,
                is_primary_marker_label=is_primary_marker_label,
                decode_marker=decode_marker,
            )
            if row is not None:
                rows.append(row)
        return rows

    def discover_trashed_records(self) -> list[dict[str, Any]]:
        """Return verified Keeper Trash entries; raise ``CapabilityError`` if unavailable."""
        return self._discover_trashed_records()

    def _discover_vault_root(self, source: Mapping[str, Any]) -> list[LiveRecord]:
        """Discover declared vault records that live directly in the vault root."""
        from dataclasses import replace  # noqa: PLC0415

        from keeper_manifest.providers._commander_mixins.adoption import (  # noqa: PLC0415
            root_records,
        )

        known_types = _known_vault_types(source)

        def read() -> list[LiveRecord]:
            params = self._get_keeper_params()
            keeper_api_module().sync_down(params)
            return root_records(params)

        return [
            replace(row, payload={**row.payload, "_vault_owner_verified": row.owned})
            for row in self._with_keeper_session_refresh(read)
            if normalize_vault_record_type(row.resource_type) in known_types
        ]

    def discover_managed_companies(self) -> list[dict[str, Any]]:
        """Load managed companies via in-process ``api.query_enterprise`` (MSP admin)."""
        try:
            # Probe the parent package first: the historical code used
            # ``from keepercommander import api`` whose failure mode keyed
            # off the top-level package import.
            commander_module("keepercommander")
            api = keeper_api_module()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="pam-environment.v1",
                exc=exc,
                reason=f"MSP discover requires keepercommander: {exc.reason}",
                next_action="pip install 'keepercommander>=18.0.0,<19'",
            ) from exc

        def _run_discover() -> list[dict[str, Any]]:
            params = self._get_keeper_params()
            api.query_enterprise(params)
            ent = getattr(params, "enterprise", None) or {}
            raw = ent.get("managed_companies")
            if not isinstance(raw, list):
                return []
            rows: list[dict[str, Any]] = []
            for mc in raw:
                if not isinstance(mc, dict):
                    continue
                try:
                    rows.append(_commander_mc_dict_to_sdk_row(mc))
                except (KeyError, TypeError, ValueError):
                    continue
            rows.sort(key=lambda r: str(r["name"]).casefold())
            from keeper_manifest.providers._commander.msp_ownership import (  # noqa: PLC0415
                apply_msp_markers,
            )

            if not getattr(params, "record_cache", None) and getattr(params, "session_token", None):
                # Ownership notes live in the vault, which an enterprise query does not load.
                api.sync_down(params)
            return apply_msp_markers(rows, params)

        @translates_commander_errors(
            action_name="MSP managed-company discover",
            family="pam-environment.v1",
            next_action="ensure MSP admin session; run `keeper msp-down` then retry",
        )
        def _execute_discover() -> list[dict[str, Any]]:
            return self._with_keeper_session_refresh(_run_discover)

        return _execute_discover()

    def discover_ksm_state(self) -> dict[str, list[dict[str, Any]]]:
        """Load SDK-owned KSM applications from Commander app-list output."""
        source = self._get_manifest_source() or {}
        target_mc = (
            source.get("target_mc")
            if isinstance(source, Mapping)
            else getattr(source, "target_mc", None)
        )
        if target_mc is not None:
            from keeper_manifest.providers._commander_handlers.ksm import (
                assert_isolated_mc_ksm_session,
            )

            try:
                parent_params = self._get_keeper_params()
            except Exception:  # noqa: BLE001
                parent_params = None

            def _scoped(mc_params: Any) -> dict[str, list[dict[str, Any]]]:
                assert_isolated_mc_ksm_session(target_mc, parent_params, mc_params)
                prev_get = self._get_keeper_params
                self._get_keeper_params = lambda: mc_params
                try:
                    return self._discover_ksm_state_inner()
                finally:
                    self._get_keeper_params = prev_get

            return self._with_mc_context(target_mc, _scoped)
        return self._discover_ksm_state_inner()

    def _discover_ksm_state_inner(self) -> dict[str, list[dict[str, Any]]]:
        state: dict[str, list[dict[str, Any]]] = {block: [] for block in _KSM_BLOCKS}
        rows = self._ksm_app_rows()
        manifest_name = self._get_manifest_name()
        for row in rows:
            app_uid = row.get("app_uid") or ""
            if not app_uid:
                continue
            marker = self._ksm_app_marker(app_uid)
            if not marker:
                continue
            if marker.get("resource_type") != _KSM_APP_RESOURCE_TYPE:
                continue
            if manifest_name and marker.get("manifest") != manifest_name:
                continue
            uid_ref = marker.get("uid_ref")
            if not isinstance(uid_ref, str) or not uid_ref:
                continue
            title = row.get("app_title") or uid_ref
            state["apps"].append(
                {
                    "uid_ref": uid_ref,
                    "name": title,
                    "keeper_uid": app_uid,
                    "scopes": [],
                    "allowed_ips": [],
                }
            )
            state["record_shares"].extend(self._ksm_app_share_rows(app_uid, app_uid_ref=uid_ref))
        return state

    def discover_enterprise(self, *, mc_params: Any | None = None) -> dict[str, Any]:
        """Load enterprise nodes/users/roles/teams via Commander ``enterprise-info``.

        When ``mc_params`` is provided (typically by
        ``discover_enterprise_for_target_mc`` via ``_with_mc_context`` for
        ``keeper-enterprise.v1`` manifests with ``target_mc`` set), the
        in-process ``EnterpriseInfoCommand`` runs against the
        managed-company-scoped ``KeeperParams`` so plan-time discover
        sees the MC tenant's enterprise tree, not the MSP parent's.
        Without ``mc_params`` the call uses MSP-direct/cached params,
        preserving the legacy contract for non-target_mc paths.
        """

        def rows(args: list[str], *, command: str) -> list[dict[str, Any]]:
            # Pass ``mc_params`` only when set so legacy monkeypatched callers
            # (older tests + plain MSP-direct discover paths) keep their original
            # ``(args, *, command)`` signature contract. The transport mixin's
            # default ``mc_params=None`` resolves to ``self._get_keeper_params()``,
            # so omitting the kwarg is equivalent.
            if mc_params is not None:
                raw = self._run_enterprise_info_cmd(args, command=command, mc_params=mc_params)
            else:
                raw = self._run_enterprise_info_cmd(args, command=command)
            payload = _load_json(raw, command=command)
            if not isinstance(payload, list):
                raise CapabilityError.from_command(
                    family="pam-environment.v1",
                    command=command,
                    reason=f"Commander returned non-array JSON from `{command}`",
                    next_action="upgrade Commander to a version with enterprise-info JSON list output",
                )
            return [dict(row) for row in payload if isinstance(row, Mapping)]

        try:
            node_rows = rows(
                ["enterprise-info", "-n", "-v", "--format", "json"],
                command="enterprise-info -n -v --format json",
            )
            if not node_rows:
                raise CapabilityError.from_command(
                    family="pam-environment.v1",
                    command="enterprise-info -n -v --format json",
                    reason="Commander enterprise-info returned no node rows",
                    next_action="run `keeper enterprise-info -n -v --format json` and confirm admin access",
                )
            user_rows = rows(
                ["enterprise-info", "-u", "-v", "--format", "json"],
                command="enterprise-info -u -v --format json",
            )
            role_rows = rows(
                [
                    "enterprise-info",
                    "-r",
                    "-v",
                    "--format",
                    "json",
                    "--columns",
                    "visible_below,default_role,admin,node,user_count,users,team_count,teams",
                ],
                command="enterprise-info -r -v --format json",
            )
            team_rows = rows(
                [
                    "enterprise-info",
                    "-t",
                    "-v",
                    "--format",
                    "json",
                    "--columns",
                    "restricts,node,user_count,users,role_count,roles",
                ],
                command="enterprise-info -t -v --format json",
            )
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="pam-environment.v1",
                command="enterprise-info",
                exc=exc,
                reason=f"enterprise-info discover failed: {type(exc).__name__}: {exc}",
                next_action="ensure enterprise admin session; run `keeper enterprise-info` then retry",
            ) from exc

        alias_rows: list[dict[str, Any]] = []
        from keeper_manifest.providers._commander.enterprise import (
            _apply_enterprise_ownership_markers,
            _enterprise_aliases_from_params,
            _enterprise_role_enforcements_from_params,
            _enterprise_role_managed_nodes_and_privileges_from_params,
        )

        # Build a temporary users projection so aliases and ownership markers align.
        provisional = _enterprise_manifest_from_commander_rows(
            nodes=node_rows,
            users=user_rows,
            roles=role_rows,
            teams=team_rows,
        )
        try:
            params = mc_params if mc_params is not None else self._get_keeper_params()
        except (CapabilityError, OwnershipError):
            raise
        except Exception as exc:  # noqa: BLE001
            raise CapabilityError(
                reason=(
                    "Enterprise discovery could not acquire authenticated session params "
                    f"for ownership verification: {type(exc).__name__}: {exc}"
                ),
                next_action="verify authentication and re-run enterprise discovery",
            ) from exc
        if params is None:
            raise CapabilityError(
                reason=(
                    "Enterprise discovery requires authenticated session params for "
                    "ownership verification"
                ),
                next_action="verify authentication and re-run enterprise discovery",
            )
        try:
            alias_rows = _enterprise_aliases_from_params(
                params, users=list(provisional.get("users") or [])
            )
            # Mirror aliases onto users[].aliases for user-row NOOP/UPDATE diffs.
            aliases_by_user: dict[str, list[str]] = {}
            for alias in alias_rows:
                user_ref = str(alias.get("user_uid_ref") or "")
                email = str(alias.get("email") or "")
                if user_ref and email:
                    aliases_by_user.setdefault(user_ref, []).append(email)
            for user in provisional.get("users") or []:
                if not isinstance(user, dict):
                    continue
                uref = f"keeper-enterprise:users:{user.get('uid_ref')}"
                extras = aliases_by_user.get(uref) or []
                if extras:
                    user["aliases"] = sorted(set(extras))
            provisional["aliases"] = alias_rows

            role_enfs = _enterprise_role_enforcements_from_params(params)
            if role_enfs:
                enf_rows: list[dict[str, Any]] = []
                for role in provisional.get("roles") or []:
                    if not isinstance(role, dict):
                        continue
                    k_uid = str(role.get("keeper_uid") or "")
                    u_ref = str(role.get("uid_ref") or "")
                    matched_enfs = role_enfs.get(k_uid) or role_enfs.get(u_ref)
                    if matched_enfs:
                        role["enforcements"] = dict(matched_enfs)
                        if u_ref:
                            enf_rows.append(
                                {
                                    "uid_ref": f"enforcement.{u_ref}",
                                    "role_uid_ref": f"keeper-enterprise:roles:{u_ref}",
                                    "enforcements": dict(matched_enfs),
                                }
                            )
                if enf_rows:
                    provisional["enforcements"] = enf_rows
            role_admin_attrs = _enterprise_role_managed_nodes_and_privileges_from_params(params)
            if role_admin_attrs:
                for role in provisional.get("roles") or []:
                    if not isinstance(role, dict):
                        continue
                    k_uid = str(role.get("keeper_uid") or "")
                    u_ref = str(role.get("uid_ref") or "")
                    matched_admin = role_admin_attrs.get(k_uid) or role_admin_attrs.get(u_ref)
                    if matched_admin:
                        if "managed_node_uid_refs" in matched_admin:
                            role["managed_node_uid_refs"] = list(
                                matched_admin["managed_node_uid_refs"]
                            )
                        if "cascade_node_management" in matched_admin:
                            role["cascade_node_management"] = bool(
                                matched_admin["cascade_node_management"]
                            )
                        if "privileges" in matched_admin:
                            role["privileges"] = list(matched_admin["privileges"])
                        for meta_key in (
                            "_privileges_by_managed_node",
                            "_cascade_by_managed_node",
                            "_has_heterogeneous_privileges",
                            "_has_heterogeneous_cascade",
                        ):
                            if meta_key in matched_admin:
                                role[meta_key] = matched_admin[meta_key]
        except (CapabilityError, OwnershipError):
            raise
        except (AttributeError, TypeError, ValueError):
            pass

        manifest_name = str(self._get_manifest_name() or "keeper-enterprise")
        # PY-11: Cold CLI `plan --allow-delete` only queries enterprise state and
        # leaves `params.record_cache` empty, so `_load_enterprise_ownership_index`
        # cannot see its own vault sidecar (`km_sidecar_index::enterprise::...`).
        # Hydrate `record_cache` once on live authenticated sessions before reading
        # ownership markers.
        if not getattr(params, "record_cache", None) and getattr(params, "session_token", None):
            try:
                _kc_api = keeper_api_module()

                _kc_api.sync_down(params)
            except Exception as exc:  # noqa: BLE001
                raise CapabilityError(
                    reason=(
                        "Enterprise discovery failed to hydrate native vault "
                        f"sidecar cache: {type(exc).__name__}: {exc}"
                    ),
                    next_action="verify vault connectivity and re-run enterprise discovery",
                ) from exc
        # Ownership-authority failures MUST propagate (never fall back to unmarked inventory).
        _apply_enterprise_ownership_markers(provisional, params, manifest_name)
        return provisional

    def discover_enterprise_for_target_mc(
        self,
        target_mc: str | int | None,
        *,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Discover enterprise tree, optionally inside a managed-company switch context.

        See the wrapper mixin docstring for the full target_mc framing
        contract; behaviour is unchanged from the historical mixin.
        """
        if target_mc and not dry_run:
            return self._with_mc_context(
                target_mc,
                lambda mc_params: self._discover_enterprise(mc_params=mc_params),
            )
        return self._discover_enterprise()

    # ── LIVE READBACK ENRICHMENT ──────────────────────────────────────────────────
    def enrich_pam_remote_browser_dag_options(self, records: list[LiveRecord]) -> None:
        """Merge DAG ``allowedSettings`` into discovered RBI ``pam_settings.options``.

        Commander's ``pam rbi edit --remote-browser-isolation`` persists the RBI
        toggle on the resource vertex as ``allowedSettings.connections``; session
        recording uses ``allowedSettings.sessionRecording``. When an in-process
        ``KeeperParams`` session exists (for example after apply), map those
        tri-states back onto manifest-shaped ``pam_settings.options`` so smoke
        verify and re-plan can see post-tuning state without direct DAG writes
        from the SDK. ``discover`` may call ``_get_keeper_params`` once when RBI
        records are present and ``manifest_source`` lists resources so
        ``pam_configuration_uid_ref`` can resolve for TunnelDAG.
        """
        if not any(live.resource_type == "pamRemoteBrowser" for live in records):
            return
        try:
            # Historical ``from ... import`` raised ImportError both for a
            # missing module and a missing attribute; the facade raises
            # CapabilityError for both, so the best-effort skip is preserved.
            from keeper_manifest.providers._commander_handlers import (
                pam_core as _pam_core_mod,
            )

            get_keeper_tokens = _pam_core_mod.tunnel_get_keeper_tokens()
            tunnel_dag_cls = tunnel_dag_class()
        except CapabilityError:
            return
        params = self._get_cached_keeper_params()
        if params is None:
            return
        session_token = getattr(params, "session_token", None)
        if not isinstance(session_token, str) or not session_token.strip():
            raise CapabilityError(
                reason=redact(
                    "remote browser DAG enrichment requires a non-empty Keeper session token"
                ),
                next_action=(
                    "authenticate the Commander session before discovering pamRemoteBrowser records"
                ),
            )
        encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(
            params
        )
        tdag_cache: dict[str, Any] = {}
        for live in records:
            if live.resource_type != "pamRemoteBrowser":
                continue
            cfg_uid = self._resolve_pam_configuration_keeper_uid(live, records)
            if not cfg_uid:
                continue
            if cfg_uid not in tdag_cache:
                tdag_cache[cfg_uid] = tunnel_dag_cls(
                    params,
                    encrypted_session_token,
                    encrypted_transmission_key,
                    cfg_uid,
                    transmission_key=transmission_key,
                )
            tdag = tdag_cache[cfg_uid]
            if tdag is None or not getattr(tdag.linking_dag, "has_graph", False):
                continue
            rid = str(live.keeper_uid)
            connections = tdag.get_resource_setting(rid, "allowedSettings", "connections")
            session_rec = tdag.get_resource_setting(rid, "allowedSettings", "sessionRecording")
            ps = live.payload.setdefault("pam_settings", {})
            _merge_rbi_dag_options_into_pam_settings(
                ps, connections=connections, session_recording=session_rec
            )

    def enrich_pam_user_rotation_settings(self, records: list[LiveRecord]) -> None:
        """Attach Commander rotation readback to discovered nested ``pamUser`` rows."""
        source = _manifest_source_dict(self._get_manifest_source())
        targets = _nested_rotation_user_targets(source)
        if not targets.refs and not targets.titles:
            return

        for live in records:
            if live.resource_type != "pamUser":
                continue
            marker_ref = None
            if isinstance(live.marker, dict):
                marker_ref = live.marker.get("uid_ref")
            if marker_ref not in targets.refs and live.title not in targets.titles:
                continue
            rotation_settings = self._get_pam_rotation_state(str(live.keeper_uid))
            if rotation_settings:
                live.payload["rotation_settings"] = rotation_settings

    def enrich_pam_profile_links(self, records: list[LiveRecord]) -> None:
        """Attach linked router-side ``RFT_PAM_PROFILE`` UIDs onto PAM live records."""
        pam_types = frozenset(
            {"pamDatabase", "pamDirectory", "pamMachine", "pamUser", "pamRemoteBrowser"}
        )
        if not any(live.resource_type in pam_types for live in records):
            return
        try:
            from keeper_manifest.providers._commander_handlers import (
                pam_core as _pam_core_mod,
            )

            get_keeper_tokens = _pam_core_mod.tunnel_get_keeper_tokens()
            tunnel_dag_cls = tunnel_dag_class()
        except CapabilityError:
            return
        params = self._get_cached_keeper_params()
        if params is None:
            return
        session_token = getattr(params, "session_token", None)
        if not isinstance(session_token, str) or not session_token.strip():
            return
        encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(
            params
        )
        tdag_cache: dict[str, Any] = {}
        for live in records:
            if live.resource_type not in pam_types:
                continue
            cfg_uid = self._resolve_pam_configuration_keeper_uid(live, records)
            if not cfg_uid:
                continue
            if cfg_uid not in tdag_cache:
                tdag_cache[cfg_uid] = tunnel_dag_cls(
                    params,
                    encrypted_session_token,
                    encrypted_transmission_key,
                    cfg_uid,
                    transmission_key=transmission_key,
                )
            tdag = tdag_cache[cfg_uid]
            get_profile_uid_fn = getattr(tdag, "get_profile_uid", None)
            if tdag is None or not callable(get_profile_uid_fn):
                continue
            if not getattr(getattr(tdag, "linking_dag", None), "has_graph", False):
                continue
            profile_uid = get_profile_uid_fn(str(live.keeper_uid))
            if isinstance(profile_uid, str) and profile_uid:
                live.payload["pam_profile_uid_ref"] = profile_uid

    def get_pam_rotation_state(self, uid: str) -> dict[str, Any]:
        """Return Commander rotation settings for a PAM user record."""
        try:
            reject_leading_dash(uid, label="record_uid")
        except ValueError as exc:
            raise CapabilityError.from_command(
                family="keeper-pam.v1",
                command="pam rotation info",
                reason=f"unsafe PAM rotation record_uid: {exc}",
                next_action="pass a valid non-flag PAM record UID",
            ) from exc
        if not uid or any(
            ch.isspace()
            or ord(ch) < 32
            or 0x7F <= ord(ch) <= 0x9F
            or unicodedata.category(ch) in {"Cc", "Cf", "Zs", "Zl", "Zp"}
            for ch in uid
        ):
            raise CapabilityError.from_command(
                family="keeper-pam.v1",
                command="pam rotation info",
                reason="unsafe PAM rotation record_uid: must be non-empty without whitespace or control characters",
                next_action="pass a valid non-flag PAM record UID",
            )
        if not self._supports_rotation_info_json():
            return {}
        raw = self._run_cmd(["pam", "rotation", "info", "--record-uid", uid, "--format", "json"])
        data = _load_json(raw, command="pam rotation info --record-uid <uid> --format json")
        return _rotation_settings_from_readback(data, uid=uid)

    def check_tenant_bindings(self, manifest: Any = None) -> list[str]:
        """Stage-5 online checks: verify every declared binding resolves.

        See the wrapper mixin docstring for the full stage-5 contract;
        behaviour is unchanged from the historical mixin.
        """

        def _as_list(value: Any, attr: str) -> list[Any]:
            if value is None:
                return []
            if hasattr(value, attr):
                return list(getattr(value, attr))
            if isinstance(value, dict):
                return list(value.get(attr) or [])
            return []

        source: Any = manifest if manifest is not None else self._get_manifest_source()
        gateways = _as_list(source, "gateways")
        pam_configs = _as_list(source, "pam_configurations")

        def _get(item: Any, key: str) -> Any:
            if hasattr(item, key):
                return getattr(item, key)
            if isinstance(item, dict):
                return item.get(key)
            return None

        if not gateways and not pam_configs:
            return []

        try:
            gateway_rows = self._pam_gateway_rows()
        except (CapabilityError, OSError) as exc:
            return [f"could not list tenant gateways: {exc}"]
        try:
            config_rows = self._pam_config_rows()
        except (CapabilityError, OSError) as exc:
            return [f"could not list tenant PAM configurations: {exc}"]

        gateway_uid_by_ref: dict[str, str] = {}
        gateway_row_by_ref: dict[str, dict[str, str]] = {}
        issues: list[str] = []

        for gateway in gateways:
            mode = _get(gateway, "mode") or "reference_existing"
            name = _get(gateway, "name") or ""
            uid_ref = _get(gateway, "uid_ref") or ""
            keeper_uid = _get(gateway, "keeper_uid") or ""
            if mode != "reference_existing":
                continue
            if keeper_uid:
                # UID-based bypass for cross-enterprise gateways that are invisible
                # to the authenticating user's pam gateway list (BUG-34).
                try:
                    row = _resolve_live_gateway_row(
                        gateway_rows,
                        gateway_uid=str(keeper_uid),
                        label="gateway",
                    )
                except OwnershipError as exc:
                    issues.append(exc.reason)
                    continue
                if row is not None:
                    gateway_uid_by_ref[uid_ref] = row["gateway_uid"]
                    gateway_row_by_ref[uid_ref] = row
                else:
                    # Not in pam gateway list (cross-enterprise) - store the declared
                    # UID directly so downstream config associations still work.
                    gateway_uid_by_ref[uid_ref] = str(keeper_uid)
                continue
            try:
                row = _resolve_live_gateway_row(
                    gateway_rows,
                    gateway_name=str(name),
                    label="gateway",
                )
            except OwnershipError as exc:
                issues.append(exc.reason)
                continue
            if row is None:
                issues.append(
                    f"gateway '{name}' (uid_ref={uid_ref}) not found on tenant; "
                    "check the enterprise's `pam gateway list --format json` output"
                )
                continue
            gateway_uid_by_ref[uid_ref] = row["gateway_uid"]
            gateway_row_by_ref[uid_ref] = row
            declared_app = _get(gateway, "ksm_application_name")
            if declared_app:
                actual_app, binding_issue = self._gateway_bound_app_name(row)
                if actual_app and declared_app != actual_app:
                    issues.append(
                        f"gateway '{name}' declares ksm_application_name='{declared_app}' "
                        f"but tenant has it bound to '{actual_app}'"
                    )
                elif binding_issue:
                    issues.append(
                        f"gateway '{name}' declares ksm_application_name='{declared_app}' "
                        f"but the tenant binding could not be verified: {binding_issue}"
                    )

        for config in pam_configs:
            title = _get(config, "title")
            uid_ref = _get(config, "uid_ref") or ""
            config_uid = str(_get(config, "keeper_uid") or "").strip()
            gateway_ref = _get(config, "gateway_uid_ref")
            if _get(config, "mode") == "reference_existing":
                if config_uid:
                    try:
                        ref_row = _resolve_live_config_row(
                            config_rows,
                            config_uid=config_uid,
                            label="pam_configuration",
                        )
                    except OwnershipError as exc:
                        issues.append(exc.reason)
                        continue
                    if ref_row is not None and gateway_ref:
                        linkage_issue = _check_pam_config_gateway_linkage(
                            ref_row,
                            gateway_row_by_ref.get(gateway_ref),
                            expected_gateway_uid=gateway_uid_by_ref.get(gateway_ref, ""),
                            config_label=str(title or config_uid),
                            gateway_ref=str(gateway_ref),
                        )
                        if linkage_issue:
                            issues.append(linkage_issue)
                continue  # pre-existing config provided via keeper_uid - not health-checked
            if not title and not config_uid:
                continue
            try:
                row = _resolve_live_config_row(
                    config_rows,
                    config_uid=config_uid,
                    config_name=str(title or ""),
                    label="pam_configuration",
                )
            except OwnershipError as exc:
                issues.append(exc.reason)
                continue
            if row is None:
                issues.append(
                    f"pam_configuration '{title}' (uid_ref={uid_ref}) not found on tenant; "
                    "declare a matching title or create the configuration in Keeper first"
                )
                continue
            if not row.get("shared_folder_uid"):
                issues.append(
                    f"pam_configuration '{title}' has no shared_folder on tenant - "
                    "apply cannot write resources without a bound shared folder"
                )
            if gateway_ref:
                linkage_issue = _check_pam_config_gateway_linkage(
                    row,
                    gateway_row_by_ref.get(gateway_ref),
                    expected_gateway_uid=gateway_uid_by_ref.get(gateway_ref, ""),
                    config_label=str(title or config_uid),
                    gateway_ref=str(gateway_ref),
                )
                if linkage_issue:
                    issues.append(linkage_issue)

        return issues
