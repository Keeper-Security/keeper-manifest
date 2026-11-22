"""Handler for ``keeper-ksm.v1`` Commander integration.

Private implementation module. Not a public API.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.metadata import (
    decode_marker,
    encode_marker,
)
from keeper_manifest.core.outcome_helpers import (
    noop_outcome,
    outcome,
    reason_conflict_outcome,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.ksm import (
    _ksm_app_record_uid,
    _ksm_change_bool,
    _ksm_change_name,
    _ksm_client_app_uid,
    _ksm_client_identifiers,
    _ksm_create_result_uid,
    _ksm_plan_changes,
    _ksm_share_keeper_uids,
    _ksm_upstream_gap_next_action,
    _looks_like_keeper_uid,
)
from keeper_manifest.providers._commander.msp import (
    _msp_plan_changes,
)
from keeper_manifest.providers._commander_cli_helpers import (
    _extract_marker_field,
    _load_json,
)
from keeper_manifest.providers._commander_facade import (
    keeper_api_module,
    keeper_utils_module,
    ksm_command_class,
)
from keeper_manifest.providers._commander_handlers._ksm_helpers import (
    _KSM_APP_LIST_AUTH_TOKENS,
    _KSM_DISCOVER_BLOCKS,
    _OTAT_URL_RE,
    _extract_otat_url,
    _ksm_allowed_ips_for_client,
    _ksm_app_list_error_is_empty_inventory,
    _ksm_build_client_edit_argv,
    _ksm_build_client_row_from_live_client,
    _ksm_build_client_rows_from_app_detail,
    _ksm_client_list_items,
    _ksm_client_merge_key,
    _ksm_detail_rows,
    _ksm_merge_client_rows,
    _ksm_secret_uid_from_share,
    _ksm_seed_app_uid_map_from_plan,
    _ksm_share_type_from_share,
    _ksm_string_list,
    _ksm_unlock_ip_for_client,
)
from keeper_manifest.providers.commander_cli import (
    _KSM_APP_RESOURCE_TYPE,
    _KSM_CLIENT_RESOURCE_TYPE,
    _KSM_CREATE_ONLY_UNSUPPORTED_REASON,
    _KSM_RECORD_SHARE_RESOURCE_TYPE,
    _MSP_MARKER_UNSUPPORTED_REASON,
    ConflictError,
    _ref_leaf,
)
from keeper_manifest.secrets.ksm import ksm_client_add_kwargs, ksm_client_token_summary

if TYPE_CHECKING:
    from keeper_manifest.core.models_ksm import KsmManifestV1


def _ksm_command() -> Any:
    """Return Commander's ``KSMCommand`` class via the typed facade."""
    return ksm_command_class()


def _commander_api_or_none() -> Any:
    """Return ``keepercommander.api`` or ``None`` when unavailable."""
    try:
        return keeper_api_module()
    except CapabilityError:
        return None


RunCommander = Callable[[list[str]], str]
GetKeeperParams = Callable[[], Any]
SessionRefresh = Callable[[Callable[[], Any]], Any]
McContext = Callable[[Any, Callable[[Any], Any]], Any]
VaultRecordRef = Callable[[str], Any]
WriteMarker = Callable[[str, Any], Any]
ResolveRecordRef = Callable[[str], str]
GetManifestSource = Callable[[], Any]
GetManifestName = Callable[[], Any]
GetAppRowsCache = Callable[[], "list[dict[str, str]] | None"]
SetAppRowsCache = Callable[["list[dict[str, str]] | None"], None]
HasAppRowsCache = Callable[[], bool]
AppRows = Callable[[], "list[dict[str, str]]"]
AppShareRows = Callable[[str, str], "list[dict[str, Any]]"]
EnsureCommanderVersion = Callable[[], None]
ThrottleOtat = Callable[[], None]
SupportsTokenAdd = Callable[[], bool]
UtcTimestamp = Callable[[], str]


class KsmHandler:
    """Commander discover/apply for the ``keeper-ksm.v1`` resource family.

    All provider touchpoints (transport, vault markers, sharing resolution,
    MSP MC context, and the per-provider app-rows cache) are injected as
    callables so per-provider semantics - including monkeypatched test
    overrides on the provider - stay identical to the historical mixin.
    """

    def __init__(
        self,
        *,
        run_cmd: RunCommander,
        get_keeper_params: GetKeeperParams,
        with_keeper_session_refresh: SessionRefresh,
        with_mc_context: McContext,
        vault_record_ref_for_uid: VaultRecordRef,
        write_marker: WriteMarker,
        sharing_resolve_record_ref: ResolveRecordRef,
        get_manifest_source: GetManifestSource,
        get_manifest_name: GetManifestName,
        get_app_rows_cache: GetAppRowsCache,
        set_app_rows_cache: SetAppRowsCache,
        has_app_rows_cache: HasAppRowsCache,
        app_rows: AppRows,
        app_share_rows: AppShareRows,
        ensure_keepercommander_version_for_apply: EnsureCommanderVersion,
        throttle_otat_request_rate: ThrottleOtat,
        supports_secrets_manager_token_add: SupportsTokenAdd,
        utc_timestamp: UtcTimestamp,
    ) -> None:
        self._run_cmd = run_cmd
        self._get_keeper_params = get_keeper_params
        self._with_keeper_session_refresh = with_keeper_session_refresh
        self._with_mc_context = with_mc_context
        self._vault_record_ref_for_uid = vault_record_ref_for_uid
        self._write_marker = write_marker
        self._sharing_resolve_record_ref = sharing_resolve_record_ref
        self._get_manifest_source = get_manifest_source
        self._get_manifest_name = get_manifest_name
        self._get_app_rows_cache = get_app_rows_cache
        self._set_app_rows_cache = set_app_rows_cache
        self._has_app_rows_cache = has_app_rows_cache
        self._app_rows = app_rows
        self._app_share_rows = app_share_rows
        self._ensure_keepercommander_version_for_apply = ensure_keepercommander_version_for_apply
        self._throttle_otat_request_rate = throttle_otat_request_rate
        self._supports_secrets_manager_token_add = supports_secrets_manager_token_add
        self._utc_timestamp = utc_timestamp
        self._in_mc_scope: bool = False
        self._ksm_sidecar_markers_cache: dict[str, dict[str, Any]] | None = None

    def _resolve_target_mc(self, manifest: Any = None) -> str | int | None:
        if manifest is not None:
            mc = (
                manifest.get("target_mc")
                if isinstance(manifest, Mapping)
                else getattr(manifest, "target_mc", None)
            )
            if mc is not None:
                return mc
        source = self._get_manifest_source()
        if source is None:
            return None
        if isinstance(source, Mapping):
            return source.get("target_mc")
        return getattr(source, "target_mc", None)

    def _run_in_mc_if_needed(
        self, target_mc: str | int | None, fn: Callable[[], Any]
    ) -> Any:
        if target_mc is None or self._in_mc_scope:
            return fn()

        def _scoped(mc_params: Any) -> Any:
            prev_get = self._get_keeper_params
            prev_in_mc = self._in_mc_scope
            prev_sidecar_cache = self._ksm_sidecar_markers_cache
            self._get_keeper_params = lambda: mc_params
            self._in_mc_scope = True
            self._ksm_sidecar_markers_cache = None
            self._set_app_rows_cache(None)
            try:
                return fn()
            finally:
                self._get_keeper_params = prev_get
                self._in_mc_scope = prev_in_mc
                self._ksm_sidecar_markers_cache = prev_sidecar_cache
                self._set_app_rows_cache(None)

        return self._with_mc_context(target_mc, _scoped)

    def _ksm_sidecar_title(self) -> str:
        manifest_name = str(self._get_manifest_name() or "keeper-ksm").strip() or "keeper-ksm"
        return f"km_sidecar_index::ksm::{manifest_name}"

    def _load_ksm_sidecar_markers(self) -> dict[str, dict[str, Any]]:
        if self._ksm_sidecar_markers_cache is not None:
            return self._ksm_sidecar_markers_cache
        markers: dict[str, dict[str, Any]] = {}
        try:
            params = self._get_keeper_params()
            record_cache = getattr(params, "record_cache", None)
            if isinstance(record_cache, dict):
                title = self._ksm_sidecar_title()
                for rec in record_cache.values():
                    if not isinstance(rec, dict):
                        continue
                    raw = rec.get("data_unencrypted")
                    if not raw:
                        continue
                    try:
                        data = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
                    except Exception:  # noqa: BLE001
                        continue
                    if not isinstance(data, dict) or data.get("title") != title:
                        continue
                    notes = data.get("notes")
                    if isinstance(notes, str) and notes.strip():
                        parsed = json.loads(notes)
                        if isinstance(parsed, dict) and isinstance(parsed.get("apps"), dict):
                            markers = {
                                str(k): dict(v)
                                for k, v in parsed["apps"].items()
                                if isinstance(v, dict)
                            }
                            break
        except Exception:  # noqa: BLE001
            markers = {}
        self._ksm_sidecar_markers_cache = markers
        return markers

    def _persist_ksm_sidecar_marker(
        self, app_uid: str, marker: dict[str, Any] | None
    ) -> bool:
        """Persist or remove a KSM app ownership marker in an admin-vault sidecar note.

        Used when Commander's ``ApplicationRecord`` cannot carry custom fields
        inline so ``marker_written=True`` and ``--allow-delete`` ownership
        checks still work reliably across applies.
        """
        markers = dict(self._load_ksm_sidecar_markers())
        if marker is None:
            markers.pop(app_uid, None)
        else:
            markers[app_uid] = dict(marker)
        self._ksm_sidecar_markers_cache = markers
        payload = json.dumps(
            {
                "kind": "km_sidecar_index",
                "family": "keeper-ksm.v1",
                "manifest": str(self._get_manifest_name() or "keeper-ksm"),
                "apps": markers,
            },
            sort_keys=True,
        )
        title = self._ksm_sidecar_title()
        try:
            params = self._get_keeper_params()
            record_cache = getattr(params, "record_cache", None)
            commander_api = _commander_api_or_none()
            from keepercommander import record_management, vault  # type: ignore[import-not-found]
        except Exception:  # noqa: BLE001
            return False

        existing_uid: str | None = None
        if isinstance(record_cache, dict):
            for uid, rec in record_cache.items():
                if not isinstance(rec, dict):
                    continue
                raw = rec.get("data_unencrypted")
                if not raw:
                    continue
                try:
                    data = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
                except Exception:  # noqa: BLE001
                    continue
                if isinstance(data, dict) and data.get("title") == title:
                    existing_uid = str(uid)
                    break

        try:
            if existing_uid and hasattr(vault, "KeeperRecord") and hasattr(record_management, "update_record"):
                rec_obj = vault.KeeperRecord.load(params, existing_uid)
                if rec_obj is not None:
                    rec_obj.notes = payload
                    record_management.update_record(params, rec_obj)
                    if commander_api is not None and hasattr(commander_api, "sync_down"):
                        commander_api.sync_down(params)
                    return True
            if hasattr(vault, "TypedRecord") and hasattr(record_management, "add_record_to_folder"):
                note_rec = vault.TypedRecord()
                note_rec.type_name = "general"
                note_rec.title = title
                note_rec.notes = payload
                record_management.add_record_to_folder(params, note_rec)
                if commander_api is not None and hasattr(commander_api, "sync_down"):
                    commander_api.sync_down(params)
                return True
        except Exception:  # noqa: BLE001
            return False
        return False

    def discover_ksm_state(self) -> dict[str, list[dict[str, Any]]]:
        """Return live KSM apps, clients, and shares from Commander JSON readback."""
        target_mc = self._resolve_target_mc()
        return self._run_in_mc_if_needed(target_mc, self._discover_ksm_state_inner)

    def _discover_ksm_state_inner(self) -> dict[str, list[dict[str, Any]]]:
        state: dict[str, list[dict[str, Any]]] = {block: [] for block in _KSM_DISCOVER_BLOCKS}
        # Back-compat/reporting alias. ``compute_ksm_diff`` consumes
        # ``record_shares``; operators often ask for "shares".
        state["shares"] = []
        desired = self._ksm_desired_indexes()
        app_refs_by_uid: dict[str, str] = {}
        app_refs_by_name: dict[str, str] = {}
        app_markers_by_ref: dict[str, dict[str, Any]] = {}

        for row in self._app_rows():
            app_uid = str(row.get("app_uid") or "")
            app_name = str(row.get("app_title") or row.get("app_name") or "").strip()
            if not app_uid:
                continue

            marker = self.ksm_app_marker(app_uid) or {}
            uid_ref = self._ksm_uid_ref_for_live_app(
                app_uid=app_uid,
                app_name=app_name,
                marker=marker,
                desired=desired,
            )
            app_uid_ref = f"keeper-ksm:apps:{uid_ref}"
            app_refs_by_uid[app_uid] = app_uid_ref
            if app_name:
                app_refs_by_name[app_name.casefold()] = app_uid_ref
            app_entry: dict[str, Any] = {
                "uid_ref": uid_ref,
                "name": app_name or uid_ref,
                "keeper_uid": app_uid,
                "scopes": [],
                "allowed_ips": [],
            }
            if marker:
                app_entry["marker"] = dict(marker)
                app_markers_by_ref[app_uid_ref] = dict(marker)
            state["apps"].append(app_entry)

            detail = self.ksm_app_detail(app_uid)
            if detail:
                client_rows, share_rows, summary_rows = self._ksm_rows_from_app_detail(
                    detail,
                    app_uid=app_uid,
                    app_uid_ref=app_uid_ref,
                    desired=desired,
                )
                state["clients"].extend(client_rows)
                if not share_rows:
                    share_rows = self._app_share_rows(app_uid, uid_ref)
                if marker:
                    for share_row in share_rows:
                        share_row["marker"] = dict(marker)
                state["record_shares"].extend(share_rows)
                state["shares"].extend(summary_rows)
            else:
                fallback_shares = self._app_share_rows(app_uid, uid_ref)
                if marker:
                    for share_row in fallback_shares:
                        share_row["marker"] = dict(marker)
                state["record_shares"].extend(fallback_shares)
        state["clients"] = _ksm_merge_client_rows(
            [
                *state["clients"],
                *self._ksm_client_rows_from_client_list(
                    app_refs_by_uid=app_refs_by_uid,
                    app_refs_by_name=app_refs_by_name,
                    desired=desired,
                ),
            ]
        )
        for client_row in state["clients"]:
            app_mk = app_markers_by_ref.get(str(client_row.get("app_uid_ref") or ""))
            if app_mk:
                client_row["marker"] = dict(app_mk)
        return state

    def _ksm_desired_indexes(self) -> dict[str, Any]:
        """Index desired KSM rows so live readback can match by app/client name."""
        source = self._get_manifest_source() or {}
        if hasattr(source, "model_dump"):
            source = source.model_dump(mode="python", exclude_none=True, by_alias=True)
        if not isinstance(source, Mapping):
            source = {}

        apps_by_name: dict[str, str] = {}
        desired_clients: dict[tuple[str, str], dict[str, Any]] = {}
        for item in source.get("apps") or []:
            if not isinstance(item, Mapping):
                continue
            uid_ref = str(item.get("uid_ref") or "").strip()
            name = str(item.get("name") or "").strip()
            if uid_ref and name:
                apps_by_name[name.casefold()] = uid_ref
        for item in source.get("clients") or []:
            if not isinstance(item, Mapping):
                continue
            uid_ref = str(item.get("uid_ref") or "").strip()
            app_uid_ref = str(item.get("app_uid_ref") or "").strip()
            name = str(item.get("name") or item.get("client_name") or "").strip()
            if uid_ref and app_uid_ref and name:
                desired_clients[(app_uid_ref, name.casefold())] = dict(item)
        return {"apps_by_name": apps_by_name, "clients": desired_clients}

    def _ksm_uid_ref_for_live_app(
        self,
        *,
        app_uid: str,
        app_name: str,
        marker: Mapping[str, Any],
        desired: Mapping[str, Any],
    ) -> str:
        marker_uid_ref = str(marker.get("uid_ref") or "").strip()
        marker_manifest = marker.get("manifest")
        marker_type = marker.get("resource_type")
        manifest_name = self._get_manifest_name()
        if (
            marker_uid_ref
            and marker_type == _KSM_APP_RESOURCE_TYPE
            and (not manifest_name or marker_manifest in (None, manifest_name))
        ):
            return marker_uid_ref
        apps_by_name = desired.get("apps_by_name")
        if isinstance(apps_by_name, Mapping) and app_name:
            desired_uid_ref = apps_by_name.get(app_name.casefold())
            if desired_uid_ref:
                return str(desired_uid_ref)
        return app_uid

    def ksm_app_detail(self, app_uid: str) -> dict[str, Any]:
        """Best-effort ``secrets-manager app get`` JSON readback.

        Returns ``{}`` on any :class:`CapabilityError` (e.g. Commander < 18.1
        does not support ``--format json`` for this sub-command).  Discovery
        callers already fall back to ``ksm_app_share_rows`` + client-list for
        partial state; graceful degradation here avoids a hard discovery abort.
        """
        try:
            raw = self._run_cmd(["secrets-manager", "app", "get", app_uid, "--format", "json"])
            data = _load_json(raw, command="secrets-manager app get <app_uid> --format json")
        except CapabilityError:
            return {}
        if isinstance(data, dict):
            apps = data.get("applications")
            if isinstance(apps, list) and apps and isinstance(apps[0], dict):
                return dict(apps[0])
            return data
        if isinstance(data, list) and data and isinstance(data[0], dict):
            return dict(data[0])
        return {}

    def _ksm_rows_from_app_detail(
        self,
        detail: Mapping[str, Any],
        *,
        app_uid: str,
        app_uid_ref: str,
        desired: Mapping[str, Any],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
        clients = self._ksm_client_rows_from_app_detail(
            detail,
            app_uid=app_uid,
            app_uid_ref=app_uid_ref,
            desired=desired,
        )
        record_shares: list[dict[str, Any]] = []
        share_summaries: list[dict[str, Any]] = []
        for share in _ksm_detail_rows(detail, "shares", "record_shares"):
            secret_uid = _ksm_secret_uid_from_share(share)
            if not secret_uid:
                continue
            editable = bool(share.get("editable"))
            share_type = _ksm_share_type_from_share(share)
            row: dict[str, Any] = {
                "app_uid_ref": app_uid_ref,
                "editable": editable,
                "keeper_uid": f"{app_uid}|{secret_uid}",
            }
            if "FOLDER" in share_type or share_type == "1":
                row["shared_folder_uid_ref"] = f"keeper-vault:shared_folders:{secret_uid}"
            else:
                row["record_uid_ref"] = self._vault_record_ref_for_uid(secret_uid)
            record_shares.append(row)
            share_summaries.append(
                {
                    "record_uid": secret_uid,
                    "app_uid": app_uid,
                    "app_uid_ref": app_uid_ref,
                    "editable": editable,
                }
            )
        return clients, record_shares, share_summaries

    def _ksm_client_rows_from_app_detail(
        self,
        detail: Mapping[str, Any],
        *,
        app_uid: str,
        app_uid_ref: str,
        desired: Mapping[str, Any],
    ) -> list[dict[str, Any]]:
        return _ksm_build_client_rows_from_app_detail(
            detail,
            app_uid=app_uid,
            app_uid_ref=app_uid_ref,
            desired=desired,
        )

    def _ksm_client_rows_from_client_list(
        self,
        *,
        app_refs_by_uid: Mapping[str, str],
        app_refs_by_name: Mapping[str, str],
        desired: Mapping[str, Any],
    ) -> list[dict[str, Any]]:
        """Return client rows from ``secrets-manager client list --format json``."""
        try:
            raw = self._run_cmd(["secrets-manager", "client", "list", "--format", "json"])
            data = _load_json(raw, command="secrets-manager client list --format json")
        except CapabilityError:
            return []
        rows: list[dict[str, Any]] = []
        for client in _ksm_client_list_items(data):
            row = self._ksm_client_row_from_live_client(
                client,
                app_refs_by_uid=app_refs_by_uid,
                app_refs_by_name=app_refs_by_name,
                desired=desired,
            )
            if row:
                rows.append(row)
        return rows

    def _ksm_client_row_from_live_client(
        self,
        client: Mapping[str, Any],
        *,
        app_refs_by_uid: Mapping[str, str],
        app_refs_by_name: Mapping[str, str],
        desired: Mapping[str, Any],
    ) -> dict[str, Any] | None:
        return _ksm_build_client_row_from_live_client(
            client,
            app_refs_by_uid=app_refs_by_uid,
            app_refs_by_name=app_refs_by_name,
            desired=desired,
        )

    def apply_ksm_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
        manifest: KsmManifestV1 | None = None,
    ) -> list[ApplyOutcome]:
        """Apply supported ``keeper-ksm.v1`` rows via Commander."""
        target_mc: str | int | None = self._resolve_target_mc(manifest)
        changes = _ksm_plan_changes(plan)
        self._ensure_keepercommander_version_for_apply()
        if target_mc is not None and not dry_run:
            return self._run_in_mc_if_needed(
                target_mc,
                lambda: self._apply_ksm_plan_inner(
                    plan, changes=changes, dry_run=False, target_mc=None
                ),
            )
        return self._apply_ksm_plan_inner(
            plan, changes=changes, dry_run=dry_run, target_mc=target_mc
        )

    def _apply_ksm_plan_inner(
        self,
        plan: Plan,
        *,
        changes: list[Change],
        dry_run: bool,
        target_mc: str | int | None,
    ) -> list[ApplyOutcome]:
        outcomes: list[ApplyOutcome] = []
        app_uid_by_uid_ref = _ksm_seed_app_uid_map_from_plan(changes)
        for change in changes:
            name = _ksm_change_name(change)
            outcomes.extend(
                self._ksm_apply_plan_change(
                    change,
                    plan,
                    name=name,
                    dry_run=dry_run,
                    target_mc=target_mc,
                    app_uid_by_uid_ref=app_uid_by_uid_ref,
                )
            )
        return outcomes

    def _ksm_apply_plan_change(
        self,
        change: Change,
        plan: Plan,
        *,
        name: str,
        dry_run: bool,
        target_mc: str | int | None,
        app_uid_by_uid_ref: dict[str, str],
    ) -> list[ApplyOutcome]:
        if change.kind is ChangeKind.CONFLICT:
            return [
                reason_conflict_outcome(
                    change, default_reason="", keeper_uid=change.keeper_uid or ""
                )
            ]
        upstream_gap_next_action = _ksm_upstream_gap_next_action(change.resource_type)
        if upstream_gap_next_action:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason=(
                    f"{change.resource_type} is an upstream-gap KSM operation on Commander 18.0.0"
                ),
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=upstream_gap_next_action,
            )
        if change.kind is not ChangeKind.CREATE:
            return self._ksm_apply_non_create_change(change, name=name, dry_run=dry_run)
        return self._ksm_apply_create_change(
            change,
            plan,
            name=name,
            dry_run=dry_run,
            target_mc=target_mc,
            app_uid_by_uid_ref=app_uid_by_uid_ref,
        )

    def _ksm_apply_non_create_change(
        self,
        change: Change,
        *,
        name: str,
        dry_run: bool,
    ) -> list[ApplyOutcome]:
        details: dict[str, Any] = {"dry_run": dry_run}
        if change.reason is not None:
            details["reason"] = change.reason
        dispatch: tuple[ChangeKind, str] | None = None
        if change.kind is ChangeKind.UPDATE:
            if change.resource_type == _KSM_RECORD_SHARE_RESOURCE_TYPE:
                return [self._ksm_apply_share_update(change, name=name, dry_run=dry_run)]
            if change.resource_type == _KSM_APP_RESOURCE_TYPE:
                return [self._ksm_apply_app_update(change, name=name, dry_run=dry_run)]
            if change.resource_type == _KSM_CLIENT_RESOURCE_TYPE:
                return [self._ksm_apply_client_update(change, name=name, dry_run=dry_run)]
            dispatch = (change.kind, change.resource_type)
        elif change.kind is ChangeKind.DELETE:
            if change.resource_type == _KSM_RECORD_SHARE_RESOURCE_TYPE:
                return [self._ksm_apply_share_delete(change, name=name, dry_run=dry_run)]
            if change.resource_type == _KSM_CLIENT_RESOURCE_TYPE:
                return [self._ksm_apply_client_delete(change, name=name, dry_run=dry_run)]
            if change.resource_type == _KSM_APP_RESOURCE_TYPE:
                return [self._ksm_apply_app_delete(change, name=name, dry_run=dry_run)]
            dispatch = (change.kind, change.resource_type)
        if dispatch is not None:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason=_KSM_CREATE_ONLY_UNSUPPORTED_REASON,
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=(
                    "apply ksm_app create/delete rows or existing ksm_record_share "
                    "editable updates with Commander; use mock provider for full "
                    "offline KSM lifecycle simulation"
                ),
            )
        return [noop_outcome(change, details)]

    def _ksm_apply_share_update(
        self,
        change: Change,
        *,
        name: str,
        dry_run: bool,
    ) -> ApplyOutcome:
        app_uid, secret_uid = _ksm_share_keeper_uids(change)
        editable = _ksm_change_bool(change, "editable")
        if dry_run:
            return outcome(
                change,
                "update",
                {
                    "dry_run": True,
                    "app_uid": app_uid,
                    "secret_uid": secret_uid,
                    "editable": editable,
                },
            )
        if not app_uid or not secret_uid:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason="KSM share update requires resolvable app and secret UIDs",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=(
                    "refresh live KSM state so change.keeper_uid is "
                    "`<app_uid>|<secret_uid>` or use UID-shaped refs"
                ),
            )
        target_mc = None if dry_run else self._resolve_target_mc()
        return self._run_in_mc_if_needed(
            target_mc,
            lambda: self._ksm_apply_share_update_inner(
                change, name=name, dry_run=dry_run, app_uid=app_uid, secret_uid=secret_uid, editable=editable
            ),
        )

    def _ksm_apply_share_update_inner(
        self,
        change: Change,
        *,
        name: str,
        dry_run: bool,
        app_uid: str,
        secret_uid: str,
        editable: bool,
    ) -> ApplyOutcome:
        self.ksm_app_share_update(app_uid, [secret_uid], editable)
        return outcome(
            change,
            "update",
            {
                "dry_run": False,
                "app_uid": app_uid,
                "secret_uid": secret_uid,
                "editable": editable,
            },
            keeper_uid=change.keeper_uid or f"{app_uid}|{secret_uid}",
        )

    def _ksm_apply_share_delete(
        self,
        change: Change,
        *,
        name: str,
        dry_run: bool,
    ) -> ApplyOutcome:
        app_uid, secret_uid = _ksm_share_keeper_uids(change)
        if dry_run:
            return outcome(
                change,
                "delete",
                {"dry_run": True, "app_uid": app_uid, "secret_uid": secret_uid},
            )
        if not app_uid or not secret_uid:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason="KSM share delete requires resolvable app and secret UIDs",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=(
                    "refresh live KSM state so change.keeper_uid is "
                    "`<app_uid>|<secret_uid>` or use UID-shaped refs"
                ),
            )
        self._run_in_mc_if_needed(
            self._resolve_target_mc(),
            lambda: self.ksm_app_share_remove(app_uid, [secret_uid]),
        )
        return outcome(
            change,
            "delete",
            {
                "dry_run": False,
                "app_uid": app_uid,
                "secret_uid": secret_uid,
                "removed": True,
            },
            keeper_uid=change.keeper_uid or f"{app_uid}|{secret_uid}",
        )

    def _ksm_apply_client_delete(
        self,
        change: Change,
        *,
        name: str,
        dry_run: bool,
    ) -> ApplyOutcome:
        app_uid = _ksm_client_app_uid(change)
        client_ids = _ksm_client_identifiers(change)
        if dry_run:
            return outcome(
                change,
                "delete",
                {
                    "dry_run": True,
                    "app_uid": app_uid,
                    "client_identifiers": client_ids,
                },
            )
        if not app_uid or not client_ids:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason="KSM client delete requires app_uid_ref and client identifier",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=(
                    "set app_uid_ref plus client_id/client_name, or set "
                    "change.keeper_uid as `<app_uid>|<client_id>`"
                ),
            )
        self._run_in_mc_if_needed(
            self._resolve_target_mc(),
            lambda: self.ksm_client_remove(app_uid, client_ids, force=True),
        )
        return outcome(
            change,
            "delete",
            {
                "dry_run": False,
                "app_uid": app_uid,
                "client_identifiers": client_ids,
                "removed": True,
            },
            keeper_uid=change.keeper_uid or f"{app_uid}|{client_ids[0]}",
        )

    def _ksm_apply_app_delete(
        self,
        change: Change,
        *,
        name: str,
        dry_run: bool,
    ) -> ApplyOutcome:
        app_uid_or_name = change.keeper_uid or name
        if dry_run:
            return outcome(
                change,
                "delete",
                {"dry_run": True, "purge": False, "force": True},
            )
        def _delete_app() -> None:
            self.ksm_app_remove(app_uid_or_name, purge=False, force=True)
            if change.keeper_uid:
                self._persist_ksm_sidecar_marker(change.keeper_uid, None)

        self._run_in_mc_if_needed(self._resolve_target_mc(), _delete_app)
        self._set_app_rows_cache(None)
        return outcome(
            change,
            "delete",
            {"dry_run": False, "purge": False, "force": True, "removed": True},
        )

    def _ksm_apply_app_update(
        self,
        change: Change,
        *,
        name: str,
        dry_run: bool,
    ) -> ApplyOutcome:
        # Metadata update (name change) - delegate to KSMCommand.update_app.
        new_name = str(change.after.get("name") or "").strip()
        app_uid_or_name = change.keeper_uid or name
        if not new_name:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason="KSM app UPDATE change has no new 'name' in after-dict",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action="refresh plan from live KSM state",
            )
        try:
            rename_command = _ksm_command()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand",
                exc=exc,
                reason=f"Commander KSMCommand is unavailable: {exc}",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action="upgrade keepercommander",
            ) from exc
        if dry_run:
            return outcome(change, "update", {"dry_run": True, "new_name": new_name})
        if not hasattr(rename_command, "update_app"):
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.update_app",
                reason="Commander KSMCommand has no update_app API",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action="need KSMCommand.update_app(params, app_name_or_uid, new_name)",
            )

        def _run_update_app(
            rename_command: Any = rename_command,
            app_uid_or_name: str = app_uid_or_name,
            new_name: str = new_name,
        ) -> None:
            params = self._get_keeper_params()
            rename_command.update_app(params, app_uid_or_name, new_name)

        try:
            self._run_in_mc_if_needed(
                self._resolve_target_mc(),
                lambda: self._with_keeper_session_refresh(_run_update_app),
            )
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.update_app",
                exc=exc,
                reason=f"KSM app rename failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action="verify the app exists and the new name is unique",
            ) from exc
        self._set_app_rows_cache(None)
        return outcome(change, "update", {"dry_run": False, "new_name": new_name})

    def _ksm_apply_client_update(
        self,
        change: Change,
        *,
        name: str,
        dry_run: bool,
    ) -> ApplyOutcome:
        if change.after.get("rotate"):
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason="KSM client rotation is not implemented",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=(
                    "Commander 18.0.0 has no `secrets-manager client rotate` "
                    "verb; remove the old client with `secrets-manager client "
                    "remove` and register a new one with `secrets-manager "
                    "client add`"
                ),
            )
        app_uid = _ksm_client_app_uid(change)
        client_ids = _ksm_client_identifiers(change)
        client_id = client_ids[0] if client_ids else ""
        command = self.ksm_client_edit_argv(change, app_uid, client_id)
        if dry_run:
            return outcome(
                change,
                "update",
                {
                    "dry_run": True,
                    "app_uid": app_uid,
                    "client_identifier": client_id,
                    "command": command,
                },
            )
        self._run_in_mc_if_needed(
            self._resolve_target_mc(),
            lambda: self.ksm_client_edit(command),
        )
        return outcome(
            change,
            "update",
            {
                "dry_run": False,
                "app_uid": app_uid,
                "client_identifier": client_id,
                "command": command,
            },
            keeper_uid=change.keeper_uid or f"{app_uid}|{client_id}",
        )

    def _ksm_apply_create_change(
        self,
        change: Change,
        plan: Plan,
        *,
        name: str,
        dry_run: bool,
        target_mc: str | int | None,
        app_uid_by_uid_ref: dict[str, str],
    ) -> list[ApplyOutcome]:
        if change.resource_type == _KSM_CLIENT_RESOURCE_TYPE:
            return [
                self._ksm_apply_client_create(
                    change, name=name, dry_run=dry_run, app_uid_by_uid_ref=app_uid_by_uid_ref
                )
            ]
        if change.resource_type == "ksm_token":
            return self._ksm_apply_token_create(
                change, plan, name=name, dry_run=dry_run, app_uid_by_uid_ref=app_uid_by_uid_ref
            )
        if change.resource_type == "ksm_record_share":
            return [
                self._ksm_apply_record_share_create(
                    change, name=name, dry_run=dry_run, app_uid_by_uid_ref=app_uid_by_uid_ref
                )
            ]
        if change.resource_type == "ksm_config_output":
            return [self._ksm_apply_config_output_skip(change)]
        if change.resource_type != _KSM_APP_RESOURCE_TYPE:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason=_KSM_CREATE_ONLY_UNSUPPORTED_REASON,
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=(
                    "apply only ksm_app create rows with Commander; use mock provider "
                    "or CLI for unsupported KSM resource creates (e.g. config outputs)"
                ),
            )
        return self._ksm_apply_app_create(
            change,
            plan,
            name=name,
            dry_run=dry_run,
            target_mc=target_mc,
            app_uid_by_uid_ref=app_uid_by_uid_ref,
        )

    def _ksm_apply_client_create(
        self,
        change: Change,
        *,
        name: str,
        dry_run: bool,
        app_uid_by_uid_ref: dict[str, str],
    ) -> ApplyOutcome:
        app_uid = _ksm_client_app_uid(change)
        # Resolve in-plan: if the manifest's app was just created in this same apply,
        # map the uid_ref leaf to its real UID. The raw leaf (e.g.
        # "ksm.craig.demoview-gateway") is not a valid name OR UID for
        # KSMCommand.add_client.
        app_uid = app_uid_by_uid_ref.get(app_uid, app_uid)
        add_kwargs = ksm_client_add_kwargs(change.after)
        if dry_run:
            return outcome(
                change,
                "create",
                {
                    "dry_run": True,
                    "app_uid": app_uid,
                    "count": add_kwargs["count"],
                    "unlock_ip": add_kwargs["unlock_ip"],
                    "first_access_expire_on": add_kwargs["first_access_expire_on"],
                    "access_expire_in_min": add_kwargs["access_expire_in_min"],
                    "client_name": add_kwargs["client_name"],
                    "config_init": add_kwargs["config_init"],
                },
            )
        if not app_uid:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason="KSM client create requires after.app_uid_ref",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action="refresh plan from a keeper-ksm.v1 manifest with clients[].app_uid_ref",
            )
        tokens = self._run_in_mc_if_needed(
            self._resolve_target_mc(),
            lambda: self.ksm_client_add(app_uid, **add_kwargs),
        )
        return outcome(
            change,
            "create",
            {
                "dry_run": False,
                "app_uid": app_uid,
                **ksm_client_token_summary(tokens),
            },
            keeper_uid=change.keeper_uid or app_uid,
        )

    def _ksm_apply_token_create(
        self,
        change: Change,
        plan: Plan,
        *,
        name: str,
        dry_run: bool,
        app_uid_by_uid_ref: dict[str, str],
    ) -> list[ApplyOutcome]:
        if not self._supports_secrets_manager_token_add():
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="secrets-manager token add",
                reason=(
                    "KSM token create requires Commander capability "
                    "`secrets-manager token add <app_uid>`"
                ),
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=(
                    "install a Commander build that exposes `secrets-manager token add <app_uid>`"
                ),
            )
        return self._run_in_mc_if_needed(
            None if dry_run else self._resolve_target_mc(),
            lambda: [
                self.apply_ksm_token_add(
                    change,
                    plan,
                    dry_run=dry_run,
                    app_uid_by_uid_ref=app_uid_by_uid_ref,
                )
            ],
        )

    def _ksm_apply_record_share_create(
        self,
        change: Change,
        *,
        name: str,
        dry_run: bool,
        app_uid_by_uid_ref: dict[str, str],
    ) -> ApplyOutcome:
        app_uid, secret_uid = _ksm_share_keeper_uids(change)
        # Resolve uid_ref leaf to the live Keeper UID (covers both apps created
        # earlier in this same apply and pre-existing NOOP apps seeded above).
        app_uid = app_uid_by_uid_ref.get(app_uid, app_uid)
        # Resolve record uid_ref to a real Keeper UID via vault markers.
        if "|" not in secret_uid and not _looks_like_keeper_uid(secret_uid):
            try:
                secret_uid = self._sharing_resolve_record_ref(secret_uid)
            except Exception:
                pass  # leave uid as-is; Commander will surface the real error
        editable = _ksm_change_bool(change, "editable")
        if dry_run:
            return outcome(
                change,
                "create",
                {
                    "dry_run": True,
                    "app_uid": app_uid,
                    "secret_uid": secret_uid,
                    "editable": editable,
                },
            )
        if not app_uid or not secret_uid:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason="KSM record share create requires resolvable app and secret UIDs",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=(
                    "set after.app_uid_ref and after.record_uid_ref on the share row, "
                    "or change.keeper_uid as `<app_uid>|<secret_uid>`"
                ),
            )
        self._run_in_mc_if_needed(
            self._resolve_target_mc(),
            lambda: self.ksm_app_share_add(app_uid, [secret_uid], editable),
        )
        return outcome(
            change,
            "create",
            {
                "dry_run": False,
                "app_uid": app_uid,
                "secret_uid": secret_uid,
                "editable": editable,
            },
            keeper_uid=f"{app_uid}|{secret_uid}",
        )

    def _ksm_apply_config_output_skip(self, change: Change) -> ApplyOutcome:
        # config_output writes require exchanging the one-time client bootstrap token
        # with the KSM SDK - Commander has no verb for this.
        return noop_outcome(
            change,
            {
                "reason": (
                    "ksm_config_output is not supported by CommanderCliProvider; "
                    "run `keeper secrets-manager client add --app <app> "
                    "--name <client> --unlock-ip` and import the one-time token "
                    "with `ksm config import <token>` or write it to "
                    f"{change.after.get('output_path', '~/.keeper/ksm-config.json')}"
                )
            },
        )

    def _ksm_apply_app_create(
        self,
        change: Change,
        plan: Plan,
        *,
        name: str,
        dry_run: bool,
        target_mc: str | int | None,
        app_uid_by_uid_ref: dict[str, str],
    ) -> list[ApplyOutcome]:
        if dry_run:
            return [outcome(change, "create", {"dry_run": True, "marker_written": False})]
        try:
            ksm_command = _ksm_command()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand",
                exc=exc,
                reason=f"Commander KSMCommand is unavailable: {exc}",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.ksm.KSMCommand"
                ),
            ) from exc
        commander_api = _commander_api_or_none()
        if target_mc is not None:
            app_uid = self._ksm_create_app_in_mc(
                change,
                name=name,
                target_mc=target_mc,
                ksm_command=ksm_command,
                commander_api=commander_api,
            )
        else:
            app_uid = self._ksm_create_app_in_session(
                change,
                name=name,
                ksm_command=ksm_command,
                commander_api=commander_api,
            )
        if change.uid_ref:
            app_uid_by_uid_ref[_ref_leaf(change.uid_ref, "keeper-ksm:apps:")] = app_uid
        marker = encode_marker(
            uid_ref=change.uid_ref or name,
            manifest=plan.manifest_name,
            resource_type=change.resource_type,
            last_applied_at=self._utc_timestamp(),
        )
        # Marker write is best-effort for ApplicationRecord (KSM v5 apps);
        # _write_marker returns False when it gracefully skips on ApplicationRecord
        # (see vault.py docstring). Record the honest outcome rather than always
        # claiming True. If _write_marker raises an unhandled error, roll back
        # the newly created app so no orphan KSM application remains in tenant.
        try:
            marker_written = self._write_marker(app_uid, marker)
        except Exception:
            if change.uid_ref:
                app_uid_by_uid_ref.pop(_ref_leaf(change.uid_ref, "keeper-ksm:apps:"), None)
            if target_mc is None:
                try:
                    self.ksm_app_remove(app_uid, purge=False, force=True)
                except Exception:  # noqa: BLE001 - best-effort compensating rollback
                    pass
            self._set_app_rows_cache(None)
            raise
        marker_storage = "record" if marker_written else "none"
        if not marker_written:
            if self._persist_ksm_sidecar_marker(app_uid, marker):
                marker_written = True
                marker_storage = "vault_sidecar"
        self._set_app_rows_cache(None)
        unapplied_fields: list[str] = []
        warnings: list[str] = []
        declared_scopes = change.after.get("scopes") if isinstance(change.after, Mapping) else None
        declared_ips = change.after.get("allowed_ips") if isinstance(change.after, Mapping) else None
        if declared_scopes:
            unapplied_fields.append("scopes")
            warnings.append(
                "Commander KSM app API does not persist app-level 'scopes'; "
                "declared scopes were recorded as declarative-only metadata"
            )
        if declared_ips:
            unapplied_fields.append("allowed_ips")
            warnings.append(
                "Commander KSM app API does not persist app-level 'allowed_ips'; "
                "configure IP locking at the client level instead"
            )
        create_details: dict[str, Any] = {
            "dry_run": False,
            "marker_written": bool(marker_written),
            "marker_storage": marker_storage,
        }
        if unapplied_fields:
            create_details["unapplied_fields"] = unapplied_fields
            create_details["warnings"] = warnings
        results: list[ApplyOutcome] = [
            outcome(
                change,
                "create",
                create_details,
                keeper_uid=app_uid,
            )
        ]
        # Y₃.3 gap-D partial-live wire: post-create owner share.
        owner_ref = str(change.after.get("owner_user_uid_ref") or "").strip()
        if owner_ref:
            results.append(self.apply_ksm_app_owner_share(app_uid, owner_ref, dry_run=dry_run))
        return results

    def _ksm_create_app_in_mc(
        self,
        change: Change,
        *,
        name: str,
        target_mc: str | int,
        ksm_command: Any,
        commander_api: Any,
    ) -> str:
        # MC-scope create: run inside _with_mc_context so the app lands in the MC tenant.
        # Skip MSP-parent duplicate check: ksm_app_rows() lists MSP-parent apps, not MC apps.
        def _mc_create(
            mc_params: Any,
            ksm_command: Any = ksm_command,
            commander_api: Any = commander_api,
            change: Change = change,
            name: str = name,
        ) -> str:
            return self._ksm_run_add_new_v5_app(
                mc_params,
                name,
                ksm_command=ksm_command,
                commander_api=commander_api,
                change=change,
                failure_reason=f"KSM app create returned no UID for {name!r} in MC {target_mc!r}",
            )

        try:
            return self._with_mc_context(target_mc, _mc_create)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.add_new_v5_app",
                exc=exc,
                reason=f"KSM app create in MC {target_mc!r} failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action="verify MC session is valid and KSM app-create permissions exist in the MC",
            ) from exc

    def _ksm_create_app_in_session(
        self,
        change: Change,
        *,
        name: str,
        ksm_command: Any,
        commander_api: Any,
    ) -> str:
        duplicate = next(
            (
                row
                for row in self._app_rows()
                if str(row.get("app_title", "")).casefold() == name.casefold()
            ),
            None,
        )
        if duplicate is not None:
            raise ConflictError(
                reason=f"KSM application {name!r} already exists; refusing create",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                live_identifier=str(duplicate.get("app_uid") or duplicate.get("app_title") or name),
                next_action="refresh plan from live KSM state or rename the application",
                context={"live": duplicate},
            )

        def _run_create(
            ksm_command: Any = ksm_command,
            commander_api: Any = commander_api,
            change: Change = change,
            name: str = name,
        ) -> str:
            params = self._get_keeper_params()
            return self._ksm_run_add_new_v5_app(
                params,
                name,
                ksm_command=ksm_command,
                commander_api=commander_api,
                change=change,
                failure_reason=f"Commander KSMCommand created no resolvable app UID for {name!r}",
            )

        try:
            return self._with_keeper_session_refresh(_run_create)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.add_new_v5_app",
                exc=exc,
                reason=f"KSM application create failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action="verify Keeper Secrets Manager application create permissions",
            ) from exc

    def _ksm_run_add_new_v5_app(
        self,
        params: Any,
        name: str,
        *,
        ksm_command: Any,
        commander_api: Any,
        change: Change,
        failure_reason: str,
    ) -> str:
        if not hasattr(ksm_command, "add_new_v5_app"):
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.add_new_v5_app",
                reason="Commander KSMCommand has no add_new_v5_app(params, name) API",
                uid_ref=change.uid_ref or _ksm_change_name(change),
                resource_type=change.resource_type,
                next_action="need KSMCommand.add_new_v5_app(params, name)",
            )
        result = ksm_command.add_new_v5_app(params, name)
        if commander_api is not None and hasattr(commander_api, "sync_down"):
            commander_api.sync_down(params)
        uid = _ksm_create_result_uid(result)
        if not uid and hasattr(ksm_command, "get_app_record"):
            uid = _ksm_app_record_uid(ksm_command.get_app_record(params, name))
        if not uid:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.add_new_v5_app",
                reason=failure_reason,
                uid_ref=change.uid_ref or _ksm_change_name(change),
                resource_type=change.resource_type,
                next_action="inspect Commander KSM app-create output and retry after cleanup",
            )
        return uid

    def adopt_managed_companies(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,  # noqa: ARG002
    ) -> list[ApplyOutcome]:
        """Reject MSP marker adoption on Commander until a marker writer exists."""
        first = next(iter(_msp_plan_changes(plan)), None)
        raise CapabilityError.from_command(
            family="keeper-ksm.v1",
            reason=_MSP_MARKER_UNSUPPORTED_REASON,
            uid_ref=(first.uid_ref if first else None),
            resource_type=(first.resource_type if first else "managed_company"),
            next_action=(
                "use the mock provider for offline adoption tests; wait for a Commander "
                "managed-company metadata writer before live MSP marker import"
            ),
        )

    def apply_ksm_token_add(
        self,
        change: Change,
        plan: Plan,
        *,
        dry_run: bool,
        app_uid_by_uid_ref: dict[str, str] | None = None,
    ) -> ApplyOutcome:
        name = _ksm_change_name(change)
        app_uid_ref = str(change.after.get("app_uid_ref") or "")
        app_uid = _ref_leaf(app_uid_ref, "keeper-ksm:apps:")
        # Resolve in-plan: if the manifest's app was just created in this
        # same apply, swap the uid_ref leaf for the live UID so the
        # `secrets-manager token add` subprocess can find it via name lookup.
        if app_uid_by_uid_ref is not None:
            app_uid = app_uid_by_uid_ref.get(app_uid, app_uid)
        if not app_uid:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="secrets-manager token add",
                reason="KSM token create requires after.app_uid_ref",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action="refresh plan from a keeper-ksm.v1 manifest with tokens[].app_uid_ref",
            )
        argv = ["secrets-manager", "token", "add", app_uid]
        if dry_run:
            return outcome(change, "create", {"dry_run": True, "command": argv})
        self._throttle_otat_request_rate()
        token_output = self._run_cmd(argv)
        # Y₁.4 gap-B: capture OTAT URL from verb output.
        # L063 redaction: NEVER log the raw URL - derive a stable uid from SHA-256
        # so the operator can match apply output to their vault/audit trail.
        # The URL itself is only stored inside the Commander session keychain or
        # returned from the token_output by the CLI; it is not replicated here.
        otat_url = _extract_otat_url(token_output)
        otat_present = bool(otat_url)
        stashed_uid = (
            "otat-" + hashlib.sha256(otat_url.encode()).hexdigest()[:16] if otat_url else ""
        )
        return outcome(
            change,
            "create",
            {
                "dry_run": False,
                "command": argv,
                "token_created": True,  # nosec B105
                "otat_present": otat_present,
                # stashed_uid is a SHA-256 prefix of the OTAT URL - traceability
                # without URL exposure. Operator can match via Commander KSM token list.
                "stashed_uid": stashed_uid,
            },
            keeper_uid=stashed_uid,
        )

    def create_ksm_app(self, app_name: str) -> str:
        """Create a KSM application in the current Commander session."""
        name = app_name.strip()
        if not name:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason="KSM application create requires a name",
                next_action="set a non-empty ksm_application_name",
            )
        duplicate = next(
            (
                row
                for row in self._app_rows()
                if str(row.get("app_title") or "").casefold() == name.casefold()
            ),
            None,
        )
        if duplicate is not None:
            return str(duplicate.get("app_uid") or "")

        try:
            ksm_command = _ksm_command()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand",
                exc=exc,
                reason=f"Commander KSMCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.ksm.KSMCommand"
                ),
            ) from exc

        if not hasattr(ksm_command, "add_new_v5_app"):
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.add_new_v5_app",
                reason="Commander KSMCommand has no add_new_v5_app(params, name) API",
                next_action="need KSMCommand.add_new_v5_app(params, name)",
            )

        commander_api = _commander_api_or_none()

        def create_with_params(params: Any) -> str:
            result = ksm_command.add_new_v5_app(params, name)
            if commander_api is not None and hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)
            uid = _ksm_create_result_uid(result)
            if not uid and hasattr(ksm_command, "get_app_record"):
                uid = _ksm_app_record_uid(ksm_command.get_app_record(params, name))
            if not uid:
                raise CapabilityError.from_command(
                    family="keeper-ksm.v1",
                    command="KSMCommand.add_new_v5_app",
                    reason=f"Commander KSMCommand created no resolvable app UID for {name!r}",
                    next_action="inspect Commander KSM app-create output and retry after cleanup",
                )
            return uid

        source = self._get_manifest_source()
        target_mc = source.get("target_mc") if isinstance(source, Mapping) else None
        try:
            if target_mc is not None:
                app_uid = self._with_mc_context(target_mc, create_with_params)
            else:
                app_uid = self._with_keeper_session_refresh(
                    lambda: create_with_params(self._get_keeper_params())
                )
        except CapabilityError:
            raise
        except Exception as exc:  # noqa: BLE001 - intentional broad catch: KSM share apply outcome boundary
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.add_new_v5_app",
                exc=exc,
                reason=f"KSM application create failed: {type(exc).__name__}: {exc}",
                next_action="verify Keeper Secrets Manager application create permissions",
            ) from exc

        if self._has_app_rows_cache():
            self._set_app_rows_cache(None)
        return app_uid

    def apply_ksm_app_owner_share(
        self,
        app_uid: str,
        owner_email: str,
        *,
        dry_run: bool = False,
    ) -> ApplyOutcome:
        """Share a newly-created KSM app with its declared owner (delegated access).

        Uses Commander share_app(params, app_name_or_uid, email, is_admin=False, unshare=False).
        This is a best-effort ownership proxy: Commander has no native owner= param on
        add_new_v5_app, so we share post-create. Gap-D partial-live wire (Y3.3 2026-05-14).
        """
        if dry_run:
            return ApplyOutcome(
                uid_ref=app_uid,
                keeper_uid="",
                action="noop",
                details={"message": "dry-run: owner share skipped"},
            )

        if "@" not in owner_email:
            return ApplyOutcome(
                uid_ref=app_uid,
                keeper_uid="",
                action="skipped",
                details={
                    "message": (
                        "owner_user_uid_ref is a uid_ref (not email); "
                        "cross-manifest resolution not yet implemented"
                    )
                },
            )

        try:
            ksm_command = _ksm_command()
        except CapabilityError:
            return ApplyOutcome(
                uid_ref=app_uid,
                keeper_uid="",
                action="skipped",
                details={"message": "Commander has no share_app; ownership wire pending"},
            )

        if not hasattr(ksm_command, "share_app"):
            return ApplyOutcome(
                uid_ref=app_uid,
                keeper_uid="",
                action="skipped",
                details={"message": "Commander has no share_app; ownership wire pending"},
            )

        def _run_share() -> None:
            params = self._get_keeper_params()
            ksm_command.share_app(params, app_uid, owner_email, is_admin=False, unshare=False)

        try:
            self._with_keeper_session_refresh(_run_share)
        except Exception as exc:  # noqa: BLE001 - intentional broad catch: KSM share apply outcome boundary
            return ApplyOutcome(
                uid_ref=app_uid,
                keeper_uid="",
                action="skipped",
                details={"message": f"share_app failed (best-effort): {exc}"},
            )

        return ApplyOutcome(
            uid_ref=app_uid,
            keeper_uid=app_uid,
            action="create",
            details={"owner_email": owner_email, "is_admin": False, "owner_share": True},
        )

    def ksm_app_rows(self) -> list[dict[str, str]]:
        """Return KSM application rows, caching the JSON payload per provider.

               Empty-state bootstrap: Commander's
               ``secrets-manager app list --format json`` returns ``rc=1`` with empty
               stdout on a fresh MC that has zero KSM apps. That's a fragile contract
        - the call succeeded (no apps to list) but the exit code says failure.
               We treat ``rc=1`` + benign (empty / whitespace-only) stdout AND
               stderr as the empty inventory it actually represents; auth or
               permission failures (signalled by recognisable stderr tokens) still
               propagate so we don't silently mask real problems.
        """
        cached = self._get_app_rows_cache()
        if cached is not None:
            return cached
        try:
            raw = self._run_cmd(["secrets-manager", "app", "list", "--format", "json"])
        except CapabilityError as exc:
            if not _ksm_app_list_error_is_empty_inventory(exc):
                raise
            empty: list[dict[str, str]] = []
            self._set_app_rows_cache(empty)
            return empty
        data = _load_json(raw, command="secrets-manager app list --format json")
        if isinstance(data, dict):
            items = data.get("applications") or []
        elif isinstance(data, list):
            items = data
        else:
            items = []
        rows: list[dict[str, str]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            rows.append(
                {
                    "app_title": str(
                        item.get("app_name")
                        or item.get("title")
                        or item.get("name")
                        or item.get("application_name")
                        or ""
                    ),
                    "app_uid": str(
                        item.get("app_uid") or item.get("uid") or item.get("application_uid") or ""
                    ),
                }
            )
        self._set_app_rows_cache(rows)
        return rows

    def ksm_app_remove(
        self,
        app_name_or_uid: str,
        *,
        purge: bool = False,
        force: bool = False,
    ) -> None:
        """Remove a KSM application through Commander's in-process API."""
        try:
            commander_api = keeper_api_module()
            ksm_command = _ksm_command()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.remove_v5_app",
                exc=exc,
                reason=f"Commander KSMCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "KSMCommand.remove_v5_app(params, app_name_or_uid, purge, force)"
                ),
            ) from exc

        def run_once() -> None:
            params = self._get_keeper_params()
            if not hasattr(ksm_command, "remove_v5_app"):
                raise CapabilityError.from_command(
                    family="keeper-ksm.v1",
                    command="KSMCommand.remove_v5_app",
                    reason="Commander KSMCommand has no remove_v5_app API",
                    next_action="need KSMCommand.remove_v5_app(params, app_name_or_uid, purge, force)",
                )
            ksm_command.remove_v5_app(params, app_name_or_uid, purge, force)
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)

        try:
            self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.remove_v5_app",
                exc=exc,
                reason=f"KSM application delete failed: {type(exc).__name__}: {exc}",
                next_action="verify Keeper Secrets Manager application delete permissions",
            ) from exc

    def ksm_app_share_update(
        self,
        app_uid: str,
        secret_uids: list[str],
        editable: bool,
    ) -> None:
        """Update editable permission on secrets already shared to a KSM app."""
        try:
            commander_api = keeper_api_module()
            ksm_command = _ksm_command()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.update_app_share",
                exc=exc,
                reason=f"Commander KSMCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "KSMCommand.update_app_share(params, secret_uids, app_uid, editable)"
                ),
            ) from exc

        def run_once() -> None:
            params = self._get_keeper_params()
            if not hasattr(ksm_command, "update_app_share"):
                raise CapabilityError.from_command(
                    family="keeper-ksm.v1",
                    command="KSMCommand.update_app_share",
                    reason="Commander KSMCommand has no update_app_share API",
                    next_action=(
                        "need KSMCommand.update_app_share(params, secret_uids, "
                        "app_name_or_uid, is_editable)"
                    ),
                )
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)
            ksm_command.update_app_share(params, secret_uids, app_uid, editable)
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)

        try:
            self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.update_app_share",
                exc=exc,
                reason=f"KSM app share update failed: {type(exc).__name__}: {exc}",
                next_action="verify the secret is already shared with this KSM app",
            ) from exc

    def ksm_app_share_remove(
        self,
        app_uid: str,
        secret_uids: list[str],
    ) -> None:
        """Remove record/shared-folder grants from a KSM app."""
        try:
            commander_api = keeper_api_module()
            ksm_command = _ksm_command()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.remove_share",
                exc=exc,
                reason=f"Commander KSMCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "KSMCommand.remove_share(params, app_uid, secret_uids)"
                ),
            ) from exc

        def run_once() -> None:
            params = self._get_keeper_params()
            if not hasattr(ksm_command, "remove_share"):
                raise CapabilityError.from_command(
                    family="keeper-ksm.v1",
                    command="KSMCommand.remove_share",
                    reason="Commander KSMCommand has no remove_share API",
                    next_action=(
                        "need KSMCommand.remove_share(params, app_name_or_uid, secret_uids); "
                        "manual fallback: keeper secrets-manager share remove --app "
                        "<app_uid> --secret <record_or_shared_folder_uid>"
                    ),
                )
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)
            ksm_command.remove_share(params, app_uid, secret_uids)
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)

        try:
            self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.remove_share",
                exc=exc,
                reason=f"KSM app share delete failed: {type(exc).__name__}: {exc}",
                next_action=(
                    "keeper secrets-manager share remove --app <app_uid> "
                    "--secret <record_or_shared_folder_uid>"
                ),
            ) from exc

    def ksm_app_share_add(
        self,
        app_uid: str,
        secret_uids: list[str],
        editable: bool,
    ) -> None:
        """Share vault records with a KSM app via ``KSMCommand.add_app_share``."""
        try:
            commander_api = keeper_api_module()
            ksm_command = _ksm_command()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.add_app_share",
                exc=exc,
                reason=f"Commander KSMCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "KSMCommand.add_app_share(params, secret_uids, app_uid, editable)"
                ),
            ) from exc

        def run_once() -> None:
            params = self._get_keeper_params()
            if not hasattr(ksm_command, "add_app_share"):
                raise CapabilityError.from_command(
                    family="keeper-ksm.v1",
                    command="KSMCommand.add_app_share",
                    reason="Commander KSMCommand has no add_app_share API",
                    next_action=(
                        "run manually: keeper secrets-manager app share <app_uid> "
                        "--record-uid <record_uid>"
                    ),
                )
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)
            ksm_command.add_app_share(params, secret_uids, app_uid, editable)
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)

        try:
            self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.add_app_share",
                exc=exc,
                reason=f"KSM app share create failed: {type(exc).__name__}: {exc}",
                next_action=(
                    "keeper secrets-manager app share <app_uid> --record-uid <record_uid>"
                ),
            ) from exc

    def ksm_client_edit_argv(
        self,
        change: Change,
        app_uid: str,
        client_identifier: str,
    ) -> list[str]:
        return _ksm_build_client_edit_argv(change, app_uid, client_identifier)

    def ksm_client_edit(self, argv: list[str]) -> None:
        """Update an existing KSM client device via Commander's CLI surface."""
        try:
            self._run_cmd(argv)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="secrets-manager client edit",
                exc=exc,
                reason=f"KSM client update failed: {type(exc).__name__}: {exc}",
                next_action=(
                    "verify Commander exposes `secrets-manager client edit` and "
                    "the client identifier belongs to the selected KSM app"
                ),
            ) from exc

    def ksm_client_add(
        self,
        app_uid: str,
        *,
        count: int,
        unlock_ip: bool,
        first_access_expire_on: int,
        access_expire_in_min: int | None,
        client_name: str | None,
        config_init: str | None,
        client_type: int,
    ) -> Any:
        """Register KSM client devices and return Commander's token rows."""
        try:
            commander_api = keeper_api_module()
            ksm_command = _ksm_command()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.add_client",
                exc=exc,
                reason=f"Commander KSMCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "KSMCommand.add_client(params, app_uid, ...)"
                ),
            ) from exc

        def run_once() -> Any:
            params = self._get_keeper_params()
            if not hasattr(ksm_command, "add_client"):
                raise CapabilityError.from_command(
                    family="keeper-ksm.v1",
                    command="KSMCommand.add_client",
                    reason="Commander KSMCommand has no add_client API",
                    next_action=(
                        "need KSMCommand.add_client(params, app_name_or_uid, count, "
                        "unlock_ip, first_access_expire_on, access_expire_in_min, ...); "
                        "manual fallback: keeper secrets-manager client add --app <app_uid>"
                    ),
                )
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)
            return ksm_command.add_client(
                params,
                app_uid,
                count,
                unlock_ip,
                first_access_expire_on,
                access_expire_in_min,
                client_name=client_name,
                config_init=config_init,
                silent=True,
                client_type=client_type,
            )

        try:
            return self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.add_client",
                exc=exc,
                reason=f"KSM client registration failed: {type(exc).__name__}: {exc}",
                next_action=(
                    "keeper secrets-manager client add --app <app_uid> --name <client_name>"
                ),
            ) from exc

    def ksm_client_remove(
        self,
        app_uid: str,
        client_identifiers: list[str],
        *,
        force: bool = True,
    ) -> None:
        """Remove one or more KSM client devices from an application."""
        try:
            commander_api = keeper_api_module()
            ksm_command = _ksm_command()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.remove_client",
                exc=exc,
                reason=f"Commander KSMCommand is unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "KSMCommand.remove_client(params, app_uid, client_names_and_hashes, force)"
                ),
            ) from exc

        def run_once() -> None:
            params = self._get_keeper_params()
            remove_all = any(item in {"*", "all"} for item in client_identifiers)
            if remove_all:
                if not hasattr(ksm_command, "remove_all_clients"):
                    raise CapabilityError.from_command(
                        family="keeper-ksm.v1",
                        command="KSMCommand.remove_all_clients",
                        reason="Commander KSMCommand has no remove_all_clients API",
                        next_action=(
                            "need KSMCommand.remove_all_clients(params, app_name_or_uid, force); "
                            "manual fallback: keeper secrets-manager client remove --app "
                            "<app_uid> --client all --force"
                        ),
                    )
                ksm_command.remove_all_clients(params, app_uid, force)
            else:
                if not hasattr(ksm_command, "remove_client"):
                    raise CapabilityError.from_command(
                        family="keeper-ksm.v1",
                        command="KSMCommand.remove_client",
                        reason="Commander KSMCommand has no remove_client API",
                        next_action=(
                            "need KSMCommand.remove_client(params, app_name_or_uid, "
                            "client_names_and_hashes, force); manual fallback: keeper "
                            "secrets-manager client remove --app <app_uid> --client "
                            "<name_or_id> --force"
                        ),
                    )
                ksm_command.remove_client(params, app_uid, client_identifiers, force=force)
            if hasattr(commander_api, "sync_down"):
                commander_api.sync_down(params)

        try:
            self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.remove_client",
                exc=exc,
                reason=f"KSM client removal failed: {type(exc).__name__}: {exc}",
                next_action=(
                    "keeper secrets-manager client remove --app <app_uid> "
                    "--client <name_or_id> --force"
                ),
            ) from exc

    def ksm_app_marker(self, app_uid: str) -> dict[str, Any] | None:
        """Best-effort read of the SDK ownership marker from a KSM app record or sidecar."""
        try:
            raw = self._run_cmd(["get", app_uid, "--format", "json"])
            item = _load_json(raw, command="get <ksm_app_uid> --format json")
        except CapabilityError:
            item = None
        if isinstance(item, dict):
            marker = decode_marker(_extract_marker_field(item))
            if isinstance(marker, dict):
                return marker
        sidecar_markers = self._load_ksm_sidecar_markers()
        sidecar_marker = sidecar_markers.get(app_uid)
        return dict(sidecar_marker) if isinstance(sidecar_marker, dict) else None

    def ksm_app_share_rows(self, app_uid: str, *, app_uid_ref: str) -> list[dict[str, Any]]:
        """Best-effort KSM app-share readback for editable-permission updates."""
        try:
            utils = keeper_utils_module()
            ksm_command = _ksm_command()
        except CapabilityError:
            return []
        if not hasattr(ksm_command, "get_app_info"):
            return []

        def run_once() -> list[dict[str, Any]]:
            params = self._get_keeper_params()
            app_infos = ksm_command.get_app_info(params, app_uid) or []
            rows: list[dict[str, Any]] = []
            for app_info in app_infos:
                for share in getattr(app_info, "shares", None) or []:
                    share_type = getattr(share, "shareType", None)
                    if str(share_type) not in {"0", "SHARE_TYPE_RECORD"}:
                        continue
                    secret_uid_raw = getattr(share, "secretUid", None)
                    if isinstance(secret_uid_raw, bytes):
                        secret_uid = str(utils.base64_url_encode(secret_uid_raw))
                    else:
                        secret_uid = str(secret_uid_raw or "")
                    if not secret_uid:
                        continue
                    rows.append(
                        {
                            "record_uid_ref": self._vault_record_ref_for_uid(secret_uid),
                            "app_uid_ref": f"keeper-ksm:apps:{app_uid_ref}",
                            "editable": bool(getattr(share, "editable", False)),
                            "keeper_uid": f"{app_uid}|{secret_uid}",
                        }
                    )
            return rows

        try:
            return self._with_keeper_session_refresh(run_once)
        except Exception:  # noqa: BLE001 - intentional broad catch: KSM readback fallback
            return []

    def gateway_bound_app_name(self, row: dict[str, str]) -> tuple[str | None, str | None]:
        """Resolve the KSM app title for a gateway row, or explain why not."""
        app_title = row.get("app_title") or ""
        if app_title:
            return app_title, None

        app_uid = row.get("app_uid") or ""
        next_action = (
            "next_action=confirm the gateway's bound KSM application in the Keeper UI "
            "(PAM Gateway details / Secrets Manager Applications) and update the manifest "
            "or tenant to match"
        )
        if not app_uid:
            return (
                None,
                "CLI output exposed neither a KSM app name nor a KSM app UID for this gateway; "
                f"`secrets-manager app list --format json` is application-only and cannot link "
                f"an unlabelled gateway to an app. {next_action}",
            )

        try:
            app_rows = self._app_rows()
        except (CapabilityError, OSError) as exc:
            return (
                None,
                "CLI output exposed only KSM app UID "
                f"'{app_uid}', and `secrets-manager app list --format json` could not be read: "
                f"{exc}. {next_action}",
            )

        app_by_uid = {item["app_uid"]: item for item in app_rows if item.get("app_uid")}
        resolved = app_by_uid.get(app_uid)
        if resolved and resolved.get("app_title"):
            return resolved["app_title"], None
        return (
            None,
            "CLI output exposed only KSM app UID "
            f"'{app_uid}', and `secrets-manager app list --format json` did not resolve it "
            f"to a visible application name. {next_action}",
        )


__all__ = [
    "_KSM_APP_LIST_AUTH_TOKENS",
    "_KSM_DISCOVER_BLOCKS",
    "_OTAT_URL_RE",
    "KsmHandler",
    "_extract_otat_url",
    "_ksm_allowed_ips_for_client",
    "_ksm_app_list_error_is_empty_inventory",
    "_ksm_client_list_items",
    "_ksm_client_merge_key",
    "_ksm_detail_rows",
    "_ksm_merge_client_rows",
    "_ksm_secret_uid_from_share",
    "_ksm_share_type_from_share",
    "_ksm_string_list",
    "_ksm_unlock_ip_for_client",
]
