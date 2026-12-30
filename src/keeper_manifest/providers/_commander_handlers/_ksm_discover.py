"""Discovery mixin for the keeper-ksm.v1 Commander integration."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.metadata import decode_marker, is_accepted_manager
from keeper_manifest.providers._commander_cli_helpers import (
    _extract_marker_field,
    _load_json,
)
from keeper_manifest.providers._commander_facade import (
    keeper_utils_module,
)
from keeper_manifest.providers._commander_handlers._ksm_helpers import (
    _KSM_DISCOVER_BLOCKS,
    _ksm_build_client_row_from_live_client,
    _ksm_build_client_rows_from_app_detail,
    _ksm_client_list_items,
    _ksm_detail_rows,
    _ksm_merge_client_rows,
    _ksm_read_app_marker,
    _ksm_resolve_gateway_bound_app_name,
    _ksm_secret_uid_from_share,
    _ksm_share_type_from_share,
)
from keeper_manifest.providers.commander_cli import _KSM_APP_RESOURCE_TYPE

if TYPE_CHECKING:
    pass


def _runtime() -> Any:
    from keeper_manifest.providers._commander_handlers import ksm

    return ksm


def _ksm_command() -> Any:
    return _runtime()._ksm_command()


def _commander_api_or_none() -> Any:
    return _runtime()._commander_api_or_none()


class _KsmDiscoverMixin:
    """Discovery methods for KsmHandler."""

    _resolve_target_mc: Any
    _run_in_mc_if_needed: Any
    _get_manifest_source: Any
    _get_manifest_name: Any
    _vault_record_ref_for_uid: Any
    _has_app_rows_cache: Any
    _app_rows: Any
    _app_share_rows: Any
    _get_keeper_params: Any
    _with_keeper_session_refresh: Any
    _run_cmd: Any
    _load_ksm_sidecar_markers: Any
    ksm_app_rows: Any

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

        app_rows = list(self._app_rows())
        seen_names: dict[str, str] = {}
        seen_uids: set[str] = set()
        for row in app_rows:
            app_uid = str(row.get("app_uid") or "")
            app_name = str(row.get("app_title") or row.get("app_name") or "").strip()
            if not app_uid:
                continue
            if app_uid in seen_uids:
                raise CapabilityError(reason="duplicate native KSM application UID")
            seen_uids.add(app_uid)
            if app_name:
                key = app_name.casefold()
                if key in seen_names:
                    raise CapabilityError(reason="ambiguous KSM application name")
                seen_names[key] = app_uid

        details = self._bulk_app_details(sorted(seen_uids))
        for row in app_rows:
            app_uid = str(row.get("app_uid") or "")
            app_name = str(row.get("app_title") or row.get("app_name") or "").strip()
            if not app_uid:
                continue

            is_unowned = self._ksm_app_is_unowned(app_uid)
            marker = {} if is_unowned else (self.ksm_app_marker(app_uid) or {})
            uid_ref = (
                app_uid
                if is_unowned
                else self._ksm_uid_ref_for_live_app(
                    app_uid=app_uid,
                    app_name=app_name,
                    marker=marker,
                    desired=desired,
                )
            )
            app_uid_ref = f"keeper-ksm:apps:{uid_ref}"
            app_refs_by_uid[app_uid] = app_uid_ref
            if app_name and not is_unowned:
                app_name_key = app_name.casefold()
                if app_name_key in app_refs_by_name:
                    raise CapabilityError(reason="ambiguous KSM application name")
                app_refs_by_name[app_name_key] = app_uid_ref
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

            detail = details.get(app_uid) or self.ksm_app_detail(app_uid)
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

    def _bulk_app_details(self, app_uids: list[str]) -> dict[str, dict[str, Any]]:
        """Read every application in one request, in the shape of ``app get``.

        One request per application trips Keeper's per-admin rate limit on tenants
        with many of them. Returns ``{}`` when the bulk call is unavailable or
        returns an unexpected shape, so the caller falls back to one-by-one reads
        that fail closed on individual errors.
        """
        from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
            _is_live_commander_params,
        )

        try:
            params = self._get_keeper_params()
            read = getattr(_ksm_command(), "get_app_info_bulk", None)
            if not app_uids or not _is_live_commander_params(params) or not callable(read):
                return {}
            encode = keeper_utils_module().base64_url_encode
            infos = read(params, app_uids)
            out: dict[str, dict[str, Any]] = {}
            for info in infos:
                uid = str(encode(info.appRecordUid))
                clients = info.clients
                shares = info.shares
                if (
                    not uid
                    or not isinstance(clients, (list, tuple))
                    or not isinstance(shares, (list, tuple))
                ):
                    return {}
                out[uid] = {
                    "app_uid": uid,
                    "client_devices": [
                        {
                            "device_name": client.id,
                            "client_id": str(encode(client.clientId)),
                            "ip_lock_enabled": client.lockIp,
                            "ip_address": client.ipAddress or None,
                        }
                        for client in clients
                        if client.appClientType == 1  # GENERAL; gateways are not KSM devices
                    ],
                    "shares": [
                        {
                            "share_type": "SHARED_FOLDER" if share.shareType == 1 else "RECORD",
                            "uid": str(encode(share.secretUid)),
                            "editable": share.editable,
                        }
                        for share in shares
                    ],
                }
            return out
        except Exception:  # noqa: BLE001 - the one-by-one path reports its own errors
            return {}

    def _ksm_desired_indexes(self) -> dict[str, Any]:
        from keeper_manifest.providers._commander_handlers._ksm_helpers import (
            _build_ksm_desired_indexes,
        )

        return _build_ksm_desired_indexes(self._get_manifest_source())

    def _ksm_uid_ref_for_live_app(
        self,
        *,
        app_uid: str,
        app_name: str,
        marker: Mapping[str, Any],
        desired: Mapping[str, Any],
    ) -> str:
        from keeper_manifest.providers._commander_handlers._ksm_helpers import (
            _resolve_ksm_uid_ref_for_live_app,
        )

        return _resolve_ksm_uid_ref_for_live_app(
            app_uid=app_uid,
            app_name=app_name,
            marker=marker,
            desired=desired,
            manifest_name=self._get_manifest_name(),
            app_resource_type=_KSM_APP_RESOURCE_TYPE,
        )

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

    def _is_application_record(self, app_uid: str) -> bool:
        from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
            _ensure_vault_session_synced,
        )

        try:
            params = self._get_keeper_params()
            # A fresh session has no records yet. Without them every application needs a
            # `get`, which fails for this record type and makes Commander log in again.
            _ensure_vault_session_synced(params)
        except (CapabilityError, AttributeError, KeyError, RuntimeError, TypeError, ValueError):
            # No in-process session is available, so fall back to the command path.
            return False
        cache = getattr(params, "record_cache", None)
        cached = cache.get(app_uid) if isinstance(cache, Mapping) else None
        return isinstance(cached, Mapping) and cached.get("version") == 5

    def _ksm_app_is_unowned(self, app_uid: str) -> bool:
        try:
            params = self._get_keeper_params()
        except (CapabilityError, AttributeError, RuntimeError):
            return True
        if params is None:
            return True
        owners = getattr(params, "record_owner_cache", None)
        if not isinstance(owners, Mapping):
            return True
        return getattr(owners.get(app_uid), "owner", None) is not True

    def ksm_app_marker(self, app_uid: str) -> dict[str, Any] | None:
        """Best-effort read of the SDK ownership marker from a KSM app record or sidecar."""
        from keeper_manifest.providers._commander_handlers._ksm_helpers import (  # noqa: PLC0415
            _ksm_sidecar_is_shared,
        )

        manifest_name = (
            self._get_manifest_name()
            if callable(getattr(self, "_get_manifest_name", None))
            else None
        )
        if self._is_application_record(app_uid):
            try:
                params = self._get_keeper_params()
            except (CapabilityError, AttributeError, RuntimeError):
                return None
            owners = getattr(params, "record_owner_cache", None)
            if (
                not isinstance(owners, Mapping)
                or getattr(owners.get(app_uid), "owner", None) is not True
            ):
                return None
            cache = getattr(params, "record_cache", None)
            rec = cache.get(app_uid) if isinstance(cache, Mapping) else None
            if isinstance(rec, Mapping) and _ksm_sidecar_is_shared(params, app_uid, rec):
                return None
            # An application record has no custom fields, so only the note can hold a marker.
            marker = self._load_ksm_sidecar_markers().get(app_uid)
            if not isinstance(marker, dict):
                return None
            if not is_accepted_manager(marker.get("manager")):
                return None
            marker_manifest = marker.get("manifest")
            if not isinstance(marker_manifest, str) or not marker_manifest:
                return None
            if manifest_name and marker_manifest != manifest_name:
                return None
            return dict(marker)
        return _ksm_read_app_marker(
            app_uid,
            run_cmd=self._run_cmd,
            load_json=_load_json,
            extract_marker_field=_extract_marker_field,
            decode_marker_fn=decode_marker,
            load_sidecar_markers=self._load_ksm_sidecar_markers,
            get_keeper_params=getattr(self, "_get_keeper_params", None),
            manifest_name=manifest_name,
        )

    def ksm_app_share_rows(self, app_uid: str, *, app_uid_ref: str) -> list[dict[str, Any]]:
        """Best-effort KSM app-share readback for editable-permission updates."""
        try:
            utils, ksm_command = keeper_utils_module(), _ksm_command()
        except CapabilityError:
            return []
        if not hasattr(ksm_command, "get_app_info"):
            return []

        def run_once() -> list[dict[str, Any]]:
            from keeper_manifest.providers._commander_handlers._ksm_helpers import (
                _ksm_extract_share_rows_from_app_infos,
            )

            return _ksm_extract_share_rows_from_app_infos(
                ksm_command.get_app_info(self._get_keeper_params(), app_uid),
                app_uid=app_uid,
                app_uid_ref=app_uid_ref,
                utils=utils,
                vault_record_ref_for_uid=self._vault_record_ref_for_uid,
            )

        try:
            return self._with_keeper_session_refresh(run_once)
        except Exception:  # noqa: BLE001 - intentional broad catch: KSM readback fallback
            return []

    def gateway_bound_app_name(self, row: dict[str, str]) -> tuple[str | None, str | None]:
        """Resolve the KSM app title for a gateway row, or explain why not."""
        return _ksm_resolve_gateway_bound_app_name(row, app_rows_fn=self._app_rows)
