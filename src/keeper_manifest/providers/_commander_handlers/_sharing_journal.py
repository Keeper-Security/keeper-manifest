"""Journaling, pre-observation, and matching mixin for SharingHandler."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import (
    MARKER_VERSION,
    is_accepted_manager,
)
from keeper_manifest.providers._commander.provider_helpers import (
    _pilot_observation,
    _pilot_session,
)
from keeper_manifest.providers._commander_cli_helpers import _load_json
from keeper_manifest.providers._commander_handlers._sharing_helpers import (
    _SHARED_FOLDER_DEFAULT_SPECS,
    _require_payload_str,
    _sharing_grantee,
    _sharing_uid_ref_from_ref,
)
from keeper_manifest.providers._commander_pace import (
    sharing_discover_acl_enabled,
)
from keeper_manifest.providers._gateway.sharing_effects import (
    read_sharing_object_json as _gw_read_sharing_object_json,
)
from keeper_manifest.providers._gateway.sharing_effects import (
    sync_sharing_session as _gw_sync_sharing_session,
)


class _SharingJournalMixin:
    """Journaling, pre-observation, and matching methods for SharingHandler."""

    _declared_sharing_manifest: Any
    _enter_journal_scope: Any
    _exit_journal_scope: Any
    _get_folder_uid: Any
    _journal_manifest_name: Any
    _journal_native_defaults: Any
    _journal_prior: Any
    _journal_record_uid: Any
    _owns_sharing_row: Any
    _read_native_shared_folder_defaults: Any
    _route_discover_share_folder_acl_rows: Any
    _route_discover_shared_folder_acl: Any
    _route_discover_sharing_sidecars: Any
    _route_resolve_record_ref: Any
    _route_resolve_ref: Any
    _run_cmd: Any
    _sharing_full_payload: Any
    _state_owner: Any

    def _journal_preobserve(self, change: Any) -> Any:
        saved_scope = (
            self._enter_journal_scope(change.manifest_name.strip())
            if not self._journal_manifest_name
            and isinstance(change.manifest_name, str)
            and change.manifest_name.strip()
            else None
        )
        try:
            self._journal_prior = None
            self._journal_native_defaults = None
            self._journal_record_uid = ""
            session = _pilot_session(self)
            if session is not None:
                session._assert_identity()
            if change.kind in {ChangeKind.UPDATE, ChangeKind.DELETE}:
                rows = self._route_discover_sharing_sidecars()
                matches = [r for r in rows if self._owns_sharing_row(r, change)]
                if (
                    not matches
                    and change.resource_type == "sharing_share_folder"
                    and sharing_discover_acl_enabled()
                ):
                    matches = [
                        r
                        for r in self._route_discover_share_folder_acl_rows(rows)
                        if self._owns_sharing_row(r, change)
                    ]
                if len(matches) != 1:
                    raise CapabilityError(
                        reason="sharing journal target lacks fresh scoped ownership"
                    )
                self._journal_prior = matches[0]
            if change.resource_type == "sharing_shared_folder" and change.kind is ChangeKind.UPDATE:
                self._journal_native_defaults = self._read_native_shared_folder_defaults(
                    str(change.keeper_uid or "")
                )
            if change.resource_type == "sharing_share_folder" and change.kind in {
                ChangeKind.CREATE,
                ChangeKind.UPDATE,
                ChangeKind.DELETE,
            }:
                if change.kind is ChangeKind.DELETE:
                    payload = dict(
                        (self._journal_prior.payload if self._journal_prior is not None else None)
                        or change.before
                        or {}
                    )
                    payload.pop("_sidecar_uid", None)
                else:
                    payload = self._sharing_full_payload(change)
                if payload.get("kind") != "grantee":
                    raise CapabilityError(
                        reason=(
                            "sharing delete lacks authoritative absence readback; refusing before effects"
                            if change.kind is ChangeKind.DELETE
                            else "authoritative shared-folder ACL unavailable; refusing before effects"
                        )
                    )
                uid = self._route_resolve_ref(
                    _require_payload_str(payload, "shared_folder_uid_ref", change),
                    expected_resource_type="sharing_shared_folder",
                )
                if (
                    change.kind is ChangeKind.DELETE
                    and payload.get("shared_folder_uid")
                    and str(payload["shared_folder_uid"]) != uid
                ):
                    raise CapabilityError(
                        reason="authoritative shared-folder ACL unavailable; refusing before effects"
                    )
                grantee = payload.get("grantee") or {}
                grantee_kind = grantee.get("kind") if isinstance(grantee, Mapping) else None
                if not isinstance(grantee_kind, str):
                    if payload.get("user_email"):
                        grantee_kind = "user"
                    elif payload.get("team_uid_ref"):
                        grantee_kind = "team"
                collection = (
                    {"user": "users", "team": "teams"}.get(grantee_kind)
                    if isinstance(grantee_kind, str)
                    else None
                )
                acl = self._route_discover_shared_folder_acl(shared_folder_uid=uid)
                # Availability, not desired equality: CREATE may add a new grantee,
                # UPDATE may change permissions, and DELETE requires authoritative ACL readback.
                if (
                    collection is None
                    or not isinstance(acl, dict)
                    or not isinstance(acl.get(collection), list)
                    or (
                        "default" in acl
                        and (
                            not isinstance(acl["default"], dict)
                            or any(
                                type(acl["default"].get(key)) is not bool
                                for key in (
                                    "manage_records",
                                    "manage_users",
                                    "can_edit",
                                    "can_share",
                                )
                            )
                        )
                    )
                ):
                    raise CapabilityError(
                        reason="authoritative shared-folder ACL unavailable; refusing before effects"
                    )
            if change.kind is ChangeKind.DELETE:
                if change.resource_type not in {
                    "sharing_folder",
                    "sharing_shared_folder",
                    "sharing_share_folder",
                }:
                    raise CapabilityError(
                        reason="sharing delete lacks authoritative absence readback; refusing before effects"
                    )
                if change.resource_type in {"sharing_folder", "sharing_shared_folder"}:
                    remote = _load_json(
                        _gw_read_sharing_object_json(self._run_cmd, change.keeper_uid),
                        command="get --format json",
                    )
                    if (
                        not isinstance(remote, dict)
                        or str(remote.get("folder_uid") or remote.get("shared_folder_uid") or "")
                        != change.keeper_uid
                    ):
                        raise CapabilityError(
                            reason="sharing delete lacks authoritative exact UID readback; refusing before effects"
                        )
            if (
                change.resource_type == "sharing_record_share"
                and change.kind is not ChangeKind.DELETE
            ):
                payload = self._sharing_full_payload(change)
                uid = self._route_resolve_record_ref(
                    _require_payload_str(payload, "record_uid_ref", change)
                )
                _require_payload_str(payload, "user_email", change)
                remote = _load_json(
                    _gw_read_sharing_object_json(self._run_cmd, uid), command="get --format json"
                )
                if (
                    not isinstance(remote, dict)
                    or remote.get("record_uid") != uid
                    or not isinstance(remote.get("user_permissions"), list)
                ):
                    raise CapabilityError(
                        reason="authoritative record ACL readback unavailable; refusing before effects"
                    )
                self._journal_record_uid = uid
        finally:
            if saved_scope is not None:
                self._exit_journal_scope(saved_scope, clear_row_state=False)

    def _active_observation_manifest(self, change: Any) -> str:
        raw_after = getattr(change, "after", None)
        raw_marker = raw_after.get("marker") if isinstance(raw_after, Mapping) else None
        marker_manifest = (
            raw_marker.get("manifest", "").strip()
            if isinstance(raw_marker, Mapping) and isinstance(raw_marker.get("manifest"), str)
            else ""
        )
        change_manifest = (
            change.manifest_name.strip()
            if isinstance(change.manifest_name, str) and change.manifest_name.strip()
            else ""
        )
        declared = self._declared_sharing_manifest()
        if declared and (
            (change_manifest and change_manifest != declared)
            or (marker_manifest and marker_manifest != declared)
        ):
            return ""
        if change_manifest and marker_manifest and change_manifest != marker_manifest:
            return ""
        return (
            declared
            or change_manifest
            or marker_manifest
            or str(getattr(self, "_journal_manifest_name", "") or "").strip()
            or "vault-sharing"
        )

    @staticmethod
    def _sidecar_shared_folder_uid(
        row_payload: Mapping[str, Any],
        row_manifest: str,
        all_rows: list[LiveRecord] | None,
        expected_folder: str | None = None,
    ) -> str:
        direct = str(row_payload.get("shared_folder_uid") or "").strip()
        raw_ref = str(row_payload.get("shared_folder_uid_ref") or "").strip()
        if not raw_ref:
            return direct
        if all_rows:
            try:
                sf_uid_ref = _sharing_uid_ref_from_ref(raw_ref)
            except CapabilityError:
                return ""
            parent_uids = [
                str(r.keeper_uid or "").strip()
                for r in all_rows
                if r.resource_type == "sharing_shared_folder"
                and (not expected_folder or r.folder_uid == expected_folder)
                and isinstance(r.marker, Mapping)
                and is_accepted_manager(r.marker.get("manager"))
                and r.marker.get("version") == MARKER_VERSION
                and r.marker.get("resource_type") == "sharing_shared_folder"
                and isinstance(r.marker.get("manifest"), str)
                and r.marker["manifest"].strip() == row_manifest
                and r.marker.get("uid_ref") == sf_uid_ref
                and str(r.keeper_uid or "").strip()
            ]
            if len(parent_uids) > 1:
                return ""
            if len(parent_uids) == 1:
                if direct and direct != parent_uids[0]:
                    return ""
                return parent_uids[0]
        return direct

    def _is_unrelated_sibling_symbolic_sidecar(
        self,
        row: LiveRecord,
        change: Any,
        *,
        active_manifest: str,
        prior_sidecar_uid: str = "",
        target_sf_uid: str = "",
        all_rows: list[LiveRecord] | None = None,
    ) -> bool:
        if not active_manifest:
            return False
        if (
            change.resource_type not in {"sharing_share_folder", "sharing_record_share"}
            or row.resource_type != change.resource_type
        ):
            return False
        row_payload = row.payload if isinstance(row.payload, Mapping) else {}
        row_sidecar_uid = str(row_payload.get("_sidecar_uid") or "")
        if prior_sidecar_uid and row_sidecar_uid == prior_sidecar_uid:
            return False
        if str(row_payload.get("keeper_uid") or "").strip() != str(row.keeper_uid or "").strip():
            return False
        expected_folder = self._get_folder_uid()
        if expected_folder and row.folder_uid != expected_folder:
            return False
        marker = row.marker if isinstance(row.marker, Mapping) else None
        if marker is None:
            return False
        raw_manifest = marker.get("manifest")
        raw_uid_ref = marker.get("uid_ref")
        if (
            not is_accepted_manager(marker.get("manager"))
            or marker.get("version") != MARKER_VERSION
            or marker.get("resource_type") != change.resource_type
            or not isinstance(raw_uid_ref, str)
            or not raw_uid_ref.strip()
            or not isinstance(raw_manifest, str)
            or not raw_manifest.strip()
            or raw_manifest.strip() == active_manifest
        ):
            return False
        row_manifest = raw_manifest.strip()
        if change.resource_type == "sharing_share_folder":
            row_sf_uid = self._sidecar_shared_folder_uid(
                row_payload, row_manifest, all_rows, expected_folder=expected_folder
            )
            if not row_sf_uid or not target_sf_uid or row_sf_uid == target_sf_uid:
                return False
        elif not (
            str(row_payload.get("record_uid_ref") or "").strip()
            and str(row_payload.get("user_email") or "").strip()
        ):
            return False
        return True

    def _observe_journal_row(self, change: Any, result: Any) -> Any:
        saved_scope = (
            self._enter_journal_scope(change.manifest_name.strip())
            if not self._journal_manifest_name
            and isinstance(change.manifest_name, str)
            and change.manifest_name.strip()
            else None
        )
        try:
            rows = self._route_discover_sharing_sidecars()
            uid = result.keeper_uid or change.keeper_uid or ""
            prior = getattr(self, "_journal_prior", None)
            prior_sidecar_uid = (
                str((prior.payload or {}).get("_sidecar_uid") or "") if prior is not None else ""
            )
            active_manifest = self._active_observation_manifest(change)
            target_sf_uid = ""
            if (
                change.resource_type == "sharing_share_folder"
                and change.kind is not ChangeKind.DELETE
            ):
                owned_direct = [
                    r
                    for r in rows
                    if r.keeper_uid == uid
                    and r.resource_type == change.resource_type
                    and self._owns_sharing_row(r, change)
                ]
                if not owned_direct:
                    rows = [*rows, *self._route_discover_share_folder_acl_rows(rows)]
                    owned_direct = [
                        r
                        for r in rows
                        if r.keeper_uid == uid
                        and r.resource_type == change.resource_type
                        and self._owns_sharing_row(r, change)
                    ]
                if len(owned_direct) == 1:
                    target_sf_uid = str(
                        (owned_direct[0].payload or {}).get("shared_folder_uid") or ""
                    ).strip()
                if not target_sf_uid:
                    obs_payload = (
                        (change.after if isinstance(change.after, Mapping) else None)
                        or (prior.payload if prior is not None else None)
                        or (change.before if isinstance(change.before, Mapping) else None)
                        or {}
                    )
                    sf_ref = str(obs_payload.get("shared_folder_uid_ref") or "").strip()
                    if sf_ref:
                        try:
                            target_sf_uid = self._route_resolve_ref(
                                sf_ref, expected_resource_type="sharing_shared_folder"
                            )
                        except CapabilityError:
                            target_sf_uid = str(obs_payload.get("shared_folder_uid") or "").strip()
                    else:
                        target_sf_uid = str(obs_payload.get("shared_folder_uid") or "").strip()
            matches = [
                r
                for r in rows
                if r.keeper_uid == uid
                and r.resource_type == change.resource_type
                and not self._is_unrelated_sibling_symbolic_sidecar(
                    r,
                    change,
                    active_manifest=active_manifest,
                    prior_sidecar_uid=prior_sidecar_uid,
                    target_sf_uid=target_sf_uid,
                    all_rows=rows,
                )
            ]
            if change.kind is ChangeKind.DELETE:
                absent = False
                sf_uid = ""
                if change.resource_type == "sharing_share_folder":
                    payload = dict(
                        (prior.payload if prior is not None else None) or change.before or {}
                    )
                    payload.pop("_sidecar_uid", None)
                    if payload.get("kind") != "grantee":
                        raise CapabilityError(
                            reason="sharing delete recovery needs authoritative remote absence; manual verification required"
                        )
                    grantee_kind, identifier = _sharing_grantee(payload)
                    collection = "users" if grantee_kind == "user" else "teams"
                    sf_ref = str(payload.get("shared_folder_uid_ref") or "").strip()
                    if sf_ref:
                        try:
                            sf_uid = self._route_resolve_ref(
                                sf_ref, expected_resource_type="sharing_shared_folder"
                            )
                        except CapabilityError:
                            sf_uid = str(payload.get("shared_folder_uid") or "").strip()
                            if not sf_uid:
                                raise
                        else:
                            if (
                                payload.get("shared_folder_uid")
                                and str(payload["shared_folder_uid"]) != sf_uid
                            ):
                                raise CapabilityError(
                                    reason="authoritative shared-folder ACL unavailable; manual verification required"
                                )
                    else:
                        sf_uid = str(payload.get("shared_folder_uid") or "").strip()
                    if not sf_uid:
                        raise CapabilityError(
                            reason="sharing delete recovery needs authoritative remote absence; manual verification required"
                        )
                    try:
                        acl = self._route_discover_shared_folder_acl(shared_folder_uid=sf_uid)
                    except CapabilityError as exc:
                        text = f"{exc.reason}\n{exc.context.get('stderr', '')}"
                        absent = bool(
                            sf_uid
                            and any(
                                line.strip().endswith(f"Cannot find any object with UID: {sf_uid}")
                                for line in text.splitlines()
                            )
                        )
                        if not absent:
                            raise CapabilityError(
                                reason="sharing delete recovery needs authoritative remote absence; manual verification required"
                            ) from exc
                    else:
                        if (
                            not isinstance(acl, dict)
                            or not isinstance(acl.get(collection), list)
                            or (
                                "default" in acl
                                and (
                                    not isinstance(acl["default"], dict)
                                    or any(
                                        type(acl["default"].get(key)) is not bool
                                        for key in (
                                            "manage_records",
                                            "manage_users",
                                            "can_edit",
                                            "can_share",
                                        )
                                    )
                                )
                            )
                        ):
                            raise CapabilityError(
                                reason="authoritative shared-folder ACL unavailable; manual verification required"
                            )
                        if grantee_kind == "user":
                            target_email = identifier.casefold()
                            absent = not any(
                                isinstance(u, Mapping)
                                and str(u.get("username") or u.get("user_email") or "")
                                .strip()
                                .casefold()
                                == target_email
                                for u in acl[collection]
                            )
                            if not absent:
                                owner: Any = (
                                    self._state_owner if self._state_owner is not None else self
                                )
                                deferred = getattr(owner, "_deferred_sole_owner_revokes", None)
                                if deferred and change.uid_ref in deferred:
                                    absent = True
                        else:
                            team_candidates = {identifier}
                            raw_grantee = payload.get("grantee")
                            if isinstance(raw_grantee, Mapping):
                                for t_key in ("team_uid", "team_uid_ref"):
                                    t_val = str(raw_grantee.get(t_key) or "").strip()
                                    if t_val:
                                        team_candidates.add(t_val)
                            for t_key in ("team_uid", "team_uid_ref"):
                                t_val = str(payload.get(t_key) or "").strip()
                                if t_val:
                                    team_candidates.add(t_val)
                            absent = not any(
                                isinstance(t, Mapping)
                                and (
                                    str(t.get("team_uid") or "").strip() in team_candidates
                                    or str(t.get("team_uid_ref") or "").strip() in team_candidates
                                    or str(t.get("name") or "").strip() in team_candidates
                                )
                                for t in acl[collection]
                            )
                else:
                    try:
                        _gw_read_sharing_object_json(self._run_cmd, uid)
                    except CapabilityError as exc:
                        # Match only the pinned Get command's exact-UID absence diagnostic.
                        text = f"{exc.reason}\n{exc.context.get('stderr', '')}"
                        absent = bool(
                            uid
                            and any(
                                line.strip().endswith(f"Cannot find any object with UID: {uid}")
                                for line in text.splitlines()
                            )
                        )
                        if not absent:
                            raise CapabilityError(
                                reason="sharing delete recovery needs authoritative remote absence; manual verification required"
                            ) from exc
                owned_sidecar_remains = any(
                    self._owns_sharing_row(r, change)
                    or (
                        bool(prior_sidecar_uid)
                        and str((r.payload or {}).get("_sidecar_uid") or "") == prior_sidecar_uid
                    )
                    for r in rows
                )
                del_target_sf_uid = sf_uid if change.resource_type == "sharing_share_folder" else ""
                conflicting_sidecar = any(
                    r.keeper_uid == uid
                    and not self._owns_sharing_row(r, change)
                    and not self._is_unrelated_sibling_symbolic_sidecar(
                        r,
                        change,
                        active_manifest=active_manifest,
                        prior_sidecar_uid=prior_sidecar_uid,
                        target_sf_uid=del_target_sf_uid,
                        all_rows=rows,
                    )
                    for r in rows
                )
                owned_del = (
                    # The mutation already revalidated native ownership. After
                    # deletion there is no native owner to read: bind the prior
                    # scoped identity, then independently require exact absence.
                    bool(
                        prior.keeper_uid == uid
                        and self._owns_sharing_row(prior, change, require_native_owner=False)
                    )
                    if prior is not None
                    else bool(uid and not conflicting_sidecar)
                )
                return _pilot_observation(
                    _pilot_session(self),
                    change,
                    result,
                    rows,
                    owned=owned_del,
                    desired=bool(absent and not owned_sidecar_remains),
                )
            row = matches[0] if len(matches) == 1 else None
            owned = bool(row and self._owns_sharing_row(row, change))
            if (
                owned
                and change.kind is ChangeKind.UPDATE
                and row is not None
                and "_sidecar_uid" not in (row.payload or {})
                and (row.marker or {}).get("uid_ref") != change.uid_ref
            ):
                owned = False
            desired = bool(
                row
                and all(
                    row.payload.get(k) == v
                    for k, v in (change.after or {}).items()
                    if k not in {"uid_ref", "keeper_uid", "marker"}
                )
            )
            if change.resource_type in {"sharing_folder", "sharing_shared_folder"}:
                # Sync folders best-effort before live folder readback so newly created folders are visible.
                try:
                    get_params = getattr(self._state_owner, "_get_keeper_params", None)
                    if callable(get_params):
                        params = get_params()
                        _gw_sync_sharing_session(params)
                except (PermissionError, OwnershipError):
                    raise
                except (CapabilityError, AttributeError, TypeError, OSError):
                    pass
                # Prove the real folder, not merely the sidecar describing one.
                remote = _load_json(
                    _gw_read_sharing_object_json(self._run_cmd, uid), command="get --format json"
                )
                expected_path = str((change.after or {}).get("path") or "").strip("/")
                remote_path = str(
                    (remote.get("path") or remote.get("name") or "")
                    if isinstance(remote, dict)
                    else ""
                ).strip("/")
                expected_leaf = expected_path.rsplit("/", 1)[-1] if expected_path else ""
                path_matches = bool(
                    remote_path == expected_path
                    or (
                        remote_path
                        and expected_leaf
                        and remote_path == expected_leaf
                        and not remote.get("path")
                    )
                )
                desired = bool(
                    desired
                    and isinstance(remote, dict)
                    and str(
                        remote.get("folder_uid")
                        or remote.get("shared_folder_uid")
                        or remote.get("uid")
                        or ""
                    )
                    == uid
                    and path_matches
                )
                if change.resource_type == "sharing_shared_folder":
                    after_map = change.after or {}
                    for default_key, native_key, _ in _SHARED_FOLDER_DEFAULT_SPECS:
                        side_val = row.payload.get(default_key) if row is not None else None
                        exp_val = after_map.get(default_key, side_val)
                        if isinstance(remote, dict) and native_key in remote:
                            act_val = remote[native_key]
                            dual_ok = type(act_val) is bool and (
                                default_key not in remote
                                or (
                                    type(remote[default_key]) is bool
                                    and remote[default_key] is act_val
                                )
                            )
                        elif isinstance(remote, dict) and default_key in remote:
                            act_val = remote[default_key]
                            dual_ok = type(act_val) is bool
                        else:
                            act_val = None
                            dual_ok = False
                        desired = bool(
                            desired
                            and type(exp_val) is bool
                            and type(side_val) is bool
                            and side_val is exp_val
                            and dual_ok
                            and act_val is exp_val
                        )
            elif change.resource_type == "sharing_share_folder":
                desired = bool(desired and row and self._native_folder_acl_matches(change, row))
            elif change.resource_type == "sharing_record_share":
                desired = bool(desired and row and self._native_record_acl_matches(change, row))
            else:
                desired = False
            return _pilot_observation(
                _pilot_session(self), change, result, rows, owned=owned, desired=desired
            )
        finally:
            if saved_scope is not None:
                self._exit_journal_scope(saved_scope, clear_row_state=False)

    def _native_folder_acl_matches(self, change: Any, row: Any) -> bool:
        from keeper_manifest.core.domains.vault.sharing_diff import _normalize_expires_at

        payload = row.payload
        if payload.get("kind") != "grantee":
            return False
        grantee = payload.get("grantee") or {}
        uid = self._route_resolve_ref(
            str(payload.get("shared_folder_uid_ref") or ""),
            expected_resource_type="sharing_shared_folder",
        )
        acl = self._route_discover_shared_folder_acl(shared_folder_uid=uid)
        kind = grantee.get("kind")
        if kind == "user":
            matches = [
                user
                for user in acl.get("users", [])
                if str(user.get("username") or user.get("user_email") or "").casefold()
                == str(grantee.get("user_email") or "").casefold()
            ]
        elif kind == "team":
            expected_team = str(grantee.get("team_uid") or grantee.get("team_uid_ref") or "")
            matches = [
                team
                for team in acl.get("teams", [])
                if expected_team and str(team.get("team_uid") or "") == expected_team
            ]
        else:
            return False
        if len(matches) != 1:
            return False
        native = matches[0]
        return all(
            type(native.get(key)) is bool and native[key] is bool(payload.get(key, False))
            for key in ("manage_records", "manage_users")
        ) and _normalize_expires_at(native.get("expiration")) == _normalize_expires_at(
            payload.get("expires_at")
        )

    def _native_record_acl_matches(self, change: Any, row: Any) -> bool:
        from keeper_manifest.core.domains.vault.sharing_diff import _normalize_expires_at

        payload = row.payload
        uid = str(
            payload.get("record_uid") or getattr(self, "_journal_record_uid", "") or ""
        ).strip()
        if not uid and payload.get("record_uid_ref"):
            try:
                uid = self._route_resolve_record_ref(str(payload["record_uid_ref"]))
            except CapabilityError:
                return False
        if not uid:
            return False
        remote = _load_json(
            _gw_read_sharing_object_json(self._run_cmd, uid), command="get --format json"
        )
        if not isinstance(remote, dict) or remote.get("record_uid") != uid:
            return False
        users = remote.get("user_permissions")
        if not isinstance(users, list):
            return False
        matches = [
            r
            for r in users
            if isinstance(r, dict)
            and str(r.get("username") or "").casefold()
            == str(payload.get("user_email") or "").casefold()
        ]
        if len(matches) != 1:
            return False
        user = matches[0]
        return all(
            type(user.get(native)) is bool and user[native] is bool(payload.get(requested, False))
            for requested, native in (("can_edit", "editable"), ("can_share", "shareable"))
        ) and _normalize_expires_at(user.get("expiration")) == _normalize_expires_at(
            payload.get("expires_at")
        )

    # ------------------------------------------------------------------
    # Create / update / delete helpers
    # ------------------------------------------------------------------
