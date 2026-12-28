"""Plan application and mutation operations mixin for SharingHandler."""

from __future__ import annotations

import base64
import contextlib
import io
import logging
import re
from collections.abc import Mapping
from typing import Any, Literal

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.metadata import (
    MANAGER_NAME,
    MARKER_VERSION,
    encode_marker,
)
from keeper_manifest.providers._commander.transport_helpers import (
    _in_process_share_command_failed,
    _prepare_share_or_vault_argv,
)
from keeper_manifest.providers._commander_cli_helpers import (
    _load_json,
    _pam_shared_folder_owner_uids,
)
from keeper_manifest.providers._commander_facade import commander_attr, keeper_api_module
from keeper_manifest.providers._commander_handlers._sharing_helpers import (
    _SHARED_FOLDER_DEFAULT_SPECS,
    _payload_bool,
    _payload_expiration_argv,
    _require_payload_str,
    _share_folder_grantee_arg,
    _sharing_grantee,
    _sharing_missing_folder_error,
    _SharingExecutionChange,
)
from keeper_manifest.providers._commander_pace import (
    sharing_discover_acl_enabled,
)
from keeper_manifest.providers._gateway._contracts_sharing import (
    SharingAclMutateIntent,
    SharingAclReadbackSnapshot,
    _canonical_sharing_kwargs_bytes,
)
from keeper_manifest.providers._gateway.authority import IntentAuthorityIssuer
from keeper_manifest.providers._gateway.executor import execute_sealed_operation
from keeper_manifest.providers._gateway.operations import UncertainWriteEffectError
from keeper_manifest.providers._gateway.scope import (
    startup_scope_from_params,
)
from keeper_manifest.providers._gateway.sharing_effects import (
    create_sharing_folder as _gw_create_sharing_folder,
)
from keeper_manifest.providers._gateway.sharing_effects import (
    read_sharing_object_json as _gw_read_sharing_object_json,
)
from keeper_manifest.providers._write_leases import (
    acquire_create_lease,
    acquire_write_lease,
)
from keeper_manifest.providers.commander_cli import (
    _commander_on_off,
)

_CANONICAL_SHARING_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")


def _require_canonical_sharing_uid(
    uid: Any,
    *,
    command: str = "share-record",
    label: str = "record",
    resource_type: str = "sharing_record_share",
    change: Change | None = None,
) -> str:
    if (
        isinstance(uid, str)
        and not uid.startswith("-")
        and _CANONICAL_SHARING_UID_RE.fullmatch(uid)
    ):
        try:
            raw = base64.urlsafe_b64decode((uid + "==").encode("ascii"))
            if len(raw) == 16:
                return uid
        except (ValueError, TypeError):
            pass
    raise CapabilityError.from_command(
        family="keeper-vault-sharing.v1",
        command=command,
        reason=f"{label} requires a canonical 22-character Keeper UID (non-option)",
        uid_ref=change.uid_ref if change is not None else "",
        resource_type=change.resource_type if change is not None else resource_type,
        next_action=f"resolve to an exact 22-character owned {label} UID",
    )


def _require_canonical_sharing_record_uid(
    record_uid: Any,
    *,
    change: Change | None = None,
) -> str:
    return _require_canonical_sharing_uid(
        record_uid,
        command="share-record",
        label="record share",
        resource_type="sharing_record_share",
        change=change,
    )


def _parse_on_off_flag(value: Any) -> tuple[bool, bool | None]:
    """Parse a Commander on/off option value strictly -> (valid, bool_or_none)."""
    if value is None:
        return True, None
    norm = str(value).strip().casefold()
    if norm == "on":
        return True, True
    if norm == "off":
        return True, False
    return False, None


def _matches_exact_bool(mapping: Mapping[str, Any], key: str, expected: bool) -> bool:
    return key in mapping and isinstance(mapping[key], bool) and mapping[key] is expected


class _SharingApplyMixin:
    """Plan application and mutation methods for SharingHandler."""

    _create_shared_folder: Any
    _create_user_folder: Any
    _delete_folder: Any
    _expected_sharing_manifest: Any
    _get_folder_uid: Any
    _invalidate_tree_acl_index: Any
    _journal_manifest_name: Any
    _journal_prior: Any
    _manifest_authored_shared_folder_defaults: Any
    _materialize_create_shared_folder_defaults: Any
    _owns_sharing_row: Any
    _read_native_shared_folder_defaults: Any
    _route_discover_share_folder_acl_rows: Any
    _route_discover_sharing_sidecars_cached: Any
    _route_resolve_record_ref: Any
    _route_resolve_ref: Any
    _route_revoke_folder_grantee: Any
    _route_revoke_record_share_from_user: Any
    _route_set_shared_folder_default_record_share: Any
    _route_share_folder_to_grantee: Any
    _route_share_record_to_shared_folder: Any
    _route_share_record_to_user: Any
    _route_sharing_apply_share_folder_acl: Any
    _route_sharing_delete_sidecar: Any
    _route_sharing_sidecar_for: Any
    _route_sharing_upsert_sidecar: Any
    _run_cmd: Any
    _sidecar_matches_scope: Any
    _state_owner: Any
    _require_native_sharing_owner: Any
    _route_discover_sharing_sidecars: Any
    _sharing_native_folder_owned: Any

    def _create_native_sharing_folder(
        self, *, path: str, resource_type: str, payload: dict[str, Any]
    ) -> str:
        """Return only the UID produced by a fresh, unambiguous native create."""
        owner = getattr(self, "_state_owner", None) or self
        get_params = getattr(owner, "_get_keeper_params", None)
        if not callable(get_params) or not path.strip("/") or "//" in path:
            raise CapabilityError(reason="sharing native creation requires a safe exact path")
        make_folder = commander_attr("keepercommander.commands.folder", "FolderMakeCommand")
        contained_folders = commander_attr("keepercommander.subfolder", "contained_folders")
        args = ["-uf", path] if resource_type == "sharing_folder" else ["-sf", path]
        if resource_type == "sharing_folder" and payload.get("color"):
            args.extend(["--color", str(payload["color"])])
        if resource_type == "sharing_shared_folder":
            args = ["-sf"]
            for key, flag in (
                ("default_manage_records", "--manage-records"),
                ("default_manage_users", "--manage-users"),
                ("default_can_edit", "--can-edit"),
                ("default_can_share", "--can-share"),
            ):
                if payload[key]:
                    args.append(flag)
            args.append(path)
        parent_ref = payload.get("parent_folder_uid_ref")
        expected_parent_uid = (
            self._route_resolve_ref(str(parent_ref), expected_resource_type="sharing_folder")
            if parent_ref
            else None
        )

        def run_once() -> str:
            params = get_params()
            api = keeper_api_module()
            api.sync_down(params)
            command = make_folder()
            try:
                parent, leaf, exists = command._resolve_parent_for_creation(params, path)
            except (PermissionError, OwnershipError):
                raise
            except Exception:
                raise CapabilityError(
                    reason="sharing native creation parent path is unresolved or ambiguous"
                ) from None
            parent_uid = str(getattr(parent, "uid", "") or "")
            if (
                not isinstance(getattr(parent, "subfolders", None), list)
                or getattr(parent, "type", None) not in {"/", "user_folder"}
                or parent_uid
                and not self._sharing_native_folder_owned(params, parent_uid, "sharing_folder", {})
            ):
                raise CapabilityError(
                    reason="sharing native creation parent ownership is unverified"
                )
            if expected_parent_uid is not None and expected_parent_uid != parent_uid:
                raise CapabilityError(reason="sharing native creation parent identity mismatch")
            if exists or contained_folders(params, [parent], leaf):
                raise CapabilityError(
                    reason="sharing native creation path already exists or is ambiguous"
                )
            before_uids = set(params.folder_cache)
            parsed = vars(command.get_parser().parse_args(args))
            output, errors = io.StringIO(), io.StringIO()
            handler = logging.StreamHandler(errors)
            handler.setLevel(logging.WARNING)
            root_logger = logging.getLogger()
            root_logger.addHandler(handler)
            try:
                scope = startup_scope_from_params(params, startup_folder_uid=self._get_folder_uid())
                create_lease = acquire_create_lease(
                    tenant_id=scope.tenant_id,
                    mc_context_id=scope.mc_context_id,
                    resource_type=resource_type,
                    uid_ref=path,
                    owner_proof=True,
                )
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                    created_uid = _gw_create_sharing_folder(
                        params=params,
                        command=command,
                        parsed_kwargs=parsed,
                        lease=create_lease,
                        scope=scope,
                        resource_type=resource_type,
                        uid_ref=path,
                    )
                if (
                    not isinstance(created_uid, str)
                    or not created_uid
                    or created_uid in before_uids
                ):
                    raise ValueError("native create did not return a new UID")
                api.sync_down(params)
                owners = (
                    _pam_shared_folder_owner_uids(params, api)
                    if resource_type == "sharing_shared_folder"
                    else {}
                )
                if not self._sharing_native_folder_owned(
                    params, created_uid, resource_type, owners
                ):
                    raise ValueError("native creation owner cannot be verified")
                siblings = [
                    str(getattr(node, "uid", "") or "")
                    for node in params.folder_cache.values()
                    if getattr(node, "name", None) == leaf
                    and str(getattr(node, "parent_uid", "") or "") == parent_uid
                ]
                if siblings != [created_uid] or errors.getvalue().strip():
                    raise ValueError("native creation path is ambiguous or reported diagnostics")
                if resource_type == "sharing_shared_folder":
                    sf_entry = params.shared_folder_cache.get(created_uid)
                    if not isinstance(sf_entry, Mapping):
                        raise ValueError("native creation shared-folder entry missing")
                    for key in (
                        "default_manage_records",
                        "default_manage_users",
                        "default_can_edit",
                        "default_can_share",
                    ):
                        if not _matches_exact_bool(sf_entry, key, bool(payload[key])):
                            raise ValueError("native creation default ACL mismatch")
                elif resource_type == "sharing_folder" and payload.get("color"):
                    node = params.folder_cache.get(created_uid)
                    if getattr(node, "color", None) != str(payload["color"]):
                        raise ValueError("native creation folder color mismatch")
                return created_uid
            except (PermissionError, OwnershipError):
                raise
            except Exception:
                raise CapabilityError(
                    reason="sharing native creation outcome uncertain; no path/UID adoption or retry",
                    resource_type=resource_type,
                ) from None
            finally:
                root_logger.removeHandler(handler)

        refresh = getattr(owner, "_with_keeper_session_refresh", None)
        return refresh(run_once) if callable(refresh) else run_once()

    def _require_owned_sharing_folder(self, change: Change) -> Any:
        matches = [
            row
            for row in self._route_discover_sharing_sidecars()
            if self._owns_sharing_row(row, change)
        ]
        if len(matches) != 1:
            raise CapabilityError(
                reason="sharing folder native ownership or scoped identity is unverified",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
            )
        return self._require_native_sharing_owner(
            str(change.keeper_uid or ""), change.resource_type
        )

    def _run_owned_sharing_update(self, uid: str, resource_type: str, args: list[str]) -> None:
        """Proof and pinned UID mutation share a params object on every attempt.

        Generic ``_run_cmd`` may choose subprocess execution or retry inside
        the command, after a prior native read has become stale. Here the only
        retry boundary encloses both the authoritative read and the write.
        Once command.execute starts, its outcome may be ambiguous, so never
        replay it after a refresh.
        """
        owner = getattr(self, "_state_owner", None) or self
        get_params = getattr(owner, "_get_keeper_params", None)
        if not callable(get_params) or not uid or not args or args[-1] != uid:
            raise CapabilityError(reason="sharing mutation lacks exact native target identity")
        if resource_type == "sharing_folder" and args[0] == "rndir":
            command_class = commander_attr("keepercommander.commands.folder", "FolderRenameCommand")
            command_args = args[1:]
        elif resource_type == "sharing_shared_folder" and args[0] == "share-folder":
            command_class = commander_attr(
                "keepercommander.commands.register", "ShareFolderCommand"
            )
            command_args = _prepare_share_or_vault_argv(args)
        elif resource_type in {"sharing_folder", "sharing_shared_folder"} and args[0] == "rmdir":
            command_class = commander_attr("keepercommander.commands.folder", "FolderRemoveCommand")
            command_args = args[1:]
        else:
            raise CapabilityError(reason="unsupported sharing native ownership write")

        def run_once() -> None:
            params = get_params()
            api = keeper_api_module()
            api.sync_down(params)
            owners = (
                _pam_shared_folder_owner_uids(params, api)
                if resource_type == "sharing_shared_folder"
                else {}
            )
            if not self._sharing_native_folder_owned(params, uid, resource_type, owners):
                raise CapabilityError(
                    reason="sharing folder native ownership is unverified; marker is not proof",
                    resource_type=resource_type,
                )
            command = command_class()
            parsed = vars(command.get_parser().parse_args(command_args))
            if args[0] == "share-folder":
                if parsed.get("folder") != [uid]:
                    raise CapabilityError(reason="sharing ACL lacks an exact native folder UID")
                # The pinned SDK forces another sync *inside* execute for
                # expiration grants, after this ownership proof. There is no
                # callback for re-proving ownership before its write.
                if parsed.get("expire_at") or parsed.get("expire_in"):
                    raise CapabilityError(
                        reason="sharing ACL expiration cannot be safely bound to native ownership"
                    )
            if args[0] == "rmdir":
                if (
                    parsed.get("pattern") != [uid]
                    or parsed.get("force") is not True
                    or parsed.get("quiet") is not True
                ):
                    raise CapabilityError(reason="sharing delete lacks an exact forced UID writer")
                folders = params.folder_cache
                node = folders[uid]
                memberships = getattr(params, "subfolder_record_cache", None)
                shared = getattr(params, "shared_folder_cache", None)
                if (
                    getattr(node, "subfolders", None) != []
                    or any(
                        other_uid != uid and getattr(other, "parent_uid", None) == uid
                        for other_uid, other in folders.items()
                    )
                    or not isinstance(memberships, Mapping)
                    or uid not in memberships
                    or bool(memberships[uid])
                    or (
                        resource_type == "sharing_shared_folder"
                        and (
                            not isinstance(shared, Mapping)
                            or not isinstance(shared.get(uid), Mapping)
                            or bool(shared[uid].get("records"))
                        )
                    )
                ):
                    raise CapabilityError(
                        reason="sharing native delete cannot prove an empty exact folder"
                    )
            output, errors = io.StringIO(), io.StringIO()
            handler = logging.StreamHandler(errors)
            handler.setLevel(logging.WARNING)
            root_logger = logging.getLogger()
            root_logger.addHandler(handler)
            try:
                scope = startup_scope_from_params(params, startup_folder_uid=self._get_folder_uid())
                observed_rev = "verified-native-folder-owner"
                action_kind = "delete" if args[0] == "rmdir" else "update"
                _verified, write_lease = acquire_write_lease(
                    [{"uid": uid, "title": uid}],
                    id_key=lambda item: str(item["uid"]),
                    name_key=lambda item: str(item["title"]),
                    action=action_kind,  # type: ignore[arg-type]
                    tenant_id=scope.tenant_id,
                    mc_context_id=scope.mc_context_id,
                    resource_type=resource_type,
                    observed_revision=observed_rev,
                    owner_proof=True,
                    target_id=uid,
                    entity_label="sharing folder",
                )

                def _readback_owned_folder(
                    _target_id: Any, _write_out: Any, *, bypass_cache: bool = True
                ) -> Any:
                    _ = bypass_cache
                    api.sync_down(params)
                    return params

                if args[0] == "rndir":
                    new_name = parsed.get("name")
                    new_color = parsed.get("color")
                    if new_name is None and new_color is None:
                        raise CapabilityError(
                            reason="sharing rndir requires name or color",
                            resource_type=resource_type,
                        )
                    intent = SharingAclMutateIntent(
                        mode="rndir",
                        target_uid=uid,
                        resource_type=resource_type,  # type: ignore[arg-type]
                        folder_name=new_name,
                        folder_color=new_color,
                    )
                elif args[0] == "rmdir":
                    intent = SharingAclMutateIntent(
                        mode="rmdir",
                        target_uid=uid,
                        resource_type=resource_type,  # type: ignore[arg-type]
                    )
                else:
                    action_val = str(parsed.get("action") or "").strip().casefold()
                    if action_val not in {"grant", "remove"}:
                        raise CapabilityError(
                            reason="sharing share-folder action must be grant or remove",
                            resource_type=resource_type,
                        )
                    raw_users = tuple(
                        str(u) for u in (parsed.get("user") or ()) if isinstance(u, str) and u
                    )
                    raw_recs = tuple(
                        str(r) for r in (parsed.get("record") or ()) if isinstance(r, str) and r
                    )
                    if not raw_users and not raw_recs:
                        raise CapabilityError(
                            reason="sharing share-folder requires at least one user or record",
                            resource_type=resource_type,
                        )
                    ok_mr, want_mr = _parse_on_off_flag(parsed.get("manage_records"))
                    ok_mu, want_mu = _parse_on_off_flag(parsed.get("manage_users"))
                    ok_ce, want_ce = _parse_on_off_flag(parsed.get("can_edit"))
                    ok_cs, want_cs = _parse_on_off_flag(parsed.get("can_share"))
                    if not (ok_mr and ok_mu and ok_ce and ok_cs):
                        raise CapabilityError(
                            reason="sharing share-folder received invalid on/off permission flag",
                            resource_type=resource_type,
                        )
                    intent = SharingAclMutateIntent(
                        mode="share-folder",
                        target_uid=uid,
                        resource_type="sharing_shared_folder",
                        acl_action=action_val,  # type: ignore[arg-type]
                        grantees=raw_users,
                        record_uids=raw_recs,
                        manage_records=want_mr,
                        manage_users=want_mu,
                        can_edit=want_ce,
                        can_share=want_cs,
                        force=bool(parsed.get("force")),
                    )

                authority = IntentAuthorityIssuer.issue_direct_cli(
                    intent,
                    canonical_bytes=_canonical_sharing_kwargs_bytes(parsed),
                    params=params,
                    scope=scope,
                    lease=write_lease,
                    observed_revision=observed_rev,
                )

                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                    execute_sealed_operation(
                        authority,
                        scope=scope,
                        params=params,
                        lease=write_lease,
                        command_cls=command_class,
                        observed_revision=observed_rev,
                        readback=_readback_owned_folder,
                        resource_type=resource_type,
                    )
            except (PermissionError, OwnershipError, UncertainWriteEffectError):
                raise
            except Exception as exc:
                # The pinned SDK rejects sole-owner self-removal before
                # transport. Preserve only this fixed, non-secret diagnostic
                # for a pending parent-folder DELETE; never leak arbitrary
                # exception text or retry a command after execute begins.
                message = str(exc).lower()
                if (
                    args[0] == "share-folder"
                    and parsed.get("action") == "remove"
                    and str(getattr(params, "user", "") or "").casefold()
                    in {str(user).casefold() for user in parsed.get("user") or ()}
                    and "cannot remove yourself from this shared folder" in message
                    and "no other participant has manage users and manage records permission"
                    in message
                ):
                    raise CapabilityError(
                        reason=(
                            "Cannot remove yourself from this shared folder: "
                            "no other participant has manage users and manage records permission."
                        ),
                        resource_type=resource_type,
                    ) from None
                raise CapabilityError(
                    reason="sharing native mutation outcome uncertain; refusing implicit retry",
                    resource_type=resource_type,
                ) from None
            finally:
                root_logger.removeHandler(handler)
            if errors.getvalue().strip() or _in_process_share_command_failed(
                args, stderr=errors.getvalue()
            ):
                raise CapabilityError(
                    reason="sharing native mutation reported a diagnostic; verify before retrying",
                    resource_type=resource_type,
                )

        refresh = getattr(owner, "_with_keeper_session_refresh", None)
        if callable(refresh):
            refresh(run_once)
        else:
            run_once()

    def _sharing_apply_create_or_update(self, change: Change) -> str:
        payload = self._sharing_full_payload(change)
        marker = self._sharing_marker_for_change(change, payload)
        resource_type = change.resource_type
        folder_uid = self._get_folder_uid()
        skip_sidecar = folder_uid is None and resource_type == "sharing_record_share"
        params = None
        if change.kind is ChangeKind.UPDATE and resource_type in {
            "sharing_folder",
            "sharing_shared_folder",
        }:
            params = self._require_owned_sharing_folder(change)

        if resource_type == "sharing_folder":
            path = _require_payload_str(payload, "path", change)
            if change.kind is ChangeKind.UPDATE:
                get_folder_path = commander_attr("keepercommander.subfolder", "get_folder_path")
                keeper_uid = str(change.keeper_uid or "")
                old_path = get_folder_path(params, keeper_uid).strip("/")
                desired_path = path.strip("/")
                requested = change.after or {}
                if (
                    not desired_path
                    or "//" in path
                    or "//" in old_path
                    or old_path.rpartition("/")[0] != desired_path.rpartition("/")[0]
                    or (
                        "parent_folder_uid_ref" in requested
                        and requested["parent_folder_uid_ref"]
                        != (change.before or {}).get("parent_folder_uid_ref")
                    )
                ):
                    raise CapabilityError(
                        reason="sharing folder root/escaped names and parent moves have no safe UID writer"
                    )
                args = ["rndir", "--quiet"]
                if old_path.rpartition("/")[2] != desired_path.rpartition("/")[2]:
                    args.extend(["--name", desired_path.rpartition("/")[2]])
                if "color" in (change.after or {}):
                    args.extend(["--color", str(payload.get("color") or "none")])
                if len(args) > 2:
                    self._run_owned_sharing_update(keeper_uid, resource_type, [*args, keeper_uid])
            else:
                keeper_uid = self._create_native_sharing_folder(
                    path=path, resource_type=resource_type, payload=payload
                )
            payload["keeper_uid"] = keeper_uid
        elif resource_type == "sharing_shared_folder":
            path = _require_payload_str(payload, "path", change)
            if change.kind is ChangeKind.UPDATE:
                keeper_uid = str(change.keeper_uid or "")
                if not keeper_uid:
                    raise CapabilityError(reason="shared-folder defaults update requires exact UID")
                if isinstance(change, _SharingExecutionChange):
                    requested_keys = change._requested_default_keys
                else:
                    raw_after = change.after or {}
                    live_defaults = self._read_native_shared_folder_defaults(keeper_uid)
                    found_in_manifest, authored_defaults = (
                        self._manifest_authored_shared_folder_defaults(change.uid_ref)
                    )
                    for default_key, _, _ in _SHARED_FOLDER_DEFAULT_SPECS:
                        if default_key in raw_after and raw_after[default_key] is not None:
                            if type(raw_after[default_key]) is not bool:
                                raise CapabilityError(
                                    reason=f"shared-folder {default_key} must be a boolean"
                                )
                    req_set: set[str] = set()
                    if found_in_manifest:
                        for default_key, _, _ in _SHARED_FOLDER_DEFAULT_SPECS:
                            if default_key in authored_defaults:
                                req_set.add(default_key)
                                payload[default_key] = authored_defaults[default_key]
                            else:
                                payload[default_key] = live_defaults[default_key]
                    else:
                        for default_key, _, _ in _SHARED_FOLDER_DEFAULT_SPECS:
                            if default_key in raw_after and raw_after[default_key] is not None:
                                req_set.add(default_key)
                                payload[default_key] = raw_after[default_key]
                            else:
                                payload[default_key] = live_defaults[default_key]
                    requested_keys = frozenset(req_set)
                for default_key, _, _ in _SHARED_FOLDER_DEFAULT_SPECS:
                    if type(payload.get(default_key)) is not bool:
                        raise CapabilityError(
                            reason=f"shared-folder {default_key} must be a boolean"
                        )
                acct_args = [
                    token
                    for default_key, _, flag in _SHARED_FOLDER_DEFAULT_SPECS[:2]
                    if default_key in requested_keys
                    for token in (flag, _commander_on_off(payload[default_key]))
                ]
                rec_args = [
                    token
                    for default_key, _, flag in _SHARED_FOLDER_DEFAULT_SPECS[2:]
                    if default_key in requested_keys
                    for token in (flag, _commander_on_off(payload[default_key]))
                ]
                if acct_args or rec_args:
                    args = [
                        "share-folder",
                        "-a",
                        "grant",
                        "-f",
                        *(["-e", "*", *acct_args] if acct_args else []),
                        *(["-r", "*", *rec_args] if rec_args else []),
                        keeper_uid,
                    ]
                    self._run_owned_sharing_update(keeper_uid, resource_type, args)
            else:
                self._materialize_create_shared_folder_defaults(payload)
                keeper_uid = self._create_native_sharing_folder(
                    path=path, resource_type=resource_type, payload=payload
                )
            self._invalidate_tree_acl_index()
            payload["keeper_uid"] = keeper_uid
            payload.setdefault("name", payload.get("path"))
        elif resource_type == "sharing_share_folder":
            self._route_sharing_apply_share_folder_acl(payload, change=change)
            keeper_uid = str(
                payload.get("keeper_uid")
                or change.keeper_uid
                or f"{payload.get('shared_folder_uid_ref')}:{change.uid_ref or change.title}"
            )
            payload["keeper_uid"] = keeper_uid
        elif resource_type == "sharing_record_share":
            self._sharing_apply_record_share(payload, change=change)
            keeper_uid = (
                str(payload.get("keeper_uid"))
                if payload.get("keeper_uid")
                else f"{payload.get('record_uid_ref')}:{payload.get('user_email')}"
            )
            payload["keeper_uid"] = keeper_uid
        else:
            raise CapabilityError.from_command(
                family="keeper-vault-sharing.v1",
                reason=f"unsupported keeper-vault-sharing resource type {resource_type!r}",
                uid_ref=change.uid_ref,
                resource_type=resource_type,
                next_action="remove the unsupported sharing row and retry",
            )

        if not skip_sidecar:
            self._route_sharing_upsert_sidecar(payload=payload, marker=marker, title=change.title)
        return str(payload["keeper_uid"])

    def _sharing_apply_delete(self, change: Change) -> None:
        if change.resource_type in {"sharing_folder", "sharing_shared_folder"}:
            self._require_owned_sharing_folder(change)
        if change.manifest_name and not self._journal_manifest_name:
            self._journal_manifest_name = change.manifest_name
        prior = self._journal_prior
        sidecar = (
            prior
            if prior is not None and self._owns_sharing_row(prior, change)
            else self._route_sharing_sidecar_for(change.uid_ref, change.resource_type)
        )
        payload = dict(sidecar.payload if sidecar is not None else change.before or {})
        payload.pop("_sidecar_uid", None)
        if change.resource_type == "sharing_share_folder":
            self._sharing_revoke_share_folder_acl(payload, change=change)
        elif change.resource_type == "sharing_record_share":
            self._sharing_revoke_record_share(payload, change=change)
        elif change.resource_type in {"sharing_folder", "sharing_shared_folder"}:
            path_or_uid = str(change.keeper_uid or "")
            if not path_or_uid or (
                payload.get("keeper_uid") and payload["keeper_uid"] != path_or_uid
            ):
                raise CapabilityError(
                    reason="sharing folder delete could not resolve an owned Keeper folder UID",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                )
            if sidecar is None and self._expected_sharing_manifest(change):
                for candidate in self._route_discover_sharing_sidecars_cached():
                    c_marker = candidate.marker or {}
                    if (
                        c_marker.get("uid_ref") == change.uid_ref
                        and c_marker.get("resource_type") == change.resource_type
                        and not self._sidecar_matches_scope(
                            candidate,
                            str(change.uid_ref or ""),
                            change.resource_type,
                            manifest_override=self._expected_sharing_manifest(change),
                        )
                        and path_or_uid
                        in {
                            candidate.keeper_uid,
                            str(candidate.payload.get("keeper_uid") or ""),
                            str(candidate.payload.get("path") or ""),
                        }
                    ):
                        raise CapabilityError(
                            reason="refusing to delete foreign-owned sharing folder target",
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                        )
            self._run_owned_sharing_update(
                path_or_uid, change.resource_type, ["rmdir", "-f", "-q", path_or_uid]
            )
            self._invalidate_tree_acl_index()
        else:
            raise CapabilityError.from_command(
                family="keeper-vault-sharing.v1",
                reason=f"unsupported keeper-vault-sharing delete type {change.resource_type!r}",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="remove the unsupported sharing row and retry",
            )
        self._route_sharing_delete_sidecar(change.uid_ref, change.resource_type)

    def _sharing_full_payload(self, change: Change) -> dict[str, Any]:
        payload = dict(change.after or {})
        payload.pop("_sidecar_uid", None)
        payload.pop("_native_owner_verified", None)
        if change.kind is ChangeKind.UPDATE and not isinstance(change, _SharingExecutionChange):
            prior = self._journal_prior
            sidecar = (
                prior
                if prior is not None and self._owns_sharing_row(prior, change)
                else self._route_sharing_sidecar_for(change.uid_ref, change.resource_type)
            )
            if (
                sidecar is None
                and change.resource_type == "sharing_share_folder"
                and sharing_discover_acl_enabled()
            ):
                acl_matches = [
                    r
                    for r in self._route_discover_share_folder_acl_rows(
                        self._route_discover_sharing_sidecars_cached()
                    )
                    if self._owns_sharing_row(r, change)
                ]
                if len(acl_matches) == 1:
                    sidecar = acl_matches[0]
            if sidecar is not None:
                merged = dict(sidecar.payload)
                merged.pop("_sidecar_uid", None)
                merged.update(payload)
                if change.uid_ref:
                    merged["uid_ref"] = change.uid_ref
                if change.keeper_uid:
                    merged.setdefault("keeper_uid", change.keeper_uid)
                payload = merged
        payload.pop("_native_owner_verified", None)
        return payload

    def _sharing_marker_for_change(self, change: Change, payload: dict[str, Any]) -> dict[str, Any]:
        manifest = change.manifest_name or getattr(self, "_journal_manifest_name", "")
        if not manifest:
            raise CapabilityError(reason="sharing mutation lacks its active manifest identity")
        raw_marker = payload.get("marker")
        if isinstance(raw_marker, dict):
            expected = {
                "manager": MANAGER_NAME,
                "version": MARKER_VERSION,
                "uid_ref": change.uid_ref or change.title,
                "manifest": manifest,
                "resource_type": change.resource_type,
            }
            if any(raw_marker.get(key) != value for key, value in expected.items()):
                raise CapabilityError(
                    reason="sharing payload marker conflicts with active ownership"
                )
            return dict(raw_marker)
        return encode_marker(
            uid_ref=change.uid_ref or change.title,
            manifest=manifest,
            resource_type=change.resource_type,
            parent_uid_ref=(
                str(payload.get("shared_folder_uid_ref") or payload.get("record_uid_ref"))
                if payload.get("shared_folder_uid_ref") or payload.get("record_uid_ref")
                else None
            ),
        )

    # ------------------------------------------------------------------
    # ACL helpers
    # ------------------------------------------------------------------

    def _native_grantee_expiration_absent(
        self, sf_uid: str, grantee_kind: str, identifier: str
    ) -> bool:
        """Only omit a redundant clear when the exact native grantee is already unexpired."""
        if grantee_kind not in {"user", "team"}:
            return False
        try:
            remote = _load_json(
                _gw_read_sharing_object_json(self._run_cmd, sf_uid),
                command="get --format json",
            )
        except CapabilityError:
            return False
        if (
            not isinstance(remote, Mapping)
            or str(remote.get("folder_uid") or remote.get("shared_folder_uid") or "") != sf_uid
        ):
            return False
        entries = remote.get("users" if grantee_kind == "user" else "teams")
        if not isinstance(entries, list):
            return False
        identity_key = "username" if grantee_kind == "user" else "team_uid"
        matches = [
            entry
            for entry in entries
            if isinstance(entry, Mapping)
            and str(entry.get(identity_key) or "").casefold() == identifier.casefold()
        ]
        return len(matches) == 1 and all(
            matches[0].get(key) in (None, "", 0)
            for key in ("expiration", "expiration_ms", "expires_at", "expire_at")
        )

    def _sharing_apply_share_folder_acl(self, payload: dict[str, Any], *, change: Change) -> None:
        kind = _require_payload_str(payload, "kind", change)
        # Validate kind (and target for default rows) BEFORE resolving the
        # shared-folder ref so that unknown-target errors surface immediately
        # rather than being masked by a missing-sidecar CapabilityError.
        if kind not in ("grantee", "record", "default"):
            raise CapabilityError.from_command(
                family="keeper-vault-sharing.v1",
                command="share-folder",
                reason=f"unsupported share_folder ACL row kind/target: {kind}/{payload.get('target')}",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="use a grantee row or a default grantee/record row",
            )
        if kind == "default":
            target = _require_payload_str(payload, "target", change)
            if target not in ("grantee", "record"):
                raise CapabilityError.from_command(
                    family="keeper-vault-sharing.v1",
                    command="share-folder",
                    reason=f"unsupported share_folder ACL row kind/target: {kind}/{target}",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="use a grantee row or a default grantee/record row",
                )
        sf_uid = self._route_resolve_ref(
            _require_payload_str(payload, "shared_folder_uid_ref", change),
            expected_resource_type="sharing_shared_folder",
        )
        self._require_native_sharing_owner(sf_uid, "sharing_shared_folder")
        payload["shared_folder_uid"] = sf_uid
        if kind == "grantee":
            grantee_kind, identifier = _sharing_grantee(payload)
            expiration_iso = _payload_expiration_argv(payload, change=change)
            if expiration_iso == "never" and change.kind is ChangeKind.UPDATE:
                if not self._native_grantee_expiration_absent(sf_uid, grantee_kind, identifier):
                    raise CapabilityError(
                        reason="sharing ACL expiration cannot be safely bound to native ownership"
                    )
                expiration_iso = None
            self._route_share_folder_to_grantee(
                shared_folder_uid=sf_uid,
                grantee_kind=grantee_kind,
                identifier=identifier,
                manage_records=_payload_bool(payload, "manage_records", False),
                manage_users=_payload_bool(payload, "manage_users", False),
                expiration_iso=expiration_iso,
            )
            return
        if kind == "record":
            if "record_uid" in (change.after or {}) and not payload.get("record_uid_ref"):
                raise CapabilityError.from_command(
                    family="keeper-vault-sharing.v1",
                    command="share-folder",
                    reason="shared-folder record ACL row requires record_uid_ref",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="set record_uid_ref to a scoped keeper-vault:records:<uid_ref>",
                )
            record_uid_ref = _require_payload_str(payload, "record_uid_ref", change)
            resolved_record_uid = self._route_resolve_record_ref(record_uid_ref)
            record_uid = self._require_native_sharing_record_owner(
                resolved_record_uid, change=change
            )
            permissions = payload.get("permissions") or {}
            self._route_share_record_to_shared_folder(
                shared_folder_uid=sf_uid,
                record_uid=record_uid,
                can_edit=bool(permissions.get("can_edit", False)),
                can_share=bool(permissions.get("can_share", False)),
                expiration_iso=_payload_expiration_argv(payload, change=change),
            )
            return
        if kind == "default":
            target = str(payload.get("target") or "")  # already validated above
            if target == "grantee":
                self._route_share_folder_to_grantee(
                    shared_folder_uid=sf_uid,
                    grantee_kind="default",
                    manage_records=_payload_bool(payload, "manage_records", False),
                    manage_users=_payload_bool(payload, "manage_users", False),
                )
                return
            if target == "record":
                self._route_set_shared_folder_default_record_share(
                    shared_folder_uid=sf_uid,
                    can_edit=_payload_bool(payload, "can_edit", False),
                    can_share=_payload_bool(payload, "can_share", False),
                )
                return
        raise CapabilityError.from_command(
            family="keeper-vault-sharing.v1",
            command="share-folder",
            reason=f"unsupported share_folder ACL row kind/target: {kind}/{payload.get('target')}",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="use a grantee row or a default grantee/record row",
        )

    def _sharing_revoke_share_folder_acl(self, payload: dict[str, Any], *, change: Change) -> None:
        if payload.get("kind") == "record":
            raise CapabilityError(
                reason="shared-folder record membership removal has no supported non-destructive unlink/readback contract",
                uid_ref=change.uid_ref,
            )
        sf_uid = str(payload.get("shared_folder_uid") or "")
        if not sf_uid and payload.get("shared_folder_uid_ref"):
            sf_uid = self._route_resolve_ref(
                str(payload["shared_folder_uid_ref"]),
                expected_resource_type="sharing_shared_folder",
            )
        if not sf_uid:
            return
        self._require_native_sharing_owner(sf_uid, "sharing_shared_folder")
        kind = str(payload.get("kind") or "")
        if kind == "grantee":
            grantee_kind, identifier = _sharing_grantee(payload)
            try:
                self._route_revoke_folder_grantee(
                    shared_folder_uid=sf_uid,
                    grantee_kind=grantee_kind,
                    identifier=identifier,
                )
            except CapabilityError as exc:
                owner: Any = self._state_owner if self._state_owner is not None else self
                sf_ref = str(payload.get("shared_folder_uid_ref") or "")
                pending_uids = getattr(owner, "_pending_deleted_sf_uids", None) or set()
                pending_refs = getattr(owner, "_pending_deleted_sf_refs", None) or set()
                parent_being_deleted = sf_uid in pending_uids or (sf_ref and sf_ref in pending_refs)
                exc_text = f"{exc} {exc.reason} {exc.context.get('stderr', '')}".lower()
                is_sole_owner_self_remove = (
                    "no other participant has manage users and manage records permission"
                    in exc_text
                    and "yourself from this shared folder" in exc_text
                )
                if parent_being_deleted and is_sole_owner_self_remove:
                    deferred = getattr(owner, "_deferred_sole_owner_revokes", None)
                    if isinstance(deferred, set) and change.uid_ref:
                        deferred.add(change.uid_ref)
                elif not _sharing_missing_folder_error(exc):
                    raise
        elif kind == "default":
            try:
                self._route_revoke_folder_grantee(shared_folder_uid=sf_uid, grantee_kind="default")
            except CapabilityError as exc:
                if not _sharing_missing_folder_error(exc):
                    raise

    def _has_in_process_keeper_params(self) -> bool:
        owner = getattr(self, "_state_owner", None) or self
        return callable(getattr(owner, "_get_keeper_params", None))

    def _require_native_sharing_record_owner(
        self,
        record_uid: str,
        *,
        change: Change | None = None,
    ) -> str:
        checked_uid = _require_canonical_sharing_record_uid(record_uid, change=change)
        owner = getattr(self, "_state_owner", None) or self
        get_params = getattr(owner, "_get_keeper_params", None)
        if not callable(get_params):
            raise CapabilityError.from_command(
                family="keeper-vault-sharing.v1",
                command="share-record",
                reason="record share requires an in-process Keeper session to verify record ownership",
                uid_ref=change.uid_ref if change is not None else "",
                resource_type=(
                    change.resource_type if change is not None else "sharing_record_share"
                ),
                next_action="authenticate Keeper Commander session before mutating record shares",
            )

        def check() -> None:
            params = get_params()
            api = keeper_api_module()
            api.sync_down(params)
            owners = getattr(params, "record_owner_cache", None)
            rec_owner = owners.get(checked_uid) if isinstance(owners, Mapping) else None
            cache = getattr(params, "record_cache", None)
            if (
                getattr(rec_owner, "owner", None) is not True
                or not isinstance(cache, Mapping)
                or checked_uid not in cache
            ):
                raise CapabilityError.from_command(
                    family="keeper-vault-sharing.v1",
                    command="share-record",
                    reason=(
                        f"record {checked_uid!r} native ownership is unverified in "
                        "record_owner_cache; refusing share-record mutation"
                    ),
                    uid_ref=change.uid_ref if change is not None else "",
                    resource_type=(
                        change.resource_type if change is not None else "sharing_record_share"
                    ),
                    next_action="share or revoke only vault records owned by the signed-in account",
                )

        refresh = getattr(owner, "_with_keeper_session_refresh", None)
        if callable(refresh):
            refresh(check)
        else:
            check()
        return checked_uid

    def _sharing_apply_record_share(self, payload: dict[str, Any], *, change: Change) -> None:
        resolved_uid = self._route_resolve_record_ref(
            _require_payload_str(payload, "record_uid_ref", change)
        )
        record_uid = self._require_native_sharing_record_owner(resolved_uid, change=change)
        user_email = _require_payload_str(payload, "user_email", change)
        payload["record_uid"] = record_uid
        self._route_share_record_to_user(
            record_uid=record_uid,
            user_email=user_email,
            can_edit=_payload_bool(payload, "can_edit", False),
            can_share=_payload_bool(payload, "can_share", False),
            contacts_only=_payload_bool(payload, "contacts_only", False),
            recursive=_payload_bool(payload, "recursive", False),
            expiration_iso=_payload_expiration_argv(payload, change=change),
        )

    def _sharing_revoke_record_share(self, payload: dict[str, Any], *, change: Change) -> None:
        record_uid = str(payload.get("record_uid") or "").strip()
        if not record_uid and payload.get("record_uid_ref"):
            record_uid = str(
                self._route_resolve_record_ref(str(payload["record_uid_ref"])) or ""
            ).strip()
        user_email = str(payload.get("user_email") or "").strip()
        if not record_uid or not user_email:
            raise CapabilityError.from_command(
                family="keeper-vault-sharing.v1",
                command="share-record",
                reason=(
                    "cannot revoke record share: sidecar/before payload is missing "
                    "record_uid or user_email"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="inspect the live record share in Keeper Commander before deleting sidecar state",
            )
        checked_uid = self._require_native_sharing_record_owner(record_uid, change=change)
        self._route_revoke_record_share_from_user(record_uid=checked_uid, user_email=user_email)

    # ------------------------------------------------------------------
    # Commander share/revoke primitives
    # ------------------------------------------------------------------

    def _share_record_to_user(
        self,
        *,
        record_uid: str,
        user_email: str,
        can_edit: bool,
        can_share: bool,
        contacts_only: bool = False,
        recursive: bool = False,
        expiration_iso: str | None = None,
    ) -> None:
        checked_uid = self._require_native_sharing_record_owner(record_uid)
        args = ["share-record", "-a", "grant", "-e", user_email, "-f"]
        if contacts_only:
            args.append("--contacts-only")
        if can_edit:
            args.append("-w")
        if can_share:
            args.append("-s")
        if recursive:
            args.append("-R")
        if expiration_iso is not None:
            args.extend(["--expire-at", expiration_iso])
        args.append(checked_uid)
        owner: Any = getattr(self, "_state_owner", None) or self
        params = owner._get_keeper_params()
        scope = startup_scope_from_params(params, startup_folder_uid=self._get_folder_uid())
        observed_rev = "verified-native-record-owner"
        _verified, write_lease = acquire_write_lease(
            [{"uid": checked_uid, "title": checked_uid}],
            id_key=lambda item: str(item["uid"]),
            name_key=lambda item: str(item["title"]),
            action="update",
            tenant_id=scope.tenant_id,
            mc_context_id=scope.mc_context_id,
            resource_type="record",
            observed_revision=observed_rev,
            owner_proof=True,
            target_id=checked_uid,
            entity_label="sharing record",
        )

        def _readback_record_shares(
            _target_id: Any, _write_out: Any, *, bypass_cache: bool = True
        ) -> Any:
            _ = bypass_cache
            api = keeper_api_module()
            if hasattr(api, "sync_down"):
                api.sync_down(params)
            rec_cache = getattr(params, "record_cache", None)
            if isinstance(rec_cache, Mapping) and isinstance(rec_cache.get(checked_uid), dict):
                rec_cache[checked_uid].pop("shares", None)
            if hasattr(api, "get_record_shares"):
                api.get_record_shares(params, [checked_uid])
            return params

        intent = SharingAclMutateIntent(
            mode="share-record-grant",
            target_uid=checked_uid,
            resource_type="sharing_record_share",
            user_email=user_email,
            can_edit=bool(can_edit),
            can_share=bool(can_share),
            contacts_only=bool(contacts_only),
            recursive=bool(recursive),
            expiration_iso=expiration_iso,
        )
        authority = IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=_canonical_sharing_kwargs_bytes({"argv": args}),
            params=params,
            scope=scope,
            lease=write_lease,
            observed_revision=observed_rev,
        )
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=write_lease,
            run_cmd=self._run_cmd,
            observed_revision=observed_rev,
            readback=_readback_record_shares,
            resource_type="sharing_record_share",
        )

    def _revoke_record_share_from_user(self, *, record_uid: str, user_email: str) -> None:
        checked_uid = self._require_native_sharing_record_owner(record_uid)
        owner: Any = getattr(self, "_state_owner", None) or self
        params = owner._get_keeper_params()
        scope = startup_scope_from_params(params, startup_folder_uid=self._get_folder_uid())
        observed_rev = "verified-native-record-owner"
        _verified, write_lease = acquire_write_lease(
            [{"uid": checked_uid, "title": checked_uid}],
            id_key=lambda item: str(item["uid"]),
            name_key=lambda item: str(item["title"]),
            action="delete",
            tenant_id=scope.tenant_id,
            mc_context_id=scope.mc_context_id,
            resource_type="record",
            observed_revision=observed_rev,
            owner_proof=True,
            target_id=checked_uid,
            entity_label="sharing record",
        )

        def _readback_record_shares(
            _target_id: Any, _write_out: Any, *, bypass_cache: bool = True
        ) -> Any:
            _ = bypass_cache
            api = keeper_api_module()
            if hasattr(api, "sync_down"):
                api.sync_down(params)
            rec_cache = getattr(params, "record_cache", None)
            if isinstance(rec_cache, Mapping) and isinstance(rec_cache.get(checked_uid), dict):
                rec_cache[checked_uid].pop("shares", None)
            if hasattr(api, "get_record_shares"):
                api.get_record_shares(params, [checked_uid])
            return params

        intent = SharingAclMutateIntent(
            mode="share-record-revoke",
            target_uid=checked_uid,
            resource_type="sharing_record_share",
            user_email=user_email,
        )
        authority = IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=_canonical_sharing_kwargs_bytes(
                {"argv": ["share-record", "-a", "revoke", "-e", user_email, checked_uid]}
            ),
            params=params,
            scope=scope,
            lease=write_lease,
            observed_revision=observed_rev,
        )
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=write_lease,
            run_cmd=self._run_cmd,
            observed_revision=observed_rev,
            readback=_readback_record_shares,
            resource_type="sharing_record_share",
        )

    def _share_folder_to_grantee(
        self,
        *,
        shared_folder_uid: str,
        grantee_kind: Literal["user", "team", "default"],
        identifier: str | None = None,
        manage_records: bool,
        manage_users: bool,
        expiration_iso: str | None = None,
    ) -> None:
        grantee = _share_folder_grantee_arg(
            grantee_kind=grantee_kind,
            identifier=identifier,
        )
        args = [
            "share-folder",
            "-a",
            "grant",
            "-e",
            grantee,
            "-f",
            "-p",
            _commander_on_off(manage_records),
            "-o",
            _commander_on_off(manage_users),
        ]
        if expiration_iso is not None:
            args.extend(["--expire-at", expiration_iso])
        args.append(shared_folder_uid)
        self._run_owned_sharing_update(shared_folder_uid, "sharing_shared_folder", args)
        self._invalidate_tree_acl_index()

    def _revoke_folder_grantee(
        self,
        *,
        shared_folder_uid: str,
        grantee_kind: Literal["user", "team", "default"],
        identifier: str | None = None,
    ) -> None:
        grantee = _share_folder_grantee_arg(
            grantee_kind=grantee_kind,
            identifier=identifier,
        )
        self._run_owned_sharing_update(
            shared_folder_uid,
            "sharing_shared_folder",
            ["share-folder", "-a", "remove", "-e", grantee, "-f", shared_folder_uid],
        )
        self._invalidate_tree_acl_index()

    def _share_record_to_shared_folder(
        self,
        *,
        shared_folder_uid: str,
        record_uid: str,
        can_edit: bool,
        can_share: bool,
        expiration_iso: str | None = None,
    ) -> None:
        if (
            not isinstance(record_uid, str)
            or not record_uid
            or record_uid.startswith("-")
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in record_uid)
        ):
            raise CapabilityError.from_command(
                family="keeper-vault-sharing.v1",
                command="share-folder",
                reason="invalid record_uid: empty, option-like, or control characters refused",
                next_action="supply a canonical 22-character owned vault record UID",
            )
        args = [
            "share-folder",
            "-a",
            "grant",
            "-r",
            record_uid,
            "-f",
            "-d",
            _commander_on_off(can_edit),
            "-s",
            _commander_on_off(can_share),
        ]
        if expiration_iso is not None:
            args.extend(["--expire-at", expiration_iso])
        args.append(shared_folder_uid)
        self._run_owned_sharing_update(shared_folder_uid, "sharing_shared_folder", args)
        self._invalidate_tree_acl_index()

    def _set_shared_folder_default_record_share(
        self,
        *,
        shared_folder_uid: str,
        can_edit: bool,
        can_share: bool,
    ) -> None:
        self._run_owned_sharing_update(
            shared_folder_uid,
            "sharing_shared_folder",
            [
                "share-folder",
                "-a",
                "grant",
                "-r",
                "*",
                "-f",
                "-d",
                _commander_on_off(can_edit),
                "-s",
                _commander_on_off(can_share),
                shared_folder_uid,
            ],
        )
        self._invalidate_tree_acl_index()

    def _share_folder_to_ksm_app(self, *, folder_uid: str, app_uid: str) -> None:
        checked_folder_uid = _require_canonical_sharing_uid(
            folder_uid,
            command="secrets-manager share add",
            label="folder",
            resource_type="sharing_shared_folder",
        )
        checked_app_uid = _require_canonical_sharing_uid(
            app_uid,
            command="secrets-manager share add",
            label="KSM app",
            resource_type="ksm_app",
        )
        owner = getattr(self, "_state_owner", None) or self
        get_params = getattr(owner, "_get_keeper_params", None)
        if not callable(get_params):
            raise CapabilityError.from_command(
                family="keeper-vault-sharing.v1",
                command="secrets-manager share add",
                reason=(
                    "secrets-manager share add requires an in-process Keeper session "
                    "to verify folder and KSM app ownership"
                ),
                resource_type="sharing_shared_folder",
                next_action="authenticate Keeper Commander session before sharing folders with KSM apps",
            )

        verified_params_holder: list[Any] = []

        def check_ownership() -> None:
            checked_params = get_params()
            api = keeper_api_module()
            api.sync_down(checked_params)
            rec_owners = getattr(checked_params, "record_owner_cache", None)
            app_owner = rec_owners.get(checked_app_uid) if isinstance(rec_owners, Mapping) else None
            rec_cache = getattr(checked_params, "record_cache", None)
            app_record = rec_cache.get(checked_app_uid) if isinstance(rec_cache, Mapping) else None
            if (
                getattr(app_owner, "owner", None) is not True
                or not isinstance(app_record, Mapping)
                or app_record.get("record_uid") != checked_app_uid
            ):
                raise CapabilityError.from_command(
                    family="keeper-vault-sharing.v1",
                    command="secrets-manager share add",
                    reason=(
                        f"KSM app {checked_app_uid!r} native ownership is unverified in "
                        "record_owner_cache; refusing secrets-manager share add"
                    ),
                    resource_type="ksm_app",
                    next_action="share folders only with KSM apps owned by the signed-in account",
                )
            from keeper_manifest.providers._commander_handlers._sharing_discover import (  # noqa: PLC0415
                _SharingDiscoverMixin,
            )

            try:
                owners = _pam_shared_folder_owner_uids(checked_params, api)
            except (CapabilityError, PermissionError, OwnershipError):
                raise
            except Exception as exc:  # noqa: BLE001
                raise CapabilityError.from_command(
                    family="keeper-vault-sharing.v1",
                    command="secrets-manager share add",
                    reason=(
                        f"folder {checked_folder_uid!r} shared-folder ownership cannot be "
                        f"verified ({type(exc).__name__}: {exc})"
                    ),
                    resource_type="sharing_shared_folder",
                    next_action="verify shared-folder ownership in a synced Commander session",
                ) from exc
            if not _SharingDiscoverMixin._sharing_native_folder_owned(
                checked_params, checked_folder_uid, "sharing_shared_folder", owners
            ):
                raise CapabilityError.from_command(
                    family="keeper-vault-sharing.v1",
                    command="secrets-manager share add",
                    reason=(
                        f"folder {checked_folder_uid!r} native ownership is unverified; "
                        "refusing secrets-manager share add"
                    ),
                    resource_type="sharing_shared_folder",
                    next_action="share only shared folders owned by the signed-in account",
                )
            verified_params_holder.clear()
            verified_params_holder.append(checked_params)

        refresh = getattr(owner, "_with_keeper_session_refresh", None)
        if callable(refresh):
            refresh(check_ownership)
        else:
            check_ownership()
        if not verified_params_holder:
            raise CapabilityError.from_command(
                family="keeper-vault-sharing.v1",
                command="secrets-manager share add",
                reason="unable to bind verified Keeper session for KSM folder share",
                resource_type="sharing_shared_folder",
                next_action="re-authenticate Keeper Commander session before retrying",
            )
        params = verified_params_holder[0]

        def _readback_ksm_app_shares(
            _target_id: Any, _write_out: Any, *, bypass_cache: bool = True
        ) -> Any:
            _ = bypass_cache
            api = keeper_api_module()
            if hasattr(api, "sync_down"):
                api.sync_down(params)
            ksm_cmd = commander_attr("keepercommander.commands.ksm", "KSMCommand")
            return SharingAclReadbackSnapshot(
                params=params,
                app_info=ksm_cmd.get_app_info(params, checked_app_uid),
            )

        folder_getter = getattr(self, "_get_folder_uid", None)
        startup_folder_uid = folder_getter() if callable(folder_getter) else None
        scope = startup_scope_from_params(params, startup_folder_uid=startup_folder_uid)
        observed_rev = "verified-native-ksm-share-owner"
        _verified, write_lease = acquire_write_lease(
            [{"uid": checked_folder_uid, "title": checked_folder_uid}],
            id_key=lambda item: str(item["uid"]),
            name_key=lambda item: str(item["title"]),
            action="update",
            tenant_id=scope.tenant_id,
            mc_context_id=scope.mc_context_id,
            resource_type="sharing_shared_folder",
            observed_revision=observed_rev,
            owner_proof=True,
            target_id=checked_folder_uid,
            entity_label="ksm share folder",
        )
        intent = SharingAclMutateIntent(
            mode="ksm-share-add",
            target_uid=checked_folder_uid,
            resource_type="sharing_shared_folder",
            ksm_app_uid=checked_app_uid,
            ksm_editable=True,
        )
        authority = IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=_canonical_sharing_kwargs_bytes(
                {
                    "argv": [
                        "secrets-manager",
                        "share",
                        "add",
                        "--app",
                        checked_app_uid,
                        "--secret",
                        checked_folder_uid,
                        "--editable",
                    ]
                }
            ),
            params=params,
            scope=scope,
            lease=write_lease,
            observed_revision=observed_rev,
        )
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=write_lease,
            run_cmd=self._run_cmd,
            observed_revision=observed_rev,
            readback=_readback_ksm_app_shares,
            resource_type="sharing_shared_folder",
        )

    # ------------------------------------------------------------------
    # Discover helpers
    # ------------------------------------------------------------------
