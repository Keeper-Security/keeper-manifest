"""Folder and marker management mixin for VaultHandler."""

from __future__ import annotations

import json
import logging
import os
import re
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.field_names import field_name_matches
from keeper_manifest.core.metadata import (
    MARKER_FIELD_LABEL,
    decode_marker,
    serialize_marker,
)
from keeper_manifest.providers._commander_cli_helpers import (
    _extract_marker_field,
    _load_json,
)
from keeper_manifest.providers._commander_facade import (
    commander_module,
    keeper_api_module,
    keeper_record_management_module,
    keeper_subfolder_module,
    keeper_vault_module,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_vault_session_synced,
    _is_live_commander_params,
)
from keeper_manifest.providers.commander_cli import (
    LOGGER,
)

_INSTALL_COMMANDER_NEXT_ACTION = (
    "install Commander Python package in the same interpreter as the SDK"
)
_CANONICAL_FOLDER_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")


class FolderNameAmbiguousError(CapabilityError):
    """More than one folder with the operator's name is visible; refuse to pick one."""


class FolderNotOwnedError(CapabilityError):
    """The name resolves to a shared folder, not one the logged-in user owns as a user folder."""


class FolderNotFoundError(CapabilityError):
    """No folder with the requested name is visible at vault root."""


class _VaultFoldersMixin:
    """Folder discovery/mutation and marker write methods for VaultHandler."""

    _assert_vault_record_owner: Any
    _ensure_folder_exists: Any
    _ensure_operator_project_folder: Any
    _folder_parent_path: Any
    _get_folder_uid: Any
    _get_keeper_params: Any
    _get_last_resolved_users_folder_uid: Any
    _get_manifest_name: Any
    _get_manifest_source: Any
    _maybe_resolve_project_resources_folder: Any
    _resolve_folder_uid_by_path: Any
    _run_cmd: Any
    _set_folder_uid: Any
    _with_keeper_session_refresh: Any

    def discover_folder_uids(self) -> list[str]:
        project_name = self._get_manifest_name()
        if project_name:
            self._maybe_resolve_project_resources_folder(project_name)

        folder_uids: list[str] = []
        candidates: list[str | None] = [
            self._get_folder_uid(),
            self._get_last_resolved_users_folder_uid(),
        ]
        source = self._get_manifest_source()
        if isinstance(source, Mapping):
            shared_folders = source.get("shared_folders")
            if isinstance(shared_folders, Mapping):
                for section_key in ("resources", "users"):
                    block = shared_folders.get(section_key)
                    if isinstance(block, Mapping):
                        kuid = block.get("keeper_uid") or block.get("folder_uid")
                        if isinstance(kuid, str) and kuid.strip():
                            candidates.append(kuid.strip())
        for folder_uid in candidates:
            if folder_uid and folder_uid not in folder_uids:
                folder_uids.append(folder_uid)
        # Discovery (including plan/diff/ci-check) is read-only. Only an
        # explicit apply path may provision the operator project folder.
        return folder_uids

    def _operator_folder_is_shared_in(self, uid: str) -> bool:
        """True unless ``uid`` is a known user folder of the logged-in user.

        Fails closed: a UID missing from the folder tree, or listed as a shared folder,
        is treated as not owned by the operator.
        """
        params = self._get_keeper_params()
        if uid in (getattr(params, "shared_folder_cache", None) or {}):
            return True
        node = (getattr(params, "folder_cache", None) or {}).get(uid)
        if node is None:
            return True
        user_type = keeper_subfolder_module().BaseFolderNode.UserFolderType
        return getattr(node, "type", None) != user_type

    def _log_folder_choice(self, uid: str, source: str) -> None:
        """Log which folder a plan/apply is writing into, with its type and owner."""
        try:
            params = self._get_keeper_params()
        except CapabilityError:
            # No session: the UID is still known, but its type and owner cannot be verified.
            LOGGER.warning(
                "keeper-manifest working folder (%s): uid=%s type=unknown owner=unknown",
                source,
                uid,
            )
            return
        shared = self._operator_folder_is_shared_in(uid)
        if shared:
            shared_rec = (getattr(params, "shared_folder_cache", None) or {}).get(uid) or {}
            owner = shared_rec.get("owner_account_uid") or "unknown"
            kind = "shared folder"
        else:
            owner = getattr(params, "user", None) or "you"
            kind = "user folder"
        LOGGER.warning(
            "keeper-manifest working folder (%s): uid=%s type=%s owner=%s",
            source,
            uid,
            kind,
            owner,
        )

    def ensure_operator_project_folder(self, *, live: bool = False) -> str | None:
        """Return the operator's working folder UID, failing closed when it is unsafe.

        - A pinned UID (``--folder-uid`` / ``KEEPER_DECLARATIVE_FOLDER``) is used as given.
          Its type and owner are logged on every plan and apply.
        - ``live=True`` (apply) never selects a folder by name. With no pin it refuses,
          so the operator runs ``plan`` first, reads the UID it prints, and pins it.
        - ``live=False`` (plan/discover) looks up ``KEEPER_MANIFEST_PROJECT_FOLDER_NAME``
          (default ``keeper-manifest``) at vault root. It refuses when more than one folder
          matches, when the match is a shared folder, or when it is not a user folder the
          logged-in user owns. It never creates a folder.
        """
        existing_uid = self._get_folder_uid()
        if existing_uid:
            self._log_folder_choice(existing_uid, "pinned")
            return existing_uid

        name = os.environ.get("KEEPER_MANIFEST_PROJECT_FOLDER_NAME", "keeper-manifest")
        if live:
            raise CapabilityError(
                reason=(
                    "apply refuses to choose a working folder by name; "
                    f"no folder UID is pinned (name lookup would pick {name!r})"
                ),
                next_action=(
                    "run `plan` to see the folder UID it resolves, then set "
                    "KEEPER_DECLARATIVE_FOLDER=<uid> or pass --folder-uid"
                ),
            )
        try:
            uid: str | None = self._resolve_folder_uid_by_path(name)
        except FolderNotFoundError:
            LOGGER.info(
                "keeper-manifest working folder: no folder named %r at vault root; "
                "apply will require KEEPER_DECLARATIVE_FOLDER=<uid>",
                name,
            )
            return None
        if uid:
            self._set_folder_uid(uid)
            self._log_folder_choice(uid, f"found by name {name!r}")
            LOGGER.warning(
                "keeper-manifest working folder (found by name %r): pin it with "
                "KEEPER_DECLARATIVE_FOLDER=%s before apply",
                name,
                uid,
            )
        return uid

    def ensure_folder_exists(self, path: str) -> None:
        parent_path = self._folder_parent_path(path)
        if parent_path:
            self._ensure_folder_exists(parent_path)
        try:
            self._run_cmd(["ls", "--format", "json", path])
        except CapabilityError:
            self._run_cmd(["mkdir", "-uf", path])

    def _resolve_folder_uid_allowing_shared(self, path: str, *, allow_shared: bool) -> str:
        """Resolve a newly created folder UID, tolerating shared folders when requested."""
        try:
            return self._resolve_folder_uid_by_path(path, allow_shared=allow_shared)
        except TypeError:
            return self._resolve_folder_uid_by_path(path)

    def create_user_folder(
        self,
        *,
        path: str,
        parent_uid: str | None = None,
        color: str | None = None,
    ) -> str:
        _ = parent_uid
        parent_path = self._folder_parent_path(path)
        if parent_path:
            self._ensure_folder_exists(parent_path)
        args = ["mkdir", "-uf", path]
        if color is not None:
            args.extend(["--color", color])
        self._run_cmd(args)
        # Subfolders created under a shared folder become SharedFolderFolderType in
        # Commander, so allow non-user folder types when a parent path is present.
        return self._resolve_folder_uid_allowing_shared(path, allow_shared=bool(parent_path))

    def create_shared_folder(
        self,
        *,
        path: str,
        manage_records: bool = False,
        manage_users: bool = False,
        can_edit: bool = False,
        can_share: bool = False,
    ) -> str:
        parent_path = self._folder_parent_path(path)
        if parent_path:
            self._ensure_folder_exists(parent_path)
        args = ["mkdir", "-sf"]
        if manage_records:
            args.append("--manage-records")
        if manage_users:
            args.append("--manage-users")
        if can_edit:
            args.append("--can-edit")
        if can_share:
            args.append("--can-share")
        args.append(path)
        self._run_cmd(args)
        return self._resolve_folder_uid_allowing_shared(path, allow_shared=True)

    def move_folder(self, *, source: str, destination: str, is_shared: bool = False) -> None:
        from keeper_manifest.providers.commander_version import supports_nsf_move

        for label, value in (("source", source), ("destination", destination)):
            if (
                not value
                or value.startswith("-")
                or ".." in value.split("/")
                or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
            ):
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="mv",
                    reason=f"invalid folder {label}: empty, option-like, traversal, or control characters refused",
                    next_action="supply a clean folder path or canonical UID",
                )
        if supports_nsf_move():
            self._run_cmd(["nsf-move", "--src", source, "--dst", destination])
        else:
            folder_flag = "--shared-folder" if is_shared else "--user-folder"
            self._run_cmd(["mv", folder_flag, "--", source, destination])

    def convert_records_to_v3(
        self,
        record_uids: list[str],
        *,
        folder_uid: str | None = None,
    ) -> str:
        from keeper_manifest.providers.commander_version import (  # noqa: PLC0415
            supports_nsf_convert,
        )

        if not supports_nsf_convert():
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="nsf-convert",
                reason="nsf-convert requires keepercommander 18.1.7+ with NestedShareConvertCommand",
                next_action="upgrade keepercommander to 18.1.9+ before running nsf-convert",
            )
        uids = [str(uid) for uid in record_uids if uid]
        if not uids:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="nsf-convert",
                reason="nsf-convert requires at least one record UID",
                next_action="supply one or more Classic record UIDs to convert",
            )
        for uid in uids:
            if not _CANONICAL_FOLDER_UID_RE.fullmatch(uid):
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="nsf-convert",
                    reason="nsf-convert requires canonical 22-character Keeper record UIDs",
                    next_action="supply canonical 22-character Classic record UIDs",
                )
        if folder_uid is not None and not _CANONICAL_FOLDER_UID_RE.fullmatch(str(folder_uid)):
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="nsf-convert",
                reason="nsf-convert --folder destination must be a canonical 22-character Keeper UID",
                next_action="supply a canonical 22-character destination NSF folder UID",
            )
        cmd = ["nsf-convert", "--force"]
        if folder_uid:
            cmd += ["--folder", str(folder_uid)]
        cmd += ["--", *uids]
        return self._run_cmd(cmd)

    def nsf_convert(
        self,
        record_uids: list[str],
        *,
        folder_uid: str | None = None,
    ) -> str:
        return self.convert_records_to_v3(record_uids, folder_uid=folder_uid)

    def _verify_folder_owned_before_nsf_convert(
        self,
        source_uid: str,
        *,
        dest_folder_uid: str | None,
        require_owner: bool,
    ) -> None:
        if not _CANONICAL_FOLDER_UID_RE.fullmatch(source_uid):
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="nsf-convert-folder",
                reason=(
                    "nsf-convert-folder requires a canonical 22-character Classic folder UID; "
                    "titles, paths, and option-like values are refused"
                ),
                next_action="supply a canonical 22-character Classic folder UID owned by this account",
            )
        if dest_folder_uid is not None and not _CANONICAL_FOLDER_UID_RE.fullmatch(dest_folder_uid):
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="nsf-convert-folder",
                reason="nsf-convert-folder --folder destination must be a canonical 22-character Keeper UID",
                next_action="supply a canonical 22-character destination NSF folder UID",
            )
        if not require_owner:
            return

        get_params = getattr(self, "_get_keeper_params", None)
        if not callable(get_params):
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="nsf-convert-folder",
                reason="refusing nsf-convert-folder --force without an authenticated Commander session",
                next_action="authenticate Commander so Classic folder ownership can be verified",
            )

        def _load_hydrated_params() -> Any:
            params = get_params()
            _ensure_vault_session_synced(params, force=_is_live_commander_params(params))
            return params

        refresh = getattr(self, "_with_keeper_session_refresh", None)
        try:
            params = (
                refresh(_load_hydrated_params) if callable(refresh) else _load_hydrated_params()
            )
        except CapabilityError:
            raise
        except Exception:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="nsf-convert-folder",
                reason="refusing nsf-convert-folder --force: could not verify live folder ownership",
                next_action="verify Commander login and vault sync before converting folders",
            ) from None

        folder_cache = getattr(params, "folder_cache", None)
        shared_folder_cache = getattr(params, "shared_folder_cache", None)
        if not isinstance(folder_cache, Mapping) or source_uid not in folder_cache:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="nsf-convert-folder",
                reason=f"refusing nsf-convert-folder --force: folder {source_uid!r} not found in synced folder_cache",
                next_action="sync the Commander vault session and confirm the Classic folder UID exists",
            )

        from keeper_manifest.providers._commander_cli_helpers import (  # noqa: PLC0415
            _pam_shared_folder_owner_uids,
        )
        from keeper_manifest.providers._commander_handlers._sharing_discover import (  # noqa: PLC0415
            _SharingDiscoverMixin,
        )

        folder_node = folder_cache.get(source_uid)
        folder_type = str(getattr(folder_node, "type", "") or "")
        is_shared = folder_type == "shared_folder" or (
            isinstance(shared_folder_cache, Mapping) and source_uid in shared_folder_cache
        )
        if is_shared:
            try:
                owner_uids = _pam_shared_folder_owner_uids(params)
            except Exception:  # noqa: BLE001
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="nsf-convert-folder",
                    reason=f"refusing nsf-convert-folder --force: shared-folder ownership cannot be verified for {source_uid!r}",
                    next_action="convert only folders proven owned by the logged-in account",
                ) from None
            owned_ok = _SharingDiscoverMixin._sharing_native_folder_owned(
                params, source_uid, "sharing_shared_folder", owner_uids
            )
        else:
            owned_ok = _SharingDiscoverMixin._sharing_native_folder_owned(
                params, source_uid, "sharing_folder", {}
            )
        if not owned_ok:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="nsf-convert-folder",
                reason=(
                    f"refusing nsf-convert-folder --force for {source_uid!r}: "
                    "folder native ownership is unverified or belongs to another account"
                ),
                next_action="convert only Classic folders owned by the logged-in account",
            )

    def convert_folder_to_nsf(
        self,
        source: str,
        *,
        folder_uid: str | None = None,
        dry_run: bool = False,
        force: bool | None = None,
        retry: bool = False,
    ) -> str:
        """Convert a Classic folder subtree to Nested Share Folders via ``nsf-convert-folder`` (18.1.11+)."""
        from keeper_manifest.providers.commander_version import (  # noqa: PLC0415
            supports_nsf_convert_folder,
        )

        if not supports_nsf_convert_folder():
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="nsf-convert-folder",
                reason=(
                    "nsf-convert-folder requires keepercommander 18.1.11+ with "
                    "NestedShareFolderConvertCommand"
                ),
                next_action="upgrade keepercommander to 18.1.11+ before running nsf-convert-folder",
            )
        source_val = str(source or "").strip()
        if not source_val:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="nsf-convert-folder",
                reason="nsf-convert-folder requires a canonical Classic folder UID",
                next_action="supply a canonical 22-character Classic folder UID to convert",
            )
        dest_uid = (
            str(folder_uid).strip() if folder_uid is not None and str(folder_uid).strip() else None
        )
        effective_force = (not dry_run and not retry) if force is None else bool(force)
        if retry and effective_force:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="nsf-convert-folder",
                reason="--retry cannot be combined with --force in nsf-convert-folder",
                next_action="run nsf-convert-folder with either --retry or --force, not both",
            )
        self._verify_folder_owned_before_nsf_convert(
            source_val,
            dest_folder_uid=dest_uid,
            require_owner=effective_force,
        )
        cmd = ["nsf-convert-folder"]
        if effective_force:
            cmd.append("--force")
        if dry_run:
            cmd.append("--dry-run")
        if retry:
            cmd.append("--retry")
        if dest_uid:
            cmd.append(f"--folder={dest_uid}")
        cmd.extend(["--", source_val] if source_val.startswith("-") else [source_val])
        return self._run_cmd(cmd)

    def nsf_convert_folder(
        self,
        source: str,
        *,
        folder_uid: str | None = None,
        dry_run: bool = False,
        force: bool | None = None,
        retry: bool = False,
    ) -> str:
        return self.convert_folder_to_nsf(
            source,
            folder_uid=folder_uid,
            dry_run=dry_run,
            force=force,
            retry=retry,
        )

    def _verify_folder_empty_before_delete(self, path_or_uid: str) -> str:
        """Ensure target folder exists in freshly synced caches, is owned, and is empty."""
        target_label = str(path_or_uid or "").strip()
        if not target_label:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="rmdir -f",
                reason="refusing forced folder delete: empty folder identifier",
                next_action="supply a valid folder UID or path before deleting",
            )

        def _load_hydrated_params() -> Any:
            params = self._get_keeper_params()
            _ensure_vault_session_synced(params, force=_is_live_commander_params(params))
            return params

        try:
            params = self._with_keeper_session_refresh(_load_hydrated_params)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="rmdir -f",
                exc=exc,
                reason=(
                    f"refusing forced folder delete for {target_label!r}: "
                    f"could not verify live folder contents ({type(exc).__name__}: {exc})"
                ),
                next_action="verify Commander login and vault sync before deleting folders",
            ) from exc

        folder_cache = getattr(params, "folder_cache", None)
        shared_folder_cache = getattr(params, "shared_folder_cache", None)
        subfolder_record_cache = getattr(params, "subfolder_record_cache", None)
        if not isinstance(folder_cache, Mapping):
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="rmdir -f",
                reason=(
                    f"refusing forced folder delete for {target_label!r}: "
                    "live folder_cache is unavailable to verify folder emptiness"
                ),
                next_action="sync the Commander vault session and verify the folder is empty first",
            )

        target_uid: str | None = None
        if target_label in folder_cache or (
            isinstance(shared_folder_cache, Mapping) and target_label in shared_folder_cache
        ):
            target_uid = target_label
        else:
            try:
                get_folder_uids = keeper_subfolder_module().get_folder_uids
                resolved = sorted(uid for uid in get_folder_uids(params, target_label) if uid)
            except Exception as exc:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="rmdir -f",
                    exc=exc,
                    reason=(
                        f"refusing forced folder delete for {target_label!r}: "
                        f"could not resolve folder in live cache ({type(exc).__name__}: {exc})"
                    ),
                    next_action="verify the folder UID/path in Commander before deleting",
                ) from exc
            if len(resolved) > 1:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="rmdir -f",
                    reason=(
                        f"refusing forced folder delete for {target_label!r}: "
                        f"path resolves to multiple folders ({resolved})"
                    ),
                    next_action="delete by explicit folder UID instead of an ambiguous path",
                )
            if len(resolved) == 1:
                target_uid = str(resolved[0])

        if not target_uid:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="rmdir -f",
                reason=(
                    f"refusing forced folder delete for {target_label!r}: "
                    "target folder was not found in hydrated vault caches"
                ),
                next_action="sync the Commander vault session and confirm the folder UID exists",
            )

        child_subfolders: set[str] = set()
        folder_node = folder_cache.get(target_uid)
        raw_subfolders = (
            getattr(folder_node, "subfolders", None) if folder_node is not None else None
        )
        if isinstance(raw_subfolders, Mapping):
            child_subfolders.update(str(uid) for uid in raw_subfolders if uid)
        elif isinstance(raw_subfolders, list | tuple | set | frozenset):
            child_subfolders.update(str(uid) for uid in raw_subfolders if uid)
        for uid, node in folder_cache.items():
            if getattr(node, "parent_uid", None) == target_uid and uid:
                child_subfolders.add(str(uid))
        nsf_folders = getattr(params, "nested_share_folders", None)
        if isinstance(nsf_folders, Mapping):
            for uid, node in nsf_folders.items():
                parent = (
                    node.get("parent_uid")
                    if isinstance(node, Mapping)
                    else getattr(node, "parent_uid", None)
                )
                if parent == target_uid and uid:
                    child_subfolders.add(str(uid))

        if child_subfolders:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="rmdir -f",
                reason=(
                    f"refusing forced folder delete for {target_uid!r}: "
                    f"folder is non-empty ({len(child_subfolders)} child subfolder(s) present)"
                ),
                next_action="remove or relocate child subfolders before deleting the folder",
            )

        nsf_records = getattr(params, "nested_share_folder_records", None)
        has_subfolder_records = isinstance(subfolder_record_cache, Mapping)
        has_shared_records = (
            isinstance(shared_folder_cache, Mapping)
            and isinstance(shared_folder_cache.get(target_uid), Mapping)
            and "records" in shared_folder_cache[target_uid]
        )
        if not has_subfolder_records and not has_shared_records:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="rmdir -f",
                reason=(
                    f"refusing forced folder delete for {target_uid!r}: "
                    "live record membership cache is unavailable to verify folder emptiness"
                ),
                next_action="sync the Commander vault session and verify zero records remain",
            )

        record_uids: set[str] = set()
        if isinstance(subfolder_record_cache, Mapping):
            for rec_uid in subfolder_record_cache.get(target_uid) or ():
                if rec_uid:
                    record_uids.add(str(rec_uid))
        if isinstance(nsf_records, Mapping):
            for rec_uid in nsf_records.get(target_uid) or ():
                if rec_uid:
                    record_uids.add(str(rec_uid))
        if isinstance(shared_folder_cache, Mapping):
            sf_entry = shared_folder_cache.get(target_uid)
            if isinstance(sf_entry, Mapping):
                for rec_item in sf_entry.get("records") or ():
                    if isinstance(rec_item, Mapping):
                        r_uid = rec_item.get("record_uid") or rec_item.get("uid")
                        if r_uid:
                            record_uids.add(str(r_uid))
                    elif rec_item:
                        record_uids.add(str(rec_item))

        if record_uids:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="rmdir -f",
                reason=(
                    f"refusing forced folder delete for {target_uid!r}: "
                    f"folder is non-empty ({len(record_uids)} record(s) present)"
                ),
                next_action="delete or unlink all records in the folder before deleting it",
            )
        folder_type = str(getattr(folder_node, "type", "") or "")
        is_shared_folder = folder_type == "shared_folder" or (
            isinstance(shared_folder_cache, Mapping)
            and isinstance(shared_folder_cache.get(target_uid), Mapping)
        )
        if is_shared_folder:
            from keeper_manifest.providers._commander_cli_helpers import (  # noqa: PLC0415
                _pam_shared_folder_owner_uids,
            )
            from keeper_manifest.providers._commander_handlers._sharing_discover import (  # noqa: PLC0415
                _SharingDiscoverMixin,
            )

            try:
                owner_uids = _pam_shared_folder_owner_uids(params)
            except Exception as exc:  # noqa: BLE001
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="rmdir -f",
                    reason=(
                        f"refusing forced folder delete for {target_uid!r}: "
                        f"shared-folder ownership cannot be verified ({type(exc).__name__}: {exc})"
                    ),
                    next_action="verify shared-folder ownership in a synced Commander session",
                ) from exc
            if not _SharingDiscoverMixin._sharing_native_folder_owned(
                params, target_uid, "sharing_shared_folder", owner_uids
            ):
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="rmdir -f",
                    reason=(
                        f"refusing forced folder delete for {target_uid!r}: "
                        "shared folder ownership is unverified or owned by another account"
                    ),
                    next_action="delete only folders owned by the logged-in account",
                )

        return target_uid

    def delete_folder(self, *, path_or_uid: str) -> None:
        target_uid = self._verify_folder_empty_before_delete(path_or_uid)
        self._run_cmd(["rmdir", "-f", target_uid])

    def resolve_folder_uid_by_path(self, path: str, *, allow_shared: bool = False) -> str:
        def resolve_once() -> list[str]:
            from keeper_manifest.providers._commander_pace import (  # noqa: PLC0415
                sync_down_coalesced,
            )

            get_folder_uids = keeper_subfolder_module().get_folder_uids
            params = self._get_keeper_params()
            sync_down_coalesced(params)
            return sorted(uid for uid in get_folder_uids(params, path) if uid)

        try:
            matches = self._with_keeper_session_refresh(resolve_once)
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="ls --format json",
                exc=exc,
                reason=f"could not resolve folder path {path!r}: {type(exc).__name__}: {exc}",
                next_action="inspect the Commander folder tree and retry",
            ) from exc
        if len(matches) > 1:
            # Several folders share this name. Picking one by sort order lets a
            # folder another account shared in (with the same name) win silently.
            raise FolderNameAmbiguousError(
                reason=(
                    f"{len(matches)} folders named {path!r} are visible at vault root; "
                    "refusing to choose one"
                ),
                next_action=(
                    "rename or remove the extra folders, or pin the target with "
                    "KEEPER_DECLARATIVE_FOLDER=<uid>"
                ),
            )
        if not matches:
            raise FolderNotFoundError(
                reason=f"no folder named {path!r} is visible at vault root",
                next_action="pin the target with KEEPER_DECLARATIVE_FOLDER=<uid>",
            )
        uid = str(matches[0])
        if not allow_shared and self._operator_folder_is_shared_in(uid):
            # Only a user folder is provably the logged-in user's own. A shared folder
            # can be owned by another account, so writing secrets into it is refused.
            raise FolderNotOwnedError(
                reason=f"folder {path!r} (uid={uid}) is a shared folder, not one you own",
                next_action="pin your own folder with KEEPER_DECLARATIVE_FOLDER=<uid>",
            )
        return uid

    def ensure_shared_folder_exists(self, path: str) -> None:
        try:
            self._run_cmd(["ls", "--format", "json", path])
        except CapabilityError:
            self._run_cmd(["mkdir", "-sf", path])

    def vault_record_ref_for_uid(self, record_uid: str) -> str:
        try:
            raw = self._run_cmd(["get", record_uid, "--format", "json"])
            item = _load_json(raw, command="get <record_uid> --format json")
        except CapabilityError:
            return f"keeper-vault:records:{record_uid}"
        if not isinstance(item, dict):
            return f"keeper-vault:records:{record_uid}"
        marker = decode_marker(_extract_marker_field(item))
        uid_ref = marker.get("uid_ref") if isinstance(marker, dict) else None
        if isinstance(uid_ref, str) and uid_ref:
            return f"keeper-vault:records:{uid_ref}"
        return f"keeper-vault:records:{record_uid}"

    def write_marker(self, keeper_uid: str, marker: dict[str, Any]) -> bool:
        """Persist the ownership marker custom field on a record.

        Prefer the in-process Commander vault API - the bundled macOS
        `keeper` binary (17.1.14) doesn't know `record-update`, and Commander
        18.0.0's CLI uses a field-syntax (`custom.label=value`) that's
        fragile across versions. We already have KeeperParams available for
        the pam project import/extend path; reuse them.

        Returns True when the marker was persisted on a TypedRecord.
        Returns False (with a warning log) when the record is an
        :class:`ApplicationRecord` (KSM v5 app) - these don't carry user-defined
        custom fields the same way, so the marker is best-effort. KSM apps
        are still uniquely identified by NAME for re-plan/idempotence purposes
        (see ``_ksm_app_rows`` in the KSM mixin); skipping the marker on a
        v5 app keeps the operator's tenant clean (no orphan KSM app on
        marker-write failure) without losing the diff signal.

        This degradation closes CAPSTONE Gap 1 ("KSM marker-writer atomic-
        write fix"). The legacy behaviour - raise CapabilityError on every
        non-TypedRecord - left orphan v5 apps in tenant after every apply
        of ``keeper-ksm.v1`` (witness: D2c_kTXw4ml3e7LFbtkp8Q,
        YHDMNU4vcf2qzMNLjIJ-MA, K_EHEog5pj1yQ2HRXAGu6Q during 2026-05-15
        live runs).
        """
        payload = serialize_marker(marker)
        try:
            # Probe the parent package first: the historical code used
            # ``from keepercommander import api, record_management, vault``
            # whose failure mode keyed off the top-level package import.
            commander_module("keepercommander")
            api = keeper_api_module()
            record_management = keeper_record_management_module()
            vault = keeper_vault_module()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                exc=exc,
                reason=f"cannot write ownership marker: keepercommander unavailable: {exc.reason}",
                next_action=_INSTALL_COMMANDER_NEXT_ACTION,
            ) from exc

        marker_written: list[bool] = [False]

        def write_once() -> None:
            params = self._get_keeper_params()
            api.sync_down(params)
            self._assert_vault_record_owner(params, keeper_uid)
            record = vault.KeeperRecord.load(params, keeper_uid)
            # `ApplicationRecord` is the v5 KSM app class. We tolerate older
            # keepercommander shims that don't expose it (no isinstance attempt).
            application_record_cls = getattr(vault, "ApplicationRecord", None)
            if application_record_cls is not None and isinstance(record, application_record_cls):
                # KSM v5 apps don't carry custom fields the same way; identity
                # is tracked by NAME (see KSM mixin's _ksm_app_rows). Best-effort
                # skip preserves apply success (no orphan in tenant on marker
                # failure).
                logging.getLogger(__name__).warning(
                    "ownership marker not persisted for ApplicationRecord %s "
                    "(KSM v5 app - identity tracked by name, not marker)",
                    keeper_uid,
                )
                return
            if not isinstance(record, vault.TypedRecord):
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason=f"cannot write ownership marker: record {keeper_uid} is not a TypedRecord",
                    next_action="confirm the record type and retry",
                )

            existing = None
            for field in record.custom:
                if field_name_matches(field.label, MARKER_FIELD_LABEL):
                    existing = field
                    break
            if existing is not None:
                existing.type = "text"
                existing.value = [payload]
            else:
                new_field = vault.TypedField.new_field("text", payload, MARKER_FIELD_LABEL)
                record.custom.append(new_field)

            record_management.update_record(params, record)
            api.sync_down(params)
            self._assert_vault_record_owner(params, keeper_uid)
            marker_written[0] = True

        try:
            self._with_keeper_session_refresh(write_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                exc=exc,
                reason=f"cannot write ownership marker: {type(exc).__name__}: {exc}",
                next_action="inspect the Commander output above and retry",
            ) from exc
        return marker_written[0]

    def write_markers_batch(
        self,
        items: list[tuple[str, dict[str, Any]]],
        *,
        chunk_size: int = 100,
    ) -> dict[str, bool]:
        """Persist ownership markers for multiple records in batched ``vault/records_update`` RPCs.

        Cuts O(N) per-record ``sync_down`` + ``update_record`` calls down to
        ``ceil(N / chunk_size)`` protobuf requests plus one initial and one final
        ``sync_down``. Falls back to :meth:`write_marker` for 0-1 items or when
        the Commander protobuf batch primitives are unavailable.
        """
        if not items:
            return {}
        if len(items) == 1:
            uid, marker = items[0]
            return {uid: self.write_marker(uid, marker)}

        try:
            commander_module("keepercommander")
            api = keeper_api_module()
            record_management = keeper_record_management_module()
            vault = keeper_vault_module()
            crypto = commander_module("keepercommander.crypto")
            utils = commander_module("keepercommander.utils")
            vault_extensions = commander_module("keepercommander.vault_extensions")
            record_pb2 = commander_module("keepercommander.proto.record_pb2")
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                exc=exc,
                reason=f"cannot write ownership markers: keepercommander unavailable: {exc.reason}",
                next_action=_INSTALL_COMMANDER_NEXT_ACTION,
            ) from exc

        get_update_req = getattr(record_management, "get_records_update_request", None)
        communicate_rest = getattr(api, "communicate_rest", None)
        if not callable(get_update_req) or not callable(communicate_rest):
            return {uid: self.write_marker(uid, marker) for uid, marker in items}

        results: dict[str, bool] = {}
        effective_chunk = max(1, int(chunk_size))

        def write_batch_once() -> None:
            params = self._get_keeper_params()
            api.sync_down(params)
            for keeper_uid, _marker in items:
                self._assert_vault_record_owner(params, keeper_uid)
            application_record_cls = getattr(vault, "ApplicationRecord", None)
            attach_sec = getattr(record_management, "attach_security_data", None)
            sync_cached = getattr(record_management, "_sync_cached_record", None)

            pending_updates: list[tuple[str, Any, Any, bytes]] = []
            for keeper_uid, marker in items:
                payload = serialize_marker(marker)
                record = vault.KeeperRecord.load(params, keeper_uid)
                if application_record_cls is not None and isinstance(
                    record, application_record_cls
                ):
                    logging.getLogger(__name__).warning(
                        "ownership marker not persisted for ApplicationRecord %s "
                        "(KSM v5 app - identity tracked by name, not marker)",
                        keeper_uid,
                    )
                    results[keeper_uid] = False
                    continue
                if not isinstance(record, vault.TypedRecord):
                    raise CapabilityError.from_command(
                        family="keeper-vault.v1",
                        reason=(
                            f"cannot write ownership marker: record {keeper_uid} is not a TypedRecord"
                        ),
                        next_action="confirm the record type and retry",
                    )

                existing = None
                for field in record.custom:
                    if field_name_matches(field.label, MARKER_FIELD_LABEL):
                        existing = field
                        break
                if existing is not None:
                    existing.type = "text"
                    existing.value = [payload]
                else:
                    new_field = vault.TypedField.new_field("text", payload, MARKER_FIELD_LABEL)
                    record.custom.append(new_field)

                ru = record_pb2.RecordUpdate()
                ru.record_uid = utils.base64_url_decode(record.record_uid)
                ru.client_modified_time = utils.current_milli_time()
                ru.revision = record.revision
                if callable(attach_sec):
                    ru = attach_sec(params, record, ru)
                data = vault_extensions.extract_typed_record_data(record)
                json_data = api.get_record_data_json_bytes(data)
                ru.data = crypto.encrypt_aes_v2(json_data, record.record_key)
                if getattr(params, "enterprise_ec_key", None):
                    audit_data = vault_extensions.extract_audit_data(record)
                    if audit_data:
                        ru.audit.version = 0
                        ru.audit.data = crypto.encrypt_ec(
                            json.dumps(audit_data).encode("utf-8"), params.enterprise_ec_key
                        )
                pending_updates.append((keeper_uid, record, ru, json_data))

            for offset in range(0, len(pending_updates), effective_chunk):
                chunk = pending_updates[offset : offset + effective_chunk]
                rq = get_update_req(params)
                for _uid, _rec, ru, _json_data in chunk:
                    rq.records.append(ru)
                rs = communicate_rest(
                    params, rq, "vault/records_update", rs_type=record_pb2.RecordsModifyResponse
                )
                status_by_uid = {
                    utils.base64_url_encode(entry.record_uid): entry
                    for entry in getattr(rs, "records", [])
                }
                for keeper_uid, record, ru, json_data in chunk:
                    rs_status = status_by_uid.get(keeper_uid)
                    if rs_status is not None and rs_status.status != record_pb2.RS_SUCCESS:
                        raise CapabilityError.from_command(
                            family="keeper-vault.v1",
                            reason=(
                                f"batched ownership marker update failed for {keeper_uid}: "
                                f"{getattr(rs_status, 'message', '') or rs_status.status}"
                            ),
                            next_action="inspect the Commander output above and retry",
                        )
                    record.revision = getattr(rs, "revision", record.revision)
                    if callable(sync_cached):
                        sync_cached(
                            params,
                            keeper_uid,
                            record.revision,
                            ru.client_modified_time,
                            ru.data,
                            json_data,
                        )
                    results[keeper_uid] = True

            if pending_updates:
                api.sync_down(params)
                for keeper_uid, _marker in items:
                    self._assert_vault_record_owner(params, keeper_uid)

        try:
            self._with_keeper_session_refresh(write_batch_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                exc=exc,
                reason=f"cannot write batched ownership markers: {type(exc).__name__}: {exc}",
                next_action="inspect the Commander output above and retry",
            ) from exc
        return results
