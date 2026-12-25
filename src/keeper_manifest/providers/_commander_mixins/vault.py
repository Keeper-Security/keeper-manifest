"""Mixin wrapper - vault resource family of _VaultMixin.

Compatibility surface only: the Commander-touching logic lives in
:mod:`keeper_manifest.providers._commander_handlers.vault`. The mixin
keeps every historical method name on ``CommanderCliProvider`` (all
private, preserving the characterization surface) and wires the handler
with provider-bound callables so monkeypatched provider methods keep
working. Pure data helpers stay here as static/class methods because
tests patch and call them on the provider class directly.

Private implementation module. Not a public API.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from keeper_manifest.core._diff_fields import (
    _vault_keep_live_custom_secrets,
    _vault_merge_fields_for_update,
)
from keeper_manifest.core.checkpoint import ApplyCheckpoint
from keeper_manifest.core.diff import _DIFF_IGNORED_FIELDS
from keeper_manifest.core.field_names import norm_field_name
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.metadata import MARKER_FIELD_LABEL
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.provider_routes import bind_provider_overrides
from keeper_manifest.providers._commander.rotation import (
    _rotation_apply_is_enabled,
)
from keeper_manifest.providers._commander_handlers.vault import VaultHandler
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)

if TYPE_CHECKING:
    pass


def utc_timestamp() -> str:
    """Proxy - delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    return _cli_m.utc_timestamp()  # type: ignore[no-any-return]


def _detect_unsupported_capabilities(
    manifest: Any, *, allow_nested_rotation: bool = False
) -> list[str]:
    """Proxy - delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    return _cli_m._detect_unsupported_capabilities(
        manifest, allow_nested_rotation=allow_nested_rotation
    )  # type: ignore[no-any-return]


def _generate_vault_password() -> str:
    from keepercommander.generator import KeeperPasswordGenerator  # noqa: PLC0415

    return str(KeeperPasswordGenerator(length=20).generate())


class _VaultMixin:
    """Method carrier - vault resource family (delegates to VaultHandler)."""

    if TYPE_CHECKING:
        # Instance attrs
        _folder_uid: str | None
        _manifest_name: str | None
        _manifest_source: dict[str, Any]
        _service_mode: bool
        last_resolved_users_folder_uid: str | None

        # Cross-mixin methods (transport)
        def _get_keeper_params(self) -> Any: ...
        def _run_cmd(self, args: list[str]) -> str: ...
        def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any: ...
        # Cross-mixin methods (pam_core)
        def _maybe_resolve_project_resources_folder(self, project_name: str) -> str | None: ...
        # Cross-mixin methods (sharing)
        def _revoke_folder_grantee(self, *a: Any, **kw: Any) -> Any: ...
        def _share_folder_to_grantee(self, *a: Any, **kw: Any) -> Any: ...
        # Cross-mixin methods (pam_core)
        def discover(self, *a: Any, **kw: Any) -> list[Any]: ...

    # ------------------------------------------------------------------
    # Handler factory
    # ------------------------------------------------------------------

    def _vault_handler(self) -> VaultHandler:
        """Build a VaultHandler bound to this provider.

        Every dependency is a lambda so attribute lookup happens at call
        time - class- or instance-level monkeypatches on the provider stay
        effective exactly as with the historical in-mixin implementation.
        """
        return bind_provider_overrides(
            VaultHandler(
                run_cmd=lambda args: self._run_cmd(args),
                get_keeper_params=lambda: self._get_keeper_params(),
                with_keeper_session_refresh=lambda fn: self._with_keeper_session_refresh(fn),
                get_folder_uid=lambda: self._folder_uid,
                set_folder_uid=lambda uid: setattr(self, "_folder_uid", uid),
                get_manifest_name=lambda: self._manifest_name,
                get_manifest_source=lambda: self._manifest_source,
                get_last_resolved_users_folder_uid=lambda: self.last_resolved_users_folder_uid,
                maybe_resolve_project_resources_folder=(
                    lambda project_name: self._maybe_resolve_project_resources_folder(project_name)
                ),
                revoke_folder_grantee=lambda **kw: self._revoke_folder_grantee(**kw),
                share_folder_to_grantee=lambda **kw: self._share_folder_to_grantee(**kw),
                discover=lambda: self.discover(),
                ensure_operator_project_folder=self._ensure_operator_project_folder_for_handler,
                resolve_folder_uid_by_path=lambda path, **kw: self._resolve_folder_uid_by_path(
                    path, **kw
                ),
                ensure_folder_exists=lambda path: self._ensure_folder_exists(path),
                write_marker=lambda keeper_uid, marker: self._write_marker(keeper_uid, marker),
                delete_folder=lambda *, path_or_uid: self._delete_folder(path_or_uid=path_or_uid),
                vault_add_login_record=lambda after: self._vault_add_login_record(after),
                vault_apply_login_body_update=(
                    lambda keeper_uid, patch: self._vault_apply_login_body_update(keeper_uid, patch)
                ),
                vault_add_shared_folder=lambda after: self._vault_add_shared_folder(after),
                vault_apply_shared_folder_membership_update=(
                    lambda keeper_uid, *, before_members, after_members: (
                        self._vault_apply_shared_folder_membership_update(
                            keeper_uid,
                            before_members=before_members,
                            after_members=after_members,
                        )
                    )
                ),
                vault_apply_shared_folder_permissions_update=(
                    lambda keeper_uid, permissions: (
                        self._vault_apply_shared_folder_permissions_update(keeper_uid, permissions)
                    )
                ),
                vault_apply_keeper_fill_create=(
                    lambda after: self._vault_apply_keeper_fill_create(after)
                ),
                vault_apply_keeper_fill_update=(
                    lambda keeper_uid, patch: self._vault_apply_keeper_fill_update(
                        keeper_uid, patch
                    )
                ),
                vault_apply_record_type_reject=lambda: self._vault_apply_record_type_reject(),
                vault_guard_shared_folder_membership_removals=(
                    lambda plan: self._vault_guard_shared_folder_membership_removals(plan)
                ),
                vault_shared_folder_create_parent=(
                    lambda params: self._vault_shared_folder_create_parent(params)
                ),
                patch_login_record_data=(
                    lambda existing, patch: self._vault_patch_login_record_data(existing, patch)
                ),
                shared_folder_permissions=(
                    lambda permissions: self._vault_shared_folder_permissions(permissions)
                ),
                shared_folder_role_permissions=(
                    lambda role: self._vault_shared_folder_role_permissions(role)
                ),
                shared_folder_members_by_email=(
                    lambda members: self._vault_shared_folder_members_by_email(members)
                ),
                shared_folder_removed_member_count=(
                    lambda before_members, after_members: (
                        self._vault_shared_folder_removed_member_count(
                            before_members, after_members
                        )
                    )
                ),
                folder_parent_path=lambda path: self._folder_parent_path(path),
                ensure_keepercommander_version_for_apply=(
                    lambda: _ensure_keepercommander_version_for_apply()
                ),
                detect_unsupported_capabilities=(
                    lambda manifest, *, allow_nested_rotation=False: (
                        _detect_unsupported_capabilities(
                            manifest, allow_nested_rotation=allow_nested_rotation
                        )
                    )
                ),
                utc_timestamp=lambda: utc_timestamp(),
                rotation_apply_is_enabled=lambda: _rotation_apply_is_enabled(),
                is_service_mode=lambda: bool(getattr(self, "_service_mode", False)),
            ),
            self,
            _VaultMixin,
        )

    # ------------------------------------------------------------------
    # Delegating methods (Commander-touching logic lives in the handler)
    # ------------------------------------------------------------------

    def _apply_vault_plan(
        self, plan: Plan, *, dry_run: bool = False, checkpoint: ApplyCheckpoint | None = None
    ) -> list[ApplyOutcome]:
        """Apply ``keeper-vault.v1`` records via record-add + marker + ``rm``."""
        return self._vault_handler().apply_vault_plan(plan, dry_run=dry_run, checkpoint=checkpoint)

    def _vault_guard_shared_folder_membership_removals(self, plan: Plan) -> None:
        return self._vault_handler().vault_guard_shared_folder_membership_removals(plan)

    def _vault_add_shared_folder(self, after: dict[str, Any]) -> str:
        """Create a Keeper shared folder using Commander's folder-add equivalent."""
        return self._vault_handler().vault_add_shared_folder(after)

    def _vault_shared_folder_create_parent(self, params: Any) -> str:
        """Return a user/root folder parent for a new shared folder."""
        return self._vault_handler().vault_shared_folder_create_parent(params)

    def _vault_apply_shared_folder_membership_update(
        self,
        keeper_uid: str,
        *,
        before_members: Any,
        after_members: Any,
    ) -> dict[str, int]:
        return self._vault_handler().vault_apply_shared_folder_membership_update(
            keeper_uid,
            before_members=before_members,
            after_members=after_members,
        )

    def _vault_apply_shared_folder_permissions_update(
        self,
        keeper_uid: str,
        permissions: Any,
    ) -> bool:
        return self._vault_handler().vault_apply_shared_folder_permissions_update(
            keeper_uid, permissions
        )

    def _discover_marker_records(self) -> list[LiveRecord]:
        return self._vault_handler().discover_marker_records()

    def _vault_apply_keeper_fill_create(self, after: dict[str, Any]) -> str:
        """Reject keeper_fill create: no Commander verb writes the keeper_fill record-type yet."""
        return self._vault_handler().vault_apply_keeper_fill_create(after)

    def _vault_apply_keeper_fill_update(self, keeper_uid: str, patch: dict[str, Any]) -> None:
        """Reject keeper_fill update for the same reason as create (see handler)."""
        return self._vault_handler().vault_apply_keeper_fill_update(keeper_uid, patch)

    def _vault_apply_record_type_reject(self) -> None:
        """Reject record_type create/update: no Commander writer for type definitions."""
        return self._vault_handler().vault_apply_record_type_reject()

    def _vault_apply_login_body_update(self, keeper_uid: str, patch: dict[str, Any]) -> None:
        """Push manifest field drift onto an existing v3 ``login`` via RecordEditCommand."""
        return self._vault_handler().vault_apply_login_body_update(keeper_uid, patch)

    def _vault_add_login_record(self, after: dict[str, Any]) -> str:
        """Create a vault typed record in the configured shared folder (in-process)."""
        return self._vault_handler().vault_add_login_record(after)

    def _apply_rotation_settings(
        self,
        plan: Plan,
        live_records: list[LiveRecord],
    ) -> list[ApplyOutcome]:
        return self._vault_handler().apply_rotation_settings(plan, live_records)

    def _apply_rotation_scripts(
        self,
        live_records: list[LiveRecord],
    ) -> list[ApplyOutcome]:
        """Apply ``rotation_scripts`` attachments for nested pamUser records."""
        return self._vault_handler().apply_rotation_scripts(live_records)

    def _apply_resource_attachments(
        self,
        _live_records: list[LiveRecord],
    ) -> list[ApplyOutcome]:
        """Upload ``resources[].attachments`` paths via Commander ``upload-attachment``."""
        return self._vault_handler().apply_resource_attachments(_live_records)

    def _apply_pam_user_saas_plugins(
        self,
        plan: Plan,
        live_records: list[LiveRecord],
    ) -> list[ApplyOutcome]:
        """Apply ``resources[].users[].saas_plugins`` via Commander ``pam action saas``."""
        return self._vault_handler().apply_pam_user_saas_plugins(plan, live_records)

    def _discover_folder_uids(self) -> list[str]:
        return self._vault_handler().discover_folder_uids()

    def _ensure_operator_project_folder_for_handler(self, *, live: bool = False) -> str | None:
        """Callback handed to the vault and sharing handlers; forwards the live flag."""
        return self._ensure_operator_project_folder(live=live)

    def _ensure_operator_project_folder(self, *, live: bool = False) -> str | None:
        """Return the operator-side working folder, failing closed; see ``ensure_operator_project_folder``."""
        return self._vault_handler().ensure_operator_project_folder(live=live)

    def _ensure_folder_exists(self, path: str) -> None:
        return self._vault_handler().ensure_folder_exists(path)

    def _create_user_folder(
        self,
        *,
        path: str,
        parent_uid: str | None = None,
        color: str | None = None,
    ) -> str:
        return self._vault_handler().create_user_folder(
            path=path, parent_uid=parent_uid, color=color
        )

    def _create_shared_folder(
        self,
        *,
        path: str,
        manage_records: bool = False,
        manage_users: bool = False,
        can_edit: bool = False,
        can_share: bool = False,
    ) -> str:
        return self._vault_handler().create_shared_folder(
            path=path,
            manage_records=manage_records,
            manage_users=manage_users,
            can_edit=can_edit,
            can_share=can_share,
        )

    def _move_folder(self, *, source: str, destination: str, is_shared: bool = False) -> None:
        return self._vault_handler().move_folder(
            source=source, destination=destination, is_shared=is_shared
        )

    def _convert_records_to_v3(
        self,
        record_uids: list[str],
        *,
        folder_uid: str | None = None,
    ) -> str:
        return self._vault_handler().convert_records_to_v3(record_uids, folder_uid=folder_uid)

    def _nsf_convert(
        self,
        record_uids: list[str],
        *,
        folder_uid: str | None = None,
    ) -> str:
        return self._vault_handler().nsf_convert(record_uids, folder_uid=folder_uid)

    def _convert_folder_to_nsf(
        self,
        source: str,
        *,
        folder_uid: str | None = None,
        dry_run: bool = False,
        force: bool | None = None,
        retry: bool = False,
    ) -> str:
        return self._vault_handler().convert_folder_to_nsf(
            source,
            folder_uid=folder_uid,
            dry_run=dry_run,
            force=force,
            retry=retry,
        )

    def _nsf_convert_folder(
        self,
        source: str,
        *,
        folder_uid: str | None = None,
        dry_run: bool = False,
        force: bool | None = None,
        retry: bool = False,
    ) -> str:
        return self._vault_handler().nsf_convert_folder(
            source,
            folder_uid=folder_uid,
            dry_run=dry_run,
            force=force,
            retry=retry,
        )

    def _delete_folder(self, *, path_or_uid: str) -> None:
        return self._vault_handler().delete_folder(path_or_uid=path_or_uid)

    def _resolve_folder_uid_by_path(self, path: str, *, allow_shared: bool = False) -> str:
        return self._vault_handler().resolve_folder_uid_by_path(path, allow_shared=allow_shared)

    def _ensure_shared_folder_exists(self, path: str) -> None:
        return self._vault_handler().ensure_shared_folder_exists(path)

    def _vault_record_ref_for_uid(self, record_uid: str) -> str:
        return self._vault_handler().vault_record_ref_for_uid(record_uid)

    def _write_marker(self, keeper_uid: str, marker: dict[str, Any]) -> bool:
        """Persist the ownership marker custom field on a record (see handler).

        Built without ``self._vault_handler()`` on purpose: tests graft this
        method onto minimal provider stubs (via ``__get__``) that only carry
        ``_get_keeper_params`` / ``_with_keeper_session_refresh``, so it must
        not require ``_VaultMixin`` membership.
        """
        handler = VaultHandler.for_marker_writes(
            get_keeper_params=lambda: self._get_keeper_params(),
            with_keeper_session_refresh=lambda fn: self._with_keeper_session_refresh(fn),
            get_manifest_name=lambda: getattr(self, "_manifest_name", None),
        )
        return handler.write_marker(keeper_uid, marker)

    # ------------------------------------------------------------------
    # Pure data helpers (kept here: tests patch/call them on the class)
    # ------------------------------------------------------------------

    @staticmethod
    def _vault_shared_folder_permissions(
        permissions: Any,
    ) -> tuple[bool, bool]:
        if not isinstance(permissions, Mapping):
            return False, False
        return bool(permissions.get("manage_records")), bool(permissions.get("manage_users"))

    @staticmethod
    def _vault_shared_folder_role_permissions(role: Any) -> tuple[bool, bool]:
        if role == "manage":
            return True, True
        if role in {"edit", "manage_records"}:
            return True, False
        if role == "manage_users":
            return False, True
        return False, False

    @staticmethod
    def _vault_shared_folder_member_permission(member: Mapping[str, Any]) -> str:
        permission = member.get("permission")
        if permission is not None:
            return str(permission).strip()
        role = str(member.get("role") or "").strip()
        if role == "read":
            return "read_only"
        if role == "edit":
            return "manage_records"
        if role:
            return role
        if "manage_records" in member or "manage_users" in member:
            manage_records = bool(member.get("manage_records"))
            manage_users = bool(member.get("manage_users"))
            if manage_records and manage_users:
                return "manage"
            if manage_records:
                return "manage_records"
            if manage_users:
                return "manage_users"
            return "read_only"
        return ""

    @staticmethod
    def _vault_shared_folder_members_by_email(members: Any) -> dict[str, dict[str, str]]:
        if not isinstance(members, list):
            return {}
        out: dict[str, dict[str, str]] = {}
        for member in members:
            if not isinstance(member, Mapping):
                continue
            email = str(member.get("email") or "").strip()
            permission = _VaultMixin._vault_shared_folder_member_permission(member)
            if email and permission:
                out[email.casefold()] = {"email": email, "permission": permission}
        return out

    @staticmethod
    def _vault_shared_folder_removed_member_count(
        before_members: Any,
        after_members: Any,
    ) -> int:
        if not isinstance(before_members, list) or not isinstance(after_members, list):
            return 0
        before_by_email = _VaultMixin._vault_shared_folder_members_by_email(before_members)
        after_by_email = _VaultMixin._vault_shared_folder_members_by_email(after_members)
        return len(set(before_by_email) - set(after_by_email))

    @staticmethod
    def _vault_custom_field_label(entry: dict[str, Any]) -> str:
        return norm_field_name(entry.get("label") or entry.get("name") or "")

    @classmethod
    def _vault_merge_custom_for_update(
        cls,
        existing_list: list[Any],
        patch_list: list[Any],
    ) -> list[dict[str, Any]]:
        """Overlay ``patch_list`` entries onto ``existing_list`` by field label.

        Preserves the SDK ownership marker entry if the manifest ``custom`` patch
        omits it (declarative manifests normally do not carry the live marker).
        """
        marker_key = norm_field_name(MARKER_FIELD_LABEL)
        patch_list = _vault_keep_live_custom_secrets(patch_list, existing_list)
        patch_by = {
            cls._vault_custom_field_label(e): copy.deepcopy(e)
            for e in patch_list
            if isinstance(e, dict) and cls._vault_custom_field_label(e)
        }
        out: list[dict[str, Any]] = []
        used_patch: set[str] = set()
        for e in existing_list:
            if not isinstance(e, dict):
                continue
            lab = cls._vault_custom_field_label(e)
            if lab in patch_by:
                out.append(copy.deepcopy(patch_by[lab]))
                used_patch.add(lab)
            else:
                out.append(copy.deepcopy(e))
        for lab, ent in patch_by.items():
            if lab not in used_patch:
                out.append(ent)
        labels_present = {cls._vault_custom_field_label(x) for x in out}
        if marker_key not in labels_present:
            marker_keep = next(
                (
                    copy.deepcopy(x)
                    for x in existing_list
                    if isinstance(x, dict) and cls._vault_custom_field_label(x) == marker_key
                ),
                None,
            )
            if marker_keep is not None:
                out.append(marker_keep)
        return out

    @staticmethod
    def _vault_patch_login_record_data(
        existing: dict[str, Any],
        patch: dict[str, Any],
    ) -> dict[str, Any]:
        """Merge planner ``patch`` (subset of manifest record) into v3 ``data`` JSON."""
        out = copy.deepcopy(existing)
        for key, val in patch.items():
            if key in _DIFF_IGNORED_FIELDS:
                continue
            if key == "custom":
                if not isinstance(val, list):
                    continue
                out["custom"] = _VaultMixin._vault_merge_custom_for_update(
                    out.get("custom") or [],
                    val,
                )
            elif key == "fields" and isinstance(val, list):
                out["fields"] = _vault_merge_fields_for_update(
                    out.get("fields") or [], val, new_password=_generate_vault_password
                )
            else:
                out[key] = copy.deepcopy(val)
        return out

    @staticmethod
    def _folder_parent_path(path: str) -> str | None:
        normalized = path.strip()
        if not normalized or normalized == "/":
            return None
        if len(normalized) > 1:
            normalized = normalized.rstrip("/")
        absolute = normalized.startswith("/")
        body = normalized[1:] if absolute else normalized
        components = _VaultMixin._commander_path_components(body)
        if len(components) <= 1:
            return None
        parent = "/".join(components[:-1])
        return f"/{parent}" if absolute else parent

    @staticmethod
    def _commander_path_components(path: str) -> list[str]:
        components: list[str] = []
        chars: list[str] = []
        index = 0
        while index < len(path):
            char = path[index]
            if char == "/":
                if index + 1 < len(path) and path[index + 1] == "/":
                    chars.append("//")
                    index += 2
                    continue
                components.append("".join(chars))
                chars = []
                index += 1
                continue
            chars.append(char)
            index += 1
        components.append("".join(chars))
        return [component for component in components if component]


__all__ = [
    "VaultHandler",
    "_VaultMixin",
    "_detect_unsupported_capabilities",
    "_ensure_keepercommander_version_for_apply",
    "_rotation_apply_is_enabled",
    "utc_timestamp",
]
