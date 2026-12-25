"""Handler for the ``keeper-vault.v1`` Commander resource family.

Holds the Commander-touching vault logic previously carried by
``keeper_manifest.providers._commander_mixins.vault._VaultMixin``. All
provider state and cross-method dispatch is constructor-injected as
callables so class- or instance-level monkeypatches on
``CommanderCliProvider`` keep working exactly as before the extraction.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_facade import (
    record_add_command_class as record_add_command_class,
)
from keeper_manifest.providers._commander_handlers._vault_apply import (
    _VaultApplyMixin,
)
from keeper_manifest.providers._commander_handlers._vault_folders import (
    _VaultFoldersMixin,
)
from keeper_manifest.providers._commander_handlers._vault_records import (
    _VaultRecordsMixin,
)

_INSTALL_COMMANDER_NEXT_ACTION = (
    "install Commander Python package in the same interpreter as the SDK"
)

RunCommander = Callable[[list[str]], str]
GetKeeperParams = Callable[[], Any]
SessionRefresh = Callable[[Callable[[], Any]], Any]
GetOptionalStr = Callable[[], str | None]
SetOptionalStr = Callable[[str | None], None]
GetManifestSource = Callable[[], dict[str, Any]]
MaybeResolveProjectResourcesFolder = Callable[[str], str | None]
GranteeCommand = Callable[..., Any]
DiscoverRecords = Callable[[], list[LiveRecord]]
EnsureOperatorProjectFolder = Callable[[], str | None]
ResolveFolderUidByPath = Callable[[str], str]
EnsureFolderExists = Callable[[str], None]
WriteMarker = Callable[[str, dict[str, Any]], bool]
DeleteFolder = Callable[..., None]
AddLoginRecord = Callable[[dict[str, Any]], str]
ApplyLoginBodyUpdate = Callable[[str, dict[str, Any]], None]
AddSharedFolder = Callable[[dict[str, Any]], str]
MembershipUpdate = Callable[..., dict[str, int]]
PermissionsUpdate = Callable[[str, Any], bool]
KeeperFillCreate = Callable[[dict[str, Any]], str]
KeeperFillUpdate = Callable[[str, dict[str, Any]], None]
RecordTypeReject = Callable[[], None]
GuardMembershipRemovals = Callable[[Plan], None]
SharedFolderCreateParent = Callable[[Any], str]
PatchLoginRecordData = Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]]
SharedFolderPermissions = Callable[[Any], tuple[bool, bool]]
SharedFolderRolePermissions = Callable[[Any], tuple[bool, bool]]
SharedFolderMembersByEmail = Callable[[Any], dict[str, dict[str, str]]]
SharedFolderRemovedMemberCount = Callable[[Any, Any], int]
FolderParentPath = Callable[[str], str | None]
EnsureCommanderVersion = Callable[[], None]
DetectUnsupportedCapabilities = Callable[..., list[str]]
UtcTimestamp = Callable[[], str]
RotationApplyIsEnabled = Callable[[], bool]
IsServiceMode = Callable[[], bool]


class VaultHandler(_VaultApplyMixin, _VaultRecordsMixin, _VaultFoldersMixin):
    """Commander plan/apply + folder helpers for ``keeper-vault.v1``.

    Cross-method dispatch (e.g. ``write_marker`` from ``apply_vault_plan``)
    routes through injected provider-bound callables so monkeypatched
    provider methods stay effective, mirroring the historical mixin's
    dynamic ``self`` dispatch.
    """

    def __init__(
        self,
        *,
        run_cmd: RunCommander,
        get_keeper_params: GetKeeperParams,
        with_keeper_session_refresh: SessionRefresh,
        get_folder_uid: GetOptionalStr,
        set_folder_uid: SetOptionalStr,
        get_manifest_name: GetOptionalStr,
        get_manifest_source: GetManifestSource,
        get_last_resolved_users_folder_uid: GetOptionalStr,
        maybe_resolve_project_resources_folder: MaybeResolveProjectResourcesFolder,
        revoke_folder_grantee: GranteeCommand,
        share_folder_to_grantee: GranteeCommand,
        discover: DiscoverRecords,
        ensure_operator_project_folder: EnsureOperatorProjectFolder,
        resolve_folder_uid_by_path: ResolveFolderUidByPath,
        ensure_folder_exists: EnsureFolderExists,
        write_marker: WriteMarker,
        delete_folder: DeleteFolder,
        vault_add_login_record: AddLoginRecord,
        vault_apply_login_body_update: ApplyLoginBodyUpdate,
        vault_add_shared_folder: AddSharedFolder,
        vault_apply_shared_folder_membership_update: MembershipUpdate,
        vault_apply_shared_folder_permissions_update: PermissionsUpdate,
        vault_apply_keeper_fill_create: KeeperFillCreate,
        vault_apply_keeper_fill_update: KeeperFillUpdate,
        vault_apply_record_type_reject: RecordTypeReject,
        vault_guard_shared_folder_membership_removals: GuardMembershipRemovals,
        vault_shared_folder_create_parent: SharedFolderCreateParent,
        patch_login_record_data: PatchLoginRecordData,
        shared_folder_permissions: SharedFolderPermissions,
        shared_folder_role_permissions: SharedFolderRolePermissions,
        shared_folder_members_by_email: SharedFolderMembersByEmail,
        shared_folder_removed_member_count: SharedFolderRemovedMemberCount,
        folder_parent_path: FolderParentPath,
        ensure_keepercommander_version_for_apply: EnsureCommanderVersion,
        detect_unsupported_capabilities: DetectUnsupportedCapabilities,
        utc_timestamp: UtcTimestamp,
        rotation_apply_is_enabled: RotationApplyIsEnabled,
        is_service_mode: IsServiceMode | None = None,
    ) -> None:
        self._run_cmd = run_cmd
        self._get_keeper_params = get_keeper_params
        self._with_keeper_session_refresh = with_keeper_session_refresh
        self._get_folder_uid = get_folder_uid
        self._set_folder_uid = set_folder_uid
        self._get_manifest_name = get_manifest_name
        self._get_manifest_source = get_manifest_source
        self._get_last_resolved_users_folder_uid = get_last_resolved_users_folder_uid
        self._maybe_resolve_project_resources_folder = maybe_resolve_project_resources_folder
        self._revoke_folder_grantee = revoke_folder_grantee
        self._share_folder_to_grantee = share_folder_to_grantee
        self._discover = discover
        self._ensure_operator_project_folder = ensure_operator_project_folder
        self._resolve_folder_uid_by_path = resolve_folder_uid_by_path
        self._ensure_folder_exists = ensure_folder_exists
        self._write_marker = write_marker
        self._delete_folder = delete_folder
        self._vault_add_login_record = vault_add_login_record
        self._vault_apply_login_body_update = vault_apply_login_body_update
        self._vault_add_shared_folder = vault_add_shared_folder
        self._vault_apply_shared_folder_membership_update = (
            vault_apply_shared_folder_membership_update
        )
        self._vault_apply_shared_folder_permissions_update = (
            vault_apply_shared_folder_permissions_update
        )
        self._vault_apply_keeper_fill_create = vault_apply_keeper_fill_create
        self._vault_apply_keeper_fill_update = vault_apply_keeper_fill_update
        self._vault_apply_record_type_reject = vault_apply_record_type_reject
        self._vault_guard_shared_folder_membership_removals = (
            vault_guard_shared_folder_membership_removals
        )
        self._vault_shared_folder_create_parent = vault_shared_folder_create_parent
        self._patch_login_record_data = patch_login_record_data
        self._shared_folder_permissions = shared_folder_permissions
        self._shared_folder_role_permissions = shared_folder_role_permissions
        self._shared_folder_members_by_email = shared_folder_members_by_email
        self._shared_folder_removed_member_count = shared_folder_removed_member_count
        self._folder_parent_path = folder_parent_path
        self._ensure_keepercommander_version_for_apply = ensure_keepercommander_version_for_apply
        self._detect_unsupported_capabilities = detect_unsupported_capabilities
        self._utc_timestamp = utc_timestamp
        self._rotation_apply_is_enabled = rotation_apply_is_enabled
        self._is_service_mode: IsServiceMode = is_service_mode or (lambda: False)

    @classmethod
    def for_marker_writes(
        cls,
        *,
        get_keeper_params: GetKeeperParams,
        with_keeper_session_refresh: SessionRefresh,
        get_manifest_name: GetOptionalStr | None = None,
    ) -> VaultHandler:
        """Minimal handler for ``write_marker``-only call sites.

        ``_VaultMixin._write_marker`` is grafted onto provider stubs in tests
        (via ``__get__``) that only carry ``_get_keeper_params`` and
        ``_with_keeper_session_refresh``; every other dependency fails closed.
        """

        # _unavailable is the fail-closed stub: every dep that this minimal
        # constructor doesn't need raises CapabilityError on first call rather
        # than silently succeeding or returning None.  This ensures callers that
        # accidentally invoke a full-flow method get a loud, actionable error
        # instead of a silent no-op.
        def _unavailable(*_args: Any, **_kwargs: Any) -> Any:
            raise CapabilityError(
                reason="VaultHandler dependency is not available in marker-write context",
                next_action="build the handler via _VaultMixin._vault_handler for full flows",
            )

        return cls(
            run_cmd=_unavailable,
            get_keeper_params=get_keeper_params,
            with_keeper_session_refresh=with_keeper_session_refresh,
            get_folder_uid=_unavailable,
            set_folder_uid=_unavailable,
            get_manifest_name=get_manifest_name or _unavailable,
            get_manifest_source=_unavailable,
            get_last_resolved_users_folder_uid=_unavailable,
            maybe_resolve_project_resources_folder=_unavailable,
            revoke_folder_grantee=_unavailable,
            share_folder_to_grantee=_unavailable,
            discover=_unavailable,
            ensure_operator_project_folder=_unavailable,
            resolve_folder_uid_by_path=_unavailable,
            ensure_folder_exists=_unavailable,
            write_marker=_unavailable,
            delete_folder=_unavailable,
            vault_add_login_record=_unavailable,
            vault_apply_login_body_update=_unavailable,
            vault_add_shared_folder=_unavailable,
            vault_apply_shared_folder_membership_update=_unavailable,
            vault_apply_shared_folder_permissions_update=_unavailable,
            vault_apply_keeper_fill_create=_unavailable,
            vault_apply_keeper_fill_update=_unavailable,
            vault_apply_record_type_reject=_unavailable,
            vault_guard_shared_folder_membership_removals=_unavailable,
            vault_shared_folder_create_parent=_unavailable,
            patch_login_record_data=_unavailable,
            shared_folder_permissions=_unavailable,
            shared_folder_role_permissions=_unavailable,
            shared_folder_members_by_email=_unavailable,
            shared_folder_removed_member_count=_unavailable,
            folder_parent_path=_unavailable,
            ensure_keepercommander_version_for_apply=_unavailable,
            detect_unsupported_capabilities=_unavailable,
            utc_timestamp=_unavailable,
            rotation_apply_is_enabled=_unavailable,
            is_service_mode=_unavailable,
        )


__all__ = ["VaultHandler"]
