"""Handler for the ``keeper-vault-sharing.v1`` Commander resource family.

Holds the Commander-touching sharing logic previously carried by
``keeper_manifest.providers._commander_mixins.sharing._SharingMixin``. All
provider state and cross-method dispatch is constructor-injected as
callables so class- or instance-level monkeypatches on
``CommanderCliProvider`` keep working exactly as before the extraction.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.checkpoint import ApplyCheckpoint
from keeper_manifest.core.diff import Change
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_handlers._sharing_apply import (
    _SharingApplyMixin,
)
from keeper_manifest.providers._commander_handlers._sharing_discover import (
    _SharingDiscoverMixin,
)
from keeper_manifest.providers._commander_handlers._sharing_helpers import (
    _DUAL_KEY_DEFAULTS_CONFLICT_REASON,
    _SHARED_FOLDER_DEFAULT_SPECS,
    _payload_bool,
    _payload_expiration_argv,
    _payload_expiration_iso,
    _require_payload_str,
    _share_folder_grantee_arg,
    _sharing_delete_order,
    _sharing_grantee,
    _sharing_missing_folder_error,
    _sharing_sidecar_title,
    _sharing_uid_ref_from_ref,
    _SharingExecutionChange,
)
from keeper_manifest.providers._commander_handlers._sharing_journal import (
    _SharingJournalMixin,
)
from keeper_manifest.providers._commander_handlers._sharing_scope import (
    _SharingScopeMixin,
)
from keeper_manifest.providers.commander_version import (
    supports_tree_format_json_shares,
)

if TYPE_CHECKING:
    pass

# Re-export helper functions and constants so monkeypatches/imports on sharing work seamlessly
__all__ = [
    "SharingHandler",
    "_DUAL_KEY_DEFAULTS_CONFLICT_REASON",
    "_SHARED_FOLDER_DEFAULT_SPECS",
    "_SharingExecutionChange",
    "supports_tree_format_json_shares",
    "_payload_bool",
    "_payload_expiration_argv",
    "_payload_expiration_iso",
    "_require_payload_str",
    "_share_folder_grantee_arg",
    "_sharing_delete_order",
    "_sharing_grantee",
    "_sharing_missing_folder_error",
    "_sharing_sidecar_title",
    "_sharing_uid_ref_from_ref",
]

# ---------------------------------------------------------------------------
# Type aliases for injected callables
# ---------------------------------------------------------------------------

RunCommander = Callable[[list[str]], str]
GetKeeperParams = Callable[[], Any]
GetFolderUid = Callable[[], str | None]
EnsureOperatorProjectFolder = Callable[[], str | None]
CreateUserFolder = Callable[..., str]
CreateSharedFolder = Callable[..., str]
DeleteFolder = Callable[..., None]
DiscoverMarkerRecords = Callable[[], list[LiveRecord]]
VaultAddLoginRecord = Callable[[dict[str, Any]], str]
WriteMarker = Callable[[str, dict[str, Any]], bool]
BatchCommandsScope = Callable[[], Any]
EnsureCommanderVersion = Callable[[], None]
ResolveRefRoute = Callable[..., str]
GranteeRoute = Callable[..., None]
RecordShareRoute = Callable[..., None]


class SharingHandler(
    _SharingScopeMixin,
    _SharingJournalMixin,
    _SharingApplyMixin,
    _SharingDiscoverMixin,
):
    """Commander plan/apply + discover helpers for ``keeper-vault-sharing.v1``.

    Cross-method dispatch routes through injected provider-bound callables so
    monkeypatched provider methods stay effective, mirroring the historical
    mixin's dynamic ``self`` dispatch.
    """

    def __init__(
        self,
        *,
        run_cmd: RunCommander,
        get_folder_uid: GetFolderUid,
        ensure_operator_project_folder: EnsureOperatorProjectFolder,
        create_user_folder: CreateUserFolder,
        create_shared_folder: CreateSharedFolder,
        delete_folder: DeleteFolder,
        discover_marker_records: DiscoverMarkerRecords,
        vault_add_login_record: VaultAddLoginRecord,
        write_marker: WriteMarker,
        batch_commands_scope: BatchCommandsScope,
        ensure_keepercommander_version_for_apply: EnsureCommanderVersion,
        resolve_ref_route: ResolveRefRoute | None = None,
        resolve_record_ref_route: ResolveRefRoute | None = None,
        share_folder_to_grantee_route: GranteeRoute | None = None,
        revoke_folder_grantee_route: GranteeRoute | None = None,
        share_record_to_shared_folder_route: RecordShareRoute | None = None,
        set_shared_folder_default_record_share_route: RecordShareRoute | None = None,
        apply_sharing_plan_paced_route: Callable[..., Any] | None = None,
        discover_share_folder_acl_rows_route: Callable[..., Any] | None = None,
        discover_shared_folder_acl_route: Callable[..., Any] | None = None,
        discover_sharing_sidecars_route: Callable[..., Any] | None = None,
        discover_sharing_sidecars_cached_route: Callable[..., Any] | None = None,
        revoke_record_share_from_user_route: Callable[..., Any] | None = None,
        share_record_to_user_route: Callable[..., Any] | None = None,
        sharing_apply_create_or_update_route: Callable[..., Any] | None = None,
        sharing_apply_delete_route: Callable[..., Any] | None = None,
        sharing_apply_share_folder_acl_route: Callable[..., Any] | None = None,
        sharing_delete_sidecar_route: Callable[..., Any] | None = None,
        sharing_sidecar_for_route: Callable[..., Any] | None = None,
        sharing_upsert_sidecar_route: Callable[..., Any] | None = None,
        set_folder_uid: Callable[[str | None], None] | None = None,
        resolve_folder_uid_by_path: Callable[[str], str] | None = None,
        get_manifest_name: Callable[[], str | None] | None = None,
        get_manifest_source: Callable[[], Any] | None = None,
        state_owner: Any = None,
    ) -> None:
        self._run_cmd = run_cmd
        self._get_folder_uid = get_folder_uid
        self._set_folder_uid = set_folder_uid
        self._resolve_folder_uid_by_path = resolve_folder_uid_by_path
        self._get_manifest_name = get_manifest_name
        self._get_manifest_source = get_manifest_source
        self._state_owner = state_owner
        self._ensure_operator_project_folder = ensure_operator_project_folder
        self._create_user_folder = create_user_folder
        self._create_shared_folder = create_shared_folder
        self._delete_folder = delete_folder
        self._discover_marker_records = discover_marker_records
        self._vault_add_login_record = vault_add_login_record
        self._write_marker = write_marker
        self._batch_commands_scope = batch_commands_scope
        self._ensure_keepercommander_version_for_apply = ensure_keepercommander_version_for_apply
        # Provider-routed seams: internal cross-method dispatch goes back
        # through the provider (when wired) so class/instance monkeypatches
        # on CommanderCliProvider stay effective - same contract as the
        # historical mixin's dynamic ``self`` dispatch.
        self._resolve_ref_route = resolve_ref_route
        self._resolve_record_ref_route = resolve_record_ref_route
        self._share_folder_to_grantee_route = share_folder_to_grantee_route
        self._revoke_folder_grantee_route = revoke_folder_grantee_route
        self._share_record_to_shared_folder_route = share_record_to_shared_folder_route
        self._set_shared_folder_default_record_share_route = (
            set_shared_folder_default_record_share_route
        )
        self._apply_sharing_plan_paced_route = apply_sharing_plan_paced_route
        self._discover_share_folder_acl_rows_route = discover_share_folder_acl_rows_route
        self._discover_shared_folder_acl_route = discover_shared_folder_acl_route
        self._discover_sharing_sidecars_route = discover_sharing_sidecars_route
        self._discover_sharing_sidecars_cached_route = discover_sharing_sidecars_cached_route
        self._revoke_record_share_from_user_route = revoke_record_share_from_user_route
        self._share_record_to_user_route = share_record_to_user_route
        self._sharing_apply_create_or_update_route = sharing_apply_create_or_update_route
        self._sharing_apply_delete_route = sharing_apply_delete_route
        self._sharing_apply_share_folder_acl_route = sharing_apply_share_folder_acl_route
        self._sharing_delete_sidecar_route = sharing_delete_sidecar_route
        self._sharing_sidecar_for_route = sharing_sidecar_for_route
        self._sharing_upsert_sidecar_route = sharing_upsert_sidecar_route
        # Cache for sidecar records - reset around each top-level apply call
        self._sharing_sidecars_cache: list[LiveRecord] | None = None
        # Optional one-shot tree --format=json ACL index (release tip / future tags)
        self._local_tree_acl_index: dict[str, dict[str, Any]] | None = None
        self._local_tree_acl_index_attempted: bool = False
        self._local_discover_acl_cache: dict[str, dict[str, Any]] | None = None

    # ------------------------------------------------------------------
    # Shared invocation state across provider <-> handler route hops
    # ------------------------------------------------------------------

    @property
    def _tree_acl_index(self) -> dict[str, dict[str, Any]] | None:
        owner = getattr(self, "_state_owner", None)
        if owner is not None:
            return getattr(owner, "_sharing_tree_acl_index", None)
        return self.__dict__.get("_local_tree_acl_index")

    @_tree_acl_index.setter
    def _tree_acl_index(self, value: dict[str, dict[str, Any]] | None) -> None:
        self.__dict__["_local_tree_acl_index"] = value
        owner = getattr(self, "_state_owner", None)
        if owner is not None:
            if value is None:
                if hasattr(owner, "_sharing_tree_acl_index"):
                    delattr(owner, "_sharing_tree_acl_index")
            else:
                setattr(owner, "_sharing_tree_acl_index", value)

    @property
    def _tree_acl_index_attempted(self) -> bool:
        owner = getattr(self, "_state_owner", None)
        if owner is not None:
            return bool(getattr(owner, "_sharing_tree_acl_index_attempted", False))
        return bool(self.__dict__.get("_local_tree_acl_index_attempted", False))

    @_tree_acl_index_attempted.setter
    def _tree_acl_index_attempted(self, value: bool) -> None:
        flag = bool(value)
        self.__dict__["_local_tree_acl_index_attempted"] = flag
        owner = getattr(self, "_state_owner", None)
        if owner is not None:
            if not flag:
                if hasattr(owner, "_sharing_tree_acl_index_attempted"):
                    delattr(owner, "_sharing_tree_acl_index_attempted")
            else:
                setattr(owner, "_sharing_tree_acl_index_attempted", True)

    def _invalidate_tree_acl_index(self) -> None:
        self._tree_acl_index = None
        self._tree_acl_index_attempted = False

    @property
    def _discover_acl_cache(self) -> dict[str, dict[str, Any]] | None:
        owner = getattr(self, "_state_owner", None)
        if owner is not None and hasattr(owner, "_sharing_discover_acl_cache"):
            return getattr(owner, "_sharing_discover_acl_cache")
        return self.__dict__.get("_local_discover_acl_cache")

    @_discover_acl_cache.setter
    def _discover_acl_cache(self, value: dict[str, dict[str, Any]] | None) -> None:
        self.__dict__["_local_discover_acl_cache"] = value
        owner = getattr(self, "_state_owner", None)
        if owner is not None:
            if value is None:
                if hasattr(owner, "_sharing_discover_acl_cache"):
                    delattr(owner, "_sharing_discover_acl_cache")
            else:
                setattr(owner, "_sharing_discover_acl_cache", value)

    @property
    def _journal_manifest_name(self) -> Any:
        owner = getattr(self, "_state_owner", None)
        if owner is not None and hasattr(owner, "_sharing_journal_manifest_name"):
            return getattr(owner, "_sharing_journal_manifest_name")
        return self.__dict__.get("_local_journal_manifest_name", "")

    @_journal_manifest_name.setter
    def _journal_manifest_name(self, value: Any) -> None:
        self.__dict__["_local_journal_manifest_name"] = value
        owner = getattr(self, "_state_owner", None)
        if owner is not None:
            setattr(owner, "_sharing_journal_manifest_name", value)

    @property
    def _journal_prior(self) -> LiveRecord | None:
        owner = getattr(self, "_state_owner", None)
        if owner is not None and hasattr(owner, "_sharing_journal_prior"):
            return getattr(owner, "_sharing_journal_prior")
        return self.__dict__.get("_local_journal_prior")

    @_journal_prior.setter
    def _journal_prior(self, value: LiveRecord | None) -> None:
        self.__dict__["_local_journal_prior"] = value
        owner = getattr(self, "_state_owner", None)
        if owner is not None:
            setattr(owner, "_sharing_journal_prior", value)

    @property
    def _journal_native_defaults(self) -> dict[str, bool] | None:
        owner = getattr(self, "_state_owner", None)
        if owner is not None and hasattr(owner, "_sharing_journal_native_defaults"):
            return getattr(owner, "_sharing_journal_native_defaults")
        return self.__dict__.get("_local_journal_native_defaults")

    @_journal_native_defaults.setter
    def _journal_native_defaults(self, value: dict[str, bool] | None) -> None:
        self.__dict__["_local_journal_native_defaults"] = value
        owner = getattr(self, "_state_owner", None)
        if owner is not None:
            setattr(owner, "_sharing_journal_native_defaults", value)

    @property
    def _journal_record_uid(self) -> str | None:
        owner = getattr(self, "_state_owner", None)
        if owner is not None and hasattr(owner, "_sharing_journal_record_uid"):
            return getattr(owner, "_sharing_journal_record_uid")
        return self.__dict__.get("_local_journal_record_uid")

    @_journal_record_uid.setter
    def _journal_record_uid(self, value: str | None) -> None:
        self.__dict__["_local_journal_record_uid"] = value
        owner = getattr(self, "_state_owner", None)
        if owner is not None:
            setattr(owner, "_sharing_journal_record_uid", value)

    # ------------------------------------------------------------------
    # Provider-routed dispatch helpers (fall back to local implementations)
    # ------------------------------------------------------------------

    def _route_resolve_ref(self, ref: str, *, expected_resource_type: str) -> str:
        if self._resolve_ref_route is not None:
            return self._resolve_ref_route(ref, expected_resource_type=expected_resource_type)
        return self._sharing_resolve_ref(ref, expected_resource_type=expected_resource_type)

    def _route_resolve_record_ref(self, ref: str) -> str:
        if self._resolve_record_ref_route is not None:
            return self._resolve_record_ref_route(ref)
        return self._sharing_resolve_record_ref(ref)

    def _route_share_folder_to_grantee(self, **kwargs: Any) -> None:
        if self._share_folder_to_grantee_route is not None:
            self._share_folder_to_grantee_route(**kwargs)
            self._invalidate_tree_acl_index()
            return
        self._share_folder_to_grantee(**kwargs)

    def _route_revoke_folder_grantee(self, **kwargs: Any) -> None:
        if self._revoke_folder_grantee_route is not None:
            self._revoke_folder_grantee_route(**kwargs)
            self._invalidate_tree_acl_index()
            return
        self._revoke_folder_grantee(**kwargs)

    def _route_share_record_to_shared_folder(self, **kwargs: Any) -> None:
        if self._share_record_to_shared_folder_route is not None:
            self._share_record_to_shared_folder_route(**kwargs)
            self._invalidate_tree_acl_index()
            return
        self._share_record_to_shared_folder(**kwargs)

    def _route_set_shared_folder_default_record_share(self, **kwargs: Any) -> None:
        if self._set_shared_folder_default_record_share_route is not None:
            self._set_shared_folder_default_record_share_route(**kwargs)
            self._invalidate_tree_acl_index()
            return
        self._set_shared_folder_default_record_share(**kwargs)

    def _route_apply_sharing_plan_paced(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
        checkpoint: ApplyCheckpoint | None = None,
    ) -> list[ApplyOutcome]:
        if self._apply_sharing_plan_paced_route is not None:
            return self._apply_sharing_plan_paced_route(
                plan, dry_run=dry_run, checkpoint=checkpoint
            )
        return self._apply_sharing_plan_paced(plan, dry_run=dry_run, checkpoint=checkpoint)

    def _route_discover_share_folder_acl_rows(self, sidecars: list[LiveRecord]) -> list[LiveRecord]:
        if self._discover_share_folder_acl_rows_route is not None:
            return self._discover_share_folder_acl_rows_route(sidecars)
        return self._discover_share_folder_acl_rows(sidecars)

    def _route_discover_shared_folder_acl(self, *, shared_folder_uid: str) -> dict[str, Any]:
        if self._discover_shared_folder_acl_route is not None:
            return self._discover_shared_folder_acl_route(shared_folder_uid=shared_folder_uid)
        return self._discover_shared_folder_acl(shared_folder_uid=shared_folder_uid)

    def _route_discover_sharing_sidecars(self) -> list[LiveRecord]:
        if self._discover_sharing_sidecars_route is not None:
            return self._discover_sharing_sidecars_route()
        return self._discover_sharing_sidecars()

    def _route_discover_sharing_sidecars_cached(self) -> list[LiveRecord]:
        if self._discover_sharing_sidecars_cached_route is not None:
            return self._discover_sharing_sidecars_cached_route()
        return self._discover_sharing_sidecars_cached()

    def _route_revoke_record_share_from_user(self, **kwargs: Any) -> None:
        if self._revoke_record_share_from_user_route is not None:
            self._revoke_record_share_from_user_route(**kwargs)
            return
        self._revoke_record_share_from_user(**kwargs)

    def _route_share_record_to_user(self, **kwargs: Any) -> None:
        if self._share_record_to_user_route is not None:
            self._share_record_to_user_route(**kwargs)
            return
        self._share_record_to_user(**kwargs)

    def _route_sharing_apply_create_or_update(self, change: Change) -> str:
        if self._sharing_apply_create_or_update_route is not None:
            return self._sharing_apply_create_or_update_route(change)
        return self._sharing_apply_create_or_update(change)

    def _route_sharing_apply_delete(self, change: Change) -> None:
        if self._sharing_apply_delete_route is not None:
            self._sharing_apply_delete_route(change)
            return
        self._sharing_apply_delete(change)

    def _route_sharing_apply_share_folder_acl(
        self, payload: dict[str, Any], *, change: Change
    ) -> None:
        if self._sharing_apply_share_folder_acl_route is not None:
            self._sharing_apply_share_folder_acl_route(payload, change=change)
            return
        self._sharing_apply_share_folder_acl(payload, change=change)

    def _route_sharing_delete_sidecar(self, uid_ref: str | None, resource_type: str | None) -> None:
        if self._sharing_delete_sidecar_route is not None:
            self._sharing_delete_sidecar_route(uid_ref, resource_type)
            return
        self._sharing_delete_sidecar(uid_ref, resource_type)

    def _route_sharing_sidecar_for(
        self, uid_ref: str | None, resource_type: str | None
    ) -> LiveRecord | None:
        if self._sharing_sidecar_for_route is not None:
            return self._sharing_sidecar_for_route(uid_ref, resource_type)
        return self._sharing_sidecar_for(uid_ref, resource_type)

    def _route_sharing_upsert_sidecar(
        self, *, payload: dict[str, Any], marker: dict[str, Any], title: str
    ) -> str:
        if self._sharing_upsert_sidecar_route is not None:
            return self._sharing_upsert_sidecar_route(payload=payload, marker=marker, title=title)
        return self._sharing_upsert_sidecar(payload=payload, marker=marker, title=title)

    # ------------------------------------------------------------------
    # Top-level apply entry-point
    # ------------------------------------------------------------------
