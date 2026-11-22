"""Handler for the ``keeper-vault-sharing.v1`` Commander resource family.

Holds the Commander-touching sharing logic previously carried by
``keeper_manifest.providers._commander_mixins.sharing._SharingMixin``. All
provider state and cross-method dispatch is constructor-injected as
callables so class- or instance-level monkeypatches on
``CommanderCliProvider`` keep working exactly as before the extraction.
"""

from __future__ import annotations

import copy
import json
import os
from collections.abc import Callable, Mapping
from dataclasses import fields, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from keeper_manifest.core.checkpoint import ApplyCheckpoint
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.metadata import (
    MANAGER_NAME,
    MARKER_VERSION,
    encode_marker,
    is_accepted_manager,
)
from keeper_manifest.core.outcome_helpers import conflict_outcome, noop_outcome, outcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.provider_helpers import (
    _pilot_observation,
    _pilot_row,
    _pilot_session,
)
from keeper_manifest.providers._commander_cli_helpers import _load_json
from keeper_manifest.providers._commander_pace import (
    commander_pace_scope,
    sharing_discover_acl_enabled,
    sharing_pace_sec,
)
from keeper_manifest.providers.commander_cli import (
    _SHARING_MARKER_TITLE_PREFIX,
    _SHARING_PAYLOAD_FIELD_LABEL,
    _SHARING_RESOURCE_TYPES,
    LOGGER,
    _checkpoint_uid,
    _commander_on_off,
    _dict_items,
)
from keeper_manifest.providers.commander_version import supports_tree_format_json_shares
from keeper_manifest.providers.tree_share_discovery import build_acl_index_from_tree_json

if TYPE_CHECKING:
    pass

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


_SHARED_FOLDER_DEFAULT_SPECS: tuple[tuple[str, str, str], ...] = (
    ("default_manage_records", "manage_records", "-p"),
    ("default_manage_users", "manage_users", "-o"),
    ("default_can_edit", "can_edit", "-d"),
    ("default_can_share", "can_share", "-s"),
)
_DUAL_KEY_DEFAULTS_CONFLICT_REASON = (
    "authoritative shared-folder defaults conflict between native keys; refusing ACL normalization"
)


class _SharingExecutionChange(Change):
    """Invocation-local intent; its complete payload must not be merged after intent."""

    _requested_default_keys: frozenset[str] = frozenset()


class SharingHandler:
    """Commander plan/apply + discover helpers for ``keeper-vault-sharing.v1``.

    Cross-method dispatch (e.g. ``_vault_add_login_record`` from
    ``_sharing_upsert_sidecar``) routes through injected provider-bound
    callables so monkeypatched provider methods stay effective, mirroring the
    historical mixin's dynamic ``self`` dispatch.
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

    def apply_sharing_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
        checkpoint: ApplyCheckpoint | None = None,
    ) -> list[ApplyOutcome]:
        """Apply ``keeper-vault-sharing.v1`` folder + ACL rows."""
        saved_scope = self._enter_journal_scope(self._initial_plan_manifest(plan))
        self._sharing_sidecars_cache = None
        try:
            if plan.conflicts and not dry_run:
                return [
                    conflict_outcome(change, details={"reason": change.reason or "blocked"})
                    for change in plan.conflicts
                ]
            if any(
                change.kind is ChangeKind.DELETE
                and change.resource_type == "sharing_share_folder"
                and (change.before or {}).get("kind") == "record"
                for change in plan.changes
            ):
                raise CapabilityError(
                    reason="shared-folder record membership removal requires a supported non-destructive unlink/readback contract",
                    next_action="remove the record membership explicitly in Keeper before replanning; other sharing operations remain supported",
                )
            self._ensure_keepercommander_version_for_apply()
            with commander_pace_scope(pace_sec=sharing_pace_sec()), self._batch_commands_scope():
                return self._route_apply_sharing_plan_paced(
                    plan, dry_run=dry_run, checkpoint=checkpoint
                )
        finally:
            self._sharing_sidecars_cache = None
            self._exit_journal_scope(saved_scope)

    def _apply_sharing_plan_paced(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
        checkpoint: ApplyCheckpoint | None = None,
    ) -> list[ApplyOutcome]:
        saved_scope = self._enter_journal_scope(self._initial_plan_manifest(plan))
        try:
            return self._apply_sharing_plan_paced_body(plan, dry_run=dry_run, checkpoint=checkpoint)
        finally:
            self._exit_journal_scope(saved_scope)

    def _apply_sharing_plan_paced_body(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
        checkpoint: ApplyCheckpoint | None = None,
    ) -> list[ApplyOutcome]:
        session = _pilot_session(self)
        if session is not None and not dry_run:
            checkpoint = session.checkpoint
        folder_uid = self._get_folder_uid()
        plan_resource_types = {change.resource_type for change in plan.ordered()} | {
            change.resource_type for change in plan.deletes
        }
        record_share_only = plan_resource_types.issubset({"sharing_record_share"})
        first_actionable = next(
            (
                c
                for c in plan.ordered()
                if c.kind in {ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE}
            ),
            None,
        )
        if not folder_uid:
            session_ctx: Any = getattr(session, "context", None) if session is not None else None
            session_folder_uid = (
                str(getattr(session_ctx, "folder_uid", "") or "") if session_ctx is not None else ""
            )
            bootstrapped_plan: Plan | None = None
            if not dry_run:
                if first_actionable is not None and first_actionable.kind is ChangeKind.CREATE:
                    self._validate_create_row_preconditions(first_actionable, plan.manifest_name)
                    if session is not None and session_folder_uid:
                        bootstrapped_plan = self._bootstrap_plan(plan)
                elif first_actionable is None:
                    bootstrapped_plan = self._bootstrap_plan(plan)
            try:
                if dry_run:
                    self._ensure_operator_project_folder()
                elif first_actionable is not None and first_actionable.kind in {
                    ChangeKind.UPDATE,
                    ChangeKind.DELETE,
                }:
                    self._resolve_existing_operator_project_folder_readonly(session=session)
                elif (
                    first_actionable is not None
                    and first_actionable.kind is ChangeKind.CREATE
                    and (session is None or not session_folder_uid)
                ):
                    self._ensure_operator_project_folder()
                    folder_uid = self._get_folder_uid()
                    if folder_uid:
                        self._sync_session_folder_context(session)
                else:
                    from keeper_manifest.providers._commander.provider_helpers import (
                        _pilot_bootstrap,
                    )

                    with _pilot_bootstrap(
                        self,
                        bootstrapped_plan
                        if bootstrapped_plan is not None
                        else self._bootstrap_plan(plan),
                    ):
                        self._ensure_operator_project_folder()
                folder_uid = self._get_folder_uid()
                if folder_uid and not dry_run:
                    self._sync_session_folder_context(session)
            except CapabilityError as exc:
                LOGGER.warning(
                    "sharing apply: operator project folder bootstrap failed: %s",
                    exc,
                )

        if not folder_uid:
            if not record_share_only or (session is not None and not dry_run):
                raise CapabilityError.from_command(
                    family="keeper-vault-sharing.v1",
                    reason=(
                        "keeper-vault-sharing apply requires a project folder uid "
                        "for sidecar metadata (any user folder works)"
                    ),
                    next_action=(
                        "pass --folder-uid, set KEEPER_DECLARATIVE_FOLDER, or set "
                        "KEEPER_MANIFEST_PROJECT_FOLDER_NAME so the provider can "
                        "auto-create one at vault root"
                    ),
                )
            LOGGER.warning(
                "sharing apply: no project folder available; record-share rows "
                "will land but sidecar metadata writes are skipped (replan may "
                "show the same shares as CREATE again). Set "
                "KEEPER_DECLARATIVE_FOLDER to restore idempotent state tracking."
            )

        outcomes: list[ApplyOutcome] = []
        for change in plan.ordered():
            if change.kind not in {ChangeKind.CREATE, ChangeKind.UPDATE}:
                continue
            if not dry_run:
                row_manifest = self._active_sharing_manifest(change, plan.manifest_name)
                self._journal_manifest_name = row_manifest
                change = (
                    self._execution_change(change, row_manifest)
                    if session is not None
                    else replace(
                        change,
                        manifest_name=row_manifest,
                        before=copy.deepcopy(change.before),
                        after=copy.deepcopy(change.after),
                    )
                )
            with _pilot_row(
                self, change, outcomes, dry_run=dry_run, observer=self._observe_journal_row
            ):
                ck_uid = _checkpoint_uid(change)
                if (
                    checkpoint
                    and not dry_run
                    and ck_uid
                    and change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE)
                    and checkpoint.is_applied(ck_uid)
                ):
                    LOGGER.info("apply checkpoint: skipping sharing uid_ref=%s", ck_uid)
                    outcomes.append(
                        outcome(
                            change,
                            change.kind.value,
                            {"checkpoint_skipped": True},
                            uid_ref=ck_uid,
                        )
                    )
                    continue
                if change.kind is ChangeKind.CREATE:
                    if dry_run:
                        outcomes.append(
                            outcome(
                                change,
                                "create",
                                {"dry_run": True},
                                keeper_uid="",
                            )
                        )
                        continue
                    keeper_uid = self._route_sharing_apply_create_or_update(change)
                    outcomes.append(
                        outcome(
                            change,
                            "create",
                            {"marker_sidecar_written": True},
                            keeper_uid=keeper_uid,
                        )
                    )
                    if checkpoint and ck_uid and not hasattr(checkpoint, "journal"):
                        checkpoint.mark_applied(ck_uid, "create")
                elif change.kind is ChangeKind.UPDATE:
                    if dry_run:
                        outcomes.append(
                            outcome(
                                change,
                                "update",
                                {"dry_run": True},
                            )
                        )
                        continue
                    keeper_uid = self._route_sharing_apply_create_or_update(change)
                    outcomes.append(
                        outcome(
                            change,
                            "update",
                            {"marker_sidecar_written": True},
                            keeper_uid=keeper_uid,
                        )
                    )
                    if checkpoint and ck_uid and not hasattr(checkpoint, "journal"):
                        checkpoint.mark_applied(ck_uid, "update")

        pending_sf_uids: set[str] = set()
        pending_sf_refs: set[str] = set()
        for del_change in plan.deletes:
            if del_change.resource_type == "sharing_shared_folder":
                if del_change.uid_ref:
                    pending_sf_refs.add(str(del_change.uid_ref))
                if del_change.keeper_uid:
                    pending_sf_uids.add(str(del_change.keeper_uid))
                if isinstance(del_change.before, Mapping) and del_change.before.get("keeper_uid"):
                    pending_sf_uids.add(str(del_change.before["keeper_uid"]))
        owner: Any = self._state_owner if self._state_owner is not None else self
        prev_sf_uids = getattr(owner, "_pending_deleted_sf_uids", None)
        prev_sf_refs = getattr(owner, "_pending_deleted_sf_refs", None)
        prev_deferred = getattr(owner, "_deferred_sole_owner_revokes", None)
        owner._pending_deleted_sf_uids = pending_sf_uids
        owner._pending_deleted_sf_refs = pending_sf_refs
        owner._deferred_sole_owner_revokes = set()
        try:
            for change in _sharing_delete_order(plan.deletes):
                if not dry_run:
                    row_manifest = self._active_sharing_manifest(change, plan.manifest_name)
                    self._journal_manifest_name = row_manifest
                    change = (
                        self._execution_change(change, row_manifest)
                        if session is not None
                        else replace(
                            change,
                            manifest_name=row_manifest,
                            before=copy.deepcopy(change.before),
                            after=copy.deepcopy(change.after),
                        )
                    )
                with _pilot_row(
                    self, change, outcomes, dry_run=dry_run, observer=self._observe_journal_row
                ):
                    ck_uid = _checkpoint_uid(change)
                    if checkpoint and not dry_run and ck_uid and checkpoint.is_applied(ck_uid):
                        LOGGER.info("apply checkpoint: skipping sharing delete uid_ref=%s", ck_uid)
                        outcomes.append(
                            outcome(
                                change,
                                "delete",
                                {"checkpoint_skipped": True},
                                uid_ref=ck_uid,
                            )
                        )
                        continue
                    if dry_run:
                        outcomes.append(
                            outcome(
                                change,
                                "delete",
                                {"dry_run": True},
                            )
                        )
                        continue
                    self._route_sharing_apply_delete(change)
                    outcomes.append(
                        outcome(
                            change,
                            "delete",
                            {"removed": True},
                        )
                    )
                    if checkpoint and ck_uid and not hasattr(checkpoint, "journal"):
                        checkpoint.mark_applied(ck_uid, "delete")
        finally:
            owner._pending_deleted_sf_uids = prev_sf_uids
            owner._pending_deleted_sf_refs = prev_sf_refs
            owner._deferred_sole_owner_revokes = prev_deferred

        for change in plan.conflicts:
            outcomes.append(
                conflict_outcome(
                    change,
                    details={"reason": change.reason or ""},
                )
            )
        for change in plan.noops:
            outcomes.append(
                noop_outcome(
                    change,
                    {},
                )
            )
        return outcomes

    def _owns_sharing_row(self, row: Any, change: Any) -> bool:
        marker = row.marker or {}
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
            return False
        if change_manifest and marker_manifest and change_manifest != marker_manifest:
            return False
        manifest = (
            declared
            or change_manifest
            or marker_manifest
            or getattr(self, "_journal_manifest_name", "")
            or "vault-sharing"
        )
        target = change.keeper_uid or (row.keeper_uid if change.kind is ChangeKind.CREATE else "")
        row_payload = row.payload if isinstance(row.payload, Mapping) else {}
        base_ok = bool(
            manifest
            and target
            and row.keeper_uid == target
            and row.resource_type == change.resource_type
            and row.folder_uid == self._get_folder_uid()
            and is_accepted_manager(marker.get("manager"))
            and marker.get("version") == MARKER_VERSION
            and marker.get("resource_type") == change.resource_type
            and marker.get("manifest") == manifest
            and str(row_payload.get("keeper_uid") or row.keeper_uid) == target
        )
        if not base_ok:
            return False
        if (
            "_sidecar_uid" in row_payload
            or marker.get("uid_ref") == change.uid_ref
            and row_payload.get("uid_ref") == change.uid_ref
        ):
            return bool(
                marker.get("uid_ref") == change.uid_ref
                and row_payload.get("uid_ref") == change.uid_ref
            )
        if (
            row.resource_type == "sharing_share_folder"
            and change.kind in {ChangeKind.UPDATE, ChangeKind.DELETE}
            and bool(change.keeper_uid)
            and row.keeper_uid == change.keeper_uid
            and isinstance(marker.get("uid_ref"), str)
            and bool(marker["uid_ref"])
            and marker.get("uid_ref") == row_payload.get("uid_ref")
        ):
            return self._synthesized_acl_identity_matches(row_payload, change)
        return False

    @staticmethod
    def _synthesized_acl_identity_matches(row_payload: Mapping[str, Any], change: Any) -> bool:
        from keeper_manifest.core.domains.vault.sharing_diff import (  # noqa: PLC0415
            _share_folder_key,
            _share_folder_payload,
        )

        try:
            row_key = _share_folder_key(dict(row_payload))
            row_g_kind, row_g_id = _sharing_grantee(row_payload)
        except (CapabilityError, ValueError):
            return False
        for cand in (getattr(change, "after", None), getattr(change, "before", None)):
            if not isinstance(cand, Mapping):
                continue
            if "shared_folder_uid_ref" in cand and cand.get(
                "shared_folder_uid_ref"
            ) != row_payload.get("shared_folder_uid_ref"):
                return False
            if "kind" in cand and cand.get("kind") != row_payload.get("kind"):
                return False
            if any(k in cand for k in ("grantee", "user_email", "team_uid_ref")):
                try:
                    cand_g_kind, cand_g_id = _sharing_grantee(cand)
                except CapabilityError:
                    return False
                if cand_g_kind != row_g_kind:
                    return False
                if row_g_kind == "user" and cand_g_id.casefold() != row_g_id.casefold():
                    return False
                if row_g_kind == "team" and cand_g_id != row_g_id:
                    return False
            if (
                "shared_folder_uid_ref" in cand
                and "kind" in cand
                and any(
                    k in cand for k in ("grantee", "user_email", "team_uid_ref", "record_uid_ref")
                )
            ):
                try:
                    if _share_folder_key(_share_folder_payload(dict(cand))) != row_key:
                        return False
                except ValueError:
                    return False
        return True

    @staticmethod
    def _materialize_create_shared_folder_defaults(payload: dict[str, Any]) -> None:
        for default_key, _, _ in _SHARED_FOLDER_DEFAULT_SPECS:
            raw_val = payload.get(default_key)
            if raw_val is None:
                payload[default_key] = True
            elif type(raw_val) is not bool:
                raise CapabilityError(reason=f"shared-folder {default_key} must be a boolean")

    def _resolve_existing_operator_project_folder_readonly(self, *, session: Any) -> str | None:
        existing_uid = self._get_folder_uid()
        if existing_uid:
            return existing_uid
        resolver = getattr(self, "_resolve_folder_uid_by_path", None)
        setter = getattr(self, "_set_folder_uid", None)
        if callable(resolver):
            name = os.environ.get("KEEPER_MANIFEST_PROJECT_FOLDER_NAME", "keeper-manifest")
            uid = resolver(name)
            if uid and callable(setter):
                setter(uid)
                self._sync_session_folder_context(session)
            return uid or None
        if session is None:
            return self._ensure_operator_project_folder()
        return None

    def _sync_session_folder_context(self, session: Any) -> None:
        if session is None:
            return
        journal_data = getattr(getattr(session, "journal", None), "_data", None)
        events = journal_data.get("events", ()) if isinstance(journal_data, Mapping) else ()
        run_id = getattr(getattr(session, "journal", None), "_run_id", None)
        if any(isinstance(e, Mapping) and e.get("run_id") == run_id for e in events):
            return
        if not getattr(getattr(session, "context", None), "folder_uid", ""):
            id_resolver = getattr(session, "_identity_resolver", None)
            if callable(id_resolver):
                new_ctx = id_resolver()
                session.context = new_ctx
                if getattr(session, "registry", None) is not None and hasattr(
                    session.registry, "for_scope"
                ):
                    session.registry = session.registry.for_scope(new_ctx, session.family)
        rt_resolver = getattr(session, "_runtime_resolver", None)
        if callable(rt_resolver) and getattr(
            getattr(session, "runtime_context", None), "folder_uid", None
        ) in (None, ""):
            session.runtime_context = rt_resolver()

    def _enter_journal_scope(self, initial_manifest: str) -> tuple[bool, Any, bool, Any]:
        had_local = "_local_journal_manifest_name" in self.__dict__
        prev_local = self.__dict__.get("_local_journal_manifest_name")
        owner = getattr(self, "_state_owner", None)
        had_owner = owner is not None and hasattr(owner, "_sharing_journal_manifest_name")
        prev_owner = getattr(owner, "_sharing_journal_manifest_name", None) if had_owner else None
        self._journal_manifest_name = initial_manifest
        return (had_local, prev_local, had_owner, prev_owner)

    def _exit_journal_scope(
        self, saved: tuple[bool, Any, bool, Any], *, clear_row_state: bool = True
    ) -> None:
        had_local, prev_local, had_owner, prev_owner = saved
        if had_local:
            self.__dict__["_local_journal_manifest_name"] = prev_local
        else:
            self.__dict__.pop("_local_journal_manifest_name", None)
        if clear_row_state:
            for local_attr in (
                "_local_journal_prior",
                "_local_journal_native_defaults",
                "_local_journal_record_uid",
            ):
                self.__dict__.pop(local_attr, None)
        owner = getattr(self, "_state_owner", None)
        if owner is not None:
            if had_owner:
                setattr(owner, "_sharing_journal_manifest_name", prev_owner)
            elif hasattr(owner, "_sharing_journal_manifest_name"):
                delattr(owner, "_sharing_journal_manifest_name")
            if clear_row_state:
                for owner_attr in (
                    "_sharing_journal_prior",
                    "_sharing_journal_native_defaults",
                    "_sharing_journal_record_uid",
                ):
                    if hasattr(owner, owner_attr):
                        delattr(owner, owner_attr)

    def _declared_sharing_manifest(self) -> str | None:
        name_getter = getattr(self, "_get_manifest_name", None)
        declared = name_getter() if callable(name_getter) else None
        if isinstance(declared, str) and declared.strip():
            return declared.strip()
        src_getter = getattr(self, "_get_manifest_source", None)
        source = src_getter() if callable(src_getter) else None
        if isinstance(source, Mapping):
            meta = source.get("metadata")
            meta_name = meta.get("name") if isinstance(meta, Mapping) else None
            for candidate in (meta_name, source.get("name"), source.get("project")):
                if isinstance(candidate, str) and candidate.strip():
                    return candidate.strip()
        return None

    def _expected_sharing_manifest(self, change: Change | None = None) -> str:
        if (
            change is not None
            and isinstance(change.manifest_name, str)
            and change.manifest_name.strip()
        ):
            return change.manifest_name.strip()
        active = self._journal_manifest_name
        if isinstance(active, str) and active.strip():
            return active.strip()
        declared = self._declared_sharing_manifest()
        if declared is not None:
            return declared
        return "vault-sharing"

    def _unscoped_cli_manifest_stem(self) -> str | None:
        if self._declared_sharing_manifest() is not None or self._journal_manifest_name:
            return None
        try:
            import click  # noqa: PLC0415
        except ImportError:
            return None
        ctx = click.get_current_context(silent=True)
        if ctx is None:
            return None
        obj = getattr(ctx, "obj", None)
        if isinstance(obj, Mapping):
            for key in ("_merged_manifest_base_path", "_prebuilt_manifest_path"):
                candidate = obj.get(key)
                if isinstance(candidate, (str, os.PathLike)):
                    stem = Path(candidate).stem.strip()
                    if stem:
                        return stem
        params = getattr(ctx, "params", None)
        if isinstance(params, Mapping):
            for key in ("manifest_path", "manifest"):
                candidate = params.get(key)
                if isinstance(candidate, (str, os.PathLike)):
                    stem = Path(candidate).stem.strip()
                    if stem:
                        return stem
        return None

    def _initial_plan_manifest(self, plan: Plan) -> str:
        declared = self._declared_sharing_manifest()
        if declared is not None:
            return declared
        for row in plan.ordered():
            if row.kind in {ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE}:
                if isinstance(row.manifest_name, str) and row.manifest_name.strip():
                    return row.manifest_name.strip()
                if isinstance(row.after, Mapping):
                    raw_marker = row.after.get("marker")
                    if isinstance(raw_marker, Mapping):
                        m_val = raw_marker.get("manifest")
                        if isinstance(m_val, str) and m_val.strip():
                            return m_val.strip()
        for row in plan.changes:
            if isinstance(row.manifest_name, str) and row.manifest_name.strip():
                return row.manifest_name.strip()
        plan_manifest = plan.manifest_name.strip() if isinstance(plan.manifest_name, str) else ""
        return plan_manifest or "vault-sharing"

    def _active_sharing_manifest(self, change: Change, plan_manifest: str) -> str:
        change_manifest = (
            change.manifest_name.strip()
            if isinstance(change.manifest_name, str) and change.manifest_name.strip()
            else ""
        )
        marker_manifest = ""
        if isinstance(change.after, Mapping) and "marker" in change.after:
            raw_marker = change.after.get("marker")
            if raw_marker is not None:
                if not isinstance(raw_marker, Mapping):
                    raise CapabilityError(
                        reason="sharing payload marker conflicts with active ownership"
                    )
                raw_m_val = raw_marker.get("manifest")
                if not isinstance(raw_m_val, str) or not raw_m_val.strip():
                    raise CapabilityError(
                        reason="sharing payload marker conflicts with active ownership"
                    )
                marker_manifest = raw_m_val.strip()
        if change_manifest and marker_manifest and change_manifest != marker_manifest:
            raise CapabilityError(reason="sharing payload marker conflicts with active ownership")
        declared = self._declared_sharing_manifest()
        plan_name = plan_manifest.strip() if isinstance(plan_manifest, str) else ""
        if declared is not None:
            if change_manifest and change_manifest != declared:
                raise CapabilityError(
                    reason="sharing payload marker conflicts with active ownership"
                )
            if marker_manifest and marker_manifest != declared:
                raise CapabilityError(
                    reason="sharing payload marker conflicts with active ownership"
                )
            if not change_manifest and not marker_manifest and plan_name and plan_name != declared:
                raise CapabilityError(
                    reason="sharing payload marker conflicts with active ownership"
                )
            return declared
        return change_manifest or marker_manifest or plan_name or "vault-sharing"

    def _validate_create_row_preconditions(self, change: Change, plan_manifest: str) -> None:
        manifest = self._active_sharing_manifest(change, plan_manifest)
        payload = copy.deepcopy(change.after) if isinstance(change.after, Mapping) else {}
        resource_type = change.resource_type
        if resource_type == "sharing_folder":
            _require_payload_str(payload, "path", change)
        elif resource_type == "sharing_shared_folder":
            _require_payload_str(payload, "path", change)
            self._materialize_create_shared_folder_defaults(payload)
        elif resource_type == "sharing_share_folder":
            kind = _require_payload_str(payload, "kind", change)
            if kind not in ("grantee", "record", "default"):
                raise CapabilityError.from_command(
                    family="keeper-vault-sharing.v1",
                    command="share-folder",
                    reason=f"unsupported share_folder ACL row kind/target: {kind}/{payload.get('target')}",
                    uid_ref=change.uid_ref,
                    resource_type=resource_type,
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
                        resource_type=resource_type,
                        next_action="use a grantee row or a default grantee/record row",
                    )
            _require_payload_str(payload, "shared_folder_uid_ref", change)
            if kind == "grantee":
                _sharing_grantee(payload)
                _payload_expiration_argv(payload, change=change)
            elif kind == "record":
                _require_payload_str(payload, "record_uid_ref", change)
                _payload_expiration_argv(payload, change=change)
        elif resource_type == "sharing_record_share":
            _require_payload_str(payload, "record_uid_ref", change)
            _require_payload_str(payload, "user_email", change)
            _payload_expiration_argv(payload, change=change)
        else:
            raise CapabilityError.from_command(
                family="keeper-vault-sharing.v1",
                reason=f"unsupported keeper-vault-sharing resource type {resource_type!r}",
                uid_ref=change.uid_ref,
                resource_type=resource_type,
                next_action="remove the unsupported sharing row and retry",
            )
        self._sharing_marker_for_change(replace(change, manifest_name=manifest), payload)

    def _sidecar_matches_scope(
        self,
        sidecar: LiveRecord,
        uid_ref: str,
        resource_type: str,
        *,
        manifest_override: str | None = None,
    ) -> bool:
        marker = sidecar.marker or {}
        if marker.get("uid_ref") != uid_ref or marker.get("resource_type") != resource_type:
            return False
        session = _pilot_session(self)
        active = self._journal_manifest_name
        explicit_manifest = (
            manifest_override
            or (active.strip() if isinstance(active, str) and active.strip() else None)
            or self._declared_sharing_manifest()
        )
        expected_manifest = explicit_manifest or "vault-sharing"
        folder_getter = getattr(self, "_get_folder_uid", None)
        expected_folder = folder_getter() if callable(folder_getter) else None
        if session is not None:
            if (
                not is_accepted_manager(marker.get("manager"))
                or marker.get("version") != MARKER_VERSION
            ):
                return False
            if expected_manifest and marker.get("manifest") != expected_manifest:
                return False
            if expected_folder and sidecar.folder_uid != expected_folder:
                return False
            return True
        if "manager" in marker and not is_accepted_manager(marker.get("manager")):
            return False
        if "version" in marker and marker.get("version") != MARKER_VERSION:
            return False
        if "manifest" in marker or (explicit_manifest and "manager" in marker):
            if marker.get("manifest") != expected_manifest:
                return False
        if (
            expected_folder
            and sidecar.folder_uid is not None
            and sidecar.folder_uid != expected_folder
        ):
            return False
        return True

    def _manifest_authored_shared_folder_defaults(
        self, uid_ref: str | None
    ) -> tuple[bool, dict[str, bool]]:
        if not uid_ref:
            return False, {}
        src_getter = getattr(self, "_get_manifest_source", None)
        source = src_getter() if callable(src_getter) else None
        if not isinstance(source, Mapping):
            return False, {}
        raw_folders = source.get("shared_folders")
        if not isinstance(raw_folders, list):
            return False, {}
        matches = [
            item
            for item in raw_folders
            if isinstance(item, Mapping) and item.get("uid_ref") == uid_ref
        ]
        if len(matches) != 1:
            return False, {}
        entry = matches[0]
        defaults_map = entry.get("defaults")
        authored: dict[str, bool] = {}
        for default_key, native_key, _ in _SHARED_FOLDER_DEFAULT_SPECS:
            val: Any = None
            present = False
            if (
                isinstance(defaults_map, Mapping)
                and native_key in defaults_map
                and defaults_map[native_key] is not None
            ):
                val = defaults_map[native_key]
                present = True
            elif default_key in entry and entry[default_key] is not None:
                val = entry[default_key]
                present = True
            if present:
                if type(val) is not bool:
                    raise CapabilityError(reason=f"shared-folder {default_key} must be a boolean")
                authored[default_key] = val
        return True, authored

    def _bootstrap_plan(self, plan: Plan) -> Plan:
        cloned_changes: list[Change] = []
        for row in plan.changes:
            if row.kind is ChangeKind.CREATE and row.resource_type == "sharing_shared_folder":
                row_manifest = self._active_sharing_manifest(row, plan.manifest_name)
                after_copy = copy.deepcopy(row.after) or {}
                self._materialize_create_shared_folder_defaults(after_copy)
                cloned_changes.append(
                    replace(
                        row,
                        manifest_name=row_manifest,
                        before=copy.deepcopy(row.before),
                        after=after_copy,
                    )
                )
            else:
                cloned_changes.append(row)
        return replace(plan, changes=cloned_changes)

    def _read_native_shared_folder_defaults(self, keeper_uid: str) -> dict[str, bool]:
        if not keeper_uid:
            raise CapabilityError(
                reason="authoritative shared-folder defaults unavailable; refusing before effects"
            )
        remote = _load_json(
            self._run_cmd(["get", keeper_uid, "--format", "json"]),
            command="get --format json",
        )
        if (
            not isinstance(remote, dict)
            or str(remote.get("folder_uid") or remote.get("shared_folder_uid") or "") != keeper_uid
        ):
            raise CapabilityError(
                reason="authoritative shared-folder defaults unavailable; refusing before effects"
            )
        resolved: dict[str, bool] = {}
        for default_key, native_key, _ in _SHARED_FOLDER_DEFAULT_SPECS:
            if native_key in remote:
                native_val = remote[native_key]
                if type(native_val) is not bool:
                    raise CapabilityError(
                        reason="authoritative shared-folder defaults unavailable; refusing before effects"
                    )
                if default_key in remote:
                    prefixed_val = remote[default_key]
                    if type(prefixed_val) is not bool or prefixed_val is not native_val:
                        raise CapabilityError(
                            reason="authoritative shared-folder defaults unavailable; refusing before effects"
                        )
                resolved[default_key] = native_val
            elif default_key in remote:
                prefixed_val = remote[default_key]
                if type(prefixed_val) is not bool:
                    raise CapabilityError(
                        reason="authoritative shared-folder defaults unavailable; refusing before effects"
                    )
                resolved[default_key] = prefixed_val
            else:
                raise CapabilityError(
                    reason="authoritative shared-folder defaults unavailable; refusing before effects"
                )
        return resolved

    def _execution_change(self, change: Change, manifest: str) -> Change:
        candidate = replace(
            change,
            manifest_name=manifest,
            before=copy.deepcopy(change.before),
            after=copy.deepcopy(change.after),
        )
        payload = copy.deepcopy(candidate.after) or {}
        requested_keys: frozenset[str] = frozenset()
        if candidate.kind is ChangeKind.CREATE:
            if candidate.resource_type == "sharing_shared_folder":
                self._materialize_create_shared_folder_defaults(payload)
            self._sharing_marker_for_change(candidate, payload)
        elif candidate.kind in {ChangeKind.UPDATE, ChangeKind.DELETE}:
            self._journal_preobserve(candidate)
            if candidate.kind is ChangeKind.UPDATE:
                prior = self._journal_prior
                if prior is None:
                    raise CapabilityError(reason="sharing UPDATE lacks its owned prior payload")
                raw_after = copy.deepcopy(candidate.after) or {}
                payload = copy.deepcopy(prior.payload)
                payload.pop("_sidecar_uid", None)  # Observation locator, not mutation intent.
                payload.update(raw_after)
                if candidate.uid_ref:
                    payload["uid_ref"] = candidate.uid_ref
                if candidate.keeper_uid:
                    payload.setdefault("keeper_uid", candidate.keeper_uid)
                if candidate.resource_type == "sharing_shared_folder":
                    live_defaults = getattr(self, "_journal_native_defaults", None)
                    if not isinstance(live_defaults, dict):
                        raise CapabilityError(
                            reason="authoritative shared-folder defaults unavailable; refusing before effects"
                        )
                    found_in_manifest, authored_defaults = (
                        self._manifest_authored_shared_folder_defaults(candidate.uid_ref)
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
                self._sharing_marker_for_change(candidate, payload)
        values = {field.name: getattr(candidate, field.name) for field in fields(Change)}
        values["after"] = payload
        prepared_change = _SharingExecutionChange(**values)
        prepared_change._requested_default_keys = requested_keys
        return prepared_change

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
                        self._run_cmd(["get", change.keeper_uid, "--format", "json"]),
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
                    self._run_cmd(["get", uid, "--format", "json"]), command="get --format json"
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
                        self._run_cmd(["get", uid, "--format", "json"])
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
                    bool(prior.keeper_uid == uid and self._owns_sharing_row(prior, change))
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
                        from keepercommander import api as _keeper_api  # noqa: PLC0415

                        if hasattr(_keeper_api, "sync_down"):
                            _keeper_api.sync_down(params)
                except Exception:  # noqa: BLE001
                    pass
                # Prove the real folder, not merely the sidecar describing one.
                remote = _load_json(
                    self._run_cmd(["get", uid, "--format", "json"]), command="get --format json"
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
        from keeper_manifest.core.sharing_diff import _normalize_expires_at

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
            matches = [
                team
                for team in acl.get("teams", [])
                if str(team.get("team_uid") or "") == str(grantee.get("team_uid") or "")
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
        from keeper_manifest.core.sharing_diff import _normalize_expires_at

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
            self._run_cmd(["get", uid, "--format", "json"]), command="get --format json"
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

    def _sharing_apply_create_or_update(self, change: Change) -> str:
        payload = self._sharing_full_payload(change)
        marker = self._sharing_marker_for_change(change, payload)
        resource_type = change.resource_type
        folder_uid = self._get_folder_uid()
        skip_sidecar = folder_uid is None and resource_type == "sharing_record_share"

        if resource_type == "sharing_folder":
            path = _require_payload_str(payload, "path", change)
            keeper_uid = self._create_user_folder(
                path=path,
                parent_uid=payload.get("parent_folder_uid_ref"),
                color=payload.get("color"),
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
                    self._run_cmd(args)
            else:
                self._materialize_create_shared_folder_defaults(payload)
                keeper_uid = self._create_shared_folder(
                    path=path,
                    manage_records=payload["default_manage_records"],
                    manage_users=payload["default_manage_users"],
                    can_edit=payload["default_can_edit"],
                    can_share=payload["default_can_share"],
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
            path_or_uid = str(
                change.keeper_uid or payload.get("keeper_uid") or payload.get("path") or ""
            )
            if not path_or_uid:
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
            self._delete_folder(path_or_uid=path_or_uid)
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
        payload["shared_folder_uid"] = sf_uid
        if kind == "grantee":
            grantee_kind, identifier = _sharing_grantee(payload)
            self._route_share_folder_to_grantee(
                shared_folder_uid=sf_uid,
                grantee_kind=grantee_kind,
                identifier=identifier,
                manage_records=_payload_bool(payload, "manage_records", False),
                manage_users=_payload_bool(payload, "manage_users", False),
                expiration_iso=_payload_expiration_argv(payload, change=change),
            )
            return
        if kind == "record":
            record_uid_ref = _require_payload_str(payload, "record_uid_ref", change)
            record_uid = self._route_resolve_record_ref(record_uid_ref)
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
        sf_uid = str(payload.get("shared_folder_uid") or "")
        if not sf_uid and payload.get("shared_folder_uid_ref"):
            sf_uid = self._route_resolve_ref(
                str(payload["shared_folder_uid_ref"]),
                expected_resource_type="sharing_shared_folder",
            )
        if not sf_uid:
            return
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
        elif kind == "record":
            raise CapabilityError(
                reason="shared-folder record membership removal has no supported non-destructive unlink/readback contract",
                uid_ref=change.uid_ref,
            )
        elif kind == "default":
            try:
                self._route_revoke_folder_grantee(shared_folder_uid=sf_uid, grantee_kind="default")
            except CapabilityError as exc:
                if not _sharing_missing_folder_error(exc):
                    raise

    def _sharing_apply_record_share(self, payload: dict[str, Any], *, change: Change) -> None:
        record_uid = self._route_resolve_record_ref(
            _require_payload_str(payload, "record_uid_ref", change)
        )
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
        record_uid = str(payload.get("record_uid") or "")
        if not record_uid and payload.get("record_uid_ref"):
            record_uid = self._route_resolve_record_ref(str(payload["record_uid_ref"]))
        user_email = str(payload.get("user_email") or "")
        if record_uid and user_email:
            self._route_revoke_record_share_from_user(record_uid=record_uid, user_email=user_email)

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
        args.append(record_uid)
        self._run_cmd(args)

    def _revoke_record_share_from_user(self, *, record_uid: str, user_email: str) -> None:
        self._run_cmd(["share-record", "-a", "revoke", "-e", user_email, record_uid])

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
        self._run_cmd(args)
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
        self._run_cmd(["share-folder", "-a", "remove", "-e", grantee, "-f", shared_folder_uid])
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
        self._run_cmd(args)
        self._invalidate_tree_acl_index()

    def _set_shared_folder_default_record_share(
        self,
        *,
        shared_folder_uid: str,
        can_edit: bool,
        can_share: bool,
    ) -> None:
        self._run_cmd(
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
            ]
        )
        self._invalidate_tree_acl_index()

    def _share_folder_to_ksm_app(self, *, folder_uid: str, app_uid: str) -> None:
        try:
            self._run_cmd(
                [
                    "secrets-manager",
                    "share",
                    "add",
                    "--app",
                    app_uid,
                    "--secret",
                    folder_uid,
                    "--editable",
                ]
            )
        except CapabilityError as exc:
            text = "\n".join(
                str(value) for value in (exc.context or {}).values() if isinstance(value, str)
            ).casefold()
            _benign = ("already", "not found", "user(email)", "please repeat")
            if not any(marker in text for marker in _benign):
                raise

    # ------------------------------------------------------------------
    # Discover helpers
    # ------------------------------------------------------------------

    def discover_sharing_rows(self) -> list[LiveRecord]:
        with commander_pace_scope(pace_sec=sharing_pace_sec()):
            scoped_folder = False
            if not self._get_folder_uid():
                owner_dict = getattr(self._state_owner, "__dict__", {}) or {}
                if (
                    callable(self._resolve_folder_uid_by_path)
                    and callable(self._set_folder_uid)
                    and "_discover_sharing_sidecars" not in owner_dict
                    and "_discover_marker_records" not in owner_dict
                ):
                    try:
                        resolved_uid = self._resolve_folder_uid_by_path(
                            os.environ.get("KEEPER_MANIFEST_PROJECT_FOLDER_NAME", "keeper-manifest")
                        )
                    except Exception:
                        resolved_uid = ""
                    if resolved_uid:
                        self._set_folder_uid(resolved_uid)
                        scoped_folder = True
            acl_cache: dict[str, dict[str, Any]] = {}
            self._discover_acl_cache = acl_cache
            try:
                expected_manifest = self._expected_sharing_manifest()
                cli_stem = self._unscoped_cli_manifest_stem()
                retained_manifests = ({expected_manifest} if expected_manifest else set()) | (
                    {cli_stem} if cli_stem else set()
                )
                rows = [
                    row
                    for row in self._route_discover_sharing_sidecars()
                    if not (
                        retained_manifests
                        and isinstance(row.marker, Mapping)
                        and is_accepted_manager(row.marker.get("manager"))
                        and row.marker.get("version") == MARKER_VERSION
                        and isinstance(row.marker.get("manifest"), str)
                        and bool(row.marker["manifest"].strip())
                        and row.marker["manifest"].strip() not in retained_manifests
                    )
                ]
                overlaid_rows: list[LiveRecord] = []
                for row in rows:
                    if row.resource_type == "sharing_shared_folder" and row.keeper_uid:
                        sf_uid = str(row.keeper_uid)
                        if sf_uid in acl_cache:
                            acl: dict[str, Any] | None = acl_cache[sf_uid]
                        else:
                            try:
                                acl = self._route_discover_shared_folder_acl(
                                    shared_folder_uid=sf_uid
                                )
                                acl_cache[sf_uid] = acl
                            except CapabilityError as exc:
                                if exc.reason == _DUAL_KEY_DEFAULTS_CONFLICT_REASON:
                                    raise
                                acl = None
                        defaults = acl.get("default") if isinstance(acl, Mapping) else None
                        if isinstance(defaults, Mapping):
                            updated_payload = dict(row.payload)
                            for default_key, native_key, _ in _SHARED_FOLDER_DEFAULT_SPECS:
                                val = defaults.get(native_key)
                                if type(val) is bool:
                                    updated_payload[default_key] = val
                            row = replace(row, payload=updated_payload)
                    overlaid_rows.append(row)
                rows = overlaid_rows
                if expected_manifest:
                    rows.sort(
                        key=lambda r: (
                            0
                            if is_accepted_manager((r.marker or {}).get("manager"))
                            and (r.marker or {}).get("manifest") == expected_manifest
                            else 1
                        )
                    )
                if sharing_discover_acl_enabled():
                    rows.extend(self._route_discover_share_folder_acl_rows(rows))
                    if expected_manifest:
                        rows.sort(
                            key=lambda r: (
                                0
                                if is_accepted_manager((r.marker or {}).get("manager"))
                                and (r.marker or {}).get("manifest") == expected_manifest
                                else 1
                            )
                        )
                return rows
            finally:
                self._discover_acl_cache = None
                if scoped_folder and callable(self._set_folder_uid):
                    self._set_folder_uid(None)

    def _discover_share_folder_acl_rows(self, sidecars: list[LiveRecord]) -> list[LiveRecord]:
        """Synthesize ``sharing_share_folder`` rows from live shared-folder ACLs."""
        from keeper_manifest.core.sharing_diff import (  # noqa: PLC0415
            _normalize_expires_at,
            _share_folder_key,
        )

        session_bound = _pilot_session(self) is not None
        expected_manifest = self._expected_sharing_manifest()
        folder_getter = getattr(self, "_get_folder_uid", None)
        expected_folder = folder_getter() if callable(folder_getter) else None

        existing_keys: set[tuple[str, str, str]] = set()
        for row in sidecars:
            if row.resource_type != "sharing_share_folder":
                continue
            row_marker = row.marker or {}
            if session_bound:
                if (
                    not is_accepted_manager(row_marker.get("manager"))
                    or row_marker.get("version") != MARKER_VERSION
                    or row_marker.get("resource_type") != "sharing_share_folder"
                    or row_marker.get("manifest") != expected_manifest
                    or (expected_folder and row.folder_uid != expected_folder)
                ):
                    continue
            else:
                if "manager" in row_marker and not is_accepted_manager(row_marker.get("manager")):
                    continue
                if "version" in row_marker and row_marker.get("version") != MARKER_VERSION:
                    continue
                if (
                    "resource_type" in row_marker
                    and row_marker.get("resource_type") != "sharing_share_folder"
                ):
                    continue
                if (
                    expected_manifest
                    and ("manifest" in row_marker or "manager" in row_marker)
                    and row_marker.get("manifest") != expected_manifest
                ):
                    continue
                if (
                    expected_folder
                    and row.folder_uid is not None
                    and row.folder_uid != expected_folder
                ):
                    continue
            payload = dict(row.payload)
            try:
                existing_keys.add(_share_folder_key(payload))
            except ValueError:
                continue

        owned_parents: list[tuple[LiveRecord, dict[str, Any], str]] = []
        owned_parent_counts: dict[str, int] = {}
        for row in sidecars:
            if row.resource_type != "sharing_shared_folder":
                continue
            marker = row.marker or {}
            manager_ok = (
                is_accepted_manager(marker.get("manager"))
                if (session_bound or "manager" in marker)
                else True
            )
            version_ok = (
                marker.get("version") == MARKER_VERSION
                if (session_bound or "version" in marker)
                else True
            )
            if session_bound and expected_folder:
                folder_ok = row.folder_uid == expected_folder
            elif expected_folder and row.folder_uid is not None:
                folder_ok = row.folder_uid == expected_folder
            else:
                folder_ok = True
            if (
                not manager_ok
                or not version_ok
                or not folder_ok
                or marker.get("resource_type") != "sharing_shared_folder"
                or not isinstance(marker.get("manifest"), str)
                or not marker["manifest"]
                or (expected_manifest and marker.get("manifest") != expected_manifest)
            ):
                continue
            sf_uid_ref = str(marker.get("uid_ref") or "")
            if not sf_uid_ref:
                continue
            owned_parents.append((row, marker, sf_uid_ref))
            owned_parent_counts[sf_uid_ref] = owned_parent_counts.get(sf_uid_ref, 0) + 1

        acl_cache = getattr(self, "_discover_acl_cache", None)
        acl_rows: list[LiveRecord] = []
        for row, marker, sf_uid_ref in owned_parents:
            if owned_parent_counts.get(sf_uid_ref, 0) != 1:
                continue
            shared_folder_uid_ref = f"keeper-vault-sharing:shared_folders:{sf_uid_ref}"
            sf_key = str(row.keeper_uid)
            if isinstance(acl_cache, Mapping) and sf_key in acl_cache:
                acl = acl_cache[sf_key]
            else:
                try:
                    acl = self._route_discover_shared_folder_acl(shared_folder_uid=sf_key)
                except CapabilityError:
                    continue
            for user in acl.get("users") or []:
                if not isinstance(user, dict):
                    continue
                email = str(user.get("username") or user.get("user_email") or "").strip()
                if not email:
                    continue
                payload = {
                    "kind": "grantee",
                    "uid_ref": f"{sf_uid_ref}:{email}",
                    "shared_folder_uid_ref": shared_folder_uid_ref,
                    "shared_folder_uid": row.keeper_uid,
                    "grantee": {"kind": "user", "user_email": email},
                    "manage_records": bool(user.get("manage_records", False)),
                    "manage_users": bool(user.get("manage_users", False)),
                }
                expires_at = _normalize_expires_at(user.get("expiration"))
                if expires_at is not None:
                    payload["expires_at"] = expires_at
                try:
                    key = _share_folder_key(payload)
                except ValueError:
                    continue
                if key in existing_keys:
                    continue
                existing_keys.add(key)
                acl_rows.append(
                    LiveRecord(
                        keeper_uid=f"{row.keeper_uid}:{email}",
                        title=f"{shared_folder_uid_ref}:grantee:{email}",
                        resource_type="sharing_share_folder",
                        folder_uid=row.folder_uid,
                        payload=payload,
                        marker=encode_marker(
                            uid_ref=payload["uid_ref"],
                            manifest=str(marker["manifest"]),
                            resource_type="sharing_share_folder",
                            parent_uid_ref=shared_folder_uid_ref,
                        ),
                    )
                )
        return acl_rows

    def _discover_sharing_sidecars(self) -> list[LiveRecord]:
        rows: list[LiveRecord] = []
        for record in self._discover_marker_records():
            marker = record.marker or {}
            resource_type = marker.get("resource_type")
            if resource_type not in _SHARING_RESOURCE_TYPES:
                continue
            raw_payload = record.payload.get(_SHARING_PAYLOAD_FIELD_LABEL)
            if isinstance(raw_payload, list):
                raw_payload = raw_payload[0] if raw_payload else None
            payload: dict[str, Any]
            if isinstance(raw_payload, str) and raw_payload.strip():
                try:
                    loaded = json.loads(raw_payload)
                    payload = loaded if isinstance(loaded, dict) else {}
                except ValueError:
                    payload = {}
            else:
                payload = {}
            payload.setdefault("uid_ref", marker.get("uid_ref"))
            payload.setdefault("resource_type", resource_type)
            payload["_sidecar_uid"] = record.keeper_uid
            keeper_uid = str(payload.get("keeper_uid") or record.keeper_uid)
            rows.append(
                LiveRecord(
                    keeper_uid=keeper_uid,
                    title=str(payload.get("path") or payload.get("name") or record.title),
                    resource_type=str(resource_type),
                    folder_uid=record.folder_uid,
                    payload=payload,
                    marker=marker,
                )
            )
        return rows

    def _has_active_apply_session(self) -> bool:
        if _pilot_session(self) is not None:
            return True
        try:
            import click  # noqa: PLC0415
        except ImportError:
            return False
        ctx = click.get_current_context(silent=True)
        obj = getattr(ctx, "obj", None) if ctx is not None else None
        return isinstance(obj, Mapping) and obj.get("_apply_run_session") is not None

    def _discover_shared_folder_acl(self, *, shared_folder_uid: str) -> dict[str, Any]:
        if not self._has_active_apply_session():
            tree_acl = self._acl_from_tree_index(shared_folder_uid)
            if tree_acl is not None:
                return tree_acl
        payload = self._run_cmd(["get", shared_folder_uid, "--format", "json"])
        item = _load_json(payload, command="get --format json")
        if not isinstance(item, dict):
            raise CapabilityError.from_command(
                family="keeper-vault-sharing.v1",
                command="get",
                reason="Commander returned non-object JSON from `get --format json`",
                next_action=(
                    "upgrade Commander to >= 18.0 or check that the shared-folder UID is correct"
                ),
            )
        for key in ("manage_records", "manage_users", "can_edit", "can_share"):
            prefixed = "default_" + key
            if key in item and prefixed in item:
                native_val = item[key]
                prefixed_val = item[prefixed]
                if (
                    type(native_val) is not bool
                    or type(prefixed_val) is not bool
                    or native_val is not prefixed_val
                ):
                    raise CapabilityError(
                        reason=_DUAL_KEY_DEFAULTS_CONFLICT_REASON,
                        live_identifier=shared_folder_uid,
                    )
        if _pilot_session(self) is not None and (
            str(item.get("folder_uid") or item.get("shared_folder_uid") or "") != shared_folder_uid
            or any(
                type(item.get(key, item.get("default_" + key))) is not bool
                for key in ("manage_records", "manage_users", "can_edit", "can_share")
            )
        ):
            raise CapabilityError(
                reason="authoritative exact shared-folder UID/defaults unavailable; refusing ACL normalization"
            )
        return {
            "users": _dict_items(item.get("users")),
            "teams": _dict_items(item.get("teams")),
            "records": _dict_items(item.get("records")),
            "default": {
                "manage_records": item.get("manage_records", item.get("default_manage_records")),
                "manage_users": item.get("manage_users", item.get("default_manage_users")),
                "can_edit": item.get("can_edit", item.get("default_can_edit")),
                "can_share": item.get("can_share", item.get("default_can_share")),
            },
        }

    def _acl_from_tree_index(self, shared_folder_uid: str) -> dict[str, Any] | None:
        """Return ACL from ``tree -v -s -ns --format json`` when the probe is true."""
        index = self._ensure_tree_acl_index()
        if not index:
            return None
        return index.get(shared_folder_uid)

    def _ensure_tree_acl_index(self) -> dict[str, dict[str, Any]]:
        if self._tree_acl_index is not None:
            return self._tree_acl_index
        if self._tree_acl_index_attempted:
            return {}
        self._tree_acl_index_attempted = True
        if not supports_tree_format_json_shares():
            self._tree_acl_index = {}
            return self._tree_acl_index
        try:
            raw = self._run_cmd(
                ["tree", "-v", "-s", "-ns", "--format", "json", "--hide-shares-key"]
            )
            self._tree_acl_index = build_acl_index_from_tree_json(raw)
            LOGGER.debug(
                "tree JSON share ACL index loaded (%s folders)",
                len(self._tree_acl_index),
            )
        except (CapabilityError, ValueError, json.JSONDecodeError, TypeError, OSError) as exc:
            LOGGER.debug("tree JSON share ACL fast-path unavailable: %s", exc)
            self._tree_acl_index = {}
        return self._tree_acl_index

    # ------------------------------------------------------------------
    # Sidecar cache helpers
    # ------------------------------------------------------------------

    def _discover_sharing_sidecars_cached(self) -> list[LiveRecord]:
        cache = self._sharing_sidecars_cache
        if cache is None:
            cache = list(self._route_discover_sharing_sidecars())
            self._sharing_sidecars_cache = cache
        return cache

    def _sharing_upsert_sidecar(
        self,
        *,
        payload: dict[str, Any],
        marker: dict[str, Any],
        title: str,
    ) -> str:
        marker_manifest = marker.get("manifest")
        had_local = "_local_journal_manifest_name" in self.__dict__
        prev_local = self.__dict__.get("_local_journal_manifest_name")
        owner = getattr(self, "_state_owner", None)
        had_owner = owner is not None and hasattr(owner, "_sharing_journal_manifest_name")
        prev_owner = getattr(owner, "_sharing_journal_manifest_name", None) if had_owner else None
        try:
            if isinstance(marker_manifest, str) and marker_manifest.strip():
                self._journal_manifest_name = marker_manifest.strip()
            self._route_sharing_delete_sidecar(
                str(marker.get("uid_ref") or ""),
                str(marker.get("resource_type") or ""),
            )
        finally:
            if had_local:
                self.__dict__["_local_journal_manifest_name"] = prev_local
            else:
                self.__dict__.pop("_local_journal_manifest_name", None)
            if owner is not None:
                if had_owner:
                    setattr(owner, "_sharing_journal_manifest_name", prev_owner)
                elif hasattr(owner, "_sharing_journal_manifest_name"):
                    delattr(owner, "_sharing_journal_manifest_name")
        payload_for_record = dict(payload)
        payload_for_record.pop("marker", None)
        payload_for_record.pop("_sidecar_uid", None)
        sidecar_title = _sharing_sidecar_title(marker, title)
        payload_json = json.dumps(payload_for_record, separators=(",", ":"), sort_keys=True)
        folder_uid = self._get_folder_uid()
        sidecar_uid = self._vault_add_login_record(
            {
                "type": "login",
                "title": sidecar_title,
                "fields": [
                    {
                        "type": "login",
                        "label": "Login",
                        "value": ["keeper-manifest-sharing-marker"],
                    }
                ],
                "custom": [
                    {
                        "type": "text",
                        "label": _SHARING_PAYLOAD_FIELD_LABEL,
                        "value": [payload_json],
                    }
                ],
            }
        )
        self._write_marker(sidecar_uid, marker)
        cache = getattr(self, "_sharing_sidecars_cache", None)
        if cache is not None:
            new_sidecar = LiveRecord(
                keeper_uid=str(payload_for_record.get("keeper_uid") or sidecar_uid),
                title=sidecar_title,
                resource_type=str(marker.get("resource_type")),
                folder_uid=folder_uid,
                payload={**payload_for_record, "_sidecar_uid": sidecar_uid},
                marker=marker,
            )
            cache.append(new_sidecar)
        return sidecar_uid

    def _sharing_delete_sidecar(self, uid_ref: str | None, resource_type: str | None) -> None:
        if not uid_ref or not resource_type:
            return
        sidecars = self._route_discover_sharing_sidecars_cached()
        prior = self._journal_prior
        if isinstance(prior, LiveRecord) and self._sidecar_matches_scope(
            prior, uid_ref, resource_type
        ):
            prior_sidecar_uid = str((prior.payload or {}).get("_sidecar_uid") or "")
            if prior_sidecar_uid:
                self._run_cmd(["rm", "--force", prior_sidecar_uid])
                for cached_row in list(sidecars):
                    if (
                        str((cached_row.payload or {}).get("_sidecar_uid") or "")
                        == prior_sidecar_uid
                    ):
                        sidecars.remove(cached_row)
                return
        matches = [
            sidecar
            for sidecar in list(sidecars)
            if self._sidecar_matches_scope(sidecar, uid_ref, resource_type)
        ]
        if not matches:
            return
        if len(matches) > 1:
            raise CapabilityError(reason="ambiguous sharing folder reference", uid_ref=uid_ref)
        target_sidecar = matches[0]
        sidecar_uid = str(target_sidecar.payload.get("_sidecar_uid") or "")
        if sidecar_uid:
            self._run_cmd(["rm", "--force", sidecar_uid])
            if target_sidecar in sidecars:
                sidecars.remove(target_sidecar)

    def _sharing_sidecar_for(
        self,
        uid_ref: str | None,
        resource_type: str | None,
    ) -> LiveRecord | None:
        if not uid_ref or not resource_type:
            return None
        matches = [
            sidecar
            for sidecar in self._route_discover_sharing_sidecars_cached()
            if self._sidecar_matches_scope(sidecar, uid_ref, resource_type)
        ]
        if len(matches) > 1:
            raise CapabilityError(reason="ambiguous sharing folder reference", uid_ref=uid_ref)
        return matches[0] if matches else None

    # ------------------------------------------------------------------
    # Ref resolution
    # ------------------------------------------------------------------

    def _sharing_resolve_ref(self, ref: str, *, expected_resource_type: str) -> str:
        expected_prefix = {
            "sharing_folder": "keeper-vault-sharing:folders:",
            "sharing_shared_folder": "keeper-vault-sharing:shared_folders:",
        }.get(expected_resource_type)
        if ref.startswith("keeper-") and (
            expected_prefix is None or not ref.startswith(expected_prefix)
        ):
            raise CapabilityError(
                reason="sharing reference namespace does not match expected resource type",
                resource_type=expected_resource_type,
            )
        uid_ref = _sharing_uid_ref_from_ref(ref)
        sidecar = self._route_sharing_sidecar_for(uid_ref, expected_resource_type)
        if sidecar is None:
            raise CapabilityError.from_command(
                family="keeper-vault-sharing.v1",
                reason=f"could not resolve {ref} from sharing marker sidecars",
                uid_ref=uid_ref,
                resource_type=expected_resource_type,
                next_action="apply the referenced sharing folder first, then retry",
            )
        return sidecar.keeper_uid

    def _sharing_resolve_record_ref(self, ref: str) -> str:
        if ref.startswith("keeper-") and not ref.startswith("keeper-vault:records:"):
            raise CapabilityError(reason="record reference requires keeper-vault:records namespace")
        uid_ref = _sharing_uid_ref_from_ref(ref)
        matches = [
            record
            for record in self._discover_marker_records()
            if (record.marker or {}).get("uid_ref") == uid_ref
            and (record.marker or {}).get("resource_type") == record.resource_type
            and not record.resource_type.startswith("sharing_")
        ]
        if len(matches) != 1:
            raise CapabilityError(
                reason="ambiguous or unresolved record reference in scoped marker records",
                uid_ref=uid_ref,
            )
        marker = matches[0].marker or {}
        if (
            marker.get("manager") is not None and not is_accepted_manager(marker.get("manager"))
        ) or marker.get("version") not in (None, "1"):
            raise CapabilityError(
                reason="record reference ownership/version cannot be verified", uid_ref=uid_ref
            )
        return matches[0].keeper_uid


# ---------------------------------------------------------------------------
# Module-level pure helpers (no handler state; moved from the mixin module)
# ---------------------------------------------------------------------------


def _sharing_delete_order(changes: list[Change]) -> list[Change]:
    rank = {
        "sharing_share_folder": 0,
        "sharing_record_share": 1,
        "sharing_shared_folder": 2,
        "sharing_folder": 3,
    }
    return sorted(changes, key=lambda change: (rank.get(change.resource_type, 99), change.title))


def _require_payload_str(payload: Mapping[str, Any], key: str, change: Change) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value.strip():
        raise CapabilityError.from_command(
            family="keeper-vault-sharing.v1",
            reason=f"{change.resource_type} {change.uid_ref or change.title} missing {key}",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=f"fix {key} in the sharing manifest and retry",
        )
    return value


def _payload_bool(payload: Mapping[str, Any], key: str, default: bool) -> bool:
    value = payload.get(key)
    return default if value is None else bool(value)


def _payload_expiration_iso(payload: Mapping[str, Any]) -> str | None:
    from keeper_manifest.core.sharing_diff import _normalize_expires_at  # noqa: PLC0415

    raw = payload.get("expires_at")
    if raw is None:
        permissions = payload.get("permissions")
        if isinstance(permissions, Mapping):
            raw = permissions.get("expires_at")
    normalized = _normalize_expires_at(raw)
    if normalized is None:
        return None
    # Commander parses --expire-at with datetime.fromisoformat() and calls
    # .timestamp() on the result, so a NAIVE value is interpreted as *local*
    # time. Keep the value offset-aware: rewrite the trailing "Z" produced by
    # _normalize_expires_at into "+00:00" (accepted by fromisoformat on every
    # supported Python) and never strip the offset.
    if normalized.endswith("Z"):
        return normalized[:-1] + "+00:00"
    return normalized


def _payload_expiration_argv(payload: Mapping[str, Any], *, change: Change) -> str | None:
    """Return the ``--expire-at`` value for a share grant, or ``None`` to omit it.

    Commander only clears a live ACL expiration when explicitly told
    ``--expire-at never`` (mapped to ``-1`` in ``get_share_expiration``);
    omitting the flag leaves the live expiration in place. So on UPDATE rows
    whose desired state carries no expiration, emit ``"never"`` to converge
    the tenant with the manifest instead of silently keeping the old value.
    """
    iso = _payload_expiration_iso(payload)
    if iso is not None:
        return iso
    if change.kind == ChangeKind.UPDATE:
        return "never"
    return None


def _sharing_grantee(
    payload: Mapping[str, Any],
) -> tuple[Literal["user", "team"], str]:
    grantee = payload.get("grantee")
    if isinstance(grantee, Mapping):
        kind = grantee.get("kind")
        if kind == "user" and grantee.get("user_email"):
            return "user", str(grantee["user_email"])
        if kind == "team" and grantee.get("team_uid_ref"):
            return "team", str(grantee["team_uid_ref"])
    if payload.get("user_email"):
        return "user", str(payload["user_email"])
    if payload.get("team_uid_ref"):
        return "team", str(payload["team_uid_ref"])
    raise CapabilityError.from_command(
        family="keeper-vault-sharing.v1",
        command="share-folder",
        reason="share_folder grantee row is missing a user_email or team_uid_ref",
        next_action="add grantee.user_email or grantee.team_uid_ref and retry",
    )


def _sharing_uid_ref_from_ref(ref: str) -> str:
    for prefix in (
        "keeper-vault:records:",
        "keeper-vault-sharing:folders:",
        "keeper-vault-sharing:shared_folders:",
        "folder:",
    ):
        if ref.startswith(prefix):
            value = ref[len(prefix) :]
            if value:
                return value
            raise CapabilityError(reason="sharing reference has an empty identity")
    if ref.startswith("keeper-"):
        raise CapabilityError(reason="unsupported sharing reference namespace")
    return ref


def _sharing_sidecar_title(marker: Mapping[str, Any], fallback: str) -> str:
    manifest = str(marker.get("manifest") or "vault-sharing")
    uid_ref = str(marker.get("uid_ref") or fallback)
    return f"{_SHARING_MARKER_TITLE_PREFIX}: {manifest}: {uid_ref}"


def _share_folder_grantee_arg(
    *,
    grantee_kind: Literal["user", "team", "default"],
    identifier: str | None,
) -> str:
    if grantee_kind == "default":
        if identifier is not None:
            raise ValueError("default shared-folder grantee must not specify identifier")
        return "*"
    if grantee_kind in {"user", "team"}:
        if not identifier:
            raise ValueError(f"{grantee_kind} shared-folder grantee requires identifier")
        return identifier
    raise ValueError(f"unsupported shared-folder grantee kind: {grantee_kind}")


def _sharing_missing_folder_error(exc: CapabilityError) -> bool:
    text = f"{exc.reason}\n{exc.context.get('stderr', '')}"
    return "Enter name of at least one existing folder" in text


__all__ = [
    "SharingHandler",
    "_payload_bool",
    "_require_payload_str",
    "_share_folder_grantee_arg",
    "_sharing_delete_order",
    "_sharing_grantee",
    "_sharing_missing_folder_error",
    "_sharing_sidecar_title",
    "_sharing_uid_ref_from_ref",
]
