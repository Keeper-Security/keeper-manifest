"""Handler for the ``keeper-vault.v1`` Commander resource family.

Holds the Commander-touching vault logic previously carried by
``keeper_manifest.providers._commander_mixins.vault._VaultMixin``. All
provider state and cross-method dispatch is constructor-injected as
callables so class- or instance-level monkeypatches on
``CommanderCliProvider`` keep working exactly as before the extraction.
"""

from __future__ import annotations

import contextlib
import io
import json
import logging
import os
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from keeper_manifest.core.checkpoint import ApplyCheckpoint
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import (
    CapabilityError,
    translates_commander_errors,
)
from keeper_manifest.core.field_names import field_name_matches
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.metadata import (
    MARKER_FIELD_LABEL,
    decode_marker,
    encode_marker,
    serialize_marker,
)
from keeper_manifest.core.outcome_helpers import (
    noop_outcome,
    outcome,
    reason_conflict_outcome,
)
from keeper_manifest.core.path_guard import confined_path
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import (
    extract_structured_secrets,
    redact_command_output,
)
from keeper_manifest.core.vault_models import (
    commander_vault_record_type,
)
from keeper_manifest.providers._commander.provider_helpers import (
    _pilot_observation,
    _pilot_row,
    _pilot_session,
)
from keeper_manifest.providers._commander_cli_helpers import (
    _extract_marker_field,
    _load_json,
    _record_from_get,
)
from keeper_manifest.providers._commander_facade import (
    commander_module,
    keeper_api_module,
    keeper_record_management_module,
    keeper_subfolder_module,
    keeper_vault_module,
    pam_action_saas_remove_command_class,
    pam_action_saas_set_command_class,
    record_add_command_class,
    record_edit_command_class,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_vault_session_synced,
)
from keeper_manifest.providers.commander_cli import (
    _RESOURCE_ATTACHMENT_RESOURCE_TYPES,
    _VAULT_SHARED_FOLDER_RESOURCE_TYPE,
    LOGGER,
    _argv_value,
    _checkpoint_uid,
    _is_keeper_fill_change,
    _non_empty_str,
    build_pam_rotation_edit_argvs,
    build_pam_user_saas_plugin_remove_argvs,
    build_pam_user_saas_plugin_set_entries,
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


class VaultHandler:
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
        )

    def apply_vault_plan(
        self, plan: Plan, *, dry_run: bool = False, checkpoint: ApplyCheckpoint | None = None
    ) -> list[ApplyOutcome]:
        """Apply ``keeper-vault.v1`` records via record-add + marker + ``rm``."""
        self._journal_manifest_name = plan.manifest_name
        self._journal_allow_delete = getattr(plan, "allow_delete", False) is True
        session = _pilot_session(self)
        if session is not None and not dry_run:
            checkpoint = session.checkpoint
        hits = self._detect_unsupported_capabilities(
            self._get_manifest_source(),
            allow_nested_rotation=self._rotation_apply_is_enabled(),
        )
        if hits:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason="manifest declares capabilities the CommanderCliProvider does not implement yet: "
                + "; ".join(hits),
                next_action=(
                    "remove the declarations, or drive the Commander hook manually before "
                    "re-running apply."
                ),
            )
        if self._get_manifest_source().get("shared_folders"):
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason="keeper-vault.v1 shared_folders is a Phase 7 feature not yet implemented",
                next_action=(
                    "shared_folders support is planned for Phase 7; "
                    "organize folders manually via Commander CLI"
                ),
            )
        self._ensure_keepercommander_version_for_apply()
        if not self._get_folder_uid():
            # Empty-state bootstrap path - see _ensure_operator_project_folder.
            # If the auto-discover/auto-create still can't produce a folder
            # (e.g. Commander session error), fall through to the historical
            # CapabilityError so the operator gets the same hint as before.
            if not dry_run:
                from keeper_manifest.providers._commander.provider_helpers import _pilot_bootstrap

                with _pilot_bootstrap(self, plan):
                    self._ensure_operator_project_folder()
            else:
                self._ensure_operator_project_folder()
        if not self._get_folder_uid():
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason="keeper-vault apply requires a shared folder uid (discover scope)",
                next_action="pass --folder-uid or set KEEPER_DECLARATIVE_FOLDER",
            )
        self._vault_guard_shared_folder_membership_removals(plan)

        outcomes: list[ApplyOutcome] = []
        now = self._utc_timestamp()
        for change in plan.ordered():
            if change.kind not in {ChangeKind.CREATE, ChangeKind.UPDATE}:
                continue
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
                    LOGGER.info("apply checkpoint: skipping vault uid_ref=%s", ck_uid)
                    outcomes.append(
                        outcome(
                            change, change.kind.value, {"checkpoint_skipped": True}, uid_ref=ck_uid
                        )
                    )
                    continue
                if change.kind is ChangeKind.CREATE:
                    if dry_run:
                        outcomes.append(outcome(change, "create", {"dry_run": True}))
                        continue
                    if change.resource_type == "record_type":
                        self._vault_apply_record_type_reject()
                    if change.resource_type == _VAULT_SHARED_FOLDER_RESOURCE_TYPE:
                        keeper_uid = self._vault_add_shared_folder(change.after or {})
                        membership = self._vault_apply_shared_folder_membership_update(
                            keeper_uid,
                            before_members=[],
                            after_members=change.after.get("members") if change.after else None,
                        )
                        outcomes.append(
                            outcome(
                                change,
                                "create",
                                {"marker_written": False, **membership},
                                keeper_uid=keeper_uid,
                            )
                        )
                        if checkpoint and ck_uid and not hasattr(checkpoint, "journal"):
                            checkpoint.mark_applied(ck_uid, "create")
                        continue
                    if _is_keeper_fill_change(change):
                        keeper_uid = self._vault_apply_keeper_fill_create(change.after or {})
                        outcomes.append(
                            outcome(
                                change, "create", {"marker_written": False}, keeper_uid=keeper_uid
                            )
                        )
                        if checkpoint and ck_uid and not hasattr(checkpoint, "journal"):
                            checkpoint.mark_applied(ck_uid, "create")
                        continue
                    keeper_uid = self._vault_add_login_record(change.after or {})
                    marker = encode_marker(
                        uid_ref=change.uid_ref or change.title,
                        manifest=plan.manifest_name,
                        resource_type=change.resource_type,
                        last_applied_at=now,
                    )
                    self._write_marker(keeper_uid, marker)
                    outcomes.append(
                        outcome(change, "create", {"marker_written": True}, keeper_uid=keeper_uid)
                    )
                    if checkpoint and ck_uid and not hasattr(checkpoint, "journal"):
                        checkpoint.mark_applied(ck_uid, "create")
                elif change.kind is ChangeKind.UPDATE:
                    keeper_uid = change.keeper_uid or ""
                    if not keeper_uid:
                        outcomes.append(
                            outcome(
                                change,
                                "update",
                                {"skipped": True, "reason": "no keeper_uid on update change"},
                            )
                        )
                        continue
                    if dry_run:
                        outcomes.append(
                            outcome(change, "update", {"dry_run": True}, keeper_uid=keeper_uid)
                        )
                        continue
                    if change.resource_type == "record_type":
                        self._vault_apply_record_type_reject()
                    patch = dict(change.after or {})
                    if change.resource_type == _VAULT_SHARED_FOLDER_RESOURCE_TYPE:
                        membership = self._vault_apply_shared_folder_membership_update(
                            keeper_uid,
                            before_members=change.before.get("members"),
                            after_members=patch.get("members"),
                        )
                        default_permissions_updated = (
                            self._vault_apply_shared_folder_permissions_update(
                                keeper_uid,
                                patch.get("permissions"),
                            )
                        )
                        if patch.get("title") not in (None, ""):
                            self._run_cmd(["rndir", "-n", str(patch["title"]), keeper_uid])
                        outcomes.append(
                            outcome(
                                change,
                                "update",
                                {
                                    "marker_written": False,
                                    "record_updated": bool(patch),
                                    **membership,
                                    "default_permissions_updated": default_permissions_updated,
                                },
                                keeper_uid=keeper_uid,
                            )
                        )
                        if checkpoint and ck_uid and not hasattr(checkpoint, "journal"):
                            checkpoint.mark_applied(ck_uid, "update")
                        continue
                    if _is_keeper_fill_change(change):
                        self._vault_apply_keeper_fill_update(keeper_uid, patch)
                        outcomes.append(
                            outcome(
                                change,
                                "update",
                                {"marker_written": False, "record_updated": bool(patch)},
                                keeper_uid=keeper_uid,
                            )
                        )
                        if checkpoint and ck_uid and not hasattr(checkpoint, "journal"):
                            checkpoint.mark_applied(ck_uid, "update")
                        continue
                    if patch:
                        self._vault_apply_login_body_update(keeper_uid, patch)
                    marker = encode_marker(
                        uid_ref=change.uid_ref or change.title,
                        manifest=plan.manifest_name,
                        resource_type=change.resource_type,
                        last_applied_at=now,
                    )
                    self._write_marker(keeper_uid, marker)
                    outcomes.append(
                        outcome(
                            change,
                            "update",
                            {"marker_written": True, "record_updated": bool(patch)},
                            keeper_uid=keeper_uid,
                        )
                    )
                    if checkpoint and ck_uid and not hasattr(checkpoint, "journal"):
                        checkpoint.mark_applied(ck_uid, "update")

        for change in plan.deletes:
            with _pilot_row(
                self, change, outcomes, dry_run=dry_run, observer=self._observe_journal_row
            ):
                ck_uid = _checkpoint_uid(change)
                if checkpoint and not dry_run and ck_uid and checkpoint.is_applied(ck_uid):
                    LOGGER.info("apply checkpoint: skipping vault delete uid_ref=%s", ck_uid)
                    outcomes.append(
                        outcome(change, "delete", {"checkpoint_skipped": True}, uid_ref=ck_uid)
                    )
                    continue
                if not change.keeper_uid:
                    outcomes.append(
                        outcome(
                            change,
                            "delete",
                            {
                                "skipped": True,
                                "reason": "no keeper_uid on delete change",
                                "warning": "dependency checks are enforced by Keeper CLI/server, not client-side",
                            },
                        )
                    )
                    continue
                if change.resource_type == _VAULT_SHARED_FOLDER_RESOURCE_TYPE:
                    if getattr(plan, "allow_delete", False) is not True:
                        raise CapabilityError.from_command(
                            family="keeper-vault.v1",
                            reason="shared_folder delete requires --allow-delete",
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                            next_action="rerun plan/apply with --allow-delete before deleting shared folders",
                        )
                    if dry_run:
                        outcomes.append(
                            outcome(
                                change,
                                "delete",
                                {
                                    "dry_run": True,
                                    "keeper_uid": change.keeper_uid,
                                    "warning": "dependency checks are enforced by Keeper CLI/server, not client-side",
                                },
                                keeper_uid=change.keeper_uid,
                            )
                        )
                        continue
                    self._delete_folder(path_or_uid=change.keeper_uid)
                    del_outcome = ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid,
                        action="delete",
                        details={
                            "keeper_uid": change.keeper_uid,
                            "removed": True,
                            "warning": "dependency checks are enforced by Keeper CLI/server, not client-side",
                        },
                    )
                    outcomes.append(del_outcome)
                    if checkpoint and ck_uid and not hasattr(checkpoint, "journal"):
                        checkpoint.mark_applied(ck_uid, "delete")
                    continue
                if dry_run:
                    outcomes.append(
                        outcome(
                            change,
                            "delete",
                            {
                                "dry_run": True,
                                "keeper_uid": change.keeper_uid,
                                "warning": "dependency checks are enforced by Keeper CLI/server, not client-side",
                            },
                            keeper_uid=change.keeper_uid,
                        )
                    )
                    continue
                del_outcome = ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid,
                    action="delete",
                    details={
                        "keeper_uid": change.keeper_uid,
                        "removed": False,
                        "warning": "dependency checks are enforced by Keeper CLI/server, not client-side",
                    },
                )
                outcomes.append(del_outcome)
                try:
                    self._run_cmd(["rm", "--force", change.keeper_uid])
                except CapabilityError:
                    raise
                del_outcome.details["removed"] = True
                if checkpoint and ck_uid and not hasattr(checkpoint, "journal"):
                    checkpoint.mark_applied(ck_uid, "delete")

        for change in plan.conflicts:
            outcomes.append(reason_conflict_outcome(change))
        for change in plan.noops:
            outcomes.append(noop_outcome(change, {}))
        return outcomes

    def _journal_preobserve(self, change: Any) -> Any:
        self._journal_prior: Any = None
        if change.resource_type == _VAULT_SHARED_FOLDER_RESOURCE_TYPE:
            params, api = self._journal_shared_folder_authority()
            self._journal_shared_folder_uids = frozenset(params.shared_folder_cache)
            self._journal_shared_folder_parent = self._vault_shared_folder_create_parent(params)
            if change.kind in {ChangeKind.UPDATE, ChangeKind.DELETE}:
                self._journal_prior = self._journal_shared_folder_read(
                    params, api, change.keeper_uid
                )
                if change.kind is ChangeKind.DELETE:
                    if not self._journal_allow_delete:
                        raise CapabilityError(reason="shared_folder delete requires --allow-delete")
                    self._verify_folder_empty_before_delete(change.keeper_uid)
            return
        if change.kind in {ChangeKind.UPDATE, ChangeKind.DELETE}:
            rows = self.discover_marker_records()
            matches = [r for r in rows if r.keeper_uid == change.keeper_uid]
            if len(matches) != 1:
                raise CapabilityError(reason="vault journal target lacks fresh scoped ownership")
            row = matches[0]
            if (
                not row.marker
                or row.marker.get("uid_ref") != change.uid_ref
                or row.marker.get("manifest") != self._journal_manifest_name
            ):
                raise CapabilityError(reason="vault journal target ownership mismatch")
            self._journal_prior = row

    def _observe_journal_row(self, change: Any, result: Any) -> Any:
        if change.resource_type == _VAULT_SHARED_FOLDER_RESOURCE_TYPE:
            return self._observe_journal_shared_folder(change, result)
        # Best-effort targeted vault sync before readback so fresh writes
        # (especially record-update notes/fields) are visible to discovery.
        try:
            params = self._get_keeper_params()
            api = keeper_api_module()
            if hasattr(api, "sync_down") and hasattr(params, "record_cache"):
                api.sync_down(params)
        except Exception:  # noqa: BLE001
            pass
        rows = self.discover_marker_records()
        session = _pilot_session(self)
        uid = result.keeper_uid or change.keeper_uid or ""
        matches = [r for r in rows if r.keeper_uid == uid]
        prior = getattr(self, "_journal_prior", None)
        readback_diff: dict[str, Any] = {}
        if change.kind is ChangeKind.DELETE:
            owned = bool(prior and prior.keeper_uid == uid)
            desired = not matches
            if not desired:
                readback_diff["still_present"] = uid
        else:
            row = matches[0] if len(matches) == 1 else None
            owned = bool(
                row
                and row.folder_uid == self._get_folder_uid()
                and row.marker
                and row.marker.get("uid_ref") == change.uid_ref
                and row.marker.get("manifest") == self._journal_manifest_name
            )
            from keeper_manifest.core.diff import _compute_diff_fields_for_resource

            raw_after = dict(change.after or {})
            # On partial UPDATE changes (e.g. login/generalNote notes update),
            # change.after contains only mutated keys; merge onto live payload
            # (or canonical manifest source) so unchanged fields do not cause
            # spurious readback diffs against _compute_diff_fields_for_resource.
            if change.kind is ChangeKind.UPDATE and row is not None:
                payload = {**dict(row.payload or {}), **raw_after}
            else:
                payload = raw_after

            def _norm_vault_readback(data: Mapping[str, Any]) -> dict[str, Any]:
                out: dict[str, Any] = {}
                for k, v in data.items():
                    if k in {"uid_ref", "keeper_uid", "marker", "generate", "folder_uid", "type"}:
                        continue
                    if k == "password" and isinstance(v, Mapping) and v.get("generate"):
                        continue
                    if k == "port" and isinstance(v, int):
                        out[k] = str(v)
                    elif k == "host" and isinstance(v, Mapping):
                        norm_host = dict(v)
                        if "port" in norm_host and isinstance(norm_host["port"], int):
                            norm_host["port"] = str(norm_host["port"])
                        out[k] = norm_host
                    elif k == "fields" and isinstance(v, list):
                        norm_fields: list[Any] = []
                        for f in v:
                            if not isinstance(f, Mapping):
                                norm_fields.append(f)
                                continue
                            fcopy = dict(f)
                            if fcopy.get("type") == "password" and (
                                fcopy.get("generate") is True
                                or (
                                    isinstance(fcopy.get("value"), list)
                                    and len(fcopy["value"]) == 1
                                    and isinstance(fcopy["value"][0], Mapping)
                                    and fcopy["value"][0].get("generate")
                                )
                            ):
                                continue
                            if fcopy.get("type") == "host" and isinstance(fcopy.get("value"), list):
                                new_vals = []
                                for hv in fcopy["value"]:
                                    if isinstance(hv, Mapping):
                                        hc = dict(hv)
                                        if "port" in hc and isinstance(hc["port"], int):
                                            hc["port"] = str(hc["port"])
                                        new_vals.append(hc)
                                    else:
                                        new_vals.append(hv)
                                fcopy["value"] = new_vals
                            norm_fields.append(fcopy)
                        out[k] = norm_fields
                    else:
                        out[k] = v
                return out

            diff_fields: list[str] = []
            if row is not None:
                from dataclasses import replace as _dc_replace

                norm_live = _dc_replace(row, payload=_norm_vault_readback(row.payload or {}))
                norm_desired = _norm_vault_readback(payload)
                diff_fields = _compute_diff_fields_for_resource(
                    resource_type=change.resource_type,
                    live=norm_live,
                    payload=norm_desired,
                    vault_login_diff=True,
                    uid_ref=change.uid_ref or "",
                )
                # For typed vault records like databaseCredentials where Commander
                # materializes host/login/password inside typed fields[] vs top-level keys,
                # verify every explicitly desired non-secret key is satisfied.
                if diff_fields and change.resource_type not in {
                    "login",
                    "pamUser",
                    "pamMachine",
                    "pamDatabase",
                    "pamDirectory",
                    "pamRemoteBrowser",
                }:
                    live_flat = dict(norm_live.payload)
                    for f in norm_live.payload.get("fields") or []:
                        if (
                            isinstance(f, Mapping)
                            and f.get("type")
                            and isinstance(f.get("value"), list)
                            and f["value"]
                        ):
                            ftype = str(f["type"])
                            fval = f["value"][0]
                            live_flat.setdefault(ftype, fval)
                            if ftype == "host" and isinstance(fval, Mapping):
                                if fval.get("hostName"):
                                    live_flat.setdefault("hostname", str(fval["hostName"]))
                                if fval.get("port") is not None:
                                    live_flat.setdefault("port", str(fval["port"]))
                    remaining: list[str] = []
                    for df in diff_fields:
                        if df == "fields":
                            continue
                        des_v = norm_desired.get(df)
                        if des_v is None or des_v == [] or des_v == {}:
                            continue
                        if df in {"password", "secret", "passphrase"}:
                            continue
                        live_v = live_flat.get(df)
                        if str(live_v) != str(des_v):
                            remaining.append(df)
                    diff_fields = remaining

            from keeper_manifest.core.record_type_aliases import RECORD_TYPE_ALIASES

            title_ok = bool(row and row.title == payload.get("title", row.title))
            live_rt = RECORD_TYPE_ALIASES.get(row.resource_type, row.resource_type) if row else ""
            want_rt = str(payload.get("type", change.resource_type))
            want_rt = RECORD_TYPE_ALIASES.get(want_rt, want_rt)
            type_ok = bool(row and live_rt == want_rt)
            desired = bool(row and title_ok and type_ok and not diff_fields)
            if not desired or not owned:
                readback_diff = {
                    "owned": owned,
                    "row_found": row is not None,
                    "title_ok": title_ok,
                    "type_ok": type_ok,
                    "diff_fields": diff_fields,
                }
        from dataclasses import replace

        details = dict(result.details) if isinstance(result.details, Mapping) else {}
        if readback_diff:
            details["readback_diff"] = readback_diff
        result = replace(result, keeper_uid=uid, details=details)
        return _pilot_observation(session, change, result, rows, owned=owned, desired=desired)

    def _journal_shared_folder_authority(self, *, absent_owned_uid: str = "") -> tuple[Any, Any]:
        """Hydrate native caches; a sidecar or a successful write is not authority."""

        def read() -> tuple[Any, Any]:
            params = self._get_keeper_params()
            api = keeper_api_module()
            api.sync_down(params)
            folders = getattr(params, "folder_cache", None)
            shared = getattr(params, "shared_folder_cache", None)
            scope = self._get_folder_uid()
            if (
                not isinstance(folders, Mapping)
                or not isinstance(shared, Mapping)
                or not callable(getattr(api, "get_shared_folder", None))
                or not (
                    (
                        scope in folders
                        and getattr(folders[scope], "type", None)
                        in {"/", "user_folder", "shared_folder", "shared_folder_folder"}
                    )
                    or (scope == absent_owned_uid and scope not in folders and scope not in shared)
                )
            ):
                raise CapabilityError(reason="shared-folder native scoped authority unavailable")
            return params, api

        try:
            return self._with_keeper_session_refresh(read)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError(
                reason="shared-folder native scoped authority unavailable"
            ) from exc

    def _journal_shared_folder_read(self, params: Any, api: Any, uid: str) -> dict[str, Any]:
        import base64

        cached = params.shared_folder_cache.get(uid)
        node = params.folder_cache.get(uid)
        try:
            native = api.get_shared_folder(params, uid)
        except Exception as exc:
            raise CapabilityError(
                reason="shared-folder native defaults/member authority unavailable"
            ) from exc
        account = getattr(params, "account_uid_bytes", None)
        account_uid = (
            base64.urlsafe_b64encode(account).rstrip(b"=").decode()
            if isinstance(account, bytes) and account
            else ""
        )
        owner_uid = cached.get("owner_account_uid") if isinstance(cached, Mapping) else None
        owner_name = cached.get("owner_username") if isinstance(cached, Mapping) else None
        username = str(getattr(params, "user", "") or "").casefold()
        owned = (
            owner_uid == account_uid
            if owner_uid and account_uid
            else bool(username and owner_name and str(owner_name).casefold() == username)
        )
        if (
            not native
            or not isinstance(cached, Mapping)
            or cached.get("shared_folder_uid") != uid
            or native.shared_folder_uid != uid
            or getattr(node, "uid", None) != uid
            or getattr(node, "type", None) != "shared_folder"
            or (getattr(node, "parent_uid", None) or "") != self._journal_shared_folder_parent
            or not owned
            or any(
                type(getattr(native, key, None)) is not bool
                for key in (
                    "default_manage_records",
                    "default_manage_users",
                    "default_can_edit",
                    "default_can_share",
                )
            )
            or not isinstance(native.users, list)
            or any(
                not isinstance(user, Mapping)
                or not user.get("username")
                or any(
                    type(user.get(key)) is not bool for key in ("manage_records", "manage_users")
                )
                for user in native.users
            )
        ):
            raise CapabilityError(
                reason="shared-folder native exact UID/parent/ownership/ACL proof unavailable"
            )
        return {
            "uid": uid,
            "title": native.name,
            "manage_records": native.default_manage_records,
            "manage_users": native.default_manage_users,
            "users": [dict(user) for user in native.users],
        }

    def _observe_journal_shared_folder(self, change: Any, result: Any) -> Any:
        from dataclasses import replace

        uid = result.keeper_uid or change.keeper_uid or ""
        prior = self._journal_prior
        params, api = self._journal_shared_folder_authority(
            absent_owned_uid=uid
            if change.kind is ChangeKind.DELETE and prior and prior["uid"] == uid
            else ""
        )
        if change.kind is ChangeKind.DELETE:
            rows = []
            owned = bool(prior and prior["uid"] == uid)
            desired = uid not in params.folder_cache and uid not in params.shared_folder_cache
        else:
            row = self._journal_shared_folder_read(params, api, uid)
            rows = [row]
            owned = bool(
                uid
                and (
                    uid not in self._journal_shared_folder_uids
                    if change.kind is ChangeKind.CREATE
                    else prior and prior["uid"] == uid
                )
            )
            after = change.after or {}
            desired = row["title"] == after.get("title", row["title"])
            if isinstance(after.get("permissions"), Mapping):
                desired = desired and (
                    row["manage_records"],
                    row["manage_users"],
                ) == self._shared_folder_permissions(after["permissions"])
            if isinstance(after.get("members"), list):
                wanted = self._shared_folder_members_by_email(after["members"])
                before = self._shared_folder_members_by_email((change.before or {}).get("members"))
                for email, member in wanted.items():
                    matches = [u for u in row["users"] if str(u["username"]).casefold() == email]
                    desired = (
                        desired
                        and len(matches) == 1
                        and (matches[0]["manage_records"], matches[0]["manage_users"])
                        == self._shared_folder_role_permissions(member["permission"])
                    )
                desired = desired and not any(
                    str(u["username"]).casefold() in set(before) - set(wanted) for u in row["users"]
                )
        return _pilot_observation(
            _pilot_session(self),
            change,
            replace(result, keeper_uid=uid),
            rows,
            owned=owned,
            desired=desired,
        )

    def vault_guard_shared_folder_membership_removals(self, plan: Plan) -> None:
        removed_count = 0
        first_change: Change | None = None
        for change in plan.ordered():
            if (
                change.kind is not ChangeKind.UPDATE
                or change.resource_type != _VAULT_SHARED_FOLDER_RESOURCE_TYPE
            ):
                continue
            count = self._shared_folder_removed_member_count(
                change.before.get("members"),
                change.after.get("members"),
            )
            if count:
                removed_count += count
                first_change = first_change or change
        if not removed_count:
            return
        plan.requires_allow_delete = True
        if getattr(plan, "allow_delete", False) is True:
            return
        assert first_change is not None
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            reason="shared_folder membership removal requires --allow-delete",
            uid_ref=first_change.uid_ref,
            resource_type=first_change.resource_type,
            next_action=(
                "rerun plan/apply with --allow-delete before removing shared-folder members"
            ),
            context={
                "requires_allow_delete": True,
                "removed_member_count": removed_count,
            },
        )

    def vault_add_shared_folder(self, after: dict[str, Any]) -> str:
        """Create a Keeper shared folder using Commander's folder-add equivalent."""
        title = str(after.get("title") or "").strip()
        if not title:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason="shared_folder create is missing after.title",
                resource_type=_VAULT_SHARED_FOLDER_RESOURCE_TYPE,
                next_action="rebuild the vault plan from a manifest with shared_folders[].title",
            )
        manage_records, manage_users = self._shared_folder_permissions(after.get("permissions"))
        try:
            # Probe the parent package first: the historical code used
            # ``from keepercommander import api`` whose failure mode keyed
            # off the top-level package import.
            commander_module("keepercommander")
            api = keeper_api_module()
            folder_module = commander_module("keepercommander.commands.folder")
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="FolderAddCommand",
                exc=exc,
                reason=f"cannot create shared folder: keepercommander unavailable: {exc.reason}",
                next_action=_INSTALL_COMMANDER_NEXT_ACTION,
            ) from exc

        command_cls = getattr(folder_module, "FolderAddCommand", None) or getattr(
            folder_module,
            "FolderMakeCommand",
            None,
        )
        if command_cls is None:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="FolderMakeCommand",
                reason="Commander shared-folder create command is unavailable",
                resource_type=_VAULT_SHARED_FOLDER_RESOURCE_TYPE,
                next_action=(
                    "upgrade keepercommander to a version with "
                    "keepercommander.commands.folder.FolderMakeCommand"
                ),
            )

        def _run_add() -> Any:
            params = self._get_keeper_params()
            api.sync_down(params)
            old_current = getattr(params, "current_folder", None)
            had_current = hasattr(params, "current_folder")
            target_current = self._vault_shared_folder_create_parent(params)
            params.current_folder = target_current
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            try:
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    uid = command_cls().execute(
                        params,
                        folder=title,
                        shared_folder=True,
                        user_folder=False,
                        grant=False,
                        manage_records=manage_records,
                        manage_users=manage_users,
                        can_edit=False,
                        can_share=False,
                    )
            finally:
                if had_current:
                    params.current_folder = old_current
                elif hasattr(params, "current_folder"):
                    delattr(params, "current_folder")
            api.sync_down(params)
            return uid

        @translates_commander_errors(
            action_name="vault_add_shared_folder",
            command="folder-add",
            next_action="verify shared-folder create permission and Commander folder cache, then retry",
        )
        def _execute_add() -> Any:
            return self._with_keeper_session_refresh(_run_add)

        uid = _execute_add()

        uid_str = ""
        if isinstance(uid, str):
            uid_str = uid.strip()
        elif isinstance(uid, bytes):
            uid_str = uid.decode("utf-8", errors="replace").strip()
        elif uid is not None:
            uid_str = str(uid).strip()
        if not uid_str:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="FolderAddCommand",
                reason="Commander shared-folder create did not return a folder UID",
                resource_type=_VAULT_SHARED_FOLDER_RESOURCE_TYPE,
                next_action="inspect Commander folder-add/mkdir output and retry",
            )
        return uid_str

    def vault_shared_folder_create_parent(self, params: Any) -> str:
        """Return a user/root folder parent for a new shared folder.

        keeper-vault L1 uses ``folder_uid`` as the record scope, normally a
        shared folder. Commander refuses nested shared folders, so create at
        root unless the configured scope is visibly a user/root folder.
        """
        folder_uid = self._get_folder_uid()
        if not folder_uid:
            return ""
        folder_cache = getattr(params, "folder_cache", None)
        if not isinstance(folder_cache, Mapping):
            return ""
        folder = folder_cache.get(folder_uid)
        if folder is None:
            return ""
        folder_type = getattr(folder, "type", None)
        if folder_type is None and isinstance(folder, Mapping):
            folder_type = folder.get("type")
        if folder_type in {"shared_folder", "shared_folder_folder"}:
            return ""
        return folder_uid

    def vault_apply_shared_folder_membership_update(
        self,
        keeper_uid: str,
        *,
        before_members: Any,
        after_members: Any,
    ) -> dict[str, int]:
        if not isinstance(after_members, list):
            return {"members_granted": 0, "members_removed": 0}
        before_by_email = self._shared_folder_members_by_email(before_members)
        after_by_email = self._shared_folder_members_by_email(after_members)
        granted = 0
        removed = 0
        for key in sorted(set(before_by_email) - set(after_by_email)):
            self._revoke_folder_grantee(
                shared_folder_uid=keeper_uid,
                grantee_kind="user",
                identifier=before_by_email[key]["email"],
            )
            removed += 1
        for key in sorted(after_by_email):
            desired = after_by_email[key]
            if before_by_email.get(key) == desired:
                continue
            manage_records, manage_users = self._shared_folder_role_permissions(
                desired["permission"]
            )
            self._share_folder_to_grantee(
                shared_folder_uid=keeper_uid,
                grantee_kind="user",
                identifier=desired["email"],
                manage_records=manage_records,
                manage_users=manage_users,
            )
            granted += 1
        return {"members_granted": granted, "members_removed": removed}

    def vault_apply_shared_folder_permissions_update(
        self,
        keeper_uid: str,
        permissions: Any,
    ) -> bool:
        if not isinstance(permissions, Mapping):
            return False
        manage_records, manage_users = self._shared_folder_permissions(permissions)
        self._share_folder_to_grantee(
            shared_folder_uid=keeper_uid,
            grantee_kind="default",
            manage_records=manage_records,
            manage_users=manage_users,
        )
        return True

    def discover_marker_records(self) -> list[LiveRecord]:
        folder_uid = self._get_folder_uid()
        if not folder_uid:
            return []
        payload = self._run_cmd(["ls", folder_uid, "--format", "json"])
        entries = _load_json(payload, command="ls --format json")
        if not isinstance(entries, list):
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="ls --format json",
                reason="Commander returned non-array JSON from `ls --format json`",
                next_action=(
                    "upgrade Commander to >= 18.0 or verify the vault folder UID is correct"
                ),
            )
        records: list[LiveRecord] = []
        for entry in entries:
            if not isinstance(entry, dict) or entry.get("type") != "record":
                continue
            keeper_uid = entry.get("uid")
            if not keeper_uid:
                continue
            item_payload = self._run_cmd(["get", str(keeper_uid), "--format", "json"])
            item = _load_json(item_payload, command="get --format json")
            if not isinstance(item, dict):
                continue
            record = _record_from_get(item, listing_entry={**entry, "folder_uid": folder_uid})
            if record is not None and record.marker:
                records.append(record)
        return records

    def vault_apply_keeper_fill_create(self, after: dict[str, Any]) -> str:
        """Reject keeper_fill create: no Commander verb writes the keeper_fill record-type yet.

        Keeper Commander 17.2.x exposes ``record-add`` only for typed records; the
        ``keeper_fill`` block has no analogous create verb. The schema-honesty
        slice routes the change here rather than silently dropping it through the
        login-record path. See audit `notes/keeper-manifest-improvement-audit.md` F2;
        schema marker for ``keeper_fill`` flipped to ``scaffold-only`` in the same
        slice. Raise rather than fake support.
        """
        del after  # not used; retained so the signature matches the call site
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            reason=(
                "keeper_fill create has no Commander writer in the pinned upstream "
                "(17.2.x); manifest declares a keeper_fill block but apply cannot "
                "land it without a tenant-side verb."
            ),
            next_action=(
                "remove the keeper_fill block from the manifest, or wait for the "
                "Commander team to publish a typed keeper_fill writer; track via "
                "schema status `scaffold-only`."
            ),
        )

    def vault_apply_keeper_fill_update(self, keeper_uid: str, patch: dict[str, Any]) -> None:
        """Reject keeper_fill update for the same reason as create (see above)."""
        del keeper_uid, patch
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            reason=(
                "keeper_fill update has no Commander writer in the pinned upstream "
                "(17.2.x); apply cannot land manifest drift onto the live keeper_fill "
                "record-type."
            ),
            next_action=(
                "remove the keeper_fill block from the manifest, or wait for upstream "
                "support; schema status is `scaffold-only`."
            ),
        )

    def vault_apply_record_type_reject(self) -> None:
        """Reject record_type create/update: no Commander writer for type definitions."""
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            reason=(
                "no Commander writer for record_type definitions in the pinned upstream "
                "(17.2.x); plan can surface `record_types[]` but apply cannot land them in-vault."
            ),
            next_action=(
                "treat `record_types` as preview-gated (schema status `preview-gated`); use "
                "plan/mock/discovery only until an upstream record-type apply verb exists."
            ),
            resource_type="record_type",
        )

    def vault_apply_login_body_update(self, keeper_uid: str, patch: dict[str, Any]) -> None:
        """Push manifest field drift onto an existing v3 ``login`` via RecordEditCommand."""
        if not patch:
            return
        try:
            # Probe the parent package first: the historical code used
            # ``from keepercommander import api`` whose failure mode keyed
            # off the top-level package import.
            commander_module("keepercommander")
            api = keeper_api_module()
            record_edit_command_cls = record_edit_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="RecordEditCommand",
                exc=exc,
                reason=f"cannot update vault record body: keepercommander unavailable: {exc.reason}",
                next_action=_INSTALL_COMMANDER_NEXT_ACTION,
            ) from exc

        known_secrets: set[str] = extract_structured_secrets(patch)

        def run_edit() -> None:
            params = self._get_keeper_params()
            api.sync_down(params)
            cache = getattr(params, "record_cache", None) or {}
            if keeper_uid not in cache:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="RecordEditCommand",
                    reason=f"vault update: record {keeper_uid} not found in Commander cache after sync",
                    next_action="confirm the record uid and folder scope, then retry",
                )
            rec = cache[keeper_uid]
            version = int(rec.get("version") or 0)
            # Commander ``RecordEditCommand`` only accepts ``rv == 3`` for the
            # ``--data`` JSON path we use (see keepercommander ``recordv3.py``).
            if version != 3:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="RecordEditCommand",
                    reason=(
                        f"vault update: record {keeper_uid} must be record version 3 for JSON edit "
                        f"(got version={version})"
                    ),
                    next_action="use v3 typed records in the scoped folder for keeper-vault",
                )
            raw = rec.get("data_unencrypted")
            if raw is None:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="RecordEditCommand",
                    reason=f"vault update: record {keeper_uid} has no decrypted data in cache",
                    next_action="retry after a successful Commander sync_down",
                )
            raw_str = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
            existing = json.loads(raw_str or "{}")
            known_secrets.update(extract_structured_secrets(existing))
            merged = self._patch_login_record_data(existing, patch)
            known_secrets.update(extract_structured_secrets(merged))
            if merged == existing:
                return
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            return_result: dict[str, Any] = {}
            with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                record_edit_command_cls().execute(
                    params,
                    record=keeper_uid,
                    data=json.dumps(merged),
                    return_result=return_result,
                )
            if not return_result.get("update_record_v3"):
                err_tail = redact_command_output(
                    None,
                    (buf_err.getvalue() or "").strip(),
                    extra_secrets=known_secrets,
                )
                reason = (
                    "vault update: RecordEditCommand returned without applying a v3 update "
                    "(Commander may have logged an error and exited)"
                )
                if err_tail:
                    reason = f"{reason}; stderr: {err_tail[:800]}"
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="RecordEditCommand",
                    reason=reason,
                    next_action=(
                        "inspect Commander stderr for edit validation errors; "
                        "confirm record type, v3 JSON shape, and account record-types policy, then retry"
                    ),
                )

        try:
            self._with_keeper_session_refresh(run_edit)
        except CapabilityError:
            raise
        except Exception as exc:
            clean_msg = redact_command_output(None, str(exc), extra_secrets=known_secrets)
            raise CapabilityError.from_command(
                action="vault_apply_login_body_update",
                command="record-update",
                exc=exc,
                reason=f"vault_apply_login_body_update failed: {type(exc).__name__}: {clean_msg}",
                next_action="inspect Commander stderr/stdout and the manifest patch fields, then retry",
            ) from exc

    def vault_add_login_record(self, after: dict[str, Any]) -> str:
        """Create a vault typed record in the configured shared folder (in-process)."""
        try:
            record_add_command_cls = record_add_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="RecordAddCommand",
                exc=exc,
                reason=f"cannot create vault record: keepercommander unavailable: {exc.reason}",
                next_action=_INSTALL_COMMANDER_NEXT_ACTION,
            ) from exc

        record_data: dict[str, Any] = {
            "type": commander_vault_record_type(after.get("type") or "login"),
            "title": str(after.get("title") or ""),
            "fields": list(after.get("fields") or []),
            "custom": list(after.get("custom") or []),
        }
        notes = after.get("notes")
        if isinstance(notes, str) and notes.strip():
            record_data["notes"] = notes
        known_secrets = extract_structured_secrets(after) | extract_structured_secrets(record_data)

        def _run_add() -> Any:
            params = self._get_keeper_params()
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                return record_add_command_cls().execute(
                    params,
                    data=json.dumps(record_data),
                    force=False,
                    folder=self._get_folder_uid(),
                    attach=[],
                    labels=after.get("labels"),
                )

        try:
            uid = self._with_keeper_session_refresh(_run_add)
        except CapabilityError:
            raise
        except Exception as exc:
            clean_msg = redact_command_output(None, str(exc), extra_secrets=known_secrets)
            raise CapabilityError.from_command(
                action="vault_add_login_record",
                command="record-add",
                exc=exc,
                reason=f"vault_add_login_record failed: {type(exc).__name__}: {clean_msg}",
                next_action="verify folder permissions and login session, then retry",
            ) from exc

        uid_str = ""
        if isinstance(uid, str):
            uid_str = uid.strip()
        elif isinstance(uid, bytes):
            uid_str = uid.decode("utf-8", errors="replace").strip()
        elif uid is not None:
            uid_str = str(uid).strip()
        if not uid_str:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="RecordAddCommand",
                reason="Commander record-add did not return a record UID",
                next_action="verify keepercommander record-add for typed records in shared folders",
            )
        return uid_str

    def apply_rotation_settings(
        self,
        plan: Plan,
        live_records: list[LiveRecord],
    ) -> list[ApplyOutcome]:
        if not self._rotation_apply_is_enabled():
            return []
        try:
            argvs = build_pam_rotation_edit_argvs(
                self._get_manifest_source(),
                plan=plan,
                live_records=live_records,
            )
        except ValueError as exc:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                exc=exc,
                reason=f"cannot apply resources[].users[].rotation_settings: {exc}",
                next_action=(
                    "confirm pam project import/extend created the nested pamUser, "
                    "parent resource, admin user, and PAM configuration; then rerun plan/apply"
                ),
            ) from exc

        live_by_uid = {record.keeper_uid: record for record in live_records}
        outcomes: list[ApplyOutcome] = []
        for argv in argvs:
            self._run_cmd(argv)
            record_uid = _argv_value(argv, "--record") or ""
            live = live_by_uid.get(record_uid)
            uid_ref = _non_empty_str((live.marker or {}).get("uid_ref")) if live else ""
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid_ref or "",
                    keeper_uid=record_uid,
                    action="rotation",
                    details={"command": argv},
                )
            )
        return outcomes

    def apply_rotation_scripts(
        self,
        live_records: list[LiveRecord],
    ) -> list[ApplyOutcome]:
        """Apply ``rotation_scripts`` attachments for nested pamUser records.

        Calls ``pam rotation script add <user-uid> --script-uid <script_uid>``
        for every entry.  Readback is unavailable in Commander 17.x so the
        attachment is unconditional (idempotent on the Commander side).
        """
        source = self._get_manifest_source()
        live_by_title: dict[tuple[str, str], LiveRecord] = {
            (r.resource_type, str((r.marker or {}).get("title") or "")): r for r in live_records
        }
        outcomes: list[ApplyOutcome] = []
        for resource in source.get("resources") or []:
            if not isinstance(resource, dict):
                continue
            for user in resource.get("users") or []:
                if not isinstance(user, dict):
                    continue
                if user.get("type") != "pamUser":
                    continue
                scripts = user.get("rotation_scripts") or []
                if not scripts:
                    continue
                # Resolve user UID from live records
                user_uid_ref = _non_empty_str(user.get("uid_ref"))
                user_title = _non_empty_str(user.get("title")) or ""
                live = None
                if user_uid_ref:
                    live = next(
                        (
                            r
                            for r in live_records
                            if (r.marker or {}).get("uid_ref") == user_uid_ref
                        ),
                        None,
                    )
                if live is None:
                    live = live_by_title.get(("pamUser", user_title))
                if live is None or not live.keeper_uid:
                    raise CapabilityError.from_command(
                        family="keeper-vault.v1",
                        reason=(
                            f"rotation_scripts: cannot resolve pamUser '{user_title}' "
                            "to a live Keeper UID - run plan/import first"
                        ),
                        uid_ref=user_uid_ref or "",
                        resource_type="pamUser",
                        next_action=(
                            "ensure the pamUser exists in the vault before applying "
                            "rotation_scripts"
                        ),
                    )
                user_uid = live.keeper_uid
                for script_entry in scripts:
                    script_uid = (
                        script_entry.get("script_uid")
                        if isinstance(script_entry, dict)
                        else getattr(script_entry, "script_uid", None)
                    )
                    if not script_uid:
                        continue
                    argv = [
                        "pam",
                        "rotation",
                        "script",
                        "add",
                        user_uid,
                        "--script-uid",
                        script_uid,
                    ]
                    self._run_cmd(argv)
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=user_uid_ref or "",
                            keeper_uid=user_uid,
                            action="rotation_script",
                            details={"command": argv, "script_uid": script_uid},
                        )
                    )
        return outcomes

    def apply_resource_attachments(
        self,
        _live_records: list[LiveRecord],
    ) -> list[ApplyOutcome]:
        """Upload ``resources[].attachments`` paths via Commander ``upload-attachment``."""

        source = self._get_manifest_source()
        if not any(
            isinstance(r, dict)
            and r.get("type") in _RESOURCE_ATTACHMENT_RESOURCE_TYPES
            and (r.get("attachments") or [])
            for r in (source.get("resources") or [])
        ):
            return []

        try:
            live_records = self._discover()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                exc=exc,
                reason=f"attachments: discover() refresh failed: {exc.reason}",
                next_action=exc.next_action,
                context={**exc.context},
            ) from exc

        outcomes: list[ApplyOutcome] = []
        live_by_uid_ref: dict[str, LiveRecord] = {}
        live_by_title: dict[tuple[str, str], LiveRecord] = {}
        for record in live_records:
            ref = _non_empty_str((record.marker or {}).get("uid_ref"))
            if ref:
                live_by_uid_ref[ref] = record
            rt = record.resource_type or ""
            title = str(record.title or "").strip()
            if rt and title:
                live_by_title[(rt, title)] = record

        for resource in source.get("resources") or []:
            if not isinstance(resource, dict):
                continue
            rtype = resource.get("type")
            if rtype not in _RESOURCE_ATTACHMENT_RESOURCE_TYPES:
                continue
            paths = resource.get("attachments") or []
            if not paths:
                continue
            uid_ref = _non_empty_str(resource.get("uid_ref")) or ""
            title_res = str(resource.get("title") or "").strip()
            live: LiveRecord | None = None
            if uid_ref:
                live = live_by_uid_ref.get(uid_ref)
            if live is None and isinstance(rtype, str) and title_res:
                live = live_by_title.get((rtype, title_res))
            if live is None or not live.keeper_uid:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason=(
                        f"attachments: cannot resolve {rtype!r} uid_ref={uid_ref!r} "
                        f"title={title_res!r} to a live Keeper UID - run plan/import first"
                    ),
                    uid_ref=uid_ref,
                    resource_type=str(rtype),
                    next_action=(
                        "ensure the resource exists in the vault before uploading attachments"
                    ),
                )
            keeper_uid = live.keeper_uid
            for raw_path in paths:
                if not isinstance(raw_path, str) or not raw_path.strip():
                    continue
                try:
                    file_path = str(
                        confined_path(raw_path.strip(), Path.cwd(), label="attachment path")
                    )
                except ValueError as exc:
                    raise CapabilityError.from_command(
                        family="keeper-vault.v1",
                        reason=str(exc),
                        uid_ref=uid_ref,
                        resource_type=str(rtype),
                        next_action="use a relative attachment path inside the manifest workspace",
                    ) from exc
                if not os.path.isfile(file_path):
                    raise CapabilityError.from_command(
                        family="keeper-vault.v1",
                        reason=f"attachments: file missing on disk: {file_path!r}",
                        uid_ref=uid_ref,
                        resource_type=str(rtype),
                        next_action="ensure attachment paths exist before apply",
                    )
                argv = ["upload-attachment", keeper_uid, "--file", file_path]
                self._run_cmd(argv)
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid_ref,
                        keeper_uid=keeper_uid,
                        action="attachment",
                        details={
                            "command": argv,
                            "file": os.path.basename(file_path),
                        },
                    )
                )
        return outcomes

    def apply_pam_user_saas_plugins(
        self,
        plan: Plan,
        live_records: list[LiveRecord],
    ) -> list[ApplyOutcome]:
        """Apply ``resources[].users[].saas_plugins`` via Commander ``pam action saas``."""

        source = self._get_manifest_source()
        outcomes: list[ApplyOutcome] = []

        for uid_ref_val, user_uid, argv in build_pam_user_saas_plugin_set_entries(
            source, live_records
        ):
            if argv[:4] == ["pam", "action", "saas", "set"]:
                kwargs = {
                    "user_uid": argv[argv.index("--user-uid") + 1],
                    "config_record_uid": argv[argv.index("--config-record-uid") + 1],
                }
                self._ensure_keepercommander_version_for_apply()
                try:
                    saas_set_command_cls = pam_action_saas_set_command_class()
                except CapabilityError as exc:
                    raise CapabilityError.from_command(
                        family="keeper-vault.v1",
                        command="PAMActionSaasSetCommand",
                        exc=exc,
                        reason=f"Commander PAMActionSaasSetCommand is unavailable: {exc.reason}",
                        uid_ref=uid_ref_val,
                        resource_type="pamUser",
                        next_action=(
                            "upgrade keepercommander to a build with "
                            "keepercommander.commands.pam_saas.set.PAMActionSaasSetCommand"
                        ),
                    ) from exc

                def _run_set(
                    kwargs: Any = kwargs, saas_set_command_cls: Any = saas_set_command_cls
                ) -> Any:
                    return saas_set_command_cls().execute(self._get_keeper_params(), **kwargs)

                try:
                    self._with_keeper_session_refresh(_run_set)
                except CapabilityError:
                    raise
                except Exception as exc:
                    raise CapabilityError.from_command(
                        family="pamUser",
                        command="pam action saas set",
                        exc=exc,
                        reason=f"pamUser saas_plugins set failed: {type(exc).__name__}: {exc}",
                        uid_ref=uid_ref_val,
                        next_action=(
                            "verify pamUser + SaaS config record UIDs and Commander session permissions"
                        ),
                    ) from exc
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid_ref_val,
                        keeper_uid=user_uid,
                        action="saas_plugin_set",
                        details={"command": argv, "kwargs": kwargs},
                    )
                )
            elif argv[:3] == ["pam", "saas", "set"]:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="pam action saas set",
                    reason=(
                        "pamUser saas_plugins without config_record_uid is not supported for live Commander "
                        "apply (inline plugin_name/config only)"
                    ),
                    uid_ref=uid_ref_val,
                    resource_type="pamUser",
                    next_action=(
                        "set config_record_uid on each saas_plugins[] entry to the vault UID of the "
                        "saasConfiguration/login row, or manage bindings via keeper-saas-rotation.v1"
                    ),
                )

        for uid_ref_val, argv in build_pam_user_saas_plugin_remove_argvs(
            plan, source, live_records
        ):
            kwargs = {
                "user_uid": argv[argv.index("--user-uid") + 1],
                "resource_uid": argv[argv.index("--resource-uid") + 1],
            }
            self._ensure_keepercommander_version_for_apply()
            try:
                saas_remove_command_cls = pam_action_saas_remove_command_class()
            except CapabilityError as exc:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="PAMActionSaasRemoveCommand",
                    exc=exc,
                    reason=f"Commander PAMActionSaasRemoveCommand is unavailable: {exc.reason}",
                    uid_ref=uid_ref_val,
                    resource_type="pamUser",
                    next_action=(
                        "upgrade keepercommander to a build with "
                        "keepercommander.commands.pam_saas.remove.PAMActionSaasRemoveCommand"
                    ),
                ) from exc

            def _run_remove(
                kwargs: Any = kwargs, saas_remove_command_cls: Any = saas_remove_command_cls
            ) -> Any:
                return saas_remove_command_cls().execute(self._get_keeper_params(), **kwargs)

            try:
                self._with_keeper_session_refresh(_run_remove)
            except CapabilityError:
                raise
            except Exception as exc:
                raise CapabilityError.from_command(
                    family="pamUser",
                    command="pam action saas remove",
                    exc=exc,
                    reason=f"pamUser saas_plugins remove failed: {type(exc).__name__}: {exc}",
                    uid_ref=uid_ref_val,
                    next_action=(
                        "verify pamUser, parent resource UIDs, and Commander session permissions"
                    ),
                ) from exc
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid_ref_val,
                    keeper_uid=kwargs["user_uid"],
                    action="saas_plugin_remove",
                    details={"command": argv, "kwargs": kwargs},
                )
            )

        return outcomes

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
        if not folder_uids:
            # Empty-state bootstrap: on a fresh MC neither the env var nor the
            # legacy PAM-Environments scaffold gives us a folder. Fall back to
            # discovering or auto-creating the operator-side project folder by
            # name (default ``keeper-manifest``); see
            # ``ensure_operator_project_folder`` for the WARN log contract and
            # ``KEEPER_MANIFEST_PROJECT_FOLDER_NAME`` env override.
            auto_uid = self._ensure_operator_project_folder()
            if auto_uid:
                folder_uids.append(auto_uid)
        return folder_uids

    def ensure_operator_project_folder(self) -> str | None:
        """Discover or auto-create the operator-side project folder.

               Closes the empty-state bootstrap gap: vault, PAM, ai-token-broker, and
               workflow providers used to hard-fail when neither ``--folder-uid`` nor
               ``KEEPER_DECLARATIVE_FOLDER`` was set. They now look up a configurable
               folder by name at vault root and auto-create it on first apply when
               missing.

               Behaviour:

               - If the provider ``_folder_uid`` is already set (env var, constructor
                 arg, or a prior resolve), return it unchanged - no Commander I/O.
               - Else, look up the folder named ``KEEPER_MANIFEST_PROJECT_FOLDER_NAME``
                 (default ``keeper-manifest``) at vault root via
                 ``_resolve_folder_uid_by_path``. If it resolves, cache and return
                 the UID; no mutation.
               - If it doesn't resolve, ``mkdir -uf`` the folder at vault root,
                 re-resolve to capture the new UID, log a WARN advising the operator
                 to pin the UID via ``KEEPER_DECLARATIVE_FOLDER`` (so subsequent
                 runs are stable and don't depend on name-lookup heuristics), and
                 return the new UID.

               The folder is created at vault root, NOT inside any managed company
        - it's the operator-side staging surface.
        """
        existing_uid = self._get_folder_uid()
        if existing_uid:
            return existing_uid

        name = os.environ.get("KEEPER_MANIFEST_PROJECT_FOLDER_NAME", "keeper-manifest")
        try:
            uid: str | None = self._resolve_folder_uid_by_path(name)
        except CapabilityError:
            uid = None

        if uid:
            self._set_folder_uid(uid)
            return uid

        # Auto-create at vault root. ``mkdir -uf`` is the user-folder variant
        # used elsewhere in this module; matches the existing folder helpers.
        self._run_cmd(["mkdir", "-uf", name])
        new_uid = self._resolve_folder_uid_by_path(name)
        self._set_folder_uid(new_uid)
        # WARN log contract - operators rely on this string to pin the UID:
        #   "keeper-manifest provider auto-created operator project folder
        #    '<name>' uid=<uid> (export KEEPER_DECLARATIVE_FOLDER=<uid> to pin)"
        # Pinning makes subsequent runs deterministic and avoids the name
        # lookup if the operator later renames the folder.
        LOGGER.warning(
            "keeper-manifest provider auto-created operator project folder "
            "'%s' uid=%s (export KEEPER_DECLARATIVE_FOLDER=%s to pin)",
            name,
            new_uid,
            new_uid,
        )
        return new_uid

    def ensure_folder_exists(self, path: str) -> None:
        parent_path = self._folder_parent_path(path)
        if parent_path:
            self._ensure_folder_exists(parent_path)
        try:
            self._run_cmd(["ls", "--format", "json", path])
        except CapabilityError:
            self._run_cmd(["mkdir", "-uf", path])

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
        return self._resolve_folder_uid_by_path(path)

    def create_shared_folder(
        self,
        *,
        path: str,
        manage_records: bool = True,
        manage_users: bool = True,
        can_edit: bool = True,
        can_share: bool = True,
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
        return self._resolve_folder_uid_by_path(path)

    def move_folder(self, *, source: str, destination: str, is_shared: bool = False) -> None:
        from keeper_manifest.providers.commander_version import supports_nsf_move

        if supports_nsf_move():
            self._run_cmd(["nsf-move", "--src", source, "--dst", destination])
        else:
            folder_flag = "--shared-folder" if is_shared else "--user-folder"
            self._run_cmd(["mv", folder_flag, source, destination])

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
        cmd = ["nsf-convert", "--force"]
        if folder_uid:
            cmd += ["--folder", str(folder_uid)]
        cmd += uids
        return self._run_cmd(cmd)

    def nsf_convert(
        self,
        record_uids: list[str],
        *,
        folder_uid: str | None = None,
    ) -> str:
        return self.convert_records_to_v3(record_uids, folder_uid=folder_uid)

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
                reason="nsf-convert-folder requires a Classic folder UID, title, or path",
                next_action="supply a Classic folder UID, title, or path to convert",
            )
        effective_force = (not dry_run and not retry) if force is None else bool(force)
        if retry and effective_force:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="nsf-convert-folder",
                reason="--retry cannot be combined with --force in nsf-convert-folder",
                next_action="run nsf-convert-folder with either --retry or --force, not both",
            )
        cmd = ["nsf-convert-folder"]
        if effective_force:
            cmd.append("--force")
        if dry_run:
            cmd.append("--dry-run")
        if retry:
            cmd.append("--retry")
        if folder_uid:
            cmd += ["--folder", str(folder_uid)]
        cmd.append(source_val)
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

    def _verify_folder_empty_before_delete(self, path_or_uid: str) -> None:
        """Ensure target folder exists in hydrated caches and has zero records/subfolders."""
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
            _ensure_vault_session_synced(params)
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

    def delete_folder(self, *, path_or_uid: str) -> None:
        self._verify_folder_empty_before_delete(path_or_uid)
        self._run_cmd(["rmdir", "-f", path_or_uid])

    def resolve_folder_uid_by_path(self, path: str) -> str:
        def resolve_once() -> str | None:
            from keeper_manifest.providers._commander_pace import (  # noqa: PLC0415
                sync_down_coalesced,
            )

            get_folder_uids = keeper_subfolder_module().get_folder_uids
            params = self._get_keeper_params()
            sync_down_coalesced(params)
            uids = sorted(uid for uid in get_folder_uids(params, path) if uid)
            return str(uids[0]) if uids else None

        try:
            uid = self._with_keeper_session_refresh(resolve_once)
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="ls --format json",
                exc=exc,
                reason=f"could not resolve folder path {path!r}: {type(exc).__name__}: {exc}",
                next_action="inspect the Commander folder tree and retry",
            ) from exc
        if uid:
            return uid
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            command="ls --format json",
            reason=f"Commander did not return folder UID for {path!r} after create",
            next_action="inspect `keeper ls -f --format json` and retry",
        )

    def ensure_shared_folder_exists(self, path: str) -> None:
        try:
            self._run_cmd(["ls", "--format", "json", path])
        except CapabilityError:
            self._run_cmd(
                [
                    "mkdir",
                    "-sf",
                    "--manage-users",
                    "--manage-records",
                    "--can-edit",
                    "--can-share",
                    path,
                ]
            )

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
        ``sync_down``. Falls back to :meth:`write_marker` for 0–1 items or when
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


__all__ = ["VaultHandler"]
