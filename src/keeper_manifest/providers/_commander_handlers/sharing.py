"""Handler for the ``keeper-vault-sharing.v1`` Commander resource family.

Holds the Commander-touching sharing logic previously carried by
``keeper_manifest.providers._commander_mixins.sharing._SharingMixin``. All
provider state and cross-method dispatch is constructor-injected as
callables so class- or instance-level monkeypatches on
``CommanderCliProvider`` keep working exactly as before the extraction.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any, Literal

from keeper_manifest.core.checkpoint import ApplyCheckpoint
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.outcome_helpers import conflict_outcome, noop_outcome, outcome
from keeper_manifest.core.planner import Plan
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
    ) -> None:
        self._run_cmd = run_cmd
        self._get_folder_uid = get_folder_uid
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
        self._tree_acl_index: dict[str, dict[str, Any]] | None = None
        self._tree_acl_index_attempted: bool = False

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
            return
        self._share_folder_to_grantee(**kwargs)

    def _route_revoke_folder_grantee(self, **kwargs: Any) -> None:
        if self._revoke_folder_grantee_route is not None:
            self._revoke_folder_grantee_route(**kwargs)
            return
        self._revoke_folder_grantee(**kwargs)

    def _route_share_record_to_shared_folder(self, **kwargs: Any) -> None:
        if self._share_record_to_shared_folder_route is not None:
            self._share_record_to_shared_folder_route(**kwargs)
            return
        self._share_record_to_shared_folder(**kwargs)

    def _route_set_shared_folder_default_record_share(self, **kwargs: Any) -> None:
        if self._set_shared_folder_default_record_share_route is not None:
            self._set_shared_folder_default_record_share_route(**kwargs)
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
        self._ensure_keepercommander_version_for_apply()
        self._sharing_sidecars_cache = None
        try:
            with commander_pace_scope(pace_sec=sharing_pace_sec()), self._batch_commands_scope():
                return self._route_apply_sharing_plan_paced(
                    plan, dry_run=dry_run, checkpoint=checkpoint
                )
        finally:
            self._sharing_sidecars_cache = None

    def _apply_sharing_plan_paced(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
        checkpoint: ApplyCheckpoint | None = None,
    ) -> list[ApplyOutcome]:
        folder_uid = self._get_folder_uid()
        if not folder_uid:
            try:
                self._ensure_operator_project_folder()
                folder_uid = self._get_folder_uid()
            except CapabilityError as exc:
                LOGGER.warning(
                    "sharing apply: operator project folder bootstrap failed: %s",
                    exc,
                )

        plan_resource_types = {change.resource_type for change in plan.ordered()} | {
            change.resource_type for change in plan.deletes
        }
        record_share_only = plan_resource_types.issubset({"sharing_record_share"})

        if not folder_uid:
            if not record_share_only:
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
                if checkpoint and ck_uid:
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
                if checkpoint and ck_uid:
                    checkpoint.mark_applied(ck_uid, "update")

        for change in _sharing_delete_order(plan.deletes):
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
            if checkpoint and ck_uid:
                checkpoint.mark_applied(ck_uid, "delete")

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
            keeper_uid = self._create_shared_folder(
                path=path,
                manage_records=_payload_bool(payload, "default_manage_records", True),
                manage_users=_payload_bool(payload, "default_manage_users", True),
                can_edit=_payload_bool(payload, "default_can_edit", True),
                can_share=_payload_bool(payload, "default_can_share", True),
            )
            payload["keeper_uid"] = keeper_uid
            payload.setdefault("name", payload.get("path"))
        elif resource_type == "sharing_share_folder":
            self._route_sharing_apply_share_folder_acl(payload, change=change)
            keeper_uid = (
                str(payload.get("keeper_uid"))
                if payload.get("keeper_uid")
                else f"{payload.get('shared_folder_uid_ref')}:{change.uid_ref or change.title}"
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
        sidecar = self._route_sharing_sidecar_for(change.uid_ref, change.resource_type)
        payload = dict(sidecar.payload if sidecar is not None else change.before or {})
        if change.resource_type == "sharing_share_folder":
            self._sharing_revoke_share_folder_acl(payload, change=change)
        elif change.resource_type == "sharing_record_share":
            self._sharing_revoke_record_share(payload, change=change)
        elif change.resource_type in {"sharing_folder", "sharing_shared_folder"}:
            path_or_uid = str(payload.get("keeper_uid") or change.keeper_uid or payload.get("path"))
            if path_or_uid:
                self._delete_folder(path_or_uid=path_or_uid)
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
        if change.kind is ChangeKind.UPDATE:
            sidecar = self._route_sharing_sidecar_for(change.uid_ref, change.resource_type)
            if sidecar is not None:
                merged = dict(sidecar.payload)
                merged.update(payload)
                payload = merged
        return payload

    def _sharing_marker_for_change(self, change: Change, payload: dict[str, Any]) -> dict[str, Any]:
        raw_marker = payload.get("marker")
        if isinstance(raw_marker, dict):
            return dict(raw_marker)
        return encode_marker(
            uid_ref=change.uid_ref or change.title,
            manifest=change.manifest_name or "vault-sharing",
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
                if not _sharing_missing_folder_error(exc):
                    raise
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
            rows = self._route_discover_sharing_sidecars()
            if sharing_discover_acl_enabled():
                rows.extend(self._route_discover_share_folder_acl_rows(rows))
            return rows

    def _discover_share_folder_acl_rows(self, sidecars: list[LiveRecord]) -> list[LiveRecord]:
        """Synthesize ``sharing_share_folder`` rows from live shared-folder ACLs."""
        from keeper_manifest.core.sharing_diff import (  # noqa: PLC0415
            _normalize_expires_at,
            _share_folder_key,
        )

        existing_keys: set[tuple[str, str, str]] = set()
        for row in sidecars:
            if row.resource_type != "sharing_share_folder":
                continue
            payload = dict(row.payload)
            try:
                existing_keys.add(_share_folder_key(payload))
            except ValueError:
                continue

        acl_rows: list[LiveRecord] = []
        for row in sidecars:
            if row.resource_type != "sharing_shared_folder":
                continue
            marker = row.marker or {}
            sf_uid_ref = str(marker.get("uid_ref") or row.payload.get("uid_ref") or "")
            if not sf_uid_ref:
                continue
            shared_folder_uid_ref = f"keeper-vault-sharing:shared_folders:{sf_uid_ref}"
            try:
                acl = self._route_discover_shared_folder_acl(shared_folder_uid=str(row.keeper_uid))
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
                            manifest=str(marker.get("manifest") or "vault-sharing"),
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

    def _discover_shared_folder_acl(self, *, shared_folder_uid: str) -> dict[str, Any]:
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
        self._route_sharing_delete_sidecar(
            str(marker.get("uid_ref") or ""),
            str(marker.get("resource_type") or ""),
        )
        payload_for_record = dict(payload)
        payload_for_record.pop("marker", None)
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
        cache = self._sharing_sidecars_cache
        if cache is not None:
            new_sidecar = LiveRecord(
                keeper_uid=sidecar_uid,
                title=sidecar_title,
                resource_type=str(marker.get("resource_type")),
                folder_uid=folder_uid,
                payload={_SHARING_PAYLOAD_FIELD_LABEL: [payload_json]},
                marker=marker,
            )
            cache.append(new_sidecar)
        return sidecar_uid

    def _sharing_delete_sidecar(self, uid_ref: str | None, resource_type: str | None) -> None:
        if not uid_ref or not resource_type:
            return
        sidecars = self._route_discover_sharing_sidecars_cached()
        for sidecar in list(sidecars):
            marker = sidecar.marker or {}
            if marker.get("uid_ref") != uid_ref or marker.get("resource_type") != resource_type:
                continue
            sidecar_uid = str(sidecar.payload.get("_sidecar_uid") or "")
            if sidecar_uid:
                self._run_cmd(["rm", "--force", sidecar_uid])
                sidecars.remove(sidecar)
            return

    def _sharing_sidecar_for(
        self,
        uid_ref: str | None,
        resource_type: str | None,
    ) -> LiveRecord | None:
        if not uid_ref or not resource_type:
            return None
        for sidecar in self._route_discover_sharing_sidecars_cached():
            marker = sidecar.marker or {}
            if marker.get("uid_ref") == uid_ref and marker.get("resource_type") == resource_type:
                return sidecar
        return None

    # ------------------------------------------------------------------
    # Ref resolution
    # ------------------------------------------------------------------

    def _sharing_resolve_ref(self, ref: str, *, expected_resource_type: str) -> str:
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
        uid_ref = _sharing_uid_ref_from_ref(ref)
        for record in self._discover_marker_records():
            marker = record.marker or {}
            if marker.get("uid_ref") == uid_ref and marker.get("resource_type") == "login":
                return record.keeper_uid
        raise CapabilityError.from_command(
            family="keeper-vault-sharing.v1",
            reason=f"could not resolve record ref {ref} from scoped marker records",
            uid_ref=uid_ref,
            resource_type="sharing_record_share",
            next_action="create the keeper-vault record in the same declarative scope first",
        )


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
    return ref.rsplit(":", 1)[-1]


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
