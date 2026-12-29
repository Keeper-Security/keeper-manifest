"""Scope, planning, and validation mixin for SharingHandler."""

from __future__ import annotations

import copy
import os
from collections.abc import Mapping
from dataclasses import fields, replace
from pathlib import Path
from typing import Any

from keeper_manifest.core.checkpoint import ApplyCheckpoint
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.metadata import (
    MARKER_VERSION,
    is_accepted_manager,
)
from keeper_manifest.core.outcome_helpers import conflict_outcome, noop_outcome, outcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.provider_helpers import (
    _pilot_row,
    _pilot_session,
)
from keeper_manifest.providers._commander_cli_helpers import _load_json
from keeper_manifest.providers._commander_handlers._sharing_helpers import (
    _SHARED_FOLDER_DEFAULT_SPECS,
    _payload_expiration_argv,
    _require_payload_str,
    _sharing_delete_order,
    _sharing_grantee,
    _SharingExecutionChange,
)
from keeper_manifest.providers._commander_pace import (
    commander_pace_scope,
    sharing_pace_sec,
)
from keeper_manifest.providers._gateway.sharing_effects import (
    read_sharing_object_json as _gw_read_sharing_object_json,
)
from keeper_manifest.providers.commander_cli import (
    LOGGER,
    _checkpoint_uid,
)


class _SharingScopeMixin:
    """Scope, planning, and validation methods for SharingHandler."""

    __dict__: Any
    _batch_commands_scope: Any
    _ensure_keepercommander_version_for_apply: Any
    _ensure_operator_project_folder: Any
    _get_folder_uid: Any
    _journal_manifest_name: Any
    _journal_preobserve: Any
    _journal_prior: Any
    _observe_journal_row: Any
    _route_apply_sharing_plan_paced: Any
    _route_sharing_apply_create_or_update: Any
    _route_sharing_apply_delete: Any
    _run_cmd: Any
    _sharing_marker_for_change: Any
    _sharing_sidecars_cache: Any
    _state_owner: Any
    _require_native_sharing_owner: Any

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
                    self._resolve_existing_operator_project_folder_readonly(session=session)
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
                    self._ensure_operator_project_folder(live=True)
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
                        self._ensure_operator_project_folder(live=True)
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
                        "pass --folder-uid or set KEEPER_DECLARATIVE_FOLDER=<uid>; "
                        "run `plan` first to see the folder UID it resolves"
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

    def _owns_sharing_row(
        self, row: Any, change: Any, *, require_native_owner: bool = True
    ) -> bool:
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
        if require_native_owner and row.resource_type in {
            "sharing_folder",
            "sharing_shared_folder",
        }:
            try:
                self._require_native_sharing_owner(str(target), row.resource_type)
            except CapabilityError:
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
        """Return the pinned working folder for a live UPDATE/DELETE.

        A live change never picks its folder by name, so without a pinned UID this refuses.
        """
        existing_uid = self._get_folder_uid()
        if existing_uid:
            return existing_uid
        raise CapabilityError(
            reason="update/delete refuses to choose a working folder by name; no folder UID is pinned",
            next_action=(
                "run `plan` to see the folder UID it resolves, then set "
                "KEEPER_DECLARATIVE_FOLDER=<uid> or pass --folder-uid"
            ),
        )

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
            _gw_read_sharing_object_json(self._run_cmd, keeper_uid),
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
