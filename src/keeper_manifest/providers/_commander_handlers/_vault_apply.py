"""Apply mixin for VaultHandler (plan application & shared folder management)."""

from __future__ import annotations

import contextlib
import io
import json
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.checkpoint import ApplyCheckpoint
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import (
    CapabilityError,
    OwnershipError,
)
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.outcome_helpers import (
    noop_outcome,
    outcome,
    reason_conflict_outcome,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.provider_helpers import (
    _pilot_observation,
    _pilot_row,
    _pilot_session,
)
from keeper_manifest.providers._commander_facade import (
    commander_module,
    keeper_api_module,
)
from keeper_manifest.providers._gateway.authority import IntentAuthorityIssuer
from keeper_manifest.providers._gateway.executor import execute_sealed_operation
from keeper_manifest.providers._gateway.operations import (
    VaultFolderCreateIntent,
    VaultFolderCreateReadbackSnapshot,
)
from keeper_manifest.providers._gateway.scope import (
    startup_scope_from_params,
)
from keeper_manifest.providers._gateway.vault_effects import (
    run_typed_vault_mutation_cmd as _gw_run_typed_vault_mutation_cmd,
)
from keeper_manifest.providers._write_leases import (
    acquire_create_lease,
    acquire_write_lease,
)
from keeper_manifest.providers.commander_cli import (
    _VAULT_SHARED_FOLDER_RESOURCE_TYPE,
    LOGGER,
    _checkpoint_uid,
    _is_keeper_fill_change,
)

_INSTALL_COMMANDER_NEXT_ACTION = (
    "install Commander Python package in the same interpreter as the SDK"
)


class _VaultApplyMixin:
    """Plan application and shared folder management methods for VaultHandler."""

    _delete_folder: Any
    _detect_unsupported_capabilities: Any
    _ensure_keepercommander_version_for_apply: Any
    _ensure_operator_project_folder: Any
    _get_folder_uid: Any
    _get_keeper_params: Any
    _get_manifest_source: Any
    _journal_allow_delete: Any
    _journal_manifest_name: Any
    _journal_prior: Any
    _journal_shared_folder_parent: Any
    _journal_shared_folder_uids: Any
    _revoke_folder_grantee: Any
    _rotation_apply_is_enabled: Any
    _require_vault_record_owner: Any
    _vault_record_owner_verified: Any
    _run_cmd: Any
    _share_folder_to_grantee: Any
    _shared_folder_members_by_email: Any
    _shared_folder_permissions: Any
    _shared_folder_removed_member_count: Any
    _shared_folder_role_permissions: Any
    _utc_timestamp: Any
    _vault_add_login_record: Any
    _vault_add_shared_folder: Any
    _vault_apply_keeper_fill_create: Any
    _vault_apply_keeper_fill_update: Any
    _vault_apply_login_body_update: Any
    vault_apply_login_body_update: Any
    _vault_apply_record_type_reject: Any
    _vault_apply_shared_folder_membership_update: Any
    _vault_apply_shared_folder_permissions_update: Any
    _vault_guard_shared_folder_membership_removals: Any
    _vault_shared_folder_create_parent: Any
    _verify_folder_empty_before_delete: Any
    _with_keeper_session_refresh: Any
    _write_marker: Any
    _reject_vault_delete_in_service_mode: Any
    vault_delete_record: Any
    discover_marker_records: Any

    def _hydrate_property_groups_from_manifest(
        self,
        change: Change,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Hydrate redacted ``property_groups`` from the manifest source without mutating *change*."""
        from keeper_manifest.core.vault_models import (
            PROPERTY_FILE_RECORD_TYPE,
            normalize_property_groups,
            normalize_vault_record_type,
            property_groups_contain_redacted_sentinel,
        )

        if change.resource_type != PROPERTY_FILE_RECORD_TYPE or "property_groups" not in payload:
            return payload
        if not property_groups_contain_redacted_sentinel(payload.get("property_groups")):
            return payload
        if not isinstance(change.uid_ref, str) or not change.uid_ref.strip():
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="record-update",
                reason="cannot hydrate property_groups without a non-empty uid_ref",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="re-run plan/apply with a manifest record declaring uid_ref",
            )
        source = self._get_manifest_source()
        records = source.get("records") if isinstance(source, Mapping) else None
        if not isinstance(records, list):
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="record-update",
                reason="cannot apply redacted property_groups without manifest source records",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="re-run apply with the original keeper-vault.v1 manifest source",
            )
        matches = [
            rec
            for rec in records
            if isinstance(rec, Mapping)
            and rec.get("uid_ref") == change.uid_ref
            and normalize_vault_record_type(rec.get("type")) == PROPERTY_FILE_RECORD_TYPE
        ]
        if len(matches) != 1 or "property_groups" not in matches[0]:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="record-update",
                reason=(
                    f"cannot uniquely hydrate property_groups for {change.uid_ref!r} "
                    f"(matches={len(matches)})"
                ),
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="re-run apply with the original keeper-vault.v1 manifest source",
            )
        hydrated = normalize_property_groups(matches[0].get("property_groups"))
        return {**payload, "property_groups": hydrated}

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
        if any(
            change.resource_type != _VAULT_SHARED_FOLDER_RESOURCE_TYPE
            and bool(change.keeper_uid)
            and not (
                checkpoint
                and not dry_run
                and (ck_uid := _checkpoint_uid(change))
                and checkpoint.is_applied(ck_uid)
            )
            for change in plan.deletes
        ):
            self._reject_vault_delete_in_service_mode()
        self._ensure_keepercommander_version_for_apply()
        if not self._get_folder_uid():
            # A live apply must not pick a working folder by name: it requires a pinned
            # UID and refuses otherwise. A dry run may look up and log the candidate.
            if not dry_run:
                from keeper_manifest.providers._commander.provider_helpers import _pilot_bootstrap

                with _pilot_bootstrap(self, plan):
                    self._ensure_operator_project_folder(live=True)
            else:
                self._ensure_operator_project_folder(live=False)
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
                    create_after = self._hydrate_property_groups_from_manifest(
                        change, dict(change.after or {})
                    )
                    keeper_uid = self._vault_add_login_record(create_after)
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
                        self._require_vault_shared_folder_owner(
                            keeper_uid,
                            uid_ref=change.uid_ref,
                        )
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
                            title = str(patch["title"])
                            if title.lstrip().startswith("-") or any(
                                ord(ch) < 0x20 or ord(ch) == 0x7F for ch in title
                            ):
                                raise CapabilityError.from_command(
                                    family="keeper-vault.v1",
                                    command="rndir",
                                    reason=(
                                        "invalid shared-folder title: option-like "
                                        "or control characters refused"
                                    ),
                                    uid_ref=change.uid_ref,
                                    resource_type=change.resource_type,
                                    next_action=(
                                        "supply a folder title without leading '-' "
                                        "or control characters"
                                    ),
                                )
                            params = self._get_keeper_params()
                            scope = startup_scope_from_params(
                                params, startup_folder_uid=self._get_folder_uid()
                            )
                            observed_rev = "verified-shared-folder-owner"
                            _verified, lease = acquire_write_lease(
                                [{"uid": keeper_uid, "title": keeper_uid}],
                                id_key=lambda item: str(item["uid"]),
                                name_key=lambda item: str(item["title"]),
                                action="update",
                                tenant_id=scope.tenant_id,
                                mc_context_id=scope.mc_context_id,
                                resource_type="shared_folder",
                                observed_revision=observed_rev,
                                owner_proof=True,
                                target_id=keeper_uid,
                                entity_label="shared folder",
                            )
                            _gw_run_typed_vault_mutation_cmd(
                                verb="rndir",
                                argv=["rndir", "-n", title, keeper_uid],
                                run_cmd=self._run_cmd,
                                lease=lease,
                                scope=scope,
                                target_id=keeper_uid,
                                action="update",
                                observed_revision=observed_rev,
                                params=params,
                            )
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
                    self._require_vault_record_owner(keeper_uid, resource_type=change.resource_type)
                    patch = self._hydrate_property_groups_from_manifest(change, patch)
                    if patch:
                        from keeper_manifest.core.vault_models import (
                            PROPERTY_FILE_RECORD_TYPE,
                            has_key_value_pairs_field,
                        )

                        if (
                            change.resource_type == PROPERTY_FILE_RECORD_TYPE
                            or "property_groups" in patch
                            or has_key_value_pairs_field(patch.get("fields"))
                            or has_key_value_pairs_field(patch.get("custom"))
                        ):
                            self.vault_apply_login_body_update(
                                keeper_uid, patch, expected_revision=change.revision
                            )
                        else:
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
                self._require_vault_record_owner(
                    change.keeper_uid, resource_type=change.resource_type
                )
                try:
                    self.vault_delete_record(change.keeper_uid, expected_revision=change.revision)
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
            self._require_vault_record_owner(change.keeper_uid)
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
        native_owner = False
        try:
            params = self._get_keeper_params()
            api = keeper_api_module()
            if hasattr(api, "sync_down") and hasattr(params, "record_cache"):
                api.sync_down(params)
                native_owner = self._vault_record_owner_verified(
                    params, result.keeper_uid or change.keeper_uid or ""
                )
        except (PermissionError, OwnershipError):
            raise
        except (CapabilityError, AttributeError, TypeError, OSError):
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
                and native_owner
                and row.folder_uid == self._get_folder_uid()
                and row.marker
                and row.marker.get("uid_ref") == change.uid_ref
                and row.marker.get("manifest") == self._journal_manifest_name
            )
            from keeper_manifest.core.diff import _compute_diff_fields_for_resource

            raw_after = self._hydrate_property_groups_from_manifest(
                change, dict(change.after or {})
            )
            # On partial UPDATE changes (e.g. login/generalNote notes update),
            # change.after contains only mutated keys; merge onto live payload
            # (or canonical manifest source) so unchanged fields do not cause
            # spurious readback diffs against _compute_diff_fields_for_resource.
            if change.kind is ChangeKind.UPDATE and row is not None:
                payload = {**dict(row.payload or {}), **raw_after}
            else:
                payload = raw_after

            def _expects_generated_password(data: Mapping[str, Any]) -> bool:
                if bool(data.get("generate")):
                    return True
                top_pw = data.get("password")
                if isinstance(top_pw, Mapping) and bool(top_pw.get("generate")):
                    return True
                raw_fields = data.get("fields")
                if isinstance(raw_fields, list):
                    for f in raw_fields:
                        if (
                            isinstance(f, Mapping)
                            and str(f.get("type") or "").strip().casefold() == "password"
                            and (
                                bool(f.get("generate"))
                                or (
                                    isinstance(f.get("value"), list)
                                    and len(f["value"]) == 1
                                    and isinstance(f["value"][0], Mapping)
                                    and bool(f["value"][0].get("generate"))
                                )
                            )
                        ):
                            return True
                return False

            def _has_real_generated_password(data: Mapping[str, Any]) -> bool:
                top_pw = data.get("password")
                if isinstance(top_pw, str) and top_pw and top_pw != "$GEN":
                    return True
                for f in data.get("fields") or []:
                    if (
                        isinstance(f, Mapping)
                        and str(f.get("type") or "").strip().casefold() == "password"
                    ):
                        vals = f.get("value")
                        if isinstance(vals, list) and any(
                            isinstance(v, str) and v and v != "$GEN" for v in vals
                        ):
                            return True
                        if isinstance(vals, str) and vals and vals != "$GEN":
                            return True
                return False

            expects_generated_pw = _expects_generated_password(payload)

            def _norm_vault_readback(
                data: Mapping[str, Any], *, strip_password_fields: bool = False
            ) -> dict[str, Any]:
                out: dict[str, Any] = {}
                for k, v in data.items():
                    if k in {"uid_ref", "keeper_uid", "marker", "generate", "folder_uid", "type"}:
                        continue
                    if k == "password" and (
                        strip_password_fields or (isinstance(v, Mapping) and v.get("generate"))
                    ):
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
                            is_pw = str(fcopy.get("type") or "").strip().casefold() == "password"
                            if is_pw and (
                                strip_password_fields
                                or fcopy.get("generate") is True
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

                norm_live = _dc_replace(
                    row,
                    payload=_norm_vault_readback(
                        row.payload or {}, strip_password_fields=expects_generated_pw
                    ),
                )
                norm_desired = _norm_vault_readback(
                    payload, strip_password_fields=expects_generated_pw
                )
                diff_fields = _compute_diff_fields_for_resource(
                    resource_type=change.resource_type,
                    live=norm_live,
                    payload=norm_desired,
                    vault_login_diff=True,
                    uid_ref=change.uid_ref or "",
                )
                if expects_generated_pw and not _has_real_generated_password(row.payload or {}):
                    if "password" not in diff_fields:
                        diff_fields.append("password")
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

    def _require_vault_shared_folder_owner(
        self,
        keeper_uid: str,
        *,
        uid_ref: str | None = None,
    ) -> None:
        """Enforce native shared-folder ownership unconditionally before UPDATE mutations."""
        from keeper_manifest.providers._commander_cli_helpers import (  # noqa: PLC0415
            _pam_shared_folder_owner_uids,
        )
        from keeper_manifest.providers._commander_handlers._sharing_discover import (  # noqa: PLC0415
            _SharingDiscoverMixin,
        )

        checked_uid = str(keeper_uid or "").strip()
        if (
            not checked_uid
            or "/" in checked_uid
            or "\\" in checked_uid
            or checked_uid.startswith("@")
        ):
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=(
                    "shared_folder keeper_uid must be a non-empty folder UID; "
                    "paths and non-UID selectors are refused"
                ),
                uid_ref=uid_ref or "",
                resource_type=_VAULT_SHARED_FOLDER_RESOURCE_TYPE,
                next_action="pin an exact shared-folder UID owned by the signed-in account",
            )

        def check() -> None:
            params = self._get_keeper_params()
            api = keeper_api_module()
            api.sync_down(params)
            owner_uids = _pam_shared_folder_owner_uids(params)
            if not _SharingDiscoverMixin._sharing_native_folder_owned(
                params,
                checked_uid,
                "sharing_shared_folder",
                owner_uids,
            ):
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason=(
                        f"shared folder {checked_uid!r} native ownership is unverified; "
                        "refusing UPDATE"
                    ),
                    uid_ref=uid_ref or "",
                    resource_type=_VAULT_SHARED_FOLDER_RESOURCE_TYPE,
                    next_action="update only shared folders owned by the signed-in Keeper account",
                )

        self._with_keeper_session_refresh(check)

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
        except (CapabilityError, PermissionError, OwnershipError):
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
        except (PermissionError, OwnershipError):
            raise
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
            scope = startup_scope_from_params(params, startup_folder_uid=self._get_folder_uid())
            uid_ref_label = str(after.get("uid_ref") or title)
            before_folder_cache = getattr(params, "folder_cache", None)
            before_shared_cache = getattr(params, "shared_folder_cache", None)
            before_uids: set[str] = set()
            if isinstance(before_folder_cache, Mapping):
                before_uids.update(str(k) for k in before_folder_cache)
            if isinstance(before_shared_cache, Mapping):
                before_uids.update(str(k) for k in before_shared_cache)
            create_lease = acquire_create_lease(
                tenant_id=scope.tenant_id,
                mc_context_id=scope.mc_context_id,
                resource_type="shared_folder",
                uid_ref=uid_ref_label,
                owner_proof=True,
            )
            buf_out = io.StringIO()
            buf_err = io.StringIO()

            def _resolve_folder_uid_str(raw_uid: Any) -> str:
                if isinstance(raw_uid, str):
                    return raw_uid.strip()
                if isinstance(raw_uid, bytes):
                    return raw_uid.decode("utf-8", errors="replace").strip()
                return str(raw_uid).strip() if raw_uid is not None else ""

            def _readback_added_folder(
                _target_id: Any, write_out: Any, *, bypass_cache: bool = True
            ) -> Any:
                _ = bypass_cache
                api.sync_down(params)
                return VaultFolderCreateReadbackSnapshot(
                    resolved_uid=_resolve_folder_uid_str(write_out),
                    params=params,
                )

            folder_intent = VaultFolderCreateIntent(
                path=title,
                expected_parent_uid=str(target_current or ""),
                manage_records=bool(manage_records),
                manage_users=bool(manage_users),
                can_edit=False,
                can_share=False,
                preexisting_uids=frozenset(before_uids),
            )
            authority = IntentAuthorityIssuer.issue_direct_cli(
                folder_intent,
                canonical_bytes=json.dumps(
                    {
                        "action": "folder-add-sf",
                        "title": title,
                        "parent": str(target_current or ""),
                        "manage_records": bool(manage_records),
                        "manage_users": bool(manage_users),
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8"),
                params=params,
                scope=scope,
                lease=create_lease,
                observed_revision="create",
            )

            try:
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    verified = execute_sealed_operation(
                        authority,
                        scope=scope,
                        params=params,
                        lease=create_lease,
                        command_cls=command_cls,
                        observed_revision="create",
                        readback=_readback_added_folder,
                        resolve_id_from_readback=lambda rb, _wo: rb.resolved_uid,
                        uid_ref=uid_ref_label,
                        resource_type=_VAULT_SHARED_FOLDER_RESOURCE_TYPE,
                    )
            finally:
                if had_current:
                    params.current_folder = old_current
                elif hasattr(params, "current_folder"):
                    delattr(params, "current_folder")
            return verified.target_id

        try:
            uid = self._with_keeper_session_refresh(_run_add)
        except (CapabilityError, PermissionError, OwnershipError):
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                action="vault_add_shared_folder",
                command="folder-add",
                exc=exc,
                next_action="verify shared-folder create permission and Commander folder cache, then retry",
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
