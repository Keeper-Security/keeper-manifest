"""Apply mixin for the keeper-ksm.v1 Commander integration."""

from __future__ import annotations

import base64
import io
import json
import logging
import re
from collections.abc import Callable, Mapping
from contextlib import redirect_stderr, redirect_stdout
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.outcome_helpers import (
    noop_outcome,
    outcome,
    reason_conflict_outcome,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.ksm import (
    _ksm_change_bool,
    _ksm_change_name,
    _ksm_client_app_uid,
    _ksm_client_identifiers,
    _ksm_create_result_uid,
    _ksm_plan_changes,
    _ksm_share_keeper_uids,
    _ksm_upstream_gap_next_action,
    _looks_like_keeper_uid,
    _require_ksm_client_delete_id,
)
from keeper_manifest.providers._commander_handlers._ksm_helpers import (
    _ksm_seed_app_uid_map_from_plan,
    assert_isolated_mc_ksm_session,
)
from keeper_manifest.providers.commander_cli import (
    _KSM_APP_RESOURCE_TYPE,
    _KSM_CLIENT_RESOURCE_TYPE,
    _KSM_CREATE_ONLY_UNSUPPORTED_REASON,
    _KSM_RECORD_SHARE_RESOURCE_TYPE,
    _ref_leaf,
)
from keeper_manifest.secrets.ksm import ksm_client_add_kwargs, ksm_client_token_summary

if TYPE_CHECKING:
    from keeper_manifest.core.domains.ksm.models_ksm import KsmManifestV1


def _runtime() -> Any:
    from keeper_manifest.providers._commander_handlers import ksm

    return ksm


def _ksm_command() -> Any:
    return _runtime()._ksm_command()


def _commander_api_or_none() -> Any:
    return _runtime()._commander_api_or_none()


def _require_ksm_uid(uid: str) -> str:
    """Reject names and noncanonical encodings before invoking an SDK resolver."""
    if (
        not isinstance(uid, str)
        or not re.fullmatch(r"[A-Za-z0-9_-]{22}", uid)
        or base64.urlsafe_b64encode(base64.urlsafe_b64decode(uid + "==")).decode().rstrip("=")
        != uid
    ):
        raise CapabilityError(
            reason="KSM mutation requires an exact canonical application UID; names are not accepted",
            next_action="refresh the plan and pin the native application UID",
        )
    return uid


def _ksm_safe_sdk_call(command: str, operation: Callable[[], Any]) -> Any:
    root = logging.getLogger()
    previous_handlers = root.handlers[:]
    with io.StringIO() as output:
        capture = logging.StreamHandler(output)
        root.handlers = [capture]
        try:
            with redirect_stdout(output), redirect_stderr(output):
                try:
                    return operation()
                except (Exception, SystemExit) as exc:
                    raise CapabilityError.from_command(
                        family="keeper-ksm.v1",
                        command=command,
                        reason=(
                            "KSM native ownership/UID preflight or mutation failed "
                            f"({type(exc).__name__}); SDK diagnostics suppressed"
                        ),
                        next_action="inspect native application ownership and state; re-plan before retrying",
                    ) from None
        finally:
            root.handlers = previous_handlers
            capture.close()


class _KsmApplyMixin:
    """Apply methods for KsmHandler."""

    _resolve_target_mc: Any
    _run_in_mc_if_needed: Any
    _in_mc_scope: Any
    _active_mc_id: Any
    _effective_mc_identity: Any
    _parent_params_or_none: Any
    _get_keeper_params: Any
    _with_keeper_session_refresh: Any
    _mc_context: Any
    _resolve_record_ref: Any
    _write_marker: Any
    _ensure_keepercommander_version_for_apply: Any
    _throttle_otat: Any
    _persist_ksm_sidecar_marker: Any
    _set_app_rows_cache: Any
    _run_cmd: Any
    create_ksm_app: Any
    apply_ksm_app_owner_share: Any
    ksm_app_remove: Any
    ksm_app_share_update: Any
    ksm_app_share_remove: Any
    ksm_app_share_add: Any
    ksm_client_edit_argv: Any
    ksm_client_edit: Any
    ksm_client_add: Any
    ksm_client_remove: Any
    _supports_secrets_manager_token_add: Any
    apply_ksm_token_add: Any
    _sharing_resolve_record_ref: Any
    _utc_timestamp: Any
    _with_mc_context: Any
    _app_rows: Any

    @staticmethod
    def _assert_owned_ksm_app(params: Any, cmd: Any, app_uid: str) -> None:
        _require_ksm_uid(app_uid)
        owners = getattr(params, "record_owner_cache", None)
        owner = owners.get(app_uid) if isinstance(owners, Mapping) else None
        records = getattr(params, "record_cache", None)
        record = records.get(app_uid) if isinstance(records, Mapping) else None
        if (
            getattr(owner, "owner", None) is not True
            or not isinstance(record, Mapping)
            or record.get("version") != 5
            or record.get("record_uid") != app_uid
            or not callable(getattr(cmd, "get_app_record", None))
            or cmd.get_app_record(params, app_uid) is not record
        ):
            raise CapabilityError(
                reason="KSM native application ownership or exact UID identity is unverified",
                next_action="use a native application owned by the signed-in account; markers are not proof",
            )

    def _run_owned_ksm_mutation(
        self, app_uid: str, command: str, operation: Callable[[Any, Any, Any], Any]
    ) -> Any:
        """Sync and authorize inside each retry, then use that exact native session.

        Once SDK mutation starts, response loss is uncertain: do not replay it
        after reauthentication. Never expose SDK tables, tokens or diagnostics.
        """
        _require_ksm_uid(app_uid)
        started = False

        def run_once() -> Any:
            nonlocal started
            if started:
                raise CapabilityError(
                    reason="KSM mutation result is uncertain; automatic replay refused",
                    next_action="inspect native state and re-plan before retrying",
                )
            params = self._get_keeper_params()
            api, cmd = _runtime().keeper_api_module(), _ksm_command()
            api.sync_down(params)
            self._assert_owned_ksm_app(params, cmd, app_uid)
            started = True
            try:
                return operation(cmd, params, api)
            finally:
                self._set_app_rows_cache(None)

        return _ksm_safe_sdk_call(command, lambda: self._with_keeper_session_refresh(run_once))

    def apply_ksm_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
        manifest: KsmManifestV1 | None = None,
    ) -> list[ApplyOutcome]:
        """Apply supported ``keeper-ksm.v1`` rows via Commander."""
        raw_target_mc: str | int | None = self._resolve_target_mc(manifest)
        effective_mc = self._effective_mc_identity(raw_target_mc)
        changes = _ksm_plan_changes(plan)
        self._ensure_keepercommander_version_for_apply()
        if raw_target_mc is not None and not dry_run:
            return self._run_in_mc_if_needed(
                raw_target_mc,
                lambda: self._apply_ksm_plan_inner(
                    plan, changes=changes, dry_run=False, target_mc=effective_mc
                ),
            )
        return self._apply_ksm_plan_inner(
            plan, changes=changes, dry_run=dry_run, target_mc=effective_mc
        )

    def _apply_ksm_plan_inner(
        self,
        plan: Plan,
        *,
        changes: list[Change],
        dry_run: bool,
        target_mc: str | int | None,
    ) -> list[ApplyOutcome]:
        # A caller can bypass typed manifest validation and construct a Plan.
        # Reject its ambiguous app rows before an earlier row can write.
        names: set[str] = set()
        uids: set[str] = set()
        refs: set[str] = set()
        for change in changes:
            if change.resource_type != _KSM_APP_RESOURCE_TYPE:
                continue
            name = _ksm_change_name(change).casefold()
            uid, ref = change.keeper_uid, change.uid_ref
            has_desired_name = change.kind in {
                ChangeKind.CREATE,
                ChangeKind.UPDATE,
                ChangeKind.NOOP,
            }
            if (
                (has_desired_name and name in names)
                or (uid and uid in uids)
                or (ref and ref in refs)
            ):
                raise CapabilityError(
                    reason="KSM plan contains duplicate application names, UIDs or references",
                    next_action="rebuild a plan with unique native application identities",
                )
            if has_desired_name:
                names.add(name)
            if uid:
                uids.add(uid)
            if ref:
                refs.add(ref)
        outcomes: list[ApplyOutcome] = []
        app_uid_by_uid_ref = _ksm_seed_app_uid_map_from_plan(changes)
        for change in changes:
            name = _ksm_change_name(change)
            outcomes.extend(
                self._ksm_apply_plan_change(
                    change,
                    plan,
                    name=name,
                    dry_run=dry_run,
                    target_mc=target_mc,
                    app_uid_by_uid_ref=app_uid_by_uid_ref,
                )
            )
        return outcomes

    def _ksm_apply_plan_change(
        self,
        change: Change,
        plan: Plan,
        *,
        name: str,
        dry_run: bool,
        target_mc: str | int | None,
        app_uid_by_uid_ref: dict[str, str],
    ) -> list[ApplyOutcome]:
        if change.kind is ChangeKind.CONFLICT:
            return [
                reason_conflict_outcome(
                    change, default_reason="", keeper_uid=change.keeper_uid or ""
                )
            ]
        upstream_gap_next_action = _ksm_upstream_gap_next_action(change.resource_type)
        if upstream_gap_next_action:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason=(
                    f"{change.resource_type} is an upstream-gap KSM operation on Commander 18.0.0"
                ),
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=upstream_gap_next_action,
            )
        if change.kind is not ChangeKind.CREATE:
            return self._ksm_apply_non_create_change(change, name=name, dry_run=dry_run)
        return self._ksm_apply_create_change(
            change,
            plan,
            name=name,
            dry_run=dry_run,
            target_mc=target_mc,
            app_uid_by_uid_ref=app_uid_by_uid_ref,
        )

    def _ksm_apply_non_create_change(
        self,
        change: Change,
        *,
        name: str,
        dry_run: bool,
    ) -> list[ApplyOutcome]:
        details: dict[str, Any] = {"dry_run": dry_run}
        if change.reason is not None:
            details["reason"] = change.reason
        dispatch: tuple[ChangeKind, str] | None = None
        if change.kind is ChangeKind.UPDATE:
            if change.resource_type == _KSM_RECORD_SHARE_RESOURCE_TYPE:
                return [self._ksm_apply_share_update(change, name=name, dry_run=dry_run)]
            if change.resource_type == _KSM_APP_RESOURCE_TYPE:
                return [self._ksm_apply_app_update(change, name=name, dry_run=dry_run)]
            if change.resource_type == _KSM_CLIENT_RESOURCE_TYPE:
                return [self._ksm_apply_client_update(change, name=name, dry_run=dry_run)]
            dispatch = (change.kind, change.resource_type)
        elif change.kind is ChangeKind.DELETE:
            if change.resource_type == _KSM_RECORD_SHARE_RESOURCE_TYPE:
                return [self._ksm_apply_share_delete(change, name=name, dry_run=dry_run)]
            if change.resource_type == _KSM_CLIENT_RESOURCE_TYPE:
                return [self._ksm_apply_client_delete(change, name=name, dry_run=dry_run)]
            if change.resource_type == _KSM_APP_RESOURCE_TYPE:
                return [self._ksm_apply_app_delete(change, name=name, dry_run=dry_run)]
            dispatch = (change.kind, change.resource_type)
        if dispatch is not None:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason=_KSM_CREATE_ONLY_UNSUPPORTED_REASON,
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=(
                    "apply ksm_app create/delete rows or existing ksm_record_share "
                    "editable updates with Commander; use mock provider for full "
                    "offline KSM lifecycle simulation"
                ),
            )
        return [noop_outcome(change, details)]

    def _ksm_apply_share_update(
        self,
        change: Change,
        *,
        name: str,
        dry_run: bool,
    ) -> ApplyOutcome:
        app_uid, secret_uid = _ksm_share_keeper_uids(change)
        editable = _ksm_change_bool(change, "editable")
        if dry_run:
            return outcome(
                change,
                "update",
                {
                    "dry_run": True,
                    "app_uid": app_uid,
                    "secret_uid": secret_uid,
                    "editable": editable,
                },
            )
        if not app_uid or not secret_uid:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason="KSM share update requires resolvable app and secret UIDs",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=(
                    "refresh live KSM state so change.keeper_uid is "
                    "`<app_uid>|<secret_uid>` or use UID-shaped refs"
                ),
            )
        target_mc = None if dry_run else self._resolve_target_mc()
        return self._run_in_mc_if_needed(
            target_mc,
            lambda: self._ksm_apply_share_update_inner(
                change,
                name=name,
                dry_run=dry_run,
                app_uid=app_uid,
                secret_uid=secret_uid,
                editable=editable,
            ),
        )

    def _ksm_apply_share_update_inner(
        self,
        change: Change,
        *,
        name: str,
        dry_run: bool,
        app_uid: str,
        secret_uid: str,
        editable: bool,
    ) -> ApplyOutcome:
        self.ksm_app_share_update(app_uid, [secret_uid], editable)
        return outcome(
            change,
            "update",
            {
                "dry_run": False,
                "app_uid": app_uid,
                "secret_uid": secret_uid,
                "editable": editable,
            },
            keeper_uid=change.keeper_uid or f"{app_uid}|{secret_uid}",
        )

    def _ksm_apply_share_delete(
        self,
        change: Change,
        *,
        name: str,
        dry_run: bool,
    ) -> ApplyOutcome:
        app_uid, secret_uid = _ksm_share_keeper_uids(change)
        if dry_run:
            return outcome(
                change,
                "delete",
                {"dry_run": True, "app_uid": app_uid, "secret_uid": secret_uid},
            )
        if not app_uid or not secret_uid:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason="KSM share delete requires resolvable app and secret UIDs",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=(
                    "refresh live KSM state so change.keeper_uid is "
                    "`<app_uid>|<secret_uid>` or use UID-shaped refs"
                ),
            )
        self._run_in_mc_if_needed(
            self._resolve_target_mc(),
            lambda: self.ksm_app_share_remove(app_uid, [secret_uid]),
        )
        return outcome(
            change,
            "delete",
            {
                "dry_run": False,
                "app_uid": app_uid,
                "secret_uid": secret_uid,
                "removed": True,
            },
            keeper_uid=change.keeper_uid or f"{app_uid}|{secret_uid}",
        )

    def _ksm_apply_client_delete(
        self,
        change: Change,
        *,
        name: str,
        dry_run: bool,
    ) -> ApplyOutcome:
        app_uid = _ksm_client_app_uid(change)
        client_ids = _ksm_client_identifiers(change)
        if dry_run:
            return outcome(
                change,
                "delete",
                {
                    "dry_run": True,
                    "app_uid": app_uid,
                    "client_identifiers": client_ids,
                },
            )
        if not app_uid or not client_ids:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason="KSM client delete requires app_uid_ref and a validated full client_id",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=(
                    "set app_uid_ref plus full client_id, or set "
                    "change.keeper_uid as `<app_uid>|<client_id>` (client_id/client_name fallback is refused)"
                ),
            )
        if len(client_ids) != 1:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason="KSM client delete requires exactly one unambiguous full client_id",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action="re-plan against live KSM state so keeper_uid matches client_id",
            )
        validated_client_id = _require_ksm_client_delete_id(client_ids[0])
        self._run_in_mc_if_needed(
            self._resolve_target_mc(),
            lambda: self.ksm_client_remove(app_uid, [validated_client_id], force=True),
        )
        return outcome(
            change,
            "delete",
            {
                "dry_run": False,
                "app_uid": app_uid,
                "client_identifiers": [validated_client_id],
                "removed": True,
            },
            keeper_uid=change.keeper_uid or f"{app_uid}|{validated_client_id}",
        )

    def _ksm_apply_app_delete(
        self,
        change: Change,
        *,
        name: str,
        dry_run: bool,
    ) -> ApplyOutcome:
        app_uid = change.keeper_uid or ""
        if dry_run:
            return outcome(
                change,
                "delete",
                {"dry_run": True, "purge": False, "force": True},
            )

        def _delete_app() -> None:
            self.ksm_app_remove(app_uid, purge=False, force=True)
            if change.keeper_uid:
                self._persist_ksm_sidecar_marker(change.keeper_uid, None)

        self._run_in_mc_if_needed(self._resolve_target_mc(), _delete_app)
        self._set_app_rows_cache(None)
        return outcome(
            change,
            "delete",
            {"dry_run": False, "purge": False, "force": True, "removed": True},
        )

    def _ksm_apply_app_update(
        self,
        change: Change,
        *,
        name: str,
        dry_run: bool,
    ) -> ApplyOutcome:
        # Metadata update (name change) - delegate to KSMCommand.update_app.
        new_name = str(change.after.get("name") or "").strip()
        app_uid = change.keeper_uid or ""
        if not new_name:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason="KSM app UPDATE change has no new 'name' in after-dict",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action="refresh plan from live KSM state",
            )
        try:
            rename_command = _ksm_command()
        except CapabilityError:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand",
                reason="Commander KSMCommand is unavailable",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action="upgrade keepercommander",
            ) from None
        if dry_run:
            return outcome(change, "update", {"dry_run": True, "new_name": new_name})
        if not hasattr(rename_command, "update_app"):
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.update_app",
                reason="Commander KSMCommand has no update_app API",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action="need KSMCommand.update_app(params, app_name_or_uid, new_name)",
            )

        def _run_update_app(cmd: Any, params: Any, api: Any) -> CapabilityError | None:
            # SDK title lookup can collapse duplicate matches. Check all native
            # cached app titles, but never use a title to select the target.
            for uid, record in params.record_cache.items():
                if uid == app_uid or record.get("version") != 5:
                    continue
                data = json.loads(record.get("data_unencrypted", b"{}"))
                if (
                    data.get("type") == "app"
                    and str(data.get("title", "")).casefold() == new_name.casefold()
                ):
                    return CapabilityError(
                        reason="KSM application rename would collide with an existing title",
                        next_action="choose a unique application title",
                    )
            cmd.update_app(params, app_uid, new_name)
            api.sync_down(params)
            self._assert_owned_ksm_app(params, cmd, app_uid)
            updated_record = params.record_cache.get(app_uid)
            updated_raw = (
                updated_record.get("data_unencrypted", b"{}")
                if isinstance(updated_record, Mapping)
                else b"{}"
            )
            updated_data = json.loads(updated_raw)
            if str(updated_data.get("title", "")) != new_name:
                return CapabilityError(
                    reason=(
                        "KSM application rename readback failed: live title does not match "
                        "requested name"
                    ),
                    next_action="inspect live KSM application state and re-plan before retrying",
                )
            return None

        try:
            err = self._run_in_mc_if_needed(
                self._resolve_target_mc(),
                lambda: self._run_owned_ksm_mutation(
                    app_uid, "KSMCommand.update_app", _run_update_app
                ),
            )
            if err is not None:
                raise err
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.update_app",
                reason=f"KSM app rename failed ({type(exc).__name__}); diagnostics suppressed",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action="verify the app exists and the new name is unique",
            ) from None
        self._set_app_rows_cache(None)
        return outcome(change, "update", {"dry_run": False, "new_name": new_name})

    def _ksm_apply_client_update(
        self,
        change: Change,
        *,
        name: str,
        dry_run: bool,
    ) -> ApplyOutcome:
        if change.after.get("rotate"):
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason="KSM client rotation is not implemented",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=(
                    "Commander 18.0.0 has no `secrets-manager client rotate` "
                    "verb; remove the old client with `secrets-manager client "
                    "remove` and register a new one with `secrets-manager "
                    "client add`"
                ),
            )
        app_uid = _ksm_client_app_uid(change)
        client_ids = _ksm_client_identifiers(change)
        client_id = client_ids[0] if client_ids else ""
        command = self.ksm_client_edit_argv(change, app_uid, client_id)
        if dry_run:
            return outcome(
                change,
                "update",
                {
                    "dry_run": True,
                    "app_uid": app_uid,
                    "client_identifier": client_id,
                    "command": command,
                },
            )
        self._run_in_mc_if_needed(
            self._resolve_target_mc(),
            lambda: self.ksm_client_edit(command),
        )
        return outcome(
            change,
            "update",
            {
                "dry_run": False,
                "app_uid": app_uid,
                "client_identifier": client_id,
                "command": command,
            },
            keeper_uid=change.keeper_uid or f"{app_uid}|{client_id}",
        )

    def _ksm_apply_create_change(
        self,
        change: Change,
        plan: Plan,
        *,
        name: str,
        dry_run: bool,
        target_mc: str | int | None,
        app_uid_by_uid_ref: dict[str, str],
    ) -> list[ApplyOutcome]:
        if change.resource_type == _KSM_CLIENT_RESOURCE_TYPE:
            return [
                self._ksm_apply_client_create(
                    change, name=name, dry_run=dry_run, app_uid_by_uid_ref=app_uid_by_uid_ref
                )
            ]
        if change.resource_type == "ksm_token":
            return self._ksm_apply_token_create(
                change, plan, name=name, dry_run=dry_run, app_uid_by_uid_ref=app_uid_by_uid_ref
            )
        if change.resource_type == "ksm_record_share":
            return [
                self._ksm_apply_record_share_create(
                    change, name=name, dry_run=dry_run, app_uid_by_uid_ref=app_uid_by_uid_ref
                )
            ]
        if change.resource_type == "ksm_config_output":
            return [self._ksm_apply_config_output_skip(change)]
        if change.resource_type != _KSM_APP_RESOURCE_TYPE:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason=_KSM_CREATE_ONLY_UNSUPPORTED_REASON,
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=(
                    "apply only ksm_app create rows with Commander; use mock provider "
                    "or CLI for unsupported KSM resource creates (e.g. config outputs)"
                ),
            )
        return self._ksm_apply_app_create(
            change,
            plan,
            name=name,
            dry_run=dry_run,
            target_mc=target_mc,
            app_uid_by_uid_ref=app_uid_by_uid_ref,
        )

    def _ksm_apply_client_create(
        self,
        change: Change,
        *,
        name: str,
        dry_run: bool,
        app_uid_by_uid_ref: dict[str, str],
    ) -> ApplyOutcome:
        app_uid = _ksm_client_app_uid(change)
        # Resolve in-plan: if the manifest's app was just created in this same apply,
        # map the uid_ref leaf to its real UID. The raw leaf (e.g.
        # "ksm.craig.demoview-gateway") is not a valid name OR UID for
        # KSMCommand.add_client.
        app_uid = app_uid_by_uid_ref.get(app_uid, app_uid)
        add_kwargs = ksm_client_add_kwargs(change.after)
        if dry_run:
            return outcome(
                change,
                "create",
                {
                    "dry_run": True,
                    "app_uid": app_uid,
                    "count": add_kwargs["count"],
                    "unlock_ip": add_kwargs["unlock_ip"],
                    "first_access_expire_on": add_kwargs["first_access_expire_on"],
                    "access_expire_in_min": add_kwargs["access_expire_in_min"],
                    "client_name": add_kwargs["client_name"],
                    "config_init": add_kwargs["config_init"],
                },
            )
        if not app_uid:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason="KSM client create requires after.app_uid_ref",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action="refresh plan from a keeper-ksm.v1 manifest with clients[].app_uid_ref",
            )
        tokens = self._run_in_mc_if_needed(
            self._resolve_target_mc(),
            lambda: self.ksm_client_add(app_uid, **add_kwargs),
        )
        expected_count = add_kwargs["count"]
        raw_count, valid_count = _runtime()._count_ksm_client_tokens(
            tokens, config_init=add_kwargs["config_init"]
        )
        if raw_count != expected_count or valid_count != expected_count:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.add_client",
                reason=(
                    f"KSM client create returned {valid_count} valid token(s) "
                    f"({raw_count} row(s)) for requested count={expected_count}; "
                    "effect is partial or uncertain"
                ),
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=(
                    "inspect exact client IDs in the live KSM application before retrying; "
                    "do not blindly replay client creation"
                ),
            )
        return outcome(
            change,
            "create",
            {
                "dry_run": False,
                "app_uid": app_uid,
                **ksm_client_token_summary(tokens),
            },
            keeper_uid=change.keeper_uid or app_uid,
        )

    def _ksm_apply_token_create(
        self,
        change: Change,
        plan: Plan,
        *,
        name: str,
        dry_run: bool,
        app_uid_by_uid_ref: dict[str, str],
    ) -> list[ApplyOutcome]:
        if not self._supports_secrets_manager_token_add():
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="secrets-manager token add",
                reason=(
                    "KSM token create requires Commander capability "
                    "`secrets-manager token add <app_uid>`"
                ),
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=(
                    "install a Commander build that exposes `secrets-manager token add <app_uid>`"
                ),
            )
        return self._run_in_mc_if_needed(
            None if dry_run else self._resolve_target_mc(),
            lambda: [
                self.apply_ksm_token_add(
                    change,
                    plan,
                    dry_run=dry_run,
                    app_uid_by_uid_ref=app_uid_by_uid_ref,
                )
            ],
        )

    def _ksm_apply_record_share_create(
        self,
        change: Change,
        *,
        name: str,
        dry_run: bool,
        app_uid_by_uid_ref: dict[str, str],
    ) -> ApplyOutcome:
        app_uid, secret_uid = _ksm_share_keeper_uids(change)
        # Resolve uid_ref leaf to the live Keeper UID (covers both apps created
        # earlier in this same apply and pre-existing NOOP apps seeded above).
        app_uid = app_uid_by_uid_ref.get(app_uid, app_uid)
        # Resolve record uid_ref to a real Keeper UID via vault markers.
        if "|" not in secret_uid and not _looks_like_keeper_uid(secret_uid):
            try:
                secret_uid = self._sharing_resolve_record_ref(secret_uid)
            except (CapabilityError, ValueError):
                pass  # leave uid as-is; Commander will surface the real error
        editable = _ksm_change_bool(change, "editable")
        if dry_run:
            return outcome(
                change,
                "create",
                {
                    "dry_run": True,
                    "app_uid": app_uid,
                    "secret_uid": secret_uid,
                    "editable": editable,
                },
            )
        if not app_uid or not secret_uid:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                reason="KSM record share create requires resolvable app and secret UIDs",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=(
                    "set after.app_uid_ref and after.record_uid_ref on the share row, "
                    "or change.keeper_uid as `<app_uid>|<secret_uid>`"
                ),
            )
        self._run_in_mc_if_needed(
            self._resolve_target_mc(),
            lambda: self.ksm_app_share_add(app_uid, [secret_uid], editable),
        )
        return outcome(
            change,
            "create",
            {
                "dry_run": False,
                "app_uid": app_uid,
                "secret_uid": secret_uid,
                "editable": editable,
            },
            keeper_uid=f"{app_uid}|{secret_uid}",
        )

    def _ksm_apply_config_output_skip(self, change: Change) -> ApplyOutcome:
        # config_output writes require exchanging the one-time client bootstrap token
        # with the KSM SDK - Commander has no verb for this.
        return noop_outcome(
            change,
            {
                "reason": (
                    "ksm_config_output is not supported by CommanderCliProvider; "
                    "run `keeper secrets-manager client add --app <app> "
                    "--name <client> --unlock-ip` and import the one-time token "
                    "with `ksm config import <token>` or write it to "
                    f"{change.after.get('output_path', '~/.keeper/ksm-config.json')}"
                )
            },
        )

    def _ksm_apply_app_create(
        self,
        change: Change,
        plan: Plan,
        *,
        name: str,
        dry_run: bool,
        target_mc: str | int | None,
        app_uid_by_uid_ref: dict[str, str],
    ) -> list[ApplyOutcome]:
        if dry_run:
            return [outcome(change, "create", {"dry_run": True, "marker_written": False})]
        if change.after.get("owner_user_uid_ref"):
            raise CapabilityError(
                reason="KSM post-create owner sharing has no verified same-session native route",
                next_action="omit owner_user_uid_ref and manage app user sharing in Keeper Vault",
            )
        try:
            ksm_command = _ksm_command()
        except CapabilityError:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand",
                reason="Commander KSMCommand is unavailable",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.ksm.KSMCommand"
                ),
            ) from None
        from keeper_manifest.providers._commander_handlers._ksm_helpers import (
            _ksm_app_create_details,
            _ksm_select_owned_sidecar,
        )
        from keeper_manifest.providers._gateway.authority import IntentAuthorityIssuer
        from keeper_manifest.providers._gateway.executor import execute_sealed_operation
        from keeper_manifest.providers._gateway.operations import (
            KsmAppCreateIntent,
            KsmAppReadbackSnapshot,
            UncertainWriteEffectError,
        )
        from keeper_manifest.providers._gateway.scope import startup_scope_from_params
        from keeper_manifest.providers._write_leases import acquire_create_lease

        commander_api = _commander_api_or_none()
        preflight_params = self._parent_params_or_none()
        effective_mc = self._effective_mc_identity(target_mc, params=preflight_params)
        if effective_mc is None and preflight_params is not None:
            _ksm_select_owned_sidecar(preflight_params, plan.manifest_name)
        allowed_mcs = frozenset({effective_mc}) if effective_mc is not None else frozenset()
        scope = startup_scope_from_params(preflight_params, allowed_target_mcs=allowed_mcs)
        lease = acquire_create_lease(
            tenant_id=scope.tenant_id,
            mc_context_id=scope.mc_context_id,
            resource_type=change.resource_type,
            uid_ref=change.uid_ref or name,
            owner_proof=True,
        )
        created_context: dict[str, Any] = {"params": preflight_params}

        mixin_self = self

        class _KsmAppCreateAdapter:
            def execute(self, _params: Any, *, name: str, target_mc: str | None) -> str:
                if target_mc is not None and not mixin_self._in_mc_scope:
                    mc_holder: dict[str, Any] = {}
                    orig_with_mc = mixin_self._with_mc_context

                    def _capture_mc(mc: Any, fn: Any) -> Any:
                        def _wrapped(mc_params: Any) -> Any:
                            mc_holder["params"] = mc_params
                            return fn(mc_params)

                        return orig_with_mc(mc, _wrapped)

                    mixin_self._with_mc_context = _capture_mc  # type: ignore[method-assign]
                    try:
                        uid = mixin_self._ksm_create_app_in_mc(
                            change,
                            name=name,
                            target_mc=target_mc,
                            ksm_command=ksm_command,
                            commander_api=commander_api,
                        )
                    finally:
                        mixin_self._with_mc_context = orig_with_mc  # type: ignore[method-assign]
                    if "params" in mc_holder:
                        created_context["params"] = mc_holder["params"]
                    return uid
                uid = mixin_self._ksm_create_app_in_session(
                    change,
                    name=name,
                    ksm_command=ksm_command,
                    commander_api=commander_api,
                )
                created_context["params"] = mixin_self._parent_params_or_none()
                return uid

        def _readback_ksm_app(
            _created_uid: str,
            _out: Any,
            *,
            bypass_cache: bool = True,  # noqa: ARG001
        ) -> KsmAppReadbackSnapshot:
            active_params = created_context.get("params")
            if (
                active_params is not None
                and commander_api is not None
                and callable(getattr(commander_api, "sync_down", None))
            ):
                commander_api.sync_down(active_params)
            return KsmAppReadbackSnapshot(params=active_params, ksm_command=ksm_command)

        def _rollback_unverified_app(created_uid: str, post_exc: BaseException) -> None:
            if change.uid_ref:
                app_uid_by_uid_ref.pop(_ref_leaf(change.uid_ref, "keeper-ksm:apps:"), None)
            self._set_app_rows_cache(None)
            if effective_mc is not None or getattr(self, "_in_mc_scope", False):
                mc_label = effective_mc or "<active-mc>"
                raise UncertainWriteEffectError(
                    reason=(
                        f"KSM app create in MC {mc_label} failed after creating app "
                        f"{created_uid} ({type(post_exc).__name__}); automatic rollback was not "
                        "attempted in MC scope"
                    ),
                    uid_ref=change.uid_ref or name,
                    resource_type=change.resource_type,
                    next_action=(
                        f"inspect and remove KSM app {created_uid} in MC {mc_label} by exact "
                        "native UID before re-planning"
                    ),
                ) from post_exc
            active_params = created_context.get("params")
            try:
                self._assert_owned_ksm_app(active_params, ksm_command, created_uid)
            except Exception as own_exc:  # noqa: BLE001
                raise UncertainWriteEffectError(
                    reason=(
                        f"KSM app create failed for {created_uid} ({type(post_exc).__name__}); "
                        "automatic rollback refused because exact created-ID ownership could not "
                        f"be verified ({type(own_exc).__name__})"
                    ),
                    uid_ref=change.uid_ref or name,
                    resource_type=change.resource_type,
                    next_action=(
                        f"inspect and remove KSM app {created_uid} by exact native UID before "
                        "re-planning"
                    ),
                ) from post_exc
            try:
                self.ksm_app_remove(created_uid, purge=False, force=True)
            except Exception as rollback_exc:  # noqa: BLE001
                raise UncertainWriteEffectError(
                    reason=(
                        f"KSM app create failed after creating app {created_uid} "
                        f"({type(post_exc).__name__}) and compensating removal could not be "
                        f"verified ({type(rollback_exc).__name__}); partial effect remains"
                    ),
                    uid_ref=change.uid_ref or name,
                    resource_type=change.resource_type,
                    next_action=(
                        f"inspect and remove KSM app {created_uid} by exact native UID before "
                        "re-planning"
                    ),
                ) from post_exc

        app_intent = KsmAppCreateIntent(
            name=name,
            uid_ref=change.uid_ref or name,
            target_mc=effective_mc,
        )
        authority = IntentAuthorityIssuer.issue_direct_cli(
            app_intent,
            canonical_bytes=json.dumps(
                {
                    "action": "ksm-app-create",
                    "name": name,
                    "target_mc": effective_mc,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8"),
            params=preflight_params,
            scope=scope,
            lease=lease,
            observed_revision="create",
        )
        verified = execute_sealed_operation(
            authority,
            scope=scope,
            params=preflight_params,
            lease=lease,
            command_cls=_KsmAppCreateAdapter,
            observed_revision="create",
            readback=_readback_ksm_app,
            on_verify_failure=_rollback_unverified_app,
            mc_scope=effective_mc,
            uid_ref=change.uid_ref or name,
            resource_type=change.resource_type,
        )
        app_uid = str(verified.target_id)
        if change.uid_ref:
            app_uid_by_uid_ref[_ref_leaf(change.uid_ref, "keeper-ksm:apps:")] = app_uid
        # Separate authorized mutation: marker write is strictly outside readback.
        try:
            marker = encode_marker(
                uid_ref=change.uid_ref or name,
                manifest=plan.manifest_name,
                resource_type=change.resource_type,
                last_applied_at=self._utc_timestamp(),
            )
            if self._write_marker(app_uid, marker):
                marker_written, marker_storage = True, "record"
            elif self._persist_ksm_sidecar_marker(app_uid, marker):
                marker_written, marker_storage = True, "vault_sidecar"
            else:
                raise CapabilityError(
                    reason="KSM sidecar marker persistence was not verified after app creation",
                    uid_ref=change.uid_ref or name,
                    resource_type=change.resource_type,
                    next_action=(
                        f"verify KSM app {app_uid} is absent or clean up by exact native UID "
                        "before re-planning"
                    ),
                )
        except Exception as post_exc:
            _rollback_unverified_app(app_uid, post_exc)
            raise
        self._set_app_rows_cache(None)
        results: list[ApplyOutcome] = [
            outcome(
                change,
                "create",
                _ksm_app_create_details(
                    change.after, marker_written=marker_written, marker_storage=marker_storage
                ),
                keeper_uid=app_uid,
            )
        ]
        return results

    def _ksm_create_app_in_mc(
        self,
        change: Change,
        *,
        name: str,
        target_mc: str | int,
        ksm_command: Any,
        commander_api: Any,
    ) -> str:
        # MC-scope create: run inside _with_mc_context so the app lands in the MC tenant.
        # Duplicate detection uses the MC's freshly synced native cache, not the parent inventory.
        parent_params = self._parent_params_or_none()

        def _mc_create(
            mc_params: Any,
            ksm_command: Any = ksm_command,
            commander_api: Any = commander_api,
            change: Change = change,
            name: str = name,
        ) -> str:
            assert_isolated_mc_ksm_session(target_mc, parent_params, mc_params)
            return _ksm_safe_sdk_call(
                "KSMCommand.add_new_v5_app",
                lambda: self._ksm_run_add_new_v5_app(
                    mc_params,
                    name,
                    ksm_command=ksm_command,
                    commander_api=commander_api,
                    change=change,
                ),
            )

        try:
            return _require_ksm_uid(self._with_mc_context(target_mc, _mc_create))
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.add_new_v5_app",
                reason=f"KSM app create failed ({type(exc).__name__}); diagnostics suppressed",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action="verify MC session is valid and KSM app-create permissions exist in the MC",
            ) from None

    def _ksm_create_app_in_session(
        self,
        change: Change,
        *,
        name: str,
        ksm_command: Any,
        commander_api: Any,
    ) -> str:
        def _run_create(
            ksm_command: Any = ksm_command,
            commander_api: Any = commander_api,
            change: Change = change,
            name: str = name,
        ) -> str:
            params = self._get_keeper_params()
            return self._ksm_run_add_new_v5_app(
                params,
                name,
                ksm_command=ksm_command,
                commander_api=commander_api,
                change=change,
            )

        try:
            return _require_ksm_uid(
                _ksm_safe_sdk_call(
                    "KSMCommand.add_new_v5_app",
                    lambda: self._with_keeper_session_refresh(_run_create),
                )
            )
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.add_new_v5_app",
                reason=f"KSM application create failed ({type(exc).__name__}); diagnostics suppressed",
                uid_ref=change.uid_ref or name,
                resource_type=change.resource_type,
                next_action="verify Keeper Secrets Manager application create permissions",
            ) from None

    def _ksm_run_add_new_v5_app(
        self,
        params: Any,
        name: str,
        *,
        ksm_command: Any,
        commander_api: Any,
        change: Change,
    ) -> str:
        if not hasattr(ksm_command, "add_new_v5_app"):
            raise CapabilityError.from_command(
                family="keeper-ksm.v1",
                command="KSMCommand.add_new_v5_app",
                reason="Commander KSMCommand has no add_new_v5_app(params, name) API",
                uid_ref=change.uid_ref or _ksm_change_name(change),
                resource_type=change.resource_type,
                next_action="need KSMCommand.add_new_v5_app(params, name)",
            )
        if commander_api is None or not callable(getattr(commander_api, "sync_down", None)):
            raise CapabilityError(
                reason="KSM application create requires authoritative native sync",
                next_action="use the pinned native Commander transport",
            )
        commander_api.sync_down(params)
        records = getattr(params, "record_cache", None)
        if not isinstance(records, Mapping):
            raise CapabilityError(
                reason="KSM application inventory is unavailable",
                next_action="refresh native vault state before creating an application",
            )
        for record in records.values():
            if record.get("version") != 5:
                continue
            data = json.loads(record.get("data_unencrypted", b"{}"))
            if (
                data.get("type") == "app"
                and str(data.get("title", "")).casefold() == name.casefold()
            ):
                raise CapabilityError(
                    reason="KSM application title already exists; create cannot adopt it",
                    next_action="pin and verify an existing owned app, or choose a unique title",
                )

        def create() -> str:
            # JSON mode returns the generated native UID; title lookup is not
            # evidence that this invocation created a particular application.
            result = ksm_command.add_new_v5_app(params, name, format_type="json")
            uid = _ksm_create_result_uid(result)
            if not uid:
                raise CapabilityError(
                    reason="KSM create returned no native UID; name adoption refused",
                    next_action="inspect native state and re-plan; do not replay the create",
                )
            _require_ksm_uid(uid)
            return uid

        return _require_ksm_uid(_ksm_safe_sdk_call("KSMCommand.add_new_v5_app", create))
