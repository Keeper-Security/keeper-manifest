"""Record operations mixin for VaultHandler (login, keeper-fill, rotation, attachments)."""

from __future__ import annotations

import contextlib
import io
import json
import os
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.path_guard import confined_path
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import (
    extract_structured_secrets,
    redact_command_output,
)
from keeper_manifest.core.vault_models import (
    commander_vault_record_type,
)
from keeper_manifest.providers._commander_cli_helpers import (
    _load_json,
    _record_from_get,
)
from keeper_manifest.providers._commander_facade import (
    commander_module,
    keeper_api_module,
    pam_action_saas_remove_command_class,
    pam_action_saas_set_command_class,
    record_edit_command_class,
    record_remove_command_class,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _invalidate_sync_down_cache,
)
from keeper_manifest.providers.commander_cli import (
    _RESOURCE_ATTACHMENT_RESOURCE_TYPES,
    LOGGER,
    _argv_value,
    _non_empty_str,
    build_pam_rotation_edit_argvs,
    build_pam_user_saas_plugin_remove_argvs,
    build_pam_user_saas_plugin_set_entries,
)


def _has_explicit_password(fields: list[Any]) -> bool:
    """True when any password field already carries a non-empty value."""
    for field in fields:
        if isinstance(field, dict) and field.get("type") == "password" and field.get("value"):
            return True
    return False


def _has_field_generate(fields: list[Any]) -> bool:
    """True when any password field requests field-level ``generate: true``."""
    for field in fields:
        if (
            isinstance(field, Mapping)
            and str(field.get("type") or "").strip().casefold() == "password"
            and bool(field.get("generate"))
        ):
            return True
    return False


def _strip_field_generate(fields: list[Any]) -> list[Any]:
    """Return a copy of *fields* without manifest-only ``generate`` metadata keys."""
    cleaned: list[Any] = []
    for field in fields:
        if isinstance(field, Mapping) and "generate" in field:
            cleaned.append({k: v for k, v in field.items() if k != "generate"})
        else:
            cleaned.append(field)
    return cleaned


_INSTALL_COMMANDER_NEXT_ACTION = (
    "install Commander Python package in the same interpreter as the SDK"
)


class _VaultRecordsMixin:
    """Record operations and rotation/attachment methods for VaultHandler."""

    _discover: Any
    _ensure_keepercommander_version_for_apply: Any
    _get_folder_uid: Any
    _get_keeper_params: Any
    _get_manifest_source: Any
    _patch_login_record_data: Any
    _rotation_apply_is_enabled: Any
    _run_cmd: Any
    _with_keeper_session_refresh: Any

    def _record_owned_by_user(self, record_uid: str, item: Mapping[str, Any] | None = None) -> bool:
        """True only when Commander reports the logged-in user as the record owner.

        Unknown owners count as not owned, so an unverified record is never adopted.
        When in-process params are unavailable (subprocess/Service Mode), fall back
        strictly to ``user_permissions.owner`` from ``get --format json`` when present.
        """
        try:
            params = self._get_keeper_params()
        except CapabilityError:
            if isinstance(item, Mapping):
                perms = item.get("user_permissions")
                if isinstance(perms, Mapping) and perms.get("owner") is True:
                    return True
            return False
        owners = getattr(params, "record_owner_cache", None)
        if not owners:
            try:
                keeper_api_module().sync_down(params)
            except Exception:
                pass
        return self._vault_record_owner_verified(params, record_uid)

    @staticmethod
    def _vault_record_owner_verified(params: Any, keeper_uid: str) -> bool:
        """Use Commander's server-derived owner flag, never record/custom data.

        Sync-down populates RecordOwner.owner for the signed-in account. Its
        account_uid can default to that account even for non-owned records, so
        account UID equality, edit permission, and markers are not owner proof.
        """
        owners = getattr(params, "record_owner_cache", None)
        owner = owners.get(keeper_uid) if isinstance(owners, Mapping) else None
        return getattr(owner, "owner", None) is True

    def _assert_vault_record_owner(self, params: Any, keeper_uid: str) -> None:
        """Validate the exact native snapshot used by a mutation callback."""
        if not self._vault_record_owner_verified(params, keeper_uid):
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason="vault record native ownership is unverified; marker/adopt is not proof",
                next_action="use a record owned by the signed-in Keeper account",
            )

    def _require_vault_record_owner(
        self, keeper_uid: str, *, resource_type: str | None = None
    ) -> None:
        """Refresh native ownership immediately before mutating an existing record."""

        def check() -> None:
            params = self._get_keeper_params()
            keeper_api_module().sync_down(params)
            self._assert_vault_record_owner(params, keeper_uid)

        self._with_keeper_session_refresh(check)
        if resource_type is not None:
            LOGGER.info(
                "vault mutation preflight selected uid=%s type=%s owner=current-account",
                keeper_uid,
                resource_type,
            )

    def vault_delete_record(self, keeper_uid: str) -> None:
        """Delete using the same freshly verified native session on every attempt."""
        api = keeper_api_module()
        remove_command = record_remove_command_class()

        def remove_once() -> None:
            params = self._get_keeper_params()
            api.sync_down(params)
            self._assert_vault_record_owner(params, keeper_uid)
            # Refuse Commander's title/path fallback if the exact UID disappeared.
            if keeper_uid not in (getattr(params, "record_cache", None) or {}):
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason="vault delete: record UID not found in Commander cache after sync",
                    next_action="confirm the record uid and folder scope, then retry",
                )
            try:
                remove_command().execute(params, record=keeper_uid, force=True)
            finally:
                # Preserve the generic command path's read-cache invalidation,
                # including when a write succeeded but its response was lost.
                _invalidate_sync_down_cache(params)

        self._with_keeper_session_refresh(remove_once)

    def discover_marker_records(self) -> list[LiveRecord]:
        folder_uid = self._get_folder_uid()
        if not folder_uid:
            return []

        def sync_params() -> Any:
            params = self._get_keeper_params()
            keeper_api_module().sync_down(params)
            return params

        params = self._with_keeper_session_refresh(sync_params)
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
                # Overwrite any same-named custom field; this is provider evidence.
                owner_verified = self._vault_record_owner_verified(params, str(keeper_uid))
                records.append(
                    replace(
                        record,
                        owned=owner_verified,
                        payload={
                            **record.payload,
                            "_vault_owner_verified": owner_verified,
                        },
                    )
                )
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
            self._assert_vault_record_owner(params, keeper_uid)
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
        from keeper_manifest.providers._commander_handlers import (
            vault as _vault_mod,
        )

        try:
            record_add_command_cls = _vault_mod.record_add_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="RecordAddCommand",
                exc=exc,
                reason=f"cannot create vault record: keepercommander unavailable: {exc.reason}",
                next_action=_INSTALL_COMMANDER_NEXT_ACTION,
            ) from exc

        fields = list(after.get("fields") or [])
        should_generate = (
            bool(after.get("generate")) or _has_field_generate(fields)
        ) and not _has_explicit_password(fields)
        record_data: dict[str, Any] = {
            "type": commander_vault_record_type(after.get("type") or "login"),
            "title": str(after.get("title") or ""),
            "fields": _strip_field_generate(fields),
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
            execute_kwargs: dict[str, Any] = {
                "data": json.dumps(record_data),
                "force": False,
                "folder": self._get_folder_uid(),
                "attach": [],
                "labels": after.get("labels"),
            }
            if should_generate:
                # keepercommander.commands.recordv3.RecordAddCommand only generates
                # a password from the ``generate`` kwarg (it does not expand "$GEN").
                execute_kwargs["generate"] = True
            with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                return record_add_command_cls().execute(params, **execute_kwargs)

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
