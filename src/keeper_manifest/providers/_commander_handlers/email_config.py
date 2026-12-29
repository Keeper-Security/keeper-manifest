"""Handler for ``keeper-email.v1`` Commander integration."""

from __future__ import annotations

import base64
import importlib
import json as _json
import logging
import re
from collections.abc import Callable, Mapping
from contextlib import redirect_stderr, redirect_stdout
from functools import partial
from io import StringIO
from types import SimpleNamespace
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.metadata import MANAGER_NAME, MARKER_VERSION, is_accepted_manager
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.email_config import apply_email_config_changes
from keeper_manifest.providers._commander_facade import import_commander_module
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
    _is_live_commander_params,
)

_EMAIL_COMMANDS_MODULE = "keepercommander.commands.email_commands"
_EMAIL_LIST_ARGS = ["email-config", "list", "--format", "json"]
_SECRET_REF_PREFIX = "keeper-vault:records:"  # nosec B105
_RESOURCE_TYPE = "email_config"

RunCommander = Callable[[list[str]], str]
GetKeeperParams = Callable[[], Any]


def _email_sdk_call(call: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Discard SDK diagnostics: they may contain credentials, even on success."""
    disabled = logging.root.manager.disable
    try:
        logging.disable(logging.CRITICAL)
        with StringIO() as output, redirect_stdout(output), redirect_stderr(output):
            try:
                return call(*args, **kwargs)
            except (Exception, SystemExit) as exc:
                raise CapabilityError(
                    reason=f"email SDK operation failed ({type(exc).__name__}); diagnostics suppressed",
                    resource_type=_RESOURCE_TYPE,
                ) from None
    finally:
        logging.disable(disabled)


def _native_email_owner(params: Any, uid: str) -> bool:
    from keeper_manifest.providers._write_leases import require_verified_owner_flag

    return require_verified_owner_flag(getattr(params, "record_owner_cache", None), uid)


def _check_email_row_names(rows: list[dict[str, Any]]) -> None:
    seen: set[str] = set()
    for row in rows:
        name = row.get("name")
        if not isinstance(name, str) or not name:
            raise CapabilityError(reason="email name is unverified", resource_type=_RESOURCE_TYPE)
        folded = name.casefold()
        if folded in seen:
            raise CapabilityError(
                reason="ambiguous email configuration name", resource_type=_RESOURCE_TYPE
            )
        seen.add(folded)


class EmailConfigHandler:
    """Commander plan/apply + discover for ``keeper-email.v1``."""

    def __init__(
        self,
        *,
        run_cmd: RunCommander,
        get_keeper_params: GetKeeperParams,
    ) -> None:
        self._run_cmd = run_cmd
        self._get_keeper_params = get_keeper_params

    def _ensure_email_vault_ready(self, params: Any) -> None:
        if (
            not _is_live_commander_params(params)
            or getattr(params, "_km_vault_synced", False)
            or bool(getattr(params, "record_cache", None))
        ):
            return
        api = import_commander_module("keepercommander.api")
        _email_sdk_call(api.sync_down, params)
        setattr(params, "_km_vault_synced", True)

    def _refresh_email_vault(self, params: Any) -> None:
        api = import_commander_module("keepercommander.api")
        params.sync_data = True
        _email_sdk_call(api.sync_down, params)

    def _native_email_rows(self, params: Any) -> list[dict[str, Any]]:
        """Inspect all native email records, including rows Commander hides."""
        cache = getattr(params, "record_cache", None)
        if not isinstance(cache, Mapping):
            raise CapabilityError(
                reason="email native record snapshot is unavailable", resource_type=_RESOURCE_TYPE
            )
        vault = import_commander_module("keepercommander.vault")
        rows = []
        for uid in cache:
            record = _email_sdk_call(vault.KeeperRecord.load, params, uid)
            if record is None:
                raise CapabilityError(
                    reason="email native record snapshot is incomplete",
                    resource_type=_RESOURCE_TYPE,
                )
            if not isinstance(record, vault.TypedRecord):
                continue
            if record.record_uid != uid:
                raise CapabilityError(
                    reason="email native record UID mismatch", resource_type=_RESOURCE_TYPE
                )
            if record.record_type == "login" and any(
                field.label == "__email_config__" for field in record.custom
            ):
                rows.append({"name": record.title, "record_uid": uid})
        _check_email_row_names(rows)
        return rows

    def _check_email_name(self, params: Any, name: str, uid: str | None = None) -> None:
        for row in self._native_email_rows(params):
            if row["name"].casefold() == name.casefold() and row["record_uid"] != uid:
                raise CapabilityError(
                    reason="email name belongs to a preexisting or ambiguous record",
                    resource_type=_RESOURCE_TYPE,
                )

    @staticmethod
    def _check_email_destination(payload: Mapping[str, Any]) -> None:
        if payload.get("folder") is not None:
            raise CapabilityError(
                reason="explicit email folder destination is unsupported without native ownership proof",
                resource_type=_RESOURCE_TYPE,
                next_action="omit folder to create in the personal vault root",
            )

    def _preflight_email_change(self, params: Any, change: Change) -> None:
        if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            payload = {**(change.before or {}), **(change.after or {})}
            self._check_email_destination(payload)
            self._check_email_name(params, change.title, change.keeper_uid)
            secret_ref = payload.get("secret_ref")
            if secret_ref:
                _record_uid_from_secret_ref(str(secret_ref))
        if change.kind in (ChangeKind.UPDATE, ChangeKind.DELETE):
            self._verified_email_record(params, change)

    def _verify_email_secret_source(self, params: Any, record_uid: str) -> None:
        _require_canonical_email_record_uid(record_uid)
        cache = getattr(params, "record_cache", None)
        if not _is_live_commander_params(params) and not isinstance(cache, Mapping):
            return
        if not isinstance(cache, Mapping) or record_uid not in cache:
            raise CapabilityError(
                reason="email secret_ref record UID is absent from the native vault snapshot",
                resource_type=_RESOURCE_TYPE,
                next_action="verify the canonical record UID exists in the signed-in vault",
                context={"record_uid": record_uid},
            )
        if not _native_email_owner(params, record_uid):
            raise CapabilityError(
                reason="email secret_ref record must be natively owned by the signed-in account",
                resource_type=_RESOURCE_TYPE,
                next_action="use a secret record owned by the signed-in account",
                context={"record_uid": record_uid},
            )
        vault = import_commander_module("keepercommander.vault")
        native_record = _email_sdk_call(vault.KeeperRecord.load, params, record_uid)
        if native_record is None or getattr(native_record, "record_uid", None) != record_uid:
            raise CapabilityError(
                reason="email secret_ref native record identity could not be verified",
                resource_type=_RESOURCE_TYPE,
                next_action="refresh native vault state and verify the canonical record UID",
                context={"record_uid": record_uid},
            )

    def _resolve_verified_email_secret(self, params: Any, change: Change, secret_ref: str) -> str:
        # The apply helper may sync a cold vault after our plan preflight.
        self._refresh_email_vault(params)
        self._preflight_email_change(params, change)
        record_uid = _record_uid_from_secret_ref(secret_ref)
        self._verify_email_secret_source(params, record_uid)
        return self.resolve_email_secret_ref(secret_ref)

    def discover_email_configs(self, manifest_source: Any) -> dict[str, Any]:
        """Return live outbound email configs keyed by name."""
        _ = manifest_source
        output = _email_sdk_call(self._run_cmd, _EMAIL_LIST_ARGS)
        rows = _load_email_config_rows(output)
        _check_email_row_names(rows)
        params = _email_sdk_call(self._get_keeper_params)
        self._ensure_email_vault_ready(params)
        if isinstance(getattr(params, "record_cache", None), Mapping):
            # The SDK's list command excludes foreign records. Never let its
            # filtered result turn a foreign name into a CREATE.
            native = self._native_email_rows(params)
            for row in rows:
                if {"name": row["name"], "record_uid": row.get("record_uid")} not in native:
                    raise CapabilityError(
                        reason="email list identity does not match the native snapshot",
                        resource_type=_RESOURCE_TYPE,
                    )
            rows = native
        result = {}
        for row in rows:
            if not row.get("name"):
                continue
            payload = _normalise_email_config_row(row)
            uid = str(row.get("record_uid") or "")
            if uid:
                try:
                    mod = import_commander_module(_EMAIL_COMMANDS_MODULE)
                    vault = import_commander_module("keepercommander.vault")
                    record = _email_sdk_call(vault.KeeperRecord.load, params, uid)
                    owned = _native_email_owner(params, uid)
                    if owned:
                        config = _email_sdk_call(mod.load_email_config_from_record, params, uid)
                        for key in payload:
                            if hasattr(config, key):
                                payload[key] = getattr(config, key)
                    payload["record_uid"] = uid
                    marker = _email_marker(record)
                    payload["_ownership"] = _raw_email_marker(record)
                    payload["_current_owner"] = owned
                except CapabilityError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    raise CapabilityError(
                        reason=f"email-config record readback failed ({type(exc).__name__})",
                        resource_type=_RESOURCE_TYPE,
                        next_action="verify Commander login and email-config permissions",
                    ) from None
                manifest_name = (
                    manifest_source.get("name")
                    if isinstance(manifest_source, Mapping)
                    else getattr(manifest_source, "name", None)
                )
                if marker.get("manifest") == manifest_name:
                    payload["secret_ref"] = marker.get("secret_ref")
                    payload["uid_ref"] = marker.get("uid_ref")
            result[str(row["name"])] = payload
        return result

    def apply_email_config_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply email-config CREATE/UPDATE/DELETE via Commander."""
        _ensure_keepercommander_version_for_apply()
        changes = _email_plan_changes(plan)
        if not changes:
            return []

        if any(change.kind is ChangeKind.CONFLICT for change in changes):
            raise CapabilityError(
                reason="email plan has unresolved conflicts",
                next_action="resolve conflicts before applying",
            )
        if (
            any(change.kind is ChangeKind.DELETE for change in changes)
            and plan.allow_delete is not True
        ):
            raise CapabilityError(
                reason="email deletion requires explicit allow-delete",
                next_action="replan with allow-delete",
            )
        outcomes: list[ApplyOutcome] = []
        change_set = changes

        try:
            mod = importlib.import_module(_EMAIL_COMMANDS_MODULE)
            getattr(mod, "EmailConfigCreateCommand")
            create_cmd = SimpleNamespace(execute=self._create_email_record)
            delete_cmd = _email_sdk_call(getattr(mod, "EmailConfigDeleteCommand"))
        except (ImportError, AttributeError):
            raise CapabilityError(
                reason="email-config commands unavailable in keepercommander",
                resource_type=_RESOURCE_TYPE,
                next_action="upgrade keepercommander to 18.0.7+",
            ) from None

        params = _email_sdk_call(self._get_keeper_params)
        self._email_create_before: dict[str, set[str]] = {}
        try:
            if not dry_run:
                self._refresh_email_vault(params)
                # Validate all create names before any operation in this plan.
                for change in change_set:
                    self._preflight_email_change(params, change)
                    if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE) and (
                        change.after or {}
                    ).get("provider") in {"gmail-oauth", "microsoft-oauth"}:
                        raise CapabilityError(
                            reason="email OAuth authorization cannot be established by the declarative configuration schema",
                            uid_ref=change.uid_ref,
                            next_action="configure OAuth through Commander interactively before using declarative updates",
                        )
                    if change.kind is ChangeKind.CREATE:
                        self._email_create_before[change.title] = set(
                            getattr(params, "record_cache", {})
                        )
            for change in change_set:
                if not dry_run and change.kind in (
                    ChangeKind.CREATE,
                    ChangeKind.UPDATE,
                    ChangeKind.DELETE,
                ):
                    self._refresh_email_vault(params)
                    self._preflight_email_change(params, change)
                outcomes.extend(
                    apply_email_config_changes(
                        params=params,
                        changes=[change],
                        create_command=create_cmd,
                        delete_command=delete_cmd,
                        resolve_secret=None
                        if dry_run
                        else partial(self._resolve_verified_email_secret, params, change),
                        dry_run=dry_run,
                        update_config=self._update_email_record,
                        record_created=self._record_email_created,
                        delete_config=self._delete_email_record,
                    )
                )
        except CapabilityError as exc:
            if exc.__cause__ is not None:
                raise CapabilityError(
                    reason="email-config apply failed; diagnostics suppressed",
                    resource_type=_RESOURCE_TYPE,
                ) from None
            raise
        except Exception as exc:  # noqa: BLE001
            raise CapabilityError(
                reason=f"email-config apply failed ({type(exc).__name__}); diagnostics suppressed",
                resource_type=_RESOURCE_TYPE,
                next_action="verify Commander login and email-config permissions",
            ) from None
        return outcomes

    def _verified_email_record(self, params: Any, change: Change) -> Any:
        uid = change.keeper_uid
        if not uid:
            raise CapabilityError(
                reason="email operation requires a verified record UID and ownership",
                uid_ref=change.uid_ref,
            )
        vault = import_commander_module("keepercommander.vault")
        record = _email_sdk_call(vault.KeeperRecord.load, params, uid)
        marker = _email_marker(record)
        if (
            not isinstance(record, vault.TypedRecord)
            or record.record_uid != uid
            or marker.get("manifest") != change.manifest_name
            or marker.get("uid_ref") != change.uid_ref
            or not _native_email_owner(params, uid)
        ):
            raise CapabilityError(
                reason="email record ownership identity or current account owner is unverified",
                uid_ref=change.uid_ref,
            )
        return record

    def _delete_email_record(self, params: Any, change: Change) -> str:
        self._refresh_email_vault(params)
        self._verified_email_record(params, change)
        uid = str(change.keeper_uid)
        if uid not in getattr(params, "record_cache", {}):
            raise CapabilityError(
                reason="email native UID is missing", resource_type=_RESOURCE_TYPE
            )
        mod = import_commander_module("keepercommander.commands.record")
        command = _email_sdk_call(mod.RecordRemoveCommand)
        _email_sdk_call(command.execute, params, record=uid, force=True)
        self._refresh_email_vault(params)
        if uid in params.record_cache:
            raise CapabilityError(
                reason="email UID deletion readback failed", uid_ref=change.uid_ref
            )
        return uid

    def _create_email_record(self, params: Any, **kwargs: Any) -> str:
        self._check_email_destination(kwargs)
        self._refresh_email_vault(params)
        self._check_email_name(params, kwargs["name"])
        mod = importlib.import_module(_EMAIL_COMMANDS_MODULE)
        config = _email_sdk_call(
            mod.EmailConfig,
            record_uid="",
            name=kwargs["name"],
            provider=kwargs["provider"],
            from_address=kwargs.get("from_address"),
            from_name=kwargs.get("from_name", "Keeper Commander"),
        )
        for key, value in kwargs.items():
            if key != "folder":
                setattr(config, key, value)
        uid = _email_sdk_call(mod.create_email_config_record, params, config, None)
        if not uid:
            raise CapabilityError(
                reason="native email create did not return its new record UID",
                resource_type=_RESOURCE_TYPE,
            )
        if not hasattr(self, "_created_email_uids"):
            self._created_email_uids: dict[str, str] = {}
        self._created_email_uids[str(kwargs["name"])] = str(uid)
        return str(uid)

    def _record_email_created(self, params: Any, change: Change, kwargs: dict[str, Any]) -> str:
        self._refresh_email_vault(params)
        mod = import_commander_module(_EMAIL_COMMANDS_MODULE)
        uid = getattr(self, "_created_email_uids", {}).get(change.title)
        if not uid or uid in getattr(self, "_email_create_before", {}).get(change.title, {uid}):
            raise CapabilityError(
                reason="created email configuration is not a verified new record; preexisting record cannot be claimed",
                resource_type=_RESOURCE_TYPE,
                next_action="inspect the created configuration before retrying",
            )
        self._check_email_name(params, change.title, uid)
        if not _native_email_owner(params, uid):
            raise CapabilityError(reason="created email record native ownership is unverified")
        config = _email_sdk_call(mod.load_email_config_from_record, params, uid)
        for key, expected in kwargs.items():
            if key == "folder":
                continue
            observed = getattr(config, key, None)
            if observed != expected:
                raise CapabilityError(
                    reason=f"created email configuration readback mismatch for {key}; ownership was not claimed",
                    uid_ref=change.uid_ref,
                )
        vault = import_commander_module("keepercommander.vault")
        record = _email_sdk_call(vault.KeeperRecord.load, params, uid)
        if _email_marker(record):
            raise CapabilityError(
                reason="new email configuration already has ownership metadata",
                uid_ref=change.uid_ref,
            )
        self._save_email_marker(params, record, change)
        return str(uid)

    def _save_email_marker(self, params: Any, record: Any, change: Change) -> None:
        vault = import_commander_module("keepercommander.vault")
        management = import_commander_module("keepercommander.record_management")
        uid = getattr(record, "record_uid", None)
        self._refresh_email_vault(params)
        record = _email_sdk_call(vault.KeeperRecord.load, params, uid)
        if (
            not uid
            or not isinstance(record, vault.TypedRecord)
            or record.record_uid != uid
            or not _native_email_owner(params, uid)
        ):
            raise CapabilityError(
                reason="email marker native ownership is unverified", resource_type=_RESOURCE_TYPE
            )
        if change.kind is not ChangeKind.CREATE:
            record = self._verified_email_record(params, change)
        elif _email_marker(record):
            raise CapabilityError(reason="created email record already has ownership metadata")
        marker = {
            "manager": MANAGER_NAME,
            "version": MARKER_VERSION,
            "manifest": change.manifest_name,
            "uid_ref": change.uid_ref,
            "secret_ref": (change.after or {}).get("secret_ref"),
        }
        _set_email_field(
            record.custom,
            "text",
            "keeper_manifest_email",
            _json.dumps(marker, sort_keys=True),
            vault,
        )
        _email_sdk_call(management.update_record, params, record)
        self._refresh_email_vault(params)
        observed = _email_sdk_call(vault.KeeperRecord.load, params, record.record_uid)
        if _email_marker(observed) != marker:
            raise CapabilityError(
                reason="email reference metadata readback failed",
                resource_type=_RESOURCE_TYPE,
                next_action="inspect the configuration before retrying",
            )

    def _update_email_record(self, params: Any, change: Change, kwargs: dict[str, Any]) -> str:
        vault = import_commander_module("keepercommander.vault")
        management = import_commander_module("keepercommander.record_management")
        self._refresh_email_vault(params)
        record = self._verified_email_record(params, change)
        uid = change.keeper_uid
        self._check_email_name(params, kwargs.get("name", change.title), uid)
        from keeper_manifest.core.boundaries.identity import select_unique_by_key  # noqa: PLC0415

        provider = kwargs.get("provider")
        provider_field = select_unique_by_key(
            record.custom,
            key=lambda f: f.label,
            target="provider",
            entity_label="email provider field",
        )
        old_provider = (
            provider_field.value[0] if provider_field is not None and provider_field.value else None
        )
        if provider != old_provider or "folder" in kwargs:
            raise CapabilityError(
                reason="email provider or folder replacement is unsupported in-place",
                resource_type=_RESOURCE_TYPE,
                next_action="create a separate configuration and migrate references",
            )
        record.title = kwargs.get("name", record.title)
        custom_keys = {
            "from_address",
            "from_name",
            "smtp_host",
            "smtp_port",
            "smtp_use_tls",
            "smtp_use_ssl",
            "aws_region",
            "oauth_client_id",
            "oauth_client_secret",
            "oauth_tenant_id",
        }
        expected = {}
        for key in custom_keys.intersection(kwargs):
            value = str(kwargs[key]).lower() if isinstance(kwargs[key], bool) else str(kwargs[key])
            _set_email_field(record.custom, "text", key, value, vault)
            expected[("custom", key)] = value
        login_key = {"smtp": "smtp_username", "ses": "aws_access_key"}.get(str(provider))
        password_key = {
            "smtp": "smtp_password",
            "ses": "aws_secret_key",
            "sendgrid": "sendgrid_api_key",
        }.get(str(provider))
        for field_key, typ in ((login_key, "login"), (password_key, "password")):
            if field_key and field_key in kwargs:
                _set_email_field(record.fields, typ, "", kwargs[field_key], vault)
                expected[("fields", typ)] = kwargs[field_key]
        _email_sdk_call(management.update_record, params, record)
        self._refresh_email_vault(params)
        observed = self._verified_email_record(params, change)
        for (collection, key), value in expected.items():
            if not any(
                (f.label if collection == "custom" else f.type) == key and f.value == [value]
                for f in getattr(observed, collection, [])
            ):
                raise CapabilityError(
                    reason="email update readback failed; reference metadata not advanced",
                    resource_type=_RESOURCE_TYPE,
                    next_action="inspect the existing configuration before retrying",
                )
        self._save_email_marker(params, observed, change)
        return str(uid)

    def _resolve_email_secret_uid(self, record_uid: str) -> str:
        record_payload = _load_record_payload(self._run_cmd, record_uid)
        secret = _extract_secret_from_record(record_payload)
        if not secret:
            raise CapabilityError(
                reason="vault record does not expose a usable secret value",
                resource_type=_RESOURCE_TYPE,
                next_action="store secret in the record password or a password field",
                context={"record_uid": record_uid},
            )
        return secret

    def resolve_email_secret_ref(self, secret_ref: str) -> str:
        record_uid = _record_uid_from_secret_ref(secret_ref)
        params = _email_sdk_call(self._get_keeper_params)
        self._ensure_email_vault_ready(params)
        self._verify_email_secret_source(params, record_uid)
        return self._resolve_email_secret_uid(record_uid)


def _raw_email_marker(record: Any) -> dict[str, Any]:
    for field in getattr(record, "custom", []):
        if field.label == "keeper_manifest_email" and field.value:
            try:
                value = _json.loads(field.value[0])
                return value if isinstance(value, dict) else {}
            except (ValueError, TypeError):
                return {}
    return {}


def _email_marker(record: Any) -> dict[str, Any]:
    for field in getattr(record, "custom", []):
        if field.label == "keeper_manifest_email" and field.value:
            try:
                value = _json.loads(field.value[0])
                return (
                    value
                    if isinstance(value, dict)
                    and is_accepted_manager(value.get("manager"))
                    and value.get("version") == MARKER_VERSION
                    else {}
                )
            except (ValueError, TypeError):
                return {}
    return {}


def _set_email_field(fields: list[Any], typ: str, label: str, value: Any, vault: Any) -> None:
    for field in fields:
        if field.type == typ and field.label == label:
            field.value = [value]
            return
    fields.append(_email_sdk_call(vault.TypedField.new_field, typ, value, label))


def _email_plan_changes(plan: Plan) -> list[Change]:
    ordered = plan.ordered()
    seen = {id(change) for change in ordered}
    candidates = ordered + [change for change in plan.changes if id(change) not in seen]
    return [change for change in candidates if change.resource_type == _RESOURCE_TYPE]


def _load_email_config_rows(stdout: str) -> list[dict[str, Any]]:
    if not stdout or not stdout.strip():
        return []
    try:
        payload = _json.loads(stdout)
    except (ValueError, TypeError):
        raise CapabilityError(
            reason="email-config list returned non-JSON output; diagnostics suppressed",
            resource_type=_RESOURCE_TYPE,
            next_action="run `keeper email-config list --format json` and inspect output",
        ) from None
    if isinstance(payload, dict):
        rows = (
            payload.get("configs")
            or payload.get("rows")
            or payload.get("result")
            or payload.get("email_configs")
            or []
        )
    else:
        rows = payload
    if not isinstance(rows, list):
        return []
    return [dict(row) for row in rows if isinstance(row, Mapping)]


def _normalise_email_config_row(row: Mapping[str, Any]) -> dict[str, Any]:
    def pick(field: str, *aliases: str) -> Any:
        for key in (field, *aliases):
            if key in row:
                return row[key]
        return None

    return {
        "name": pick("name"),
        "provider": pick("provider"),
        "from_address": pick("from_address", "fromAddress", "from_email", "fromEmail"),
        "from_name": pick("from_name", "fromName"),
        "folder": pick("folder"),
        "smtp_host": pick("smtp_host", "smtpHost"),
        "smtp_port": pick("smtp_port", "smtpPort"),
        "smtp_username": pick("smtp_username", "smtpUsername"),
        "smtp_use_tls": pick("smtp_use_tls", "smtpUseTls"),
        "smtp_use_ssl": pick("smtp_use_ssl", "smtpUseSsl"),
        "aws_region": pick("aws_region", "awsRegion"),
        "aws_access_key": pick("aws_access_key", "awsAccessKey"),
        "oauth_client_id": pick("oauth_client_id", "oauthClientId"),
        "oauth_tenant_id": pick("oauth_tenant_id", "oauthTenantId"),
    }


def _require_canonical_email_record_uid(uid: str) -> str:
    if not isinstance(uid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{22}", uid):
        raise CapabilityError(
            reason=(
                "email secret_ref requires an exact canonical 22-character record UID; "
                "titles and paths are not accepted"
            ),
            resource_type=_RESOURCE_TYPE,
            next_action="use keeper-vault:records:<22-char-canonical-UID> for email secrets",
        )
    try:
        canonical = (
            base64.urlsafe_b64encode(base64.urlsafe_b64decode(uid + "==")).decode().rstrip("=")
        )
    except Exception:  # noqa: BLE001
        canonical = ""
    if canonical != uid:
        raise CapabilityError(
            reason=(
                "email secret_ref requires an exact canonical 22-character record UID; "
                "non-canonical encodings are not accepted"
            ),
            resource_type=_RESOURCE_TYPE,
            next_action="use keeper-vault:records:<22-char-canonical-UID> for email secrets",
        )
    return uid


def _record_uid_from_secret_ref(secret_ref: str) -> str:
    if not secret_ref.startswith(_SECRET_REF_PREFIX):
        raise CapabilityError(
            reason="unsupported email secret_ref format",
            resource_type=_RESOURCE_TYPE,
            next_action="use keeper-vault:records:<UID> for email secrets",
        )
    parts = secret_ref.split(":", 2)
    if len(parts) < 3 or not parts[2]:
        raise CapabilityError(
            reason="email secret_ref missing record UID",
            resource_type=_RESOURCE_TYPE,
            next_action="use keeper-vault:records:<UID>",
        )
    return _require_canonical_email_record_uid(parts[2])


def _load_record_payload(run_cmd: Any, record_uid: str) -> dict[str, Any]:
    _require_canonical_email_record_uid(record_uid)
    stdout = _email_sdk_call(run_cmd, ["get", record_uid, "--format", "json"])
    if not stdout or not stdout.strip():
        raise CapabilityError(
            reason="keeper get returned empty output",
            resource_type=_RESOURCE_TYPE,
            next_action="verify record UID and Commander session permissions",
            context={"record_uid": record_uid},
        )
    try:
        payload = _json.loads(stdout)
    except (ValueError, TypeError):
        raise CapabilityError(
            reason="keeper get returned non-JSON output; diagnostics suppressed",
            resource_type=_RESOURCE_TYPE,
            next_action="run `keeper get <UID> --format json` and inspect output",
            context={"record_uid": record_uid},
        ) from None
    if isinstance(payload, list):
        if len(payload) != 1:
            raise CapabilityError(
                reason="keeper get did not return a single exact record",
                resource_type=_RESOURCE_TYPE,
                next_action="verify canonical record UID and Commander output format",
                context={"record_uid": record_uid},
            )
        payload = payload[0]
    if not isinstance(payload, dict):
        raise CapabilityError(
            reason="keeper get output is not a JSON object",
            resource_type=_RESOURCE_TYPE,
            next_action="verify record UID and Commander output format",
            context={"record_uid": record_uid},
        )
    returned_uid = payload.get("record_uid") or payload.get("uid")
    if not isinstance(returned_uid, str) or returned_uid != record_uid:
        raise CapabilityError(
            reason="keeper get returned a missing or mismatched record UID",
            resource_type=_RESOURCE_TYPE,
            next_action="use an exact canonical vault record UID; title/path resolution is refused",
            context={"record_uid": record_uid},
        )
    return payload


def _extract_secret_from_record(payload: Mapping[str, Any]) -> str | None:
    password = payload.get("password")
    if isinstance(password, str) and password:
        return password
    fields = payload.get("fields") or []
    if isinstance(fields, list):
        for field in fields:
            if not isinstance(field, Mapping):
                continue
            f_type = str(field.get("type") or "")
            if f_type not in {"password", "passcode", "secret", "apiKey", "token"}:
                continue
            value = field.get("value")
            if isinstance(value, list) and value:
                return str(value[0])
            if isinstance(value, str) and value:
                return value
    return None


__all__ = [
    "EmailConfigHandler",
    "_email_plan_changes",
    "_extract_secret_from_record",
    "_load_email_config_rows",
    "_normalise_email_config_row",
    "_record_uid_from_secret_ref",
]
