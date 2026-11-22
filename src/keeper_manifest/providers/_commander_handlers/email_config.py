"""Handler for ``keeper-email.v1`` Commander integration."""

from __future__ import annotations

import importlib
import json as _json
from collections.abc import Callable, Mapping
from types import SimpleNamespace
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.metadata import MANAGER_NAME, MARKER_VERSION, is_accepted_manager
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import extract_structured_secrets, redact_command_output
from keeper_manifest.providers._commander.email_config import apply_email_config_changes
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
        api = importlib.import_module("keepercommander.api")
        api.sync_down(params)
        setattr(params, "_km_vault_synced", True)

    def discover_email_configs(self, manifest_source: Any) -> dict[str, Any]:
        """Return live outbound email configs keyed by name."""
        _ = manifest_source
        try:
            output = self._run_cmd(_EMAIL_LIST_ARGS)
        except CapabilityError:
            raise
        except Exception as exc:  # noqa: BLE001
            clean_exc = redact_command_output(_EMAIL_LIST_ARGS, str(exc))
            raise CapabilityError(
                reason=f"email-config list failed: {type(exc).__name__}: {clean_exc}",
                resource_type=_RESOURCE_TYPE,
                next_action="verify Commander login and email-config permissions",
            ) from exc
        rows = _load_email_config_rows(output)
        result = {}
        for row in rows:
            if not row.get("name"):
                continue
            payload = _normalise_email_config_row(row)
            uid = str(row.get("record_uid") or "")
            if uid:
                try:
                    mod = importlib.import_module(_EMAIL_COMMANDS_MODULE)
                    params = self._get_keeper_params()
                    self._ensure_email_vault_ready(params)
                    config = mod.load_email_config_from_record(params, uid)
                    for key in payload:
                        if hasattr(config, key):
                            payload[key] = getattr(config, key)
                    payload["record_uid"] = uid
                    vault = importlib.import_module("keepercommander.vault")
                    record = vault.KeeperRecord.load(params, uid)
                    marker = _email_marker(record)
                    payload["_ownership"] = _raw_email_marker(record)
                    payload["_current_owner"] = bool(mod._is_owned_email_config_record(params, uid))
                except CapabilityError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    clean_exc = redact_command_output(None, str(exc))
                    raise CapabilityError(
                        reason=(
                            f"email-config record readback failed: {type(exc).__name__}: "
                            f"{clean_exc}"
                        ),
                        resource_type=_RESOURCE_TYPE,
                        next_action="verify Commander login and email-config permissions",
                    ) from exc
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
            delete_cmd = getattr(mod, "EmailConfigDeleteCommand")()
        except (ImportError, AttributeError) as exc:
            raise CapabilityError(
                reason="email-config commands unavailable in keepercommander",
                resource_type=_RESOURCE_TYPE,
                next_action="upgrade keepercommander to 18.0.7+",
            ) from exc

        resolve_secret = None if dry_run else self.resolve_email_secret_ref
        params = self._get_keeper_params()
        known_secrets = extract_structured_secrets([(c.before, c.after) for c in change_set])
        self._email_create_before: dict[str, set[str]] = {}
        try:
            if not dry_run:
                self._ensure_email_vault_ready(params)
                # Validate all create names before any operation in this plan.
                for change in change_set:
                    if change.kind in (ChangeKind.UPDATE, ChangeKind.DELETE):
                        self._verified_email_record(params, change)
                    if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE) and (
                        change.after or {}
                    ).get("provider") in {"gmail-oauth", "microsoft-oauth"}:
                        raise CapabilityError(
                            reason="email OAuth authorization cannot be established by the declarative configuration schema",
                            uid_ref=change.uid_ref,
                            next_action="configure OAuth through Commander interactively before using declarative updates",
                        )
                    if change.kind is ChangeKind.CREATE:
                        uid = mod.find_email_config_record(params, change.title)
                        if uid:
                            raise CapabilityError(
                                reason="email create name already belongs to a preexisting record",
                                uid_ref=change.uid_ref,
                            )
                        self._email_create_before[change.title] = set(
                            getattr(params, "record_cache", {})
                        )
            outcomes.extend(
                apply_email_config_changes(
                    params=params,
                    changes=change_set,
                    create_command=create_cmd,
                    delete_command=delete_cmd,
                    resolve_secret=resolve_secret,
                    dry_run=dry_run,
                    update_config=self._update_email_record,
                    record_created=self._record_email_created,
                    delete_config=self._delete_email_record,
                )
            )
        except CapabilityError:
            raise
        except Exception as exc:  # noqa: BLE001
            clean_exc = redact_command_output(None, str(exc), extra_secrets=known_secrets)
            raise CapabilityError(
                reason=f"email-config apply failed: {type(exc).__name__}: {clean_exc}",
                resource_type=_RESOURCE_TYPE,
                next_action="verify Commander login and email-config permissions",
            ) from exc
        return outcomes

    def _verified_email_record(self, params: Any, change: Change) -> Any:
        uid = change.keeper_uid
        if not uid:
            raise CapabilityError(
                reason="email operation requires a verified record UID and ownership",
                uid_ref=change.uid_ref,
            )
        vault = importlib.import_module("keepercommander.vault")
        record = vault.KeeperRecord.load(params, uid)
        marker = _email_marker(record)
        mod = importlib.import_module(_EMAIL_COMMANDS_MODULE)
        if (
            not isinstance(record, vault.TypedRecord)
            or marker.get("manifest") != change.manifest_name
            or marker.get("uid_ref") != change.uid_ref
            or not mod._is_owned_email_config_record(params, uid)
        ):
            raise CapabilityError(
                reason="email record ownership identity or current account owner is unverified",
                uid_ref=change.uid_ref,
            )
        return record

    def _delete_email_record(self, params: Any, change: Change) -> str:
        self._verified_email_record(params, change)
        uid = str(change.keeper_uid)
        mod = importlib.import_module("keepercommander.commands.record")
        mod.RecordRemoveCommand().execute(params, record=uid, force=True)
        api = importlib.import_module("keepercommander.api")
        params.sync_data = True
        api.sync_down(params)
        if uid in params.record_cache:
            raise CapabilityError(
                reason="email UID deletion readback failed", uid_ref=change.uid_ref
            )
        return uid

    def _create_email_record(self, params: Any, **kwargs: Any) -> str:
        mod = importlib.import_module(_EMAIL_COMMANDS_MODULE)
        config = mod.EmailConfig(
            record_uid="",
            name=kwargs["name"],
            provider=kwargs["provider"],
            from_address=kwargs.get("from_address"),
            from_name=kwargs.get("from_name", "Keeper Commander"),
        )
        for key, value in kwargs.items():
            if key != "folder":
                setattr(config, key, value)
        uid = mod.create_email_config_record(params, config, kwargs.get("folder"))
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
        api = importlib.import_module("keepercommander.api")
        params.sync_data = True
        api.sync_down(params)
        mod = importlib.import_module(_EMAIL_COMMANDS_MODULE)
        uid = mod.find_email_config_record(params, change.title)
        if (
            not uid
            or uid in getattr(self, "_email_create_before", {}).get(change.title, {uid})
            or uid != getattr(self, "_created_email_uids", {}).get(change.title)
        ):
            raise CapabilityError(
                reason="created email configuration is not a verified new record; preexisting record cannot be claimed",
                resource_type=_RESOURCE_TYPE,
                next_action="inspect the created configuration before retrying",
            )
        config = mod.load_email_config_from_record(params, uid)
        for key, expected in kwargs.items():
            if key == "folder":
                continue
            observed = getattr(config, key, None)
            if observed != expected:
                raise CapabilityError(
                    reason=f"created email configuration readback mismatch for {key}; ownership was not claimed",
                    uid_ref=change.uid_ref,
                )
        vault = importlib.import_module("keepercommander.vault")
        record = vault.KeeperRecord.load(params, uid)
        if _email_marker(record):
            raise CapabilityError(
                reason="new email configuration already has ownership metadata",
                uid_ref=change.uid_ref,
            )
        self._save_email_marker(params, record, change)
        return str(uid)

    def _save_email_marker(self, params: Any, record: Any, change: Change) -> None:
        vault = importlib.import_module("keepercommander.vault")
        management = importlib.import_module("keepercommander.record_management")
        api = importlib.import_module("keepercommander.api")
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
        management.update_record(params, record)
        params.sync_data = True
        api.sync_down(params)
        observed = vault.KeeperRecord.load(params, record.record_uid)
        if _email_marker(observed) != marker:
            raise CapabilityError(
                reason="email reference metadata readback failed",
                resource_type=_RESOURCE_TYPE,
                next_action="inspect the configuration before retrying",
            )

    def _update_email_record(self, params: Any, change: Change, kwargs: dict[str, Any]) -> str:
        vault = importlib.import_module("keepercommander.vault")
        management = importlib.import_module("keepercommander.record_management")
        api = importlib.import_module("keepercommander.api")
        uid = change.keeper_uid or (change.before or {}).get("record_uid")
        record = vault.KeeperRecord.load(params, uid) if uid else None
        marker = _email_marker(record)
        if (
            not isinstance(record, vault.TypedRecord)
            or marker.get("manifest") != change.manifest_name
            or marker.get("uid_ref") != change.uid_ref
        ):
            raise CapabilityError(
                reason="email record ownership or complete old state cannot be verified",
                resource_type=_RESOURCE_TYPE,
                next_action="adopt the existing configuration safely before updating",
            )
        provider = kwargs.get("provider")
        old_provider = next(
            (f.value[0] for f in record.custom if f.label == "provider" and f.value), None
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
        management.update_record(params, record)
        params.sync_data = True
        api.sync_down(params)
        observed = vault.KeeperRecord.load(params, str(uid))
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

    def resolve_email_secret_ref(self, secret_ref: str) -> str:
        record_uid = _record_uid_from_secret_ref(secret_ref)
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
    fields.append(vault.TypedField.new_field(typ, value, label))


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
    except Exception as exc:  # noqa: BLE001
        raise CapabilityError(
            reason=f"email-config list returned non-JSON output: {exc}",
            resource_type=_RESOURCE_TYPE,
            next_action="run `keeper email-config list --format json` and inspect output",
            context={"stdout": stdout[-400:]},
        ) from exc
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


def _record_uid_from_secret_ref(secret_ref: str) -> str:
    if not secret_ref.startswith(_SECRET_REF_PREFIX):
        raise CapabilityError(
            reason=f"unsupported secret_ref format: {secret_ref!r}",
            resource_type=_RESOURCE_TYPE,
            next_action="use keeper-vault:records:<UID> for email secrets",
        )
    parts = secret_ref.split(":", 2)
    if len(parts) < 3 or not parts[2]:
        raise CapabilityError(
            reason=f"secret_ref missing record UID: {secret_ref!r}",
            resource_type=_RESOURCE_TYPE,
            next_action="use keeper-vault:records:<UID>",
        )
    return parts[2]


def _load_record_payload(run_cmd: Any, record_uid: str) -> dict[str, Any]:
    stdout = run_cmd(["get", record_uid, "--format", "json"])
    if not stdout or not stdout.strip():
        raise CapabilityError(
            reason="keeper get returned empty output",
            resource_type=_RESOURCE_TYPE,
            next_action="verify record UID and Commander session permissions",
            context={"record_uid": record_uid},
        )
    try:
        payload = _json.loads(stdout)
    except Exception as exc:  # noqa: BLE001
        raise CapabilityError(
            reason=f"keeper get returned non-JSON output: {exc}",
            resource_type=_RESOURCE_TYPE,
            next_action="run `keeper get <UID> --format json` and inspect output",
            context={"record_uid": record_uid, "stdout": stdout[-400:]},
        ) from exc
    if isinstance(payload, list):
        payload = payload[0] if payload else {}
    if not isinstance(payload, dict):
        raise CapabilityError(
            reason="keeper get output is not a JSON object",
            resource_type=_RESOURCE_TYPE,
            next_action="verify record UID and Commander output format",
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
