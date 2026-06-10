"""Handler for ``keeper-email.v1`` Commander integration."""

from __future__ import annotations

import importlib
import json as _json
from collections.abc import Callable, Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.email_config import apply_email_config_changes
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)

_EMAIL_COMMANDS_MODULE = "keepercommander.commands.email_commands"
_EMAIL_LIST_ARGS = ["email-config", "list", "--format", "json"]
_SECRET_REF_PREFIX = "keeper-vault:records:"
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

    def discover_email_configs(self, manifest_source: Any) -> dict[str, Any]:
        """Return live outbound email configs keyed by name."""
        _ = manifest_source
        try:
            output = self._run_cmd(_EMAIL_LIST_ARGS)
        except CapabilityError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise CapabilityError(
                reason=f"email-config list failed: {type(exc).__name__}: {exc}",
                resource_type=_RESOURCE_TYPE,
                next_action="verify Commander login and email-config permissions",
            ) from exc
        rows = _load_email_config_rows(output)
        return {
            str(row.get("name")): _normalise_email_config_row(row)
            for row in rows
            if row.get("name")
        }

    def apply_email_config_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply email-config CREATE/UPDATE/DELETE via Commander."""
        _ensure_keepercommander_version_for_apply()
        changes = _email_plan_changes(plan)
        if not changes:
            return []

        outcomes: list[ApplyOutcome] = []
        conflicts = [change for change in changes if change.kind is ChangeKind.CONFLICT]
        if conflicts:
            outcomes.extend(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="conflict",
                    details={"reason": change.reason or "blocked"},
                )
                for change in conflicts
            )
        change_set = [change for change in changes if change.kind is not ChangeKind.CONFLICT]

        try:
            mod = importlib.import_module(_EMAIL_COMMANDS_MODULE)
            create_cmd = getattr(mod, "EmailConfigCreateCommand")()
            delete_cmd = getattr(mod, "EmailConfigDeleteCommand")()
        except (ImportError, AttributeError) as exc:
            raise CapabilityError(
                reason="email-config commands unavailable in keepercommander",
                resource_type=_RESOURCE_TYPE,
                next_action="upgrade keepercommander to 18.0.7+",
            ) from exc

        resolve_secret = None if dry_run else self.resolve_email_secret_ref
        params = self._get_keeper_params()
        outcomes.extend(
            apply_email_config_changes(
                params=params,
                changes=change_set,
                create_command=create_cmd,
                delete_command=delete_cmd,
                resolve_secret=resolve_secret,
                dry_run=dry_run,
            )
        )
        return outcomes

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
