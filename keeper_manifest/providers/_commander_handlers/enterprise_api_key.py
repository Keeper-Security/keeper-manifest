"""Handler for ``keeper-enterprise-api-key.v1`` Commander integration."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)

_RESOURCE_TYPE = "enterprise_api_key"
_TOKEN_REDACTED = "***REDACTED***"

GetKeeperParams = Callable[[], Any]
SessionRefresh = Callable[[Callable[[], Any]], Any]
EnsureCommanderVersion = Callable[[], None]


class EnterpriseApiKeyHandler:
    """Commander discovery and apply for Enterprise Public API keys."""

    def __init__(
        self,
        *,
        get_keeper_params: GetKeeperParams,
        with_keeper_session_refresh: SessionRefresh,
        ensure_keepercommander_version_for_apply: EnsureCommanderVersion = (
            _ensure_keepercommander_version_for_apply
        ),
    ) -> None:
        self._get_keeper_params = get_keeper_params
        self._with_keeper_session_refresh = with_keeper_session_refresh
        self._ensure_keepercommander_version_for_apply = ensure_keepercommander_version_for_apply

    def discover_enterprise_api_keys(self) -> list[dict[str, Any]]:
        """Return Commander ``public-api-key list --format json`` rows."""
        try:
            from keepercommander.commands.enterprise_api_keys import ApiKeyListCommand
        except ImportError as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise-api-key.v1",
                command="ApiKeyListCommand",
                reason="keeper-enterprise-api-key.v1 discovery requires ApiKeyListCommand",
                next_action=(
                    "upgrade keepercommander to a release that provides "
                    "keepercommander.commands.enterprise_api_keys.ApiKeyListCommand"
                ),
                exc=exc,
            ) from exc

        def _run_list() -> Any:
            return ApiKeyListCommand().execute(self._get_keeper_params(), format="json")

        try:
            result = self._with_keeper_session_refresh(_run_list)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise-api-key.v1",
                command="ApiKeyListCommand",
                reason=f"public-api-key list failed: {type(exc).__name__}: {exc}",
                resource_type=_RESOURCE_TYPE,
                next_action="verify Commander enterprise admin permissions, then retry",
                exc=exc,
            ) from exc
        return _normalise_list_result(result)

    def apply_enterprise_api_key_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply Enterprise Public API key CREATE/DELETE rows via Commander."""
        changes = _api_key_plan_changes(plan)
        outcomes: list[ApplyOutcome] = []
        for change in changes:
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid or "",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            if change.kind in (ChangeKind.NOOP, ChangeKind.SKIP):
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid or "",
                        action="noop",
                        details={"dry_run": dry_run, "skipped": change.kind.value},
                    )
                )
                continue
            if change.kind is ChangeKind.UPDATE:
                raise CapabilityError.from_command(
                    family="keeper-enterprise-api-key.v1",
                    reason="keeper-enterprise-api-key.v1 does not support UPDATE; keys are immutable",
                    uid_ref=change.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action="revoke the key and create a replacement",
                )
            if change.kind is ChangeKind.CREATE:
                outcomes.append(self.apply_enterprise_api_key_create(change, dry_run=dry_run))
                continue
            if change.kind is ChangeKind.DELETE:
                outcomes.append(self.apply_enterprise_api_key_delete(change, dry_run=dry_run))
                continue
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="noop",
                    details={"skipped": change.kind.value, "dry_run": dry_run},
                )
            )
        return outcomes

    def apply_enterprise_api_key_create(
        self,
        change: Change,
        *,
        dry_run: bool,
    ) -> ApplyOutcome:
        payload = dict(change.after or {})
        name = str(payload.get("name") or change.title or change.uid_ref or "")
        roles = _commander_roles(payload.get("roles"))
        expires = str(payload.get("expires") or "never")
        if dry_run:
            return ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid="",
                action="create",
                details={
                    "dry_run": True,
                    "name": name,
                    "roles": roles,
                    "expires": expires,
                },
            )

        try:
            from keepercommander.commands.enterprise_api_keys import ApiKeyGenerateCommand
        except ImportError as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise-api-key.v1",
                command="ApiKeyGenerateCommand",
                reason="keeper-enterprise-api-key.v1 create requires ApiKeyGenerateCommand",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action=(
                    "upgrade keepercommander to a release that provides "
                    "keepercommander.commands.enterprise_api_keys.ApiKeyGenerateCommand"
                ),
                exc=exc,
            ) from exc
        self._ensure_keepercommander_version_for_apply()

        def _run_create() -> Any:
            return ApiKeyGenerateCommand().execute(
                self._get_keeper_params(),
                name=name,
                roles=roles,
                expires=expires,
                format="json",
            )

        try:
            result = self._with_keeper_session_refresh(_run_create)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise-api-key.v1",
                command="ApiKeyGenerateCommand",
                reason=f"public-api-key generate failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="verify Enterprise Public API key permissions, then retry",
                exc=exc,
            ) from exc

        response = _json_object(result)
        token_id = _response_token_id(response)
        details: dict[str, Any] = {
            "name": name,
            "roles": roles,
            "expires": expires,
            "token": _TOKEN_REDACTED,
        }
        if token_id:
            details["token_id"] = token_id
        return ApplyOutcome(
            uid_ref=change.uid_ref or "",
            keeper_uid=token_id,
            action="create",
            details=details,
        )

    def apply_enterprise_api_key_delete(
        self,
        change: Change,
        *,
        dry_run: bool,
    ) -> ApplyOutcome:
        token_id = _delete_token_id(change)
        if dry_run:
            return ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid=str(token_id),
                action="delete",
                details={"dry_run": True, "token_id": token_id, "force": True},
            )

        try:
            from keepercommander.commands.enterprise_api_keys import ApiKeyRevokeCommand
        except ImportError as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise-api-key.v1",
                command="ApiKeyRevokeCommand",
                reason="keeper-enterprise-api-key.v1 delete requires ApiKeyRevokeCommand",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action=(
                    "upgrade keepercommander to a release that provides "
                    "keepercommander.commands.enterprise_api_keys.ApiKeyRevokeCommand"
                ),
                exc=exc,
            ) from exc
        self._ensure_keepercommander_version_for_apply()

        def _run_delete() -> Any:
            return ApiKeyRevokeCommand().execute(
                self._get_keeper_params(),
                token_id=token_id,
                force=True,
            )

        try:
            self._with_keeper_session_refresh(_run_delete)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise-api-key.v1",
                command="ApiKeyRevokeCommand",
                reason=f"public-api-key revoke failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="verify Enterprise Public API key permissions and token_id, then retry",
                exc=exc,
            ) from exc

        return ApplyOutcome(
            uid_ref=change.uid_ref or "",
            keeper_uid=str(token_id),
            action="delete",
            details={"token_id": token_id, "force": True},
        )


def _api_key_plan_changes(plan: Plan) -> list[Change]:
    ordered = plan.ordered()
    seen = {id(change) for change in ordered}
    return ordered + [change for change in plan.changes if id(change) not in seen]


def _normalise_list_result(result: Any) -> list[dict[str, Any]]:
    parsed = _json_value(result)
    if isinstance(parsed, Mapping):
        for key in ("api_keys", "tokens", "rows", "result"):
            rows = parsed.get(key)
            if isinstance(rows, Sequence) and not isinstance(rows, str | bytes | bytearray):
                return [_normalise_row(row) for row in rows]
        return []
    if isinstance(parsed, Sequence) and not isinstance(parsed, str | bytes | bytearray):
        return [_normalise_row(row) for row in parsed]
    return []


def _normalise_row(row: Any) -> dict[str, Any]:
    if isinstance(row, Mapping):
        out = dict(row)
        token_id = _first_value(
            out,
            "token_id",
            "enterprisePublicApiTokenId",
            "enterprise_public_api_token_id",
            "id",
        )
        enterprise_id = _first_value(out, "enterprise_id", "enterpriseId")
        name = _first_value(
            out,
            "name",
            "key_name",
            "keyName",
            "token_name",
            "tokenName",
            "api_key_name",
            "apiKeyName",
            "public_api_key_name",
            "publicApiKeyName",
        )
        roles = _first_value(out, "roles", "integrations", "permissions")
        if token_id not in (None, ""):
            out["token_id"] = str(token_id)
        if enterprise_id not in (None, ""):
            out["enterprise_id"] = enterprise_id
        if name not in (None, ""):
            out["name"] = str(name)
        if roles not in (None, ""):
            out["roles"] = roles
        return out
    if isinstance(row, Sequence) and not isinstance(row, str | bytes | bytearray):
        headers = (
            "token_id",
            "enterprise_id",
            "name",
            "status",
            "issued_date",
            "expiration_date",
            "roles",
        )
        return {headers[index]: value for index, value in enumerate(row[: len(headers)])}
    return {}


def _first_value(row: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        value = row.get(key)
        if value not in (None, ""):
            return value
    return None


def _json_value(value: Any) -> Any:
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        try:
            return json.loads(text)
        except ValueError:
            return []
    return value


def _json_object(value: Any) -> dict[str, Any]:
    parsed = _json_value(value)
    if isinstance(parsed, Mapping):
        return dict(parsed)
    return {}


def _response_token_id(response: Mapping[str, Any]) -> str:
    value = (
        response.get("token_id")
        or response.get("enterprisePublicApiTokenId")
        or response.get("enterprise_public_api_token_id")
        or response.get("id")
    )
    return str(value or "")


def _commander_roles(raw: Any) -> str:
    if not isinstance(raw, Sequence) or isinstance(raw, str | bytes | bytearray):
        return ""
    specs: list[str] = []
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        name = str(item.get("name") or item.get("role_name") or item.get("roleName") or "")
        if not name:
            continue
        action = item.get("action", item.get("action_type", item.get("actionType", "read")))
        action_id = 2 if str(action).strip().lower() in {"2", "read_write"} else 1
        specs.append(f"{name.upper()}:{action_id}")
    return ",".join(specs)


def _delete_token_id(change: Change) -> int:
    raw = (
        change.keeper_uid
        or (change.before or {}).get("keeper_uid")
        or (change.before or {}).get("token_id")
    )
    if raw is None or str(raw).strip() == "":
        raise CapabilityError.from_command(
            family="keeper-enterprise-api-key.v1",
            command="ApiKeyRevokeCommand",
            reason="keeper-enterprise-api-key.v1 DELETE requires token_id",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="set keeper_uid from Commander enterprisePublicApiTokenId before deleting",
        )
    try:
        return int(raw)
    except (TypeError, ValueError) as exc:
        raise CapabilityError.from_command(
            family="keeper-enterprise-api-key.v1",
            command="ApiKeyRevokeCommand",
            reason=f"keeper-enterprise-api-key.v1 DELETE token_id must be numeric: {raw!r}",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="refresh public-api-key list and use the numeric token_id",
            exc=exc,
        ) from exc


__all__ = [
    "EnterpriseApiKeyHandler",
    "_TOKEN_REDACTED",
    "_api_key_plan_changes",
    "_commander_roles",
    "_delete_token_id",
    "_first_value",
    "_json_object",
    "_json_value",
    "_normalise_list_result",
    "_normalise_row",
    "_response_token_id",
]
