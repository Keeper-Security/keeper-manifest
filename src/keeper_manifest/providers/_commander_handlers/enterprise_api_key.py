"""Handler for ``keeper-enterprise-api-key.v1`` Commander integration."""

from __future__ import annotations

import datetime
import io
import json
import logging
from collections.abc import Callable, Mapping, Sequence
from contextlib import redirect_stderr, redirect_stdout
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.enterprise.enterprise_api_key_diff import _normalise_roles
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import (
    noop_outcome,
    outcome,
    reason_conflict_outcome,
    skipped_kind_outcome,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_facade import import_commander_module
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)

_RESOURCE_TYPE = "enterprise_api_key"
_TOKEN_REDACTED = "***REDACTED***"  # nosec B105
_ALLOWED_EXPIRES = frozenset({"24h", "7d", "30d", "1y", "never"})
_ALLOWED_INTEGRATION_NAMES = frozenset({"SIEM", "CSPM", "BILLING"})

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
            mod = import_commander_module("keepercommander.commands.enterprise_api_keys")
            list_cmd_cls = getattr(mod, "ApiKeyListCommand", None)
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
        if list_cmd_cls is None:
            raise CapabilityError.from_command(
                family="keeper-enterprise-api-key.v1",
                command="ApiKeyListCommand",
                reason="keeper-enterprise-api-key.v1 discovery requires ApiKeyListCommand",
                next_action=(
                    "upgrade keepercommander to a release that provides "
                    "keepercommander.commands.enterprise_api_keys.ApiKeyListCommand"
                ),
            )

        def _run_list() -> list[dict[str, Any]]:
            params = self._get_keeper_params()
            return _query_live_api_keys(mod, list_cmd_cls, params)

        try:
            return _run_silent_api_key_sdk(lambda: self._with_keeper_session_refresh(_run_list))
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
                outcomes.append(reason_conflict_outcome(change))
                continue
            if change.kind in (ChangeKind.NOOP, ChangeKind.SKIP):
                outcomes.append(skipped_kind_outcome(change, dry_run))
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
                noop_outcome(change, {"skipped": change.kind.value, "dry_run": dry_run})
            )
        return outcomes

    def apply_enterprise_api_key_create(
        self,
        change: Change,
        *,
        dry_run: bool,
    ) -> ApplyOutcome:
        payload = dict(change.after or {})
        name = str(payload.get("name") or change.title or change.uid_ref or "").strip()
        integrations = _commander_roles(payload.get("roles"))
        expires = str(payload.get("expires") or "never").strip()
        if dry_run:
            return outcome(
                change,
                "create",
                {
                    "dry_run": True,
                    "name": name,
                    "roles": integrations,
                    "integrations": integrations,
                    "expires": expires,
                },
            )

        if not name:
            raise CapabilityError.from_command(
                family="keeper-enterprise-api-key.v1",
                command="ApiKeyGenerateCommand",
                reason="keeper-enterprise-api-key.v1 CREATE requires a non-empty name",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="set api_keys[].name before applying",
            )
        if expires not in _ALLOWED_EXPIRES:
            raise CapabilityError.from_command(
                family="keeper-enterprise-api-key.v1",
                command="ApiKeyGenerateCommand",
                reason=f"keeper-enterprise-api-key.v1 CREATE unsupported expires value: {expires!r}",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="use one of 24h, 7d, 30d, 1y, never",
            )
        _validate_integrations_spec(integrations, change=change)

        try:
            mod = import_commander_module("keepercommander.commands.enterprise_api_keys")
            generate_cmd_cls = getattr(mod, "ApiKeyGenerateCommand", None)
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
        if generate_cmd_cls is None or not callable(getattr(generate_cmd_cls, "execute", None)):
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
            )
        self._ensure_keepercommander_version_for_apply()
        list_cmd_cls = getattr(mod, "ApiKeyListCommand", None)
        started = False

        def _run_create() -> tuple[dict[str, Any], str]:
            nonlocal started
            if started:
                raise CapabilityError.from_command(
                    family="keeper-enterprise-api-key.v1",
                    command="ApiKeyGenerateCommand",
                    reason="public-api-key generate result is uncertain; automatic replay refused",
                    uid_ref=change.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action="list existing public API keys and re-plan before retrying",
                )
            params = self._get_keeper_params()
            started = True
            raw = generate_cmd_cls().execute(
                params,
                name=name,
                integrations=integrations,
                expires=expires,
                format="json",
            )
            response = _json_object(raw)
            if not response or not str(response.get("token") or "").strip():
                raise CapabilityError.from_command(
                    family="keeper-enterprise-api-key.v1",
                    command="ApiKeyGenerateCommand",
                    reason=(
                        "public-api-key generate returned no verified token response "
                        "(command failed or made no RPC)"
                    ),
                    uid_ref=change.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action="verify Enterprise Public API key permissions and integration eligibility",
                )
            resp_name = response.get("name")
            if resp_name not in (None, "") and str(resp_name) != name:
                raise CapabilityError.from_command(
                    family="keeper-enterprise-api-key.v1",
                    command="ApiKeyGenerateCommand",
                    reason="public-api-key generate response name did not match requested key name",
                    uid_ref=change.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action="inspect existing enterprise API keys before retrying",
                )
            resolved_id = _response_token_id(response)
            if not resolved_id and _supports_native_rest_list(mod):
                live_after = _query_live_api_keys(mod, list_cmd_cls, params)
                active_matches = [
                    row
                    for row in live_after
                    if _row_is_active(row) and str(row.get("name") or "") == name
                ]
                if not active_matches:
                    raise CapabilityError.from_command(
                        family="keeper-enterprise-api-key.v1",
                        command="ApiKeyGenerateCommand",
                        reason=(
                            "public-api-key generate failed postcondition readback: "
                            "created key not found in active token list"
                        ),
                        uid_ref=change.uid_ref or "",
                        resource_type=change.resource_type,
                        next_action="inspect enterprise public API keys and re-plan",
                    )
                if len(active_matches) == 1 and active_matches[0].get("token_id"):
                    resolved_id = str(active_matches[0]["token_id"])
            return response, resolved_id

        try:
            _response, token_id = _run_silent_api_key_sdk(
                lambda: self._with_keeper_session_refresh(_run_create)
            )
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise-api-key.v1",
                command="ApiKeyGenerateCommand",
                reason=f"public-api-key generate failed ({type(exc).__name__}); diagnostics suppressed",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="verify Enterprise Public API key permissions, then retry",
            ) from None

        details: dict[str, Any] = {
            "name": name,
            "roles": integrations,
            "integrations": integrations,
            "expires": expires,
            "token": _TOKEN_REDACTED,
        }
        if token_id:
            details["token_id"] = token_id
        return outcome(change, "create", details, keeper_uid=token_id)

    def apply_enterprise_api_key_delete(
        self,
        change: Change,
        *,
        dry_run: bool,
    ) -> ApplyOutcome:
        token_id = _delete_token_id(change)
        target_name = str((change.before or {}).get("name") or "").strip()
        if dry_run:
            return outcome(
                change,
                "delete",
                {"dry_run": True, "token_id": token_id, "name": target_name, "force": True},
                keeper_uid=str(token_id),
            )
        if not target_name:
            raise CapabilityError.from_command(
                family="keeper-enterprise-api-key.v1",
                command="ApiKeyRevokeCommand",
                reason=(
                    "keeper-enterprise-api-key.v1 DELETE requires an exact key name in "
                    "change.before alongside token_id; refusing unsafe revocation"
                ),
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="re-plan against live public-api-key discovery before revoking",
            )

        try:
            mod = import_commander_module("keepercommander.commands.enterprise_api_keys")
            revoke_cmd_cls = getattr(mod, "ApiKeyRevokeCommand", None)
            list_cmd_cls = getattr(mod, "ApiKeyListCommand", None)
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
        if revoke_cmd_cls is None or not callable(getattr(revoke_cmd_cls, "execute", None)):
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
            )
        if not _supports_native_rest_list(mod) and (
            list_cmd_cls is None or not callable(getattr(list_cmd_cls, "execute", None))
        ):
            raise CapabilityError.from_command(
                family="keeper-enterprise-api-key.v1",
                command="ApiKeyRevokeCommand",
                reason=(
                    "public-api-key revoke requires authoritative pre/post list verification; "
                    "ApiKeyListCommand is unavailable"
                ),
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="upgrade keepercommander and verify public-api-key list access",
            )
        self._ensure_keepercommander_version_for_apply()
        started = False

        def _run_delete() -> None:
            nonlocal started
            if started:
                raise CapabilityError.from_command(
                    family="keeper-enterprise-api-key.v1",
                    command="ApiKeyRevokeCommand",
                    reason="public-api-key revoke result is uncertain; automatic replay refused",
                    uid_ref=change.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action="inspect live public API keys and re-plan before retrying",
                )
            params = self._get_keeper_params()
            before_rows = _query_live_api_keys(mod, list_cmd_cls, params)
            folded_matches = [
                row
                for row in before_rows
                if str(row.get("name") or "").strip().casefold() == target_name.casefold()
            ]
            active_folded = [row for row in folded_matches if _row_is_active(row)]
            if len(folded_matches) != 1 or len(active_folded) != 1:
                raise CapabilityError.from_command(
                    family="keeper-enterprise-api-key.v1",
                    command="ApiKeyRevokeCommand",
                    reason=(
                        "unsafe public-api-key revocation refused: target key name is missing, "
                        "inactive, or shared by multiple enterprise API keys"
                    ),
                    uid_ref=change.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action=(
                        "verify unique active key identity in Admin Console before revoking"
                    ),
                )
            matched = active_folded[0]
            if str(matched.get("name") or "") != target_name:
                raise CapabilityError.from_command(
                    family="keeper-enterprise-api-key.v1",
                    command="ApiKeyRevokeCommand",
                    reason=(
                        "unsafe public-api-key revocation refused: live key name casing does not "
                        "match planned target"
                    ),
                    uid_ref=change.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action="re-plan against live public-api-key discovery before revoking",
                )
            live_tid = matched.get("token_id")
            if live_tid not in (None, ""):
                if str(live_tid) != str(token_id):
                    raise CapabilityError.from_command(
                        family="keeper-enterprise-api-key.v1",
                        command="ApiKeyRevokeCommand",
                        reason=(
                            "unsafe public-api-key revocation refused: live token_id does not "
                            "match planned token_id"
                        ),
                        uid_ref=change.uid_ref or "",
                        resource_type=change.resource_type,
                        next_action="re-plan against fresh public-api-key discovery before revoking",
                    )
            else:
                before_payload = change.before or {}
                for meta_key in ("enterprise_id", "issued_date", "expiration_date"):
                    planned_val = before_payload.get(meta_key)
                    live_val = matched.get(meta_key)
                    if (
                        planned_val not in (None, "")
                        and live_val not in (None, "")
                        and str(planned_val) != str(live_val)
                    ):
                        raise CapabilityError.from_command(
                            family="keeper-enterprise-api-key.v1",
                            command="ApiKeyRevokeCommand",
                            reason=(
                                f"unsafe public-api-key revocation refused: live {meta_key} "
                                "drifted from planned key identity"
                            ),
                            uid_ref=change.uid_ref or "",
                            resource_type=change.resource_type,
                            next_action=(
                                "re-plan against fresh public-api-key discovery before revoking"
                            ),
                        )
                planned_roles = _normalise_roles(before_payload.get("roles"))
                live_roles = _normalise_roles(matched.get("roles"))
                if planned_roles and live_roles and planned_roles != live_roles:
                    raise CapabilityError.from_command(
                        family="keeper-enterprise-api-key.v1",
                        command="ApiKeyRevokeCommand",
                        reason=(
                            "unsafe public-api-key revocation refused: live integration roles "
                            "drifted from planned key identity"
                        ),
                        uid_ref=change.uid_ref or "",
                        resource_type=change.resource_type,
                        next_action="re-plan against fresh public-api-key discovery before revoking",
                    )
            started = True
            revoke_cmd_cls().execute(
                params,
                name=target_name,
                force=True,
            )
            after_rows = _query_live_api_keys(mod, list_cmd_cls, params)
            still_active = [
                row
                for row in after_rows
                if _row_is_active(row)
                and (
                    str(row.get("token_id") or "") == str(token_id)
                    or str(row.get("name") or "").strip().casefold() == target_name.casefold()
                )
            ]
            if still_active:
                raise CapabilityError.from_command(
                    family="keeper-enterprise-api-key.v1",
                    command="ApiKeyRevokeCommand",
                    reason=(
                        "public-api-key revoke failed postcondition verification: "
                        "target key remains active"
                    ),
                    uid_ref=change.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action="verify Enterprise Public API key permissions and inspect active keys",
                )

        try:
            _run_silent_api_key_sdk(lambda: self._with_keeper_session_refresh(_run_delete))
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise-api-key.v1",
                command="ApiKeyRevokeCommand",
                reason=f"public-api-key revoke failed ({type(exc).__name__}); diagnostics suppressed",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="verify Enterprise Public API key permissions and token_id, then retry",
            ) from None

        return outcome(
            change,
            "delete",
            {"token_id": token_id, "name": target_name, "force": True},
            keeper_uid=str(token_id),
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
        roles = _first_value(out, "roles", "integrations", "integration", "permissions")
        if token_id not in (None, ""):
            out["token_id"] = str(token_id)
        if enterprise_id not in (None, ""):
            out["enterprise_id"] = enterprise_id
        if name not in (None, ""):
            out["name"] = str(name)
        if roles not in (None, ""):
            out["roles"] = roles
        if "status" not in out and isinstance(out.get("active"), bool):
            out["status"] = "Active" if out["active"] else "Revoked"
        return out
    if isinstance(row, Sequence) and not isinstance(row, str | bytes | bytearray):
        if len(row) == 6:
            headers_6 = (
                "enterprise_id",
                "name",
                "status",
                "issued_date",
                "expiration_date",
                "roles",
            )
            return {headers_6[index]: value for index, value in enumerate(row)}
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


def _run_silent_api_key_sdk(operation: Callable[[], Any]) -> Any:
    """Suppress raw SDK print/logging output so tokens and diagnostics never leak."""
    root = logging.getLogger()
    previous_handlers = root.handlers[:]
    with io.StringIO() as sink:
        capture = logging.StreamHandler(sink)
        root.handlers = [capture]
        try:
            with redirect_stdout(sink), redirect_stderr(sink):
                return operation()
        finally:
            root.handlers = previous_handlers
            capture.close()


def _supports_native_rest_list(mod: Any) -> bool:
    api_mod = getattr(mod, "api", None)
    pb2_mod = getattr(mod, "publicapi_pb2", None)
    return bool(
        getattr(mod, "__file__", None)
        and callable(getattr(api_mod, "communicate_rest", None))
        and hasattr(pb2_mod, "ListPublicApiTokenRequest")
        and hasattr(pb2_mod, "PublicApiTokenResponseList")
    )


def _query_live_api_keys(mod: Any, list_cmd_cls: Any, params: Any) -> list[dict[str, Any]]:
    """Query live keys preserving ``enterprisePublicApiTokenId`` when native SDK is active."""
    if _supports_native_rest_list(mod):
        pb2 = mod.publicapi_pb2
        rq = pb2.ListPublicApiTokenRequest()
        rq.statusFilter = pb2.StatusFilter.ALL
        rs = mod.api.communicate_rest(
            params,
            rq,
            "public_api/list_token",
            rs_type=pb2.PublicApiTokenResponseList,
        )
        now_ms = int(datetime.datetime.now(datetime.UTC).timestamp() * 1000)
        rows: list[dict[str, Any]] = []
        for token in getattr(rs, "tokens", None) or []:
            issued_str = ""
            if getattr(token, "issuedDate", 0):
                dt = datetime.datetime.fromtimestamp(token.issuedDate / 1000)
                issued_str = dt.strftime("%Y-%m-%d %H:%M:%S")
            exp_ms = getattr(token, "expirationDate", 0)
            if exp_ms:
                dt = datetime.datetime.fromtimestamp(exp_ms / 1000)
                exp_str = dt.strftime("%Y-%m-%d %H:%M:%S")
            else:
                exp_str = "Never"
            integrations_str = ", ".join(
                f"{item.apiIntegrationTypeName}:{item.actionType}"
                for item in (getattr(token, "integrations", None) or [])
            )
            is_active = getattr(token, "active", True) is not False
            if not is_active:
                status = "Revoked"
            elif exp_ms and exp_ms < now_ms:
                status = "Expired"
            else:
                status = "Active"
            tid = getattr(token, "enterprisePublicApiTokenId", None)
            rows.append(
                _normalise_row(
                    {
                        "token_id": str(tid) if tid not in (None, 0, "") else "",
                        "enterprise_id": getattr(token, "enterprise_id", None),
                        "name": getattr(token, "name", ""),
                        "active": is_active,
                        "status": status,
                        "issued_date": issued_str,
                        "expiration_date": exp_str,
                        "roles": integrations_str,
                    }
                )
            )
        return rows
    if list_cmd_cls is None:
        return []
    return _normalise_list_result(list_cmd_cls().execute(params, format="json"))


def _row_is_active(row: Mapping[str, Any]) -> bool:
    if row.get("active") is False:
        return False
    status = str(row.get("status") or "Active").strip().lower()
    return status not in {"revoked", "inactive", "expired", "deleted"}


def _validate_integrations_spec(integrations: str, *, change: Change) -> None:
    if not integrations:
        raise CapabilityError.from_command(
            family="keeper-enterprise-api-key.v1",
            command="ApiKeyGenerateCommand",
            reason="keeper-enterprise-api-key.v1 CREATE requires at least one integration role",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="declare at least one SIEM, CSPM, or BILLING role on api_keys[].roles",
        )
    for spec in integrations.split(","):
        part = spec.strip()
        if ":" not in part:
            raise CapabilityError.from_command(
                family="keeper-enterprise-api-key.v1",
                command="ApiKeyGenerateCommand",
                reason=f"invalid integration specification {part!r}",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="use SIEM, CSPM, or BILLING with read/read_write action",
            )
        role_name, action_id = part.split(":", 1)
        if role_name.strip().upper() not in _ALLOWED_INTEGRATION_NAMES or action_id.strip() not in {
            "1",
            "2",
        }:
            raise CapabilityError.from_command(
                family="keeper-enterprise-api-key.v1",
                command="ApiKeyGenerateCommand",
                reason=f"unsupported integration specification {part!r}",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="use SIEM, CSPM, or BILLING with read (1) or read_write (2)",
            )


def _delete_token_id(change: Change) -> int:
    raw = (
        change.keeper_uid
        or (change.before or {}).get("keeper_uid")
        or (change.before or {}).get("token_id")
    )
    if raw is None or isinstance(raw, bool) or str(raw).strip() == "":
        raise CapabilityError.from_command(
            family="keeper-enterprise-api-key.v1",
            command="ApiKeyRevokeCommand",
            reason="keeper-enterprise-api-key.v1 DELETE requires token_id",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="set keeper_uid from Commander enterprisePublicApiTokenId before deleting",
        )
    try:
        parsed = int(raw)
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
    if parsed <= 0:
        raise CapabilityError.from_command(
            family="keeper-enterprise-api-key.v1",
            command="ApiKeyRevokeCommand",
            reason=f"keeper-enterprise-api-key.v1 DELETE token_id must be positive: {raw!r}",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="refresh public-api-key list and use the positive numeric token_id",
        )
    return parsed


__all__ = [
    "_TOKEN_REDACTED",
    "EnterpriseApiKeyHandler",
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
