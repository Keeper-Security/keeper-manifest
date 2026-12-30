"""Commander Service Mode REST provider."""

from __future__ import annotations

import dataclasses
import json
import os
import re
import shlex
import time as _time
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import (
    ApplyOutcome,
    ContextIdentity,
    LiveRecord,
    Provider,
    VerifiedOutcome,
)
from keeper_manifest.core.metadata import (
    MARKER_FIELD_LABEL,
    MARKER_VERSION,
    decode_marker,
    encode_marker,
    is_accepted_manager,
    is_ownership_marker_label,
    is_primary_marker_label,
    serialize_marker,
)
from keeper_manifest.core.planner import Plan, PreparedPlan
from keeper_manifest.core.redact import (
    _redact_argv,
    _split_command_tokens,
    extract_structured_secrets,
    redact_command_output,
    scrub_diagnostic_context,
)
from keeper_manifest.providers._commander_cli_helpers import _record_from_get
from keeper_manifest.providers.commander_cli import (
    _detect_unsupported_capabilities,
    _rotation_apply_is_enabled,
)
from keeper_manifest.providers.service_client import (
    CommanderServiceClient,
    ServiceOperationTimeoutError,
    _accepts_explicit_kwarg,
    _explicit_kwargs,
    _validate_non_negative_number,
)

_SUCCESS_STATUSES = {"completed", "complete", "success", "succeeded", "done", ""}
_FAILED_STATUSES = {"failed", "failure", "error", "expired", "cancelled", "canceled"}
# This adapter intentionally supports readable record fields only. Credential,
# relationship and PAM settings writes require the full Commander provider.
_RECORD_TYPES = frozenset({"login", "pamMachine", "pamDatabase", "pamDirectory", "pamUser"})
_FIELD_TOKENS = {
    "login": "f.login",
    "url": "f.url",
    # f.text ignores a label when there is only one standard text field.
    # Exact label matching avoids overwriting an unrelated standard field.
    "database_type": "text.databaseType",
    "database_id": "text.databaseId",
    "directory_type": "text.directoryType",
    "directory_id": "text.directoryId",
    "operating_system": "text.operatingSystem",
}
_METADATA_KEYS = frozenset({"uid_ref", "keeper_uid", "record_uid", "type", "title"})
_RECORD_KEYS = _METADATA_KEYS | {"notes", "host", "port", *_FIELD_TOKENS}
_RESOURCE_COMMANDS: dict[str, str] = {}  # Compatibility helper; never builds PAM commands.


class CommanderServiceProvider(Provider):
    """HTTP provider for Commander Service Mode REST API v2."""

    def __init__(
        self,
        base_url: str = "http://localhost:4020",
        api_key: str | None = None,
        timeout: int = 300,
        *,
        manifest_source: dict[str, Any] | None = None,
        folder_uid: str | None = None,
        client: CommanderServiceClient | None = None,
    ) -> None:
        """Configure authenticated service access and optional manifest/folder scope."""
        api_key = api_key or os.environ.get("KEEPER_SERVICE_API_KEY") or ""
        if not api_key:
            raise CapabilityError(
                reason="Commander Service Mode API key is required",
                next_action="set KEEPER_SERVICE_API_KEY",
            )
        _validate_non_negative_number(timeout, name="timeout")
        self.base_url = base_url or "http://localhost:4020"
        self.api_key = api_key
        self.timeout = timeout
        self._manifest_source = manifest_source or {}
        self._folder_uid = folder_uid
        self._service_user: str | None = None
        self._service_user_loaded = False
        self._client = client or CommanderServiceClient(
            self.base_url,
            self.api_key,
            timeout=timeout,
        )

    def _durable_context_identity(self) -> Any:
        import hashlib
        from urllib.parse import urlsplit

        from keeper_manifest.core.apply_state import DurableContextIdentity

        # Only settings on the client that actually sends requests partition
        # this credential scope. They never establish an account binding.
        parsed = urlsplit(str(getattr(self._client, "base_url", "") or ""))
        endpoint = (
            parsed.scheme.lower(),
            (parsed.hostname or "").lower(),
            parsed.port,
            parsed.path.rstrip("/"),
        )
        key = str(getattr(self._client, "api_key", "") or "")
        fingerprint = hashlib.sha256(
            json.dumps([endpoint, key], separators=(",", ":")).encode()
        ).hexdigest()
        return DurableContextIdentity(
            provider="service",
            folder_uid=self._folder_uid or "",
            provider_scope=fingerprint,
            account_binding_verified=False,
        )

    def _apply_plan_with_run_session(
        self, plan: Any, *, dry_run: Any = False, run_session: Any
    ) -> Any:
        previous = getattr(self, "_apply_run_session", None)
        self._apply_run_session = run_session
        try:
            return self.apply_plan(plan, dry_run=dry_run)
        finally:
            self._apply_run_session = previous

    def _execute(self, command: str, filedata: dict[str, Any] | None = None) -> dict[str, Any]:
        """POST async, poll status, return result. Raise CapabilityError on failure."""
        op_timeout = _validate_non_negative_number(self.timeout, name="timeout")
        extra_secrets = extract_structured_secrets(filedata)
        if self.api_key:
            extra_secrets.add(self.api_key)
        client_api_key = getattr(self._client, "api_key", None)
        if isinstance(client_api_key, str) and client_api_key:
            extra_secrets.add(client_api_key)
        safe_cmd = " ".join(_redact_argv(_split_command_tokens(command)))
        clock_fn = getattr(self._client, "_now", None) or _time.monotonic
        started_at = float(clock_fn())
        deadline = started_at + op_timeout
        deadline_aware = hasattr(self._client, "_now") or _accepts_explicit_kwarg(
            self._client._post_async, "deadline"
        )
        request_id: str | None = None
        try:
            if _accepts_explicit_kwarg(self._client._post_async, "deadline"):
                request_id = self._client._post_async(
                    command,
                    filedata,
                    **_explicit_kwargs(
                        self._client._post_async,
                        deadline=deadline,
                        started_at=started_at,
                        op_timeout=op_timeout,
                    ),
                )
            else:
                request_id = self._client._post_async(command, filedata)
            if _accepts_explicit_kwarg(self._client._poll_status, "deadline"):
                status_payload = self._client._poll_status(
                    request_id,
                    self.timeout,
                    **_explicit_kwargs(
                        self._client._poll_status,
                        deadline=deadline,
                        started_at=started_at,
                        op_timeout=op_timeout,
                    ),
                )
            else:
                status_payload = self._client._poll_status(request_id, self.timeout)
        except CapabilityError as exc:
            exc.reason = redact_command_output(command, exc.reason, extra_secrets=extra_secrets)
            if exc.next_action:
                exc.next_action = redact_command_output(
                    command,
                    exc.next_action,
                    extra_secrets=extra_secrets,
                )
            exc.context = scrub_diagnostic_context(
                exc.context,
                command=command,
                extra_secrets=extra_secrets,
            )
            raise
        except TimeoutError as exc:
            timeout_err = ServiceOperationTimeoutError(
                phase="submit" if request_id is None else "poll",
                timeout_seconds=op_timeout,
                elapsed_seconds=max(0.0, float(clock_fn()) - started_at),
                request_id=request_id,
            )
            timeout_err.reason = redact_command_output(
                command, timeout_err.reason, extra_secrets=extra_secrets
            )
            if timeout_err.next_action:
                timeout_err.next_action = redact_command_output(
                    command, timeout_err.next_action, extra_secrets=extra_secrets
                )
            timeout_err.context = scrub_diagnostic_context(
                timeout_err.context, command=command, extra_secrets=extra_secrets
            )
            raise timeout_err from exc
        except Exception as exc:
            clean = redact_command_output(command, str(exc), extra_secrets=extra_secrets)
            raise CapabilityError(
                reason=f"Commander Service Mode request failed: {type(exc).__name__}: {clean}",
                next_action="inspect Commander Service Mode connectivity and request logs",
            ) from exc

        status = _status(status_payload)
        if status in _FAILED_STATUSES:
            raw_reason = _failure_reason(status_payload, fallback=f"command {safe_cmd!r} {status}")
            raise CapabilityError(
                reason=redact_command_output(command, raw_reason, extra_secrets=extra_secrets),
                next_action="inspect Commander Service Mode request logs and retry after fixing the command",
                context=scrub_diagnostic_context(
                    {"request_id": request_id, "status": status_payload},
                    command=command,
                    extra_secrets=extra_secrets,
                ),
            )
        if status not in _SUCCESS_STATUSES:
            clean_status = redact_command_output(
                command,
                str(status),
                extra_secrets=extra_secrets,
            )
            raise CapabilityError(
                reason=f"Commander Service Mode returned unknown status {clean_status!r}",
                next_action="check service-mode API v2 compatibility",
                context=scrub_diagnostic_context(
                    {"request_id": request_id, "status": status_payload},
                    command=command,
                    extra_secrets=extra_secrets,
                ),
            )
        try:
            if deadline_aware and float(clock_fn()) >= deadline:
                raise ServiceOperationTimeoutError(
                    phase="result",
                    timeout_seconds=op_timeout,
                    elapsed_seconds=max(0.0, float(clock_fn()) - started_at),
                    request_id=request_id,
                )
            if _accepts_explicit_kwarg(self._client._get_result, "deadline"):
                result = self._client._get_result(
                    request_id,
                    **_explicit_kwargs(
                        self._client._get_result,
                        deadline=deadline,
                        started_at=started_at,
                        op_timeout=op_timeout,
                    ),
                )
            else:
                result = self._client._get_result(request_id)
        except CapabilityError as exc:
            exc.reason = redact_command_output(command, exc.reason, extra_secrets=extra_secrets)
            if exc.next_action:
                exc.next_action = redact_command_output(
                    command,
                    exc.next_action,
                    extra_secrets=extra_secrets,
                )
            exc.context = scrub_diagnostic_context(
                exc.context,
                command=command,
                extra_secrets=extra_secrets,
            )
            raise
        except TimeoutError as exc:
            timeout_err = ServiceOperationTimeoutError(
                phase="result",
                timeout_seconds=op_timeout,
                elapsed_seconds=max(0.0, float(clock_fn()) - started_at),
                request_id=request_id,
            )
            timeout_err.reason = redact_command_output(
                command, timeout_err.reason, extra_secrets=extra_secrets
            )
            if timeout_err.next_action:
                timeout_err.next_action = redact_command_output(
                    command, timeout_err.next_action, extra_secrets=extra_secrets
                )
            timeout_err.context = scrub_diagnostic_context(
                timeout_err.context, command=command, extra_secrets=extra_secrets
            )
            raise timeout_err from exc
        except Exception as exc:
            clean = redact_command_output(command, str(exc), extra_secrets=extra_secrets)
            raise CapabilityError(
                reason=f"Commander Service Mode result fetch failed: {type(exc).__name__}: {clean}",
                next_action="inspect Commander result output",
            ) from exc

        result_status = _result_status(result)
        if result_status in _FAILED_STATUSES:
            raw_reason = _failure_reason(result, fallback=f"command {safe_cmd!r} failed")
            raise CapabilityError(
                reason=redact_command_output(command, raw_reason, extra_secrets=extra_secrets),
                next_action="inspect Commander result output",
                context=scrub_diagnostic_context(
                    {"request_id": request_id, "result": result},
                    command=command,
                    extra_secrets=extra_secrets,
                ),
            )
        return result

    def _require_folder(self) -> str:
        if not self._folder_uid or not self._folder_uid.strip():
            raise _service_error("an explicit folder scope is required; pass --folder-uid")
        _validate_positional_uid(self._folder_uid)
        return self._folder_uid

    def _get_service_user(self) -> str | None:
        if self._service_user_loaded:
            return self._service_user
        self._service_user_loaded = True
        try:
            result = self._execute(shlex.join(["whoami", "--format=json"]))
            payload = _strict_payload(result, "whoami")
        except Exception:
            self._service_user = None
            return None
        if isinstance(payload, dict):
            raw_user = payload.get("user")
            if isinstance(raw_user, str):
                cleaned = raw_user.strip()
                if cleaned and not any(ord(c) < 0x20 or ord(c) == 0x7F for c in cleaned):
                    self._service_user = cleaned.casefold()
                    return self._service_user
        self._service_user = None
        return None

    def _get_record(self, uid: str, *, listing: dict[str, Any] | None = None) -> LiveRecord:
        _validate_positional_uid(uid)
        result = self._execute(shlex.join(["get", "--format=json", uid]))
        item = _strict_payload(result, "record readback")
        if not isinstance(item, dict) or (item.get("record_uid") or item.get("uid")) != uid:
            raise _service_error("record readback did not return the requested UID")
        record = _record_from_get(
            item, listing_entry={**(listing or {"uid": uid}), "folder_uid": self._require_folder()}
        )
        if record is None:
            raise _service_error("record readback has no supported record identity")
        owned = _extract_native_owned(item, self._get_service_user())
        return dataclasses.replace(
            record,
            owned=owned,
            payload={**record.payload, "_vault_owner_verified": owned is True},
        )

    def discover(self) -> list[LiveRecord]:
        """Read records only within the explicitly selected folder using ls/get."""
        folder = self._require_folder()
        result = self._execute(shlex.join(["ls", "--records", "--list", "--format=json", folder]))
        # Native ls produces no JSON for an empty folder. The service parser
        # normalizes this to a successful ls envelope with data=None. Require
        # independent, exact folder/emptiness proof before accepting that case.
        if _blank_listing(result):
            proof = _strict_payload(
                self._execute(shlex.join(["get", "--format=json", folder])), "folder readback"
            )
            if not _proves_empty_folder(proof, folder):
                raise _service_error("folder readback does not prove an empty scoped folder")
            return []
        rows = _strict_payload(result, "folder listing")
        if not isinstance(rows, list):
            raise _service_error("folder listing must be a JSON list")
        records: list[LiveRecord] = []
        seen: set[str] = set()
        for row in rows:
            if not isinstance(row, dict):
                raise _service_error("folder listing contains an invalid row")
            uid = row.get("uid") or row.get("record_uid")
            if not isinstance(uid, str) or not uid or uid in seen:
                raise _service_error("folder listing contains missing or duplicate record UIDs")
            seen.add(uid)
            records.append(self._get_record(uid, listing=row))
        return records

    def prepare_plan(self, plan: Plan, *, dry_run: bool = False) -> PreparedPlan:
        """Refuse invalid rows and ownership before the first mutation."""
        self._prepare_record_commands(plan, dry_run=dry_run)
        return PreparedPlan.from_plan(
            plan,
            context=ContextIdentity(provider="service", folder_uid=self._require_folder()),
            observation_status="complete",
        )

    def _prepare_record_commands(
        self, plan: Plan, *, dry_run: bool
    ) -> list[tuple[Change, str, dict[str, Any]]]:
        """Validate the complete observation and build commands without executing writes."""
        folder = self._require_folder()
        if plan.conflicts:
            raise _service_error("plan conflicts must be resolved before applying")
        gaps = self.unsupported_capabilities()
        if gaps:
            raise _service_error("unsupported manifest: " + "; ".join(gaps))
        changes = plan.ordered()
        # Validate the entire plan before even the first mutation. Do not import
        # the source manifest: it can contain resources outside this plan row.
        for change in changes:
            _validate_change(change)
        existing = {r.keeper_uid: r for r in self.discover()} if changes and not dry_run else {}
        prepared: list[tuple[Change, str, dict[str, Any]]] = []
        used_uids: set[str] = set()
        for change in changes:
            previous = existing.get(change.keeper_uid or "")
            if not dry_run and change.kind is not ChangeKind.CREATE:
                if previous is None or change.keeper_uid in used_uids:
                    raise _service_error(
                        "update/delete UID is outside the folder or targeted more than once"
                    )
                used_uids.add(change.keeper_uid or "")
                if previous.resource_type != change.resource_type:
                    raise _service_error("record type differs from the planned type")
                if (
                    previous.owned is not True
                    or previous.payload.get("_vault_owner_verified") is not True
                ):
                    raise _service_error(
                        "native record ownership is unverified or not owned by the service account; refusing update/delete/adopt"
                    )
                marker = previous.marker or {}
                if marker.get("manager") and not is_accepted_manager(marker["manager"]):
                    raise _service_error("ownership manager is foreign; re-plan before applying")
                if marker.get("version") not in (None, MARKER_VERSION):
                    raise _service_error(
                        "ownership marker version is unsupported; re-plan before applying"
                    )
                if marker.get("manifest") and marker["manifest"] != plan.manifest_name:
                    raise _service_error("record belongs to another manifest")
                if any(
                    isinstance(f, dict) and is_ownership_marker_label(f.get("label"))
                    for f in previous.payload.get("fields", [])
                ):
                    raise _service_error("ownership marker collides with a standard field")
            marker = encode_marker(
                uid_ref=change.uid_ref or "",
                manifest=plan.manifest_name,
                resource_type=change.resource_type,
                first_applied_at=(previous.marker or {}).get("first_applied_at")
                if previous
                else None,
                applied_by="commander/service",
            )
            before = previous.payload if previous else {}
            command = _record_command(change, folder=folder, marker=marker, before=before)
            prepared.append((change, command, marker))
        return prepared

    def apply_plan(self, plan: Plan | PreparedPlan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply prepared record intent and emit success only after readback."""
        folder = self._require_folder()
        context = ContextIdentity(provider="service", folder_uid=folder)
        supplied = plan if isinstance(plan, PreparedPlan) else None
        if supplied is not None:
            supplied.assert_ready_for_apply(dry_run=dry_run, expected_context=context)
            plan = supplied.to_plan()
        assert isinstance(plan, Plan)
        ready = self.prepare_plan(plan, dry_run=dry_run)
        ready.assert_ready_for_apply(dry_run=dry_run, expected_context=context)
        plan = ready.to_plan()
        changes = plan.ordered()
        if dry_run:
            return [
                ApplyOutcome(
                    uid_ref=c.uid_ref or "",
                    keeper_uid=c.keeper_uid or "",
                    action=c.kind.value,
                    details={"dry_run": True},
                )
                for c in changes + plan.noops
            ]
        prepared = self._prepare_record_commands(plan, dry_run=False)
        outcomes: list[ApplyOutcome] = []
        session = getattr(self, "_apply_run_session", None)
        for change, command, marker in prepared:
            pre_owned = (
                self._get_record(change.keeper_uid or "")
                if session is not None and change.kind is ChangeKind.DELETE
                else None
            )
            operation = (
                session.begin(change, runtime_context=context) if session is not None else None
            )
            try:
                result = self._execute(command)
                uid = change.keeper_uid or ""
                if change.kind is ChangeKind.CREATE:
                    uid = _keeper_uid_from_result(result) or ""
                    if not uid:
                        raise _service_error(
                            "create readback cannot proceed: Commander returned no UID"
                        )
                if session is not None:
                    session.journal.record_returned(operation, keeper_uid=uid)
                if change.kind is ChangeKind.DELETE:
                    rows = self.discover()
                    if any(r.keeper_uid == uid for r in rows):
                        raise _service_error(
                            "delete readback still contains the record in the scoped folder"
                        )
                else:
                    observed = self._get_record(uid)
                    _verify_readback(change, observed, marker)
                outcomes.append(
                    VerifiedOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=uid,
                        action=change.kind.value,
                        details={"dry_run": False},
                    )
                )
                if session is not None:
                    import time

                    from keeper_manifest.core.interfaces import (
                        ObservedSnapshot,
                        RecoveryObservation,
                    )

                    if change.kind is ChangeKind.DELETE:
                        owned = bool(
                            pre_owned
                            and pre_owned.owned is True
                            and pre_owned.payload.get("_vault_owner_verified") is True
                            and pre_owned.folder_uid == folder
                            and pre_owned.marker
                            and all(
                                pre_owned.marker.get(k) == marker.get(k)
                                for k in ("uid_ref", "manifest", "manager")
                            )
                        )
                        desired = not any(r.keeper_uid == uid for r in rows)
                        items = rows
                    else:
                        owned = bool(
                            observed.owned is True
                            and observed.payload.get("_vault_owner_verified") is True
                            and observed.folder_uid == folder
                            and observed.marker
                            and all(
                                observed.marker.get(k) == marker.get(k)
                                for k in ("uid_ref", "manifest", "manager")
                            )
                        )
                        # _verify_readback above checked the exact marker, scope and
                        # requested fields, raising before this predicate can pass.
                        desired = _readback_matches(change, observed, marker)
                        items = [observed]
                    snapshot = ObservedSnapshot(
                        items,
                        "complete",
                        verified_empty=not items,
                        context=context,
                        observed_at_monotonic=time.monotonic(),
                        ttl_seconds=30,
                    )
                    evidence = RecoveryObservation(
                        session.context.key(),
                        session.family,
                        snapshot,
                        uid,
                        owned,
                        desired,
                        outcomes[-1],
                    )
                    session.complete(operation, outcomes[-1], evidence)
            except BaseException:
                if session is not None and operation is not None:
                    session.journal.record_uncertain(operation, reason="interrupted service row")
                raise
        outcomes.extend(
            ApplyOutcome(uid_ref=c.uid_ref or "", keeper_uid=c.keeper_uid or "", action="noop")
            for c in plan.noops
        )
        return outcomes

    def unsupported_capabilities(self, manifest: Any = None) -> list[str]:
        """Advertise the deliberately narrower, verified service record subset."""
        source = manifest if manifest is not None else self._manifest_source
        if hasattr(source, "model_dump"):
            source = source.model_dump(mode="python", exclude_none=True)
        gaps = _detect_unsupported_capabilities(
            source, allow_nested_rotation=_rotation_apply_is_enabled()
        )
        if isinstance(source, dict):
            family = source.get("schema") or source.get("vault_schema")
            if family not in (None, "pam-environment.v1"):
                gaps.append(f"service does not implement {family}; use --provider commander")
            for key, value in source.items():
                if key in {
                    "schema",
                    "vault_schema",
                    "version",
                    "name",
                    "resources",
                    "users",
                    "projects",
                    "must_not_exist",
                    "drift_policy",
                }:
                    continue
                if value not in (None, [], {}):
                    gaps.append(f"service does not implement {key}; use --provider commander")
            for row in [*(source.get("resources") or []), *(source.get("users") or [])]:
                try:
                    _validate_change(
                        Change(
                            ChangeKind.CREATE,
                            row.get("uid_ref"),
                            row.get("type", ""),
                            row.get("title", ""),
                            after=row,
                        )
                    )
                except CapabilityError as exc:
                    gaps.append(str(exc))
        return gaps

    def check_tenant_bindings(self, manifest: Any = None) -> list[str]:  # noqa: ARG002
        """Record-only service operations have no configuration binding lane."""
        return []


def _extract_native_owned(item: dict[str, Any], service_user: str | None) -> bool | None:
    """Derive authoritative record ownership strictly from Commander ``user_permissions``."""
    if not service_user:
        return None
    perms = item.get("user_permissions")
    if not isinstance(perms, list) or not perms:
        return None
    target = service_user.strip().casefold()
    if not target:
        return None
    matches: list[dict[str, Any]] = []
    other_owner = False
    for entry in perms:
        if not isinstance(entry, dict):
            return None
        uname = entry.get("username")
        if isinstance(uname, str) and uname.strip().casefold() == target:
            matches.append(entry)
        elif entry.get("owner") is True:
            other_owner = True
    if len(matches) > 1:
        return None
    if len(matches) == 1:
        owner_flag = matches[0].get("owner")
        if owner_flag is True:
            return True
        if owner_flag is False:
            return False
        return None
    return False if other_owner else None


def _service_error(reason: str) -> CapabilityError:
    return CapabilityError(
        reason="Commander service: " + reason,
        next_action="use --provider commander for credentials, PAM configurations, gateways and relationships",
    )


def _strict_payload(result: Any, label: str) -> Any:
    if isinstance(result, str):
        try:
            return json.loads(result)
        except (ValueError, TypeError) as exc:
            raise _service_error(f"invalid JSON {label}") from exc
    if isinstance(result, list):
        return result
    if isinstance(result, dict):
        if "record_uid" in result or "uid" in result or "folder_uid" in result:
            return result
        for key in ("records", "data", "stdout", "output", "result", "response"):
            if key in result:
                return _strict_payload(result[key], label)
    raise _service_error(f"missing or malformed {label}")


def _blank_listing(result: Any) -> bool:
    if not isinstance(result, dict):
        return False
    if (
        result.get("command") == "ls"
        and result.get("status") == "success"
        and "data" in result
        and result["data"] is None
    ):
        return True
    for key in ("stdout", "output", "response", "result"):
        value = result.get(key)
        if isinstance(value, str) and not value.strip():
            return True
    return False


def _proves_empty_folder(document: Any, folder: str) -> bool:
    if not isinstance(document, dict) or document.get("folder_uid") != folder:
        return False
    if document.get("type") not in {"classic_folder", "nested_share_folder"}:
        return False
    if "records" in document:
        return document["records"] == []
    # Native classic shared-folder GET omits records only when empty. Other
    # folder shapes can omit record enumeration even when nonempty, so require
    # the permission fields that identify that specific shared-folder response.
    return document["type"] == "classic_folder" and all(
        isinstance(document.get(key), bool)
        for key in ("manage_users", "manage_records", "can_edit", "can_share")
    )


def _validate_change(change: Change) -> None:
    if change.resource_type not in _RECORD_TYPES:
        raise _service_error(f"unsupported record type {change.resource_type!r}")
    if change.kind not in {ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE}:
        raise _service_error("unsupported change kind")
    if change.kind is not ChangeKind.CREATE and not change.keeper_uid:
        raise _service_error("update/delete change missing keeper_uid")
    if change.keeper_uid:
        _validate_positional_uid(change.keeper_uid)
    notes = change.after.get("notes")
    if notes is not None:
        if not isinstance(notes, str) or "\\n" in notes or "\x00" in notes:
            raise _service_error("notes cannot be represented literally by Commander --notes")
        if change.kind is ChangeKind.UPDATE and notes.startswith("+"):
            raise _service_error("notes beginning with '+' would append rather than replace")
    # Other fields are sent as JSON, which escapes these characters.
    title = str(change.after.get("title", change.title))
    if any(ch in title for ch in "\r\n") or "\r" in (notes or ""):
        raise _service_error("Commander does not accept line breaks in a title, or \\r in notes")
    for key, value in change.after.items():
        if key not in _RECORD_KEYS and value not in (None, [], {}):
            raise _service_error(f"unsupported field or relationship {key!r}")
        if (
            key in _RECORD_KEYS
            and key not in _METADATA_KEYS
            and not isinstance(value, (str, int, type(None)))
        ):
            raise _service_error(f"unsupported structured field {key!r}")
    if (
        change.kind is ChangeKind.CREATE
        and not str(change.after.get("title") or change.title).strip()
    ):
        raise _service_error("create requires a nonempty title")
    if change.after.get("type") and change.after["type"] != change.resource_type:
        raise _service_error("record type changes are unsupported")
    if {"host", "port"} & change.after.keys() and change.resource_type not in {
        "pamMachine",
        "pamDatabase",
        "pamDirectory",
    }:
        raise _service_error("host/port fields require a PAM host record")


def _record_command(
    change: Change, *, folder: str, marker: dict[str, Any], before: dict[str, Any]
) -> str:
    if change.kind is ChangeKind.DELETE:
        return _delete_command(change)
    if change.kind is ChangeKind.CREATE:
        argv = [
            "record-add",
            "--record-type=" + change.resource_type,
            "--title=" + str(change.after.get("title", change.title)),
            "--folder=" + folder,
            "--format=json",
        ]
    else:
        argv = ["record-update", "--record=" + (change.keeper_uid or "")]
        if "title" in change.after:
            argv.append("--title=" + str(change.after["title"]))
    if "notes" in change.after:
        # Commander refuses control characters in a command and reads a typed \n as a new line.
        argv.append("--notes=" + str(change.after["notes"] or "").replace("\n", "\\n"))
    if {"host", "port"} & change.after.keys():
        merged = {**before, **change.after}
        host = {
            key: str(merged[field] or "")
            for field, key in (("host", "hostName"), ("port", "port"))
            if field in merged
        }
        argv.append("f.pamHostname=$JSON:" + json.dumps(host, separators=(",", ":")))
    for key, token in _FIELD_TOKENS.items():
        if key in change.after:
            # JSON encoding avoids Commander's $GEN/$FILE/$BASE64 directives
            # and preserves literal spaces and equals signs in declared values.
            value = change.after[key]
            argv.append(token + ("=" if value in (None, "") else "=$JSON:" + json.dumps(value)))
    argv.append("c.text." + MARKER_FIELD_LABEL + "=$JSON:" + json.dumps(serialize_marker(marker)))
    return shlex.join(argv)


def _verify_readback(change: Change, observed: LiveRecord, marker: dict[str, Any]) -> None:
    if observed.resource_type != change.resource_type:
        raise _service_error("readback record type mismatch")
    if observed.marker is None or any(
        observed.marker.get(k) != marker[k] for k in ("uid_ref", "manifest", "manager")
    ):
        raise _service_error("ownership marker readback mismatch")
    for key, expected in change.after.items():
        if key in _METADATA_KEYS or key not in _RECORD_KEYS:
            continue
        actual = observed.payload.get(key)
        if expected in (None, "") and actual in (None, ""):
            continue
        if str(actual) != str(expected):
            raise _service_error(f"field {key!r} readback mismatch")
    if "title" in change.after and observed.title != change.after["title"]:
        raise _service_error("title readback mismatch")


def _status(payload: Mapping[str, Any]) -> str:
    value = payload.get("status") or payload.get("state") or payload.get("request_status")
    return str(value or "").strip().lower()


def _failure_reason(payload: Mapping[str, Any], *, fallback: str) -> str:
    for key in ("reason", "message", "error", "stderr"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return fallback


def _result_status(payload: Mapping[str, Any]) -> str:
    status = _status(payload)
    if status:
        return status
    success = payload.get("success")
    if isinstance(success, bool):
        return "success" if success else "failed"
    for key in ("exit_code", "return_code", "rc"):
        value = payload.get(key)
        if value is None:
            continue
        try:
            return "success" if int(value) == 0 else "failed"
        except (TypeError, ValueError):
            continue
    return ""


def _extract_json_payload(result: Any) -> Any:
    if isinstance(result, str):
        return _json_or_value(result)
    if isinstance(result, list):
        return result
    if not isinstance(result, dict):
        return result
    for key in ("records", "resources", "projects", "data"):
        value = result.get(key)
        if value is not None:
            return value
    for key in ("stdout", "output", "result", "response"):
        value = result.get(key)
        if value is not None:
            return _extract_json_payload(_json_or_value(value) if isinstance(value, str) else value)
    return result


def _json_or_value(value: str) -> Any:
    if not value.strip():
        return []
    try:
        return json.loads(value)
    except ValueError:
        return value


def _looks_like_record(row: Mapping[str, Any]) -> bool:
    return bool(
        row.get("keeper_uid")
        or row.get("record_uid")
        or row.get("uid")
        or row.get("resource_uid")
        or row.get("pam_resource_uid")
    ) and bool(row.get("resource_type") or row.get("type") or row.get("record_type"))


def _live_record_from_row(row: dict[str, Any]) -> LiveRecord | None:
    keeper_uid = (
        row.get("keeper_uid")
        or row.get("record_uid")
        or row.get("uid")
        or row.get("resource_uid")
        or row.get("pam_resource_uid")
    )
    if not keeper_uid:
        return None
    title = str(row.get("title") or row.get("name") or row.get("record_title") or keeper_uid)
    resource_type = str(row.get("resource_type") or row.get("record_type") or row.get("type") or "")
    if resource_type == "record":
        resource_type = str(row.get("record_type") or row.get("record_type_name") or "")
    if not resource_type:
        return None
    marker = _marker_from_row(row)
    payload = dict(row.get("payload") or row)
    payload.pop("payload", None)
    return LiveRecord(
        keeper_uid=str(keeper_uid),
        title=title,
        resource_type=resource_type,
        folder_uid=_optional_str(row.get("folder_uid") or row.get("shared_folder_uid")),
        payload=payload,
        marker=marker,
    )


def _marker_from_row(row: Mapping[str, Any]) -> dict[str, Any] | None:
    candidate_values: list[Any] = []
    for key, value in row.items():
        if is_primary_marker_label(key):
            candidate_values.append(value)

    custom = row.get("custom_fields") or row.get("custom") or row.get("fields")
    if isinstance(custom, Mapping):
        for key, value in custom.items():
            if is_primary_marker_label(key):
                candidate_values.append(value)
    elif isinstance(custom, list):
        for item in custom:
            if not isinstance(item, Mapping):
                continue
            if not is_primary_marker_label(item.get("label")) and not is_primary_marker_label(
                item.get("name")
            ):
                continue
            candidate_values.append(item.get("value"))

    decoded_markers: list[dict[str, Any]] = []
    has_corrupt = False
    has_non_str_non_list = False
    for raw_value in candidate_values:
        if isinstance(raw_value, str):
            decoded = decode_marker(raw_value)
            if decoded is not None:
                decoded_markers.append(decoded)
            else:
                has_corrupt = True
        elif isinstance(raw_value, list):
            if not raw_value:
                continue
            if len(raw_value) == 1:
                elem = raw_value[0]
                if not isinstance(elem, str):
                    raise _service_error("ownership marker field contains non-string element")
                decoded = decode_marker(elem)
                if decoded is not None:
                    decoded_markers.append(decoded)
                else:
                    has_corrupt = True
                continue
            list_decoded: list[dict[str, Any]] = []
            for elem in raw_value:
                if not isinstance(elem, str):
                    raise _service_error("corrupt multi-element ownership marker field")
                decoded = decode_marker(elem)
                if decoded is None:
                    raise _service_error("corrupt multi-element ownership marker field")
                if not is_accepted_manager(decoded.get("manager")):
                    raise _service_error("foreign manager in multi-element ownership marker field")
                list_decoded.append(decoded)
            first = list_decoded[0]
            if any(entry != first for entry in list_decoded[1:]):
                raise _service_error("conflicting multi-element ownership marker field")
            decoded_markers.append(first)
        elif raw_value is None:
            has_corrupt = True
        else:
            has_non_str_non_list = True

    if has_non_str_non_list:
        raise _service_error("ownership marker field must be a string or list")
    if not decoded_markers:
        return None
    if has_corrupt:
        raise _service_error("corrupt duplicate ownership marker field")
    if len(decoded_markers) > 1:
        first = decoded_markers[0]
        if any(
            not is_accepted_manager(entry.get("manager")) or entry != first
            for entry in decoded_markers
        ):
            raise _service_error("conflicting duplicate ownership marker field")
    return decoded_markers[0]


def _delete_command(change: Change) -> str:
    if not change.keeper_uid:
        raise _service_error("service delete change missing keeper_uid")
    _validate_positional_uid(change.keeper_uid)
    return shlex.join(["rm", "--force", change.keeper_uid])


def _validate_positional_uid(uid: str) -> None:
    # Commander Service Mode forbids the standalone -- option terminator.
    # Decline ambiguous positional IDs rather than injecting options or silently
    # addressing a different folder/record. The CLI provider handles this case.
    if not isinstance(uid, str) or re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]*", uid) is None:
        raise _service_error("folder/record UID cannot be safely addressed through service mode")


def _commander_resource(resource_type: str) -> str:
    return _RESOURCE_COMMANDS.get(resource_type, resource_type)


def _command_value(value: Any) -> str:
    if isinstance(value, (dict, list)):
        return json.dumps(value, separators=(",", ":"), sort_keys=True)
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _keeper_uid_from_result(result: Mapping[str, Any]) -> str | None:
    for key in ("keeper_uid", "record_uid", "uid", "resource_uid"):
        value = result.get(key)
        if isinstance(value, str) and value:
            return value
    for key in ("result", "data", "response", "output"):
        nested = result.get(key)
        if isinstance(nested, Mapping):
            found = _keeper_uid_from_result(nested)
            if found:
                return found
    for key in ("stdout", "output", "response"):
        value = result.get(key)
        if not isinstance(value, str) or not value.strip():
            continue
        parsed = _json_or_value(value)
        if isinstance(parsed, Mapping):
            found = _keeper_uid_from_result(parsed)
            if found:
                return found
    return None


def _optional_str(value: Any) -> str | None:
    if value is None:
        return None
    return str(value)


__all__ = ["CommanderServiceProvider"]


def _readback_matches(change: Any, observed: Any, marker: Any) -> Any:
    try:
        _verify_readback(change, observed, marker)
    except CapabilityError:
        return False
    return True
