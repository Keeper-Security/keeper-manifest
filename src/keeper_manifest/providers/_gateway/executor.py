"""Unified execution middleware for provider write/readback steps."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from contextlib import nullcontext
from dataclasses import dataclass
from typing import Any

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.providers._gateway.read_cache import ReadSnapshotCache

PARTIAL_FAILURE_MARKERS: tuple[str, ...] = ("failed to add approvers",)


def assert_no_partial_failure(
    raw: Any,
    *,
    markers: tuple[str, ...] = PARTIAL_FAILURE_MARKERS,
    label: str,
    uid_ref: str | None = None,
    resource_type: str | None = None,
    next_action: str = "verify Commander output and retry",
) -> None:
    """Fail closed when command stdout reports a known partial failure."""
    if not markers or not isinstance(raw, str):
        return
    lowered = raw.lower()
    for marker in markers:
        if marker and marker.lower() in lowered:
            raise CapabilityError(
                reason=f"{label} reported partial failure ({marker!r})",
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action=next_action,
            )


def parse_json_object_output(
    raw: Any,
    *,
    label: str,
    uid_ref: str | None = None,
    resource_type: str | None = None,
    next_action: str = "verify Commander JSON output format and retry",
) -> dict[str, Any]:
    """Strictly parse non-empty JSON object stdout, failing closed with ``CapabilityError``."""
    if not isinstance(raw, str) or not raw.strip():
        raise CapabilityError(
            reason=f"{label} returned empty output",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action=next_action,
        )
    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise CapabilityError(
            reason=f"{label} returned non-JSON output",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action=next_action,
        ) from exc
    if not isinstance(parsed, Mapping):
        raise CapabilityError(
            reason=f"{label} returned unexpected non-object JSON payload",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action=next_action,
        )
    return dict(parsed)


def dry_run_outcome(
    *,
    uid_ref: str | None,
    keeper_uid: str | None = None,
    action: str = "apply",
    details: dict[str, Any] | None = None,
) -> ApplyOutcome:
    """Build a consistent dry-run :class:`ApplyOutcome` without side effects."""
    payload = dict(details) if details is not None else {}
    payload["dry_run"] = True
    return ApplyOutcome(
        uid_ref=uid_ref or "",
        keeper_uid=keeper_uid or "",
        action=action,
        details=payload,
    )


@dataclass(frozen=True)
class VerifiedWriteResult:
    """Result of a provider write confirmed by fresh exact-identity backend readback."""

    target_id: str | tuple[str, ...]
    write_output: Any
    readback: Any
    verified: bool = True


def _validate_native_id_token(token: str, *, label: str) -> None:
    """Reject empty, placeholder, whitespace-containing, or synthetic-prefixed IDs."""
    if not token or token.casefold() in {"none", "null", "unknown"}:
        raise CapabilityError(
            reason=f"{label} did not provide a genuine native ID ({token!r})",
            next_action="supply or resolve an exact native backend UID/ID before verifying state",
        )
    if any(ch.isspace() or ord(ch) < 32 for ch in token) or ":" in token:
        raise CapabilityError(
            reason=f"{label} rejected non-native target identifier {token!r}",
            next_action="pass an exact backend native UID/ID (never a name or synthetic ref)",
        )


def _normalize_exact_target_id(
    raw_id: Any, *, label: str, require_native_id: bool = False
) -> str | tuple[str, ...]:
    """Validate that a write/readback target identifier is a non-empty exact ID or ID tuple."""
    if isinstance(raw_id, str):
        cleaned = raw_id.strip()
        if not cleaned:
            raise CapabilityError(
                reason=f"{label} did not provide a non-empty exact target ID",
                next_action="supply or resolve an exact native UID/ID before verifying state",
            )
        if require_native_id:
            _validate_native_id_token(cleaned, label=label)
        return cleaned
    if isinstance(raw_id, (tuple, list)):
        if not raw_id:
            raise CapabilityError(
                reason=f"{label} did not provide any exact target IDs",
                next_action="supply or resolve exact native UIDs/IDs before verifying state",
            )
        cleaned_items: list[str] = []
        seen: set[str] = set()
        for item in raw_id:
            if not isinstance(item, str) or not item.strip():
                raise CapabilityError(
                    reason=f"{label} contains an empty or non-string target ID",
                    next_action="supply or resolve exact native UIDs/IDs before verifying state",
                )
            token = item.strip()
            if require_native_id:
                _validate_native_id_token(token, label=label)
            if token in seen:
                raise CapabilityError(
                    reason=f"{label} contains duplicate target ID {token!r}",
                    next_action="deduplicate exact native UIDs/IDs before writing",
                )
            seen.add(token)
            cleaned_items.append(token)
        return tuple(cleaned_items)
    raise CapabilityError(
        reason=f"{label} did not resolve to an exact native ID (got {type(raw_id).__name__})",
        next_action="supply or resolve an exact native UID/ID before verifying state",
    )


def assert_exact_batch_rs_success(
    response: Any,
    expected_uids: tuple[str, ...] | list[str] | set[str] | frozenset[str],
    *,
    encode_uid: Callable[[Any], str],
    rs_success_value: Any,
    label: str,
    family: str | None = None,
    resource_type: str | None = None,
    uid_ref_by_uid: Mapping[str, str] | None = None,
    next_action: str = "inspect the Keeper API response and live state before retrying",
) -> dict[str, Any]:
    """Fail closed unless a protobuf batch response contains exact 1:1 ``RS_SUCCESS`` entries.

    Rejects ``None``/missing/empty responses, missing UIDs, duplicate UIDs,
    unexpected UIDs, and any entry whose status does not equal ``rs_success_value``.
    """

    def _fail(reason: str, *, uid_ref: str | None = None) -> CapabilityError:
        if family:
            return CapabilityError.from_command(
                family=family,
                reason=reason,
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action=next_action,
            )
        return CapabilityError(
            reason=reason,
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action=next_action,
        )

    expected_list = [str(uid) for uid in expected_uids]
    if not expected_list or any(not uid.strip() for uid in expected_list):
        raise _fail(f"{label} requires non-empty expected UIDs for status verification")
    expected_set = set(expected_list)
    if len(expected_set) != len(expected_list):
        raise _fail(f"{label} expected UID list contains duplicates")

    if response is None:
        raise _fail(f"{label} returned no response (missing status payload)")

    raw_records = getattr(response, "records", None)
    if raw_records is None:
        raise _fail(f"{label} response missing 'records' status list")
    try:
        raw_entries = list(raw_records)
    except TypeError as exc:
        raise _fail(f"{label} response 'records' field is not iterable") from exc
    if not raw_entries:
        raise _fail(
            f"{label} missing status entry (empty status list) for expected UIDs "
            f"{', '.join(sorted(expected_set))}"
        )

    status_by_uid: dict[str, Any] = {}
    for entry in raw_entries:
        raw_uid = getattr(entry, "record_uid", None)
        if raw_uid is None:
            raise _fail(f"{label} returned status entry missing record_uid")
        try:
            entry_uid = encode_uid(raw_uid)
        except Exception as exc:  # noqa: BLE001
            raise _fail(f"{label} returned status entry with unencodable record_uid") from exc
        if not isinstance(entry_uid, str) or not entry_uid.strip():
            raise _fail(f"{label} returned status entry with empty record_uid")
        if entry_uid in status_by_uid:
            raise _fail(
                f"{label} returned duplicate status entry for {entry_uid}",
                uid_ref=uid_ref_by_uid.get(entry_uid) if uid_ref_by_uid else None,
            )
        if entry_uid not in expected_set:
            raise _fail(
                f"{label} returned unexpected status entry for {entry_uid}",
                uid_ref=uid_ref_by_uid.get(entry_uid) if uid_ref_by_uid else None,
            )
        status_by_uid[entry_uid] = entry

    missing_uids = sorted(expected_set - set(status_by_uid))
    if missing_uids:
        raise _fail(f"{label} missing status entry for {', '.join(missing_uids)}")

    for uid in expected_list:
        rs_status = status_by_uid[uid]
        status_val = getattr(rs_status, "status", None)
        if status_val is None or isinstance(status_val, bool) or status_val != rs_success_value:
            msg = getattr(rs_status, "message", "") or status_val
            ref = uid_ref_by_uid.get(uid) if uid_ref_by_uid else None
            display_uid = f"{ref} ({uid})" if ref else uid
            raise _fail(
                f"{label} failed for {display_uid}: {msg}",
                uid_ref=ref,
            )
    return status_by_uid


def _normalize_mc_scope_id(raw: Any) -> str | None:
    """Return normalized non-root MC identifier or ``None`` for root/blank values."""
    if raw is None:
        return None
    text = str(raw).strip()
    if not text or text.casefold() == "root":
        return None
    return text


def _contract_targets_drive(contract: Any, intent: Any) -> bool:
    """Return True when *contract* / *intent* targets Keeper Drive nested share folders."""
    if getattr(contract, "transport_kind", None) == "drive_v3_sdk":
        return True
    resolver = getattr(contract, "resolve_folder_scope", None)
    if callable(resolver):
        _mode, target_kind, _uids = resolver(intent)
        return target_kind in {"drive_record", "drive_folder"}
    return False


def _refresh_folder_scope_witness_state(
    contract: Any,
    intent: Any,
    *,
    scope: Any,
    params: Any,
    command_cls: type[Any] | None = None,
    refresh_backend_state: Callable[[Any], Any] | None = None,
) -> bool:
    """Refresh live backend membership/ownership/MC caches before pinned dispatch.

    Returns ``True`` when a fresh backend sync ran and ``False`` when no refresh
    is required (unpinned scope or explicitly ``NON_FOLDER_SCOPED`` contract).
    Fails closed with :class:`PermissionError` whenever a pinned operation lacks
    a callable refresh hook, has Drive sync disabled for a Drive target, or the
    refresh fails.
    """
    from keeper_manifest.providers._gateway._contract_base import (  # noqa: PLC0415
        FolderScopeMode,
    )

    if getattr(scope, "startup_folder_uid", None) is None:
        return False
    if contract.folder_scope_mode is FolderScopeMode.NON_FOLDER_SCOPED:
        return False
    if params is None:
        raise PermissionError(
            f"{contract.operation_name}: live session params are required to refresh "
            "folder scope witness"
        )

    is_drive = _contract_targets_drive(contract, intent)
    hook: Callable[[Any], Any] | None = None
    hook_label = ""
    if refresh_backend_state is not None:
        hook = refresh_backend_state
        hook_label = "refresh_backend_state"
    elif command_cls is not None and callable(getattr(command_cls, "sync_down", None)):
        hook = getattr(command_cls, "sync_down")
        hook_label = f"{type(command_cls).__name__}.sync_down"
    else:
        from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
            keeper_api_module,
        )

        try:
            api = keeper_api_module()
        except (CapabilityError, ImportError) as exc:
            raise PermissionError(
                f"{contract.operation_name}: no callable backend refresh hook available "
                f"for folder-pinned session ({type(exc).__name__})"
            ) from None
        sync_fn = getattr(api, "sync_down", None) if api is not None else None
        if not callable(sync_fn):
            raise PermissionError(
                f"{contract.operation_name}: keepercommander.api.sync_down is unavailable "
                "for folder-pinned witness refresh"
            )
        if getattr(api, "__file__", None) is not None and not hasattr(params, "session_token"):
            raise PermissionError(
                f"{contract.operation_name}: cannot refresh folder-pinned witness against "
                "live keepercommander.api.sync_down without an authenticated session_token"
            )
        hook = sync_fn
        hook_label = "keepercommander.api.sync_down"

    if is_drive:
        is_disallowed = getattr(params, "is_feature_disallowed", None)
        if callable(is_disallowed) and is_disallowed("keeper_drive"):
            raise PermissionError(
                f"{contract.operation_name}: cannot refresh Drive folder scope witness "
                "while keeper_drive sync is disabled on session params"
            )

    from keeper_manifest.core.errors import OwnershipError  # noqa: PLC0415

    assert hook is not None
    try:
        hook(params)
    except (PermissionError, OwnershipError):
        raise
    except Exception as exc:  # noqa: BLE001
        raise PermissionError(
            f"{contract.operation_name}: failed to refresh live folder scope witness "
            f"via {hook_label} ({type(exc).__name__})"
        ) from None
    return True


@dataclass
class GatewayExecutor:
    """Centralized dry-run, JSON parsing, partial-failure, invalidation, and readback runner."""

    read_cache: ReadSnapshotCache | None = None

    def _enforce_sealed_ownership(self) -> bool:
        """Single gateway-owned ownership-evidence enforcement toggle (always True)."""
        return True

    def _verify_sealed_authority(
        self,
        authority: Any,
        *,
        scope: Any,
        params: Any,
        observed_revision: str | int | Mapping[str, str | int] | None,
        prepared_plan: Any = None,
        active_session_context: Any = None,
        source_bytes: bytes | None = None,
        attachments_bytes: bytes | None = None,
    ) -> tuple[Any, Any]:
        """Single gateway-owned issued-authority verification seam."""
        from keeper_manifest.providers._gateway.authority import (  # noqa: PLC0415
            verify_issued_authority,
        )

        return verify_issued_authority(
            authority,
            scope=scope,
            params=params,
            observed_revision=observed_revision,
            prepared_plan=prepared_plan,
            active_session_context=active_session_context,
            source_bytes=source_bytes,
            attachments_bytes=attachments_bytes,
            enforce_ownership=self._enforce_sealed_ownership(),
        )

    def _verify_sealed_raw_readback(
        self,
        contract: Any,
        intent: Any,
        scope: Any,
        target_id: str | tuple[str, ...],
        raw_readback: Any,
    ) -> None:
        """Single gateway-owned raw-readback verification seam."""
        contract.verify_raw_readback(intent, scope, target_id, raw_readback)

    def execute_sealed_operation(
        self,
        authority: Any,
        *,
        scope: Any,
        params: Any,
        lease: Any,
        readback: Callable[..., Any],
        resolve_id_from_readback: Callable[[Any, Any], Any] | None = None,
        on_verify_failure: Callable[[Any, BaseException], None] | None = None,
        mc_scope: str | int | None = None,
        run_cmd: Callable[[list[str]], str] | None = None,
        command_cls: Any | None = None,
        observed_revision: str | int | Mapping[str, str | int] | None = None,
        prepared_plan: Any = None,
        active_session_context: Any = None,
        source_bytes: bytes | None = None,
        attachments_bytes: bytes | None = None,
        refresh_backend_state: Callable[[Any], Any] | None = None,
        invalidate_scope: str | None = None,
        invalidate_all: bool = True,
        uid_ref: str | None = None,
        resource_type: str | None = None,
        wrap_exceptions: tuple[type[BaseException], ...] = (),
    ) -> VerifiedWriteResult:
        """Execute a closed, authority-sealed operation with gateway-owned command and readback.

        Callers pass ONLY an unforgeable :class:`IssuedIntentAuthority` minted by
        :class:`IntentAuthorityIssuer` — payload bytes live inside the sealed
        authority (``authority.frozen_payload``), never as a separate caller
        argument alongside it.
        """
        import hmac  # noqa: PLC0415

        from keeper_manifest.providers._gateway._contract_base import (  # noqa: PLC0415
            verify_contract_folder_scope,
        )
        from keeper_manifest.providers._gateway.operations import (  # noqa: PLC0415
            UncertainWriteEffectError,
            assert_effect_projections_satisfiable,
            dispatch_sealed_transport,
        )
        from keeper_manifest.providers._gateway.scope import (  # noqa: PLC0415
            assert_scope_preserved,
        )

        if not callable(readback):
            raise TypeError("execute_sealed_operation: readback must be callable")
        if resolve_id_from_readback is not None and not callable(resolve_id_from_readback):
            raise TypeError("execute_sealed_operation: resolve_id_from_readback must be callable")
        if on_verify_failure is not None and not callable(on_verify_failure):
            raise TypeError("execute_sealed_operation: on_verify_failure must be callable")
        if refresh_backend_state is not None and not callable(refresh_backend_state):
            raise TypeError("execute_sealed_operation: refresh_backend_state must be callable")

        contract, intent = self._verify_sealed_authority(
            authority,
            scope=scope,
            params=params,
            observed_revision=observed_revision,
            prepared_plan=prepared_plan,
            active_session_context=active_session_context,
            source_bytes=source_bytes,
            attachments_bytes=attachments_bytes,
        )
        explicit_mc = _normalize_mc_scope_id(mc_scope)
        intent_mc = _normalize_mc_scope_id(getattr(intent, "target_mc", None))
        scope_active_mc = _normalize_mc_scope_id(getattr(scope, "active_mc_id", None))
        scope_ctx_mc = _normalize_mc_scope_id(getattr(scope, "mc_context_id", None))
        if explicit_mc is not None and intent_mc is not None and explicit_mc != intent_mc:
            raise PermissionError(
                f"{contract.operation_name}: mc_scope {explicit_mc!r} does not match "
                f"sealed intent target_mc {intent_mc!r}"
            )
        if explicit_mc is not None and intent_mc is None:
            assert_scope_preserved(scope, params=params, target_mc=explicit_mc)
        resolved_mc_scope = explicit_mc or intent_mc or scope_active_mc or scope_ctx_mc
        assert_effect_projections_satisfiable(contract, intent)
        refreshed = _refresh_folder_scope_witness_state(
            contract,
            intent,
            scope=scope,
            params=params,
            command_cls=command_cls,
            refresh_backend_state=refresh_backend_state,
        )
        if refreshed:
            # Re-verify authority, tenant/MC scope, live ownership, and witness digest
            # strictly against the freshly synced backend snapshot before lease consumption.
            contract, intent = self._verify_sealed_authority(
                authority,
                scope=scope,
                params=params,
                observed_revision=observed_revision,
                prepared_plan=prepared_plan,
                active_session_context=active_session_context,
                source_bytes=source_bytes,
                attachments_bytes=attachments_bytes,
            )
            if explicit_mc is not None and intent_mc is None:
                assert_scope_preserved(scope, params=params, target_mc=explicit_mc)
        contract.verify_precondition(intent, scope, params)
        live_witness_digest = verify_contract_folder_scope(contract, intent, scope, params)
        issued_witness_digest = getattr(authority, "folder_scope_witness_digest", None)
        if live_witness_digest is None:
            if issued_witness_digest is not None:
                raise PermissionError(
                    f"{contract.operation_name}: folder scope witness digest mismatch "
                    "(scope relaxed before dispatch)"
                )
        elif not isinstance(issued_witness_digest, str) or not hmac.compare_digest(
            live_witness_digest, issued_witness_digest
        ):
            raise PermissionError(
                f"{contract.operation_name}: live folder scope witness does not match "
                "issued authority digest (stale membership or tampered witness)"
            )

        def _cap_err(
            reason: str,
            *,
            cause: BaseException | None = None,
            uncertain: bool = False,
        ) -> CapabilityError:
            if uncertain:
                return UncertainWriteEffectError(
                    reason=reason,
                    uid_ref=uid_ref,
                    resource_type=resource_type or contract.resource_type,
                    next_action=(
                        "inspect live backend state manually before retrying (do not auto-retry)"
                    ),
                    context={"operation": contract.operation_name, "family": contract.family},
                )
            return CapabilityError.from_command(
                family=contract.family,
                exc=cause,
                reason=reason,
                uid_ref=uid_ref,
                resource_type=resource_type or contract.resource_type,
                next_action=contract.next_action,
                context={"operation": contract.operation_name},
            )

        try:
            try:
                write_output = dispatch_sealed_transport(
                    contract,
                    intent,
                    scope=scope,
                    params=params,
                    lease=lease,
                    canonical_bytes=authority.frozen_payload,
                    run_cmd=run_cmd,
                    command_cls=command_cls,
                    observed_revision=observed_revision,
                    uid_ref=uid_ref,
                )
            except (CapabilityError, PermissionError, TypeError, ValueError, RuntimeError):
                raise
            except wrap_exceptions as exc:
                raise _cap_err(
                    f"{contract.operation_name} failed ({type(exc).__name__})",
                    cause=exc,
                ) from exc
        finally:
            if self.read_cache is not None:
                if invalidate_all or invalidate_scope is None:
                    self.read_cache.invalidate_all()
                else:
                    self.read_cache.invalidate_scope(invalidate_scope)

        raw_resolved = contract.resolve_target_id(intent, write_output)
        target_id: str | tuple[str, ...] | None = None
        if raw_resolved is None and resolve_id_from_readback is not None:
            pending_target: str | tuple[str, ...] | None = None
        else:
            target_id = _normalize_exact_target_id(
                raw_resolved,
                label=contract.operation_name,
                require_native_id=True,
            )
            pending_target = target_id

        def _rollback_and_raise(
            failed_id: str | tuple[str, ...] | None, exc: BaseException
        ) -> None:
            if on_verify_failure is not None and failed_id is not None:
                if resolved_mc_scope is not None:
                    raise _cap_err(
                        f"{contract.operation_name} in MC {resolved_mc_scope} failed for {failed_id!r} "
                        f"({type(exc).__name__}); automatic rollback was not attempted in MC scope",
                        cause=exc,
                        uncertain=True,
                    ) from exc
                try:
                    on_verify_failure(failed_id, exc)
                except (UncertainWriteEffectError, CapabilityError):
                    raise
                except Exception as rollback_exc:  # noqa: BLE001
                    raise _cap_err(
                        f"{contract.operation_name} failed for {failed_id!r} "
                        f"({type(exc).__name__}) and compensating rollback could not be verified "
                        f"({type(rollback_exc).__name__}); write effect is uncertain",
                        cause=exc,
                        uncertain=True,
                    ) from exc
            if isinstance(exc, (UncertainWriteEffectError, CapabilityError)):
                raise exc
            raise _cap_err(
                f"{contract.operation_name}: post-write raw readback failed for {failed_id!r} "
                f"({type(exc).__name__}); write effect is uncertain",
                cause=exc,
                uncertain=True,
            ) from exc

        bypass_cm = self.read_cache.bypass() if self.read_cache is not None else nullcontext()
        try:
            with bypass_cm:
                raw_readback = readback(pending_target, write_output, bypass_cache=True)
            if resolve_id_from_readback is not None:
                resolved_rb = _normalize_exact_target_id(
                    resolve_id_from_readback(raw_readback, write_output),
                    label=contract.operation_name,
                    require_native_id=True,
                )
                if target_id is not None and resolved_rb != target_id:
                    raise _cap_err(
                        f"{contract.operation_name}: readback-resolved ID {resolved_rb!r} "
                        f"did not match expected ID {target_id!r}",
                        uncertain=True,
                    )
                target_id = resolved_rb
            assert target_id is not None
            self._verify_sealed_raw_readback(contract, intent, scope, target_id, raw_readback)
        except Exception as exc:  # noqa: BLE001
            _rollback_and_raise(target_id, exc)

        assert target_id is not None
        return VerifiedWriteResult(
            target_id=target_id,
            write_output=write_output,
            readback=raw_readback,
            verified=True,
        )

    def execute_verified_write(
        self,
        runner: Callable[[], Any],
        *,
        readback: Callable[..., Any],
        verify_state: Callable[[Any, Any], Any],
        expected_id: str | tuple[str, ...] | list[str] | None = None,
        resolve_id: Callable[[Any], Any] | None = None,
        resolve_id_from_readback: Callable[[Any, Any], Any] | None = None,
        require_native_id: bool = False,
        status_validator: Callable[[Any], Any] | None = None,
        require_non_empty_status: bool = False,
        partial_failure_markers: tuple[str, ...] = (),
        on_verify_failure: Callable[[Any, BaseException], None] | None = None,
        invalidate_scope: str | None = None,
        invalidate_all: bool = True,
        label: str = "verified write",
        family: str | None = None,
        uid_ref: str | None = None,
        resource_type: str | None = None,
        next_action: str = "inspect live backend state by exact ID before retrying",
        wrap_exceptions: tuple[type[BaseException], ...] = (),
    ) -> VerifiedWriteResult:
        """Execute a provider write enforcing mandatory exact-ID readback and fail-closed status.

        Enforces the three architecture invariants (042/393):
        1. ``readback`` and ``verify_state`` are mandatory; cache is invalidated in
           ``finally`` and readback runs inside ``read_cache.bypass()`` with
           ``bypass_cache=True``.
        2. Missing or empty status (when ``require_non_empty_status`` is set) or
           any non-``True`` result (including ``None``/``False``) from
           ``status_validator`` raises ``CapabilityError``.
        3. Identity is strictly an exact native ID/UID (from ``expected_id``,
           ``resolve_id(write_output)``, or ``resolve_id_from_readback(readback, write_output)``),
           never a name match. ``verify_state`` must return strict ``True`` or an
           observed native ID equal to ``target_id``; ``None``/``False``/mismatched IDs
           raise ``CapabilityError``.
        """
        if readback is None or verify_state is None:
            raise ValueError(f"{label}: readback and verify_state are mandatory")
        if not callable(readback) or not callable(verify_state):
            raise TypeError(f"{label}: readback and verify_state must be callable")
        if expected_id is None and resolve_id is None and resolve_id_from_readback is None:
            raise ValueError(
                f"{label}: expected_id, resolve_id, or resolve_id_from_readback is mandatory"
            )
        if resolve_id is not None and not callable(resolve_id):
            raise TypeError(f"{label}: resolve_id must be callable")
        if resolve_id_from_readback is not None and not callable(resolve_id_from_readback):
            raise TypeError(f"{label}: resolve_id_from_readback must be callable")
        if status_validator is not None and not callable(status_validator):
            raise TypeError(f"{label}: status_validator must be callable")

        def _cap_err(reason: str, *, cause: BaseException | None = None) -> CapabilityError:
            if family:
                return CapabilityError.from_command(
                    family=family,
                    exc=cause,
                    reason=reason,
                    uid_ref=uid_ref,
                    resource_type=resource_type,
                    next_action=next_action,
                )
            return CapabilityError(
                reason=reason,
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action=next_action,
            )

        enforce_native = require_native_id or (
            resolve_id is not None or resolve_id_from_readback is not None
        )
        normalized_expected: str | tuple[str, ...] | None = None
        if expected_id is not None:
            normalized_expected = _normalize_exact_target_id(
                expected_id, label=label, require_native_id=require_native_id
            )

        target_id: str | tuple[str, ...] | None = normalized_expected

        def _compensate_and_raise(exc: BaseException) -> None:
            if on_verify_failure is not None and target_id is not None:
                try:
                    on_verify_failure(target_id, exc)
                except CapabilityError:
                    raise
                except Exception as rollback_exc:  # noqa: BLE001
                    raise _cap_err(
                        f"{label} failed for {target_id!r} ({type(exc).__name__}) and "
                        f"compensating rollback could not be verified "
                        f"({type(rollback_exc).__name__}); partial effect remains",
                        cause=exc,
                    ) from exc
            if isinstance(exc, CapabilityError):
                raise exc
            raise _cap_err(f"{label} failed ({type(exc).__name__}): {exc}", cause=exc) from exc

        try:
            try:
                write_output = runner()
            except CapabilityError:
                raise
            except wrap_exceptions as exc:
                raise _cap_err(f"{label} failed ({type(exc).__name__})", cause=exc) from exc
        finally:
            if self.read_cache is not None:
                if invalidate_all or invalidate_scope is None:
                    self.read_cache.invalidate_all()
                else:
                    self.read_cache.invalidate_scope(invalidate_scope)

        try:
            assert_no_partial_failure(
                write_output,
                markers=partial_failure_markers,
                label=label,
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action=next_action,
            )
            if require_non_empty_status:
                if write_output is None or (
                    isinstance(write_output, (str, bytes, list, tuple, dict, set))
                    and len(write_output) == 0
                ):
                    raise _cap_err(f"{label} returned missing or empty status")
            if status_validator is not None:
                status_ok = status_validator(write_output)
                if status_ok is not True:
                    raise _cap_err(
                        f"{label} status validation failed (expected strict True, got "
                        f"{type(status_ok).__name__})"
                    )

            if resolve_id is not None:
                resolved = _normalize_exact_target_id(
                    resolve_id(write_output),
                    label=label,
                    require_native_id=enforce_native,
                )
                if normalized_expected is not None and resolved != normalized_expected:
                    raise _cap_err(
                        f"{label} resolved ID {resolved!r} did not match expected ID "
                        f"{normalized_expected!r}"
                    )
                target_id = resolved
        except Exception as exc:
            _compensate_and_raise(exc)

        bypass_cm = self.read_cache.bypass() if self.read_cache is not None else nullcontext()
        try:
            with bypass_cm:
                readback_value = readback(target_id, write_output, bypass_cache=True)
            if resolve_id_from_readback is not None:
                resolved_rb = _normalize_exact_target_id(
                    resolve_id_from_readback(readback_value, write_output),
                    label=label,
                    require_native_id=True,
                )
                if target_id is not None and resolved_rb != target_id:
                    raise _cap_err(
                        f"{label} readback-resolved ID {resolved_rb!r} did not match expected ID "
                        f"{target_id!r}"
                    )
                target_id = resolved_rb
            assert target_id is not None
            verified_result = verify_state(readback_value, target_id)
            if verified_result is True:
                pass
            elif isinstance(verified_result, (str, tuple, list)):
                observed_id = _normalize_exact_target_id(
                    verified_result,
                    label=f"{label} observed ID",
                    require_native_id=enforce_native,
                )
                if observed_id != target_id:
                    raise _cap_err(
                        f"{label} post-write readback observed ID {observed_id!r} did not match "
                        f"expected ID {target_id!r}"
                    )
            elif verified_result is False:
                raise _cap_err(f"{label} post-write readback verification failed for {target_id!r}")
            else:
                raise _cap_err(
                    f"{label} verify_state must return strict True or matching observed native ID "
                    f"(got {type(verified_result).__name__})"
                )
        except Exception as exc:
            _compensate_and_raise(exc)

        assert target_id is not None
        return VerifiedWriteResult(
            target_id=target_id,
            write_output=write_output,
            readback=readback_value,
            verified=True,
        )

    def run(
        self,
        runner: Callable[[], Any],
        *,
        dry_run: bool = False,
        dry_run_value: Any = None,
        expect_json: bool = False,
        partial_failure_markers: tuple[str, ...] = (),
        readback: Callable[..., Any] | None = None,
        invalidate_scope: str | None = None,
        invalidate_all: bool = False,
        label: str = "gateway operation",
        uid_ref: str | None = None,
        resource_type: str | None = None,
        next_action: str = "verify Commander permissions and retry",
        readback_next_action: str | None = None,
        outcome_builder: Callable[[Any, Any], ApplyOutcome] | None = None,
        wrap_exceptions: tuple[type[BaseException], ...] = (),
    ) -> Any:
        """Execute a provider step with uniform fail-closed post-checks.

        When ``dry_run`` is ``True``, neither ``runner`` nor ``readback`` runs.
        When ``readback`` is supplied, it always executes with ``bypass_cache=True``
        and inside ``read_cache.bypass()`` so post-write checks never read stale state.
        """
        if dry_run:
            return dry_run_value

        mutated = readback is not None or invalidate_scope is not None or invalidate_all
        try:
            try:
                raw = runner()
            except CapabilityError:
                raise
            except wrap_exceptions as exc:
                raise CapabilityError(
                    reason=f"{label} failed ({type(exc).__name__})",
                    uid_ref=uid_ref,
                    resource_type=resource_type,
                    next_action=next_action,
                ) from exc

            assert_no_partial_failure(
                raw,
                markers=partial_failure_markers,
                label=label,
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action=next_action,
            )

            output: Any = (
                parse_json_object_output(
                    raw,
                    label=label,
                    uid_ref=uid_ref,
                    resource_type=resource_type,
                    next_action=readback_next_action or next_action,
                )
                if expect_json
                else raw
            )
        finally:
            if mutated and self.read_cache is not None:
                if invalidate_all or (invalidate_scope is None and readback is not None):
                    self.read_cache.invalidate_all()
                elif invalidate_scope is not None:
                    self.read_cache.invalidate_scope(invalidate_scope)

        readback_result: Any = None
        if readback is not None:
            bypass_cm = self.read_cache.bypass() if self.read_cache is not None else nullcontext()
            with bypass_cm:
                readback_result = readback(output, bypass_cache=True)

        if outcome_builder is not None:
            return outcome_builder(output, readback_result)
        return output if readback is None else (output, readback_result)


def execute_sealed_operation(
    authority: Any,
    *,
    scope: Any,
    params: Any,
    lease: Any,
    readback: Callable[..., Any],
    resolve_id_from_readback: Callable[[Any, Any], Any] | None = None,
    on_verify_failure: Callable[[Any, BaseException], None] | None = None,
    mc_scope: str | int | None = None,
    run_cmd: Callable[[list[str]], str] | None = None,
    command_cls: Any | None = None,
    observed_revision: str | int | Mapping[str, str | int] | None = None,
    prepared_plan: Any = None,
    active_session_context: Any = None,
    source_bytes: bytes | None = None,
    attachments_bytes: bytes | None = None,
    refresh_backend_state: Callable[[Any], Any] | None = None,
    read_cache: ReadSnapshotCache | None = None,
    invalidate_scope: str | None = None,
    invalidate_all: bool = True,
    uid_ref: str | None = None,
    resource_type: str | None = None,
    wrap_exceptions: tuple[type[BaseException], ...] = (),
) -> VerifiedWriteResult:
    """Module-level convenience wrapper for :meth:`GatewayExecutor.execute_sealed_operation`."""
    return GatewayExecutor(read_cache=read_cache).execute_sealed_operation(
        authority,
        scope=scope,
        params=params,
        lease=lease,
        readback=readback,
        resolve_id_from_readback=resolve_id_from_readback,
        on_verify_failure=on_verify_failure,
        mc_scope=mc_scope,
        run_cmd=run_cmd,
        command_cls=command_cls,
        observed_revision=observed_revision,
        prepared_plan=prepared_plan,
        active_session_context=active_session_context,
        source_bytes=source_bytes,
        attachments_bytes=attachments_bytes,
        refresh_backend_state=refresh_backend_state,
        invalidate_scope=invalidate_scope,
        invalidate_all=invalidate_all,
        uid_ref=uid_ref,
        resource_type=resource_type,
        wrap_exceptions=wrap_exceptions,
    )


def execute_verified_write(
    runner: Callable[[], Any],
    *,
    readback: Callable[..., Any],
    verify_state: Callable[[Any, Any], Any],
    expected_id: str | tuple[str, ...] | list[str] | None = None,
    resolve_id: Callable[[Any], Any] | None = None,
    resolve_id_from_readback: Callable[[Any, Any], Any] | None = None,
    require_native_id: bool = False,
    status_validator: Callable[[Any], Any] | None = None,
    require_non_empty_status: bool = False,
    partial_failure_markers: tuple[str, ...] = (),
    on_verify_failure: Callable[[Any, BaseException], None] | None = None,
    read_cache: ReadSnapshotCache | None = None,
    invalidate_scope: str | None = None,
    invalidate_all: bool = True,
    label: str = "verified write",
    family: str | None = None,
    uid_ref: str | None = None,
    resource_type: str | None = None,
    next_action: str = "inspect live backend state by exact ID before retrying",
    wrap_exceptions: tuple[type[BaseException], ...] = (),
) -> VerifiedWriteResult:
    """Module-level convenience wrapper for :meth:`GatewayExecutor.execute_verified_write`."""
    return GatewayExecutor(read_cache=read_cache).execute_verified_write(
        runner,
        readback=readback,
        verify_state=verify_state,
        expected_id=expected_id,
        resolve_id=resolve_id,
        resolve_id_from_readback=resolve_id_from_readback,
        require_native_id=require_native_id,
        status_validator=status_validator,
        require_non_empty_status=require_non_empty_status,
        partial_failure_markers=partial_failure_markers,
        on_verify_failure=on_verify_failure,
        invalidate_scope=invalidate_scope,
        invalidate_all=invalidate_all,
        label=label,
        family=family,
        uid_ref=uid_ref,
        resource_type=resource_type,
        next_action=next_action,
        wrap_exceptions=wrap_exceptions,
    )


__all__ = [
    "PARTIAL_FAILURE_MARKERS",
    "GatewayExecutor",
    "VerifiedWriteResult",
    "assert_exact_batch_rs_success",
    "assert_no_partial_failure",
    "dry_run_outcome",
    "execute_sealed_operation",
    "execute_verified_write",
    "parse_json_object_output",
]
