"""Core base types, validators, projection engine, and raw-readback helpers for sealed contracts."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Literal

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._gateway.scope import (
    ImmutableStartupScope,
    assert_folder_scope_witness,
    assert_scope_preserved,
)


@dataclass
class UncertainWriteEffectError(CapabilityError):
    """Raised when a mutation may have occurred but its final state cannot be proven.

    Carries ``uncertain_effect=True`` and ``retryable=False`` so callers never
    blindly retry or treat ``readback is None`` / transport failures as success.
    """

    uncertain_effect: bool = field(default=True, init=False)
    retryable: bool = field(default=False, init=False)


class ResultContract(StrEnum):
    """Distinct backend response semantics for sealed operations."""

    STATUS_VECTOR = "status_vector"
    UID_RETURN = "uid_return"
    SILENT_MUTATION = "silent_mutation"


class FolderScopeMode(StrEnum):
    """Closed folder-pin scope witness contract required on every sealed operation."""

    CREATE_IN_PIN = "create_in_pin"
    TARGET_IN_PIN = "target_in_pin"
    BATCH_TARGETS_IN_PIN = "batch_targets_in_pin"
    NON_FOLDER_SCOPED = "non_folder_scoped"
    MODE_DYNAMIC = "mode_dynamic"


class _MissingSentinel:
    """Distinct sentinel for absent raw readback fields (never equal to ``None``)."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "<MISSING>"


_MISSING = _MissingSentinel()


@dataclass(frozen=True, kw_only=True)
class EffectFieldProjection:
    """Declarative projection binding one intent effect field to authoritative readback."""

    intent_field: str
    readback_key: str
    is_requested: Callable[[Any], bool]
    extract: Callable[[Mapping[str, Any], Any, str, Any], Any]
    compare: Callable[[Any, Any, Any, Mapping[str, Any]], bool]
    backend_observable: bool = True
    description: str = ""


@dataclass(frozen=True, kw_only=True)
class NotFoundReadbackSentinel:
    """Explicit backend 404 / exact-UID absence proof bound to a tenant/MC scope."""

    target_uid: str
    tenant_id: str
    mc_context_id: str

    def __post_init__(self) -> None:
        for attr in ("target_uid", "tenant_id", "mc_context_id"):
            val = getattr(self, attr)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"NotFoundReadbackSentinel.{attr} must be a non-empty string")
            object.__setattr__(self, attr, val.strip())


def _require_non_empty_str(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value.strip()


def _normalize_optional_non_empty_str(value: Any, *, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be None or a non-empty string")
    return value.strip()


def _require_native_token(value: Any, *, field_name: str) -> str:
    token = _require_non_empty_str(value, field_name=field_name)
    if token.casefold() in {"none", "null", "unknown"}:
        raise ValueError(f"{field_name} must be a genuine native identifier, not {token!r}")
    if any(ch.isspace() or ord(ch) < 32 for ch in token) or ":" in token:
        raise ValueError(f"{field_name} rejected non-native identifier {token!r}")
    return token


def _validate_json_array_str(raw: str, *, field_name: str) -> str:
    if not isinstance(raw, str):
        raise TypeError(f"{field_name} must be a JSON array string")
    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"{field_name} must be valid JSON") from exc
    if not isinstance(parsed, list):
        raise ValueError(f"{field_name} must decode to a JSON list")
    return json.dumps(parsed, sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True, kw_only=True)
class SealedIntent:
    """Base frozen data-transport intent (NOT authorization — see ``IssuedIntentAuthority``)."""


def _require_single_filename(value: Any, *, field_name: str) -> str:
    """Accept only a strict single-segment filename (no separators, traversal, or NUL)."""
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{field_name} must be a single non-empty filename without outer spaces")
    if value in {".", ".."} or "/" in value or "\\" in value or "\x00" in value:
        raise ValueError(f"{field_name} rejected unsafe filename {value!r}")
    if any(ord(ch) < 32 for ch in value):
        raise ValueError(f"{field_name} rejected control characters in {value!r}")
    return value


def _require_sha256_hex(value: Any, *, field_name: str) -> str:
    digest = _require_non_empty_str(value, field_name=field_name).lower()
    if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        raise ValueError(f"{field_name} must be a 64-character lowercase hex SHA-256 digest")
    return digest


# ---------------------------------------------------------------------------
# Internal helpers for parsing raw backend payloads (never caller assertions)
# ---------------------------------------------------------------------------


def _parse_data_unencrypted(rec: Mapping[str, Any]) -> dict[str, Any] | None:
    raw = rec.get("data_unencrypted")
    if raw is None:
        return None
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError):
            return None
        return dict(parsed) if isinstance(parsed, Mapping) else None
    if isinstance(raw, Mapping):
        return dict(raw)
    return None


def _extract_record_cache(raw: Any) -> Mapping[str, Any] | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, Mapping):
        inner = raw.get("record_cache")
        if isinstance(inner, Mapping):
            return inner
        if "record_cache" in raw:
            return None
        return None
    inner = getattr(raw, "record_cache", None)
    return inner if isinstance(inner, Mapping) else None


def _extract_single_record(raw: Any, target_uid: str, *, label: str) -> Mapping[str, Any]:
    if raw is None or isinstance(raw, bool):
        raise CapabilityError(
            reason=f"{label}: raw readback missing or invalid (got {type(raw).__name__})",
            next_action="fetch a fresh raw backend record snapshot and re-verify",
        )
    rec: Any = None
    rec_cache = _extract_record_cache(raw)
    if rec_cache is not None:
        rec = rec_cache.get(target_uid)
    elif isinstance(raw, Mapping):
        rec = raw
    else:
        raise CapabilityError(
            reason=f"{label}: raw readback does not contain record_cache or record payload",
            next_action="fetch a fresh raw backend record snapshot and re-verify",
        )
    if not isinstance(rec, Mapping):
        raise CapabilityError(
            reason=f"{label}: target record {target_uid!r} missing from raw backend readback",
            next_action="inspect live backend state by exact UID before retrying",
        )
    raw_uid = rec.get("record_uid")
    if raw_uid is not None and str(raw_uid) != target_uid:
        raise CapabilityError(
            reason=(
                f"{label}: raw backend record_uid {raw_uid!r} did not match "
                f"expected target UID {target_uid!r}"
            ),
            next_action="refuse mismatched backend response and inspect exact UID",
        )
    return rec


def _assert_raw_tenant_matches_scope(raw: Any, scope: ImmutableStartupScope, *, label: str) -> None:
    """Verify tenant/MC attributes on a params-like raw readback snapshot when present."""
    if raw is None or isinstance(raw, Mapping):
        if isinstance(raw, Mapping):
            raw_tenant = raw.get("tenant_id") or raw.get("enterprise_id")
            raw_mc = raw.get("mc_context_id") or raw.get("active_mc_id")
            if raw_tenant is not None and str(raw_tenant).strip() != scope.tenant_id:
                raise PermissionError(
                    f"{label}: raw readback tenant_id does not match ImmutableStartupScope"
                )
            if raw_mc is not None and str(raw_mc).strip() != scope.mc_context_id:
                raise PermissionError(
                    f"{label}: raw readback mc_context_id does not match ImmutableStartupScope"
                )
        return
    if any(
        getattr(raw, attr, None) is not None
        for attr in ("enterprise_id", "mc_enterprise_id", "managed_company_id", "mc_context_id")
    ):
        assert_scope_preserved(scope, params=raw)


def _record_in_folder_snapshot(
    raw: Any, rec: Mapping[str, Any], created_uid: str, folder_uid: str
) -> bool:
    for key in ("folder_uid", "parent_uid"):
        val = rec.get(key)
        if val is not None:
            return str(val) == folder_uid
    sub_cache = (
        raw.get("subfolder_record_cache")
        if isinstance(raw, Mapping)
        else getattr(raw, "subfolder_record_cache", None)
    )
    if isinstance(sub_cache, Mapping):
        members = sub_cache.get(folder_uid)
        if isinstance(members, (set, frozenset, list, tuple, Mapping)) and created_uid in members:
            return True
    sf_cache = (
        raw.get("shared_folder_cache")
        if isinstance(raw, Mapping)
        else getattr(raw, "shared_folder_cache", None)
    )
    if isinstance(sf_cache, Mapping):
        sf_entry = sf_cache.get(folder_uid)
        if isinstance(sf_entry, Mapping):
            for entry in sf_entry.get("records") or ():
                r_uid = (
                    entry.get("record_uid") or entry.get("uid")
                    if isinstance(entry, Mapping)
                    else entry
                )
                if str(r_uid or "") == created_uid:
                    return True
    return False


def _fields_match_expected(
    actual_fields: Any,
    expected_fields: list[Any],
    *,
    generated_password_allowed: bool,
) -> bool:
    if not isinstance(actual_fields, list):
        return False

    matched_actual: set[int] = set()
    for exp in expected_fields:
        if not isinstance(exp, Mapping):
            return False
        exp_type = exp.get("type")
        exp_label = exp.get("label")
        exp_name = exp.get("name")
        exp_key = exp.get("key")
        has_exp_value = "value" in exp
        exp_value = exp.get("value")
        matched_idx: int | None = None
        for idx, act in enumerate(actual_fields):
            if idx in matched_actual:
                continue
            if not isinstance(act, Mapping):
                continue
            if act.get("type") != exp_type:
                continue
            if exp_label is not None:
                if act.get("label") != exp_label:
                    continue
            elif exp_name is not None:
                if act.get("name") != exp_name:
                    continue
            elif exp_key is not None:
                if act.get("key") != exp_key:
                    continue
            elif (
                act.get("label") not in (None, "")
                or act.get("name") not in (None, "")
                or act.get("key") not in (None, "")
            ):
                continue
            if exp_value is not None:
                if act.get("value") != exp_value:
                    continue
            elif generated_password_allowed and exp_type == "password":
                # Password generation may populate a non-empty value or leave it blank in stubs.
                pass
            elif has_exp_value:
                if act.get("value") is not None:
                    continue
            elif act.get("value") not in (None, []):
                continue
            matched_idx = idx
            break
        if matched_idx is None:
            return False
        matched_actual.add(matched_idx)

    for idx, act in enumerate(actual_fields):
        if idx in matched_actual:
            continue
        if isinstance(act, Mapping):
            if generated_password_allowed and act.get("type") == "password":
                continue
            # Commander 18.2.1 RecordAddCommand unconditionally appends an empty
            # fileRef entry to fields[] or custom[] even when no files are attached.
            if (
                act.get("type") == "fileRef"
                and act.get("value") in (None, [])
                and act.get("label") in (None, "")
                and act.get("name") in (None, "")
                and act.get("key") in (None, "")
                and set(act.keys()) <= {"type", "value", "label", "name", "key"}
            ):
                continue
        return False
    return True


def _select_attachment_candidates(
    underlying: Any, target_uid: str, rec: Mapping[str, Any]
) -> list[dict[str, Any]]:
    """Collect candidate raw attachment metadata dicts from v2 ``attachments`` and v3 ``fileRef``."""
    candidates: list[dict[str, Any]] = []
    attachments = rec.get("attachments")
    if isinstance(attachments, list):
        for item in attachments:
            if isinstance(item, Mapping):
                candidates.append(dict(item))
            else:
                candidates.append(
                    {
                        "name": getattr(item, "name", None) or getattr(item, "title", None),
                        "size": getattr(item, "size", None),
                        "sha256": getattr(item, "sha256", None) or getattr(item, "digest", None),
                    }
                )
    rec_cache = _extract_record_cache(underlying)
    data = _parse_data_unencrypted(rec)
    if data is not None and isinstance(rec_cache, Mapping):
        fields = data.get("fields")
        if isinstance(fields, list):
            for field_entry in fields:
                if not isinstance(field_entry, Mapping) or field_entry.get("type") != "fileRef":
                    continue
                file_uids = field_entry.get("value")
                if not isinstance(file_uids, list):
                    continue
                for file_uid in file_uids:
                    if not isinstance(file_uid, str):
                        continue
                    file_rec = rec_cache.get(file_uid)
                    if not isinstance(file_rec, Mapping):
                        continue
                    file_meta = _parse_data_unencrypted(file_rec) or dict(file_rec)
                    candidates.append(dict(file_meta))
    _ = target_uid
    return candidates


def _entry_name(meta: Mapping[str, Any]) -> str | None:
    for key in ("name", "title", "file_name"):
        val = meta.get(key)
        if isinstance(val, str) and val:
            return val
    return None


def _entry_size(meta: Mapping[str, Any]) -> Any:
    if "size" not in meta or meta["size"] is None:
        return _MISSING
    return meta["size"]


def _entry_digest(meta: Mapping[str, Any]) -> str | _MissingSentinel:
    for key in ("sha256", "digest"):
        val = meta.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip().lower()
    return _MISSING


def _find_unprojected_effect_field(
    contract: SealedOperationContract,
    intent: SealedIntent,
) -> str | None:
    """Return the first active/non-default intent field lacking a projection or exemption."""
    projected_fields = {proj.intent_field for proj in contract.effect_projections}
    non_effect = contract.non_effect_fields
    for field_name in intent.__dataclass_fields__:
        if field_name in projected_fields or field_name in non_effect:
            continue
        val = getattr(intent, field_name)
        if val is not None and val is not False:
            return field_name
    return None


def assert_effect_projections_satisfiable(
    contract: SealedOperationContract,
    intent: Any,
) -> None:
    """Fail closed before lease consumption or transport when an active field cannot be verified.

    Raises :class:`CapabilityError` (not :class:`UncertainWriteEffectError`, because zero
    side effect has occurred) when:
    - any active/non-``None``/non-``False`` intent field lacks a declarative
      ``effect_projections`` entry and is not listed in ``contract.non_effect_fields``, or
    - any requested projection is declared ``backend_observable=False``.
    """
    if type(intent).__qualname__ == "PamRotationEditIntent":
        sched_count = sum(
            (
                bool(intent.schedule_json),
                bool(intent.schedule_cron),
                bool(intent.on_demand),
            )
        )
        if sched_count > 1:
            raise CapabilityError(
                reason=(
                    f"operation {contract.operation_name} received conflicting schedule fields: "
                    "at most one of schedule_json, schedule_cron, or on_demand may be set"
                ),
                resource_type=contract.resource_type,
                next_action="specify at most one rotation schedule mode before retrying",
            )
    unprojected = _find_unprojected_effect_field(contract, intent)
    if unprojected is not None:
        raise CapabilityError(
            reason=(
                f"operation {contract.operation_name} cannot verify requested field "
                f"{unprojected!r}: no declarative effect_projections entry on contract"
            ),
            resource_type=contract.resource_type,
            next_action=(
                "remove the unsupported field or add a verified effect_projections entry "
                "before retrying"
            ),
        )
    for proj in contract.effect_projections:
        if proj.is_requested(intent) and not proj.backend_observable:
            detail = f" ({proj.description})" if proj.description else ""
            raise CapabilityError(
                reason=(
                    f"operation {contract.operation_name} cannot verify requested field "
                    f"{proj.intent_field!r}: unsupported or unobservable on pinned backend{detail}"
                ),
                resource_type=contract.resource_type,
                next_action=(
                    "remove the unsupported field or implement a supported backend path "
                    "and readback projection before retrying"
                ),
            )


def _verify_effect_projections(
    contract: SealedOperationContract,
    intent: SealedIntent,
    target_id: str,
    ctx: Mapping[str, Any],
    raw: Any,
) -> None:
    """Enforce every declarative ``EffectFieldProjection`` on ``contract``.

    Fails closed with :class:`UncertainWriteEffectError` (``uncertain_effect=True``,
    ``retryable=False``) when:
    - any requested/non-default intent field lacks a projection and is not listed in
      ``contract.non_effect_fields``,
    - any requested projection is declared ``backend_observable=False``,
    - any requested projection's extractor returns ``_MISSING``, or
    - any requested projection's comparator returns ``False``.
    """
    unprojected = _find_unprojected_effect_field(contract, intent)
    if unprojected is not None:
        raise UncertainWriteEffectError(
            reason=(
                f"{contract.verb}: effect-bearing field {unprojected!r} has no declarative "
                f"effect_projections entry for {target_id!r}; write effect cannot be certified"
            ),
            resource_type=contract.resource_type,
            next_action=contract.next_action,
        )

    for proj in contract.effect_projections:
        if not proj.is_requested(intent):
            continue
        if not proj.backend_observable:
            raise UncertainWriteEffectError(
                reason=(
                    f"{contract.verb}: requested field {proj.intent_field!r} is not observable "
                    f"in pinned backend readback ({proj.readback_key}) for {target_id!r}; "
                    "write effect is uncertain"
                ),
                resource_type=contract.resource_type,
                next_action=contract.next_action,
            )
        observed = proj.extract(ctx, intent, target_id, raw)
        if observed is _MISSING:
            raise UncertainWriteEffectError(
                reason=(
                    f"{contract.verb}: raw readback omitted requested field "
                    f"{proj.intent_field!r} ({proj.readback_key}) for {target_id!r}; "
                    "write effect is uncertain"
                ),
                resource_type=contract.resource_type,
                next_action=contract.next_action,
            )
        requested = getattr(intent, proj.intent_field)
        if not proj.compare(requested, observed, intent, ctx):
            raise UncertainWriteEffectError(
                reason=(
                    f"{contract.verb}: raw readback mismatch for requested field "
                    f"{proj.intent_field!r} ({proj.readback_key}) on {target_id!r}; "
                    "write effect is uncertain"
                ),
                resource_type=contract.resource_type,
                next_action=contract.next_action,
            )


# ---------------------------------------------------------------------------
# Sealed Contract Definitions
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SealedOperationContract:
    """Immutable gateway-owned execution & raw-readback contract for one exact intent type."""

    intent_type: type[SealedIntent]
    operation_name: str
    result_contract: ResultContract
    transport_kind: str  # closed key in TRANSPORT_DISPATCHERS
    lease_kind: Literal["create", "write", "batch"]
    verb: str
    build_command: Callable[[Any], tuple[str, ...]]
    verify_precondition: Callable[[Any, ImmutableStartupScope, Any], None]
    resolve_target_id: Callable[[Any, Any], str | tuple[str, ...] | None]
    verify_raw_readback: Callable[[Any, ImmutableStartupScope, Any, Any], None]
    folder_scope_mode: FolderScopeMode  # Mandatory: no default so omissions fail with TypeError.
    resolve_folder_scope: Callable[[Any], tuple[FolderScopeMode, str, tuple[str, ...]]] | None = (
        None
    )
    resolve_typed_folder_scope: (
        Callable[[Any, Any], tuple[FolderScopeMode, tuple[tuple[str, str], ...]]] | None
    ) = None
    declared_folder_uid: Callable[[Any], str | None] | None = None
    declared_folder_path: Callable[[Any], str | None] | None = None
    non_folder_scope_reason: str | None = None
    effect_projections: tuple[EffectFieldProjection, ...] = ()
    non_effect_fields: frozenset[str] = frozenset()
    default_action: str = "update"
    requires_ownership: bool = True
    require_unshared: bool = False
    resource_type: str | None = None
    family: str = "keeper-vault.v1"
    next_action: str = "inspect live backend state by exact UID before retrying"

    def __post_init__(self) -> None:
        if not isinstance(self.folder_scope_mode, FolderScopeMode):
            raise TypeError(
                f"{self.operation_name}: folder_scope_mode must be a FolderScopeMode enum value"
            )
        if self.folder_scope_mode is FolderScopeMode.NON_FOLDER_SCOPED:
            if (
                not isinstance(self.non_folder_scope_reason, str)
                or not self.non_folder_scope_reason.strip()
            ):
                raise ValueError(
                    f"{self.operation_name}: NON_FOLDER_SCOPED requires non-empty "
                    "non_folder_scope_reason"
                )
            if (
                self.resolve_folder_scope is not None
                or self.resolve_typed_folder_scope is not None
                or self.declared_folder_uid is not None
            ):
                raise ValueError(
                    f"{self.operation_name}: NON_FOLDER_SCOPED must not declare "
                    "resolve_folder_scope, resolve_typed_folder_scope, or declared_folder_uid"
                )
        else:
            if self.non_folder_scope_reason is not None:
                raise ValueError(
                    f"{self.operation_name}: non_folder_scope_reason is only valid for "
                    "NON_FOLDER_SCOPED"
                )
            if self.folder_scope_mode is FolderScopeMode.CREATE_IN_PIN:
                if not callable(self.declared_folder_uid):
                    raise ValueError(
                        f"{self.operation_name}: CREATE_IN_PIN requires callable "
                        "declared_folder_uid"
                    )
            elif not callable(self.resolve_folder_scope):
                raise ValueError(
                    f"{self.operation_name}: {self.folder_scope_mode.value} requires callable "
                    "resolve_folder_scope"
                )


def verify_contract_folder_scope(
    contract: SealedOperationContract,
    intent: Any,
    scope: ImmutableStartupScope,
    params: Any,
) -> str | None:
    """Resolve and verify the closed folder-scope witness for *contract* and *intent*."""
    mode = contract.folder_scope_mode
    if mode is FolderScopeMode.NON_FOLDER_SCOPED:
        return None
    declared = (
        contract.declared_folder_uid(intent) if callable(contract.declared_folder_uid) else None
    )
    folder_path = (
        contract.declared_folder_path(intent) if callable(contract.declared_folder_path) else None
    )
    if mode is FolderScopeMode.CREATE_IN_PIN:
        target_kind = "folder" if folder_path is not None else "record"
        return assert_folder_scope_witness(
            scope,
            params,
            mode=mode,
            target_kind=target_kind,
            target_uids=(),
            declared_folder_uid=declared,
            folder_path=folder_path,
        )
    if callable(contract.resolve_typed_folder_scope):
        if scope.startup_folder_uid is None:
            return None
        resolved_mode, typed_targets = contract.resolve_typed_folder_scope(intent, params)
        if (
            not isinstance(resolved_mode, FolderScopeMode)
            or resolved_mode is FolderScopeMode.MODE_DYNAMIC
        ):
            raise PermissionError(
                f"startup scope violation: {contract.operation_name} resolved invalid folder "
                "scope mode"
            )
        if mode is not FolderScopeMode.MODE_DYNAMIC and resolved_mode is not mode:
            raise PermissionError(
                f"startup scope violation: {contract.operation_name} resolved folder scope mode "
                f"{resolved_mode.value!r} != declared {mode.value!r}"
            )
        return assert_folder_scope_witness(
            scope,
            params,
            mode=resolved_mode,
            target_kind="typed",
            target_uids=(),
            declared_folder_uid=declared,
            folder_path=folder_path,
            typed_targets=typed_targets,
        )
    if not callable(contract.resolve_folder_scope):
        raise PermissionError(
            f"startup scope violation: {contract.operation_name} missing resolve_folder_scope"
        )
    resolved_mode, target_kind, target_uids = contract.resolve_folder_scope(intent)
    if (
        not isinstance(resolved_mode, FolderScopeMode)
        or resolved_mode is FolderScopeMode.MODE_DYNAMIC
    ):
        raise PermissionError(
            f"startup scope violation: {contract.operation_name} resolved invalid folder scope mode"
        )
    if mode is not FolderScopeMode.MODE_DYNAMIC and resolved_mode is not mode:
        raise PermissionError(
            f"startup scope violation: {contract.operation_name} resolved folder scope mode "
            f"{resolved_mode.value!r} != declared {mode.value!r}"
        )
    return assert_folder_scope_witness(
        scope,
        params,
        mode=resolved_mode,
        target_kind=target_kind,
        target_uids=target_uids,
        declared_folder_uid=declared,
        folder_path=folder_path,
    )


def _verify_intent_scope_precondition(
    intent: SealedIntent,
    scope: ImmutableStartupScope,
    params: Any,
    *,
    target_folder_uid: str | None = None,
) -> None:
    _ = intent
    assert_scope_preserved(
        scope,
        params=params,
        target_folder_uid=target_folder_uid,
    )


def _precondition_target_uid(
    intent: SealedIntent, scope: ImmutableStartupScope, params: Any
) -> None:
    _verify_intent_scope_precondition(intent, scope, params)


def _resolve_static_target_uid(intent: Any, _write_output: Any) -> str:
    return str(intent.target_uid)


__all__ = [
    "EffectFieldProjection",
    "FolderScopeMode",
    "NotFoundReadbackSentinel",
    "ResultContract",
    "SealedIntent",
    "SealedOperationContract",
    "UncertainWriteEffectError",
    "assert_effect_projections_satisfiable",
    "verify_contract_folder_scope",
]
