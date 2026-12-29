"""Single-owner identity verification and single-use write/create leases."""

from __future__ import annotations

import math
import time
import unicodedata
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Final, Generic, TypeVar


def _default_error(message: str) -> Exception:
    return ValueError(message)


def select_unique_by_key(
    items: Iterable[T],
    key: Callable[[T], str],
    target: str,
    *,
    entity_label: str = "item",
    hint: str = "pin an explicit identifier",
    casefold: bool = False,
    error_factory: Callable[[str], Exception] = _default_error,
) -> T | None:
    """Return the unique item whose ``key(item)`` matches ``target``, or ``None``.

    Raises ``error_factory(message)`` when more than one item matches so list
    ordering cannot silently redirect an operation to the wrong target.
    """
    needle = target.strip()
    if not needle:
        return None
    norm_needle = needle.casefold() if casefold else needle
    matches: list[T] = []
    for item in items:
        raw_val = key(item).strip()
        if not raw_val:
            continue
        norm_val = raw_val.casefold() if casefold else raw_val
        if norm_val == norm_needle:
            matches.append(item)
    if len(matches) > 1:
        raise error_factory(
            f"{entity_label} '{needle}' is ambiguous "
            f"({len(matches)} matches; multiple rows); {hint}"
        )
    return matches[0] if len(matches) == 1 else None


def index_unique_by_key(
    items: Iterable[T],
    key: Callable[[T], str],
    *,
    entity_label: str = "item",
    hint: str = "ensure names/identifiers are unique or pin an explicit identifier",
    casefold: bool = False,
    error_factory: Callable[[str], Exception] = _default_error,
) -> dict[str, T]:
    """Build a dictionary keyed by ``key(item)``, failing closed on duplicate keys."""
    out: dict[str, T] = {}
    for item in items:
        raw_val = key(item).strip()
        if not raw_val:
            continue
        norm_key = raw_val.casefold() if casefold else raw_val
        if norm_key in out:
            raise error_factory(f"{entity_label} '{raw_val}' is ambiguous (duplicate key); {hint}")
        out[norm_key] = item
    return out


_UNSET: Final[object] = object()

T = TypeVar("T")
_VERIFIED_TOKEN = object()
_LEASE_TOKEN = object()
_EVIDENCE_TOKEN = object()
_DEFAULT_EVIDENCE_TTL_SECONDS = 60.0


@dataclass(frozen=True)
class ProviderEvidenceToken:
    """Fresh provider-sourced attestation required to mint targets and mutation leases."""

    tenant_id: str
    mc_context_id: str
    resource_type: str
    native_uid: str
    observed_revision: str
    owner_proof: bool
    observed_at_monotonic: float
    ttl_seconds: float
    _token: object = field(repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._token is not _EVIDENCE_TOKEN:
            raise TypeError("ProviderEvidenceToken must be issued via issue_provider_evidence")

    def assert_fresh(self, *, now_monotonic: float | None = None) -> None:
        """Fail closed if owner proof is absent or the observation TTL has expired."""
        if self.owner_proof is not True:
            raise PermissionError("ProviderEvidenceToken requires owner_proof=True")
        now = time.monotonic() if now_monotonic is None else now_monotonic
        if now < self.observed_at_monotonic:
            raise PermissionError("ProviderEvidenceToken timestamp is in the future")
        if (now - self.observed_at_monotonic) > self.ttl_seconds:
            raise PermissionError("ProviderEvidenceToken has expired")


def issue_provider_evidence(
    *,
    tenant_id: str,
    mc_context_id: str,
    resource_type: str,
    native_uid: str,
    observed_revision: str,
    owner_proof: bool,
    observed_at_monotonic: float | None = None,
    ttl_seconds: float = _DEFAULT_EVIDENCE_TTL_SECONDS,
) -> ProviderEvidenceToken:
    """Mint a fresh :class:`ProviderEvidenceToken` after validating all required authority fields."""
    for field_name, val in (
        ("tenant_id", tenant_id),
        ("mc_context_id", mc_context_id),
        ("resource_type", resource_type),
        ("native_uid", native_uid),
        ("observed_revision", observed_revision),
    ):
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"ProviderEvidenceToken requires non-empty {field_name}")
    if owner_proof is not True:
        raise PermissionError("ProviderEvidenceToken requires owner_proof=True")
    if not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
        raise ValueError("ProviderEvidenceToken ttl_seconds must be a finite positive number")
    observed = time.monotonic() if observed_at_monotonic is None else observed_at_monotonic
    if not math.isfinite(observed) or observed < 0:
        raise ValueError("ProviderEvidenceToken observed_at_monotonic must be finite non-negative")
    return ProviderEvidenceToken(
        tenant_id=tenant_id.strip(),
        mc_context_id=mc_context_id.strip(),
        resource_type=resource_type.strip(),
        native_uid=native_uid.strip(),
        observed_revision=observed_revision.strip(),
        owner_proof=True,
        observed_at_monotonic=observed,
        ttl_seconds=ttl_seconds,
        _token=_EVIDENCE_TOKEN,
    )


def _require_fresh_evidence(evidence: object) -> ProviderEvidenceToken:
    if not isinstance(evidence, ProviderEvidenceToken) or evidence._token is not _EVIDENCE_TOKEN:
        raise TypeError("operation requires a valid ProviderEvidenceToken")
    evidence.assert_fresh()
    return evidence


@dataclass(frozen=True)
class VerifiedTarget(Generic[T]):
    """Uniquely resolved target bound to its verified identifier and live evidence."""

    identifier: str
    item: T
    matched_by: str
    evidence: ProviderEvidenceToken
    _token: object = field(repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._token is not _VERIFIED_TOKEN:
            raise TypeError("VerifiedTarget must be constructed via verify_numeric_id_first")


def _norm_identity_text(value: str, *, casefold: bool = True) -> str:
    normalized = unicodedata.normalize("NFKC", value.strip())
    return normalized.casefold() if casefold else normalized


def verify_numeric_id_first(
    items: Iterable[T],
    *,
    id_key: Callable[[T], str],
    name_key: Callable[[T], str],
    evidence: ProviderEvidenceToken,
    target_id: str | None = None,
    target_name: str | None = None,
    entity_label: str = "target",
    casefold_name: bool = True,
) -> VerifiedTarget[T]:
    """Resolve a target by unique ID first, bound to fresh :class:`ProviderEvidenceToken`."""
    checked_evidence = _require_fresh_evidence(evidence)
    materialized = list(items)
    if target_id is not None and target_id.strip():
        found = select_unique_by_key(
            materialized,
            id_key,
            target_id,
            entity_label=entity_label,
            hint="duplicate IDs cannot be disambiguated",
        )
        if found is None:
            raise LookupError(f"{entity_label} with id '{target_id.strip()}' not found")
        resolved_id = id_key(found).strip()
        target_id_norm = _norm_identity_text(target_id, casefold=True)
        for item in materialized:
            if item is found or id_key(item).strip() == resolved_id:
                continue
            other_name = name_key(item)
            if other_name and _norm_identity_text(other_name, casefold=True) == target_id_norm:
                raise ValueError(
                    f"{entity_label} id '{target_id.strip()}' collides with name of a distinct entry"
                )
        if resolved_id != checked_evidence.native_uid:
            raise PermissionError("ProviderEvidenceToken native_uid does not match resolved target")
        return VerifiedTarget(
            identifier=resolved_id,
            item=found,
            matched_by="id",
            evidence=checked_evidence,
            _token=_VERIFIED_TOKEN,
        )
    if target_name is not None and target_name.strip():
        needle = _norm_identity_text(target_name, casefold=casefold_name)
        matches = [
            item
            for item in materialized
            if (raw_name := name_key(item).strip())
            and _norm_identity_text(raw_name, casefold=casefold_name) == needle
        ]
        if len(matches) > 1:
            raise ValueError(
                f"{entity_label} '{target_name.strip()}' is ambiguous "
                f"({len(matches)} matches; multiple rows); pin an explicit identifier"
            )
        if not matches:
            raise LookupError(f"{entity_label} with name '{target_name.strip()}' not found")
        found = matches[0]
        resolved_id = id_key(found).strip()
        if resolved_id != checked_evidence.native_uid:
            raise PermissionError("ProviderEvidenceToken native_uid does not match resolved target")
        return VerifiedTarget(
            identifier=resolved_id,
            item=found,
            matched_by="name",
            evidence=checked_evidence,
            _token=_VERIFIED_TOKEN,
        )
    raise ValueError(f"{entity_label} requires either target_id or target_name")


class WriteLease:
    """Single-use capability authorizing one mutation against a :class:`VerifiedTarget`."""

    __slots__ = ("_target_id", "_action", "_evidence", "_consumed")

    def __init__(
        self,
        target_id: str,
        action: str,
        evidence: ProviderEvidenceToken,
        *,
        _token: object,
    ) -> None:
        if _token is not _LEASE_TOKEN:
            raise TypeError("WriteLease must be issued via issue_write_lease")
        self._target_id = target_id
        self._action = action
        self._evidence = evidence
        self._consumed = False

    @property
    def target_id(self) -> str:
        return self._target_id

    @property
    def action(self) -> str:
        return self._action

    @property
    def evidence(self) -> ProviderEvidenceToken:
        return self._evidence

    @property
    def consumed(self) -> bool:
        return self._consumed

    def consume(
        self,
        target_id: str,
        action: str,
        *,
        tenant_id: str | None = None,
        mc_context_id: str | None | object = _UNSET,
        observed_revision: str | int | None | object = _UNSET,
    ) -> None:
        """Consume the lease once; fail closed on replay, expiry, target, action, or provenance mismatch."""
        if self._consumed:
            raise RuntimeError("WriteLease has already been consumed")
        self._evidence.assert_fresh()
        if target_id != self._target_id:
            raise PermissionError("WriteLease target mismatch")
        if action != self._action:
            raise PermissionError("WriteLease action mismatch")
        if tenant_id is not None and tenant_id != self._evidence.tenant_id:
            raise PermissionError("WriteLease tenant_id mismatch")
        if mc_context_id is not _UNSET and mc_context_id != self._evidence.mc_context_id:
            raise PermissionError("WriteLease mc_context_id mismatch")
        if (
            observed_revision is not _UNSET
            and observed_revision != self._evidence.observed_revision
        ):
            raise PermissionError("WriteLease observed_revision mismatch")
        self._consumed = True


class CreateLease:
    """Single-use capability authorizing creation of one named resource."""

    __slots__ = ("_resource_type", "_uid_ref", "_evidence", "_consumed")

    def __init__(
        self,
        resource_type: str,
        uid_ref: str,
        evidence: ProviderEvidenceToken,
        *,
        _token: object,
    ) -> None:
        if _token is not _LEASE_TOKEN:
            raise TypeError("CreateLease must be issued via issue_create_lease")
        self._resource_type = resource_type
        self._uid_ref = uid_ref
        self._evidence = evidence
        self._consumed = False

    @property
    def resource_type(self) -> str:
        return self._resource_type

    @property
    def uid_ref(self) -> str:
        return self._uid_ref

    @property
    def evidence(self) -> ProviderEvidenceToken:
        return self._evidence

    @property
    def consumed(self) -> bool:
        return self._consumed

    def consume(
        self,
        resource_type: str,
        uid_ref: str,
        *,
        tenant_id: str | None = None,
        mc_context_id: str | None | object = _UNSET,
    ) -> None:
        if self._consumed:
            raise RuntimeError("CreateLease has already been consumed")
        self._evidence.assert_fresh()
        if resource_type != self._resource_type or uid_ref != self._uid_ref:
            raise PermissionError("CreateLease target mismatch")
        if tenant_id is not None and tenant_id != self._evidence.tenant_id:
            raise PermissionError("CreateLease tenant_id mismatch")
        if mc_context_id is not _UNSET and mc_context_id != self._evidence.mc_context_id:
            raise PermissionError("CreateLease mc_context_id mismatch")
        self._consumed = True


def issue_write_lease(
    target: VerifiedTarget[object],
    action: str,
    *,
    evidence: ProviderEvidenceToken | None = None,
) -> WriteLease:
    if not isinstance(target, VerifiedTarget) or target._token is not _VERIFIED_TOKEN:
        raise TypeError("issue_write_lease requires a VerifiedTarget")
    if action not in {"update", "delete"}:
        raise ValueError(f"Unsupported write lease action: {action!r}")
    target_ev = _require_fresh_evidence(target.evidence)
    if evidence is not None:
        checked = _require_fresh_evidence(evidence)
        if checked.native_uid != target.identifier or checked.native_uid != target_ev.native_uid:
            raise PermissionError(
                "ProviderEvidenceToken native_uid does not match target identifier"
            )
        if checked.tenant_id != target_ev.tenant_id:
            raise PermissionError("ProviderEvidenceToken tenant_id does not match target evidence")
        if checked.mc_context_id != target_ev.mc_context_id:
            raise PermissionError(
                "ProviderEvidenceToken mc_context_id does not match target evidence"
            )
        if checked.resource_type != target_ev.resource_type:
            raise PermissionError(
                "ProviderEvidenceToken resource_type does not match target evidence"
            )
        if checked.observed_revision != target_ev.observed_revision:
            raise PermissionError(
                "ProviderEvidenceToken observed_revision does not match target evidence"
            )
    else:
        checked = target_ev
        if checked.native_uid != target.identifier:
            raise PermissionError(
                "ProviderEvidenceToken native_uid does not match target identifier"
            )
    return WriteLease(target.identifier, action, checked, _token=_LEASE_TOKEN)


def issue_create_lease(
    resource_type: str,
    uid_ref: str,
    *,
    evidence: ProviderEvidenceToken,
) -> CreateLease:
    if not isinstance(resource_type, str) or not resource_type.strip():
        raise ValueError("CreateLease requires non-empty resource_type")
    if not isinstance(uid_ref, str) or not uid_ref.strip():
        raise ValueError("CreateLease requires non-empty uid_ref")
    checked = _require_fresh_evidence(evidence)
    if checked.resource_type != resource_type.strip():
        raise PermissionError("ProviderEvidenceToken resource_type does not match CreateLease")
    return CreateLease(resource_type.strip(), uid_ref.strip(), checked, _token=_LEASE_TOKEN)


__all__ = [
    "CreateLease",
    "ProviderEvidenceToken",
    "VerifiedTarget",
    "WriteLease",
    "index_unique_by_key",
    "issue_create_lease",
    "issue_provider_evidence",
    "issue_write_lease",
    "select_unique_by_key",
    "verify_numeric_id_first",
]
