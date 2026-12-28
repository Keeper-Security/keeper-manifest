"""Provider-only evidence minting and single-use write/create lease helpers.

All calls to :func:`keeper_manifest.core.boundaries.identity.issue_provider_evidence`
live under ``src/keeper_manifest/providers/`` so non-provider layers cannot forge
provider attestations. Mutating provider write gates acquire and consume a
single-use :class:`WriteLease` or :class:`CreateLease` before executing a write.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any, Literal, TypeVar

from keeper_manifest.core.boundaries.identity import (
    CreateLease,
    ProviderEvidenceToken,
    VerifiedTarget,
    WriteLease,
    index_unique_by_key,
    issue_create_lease,
    issue_provider_evidence,
    issue_write_lease,
    select_unique_by_key,
    verify_numeric_id_first,
)

T = TypeVar("T")
LeaseAction = Literal["update", "delete"]


def params_tenant_context(params: Any) -> tuple[str, str]:
    """Extract non-empty ``(tenant_id, mc_context_id)`` labels from Keeper params."""
    tenant_raw = (
        getattr(params, "enterprise_id", None)
        or getattr(params, "tenant_id", None)
        or getattr(params, "user", None)
        or getattr(params, "server", None)
        or "commander-session"
    )
    mc_raw = (
        getattr(params, "mc_context_id", None)
        or getattr(params, "managed_company_id", None)
        or "root"
    )
    tenant_id = str(tenant_raw).strip() or "commander-session"
    mc_context_id = str(mc_raw).strip() or "root"
    return tenant_id, mc_context_id


def mint_provider_evidence(
    *,
    tenant_id: str,
    mc_context_id: str,
    resource_type: str,
    native_uid: str,
    observed_revision: str,
    owner_proof: bool,
    observed_at_monotonic: float | None = None,
    ttl_seconds: float = 60.0,
) -> ProviderEvidenceToken:
    """Mint a fresh provider-sourced :class:`ProviderEvidenceToken`."""
    return issue_provider_evidence(
        tenant_id=tenant_id,
        mc_context_id=mc_context_id,
        resource_type=resource_type,
        native_uid=native_uid,
        observed_revision=observed_revision,
        owner_proof=owner_proof,
        observed_at_monotonic=observed_at_monotonic,
        ttl_seconds=ttl_seconds,
    )


def require_verified_owner_flag(owners: Any, native_uid: str) -> bool:
    """Return ``True`` only when a provider owner map proves ``owner is True``."""
    return isinstance(owners, Mapping) and getattr(owners.get(native_uid), "owner", None) is True


def _validate_evidence_matches(
    evidence: ProviderEvidenceToken,
    *,
    tenant_id: str,
    mc_context_id: str,
    resource_type: str,
    observed_revision: str,
    expected_native_uid: str | None = None,
    entity_label: str = "record",
) -> None:
    if not isinstance(evidence, ProviderEvidenceToken):
        raise TypeError(f"{entity_label} mutation requires a valid ProviderEvidenceToken")
    evidence.assert_fresh()
    if evidence.owner_proof is not True:
        raise PermissionError(f"{entity_label} evidence requires verified owner_proof=True")
    if evidence.tenant_id != tenant_id:
        raise PermissionError(f"{entity_label} evidence tenant_id does not match active context")
    if evidence.mc_context_id != mc_context_id:
        raise PermissionError(
            f"{entity_label} evidence mc_context_id does not match active context"
        )
    if evidence.resource_type != resource_type:
        raise PermissionError(
            f"{entity_label} evidence resource_type does not match requested resource"
        )
    if evidence.observed_revision != str(observed_revision):
        raise PermissionError(
            f"{entity_label} evidence observed_revision does not match observed state"
        )
    if expected_native_uid is not None and evidence.native_uid != expected_native_uid:
        raise PermissionError(f"{entity_label} evidence native_uid does not match target")


def acquire_write_lease(
    items: Iterable[T],
    *,
    id_key: Callable[[T], str],
    name_key: Callable[[T], str],
    action: LeaseAction,
    tenant_id: str,
    mc_context_id: str,
    resource_type: str,
    observed_revision: str,
    owner_proof: bool,
    target_id: str | None = None,
    target_name: str | None = None,
    entity_label: str = "record",
    casefold_name: bool = True,
    evidence: ProviderEvidenceToken | None = None,
) -> tuple[VerifiedTarget[T], WriteLease]:
    """Verify unique identity (ID-first), bind provider evidence, and mint a WriteLease."""
    if owner_proof is not True:
        raise PermissionError(f"{entity_label} mutation requires verified owner_proof=True")
    materialized = list(items)
    if evidence is None:
        resolved_uid = (target_id or "").strip()
        if not resolved_uid:
            if not target_name or not target_name.strip():
                raise ValueError(f"{entity_label} requires either target_id or target_name")
            needle = target_name.strip().casefold() if casefold_name else target_name.strip()
            matches = [
                item
                for item in materialized
                if (raw := name_key(item).strip())
                and (raw.casefold() if casefold_name else raw) == needle
            ]
            if len(matches) > 1:
                raise ValueError(
                    f"{entity_label} '{target_name.strip()}' is ambiguous "
                    f"({len(matches)} matches; multiple rows); pin an explicit identifier"
                )
            if not matches:
                raise LookupError(f"{entity_label} with name '{target_name.strip()}' not found")
            resolved_uid = id_key(matches[0]).strip()
        evidence = mint_provider_evidence(
            tenant_id=tenant_id,
            mc_context_id=mc_context_id,
            resource_type=resource_type,
            native_uid=resolved_uid,
            observed_revision=observed_revision,
            owner_proof=owner_proof,
        )
    else:
        expected_uid = target_id.strip() if target_id and target_id.strip() else None
        _validate_evidence_matches(
            evidence,
            tenant_id=tenant_id,
            mc_context_id=mc_context_id,
            resource_type=resource_type,
            observed_revision=observed_revision,
            expected_native_uid=expected_uid,
            entity_label=entity_label,
        )
    verified = verify_numeric_id_first(
        materialized,
        id_key=id_key,
        name_key=name_key,
        evidence=evidence,
        target_id=target_id,
        target_name=target_name,
        entity_label=entity_label,
        casefold_name=casefold_name,
    )
    lease = issue_write_lease(verified, action, evidence=evidence)  # type: ignore[arg-type]
    return verified, lease


def acquire_create_lease(
    *,
    tenant_id: str,
    mc_context_id: str,
    resource_type: str,
    uid_ref: str,
    native_uid: str | None = None,
    observed_revision: str = "create-preflight",
    owner_proof: bool = True,
    evidence: ProviderEvidenceToken | None = None,
) -> CreateLease:
    """Bind fresh provider evidence and mint a single-use :class:`CreateLease`."""
    if owner_proof is not True:
        raise PermissionError("create mutation requires verified owner_proof=True")
    expected_uid = (native_uid or uid_ref).strip()
    checked = evidence
    if checked is None:
        checked = mint_provider_evidence(
            tenant_id=tenant_id,
            mc_context_id=mc_context_id,
            resource_type=resource_type,
            native_uid=expected_uid,
            observed_revision=observed_revision,
            owner_proof=owner_proof,
        )
    else:
        _validate_evidence_matches(
            checked,
            tenant_id=tenant_id,
            mc_context_id=mc_context_id,
            resource_type=resource_type,
            observed_revision=observed_revision,
            expected_native_uid=expected_uid,
            entity_label="create",
        )
    return issue_create_lease(resource_type, uid_ref, evidence=checked)


def consume_write_lease(
    lease: WriteLease,
    *,
    target_id: str,
    action: LeaseAction,
    tenant_id: str,
    mc_context_id: str,
    observed_revision: str | int,
) -> None:
    """Consume a :class:`WriteLease` once after verifying its type and active context."""
    if not isinstance(lease, WriteLease):
        raise TypeError("mutation requires a provider-issued WriteLease")
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValueError("consume_write_lease requires non-empty tenant_id")
    if not isinstance(mc_context_id, str) or not mc_context_id.strip():
        raise ValueError("consume_write_lease requires non-empty mc_context_id")
    if (
        isinstance(observed_revision, bool)
        or not isinstance(observed_revision, (str, int))
        or not str(observed_revision).strip()
    ):
        raise ValueError("consume_write_lease requires non-empty observed_revision")
    lease.consume(
        target_id,
        action,
        tenant_id=tenant_id,
        mc_context_id=mc_context_id,
        observed_revision=str(observed_revision),
    )


def consume_create_lease(
    lease: CreateLease,
    *,
    resource_type: str,
    uid_ref: str,
    tenant_id: str,
    mc_context_id: str,
) -> None:
    """Consume a :class:`CreateLease` once after verifying its type and active context."""
    if not isinstance(lease, CreateLease):
        raise TypeError("create mutation requires a provider-issued CreateLease")
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValueError("consume_create_lease requires non-empty tenant_id")
    if not isinstance(mc_context_id, str) or not mc_context_id.strip():
        raise ValueError("consume_create_lease requires non-empty mc_context_id")
    lease.consume(
        resource_type,
        uid_ref,
        tenant_id=tenant_id,
        mc_context_id=mc_context_id,
    )


__all__ = [
    "CreateLease",
    "LeaseAction",
    "ProviderEvidenceToken",
    "VerifiedTarget",
    "WriteLease",
    "acquire_create_lease",
    "acquire_write_lease",
    "consume_create_lease",
    "consume_write_lease",
    "index_unique_by_key",
    "mint_provider_evidence",
    "params_tenant_context",
    "require_verified_owner_flag",
    "select_unique_by_key",
    "verify_numeric_id_first",
]
