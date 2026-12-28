"""Single-use batch write leases bound to per-UID evidence, intent digest, and startup scope."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Iterable, Mapping
from types import MappingProxyType
from typing import Any

from keeper_manifest.core.boundaries.identity import ProviderEvidenceToken
from keeper_manifest.providers._gateway.scope import (
    ImmutableStartupScope,
    assert_scope_preserved,
)

_BATCH_LEASE_TOKEN = object()
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def canonical_intent_digest(
    *,
    action: str,
    native_uids: Iterable[str],
    intent: Mapping[str, Any] | None = None,
) -> str:
    """Compute a deterministic SHA-256 hex digest of a batch mutation intent."""
    if not isinstance(action, str) or not action.strip():
        raise ValueError("canonical_intent_digest requires non-empty action")
    uids = sorted({str(uid).strip() for uid in native_uids if isinstance(uid, str) and uid.strip()})
    if not uids:
        raise ValueError("canonical_intent_digest requires at least one non-empty native UID")
    payload = {
        "action": action.strip(),
        "targets": uids,
        "intent": dict(intent) if intent is not None else {},
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


class BatchWriteLease:
    """Single-use capability authorizing one batch mutation over a proven UID set."""

    __slots__ = (
        "_native_uids",
        "_action",
        "_resource_type",
        "_intent_digest",
        "_scope",
        "_evidence_by_uid",
        "_consumed",
    )

    def __init__(
        self,
        *,
        native_uids: frozenset[str],
        action: str,
        resource_type: str,
        intent_digest: str,
        scope: ImmutableStartupScope,
        evidence_by_uid: Mapping[str, ProviderEvidenceToken],
        _token: object,
    ) -> None:
        if _token is not _BATCH_LEASE_TOKEN:
            raise TypeError("BatchWriteLease must be issued via acquire_batch_write_lease")
        self._native_uids = native_uids
        self._action = action
        self._resource_type = resource_type
        self._intent_digest = intent_digest
        self._scope = scope
        self._evidence_by_uid: Mapping[str, ProviderEvidenceToken] = MappingProxyType(
            dict(evidence_by_uid)
        )
        self._consumed = False

    @property
    def native_uids(self) -> frozenset[str]:
        return self._native_uids

    @property
    def action(self) -> str:
        return self._action

    @property
    def resource_type(self) -> str:
        return self._resource_type

    @property
    def intent_digest(self) -> str:
        return self._intent_digest

    @property
    def scope(self) -> ImmutableStartupScope:
        return self._scope

    @property
    def consumed(self) -> bool:
        return self._consumed

    def consume(
        self,
        *,
        native_uids: Iterable[str],
        action: str,
        intent_digest: str,
        scope: ImmutableStartupScope,
        tenant_id: str,
        mc_context_id: str,
        observed_revisions: Mapping[str, str | int] | None = None,
    ) -> None:
        """Consume the batch lease once; refuse replay, scope drift, digest tamper, or stale proof."""
        if self._consumed:
            raise RuntimeError("BatchWriteLease has already been consumed")
        assert_scope_preserved(
            self._scope,
            tenant_id=tenant_id,
            mc_context_id=mc_context_id,
        )
        assert_scope_preserved(
            scope,
            tenant_id=self._scope.tenant_id,
            mc_context_id=self._scope.mc_context_id,
            target_folder_uid=self._scope.startup_folder_uid,
        )
        if not isinstance(action, str) or action.strip() != self._action:
            raise PermissionError("BatchWriteLease action mismatch")
        if not isinstance(intent_digest, str) or not hmac.compare_digest(
            intent_digest.strip(), self._intent_digest
        ):
            raise PermissionError("BatchWriteLease intent_digest mismatch")
        req_uids = _normalize_uid_set(native_uids, label="consume_batch_write_lease")
        if req_uids != self._native_uids:
            raise PermissionError("BatchWriteLease native_uids mismatch")
        for uid in sorted(self._native_uids):
            evidence = self._evidence_by_uid[uid]
            evidence.assert_fresh()
            if evidence.owner_proof is not True:
                raise PermissionError(
                    f"BatchWriteLease evidence for {uid!r} requires owner_proof=True"
                )
            if evidence.tenant_id != tenant_id or evidence.mc_context_id != mc_context_id:
                raise PermissionError(f"BatchWriteLease evidence context mismatch for {uid!r}")
            if evidence.native_uid != uid:
                raise PermissionError(f"BatchWriteLease evidence native_uid mismatch for {uid!r}")
            if observed_revisions is not None:
                if uid not in observed_revisions:
                    raise PermissionError(f"BatchWriteLease missing observed_revision for {uid!r}")
                if str(observed_revisions[uid]) != evidence.observed_revision:
                    raise PermissionError(f"BatchWriteLease observed_revision mismatch for {uid!r}")
        self._consumed = True


def _normalize_uid_set(native_uids: Iterable[str], *, label: str) -> frozenset[str]:
    if isinstance(native_uids, (str, bytes)):
        raise TypeError(f"{label} native_uids must be an iterable of UID strings, not str/bytes")
    raw_list = list(native_uids)
    if not raw_list:
        raise ValueError(f"{label} requires at least one native UID")
    cleaned: set[str] = set()
    for uid in raw_list:
        if not isinstance(uid, str) or not uid.strip():
            raise ValueError(f"{label} contains an empty or non-string native UID")
        token = uid.strip()
        if token in cleaned:
            raise ValueError(f"{label} contains duplicate native UID {token!r}")
        cleaned.add(token)
    return frozenset(cleaned)


def acquire_batch_write_lease(
    *,
    native_uids: Iterable[str],
    evidence_by_uid: Mapping[str, ProviderEvidenceToken],
    action: str,
    resource_type: str,
    observed_revisions: Mapping[str, str | int],
    intent_digest: str,
    scope: ImmutableStartupScope,
) -> BatchWriteLease:
    """Mint a single-use :class:`BatchWriteLease` only if EVERY UID passes full proof checks."""
    if not isinstance(scope, ImmutableStartupScope):
        raise TypeError("acquire_batch_write_lease requires an ImmutableStartupScope")
    if not isinstance(action, str) or not action.strip():
        raise ValueError("acquire_batch_write_lease requires non-empty action")
    if not isinstance(resource_type, str) or not resource_type.strip():
        raise ValueError("acquire_batch_write_lease requires non-empty resource_type")
    if not isinstance(intent_digest, str) or not _SHA256_HEX_RE.fullmatch(intent_digest.strip()):
        raise ValueError(
            "acquire_batch_write_lease requires a 64-char lowercase SHA-256 intent_digest"
        )
    if not isinstance(evidence_by_uid, Mapping):
        raise TypeError("acquire_batch_write_lease requires evidence_by_uid mapping")
    if not isinstance(observed_revisions, Mapping):
        raise TypeError("acquire_batch_write_lease requires observed_revisions mapping")

    uid_set = _normalize_uid_set(native_uids, label="acquire_batch_write_lease")
    norm_resource = resource_type.strip()
    verified_evidence: dict[str, ProviderEvidenceToken] = {}

    for uid in sorted(uid_set):
        if uid not in evidence_by_uid:
            raise PermissionError(
                f"batch lease refused: missing ProviderEvidenceToken for UID {uid!r}"
            )
        evidence = evidence_by_uid[uid]
        if not isinstance(evidence, ProviderEvidenceToken):
            raise PermissionError(
                f"batch lease refused: invalid ProviderEvidenceToken for UID {uid!r}"
            )
        evidence.assert_fresh()
        if evidence.owner_proof is not True:
            raise PermissionError(
                f"batch lease refused: UID {uid!r} lacks verified owner_proof=True"
            )
        if evidence.native_uid != uid:
            raise PermissionError(
                f"batch lease refused: evidence native_uid mismatch for UID {uid!r}"
            )
        if evidence.tenant_id != scope.tenant_id:
            raise PermissionError(
                f"batch lease refused: evidence tenant_id mismatch for UID {uid!r}"
            )
        if evidence.mc_context_id != scope.mc_context_id:
            raise PermissionError(
                f"batch lease refused: evidence mc_context_id mismatch for UID {uid!r}"
            )
        if evidence.resource_type != norm_resource:
            raise PermissionError(
                f"batch lease refused: evidence resource_type mismatch for UID {uid!r}"
            )
        if uid not in observed_revisions:
            raise PermissionError(f"batch lease refused: missing observed_revision for UID {uid!r}")
        rev_val = observed_revisions[uid]
        if (
            isinstance(rev_val, bool)
            or not isinstance(rev_val, (str, int))
            or not str(rev_val).strip()
        ):
            raise PermissionError(f"batch lease refused: invalid observed_revision for UID {uid!r}")
        if str(rev_val) != evidence.observed_revision:
            raise PermissionError(
                f"batch lease refused: observed_revision mismatch for UID {uid!r}"
            )
        verified_evidence[uid] = evidence

    return BatchWriteLease(
        native_uids=uid_set,
        action=action.strip(),
        resource_type=norm_resource,
        intent_digest=intent_digest.strip(),
        scope=scope,
        evidence_by_uid=verified_evidence,
        _token=_BATCH_LEASE_TOKEN,
    )


def consume_batch_write_lease(
    lease: BatchWriteLease,
    *,
    native_uids: Iterable[str],
    action: str,
    intent_digest: str,
    scope: ImmutableStartupScope,
    tenant_id: str,
    mc_context_id: str,
    observed_revisions: Mapping[str, str | int] | None = None,
) -> None:
    """Validate type and consume a :class:`BatchWriteLease` exactly once."""
    if not isinstance(lease, BatchWriteLease):
        raise TypeError("batch mutation requires a provider-issued BatchWriteLease")
    lease.consume(
        native_uids=native_uids,
        action=action,
        intent_digest=intent_digest,
        scope=scope,
        tenant_id=tenant_id,
        mc_context_id=mc_context_id,
        observed_revisions=observed_revisions,
    )


__all__ = [
    "BatchWriteLease",
    "acquire_batch_write_lease",
    "canonical_intent_digest",
    "consume_batch_write_lease",
]
