"""Trusted intent-authority issuer and ownership evidence built on ``PreparedPlan``.

Threat model (explicit): the per-process ephemeral HMAC seal defends against
**untrusted data** forging an in-process authority token; it is **not** a
sandbox against arbitrary malicious Python code running inside the same
interpreter. The security proof rests on issuer provenance, fresh typed
:class:`OwnershipEvidence`, re-running ``PreparedPlan.assert_ready_for_apply()``,
and final-boundary revalidation of context, source/attachment digests, revision,
expiry, and live session scope.

Two distinct issuer paths exist:
- :meth:`IntentAuthorityIssuer.issue_from_prepared_plan`: derives authority
  directly from a ready :class:`PreparedPlan` and :class:`PreparedStep`
  (no parallel plan-digest model).
- :meth:`IntentAuthorityIssuer.issue_direct_cli`: separate path for direct
  CLI/provider commands that run without a prepared plan, with equivalent live
  scope, lease, revision, and fresh ownership checks.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field, is_dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from keeper_manifest.core.canonical_ref import (
    ALL_REF_PREFIXES,
    CanonicalRef,
    PendingCreateRef,
    parse_canonical_ref,
    require_resolved_native_ref,
)
from keeper_manifest.core.errors import OwnershipError
from keeper_manifest.core.planner import PreparedPlan, PreparedStep
from keeper_manifest.providers._gateway._contract_base import verify_contract_folder_scope
from keeper_manifest.providers._gateway.leases import BatchWriteLease
from keeper_manifest.providers._gateway.scope import (
    ImmutableStartupScope,
    assert_scope_preserved,
    startup_scope_from_params,
)
from keeper_manifest.providers._write_leases import CreateLease, WriteLease

_AUTHORITY_SEAL: object = object()
_OWNERSHIP_SEAL: object = object()
_AUTHORITY_KEY: bytes = secrets.token_bytes(32)
_VALID_ISSUER_KINDS: frozenset[str] = frozenset({"prepared_plan", "direct_cli"})


def _utc_now() -> datetime:
    """Single clock seam for issuance and expiry enforcement (UTC)."""
    return datetime.now(UTC)


def _canonical_intent_json(intent: Any) -> bytes:
    """Return canonical UTF-8 JSON bytes for a frozen sealed intent dataclass."""
    payload: dict[str, Any] = {"intent_type": type(intent).__qualname__}
    for attr in sorted(vars(intent)):
        payload[attr] = getattr(intent, attr)
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_context_digest(context: Any) -> str | None:
    """Compute a deterministic SHA-256 digest for a plan/envelope execution context."""
    if context is None:
        return None
    if is_dataclass(context) and not isinstance(context, type):
        raw = asdict(context)
    elif isinstance(context, Mapping):
        raw = dict(context)
    else:
        raw = {"repr": str(context)}
    return _sha256_hex(
        json.dumps(raw, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    )


def _session_binding_id(params: Any) -> str:
    """Derive a secret-free session identity token bound to *params*."""
    raw_token = getattr(params, "session_token", None)
    if isinstance(raw_token, (bytes, bytearray)) and raw_token:
        tok_digest = _sha256_hex(bytes(raw_token))[:16]
    elif isinstance(raw_token, str) and raw_token.strip():
        tok_digest = _sha256_hex(raw_token.strip().encode("utf-8"))[:16]
    else:
        tok_digest = "no-token"
    return f"{id(params)}:{tok_digest}"


def _live_record_revision(params: Any, target_id: str) -> str | None:
    """Extract live cached revision for *target_id* from *params* when present."""
    if params is None:
        return None
    rec_cache = getattr(params, "record_cache", None)
    if not isinstance(rec_cache, Mapping):
        return None
    rec = rec_cache.get(target_id)
    if not isinstance(rec, Mapping):
        return None
    rev = rec.get("revision")
    if rev is None or isinstance(rev, bool):
        return None
    text = str(rev).strip()
    return text if text else None


def _record_is_shared(params: Any, target_id: str, rec: Mapping[str, Any]) -> bool:
    """Return True when live session metadata marks *target_id* as shared."""
    if rec.get("shared") is True:
        return True
    sfr_cache = getattr(params, "shared_folder_record_cache", None)
    if isinstance(sfr_cache, Mapping):
        if target_id in sfr_cache:
            return True
        for val in sfr_cache.values():
            if isinstance(val, (set, frozenset, list, tuple, Mapping)) and target_id in val:
                return True
    shared_folders = getattr(params, "shared_folder_cache", None)
    sub_cache = getattr(params, "subfolder_record_cache", None)
    if isinstance(shared_folders, Mapping):
        for sf_uid, sf in shared_folders.items():
            if isinstance(sf, Mapping):
                for entry in sf.get("records") or ():
                    r_uid = (
                        entry.get("record_uid") or entry.get("uid")
                        if isinstance(entry, Mapping)
                        else entry
                    )
                    if str(r_uid or "") == target_id:
                        return True
            if isinstance(sub_cache, Mapping):
                sub_records = sub_cache.get(sf_uid)
                if (
                    isinstance(sub_records, (set, frozenset, list, tuple, Mapping))
                    and target_id in sub_records
                ):
                    return True
    return False


@dataclass(frozen=True)
class OwnershipEvidence:
    """Sealed, fresh ownership observation loaded from live session state.

    Cannot be constructed directly by callers; minted only by
    :func:`load_ownership_evidence` and bound to exact native target UID,
    tenant/MC scope, observed revision, and secret-free session identity.
    """

    target_id: str
    tenant_id: str
    mc_context_id: str
    observed_revision: str
    session_id: str
    owner_verified: bool
    unshared_verified: bool
    _seal: object = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._seal is not _OWNERSHIP_SEAL:
            raise PermissionError(
                "OwnershipEvidence cannot be constructed directly; use load_ownership_evidence"
            )
        if self.owner_verified is not True:
            raise OwnershipError(
                reason=f"OwnershipEvidence requires owner_verified=True for {self.target_id!r}"
            )


def load_ownership_evidence(
    params: Any,
    *,
    scope: ImmutableStartupScope,
    target_id: str,
    observed_revision: str | int,
    require_unshared: bool = False,
) -> OwnershipEvidence:
    """Load and verify fresh ownership evidence for *target_id* from live *params*.

    Fails closed (``PermissionError`` / ``OwnershipError``) when *params* is
    ``None``, live scope mismatches *scope*, ``record_cache`` lacks *target_id*,
    live revision mismatches *observed_revision* (when present),
    ``record_owner_cache`` is missing/empty/lacks *target_id* or denies
    ``owner is True``, or *require_unshared* is requested for a shared record.
    """
    if params is None:
        raise PermissionError(
            f"ownership verification requires live session params for {target_id!r}"
        )
    if not isinstance(scope, ImmutableStartupScope):
        raise TypeError("load_ownership_evidence requires an ImmutableStartupScope")
    clean_target = str(target_id or "").strip()
    if not clean_target:
        raise ValueError("load_ownership_evidence requires non-empty target_id")
    rev_str = str(observed_revision).strip()
    if not rev_str:
        raise ValueError("load_ownership_evidence requires non-empty observed_revision")

    assert_scope_preserved(scope, params=params)
    live_scope = startup_scope_from_params(params)
    if live_scope.tenant_id != scope.tenant_id or live_scope.mc_context_id != scope.mc_context_id:
        raise PermissionError(
            "ownership evidence scope mismatch: live tenant/MC does not match ImmutableStartupScope"
        )

    rec_cache = getattr(params, "record_cache", None)
    if not isinstance(rec_cache, Mapping) or clean_target not in rec_cache:
        raise OwnershipError(
            reason=(
                f"ownership evidence missing: record {clean_target!r} is absent from "
                "live record_cache"
            ),
            live_identifier=clean_target,
        )
    rec = rec_cache[clean_target]
    if not isinstance(rec, Mapping):
        raise OwnershipError(
            reason=f"ownership evidence invalid: record_cache[{clean_target!r}] is not a mapping",
            live_identifier=clean_target,
        )

    live_rev = _live_record_revision(params, clean_target)
    if live_rev is not None and live_rev != rev_str:
        raise PermissionError(
            f"ownership evidence stale: observed_revision {rev_str!r} != live revision {live_rev!r}"
        )

    owner_cache = getattr(params, "record_owner_cache", None)
    if not isinstance(owner_cache, Mapping) or clean_target not in owner_cache:
        raise OwnershipError(
            reason=(
                f"ownership evidence missing: record_owner_cache lacks verified entry for "
                f"{clean_target!r}"
            ),
            live_identifier=clean_target,
        )
    owner_entry = owner_cache[clean_target]
    if getattr(owner_entry, "owner", None) is not True:
        raise OwnershipError(
            reason=f"ownership evidence denied: live record_owner_cache does not prove owner=True for {clean_target!r}",
            live_identifier=clean_target,
        )

    is_shared = _record_is_shared(params, clean_target, rec)
    if require_unshared and is_shared:
        raise OwnershipError(
            reason=f"ownership evidence denied: record {clean_target!r} is shared",
            live_identifier=clean_target,
        )

    return OwnershipEvidence(
        target_id=clean_target,
        tenant_id=live_scope.tenant_id,
        mc_context_id=live_scope.mc_context_id,
        observed_revision=rev_str,
        session_id=_session_binding_id(params),
        owner_verified=True,
        unshared_verified=not is_shared,
        _seal=_OWNERSHIP_SEAL,
    )


def _canonical_batch_revision_str(
    sorted_uids: tuple[str, ...],
    observed_revisions: Mapping[str, str | int],
) -> str:
    """Return a deterministic canonical string digest of per-UID revisions."""
    pairs = {uid: str(observed_revisions[uid]).strip() for uid in sorted_uids}
    encoded = json.dumps(pairs, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"batch-rev:{_sha256_hex(encoded)[:32]}"


def _canonical_batch_evidence_digest(
    sorted_uids: tuple[str, ...],
    lease: BatchWriteLease,
) -> str:
    """Return a deterministic SHA-256 digest binding every per-UID evidence token."""
    entries = []
    for uid in sorted_uids:
        ev = lease._evidence_by_uid[uid]
        entries.append(
            {
                "native_uid": ev.native_uid,
                "observed_revision": ev.observed_revision,
                "tenant_id": ev.tenant_id,
                "mc_context_id": ev.mc_context_id,
                "owner_proof": ev.owner_proof,
                "resource_type": ev.resource_type,
                "issued_at": ev.issued_at_utc.isoformat() if hasattr(ev, "issued_at_utc") else None,
                "expires_at": ev.expires_at_utc.isoformat()
                if hasattr(ev, "expires_at_utc")
                else None,
            }
        )
    encoded = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _sha256_hex(encoded)


def _verify_batch_ownership_evidence(
    params: Any,
    *,
    scope: ImmutableStartupScope,
    target_uids: tuple[str, ...],
    lease: BatchWriteLease | None = None,
    observed_revisions: Mapping[str, str | int] | None = None,
) -> str:
    """Verify live per-UID ownership evidence for every UID in a sorted batch tuple."""
    if params is None:
        raise PermissionError("batch ownership verification requires live session params")
    if not isinstance(scope, ImmutableStartupScope):
        raise TypeError("_verify_batch_ownership_evidence requires an ImmutableStartupScope")
    if not target_uids:
        raise ValueError("batch ownership verification requires non-empty target_uids")
    assert_scope_preserved(scope, params=params)
    live_scope = startup_scope_from_params(params)
    if live_scope.tenant_id != scope.tenant_id or live_scope.mc_context_id != scope.mc_context_id:
        raise PermissionError(
            "batch ownership evidence scope mismatch: live tenant/MC does not match "
            "ImmutableStartupScope"
        )
    owner_cache = getattr(params, "record_owner_cache", None)
    if not isinstance(owner_cache, Mapping):
        raise OwnershipError(
            reason="batch ownership evidence missing: record_owner_cache is unavailable"
        )
    rec_cache = getattr(params, "record_cache", None)
    for uid in target_uids:
        if uid not in owner_cache:
            raise OwnershipError(
                reason=(
                    f"ownership evidence missing: record_owner_cache lacks verified entry for "
                    f"{uid!r}"
                ),
                live_identifier=uid,
            )
        if getattr(owner_cache[uid], "owner", None) is not True:
            raise OwnershipError(
                reason=(
                    f"ownership evidence denied: live record_owner_cache does not prove "
                    f"owner=True for {uid!r}"
                ),
                live_identifier=uid,
            )
        if observed_revisions is not None:
            if uid not in observed_revisions:
                raise PermissionError(f"batch ownership evidence missing revision for {uid!r}")
            expected_rev = str(observed_revisions[uid]).strip()
            if not expected_rev:
                raise PermissionError(f"batch ownership evidence blank revision for {uid!r}")
            live_rev = _live_record_revision(params, uid)
            if live_rev is not None and live_rev != expected_rev:
                raise PermissionError(
                    f"ownership evidence stale for {uid!r}: "
                    f"observed_revision {expected_rev!r} != live revision {live_rev!r}"
                )
        if (
            isinstance(rec_cache, Mapping)
            and uid in rec_cache
            and not isinstance(rec_cache[uid], Mapping)
        ):
            raise OwnershipError(
                reason=f"ownership evidence invalid: record_cache[{uid!r}] is not a mapping",
                live_identifier=uid,
            )
        if lease is not None:
            evidence = lease._evidence_by_uid.get(uid)
            if evidence is None:
                raise OwnershipError(
                    reason=f"batch lease missing ProviderEvidenceToken for {uid!r}",
                    live_identifier=uid,
                )
            evidence.assert_fresh()
            if evidence.owner_proof is not True:
                raise OwnershipError(
                    reason=f"batch lease evidence lacks owner_proof=True for {uid!r}",
                    live_identifier=uid,
                )
            if (
                evidence.tenant_id != live_scope.tenant_id
                or evidence.mc_context_id != live_scope.mc_context_id
                or evidence.native_uid != uid
            ):
                raise PermissionError(f"batch lease evidence scope/UID mismatch for {uid!r}")
            if (
                observed_revisions is not None
                and str(observed_revisions[uid]).strip() != evidence.observed_revision
            ):
                raise PermissionError(f"batch lease observed_revision mismatch for {uid!r}")
    return _session_binding_id(params)


def _compute_authority_mac(
    *,
    operation_name: str,
    target_id: str,
    target_uids: tuple[str, ...] | None = None,
    batch_evidence_digest: str | None = None,
    batch_payload_cardinality: int | None = None,
    intent_digest: str,
    canonical_bytes_digest: str,
    tenant_id: str,
    mc_id: str,
    observed_revision: str,
    owner_verified: bool,
    session_id: str,
    issuer_kind: str,
    policy_decision_id: str,
    issued_at_iso: str,
    expires_at_iso: str,
    step_digest: str | None,
    plan_intent_digest: str | None,
    source_digest: str | None,
    attachments_digest: str | None,
    attachments_bytes_digest: str | None,
    envelope_context_digest: str | None,
    folder_scope_witness_digest: str | None = None,
) -> str:
    body = json.dumps(
        {
            "operation_name": operation_name,
            "target_id": target_id,
            "target_uids": list(target_uids) if target_uids is not None else None,
            "batch_evidence_digest": batch_evidence_digest,
            "batch_payload_cardinality": batch_payload_cardinality,
            "intent_digest": intent_digest,
            "canonical_bytes_digest": canonical_bytes_digest,
            "tenant_id": tenant_id,
            "mc_id": mc_id,
            "observed_revision": observed_revision,
            "owner_verified": owner_verified,
            "session_id": session_id,
            "issuer_kind": issuer_kind,
            "policy_decision_id": policy_decision_id,
            "issued_at_utc": issued_at_iso,
            "expires_at_utc": expires_at_iso,
            "step_digest": step_digest,
            "plan_intent_digest": plan_intent_digest,
            "source_digest": source_digest,
            "attachments_digest": attachments_digest,
            "attachments_bytes_digest": attachments_bytes_digest,
            "envelope_context_digest": envelope_context_digest,
            "folder_scope_witness_digest": folder_scope_witness_digest,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(_AUTHORITY_KEY, body, hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class IssuedIntentAuthority:
    """Opaque, immutable, HMAC-sealed authorization issued by :class:`IntentAuthorityIssuer`.

    Cannot be instantiated directly by callers; requires the module-private
    ``_AUTHORITY_SEAL`` and carries a per-process HMAC tag verified inside
    :meth:`GatewayExecutor.execute_sealed_operation`.
    """

    intent: Any
    operation_name: str
    target_id: str
    intent_digest: str
    canonical_bytes_digest: str
    tenant_id: str
    mc_id: str
    observed_revision: str
    owner_verified: bool
    session_id: str
    issuer_kind: str
    policy_decision_id: str
    issued_at_utc: datetime
    expires_at_utc: datetime
    target_uids: tuple[str, ...] | None = None
    batch_evidence_digest: str | None = None
    batch_payload_cardinality: int | None = None
    step_digest: str | None = None
    plan_intent_digest: str | None = None
    source_digest: str | None = None
    attachments_digest: str | None = None
    attachments_bytes_digest: str | None = None
    envelope_context_digest: str | None = None
    folder_scope_witness_digest: str | None = None
    _frozen_payload: bytes = field(default=b"", repr=False, compare=False)
    _mac: str = field(default="", repr=False)
    _seal: object = field(default=None, repr=False, compare=False)

    @property
    def frozen_payload(self) -> bytes:
        """Return the immutable payload bytes sealed inside this authority."""
        return self._frozen_payload

    def __post_init__(self) -> None:
        if self._seal is not _AUTHORITY_SEAL:
            raise PermissionError(
                "IssuedIntentAuthority cannot be constructed directly; use IntentAuthorityIssuer"
            )
        if self.issuer_kind not in _VALID_ISSUER_KINDS:
            raise PermissionError(f"unsupported issuer_kind {self.issuer_kind!r}")
        if not isinstance(self._frozen_payload, bytes) or not self._frozen_payload:
            raise PermissionError(
                "IssuedIntentAuthority requires non-empty immutable payload bytes"
            )
        if not hmac.compare_digest(_sha256_hex(self._frozen_payload), self.canonical_bytes_digest):
            raise PermissionError("IssuedIntentAuthority frozen_payload digest mismatch")
        expected_mac = _compute_authority_mac(
            operation_name=self.operation_name,
            target_id=self.target_id,
            target_uids=self.target_uids,
            batch_evidence_digest=self.batch_evidence_digest,
            batch_payload_cardinality=self.batch_payload_cardinality,
            intent_digest=self.intent_digest,
            canonical_bytes_digest=self.canonical_bytes_digest,
            tenant_id=self.tenant_id,
            mc_id=self.mc_id,
            observed_revision=self.observed_revision,
            owner_verified=self.owner_verified,
            session_id=self.session_id,
            issuer_kind=self.issuer_kind,
            policy_decision_id=self.policy_decision_id,
            issued_at_iso=self.issued_at_utc.isoformat(),
            expires_at_iso=self.expires_at_utc.isoformat(),
            step_digest=self.step_digest,
            plan_intent_digest=self.plan_intent_digest,
            source_digest=self.source_digest,
            attachments_digest=self.attachments_digest,
            attachments_bytes_digest=self.attachments_bytes_digest,
            envelope_context_digest=self.envelope_context_digest,
            folder_scope_witness_digest=self.folder_scope_witness_digest,
        )
        if not isinstance(self._mac, str) or not hmac.compare_digest(self._mac, expected_mac):
            raise PermissionError("IssuedIntentAuthority integrity MAC mismatch")

    def to_receipt_dict(self) -> dict[str, Any]:
        """Return a secret-free audit receipt mapping (no MAC, seal, or key material)."""
        return {
            "operation_name": self.operation_name,
            "target_id": self.target_id,
            "target_uids": list(self.target_uids) if self.target_uids is not None else None,
            "batch_evidence_digest": self.batch_evidence_digest,
            "batch_payload_cardinality": self.batch_payload_cardinality,
            "intent_digest": self.intent_digest,
            "canonical_bytes_digest": self.canonical_bytes_digest,
            "tenant_id": self.tenant_id,
            "mc_id": self.mc_id,
            "observed_revision": self.observed_revision,
            "owner_verified": self.owner_verified,
            "session_id": self.session_id,
            "issuer_kind": self.issuer_kind,
            "policy_decision_id": self.policy_decision_id,
            "issued_at_utc": self.issued_at_utc.isoformat(),
            "expires_at_utc": self.expires_at_utc.isoformat(),
            "step_digest": self.step_digest,
            "plan_intent_digest": self.plan_intent_digest,
            "source_digest": self.source_digest,
            "attachments_digest": self.attachments_digest,
            "attachments_bytes_digest": self.attachments_bytes_digest,
            "envelope_context_digest": self.envelope_context_digest,
            "folder_scope_witness_digest": self.folder_scope_witness_digest,
        }


class IntentAuthorityIssuer:
    """Trusted issuer binding a registered intent to live context, ownership evidence, and lease."""

    @classmethod
    def _issue(
        cls,
        intent: Any,
        *,
        issuer_kind: str,
        canonical_bytes: bytes,
        params: Any,
        scope: ImmutableStartupScope,
        lease: CreateLease | WriteLease | BatchWriteLease,
        observed_revision: str | int | Mapping[str, str | int],
        policy_decision_id: str | None = None,
        ttl_seconds: float = 300.0,
        step_digest: str | None = None,
        plan_intent_digest: str | None = None,
        source_digest: str | None = None,
        attachments_digest: str | None = None,
        attachments_bytes_digest: str | None = None,
        envelope_context_digest: str | None = None,
        target_id_override: str | PendingCreateRef | None = None,
    ) -> IssuedIntentAuthority:
        from keeper_manifest.providers._gateway.operations import (  # noqa: PLC0415
            assert_effect_projections_satisfiable,
            lookup_sealed_contract,
        )

        if issuer_kind not in _VALID_ISSUER_KINDS:
            raise ValueError(f"unsupported issuer_kind {issuer_kind!r}")
        contract = lookup_sealed_contract(intent)
        if not isinstance(canonical_bytes, bytes) or not canonical_bytes:
            raise ValueError("canonical_bytes must be non-empty bytes")
        if not isinstance(scope, ImmutableStartupScope):
            raise TypeError("IntentAuthorityIssuer requires an ImmutableStartupScope")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)):
            raise TypeError("ttl_seconds must be a positive number")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be > 0")
        assert_effect_projections_satisfiable(contract, intent)

        # Validate live session context matches scope (never trust caller tenant/MC strings).
        if params is None and contract.requires_ownership:
            raise PermissionError(
                f"{contract.operation_name}: live session params are required to prove ownership"
            )
        assert_scope_preserved(
            scope,
            params=params,
            target_mc=getattr(intent, "target_mc", None),
        )
        folder_scope_witness_digest = verify_contract_folder_scope(contract, intent, scope, params)
        if params is not None:
            live_scope = startup_scope_from_params(params)
            if (
                live_scope.tenant_id != scope.tenant_id
                or live_scope.mc_context_id != scope.mc_context_id
            ):
                raise PermissionError(
                    "live session tenant/MC context does not match ImmutableStartupScope"
                )
        tenant_id = scope.tenant_id
        mc_id = scope.mc_context_id

        bound_target_uids: tuple[str, ...] | None = None
        bound_batch_evidence_digest: str | None = None
        bound_batch_cardinality: int | None = None
        if contract.lease_kind == "batch":
            if isinstance(target_id_override, PendingCreateRef):
                require_resolved_native_ref(target_id_override)
            if not isinstance(lease, BatchWriteLease):
                raise TypeError(f"{contract.operation_name} requires a BatchWriteLease")
            if getattr(lease, "consumed", False):
                raise RuntimeError("BatchWriteLease has already been consumed")
            bound_target_uids = tuple(sorted(lease.native_uids))
            if not bound_target_uids:
                raise ValueError(f"{contract.operation_name} requires non-empty batch target_uids")
            intent_uids = getattr(intent, "target_uids", None)
            if intent_uids is not None and tuple(sorted(intent_uids)) != bound_target_uids:
                raise PermissionError(
                    f"{contract.operation_name}: BatchWriteLease UID set does not match intent"
                )
            intent_batch_digest = getattr(intent, "intent_digest", None)
            if intent_batch_digest is not None and not hmac.compare_digest(
                str(intent_batch_digest).strip(), lease.intent_digest
            ):
                raise PermissionError(
                    f"{contract.operation_name}: BatchWriteLease intent_digest does not match intent"
                )
            if not isinstance(observed_revision, Mapping):
                raise TypeError(
                    f"{contract.operation_name} requires observed_revision mapping keyed by UID"
                )
            if set(observed_revision.keys()) != set(bound_target_uids):
                raise PermissionError(
                    f"{contract.operation_name}: observed_revision UID set does not match batch"
                )
            rev_str = _canonical_batch_revision_str(bound_target_uids, observed_revision)
            target_id = (
                target_id_override
                or f"batch:{_sha256_hex('|'.join(bound_target_uids).encode('utf-8'))[:16]}"
            )
            if contract.requires_ownership:
                session_id = _verify_batch_ownership_evidence(
                    params,
                    scope=scope,
                    target_uids=bound_target_uids,
                    lease=lease,
                    observed_revisions=observed_revision,
                )
                owner_verified = True
            else:
                owner_verified = False
                session_id = _session_binding_id(params) if params is not None else "no-params"
            bound_batch_evidence_digest = _canonical_batch_evidence_digest(bound_target_uids, lease)
            bound_batch_cardinality = len(bound_target_uids)
        elif contract.lease_kind == "create":
            if not isinstance(lease, CreateLease):
                raise TypeError(f"{contract.operation_name} requires a CreateLease")
            if getattr(lease, "consumed", False):
                raise RuntimeError("CreateLease has already been consumed")
            resolved_override = (
                target_id_override.formatted
                if isinstance(target_id_override, PendingCreateRef)
                else target_id_override
            )
            target_id = resolved_override or str(
                getattr(intent, "target_uid", None)
                or getattr(intent, "folder_uid", None)
                or getattr(intent, "path", None)
                or getattr(intent, "name", None)
                or getattr(intent, "uid_ref", None)
                or getattr(intent, "title", None)
                or ""
            )
            if not target_id:
                raise ValueError(
                    f"{contract.operation_name} requires a non-empty target identifier"
                )
            rev_str = str(observed_revision).strip()
            if not rev_str:
                raise ValueError("observed_revision must be non-empty")
            owner_verified = False
            session_id = _session_binding_id(params) if params is not None else "no-params"
        elif contract.lease_kind == "write":
            if isinstance(target_id_override, PendingCreateRef):
                require_resolved_native_ref(target_id_override)
            if not isinstance(lease, WriteLease):
                raise TypeError(f"{contract.operation_name} requires a WriteLease")
            if getattr(lease, "consumed", False):
                raise RuntimeError("WriteLease has already been consumed")
            target_id = target_id_override or str(
                getattr(intent, "target_uid", None) or getattr(intent, "folder_uid")
            )
            if not isinstance(target_id, str):
                raise TypeError(
                    f"{contract.operation_name}: write lease requires a string target_id"
                )
            rev_str = str(observed_revision).strip()
            if not rev_str:
                raise ValueError("observed_revision must be non-empty")
            if contract.requires_ownership:
                if contract.resource_type == "folder":
                    from keeper_manifest.providers._gateway._contracts_vault import (  # noqa: PLC0415
                        require_owned_folder,
                    )

                    require_owned_folder(params, target_id)
                    owner_verified = True
                    session_id = _session_binding_id(params)
                else:
                    evidence = load_ownership_evidence(
                        params,
                        scope=scope,
                        target_id=target_id,
                        observed_revision=rev_str,
                        require_unshared=contract.require_unshared,
                    )
                    owner_verified = evidence.owner_verified
                    session_id = evidence.session_id
            else:
                owner_verified = False
                session_id = _session_binding_id(params) if params is not None else "no-params"
        else:
            raise ValueError(
                f"{contract.operation_name}: unsupported lease_kind {contract.lease_kind!r}"
            )

        if not isinstance(target_id, str):
            raise TypeError(
                f"{contract.operation_name}: sealed authority requires a string target_id"
            )
        captured_payload = bytes(canonical_bytes)
        intent_digest = _sha256_hex(_canonical_intent_json(intent))
        canonical_bytes_digest = _sha256_hex(captured_payload)
        issued_at = _utc_now()
        expires_at = issued_at + timedelta(seconds=float(ttl_seconds))
        decision_id = (
            policy_decision_id.strip()
            if isinstance(policy_decision_id, str) and policy_decision_id.strip()
            else f"{issuer_kind}:{secrets.token_hex(8)}"
        )
        mac = _compute_authority_mac(
            operation_name=contract.operation_name,
            target_id=target_id,
            target_uids=bound_target_uids,
            batch_evidence_digest=bound_batch_evidence_digest,
            batch_payload_cardinality=bound_batch_cardinality,
            intent_digest=intent_digest,
            canonical_bytes_digest=canonical_bytes_digest,
            tenant_id=tenant_id,
            mc_id=mc_id,
            observed_revision=rev_str,
            owner_verified=owner_verified,
            session_id=session_id,
            issuer_kind=issuer_kind,
            policy_decision_id=decision_id,
            issued_at_iso=issued_at.isoformat(),
            expires_at_iso=expires_at.isoformat(),
            step_digest=step_digest,
            plan_intent_digest=plan_intent_digest,
            source_digest=source_digest,
            attachments_digest=attachments_digest,
            attachments_bytes_digest=attachments_bytes_digest,
            envelope_context_digest=envelope_context_digest,
            folder_scope_witness_digest=folder_scope_witness_digest,
        )
        return IssuedIntentAuthority(
            intent=intent,
            operation_name=contract.operation_name,
            target_id=target_id,
            target_uids=bound_target_uids,
            batch_evidence_digest=bound_batch_evidence_digest,
            batch_payload_cardinality=bound_batch_cardinality,
            intent_digest=intent_digest,
            canonical_bytes_digest=canonical_bytes_digest,
            tenant_id=tenant_id,
            mc_id=mc_id,
            observed_revision=rev_str,
            owner_verified=owner_verified,
            session_id=session_id,
            issuer_kind=issuer_kind,
            policy_decision_id=decision_id,
            issued_at_utc=issued_at,
            expires_at_utc=expires_at,
            step_digest=step_digest,
            plan_intent_digest=plan_intent_digest,
            source_digest=source_digest,
            attachments_digest=attachments_digest,
            attachments_bytes_digest=attachments_bytes_digest,
            envelope_context_digest=envelope_context_digest,
            folder_scope_witness_digest=folder_scope_witness_digest,
            _frozen_payload=captured_payload,
            _mac=mac,
            _seal=_AUTHORITY_SEAL,
        )

    @classmethod
    def issue_from_prepared_plan(
        cls,
        prepared_plan: PreparedPlan,
        prepared_step: PreparedStep,
        intent: Any,
        *,
        canonical_bytes: bytes,
        source_bytes: bytes | None = None,
        attachments_bytes: bytes | None = None,
        active_session_context: Any = None,
        params: Any,
        scope: ImmutableStartupScope,
        lease: CreateLease | WriteLease,
        observed_revision: str | int | Mapping[str, str | int] | None = None,
        policy_decision_id: str | None = None,
        ttl_seconds: float = 300.0,
    ) -> IssuedIntentAuthority:
        """Derive authority directly from a ready :class:`PreparedPlan` / :class:`PreparedStep`."""
        if not isinstance(prepared_plan, PreparedPlan):
            raise TypeError("issue_from_prepared_plan requires a PreparedPlan")
        if not isinstance(prepared_step, PreparedStep):
            raise TypeError("issue_from_prepared_plan requires a PreparedStep")

        prepared_plan.assert_ready_for_apply(expected_context=active_session_context)
        if not any(s.step_digest == prepared_step.step_digest for s in prepared_plan.steps):
            raise PermissionError("prepared_step is not bound to the supplied PreparedPlan")

        bound_source_digest = prepared_plan.source_digest
        if source_bytes is not None:
            if not isinstance(source_bytes, bytes):
                raise TypeError("source_bytes must be bytes")
            actual_source_digest = _sha256_hex(source_bytes)
            if bound_source_digest is not None and not hmac.compare_digest(
                actual_source_digest, bound_source_digest
            ):
                raise PermissionError(
                    "source_bytes SHA-256 does not match PreparedPlan.source_digest"
                )
            bound_source_digest = actual_source_digest
        elif bound_source_digest is not None:
            raise PermissionError(
                "PreparedPlan carries source_digest; source_bytes must be supplied for binding"
            )

        bound_attachments_digest = prepared_plan.attachments_digest
        bound_attachments_bytes_digest: str | None = None
        if attachments_bytes is not None:
            if not isinstance(attachments_bytes, bytes):
                raise TypeError("attachments_bytes must be bytes")
            bound_attachments_bytes_digest = _sha256_hex(attachments_bytes)

        native_target = getattr(intent, "target_uid", None)
        bound_target: str | PendingCreateRef
        if native_target is None:
            resolved_step_uid = prepared_step.bound_target_uid or prepared_step.keeper_uid
            if resolved_step_uid:
                bound_target = resolved_step_uid
            else:
                raw_ref = str(prepared_step.uid_ref)
                canonical_pending = (
                    parse_canonical_ref(raw_ref, known_prefixes=ALL_REF_PREFIXES)
                    if ":" in raw_ref
                    else CanonicalRef(
                        ns="pending",
                        block=str(prepared_step.resource_type or "resource"),
                        key=raw_ref,
                    )
                )
                bound_target = PendingCreateRef(canonical_pending)
        else:
            step_target = prepared_step.bound_target_uid or prepared_step.keeper_uid
            if step_target is not None and step_target != str(native_target):
                raise PermissionError(
                    f"intent target {native_target!r} does not match PreparedStep target "
                    f"{step_target!r}"
                )
            bound_target = str(native_target)

        effective_context = (
            active_session_context if active_session_context is not None else prepared_plan.context
        )
        effective_rev = (
            observed_revision
            if observed_revision is not None
            else (prepared_step.revision if prepared_step.revision is not None else "create")
        )
        return cls._issue(
            intent,
            issuer_kind="prepared_plan",
            canonical_bytes=canonical_bytes,
            params=params,
            scope=scope,
            lease=lease,
            observed_revision=effective_rev,
            policy_decision_id=policy_decision_id,
            ttl_seconds=ttl_seconds,
            step_digest=prepared_step.step_digest,
            plan_intent_digest=prepared_plan.intent_digest,
            source_digest=bound_source_digest,
            attachments_digest=bound_attachments_digest,
            attachments_bytes_digest=bound_attachments_bytes_digest,
            envelope_context_digest=_canonical_context_digest(effective_context),
            target_id_override=bound_target,
        )

    @classmethod
    def issue_direct_cli(
        cls,
        intent: Any,
        *,
        canonical_bytes: bytes,
        params: Any,
        scope: ImmutableStartupScope,
        lease: CreateLease | WriteLease | BatchWriteLease,
        observed_revision: str | int | Mapping[str, str | int],
        policy_decision_id: str | None = None,
        ttl_seconds: float = 300.0,
    ) -> IssuedIntentAuthority:
        """Distinct issuer path for direct CLI actions without a PreparedPlan."""
        return cls._issue(
            intent,
            issuer_kind="direct_cli",
            canonical_bytes=canonical_bytes,
            params=params,
            scope=scope,
            lease=lease,
            observed_revision=observed_revision,
            policy_decision_id=policy_decision_id,
            ttl_seconds=ttl_seconds,
        )


def verify_issued_authority(
    authority: Any,
    *,
    scope: ImmutableStartupScope,
    params: Any,
    observed_revision: str | int | Mapping[str, str | int] | None = None,
    prepared_plan: PreparedPlan | None = None,
    active_session_context: Any = None,
    source_bytes: bytes | None = None,
    attachments_bytes: bytes | None = None,
    enforce_ownership: bool = True,
) -> tuple[Any, Any]:
    """Validate an :class:`IssuedIntentAuthority` immediately before invoking transport.

    Returns ``(contract, intent)`` on success; raises ``TypeError``,
    ``PermissionError``, or ``OwnershipError`` before any side effect on any
    mismatch, stale revision, missing ownership evidence, or forgery.
    """
    from keeper_manifest.providers._gateway.operations import (  # noqa: PLC0415
        lookup_sealed_contract,
    )

    if not isinstance(authority, IssuedIntentAuthority):
        raise TypeError(
            "execute_sealed_operation requires an IssuedIntentAuthority from "
            "IntentAuthorityIssuer (unissued intent objects are refused)"
        )
    if getattr(authority, "_seal", None) is not _AUTHORITY_SEAL:
        raise PermissionError("IssuedIntentAuthority seal invalid or forged")
    expected_mac = _compute_authority_mac(
        operation_name=authority.operation_name,
        target_id=authority.target_id,
        target_uids=authority.target_uids,
        batch_evidence_digest=authority.batch_evidence_digest,
        batch_payload_cardinality=authority.batch_payload_cardinality,
        intent_digest=authority.intent_digest,
        canonical_bytes_digest=authority.canonical_bytes_digest,
        tenant_id=authority.tenant_id,
        mc_id=authority.mc_id,
        observed_revision=authority.observed_revision,
        owner_verified=authority.owner_verified,
        session_id=authority.session_id,
        issuer_kind=authority.issuer_kind,
        policy_decision_id=authority.policy_decision_id,
        issued_at_iso=authority.issued_at_utc.isoformat(),
        expires_at_iso=authority.expires_at_utc.isoformat(),
        step_digest=authority.step_digest,
        plan_intent_digest=authority.plan_intent_digest,
        source_digest=authority.source_digest,
        attachments_digest=authority.attachments_digest,
        attachments_bytes_digest=authority.attachments_bytes_digest,
        envelope_context_digest=authority.envelope_context_digest,
        folder_scope_witness_digest=authority.folder_scope_witness_digest,
    )
    if not isinstance(authority._mac, str) or not hmac.compare_digest(authority._mac, expected_mac):
        raise PermissionError("IssuedIntentAuthority integrity MAC mismatch")

    contract = lookup_sealed_contract(authority.intent)
    if authority.operation_name != contract.operation_name:
        raise PermissionError("IssuedIntentAuthority operation_name does not match intent contract")
    recomputed_intent_digest = _sha256_hex(_canonical_intent_json(authority.intent))
    if not hmac.compare_digest(authority.intent_digest, recomputed_intent_digest):
        raise PermissionError("IssuedIntentAuthority intent_digest mismatch (tampered intent)")

    frozen_payload = getattr(authority, "_frozen_payload", None)
    if not isinstance(frozen_payload, bytes) or not frozen_payload:
        raise PermissionError("IssuedIntentAuthority is missing immutable frozen_payload bytes")
    actual_bytes_digest = _sha256_hex(frozen_payload)
    if not hmac.compare_digest(authority.canonical_bytes_digest, actual_bytes_digest):
        raise PermissionError(
            "IssuedIntentAuthority frozen_payload digest mismatch (tampered payload bytes)"
        )

    if authority.issuer_kind == "prepared_plan":
        if active_session_context is not None and authority.envelope_context_digest is not None:
            actual_ctx_digest = _canonical_context_digest(active_session_context)
            if actual_ctx_digest is None or not hmac.compare_digest(
                authority.envelope_context_digest, actual_ctx_digest
            ):
                raise PermissionError(
                    "IssuedIntentAuthority envelope context mismatch (cross-context reuse denied)"
                )
        if prepared_plan is not None:
            prepared_plan.assert_ready_for_apply(expected_context=active_session_context)
            if authority.plan_intent_digest is not None and not hmac.compare_digest(
                authority.plan_intent_digest, prepared_plan.intent_digest
            ):
                raise PermissionError(
                    "IssuedIntentAuthority does not match supplied PreparedPlan intent_digest"
                )
            if (
                authority.attachments_digest is not None
                and prepared_plan.attachments_digest is not None
                and not hmac.compare_digest(
                    authority.attachments_digest, prepared_plan.attachments_digest
                )
            ):
                raise PermissionError(
                    "IssuedIntentAuthority does not match PreparedPlan attachments_digest"
                )
        if source_bytes is not None and authority.source_digest is not None:
            if not hmac.compare_digest(_sha256_hex(source_bytes), authority.source_digest):
                raise PermissionError(
                    "source_bytes SHA-256 mismatch at final boundary (swapped source)"
                )
        if attachments_bytes is not None and authority.attachments_bytes_digest is not None:
            if not hmac.compare_digest(
                _sha256_hex(attachments_bytes), authority.attachments_bytes_digest
            ):
                raise PermissionError(
                    "attachments_bytes SHA-256 mismatch at final boundary (swapped attachment)"
                )

    now = _utc_now()
    if authority.expires_at_utc <= now:
        raise PermissionError(
            f"IssuedIntentAuthority expired at {authority.expires_at_utc.isoformat()}"
        )

    if authority.tenant_id != scope.tenant_id:
        raise PermissionError(
            "IssuedIntentAuthority tenant_id does not match ImmutableStartupScope"
        )
    if authority.mc_id != scope.mc_context_id:
        raise PermissionError("IssuedIntentAuthority mc_id does not match ImmutableStartupScope")
    assert_scope_preserved(
        scope,
        params=params,
        target_mc=getattr(authority.intent, "target_mc", None),
    )
    live_witness_digest = verify_contract_folder_scope(contract, authority.intent, scope, params)
    issued_witness_digest = authority.folder_scope_witness_digest
    if live_witness_digest is None:
        if issued_witness_digest is not None:
            raise PermissionError(
                "IssuedIntentAuthority folder scope witness digest mismatch "
                "(scope relaxed after issuance)"
            )
    elif not isinstance(issued_witness_digest, str) or not hmac.compare_digest(
        live_witness_digest, issued_witness_digest
    ):
        raise PermissionError(
            "IssuedIntentAuthority folder scope witness digest mismatch "
            "(stale folder membership or tampered witness)"
        )
    if params is not None:
        live_scope = startup_scope_from_params(params)
        if (
            live_scope.tenant_id != authority.tenant_id
            or live_scope.mc_context_id != authority.mc_id
        ):
            raise PermissionError(
                "live session tenant/MC context switched after IssuedIntentAuthority issuance"
            )

    if contract.lease_kind == "batch":
        if (
            not isinstance(authority.target_uids, tuple)
            or not authority.target_uids
            or tuple(sorted(set(authority.target_uids))) != authority.target_uids
        ):
            raise PermissionError(
                f"{contract.operation_name}: batch authority requires canonical sorted target_uids"
            )
        if (
            not isinstance(authority.batch_evidence_digest, str)
            or not authority.batch_evidence_digest
            or authority.batch_payload_cardinality != len(authority.target_uids)
        ):
            raise PermissionError(
                f"{contract.operation_name}: batch authority missing bound evidence/cardinality"
            )
        if observed_revision is not None:
            if not isinstance(observed_revision, Mapping):
                raise PermissionError(
                    f"{contract.operation_name}: batch authority requires revision mapping"
                )
            if set(observed_revision.keys()) != set(authority.target_uids):
                raise PermissionError(
                    f"{contract.operation_name}: observed_revision UID set mismatch"
                )
            caller_rev = _canonical_batch_revision_str(authority.target_uids, observed_revision)
            if not hmac.compare_digest(caller_rev, authority.observed_revision):
                raise PermissionError(
                    f"IssuedIntentAuthority batch observed_revision mismatch for "
                    f"{contract.operation_name}"
                )
    else:
        if authority.target_uids is not None or authority.batch_payload_cardinality is not None:
            raise PermissionError(
                f"{contract.operation_name}: single-UID operation rejects batch authority token"
            )
        if (
            observed_revision is not None
            and str(observed_revision).strip() != authority.observed_revision
        ):
            raise PermissionError(
                f"IssuedIntentAuthority observed_revision mismatch: "
                f"authority={authority.observed_revision!r}, caller={str(observed_revision).strip()!r}"
            )

    if contract.requires_ownership and enforce_ownership:
        if authority.owner_verified is not True:
            raise OwnershipError(
                reason=f"{contract.operation_name}: issued authority lacks owner_verified=True",
                live_identifier=authority.target_id,
            )
        if contract.lease_kind == "batch":
            assert authority.target_uids is not None
            rev_map = observed_revision if isinstance(observed_revision, Mapping) else None
            live_session_id = _verify_batch_ownership_evidence(
                params,
                scope=scope,
                target_uids=authority.target_uids,
                observed_revisions=rev_map,
            )
            if live_session_id != authority.session_id:
                raise PermissionError(
                    f"{contract.operation_name}: live session changed after authority issuance"
                )
        else:
            if contract.resource_type == "folder":
                from keeper_manifest.providers._gateway._contracts_vault import (  # noqa: PLC0415
                    require_owned_folder,
                )

                require_owned_folder(params, authority.target_id)
                if _session_binding_id(params) != authority.session_id:
                    raise PermissionError(
                        f"{contract.operation_name}: live session changed after authority issuance"
                    )
            else:
                evidence = load_ownership_evidence(
                    params,
                    scope=scope,
                    target_id=authority.target_id,
                    observed_revision=authority.observed_revision,
                    require_unshared=contract.require_unshared,
                )
                if evidence.session_id != authority.session_id:
                    raise PermissionError(
                        f"{contract.operation_name}: live session changed after authority issuance"
                    )

    return contract, authority.intent


__all__ = [
    "IntentAuthorityIssuer",
    "IssuedIntentAuthority",
    "OwnershipEvidence",
    "load_ownership_evidence",
    "verify_issued_authority",
]
