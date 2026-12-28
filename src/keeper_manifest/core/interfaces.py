"""Protocols exchanged between the core, providers, and renderers.

The declarative core is I/O-free. Real providers (Commander, mock, Terraform,
service) implement these Protocols; the core consumes them to execute plans.
"""

# ruff: noqa: UP037

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping, Sequence, Sized
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Generic, Literal, Protocol, TypeAlias, TypeVar

if TYPE_CHECKING:
    from keeper_manifest.core.diff import Change
    from keeper_manifest.core.planner import Plan

_T_co = TypeVar("_T_co", covariant=True)

ObservationStatus = Literal["complete", "partial", "stale", "unknown", "failed"]
VerificationState: TypeAlias = Literal["verified", "accepted_unverified", "mismatch", "dry_run"]
_VALID_OBSERVATION_STATUSES: frozenset[str] = frozenset(
    {"complete", "partial", "stale", "unknown", "failed"}
)


def _is_valid_monotonic_ts(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0.0
    )


def _is_valid_positive_ttl(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value > 0.0
    )


@dataclass(frozen=True)
class ContextIdentity:
    """Immutable 7-dimension execution context key for session & observation scoping."""

    principal: str = ""
    tenant_id: str = ""
    target_mc: str = ""
    folder_uid: str = ""
    provider: str = ""
    sdk_identity: str = ""
    session_generation: int = 0

    @property
    def cache_key(self) -> tuple[str, str, str, str, str, str, int]:
        """Canonical tuple cache key covering all 7 identity dimensions."""
        return (
            self.principal,
            self.tenant_id,
            self.target_mc,
            self.folder_uid,
            self.provider,
            self.sdk_identity,
            self.session_generation,
        )


@dataclass
class SessionReadiness:
    """Context-bound monotonic readiness tracker with independent auth, vault, and enterprise planes."""

    context: ContextIdentity
    authenticated: bool = False
    authenticated_at_monotonic: float | None = None
    vault_ready: bool = False
    vault_at_monotonic: float | None = None
    enterprise_ready: bool = False
    enterprise_at_monotonic: float | None = None

    def mark_authenticated(self, *, now_monotonic: float | None = None) -> None:
        self.authenticated = True
        self.authenticated_at_monotonic = now_monotonic

    def mark_vault_ready(self, *, now_monotonic: float | None = None) -> None:
        self.vault_ready = True
        self.vault_at_monotonic = now_monotonic

    def mark_enterprise_ready(self, *, now_monotonic: float | None = None) -> None:
        self.enterprise_ready = True
        self.enterprise_at_monotonic = now_monotonic

    def invalidate_vault(self) -> None:
        self.vault_ready = False
        self.vault_at_monotonic = None

    def invalidate_enterprise(self) -> None:
        self.enterprise_ready = False
        self.enterprise_at_monotonic = None

    def invalidate_all(self) -> None:
        self.authenticated = False
        self.authenticated_at_monotonic = None
        self.invalidate_vault()
        self.invalidate_enterprise()

    def is_vault_fresh(
        self,
        expected_context: ContextIdentity,
        *,
        now_monotonic: float,
        ttl_seconds: float | None = None,
    ) -> bool:
        if self.context != expected_context or not self.vault_ready:
            return False
        if not _is_valid_monotonic_ts(now_monotonic):
            return False
        if self.vault_at_monotonic is not None and (
            not _is_valid_monotonic_ts(self.vault_at_monotonic)
            or self.vault_at_monotonic > now_monotonic + 1e-6
        ):
            return False
        if ttl_seconds is None:
            return True
        if not _is_valid_positive_ttl(ttl_seconds) or self.vault_at_monotonic is None:
            return False
        return (now_monotonic - self.vault_at_monotonic) < ttl_seconds

    def is_enterprise_fresh(
        self,
        expected_context: ContextIdentity,
        *,
        now_monotonic: float,
        ttl_seconds: float | None = None,
    ) -> bool:
        if self.context != expected_context or not self.enterprise_ready:
            return False
        if not _is_valid_monotonic_ts(now_monotonic):
            return False
        if self.enterprise_at_monotonic is not None and (
            not _is_valid_monotonic_ts(self.enterprise_at_monotonic)
            or self.enterprise_at_monotonic > now_monotonic + 1e-6
        ):
            return False
        if ttl_seconds is None:
            return True
        if not _is_valid_positive_ttl(ttl_seconds) or self.enterprise_at_monotonic is None:
            return False
        return (now_monotonic - self.enterprise_at_monotonic) < ttl_seconds


@dataclass(frozen=True)
class ObservedSnapshot(Generic[_T_co]):
    """Typed observation envelope separating completeness status from verified emptiness."""

    items: _T_co
    status: ObservationStatus
    verified_empty: bool = False
    context: ContextIdentity | None = None
    observed_at_monotonic: float | None = None
    ttl_seconds: float | None = None
    reason: str = ""
    degraded_sources: tuple[str, ...] = ()
    source: str = ""

    def __post_init__(self) -> None:
        if self.status not in _VALID_OBSERVATION_STATUSES:
            raise ValueError(f"Unsupported observation status: {self.status!r}")
        if self.verified_empty:
            if self.status != "complete" or self.degraded_sources:
                raise ValueError(
                    f"verified_empty=True requires status=='complete' and no degraded_sources "
                    f"(got status={self.status!r}, degraded_sources={self.degraded_sources!r})"
                )
            if not isinstance(self.items, Sized) or len(self.items) != 0:
                raise ValueError(
                    "verified_empty=True requires an empty sized items collection (len(items) == 0)"
                )

    def _downgraded(self, *, status: ObservationStatus, reason: str) -> "ObservedSnapshot[_T_co]":
        return ObservedSnapshot(
            items=self.items,
            status=status,
            verified_empty=False,
            context=self.context,
            observed_at_monotonic=self.observed_at_monotonic,
            ttl_seconds=self.ttl_seconds,
            reason=self.reason or reason,
            degraded_sources=self.degraded_sources,
            source=self.source,
        )

    def evaluate(
        self,
        *,
        expected_context: ContextIdentity | None = None,
        now_monotonic: float | None = None,
    ) -> "ObservedSnapshot[_T_co]":
        """Return self if context/TTL/integrity match, or a downgraded unverified snapshot."""
        if self.status == "complete" and self.degraded_sources:
            return self._downgraded(status="partial", reason="contradictory_degraded_sources")
        if expected_context is not None and (
            self.context is None or self.context != expected_context
        ):
            return self._downgraded(
                status="stale",
                reason="missing_context" if self.context is None else "context_mismatch",
            )
        if self.observed_at_monotonic is not None and not _is_valid_monotonic_ts(
            self.observed_at_monotonic
        ):
            return self._downgraded(status="stale", reason="invalid_timestamp")
        if self.ttl_seconds is not None and not _is_valid_positive_ttl(self.ttl_seconds):
            return self._downgraded(status="stale", reason="invalid_ttl")
        if now_monotonic is not None:
            if not _is_valid_monotonic_ts(now_monotonic):
                return self._downgraded(status="stale", reason="invalid_clock")
            if (
                self.observed_at_monotonic is not None
                and self.observed_at_monotonic > now_monotonic + 1e-6
            ):
                return self._downgraded(status="stale", reason="future_timestamp")
            if self.ttl_seconds is not None:
                if (
                    self.observed_at_monotonic is None
                    or (now_monotonic - self.observed_at_monotonic) >= self.ttl_seconds
                ):
                    return self._downgraded(status="stale", reason="ttl_expired")
        return self


@dataclass(frozen=True)
class LiveRecord:
    """A Keeper-side record as seen by a provider.

    ``marker`` holds the decoded declarative-ownership payload if present.
    ``payload`` is the provider-normalised field bag (lookup by canonical key
    only - providers must translate their native structures).
    """

    keeper_uid: str
    title: str
    resource_type: str
    folder_uid: str | None = None
    payload: dict[str, Any] = field(default_factory=dict)
    marker: dict[str, Any] | None = None
    # True/False when the provider knows whether the logged-in user owns the record;
    # None when unknown. An explicit False blocks adopt/update regardless of marker.
    owned: bool | None = None
    # Provider-observed record revision (positive integer when known).
    revision: int | None = None


@dataclass(frozen=True)
class ApplyOutcome:
    """Result of applying a single planned change.

    Attributes:
        uid_ref: Manifest handle for the resource. Empty string if the
            change had no uid_ref (e.g. a synthetic conflict outcome).
        keeper_uid: Vault UID of the record after the action completed.
            Empty string for dry-run or failed creates.
        action: One of ``create``, ``update``, ``delete``, ``noop``,
            ``conflict``. Matches :class:`ChangeKind` values.
        details: Free-form provider-specific metadata. Well-known keys
            include ``dry_run`` (bool), ``marker_written`` (bool),
            ``verified`` (bool), ``field_drift`` (dict), ``reason`` (str),
            ``reused_existing`` (bool), ``removed`` (bool).
    """

    uid_ref: str
    keeper_uid: str
    action: str
    details: dict[str, Any] = field(default_factory=dict)
    accepted: bool = True
    observed: bool = True
    verification_state: VerificationState = "verified"

    @property
    def status(self) -> str:
        """Backward-compatible alias used by newer apply tests."""
        return self.action


@dataclass(frozen=True)
class VerifiedOutcome(ApplyOutcome):
    """Apply outcome carrying an explicit postcondition verification state."""


@dataclass(frozen=True)
class TrashObservation:
    """Explicit result of observing Keeper Trash for conflict checks.

    Distinguishes a verified empty Trash (``verified=True, records=()``) from
    an unavailable or failed Trash lookup (``verified=False, error=...``).
    """

    verified: bool
    records: tuple[dict[str, Any], ...] = ()
    error: str | None = None

    @classmethod
    def verified_records(
        cls, records: Iterable[Mapping[str, Any]] | None = None
    ) -> "TrashObservation":
        """Construct a verified Trash observation from decoded row mappings."""
        return cls(
            verified=True,
            records=tuple(dict(row) for row in (records or ()) if isinstance(row, Mapping)),
            error=None,
        )

    @classmethod
    def unavailable(cls, error: str) -> "TrashObservation":
        """Construct an unverified/unavailable Trash observation."""
        detail = (
            str(error or "Trash discovery unavailable").strip() or "Trash discovery unavailable"
        )
        return cls(verified=False, records=(), error=detail)


@dataclass(frozen=True)
class RecoveryObservation:
    """Fresh, scoped evidence for exactly one journal operation."""

    context_key: str
    namespace: str
    snapshot: ObservedSnapshot[Any]
    matched_uid: str
    ownership_matches: bool
    desired_state_matches: bool
    outcome: ApplyOutcome


class Provider(Protocol):
    """Backend that can introspect and mutate a Keeper PAM environment."""

    def discover(self) -> list[LiveRecord]:
        """Return every record visible to this provider.

        The core filters and matches against the manifest; providers should
        not pre-filter unless a scope is configured externally.
        """
        ...

    def apply_plan(self, plan: "Plan", *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Execute a plan. Must respect ``dry_run`` and fail fast on errors."""
        ...

    def unsupported_capabilities(self, manifest: Any) -> list[str]:  # noqa: ARG002
        """Return human-readable reasons the manifest exceeds this provider.

        Called by the CLI at plan/apply time BEFORE ``apply_plan``. Each
        returned string becomes a ``ChangeKind.CONFLICT`` row in the plan,
        guaranteeing ``plan`` / ``apply --dry-run`` / ``apply`` surface the
        same capability failures - no more green-plan + red-apply.

        Default for providers that implement everything the schema accepts:
        return ``[]``. See :class:`MockProvider` for the trivial case and
        :meth:`CommanderCliProvider.unsupported_capabilities` for the
        Commander-release-18.0.0 list (unsupported rotation locations,
        default rotation schedules, and family-specific provider gaps).
        """
        ...

    def check_tenant_bindings(self, manifest: Any) -> list[str]:  # noqa: ARG002
        """Return human-readable reasons the manifest can't bind to this tenant.

        Called by the CLI's ``validate --online`` at stage 5, AFTER
        ``discover()`` but before the diff summary. Each returned string is a
        hard binding failure - a gateway the manifest expects that doesn't
        exist on the tenant, a ``pam_configuration`` whose title doesn't
        resolve, a shared folder that was promised but isn't reachable by
        the active session, a KSM-app-to-shared-folder binding that's missing.

        Stage-4 checks (enforcements / discover access) are still handled
        inline in ``validate``; stage-5 is exclusively ``check_tenant_bindings``.

        Default for providers with no tenant-side bindings worth checking
        (mock, offline, service-layer-without-live-session): return ``[]``.
        """
        ...

    def plan_sidecar_reconciliations(
        self,
        manifest: Any,  # noqa: ARG002
        live_records: Sequence[LiveRecord],  # noqa: ARG002
        changes: Sequence["Change"],  # noqa: ARG002
    ) -> list["Change"]:
        """Return first-class sidecar ``Change`` rows before plan finalisation.

        Must be pure and read-only (zero writes, zero leases, zero mutations to
        the vault or local files). Implementations surface sidecar mutations such
        as ``pam_rotation_script``, ``pam_resource_attachment``, and
        ``pam_folder_permission`` so digests, target UIDs, retention/GC
        warnings, and ``script_archive_record_uid`` are bound into ``Plan`` and
        ``PreparedPlan`` before ``Plan.is_clean`` is evaluated.

        Default for providers without sidecar reconciliation: return ``[]``.
        """
        return []


class MetadataStore(Protocol):
    """Reads/writes declarative-ownership metadata on live records."""

    def read(self, keeper_uid: str) -> dict[str, Any] | None: ...

    def write(self, keeper_uid: str, marker: dict[str, Any]) -> None: ...

    def clear(self, keeper_uid: str) -> None: ...


class Renderer(Protocol):
    """Formats plans / diffs / outcomes for humans or machines."""

    def render_plan(self, plan: "Plan") -> str: ...

    def render_diff(self, plan: "Plan") -> str: ...

    def render_outcomes(self, outcomes: list[ApplyOutcome]) -> str: ...


__all__ = [
    "ApplyOutcome",
    "ContextIdentity",
    "LiveRecord",
    "MetadataStore",
    "ObservationStatus",
    "ObservedSnapshot",
    "Provider",
    "RecoveryObservation",
    "Renderer",
    "SessionReadiness",
    "TrashObservation",
    "VerificationState",
    "VerifiedOutcome",
]
