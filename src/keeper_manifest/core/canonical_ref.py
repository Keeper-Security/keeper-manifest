"""Typed canonical resource references preventing collision and unresolved-ref confusion.

Separates symbolic pending references (``PendingCreateRef``) from verified native
provider identities (``ResolvedNativeRef``) and enforces known-prefix parsing
without lossy ``rsplit(':')`` truncation.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Literal

KNOWN_REF_PREFIXES: tuple[str, ...] = (
    "keeper-vault-sharing:folders:",
    "keeper-vault-sharing:shared_folders:",
    "keeper-vault-sharing:share_folders:",
    "keeper-vault-sharing:record_shares:",
    "keeper-msp:",
    "msp:",
    "keeper-vault:records:",
    "keeper-vault:folders:",
    "keeper-vault:shared_folders:",
    "keeper-ksm:apps:",
    "keeper-ksm:clients:",
    "keeper-sharing:shared_folders:",
    "keeper-enterprise:nodes:",
    "keeper-enterprise:roles:",
    "keeper-enterprise:teams:",
    "keeper-enterprise:users:",
    "keeper-workflow:workflows:",
    "keeper-pam:resources:",
    "keeper-pam:configs:",
    "keeper-pam:gateways:",
    "keeper-drive:folders:",
    "keeper-drive:files:",
    "keeper-drive:shares:",
)

# Additional cross-manifest prefixes used by domain planners outside the
# 16-vector core KNOWN_REF_PREFIXES conformance corpus.
DOMAIN_EXTRA_REF_PREFIXES: tuple[str, ...] = (
    "keeper-privileged-access:users:",
    "keeper-privileged-access:groups:",
    "keeper-saas-rotation:rotations:",
    "keeper-tunnel:tunnels:",
    "keeper-vault:shared-folders:",
    "keeper-workflow:approvers:",
    "pam-environment:gateways:",
    "pam-environment:pam_configurations:",
    "pam-environment:resources:",
    "pam-environment:users:",
)

ALL_REF_PREFIXES: tuple[str, ...] = KNOWN_REF_PREFIXES + DOMAIN_EXTRA_REF_PREFIXES

NativeRefSource = Literal["discovered", "verified_create"]
VALID_NATIVE_REF_SOURCES: frozenset[str] = frozenset({"discovered", "verified_create"})


class CanonicalRefError(ValueError):
    """Fail-closed error raised on invalid, ambiguous, or unresolved references."""

    def __init__(self, message: str, *, kind: str = "invalid_ref") -> None:
        super().__init__(message)
        self.kind = kind


def _has_whitespace_or_control(value: str) -> bool:
    return any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _validate_token(value: object, *, label: str, kind: str, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise CanonicalRefError(f"{label} must be a string", kind=kind)
    if not value:
        if allow_empty:
            return value
        raise CanonicalRefError(f"{label} must be non-empty", kind=kind)
    if _has_whitespace_or_control(value):
        raise CanonicalRefError(f"{label} must not contain whitespace or control chars", kind=kind)
    return value


def _sorted_known_prefixes(known_prefixes: Sequence[str]) -> tuple[str, ...]:
    # Longest-first matching ensures specific prefixes always win over shorter ones.
    return tuple(sorted(known_prefixes, key=len, reverse=True))


def split_known_prefix(
    raw: str,
    *,
    known_prefixes: Sequence[str] = KNOWN_REF_PREFIXES,
) -> tuple[str, str]:
    """Return ``(prefix, remainder)`` for a known prefix, or ``("", raw)`` if unknown.

    Never truncates embedded colons via ``rsplit(':')``.
    """
    if not isinstance(raw, str):
        return "", raw
    for prefix in _sorted_known_prefixes(known_prefixes):
        if prefix and raw.startswith(prefix):
            return prefix, raw[len(prefix) :]
    return "", raw


@dataclass(frozen=True)
class CanonicalRef:
    """Namespace- and block-qualified symbolic reference with full key preserved."""

    ns: str
    block: str
    key: str

    def __post_init__(self) -> None:
        _validate_token(self.ns, label="canonical ref namespace", kind="invalid_ref")
        _validate_token(
            self.block, label="canonical ref block", kind="invalid_ref", allow_empty=True
        )
        _validate_token(self.key, label="canonical ref key", kind="invalid_ref")

    @property
    def prefix(self) -> str:
        return f"{self.ns}:{self.block}:" if self.block else f"{self.ns}:"

    @property
    def formatted(self) -> str:
        return f"{self.prefix}{self.key}"

    def as_tuple(self) -> tuple[str, str, str]:
        return (self.ns, self.block, self.key)

    def __str__(self) -> str:
        return self.formatted


def parse_canonical_ref(
    raw: str,
    *,
    known_prefixes: Sequence[str] = KNOWN_REF_PREFIXES,
) -> CanonicalRef:
    """Parse *raw* using only *known_prefixes*, preserving embedded colons in ``key``."""
    _validate_token(raw, label="canonical ref", kind="invalid_ref")
    prefix, remainder = split_known_prefix(raw, known_prefixes=known_prefixes)
    if not prefix:
        raise CanonicalRefError(
            f"unknown or missing canonical ref prefix: {raw!r}", kind="unknown_prefix"
        )
    if not remainder:
        raise CanonicalRefError(f"canonical ref key is empty: {raw!r}", kind="invalid_ref")
    parts = prefix.rstrip(":").split(":")
    ns = parts[0]
    block = ":".join(parts[1:]) if len(parts) > 1 else ""
    return CanonicalRef(ns=ns, block=block, key=remainder)


def canonical_ref_key(
    ref: object,
    *,
    known_prefixes: Sequence[str] = ALL_REF_PREFIXES,
    allow_bare: bool = True,
) -> str:
    """Return the full canonical key for *ref* using *known_prefixes*.

    Embedded colons inside a known-prefix key are preserved intact (never
    truncated via ``rsplit(':')``). Unknown colon-qualified prefixes fail
    closed with ``CanonicalRefError(kind="unknown_prefix")``.
    """
    raw = _validate_token(ref, label="canonical ref", kind="invalid_ref")
    prefix, remainder = split_known_prefix(raw, known_prefixes=known_prefixes)
    if prefix:
        if not remainder:
            raise CanonicalRefError(f"canonical ref key is empty: {raw!r}", kind="invalid_ref")
        return remainder
    if ":" in raw:
        raise CanonicalRefError(
            f"unknown or missing canonical ref prefix: {raw!r}",
            kind="unknown_prefix",
        )
    if not allow_bare:
        raise CanonicalRefError(f"unscoped bare-leaf ref rejected: {raw!r}", kind="unknown_prefix")
    return raw


def canonical_key_leaf(key: str) -> str:
    """Return the trailing ``:`` segment of *key* strictly for ambiguity indexing.

    Never use this helper for identity equality or storage keys — always store
    and compare the full key returned by :func:`canonical_ref_key` or
    :func:`parse_canonical_ref`.
    """
    if not isinstance(key, str):
        raise CanonicalRefError("canonical key must be a string", kind="invalid_ref")
    return key.split(":")[-1] if ":" in key else key


@dataclass(frozen=True)
class PendingCreateRef:
    """Symbolic reference awaiting a verified create/readback; rejected at native sinks."""

    canonical: CanonicalRef

    def __post_init__(self) -> None:
        if not isinstance(self.canonical, CanonicalRef):
            raise CanonicalRefError("PendingCreateRef requires a CanonicalRef", kind="invalid_type")

    @property
    def formatted(self) -> str:
        return f"pending-create:{self.canonical.formatted}"


@dataclass(frozen=True)
class ResolvedNativeRef:
    """Verified native provider UID paired with its canonical reference and provenance."""

    native_uid: str
    canonical: CanonicalRef
    source: NativeRefSource

    def __post_init__(self) -> None:
        if not isinstance(self.canonical, CanonicalRef):
            raise CanonicalRefError(
                "ResolvedNativeRef requires a CanonicalRef", kind="invalid_type"
            )
        _validate_token(self.native_uid, label="native_uid", kind="invalid_native_uid")
        if not isinstance(self.source, str) or self.source not in VALID_NATIVE_REF_SOURCES:
            raise CanonicalRefError(
                f"invalid native ref source: {self.source!r}; expected one of {sorted(VALID_NATIVE_REF_SOURCES)}",
                kind="invalid_source",
            )


def require_resolved_native_ref(ref: object) -> str:
    """Return ``native_uid`` iff *ref* is a valid ``ResolvedNativeRef``; else fail closed."""
    if isinstance(ref, PendingCreateRef):
        raise CanonicalRefError(
            f"pending reference cannot enter native sink: {ref.canonical.formatted!r}",
            kind="unresolved_ref",
        )
    if not isinstance(ref, ResolvedNativeRef):
        raise CanonicalRefError(
            f"expected ResolvedNativeRef, got {type(ref).__name__}",
            kind="invalid_type",
        )
    _validate_token(ref.native_uid, label="native_uid", kind="invalid_native_uid")
    if not isinstance(ref.source, str) or ref.source not in VALID_NATIVE_REF_SOURCES:
        raise CanonicalRefError(f"invalid native ref source: {ref.source!r}", kind="invalid_source")
    if not isinstance(ref.canonical, CanonicalRef):
        raise CanonicalRefError("ResolvedNativeRef canonical ref is invalid", kind="invalid_type")
    return ref.native_uid


class CanonicalRefIndex:
    """Ambiguity-safe index from ``CanonicalRef`` and optional aliases to ``ResolvedNativeRef``.

    Refuses duplicate ``CanonicalRef`` registrations (tombstoned so subsequent lookups
    still fail closed) and refuses colliding bare-leaf or alias lookups with zero
    first-match or last-write-wins behavior.
    """

    def __init__(self, *, known_prefixes: Sequence[str] = KNOWN_REF_PREFIXES) -> None:
        self._known_prefixes = tuple(known_prefixes)
        self._by_canonical: dict[CanonicalRef, ResolvedNativeRef] = {}
        self._ambiguous_canonical: set[CanonicalRef] = set()
        self._by_leaf: dict[str, list[CanonicalRef]] = {}
        self._by_alias: dict[str, list[CanonicalRef]] = {}
        self._ambiguous_bare: set[str] = set()

    def _record_index_key(
        self, table: dict[str, list[CanonicalRef]], key: str, ref: CanonicalRef
    ) -> None:
        bucket = table.setdefault(key, [])
        if ref not in bucket:
            bucket.append(ref)

    def _shared_bare_claims(self, key: str) -> set[CanonicalRef]:
        claims: set[CanonicalRef] = set()
        claims.update(self._by_leaf.get(key, ()))
        claims.update(self._by_alias.get(key, ()))
        return claims

    def register(self, ref: ResolvedNativeRef, *, aliases: Iterable[str] = ()) -> None:
        """Register a verified ``ResolvedNativeRef`` atomically.

        Materializes and validates ``ref`` and every alias BEFORE mutating any
        internal table so a late invalid alias, colon-containing alias, or
        throwing alias iterator never leaves partial state or tombstones.
        Duplicate ``CanonicalRef`` registrations are tombstoned so subsequent
        lookups fail closed. Aliases and bare leaves share one ambiguity set
        regardless of insertion order.
        """
        require_resolved_native_ref(ref)
        canonical = ref.canonical
        if isinstance(aliases, (str, bytes)):
            raise CanonicalRefError(
                "aliases must be an iterable of strings, not a single string",
                kind="invalid_type",
            )
        deduped_aliases: list[str] = []
        seen_aliases: set[str] = set()
        for alias in list(aliases):
            validated_alias = _validate_token(alias, label="alias", kind="invalid_ref")
            if ":" in validated_alias:
                raise CanonicalRefError(
                    f"alias must not contain ':': {validated_alias!r}",
                    kind="invalid_ref",
                )
            if validated_alias not in seen_aliases:
                seen_aliases.add(validated_alias)
                deduped_aliases.append(validated_alias)
        if canonical in self._by_canonical or canonical in self._ambiguous_canonical:
            self._ambiguous_canonical.add(canonical)
            self._by_canonical.pop(canonical, None)
            raise CanonicalRefError(
                f"duplicate canonical ref registration: {canonical.formatted!r}",
                kind="ambiguous_ref",
            )
        self._by_canonical[canonical] = ref
        self._record_index_key(self._by_leaf, canonical.key, canonical)
        if ":" not in canonical.key and len(self._shared_bare_claims(canonical.key)) > 1:
            self._ambiguous_bare.add(canonical.key)
        for validated_alias in deduped_aliases:
            self._record_index_key(self._by_alias, validated_alias, canonical)
            if len(self._shared_bare_claims(validated_alias)) > 1:
                self._ambiguous_bare.add(validated_alias)

    def _lookup_canonical(self, canonical: CanonicalRef) -> ResolvedNativeRef:
        if canonical in self._ambiguous_canonical:
            raise CanonicalRefError(
                f"ambiguous canonical ref: {canonical.formatted!r}",
                kind="ambiguous_ref",
            )
        resolved = self._by_canonical.get(canonical)
        if resolved is None:
            raise CanonicalRefError(
                f"unresolved canonical ref: {canonical.formatted!r}",
                kind="unresolved_ref",
            )
        return resolved

    def lookup(
        self,
        target: CanonicalRef | str,
        *,
        allow_bare_leaf: bool = False,
    ) -> ResolvedNativeRef:
        """Resolve *target* uniquely or raise ``CanonicalRefError``."""
        if isinstance(target, CanonicalRef):
            return self._lookup_canonical(target)
        _validate_token(target, label="lookup ref", kind="invalid_ref")
        prefix, _ = split_known_prefix(target, known_prefixes=self._known_prefixes)
        if prefix:
            return self._lookup_canonical(
                parse_canonical_ref(target, known_prefixes=self._known_prefixes)
            )
        if ":" in target:
            raise CanonicalRefError(
                f"unknown or missing canonical ref prefix: {target!r}",
                kind="unknown_prefix",
            )
        if target in self._ambiguous_bare:
            raise CanonicalRefError(f"ambiguous ref: {target!r}", kind="ambiguous_ref")
        alias_hits = self._by_alias.get(target, [])
        if len(alias_hits) > 1:
            raise CanonicalRefError(f"ambiguous alias ref: {target!r}", kind="ambiguous_ref")
        if len(alias_hits) == 1:
            return self._lookup_canonical(alias_hits[0])
        leaf_hits = self._by_leaf.get(target, [])
        if len(leaf_hits) > 1:
            raise CanonicalRefError(f"ambiguous bare-leaf ref: {target!r}", kind="ambiguous_ref")
        if len(leaf_hits) == 1:
            if not allow_bare_leaf:
                raise CanonicalRefError(
                    f"unscoped bare-leaf ref rejected: {target!r}",
                    kind="unknown_prefix",
                )
            return self._lookup_canonical(leaf_hits[0])
        raise CanonicalRefError(f"unresolved ref: {target!r}", kind="unresolved_ref")

    def resolve_native_uid(
        self,
        target: CanonicalRef | str,
        *,
        allow_bare_leaf: bool = False,
    ) -> str:
        """Return the verified native UID for *target* or raise ``CanonicalRefError``."""
        return require_resolved_native_ref(self.lookup(target, allow_bare_leaf=allow_bare_leaf))


__all__ = [
    "ALL_REF_PREFIXES",
    "DOMAIN_EXTRA_REF_PREFIXES",
    "KNOWN_REF_PREFIXES",
    "VALID_NATIVE_REF_SOURCES",
    "CanonicalRef",
    "CanonicalRefError",
    "CanonicalRefIndex",
    "PendingCreateRef",
    "ResolvedNativeRef",
    "canonical_key_leaf",
    "canonical_ref_key",
    "parse_canonical_ref",
    "require_resolved_native_ref",
    "split_known_prefix",
]
