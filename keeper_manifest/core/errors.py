"""Shared error taxonomy.

Each subclass carries enough context for an operator-facing remediation message:
resource type, uid_ref, reason, and concrete next action.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class ManifestError(Exception):
    """Base class for all declarative-engine errors."""

    reason: str
    uid_ref: str | None = None
    resource_type: str | None = None
    live_identifier: str | None = None
    next_action: str | None = None
    context: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Normalize error payloads so direct API consumers never receive raw secrets."""
        from keeper_manifest.core.redact import redact

        self.reason = str(redact(str(self.reason)))
        if self.uid_ref is not None:
            self.uid_ref = str(redact(str(self.uid_ref)))
        if self.resource_type is not None:
            self.resource_type = str(redact(str(self.resource_type)))
        if self.live_identifier is not None:
            self.live_identifier = str(redact(str(self.live_identifier)))
        if self.next_action is not None:
            self.next_action = str(redact(str(self.next_action)))
        redacted_context = redact(self.context)
        self.context = redacted_context if isinstance(redacted_context, dict) else {}

    def __str__(self) -> str:  # pragma: no cover - trivial
        from keeper_manifest.core.redact import redact

        parts: list[str] = []
        if self.resource_type:
            parts.append(str(redact(self.resource_type)))
        if self.uid_ref:
            parts.append(f"uid_ref={redact(self.uid_ref)}")
        if self.live_identifier:
            parts.append(f"live={redact(self.live_identifier)}")
        header = "[" + " ".join(parts) + "] " if parts else ""
        tail = f" Next: {redact(self.next_action)}" if self.next_action else ""
        return f"{header}{redact(self.reason)}.{tail}"


class SchemaError(ManifestError):
    """Manifest failed JSON Schema or typed-model validation."""


class RefError(ManifestError):
    """A *_uid_ref target is missing, duplicate, cyclic, or by-title unresolved."""


class OwnershipError(ManifestError):
    """Ownership metadata conflict, wrong manager, wrong version, or ambiguity."""


class CollisionError(ManifestError):
    """An unmanaged live record blocks a declarative create."""


class CapabilityError(ManifestError):
    """Missing role enforcement, license, KSM app, or environment support."""


class UnsupportedFamilyError(ManifestError):
    """Schema-valid manifest family has no typed planner/apply surface yet."""


class DeleteUnsupportedError(CapabilityError):
    """Backward-compatible alias for delete capability failures.

    v1 provider code now raises :class:`CapabilityError` directly, but
    pre-GA callers may still import this public symbol.
    """


class LockedResourceError(CapabilityError):
    """Raised when a planned UPDATE or DELETE targets a resource declared with lock.mode=enforce.

    The error message lists EACH violation (uid_ref, manifest path, reason, unlock path)
    so the operator can decide whether to gitops-unlock or env_flag-unlock — never just one.
    """
