"""Shared error taxonomy.

Each subclass carries enough context for an operator-facing remediation message:
resource type, uid_ref, reason, and concrete next action.
"""

from __future__ import annotations

import functools
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, TypeVar, cast

F = TypeVar("F", bound=Callable[..., Any])


def translates_commander_errors(
    action_name: str,
    *,
    family: str | None = None,
    command: str | None = None,
    reason: str | None = None,
    next_action: str | None = None,
) -> Callable[[F], F]:
    """Decorator to translate unhandled exceptions into CapabilityError."""

    def decorator(func: F) -> F:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                return func(*args, **kwargs)
            except CapabilityError:
                raise
            except Exception as exc:
                raise CapabilityError.from_command(
                    action=action_name,
                    family=family,
                    command=command,
                    exc=exc,
                    reason=reason,
                    next_action=next_action,
                ) from exc

        return cast(F, wrapper)

    return decorator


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

    @classmethod
    def from_command(
        cls,
        *,
        family: str | None = None,
        action: str | None = None,
        command: str | None = None,
        exc: BaseException | None = None,
        reason: str | None = None,
        next_action: str | None = None,
        min_version: str | None = None,
        uid_ref: str | None = None,
        resource_type: str | None = None,
        live_identifier: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> CapabilityError:
        """Standardized factory for Commander-command capability failures.

        Carries the failing family, action, Commander command, and minimum
        Commander version in ``context`` so every raise site surfaces the same
        operator-facing remediation shape (IMPROVEMENT_PLAN P2 #15).

        ``resource_type`` defaults to ``family`` when omitted so the factory
        is a drop-in replacement for ``CapabilityError(resource_type=..., ...)``
        at apply-loop raise sites.  Pass ``resource_type`` explicitly when the
        change's resource_type is more specific than the family string.
        ``live_identifier`` is forwarded as-is.
        """
        if reason is None:
            label = action or (command or "Commander command")
            if exc is not None:
                reason = f"{label} failed: {type(exc).__name__}: {exc}"
            else:
                reason = f"{label} failed"
        merged: dict[str, Any] = dict(context or {})
        if family and "family" not in merged:
            merged["family"] = family
        if action and "action" not in merged:
            merged["action"] = action
        if command and "command" not in merged:
            merged["command"] = command
        if min_version and "min_commander_version" not in merged:
            merged["min_commander_version"] = min_version
        if next_action is None:
            if min_version:
                next_action = f"upgrade Keeper Commander to >= {min_version} and retry"
            elif command:
                next_action = (
                    f"verify Commander login and that `{command}` is supported, then retry"
                )
            else:
                next_action = "verify Commander login and capability support, then retry"
        return cls(
            reason=reason,
            uid_ref=uid_ref,
            resource_type=resource_type if resource_type is not None else family,
            live_identifier=live_identifier,
            next_action=next_action,
            context=merged,
        )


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
    so the operator can decide whether to gitops-unlock or env_flag-unlock - never just one.
    """
