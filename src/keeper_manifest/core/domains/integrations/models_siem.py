"""Typed models for ``keeper-siem.v1`` audit-alert manifests."""

from __future__ import annotations

from typing import Annotated, Any, Literal, TypeAlias

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    model_validator,
)

from keeper_manifest.core.diff_helpers import _duplicates
from keeper_manifest.core.errors import SchemaError

SIEM_FAMILY: Literal["keeper-siem.v1"] = "keeper-siem.v1"

UidRef: TypeAlias = Annotated[
    str,
    StringConstraints(min_length=1, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"),
]
NonEmptyString: TypeAlias = Annotated[str, StringConstraints(min_length=1)]
VaultRecordRef: TypeAlias = Annotated[
    str,
    StringConstraints(pattern=r"^keeper-vault:records:[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"),
]
SiemSinkType: TypeAlias = Literal["splunk", "datadog", "elk", "webhook", "s3"]
SiemSeverity: TypeAlias = Literal["low", "medium", "high", "critical"]
SiemRecipientType: TypeAlias = Literal["webhook", "email", "phone"]
SiemCertErrors: TypeAlias = Literal["ignore", "enforce"]
NativeAlertId: TypeAlias = Annotated[int, Field(strict=True, gt=0)]


def normalise_native_alert_id(value: Any) -> int | None:
    """Read a native numeric ID, never an alertUid, name, boolean, or float."""
    if type(value) is int:
        return value if value > 0 else None
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        number = int(value)
        return number if number > 0 else None
    return None


class _SiemModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid", str_strip_whitespace=True)


class SiemFilter(_SiemModel):
    """Event filter applied before a sink receives audit events."""

    event_types: list[NonEmptyString] = Field(default_factory=lambda: list())
    severity_min: SiemSeverity | None = None

    @model_validator(mode="after")
    def _event_types_are_unique(self) -> SiemFilter:
        duplicates = _duplicates(self.event_types)
        if duplicates:
            raise ValueError(f"duplicate filter event_types: {duplicates}")
        return self


class SiemSink(_SiemModel):
    """One SIEM or object-storage event sink."""

    uid_ref: UidRef
    name: NonEmptyString
    type: SiemSinkType
    endpoint: NonEmptyString
    native_alert_id: NativeAlertId | None = None
    token: VaultRecordRef | None = None
    filter: SiemFilter | None = None
    batch_size: int = Field(default=500, ge=1)
    flush_interval_sec: int = Field(default=30, ge=1)

    @model_validator(mode="after")
    def _pin_requires_webhook(self) -> SiemSink:
        if self.native_alert_id is not None and self.type != "webhook":
            raise ValueError("native_alert_id is only supported for webhook sinks")
        return self


class SiemRoute(_SiemModel):
    """Route event type patterns to one or more declared sinks."""

    uid_ref: UidRef
    event_type_patterns: list[NonEmptyString] = Field(min_length=1)
    sink_uid_refs: list[UidRef] = Field(min_length=1)

    @model_validator(mode="after")
    def _lists_are_unique(self) -> SiemRoute:
        duplicate_patterns = _duplicates(self.event_type_patterns)
        if duplicate_patterns:
            raise ValueError(f"duplicate route event_type_patterns: {duplicate_patterns}")
        duplicate_sinks = _duplicates(self.sink_uid_refs)
        if duplicate_sinks:
            raise ValueError(f"duplicate route sink_uid_refs: {duplicate_sinks}")
        return self


class SiemRecipient(_SiemModel):
    """One recipient attached to a ``SiemAlertRule``.

    Keeper Commander maps this to ``audit-alert recipient add`` via
    ``AuditAlertRecipients``.  Webhook recipients require ``endpoint`` to be the
    target URL; email and phone recipients use it as the destination address / number.
    """

    type: SiemRecipientType
    endpoint: NonEmptyString
    http_body: str | None = None
    cert_errors: SiemCertErrors = "enforce"
    generate_token: bool = False


class SiemAlertRule(_SiemModel):
    """One audit-alert rule forwarding events to one or more recipients.

    Maps directly to Commander ``audit-alert add`` / ``audit-alert edit`` /
    ``audit-alert recipient add``.

    ``frequency`` follows Commander's ``[N:]event|minute|hour|day`` syntax, e.g.
    ``"1:event"``, ``"5:minute"``, ``"1:hour"``.  An empty ``audit_events`` list
    means *all* events.
    """

    uid_ref: UidRef
    name: NonEmptyString
    native_alert_id: NativeAlertId | None = None
    frequency: NonEmptyString = "1:event"
    audit_events: list[NonEmptyString] = Field(default_factory=lambda: list())
    active: bool = True
    recipients: list[SiemRecipient] = Field(default_factory=lambda: list())


class SiemManifestV1(_SiemModel):
    """Top-level ``keeper-siem.v1`` manifest."""

    siem_schema: Literal["keeper-siem.v1"] = Field(default=SIEM_FAMILY, alias="schema")
    name: NonEmptyString
    sinks: list[SiemSink] = Field(default_factory=lambda: list())
    routes: list[SiemRoute] = Field(default_factory=lambda: list())
    alerts: list[SiemAlertRule] = Field(default_factory=lambda: list())

    @model_validator(mode="after")
    def _refs_are_consistent(self) -> SiemManifestV1:
        seen_uid_refs: dict[str, str] = {}
        dup_uid_refs: list[str] = []
        for uid_ref, kind in self.iter_uid_refs():
            if uid_ref in seen_uid_refs:
                dup_uid_refs.append(uid_ref)
            seen_uid_refs[uid_ref] = kind
        if dup_uid_refs:
            raise ValueError(f"duplicate uid_ref values: {sorted(set(dup_uid_refs))}")

        native_resources: list[SiemAlertRule | SiemSink] = [
            *self.alerts,
            *(s for s in self.sinks if s.type == "webhook"),
        ]
        pins = [str(r.native_alert_id) for r in native_resources if r.native_alert_id is not None]
        duplicate_pins = _duplicates(pins)
        if duplicate_pins:
            raise ValueError(f"duplicate native_alert_id pins: {duplicate_pins}")
        dup_alert_names = _duplicates([a.name.casefold() for a in native_resources])
        if dup_alert_names:
            raise ValueError(f"duplicate alert names: {dup_alert_names}")
        sink_uid_refs = {sink.uid_ref for sink in self.sinks}
        unknown_sink_refs = sorted(
            {
                sink_uid_ref
                for route in self.routes
                for sink_uid_ref in route.sink_uid_refs
                if sink_uid_ref not in sink_uid_refs
            }
        )
        if unknown_sink_refs:
            raise ValueError(f"unknown sink_uid_refs: {unknown_sink_refs}")
        return self

    def iter_uid_refs(self) -> list[tuple[str, str]]:
        """Return ``(uid_ref, kind)`` for SIEM objects declared by this manifest."""
        refs: list[tuple[str, str]] = []
        refs.extend((sink.uid_ref, "siem_sink") for sink in self.sinks)
        refs.extend((route.uid_ref, "siem_route") for route in self.routes)
        refs.extend((alert.uid_ref, "siem_alert") for alert in self.alerts)
        return refs


def load_siem_manifest(document: dict[str, Any]) -> SiemManifestV1:
    """Validate with JSON Schema + semantic rules, then parse as ``SiemManifestV1``."""
    from keeper_manifest.core.schema import validate_manifest

    family = validate_manifest(document)
    if family != SIEM_FAMILY:
        raise SchemaError(
            reason=f"expected {SIEM_FAMILY!r}, got {family!r}",
            next_action="set schema: keeper-siem.v1 on the manifest",
        )
    try:
        return SiemManifestV1.model_validate(document)
    except ValidationError as exc:
        raise SchemaError(
            reason=str(exc),
            next_action="fix fields to match keeper-siem.v1 typed rules",
        ) from exc
    except (ValueError, TypeError) as exc:
        raise SchemaError(
            reason=str(exc),
            next_action="fix fields to match keeper-siem.v1 typed rules",
        ) from exc


__all__ = [
    "SIEM_FAMILY",
    "SiemAlertRule",
    "SiemCertErrors",
    "SiemFilter",
    "SiemManifestV1",
    "SiemRecipient",
    "SiemRecipientType",
    "SiemRoute",
    "SiemSink",
    "load_siem_manifest",
]
