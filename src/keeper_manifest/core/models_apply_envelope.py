"""Typed models for ``keeper-manifest-apply-envelope.v1`` manifests.

This envelope orchestrates a single apply run across multiple Commander auth
contexts. Each context carries a single embedded manifest document; the CLI
splits execution by context (MSP first, vault second) and instantiates a fresh
provider for each. The envelope does **not** change per-family plan logic.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from keeper_manifest.core.domains.msp.models_msp_target_admin_bootstrap import (
    MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
)
from keeper_manifest.core.errors import SchemaError
from keeper_manifest.core.schema import validate_manifest

APPLY_ENVELOPE_FAMILY: Literal["keeper-manifest-apply-envelope.v1"] = (
    "keeper-manifest-apply-envelope.v1"
)
APPLY_ENVELOPE_CONTEXTS: tuple[str, str] = ("msp", "vault")
_MSP_CONTEXT_FAMILIES = frozenset({"msp-environment.v1", MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY})


class _Model(BaseModel):
    model_config = ConfigDict(
        populate_by_name=True,
        extra="forbid",
        str_strip_whitespace=True,
    )


class ApplyEnvelopeContext(_Model):
    """One auth context inside the envelope."""

    name: Literal["msp", "vault"]
    manifest: dict[str, Any] = Field(
        description="Embedded manifest document for the named context."
    )

    @model_validator(mode="after")
    def _validate_manifest(self) -> ApplyEnvelopeContext:
        if not isinstance(self.manifest, dict):
            raise ValueError("context manifest must be a mapping")
        try:
            family = validate_manifest(dict(self.manifest))
        except SchemaError as exc:
            raise ValueError(f"context manifest failed schema validation: {exc}") from exc
        if family == APPLY_ENVELOPE_FAMILY:
            raise ValueError("apply envelope cannot nest itself")
        if self.name == "msp" and family not in _MSP_CONTEXT_FAMILIES:
            raise ValueError(
                "context msp must use msp-environment.v1 or msp-target-admin-bootstrap.v1"
            )
        if self.name == "vault" and family in _MSP_CONTEXT_FAMILIES:
            raise ValueError("context vault must not use MSP-only families")
        return self


class ApplyEnvelopeManifestV1(_Model):
    """Top-level ``keeper-manifest-apply-envelope.v1`` manifest."""

    schema_: Literal["keeper-manifest-apply-envelope.v1"] = Field(
        default=APPLY_ENVELOPE_FAMILY,
        alias="schema",
    )
    name: str | None = None
    version: Literal["1"] = "1"
    manager: str = "keeper_manifest"
    contexts: list[ApplyEnvelopeContext] = Field(
        min_length=1,
        description="MSP + vault context manifests to apply in sequence.",
    )

    @model_validator(mode="after")
    def _validate_contexts(self) -> ApplyEnvelopeManifestV1:
        seen = {context.name for context in self.contexts}
        if len(seen) != len(self.contexts):
            raise ValueError("context names must be unique")
        missing = [name for name in APPLY_ENVELOPE_CONTEXTS if name not in seen]
        if missing:
            raise ValueError(f"missing required context(s): {', '.join(missing)}")
        return self


def load_apply_envelope_manifest(document: dict[str, Any]) -> ApplyEnvelopeManifestV1:
    """Validate with JSON Schema + semantic rules, then parse the typed model."""
    family = validate_manifest(document)
    if family != APPLY_ENVELOPE_FAMILY:
        raise SchemaError(
            reason=f"expected {APPLY_ENVELOPE_FAMILY!r}, got {family!r}",
            next_action=f"set schema: {APPLY_ENVELOPE_FAMILY} on the manifest",
        )
    try:
        return ApplyEnvelopeManifestV1.model_validate(document)
    except ValidationError as exc:
        raise SchemaError(
            reason=str(exc),
            next_action="fix the apply-envelope fields to match the schema",
        ) from exc
    except (ValueError, TypeError) as exc:
        raise SchemaError(
            reason=str(exc),
            next_action="fix the apply-envelope fields to match the schema",
        ) from exc


__all__ = [
    "APPLY_ENVELOPE_CONTEXTS",
    "APPLY_ENVELOPE_FAMILY",
    "ApplyEnvelopeContext",
    "ApplyEnvelopeManifestV1",
    "load_apply_envelope_manifest",
]
