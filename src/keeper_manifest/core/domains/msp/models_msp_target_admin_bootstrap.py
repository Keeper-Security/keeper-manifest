"""Typed models for ``msp-target-admin-bootstrap.v1`` manifests.

This family declares one or more new MC admin users to bootstrap inside a
managed company via Commander's ``CreateEnterpriseUserCommand``
(``keepercommander.commands.enterprise_create_user``). The command binds the
MSP admin's session identity (``encryptedDeviceToken =
LoginV3API.get_device_id(params)``) into the provisioning request and stashes
the server-generated master password in a vault record owned by the MSP admin.
The temp password is therefore never declared in YAML - defence-in-depth lives
in three places:

1. JSON Schema ``additionalProperties: false`` rejects any operator-supplied
   ``password``/``temp_password``/``master_password`` field.
2. The Pydantic row model below uses ``extra='forbid'`` so the same fields are
   rejected at typed-load time as well.
3. There is no field for them in the model - the apply path (G2+) generates
   them server-side and reads them back from the stashed record cache.

G1 ships the schema + this typed model + the family-registry wiring only.
G2 lands the provider apply wire (``providers/_commander_mixins/...``).
G3 lands the demo manifests under ``demo/msp-lab/manifests/``.
G4 planned live smoke and teardown coverage.

See ``examples/05-msp-target-admin-bootstrap/bootstrap.py`` for the reference
implementation and design rationale.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal, TypeAlias

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
)

from keeper_manifest.core.errors import SchemaError

MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY: Literal["msp-target-admin-bootstrap.v1"] = (
    "msp-target-admin-bootstrap.v1"
)

# Manifest-author handle. Lowercase ASCII to avoid case-collisions when the
# diff engine (G2) keys observable state by uid_ref. Mirror the JSON Schema
# pattern exactly so the two validators stay in lock-step.
BootstrapUidRef: TypeAlias = Annotated[
    str,
    StringConstraints(min_length=1, pattern=r"^[a-z][a-z0-9_-]*$"),
]

# Permissive RFC-ish email - matches the schema. The reserved-domain
# constraint is enforced server-side by Commander at apply time (G2), not in
# the schema, because the reserved-domain list is tenant-specific.
EmailString: TypeAlias = Annotated[
    str,
    StringConstraints(min_length=3, pattern=r"^[^\s@]+@[^\s@]+\.[^\s@]+$"),
]

NonEmptyString: TypeAlias = Annotated[str, StringConstraints(min_length=1)]


class _Model(BaseModel):
    """Strict base: every leaf rejects unknown keys.

    ``extra='forbid'`` is critical for defence-in-depth: it rejects
    operator-supplied passwords (and any other unexpected field) at the typed
    layer, in addition to the JSON Schema ``additionalProperties: false``.
    """

    model_config = ConfigDict(
        populate_by_name=True,
        extra="forbid",
        str_strip_whitespace=True,
    )


class MspTargetAdminBootstrapRow(_Model):
    """One MC admin user to bootstrap inside the envelope-scoped target MC.

    The seven manifest-author fields (``uid_ref``, ``email``, ``name``, ``node``,
    ``folder``, ``verbose``) drive the ``CreateEnterpriseUserCommand`` call.
    The two observable-state fields (``keeper_uid``, ``stashed_record_uid``)
    are NEVER declared by the author and the JSON Schema rejects them under
    ``additionalProperties: false`` - they exist on the model only so the G2
    apply path can populate them after a successful provision and round-trip
    them through ``model_dump`` for downstream readers (drift + diff).
    """

    uid_ref: BootstrapUidRef
    email: EmailString
    name: NonEmptyString | None = None
    node: NonEmptyString | None = None
    folder: NonEmptyString | None = None
    verbose: bool = False
    admin: bool = Field(
        default=True,
        description=(
            "When True (default), the apply path inlines a Keeper Administrator role attach "
            "immediately after user provision. Set False for non-admin personas. "
            "Gap-C closure 2026-05-14."
        ),
    )
    enrol_totp: bool = Field(
        default=True,
        description=(
            "When True (default), the provider generates a fresh base32 TOTP secret "
            "and writes an otpauth:// URI into the stash record's oneTimeCode field. "
            "Commander has no admin-on-behalf TOTP enrolment API today, so the seed "
            "lives in the stash record and the user enrols it at first login. "
            "Opt out per-row by setting enrol_totp: false."
        ),
    )
    totp_issuer: NonEmptyString = Field(
        default="Keeper Manifest",
        description=(
            "OTP issuer label shown in authenticator apps. Defaults to 'Keeper Manifest'. "
            "Override per-bootstrap for tenant-specific branding."
        ),
    )

    # Observable state - populated by the apply path (G2+), never by the
    # manifest author. ``repr=False`` keeps test-failure traces narrow.
    keeper_uid: str | None = Field(default=None, repr=False)
    stashed_record_uid: str | None = Field(default=None, repr=False)


class MspTargetAdminBootstrapManifestV1(_Model):
    """Top-level ``msp-target-admin-bootstrap.v1`` manifest.

    The envelope mirrors ``keeper-enterprise.v1``: ``schema`` const +
    ``target_mc`` (MC enterprise_id, name, or the literal ``'msp'``) +
    ``admin_bootstraps[]``. ``metadata`` is reserved for free-form author
    metadata (ticket ids, owners) and is not consumed by the apply path.

    G2 renamed the collection from ``rows`` to ``admin_bootstraps`` for a
    descriptive API surface before downstream consumers freeze. The
    Pydantic field uses ``alias='admin_bootstraps'`` and the public
    Python attribute name matches; the manifest JSON/YAML key is also
    ``admin_bootstraps``.
    """

    bootstrap_schema: Literal["msp-target-admin-bootstrap.v1"] = Field(
        default=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        alias="schema",
    )
    target_mc: str | int = Field(
        description=(
            "MC enterprise_id (int), MC name (string), or the literal 'msp' "
            "for the parent enterprise itself. Same shape as "
            "keeper-enterprise.v1 target_mc."
        ),
    )
    metadata: dict[str, Any] = Field(default_factory=lambda: dict())
    admin_bootstraps: list[MspTargetAdminBootstrapRow] = Field(
        min_length=1,
        description=(
            "At least one admin-bootstrap row (an empty manifest is a no-op and rejected). "
            "Renamed from `rows[]` in G2."
        ),
    )


def load_msp_target_admin_bootstrap_manifest(
    document: dict[str, Any],
) -> MspTargetAdminBootstrapManifestV1:
    """Validate with JSON Schema + semantic rules, then parse the typed model.

    Mirrors the loader pattern used by every other family (see
    ``load_msp_manifest`` and ``load_enterprise_manifest``). Wraps Pydantic
    ``ValidationError`` in :class:`SchemaError` so callers can rely on a
    single error taxonomy.
    """
    from keeper_manifest.core.schema import validate_manifest

    family = validate_manifest(document)
    if family != MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY:
        raise SchemaError(
            reason=f"expected {MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY!r}, got {family!r}",
            next_action=f"set schema: {MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY} on the manifest",
        )
    try:
        return MspTargetAdminBootstrapManifestV1.model_validate(document)
    except ValidationError as exc:
        raise SchemaError(
            reason=str(exc),
            next_action=f"fix fields to match {MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY} typed rules",
        ) from exc
    except (ValueError, TypeError) as exc:
        raise SchemaError(
            reason=str(exc),
            next_action=f"fix fields to match {MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY} typed rules",
        ) from exc


__all__ = [
    "MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY",
    "MspTargetAdminBootstrapManifestV1",
    "MspTargetAdminBootstrapRow",
    "load_msp_target_admin_bootstrap_manifest",
]
