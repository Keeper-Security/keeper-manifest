"""Typed models for ``keeper-email.v1`` outbound email configurations.

Maps to Commander's ``email-config`` group command
(``keepercommander.commands.email_commands``): create / list / delete email
provider configurations (SMTP, AWS SES, SendGrid, Gmail/Microsoft OAuth).

Secrets are referenced by Keeper vault record ref (``keeper-vault:records:UID``)
rather than embedded in the manifest; the apply path resolves the ref to the
real value before calling ``EmailConfigCreateCommand``.
"""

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

EMAIL_FAMILY: Literal["keeper-email.v1"] = "keeper-email.v1"

UidRef: TypeAlias = Annotated[
    str,
    StringConstraints(min_length=1, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"),
]
NonEmptyString: TypeAlias = Annotated[str, StringConstraints(min_length=1)]
VaultRecordRef: TypeAlias = Annotated[
    str,
    StringConstraints(pattern=r"^keeper-vault:records:[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"),
]
EmailProvider: TypeAlias = Literal["smtp", "ses", "sendgrid", "gmail-oauth", "microsoft-oauth"]


class _EmailModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid", str_strip_whitespace=True)


class OutboundEmailConfig(_EmailModel):
    """One outbound email provider configuration.

    The ``secret_ref`` field carries the provider's primary secret as a vault
    record reference (SMTP password, AWS secret key, SendGrid API key, or OAuth
    client secret). ``aws_access_key`` / ``oauth_client_id`` are non-secret
    identifiers passed through verbatim.
    """

    uid_ref: UidRef
    name: NonEmptyString
    provider: EmailProvider
    from_address: NonEmptyString
    from_name: str = "Keeper Commander"
    folder: str | None = None
    secret_ref: VaultRecordRef | None = None

    # SMTP
    smtp_host: str | None = None
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_username: str | None = None
    smtp_use_tls: bool | None = None
    smtp_use_ssl: bool | None = None

    # AWS SES
    aws_region: str | None = None
    aws_access_key: str | None = None

    # OAuth (gmail-oauth / microsoft-oauth)
    oauth_client_id: str | None = None
    oauth_tenant_id: str | None = None

    @model_validator(mode="after")
    def _provider_requirements(self) -> OutboundEmailConfig:
        if self.provider == "smtp" and not self.smtp_host:
            raise ValueError("smtp provider requires smtp_host")
        if self.provider == "ses" and not self.aws_region:
            raise ValueError("ses provider requires aws_region")
        return self


class OutboundEmailManifestV1(_EmailModel):
    """Top-level ``keeper-email.v1`` manifest."""

    email_schema: Literal["keeper-email.v1"] = Field(default=EMAIL_FAMILY, alias="schema")
    name: NonEmptyString
    version: str = "1"
    manager: str = "keeper_manifest"
    configs: list[OutboundEmailConfig] = Field(default_factory=lambda: list())

    @model_validator(mode="after")
    def _refs_are_unique(self) -> OutboundEmailManifestV1:
        dup_uid_refs = _duplicates([c.uid_ref for c in self.configs])
        if dup_uid_refs:
            raise ValueError(f"duplicate uid_ref values: {sorted(set(dup_uid_refs))}")
        dup_names = _duplicates([c.name for c in self.configs])
        if dup_names:
            raise ValueError(f"duplicate email config names: {sorted(set(dup_names))}")
        return self

    def iter_uid_refs(self) -> list[tuple[str, str]]:
        return [(config.uid_ref, "email_config") for config in self.configs]


def load_email_manifest(document: dict[str, Any]) -> OutboundEmailManifestV1:
    """Parse + validate a ``keeper-email.v1`` document into a typed manifest."""
    schema = document.get("schema")
    if schema != EMAIL_FAMILY:
        raise SchemaError(
            reason=f"expected {EMAIL_FAMILY!r}, got {schema!r}",
            next_action="set schema: keeper-email.v1 on the manifest",
        )
    try:
        return OutboundEmailManifestV1.model_validate(document)
    except ValidationError as exc:
        raise SchemaError(
            reason=str(exc),
            next_action="fix fields to match keeper-email.v1 typed rules",
        ) from exc


__all__ = [
    "EMAIL_FAMILY",
    "EmailProvider",
    "OutboundEmailConfig",
    "OutboundEmailManifestV1",
    "load_email_manifest",
]
