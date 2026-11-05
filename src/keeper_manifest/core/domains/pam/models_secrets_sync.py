"""Typed models for ``keeper-secrets-sync.v1`` manifests.

Universal Secrets Sync (USS) declarative configs. Each entry attaches a
``universal_sync`` configuration to a PAM cloud configuration record (the
"network": ``pamAwsConfiguration`` / ``pamAzureConfiguration`` /
``pamGcpConfiguration``) and drives Commander ``pam universal-sync-config``.
See ``docs/capabilities/UNIVERSAL_SECRETS_SYNC_FINDINGS.md``.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal, TypeAlias

from pydantic import (
    AliasChoices,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    model_validator,
)

from keeper_manifest.core.errors import SchemaError

SECRETS_SYNC_FAMILY: Literal["keeper-secrets-sync.v1"] = "keeper-secrets-sync.v1"

UidRef: TypeAlias = Annotated[
    str,
    StringConstraints(min_length=1, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"),
]
NonEmptyString: TypeAlias = Annotated[str, StringConstraints(min_length=1)]


class _SecretsSyncModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid", str_strip_whitespace=True)


class SecretsSyncConfig(_SecretsSyncModel):
    """One Universal Secrets Sync configuration bound to a PAM cloud network."""

    uid_ref: UidRef
    network_uid_ref: UidRef | None = None
    network_uid: NonEmptyString | None = None
    enabled: bool = True
    dry_run: bool = False
    folders: list[NonEmptyString] = Field(default_factory=lambda: list())
    sync_identity_uid: NonEmptyString | None = None
    vault_name: NonEmptyString | None = None
    object_storage_bucket: NonEmptyString | None = None
    run_after_apply: bool = False

    @model_validator(mode="after")
    def _network_is_declared(self) -> SecretsSyncConfig:
        if self.network_uid in (None, "") and self.network_uid_ref in (None, ""):
            raise ValueError(
                "secrets-sync config requires network_uid_ref or network_uid "
                "(the pamAws/Azure/Gcp configuration record)"
            )
        return self


class SecretsSyncManifestV1(_SecretsSyncModel):
    """Top-level ``keeper-secrets-sync.v1`` manifest."""

    secrets_sync_schema: Literal["keeper-secrets-sync.v1"] = Field(
        default=SECRETS_SYNC_FAMILY,
        alias="schema",
    )
    name: NonEmptyString | None = None
    sync_configs: list[SecretsSyncConfig] = Field(
        default_factory=lambda: list(),
        validation_alias=AliasChoices("sync_configs", "configs"),
    )

    @model_validator(mode="after")
    def _refs_are_unique(self) -> SecretsSyncManifestV1:
        seen: set[str] = set()
        duplicates: list[str] = []
        for uid_ref, _kind in self.iter_uid_refs():
            if uid_ref in seen:
                duplicates.append(uid_ref)
            seen.add(uid_ref)
        if duplicates:
            raise ValueError(f"duplicate uid_ref values: {sorted(set(duplicates))}")
        return self

    def iter_uid_refs(self) -> list[tuple[str, str]]:
        return [(config.uid_ref, "secrets_sync_config") for config in self.sync_configs]


def load_secrets_sync_manifest(document: dict[str, Any]) -> SecretsSyncManifestV1:
    """Validate with JSON Schema, then parse as ``SecretsSyncManifestV1``."""
    from keeper_manifest.core.schema import validate_manifest

    family = validate_manifest(document)
    if family != SECRETS_SYNC_FAMILY:
        raise SchemaError(
            reason=f"expected {SECRETS_SYNC_FAMILY!r}, got {family!r}",
            next_action="set schema: keeper-secrets-sync.v1 on the manifest",
        )
    try:
        return SecretsSyncManifestV1.model_validate(document)
    except ValidationError as exc:
        raise SchemaError(
            reason=str(exc),
            next_action="fix fields to match keeper-secrets-sync.v1 typed rules",
        ) from exc
    except (ValueError, TypeError) as exc:
        raise SchemaError(
            reason=str(exc),
            next_action="fix fields to match keeper-secrets-sync.v1 typed rules",
        ) from exc


__all__ = [
    "SECRETS_SYNC_FAMILY",
    "SecretsSyncConfig",
    "SecretsSyncManifestV1",
    "load_secrets_sync_manifest",
]
