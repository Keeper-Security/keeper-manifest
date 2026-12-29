"""Typed models for ``keeper-ksm.v1`` manifests.

W6a shipped schema validation, typed load, graph, and field-level diff. KSM
app create is wired for mock and Commander providers; tokens, record shares,
and config outputs remain offline-only.
"""

from __future__ import annotations

from collections import Counter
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

KSM_FAMILY: Literal["keeper-ksm.v1"] = "keeper-ksm.v1"

UidRef: TypeAlias = Annotated[
    str,
    StringConstraints(min_length=1, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"),
]
AppRef: TypeAlias = Annotated[
    str,
    StringConstraints(pattern=r"^keeper-ksm:apps:[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"),
]
# A reference may end in a raw Keeper UID, and those can start with - or _.
RecordRef: TypeAlias = Annotated[
    str,
    StringConstraints(pattern=r"^keeper-vault:records:[A-Za-z0-9_-][A-Za-z0-9_.:-]{0,127}$"),
]
SharedFolderRef: TypeAlias = Annotated[
    str,
    StringConstraints(
        pattern=r"^(keeper-vault-sharing:shared_folders|keeper-vault:shared[-_]folders):"
        r"[A-Za-z0-9_-][A-Za-z0-9_.:-]{0,127}$"
    ),
]
SecretRef: TypeAlias = RecordRef | SharedFolderRef
NonEmptyString: TypeAlias = Annotated[str, StringConstraints(min_length=1)]


class _KsmModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid", str_strip_whitespace=True)


class KsmApp(_KsmModel):
    """One KSM application."""

    uid_ref: UidRef
    name: NonEmptyString
    owner_user_uid_ref: str | None = None
    scopes: list[NonEmptyString] = Field(default_factory=lambda: list())
    allowed_ips: list[NonEmptyString] = Field(default_factory=lambda: list())


class KsmToken(_KsmModel):
    """One KSM client token request."""

    uid_ref: UidRef
    name: NonEmptyString
    app_uid_ref: AppRef
    one_time: bool = True
    expiry: NonEmptyString | None = None


class KsmClient(_KsmModel):
    """One KSM client-device registration request."""

    uid_ref: UidRef
    app_uid_ref: AppRef
    name: NonEmptyString | None = None
    allowed_ips: list[NonEmptyString] = Field(default_factory=lambda: list())
    count: int = Field(default=1, ge=1)
    unlock_ip: bool = False
    first_access_expires_in_min: int = Field(default=60, ge=1, le=1440)
    access_expires_in_min: int | None = Field(default=None, ge=1)
    config_init: NonEmptyString | None = None
    client_type: int = Field(default=1, ge=1)


class KsmRecordShare(_KsmModel):
    """One vault secret/share binding to a KSM application."""

    app_uid_ref: AppRef
    record_uid_ref: RecordRef | None = None
    secret_uid_ref: SecretRef | None = None
    shared_folder_uid_ref: SharedFolderRef | None = None
    editable: bool = False

    @model_validator(mode="after")
    def _exactly_one_secret_ref(self) -> KsmRecordShare:
        refs = [
            self.record_uid_ref,
            self.secret_uid_ref,
            self.shared_folder_uid_ref,
        ]
        if sum(ref is not None for ref in refs) != 1:
            raise ValueError(
                "record_shares[] must set exactly one of record_uid_ref, "
                "secret_uid_ref, or shared_folder_uid_ref"
            )
        return self

    @property
    def share_secret_ref(self) -> str:
        """Return the Commander ``--secret`` reference for this share."""
        return str(self.record_uid_ref or self.secret_uid_ref or self.shared_folder_uid_ref)


class KsmConfigOutput(_KsmModel):
    """One redeemed KSM config output target."""

    app_uid_ref: AppRef
    format: Literal["json", "base64"]
    output_path: NonEmptyString


class KsmManifestV1(_KsmModel):
    """Top-level ``keeper-ksm.v1`` manifest."""

    ksm_schema: Literal["keeper-ksm.v1"] = Field(default=KSM_FAMILY, alias="schema")
    target_mc: str | int | None = None
    metadata: dict[str, Any] = Field(default_factory=lambda: dict())
    apps: list[KsmApp] = Field(default_factory=lambda: list())
    tokens: list[KsmToken] = Field(default_factory=lambda: list())
    clients: list[KsmClient] = Field(default_factory=lambda: list())
    record_shares: list[KsmRecordShare] = Field(default_factory=lambda: list())
    config_outputs: list[KsmConfigOutput] = Field(default_factory=lambda: list())

    @model_validator(mode="after")
    def _identity_keys_are_unique(self) -> KsmManifestV1:
        seen_refs: dict[str, str] = {}
        dup_refs: list[str] = []
        for uid_ref, kind in self.iter_uid_refs():
            if uid_ref in seen_refs:
                dup_refs.append(uid_ref)
            seen_refs[uid_ref] = kind
        if dup_refs:
            raise ValueError(f"duplicate uid_ref values: {sorted(set(dup_refs))}")

        dup_app_names = _duplicates([app.name.casefold() for app in self.apps])
        if dup_app_names:
            raise ValueError(f"duplicate application name values: {sorted(set(dup_app_names))}")

        client_keys = [
            (client.app_uid_ref, client.name.casefold()) for client in self.clients if client.name
        ]
        dup_clients = sorted(key for key, count in Counter(client_keys).items() if count > 1)
        if dup_clients:
            raise ValueError(f"duplicate client (app_uid_ref, name) values: {dup_clients}")

        share_keys = [share_key(share) for share in self.record_shares]
        dup_shares = _duplicates(share_keys)
        if dup_shares:
            raise ValueError(f"duplicate record_shares bindings: {dup_shares}")

        output_keys = [config_output_key(output) for output in self.config_outputs]
        dup_outputs = _duplicates(output_keys)
        if dup_outputs:
            raise ValueError(f"duplicate config_outputs targets: {dup_outputs}")

        return self

    def iter_uid_refs(self) -> list[tuple[str, str]]:
        """Return ``(uid_ref, kind)`` for KSM objects with first-class identity."""
        refs: list[tuple[str, str]] = []
        refs.extend((app.uid_ref, "ksm_app") for app in self.apps)
        refs.extend((token.uid_ref, "ksm_token") for token in self.tokens)
        refs.extend((client.uid_ref, "ksm_client") for client in self.clients)
        return refs


def share_key(share: KsmRecordShare) -> str:
    """Stable synthetic key for a secret-share binding."""
    return f"{share.app_uid_ref}|{share.share_secret_ref}"


def config_output_key(output: KsmConfigOutput) -> str:
    """Stable synthetic key for a config-output target."""
    return f"{output.app_uid_ref}|{output.output_path}"


def load_ksm_manifest(document: dict[str, object]) -> KsmManifestV1:
    """Validate with JSON Schema + semantic rules, then parse as ``KsmManifestV1``."""
    from keeper_manifest.core.schema import validate_manifest

    family = validate_manifest(document)
    if family != KSM_FAMILY:
        raise SchemaError(
            reason=f"expected {KSM_FAMILY!r}, got {family!r}",
            next_action="set schema: keeper-ksm.v1 on the manifest",
        )
    try:
        return KsmManifestV1.model_validate(document)
    except ValidationError as exc:
        raise SchemaError(
            reason=str(exc),
            next_action="fix fields to match keeper-ksm.v1 typed rules",
        ) from exc
    except (ValueError, TypeError) as exc:
        raise SchemaError(
            reason=str(exc),
            next_action="fix fields to match keeper-ksm.v1 typed rules",
        ) from exc


__all__ = [
    "KSM_FAMILY",
    "KsmApp",
    "KsmClient",
    "KsmConfigOutput",
    "KsmManifestV1",
    "KsmRecordShare",
    "KsmToken",
    "SecretRef",
    "SharedFolderRef",
    "config_output_key",
    "load_ksm_manifest",
    "share_key",
]
