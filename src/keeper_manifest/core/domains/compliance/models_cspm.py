"""CSPM remediation bridge models - cspm-remediation.v1.

Maps Cloud Security Posture Management findings to Keeper Manifest remediation actions
and wires directly to Commander 18.1.9 ``pam cnapp`` (KC-1290) + Keeper Encrypter.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

from keeper_manifest.core.credential_refs import (
    CNAPP_SECRET_ENV_ALLOWLIST,
    CNAPP_SECRET_ENV_PATTERN,
    validate_allowed_env_var,
)


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CspmSource(StrEnum):
    wiz = "wiz"
    orca = "orca"
    lacework = "lacework"
    generic = "generic"  # any webhook with standard fields


class CspmSeverity(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    informational = "informational"


class RemediationAction(StrEnum):
    add_pam_gateway = "add_pam_gateway"  # add PAM gateway to unprotected resource
    enforce_rotation = "enforce_rotation"  # add rotation policy to stale credentials
    add_to_manifest = "add_to_manifest"  # adopt resource into Keeper Manifest manifest
    create_jit_policy = "create_jit_policy"  # replace standing access with JIT
    alert_only = "alert_only"  # no auto-remediation, just log
    # Native Commander 18.1.9 `pam cnapp queue remediate --action` verbs (KC-1290)
    rotate_credentials = "rotate_credentials"
    manage_access = "manage_access"
    jit_access = "jit_access"
    remove_standing_privilege = "remove_standing_privilege"


class CnappActionType(StrEnum):
    """Native Commander 18.1.9 ``pam cnapp queue remediate --action`` verbs."""

    rotate_credentials = "rotate_credentials"
    manage_access = "manage_access"
    jit_access = "jit_access"
    remove_standing_privilege = "remove_standing_privilege"


class CnappQueueRemediationItem(_StrictModel):
    """One CNAPP queue remediation entry wired to ``pam cnapp queue associate/remediate``."""

    queue_id: int = Field(..., ge=1, description="CNAPP queue item ID from `pam cnapp queue list`")
    record_uid_ref: str | None = Field(
        default=None,
        description="Vault record UID or uid_ref to associate (`pam cnapp queue associate`)",
    )
    action: CnappActionType = Field(
        default=CnappActionType.rotate_credentials,
        description="Remediation action dispatched to the PAM gateway",
    )
    resource_ref: str | None = Field(
        default=None,
        description="Optional resource reference UID for the action",
    )
    pwd_complexity: str | None = Field(
        default=None,
        description="Optional password complexity JSON for rotate_credentials",
    )
    controller_uid: str | None = Field(
        default=None,
        description="Optional gateway UID override",
    )
    group_name: str | None = Field(
        default=None,
        description="Optional group name (remove_standing_privilege only)",
    )


class CnappConfig(_StrictModel):
    """Commander 18.1.9 ``pam cnapp config`` + Keeper Encrypter configuration (KC-1290)."""

    uid_ref: str | None = Field(
        default=None,
        description="Optional stable manifest uid_ref for this CNAPP configuration",
    )
    network_uid: str = Field(
        ...,
        min_length=1,
        description="PAM Network configuration record UID (base64url) for `pam cnapp`",
    )
    provider: CspmSource = Field(
        default=CspmSource.wiz,
        description="CNAPP provider keyword (Commander 18.1.9 supports 'wiz')",
    )
    client_id: str | None = Field(
        default=None,
        description="Provider OAuth client ID",
    )
    client_secret: str | None = Field(
        default=None,
        description="Provider OAuth client secret or keeper:// reference",
    )
    client_secret_env: str | None = Field(
        default="KEEPER_CNAPP_CLIENT_SECRET",
        description="Environment variable holding the provider OAuth client secret",
    )

    @field_validator("client_secret_env")
    @classmethod
    def _validate_client_secret_env(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return value
        try:
            return validate_allowed_env_var(
                value,
                allowed_exact=CNAPP_SECRET_ENV_ALLOWLIST,
                allowed_pattern=CNAPP_SECRET_ENV_PATTERN,
                require_allowlist=True,
                label="client_secret_env",
            )
        except Exception as exc:
            raise ValueError(str(exc)) from exc

    api_endpoint_url: str | None = Field(
        default=None,
        description="Provider GraphQL / API endpoint URL",
    )
    auth_endpoint_url: str | None = Field(
        default=None,
        description="Optional custom OAuth token endpoint URL",
    )
    cnapp_config_record_uid: str | None = Field(
        default=None,
        description=(
            "Vault record UID holding the Keeper Encrypter AES-256 key "
            "(field label 'Encryption Key')"
        ),
    )
    encrypter_url: str | None = Field(
        default=None,
        description=(
            "Keeper Encrypter base URL (`--encrypter-url`) to auto-generate and "
            "upload the AES-256 key when cnapp_config_record_uid is omitted"
        ),
    )
    queue_items: list[CnappQueueRemediationItem] = Field(
        default_factory=list,
        description="Optional queue items to associate and remediate via `pam cnapp queue`",
    )


class CspmFindingRule(_StrictModel):
    """Maps a CSPM finding type to a Keeper Manifest remediation action."""

    finding_type: str = Field(
        ...,
        description=("CSPM finding type string, e.g. 'EXPOSED_VM', 'OVERPRIVILEGED_ROLE'"),
    )
    min_severity: CspmSeverity = CspmSeverity.high
    action: RemediationAction = RemediationAction.alert_only
    target_manifest: str | None = Field(
        None,
        description="Keeper Manifest manifest path to update for add_pam_gateway / add_to_manifest",
    )
    auto_approve: bool = Field(
        False,
        description="Auto-apply remediation without human review (use with caution)",
    )
    create_pr: bool = Field(
        True,
        description="Open a GitHub PR with the remediation manifest",
    )


class CspmWebhookConfig(_StrictModel):
    """Legacy webhook receiver configuration (deprecated in favor of ``cnapp`` + Keeper Encrypter)."""

    source: CspmSource = CspmSource.generic
    listen_port: int = Field(8087, ge=1024, le=65535)
    secret_env_var: str = Field(
        "CSPM_WEBHOOK_SECRET",
        description="Deprecated: use `cnapp.cnapp_config_record_uid` (Keeper Encrypter) instead",
    )
    finding_rules: list[CspmFindingRule] = Field(default_factory=lambda: list())


class CspmRemediationManifestV1(_StrictModel):
    """Root model for a cspm-remediation.v1 manifest."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    schema_: str = Field("cspm-remediation.v1", alias="schema")
    name: str
    version: str = "1"
    manager: str = "keeper_manifest"
    cnapp: CnappConfig | None = Field(
        default=None,
        description="Native Commander 18.1.9 `pam cnapp` + Keeper Encrypter configuration (KC-1290)",
    )
    webhook: CspmWebhookConfig = Field(default_factory=lambda: CspmWebhookConfig())  # type: ignore[call-arg]
