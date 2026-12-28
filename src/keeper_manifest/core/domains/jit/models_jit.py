"""JIT (Just-In-Time) / Ephemeral Access manifest models - jit-access.v1."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class JitApprovalMode(StrEnum):
    auto = "auto"  # no approval needed
    single = "single"  # one approver required
    dual = "dual"  # two approvers required (4-eyes)
    ticket = "ticket"  # ticket system gate (Jira/ServiceNow)


class JitAccessWindow(BaseModel):
    model_config = ConfigDict(extra="forbid")
    duration_minutes: int = Field(
        60,
        ge=1,
        le=1440,
        description="Access window in minutes (1 min - 24 h)",
    )
    max_extensions: int = Field(
        0,
        ge=0,
        description="Number of times window can be extended (0 = no extension)",
    )
    extension_minutes: int = Field(
        0,
        ge=0,
        description="Minutes added per extension",
    )


class JitApprovalGate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: JitApprovalMode = JitApprovalMode.auto
    approvers: list[str] = Field(
        default_factory=list,
        description="Keeper user emails who can approve",
    )
    ticket_system: str | None = Field(
        None,
        description="'jira' or 'servicenow' - required when mode=ticket",
    )
    ticket_field: str | None = Field(
        None,
        description="Field name to verify on the ticket (e.g. 'status')",
    )
    ticket_value: str | None = Field(
        None,
        description="Required field value (e.g. 'Approved')",
    )


class JitResource(BaseModel):
    model_config = ConfigDict(extra="forbid")

    uid_ref: str = Field(..., description="Keeper Manifest uid_ref of the PAM resource to grant")
    role: str = Field("read", description="Access role: read | admin | custom")
    justification_required: bool = Field(
        True,
        description="Require requestor to supply a justification string",
    )
    approval_required: bool | None = None
    principal: str | None = None
    username: str | None = None
    user: str | None = None
    requester: str | None = None
    pam_config_uid: str | None = None
    pam_config_uid_ref: str | None = None
    pam_configuration_uid_ref: str | None = None
    save_record: bool | str | None = None
    display_name: str | None = None
    domain: str | None = None
    folder_uid: str | None = None
    gateway: str | None = None
    rotation_on_revoke: bool | None = None
    rotation_record_uid: str | None = None
    pam_user_record_uid: str | None = None


class RotationOnRelease(BaseModel):
    """Cross-link to a rotation-policy.v1 manifest triggered on JIT access release.

    Preview-gated: the runtime Commander hook that fires rotation on release is not
    confirmed in the current platform floor. validate + plan ship; apply is blocked
    until Commander exposes the verb.
    """

    model_config = ConfigDict(extra="forbid")

    policy_ref: str = Field(
        ...,
        pattern=r"^rotation-policy\.v1/.+",
        description="Reference to a rotation-policy.v1 manifest in the same plan.",
    )
    deferred_seconds: int = Field(
        0,
        ge=0,
        description="Delay in seconds between JIT release and rotation trigger (0 = immediate).",
    )


class JitPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    description: str | None = None
    resources: list[JitResource] = Field(default_factory=lambda: list())
    window: JitAccessWindow = Field(default_factory=lambda: JitAccessWindow())  # type: ignore[call-arg]
    approval: JitApprovalGate = Field(default_factory=lambda: JitApprovalGate())  # type: ignore[call-arg]
    audit_log: bool = Field(True, description="Write access events to Keeper audit log")
    auto_revoke: bool = Field(
        True,
        description="Auto-revoke access when window expires (requires Keeper JIT platform support)",
    )
    rotation_on_release: RotationOnRelease | None = Field(
        None,
        description=(
            "Optional rotation trigger on JIT access release. "
            "The referenced rotation-policy.v1 must be present in the same plan. "
            "Preview-gated: apply path requires Commander runtime hook confirmation."
        ),
    )
    approval_required: bool | None = None
    principal: str | None = None
    username: str | None = None
    user: str | None = None
    requester: str | None = None
    pam_config_uid: str | None = None
    pam_config_uid_ref: str | None = None
    pam_configuration_uid_ref: str | None = None
    save_record: bool | str | None = None
    display_name: str | None = None
    domain: str | None = None
    folder_uid: str | None = None
    gateway: str | None = None
    rotation_on_revoke: bool | None = None
    rotation_record_uid: str | None = None
    pam_user_record_uid: str | None = None


class JitManifestV1(BaseModel):
    """Root model for a jit-access.v1 manifest."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    schema_: str = Field("jit-access.v1", alias="schema")
    name: str
    version: str = "1"
    manager: str = "keeper_manifest"
    policies: list[JitPolicy] = Field(default_factory=lambda: list())


def load_jit_manifest(document: dict[str, Any]) -> JitManifestV1:
    """Typed load for ``jit-access.v1`` documents (schema already validated)."""
    from keeper_manifest.core.errors import SchemaError

    try:
        return JitManifestV1.model_validate(document)
    except (ValueError, TypeError) as exc:
        raise SchemaError(
            reason=f"typed validation failed: {exc}",
            next_action="fix the reported fields",
        ) from exc
