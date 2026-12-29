"""Device approval manifest models - device-approval.v1.

Declares enterprise device approval policies backed by
``enterprise/approve_user_devices`` (Commander 17.2.x+).

Enables GitOps-style zero-touch device onboarding: declare which user emails
should have their pending Keeper device requests auto-approved on manifest
apply, without manual Admin Console intervention.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

DEVICE_APPROVAL_FAMILY = "device-approval.v1"


class DeviceApprovalEntry(BaseModel):
    """Single device-approval declaration for one user."""

    model_config = ConfigDict(extra="forbid")

    uid_ref: str = Field(
        ...,
        description="Logical identifier for this approval entry",
    )
    email: str = Field(
        ...,
        description="Enterprise user email whose pending device requests to approve",
    )
    device_id: str | None = Field(
        None,
        description=(
            "Optional encrypted_device_token prefix (base64). "
            "If None, all pending devices for this user are approved."
        ),
    )
    note: str | None = Field(
        None,
        description="Human-readable note explaining the auto-approval rationale",
    )


class DeviceApprovalManifestV1(BaseModel):
    """Root model for a device-approval.v1 manifest."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    schema_: str = Field(DEVICE_APPROVAL_FAMILY, alias="schema")
    name: str
    version: str = "1"
    manager: str = "keeper_manifest"
    approvals: list[DeviceApprovalEntry] = Field(default_factory=lambda: list())


__all__ = [
    "DEVICE_APPROVAL_FAMILY",
    "DeviceApprovalEntry",
    "DeviceApprovalManifestV1",
]
