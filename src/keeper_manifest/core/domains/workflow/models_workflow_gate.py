"""Keeper PAM Workflow Gate models - workflow-gate.v1.

WorkflowGate is Keeper's native approval workflow engine (Commander v17.2.14+).
Distinct from external ticket gates (Jira/ServiceNow) - these are Keeper-internal
approval chains attached to PAM configurations.

Note: ``keeper_manifest.core.models_workflow`` is reserved for ``keeper-workflow.v1``
(PAM workflow uid_ref graphs). This module is ``workflow-gate.v1`` (declarative
approval chain manifest).
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, model_validator


class WorkflowApprovalType(StrEnum):
    any_approver = "any_approver"  # any one approver from list suffices
    all_approvers = "all_approvers"  # all approvers must approve (sequential)
    majority = "majority"  # majority vote
    auto = "auto"  # no approval (auto-grant, audit only)


class WorkflowNotifyChannel(StrEnum):
    email = "email"
    push = "push"  # Keeper app push notification
    both = "both"


class WorkflowApprover(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=1, description="Keeper user email of the approver")


class WorkflowStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1)
    approvers: list[WorkflowApprover] = Field(default_factory=lambda: list())
    approval_type: WorkflowApprovalType = WorkflowApprovalType.any_approver

    @model_validator(mode="after")
    def _non_auto_step_requires_approver(self) -> WorkflowStep:
        if self.approval_type != WorkflowApprovalType.auto and not self.approvers:
            raise ValueError(
                "workflow step with approval_type != 'auto' must declare at least one approver"
            )
        return self


class WorkflowTrigger(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pam_configuration_uid_ref: str = Field(
        ...,
        min_length=1,
        description="uid_ref of the pam_configuration this workflow guards",
    )
    require_justification: bool = Field(True)
    max_session_minutes: int = Field(
        60,
        ge=5,
        le=1440,
        description="Maximum session duration after approval",
    )


class WorkflowGate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    uid_ref: str | None = Field(
        None,
        min_length=1,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$",
    )
    name: str = Field(..., min_length=1)
    description: str | None = None
    trigger: WorkflowTrigger
    steps: list[WorkflowStep] = Field(
        default_factory=list,
        description=(
            "Single PAM approval gate step (or empty list / explicit approval_type=auto step for "
            "audit-only behavior)."
        ),
    )

    @model_validator(mode="after")
    def _at_most_one_step(self) -> WorkflowGate:
        if len(self.steps) > 1:
            raise ValueError(
                "workflow-gate.v1 supports at most one approval step because Keeper Commander PAM "
                "workflows enforce a single flat approval pool"
            )
        return self


class WorkflowGateManifestV1(BaseModel):
    """Root model for a workflow-gate.v1 manifest."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    schema_: str = Field(
        "workflow-gate.v1",
        validation_alias=AliasChoices("schema", "family"),
        serialization_alias="schema",
    )
    name: str
    version: str = "1"
    manager: str = "keeper_manifest"
    workflows: list[WorkflowGate] = Field(default_factory=lambda: list())

    @model_validator(mode="after")
    def _unique_uid_refs(self) -> WorkflowGateManifestV1:
        seen: set[str] = set()
        dups: set[str] = set()
        for wf in self.workflows:
            if wf.uid_ref is not None:
                if wf.uid_ref in seen:
                    dups.add(wf.uid_ref)
                seen.add(wf.uid_ref)
        if dups:
            raise ValueError(f"duplicate workflow uid_ref values: {sorted(dups)}")
        return self


WORKFLOW_GATE_FAMILY: str = "workflow-gate.v1"

__all__ = [
    "WORKFLOW_GATE_FAMILY",
    "WorkflowApprovalType",
    "WorkflowApprover",
    "WorkflowGate",
    "WorkflowGateManifestV1",
    "WorkflowNotifyChannel",
    "WorkflowStep",
    "WorkflowTrigger",
]
