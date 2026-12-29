"""Compliance bundle manifest models - compliance-bundle.v1.

Declares which Keeper Manifest reports map to which compliance controls,
enabling automated evidence collection for FedRAMP High, SOC2, ISO27001.

This family is evidence-generation-only today. Commander can generate the
underlying reports, but there is no Commander verb that applies compliance
policy state or owns attestation records on behalf of this schema.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class ComplianceFramework(StrEnum):
    fedramp_high = "fedramp-high"
    fedramp_moderate = "fedramp-moderate"
    soc2_type2 = "soc2-type2"
    iso27001 = "iso27001"
    nist_csf = "nist-csf"


class ReportType(StrEnum):
    password_report = "password-report"  # nosec B105
    compliance_report = "compliance-report"
    risk_report = "risk-report"
    security_audit = "security-audit"
    security_audit_report = "security-audit-report"


class ControlMapping(BaseModel):
    model_config = ConfigDict(extra="forbid")

    control_id: str = Field(
        ...,
        description="Control identifier, e.g. 'AC-2', 'CC6.1', 'A.9.2.3'",
    )
    description: str = Field(
        ...,
        description="Human-readable control description",
    )
    report: ReportType
    report_args: list[str] = Field(
        default_factory=list,
        description="Extra flags passed to keeper-manifest report, e.g. ['--sanitize-uids']",
    )
    evidence_file: str = Field(
        ...,
        description=("Output filename for this control's evidence, e.g. 'ac-2-account-mgmt.json'"),
    )
    attestation_record_uid_ref: str | None = Field(
        None,
        description=(
            "Optional attestation record uid_ref that should reference this evidence. "
            "Commander apply records this as a planned reference only; vault writes are "
            "not implemented for compliance-bundle.v1."
        ),
    )


class AttestationRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    uid_ref: str
    title: str
    record_type: str = Field(
        "keeper_compliance_attestation",
        description="Keeper record type to use once attestation vault writes are supported",
    )
    evidence_files: list[str] = Field(default_factory=lambda: list())
    notes: str | None = None


class ComplianceBundleState(BaseModel):
    model_config = ConfigDict(extra="forbid")

    last_generated_at: str | None = Field(
        None,
        description="ISO 8601 timestamp from the last external evidence generation run",
    )


class ComplianceBundleScope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    manifest_paths: list[str] = Field(
        default_factory=list,
        description="Keeper Manifest manifest files in scope for this compliance bundle",
    )
    node: str | None = Field(
        None,
        description="Keeper node UID to scope compliance reports to",
    )


class ComplianceBundleManifestV1(BaseModel):
    """Root model for a compliance-bundle.v1 manifest."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    schema_: str = Field("compliance-bundle.v1", alias="schema")
    name: str
    version: str = "1"
    manager: str = "keeper_manifest"
    frameworks: list[ComplianceFramework] = Field(default_factory=lambda: list())
    scope: ComplianceBundleScope = Field(default_factory=lambda: ComplianceBundleScope())  # type: ignore[call-arg]
    controls: list[ControlMapping] = Field(default_factory=lambda: list())
    attestation_records: list[AttestationRecord] = Field(
        default_factory=list,
        description=(
            "Vault record references that should attest generated evidence. "
            "Planned only until Commander exposes a safe compliance attestation write path."
        ),
    )
    output_dir: str = Field(
        "compliance-evidence/",
        description="Directory to write evidence files",
    )
    state: ComplianceBundleState = Field(
        default_factory=lambda: ComplianceBundleState(),  # type: ignore[call-arg]
        description="Externally maintained evidence generation state",
    )
