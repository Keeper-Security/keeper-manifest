"""Pydantic contracts for the WebUI API."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class CommandResult(BaseModel):
    """Outcome of a single ``keeper-manifest`` subprocess invocation."""

    command: list[str]
    exit_code: int
    stdout: str
    stderr: str
    data: Any | None = None
    duration_ms: int
    cached: bool = False


class RunRequest(BaseModel):
    """Common fields for action endpoints."""

    manifest: str = Field(..., description="Repo-relative manifest path")
    provider: str = "mock"
    folder_uid: str | None = None
    allow_delete: bool = False


class ApplyRequest(RunRequest):
    """Apply/import endpoint payload with explicit acknowledgement."""

    dry_run: bool = True
    ack: str | None = None


class ReportRequest(BaseModel):
    kind: str = Field(..., pattern="^[a-z][a-z0-9-]+$")
    provider: str = "commander"
    sanitize_uids: bool = True
    quiet: bool = False
    node: str | None = None
    rebuild: bool = False
    record_details: bool = False


class ValidateRequest(RunRequest):
    online: bool = False
    emit_canonical: bool = False


class ManifestWriteRequest(BaseModel):
    path: str
    content: str = Field(..., max_length=1_048_576)


class MigrateScanRequest(BaseModel):
    path: str
    min_confidence: float = 0.6
    ignore: list[str] = Field(default_factory=list)
    file_type: str | None = None
    format: str = "json"


class MigratePlanRequest(BaseModel):
    path: str
    output_dir: str = "./ksm-migration"
    app_name: str = "my-app"
    min_confidence: float = 0.6
    vault_folder: str = "ksm-migrated"
    ignore: list[str] = Field(default_factory=list)
    allow_wide_scan: bool = False


class MigrateApplyRequest(BaseModel):
    """Migrate apply — dry-run by default; live needs ``ack == "I understand"``."""

    plan_dir: str
    backup: bool = True
    dry_run: bool = True
    ack: str | None = None


class MigrateInjectSdkRequest(BaseModel):
    path: str
    language: str = "python"


class CliExecuteRequest(BaseModel):
    command: str = Field(..., max_length=10000)
    provider: str = "commander"
    folder_uid: str | None = None


class MigrateBridgeRequest(BaseModel):
    source: str
    output_dir: str = "./ksm-migration"
    region: str | None = None
    path_prefix: str = "/"
    vault_url: str | None = None
    vault_token: str | None = None
    vault_path: str | None = None
    vault_name: str | None = None
    azure_vault_url: str | None = None
    gcp_project: str | None = None
    path: str | None = None
