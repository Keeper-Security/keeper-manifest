"""Migration helper routes for the WebUI app."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException

from keeper_manifest_webui import server as srv
from keeper_manifest_webui.models import (
    CommandResult,
    MigrateApplyRequest,
    MigrateBridgeRequest,
    MigrateInjectSdkRequest,
    MigratePlanRequest,
    MigrateScanRequest,
)


def _option_value(value: str, *, field: str) -> str:
    """Validate a request field before it is appended to a CLI argv as an operand.

    No shell is involved, but an operand beginning with `-` is parsed as a *flag* by
    the child. That let a request smuggle switches into `migrate from-*` -- notably
    `--allow-plaintext-output`, which flips the fail-closed gate that keeps secret
    values from being materialized without an explicit operator opt-in.
    """
    candidate = value.strip()
    if not candidate:
        raise HTTPException(status_code=400, detail=f"{field} must not be empty")
    if candidate.startswith("-"):
        raise HTTPException(
            status_code=400,
            detail=f"{field} must not begin with '-' (option injection guard)",
        )
    if any(ord(ch) < 32 for ch in candidate):
        raise HTTPException(status_code=400, detail=f"{field} must not contain control characters")
    return candidate


def register_migrate_routes(app: FastAPI, auth: list[Any]) -> None:
    @app.post("/api/migrate/scan", dependencies=auth)
    def migrate_scan(req: MigrateScanRequest) -> CommandResult:
        """Run keeper-manifest migrate scan --json and return structured findings."""
        scan_path = srv._resolve_workspace_dir(
            req.path, missing_detail=f"path not found: {req.path}"
        )

        args = [
            "migrate",
            "scan",
            str(scan_path),
            "--json",
            "--min-confidence",
            str(req.min_confidence),
        ]
        for pattern in req.ignore:
            args += ["--ignore", pattern]
        if req.file_type:
            args += ["--type", req.file_type]
        if req.format == "sarif":
            args = [arg for arg in args if arg != "--json"]
            args += ["--format", "sarif"]

        result = srv._run_keeper_manifest(args, timeout=srv._timeout_for("scan"))
        # migrate scan can use exit 2 to signal critical findings; for the UI,
        # findings are data rather than an HTTP-level failure.
        if result.exit_code == 2:
            result = result.model_copy(update={"exit_code": 0})
        return result

    @app.post("/api/migrate/plan", dependencies=auth)
    def migrate_plan(req: MigratePlanRequest) -> CommandResult:
        """Run keeper-manifest migrate plan and return the plan output."""
        scan_path = srv._resolve_workspace_dir(
            req.path, missing_detail=f"path not found: {req.path}"
        )

        output_dir = srv._resolve_workspace_dir(
            req.output_dir,
            must_exist=False,
            escape_detail="output_dir must be within workspace",
        )

        args = [
            "migrate",
            "plan",
            str(scan_path),
            "--output",
            str(output_dir),
            "--app-name",
            req.app_name,
            "--vault-folder",
            req.vault_folder,
            "--min-confidence",
            str(req.min_confidence),
            "--json",
        ]
        for pattern in req.ignore:
            args += ["--ignore", pattern]
        if req.allow_wide_scan:
            args.append("--allow-wide-scan")
        return srv._run_keeper_manifest(args, timeout=srv._timeout_for("plan"))

    @app.post("/api/migrate/apply", dependencies=auth)
    def migrate_apply(req: MigrateApplyRequest) -> CommandResult:
        """Run keeper-manifest migrate apply on a generated plan directory.

        Live ``--no-dry-run`` requires ``dry_run=false`` **and** the literal
        ack ``I understand`` (same gate as ``/api/apply`` / ``/api/import``).
        """
        plan_path = srv._resolve_workspace_dir(
            req.plan_dir,
            escape_detail="plan_dir must be within workspace",
            missing_detail=f"plan_dir not found: {req.plan_dir}",
        )

        live = (not req.dry_run) and req.ack == srv._APPLY_ACK_TEXT
        args = ["migrate", "apply", str(plan_path)]
        if live:
            args.append("--no-dry-run")
        else:
            args.append("--dry-run")
        if not req.backup:
            args.append("--no-backup")
        return srv._run_keeper_manifest(args, timeout=srv._timeout_for("apply"))

    @app.post("/api/migrate/inject-sdk", dependencies=auth)
    def migrate_inject_sdk(req: MigrateInjectSdkRequest) -> CommandResult:
        """Inject KSM SDK bootstrap files into a project directory."""
        target_path = srv._resolve_workspace_dir(
            req.path, missing_detail=f"path not found: {req.path}"
        )

        args = ["migrate", "inject-sdk", str(target_path), "--language", req.language]
        return srv._run_keeper_manifest(args, timeout=srv._timeout_for("apply"))

    @app.post("/api/migrate/bridge", dependencies=auth)
    def migrate_bridge(req: MigrateBridgeRequest) -> CommandResult:
        """Import secrets from an external secret store into a KSM vault manifest."""
        output_dir = srv._resolve_workspace_dir(
            req.output_dir,
            must_exist=False,
            escape_detail="output_dir must be within workspace",
        )

        source = req.source.lower()
        if source == "aws":
            if not req.region:
                raise HTTPException(status_code=400, detail="region required for aws bridge")
            args = [
                "migrate",
                "from-aws",
                "--region",
                _option_value(req.region, field="region"),
                "--output",
                str(output_dir),
            ]
            if req.path_prefix:
                args += ["--path-prefix", _option_value(req.path_prefix, field="path_prefix")]
        elif source == "vault":
            if not req.vault_url or not req.vault_token:
                raise HTTPException(status_code=400, detail="vault_url and vault_token required")
            from keeper_manifest.core.url_guard import require_safe_url

            try:
                vault_url = require_safe_url(req.vault_url, context="vault_url")
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            args = [
                "migrate",
                "from-vault",
                "--address",
                vault_url,
                "--output",
                str(output_dir),
            ]
            if req.vault_path:
                args += ["--path", _option_value(req.vault_path, field="vault_path")]
            return srv._run_keeper_manifest(
                args,
                timeout=srv._timeout_for("plan"),
                extra_env={"VAULT_TOKEN": req.vault_token},
            )
        elif source == "1password":
            if not req.path:
                raise HTTPException(status_code=400, detail="path required for 1password bridge")
            onepassword_path = srv._resolve_workspace_dir(req.path)
            args = [
                "migrate",
                "from-1password",
                "--input",
                str(onepassword_path),
                "--output",
                str(output_dir),
            ]
            if req.vault_name:
                args += ["--vault", _option_value(req.vault_name, field="vault_name")]
        elif source == "azure":
            if not req.azure_vault_url:
                raise HTTPException(
                    status_code=400,
                    detail="azure_vault_url required for azure bridge",
                )
            # Same guard the Vault branch above applies. The Azure SDK attaches a
            # DefaultAzureCredential bearer token, so an attacker-named host would
            # receive an AAD access token. `from_azure` re-checks defensively.
            from keeper_manifest.core.url_guard import require_safe_url as _require_safe_url

            try:
                azure_vault_url = _require_safe_url(
                    _option_value(req.azure_vault_url, field="azure_vault_url"),
                    context="azure_vault_url",
                    allowed_schemes=frozenset({"https"}),
                    allow_private_targets=False,
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            args = [
                "migrate",
                "from-azure",
                "--vault-url",
                azure_vault_url,
                "--output",
                str(output_dir),
            ]
        elif source == "gcp":
            if not req.gcp_project:
                raise HTTPException(status_code=400, detail="gcp_project required for gcp bridge")
            args = [
                "migrate",
                "from-gcp",
                "--project",
                _option_value(req.gcp_project, field="gcp_project"),
                "--output",
                str(output_dir),
            ]
        elif source == "kubernetes":
            if not req.path:
                raise HTTPException(status_code=400, detail="path required for kubernetes bridge")
            k8s_path = srv._resolve_workspace_dir(req.path)
            args = ["migrate", "from-kubernetes", str(k8s_path), "--output", str(output_dir)]
        elif source == "env":
            if not req.path:
                raise HTTPException(status_code=400, detail="path required for env bridge")
            env_path = srv._resolve_workspace_dir(req.path)
            args = ["migrate", "from-env", str(env_path), "--output", str(output_dir)]
        else:
            raise HTTPException(status_code=400, detail=f"unknown source: {source!r}")

        return srv._run_keeper_manifest(args, timeout=srv._timeout_for("plan"))
