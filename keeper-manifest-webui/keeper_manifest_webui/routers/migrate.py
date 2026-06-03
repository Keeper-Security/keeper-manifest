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


def register_migrate_routes(app: FastAPI, auth: list[Any]) -> None:
    @app.post("/api/migrate/scan", dependencies=auth)
    def migrate_scan(req: MigrateScanRequest) -> CommandResult:
        """Run keeper-manifest migrate scan --json and return structured findings."""
        workspace = srv._resolve_workspace()
        scan_path = (workspace / req.path).resolve()
        try:
            scan_path.relative_to(workspace)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="path must be within workspace") from exc
        if not scan_path.exists():
            raise HTTPException(status_code=404, detail=f"path not found: {req.path}")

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
        workspace = srv._resolve_workspace()
        scan_path = (workspace / req.path).resolve()
        try:
            scan_path.relative_to(workspace)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="path must be within workspace") from exc
        if not scan_path.exists():
            raise HTTPException(status_code=404, detail=f"path not found: {req.path}")

        output_dir = (workspace / req.output_dir).resolve()
        try:
            output_dir.relative_to(workspace)
        except ValueError as exc:
            raise HTTPException(
                status_code=400, detail="output_dir must be within workspace"
            ) from exc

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
        """Run keeper-manifest migrate apply on a generated plan directory."""
        workspace = srv._resolve_workspace()
        plan_path = (workspace / req.plan_dir).resolve()
        try:
            plan_path.relative_to(workspace)
        except ValueError as exc:
            raise HTTPException(
                status_code=400, detail="plan_dir must be within workspace"
            ) from exc
        if not plan_path.exists():
            raise HTTPException(status_code=404, detail=f"plan_dir not found: {req.plan_dir}")

        args = ["migrate", "apply", str(plan_path)]
        if req.dry_run:
            args.append("--dry-run")
        else:
            args.append("--no-dry-run")
        if not req.backup:
            args.append("--no-backup")
        return srv._run_keeper_manifest(args, timeout=srv._timeout_for("apply"))

    @app.post("/api/migrate/inject-sdk", dependencies=auth)
    def migrate_inject_sdk(req: MigrateInjectSdkRequest) -> CommandResult:
        """Inject KSM SDK bootstrap files into a project directory."""
        workspace = srv._resolve_workspace()
        target_path = (workspace / req.path).resolve()
        try:
            target_path.relative_to(workspace)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="path must be within workspace") from exc
        if not target_path.exists():
            raise HTTPException(status_code=404, detail=f"path not found: {req.path}")

        args = ["migrate", "inject-sdk", str(target_path), "--language", req.language]
        return srv._run_keeper_manifest(args, timeout=srv._timeout_for("apply"))

    @app.post("/api/migrate/bridge", dependencies=auth)
    def migrate_bridge(req: MigrateBridgeRequest) -> CommandResult:
        """Import secrets from an external secret store into a KSM vault manifest."""
        workspace = srv._resolve_workspace()
        output_dir = (workspace / req.output_dir).resolve()
        try:
            output_dir.relative_to(workspace)
        except ValueError as exc:
            raise HTTPException(
                status_code=400, detail="output_dir must be within workspace"
            ) from exc

        source = req.source.lower()
        if source == "aws":
            if not req.region:
                raise HTTPException(status_code=400, detail="region required for aws bridge")
            args = ["migrate", "from-aws", "--region", req.region, "--output", str(output_dir)]
            if req.path_prefix:
                args += ["--path-prefix", req.path_prefix]
        elif source == "vault":
            if not req.vault_url or not req.vault_token:
                raise HTTPException(status_code=400, detail="vault_url and vault_token required")
            args = [
                "migrate",
                "from-vault",
                "--address",
                req.vault_url,
                "--output",
                str(output_dir),
            ]
            if req.vault_path:
                args += ["--path", req.vault_path]
            return srv._run_keeper_manifest(
                args,
                timeout=srv._timeout_for("plan"),
                extra_env={"VAULT_TOKEN": req.vault_token},
            )
        elif source == "1password":
            if not req.path:
                raise HTTPException(status_code=400, detail="path required for 1password bridge")
            onepassword_path = (workspace / req.path).resolve()
            try:
                onepassword_path.relative_to(workspace)
            except ValueError as exc:
                raise HTTPException(
                    status_code=400, detail="path must be within workspace"
                ) from exc
            args = [
                "migrate",
                "from-1password",
                "--input",
                str(onepassword_path),
                "--output",
                str(output_dir),
            ]
            if req.vault_name:
                args += ["--vault", req.vault_name]
        elif source == "azure":
            if not req.azure_vault_url:
                raise HTTPException(
                    status_code=400,
                    detail="azure_vault_url required for azure bridge",
                )
            args = [
                "migrate",
                "from-azure",
                "--vault-url",
                req.azure_vault_url,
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
                req.gcp_project,
                "--output",
                str(output_dir),
            ]
        elif source == "kubernetes":
            if not req.path:
                raise HTTPException(status_code=400, detail="path required for kubernetes bridge")
            k8s_path = (workspace / req.path).resolve()
            try:
                k8s_path.relative_to(workspace)
            except ValueError as exc:
                raise HTTPException(
                    status_code=400, detail="path must be within workspace"
                ) from exc
            args = ["migrate", "from-kubernetes", str(k8s_path), "--output", str(output_dir)]
        elif source == "env":
            if not req.path:
                raise HTTPException(status_code=400, detail="path required for env bridge")
            env_path = (workspace / req.path).resolve()
            try:
                env_path.relative_to(workspace)
            except ValueError as exc:
                raise HTTPException(
                    status_code=400, detail="path must be within workspace"
                ) from exc
            args = ["migrate", "from-env", str(env_path), "--output", str(output_dir)]
        else:
            raise HTTPException(status_code=400, detail=f"unknown source: {source!r}")

        return srv._run_keeper_manifest(args, timeout=srv._timeout_for("plan"))
