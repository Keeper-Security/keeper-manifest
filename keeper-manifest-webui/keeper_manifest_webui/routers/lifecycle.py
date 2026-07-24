"""Validate/plan/apply/report routes for the WebUI app."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException

from keeper_manifest_webui import server as srv
from keeper_manifest_webui.models import (
    ApplyRequest,
    CommandResult,
    ReportRequest,
    RunRequest,
    ValidateRequest,
)


def register_lifecycle_routes(app: FastAPI, auth: list[Any]) -> None:
    @app.post("/api/validate", dependencies=auth)
    def validate(req: ValidateRequest) -> CommandResult:
        manifest = srv._resolve_manifest(req.manifest)
        args = [
            *srv._provider_args(req.provider, req.folder_uid),
            "validate",
            str(manifest),
            "--json",
        ]
        if req.online:
            args.append("--online")
        if req.emit_canonical:
            args.append("--emit-canonical")
        return srv._run_keeper_manifest(args, parse_json=True, timeout=srv._timeout_for("validate"))

    @app.post("/api/plan", dependencies=auth)
    def plan(req: RunRequest) -> CommandResult:
        manifest = srv._resolve_manifest(req.manifest)
        key = srv._plan_cache_key(req, manifest)
        cached = srv._cache_get(key)
        if cached is not None:
            return cached
        args = [
            *srv._provider_args(req.provider, req.folder_uid),
            "plan",
            str(manifest),
            "--json",
        ]
        if req.allow_delete:
            args.append("--allow-delete")
        result = srv._run_keeper_manifest(args, parse_json=True, timeout=srv._timeout_for("plan"))
        # Only cache successful executions. Errors should always be retried.
        if result.exit_code in (0, 2):
            srv._cache_put(key, result)
        return result

    @app.post("/api/diff", dependencies=auth)
    def diff(req: RunRequest) -> CommandResult:
        manifest = srv._resolve_manifest(req.manifest)
        # CLI `diff` is text-only; structured field-level UI uses the same Plan
        # object as `plan --json` (before/after bags). Prefer a fresh cached plan
        # when present, otherwise compute plan JSON.
        key = srv._plan_cache_key(req, manifest)
        cached = srv._cache_get(key)
        if cached is not None:
            data = cached.data
            if isinstance(data, dict):
                data = {**data, "_webui_source": "plan_cache"}
            return cached.model_copy(update={"cached": True, "data": data})
        args = [
            *srv._provider_args(req.provider, req.folder_uid),
            "plan",
            str(manifest),
            "--json",
        ]
        if req.allow_delete:
            args.append("--allow-delete")
        result = srv._run_keeper_manifest(args, parse_json=True, timeout=srv._timeout_for("plan"))
        if result.exit_code in (0, 2):
            srv._cache_put(key, result)
        return result

    @app.post("/api/apply", dependencies=auth)
    def apply(req: ApplyRequest) -> CommandResult:
        manifest = srv._resolve_manifest(req.manifest)
        args = [
            *srv._provider_args(req.provider, req.folder_uid),
            "apply",
            str(manifest),
        ]
        if req.allow_delete:
            args.append("--allow-delete")
        # v0.2.2: collapsed the previous three-branch dry-run/ack logic. The
        # single security-relevant invariant is "--auto-approve happens iff
        # the operator explicitly opted out of dry-run AND supplied the ack
        # literal"; everything else falls back to --dry-run. Auditable at a
        # glance per advisor P2-7.
        if not req.dry_run and req.ack == srv._APPLY_ACK_TEXT:
            args.append("--auto-approve")
        else:
            args.append("--dry-run")
        # Apply mutates state — invalidate the plan cache for this manifest.
        srv._plan_cache.pop(srv._plan_cache_key(req, manifest), None)
        return srv._run_keeper_manifest(args, timeout=srv._timeout_for("apply"))

    @app.post("/api/import", dependencies=auth)
    def import_(req: ApplyRequest) -> CommandResult:
        manifest = srv._resolve_manifest(req.manifest)
        args = [
            *srv._provider_args(req.provider, req.folder_uid),
            "import",
            str(manifest),
        ]
        # See apply() for rationale on the collapsed dry-run/ack invariant
        # (advisor P2-7).
        if not req.dry_run and req.ack == srv._APPLY_ACK_TEXT:
            args.append("--auto-approve")
        else:
            args.append("--dry-run")
        srv._plan_cache.pop(srv._plan_cache_key(req, manifest), None)
        return srv._run_keeper_manifest(args, timeout=srv._timeout_for("import"))

    @app.post("/api/report", dependencies=auth)
    def report(req: ReportRequest) -> CommandResult:
        provider = srv._validate_provider(req.provider)
        if not provider.startswith("commander"):
            # Reports talk to the live tenant; mock has no data to render and
            # the previous version of this endpoint silently rewrote
            # ``mock`` -> ``commander``. That was a foot-gun. Surface the
            # precondition explicitly instead.
            raise HTTPException(
                status_code=400,
                detail=(
                    "reports require a commander provider with an authenticated "
                    "session; received provider=" + provider
                ),
            )
        args = [
            "--provider",
            provider,
            "report",
            req.kind,
        ]
        p_cfg = srv._PROVIDERS_CONFIG.get(provider, {})
        target_mc = p_cfg.get("target_mc")
        if target_mc:
            args += ["--target-mc", target_mc]

        if req.kind in {
            "vault-health",
            "team-report",
            "team-roles",
            "ksm-usage",
            "role-report",
            "personal-shared-candidates",
        }:
            args.append("--json")
        if req.sanitize_uids:
            args.append("--sanitize-uids")
        if req.quiet:
            args.append("--quiet")
        if req.node:
            args += ["--node", req.node]
        if req.rebuild:
            args.append("--rebuild")
        if req.record_details:
            args.append("--record-details")
        return srv._run_keeper_manifest(args, parse_json=True, timeout=srv._timeout_for("report"))
