"""Metadata and health routes for the WebUI app."""

from __future__ import annotations

import os
import sys
from importlib import metadata
from typing import Any

from fastapi import FastAPI, Query, Request

from keeper_manifest_webui import server as srv
from keeper_manifest_webui.models import CommandResult


def register_metadata_routes(app: FastAPI, auth: list[Any]) -> None:
    @app.get("/api/health")
    def health(request: Request) -> dict[str, Any]:
        token_configured = bool(os.environ.get("KEEPER_MANIFEST_WEBUI_TOKEN"))
        if token_configured and not srv._has_valid_bearer(request.headers.get("authorization")):
            return {"ok": True, "auth_required": True, "version": app.version}
        workspace = srv._resolve_workspace()
        return {
            "ok": True,
            "workspace": str(workspace),
            "keeper_manifest_cmd": srv._keeper_manifest_executable(),
            "auth_required": token_configured,
            "version": app.version,
            "inprocess": srv._inprocess_enabled(),
        }

    @app.get("/api/providers", dependencies=auth)
    def providers() -> dict[str, Any]:
        rows = []
        for name, config in srv._PROVIDERS_CONFIG.items():
            raw_label = config.get("label")
            label = raw_label if isinstance(raw_label, str) and raw_label else name
            rows.append({"name": name, "label": label})
        return {"providers": rows}

    @app.get("/api/orient", dependencies=auth)
    def orient() -> CommandResult:
        return srv._run_keeper_manifest(["orient"], timeout=srv._timeout_for("orient"))

    @app.get("/api/doctor", dependencies=auth)
    def doctor() -> dict[str, Any]:
        """Return a structured doctor envelope.

        The CLI's ``doctor`` only prints a Rich table. Rather than dump that
        as a `<pre>` blob the UI deserves a real component, so we re-derive
        the same information here using the same checks the CLI uses.
        """

        rows: list[dict[str, Any]] = []

        py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
        # Package's project requires-python is >=3.11; if we ever drop 3.10
        # in the metadata this branch is dead, but mirroring the CLI doctor's
        # contract is more important than ruff's UP036 hint.
        rows.append({"check": "Python", "status": "ok", "value": py_ver, "notes": ""})

        try:
            kc_ver = metadata.version("keepercommander")
            rows.append({"check": "keepercommander", "status": "ok", "value": kc_ver, "notes": ""})
        except metadata.PackageNotFoundError:
            rows.append(
                {
                    "check": "keepercommander",
                    "status": "fail",
                    "value": "missing",
                    "notes": "pip install 'keepercommander>=18.0.0,<19'",
                }
            )

        try:
            keeper_manifest_ver = metadata.version("keeper-manifest")
            rows.append(
                {
                    "check": "keeper-manifest",
                    "status": "ok",
                    "value": keeper_manifest_ver,
                    "notes": "",
                }
            )
        except metadata.PackageNotFoundError:
            rows.append(
                {
                    "check": "keeper-manifest",
                    "status": "warn",
                    "value": "unknown",
                    "notes": "pip install -e . or use a release wheel",
                }
            )

        rows.append(
            {
                "check": "KEEPER_EMAIL",
                "status": "ok" if os.environ.get("KEEPER_EMAIL") else "info",
                "value": "set" if os.environ.get("KEEPER_EMAIL") else "unset",
                "notes": "needed for commander provider",
            }
        )
        rows.append(
            {
                "check": "KEEPER_TOTP_SECRET",
                "status": "ok" if os.environ.get("KEEPER_TOTP_SECRET") else "info",
                "value": "set" if os.environ.get("KEEPER_TOTP_SECRET") else "unset",
                "notes": "optional when not using TOTP",
            }
        )
        preview_on = (os.environ.get("KEEPER_MANIFEST_PREVIEW") or "").strip() == "1"
        rows.append(
            {
                "check": "KEEPER_MANIFEST_PREVIEW",
                "status": "ok" if preview_on else "info",
                "value": "on" if preview_on else "off",
                "notes": "set KEEPER_MANIFEST_PREVIEW=1 for preview families",
            }
        )

        ok = not any(r["status"] == "fail" for r in rows)
        return {"ok": ok, "rows": rows}

    @app.get("/api/history", dependencies=auth)
    def history(
        days: int = Query(default=30, ge=1, le=3650), manifest: str | None = None
    ) -> CommandResult:
        args = ["history", "--json", "--days", str(days)]
        if manifest:
            args += ["--manifest", str(srv._resolve_manifest(manifest))]
        return srv._run_keeper_manifest(args, timeout=srv._timeout_for("history"))
