"""Manifest browsing routes for the WebUI app."""

from __future__ import annotations

import os
import re as _re
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query

from keeper_manifest_webui import server as srv
from keeper_manifest_webui.models import ManifestWriteRequest


def register_manifest_routes(app: FastAPI, auth: list[Any]) -> None:
    @app.get("/api/manifests", dependencies=auth)
    def list_manifests(
        root: str = Query(default=""),
        limit: int = Query(default=2000, ge=1, le=10000),
    ) -> dict[str, Any]:
        workspace = srv._resolve_workspace()
        # When no root is specified, prefer "examples/" if it exists (repo root
        # default), otherwise use workspace root directly (showcase / custom workspaces).
        effective_root = root
        if effective_root == "" and (workspace / "examples").is_dir():
            effective_root = "examples"
        base = (workspace / effective_root).resolve()
        root = effective_root
        try:
            base.relative_to(workspace)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="root escapes workspace") from exc
        if not base.exists():
            return {"workspace": str(workspace), "root": root, "files": []}

        _SCHEMA_RE = _re.compile(r"^schema\s*:\s*(\S+)", _re.MULTILINE)
        # Legacy PAM manifests don't carry a `schema:` line — they identify
        # themselves with `version: "1"` plus a `name:` block at the top.
        # We also recognise this so the listing surfaces them.
        _PAM_LEGACY_VERSION_RE = _re.compile(r'^version\s*:\s*["\']?1["\']?\s*$')
        _PAM_LEGACY_NAME_RE = _re.compile(r"^name\s*:\s*\S+")

        def _sniff_kind(p: Path) -> tuple[str, bool]:
            """Return (family, is_manifest).

            Looks for ``schema: <family>`` in the first 40 lines. If absent,
            recognises legacy PAM manifests by ``version: "1"`` + ``name:``.
            Returns ``("", False)`` for files that match neither — used by
            the caller to skip docker-compose, GitHub Actions, fixtures, and
            other YAMLs that aren't keeper-manifest manifests.
            """
            try:
                with p.open(encoding="utf-8", errors="replace") as fh:
                    seen_pam_version = False
                    seen_pam_name = False
                    for i, line in enumerate(fh):
                        if i >= 40:
                            break
                        stripped = line.rstrip()
                        m = _SCHEMA_RE.match(stripped)
                        if m:
                            return (m.group(1), True)
                        if _PAM_LEGACY_VERSION_RE.match(stripped):
                            seen_pam_version = True
                        elif _PAM_LEGACY_NAME_RE.match(stripped):
                            seen_pam_name = True
                    if seen_pam_version and seen_pam_name:
                        return ("pam-environment.v1 (legacy)", True)
            except OSError:
                pass
            return ("", False)

        out: list[dict[str, Any]] = []
        for path in sorted(base.rglob("*")):
            try:
                if not path.is_file():
                    continue
            except OSError:
                continue
            if path.suffix.lower() not in {".yaml", ".yml", ".json"}:
                continue
            family, is_manifest = _sniff_kind(path)
            if not is_manifest:
                # Skip non-manifest YAMLs — docker-compose, GitHub Actions
                # workflows, fixtures, etc. They share the *.yaml extension
                # but a reviewer trying to validate them only gets noise.
                continue
            rel = path.relative_to(workspace).as_posix()
            try:
                size = path.stat().st_size
            except OSError:
                continue
            out.append({"path": rel, "size": size, "family": family})
            if len(out) >= limit:
                break
        return {"workspace": str(workspace), "root": root, "files": out}

    @app.get("/api/manifest", dependencies=auth)
    def read_manifest(path: str) -> dict[str, Any]:
        manifest = srv._resolve_manifest(path)
        try:
            text = srv.read_text_limited(
                manifest,
                max_bytes=srv._webui_manifest_max_bytes(),
                label="webui manifest",
                limit_name="KEEPER_MANIFEST_WEBUI_MANIFEST_MAX_BYTES",
            )
        except srv.ResourceLimitError as exc:
            if "exceed" in str(exc):
                raise HTTPException(status_code=413, detail="manifest exceeds 1 MiB") from exc
            raise HTTPException(status_code=500, detail=f"read failed: {exc}") from exc
        except OSError as exc:
            raise HTTPException(status_code=500, detail=f"read failed: {exc}") from exc
        return {"path": path, "size": manifest.stat().st_size, "content": text}

    @app.put("/api/manifest", dependencies=auth)
    def write_manifest(req: ManifestWriteRequest) -> dict[str, Any]:
        # The default loopback-no-auth posture is fine for read-only browsing,
        # but exposing an unauthenticated workspace-write endpoint to anything
        # that can reach localhost is unacceptable. v0.2.1: refuse the write
        # path entirely unless KEEPER_MANIFEST_WEBUI_TOKEN is set OR the operator opts in
        # explicitly via KEEPER_MANIFEST_WEBUI_ENABLE_WRITES=1. The frontend has no
        # save-to-disk affordance yet (Monaco editor is on the v0.3 roadmap),
        # so this gate has zero UX cost today.
        if not os.environ.get("KEEPER_MANIFEST_WEBUI_TOKEN") and not (
            os.environ.get("KEEPER_MANIFEST_WEBUI_ENABLE_WRITES", "").strip() == "1"
        ):
            raise HTTPException(
                status_code=403,
                detail=(
                    "manifest writes are disabled in the default no-auth posture. "
                    "Either set KEEPER_MANIFEST_WEBUI_TOKEN=<secret> (and authenticate the "
                    "request) or, on a trusted single-operator host, opt in with "
                    "KEEPER_MANIFEST_WEBUI_ENABLE_WRITES=1."
                ),
            )
        # Allow writing to a *new* path (must_exist=False) so the editor can
        # save-as a new file. Path-traversal + extension allow-list still
        # apply via _resolve_manifest.
        manifest = srv._resolve_manifest(req.path, must_exist=False)
        manifest.parent.mkdir(parents=True, exist_ok=True)
        # Atomic write: tempfile + rename.
        tmp = manifest.with_suffix(manifest.suffix + ".tmp")
        try:
            tmp.write_text(req.content, encoding="utf-8")
            tmp.replace(manifest)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass
        return {"path": req.path, "size": manifest.stat().st_size}
