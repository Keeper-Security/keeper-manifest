"""Operator UX routes: blast radius, discover/export/adopt, graph, families."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from keeper_manifest_webui import server as srv
from keeper_manifest_webui.models import CommandResult


class BlastRadiusRequest(BaseModel):
    manifest: str
    record_uid: str = Field(min_length=1)


class GraphRequest(BaseModel):
    manifest: str
    provider: str = "mock"
    folder_uid: str | None = None
    allow_delete: bool = False


class DiscoverRequest(BaseModel):
    """Maps to ``keeper-manifest discover --input … -o …``."""

    input_path: str = Field(..., description="Commander-shaped PAM project JSON (workspace-relative)")
    output_path: str = Field(..., description="Workspace-relative YAML path for skeleton output")
    name: str | None = None
    provider: str = "mock"
    folder_uid: str | None = None


class ExportRequest(BaseModel):
    """Maps to ``keeper-manifest export COMMANDER_JSON -o …``."""

    commander_json: str = Field(..., description="Workspace-relative Commander PAM JSON")
    output_path: str = Field(..., description="Workspace-relative YAML output path")
    name: str | None = None
    split_sealed: bool = False


class AdoptRequest(BaseModel):
    """Maps to ``keeper-manifest adopt RUN_DIR --dry-run`` (WebUI always dry-runs)."""

    run_dir: str = Field(..., description="Workspace-relative migration OUTPUT_CONTRACT run-dir")
    provider: str = "mock"
    folder_uid: str | None = None


def register_ops_routes(app: FastAPI, auth: list[Any]) -> None:
    @app.post("/api/blast-radius", dependencies=auth)
    def blast_radius(req: BlastRadiusRequest) -> dict[str, Any]:
        manifest_path = srv._resolve_manifest(req.manifest)
        try:
            text = srv.read_text_limited(
                manifest_path,
                max_bytes=srv._webui_manifest_max_bytes(),
                label="webui blast-radius manifest",
                limit_name="KEEPER_MANIFEST_WEBUI_MANIFEST_MAX_BYTES",
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"read failed: {exc}") from exc
        try:
            data = yaml.safe_load(text) or {}
        except yaml.YAMLError as exc:
            raise HTTPException(status_code=400, detail=f"YAML parse failed: {exc}") from exc
        if not isinstance(data, dict):
            raise HTTPException(status_code=400, detail="manifest root must be a mapping")
        try:
            from keeper_manifest.governance.blast_radius import blast_radius as compute

            payload = compute(req.record_uid, data)
        except Exception as exc:
            raise HTTPException(
                status_code=500, detail=f"blast_radius failed: {type(exc).__name__}: {exc}"
            ) from exc
        return {"ok": True, "manifest": req.manifest, "result": payload}

    @app.post("/api/graph", dependencies=auth)
    def graph(req: GraphRequest) -> dict[str, Any]:
        """Build a simple uid_ref dependency graph from plan JSON."""
        manifest = srv._resolve_manifest(req.manifest)
        args = [
            *srv._provider_args(req.provider, req.folder_uid),
            "plan",
            str(manifest),
            "--json",
        ]
        if req.allow_delete:
            args.append("--allow-delete")
        result = srv._run_keeper_manifest(args, parse_json=True, timeout=srv._timeout_for("plan"))
        plan = result.data if isinstance(result.data, dict) else {}
        nodes: dict[str, dict[str, Any]] = {}
        edges: list[dict[str, str]] = []
        for change in plan.get("changes") or []:
            if not isinstance(change, dict):
                continue
            uid = str(change.get("uid_ref") or "")
            if not uid:
                continue
            nodes[uid] = {
                "uid_ref": uid,
                "kind": change.get("kind"),
                "resource_type": change.get("resource_type"),
                "title": change.get("title"),
            }
            after = change.get("after") if isinstance(change.get("after"), dict) else {}
            before = change.get("before") if isinstance(change.get("before"), dict) else {}
            for bag in (after, before):
                for key, value in bag.items():
                    if not key.endswith("uid_ref") and key != "dependencies":
                        continue
                    refs = value if isinstance(value, list) else [value]
                    for ref in refs:
                        if not isinstance(ref, str) or not ref:
                            continue
                        target = ref.split(":")[-1] if ref.startswith("keeper-") else ref
                        if target == uid:
                            continue
                        nodes.setdefault(
                            target,
                            {
                                "uid_ref": target,
                                "kind": "ref",
                                "resource_type": "",
                                "title": target,
                            },
                        )
                        edges.append({"source": uid, "target": target, "kind": key})
        order = [str(x) for x in (plan.get("order") or []) if str(x)]
        for i in range(len(order) - 1):
            a, b = order[i], order[i + 1]
            nodes.setdefault(a, {"uid_ref": a, "kind": "order", "resource_type": "", "title": a})
            nodes.setdefault(b, {"uid_ref": b, "kind": "order", "resource_type": "", "title": b})
            edges.append({"source": a, "target": b, "kind": "order"})
        return {
            "ok": result.exit_code in (0, 2),
            "exit_code": result.exit_code,
            "nodes": list(nodes.values()),
            "edges": edges,
            "warnings": plan.get("warnings") or [],
            "summary": plan.get("summary") or {},
        }

    @app.get("/api/families", dependencies=auth)
    def families() -> dict[str, Any]:
        rows: list[dict[str, str]] = []
        try:
            from keeper_manifest.core.schema import SCHEMA_RESOURCE_BY_FAMILY

            for family, resource in sorted(SCHEMA_RESOURCE_BY_FAMILY.items()):
                rows.append({"family": family, "resource": str(resource)})
        except Exception:
            try:
                import keeper_manifest

                root = Path(keeper_manifest.__file__).resolve().parent / "core" / "schemas"
                for path in sorted(root.rglob("*.schema.json")):
                    rows.append({"family": path.stem.replace(".schema", ""), "resource": path.name})
            except Exception as exc:
                raise HTTPException(
                    status_code=500, detail=f"families listing failed: {exc}"
                ) from exc
        return {"ok": True, "count": len(rows), "families": rows}

    @app.post("/api/discover", dependencies=auth)
    def discover(req: DiscoverRequest) -> CommandResult:
        input_path = srv._resolve_workspace_dir(
            req.input_path,
            must_exist=True,
            escape_detail=f"input path escapes workspace: {req.input_path}",
            not_file_detail=f"input is not a file: {req.input_path}",
        )
        output_path = srv._resolve_workspace_dir(
            req.output_path,
            must_exist=False,
            escape_detail=f"output path escapes workspace: {req.output_path}",
        )
        output_path.parent.mkdir(parents=True, exist_ok=True)
        args = [
            *srv._provider_args(req.provider, req.folder_uid),
            "discover",
            "--input",
            str(input_path),
            "-o",
            str(output_path),
        ]
        if req.name:
            args.extend(["--name", req.name])
        result = srv._run_keeper_manifest(args, timeout=srv._timeout_for("discover"))
        data: dict[str, Any] = {
            "input_path": req.input_path,
            "output_path": req.output_path,
        }
        if output_path.is_file():
            try:
                data["output_preview"] = output_path.read_text(encoding="utf-8", errors="replace")[
                    :50_000
                ]
            except OSError:
                pass
        return result.model_copy(update={"data": data})

    @app.post("/api/export", dependencies=auth)
    def export(req: ExportRequest) -> CommandResult:
        commander_json = srv._resolve_workspace_dir(
            req.commander_json,
            must_exist=True,
            escape_detail=f"commander_json escapes workspace: {req.commander_json}",
            not_file_detail=f"commander_json is not a file: {req.commander_json}",
        )
        output_path = srv._resolve_workspace_dir(
            req.output_path,
            must_exist=False,
            escape_detail=f"output path escapes workspace: {req.output_path}",
        )
        output_path.parent.mkdir(parents=True, exist_ok=True)
        args = [
            "export",
            str(commander_json),
            "-o",
            str(output_path),
        ]
        if req.name:
            args.extend(["--name", req.name])
        if req.split_sealed:
            args.append("--split-sealed")
        result = srv._run_keeper_manifest(args, timeout=srv._timeout_for("export"))
        data: dict[str, Any] = {
            "commander_json": req.commander_json,
            "output_path": req.output_path,
            "split_sealed": req.split_sealed,
        }
        if output_path.is_file():
            try:
                data["output_preview"] = output_path.read_text(encoding="utf-8", errors="replace")[
                    :50_000
                ]
            except OSError:
                pass
        return result.model_copy(update={"data": data})

    @app.post("/api/adopt", dependencies=auth)
    def adopt(req: AdoptRequest) -> CommandResult:
        # Adopt is mutating; WebUI always dry-runs. Live adopt stays CLI-only.
        run_dir = srv._resolve_workspace_dir(
            req.run_dir,
            must_exist=True,
            escape_detail=f"run_dir escapes workspace: {req.run_dir}",
        )
        if not run_dir.is_dir():
            raise HTTPException(status_code=400, detail=f"run_dir is not a directory: {req.run_dir}")
        args = [
            *srv._provider_args(req.provider, req.folder_uid),
            "adopt",
            str(run_dir),
            "--dry-run",
        ]
        return srv._run_keeper_manifest(args, timeout=srv._timeout_for("adopt"))

    @app.get("/api/capability-matrix", dependencies=auth)
    def capability_matrix() -> dict[str, Any]:
        """Best-effort capability matrix snippet for the coverage dashboard."""
        candidates = [
            Path(__file__).resolve().parents[3]
            / "docs"
            / "capabilities"
            / "CAPABILITY_STATUS.md",
            Path.cwd() / "docs" / "capabilities" / "CAPABILITY_STATUS.md",
        ]
        for path in candidates:
            if path.is_file():
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")[:120_000]
                except OSError as exc:
                    raise HTTPException(status_code=500, detail=str(exc)) from exc
                return {"ok": True, "path": str(path), "markdown": text}
        return {
            "ok": False,
            "path": "",
            "markdown": "",
            "detail": "CAPABILITY_STATUS.md not found in workspace",
        }


__all__ = ["register_ops_routes"]
