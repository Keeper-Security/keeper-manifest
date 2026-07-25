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

    input_path: str = Field(
        ..., description="Commander-shaped PAM project JSON (workspace-relative)"
    )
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
        """Family list + optional dispatch/live-proof columns (P2 dashboard)."""
        return _capability_dashboard_payload()

    @app.get("/api/capability-dashboard", dependencies=auth)
    def capability_dashboard() -> dict[str, Any]:
        """Family × capability matrix for the Coverage view."""
        return _capability_dashboard_payload()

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
            raise HTTPException(
                status_code=400, detail=f"run_dir is not a directory: {req.run_dir}"
            )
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
            Path(__file__).resolve().parents[3] / "docs" / "capabilities" / "CAPABILITY_STATUS.md",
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

    @app.get("/api/vault-spec/list", dependencies=auth)
    def vault_spec_list(
        root: str = "",
        limit: int = 500,
    ) -> dict[str, Any]:
        """List workspace manifests with ``schema: keeper-manifest-spec.v1``."""
        workspace = srv._resolve_workspace()
        effective = root or ("examples" if (workspace / "examples").is_dir() else "")
        base = srv._resolve_workspace_dir(
            effective,
            must_exist=False,
            escape_detail="root escapes workspace",
        )
        if not base.exists():
            return {"ok": True, "root": effective, "files": []}
        out: list[dict[str, Any]] = []
        for path in sorted(base.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in {".yaml", ".yml"}:
                continue
            try:
                head = path.read_text(encoding="utf-8", errors="replace")[:4000]
            except OSError:
                continue
            if "keeper-manifest-spec.v1" not in head:
                continue
            try:
                data = yaml.safe_load(head) or {}
            except yaml.YAMLError:
                data = {}
            if not isinstance(data, dict) or data.get("schema") != "keeper-manifest-spec.v1":
                continue
            specs = data.get("specs") if isinstance(data.get("specs"), list) else []
            rel = path.relative_to(workspace).as_posix()
            out.append(
                {
                    "path": rel,
                    "name": data.get("name") or "",
                    "spec_count": len(specs),
                    "size": path.stat().st_size,
                }
            )
            if len(out) >= max(1, min(limit, 2000)):
                break
        return {"ok": True, "root": effective, "files": out}

    @app.get("/api/vault-spec/inspect", dependencies=auth)
    def vault_spec_inspect(path: str) -> dict[str, Any]:
        """Return parsed vault-spec entries (uid_ref / family / source_path)."""
        manifest = srv._resolve_manifest(path)
        try:
            text = srv.read_text_limited(
                manifest,
                max_bytes=srv._webui_manifest_max_bytes(),
                label="webui vault-spec",
                limit_name="KEEPER_MANIFEST_WEBUI_MANIFEST_MAX_BYTES",
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"read failed: {exc}") from exc
        try:
            data = yaml.safe_load(text) or {}
        except yaml.YAMLError as exc:
            raise HTTPException(status_code=400, detail=f"YAML parse failed: {exc}") from exc
        if not isinstance(data, dict) or data.get("schema") != "keeper-manifest-spec.v1":
            raise HTTPException(status_code=400, detail="not a keeper-manifest-spec.v1 document")
        specs_out: list[dict[str, Any]] = []
        for item in data.get("specs") or []:
            if not isinstance(item, dict):
                continue
            specs_out.append(
                {
                    "uid_ref": item.get("uid_ref") or "",
                    "title": item.get("title") or "",
                    "family": item.get("family") or "",
                    "source_path": item.get("source_path") or "",
                    "has_manifest_yaml": bool(item.get("manifest_yaml")),
                }
            )
        return {
            "ok": True,
            "path": path,
            "name": data.get("name") or "",
            "specs": specs_out,
        }

    @app.post("/api/vault-spec/pull", dependencies=auth)
    def vault_spec_pull(req: VaultSpecPullRequest) -> CommandResult:
        """``keeper-manifest pull`` — default ``--no-write`` for safe browser use."""
        manifest = srv._resolve_manifest(req.manifest)
        args = [
            *srv._provider_args(req.provider, req.folder_uid),
            "pull",
            str(manifest),
            "--json",
        ]
        if req.no_write:
            args.append("--no-write")
        return srv._run_keeper_manifest(args, parse_json=True, timeout=srv._timeout_for("pull"))


class VaultSpecPullRequest(BaseModel):
    manifest: str
    provider: str = "mock"
    folder_uid: str | None = None
    no_write: bool = True


def _capability_dashboard_payload() -> dict[str, Any]:
    """Merge schema registry + optional dispatch-coverage audit + live-proof."""
    import sys

    families: dict[str, str] = {}
    try:
        from keeper_manifest.core.schema import SCHEMA_RESOURCE_BY_FAMILY

        families = {k: str(v) for k, v in SCHEMA_RESOURCE_BY_FAMILY.items()}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"families listing failed: {exc}") from exc

    dispatch: dict[str, dict[str, Any]] = {}
    dispatch_source = ""
    try:
        repo_root = Path(__file__).resolve().parents[3]
        if str(repo_root) not in sys.path:
            sys.path.insert(0, str(repo_root))
        from scripts.coverage.capability_audit import build_dispatch_coverage_report

        for row in build_dispatch_coverage_report():
            if isinstance(row, dict) and row.get("family"):
                dispatch[str(row["family"])] = row
        dispatch_source = "scripts.coverage.capability_audit"
    except Exception:
        dispatch_source = ""

    rows: list[dict[str, Any]] = []
    summary = {
        "families": len(families),
        "with_apply_dispatch": 0,
        "with_diff_dispatch": 0,
        "upstream_gap": 0,
        "coverage_ok": 0,
    }
    for family in sorted(families):
        live_proof = ""
        try:
            from keeper_manifest.core.schema import load_schema_for_family

            schema = load_schema_for_family(family)
            block = schema.get("x-keeper-live-proof") if isinstance(schema, dict) else None
            if isinstance(block, dict):
                live_proof = str(block.get("status") or "")
        except Exception:
            live_proof = ""
        d = dispatch.get(family, {})
        has_apply = bool(d.get("has_apply_dispatch"))
        has_diff = bool(d.get("has_diff_dispatch"))
        coverage_ok = d.get("coverage_ok")
        coverage_mode = d.get("coverage_mode") or ""
        schema_status = d.get("schema_status") or live_proof or ""
        if has_apply:
            summary["with_apply_dispatch"] += 1
        if has_diff:
            summary["with_diff_dispatch"] += 1
        if coverage_mode == "upstream-gap" or schema_status == "upstream-gap":
            summary["upstream_gap"] += 1
        if coverage_ok is True:
            summary["coverage_ok"] += 1
        rows.append(
            {
                "family": family,
                "resource": families[family],
                "live_proof": live_proof,
                "schema_status": schema_status,
                "coverage_mode": coverage_mode,
                "has_diff_dispatch": has_diff if d else None,
                "has_apply_dispatch": has_apply if d else None,
                "coverage_ok": coverage_ok if d else None,
                "e2e_tests": d.get("e2e_tests") or [],
            }
        )
    return {
        "ok": True,
        "count": len(rows),
        "dispatch_source": dispatch_source,
        "summary": summary,
        "families": rows,
    }


__all__ = ["register_ops_routes"]
