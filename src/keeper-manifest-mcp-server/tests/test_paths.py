from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from keeper_manifest_mcp_server.paths import resolve_safe_manifest_path
from keeper_manifest_mcp_server.tools.blast_radius import blast_radius
from keeper_manifest_mcp_server.tools.manifest_inspect import list_records


def _write_manifest(path: Path, uid: str = "rec.one") -> Path:
    path.write_text(
        yaml.safe_dump(
            {
                "schema": "keeper-vault.v1",
                "records": [
                    {
                        "uid": uid,
                        "title": uid,
                        "kind": "credential",
                        "grants": {"users": ["u.one"]},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return path


def test_resolve_safe_manifest_path_rejects_workspace_escape(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = _write_manifest(tmp_path / "outside.yaml")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(workspace))

    with pytest.raises(ValueError, match="path outside workspace root"):
        resolve_safe_manifest_path(str(outside))


def test_resolve_safe_manifest_path_rejects_bad_suffix(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    manifest = tmp_path / "bad.txt"
    manifest.write_text("schema: keeper-vault.v1\n", encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))

    with pytest.raises(ValueError, match="unsupported manifest suffix"):
        resolve_safe_manifest_path(str(manifest))


def test_resolve_safe_manifest_path_rejects_oversized(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    manifest = tmp_path / "big.yaml"
    manifest.write_text("x" * 32, encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_MAX_MANIFEST_BYTES", "8")

    with pytest.raises(ValueError, match="manifest too large"):
        resolve_safe_manifest_path(str(manifest))


def test_resolve_safe_manifest_path_accepts_workspace_manifest(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    manifest = _write_manifest(tmp_path / "ok.yaml")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))

    resolved = resolve_safe_manifest_path(str(manifest))

    assert resolved == manifest.resolve()


def test_resolve_safe_manifest_path_defaults_to_cwd_workspace_fence(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    manifest = _write_manifest(tmp_path / "standalone.yaml")
    monkeypatch.delenv("KEEPER_MANIFEST_WORKSPACE_ROOT", raising=False)
    monkeypatch.chdir(workspace)

    with pytest.raises(ValueError, match="path outside workspace root"):
        resolve_safe_manifest_path(str(manifest))


def test_resolve_safe_manifest_path_allows_any_path_opt_out(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    manifest = _write_manifest(tmp_path / "standalone.yaml")
    monkeypatch.delenv("KEEPER_MANIFEST_WORKSPACE_ROOT", raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH", "1")

    resolved = resolve_safe_manifest_path(str(manifest))

    assert resolved == manifest.resolve()


def test_manifest_inspect_uses_explicit_manifest_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    manifest = _write_manifest(tmp_path / "inspect.yaml", uid="rec.inspect")
    monkeypatch.delenv("KEEPER_MANIFEST_WORKSPACE_ROOT", raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH", "1")

    payload = list_records(manifest_path=str(manifest))

    assert [record["uid"] for record in payload["records"]] == ["rec.inspect"]


def test_blast_radius_uses_explicit_manifest_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    manifest = _write_manifest(tmp_path / "blast.yaml", uid="rec.blast")
    monkeypatch.delenv("KEEPER_MANIFEST_WORKSPACE_ROOT", raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH", "1")

    payload = blast_radius("rec.blast", manifest_path=str(manifest))

    assert payload["record"]["uid"] == "rec.blast"


def test_safe_paths_allow_explicit_scanner_suffix_without_widening_manifests(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    findings = tmp_path / "findings.sarif"
    findings.write_text("{}")
    assert resolve_safe_manifest_path(findings, allowed_suffixes={".sarif", ".json"}) == findings.resolve()
    with pytest.raises(ValueError, match="unsupported manifest suffix"):
        resolve_safe_manifest_path(findings)
