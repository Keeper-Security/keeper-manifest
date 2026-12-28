"""Regression tests for RT-41: shim/_bundle.py explicit symlink-parent '..' and '.' root."""

from __future__ import annotations

from pathlib import Path

import pytest

from keeper_manifest.shim import _bundle


def test_rt41_rejects_explicit_symlink_parent_dotdot_escape(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "link").symlink_to(outside)
    monkeypatch.chdir(ws)

    manifest = ws / "bundle.yaml"
    manifest.write_text("schema: compliance-bundle.v1\nname: t\ncontrols: []\n", encoding="utf-8")

    with pytest.raises(ValueError, match="symlink"):
        _bundle.bundle(manifest, output_dir="link/../escaped", dry_run=False)
    assert not (tmp_path / "escaped").exists()


def test_rt41_rejects_explicit_dot_root_and_allows_dot_compliance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.chdir(ws)

    with pytest.raises(ValueError, match="root"):
        _bundle._bundle_output_dir({}, ".", base_dir=ws)
    with pytest.raises(ValueError, match="root"):
        _bundle._bundle_output_dir({}, "./sub/..", base_dir=ws)

    assert _bundle._bundle_output_dir({}, ".compliance", base_dir=ws) == ws / ".compliance"
