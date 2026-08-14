"""Release artifact and packaging tripwires."""

from __future__ import annotations

import io
import tarfile
import tomllib
import zipfile
from pathlib import Path

import pytest

from scripts.coverage.release_artifact_audit import audit_artifacts


def _write_sdist(path: Path, members: dict[str, bytes]) -> None:
    with tarfile.open(path, "w:gz") as archive:
        for name, payload in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))


def _write_wheel(path: Path, members: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        for name, payload in members.items():
            archive.writestr(name, payload)


def test_release_artifact_audit_rejects_author_only_paths(tmp_path: Path) -> None:
    artifact = tmp_path / "keeper_manifest-0.1.0.tar.gz"
    _write_sdist(
        artifact,
        {
            "keeper_manifest-0.1.0/pyproject.toml": b"[project]\n",
            "keeper_manifest-0.1.0/SCAFFOLD.md": b"author-only\n",
            "keeper_manifest-0.1.0/.internal/review.md": b"internal\n",
            "keeper_manifest-0.1.0/preview/pulumi/README.md": b"preview\n",
        },
    )

    with pytest.raises(AssertionError, match="forbidden release artifact paths"):
        audit_artifacts([artifact])


def test_release_artifact_audit_accepts_package_only_artifacts(tmp_path: Path) -> None:
    sdist = tmp_path / "keeper_manifest-0.1.0.tar.gz"
    wheel = tmp_path / "keeper_manifest-0.1.0-py3-none-any.whl"
    _write_sdist(
        sdist,
        {
            "keeper_manifest-0.1.0/pyproject.toml": b"[project]\n",
            "keeper_manifest-0.1.0/README.md": b"# readme\n",
            "keeper_manifest-0.1.0/keeper_manifest/__init__.py": b"",
        },
    )
    _write_wheel(
        wheel,
        {
            "keeper_manifest/__init__.py": b"",
            "keeper_manifest-0.1.0.dist-info/METADATA": b"",
        },
    )

    assert audit_artifacts([sdist, wheel]) == []


def test_deploy_commander_pin_matches_project_dependency() -> None:
    pyproject = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    project_pin = next(
        dep.split("==", 1)[1]
        for dep in pyproject["project"]["dependencies"]
        if dep.startswith("keepercommander==")
    )
    deploy_pin = next(
        line.split("==", 1)[1]
        for line in Path("examples/deploy/requirements-pinned.txt")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.startswith("keepercommander==")
    )

    assert deploy_pin == project_pin
