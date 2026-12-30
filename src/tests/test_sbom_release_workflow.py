"""Release-only SBOM triggers and version/track derivation, without GitHub or secrets."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

WORKFLOW = (
    Path(__file__).resolve().parents[2] / ".github/workflows/keeper-manifest-sbom-pipeline.yml"
)


def workflow():
    return yaml.load(WORKFLOW.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


def test_release_only_triggers():
    triggers = workflow()["on"]
    assert set(triggers) == {"release", "workflow_dispatch"}
    assert triggers["release"]["types"] == ["published"]
    assert triggers["workflow_dispatch"]["inputs"]["tag"]["required"] == "true"


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: executes GitHub Actions bash workflow steps",
)
@pytest.mark.parametrize(
    ("tag", "version", "track"),
    [
        ("keeper-manifest-v1.2.3", "1.2.3", "prod"),
        ("v1.2.3", "1.2.3", "prod"),
        ("v1.2.3-rc1", "1.2.3rc1", "next"),
        ("keeper-manifest-v1.2.3rc2", "1.2.3rc2", "next"),
        ("keeper-manifest-v1.2.3-rc3", "1.2.3rc3", "next"),
        ("keeper-manifest-v1.2.3-rc3", "1.2.3-rc3", "next"),
        ("", "1.2.3", None),
        ("main", "1.2.3", None),
        ("v1.2.3-beta1", "1.2.3", None),
        ("v1.2.3", "1.2.4", None),
        ("v1.2.3-rc1", "1.2.3", None),
    ],
)
def test_release_version_and_track(tmp_path, tag, version, track):
    (tmp_path / "pyproject.toml").write_text(f'[project]\nversion = "{version}"\n')
    # A frozen release checkout can differ from the workflow dispatch SHA.
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    output = tmp_path / "outputs"
    env = {**os.environ, "TAG": tag, "GITHUB_OUTPUT": str(output), "GITHUB_SHA": "b" * 40}
    subprocess.run(["git", "add", "pyproject.toml"], cwd=tmp_path, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "fixture",
        ],
        cwd=tmp_path,
        check=True,
    )
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True).strip()
    steps = workflow()["jobs"]["version"]["steps"]
    for step in steps:
        if "run" not in step:
            continue
        result = subprocess.run(
            ["bash", "-c", step["run"]], cwd=tmp_path, env=env, capture_output=True, text=True
        )
        if result.returncode:
            assert track is None, result.stderr
            return
    assert track is not None
    normalized = version.replace("-rc", "rc")
    assert output.read_text().splitlines() == [
        f"version=v{normalized}-{sha[:7]}",
        f"commit_sha={sha}",
        f"track={track}",
    ]
