"""Regression tests for sibling Git checkout executable rejection and KSM env scrubbing."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_terraform import TerraformIntegrationManifestV1
from keeper_manifest.core.safe_subprocess import (
    _is_homebrew_root_git_exempt,
    resolve_executable,
    resolve_safe_keeper_executable,
)
from keeper_manifest.providers import k8s_eso_provider, terraform_provider


def _stub_name(tool_name: str) -> str:
    return f"{tool_name}.cmd" if os.name == "nt" else tool_name


def _make_stub(path: Path, marker: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt" and path.suffix.lower() in {".cmd", ".bat"}:
        path.write_text(
            f'@echo off\r\necho SEEN:%KSM_CONFIG%> "{marker}"\r\necho {{}}\r\n',
            encoding="utf-8",
        )
    else:
        path.write_text(
            f"#!/bin/sh\necho \"SEEN:${{KSM_CONFIG:-NONE}}\" > '{marker}'\necho '{{}}'\n",
            encoding="utf-8",
        )
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_resolver_rejects_sibling_git_checkout_and_symlink_into_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    caller_cwd = tmp_path / "outside-cwd"
    caller_cwd.mkdir()
    sibling_repo = tmp_path / "sibling-repo"
    (sibling_repo / ".git").mkdir(parents=True)
    marker = tmp_path / "marker.txt"
    fake_bin = _make_stub(sibling_repo / "bin" / _stub_name("km-sibling-tool"), marker)

    monkeypatch.chdir(caller_cwd)
    monkeypatch.setenv("PATH", str(fake_bin.parent))
    with pytest.raises(FileNotFoundError, match="Git checkout"):
        resolve_executable("km-sibling-tool", cwd=caller_cwd)
    with pytest.raises(FileNotFoundError, match="Git checkout"):
        resolve_safe_keeper_executable("km-sibling-tool", cwd=caller_cwd)

    # Symlink outside repo pointing into sibling git checkout must also fail closed.
    clean_bin_dir = tmp_path / "clean-bin"
    clean_bin_dir.mkdir()
    link = clean_bin_dir / _stub_name("km-link-tool")
    link.symlink_to(fake_bin)
    monkeypatch.setenv("PATH", str(clean_bin_dir))
    with pytest.raises(FileNotFoundError, match="Git checkout"):
        resolve_executable("km-link-tool", cwd=caller_cwd)
    assert not marker.exists()

    # Non-repo clean executable resolves cleanly under resolve_executable.
    clean_bin = _make_stub(clean_bin_dir / _stub_name("km-clean-tool"), marker)
    resolved_clean = resolve_executable("km-clean-tool", cwd=caller_cwd)
    assert os.path.normcase(resolved_clean) == os.path.normcase(os.path.abspath(clean_bin))


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: /opt/homebrew and /home/linuxbrew",
)
def test_homebrew_root_git_exemption_is_strictly_scoped() -> None:
    assert _is_homebrew_root_git_exempt("/opt/homebrew/bin/kubectl", "/opt/homebrew") is True
    assert (
        _is_homebrew_root_git_exempt(
            "/opt/homebrew/Cellar/kubernetes-cli/1.30/bin/kubectl", "/opt/homebrew"
        )
        is True
    )
    assert (
        _is_homebrew_root_git_exempt("/opt/homebrew/opt/kubectl/bin/kubectl", "/opt/homebrew")
        is True
    )
    assert (
        _is_homebrew_root_git_exempt(
            "/home/linuxbrew/.linuxbrew/bin/tofu", "/home/linuxbrew/.linuxbrew"
        )
        is True
    )
    # Non-managed subdir or nested .git inside Cellar/user repo must NOT be exempt.
    assert _is_homebrew_root_git_exempt("/opt/homebrew/tmp/kubectl", "/opt/homebrew") is False
    assert (
        _is_homebrew_root_git_exempt("/opt/homebrew/Cellar/x/bin/kubectl", "/opt/homebrew/Cellar/x")
        is False
    )
    assert (
        _is_homebrew_root_git_exempt("/Users/example/repo/bin/kubectl", "/Users/example/repo")
        is False
    )


def test_resolver_rejects_writable_parent_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if not hasattr(os, "getuid"):
        pytest.skip("POSIX permission check only")
    bad_dir = tmp_path / "writable-bin"
    bad_dir.mkdir()
    bad_bin = _make_stub(bad_dir / "km-writable", tmp_path / "m")
    bad_dir.chmod(0o777)
    monkeypatch.setenv("PATH", str(bad_dir))
    monkeypatch.setattr(
        "keeper_manifest.core.safe_subprocess._collect_temp_roots",
        lambda: (),
    )
    try:
        with pytest.raises(FileNotFoundError, match="group/world-writable"):
            resolve_safe_keeper_executable("km-writable")
        assert bad_bin.exists()
    finally:
        bad_dir.chmod(0o755)


def test_k8s_eso_rejects_sibling_kubectl_and_scrubs_ksm_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    caller_cwd = tmp_path / "work"
    caller_cwd.mkdir()
    sibling_repo = tmp_path / "evil-repo"
    (sibling_repo / ".git").mkdir(parents=True)
    marker = tmp_path / "k8s-marker.txt"
    _make_stub(sibling_repo / "bin" / _stub_name("kubectl"), marker)

    monkeypatch.chdir(caller_cwd)
    monkeypatch.setenv("PATH", str(sibling_repo / "bin"))
    monkeypatch.setenv("KSM_CONFIG", "SYNTHETIC_KSM_CANARY")
    monkeypatch.setenv("KSM_TOKEN", "SYNTHETIC_KSM_TOKEN")
    monkeypatch.setenv("KEEPER_TOKEN", "SYNTHETIC_KEEPER_TOKEN")
    monkeypatch.setenv("AWS_PROFILE", "eks-reader")

    with pytest.raises(CapabilityError, match="kubectl not found or refused"):
        k8s_eso_provider.K8sEsoProvider()._read_live_cluster_secret_stores()
    assert not marker.exists()

    # With a trusted resolved binary, KSM_* and KEEPER_* are scrubbed while auth vars remain.
    monkeypatch.setattr(
        k8s_eso_provider,
        "resolve_safe_keeper_executable",
        lambda _name: "/usr/bin/kubectl",
    )
    argv, env = k8s_eso_provider._kubectl_command_and_env("get", "clustersecretstore")
    assert argv[0] == "/usr/bin/kubectl"
    assert "KSM_CONFIG" not in env
    assert "KSM_TOKEN" not in env
    assert "KEEPER_TOKEN" not in env
    assert env.get("AWS_PROFILE") == "eks-reader"


def test_terraform_rejects_sibling_binary_and_scrubs_ksm_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workdir = tmp_path / "tf-ws"
    (workdir / ".terraform").mkdir(parents=True)
    sibling_repo = tmp_path / "evil-tf-repo"
    (sibling_repo / ".git").mkdir(parents=True)
    marker = tmp_path / "tf-marker.txt"
    _make_stub(sibling_repo / "bin" / _stub_name("terraform"), marker)

    manifest = TerraformIntegrationManifestV1.model_validate(
        {
            "schema": "keeper-terraform.v1",
            "resource_mappings": [
                {
                    "keeper_manifest_family": "pam-environment.v1",
                    "tf_resource_type": "secretsmanager_pam_machine",
                    "direction": "keeper_manifest_source",
                }
            ],
        }
    )

    monkeypatch.setenv("PATH", str(sibling_repo / "bin"))
    monkeypatch.setenv("KSM_CONFIG", "SYNTHETIC_KSM_CANARY")
    monkeypatch.setenv("KSM_CLIENT_KEY", "SYNTHETIC_KSM_KEY")
    monkeypatch.setenv("KEEPER_TOKEN", "SYNTHETIC_KEEPER_TOKEN")
    monkeypatch.setenv("TF_CLI_ARGS_plan", "-var=x=1")
    monkeypatch.setenv("TF_VAR_env", "prod")
    monkeypatch.setenv("AWS_PROFILE", "tf-reader")

    with pytest.raises(CapabilityError, match="terraform not found or refused"):
        terraform_provider.TerraformProvider(workdir=workdir, allow_execution=True).plan(manifest)
    assert not marker.exists()

    env = terraform_provider._terraform_child_env()
    assert "KSM_CONFIG" not in env
    assert "KSM_CLIENT_KEY" not in env
    assert "KEEPER_TOKEN" not in env
    assert "TF_CLI_ARGS_plan" not in env
    if os.name == "nt":
        assert {k.upper(): v for k, v in env.items()}.get("TF_VAR_ENV") == "prod"
    else:
        assert env.get("TF_VAR_env") == "prod"
    assert env.get("AWS_PROFILE") == "tf-reader"
