"""Tests for apply(mock) purity on cli-shim families.

Before the fix: applying a keeper-k8s-eso.v1 or keeper-terraform.v1 manifest
with ``--provider mock`` would invoke ``subprocess.run`` (kubectl / terraform).
These tests verify that the CLI dispatch skips the external tool when the mock
provider is selected, making the mock path pure in-memory.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, call, patch

import pytest
from click.testing import CliRunner

from keeper_manifest.cli.main import main as cli_main


_K8S_ESO_MANIFEST = """\
schema: keeper-k8s-eso.v1

eso_stores:
  - name: keeper-prod
    ks_uid: keeper-ksm-cluster-secret
    namespace: external-secrets

external_secrets:
  - name: payments-api-database
    store_ref: keeper-prod
    target_k8s_secret: payments-api-db
    data:
      - keeper_uid_ref: keeper-vault:records:rec.prod-pg-credentials
        remote_key: password
        property: password
"""

_TERRAFORM_MANIFEST = """\
schema: keeper-terraform.v1

resource_mappings:
  - keeper_manifest_family: pam-environment.v1
    tf_resource_type: keeper_pam_environment
    direction: keeper_manifest_source
"""


def _run(args: list[str]):
    runner = CliRunner()
    return runner.invoke(cli_main, args, catch_exceptions=False)


def _write_manifest(tmp_path: Path, content: str, name: str = "manifest.yaml") -> Path:
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return p


# ─── k8s-eso mock purity ────────────────────────────────────────────────────


class TestK8sEsoMockPurity:
    """apply(mock) for keeper-k8s-eso.v1 must never invoke kubectl."""

    def test_apply_mock_does_not_invoke_kubectl(self, tmp_path: Path) -> None:
        manifest = _write_manifest(tmp_path, _K8S_ESO_MANIFEST)
        with patch("subprocess.run") as mock_run:
            result = _run(
                ["apply", str(manifest), "--provider", "mock", "--auto-approve"]
            )
        assert result.exit_code == 0, result.output
        kubectl_calls = [c for c in mock_run.call_args_list if _is_kubectl(c)]
        assert kubectl_calls == [], (
            f"kubectl was invoked with --provider mock: {kubectl_calls}"
        )

    def test_apply_mock_dry_run_does_not_invoke_kubectl(self, tmp_path: Path) -> None:
        manifest = _write_manifest(tmp_path, _K8S_ESO_MANIFEST)
        with patch("subprocess.run") as mock_run:
            result = _run(
                ["apply", str(manifest), "--provider", "mock", "--dry-run"]
            )
        assert result.exit_code == 0, result.output
        kubectl_calls = [c for c in mock_run.call_args_list if _is_kubectl(c)]
        assert kubectl_calls == [], (
            f"kubectl was invoked during dry-run with --provider mock: {kubectl_calls}"
        )

    def test_apply_mock_returns_outcomes(self, tmp_path: Path) -> None:
        manifest = _write_manifest(tmp_path, _K8S_ESO_MANIFEST)
        with patch("subprocess.run"):
            result = _run(
                ["apply", str(manifest), "--provider", "mock", "--auto-approve"]
            )
        assert result.exit_code == 0, result.output
        assert "create" in result.output.lower() or "noop" in result.output.lower()

    def test_plan_mock_succeeds_without_kubectl(self, tmp_path: Path) -> None:
        """plan with mock provider should work even when kubectl is absent."""
        manifest = _write_manifest(tmp_path, _K8S_ESO_MANIFEST)
        with patch("subprocess.run", side_effect=FileNotFoundError("kubectl not found")):
            result = _run(["plan", str(manifest), "--provider", "mock"])
        assert result.exit_code in (0, 1, 2), result.output


# ─── terraform mock purity ──────────────────────────────────────────────────


class TestTerraformMockPurity:
    """apply(mock) for keeper-terraform.v1 must never invoke terraform."""

    def test_apply_mock_does_not_invoke_terraform(self, tmp_path: Path) -> None:
        manifest = _write_manifest(tmp_path, _TERRAFORM_MANIFEST)
        with patch("subprocess.run") as mock_run:
            result = _run(
                ["apply", str(manifest), "--provider", "mock", "--auto-approve"]
            )
        assert result.exit_code == 0, result.output
        terraform_calls = [c for c in mock_run.call_args_list if _is_terraform(c)]
        assert terraform_calls == [], (
            f"terraform was invoked with --provider mock: {terraform_calls}"
        )

    def test_apply_mock_dry_run_does_not_invoke_terraform(self, tmp_path: Path) -> None:
        manifest = _write_manifest(tmp_path, _TERRAFORM_MANIFEST)
        with patch("subprocess.run") as mock_run:
            result = _run(
                ["apply", str(manifest), "--provider", "mock", "--dry-run"]
            )
        assert result.exit_code == 0, result.output
        terraform_calls = [c for c in mock_run.call_args_list if _is_terraform(c)]
        assert terraform_calls == [], (
            f"terraform was invoked during dry-run with --provider mock: {terraform_calls}"
        )

    def test_apply_mock_returns_outcomes(self, tmp_path: Path) -> None:
        manifest = _write_manifest(tmp_path, _TERRAFORM_MANIFEST)
        with patch("subprocess.run"):
            result = _run(
                ["apply", str(manifest), "--provider", "mock", "--auto-approve"]
            )
        assert result.exit_code == 0, result.output
        assert "create" in result.output.lower() or "noop" in result.output.lower()

    def test_plan_mock_succeeds_without_terraform_workspace(self, tmp_path: Path) -> None:
        """plan with mock works when no .terraform dir exists (no subprocess call)."""
        manifest = _write_manifest(tmp_path, _TERRAFORM_MANIFEST)
        result = _run(["plan", str(manifest), "--provider", "mock"])
        assert result.exit_code in (0, 1, 2), result.output


# ─── helpers ────────────────────────────────────────────────────────────────


def _is_kubectl(c: Any) -> bool:
    args = c.args[0] if c.args else (c.kwargs.get("args") or [])
    if isinstance(args, (list, tuple)):
        return bool(args) and str(args[0]) == "kubectl"
    return False


def _is_terraform(c: Any) -> bool:
    args = c.args[0] if c.args else (c.kwargs.get("args") or [])
    if isinstance(args, (list, tuple)):
        return bool(args) and str(args[0]) == "terraform"
    return False
