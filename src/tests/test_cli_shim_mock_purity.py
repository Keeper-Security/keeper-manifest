"""Tests for apply(mock) purity on cli-shim families.

Before the fix: applying a keeper-k8s-eso.v1 or keeper-terraform.v1 manifest
with ``--provider mock`` would invoke ``subprocess.run`` (kubectl / terraform).
These tests verify that the CLI dispatch skips the external tool when the mock
provider is selected, making the mock path pure in-memory.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import patch

from click.testing import CliRunner

from keeper_manifest.cli.main import main as cli_main

_K8S_ESO_MANIFEST = """\
schema: keeper-k8s-eso.v1

eso_stores:
  - name: keeper-prod
    ks_uid: keeper-ksm-cluster-secret
    namespace: external-secrets
    allowed_namespaces:
      - external-secrets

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
            result = _run(["apply", str(manifest), "--provider", "mock", "--auto-approve"])
        assert result.exit_code == 0, result.output
        kubectl_calls = [c for c in mock_run.call_args_list if _is_kubectl(c)]
        assert kubectl_calls == [], f"kubectl was invoked with --provider mock: {kubectl_calls}"

    def test_apply_mock_dry_run_does_not_invoke_kubectl(self, tmp_path: Path) -> None:
        manifest = _write_manifest(tmp_path, _K8S_ESO_MANIFEST)
        with patch("subprocess.run") as mock_run:
            result = _run(["apply", str(manifest), "--provider", "mock", "--dry-run"])
        assert result.exit_code == 0, result.output
        kubectl_calls = [c for c in mock_run.call_args_list if _is_kubectl(c)]
        assert kubectl_calls == [], (
            f"kubectl was invoked during dry-run with --provider mock: {kubectl_calls}"
        )

    def test_apply_mock_returns_outcomes(self, tmp_path: Path) -> None:
        manifest = _write_manifest(tmp_path, _K8S_ESO_MANIFEST)
        with patch("subprocess.run"):
            result = _run(["apply", str(manifest), "--provider", "mock", "--auto-approve"])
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
            result = _run(["apply", str(manifest), "--provider", "mock", "--auto-approve"])
        assert result.exit_code == 0, result.output
        terraform_calls = [c for c in mock_run.call_args_list if _is_terraform(c)]
        assert terraform_calls == [], (
            f"terraform was invoked with --provider mock: {terraform_calls}"
        )

    def test_apply_mock_dry_run_does_not_invoke_terraform(self, tmp_path: Path) -> None:
        manifest = _write_manifest(tmp_path, _TERRAFORM_MANIFEST)
        with patch("subprocess.run") as mock_run:
            result = _run(["apply", str(manifest), "--provider", "mock", "--dry-run"])
        assert result.exit_code == 0, result.output
        terraform_calls = [c for c in mock_run.call_args_list if _is_terraform(c)]
        assert terraform_calls == [], (
            f"terraform was invoked during dry-run with --provider mock: {terraform_calls}"
        )

    def test_apply_mock_returns_outcomes(self, tmp_path: Path) -> None:
        manifest = _write_manifest(tmp_path, _TERRAFORM_MANIFEST)
        with patch("subprocess.run"):
            result = _run(["apply", str(manifest), "--provider", "mock", "--auto-approve"])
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


# ─── dry-run / mock never construct TerraformProvider or invoke kubectl ─────


class TestDryRunSkipsDeliveryProviders:
    """plan, apply --dry-run, envelope --dry-run, and mock never construct TerraformProvider."""

    def test_plan_mock_and_uninitialized_commander_skip_terraform_init(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        import subprocess

        from keeper_manifest.providers.terraform_provider import TerraformProvider

        manifest = _write_manifest(tmp_path, _TERRAFORM_MANIFEST)
        real_run = subprocess.run

        def _forbid_init(self: Any, *args: Any, **kwargs: Any) -> None:
            raise AssertionError("TerraformProvider.__init__ must not be called")

        def _forbid_tf(*args: Any, **kwargs: Any) -> Any:
            cmd = args[0] if args else (kwargs.get("args") or [])
            if isinstance(cmd, (list, tuple)) and cmd and str(cmd[0]) in {"terraform", "kubectl"}:
                raise AssertionError(f"delivery subprocess must not be called: {cmd}")
            return real_run(*args, **kwargs)

        monkeypatch.setattr(TerraformProvider, "__init__", _forbid_init)
        monkeypatch.setattr("subprocess.run", _forbid_tf)

        for provider in ("mock", "commander"):
            result = _run(["plan", str(manifest), "--provider", provider])
            assert result.exit_code in (0, 2), f"{provider}: {result.output}"

    def test_apply_mock_and_dry_run_skip_terraform_init(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        import subprocess

        from keeper_manifest.providers.terraform_provider import TerraformProvider

        manifest = _write_manifest(tmp_path, _TERRAFORM_MANIFEST)
        real_run = subprocess.run

        def _forbid_init(self: Any, *args: Any, **kwargs: Any) -> None:
            raise AssertionError("TerraformProvider.__init__ must not be called")

        def _forbid_tf(*args: Any, **kwargs: Any) -> Any:
            cmd = args[0] if args else (kwargs.get("args") or [])
            if isinstance(cmd, (list, tuple)) and cmd and str(cmd[0]) in {"terraform", "kubectl"}:
                raise AssertionError(f"delivery subprocess must not be called: {cmd}")
            return real_run(*args, **kwargs)

        monkeypatch.setattr(TerraformProvider, "__init__", _forbid_init)
        monkeypatch.setattr("subprocess.run", _forbid_tf)

        for args in (
            ["apply", str(manifest), "--provider", "mock", "--auto-approve"],
            ["apply", str(manifest), "--provider", "mock", "--dry-run"],
            ["apply", str(manifest), "--provider", "commander", "--dry-run"],
        ):
            result = _run(args)
            assert result.exit_code == 0, f"{args}: {result.output}"

    def test_apply_dry_run_commander_k8s_eso_skips_kubectl(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        import subprocess

        from keeper_manifest.providers.k8s_eso_provider import K8sEsoProvider

        manifest = _write_manifest(tmp_path, _K8S_ESO_MANIFEST)
        real_run = subprocess.run

        def _forbid_apply(self: Any, *args: Any, **kwargs: Any) -> Any:
            raise AssertionError("K8sEsoProvider.apply_plan must not run on --dry-run")

        def _forbid_kubectl(*args: Any, **kwargs: Any) -> Any:
            cmd = args[0] if args else (kwargs.get("args") or [])
            if isinstance(cmd, (list, tuple)) and cmd and str(cmd[0]) in {"terraform", "kubectl"}:
                raise AssertionError(f"delivery subprocess must not be called: {cmd}")
            return real_run(*args, **kwargs)

        monkeypatch.setattr(K8sEsoProvider, "_read_live", lambda self, _m: {})
        monkeypatch.setattr(K8sEsoProvider, "apply_plan", _forbid_apply)
        monkeypatch.setattr("subprocess.run", _forbid_kubectl)

        result = _run(["apply", str(manifest), "--provider", "commander", "--dry-run"])
        assert result.exit_code == 0, result.output

    def test_apply_envelope_dry_run_skips_terraform_and_k8s_delivery(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        from contextlib import nullcontext
        from types import SimpleNamespace

        import click
        import pytest

        from keeper_manifest.cli._apply.flow import apply_envelope_manifest
        from keeper_manifest.core.planner import build_plan
        from keeper_manifest.providers.k8s_eso_provider import K8sEsoProvider
        from keeper_manifest.providers.terraform_provider import TerraformProvider

        manifest_path = _write_manifest(tmp_path, _TERRAFORM_MANIFEST)

        def _forbid_init(self: Any, *args: Any, **kwargs: Any) -> None:
            raise AssertionError("TerraformProvider.__init__ must not be called")

        def _forbid_k8s_apply(self: Any, *args: Any, **kwargs: Any) -> Any:
            raise AssertionError("K8sEsoProvider.apply_plan must not be called")

        monkeypatch.setattr(TerraformProvider, "__init__", _forbid_init)
        monkeypatch.setattr(K8sEsoProvider, "apply_plan", _forbid_k8s_apply)

        plan_obj = build_plan("keeper-terraform.v1", [], [])
        bundle = SimpleNamespace(terraform=object(), k8s_eso=object())
        entry = SimpleNamespace(
            context=SimpleNamespace(name="delivery"),
            manifest_path=manifest_path,
            plan=plan_obj,
            bundle=bundle,
            override=None,
        )
        runtime = SimpleNamespace(
            CapabilityError=RuntimeError,
            EXIT_OK=0,
            EXIT_CONFLICT=1,
            _resolve_envelope_overrides=lambda _ctx, _opts: {},
            _ensure_envelope_overrides=lambda *_a: None,
            ordered_contexts=lambda ctxs: list(ctxs),
            _reset_envelope_provider_cache=lambda _ctx: None,
            apply_context_env=lambda _ov: nullcontext(),
            materialize_context_manifest=lambda _p, _c: tmp_path / "ctx.yaml",
            _enforce_plaintext_credentials_allowed=lambda *_a, **_kw: False,
            _build_plan=lambda ctx, _p, **_kw: (
                ctx.obj.__setitem__("_plan_bundle", bundle) or plan_obj
            ),
            _EnvelopePlanEntry=lambda **kw: SimpleNamespace(**kw),
            _exit_from_plan=lambda _p: 0,
        )
        renderer = SimpleNamespace(render_plan=lambda _p: "plan")
        for provider_name in ("mock", "commander"):
            ctx = click.Context(click.Command("apply"))
            ctx.obj = {"provider": provider_name, "renderer": renderer}
            options = SimpleNamespace(
                prebuilt_plan=None,
                allow_plaintext_credentials=False,
                ack_sealed=False,
                dry_run=True,
                allow_delete=False,
                auto_approve=False,
                confirm=None,
            )
            envelope = SimpleNamespace(contexts=[entry.context])
            with pytest.raises(SystemExit) as exc_info:
                apply_envelope_manifest(
                    runtime,
                    ctx,
                    manifest_path,
                    envelope=envelope,
                    options=options,
                    state_from=None,
                )
            assert exc_info.value.code == 0
