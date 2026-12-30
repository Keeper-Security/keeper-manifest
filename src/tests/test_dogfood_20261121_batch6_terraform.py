"""Regression tests for 2026-11-21 dogfood Batch 6 (Terraform integration):
TF-04, TF-05, TF-06, TF-07, TF-09, TF-10, TF-12.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner

from keeper_manifest.cli import main as cli_main
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.models_terraform import TerraformIntegrationManifestV1
from keeper_manifest.providers.terraform_provider import (
    GENERATED_TF,
    TerraformProvider,
    render_terraform_hcl,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]
_BRIDGE_PATH = (
    _REPO_ROOT
    / "integrations/terraform/modules/keeper_pam_environment/scripts/keeper_manifest_tf_bridge.py"
)
_MAIN_TF_PATH = _REPO_ROOT / "integrations/terraform/modules/keeper_pam_environment/main.tf"


def _write_stub_km(tmp_path: Path, body: str) -> Path:
    bin_dir = tmp_path / "km-bin"
    bin_dir.mkdir(exist_ok=True)
    py_script = tmp_path / "stub-km.py"
    py_script.write_text(f"{body}\n", encoding="utf-8")
    if os.name == "nt":
        stub = bin_dir / "keeper-manifest.cmd"
        stub.write_text(
            f'@echo off\r\n"{sys.executable}" "{py_script}" %*\r\n',
            encoding="utf-8",
        )
    else:
        stub = bin_dir / "keeper-manifest"
        stub.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "{py_script}" "$@"\n',
            encoding="utf-8",
        )
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return stub


def _run_bridge_isolated(
    query: dict[str, str],
    *,
    env: dict[str, str] | None = None,
    resolved_bin: str | None = None,
) -> subprocess.CompletedProcess[str]:
    run_env = os.environ.copy()
    run_env.pop("PYTHONPATH", None)
    if env:
        run_env.update(env)
    if resolved_bin is None:
        return subprocess.run(
            [sys.executable, "-I", str(_BRIDGE_PATH)],
            input=json.dumps(query),
            capture_output=True,
            text=True,
            env=run_env,
            timeout=30,
        )
    # Run under `python3 -I`, stubbing only `_resolve_safe_km_bin` so protocol tests
    # can execute a tmp_path stub without weakening RT-23 path-separator/tempdir checks.
    runner = (
        "import importlib.util, sys\n"
        f"spec = importlib.util.spec_from_file_location('tf_bridge', {str(_BRIDGE_PATH)!r})\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        f"mod._resolve_safe_km_bin = lambda _name: {resolved_bin!r}\n"
        "mod.main()\n"
    )
    return subprocess.run(
        [sys.executable, "-I", "-c", runner],
        input=json.dumps(query),
        capture_output=True,
        text=True,
        env=run_env,
        timeout=30,
    )


# ── TF-04: stdlib-only bridge works under `python3 -I` ───────────────────────


def test_tf04_bridge_is_stdlib_only_and_runs_under_python_isolated_mode(
    tmp_path: Path,
) -> None:
    import ast

    src = _BRIDGE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert "keeper_manifest" not in imported
    assert imported <= set(sys.stdlib_module_names)

    stub = _write_stub_km(
        tmp_path,
        (
            "import json, sys\n"
            "print(json.dumps({"
            "'manifest_name': 'acme-tf', "
            "'summary': {'create': 2, 'update': 1, 'delete': 0, 'conflict': 0, 'noop': 3, 'skip': 0}, "
            "'changes': [{'kind': 'create', 'uid_ref': 'r1', 'resource_type': 'login', 'after': {'title': 'r1'}}]"
            "}))\n"
            "sys.exit(2)\n"
        ),
    )

    proc = _run_bridge_isolated(
        {
            "manifest_path": str(tmp_path / "manifest.yaml"),
            "provider": "mock",
        },
        resolved_bin=str(stub),
    )
    assert proc.returncode == 0, f"stderr={proc.stderr} stdout={proc.stdout}"
    data = json.loads(proc.stdout)
    assert data["exit_code"] == "2"
    assert data["create"] == "2"
    assert data["update"] == "1"
    assert data["skip"] == "0"
    assert data["manifest_name"] == "acme-tf"
    assert data["json_parse_error"] == ""
    assert len(data["plan_digest"]) == 64


# ── TF-05: exit code 2 with invalid/missing JSON summary fails non-zero ──────


@pytest.mark.parametrize(
    "stub_stdout",
    [
        "",
        "validation failed: unknown key 'projects'",
        json.dumps({"valid": False, "error": "schema error"}),
    ],
)
def test_tf05_bridge_fails_nonzero_on_exit2_parse_error_or_missing_summary(
    tmp_path: Path,
    stub_stdout: str,
) -> None:
    stub = _write_stub_km(
        tmp_path,
        f"import sys\nsys.stdout.write({stub_stdout!r})\nsys.exit(2)\n",
    )
    proc = _run_bridge_isolated(
        {
            "manifest_path": str(tmp_path / "bad.yaml"),
            "provider": "mock",
            "keeper_manifest_bin": str(stub),
        }
    )
    assert proc.returncode != 0, f"expected non-zero, got stdout={proc.stdout}"
    payload = json.loads(proc.stdout)
    assert payload["json_parse_error"] != ""


# ── TF-06: every integrations/terraform/examples/**/*.yaml validates cleanly ─


def test_tf06_all_terraform_example_manifests_validate_cleanly() -> None:
    example_root = _REPO_ROOT / "integrations/terraform/examples"
    yamls = sorted(example_root.rglob("*.yaml"))
    assert yamls, f"expected example manifests under {example_root}"

    runner = CliRunner()
    for path in yamls:
        res = runner.invoke(cli_main, ["validate", str(path)], catch_exceptions=False)
        assert res.exit_code == 0, f"{path} failed validation: {res.output}"

    acme_manifest = (example_root / "acme-lab/manifest.yaml").read_text(encoding="utf-8")
    assert "REPLACE_ME" not in acme_manifest
    assert "\nprojects:" not in acme_manifest


# ── TF-07: validate mode, FileNotFoundError, fail_on_conflict, plan_digest ───


def test_tf07_bridge_validate_command_and_missing_binary_and_conflicts(
    tmp_path: Path,
) -> None:
    # 1. FileNotFoundError caught cleanly (no Python traceback)
    missing = _run_bridge_isolated(
        {
            "manifest_path": str(tmp_path / "m.yaml"),
            "provider": "mock",
        },
        env={"PATH": str(tmp_path / "missing-bin")},
    )
    assert missing.returncode == 1
    assert "Traceback" not in missing.stderr
    missing_payload = json.loads(missing.stdout)
    assert "not found" in missing_payload["json_parse_error"].lower()

    # 2. command == "validate" succeeds on valid JSON
    ok_validate_stub = _write_stub_km(
        tmp_path,
        "import json, sys\nprint(json.dumps({'valid': True, 'manifest_name': 'v1'}))\nsys.exit(0)\n",
    )
    ok_val = _run_bridge_isolated(
        {
            "manifest_path": str(tmp_path / "m.yaml"),
            "command": "validate",
        },
        resolved_bin=str(ok_validate_stub),
    )
    assert ok_val.returncode == 0, ok_val.stdout

    # 3. command == "validate" fails when valid=False
    bad_validate_stub = _write_stub_km(
        tmp_path,
        "import json, sys\nprint(json.dumps({'valid': False, 'error': 'bad'}))\nsys.exit(2)\n",
    )
    bad_val = _run_bridge_isolated(
        {
            "manifest_path": str(tmp_path / "m.yaml"),
            "command": "validate",
        },
        resolved_bin=str(bad_validate_stub),
    )
    assert bad_val.returncode == 2

    # 4. fail_on_conflict="false" returns exit 0 on rc=4 so has_conflicts is reachable
    conflict_stub = _write_stub_km(
        tmp_path,
        (
            "import json, sys\n"
            "print(json.dumps({'manifest_name': 'c1', "
            "'summary': {'create': 0, 'update': 0, 'delete': 0, 'conflict': 1, 'noop': 0, 'skip': 0}}))\n"
            "sys.exit(4)\n"
        ),
    )
    c_fail = _run_bridge_isolated(
        {
            "manifest_path": str(tmp_path / "m.yaml"),
            "fail_on_conflict": "true",
        },
        resolved_bin=str(conflict_stub),
    )
    assert c_fail.returncode == 4

    c_pass = _run_bridge_isolated(
        {
            "manifest_path": str(tmp_path / "m.yaml"),
            "fail_on_conflict": "false",
        },
        resolved_bin=str(conflict_stub),
    )
    assert c_pass.returncode == 0
    assert json.loads(c_pass.stdout)["exit_code"] == "4"


def test_tf07_plan_digest_ignores_volatile_stderr_and_changes_on_remote_drift(
    tmp_path: Path,
) -> None:
    def _run_with(stderr_msg: str, create_count: int) -> str:
        stub = _write_stub_km(
            tmp_path,
            (
                "import json, sys\n"
                f"sys.stderr.write({stderr_msg!r})\n"
                f"print(json.dumps({{'manifest_name': 'd', 'summary': {{'create': {create_count}, 'update': 0, 'delete': 0, 'conflict': 0, 'noop': 0, 'skip': 0}}}}))\n"
                "sys.exit(2)\n"
            ),
        )
        proc = _run_bridge_isolated(
            {"manifest_path": str(tmp_path / "m.yaml")},
            resolved_bin=str(stub),
        )
        assert proc.returncode == 0
        return json.loads(proc.stdout)["plan_digest"]

    d1 = _run_with("timestamp=10:00:01 warning", create_count=1)
    d2 = _run_with("timestamp=10:05:59 warning", create_count=1)
    d3 = _run_with("timestamp=10:05:59 warning", create_count=2)
    assert d1 == d2
    assert d1 != d3


def test_tf07_main_tf_exposes_new_vars_triggers_and_destroy_provisioner() -> None:
    hcl = _MAIN_TF_PATH.read_text(encoding="utf-8")
    assert "^(commander|kpr|service|mock)$" in hcl
    for var_name in (
        'variable "python_executable"',
        'variable "keeper_manifest_bin"',
        'variable "config_path"',
        'variable "folder_uid"',
        'variable "target_mc"',
        'variable "extra_args"',
        'variable "fail_on_conflict"',
        'variable "destroy_behavior"',
        'variable "destroy_manifest_path"',
    ):
        assert var_name in hcl, f"missing {var_name} in main.tf"
    assert "plan_digest" in hcl
    assert "when = destroy" in hcl


# ── TF-09: TerraformProvider diffs desired HCL on disk BEFORE terraform plan ─


def _make_tf_manifest(tf_resource_type: str) -> TerraformIntegrationManifestV1:
    return TerraformIntegrationManifestV1.model_validate(
        {
            "schema": "keeper-terraform.v1",
            "resource_mappings": [
                {
                    "keeper_manifest_family": "pam-environment.v1",
                    "tf_resource_type": tf_resource_type,
                    "direction": "keeper_manifest_source",
                }
            ],
        }
    )


def test_tf09_plan_diffs_hcl_before_invoking_terraform_plan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / ".terraform").mkdir()
    manifest_v1 = _make_tf_manifest("secretsmanager_pam_machine")
    manifest_v2 = _make_tf_manifest("commander_secrets_manager")

    run_mock = MagicMock(
        return_value=subprocess.CompletedProcess(
            args=["terraform", "plan", "-json"],
            returncode=0,
            stdout='{"type":"change_summary","changes":{"add":0,"change":0,"remove":0}}\n',
            stderr="",
        )
    )
    monkeypatch.setattr("keeper_manifest.providers.terraform_provider.subprocess.run", run_mock)
    monkeypatch.setattr(
        "keeper_manifest.providers.terraform_provider._resolve_terraform_bin",
        lambda _workdir: sys.executable,
    )

    provider = TerraformProvider(workdir=tmp_path, allow_execution=True)

    # 1. Missing keeper_pam_generated.tf -> CREATE even when terraform plan reports 0 changes
    p_missing = provider.plan(manifest_v1)
    assert [c.kind for c in p_missing.changes] == [ChangeKind.CREATE]

    # 2. Write v1 HCL -> matching file runs terraform plan -> NOOP
    (tmp_path / GENERATED_TF).write_text(
        render_terraform_hcl(manifest_v1), encoding="utf-8", newline="\n"
    )
    p_clean = provider.plan(manifest_v1)
    assert [c.kind for c in p_clean.changes] == [ChangeKind.NOOP]

    # 3. Edit manifest to v2 -> byte-diff detects drift -> UPDATE even when terraform plan reports 0 changes
    p_drift = provider.plan(manifest_v2)
    assert [c.kind for c in p_drift.changes] == [ChangeKind.UPDATE]


# ── TF-10: keeper-terraform.v1 apply skips Commander session auth ────────────


def test_tf10_apply_terraform_manifest_with_commander_provider_needs_no_keeper_auth(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    manifest_path = tmp_path / "tf-mapping.yaml"
    manifest_path.write_text(
        "schema: keeper-terraform.v1\n"
        "resource_mappings:\n"
        "  - keeper_manifest_family: pam-environment.v1\n"
        "    tf_resource_type: secretsmanager_pam_machine\n"
        "    direction: keeper_manifest_source\n",
        encoding="utf-8",
    )

    def _forbidden_auth(self, *args, **kwargs):
        raise AssertionError(
            "Commander auth must NOT be invoked for local keeper-terraform.v1 apply"
        )

    monkeypatch.setattr(CommanderCliProvider, "_get_keeper_params", _forbidden_auth)
    monkeypatch.setattr(CommanderCliProvider, "_context_identity_for_params", _forbidden_auth)

    tf_calls: list[list[str]] = []

    def _fake_tf_run(cmd, **kwargs):
        tf_calls.append(list(cmd))
        for arg in cmd:
            if isinstance(arg, str) and arg.startswith("-out="):
                Path(arg.removeprefix("-out=")).write_bytes(b"saved-plan")
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(
        "keeper_manifest.providers.terraform_provider._resolve_terraform_bin",
        lambda _workdir: sys.executable,
    )
    monkeypatch.setattr("keeper_manifest.providers.terraform_provider.subprocess.run", _fake_tf_run)

    runner = CliRunner()
    # Unbound live --auto-approve fails closed before touching Keeper auth.
    unbound = runner.invoke(
        cli_main,
        [
            "--provider",
            "commander",
            "apply",
            str(manifest_path),
            "--auto-approve",
            "--allow-terraform-execution",
        ],
        catch_exceptions=False,
    )
    assert unbound.exit_code == 5, unbound.output
    assert "live --auto-approve requires --plan" in unbound.output
    # Interactive confirmation runs local keeper-terraform.v1 apply with zero Keeper auth.
    res = runner.invoke(
        cli_main,
        [
            "--provider",
            "commander",
            "apply",
            str(manifest_path),
            "--allow-terraform-execution",
        ],
        input="y\n",
        catch_exceptions=False,
    )
    assert res.exit_code == 0, res.output
    assert (tmp_path / GENERATED_TF).is_file()
    real_tf_calls = [c for c in tf_calls if c and c[0] == sys.executable]
    assert len(real_tf_calls) == 2
    assert real_tf_calls[0][:2] == [sys.executable, "plan"]
    assert real_tf_calls[0][2].startswith("-out=")
    saved_plan = real_tf_calls[0][2].removeprefix("-out=")
    assert real_tf_calls[1] == [sys.executable, "apply", saved_plan]
    assert "-auto-approve" not in real_tf_calls[1]


# ── TF-12: examples & docs updated to real Keeper TF provider types ──────────


def test_tf12_examples_and_interop_docs_reference_real_provider_types() -> None:
    for rel in (
        "examples/terraform/acme-terraform.yaml",
        "examples/pam/acme-terraform-mappings.yaml",
    ):
        path = _REPO_ROOT / rel
        text = path.read_text(encoding="utf-8")
        assert "keeper_pam_environment" not in text
        assert "keeper_record" not in text
        assert "keeper_secrets_manager_application" not in text
        assert "secretsmanager_pam_machine" in text
        assert "secretsmanager_login" in text

        res = CliRunner().invoke(cli_main, ["validate", str(path)], catch_exceptions=False)
        assert res.exit_code == 0, f"{rel} failed validate: {res.output}"

    interop = (_REPO_ROOT / "docs/about/TERRAFORM_INTEROP.md").read_text(encoding="utf-8")
    assert "Keeper-Security/commander" in interop
    assert "-q y" in interop
    assert "commander_managed_company" in interop
    assert "ephemeral" in interop
    assert "terraform import" in interop


def test_terraform_provider_offline_plan_skips_subprocess_even_when_initialized(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from keeper_manifest.core.models_terraform import TerraformIntegrationManifestV1
    from keeper_manifest.providers.terraform_provider import TerraformProvider

    (tmp_path / ".terraform").mkdir()
    manifest = TerraformIntegrationManifestV1.model_validate(
        {
            "schema": "keeper-terraform.v1",
            "resource_mappings": [
                {
                    "keeper_manifest_family": "keeper-vault.v1",
                    "tf_resource_type": "secretsmanager_login",
                    "direction": "keeper_manifest_source",
                }
            ],
        }
    )

    def boom(*_args, **_kwargs):
        raise AssertionError("terraform subprocess must not run when offline=True")

    monkeypatch.setattr("keeper_manifest.providers.terraform_provider.subprocess.run", boom)
    plan = TerraformProvider(workdir=tmp_path).plan(manifest, offline=True)
    assert plan.creates
