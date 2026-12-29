"""Regression tests for untrusted-checkout isolation follow-up hardening."""

from __future__ import annotations

import inspect
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

posix_only = pytest.mark.skipif(os.name == "nt", reason="uses POSIX shell stubs")
REPO = Path(__file__).resolve().parents[2]

_TERRAFORM_MANIFEST = (
    "schema: keeper-terraform.v1\n"
    "resource_mappings:\n"
    "  - keeper_manifest_family: pam-environment.v1\n"
    "    tf_resource_type: secretsmanager_pam_machine\n"
    "    direction: keeper_manifest_source\n"
)


def _script(path: Path, body: str) -> Path:
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


def _write_terraform_workspace(tmp_path: Path) -> tuple[Path, Path, Path]:
    workspace = tmp_path / "tf"
    workspace.mkdir()
    (workspace / ".terraform").mkdir()
    manifest = workspace / "terraform.yaml"
    manifest.write_text(_TERRAFORM_MANIFEST, encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    marker = tmp_path / "terraform-ran"
    _script(
        bin_dir / "terraform",
        f'printf "%s\\n" "$*" >> "{marker}"\necho "{{}}"\n',
    )
    return manifest, bin_dir, marker


def _prepend_path(monkeypatch: pytest.MonkeyPatch, bin_dir: Path) -> None:
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")


def _allow_test_stub(monkeypatch: pytest.MonkeyPatch, stub: Path) -> None:
    from keeper_manifest.core import safe_subprocess

    allowed = os.path.realpath(str(stub))
    real_untrusted = safe_subprocess._reject_untrusted_executable
    real_writable = safe_subprocess._check_writable_untrusted_parent
    real_explicit_pin = safe_subprocess._check_explicit_pin_executable
    real_temp = safe_subprocess._reject_temp_root_executable

    def _untrusted(name: str, resolved: str, *, untrusted_roots: tuple[str, ...]) -> None:
        if os.path.realpath(resolved) == allowed:
            return
        real_untrusted(name, resolved, untrusted_roots=untrusted_roots)

    def _writable(name: str, resolved: str) -> None:
        if os.path.realpath(resolved) == allowed:
            return
        real_writable(name, resolved)

    def _explicit_pin(name: str, resolved: str) -> None:
        if os.path.realpath(resolved) == allowed:
            return
        real_explicit_pin(name, resolved)

    def _temp(name: str, resolved: str) -> None:
        if os.path.realpath(resolved) == allowed:
            return
        real_temp(name, resolved)

    monkeypatch.setattr(safe_subprocess, "_reject_untrusted_executable", _untrusted)
    monkeypatch.setattr(safe_subprocess, "_check_writable_untrusted_parent", _writable)
    monkeypatch.setattr(safe_subprocess, "_check_explicit_pin_executable", _explicit_pin)
    monkeypatch.setattr(safe_subprocess, "_reject_temp_root_executable", _temp)


# A1 ---------------------------------------------------------------------------
def test_a1_scanner_bridge_ignores_shadow_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest.integrations.secret_scanner_bridge import trigger_rotation

    marker = tmp_path / "shadow-ran"
    package = tmp_path / "checkout" / "keeper_manifest"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "__main__.py").write_text(f"open({str(marker)!r}, 'w').close()\n", encoding="utf-8")
    manifest = tmp_path / "rotation.yaml"
    manifest.write_text(
        "schema: rotation-policy.v1\npolicies:\n  - name: p\n    resource_uid_ref: db.one\n",
        encoding="utf-8",
    )
    # Guarantee the child CLI cannot authenticate against any live tenant.
    for name in [n for n in os.environ if n.startswith(("KEEPER_", "KSM_"))]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("KEEPER_BIN", str(tmp_path / "no-such-keeper"))
    monkeypatch.chdir(tmp_path / "checkout")
    trigger_rotation("db.one", str(manifest))
    assert not marker.exists()


# A2 ---------------------------------------------------------------------------
def test_a2_child_env_helper_anchors_all_config_vars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest.core.child_cwd import child_env_for_private_cwd

    monkeypatch.chdir(tmp_path)
    source = {
        "KEEPER_CONFIG_FILE": "cfg-file.json",
        "KEEPER_CONFIG": "./cfg.json",
        "KEEPER_COMMANDER_CONFIG": "sub/cmd.json",
        "UNRELATED": "rel/value",
    }
    anchored = child_env_for_private_cwd(source)
    assert anchored["KEEPER_CONFIG_FILE"] == str((tmp_path / "cfg-file.json").resolve())
    assert anchored["KEEPER_CONFIG"] == str((tmp_path / "cfg.json").resolve())
    assert anchored["KEEPER_COMMANDER_CONFIG"] == str((tmp_path / "sub" / "cmd.json").resolve())
    assert anchored["UNRELATED"] == "rel/value"
    # Caller mapping must not be mutated.
    assert source["KEEPER_CONFIG_FILE"] == "cfg-file.json"

    empty_anchored = child_env_for_private_cwd({"KEEPER_CONFIG_FILE": "", "KEEPER_CONFIG": "   "})
    assert empty_anchored["KEEPER_CONFIG_FILE"] == ""
    assert empty_anchored["KEEPER_CONFIG"] == "   "


@posix_only
def test_a2_relative_keeper_config_file_survives_private_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest.cli._report.runner import run_keeper_passthrough
    from keeper_manifest.providers._commander.transport_helpers import _bounded_subprocess_run

    keeper = _script(
        tmp_path / "keeper", 'test -f "$KEEPER_CONFIG_FILE" && echo FOUND || echo MISSING\n'
    )
    _allow_test_stub(monkeypatch, keeper)
    (tmp_path / "rel.json").write_text("{}", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("KEEPER_CONFIG_FILE", "rel.json")
    result = run_keeper_passthrough(
        ["whoami"], keeper_bin=str(keeper), config_file=None, password=None
    )
    assert "FOUND" in result.stdout
    assert "FOUND" in _bounded_subprocess_run([str(keeper)]).stdout


@posix_only
def test_a2_all_private_cwd_callers_anchor_keeper_config_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest.cli import cmd_history
    from keeper_manifest.integrations import eso_bridge
    from keeper_manifest.providers import commander_version

    cfg = tmp_path / "rel.json"
    cfg.write_text("{}", encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    seen_env = tmp_path / "seen-env"
    keeper_stub = _script(
        bin_dir / "keeper",
        f'printf "%s\\n" "$KEEPER_CONFIG_FILE" >> "{seen_env}"\n'
        'if [ "$1" = "--version" ]; then echo "18.2.2"; exit 0; fi\n'
        'if [ "$1" = "tree" ]; then echo "--format json --shares permission"; exit 0; fi\n'
        'if [ "$1" = "get" ]; then echo "{\\"record_uid\\":\\"AAAAAAAAAAAAAAAAAAAAAA\\"}"; exit 0; fi\n'
        'echo "[]"\n',
    )
    _allow_test_stub(monkeypatch, keeper_stub)
    expected = str(cfg.resolve())
    monkeypatch.chdir(tmp_path)
    _prepend_path(monkeypatch, bin_dir)
    monkeypatch.setenv("KEEPER_CONFIG_FILE", "rel.json")
    monkeypatch.setattr(commander_version, "get_commander_version", lambda: (18, 2, 2))
    monkeypatch.setattr(commander_version, "supports_export_owned_only", lambda: False)

    assert cmd_history._run_audit_log_report() == []
    assert commander_version.keeper_binary_version() == "18.2.2"
    commander_version.supports_tree_format_json_shares.cache_clear()
    try:
        assert commander_version.supports_tree_format_json_shares() is True
    finally:
        commander_version.supports_tree_format_json_shares.cache_clear()
    # Popen path in eso_bridge._resolve_via_commander.
    assert eso_bridge._resolve_via_commander("AAAAAAAAAAAAAAAAAAAAAA") is not None

    # Patched UserCommandExec.run path in eso_bridge._resolve_via_commander.
    captured_eso_env: dict[str, str] = {}

    def fake_run(_command, **kwargs):
        captured_eso_env.update(kwargs["env"])
        out_fd = kwargs.get("stdout")
        if isinstance(out_fd, int):
            os.write(out_fd, json.dumps({"record_uid": "AAAAAAAAAAAAAAAAAAAAAA"}).encode("utf-8"))
        return subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=b"",
            stderr=b"",
        )

    with (
        patch.object(eso_bridge, "resolve_safe_keeper_executable", return_value="/usr/bin/true"),
        patch.object(eso_bridge.UserCommandExec, "run", side_effect=fake_run),
    ):
        assert eso_bridge._resolve_via_commander("AAAAAAAAAAAAAAAAAAAAAA") is not None
    assert captured_eso_env["KEEPER_CONFIG_FILE"] == expected

    lines = seen_env.read_text(encoding="utf-8").splitlines()
    # cmd_history and eso_bridge anchor KEEPER_CONFIG_FILE;
    # commander_version probes use TrustedToolExec and scrub it.
    assert lines == [expected, "", "", expected]


def test_a2_scanner_bridge_anchors_relative_config_env_vars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest.integrations.secret_scanner_bridge import trigger_rotation

    manifest = tmp_path / "rotation.yaml"
    manifest.write_text(
        "schema: rotation-policy.v1\npolicies:\n  - name: p\n    resource_uid_ref: db.one\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("KEEPER_CONFIG_FILE", "rel-file.json")
    monkeypatch.setenv("KEEPER_CONFIG", "rel.json")
    monkeypatch.setenv("KEEPER_COMMANDER_CONFIG", "rel-cmd.json")
    from keeper_manifest.core.child_cwd import child_env_for_private_cwd

    with patch("subprocess.run") as mock_run:
        result = trigger_rotation("db.one", str(manifest))
    mock_run.assert_not_called()
    assert result["triggered"] is False
    assert result["supported"] is False
    env = child_env_for_private_cwd()
    assert env["KEEPER_CONFIG_FILE"] == str((tmp_path / "rel-file.json").resolve())
    assert env["KEEPER_CONFIG"] == str((tmp_path / "rel.json").resolve())
    assert env["KEEPER_COMMANDER_CONFIG"] == str((tmp_path / "rel-cmd.json").resolve())


# A3 / A4 ----------------------------------------------------------------------
@pytest.mark.parametrize("verb", ["plan", "apply", "diff", "ci-check"])
def test_a3_terraform_opt_in_exists_on_every_planning_command(verb: str) -> None:
    from keeper_manifest.cli.main import main

    result = CliRunner().invoke(main, [verb, "--help"])
    assert "--allow-terraform-execution" in result.output


@posix_only
@pytest.mark.parametrize("verb", ["diff", "ci-check"])
def test_a3_diff_and_ci_check_gate_terraform_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, verb: str
) -> None:
    from keeper_manifest.cli.main import main

    manifest, bin_dir, marker = _write_terraform_workspace(tmp_path)
    _prepend_path(monkeypatch, bin_dir)
    _allow_test_stub(monkeypatch, bin_dir / "terraform")
    runner = CliRunner()

    refused = runner.invoke(main, ["--provider", "commander", verb, str(manifest)])
    assert refused.exit_code != 0
    assert "Refusing to execute Terraform workspace code" in refused.output
    assert "--allow-terraform-execution" in refused.output
    assert not marker.exists()

    allowed = runner.invoke(
        main,
        ["--provider", "commander", verb, str(manifest), "--allow-terraform-execution"],
    )
    assert "Refusing to execute Terraform workspace code" not in allowed.output
    assert marker.exists()


@pytest.mark.parametrize("name", ["plan", "apply", "diff"])
def test_a4_shim_exposes_terraform_opt_in_defaulting_off(name: str) -> None:
    from keeper_manifest import shim

    parameter = inspect.signature(getattr(shim, name)).parameters["allow_terraform_execution"]
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is False


@posix_only
def test_a4_shim_plan_apply_and_diff_gate_terraform_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import click

    from keeper_manifest import shim

    manifest, bin_dir, marker = _write_terraform_workspace(tmp_path)
    _prepend_path(monkeypatch, bin_dir)
    _allow_test_stub(monkeypatch, bin_dir / "terraform")

    # shim.plan
    with pytest.raises(click.ClickException, match="Refusing to execute Terraform workspace code"):
        shim.plan(manifest, provider="commander")
    assert not marker.exists()
    shim.plan(manifest, provider="commander", allow_terraform_execution=True)
    assert marker.exists()
    marker.unlink()

    # shim.apply (dry_run=True path goes through _apply_manifest)
    refused_dry = shim.apply(manifest, provider="commander", dry_run=True, auto_approve=True)
    assert refused_dry.exit_code != 0
    assert "Refusing to execute Terraform workspace code" in refused_dry.stderr
    assert not marker.exists()
    allowed_dry = shim.apply(
        manifest,
        provider="commander",
        dry_run=True,
        auto_approve=True,
        allow_terraform_execution=True,
    )
    assert "Refusing to execute Terraform workspace code" not in allowed_dry.stderr
    assert marker.exists()
    marker.unlink()

    # shim.apply (dry_run=False path goes through run_apply_command_body)
    refused_live = shim.apply(manifest, provider="commander", dry_run=False, auto_approve=True)
    assert refused_live.exit_code != 0
    assert "Refusing to execute Terraform workspace code" in refused_live.stderr
    assert not marker.exists()
    allowed_live = shim.apply(
        manifest,
        provider="commander",
        dry_run=False,
        auto_approve=True,
        allow_terraform_execution=True,
    )
    assert "Refusing to execute Terraform workspace code" not in allowed_live.stderr
    assert marker.exists()
    marker.unlink()

    # shim.diff
    refused_diff = shim.diff(manifest, provider="commander")
    assert refused_diff.exit_code != 0
    assert "Refusing to execute Terraform workspace code" in refused_diff.stderr
    assert not marker.exists()
    allowed_diff = shim.diff(manifest, provider="commander", allow_terraform_execution=True)
    assert "Refusing to execute Terraform workspace code" not in allowed_diff.stderr
    assert marker.exists()


# A5 ---------------------------------------------------------------------------
def test_a5_mcp_template_uses_safe_path() -> None:
    text = (REPO / "examples" / "mcp-servers.template.json").read_text(encoding="utf-8")
    assert text.count('"-m"') == text.count('"-P", "-m"') > 0


def test_a5_bootstrap_example_and_smoke_scenarios_use_safe_path() -> None:
    bootstrap_py = (REPO / "examples" / "06-msp-target-admin-bootstrap" / "bootstrap.py").read_text(
        encoding="utf-8"
    )
    bootstrap_readme = (
        REPO / "examples" / "06-msp-target-admin-bootstrap" / "README.md"
    ).read_text(encoding="utf-8")
    scenarios_py = (REPO / "scripts" / "smoke" / "scenarios.py").read_text(encoding="utf-8")

    assert bootstrap_py.count('"-m"') == bootstrap_py.count('"-P",\n        "-m"') > 0
    assert '"-P", "-m", "keepercommander"' in bootstrap_readme
    assert scenarios_py.count('"-m",\n            "keeper_manifest.cli"') == 2
    assert scenarios_py.count('"-P",\n            "-m",\n            "keeper_manifest.cli"') == 2


assert sys.version_info >= (3, 11)  # `-P` requires 3.11, matching requires-python
