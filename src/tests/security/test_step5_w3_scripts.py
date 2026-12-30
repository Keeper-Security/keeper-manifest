"""Holdout security tests for Step 5 Python Wave 3 (integrations & repo scripts).

Verifies:
1. Poisoned loader/secret environment variables do not leak into Pulumi,
   Terraform bridge, or script subprocess wrappers.
2. Bounded YAML loading rejects YAML alias bombs and duplicate mapping keys in
   smoke and coverage scripts.
3. Atomic script writers and exclusive lock creation refuse symlink targets
   without modifying the symlink target.
4. Zero remaining raw file writes, unscrubbed subprocesses, or raw YAML loads
   in any migrated W3 file (AST check via boundary_guard).
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SMOKE_DIR = _REPO_ROOT / "scripts" / "smoke"

_W3_FILES: tuple[str, ...] = (
    "integrations/pulumi/keeper_pam/__init__.py",
    "integrations/terraform/modules/keeper_pam_environment/scripts/keeper_manifest_tf_bridge.py",
    "scripts/security/mitigate_dependency_cves.py",
    "scripts/security/execution_surface.py",
    "scripts/release/automate_release_pr.py",
    "scripts/coverage/capability_audit.py",
    "scripts/sync/baseline.py",
    "scripts/sync/snapshot.py",
    "scripts/sync/extractor.py",
    "scripts/smoke/_runner.py",
    "scripts/smoke/scenarios.py",
    "scripts/smoke/live_two_account_adversarial.py",
    "scripts/smoke/_live_ops.py",
    "scripts/smoke/_manifests.py",
    "scripts/smoke/parallel_guard.py",
)

_POISON_ENV: dict[str, str] = {
    "LD_PRELOAD": "/nonexistent/evil.so",
    "DYLD_INSERT_LIBRARIES": "/nonexistent/evil.dylib",
    "BASH_ENV": "/nonexistent/evil.sh",
    "AWS_SECRET_ACCESS_KEY": "sentinel-aws-secret",  # pragma: allowlist secret
    "GH_TOKEN": "sentinel-gh-token",  # pragma: allowlist secret
    "UNRELATED_SECRET": "sentinel-unrelated-secret",  # pragma: allowlist secret
    "PYTHONPATH": "/nonexistent/evil-py",
    "NODE_OPTIONS": "--require=/nonexistent/evil.js",
}

_YAML_BOMB = (
    "a: &a [x, x, x, x, x, x, x, x, x, x]\n"
    "b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\n"
    "c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]\n"
    "d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]\n"
    "e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]\n"
    "f: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e, *e]\n"
    "schema: keeper-vault.v1\n"
)

_YAML_DUP_KEYS = "schema: keeper-vault.v1\nschema: keeper-pam.v1\n"


def _load_file_module(name: str, rel_path: str) -> types.ModuleType:
    path = _REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _poison_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in _POISON_ENV.items():
        monkeypatch.setenv(key, value)


# ── 1. Subprocess environment scrubbing ──────────────────────────────────────


def test_pulumi_subprocess_scrubs_poisoned_env(monkeypatch: pytest.MonkeyPatch) -> None:
    _poison_ambient(monkeypatch)
    monkeypatch.setenv("KEEPER_AMBIENT_LEAK", "sentinel-keeper-ambient")
    mod = _load_file_module("w3_pulumi_holdout", "integrations/pulumi/keeper_pam/__init__.py")
    monkeypatch.setattr(
        mod,
        "_resolve_keeper_manifest_executable",
        lambda _path: ("/usr/local/bin/keeper-manifest", "/usr/bin:/bin"),
    )
    fake = MagicMock(returncode=0, stdout='{"summary": {}}', stderr="")
    with patch("subprocess.run", return_value=fake) as mock_run:
        rc, _out, _err, timed_out = mod._execute_keeper_manifest_raw(
            "plan",
            "manifest.yaml",
            {"KEEPER_EMAIL": "operator@example.invalid"},
        )
    assert rc == 0 and timed_out is False
    child_env = mock_run.call_args.kwargs["env"]
    assert mock_run.call_args.kwargs["shell"] is False
    assert child_env["KEEPER_EMAIL"] == "operator@example.invalid"
    for blocked in (*_POISON_ENV, "KEEPER_AMBIENT_LEAK"):
        assert blocked not in child_env


def test_tf_bridge_local_exec_scrubs_poisoned_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _poison_ambient(monkeypatch)
    monkeypatch.setenv("KM_MANIFEST", str(tmp_path / "m.yaml"))
    monkeypatch.setenv("KM_PROVIDER", "mock")
    monkeypatch.setenv("KM_AUTO_APPROVE", "false")
    mod = _load_file_module(
        "w3_tf_bridge_holdout",
        "integrations/terraform/modules/keeper_pam_environment/scripts/keeper_manifest_tf_bridge.py",
    )
    captured: list[dict[str, object]] = []

    def fake_run(_cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured.append(kwargs)
        return subprocess.CompletedProcess(args=["keeper-manifest"], returncode=0)

    monkeypatch.setattr(mod, "_resolve_safe_km_bin", lambda _b: "/usr/local/bin/keeper-manifest")
    monkeypatch.setattr(mod.subprocess, "run", fake_run)

    with pytest.raises(SystemExit) as exc:
        mod._run_local_exec("apply")
    assert exc.value.code == 0
    assert len(captured) == 1
    assert captured[0]["shell"] is False
    child_env = captured[0]["env"]
    assert isinstance(child_env, dict)
    for blocked in _POISON_ENV:
        assert blocked not in child_env


def test_tf_bridge_local_exec_plan_and_apply_scrubs_poisoned_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _poison_ambient(monkeypatch)
    monkeypatch.setenv("KM_MANIFEST", str(tmp_path / "m.yaml"))
    monkeypatch.setenv("KM_PROVIDER", "commander")
    monkeypatch.setenv("KM_AUTO_APPROVE", "true")
    mod = _load_file_module(
        "w3_tf_bridge_plan_apply_holdout",
        "integrations/terraform/modules/keeper_pam_environment/scripts/keeper_manifest_tf_bridge.py",
    )
    plan_sha = "a" * 64
    captured: list[dict[str, object]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured.append(kwargs)
        if "plan" in cmd:
            from keeper_manifest.core.path_guard import atomic_write_text

            plan_file = Path(cmd[cmd.index("--out") + 1])
            atomic_write_text(plan_file, "{}", mode=0o600)
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=2,
                stdout=json.dumps({"plan_sha256": plan_sha}),
                stderr="",
            )
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(
        mod, "_resolve_safe_km_bin", lambda _b: os.path.abspath("/usr/local/bin/keeper-manifest")
    )
    monkeypatch.setattr(mod.subprocess, "run", fake_run)

    with pytest.raises(SystemExit) as exc:
        mod._run_local_exec("apply")
    assert exc.value.code == 0
    assert len(captured) == 2
    for call_kwargs in captured:
        assert call_kwargs["shell"] is False
        child_env = call_kwargs["env"]
        assert isinstance(child_env, dict)
        for blocked in _POISON_ENV:
            assert blocked not in child_env


def test_mitigate_dependency_cves_scrubs_poisoned_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _poison_ambient(monkeypatch)
    monkeypatch.setenv("KEEPER_PASSWORD", "sentinel-keeper-pw")  # pragma: allowlist secret
    monkeypatch.setenv("KSM_CONFIG", "sentinel-ksm-cfg")
    mod = _load_file_module(
        "w3_mitigate_cves_holdout", "scripts/security/mitigate_dependency_cves.py"
    )
    captured: list[dict[str, object]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured.append(kwargs)
        assert os.path.isabs(cmd[0])
        out = "a" * 40 + "\n" if Path(cmd[0]).name == "git" else '{"dependencies": []}'
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=out, stderr="")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    monkeypatch.setattr(
        mod,
        "_resolve_trusted_executable",
        lambda name, **_kw: os.path.abspath(f"/usr/bin/{name}"),
    )
    assert mod._run_git_head_sha(tmp_path) == "a" * 40
    assert mod._run_uv_lock_upgrade(tmp_path, "uv", ["packaging"]) is True
    mod.run_pip_audit({"packaging": "24.0"}, scopes={"packaging": "runtime"}, pip_audit_bin="uvx")

    assert len(captured) == 3
    for call_kwargs in captured:
        assert call_kwargs["shell"] is False
        child_env = call_kwargs["env"]
        assert isinstance(child_env, dict)
        assert child_env["PATH"] == mod._trusted_system_path()
        for blocked in (*_POISON_ENV, "KEEPER_PASSWORD", "KSM_CONFIG"):
            assert blocked not in child_env


def test_release_bot_gh_scrubs_poisoned_env(monkeypatch: pytest.MonkeyPatch) -> None:
    _poison_ambient(monkeypatch)
    monkeypatch.setenv("KEEPER_PASSWORD", "sentinel-keeper-pw")  # pragma: allowlist secret
    from scripts.release import automate_release_pr as bot

    captured: dict[str, object] = {}

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured.update(kwargs)
        captured["cmd"] = cmd
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="{}", stderr="")

    monkeypatch.setattr(bot.subprocess, "run", fake_run)
    monkeypatch.setattr(bot, "_resolve_trusted_executable", lambda _name: "/usr/bin/gh")
    auto = bot.Automation("example-org/example-repo")
    assert auto.gh("api", "repos/example-org/example-repo") == "{}"
    assert captured["cmd"][0] == "/usr/bin/gh"  # type: ignore[index]
    assert captured["shell"] is False
    child_env = captured["env"]
    assert isinstance(child_env, dict)
    assert child_env["PATH"] == bot._trusted_system_path()
    for blocked in (
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "BASH_ENV",
        "AWS_SECRET_ACCESS_KEY",
        "UNRELATED_SECRET",
        "PYTHONPATH",
        "NODE_OPTIONS",
        "KEEPER_PASSWORD",
    ):
        assert blocked not in child_env
    # GH_TOKEN is intentionally permitted for GitHub CLI auth.
    assert child_env["GH_TOKEN"] == "sentinel-gh-token"


def test_capability_audit_mcp_introspection_scrubs_poisoned_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _poison_ambient(monkeypatch)
    from scripts.coverage import capability_audit

    capability_audit._mcp_isolated_introspection.cache_clear()
    captured: dict[str, object] = {}

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured.update(kwargs)
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=0,
            stdout=json.dumps(
                {"server_count": 1, "apply_blocked": True, "tool_names": ["km_plan"]}
            ),
            stderr="",
        )

    monkeypatch.setattr(capability_audit.subprocess, "run", fake_run)
    try:
        assert capability_audit._mcp_isolated_introspection() == (1, True, ("km_plan",))
    finally:
        capability_audit._mcp_isolated_introspection.cache_clear()
    assert captured["shell"] is False
    child_env = captured["env"]
    assert isinstance(child_env, dict)
    for blocked in (
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "BASH_ENV",
        "AWS_SECRET_ACCESS_KEY",
        "GH_TOKEN",
        "UNRELATED_SECRET",
        "NODE_OPTIONS",
    ):
        assert blocked not in child_env
    assert "/nonexistent/evil-py" not in child_env["PYTHONPATH"]


def test_smoke_and_sync_subprocesses_scrub_poisoned_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _poison_ambient(monkeypatch)
    monkeypatch.setenv("KEEPER_CONFIG", str(tmp_path / "cfg.json"))
    if str(_SMOKE_DIR) not in sys.path:
        sys.path.insert(0, str(_SMOKE_DIR))

    import _live_ops

    from scripts.smoke import scenarios
    from scripts.sync import extractor

    captured: list[dict[str, object]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured.append(kwargs)
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="deadbeef\n", stderr="")

    monkeypatch.setattr(extractor.subprocess, "run", fake_run)
    monkeypatch.setattr(
        extractor,
        "resolve_trusted_executable",
        lambda name: os.path.abspath(f"/usr/bin/{name}"),
    )
    extractor.extract_commander_pin(tmp_path)
    assert captured[-1]["shell"] is False
    for blocked in _POISON_ENV:
        assert blocked not in captured[-1]["env"]  # type: ignore[operator]

    monkeypatch.setattr(_live_ops.subprocess, "run", fake_run)
    monkeypatch.setattr(
        _live_ops,
        "resolve_safe_keeper_executable",
        lambda name: os.path.abspath(f"/usr/bin/{name}"),
    )
    _live_ops._share_ksm_app_folder(
        types.SimpleNamespace(password="pw"),  # pragma: allowlist secret
        app_uid="APP1",
        folder_uid="FLD1",
    )
    assert captured[-1]["shell"] is False
    for blocked in _POISON_ENV:
        assert blocked not in captured[-1]["env"]  # type: ignore[operator]

    monkeypatch.setattr(scenarios.subprocess, "run", fake_run)
    monkeypatch.setattr(
        scenarios,
        "resolve_safe_keeper_executable",
        lambda name: os.path.abspath(f"/usr/bin/{name}"),
    )
    with pytest.raises(AssertionError):
        scenarios._verify_pam_machine_attachment(
            [types.SimpleNamespace(resource_type="pamMachine", title="t-host-1", keeper_uid="U1")]
        )
    for call_kwargs in captured[-4:]:
        assert call_kwargs["shell"] is False
        for blocked in _POISON_ENV:
            assert blocked not in call_kwargs["env"]  # type: ignore[operator]

    # extra_env in run_cli_manifest_example_matrix rejects loader overrides.
    with pytest.raises(ValueError, match="disallowed extra_env"):
        scenarios.run_cli_manifest_example_matrix(
            repo_root=tmp_path, extra_env={"LD_PRELOAD": "/evil.so"}
        )

    for spec in scenarios._CLI_MANIFEST_EXAMPLES:
        mpath = tmp_path / spec.manifest_repo_relative
        mpath.parent.mkdir(parents=True, exist_ok=True)
        mpath.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")
    before = len(captured)
    assert (
        scenarios.run_cli_manifest_example_matrix(
            repo_root=tmp_path, skip_commander_plan_without_env=True
        )
        == []
    )
    assert len(captured) > before
    for call_kwargs in captured[before:]:
        assert call_kwargs["shell"] is False
        for blocked in _POISON_ENV:
            assert blocked not in call_kwargs["env"]  # type: ignore[operator]


# ── 1b. Negative holdout: executable traps in attacker PATH are never run ────


def _write_path_trap(directory: Path, tool_name: str, marker: Path, fake_stdout: str = "") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        trap = directory / f"{tool_name}.cmd"
        lines = ["@echo off", f'echo called > "{marker}"']
        if fake_stdout:
            lines.append(f"echo {fake_stdout}")
        lines.append("exit /b 0")
        trap.write_text("\r\n".join(lines) + "\r\n", encoding="utf-8")
        return trap
    trap = directory / tool_name
    trap.write_text(
        "#!/bin/sh\n"
        f'echo called > "{marker}"\n'
        + (f'printf "%s\\n" "{fake_stdout}"\n' if fake_stdout else "")
        + "exit 0\n",
        encoding="utf-8",
    )
    trap.chmod(0o755)
    return trap


def _init_real_git_repo(repo_dir: Path) -> str:
    real_git = "/usr/bin/git"
    if not Path(real_git).is_file():
        real_git = shutil.which("git") or ""
    assert real_git and os.path.isabs(real_git)
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run([real_git, "init", "-q", str(repo_dir)], check=True)
    subprocess.run(
        [real_git, "config", "user.email", "test@example.invalid"], cwd=repo_dir, check=True
    )
    subprocess.run([real_git, "config", "user.name", "Test User"], cwd=repo_dir, check=True)
    (repo_dir / "README.md").write_text("ok\n", encoding="utf-8")
    subprocess.run([real_git, "add", "README.md"], cwd=repo_dir, check=True)
    subprocess.run(
        [real_git, "commit", "-q", "--no-gpg-sign", "-m", "init"],
        cwd=repo_dir,
        check=True,
    )
    return subprocess.run(
        [real_git, "rev-parse", "HEAD"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def test_w3_mitigate_and_sync_ignore_attacker_path_git_trap(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    repo = tmp_path / "repo"
    real_sha = _init_real_git_repo(repo)
    fake_sha = "f" * 40
    attacker_dir = tmp_path / "attacker-bin"
    marker = tmp_path / "git-trap-called"
    _write_path_trap(attacker_dir, "git", marker, fake_sha)

    monkeypatch.setenv("PATH", str(attacker_dir))
    mitigate = _load_file_module(
        "w3_mitigate_path_trap", "scripts/security/mitigate_dependency_cves.py"
    )
    scrubbed = mitigate._scrubbed_subprocess_env()
    assert str(attacker_dir) not in scrubbed.get("PATH", "").split(os.pathsep)
    if os.name == "nt":
        try:
            assert mitigate._run_git_head_sha(repo) == real_sha
        except FileNotFoundError:
            pass
    else:
        assert mitigate._run_git_head_sha(repo) == real_sha
    assert not marker.exists()

    # uv / uvx traps in attacker PATH must never be executed either.
    uv_marker = tmp_path / "uv-trap-called"
    uvx_marker = tmp_path / "uvx-trap-called"
    uv_trap = _write_path_trap(attacker_dir, "uv", uv_marker)
    uvx_trap = _write_path_trap(attacker_dir, "uvx", uvx_marker, '{"dependencies": []}')
    with pytest.raises(FileNotFoundError):
        mitigate._run_uv_lock_upgrade(repo, str(uv_trap), ["packaging"])
    assert not uv_marker.exists()
    with pytest.raises(FileNotFoundError):
        mitigate.run_pip_audit(
            {"packaging": "24.0"}, scopes={"packaging": "runtime"}, pip_audit_bin=str(uvx_trap)
        )
    assert not uvx_marker.exists()
    # Even with bare "uv" / "uvx" and only attacker_dir on PATH, traps never fire.
    try:
        mitigate._run_uv_lock_upgrade(repo, "uv", ["packaging"])
    except (FileNotFoundError, OSError):
        pass
    assert not uv_marker.exists()
    try:
        mitigate.run_pip_audit(
            {"packaging": "24.0"}, scopes={"packaging": "runtime"}, pip_audit_bin="uvx"
        )
    except (FileNotFoundError, OSError, mitigate.BundleValidationError):
        pass
    assert not uvx_marker.exists()

    # sync/extractor.py also ignores attacker PATH git trap.
    from scripts.sync import extractor

    pin = extractor.extract_commander_pin(repo)
    if os.name == "nt":
        assert pin["sha"] in {real_sha[:8], "unknown"}
    else:
        assert pin["sha"] == real_sha[:8]
    assert pin["sha"] != fake_sha[:8]
    assert not marker.exists()


def test_w3_release_bot_and_smoke_and_iac_ignore_attacker_path_traps(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    attacker_dir = tmp_path / "attacker-bin"
    gh_marker = tmp_path / "gh-trap"
    keeper_marker = tmp_path / "keeper-trap"
    km_marker = tmp_path / "km-trap"
    _write_path_trap(attacker_dir, "gh", gh_marker, "{}")
    _write_path_trap(attacker_dir, "keeper", keeper_marker, "ok")
    _write_path_trap(attacker_dir, "keeper-manifest", km_marker, '{"summary": {}}')

    monkeypatch.setenv("PATH", f"{attacker_dir}{os.pathsep}.")

    # release bot ignores attacker gh trap and drops attacker PATH.
    from scripts.release import automate_release_pr as bot

    assert str(attacker_dir) not in bot._scrubbed_gh_env().get("PATH", "").split(os.pathsep)
    auto = bot.Automation("example-org/example-repo")
    with pytest.raises((bot.Rejected, OSError)):
        auto.gh("api", "repos/example-org/example-repo")
    assert not gh_marker.exists()

    # Pulumi rejects attacker keeper-manifest trap and never leaks attacker PATH.
    pulumi_mod = _load_file_module(
        "w3_pulumi_path_trap", "integrations/pulumi/keeper_pam/__init__.py"
    )
    with pytest.raises(ValueError, match="untrusted location"):
        pulumi_mod._execute_keeper_manifest_raw("plan", "manifest.yaml", {})
    assert not km_marker.exists()

    # TF bridge rejects attacker keeper-manifest trap and strips attacker PATH.
    tf_mod = _load_file_module(
        "w3_tf_bridge_path_trap",
        "integrations/terraform/modules/keeper_pam_environment/scripts/keeper_manifest_tf_bridge.py",
    )
    with pytest.raises(FileNotFoundError):
        tf_mod._resolve_safe_km_bin("keeper-manifest")
    assert not km_marker.exists()
    tf_child_env = tf_mod._build_scrubbed_child_env({"PATH": f".:{attacker_dir}:/usr/bin"})
    assert str(attacker_dir) not in tf_child_env.get("PATH", "").split(os.pathsep)
    assert "." not in tf_child_env.get("PATH", "").split(os.pathsep)

    # World-writable dir outside cwd/git/tmp is rejected by both Pulumi and TF bridge.
    base_dir = Path.home() / ".cache"
    if base_dir.parent.is_dir() and os.name != "nt":
        base_dir.mkdir(parents=True, exist_ok=True)
        ww_base = Path(tempfile.mkdtemp(prefix="km-w3-ww-", dir=base_dir))
        try:
            ww_dir = ww_base / "ww-bin"
            ww_marker = tmp_path / "ww-trap"
            _write_path_trap(ww_dir, "keeper-manifest", ww_marker, '{"summary": {}}')
            os.chmod(ww_dir, 0o777)
            monkeypatch.setenv("PATH", str(ww_dir))
            with pytest.raises(ValueError, match="untrusted location"):
                pulumi_mod._execute_keeper_manifest_raw("plan", "manifest.yaml", {})
            assert not ww_marker.exists()
            with pytest.raises(FileNotFoundError):
                tf_mod._resolve_safe_km_bin("keeper-manifest")
            assert not ww_marker.exists()
        finally:
            shutil.rmtree(ww_base, ignore_errors=True)
    monkeypatch.setenv("PATH", f"{attacker_dir}{os.pathsep}.")

    # Smoke _live_ops and scenarios reject attacker keeper trap.
    if str(_SMOKE_DIR) not in sys.path:
        sys.path.insert(0, str(_SMOKE_DIR))
    import _live_ops

    from scripts.smoke import live_two_account_adversarial as adv
    from scripts.smoke import scenarios

    with pytest.raises(FileNotFoundError):
        _live_ops._share_ksm_app_folder(
            types.SimpleNamespace(password="pw"),  # pragma: allowlist secret
            app_uid="APP1",
            folder_uid="FLD1",
        )
    assert not keeper_marker.exists()

    monkeypatch.setenv("KEEPER_CONFIG", str(tmp_path / "cfg.json"))
    with pytest.raises(FileNotFoundError):
        scenarios._verify_pam_machine_attachment(
            [types.SimpleNamespace(resource_type="pamMachine", title="t-host-1", keeper_uid="U1")]
        )
    assert not keeper_marker.exists()

    with pytest.raises(ValueError, match="disallowed extra_env"):
        scenarios.run_cli_manifest_example_matrix(
            repo_root=tmp_path, extra_env={"PATH": str(attacker_dir)}
        )

    # _sdk_capture, live_two_account_adversarial, capability_audit, operator, release_artifact_audit
    # all strip attacker PATH from child env maps.
    captured_env: dict[str, str] = {}

    def capture_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured_env.clear()
        captured_env.update(kwargs["env"])  # type: ignore[arg-type]
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=0,
            stdout='{"server_count": 1, "apply_blocked": true, "tool_names": ["km_plan"]}',
            stderr="",
        )

    monkeypatch.setattr(_live_ops.subprocess, "run", capture_run)
    _live_ops._sdk_capture([0], ["--help"], env={"PATH": str(attacker_dir)})
    assert str(attacker_dir) not in captured_env.get("PATH", "").split(os.pathsep)

    adv_env = adv._build_sanitized_subprocess_env(
        victim_record_uid="VICTIM",
        ksm_config_path=tmp_path / "ksm.json",
        server="keepersecurity.com",
    )
    assert str(attacker_dir) not in adv_env.get("PATH", "").split(os.pathsep)

    from scripts.coverage import capability_audit, release_artifact_audit

    capability_audit._mcp_isolated_introspection.cache_clear()
    monkeypatch.setattr(capability_audit.subprocess, "run", capture_run)
    try:
        capability_audit._mcp_isolated_introspection()
    finally:
        capability_audit._mcp_isolated_introspection.cache_clear()
    assert str(attacker_dir) not in captured_env.get("PATH", "").split(os.pathsep)

    smoke_env = release_artifact_audit._build_smoke_env(Path(sys.executable), tmp_path)
    assert str(attacker_dir) not in smoke_env.get("PATH", "").split(os.pathsep)

    operator_mod = _load_file_module(
        "w3_operator_path_trap", "integrations/kubernetes/operator/operator.py"
    )
    op_env = operator_mod._build_operator_env(
        {
            "email": "op@example.invalid",
            "password": "pw",  # pragma: allowlist secret
            "totpSecret": "totp",  # pragma: allowlist secret
        },  # pragma: allowlist secret
        base_env={"PATH": str(attacker_dir)},
    )
    assert str(attacker_dir) not in op_env.get("PATH", "").split(os.pathsep)


# ── 2. Bounded YAML loading rejects bombs and duplicate keys ─────────────────


@pytest.mark.parametrize("payload", [_YAML_BOMB, _YAML_DUP_KEYS], ids=["bomb", "dup-key"])
def test_capability_audit_rejects_unsafe_yaml(tmp_path: Path, payload: str) -> None:
    from keeper_manifest.core.resource_limits import ResourceLimitError
    from scripts.coverage import capability_audit

    bad = tmp_path / "bad.yaml"
    bad.write_text(payload, encoding="utf-8")
    with pytest.raises(ResourceLimitError):
        capability_audit.example_schema_coverage(tmp_path)


@pytest.mark.parametrize("payload", [_YAML_BOMB, _YAML_DUP_KEYS], ids=["bomb", "dup-key"])
def test_smoke_runner_yaml_parser_rejects_unsafe_yaml(payload: str) -> None:
    from keeper_manifest.core.boundaries.untrusted_input import parse_yaml_bounded
    from keeper_manifest.core.resource_limits import ResourceLimitError

    with pytest.raises(ResourceLimitError):
        parse_yaml_bounded(payload, label="smoke manifest")


# ── 3. Atomic writes and exclusive locks reject symlinks ─────────────────────


def test_script_atomic_writers_reject_symlink_targets(tmp_path: Path) -> None:
    target = tmp_path / "victim.txt"
    target.write_text("original\n", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(target)

    mitigate = _load_file_module(
        "w3_mitigate_fs_holdout", "scripts/security/mitigate_dependency_cves.py"
    )
    with pytest.raises(ValueError, match="symlink"):
        mitigate._atomic_write_text(link, "pwned\n")
    with pytest.raises(ValueError, match="symlink"):
        mitigate._append_text_atomic(link, "pwned\n")
    assert target.read_text(encoding="utf-8") == "original\n"

    from scripts.security import execution_surface

    with pytest.raises(ValueError, match="symlink"):
        execution_surface._atomic_write_text(link, "pwned\n")
    assert target.read_text(encoding="utf-8") == "original\n"

    from scripts.coverage import capability_audit

    with pytest.raises(ValueError, match="symlink"):
        capability_audit.write_doc_fragment(
            link,
            {
                "canonical_family_count": 0,
                "matrix_summary_counts": {},
                "gap_summary_counts": {},
            },
        )
    assert target.read_text(encoding="utf-8") == "original\n"

    from scripts.sync import baseline

    assert baseline.run_local_baseline_audit(baseline_path=link, update=True) == 1
    assert target.read_text(encoding="utf-8") == "original\n"


def test_parallel_guard_and_ksm_config_refuse_symlink_targets(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    if str(_SMOKE_DIR) not in sys.path:
        sys.path.insert(0, str(_SMOKE_DIR))

    import identity
    import parallel_guard
    import sandbox

    from scripts.smoke import live_two_account_adversarial as adv

    target = tmp_path / "victim.json"
    target.write_text('{"keep": true}\n', encoding="utf-8")

    # parallel_guard.acquire refuses symlink at lock path without touching target.
    monkeypatch.setenv("KEEPER_MANIFEST_SMOKE_LOCK_DIR", str(tmp_path))
    monkeypatch.delenv("KEEPER_CONFIG", raising=False)
    profile = identity.SmokeProfile(
        id="w3test",
        admin_email="admin@example.invalid",
        target_email="target@example.invalid",
        ksm_config=tmp_path / "ksm.json",
        admin_commander_config=tmp_path / "admin.json",
        sdktest_commander_config=tmp_path / "sdktest.json",
        keeper_server="keepersecurity.com",
        channel_name="sdk-w3test",
        default_admin_record_uid="ADMIN_W3",
        sdk_test_login_record_title="SDK W3",
        gateway_name="GW W3",
        pam_config_title="PAM W3",
    )
    lock_path = parallel_guard._lock_path("keepersecurity.com", "w3test")
    lock_path.symlink_to(target)
    with pytest.raises(parallel_guard.GuardError):
        parallel_guard.acquire(
            profile,
            "keepersecurity.com",
            sandbox.config_for_profile(profile),
            profile.project_name,
        )
    assert target.read_text(encoding="utf-8") == '{"keep": true}\n'

    # Also verify acquire's own exclusive-create rejects a dangling symlink directly.
    dangling = parallel_guard._lock_path("keepersecurity.com", "w3dangling")
    dangling.symlink_to(tmp_path / "does-not-exist.json")
    monkeypatch.setattr(parallel_guard, "list_active_locks", lambda: [])
    dangling_profile = identity.SmokeProfile(
        id="w3dangling",
        admin_email="admin@example.invalid",
        target_email="target@example.invalid",
        ksm_config=tmp_path / "ksm.json",
        admin_commander_config=tmp_path / "admin.json",
        sdktest_commander_config=tmp_path / "sdktest.json",
        keeper_server="keepersecurity.com",
        channel_name="sdk-w3dangling",
        default_admin_record_uid="ADMIN_W3D",
        sdk_test_login_record_title="SDK W3D",
        gateway_name="GW W3D",
        pam_config_title="PAM W3D",
    )
    with pytest.raises(parallel_guard.GuardError, match="already exists"):
        parallel_guard.acquire(
            dangling_profile,
            "keepersecurity.com",
            sandbox.config_for_profile(dangling_profile),
            dangling_profile.project_name,
        )
    assert not (tmp_path / "does-not-exist.json").exists()

    # _materialize_ksm_config refuses symlink without touching target.
    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir()
    (cfg_dir / "ksm-bootstrap.json").symlink_to(target)
    monkeypatch.delenv(adv.KSM_CONFIG_PATH_ENV, raising=False)
    monkeypatch.setenv(adv.KSM_CONFIG_RAW_ENV, '{"pwn": true}')
    with pytest.raises(adv.AdversarialSmokeError, match="Refusing to overwrite"):
        adv._materialize_ksm_config(cfg_dir)
    assert target.read_text(encoding="utf-8") == '{"keep": true}\n'


# ── 4. Zero remaining raw sinks across migrated W3 files ─────────────────────


def test_zero_remaining_raw_sinks_in_migrated_w3_files() -> None:
    guard = _load_file_module("w3_boundary_guard", "scripts/security/boundary_guard.py")
    findings, parse_errors = guard.collect_findings()
    assert parse_errors == []
    w3_set = set(_W3_FILES)
    remaining = [
        f"{f.file}:{f.line}: [{f.rule}] {f.scope} -> {f.target}"
        for f in findings
        if f.file in w3_set
    ]
    assert remaining == []


# ── 5. Windows OS-API system dir resolution resists SYSTEMROOT/WINDIR spoof ──


def _make_fake_kernel32(sys32_path: str, win_path: str) -> types.SimpleNamespace:
    def _writer(target: str):
        def _api(buf: object, size: int) -> int:
            if len(target) >= size:
                return len(target) + 1
            buf.value = target  # type: ignore[attr-defined]
            return len(target)

        return _api

    return types.SimpleNamespace(
        GetSystemDirectoryW=_writer(sys32_path),
        GetWindowsDirectoryW=_writer(win_path),
    )


def test_windows_system_dirs_ignore_spoofed_sysroot_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import ctypes

    spoof_root = (tmp_path / "spoof_sysroot").resolve()
    spoof_sys32 = spoof_root / "System32"
    marker = tmp_path / "win-spoof-trap-called"
    _write_path_trap(spoof_sys32, "git", marker, "f" * 40)
    _write_path_trap(spoof_root, "git", marker, "f" * 40)

    clean_win = (tmp_path / "clean_windows").resolve()
    clean_sys32 = clean_win / "System32"
    clean_sys32.mkdir(parents=True)

    repo = tmp_path / "repo"
    _init_real_git_repo(repo)

    monkeypatch.setenv("SYSTEMROOT", str(spoof_root))
    monkeypatch.setenv("WINDIR", str(spoof_root))
    fake_windll = types.SimpleNamespace(
        kernel32=_make_fake_kernel32(str(clean_sys32), str(clean_win))
    )
    monkeypatch.setattr(ctypes, "windll", fake_windll, raising=False)

    expected = (str(clean_sys32), str(clean_win))
    expected_path = os.pathsep.join(expected)

    from pathlib import PosixPath, WindowsPath

    from keeper_manifest.core import safe_subprocess

    real_path_cls = PosixPath if os.name == "posix" else WindowsPath

    # Import all modules before mutating process-global os.name so Python 3.11
    # on Linux does not attempt to instantiate WindowsPath at module import time.
    mitigate = _load_file_module(
        "w3_mitigate_win_spoof", "scripts/security/mitigate_dependency_cves.py"
    )
    tf_mod = _load_file_module(
        "w3_tf_bridge_win_spoof",
        "integrations/terraform/modules/keeper_pam_environment/scripts/keeper_manifest_tf_bridge.py",
    )
    from scripts.coverage import release_artifact_audit
    from scripts.release import automate_release_pr as bot

    with monkeypatch.context() as mp:
        mp.setattr(safe_subprocess.os, "name", "nt")
        mp.setattr(safe_subprocess, "Path", real_path_cls)
        mp.setattr(safe_subprocess, "_euid", lambda: None)
        mp.setattr(safe_subprocess, "is_symlink_or_junction", lambda _p: False)
        checked_trust: list[tuple[str, bool]] = []

        def _fake_win_trust(
            _name: str, resolved: str, *, treat_drive_root_as_ancestor: bool = False
        ) -> None:
            checked_trust.append((resolved, treat_drive_root_as_ancestor))

        mp.setattr(safe_subprocess, "_check_windows_executable_trust", _fake_win_trust)
        assert safe_subprocess.trusted_system_path_dirs() == expected
        assert checked_trust == [(str(clean_sys32), True), (str(clean_win), True)]
        core_env = safe_subprocess.scrubbed_env()
        assert core_env["PATH"] == expected_path
        assert str(spoof_root) not in core_env["PATH"]
        with pytest.raises(FileNotFoundError):
            safe_subprocess.resolve_trusted_executable("git")
        assert not marker.exists()

        mp.setattr(mitigate.os, "name", "nt")
        mp.setattr(mitigate, "_euid", lambda: None)
        assert mitigate._trusted_system_path_dirs() == expected
        mc_env = mitigate._scrubbed_subprocess_env()
        assert mc_env["PATH"] == expected_path
        assert str(spoof_root) not in mc_env["PATH"]
        with pytest.raises(FileNotFoundError):
            mitigate._resolve_trusted_executable("git")
        with pytest.raises(FileNotFoundError):
            mitigate._run_git_head_sha(repo)
        assert not marker.exists()

        mp.setattr(tf_mod.os, "name", "nt")
        mp.setattr(tf_mod, "_euid", lambda: None)
        assert tf_mod._trusted_system_path_dirs() == expected
        tf_env = tf_mod._build_scrubbed_child_env(os.environ)
        assert tf_env["PATH"] == expected_path
        assert str(spoof_root) not in tf_env["PATH"]

        mp.setattr(bot.os, "name", "nt")
        mp.setattr(bot, "_euid", lambda: None)
        assert bot._trusted_system_path_dirs() == expected
        assert bot._scrubbed_gh_env()["PATH"] == expected_path
        assert str(spoof_root) not in bot._scrubbed_gh_env()["PATH"]

        mp.setattr(release_artifact_audit.os, "name", "nt")
        assert release_artifact_audit._trusted_system_path() == expected_path
        assert str(spoof_root) not in release_artifact_audit._trusted_system_path()


def test_windows_system_dirs_fail_closed_on_invalid_os_api(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import ctypes

    spoof_root = (tmp_path / "spoof_only").resolve()
    (spoof_root / "System32").mkdir(parents=True)
    monkeypatch.setenv("SYSTEMROOT", str(spoof_root))
    monkeypatch.setenv("WINDIR", str(spoof_root))

    real_dir = (tmp_path / "real_sys").resolve()
    real_dir.mkdir()
    symlink_dir = tmp_path / "link_sys"
    symlink_dir.symlink_to(real_dir, target_is_directory=True)

    from pathlib import PosixPath, WindowsPath

    from keeper_manifest.core import safe_subprocess

    real_path_cls = PosixPath if os.name == "posix" else WindowsPath
    mitigate = _load_file_module(
        "w3_mitigate_win_failclosed", "scripts/security/mitigate_dependency_cves.py"
    )
    tf_mod = _load_file_module(
        "w3_tf_bridge_win_failclosed",
        "integrations/terraform/modules/keeper_pam_environment/scripts/keeper_manifest_tf_bridge.py",
    )
    with monkeypatch.context() as mp:
        mp.setattr(safe_subprocess.os, "name", "nt")
        mp.setattr(safe_subprocess, "Path", real_path_cls)
        mp.setattr(mitigate.os, "name", "nt")
        mp.setattr(tf_mod.os, "name", "nt")

        for bad_windll in (
            None,
            types.SimpleNamespace(kernel32=_make_fake_kernel32("", "")),
            types.SimpleNamespace(
                kernel32=_make_fake_kernel32(r"\\evil\share\System32", str(symlink_dir))
            ),
        ):
            mp.setattr(ctypes, "windll", bad_windll, raising=False)
            assert safe_subprocess.trusted_system_path_dirs() == ()
            assert mitigate._trusted_system_path_dirs() == ()
            assert tf_mod._trusted_system_path_dirs() == ()


def test_safe_subprocess_windows_drive_root_role_for_system_dir(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ntpath

    from keeper_manifest.core import safe_subprocess

    monkeypatch.setattr(safe_subprocess.os.path, "dirname", ntpath.dirname)
    monkeypatch.setattr(safe_subprocess.os.path, "abspath", lambda p: p)
    monkeypatch.setattr(safe_subprocess.os.path, "realpath", lambda p: p)
    monkeypatch.setattr(safe_subprocess.os.path, "normcase", ntpath.normcase)
    monkeypatch.setattr(safe_subprocess, "is_symlink_or_junction", lambda _p: False)
    monkeypatch.setattr(safe_subprocess, "_normalize_windows_target_path", lambda _n, p: p)

    sys_dir_targets = {
        path.lower(): (role, mask)
        for path, role, mask in safe_subprocess._collect_windows_trust_targets(
            r"C:\Windows",
            r"C:\Windows",
            treat_drive_root_as_ancestor=True,
        )
    }
    assert sys_dir_targets["c:\\"] == (
        "root_ancestor",
        safe_subprocess._WIN_FORBIDDEN_ANCESTOR_MASK,
    )

    exe_targets = {
        path.lower(): (role, mask)
        for path, role, mask in safe_subprocess._collect_windows_trust_targets(
            r"C:\evil.exe",
            r"C:\evil.exe",
        )
    }
    assert exe_targets["c:\\"] == ("parent", safe_subprocess._WIN_FORBIDDEN_PARENT_MASK)
