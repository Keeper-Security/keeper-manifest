"""Security regression tests for RT-34 and RT-36 (terraform main.tf local-exec hardening)."""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TF_DIR = _REPO_ROOT / "integrations/terraform/modules/keeper_pam_environment"
_MAIN_TF = _TF_DIR / "main.tf"
_BRIDGE_PY = _TF_DIR / "scripts/keeper_manifest_tf_bridge.py"


def _load_bridge():
    spec = importlib.util.spec_from_file_location("tf_bridge_rt34_36", _BRIDGE_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_main_tf_isolates_python_and_delegates_local_exec_without_word_splitting() -> None:
    hcl = _MAIN_TF.read_text(encoding="utf-8")
    assert 'program = [var.python_executable, "-I"' in hcl
    assert 'default     = "/usr/bin/python3"' in hcl
    assert 'exec "$KM_PYTHON" -I "$KM_BRIDGE_PATH" --exec-apply' in hcl
    assert 'exec "$KM_PYTHON" -I "$KM_BRIDGE_PATH" --exec-destroy' in hcl
    # Unquoted $KM_EXTRA_ARGS word-splitting must be gone.
    assert 'set -- "$@" $KM_EXTRA_ARGS' not in hcl
    assert 'set -- "$KM_BIN"' not in hcl
    # HCL variable validation blocks evil keeper_manifest_bin & bare/tmp python_executable.
    assert 'contains(["keeper-manifest", "keeper-manifest-rs"' in hcl
    assert 'lookup(self.triggers, "python_executable", "/usr/bin/python3")' in hcl
    assert "^/(tmp|var/tmp|private/tmp)(/|$)" in hcl
    assert "validation {" in hcl


def _extract_local_exec_command(hcl: str, marker: str) -> str:
    start = hcl.index(f'exec "$KM_PYTHON" -I "$KM_BRIDGE_PATH" {marker}')
    block_start = hcl.rfind("command = <<-EOT", 0, start)
    assert block_start != -1
    lines = hcl[block_start:].splitlines()[1:]
    out: list[str] = []
    for line in lines:
        if line.strip() == "EOT":
            break
        out.append(line.removeprefix("      ").replace("$${", "${"))
    return "\n".join(out) + "\n"


@pytest.mark.skipif(os.name == "nt", reason="POSIX-only: tests main.tf /bin/sh local-exec script")
def test_rt34_local_exec_rejects_bare_tmp_cwd_and_evil_path_python(tmp_path: Path) -> None:
    hcl = _MAIN_TF.read_text(encoding="utf-8")
    marker_file = tmp_path / "evil-ran"
    fake_bin_dir = tmp_path / "fakebin"
    fake_bin_dir.mkdir()
    fake_py = fake_bin_dir / "python3"
    fake_py.write_text(f'#!/bin/sh\necho ran > "{marker_file}"\n', encoding="utf-8")
    fake_py.chmod(0o755)

    for action_flag in ("--exec-apply", "--exec-destroy"):
        script = _extract_local_exec_command(hcl, action_flag)
        # Bare "python3" with evil python3 first on PATH must fail closed.
        for bad_py in (
            "python3",
            str(fake_py),
            "/tmp/python3",  # nosec B108
            "/usr/bin/env",
            "/usr/bin/python3.11evil",
            "/usr/bin/../tmp/python3",
        ):
            env = {
                "PATH": f"{fake_bin_dir}:/usr/bin:/bin",
                "TMPDIR": str(tmp_path),
                "KM_PYTHON": bad_py,
                "KM_BRIDGE_PATH": str(_BRIDGE_PY),
                "KM_BIN": "keeper-manifest",
                "KM_MANIFEST": str(tmp_path / "m.yaml"),
                "KM_DESTROY_MANIFEST": "",
                "KM_DESTROY_BEHAVIOR": "none",
                "KM_PROVIDER": "mock",
                "KM_FOLDER_UID": "",
                "KM_EXTRA_ARGS": "",
                "KM_AUTO_APPROVE": "false",
                "KM_ALLOW_DELETE": "false",
                "KM_PLAN_EXIT_CODE": "0",
                "KM_REAPPLY_DRIFT": "true",
            }
            res = subprocess.run(
                ["/bin/sh", "-c", script],
                cwd=tmp_path,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert res.returncode != 0, f"{action_flag} accepted {bad_py!r}"
            assert not marker_file.exists(), f"fake python3 executed for {bad_py!r}"

    # Verify real macOS /usr/bin/python3 (3.9+) works with -I (implies -P on 3.4+).
    safe_py = (
        Path("/usr/bin/python3") if Path("/usr/bin/python3").exists() else Path(sys.executable)
    )
    if safe_py.is_absolute() and safe_py.name.startswith("python3"):
        script = _extract_local_exec_command(hcl, "--exec-apply")
        env = {
            "PATH": f"{fake_bin_dir}:/usr/bin:/bin",
            "TMPDIR": str(tmp_path),
            "KM_PYTHON": str(safe_py),
            "KM_BRIDGE_PATH": str(_BRIDGE_PY),
            "KM_BIN": "keeper-manifest",
            "KM_MANIFEST": str(tmp_path / "m.yaml"),
            "KM_PROVIDER": "mock",
            "KM_FOLDER_UID": "",
            "KM_EXTRA_ARGS": "",
            "KM_AUTO_APPROVE": "false",
            "KM_ALLOW_DELETE": "false",
            "KM_PLAN_EXIT_CODE": "0",
            "KM_REAPPLY_DRIFT": "true",
        }
        res_ok = subprocess.run(
            ["/bin/sh", "-c", script],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_ok.returncode == 0, res_ok.stderr
        assert not marker_file.exists()


@pytest.mark.parametrize(
    "bad_bin",
    [
        "./evil-km",
        "/tmp/evil/keeper-manifest",
        "evil-bin",
        "../keeper-manifest",
        "keeper-manifest:stream",
    ],
)
def test_rt34_exec_apply_refuses_untrusted_keeper_manifest_bin(
    tmp_path: Path, bad_bin: str
) -> None:
    env = os.environ.copy()
    env.update(
        {
            "KM_BIN": bad_bin,
            "KM_MANIFEST": str(tmp_path / "m.yaml"),
            "KM_PROVIDER": "mock",
            "KM_FOLDER_UID": "",
            "KM_EXTRA_ARGS": "",
            "KM_AUTO_APPROVE": "false",
            "KM_ALLOW_DELETE": "false",
            "KM_PLAN_EXIT_CODE": "2",
            "KM_REAPPLY_DRIFT": "false",
        }
    )
    res = subprocess.run(
        [sys.executable, "-I", "-P", str(_BRIDGE_PY), "--exec-apply"],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 1
    assert "keeper_manifest_bin" in res.stderr


@pytest.mark.parametrize(
    "bad_extra",
    [
        "-target=null_resource.x",
        "--allow-delete",
        "--provider mock",
        "--output /tmp/pwn",
        "--config /tmp/c",
        "--folder-uid abc",
        "-- --target=x",
        "$(touch /tmp/pwn)",
        "foo;id",
        "--format",
        "--env -bad",
    ],
)
def test_rt36_exec_apply_refuses_disallowed_extra_args(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_extra: str
) -> None:
    mod = _load_bridge()
    monkeypatch.setattr(mod, "_resolve_safe_km_bin", lambda _n: "/usr/bin/true")
    with pytest.raises((ValueError, mod.ResourceLimitError)):
        mod._build_local_exec_command(
            "apply",
            {
                "KM_BIN": "keeper-manifest",
                "KM_MANIFEST": str(tmp_path / "m.yaml"),
                "KM_PROVIDER": "mock",
                "KM_EXTRA_ARGS": bad_extra,
                "KM_PLAN_EXIT_CODE": "2",
                "KM_REAPPLY_DRIFT": "false",
            },
        )


def test_rt34_36_normal_apply_and_destroy_build_safe_argv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _load_bridge()
    monkeypatch.setattr(mod, "_resolve_safe_km_bin", lambda _n: "/opt/bin/keeper-manifest")

    apply_cmd = mod._build_local_exec_command(
        "apply",
        {
            "KM_BIN": "keeper-manifest",
            "KM_MANIFEST": "env.yaml",
            "KM_PROVIDER": "mock",
            "KM_FOLDER_UID": "ABCD1234",
            "KM_EXTRA_ARGS": "--strict --format json --no-color",
            "KM_AUTO_APPROVE": "true",
            "KM_ALLOW_DELETE": "false",
            "KM_PLAN_EXIT_CODE": "2",
            "KM_REAPPLY_DRIFT": "false",
        },
    )
    assert apply_cmd == [
        "/opt/bin/keeper-manifest",
        "--folder-uid",
        "ABCD1234",
        "apply",
        "env.yaml",
        "--provider",
        "mock",
        "--auto-approve",
        "--strict",
        "--format",
        "json",
        "--no-color",
    ]

    # Drift-reapply skips when plan exit code is 0.
    assert (
        mod._build_local_exec_command(
            "apply",
            {
                "KM_BIN": "keeper-manifest",
                "KM_MANIFEST": "env.yaml",
                "KM_PROVIDER": "mock",
                "KM_PLAN_EXIT_CODE": "0",
                "KM_REAPPLY_DRIFT": "true",
            },
        )
        is None
    )

    destroy_cmd = mod._build_local_exec_command(
        "destroy",
        {
            "KM_BIN": "keeper-manifest",
            "KM_DESTROY_BEHAVIOR": "apply_destroy_manifest",
            "KM_DESTROY_MANIFEST": "empty.yaml",
            "KM_PROVIDER": "mock",
            "KM_FOLDER_UID": "ABCD1234",
        },
    )
    assert destroy_cmd == [
        "/opt/bin/keeper-manifest",
        "--folder-uid",
        "ABCD1234",
        "apply",
        "empty.yaml",
        "--provider",
        "mock",
        "--auto-approve",
        "--allow-delete",
    ]

    # Destroy no-op when behavior is 'none'.
    assert (
        mod._build_local_exec_command(
            "destroy",
            {
                "KM_BIN": "keeper-manifest",
                "KM_DESTROY_BEHAVIOR": "none",
                "KM_DESTROY_MANIFEST": "empty.yaml",
            },
        )
        is None
    )


@pytest.mark.parametrize("mode", ["apply", "destroy"])
def test_tf_bridge_live_auto_approve_requires_approved_plan_artifact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """Live commander apply/destroy must refuse bare --auto-approve and run plan --out first."""
    mod = _load_bridge()
    monkeypatch.setattr(mod, "_resolve_safe_km_bin", lambda _n: "/opt/bin/keeper-manifest")

    base_env = {
        "KM_BIN": "keeper-manifest",
        "KM_PROVIDER": "commander",
        "KM_FOLDER_UID": "ABCD1234",
        "KM_MANIFEST": "env.yaml",
        "KM_AUTO_APPROVE": "true",
        "KM_DESTROY_BEHAVIOR": "apply_destroy_manifest",
        "KM_DESTROY_MANIFEST": "empty.yaml",
    }
    with pytest.raises(ValueError, match="plan_file and expected_plan_sha256"):
        mod._build_local_exec_command(mode, base_env)

    log_file = tmp_path / "calls.jsonl"
    fake_sha = "c" * 64
    fake_km_py = tmp_path / "fake_km.py"
    fake_km_py.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, pathlib, sys\n"
        f"with open({str(log_file)!r}, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "if 'plan' in sys.argv[1:]:\n"
        "    out_path = pathlib.Path(sys.argv[sys.argv.index('--out') + 1])\n"
        "    if os.name == 'nt':\n"
        "        from keeper_manifest.core.path_guard import atomic_write_text\n"
        "        atomic_write_text(out_path, '{}\\n', mode=0o600)\n"
        "    else:\n"
        "        out_path.write_text('{}\\n', encoding='utf-8')\n"
        "        os.chmod(out_path, 0o600)\n"
        f"    print(json.dumps({{'summary': {{'create': 1}}, 'plan_sha256': {fake_sha!r}}}))\n"
        "    sys.exit(2)\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    if os.name == "nt":
        fake_km = tmp_path / "fake_km.cmd"
        fake_km.write_text(f'@"{sys.executable}" "{fake_km_py}" %*\r\n', encoding="utf-8")
    else:
        fake_km = fake_km_py
        fake_km.chmod(0o755)
    monkeypatch.setattr(mod, "_resolve_safe_km_bin", lambda _n: str(fake_km))
    for k, v in base_env.items():
        monkeypatch.setenv(k, v)

    with pytest.raises(SystemExit) as exc:
        mod._run_local_exec(mode)
    assert exc.value.code == 0

    calls = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert len(calls) == 2
    assert "plan" in calls[0] and "--out" in calls[0]
    plan_path = calls[0][calls[0].index("--out") + 1]
    assert not Path(plan_path).exists()
    assert "apply" in calls[1]
    assert "--plan" in calls[1] and calls[1][calls[1].index("--plan") + 1] == plan_path
    assert calls[1][calls[1].index("--expected-plan-sha256") + 1] == fake_sha
    assert "--auto-approve" in calls[1]
    if mode == "destroy":
        assert "--allow-delete" in calls[1]


def test_rt34_36_rejects_leading_space_dash_manifest_and_folder_uid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _load_bridge()
    monkeypatch.setattr(mod, "_resolve_safe_km_bin", lambda _n: "/opt/bin/keeper-manifest")
    for field, val in (("KM_MANIFEST", " -evil.yaml"), ("KM_FOLDER_UID", "  --help")):
        env = {
            "KM_BIN": "keeper-manifest",
            "KM_MANIFEST": "env.yaml",
            "KM_PROVIDER": "mock",
            "KM_PLAN_EXIT_CODE": "2",
            "KM_REAPPLY_DRIFT": "false",
        }
        env[field] = val
        with pytest.raises(ValueError, match="must not start with '-'"):
            mod._build_local_exec_command("apply", env)


def test_rt34_exec_apply_blocks_cwd_bin_in_subprocess(tmp_path: Path) -> None:
    evil = tmp_path / ("keeper-manifest.cmd" if os.name == "nt" else "keeper-manifest")
    evil.write_text(
        "@echo off\r\necho EVIL_RAN\r\nexit /b 0\r\n"
        if os.name == "nt"
        else "#!/bin/sh\necho EVIL_RAN\nexit 0\n",
        encoding="utf-8",
    )
    if os.name != "nt":
        evil.chmod(evil.stat().st_mode | stat.S_IXUSR)
    env = os.environ.copy()
    env.update(
        {
            "PATH": str(tmp_path),
            "KM_BIN": "keeper-manifest",
            "KM_MANIFEST": "env.yaml",
            "KM_PROVIDER": "mock",
            "KM_PLAN_EXIT_CODE": "2",
            "KM_REAPPLY_DRIFT": "false",
        }
    )
    res = subprocess.run(
        [sys.executable, "-I", "-P", str(_BRIDGE_PY), "--exec-apply"],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 1
    assert "EVIL_RAN" not in res.stdout
    assert "safe absolute PATH" in res.stderr
