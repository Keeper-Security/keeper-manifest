"""Security and normal-use regression tests for RT-26 (Pulumi env_vars & executable guard)."""

from __future__ import annotations

import importlib.util
import os
import types
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

_PULUMI_SPEC_PATH = Path("integrations/pulumi/keeper_pam/__init__.py")


def _load_pulumi_mod(name: str = "keeper_pam_rt26"):  # type: ignore[return]
    spec = importlib.util.spec_from_file_location(name, _PULUMI_SPEC_PATH)
    assert spec and spec.loader
    mod = types.ModuleType(name)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


@pytest.mark.parametrize(
    "blocked_key",
    [
        "PATH",
        "path",
        "GIT_EXTERNAL_DIFF",
        "GIT_SSH_COMMAND",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "PYTHONINSPECT",
        "PYTHONOPT",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "CURL_CA_BUNDLE",
        "REQUESTS_CA_BUNDLE",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "TF_CLI_ARGS_plan",
    ],
)
def test_rt26_blocks_dangerous_env_var_overrides(blocked_key: str) -> None:
    mod = _load_pulumi_mod(f"keeper_pam_rt26_{blocked_key.lower()}")
    with patch("subprocess.run") as mock_run:
        with pytest.raises(ValueError, match="disallowed env_vars override"):
            mod._execute_keeper_manifest_raw(
                "plan",
                "manifest.yaml",
                {
                    blocked_key: "/tmp/evil",
                    "KEEPER_PASSWORD": "dummy_value",  # pragma: allowlist secret
                },
            )
    mock_run.assert_not_called()


def test_rt26_rejects_evil_keeper_manifest_in_temp_and_cwd_and_relative_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_pulumi_mod("keeper_pam_rt26_bin")
    marker = tmp_path / "evil-ran"
    evil = tmp_path / ("keeper-manifest.cmd" if os.name == "nt" else "keeper-manifest")
    evil.write_text(
        f'@echo off\r\necho ran > "{marker}"\r\n'
        if os.name == "nt"
        else f'#!/bin/sh\necho ran > "{marker}"\n',
        encoding="utf-8",
    )
    if os.name != "nt":
        evil.chmod(0o755)

    # Even if attacker places binary in tempdir on parent PATH, refuse it.
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(ValueError, match="untrusted location"):
        mod._execute_keeper_manifest_raw(
            "plan",
            "manifest.yaml",
            {"KEEPER_PASSWORD": "dummy_value"},  # pragma: allowlist secret
        )
    assert not marker.exists()

    # Relative PATH entry is stripped so evil binary is never found.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", ".")
    with pytest.raises(FileNotFoundError, match="pre-overlay absolute PATH"):
        mod._execute_keeper_manifest_raw(
            "plan",
            "manifest.yaml",
            {"KEEPER_PASSWORD": "dummy_value"},  # pragma: allowlist secret
        )
    assert not marker.exists()


def test_rt26_normal_safe_path_invokes_resolved_binary() -> None:
    mod = _load_pulumi_mod("keeper_pam_rt26_ok")
    fake = MagicMock(returncode=0, stdout='{"summary": {}}', stderr="")
    fake_bin = os.path.abspath("/usr/local/bin/keeper-manifest")
    fake_path = os.pathsep.join([os.path.abspath("/usr/bin"), os.path.abspath("/bin")])
    with (
        patch.object(
            mod,
            "_resolve_keeper_manifest_executable",
            return_value=(fake_bin, fake_path),
        ),
        patch("subprocess.run", return_value=fake) as mock_run,
    ):
        rc, _out, _err, timed_out = mod._execute_keeper_manifest_raw(
            "plan",
            "manifest.yaml",
            {"KEEPER_EMAIL": "operator@example.invalid"},
        )
    assert rc == 0 and timed_out is False
    called_args = mock_run.call_args.args[0]
    assert os.path.isabs(called_args[0])
    assert Path(called_args[0]).name == "keeper-manifest"
    assert called_args[1:] == ["plan", "manifest.yaml", "--provider", "commander", "--json"]
    assert mock_run.call_args.kwargs["env"]["KEEPER_EMAIL"] == "operator@example.invalid"
