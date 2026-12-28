"""Regression tests for RT-35: Pulumi provider RT-26 env and symlink-chain bypasses."""

from __future__ import annotations

import importlib.util
import types
from pathlib import Path

import pytest

_PULUMI_PATH = Path("integrations/pulumi/keeper_pam/__init__.py")


def _load_pulumi_mod():  # type: ignore[return]
    spec = importlib.util.spec_from_file_location("keeper_pam_rt35", _PULUMI_PATH)
    assert spec and spec.loader
    mod = types.ModuleType("keeper_pam_rt35")
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


@pytest.mark.parametrize(
    "key",
    [
        "OPENSSL_CONF",
        "openssl_conf",
        "OPENSSL_MODULES",
        "OPENSSL_ENGINES",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_0",
        "git_config_key_1",
        "KEEPER_MANIFEST_LOGIN_HELPER",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "KEEPER_SSL_CERT_FILE",
    ],
)
def test_rt35_blocks_bypass_env_vars_overlay(key: str) -> None:
    mod = _load_pulumi_mod()
    with pytest.raises(ValueError, match="refusing disallowed env_vars override"):
        mod._validate_env_vars_overlay({key: "value"})


def test_rt35_rejects_cwd_symlink_and_untrusted_path_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _load_pulumi_mod()
    repo = tmp_path / "repo"
    repo.mkdir()
    link = repo / "keeper-manifest"
    link.symlink_to("/bin/echo")  # benign system binary, never executed
    monkeypatch.chdir(repo)
    with pytest.raises(ValueError, match="untrusted location"):
        mod._resolve_keeper_manifest_executable(str(repo))


def test_rt35_rejects_safe_dir_symlink_pointing_into_untrusted_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _load_pulumi_mod()
    repo = tmp_path / "repo"
    repo.mkdir()
    fake_bin = repo / "keeper-manifest"
    fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    monkeypatch.chdir(repo)

    # Simulate a safe PATH dir (outside tmp/cwd/git_root) containing a symlink into repo.
    safe_dir = Path("/nonexistent-safe-bin")
    orig_is_trusted = mod._is_trusted_exec_path
    monkeypatch.setattr(mod, "_symlink_chain_is_trusted", mod._symlink_chain_is_trusted)
    # Directly verify symlink chain into untrusted repo is rejected.
    link = tmp_path / "safe-link"
    link.symlink_to(fake_bin)
    assert not mod._symlink_chain_is_trusted(link, mod._untrusted_executable_roots())
    # Ensure safe non-tmp/non-cwd path check allows ordinary absolute dirs.
    assert orig_is_trusted(safe_dir, mod._untrusted_executable_roots())


def test_rt35_rejects_leading_whitespace_dash_and_control_chars_manifest_path() -> None:
    mod = _load_pulumi_mod()
    for bad in (" -flag.yaml", "\t--help", "bad\nmanifest.yaml", "bad\x00.yaml"):
        with pytest.raises(ValueError, match="invalid manifest_path"):
            mod._execute_keeper_manifest_raw("plan", bad, {})
    for bad_prov in (" -x", "commander\n"):
        with pytest.raises(ValueError, match="invalid provider"):
            mod._execute_keeper_manifest_raw("plan", "manifest.yaml", {}, provider=bad_prov)
