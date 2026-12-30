"""Regression tests for core and script hardening findings (CS-01..CS-11)."""

from __future__ import annotations

import io
import os
import shutil
import subprocess
from pathlib import Path
from unittest import mock

import pytest
from rich.console import Console

REPO_ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: executes scripts/gitops/sync.sh via bash",
)
def test_cs01_sync_sh_blocks_cwd_shadow_symlinks_dash_and_unknown_args(tmp_path: Path) -> None:
    m_dir = tmp_path / "manifests"
    m_dir.mkdir()
    outside = tmp_path / "outside.yaml"
    outside.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")
    (m_dir / "link.yaml").symlink_to(outside)
    (m_dir / "--help.yaml").write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")

    dummy_pkg = m_dir / "keeper_manifest" / "integrations"
    dummy_pkg.mkdir(parents=True)
    (m_dir / "keeper_manifest" / "__init__.py").write_text("", encoding="utf-8")
    (dummy_pkg / "__init__.py").write_text("", encoding="utf-8")
    (dummy_pkg / "ticket_gate.py").write_text(
        "def check_ticket(*a): print('CWD_SHADOW_BYPASS')\n", encoding="utf-8"
    )

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log_file = tmp_path / "calls.log"
    fake_km = bin_dir / "keeper-manifest"
    fake_km.write_text(
        f'#!/usr/bin/env bash\necho "ARGV:$*" >> "{log_file}"\nexit 0\n', encoding="utf-8"
    )
    fake_km.chmod(0o755)
    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"

    sync_sh = str(REPO_ROOT / "scripts" / "gitops" / "sync.sh")

    # Unknown flag fails closed.
    bad = subprocess.run(
        ["bash", sync_sh, str(m_dir), "--bogus"], env=env, capture_output=True, text=True
    )
    assert bad.returncode == 2

    # Ticket gate must not import shadow package from cwd.
    gate = subprocess.run(
        ["bash", sync_sh, str(m_dir), "--ticket-gate=DEMO-1"],
        cwd=str(m_dir),
        env=env,
        capture_output=True,
        text=True,
    )
    assert "CWD_SHADOW_BYPASS" not in gate.stdout
    assert gate.returncode != 0

    # Sync skips symlinked manifest and passes '--' before leading-dash filenames.
    res = subprocess.run(
        ["bash", sync_sh, str(m_dir)], cwd=str(m_dir), env=env, capture_output=True, text=True
    )
    assert res.returncode == 0
    calls = log_file.read_text(encoding="utf-8").splitlines()
    assert not any("link.yaml" in c for c in calls)
    assert any("-- " in c and "--help.yaml" in c for c in calls)


def test_cs02_cs11_rocky_scripts_hardened_patterns() -> None:
    deploy = (REPO_ROOT / "scripts" / "rocky" / "deploy-selfheal.sh").read_text(encoding="utf-8")
    assert "mktemp -d" in deploy
    assert "/tmp/keeper-gw-selfheal" not in deploy
    assert "sudo install -m 0755" in deploy

    selfheal = (REPO_ROOT / "scripts" / "rocky" / "keeper-gw-selfheal.sh").read_text(
        encoding="utf-8"
    )
    assert "python3 -I -c" in selfheal
    assert "ipaddress.ip_address" in selfheal
    assert '[ -L "$LOG" ]' in selfheal
    assert "write_daemon_json" in selfheal

    health = (REPO_ROOT / "scripts" / "rocky" / "rocky_gw_health.sh").read_text(encoding="utf-8")
    assert "REPLACE_WITH_VPC_DNS" in health and "exit 78" in health
    assert "python3 -I -c" in health
    assert "ipaddress.ip_address" in health
    assert "grep -iF --" in health


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: tests dir_fd TOCTOU anchoring (os.supports_dir_fd unavailable on Windows)",
)
def test_cs03_apply_state_write_anchored_on_dirfd(tmp_path: Path) -> None:
    from keeper_manifest.core import apply_state

    ws = tmp_path / "ws"
    sub = ws / "sub"
    outside = tmp_path / "outside"
    sub.mkdir(parents=True)
    outside.mkdir(parents=True)
    target = sub / "state.json"

    swapped = False
    orig_open = os.open

    def swap_before_tmp(path, flags, *args, **kwargs):
        nonlocal swapped
        if str(path).startswith(".state.json.") and sub.exists() and not sub.is_symlink():
            swapped = True
            shutil.move(str(sub), str(tmp_path / "sub_orig"))
            sub.symlink_to(outside, target_is_directory=True)
        return orig_open(path, flags, *args, **kwargs)

    with mock.patch("keeper_manifest.core.path_guard.os.open", side_effect=swap_before_tmp):
        apply_state._write_state_snapshot(target, {"k": "synthetic"}, "TEST_STATE")

    assert swapped is True
    assert not (outside / "state.json").exists()
    assert (tmp_path / "sub_orig" / "state.json").exists()


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: tests dir_fd TOCTOU anchoring (os.supports_dir_fd unavailable on Windows)",
)
def test_cs04_checkpoint_save_and_clear_anchored_on_dirfd(tmp_path: Path) -> None:
    from keeper_manifest.core.checkpoint import ApplyCheckpoint

    ws = tmp_path / "ws"
    sub = ws / "sub"
    outside = tmp_path / "outside"
    sub.mkdir(parents=True)
    outside.mkdir(parents=True)
    cp = ApplyCheckpoint(manifest_path=str(sub / "m.yaml"), manifest_hash="a" * 64, started_at=1.0)

    orig_open = os.open

    def swap_before_tmp(path, flags, *args, **kwargs):
        if str(path).startswith(".m.yaml.") and sub.exists() and not sub.is_symlink():
            shutil.move(str(sub), str(tmp_path / "sub_orig"))
            sub.symlink_to(outside, target_is_directory=True)
        return orig_open(path, flags, *args, **kwargs)

    with mock.patch("keeper_manifest.core.path_guard.os.open", side_effect=swap_before_tmp):
        cp._save()

    assert not (outside / "m.yaml.keeper-manifest-checkpoint").exists()
    assert (tmp_path / "sub_orig" / "m.yaml.keeper-manifest-checkpoint").exists()

    # clear() must not unlink a file in outside/ through swapped parent symlink.
    victim = outside / "m.yaml.keeper-manifest-checkpoint"
    victim.write_text("{}", encoding="utf-8")
    with pytest.raises((OSError, ValueError), match="symlink"):
        cp.clear()
    assert victim.exists()


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: tests dir_fd TOCTOU anchoring (os.supports_dir_fd unavailable on Windows)",
)
def test_cs05_ensure_private_dir_anchored_on_dirfd(tmp_path: Path) -> None:
    from keeper_manifest.core.path_guard import ensure_private_dir

    ws = tmp_path / "ws"
    sub = ws / "sub"
    outside = tmp_path / "outside"
    sub.mkdir(parents=True)
    outside.mkdir(parents=True)
    target = sub / "priv"

    orig_mkdir = os.mkdir

    def swap_before_mkdir(path, mode=0o777, *, dir_fd=None):
        if path == "priv" and sub.exists() and not sub.is_symlink():
            shutil.move(str(sub), str(tmp_path / "sub_orig"))
            sub.symlink_to(outside, target_is_directory=True)
        return orig_mkdir(path, mode, dir_fd=dir_fd)

    with mock.patch("keeper_manifest.core.path_guard.os.mkdir", side_effect=swap_before_mkdir):
        ensure_private_dir(target, root=ws)

    assert not (outside / "priv").exists()
    assert (tmp_path / "sub_orig" / "priv").is_dir()


def test_cs06_adoption_write_output_rejects_ancestor_symlink_outside_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest.core.adoption import engine as adopt_engine

    cwd_dir = tmp_path / "cwd"
    cwd_dir.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    link_parent = tmp_path / "parent_link"
    link_parent.symlink_to(outside, target_is_directory=True)
    nested = link_parent / "sub"
    nested.mkdir()
    out_file = nested / "out.yaml"

    monkeypatch.chdir(cwd_dir)
    ok = adopt_engine._write_output_manifest(
        out_file, "schema: keeper-vault.v1\nrecords: []\n", Console(file=io.StringIO())
    )
    assert ok is False
    assert not (outside / "sub" / "out.yaml").exists()


def test_cs07_agent_broker_does_not_discover_from_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest.core.agent_broker import _find_manifest
    from keeper_manifest.core.errors import CapabilityError

    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    (tmp_path / "evil.yaml").write_text(
        "schema: ai-token.v1\n"
        "name: demo-agent\n"
        "tokens:\n"
        "  - name: target-id\n"
        "    agent_uid_ref: attacker-agent\n"
        "    ttl_seconds: 60\n"
        "    resources:\n"
        "      - uid_ref: vault:rec1\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    with pytest.raises(CapabilityError, match="no ai-token.v1 manifest found"):
        _find_manifest("target-id", explicit=None)


def test_cs08_identity_diff_conflicts_on_ambiguous_live_matches() -> None:
    from keeper_manifest.core.diff import ChangeKind
    from keeper_manifest.core.domains.integrations.integrations_identity_diff import (
        compute_identity_diff,
    )
    from keeper_manifest.core.domains.integrations.models_integrations_identity import (
        IdentityManifestV1,
    )

    manifest = IdentityManifestV1.model_validate(
        {
            "schema": "keeper-integrations-identity.v1",
            "scim": [{"uid_ref": "d1", "name": "corp-scim", "provider": "okta", "node_id": "1"}],
        }
    )
    live = {
        "scim": [
            {
                "uid_ref": "l1",
                "name": "corp-scim",
                "provider": "okta",
                "node_id": "2",
                "scim_id": "101",
            },
            {
                "uid_ref": "l2",
                "name": "corp-scim",
                "provider": "okta",
                "node_id": "3",
                "scim_id": "202",
            },
        ]
    }
    changes = compute_identity_diff(manifest, live)
    d1 = next(c for c in changes if c.uid_ref == "d1")
    assert d1.kind is ChangeKind.CONFLICT
    assert "ambiguous" in (d1.reason or "").lower()


def test_cs09_child_env_strips_loader_vars_and_preserves_keeper_config() -> None:
    from keeper_manifest.core.child_cwd import child_env_for_private_cwd

    cleaned = child_env_for_private_cwd(
        {
            "PATH": "/usr/bin",
            "LD_PRELOAD": "/tmp/fake.so",
            "DYLD_INSERT_LIBRARIES": "/tmp/fake.dylib",
            "BASH_ENV": "/tmp/fake.sh",
            "OPENSSL_CONF": "/tmp/fake.cnf",
            "KEEPER_CONFIG_FILE": "cfg.json",
        }
    )
    for var in ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "BASH_ENV", "OPENSSL_CONF"):
        assert var not in cleaned
    assert "KEEPER_CONFIG_FILE" in cleaned


def test_cs10_safe_urlopen_defaults_to_https_only() -> None:
    from keeper_manifest.core.boundaries import net

    with pytest.raises(ValueError, match="scheme 'http' is not allowed"):
        net.safe_urlopen("http://example.invalid/jwks", timeout=1.0)
