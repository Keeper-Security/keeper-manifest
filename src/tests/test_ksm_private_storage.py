"""Regression tests for Keeper Manifest's subprocess-free KSM storage adapter."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest
from keeper_secrets_manager_core import SecretsManager
from keeper_secrets_manager_core import storage as sdk_storage
from keeper_secrets_manager_core import utils as sdk_utils
from keeper_secrets_manager_core.configkeys import ConfigKeys
from keeper_secrets_manager_core.storage import FileKeyValueStorage, KeyValueStorage

from keeper_manifest.core.boundaries import _win_ntfs
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.secrets import KsmSecretStore, bootstrap
from keeper_manifest.secrets import ksm as ksm_module
from keeper_manifest.secrets.ksm import PrivateFileKeyValueStorage, _private_storage_cls

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX permissions and symlinks")
windows_only = pytest.mark.skipif(os.name != "nt", reason="Windows native NTFS DACL test")


def _write_private_bytes(path: Path, data: bytes) -> Path:
    with km_fs.WorkspaceRoot(path.parent, label="test ksm config") as root:
        km_fs.write_bytes_atomic(
            root,
            path.name,
            data,
            mode=0o600,
            label="test ksm config",
        )
    return path


def _write_private_json(path: Path, payload: dict[str, Any]) -> Path:
    return _write_private_bytes(path, json.dumps(payload).encode("utf-8"))


def _plant_fake_executables(directory: Path, sentinel: Path) -> None:
    """Create executable shims named icacls.exe and cmd.exe that record execution."""
    for name in ("icacls.exe", "cmd.exe"):
        fake = directory / name
        if os.name == "nt":
            # A plain .exe placeholder cannot execute cleanly as batch; write a marker script
            # name that Windows CreateProcess would attempt to touch/fail on if searched.
            fake.write_bytes(b"not-a-real-binary")
        else:
            fake.write_text(
                f'#!/bin/sh\necho "{name}" >> "{sentinel}"\nexit 0\n',
                encoding="utf-8",
            )
            fake.chmod(0o755)


def test_storage_round_trip_matches_key_value_storage_contract(tmp_path: Path) -> None:
    cfg = tmp_path / "ksm-config.json"
    storage_cls = _private_storage_cls()
    storage = storage_cls(str(cfg))

    assert isinstance(storage, PrivateFileKeyValueStorage)
    assert isinstance(storage, KeyValueStorage)
    assert not isinstance(storage, FileKeyValueStorage)
    assert storage.default_config_file_location == str(cfg)
    assert storage.config_file_location == str(cfg)
    assert storage.path == cfg

    assert storage.is_empty() is True
    assert cfg.exists()
    if os.name == "posix":
        assert stat.S_IMODE(cfg.stat().st_mode) == 0o600

    assert storage.contains(ConfigKeys.KEY_CLIENT_ID) is False
    assert storage.get(ConfigKeys.KEY_CLIENT_ID) is None

    updated = storage.set(ConfigKeys.KEY_CLIENT_ID, "cid-value")
    assert updated == {"clientId": "cid-value"}
    assert storage.contains(ConfigKeys.KEY_CLIENT_ID) is True
    assert storage.get(ConfigKeys.KEY_CLIENT_ID) == "cid-value"
    assert storage.is_empty() is False

    storage.set(ConfigKeys.KEY_HOSTNAME, "keepersecurity.example")
    assert storage.read_storage() == {
        "clientId": "cid-value",
        "hostname": "keepersecurity.example",
    }

    after_del = storage.delete(ConfigKeys.KEY_CLIENT_ID)
    assert after_del == {"hostname": "keepersecurity.example"}
    assert storage.delete(ConfigKeys.KEY_CLIENT_ID) == {"hostname": "keepersecurity.example"}

    assert storage.delete_all() == {}
    assert storage.read_storage() == {}
    assert storage.is_empty() is True

    if os.name == "posix":
        assert stat.S_IMODE(cfg.stat().st_mode) == 0o600


def test_storage_handles_empty_and_rejects_corrupt_or_non_object_json(tmp_path: Path) -> None:
    empty = _write_private_bytes(tmp_path / "empty.json", b"   \n")
    assert PrivateFileKeyValueStorage(empty).read_storage() == {}
    assert json.loads(empty.read_text(encoding="utf-8")) == {}

    bad_json = _write_private_bytes(tmp_path / "bad.json", b"{broken")
    with pytest.raises(ValueError, match="JSON format"):
        PrivateFileKeyValueStorage(bad_json).read_storage()

    array_json = _write_private_bytes(tmp_path / "array.json", b"[]")
    with pytest.raises(ValueError, match="JSON object"):
        PrivateFileKeyValueStorage(array_json).read_storage()

    bad_utf8 = _write_private_bytes(tmp_path / "utf8.json", b"\xff\xfe\x00")
    with pytest.raises(ValueError, match="utf-8"):
        PrivateFileKeyValueStorage(bad_utf8).read_storage()


def test_ksm_client_and_bootstrap_never_spawn_subprocesses_or_touch_sdk_file_storage(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    work = tmp_path / "cwd"
    work.mkdir()
    sentinel = tmp_path / "squat-executed.log"
    _plant_fake_executables(work, sentinel)
    monkeypatch.chdir(work)
    monkeypatch.setenv("PATH", f"{work}{os.pathsep}{os.environ.get('PATH', '')}")

    def _forbid(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("subprocess / SDK FileKeyValueStorage path must never be invoked")

    monkeypatch.setattr(subprocess, "run", _forbid)
    monkeypatch.setattr(subprocess, "Popen", _forbid)
    monkeypatch.setattr(subprocess, "check_output", _forbid)
    monkeypatch.setattr(os, "system", _forbid)
    monkeypatch.setattr(sdk_storage, "FileKeyValueStorage", _forbid)
    monkeypatch.setattr(sdk_utils, "check_config_mode", _forbid)
    monkeypatch.setattr(sdk_utils, "set_config_mode", _forbid)
    monkeypatch.setattr(sdk_utils, "populate_windows_localized_admin_names_win32api", _forbid)

    cfg = _write_private_json(
        tmp_path / "client-ksm.json",
        {
            "hostname": "keepersecurity.com",
            "clientId": "Y2xpZW50LWlk",
            "appKey": "YXBwLWtleQ==",
            "privateKey": "cHJpdmF0ZS1rZXk=",  # pragma: allowlist secret
            "serverPublicKeyId": "10",
        },
    )
    store = KsmSecretStore(config_path=cfg)
    client = store.client()
    assert isinstance(client, SecretsManager)
    assert isinstance(client.config, PrivateFileKeyValueStorage)
    assert isinstance(client.config, KeyValueStorage)
    assert not isinstance(client.config, FileKeyValueStorage)
    assert not sentinel.exists()

    # Verify bootstrap._redeem_one_time_token() also uses PrivateFileKeyValueStorage
    # and never calls subprocesses or SDK FileKeyValueStorage.
    captured: list[Any] = []

    class _NoNetSecretsManager:
        def __init__(self, *, token: str, config: Any) -> None:
            captured.append((token, config))
            config.set(ConfigKeys.KEY_CLIENT_ID, "bootstrap-cid")
            config.set(ConfigKeys.KEY_APP_KEY, "bootstrap-app-key")

        def get_secrets(self) -> list[Any]:
            return []

    fake_core = types.ModuleType("keeper_secrets_manager_core")
    fake_core.SecretsManager = _NoNetSecretsManager  # type: ignore[attr-defined]
    fake_storage = types.ModuleType("keeper_secrets_manager_core.storage")
    fake_storage.KeyValueStorage = KeyValueStorage  # type: ignore[attr-defined]
    fake_storage.FileKeyValueStorage = _forbid  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keeper_secrets_manager_core", fake_core)
    monkeypatch.setitem(sys.modules, "keeper_secrets_manager_core.storage", fake_storage)

    out_cfg = tmp_path / "bootstrapped-ksm.json"
    bootstrap._redeem_one_time_token(
        token="synthetic-token",
        config_path=out_cfg,
        overwrite=False,
        partial={},
    )
    assert len(captured) == 1
    assert isinstance(captured[0][1], PrivateFileKeyValueStorage)
    assert isinstance(captured[0][1], KeyValueStorage)
    assert not isinstance(captured[0][1], FileKeyValueStorage)
    assert out_cfg.exists()
    if os.name == "posix":
        assert stat.S_IMODE(out_cfg.stat().st_mode) == 0o600
    assert json.loads(out_cfg.read_text(encoding="utf-8")) == {
        "clientId": "bootstrap-cid",
        "appKey": "bootstrap-app-key",
    }
    assert not sentinel.exists()


@posix_only
@pytest.mark.parametrize("bad_mode", [0o644, 0o640, 0o604])
def test_posix_rejects_loose_config_permissions(tmp_path: Path, bad_mode: int) -> None:
    cfg = tmp_path / "loose.json"
    cfg.write_text(json.dumps({"clientId": "abc", "appKey": "def"}), encoding="utf-8")
    cfg.chmod(bad_mode)

    storage = PrivateFileKeyValueStorage(cfg)
    with pytest.raises(PermissionError, match="too open"):
        storage.read_storage()

    store = KsmSecretStore(config_path=cfg)
    with pytest.raises(CapabilityError, match="too open"):
        store.client()


@posix_only
def test_posix_rejects_foreign_owner(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    cfg = _write_private_json(tmp_path / "foreign.json", {"clientId": "abc"})
    monkeypatch.setattr(os, "geteuid", lambda: os.getuid() + 10000)

    with pytest.raises(PermissionError, match="owned by the current user"):
        PrivateFileKeyValueStorage(cfg).read_storage()


@posix_only
def test_posix_rejects_symlink_leaf_and_ancestor(tmp_path: Path) -> None:
    target = _write_private_json(tmp_path / "real.json", {"clientId": "abc"})
    leaf_link = tmp_path / "link.json"
    leaf_link.symlink_to(target)

    with pytest.raises(PermissionError, match="symlink"):
        PrivateFileKeyValueStorage(leaf_link).read_storage()
    with pytest.raises(PermissionError, match="symlink"):
        PrivateFileKeyValueStorage(leaf_link).save_storage({"clientId": "xyz"})

    dangling = tmp_path / "dangling.json"
    dangling.symlink_to(tmp_path / "missing.json")
    with pytest.raises(PermissionError, match="symlink"):
        PrivateFileKeyValueStorage(dangling).create_config_file_if_missing()

    real_dir = tmp_path / "real-dir"
    real_dir.mkdir()
    _write_private_json(real_dir / "cfg.json", {"clientId": "abc"})
    sym_dir = tmp_path / "sym-dir"
    sym_dir.symlink_to(real_dir)
    with pytest.raises(PermissionError, match="symlink"):
        PrivateFileKeyValueStorage(sym_dir / "cfg.json").read_storage()


@posix_only
def test_posix_client_trusted_owner_symlink_resolves_to_canonical_target(tmp_path: Path) -> None:
    target_dir = tmp_path / "canonical"
    target_dir.mkdir()
    target_dir.chmod(0o755)
    target = _write_private_json(
        target_dir / "real.json",
        {
            "hostname": "keepersecurity.com",
            "clientId": "Y2xpZW50LWlk",
            "appKey": "YXBwLWtleQ==",
            "privateKey": "cHJpdmF0ZS1rZXk=",  # pragma: allowlist secret
            "serverPublicKeyId": "10",
        },
    )
    alias_dir = tmp_path / "aliases"
    alias_dir.mkdir()
    alias_dir.chmod(0o755)
    alias = alias_dir / "ksm-config.json"
    alias.symlink_to(target)

    client = KsmSecretStore(config_path=alias).client()
    assert isinstance(client, SecretsManager)
    assert isinstance(client.config, PrivateFileKeyValueStorage)
    assert client.config.path == target.resolve(strict=True)
    assert client.config.path != alias
    assert client.config.config_file_location == str(target.resolve(strict=True))

    # Direct PrivateFileKeyValueStorage MUST still reject the exact same symlink.
    with pytest.raises(PermissionError, match="symlink"):
        PrivateFileKeyValueStorage(str(alias)).read_storage()


@posix_only
def test_posix_client_symlink_error_includes_canonical_migration_guidance(tmp_path: Path) -> None:
    target = _write_private_json(tmp_path / "real.json", {"clientId": "abc"})
    unsafe_dir = tmp_path / "world-writable"
    unsafe_dir.mkdir()
    unsafe_dir.chmod(0o777)
    leaf_link = unsafe_dir / "link.json"
    leaf_link.symlink_to(target)

    store = KsmSecretStore(config_path=leaf_link)
    with pytest.raises(CapabilityError) as exc_info:
        store.client()

    err = exc_info.value
    combined = f"{err.reason}\n{err.next_action}".lower()
    assert "symlink" in combined
    assert "realpath" in combined
    assert "canonical" in combined
    assert "ksm_config_file" in combined
    assert "config_path" in combined
    assert "0600" in combined
    assert "ntfs" in combined


@posix_only
@pytest.mark.parametrize("bad_dir_mode", [0o775, 0o777])
def test_posix_client_rejects_symlink_in_writable_parent_dir(
    tmp_path: Path, bad_dir_mode: int
) -> None:
    target_dir = tmp_path / "canonical"
    target_dir.mkdir()
    target_dir.chmod(0o755)
    target = _write_private_json(target_dir / "real.json", {"clientId": "abc"})

    alias_dir = tmp_path / f"writable-{oct(bad_dir_mode)}"
    alias_dir.mkdir()
    alias_dir.chmod(bad_dir_mode)
    alias = alias_dir / "ksm-config.json"
    alias.symlink_to(target)

    with pytest.raises(CapabilityError) as exc_info:
        KsmSecretStore(config_path=alias).client()
    assert "realpath" in exc_info.value.next_action.lower()


@posix_only
def test_posix_client_rejects_unsafe_symlink_targets_and_bootstrap_stays_strict(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target_dir = tmp_path / "canonical"
    target_dir.mkdir()
    target_dir.chmod(0o755)
    alias_dir = tmp_path / "aliases"
    alias_dir.mkdir()
    alias_dir.chmod(0o755)

    # (b) symlink to 0644 target -> rejected
    loose_target = target_dir / "loose.json"
    loose_target.write_text(json.dumps({"clientId": "abc"}), encoding="utf-8")
    loose_target.chmod(0o644)
    loose_alias = alias_dir / "loose-link.json"
    loose_alias.symlink_to(loose_target)
    with pytest.raises(CapabilityError, match="symlink"):
        KsmSecretStore(config_path=loose_alias).client()

    # (c) symlink to hardlinked target -> rejected
    hard_target = _write_private_json(target_dir / "hard.json", {"clientId": "abc"})
    os.link(hard_target, target_dir / "hard-second-link.json")
    hard_alias = alias_dir / "hard-link.json"
    hard_alias.symlink_to(hard_target)
    with pytest.raises(CapabilityError, match="symlink"):
        KsmSecretStore(config_path=hard_alias).client()

    # (d) broken symlink -> rejected (both direct resolver and client)
    broken_alias = alias_dir / "broken-link.json"
    broken_alias.symlink_to(target_dir / "missing.json")
    with pytest.raises(PermissionError, match="realpath"):
        ksm_module._resolve_trusted_ksm_config_alias(broken_alias)
    with pytest.raises(CapabilityError):
        KsmSecretStore(config_path=broken_alias).client()

    # Untrusted symlink chain through a writable intermediate dir -> rejected
    good_target = _write_private_json(target_dir / "good.json", {"clientId": "abc"})
    mid_dir = tmp_path / "mid-writable"
    mid_dir.mkdir()
    mid_dir.chmod(0o777)
    mid_link = mid_dir / "mid.json"
    mid_link.symlink_to(good_target)
    chain_alias = alias_dir / "chain.json"
    chain_alias.symlink_to(mid_link)
    with pytest.raises(CapabilityError, match="symlink"):
        KsmSecretStore(config_path=chain_alias).client()

    # Foreign-owned symlink target -> rejected
    good_alias = alias_dir / "good-alias.json"
    good_alias.symlink_to(good_target)
    real_geteuid = os.geteuid
    monkeypatch.setattr(os, "geteuid", lambda: real_geteuid() + 10000)
    with pytest.raises(CapabilityError, match="symlink"):
        KsmSecretStore(config_path=good_alias).client()
    monkeypatch.setattr(os, "geteuid", real_geteuid)

    # (e) Direct PrivateFileKeyValueStorage still rejects the trusted symlink
    with pytest.raises(PermissionError, match="symlink"):
        PrivateFileKeyValueStorage(str(good_alias)).read_storage()

    # (f) bootstrap._redeem_one_time_token() still rejects the trusted symlink
    with pytest.raises(CapabilityError, match="symlink"):
        bootstrap._redeem_one_time_token(
            token="synthetic-token",
            config_path=good_alias,
            overwrite=False,
            partial={},
        )


@posix_only
def test_posix_client_rejects_dotdot_and_foreign_intermediate_symlink_hops(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # 1. Symlink target "../secrets/ksm.json" -> rejected before normpath collapse.
    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir(mode=0o755)
    secrets_dir.chmod(0o755)
    _write_private_json(secrets_dir / "ksm.json", {"clientId": "abc"})
    alias_dir = tmp_path / "aliases"
    alias_dir.mkdir(mode=0o755)
    alias_dir.chmod(0o755)
    parent_traversal_alias = alias_dir / "up-link.json"
    parent_traversal_alias.symlink_to("../secrets/ksm.json")

    with pytest.raises(PermissionError, match=r"\.\.") as perm_exc:
        ksm_module._resolve_trusted_ksm_config_alias(parent_traversal_alias)
    assert "realpath" in str(perm_exc.value).lower()
    with pytest.raises(CapabilityError, match="symlink"):
        KsmSecretStore(config_path=parent_traversal_alias).client()

    # 2. Symlink target "dir_sym/../real.json" -> rejected before normpath collapse.
    sym_target_dir = tmp_path / "elsewhere"
    sym_target_dir.mkdir(mode=0o755)
    sym_target_dir.chmod(0o755)
    _write_private_json(tmp_path / "real.json", {"clientId": "abc"})
    _write_private_json(alias_dir / "real.json", {"clientId": "abc"})
    dir_sym = alias_dir / "dir_sym"
    dir_sym.symlink_to(sym_target_dir)
    sym_dotdot_alias = alias_dir / "sym-dotdot.json"
    sym_dotdot_alias.symlink_to("dir_sym/../real.json")

    with pytest.raises(PermissionError, match=r"\.\.") as sym_perm_exc:
        ksm_module._resolve_trusted_ksm_config_alias(sym_dotdot_alias)
    assert "realpath" in str(sym_perm_exc.value).lower()
    with pytest.raises(CapabilityError, match="symlink"):
        KsmSecretStore(config_path=sym_dotdot_alias).client()

    # 3. Multi-hop symlink chain where an intermediate symlink hop is foreign-owned -> rejected.
    target_dir = tmp_path / "canonical"
    target_dir.mkdir(mode=0o755)
    target_dir.chmod(0o755)
    canonical_target = _write_private_json(target_dir / "real.json", {"clientId": "abc"})
    mid_dir = tmp_path / "mid"
    mid_dir.mkdir(mode=0o755)
    mid_dir.chmod(0o755)
    mid_link = mid_dir / "mid.json"
    mid_link.symlink_to(canonical_target)
    top_alias = alias_dir / "top.json"
    top_alias.symlink_to(mid_link)

    real_lstat = os.lstat
    foreign_uid = os.geteuid() + 10000
    saw_mid_link = False

    def _fake_lstat(path: os.PathLike[str] | str | int, *args: Any, **kwargs: Any) -> Any:
        nonlocal saw_mid_link
        st = real_lstat(path, *args, **kwargs)
        if not isinstance(path, int) and Path(path) == mid_link:
            saw_mid_link = True
            return os.stat_result(
                (
                    st.st_mode,
                    st.st_ino,
                    st.st_dev,
                    st.st_nlink,
                    foreign_uid,
                    st.st_gid,
                    st.st_size,
                    st.st_atime,
                    st.st_mtime,
                    st.st_ctime,
                )
            )
        return st

    monkeypatch.setattr(os, "lstat", _fake_lstat)
    with pytest.raises(CapabilityError, match="owned by the current user"):
        KsmSecretStore(config_path=top_alias).client()
    assert saw_mid_link is True


@posix_only
def test_posix_client_rejects_root_symlink_ancestor_with_worldwritable_target_parent(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root_link = tmp_path / "root-link"
    root_link.mkdir(mode=0o755)
    root_link.chmod(0o755)
    alias_dir = root_link / "aliases"
    alias_dir.mkdir(mode=0o755)
    alias_dir.chmod(0o755)
    target_dir = tmp_path / "canonical"
    target_dir.mkdir(mode=0o755)
    target_dir.chmod(0o755)
    target = _write_private_json(target_dir / "real.json", {"clientId": "abc"})
    alias = alias_dir / "ksm-config.json"
    alias.symlink_to(target)

    simulated_target = Path("/var/worldwritable/safe_leaf")
    simulated_unsafe_parent = Path("/var/worldwritable")
    simulated_var = Path("/var")
    simulated_root = Path("/")

    real_lstat = os.lstat
    real_readlink = os.readlink
    saw_unsafe_parent = False

    def _stat_with(st_mode: int, st_uid: int) -> os.stat_result:
        return os.stat_result((st_mode, 1, 1, 1, st_uid, 0, 0, 0, 0, 0))

    def _fake_lstat(path: os.PathLike[str] | str | int, *args: Any, **kwargs: Any) -> Any:
        nonlocal saw_unsafe_parent
        if not isinstance(path, int):
            p = Path(path)
            if p == root_link:
                return _stat_with(stat.S_IFLNK | 0o777, 0)
            if p == simulated_target:
                return _stat_with(stat.S_IFDIR | 0o755, 0)
            if p == simulated_unsafe_parent:
                saw_unsafe_parent = True
                return _stat_with(stat.S_IFDIR | 0o777, 0)
            if p in (simulated_var, simulated_root):
                return _stat_with(stat.S_IFDIR | 0o755, 0)
        return real_lstat(path, *args, **kwargs)

    def _fake_readlink(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> str:
        if Path(path) == root_link:
            return str(simulated_target)
        return real_readlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", _fake_lstat)
    monkeypatch.setattr(os, "readlink", _fake_readlink)

    with pytest.raises(PermissionError, match="too open"):
        ksm_module._validate_trusted_ksm_alias_dir(
            alias_dir, euid=os.geteuid(), role="symlink parent"
        )
    assert saw_unsafe_parent is True

    saw_unsafe_parent = False
    with pytest.raises(CapabilityError, match="too open"):
        KsmSecretStore(config_path=alias).client()
    assert saw_unsafe_parent is True

    # Self-referential root symlink cycle (/var -> /var/worldwritable/safe_leaf) terminates cleanly.
    def _cyclic_lstat(path: os.PathLike[str] | str | int, *args: Any, **kwargs: Any) -> Any:
        if not isinstance(path, int):
            p = Path(path)
            if p in (root_link, simulated_var):
                return _stat_with(stat.S_IFLNK | 0o777, 0)
            if p == simulated_target:
                return _stat_with(stat.S_IFDIR | 0o755, 0)
            if p == simulated_unsafe_parent:
                return _stat_with(stat.S_IFDIR | 0o777, 0)
            if p == simulated_root:
                return _stat_with(stat.S_IFDIR | 0o755, 0)
        return real_lstat(path, *args, **kwargs)

    def _cyclic_readlink(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> str:
        if Path(path) in (root_link, simulated_var):
            return str(simulated_target)
        return real_readlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", _cyclic_lstat)
    monkeypatch.setattr(os, "readlink", _cyclic_readlink)
    with pytest.raises(PermissionError, match="loop detected"):
        ksm_module._validate_trusted_ksm_alias_dir(
            alias_dir, euid=os.geteuid(), role="symlink parent"
        )


@posix_only
def test_posix_client_rejects_root_symlink_intermediate_hop_under_untrusted_dir(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root_link = tmp_path / "root-link"
    root_link.mkdir(mode=0o755)
    root_link.chmod(0o755)
    alias_dir = root_link / "aliases"
    alias_dir.mkdir(mode=0o755)
    alias_dir.chmod(0o755)
    target_dir = tmp_path / "canonical"
    target_dir.mkdir(mode=0o755)
    target_dir.chmod(0o755)
    target = _write_private_json(target_dir / "real.json", {"clientId": "abc"})
    alias = alias_dir / "ksm-config.json"
    alias.symlink_to(target)

    # root_link (uid 0) -> /tmp/user-writable/hop -> /var/safe (uid 0, 0755)
    sim_root = Path("/")
    sim_tmp = Path("/tmp")
    sim_user_writable = Path("/tmp/user-writable")
    sim_hop = Path("/tmp/user-writable/hop")
    sim_var = Path("/var")
    sim_safe = Path("/var/safe")
    foreign_uid = os.geteuid() + 10000

    real_lstat = os.lstat
    real_readlink = os.readlink

    def _stat_with(st_mode: int, st_uid: int) -> os.stat_result:
        return os.stat_result((st_mode, 1, 1, 1, st_uid, 0, 0, 0, 0, 0))

    # Case 1: /tmp/user-writable is world-writable (0o777, no sticky bit).
    saw_user_writable = False

    def _lstat_world_writable(path: os.PathLike[str] | str | int, *args: Any, **kwargs: Any) -> Any:
        nonlocal saw_user_writable
        if not isinstance(path, int):
            p = Path(path)
            if p == root_link:
                return _stat_with(stat.S_IFLNK | 0o777, 0)
            if p == sim_root:
                return _stat_with(stat.S_IFDIR | 0o755, 0)
            if p == sim_tmp:
                return _stat_with(stat.S_IFDIR | 0o1777, 0)
            if p == sim_user_writable:
                saw_user_writable = True
                return _stat_with(stat.S_IFDIR | 0o777, 0)
            if p == sim_hop:
                return _stat_with(stat.S_IFLNK | 0o777, 0)
            if p in (sim_var, sim_safe):
                return _stat_with(stat.S_IFDIR | 0o755, 0)
        return real_lstat(path, *args, **kwargs)

    def _readlink_chain(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> str:
        p = Path(path)
        if p == root_link:
            return str(sim_hop)
        if p == sim_hop:
            return str(sim_safe)
        return real_readlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", _lstat_world_writable)
    monkeypatch.setattr(os, "readlink", _readlink_chain)

    with pytest.raises(PermissionError, match="too open"):
        ksm_module._validate_trusted_ksm_alias_dir(
            alias_dir, euid=os.geteuid(), role="symlink parent"
        )
    assert saw_user_writable is True

    saw_user_writable = False
    with pytest.raises(CapabilityError, match="too open"):
        KsmSecretStore(config_path=alias).client()
    assert saw_user_writable is True

    # Case 2: /tmp/user-writable is safe (0755, uid 0), intermediate hop symlink is non-root.
    saw_hop = False

    def _lstat_nonroot_hop(path: os.PathLike[str] | str | int, *args: Any, **kwargs: Any) -> Any:
        nonlocal saw_hop
        if not isinstance(path, int):
            p = Path(path)
            if p == root_link:
                return _stat_with(stat.S_IFLNK | 0o777, 0)
            if p == sim_root:
                return _stat_with(stat.S_IFDIR | 0o755, 0)
            if p == sim_tmp:
                return _stat_with(stat.S_IFDIR | 0o1777, 0)
            if p == sim_user_writable:
                return _stat_with(stat.S_IFDIR | 0o755, 0)
            if p == sim_hop:
                saw_hop = True
                return _stat_with(stat.S_IFLNK | 0o777, foreign_uid)
            if p in (sim_var, sim_safe):
                return _stat_with(stat.S_IFDIR | 0o755, 0)
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", _lstat_nonroot_hop)
    with pytest.raises(PermissionError, match="root-owned"):
        ksm_module._validate_trusted_ksm_alias_dir(
            alias_dir, euid=os.geteuid(), role="symlink parent"
        )
    assert saw_hop is True

    saw_hop = False
    with pytest.raises(CapabilityError, match="root-owned"):
        KsmSecretStore(config_path=alias).client()
    assert saw_hop is True

    # Case 3: Relative target with ".." through a non-root symlink is inspected before collapsing.
    sim_bypass_link = tmp_path / "bypass-sym"
    saw_bypass_sym = False

    def _lstat_dotdot_hop(path: os.PathLike[str] | str | int, *args: Any, **kwargs: Any) -> Any:
        nonlocal saw_bypass_sym
        if not isinstance(path, int):
            p = Path(path)
            if p == root_link:
                return _stat_with(stat.S_IFLNK | 0o777, 0)
            if p == sim_bypass_link:
                saw_bypass_sym = True
                return _stat_with(stat.S_IFLNK | 0o777, foreign_uid)
            if p in (sim_var, sim_safe):
                return _stat_with(stat.S_IFDIR | 0o755, 0)
        return real_lstat(path, *args, **kwargs)

    def _readlink_dotdot(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> str:
        if Path(path) == root_link:
            return "bypass-sym/../var/safe"
        return real_readlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", _lstat_dotdot_hop)
    monkeypatch.setattr(os, "readlink", _readlink_dotdot)
    with pytest.raises(PermissionError, match="root-owned"):
        ksm_module._validate_trusted_ksm_alias_dir(
            alias_dir, euid=os.geteuid(), role="symlink parent"
        )
    assert saw_bypass_sym is True

    # Case 4: Safe relative system symlink (root_link -> ../run) with trusted root dirs passes.
    sim_sys_root = Path("/")
    sim_sys_var = Path("/var")
    sim_sys_link = Path("/var/run")
    sim_sys_run = Path("/run")
    sim_sys_alias_dir = Path("/var/run/aliases")

    def _lstat_safe_relative(path: os.PathLike[str] | str | int, *args: Any, **kwargs: Any) -> Any:
        if not isinstance(path, int):
            p = Path(path)
            if p in (sim_sys_root, sim_sys_var, sim_sys_run):
                return _stat_with(stat.S_IFDIR | 0o755, 0)
            if p == sim_sys_link:
                return _stat_with(stat.S_IFLNK | 0o777, 0)
            if p == sim_sys_alias_dir:
                return _stat_with(stat.S_IFDIR | 0o700, os.geteuid())
        return real_lstat(path, *args, **kwargs)

    def _readlink_safe_relative(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> str:
        if Path(path) == sim_sys_link:
            return "../run"
        return real_readlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", _lstat_safe_relative)
    monkeypatch.setattr(os, "readlink", _readlink_safe_relative)
    ksm_module._validate_trusted_ksm_alias_dir(
        sim_sys_alias_dir, euid=os.geteuid(), role="symlink parent"
    )

    # Case 5: Symlink hop chain exceeding 40 hops is rejected.
    hop_prefix = Path("/var/hop")

    def _lstat_deep_chain(path: os.PathLike[str] | str | int, *args: Any, **kwargs: Any) -> Any:
        if not isinstance(path, int):
            p = Path(path)
            if p == root_link:
                return _stat_with(stat.S_IFLNK | 0o777, 0)
            if p in (sim_root, sim_var, hop_prefix):
                return _stat_with(stat.S_IFDIR | 0o755, 0)
            if p.parent == hop_prefix:
                return _stat_with(stat.S_IFLNK | 0o777, 0)
        return real_lstat(path, *args, **kwargs)

    def _readlink_deep_chain(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> str:
        p = Path(path)
        if p == root_link:
            return str(hop_prefix / "0")
        if p.parent == hop_prefix:
            return str(hop_prefix / str(int(p.name) + 1))
        return real_readlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", _lstat_deep_chain)
    monkeypatch.setattr(os, "readlink", _readlink_deep_chain)
    with pytest.raises(PermissionError, match="chain too deep"):
        ksm_module._validate_trusted_ksm_alias_dir(
            alias_dir, euid=os.geteuid(), role="symlink parent"
        )


@posix_only
def test_posix_create_if_missing_never_overwrites_existing_config(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    cfg = _write_private_json(tmp_path / "race.json", {"clientId": "keep-me"})
    before_bytes = cfg.read_bytes()
    before_stat = cfg.lstat()

    # Simulate a concurrent writer creating the file after an exists() check.
    monkeypatch.setattr(km_fs, "exists", lambda *_a, **_k: False)
    PrivateFileKeyValueStorage(cfg).create_config_file_if_missing()

    after_stat = cfg.lstat()
    assert cfg.read_bytes() == before_bytes
    assert json.loads(cfg.read_text(encoding="utf-8")) == {"clientId": "keep-me"}
    assert (after_stat.st_dev, after_stat.st_ino) == (before_stat.st_dev, before_stat.st_ino)
    assert stat.S_IMODE(after_stat.st_mode) == 0o600

    # Direct write_bytes_exclusive raises FileExistsError without mutating target.
    with km_fs.WorkspaceRoot(tmp_path, label="test") as root:
        with pytest.raises(FileExistsError):
            km_fs.write_bytes_exclusive(root, cfg.name, b"{}", mode=0o600, label="ksm config")
    assert cfg.read_bytes() == before_bytes

    # Symlink target also raises FileExistsError without touching its referent.
    link = tmp_path / "link-excl.json"
    link.symlink_to(tmp_path / "missing-target.json")
    with km_fs.WorkspaceRoot(tmp_path, label="test") as root:
        with pytest.raises(FileExistsError):
            km_fs.write_bytes_exclusive(root, link.name, b"{}", mode=0o600, label="ksm config")
    assert not (tmp_path / "missing-target.json").exists()

    # Hardlinked config file is rejected on read.
    hardlink = tmp_path / "hardlink.json"
    os.link(cfg, hardlink)
    with pytest.raises(ValueError, match="hardlinked"):
        PrivateFileKeyValueStorage(hardlink).read_storage()


@posix_only
def test_posix_writes_0600_under_permissive_umask(tmp_path: Path) -> None:
    cfg = tmp_path / "private.json"
    prev = os.umask(0o000)
    try:
        storage = PrivateFileKeyValueStorage(cfg)
        storage.create_config_file_if_missing()
        assert stat.S_IMODE(cfg.stat().st_mode) == 0o600
        storage.save_storage({"clientId": "abc"})
        assert stat.S_IMODE(cfg.stat().st_mode) == 0o600
    finally:
        os.umask(prev)


def test_windows_contract_enforces_protected_dacl_before_read_and_on_create(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    cfg = _write_private_json(tmp_path / "win-ksm.json", {"clientId": "secret-cid"})
    events: list[tuple[str, Any]] = []

    class _FakeRoot:
        def __init__(self, *_a: Any, **_k: Any) -> None:
            pass

        def __enter__(self) -> _FakeRoot:
            return self

        def __exit__(self, *_exc: object) -> None:
            pass

        def _pinned_win_handle(self) -> int:
            return 11

    fake_msvcrt = types.ModuleType("msvcrt")
    fake_msvcrt.get_osfhandle = lambda fd: 999  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "msvcrt", fake_msvcrt)
    monkeypatch.setattr(km_fs, "WorkspaceRoot", _FakeRoot)
    monkeypatch.setattr(km_fs, "assert_regular_or_missing_no_follow", lambda *_a, **_k: None)
    monkeypatch.setattr(km_fs, "exists", lambda *_a, **_k: True)
    monkeypatch.setattr(_win_ntfs, "is_available", lambda: True)
    monkeypatch.setattr(
        _win_ntfs,
        "walk_dir_handle",
        lambda *_a, **_k: 22,
    )
    monkeypatch.setattr(_win_ntfs, "close_handle", lambda _h: None)

    def _fake_open_child_rw_fd(
        _parent: int,
        _name: str,
        *,
        access: str,
        private: bool,
        reject_hardlinks: bool,
        **_kwargs: Any,
    ) -> int:
        events.append(("open", access, private, reject_hardlinks))
        # Open the real file only to return a readable fd for the mock test.
        return os.open(cfg, os.O_RDONLY | getattr(os, "O_BINARY", 0))

    monkeypatch.setattr(_win_ntfs, "open_child_rw_fd", _fake_open_child_rw_fd)

    # 1. Fail closed on broad / unprotected DACL BEFORE reading bytes.
    def _reject_dacl(_handle: int, *, require_protected: bool, label: str) -> None:
        events.append(("verify_dacl", require_protected, label))
        raise PermissionError("grants access to untrusted Windows principal 'S-1-5-32-545'")

    monkeypatch.setattr(_win_ntfs, "verify_private_handle_dacl", _reject_dacl)
    with pytest.raises(PermissionError, match="S-1-5-32-545"):
        PrivateFileKeyValueStorage(cfg).read_storage()
    assert events[0] == ("open", "rb", True, True)
    assert events[1][0] == "verify_dacl"
    assert events[1][1] is True

    # 2. Positive read when protected DACL check succeeds.
    events.clear()
    monkeypatch.setattr(
        _win_ntfs,
        "verify_private_handle_dacl",
        lambda _h, *, require_protected, label: events.append(
            ("verify_dacl_ok", require_protected, label)
        ),
    )
    assert PrivateFileKeyValueStorage(cfg).read_storage() == {"clientId": "secret-cid"}
    assert events[0] == ("open", "rb", True, True)
    assert events[1][0] == "verify_dacl_ok"
    assert events[1][1] is True

    # 3. Create-if-missing on Windows uses open_regular_rw_no_follow(reject_hardlinks=True).
    missing = tmp_path / "new-win-ksm.json"
    create_calls: list[dict[str, Any]] = []

    def _fake_open_rw(_root: Any, _rel: Any, **kwargs: Any) -> Any:
        create_calls.append(kwargs)
        fd = os.open(
            missing, os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600
        )
        return os.fdopen(fd, "r+b")

    monkeypatch.setattr(km_fs, "exists", lambda *_a, **_k: False)
    monkeypatch.setattr(km_fs, "open_regular_rw_no_follow", _fake_open_rw)
    PrivateFileKeyValueStorage(missing).create_config_file_if_missing()
    assert len(create_calls) == 1
    assert create_calls[0]["reject_hardlinks"] is True
    assert json.loads(missing.read_text(encoding="utf-8")) == {}


def test_source_modules_never_import_sdk_file_storage_or_mode_helpers() -> None:
    import ast

    ksm_file = getattr(ksm_module, "__file__", None)
    if not ksm_file:
        pytest.skip("keeper_manifest.secrets.ksm has no backing source file")
    secrets_dir = Path(ksm_file).resolve().parent
    if not secrets_dir.is_dir():
        pytest.skip("keeper_manifest.secrets package is not loaded from a directory")

    forbidden = {
        "FileKeyValueStorage",
        "check_config_mode",
        "set_config_mode",
        "populate_windows_localized_admin_names_win32api",
    }
    for filename in ("ksm.py", "bootstrap.py"):
        module_path = secrets_dir / filename
        source = module_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(module_path))
        found: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id in forbidden:
                found.append(node.id)
            elif isinstance(node, ast.Attribute) and node.attr in forbidden:
                found.append(node.attr)
            elif isinstance(node, ast.alias) and node.name in forbidden:
                found.append(node.name)
        assert not found, f"{filename} must not reference {sorted(set(found))}"


@windows_only
def test_windows_native_ntfs_private_dacl_and_broad_ace_rejection(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    cfg = tmp_path / "native-ksm.json"
    storage = PrivateFileKeyValueStorage(cfg)
    storage.save_storage({"clientId": "native-cid", "appKey": "native-key"})
    assert storage.read_storage() == {"clientId": "native-cid", "appKey": "native-key"}

    # Grant BUILTIN\Users (S-1-5-32-545) read access in test fixture setup only.
    icacls_exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "icacls.exe")
    res = subprocess.run(  # noqa: S603
        [icacls_exe, str(cfg), "/grant", "*S-1-5-32-545:(R)"],
        capture_output=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    with pytest.raises(PermissionError, match="untrusted Windows principal"):
        storage.read_storage()

    # Fake icacls.exe/cmd.exe in CWD must never execute during client init.
    work = tmp_path / "win-cwd"
    work.mkdir()
    sentinel = tmp_path / "win-squat.log"
    _plant_fake_executables(work, sentinel)
    monkeypatch.chdir(work)
    good = tmp_path / "native-good.json"
    PrivateFileKeyValueStorage(good).save_storage(
        {
            "hostname": "keepersecurity.com",
            "clientId": "Y2xpZW50LWlk",
            "appKey": "YXBwLWtleQ==",
            "privateKey": "cHJpdmF0ZS1rZXk=",  # pragma: allowlist secret
            "serverPublicKeyId": "10",
        }
    )
    client = KsmSecretStore(config_path=good).client()
    assert isinstance(client.config, PrivateFileKeyValueStorage)
    assert not sentinel.exists()


@posix_only
def test_validate_trusted_ksm_alias_dir_relative_dot_checks_ancestors(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    broad_parent = tmp_path / "broad-parent"
    broad_parent.mkdir(mode=0o777)
    broad_parent.chmod(0o777)
    private_child = broad_parent / "private-child"
    private_child.mkdir(mode=0o700)
    private_child.chmod(0o700)
    monkeypatch.chdir(private_child)

    with pytest.raises(PermissionError, match="too open"):
        ksm_module._validate_trusted_ksm_alias_dir(
            Path("."), euid=os.geteuid(), role="symlink parent"
        )
