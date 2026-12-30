"""Tests for the Terraform external-data bridge script."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import subprocess
import sys
import types
from pathlib import Path, PureWindowsPath

import pytest

SCRIPT = (
    Path(__file__).resolve().parents[2]
    / "integrations/terraform/modules/keeper_pam_environment/scripts/keeper_manifest_tf_bridge.py"
)


def _load_module() -> types.ModuleType:
    spec = importlib.util.spec_from_file_location("keeper_manifest_tf_bridge", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["keeper_manifest_tf_bridge"] = module
    spec.loader.exec_module(module)
    return module


keeper_manifest_tf_bridge = _load_module()


class _OsNameProxy:
    """Module-local os proxy that overrides os.name without mutating global os."""

    def __init__(self, real_os: types.ModuleType, name: str) -> None:
        self._real_os = real_os
        self.name = name

    def __getattr__(self, attr: str) -> object:
        return getattr(self._real_os, attr)


def _stdin_from_bytes(payload: bytes) -> io.TextIOWrapper:
    return io.TextIOWrapper(io.BytesIO(payload), encoding="utf-8")


def test_read_query_accepts_at_byte_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = b'{"manifest_path":"m.yaml","provider":"mock"}'
    monkeypatch.setenv("KEEPER_MANIFEST_TF_BRIDGE_MAX_QUERY_BYTES", str(len(payload)))
    monkeypatch.setattr(sys, "stdin", _stdin_from_bytes(payload))

    assert keeper_manifest_tf_bridge._read_query()["provider"] == "mock"


def test_read_query_rejects_just_over_byte_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = b'{"manifest_path":"m.yaml","provider":"mock"}'
    monkeypatch.setenv("KEEPER_MANIFEST_TF_BRIDGE_MAX_QUERY_BYTES", str(len(payload) - 1))
    monkeypatch.setattr(sys, "stdin", _stdin_from_bytes(payload))

    with pytest.raises(
        keeper_manifest_tf_bridge.ResourceLimitError,
        match="KEEPER_MANIFEST_TF_BRIDGE_MAX_QUERY_BYTES",
    ):
        keeper_manifest_tf_bridge._read_query()


def test_main_passes_timeout_and_parses_bounded_stdout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = b'{"manifest_path":"m.yaml","provider":"mock"}'
    monkeypatch.setenv("KEEPER_MANIFEST_TF_BRIDGE_TIMEOUT_SECONDS", "7")
    monkeypatch.setattr(sys, "stdin", _stdin_from_bytes(payload))
    output = io.StringIO()
    monkeypatch.setattr(sys, "stdout", output)

    def fake_run(*_args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert kwargs["timeout"] == 7
        return subprocess.CompletedProcess(
            args=["keeper-manifest"],
            returncode=0,
            stdout=json.dumps({"summary": {"create": 1}, "manifest_name": "m"}),
            stderr="",
        )

    monkeypatch.setattr(keeper_manifest_tf_bridge.subprocess, "run", fake_run)
    monkeypatch.setattr(
        keeper_manifest_tf_bridge,
        "_resolve_safe_km_bin",
        lambda _name: "/usr/local/bin/keeper-manifest",
    )

    keeper_manifest_tf_bridge.main()

    result = json.loads(output.getvalue())
    assert result["create"] == "1"
    assert result["manifest_name"] == "m"


def test_main_rejects_non_string_query_values(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = b'{"manifest_path":["m.yaml"],"provider":"mock"}'
    monkeypatch.setattr(sys, "stdin", _stdin_from_bytes(payload))
    output = io.StringIO()
    monkeypatch.setattr(sys, "stdout", output)

    with pytest.raises(SystemExit) as exc:
        keeper_manifest_tf_bridge.main()

    assert exc.value.code == 1
    result = json.loads(output.getvalue())
    assert result["exit_code"] == "1"
    assert "manifest_path" in result["json_parse_error"]


def test_bridge_script_treats_keeper_manifest_exit_2_as_informational(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_keeper = fake_bin / "keeper-manifest"
    fake_keeper.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "json.dump({'summary': {'create': 1, 'update': 0, 'delete': 0, "
        "'conflict': 0, 'noop': 0}, 'manifest_name': 'tf-smoke'}, sys.stdout)\n"
        "sys.exit(2)\n",
        encoding="utf-8",
    )
    fake_keeper.chmod(0o755)
    payload = json.dumps({"manifest_path": "manifest.yaml", "provider": "mock"}).encode("utf-8")
    monkeypatch.setattr(sys, "stdin", _stdin_from_bytes(payload))
    output = io.StringIO()
    monkeypatch.setattr(sys, "stdout", output)
    monkeypatch.setattr(
        keeper_manifest_tf_bridge,
        "_resolve_safe_km_bin",
        lambda _name: str(fake_keeper),
    )
    if os.name == "nt":
        real_run = subprocess.run

        def _win_exec(
            cmd: list[str], *args: object, **kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            if cmd and cmd[0] == str(fake_keeper):
                cmd = [sys.executable, *cmd]
            return real_run(cmd, *args, **kwargs)  # type: ignore[call-overload]

        monkeypatch.setattr(keeper_manifest_tf_bridge.subprocess, "run", _win_exec)

    keeper_manifest_tf_bridge.main()

    payload_out = json.loads(output.getvalue())
    assert payload_out["exit_code"] == "2"
    assert payload_out["create"] == "1"
    assert payload_out["manifest_name"] == "tf-smoke"


def test_windows_dacl_evaluator_enforces_owner_sids_and_masks() -> None:
    user_sid = "S-1-5-21-1000-2000-3000-1001"
    admins = "S-1-5-32-544"
    system = "S-1-5-18"
    users = "S-1-5-32-545"
    everyone = "S-1-1-0"
    owner_rights = "S-1-3-4"
    rx_mask = 0x001200A9
    modify_mask = 0x001301BF
    fa_mask = 0x001F01FF
    allow = 0x00
    deny = 0x01
    io_flag = 0x08

    # NULL / empty DACL fail closed
    assert not keeper_manifest_tf_bridge._evaluate_windows_dacl(
        None, owner_sid=admins, current_user_sid=user_sid, role="file"
    )
    assert not keeper_manifest_tf_bridge._evaluate_windows_dacl(
        [], owner_sid=admins, current_user_sid=user_sid, role="file"
    )
    # Untrusted owner rejected even with OWNER RIGHTS (S-1-3-4)
    assert not keeper_manifest_tf_bridge._evaluate_windows_dacl(
        [(allow, 0, fa_mask, owner_rights), (allow, 0, fa_mask, system)],
        owner_sid=users,
        current_user_sid=user_sid,
        role="file",
    )
    # Trusted owner + OWNER RIGHTS (S-1-3-4) + RX for Users allowed
    assert keeper_manifest_tf_bridge._evaluate_windows_dacl(
        [
            (allow, 0, fa_mask, owner_rights),
            (allow, 0, fa_mask, admins),
            (allow, 0, rx_mask, users),
        ],
        owner_sid=user_sid,
        current_user_sid=user_sid,
        role="file",
    )
    # Users Modify/Write/GENERIC_ALL/GENERIC_WRITE rejected on file AND parent
    for bad_mask in (
        modify_mask,
        0x00000002,
        0x00010000,
        0x00040000,
        0x00080000,
        0x10000000,
        0x40000000,
    ):
        for role in ("file", "parent"):
            assert not keeper_manifest_tf_bridge._evaluate_windows_dacl(
                [(allow, 0, fa_mask, admins), (allow, 0, bad_mask, users)],
                owner_sid=admins,
                current_user_sid=user_sid,
                role=role,
            )
    # INHERIT_ONLY_ACE write for Users does not apply to current object
    assert keeper_manifest_tf_bridge._evaluate_windows_dacl(
        [(allow, 0, fa_mask, admins), (allow, io_flag, modify_mask, users)],
        owner_sid=admins,
        current_user_sid=user_sid,
        role="parent",
    )
    # FILE_ADD_SUBDIRECTORY (0x04) rejected on immediate parent, allowed on root_ancestor
    assert not keeper_manifest_tf_bridge._evaluate_windows_dacl(
        [(allow, 0, fa_mask, admins), (allow, 0, 0x04, users)],
        owner_sid=admins,
        current_user_sid=user_sid,
        role="parent",
    )
    assert keeper_manifest_tf_bridge._evaluate_windows_dacl(
        [(allow, 0, fa_mask, admins), (allow, 0, 0x04, users)],
        owner_sid=admins,
        current_user_sid=user_sid,
        role="root_ancestor",
    )
    # DENY Everyone before ALLOW Users blocks write; ALLOW before DENY does not
    assert keeper_manifest_tf_bridge._evaluate_windows_dacl(
        [
            (deny, 0, 0x00000002, everyone),
            (allow, 0, 0x00000002, users),
            (allow, 0, fa_mask, admins),
        ],
        owner_sid=admins,
        current_user_sid=user_sid,
        role="file",
    )
    assert not keeper_manifest_tf_bridge._evaluate_windows_dacl(
        [
            (allow, 0, 0x00000002, users),
            (deny, 0, 0x00000002, everyone),
            (allow, 0, fa_mask, admins),
        ],
        owner_sid=admins,
        current_user_sid=user_sid,
        role="file",
    )
    # Broad current_user_sid and unsupported ACE types fail closed
    for broad in (everyone, users, owner_rights, "S-1-5-11", "bad-sid"):
        assert not keeper_manifest_tf_bridge._evaluate_windows_dacl(
            [(allow, 0, fa_mask, admins)],
            owner_sid=admins,
            current_user_sid=broad,
            role="file",
        )
    assert not keeper_manifest_tf_bridge._evaluate_windows_dacl(
        [(allow, 0, fa_mask, admins), (9, 0, 0, "")],
        owner_sid=admins,
        current_user_sid=user_sid,
        role="file",
    )


def test_has_trusted_owner_and_mode_never_blindly_trusts_windows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = PureWindowsPath(r"C:\Users\Public\evil\keeper-manifest.exe")
    monkeypatch.setattr(keeper_manifest_tf_bridge, "_euid", lambda: None)
    called: list[Path | PureWindowsPath] = []

    def _deny(p: Path | PureWindowsPath, **_kwargs: object) -> bool:
        called.append(p)
        return False

    monkeypatch.setattr(keeper_manifest_tf_bridge, "_win_has_trusted_dacl", _deny)
    with monkeypatch.context() as mp:
        mp.setattr(keeper_manifest_tf_bridge, "os", _OsNameProxy(os, "nt"))
        assert keeper_manifest_tf_bridge._has_trusted_owner_and_mode(target) is False  # type: ignore[arg-type]
    assert called == [target]

    with monkeypatch.context() as mp:
        mp.setattr(keeper_manifest_tf_bridge, "os", _OsNameProxy(os, "posix"))
        assert keeper_manifest_tf_bridge._has_trusted_owner_and_mode(target) is False  # type: ignore[arg-type]


def test_win_normalize_local_path_rejects_unc_and_device_paths() -> None:
    norm = keeper_manifest_tf_bridge._win_normalize_local_path
    assert norm(r"\\?\C:\Windows\System32\cmd.exe") == r"C:\Windows\System32\cmd.exe"
    assert norm(r"C:\Program Files\Keeper\keeper-manifest.exe") == (
        r"C:\Program Files\Keeper\keeper-manifest.exe"
    )
    assert norm(r"\\evil\share\keeper-manifest.exe") is None
    assert norm(r"\\?\UNC\evil\share\keeper-manifest.exe") is None
    assert norm(r"\Device\HarddiskVolume1\evil.exe") is None


def test_symlink_chain_rejects_windows_reparse_point_attr(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from pathlib import PosixPath, WindowsPath

    real_path_cls = PosixPath if os.name == "posix" else WindowsPath
    target = tmp_path / "junction_dir"
    target.mkdir()
    nonexistent_cwd = tmp_path / "nonexistent-cwd"
    with monkeypatch.context() as mp:
        proxy_os = _OsNameProxy(os, "nt")
        mp.setattr(keeper_manifest_tf_bridge, "os", proxy_os)
        mp.setattr(keeper_manifest_tf_bridge, "Path", real_path_cls)
        mp.setattr(
            proxy_os,
            "lstat",
            lambda _p: types.SimpleNamespace(st_mode=0o040755, st_file_attributes=0x400),
        )
        assert (
            keeper_manifest_tf_bridge._symlink_chain_is_trusted(
                target,
                cwd=nonexistent_cwd,
                git_root=None,
                temp_roots=set(),
            )
            is False
        )


def _clear_keeper_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in list(os.environ):
        if key.startswith(("KM_", "KSM_", "KEEPER_")):
            monkeypatch.delenv(key, raising=False)


def _write_win_private_plan_file(out_path: str, payload: str = "{}\n") -> None:
    from keeper_manifest.core.boundaries import fs as km_fs

    target = Path(out_path)
    with km_fs.OperatorOutputRoot(target.parent, label="test plan") as out_root:
        km_fs.write_text_atomic(out_root, target.name, payload, mode=0o600, label="test plan")


def _icacls_grant_users(path: str, *, is_dir: bool) -> None:
    perm = "*S-1-5-32-545:(OI)(CI)(R)" if is_dir else "*S-1-5-32-545:(R)"
    subprocess.run(["icacls", path, "/grant", perm], check=True, capture_output=True, text=True)


def _replace_with_junction(target_path: str, backing_dir: Path) -> None:
    import shutil

    backing_dir.mkdir(parents=True, exist_ok=True)
    p = Path(target_path)
    if p.is_dir():
        shutil.rmtree(p)
    elif p.exists():
        p.unlink()
    subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(p), str(backing_dir)],
        check=True,
        capture_output=True,
        text=True,
    )


def test_windows_private_sddl_and_dacl_evaluator() -> None:
    user_sid = "S-1-5-21-1000-2000-3000-1001"
    admins = "S-1-5-32-544"
    system = "S-1-5-18"
    users = "S-1-5-32-545"
    everyone = "S-1-1-0"
    owner_rights = "S-1-3-4"
    fa_mask = 0x001F01FF
    rx_mask = 0x001200A9
    allow = 0x00
    io_flag = 0x08

    assert (
        keeper_manifest_tf_bridge._win_private_sddl(user_sid, is_dir=True)
        == f"D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
    )
    assert (
        keeper_manifest_tf_bridge._win_private_sddl(user_sid, is_dir=False)
        == f"D:P(A;;FA;;;{user_sid})(A;;FA;;;SY)(A;;FA;;;BA)"
    )
    with pytest.raises(ValueError):
        keeper_manifest_tf_bridge._win_private_sddl(users, is_dir=True)

    eval_priv = keeper_manifest_tf_bridge._evaluate_windows_private_dacl
    # Valid protected private DACL with trusted owner + OWNER RIGHTS (S-1-3-4)
    assert eval_priv(
        [
            (allow, 0, fa_mask, owner_rights),
            (allow, 0, fa_mask, user_sid),
            (allow, 0, fa_mask, system),
            (allow, 0, fa_mask, admins),
        ],
        owner_sid=user_sid,
        current_user_sid=user_sid,
        dacl_present=True,
        is_protected=True,
    )
    # NULL DACL fails closed
    assert not eval_priv(
        [],
        owner_sid=user_sid,
        current_user_sid=user_sid,
        dacl_present=False,
        is_protected=True,
    )
    # Unprotected DACL fails closed when require_protected=True
    assert not eval_priv(
        [(allow, 0, fa_mask, user_sid)],
        owner_sid=user_sid,
        current_user_sid=user_sid,
        dacl_present=True,
        is_protected=False,
        require_protected=True,
    )
    # Untrusted owner rejected even with OWNER RIGHTS (S-1-3-4)
    assert not eval_priv(
        [(allow, 0, fa_mask, owner_rights), (allow, 0, fa_mask, system)],
        owner_sid=users,
        current_user_sid=user_sid,
        dacl_present=True,
        is_protected=True,
    )
    # Any broad ACCESS_ALLOWED_ACE (including read-only or inherit-only) rejected
    for ace_flags in (0, io_flag):
        for bad_sid in (users, everyone, "S-1-5-11"):
            assert not eval_priv(
                [(allow, 0, fa_mask, user_sid), (allow, ace_flags, rx_mask, bad_sid)],
                owner_sid=user_sid,
                current_user_sid=user_sid,
                dacl_present=True,
                is_protected=True,
            )
    # Allowing extended ACE types and unknown future ACE types fail closed
    for bad_type in (4, 5, 9, 11, 22, 99, 255):
        assert not eval_priv(
            [(allow, 0, fa_mask, user_sid), (bad_type, 0, 0, "")],
            owner_sid=user_sid,
            current_user_sid=user_sid,
            dacl_present=True,
            is_protected=True,
        )
    # Explicit known-safe non-granting ACE types allowed alongside trusted ALLOW ACEs
    for safe_type in (1, 2, 3, 6, 7, 8, 10, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21):
        assert eval_priv(
            [(safe_type, 0, rx_mask, users), (allow, 0, fa_mask, user_sid)],
            owner_sid=user_sid,
            current_user_sid=user_sid,
            dacl_present=True,
            is_protected=True,
        )


def test_tf_bridge_local_exec_windows_plan_privacy_contract(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_keeper_env(monkeypatch)
    monkeypatch.setenv("KM_MANIFEST", str(tmp_path / "m.yaml"))
    monkeypatch.setenv("KM_AUTO_APPROVE", "true")
    monkeypatch.setenv("KM_PROVIDER", "commander")
    monkeypatch.setenv("KM_BIN", "keeper-manifest")

    fake_dir = tmp_path / "km-tf-win"
    fake_dir.mkdir()
    plan_file = str(fake_dir / "plan.json")
    fake_sha = "b" * 64
    verified: list[tuple[str, bool, bool, tuple[int, int, int] | None]] = []
    calls: list[list[str]] = []

    monkeypatch.setattr(
        keeper_manifest_tf_bridge,
        "_resolve_safe_km_bin",
        lambda _name: "keeper-manifest.exe",
    )
    monkeypatch.setattr(
        keeper_manifest_tf_bridge,
        "_win_create_private_temp_dir",
        lambda prefix="": (str(fake_dir), (1, 2, 3)),
    )
    monkeypatch.setattr(
        keeper_manifest_tf_bridge,
        "_win_remove_tree_no_follow",
        lambda _p, _id: None,
    )

    def _fake_verify(
        path: str,
        *,
        is_dir: bool,
        require_protected: bool = True,
        expected_file_id: tuple[int, int, int] | None = None,
        label: str = "",
    ) -> tuple[int, int, int]:
        verified.append((path, is_dir, require_protected, expected_file_id))
        return (1, 2, 3) if is_dir else (1, 2, 4)

    monkeypatch.setattr(keeper_manifest_tf_bridge, "_win_verify_private_path", _fake_verify)

    def _fake_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        if "plan" in cmd:
            return subprocess.CompletedProcess(
                args=cmd, returncode=2, stdout=json.dumps({"plan_sha256": fake_sha}), stderr=""
            )
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(keeper_manifest_tf_bridge.subprocess, "run", _fake_run)

    with monkeypatch.context() as mp:
        mp.setattr(keeper_manifest_tf_bridge, "os", _OsNameProxy(os, "nt"))
        with pytest.raises(SystemExit) as exc:
            keeper_manifest_tf_bridge._run_local_exec("apply")

    assert exc.value.code == 0
    assert ["plan" in c for c in calls] == [True, False]
    assert verified == [
        (str(fake_dir), True, True, (1, 2, 3)),
        (plan_file, False, True, None),
    ]


@pytest.mark.parametrize("fail_target", ["dir", "file"])
def test_tf_bridge_local_exec_windows_rejects_bad_dacl_or_reparse(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fail_target: str,
) -> None:
    _clear_keeper_env(monkeypatch)
    monkeypatch.setenv("KM_MANIFEST", str(tmp_path / "m.yaml"))
    monkeypatch.setenv("KM_AUTO_APPROVE", "true")
    monkeypatch.setenv("KM_PROVIDER", "commander")
    monkeypatch.setenv("KM_BIN", "keeper-manifest")

    fake_dir = tmp_path / f"km-tf-win-bad-{fail_target}"
    fake_dir.mkdir()
    fake_sha = "c" * 64
    calls: list[list[str]] = []

    monkeypatch.setattr(
        keeper_manifest_tf_bridge,
        "_resolve_safe_km_bin",
        lambda _name: "keeper-manifest.exe",
    )
    monkeypatch.setattr(
        keeper_manifest_tf_bridge,
        "_win_create_private_temp_dir",
        lambda prefix="": (str(fake_dir), (1, 2, 3)),
    )
    monkeypatch.setattr(
        keeper_manifest_tf_bridge,
        "_win_remove_tree_no_follow",
        lambda _p, _id: None,
    )

    def _fake_verify(
        path: str,
        *,
        is_dir: bool,
        require_protected: bool = True,
        expected_file_id: tuple[int, int, int] | None = None,
        label: str = "",
    ) -> tuple[int, int, int]:
        if (fail_target == "dir" and is_dir) or (fail_target == "file" and not is_dir):
            raise ValueError(f"{label} is not private or is a reparse point")
        return (1, 2, 3)

    monkeypatch.setattr(keeper_manifest_tf_bridge, "_win_verify_private_path", _fake_verify)

    def _fake_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(
            args=cmd, returncode=2, stdout=json.dumps({"plan_sha256": fake_sha}), stderr=""
        )

    monkeypatch.setattr(keeper_manifest_tf_bridge.subprocess, "run", _fake_run)

    with monkeypatch.context() as mp:
        mp.setattr(keeper_manifest_tf_bridge, "os", _OsNameProxy(os, "nt"))
        with pytest.raises(SystemExit) as exc:
            keeper_manifest_tf_bridge._run_local_exec("apply")

    assert exc.value.code == 1
    assert all("apply" not in c for c in calls)


@pytest.mark.skipif(os.name != "nt", reason="native Windows NTFS test")
def test_tf_bridge_local_exec_windows_native_ntfs_positive_and_hostile(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_keeper_env(monkeypatch)
    monkeypatch.setenv("KM_MANIFEST", str(tmp_path / "m.yaml"))
    monkeypatch.setenv("KM_AUTO_APPROVE", "true")
    monkeypatch.setenv("KM_PROVIDER", "commander")
    monkeypatch.setenv("KM_BIN", "keeper-manifest")
    monkeypatch.setattr(
        keeper_manifest_tf_bridge,
        "_resolve_safe_km_bin",
        lambda _name: "keeper-manifest.exe",
    )
    fake_sha = "d" * 64

    pos_calls: list[list[str]] = []

    def _pos_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        pos_calls.append(cmd)
        if "plan" in cmd:
            _write_win_private_plan_file(cmd[cmd.index("--out") + 1])
            return subprocess.CompletedProcess(
                args=cmd, returncode=2, stdout=json.dumps({"plan_sha256": fake_sha}), stderr=""
            )
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(keeper_manifest_tf_bridge.subprocess, "run", _pos_run)
    with pytest.raises(SystemExit) as pos_exc:
        keeper_manifest_tf_bridge._run_local_exec("apply")
    assert pos_exc.value.code == 0
    assert ["plan" in c for c in pos_calls] == [True, False]

    for mode in ("dir_users_ace", "file_users_ace", "dir_junction", "file_junction"):
        calls: list[list[str]] = []

        def _hostile_run(
            cmd: list[str],
            _mode: str = mode,
            **_kw: object,
        ) -> subprocess.CompletedProcess[str]:
            calls.append(cmd)
            out_path = cmd[cmd.index("--out") + 1]
            plan_dir = str(Path(out_path).parent)
            _write_win_private_plan_file(out_path)
            if _mode == "dir_users_ace":
                _icacls_grant_users(plan_dir, is_dir=True)
            elif _mode == "file_users_ace":
                _icacls_grant_users(out_path, is_dir=False)
            elif _mode == "dir_junction":
                _replace_with_junction(plan_dir, tmp_path / "tf-dir-target")
            elif _mode == "file_junction":
                _replace_with_junction(out_path, tmp_path / "tf-file-target")
            return subprocess.CompletedProcess(
                args=cmd, returncode=2, stdout=json.dumps({"plan_sha256": fake_sha}), stderr=""
            )

        monkeypatch.setattr(keeper_manifest_tf_bridge.subprocess, "run", _hostile_run)
        with pytest.raises(SystemExit) as bad_exc:
            keeper_manifest_tf_bridge._run_local_exec("apply")
        assert bad_exc.value.code == 1, mode
        assert all("apply" not in c for c in calls), mode


def test_win_remove_tree_no_follow_pins_handles_and_skips_reparse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ctypes
    from contextlib import nullcontext

    file_attr_dir = keeper_manifest_tf_bridge._WIN_FILE_ATTRIBUTE_DIRECTORY
    file_attr_reparse = keeper_manifest_tf_bridge._WIN_FILE_ATTRIBUTE_REPARSE_POINT
    expected_flags = (
        keeper_manifest_tf_bridge._WIN_FILE_FLAG_BACKUP_SEMANTICS
        | keeper_manifest_tf_bridge._WIN_FILE_FLAG_OPEN_REPARSE_POINT
    )

    class _FakeFileInfo(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", ctypes.c_uint32),
            ("dwVolumeSerialNumber", ctypes.c_uint32),
            ("nFileIndexHigh", ctypes.c_uint32),
            ("nFileIndexLow", ctypes.c_uint32),
        ]

    class _FakeFileDisp(ctypes.Structure):
        _fields_ = [("DeleteFile", ctypes.c_ubyte)]

    def _run_case(
        meta: dict[str, tuple[int, tuple[int, int, int]]],
        tree: dict[str, list[str]],
        expected_id: tuple[int, int, int],
        *,
        fail_scan_for: set[str] | None = None,
    ) -> tuple[list[str], list[str], set[int], list[str]]:
        next_h = [100]
        open_handles: dict[int, str] = {}
        scandir_calls: list[str] = []
        deleted_paths: list[str] = []
        closed_paths: list[str] = []

        class _FakeKernel32:
            def CreateFileW(
                self,
                target: str,
                desired_access: int,
                share_mode: int,
                _sa: object,
                _disp: int,
                flags: int,
                _tmpl: object,
            ) -> int:
                assert flags == expected_flags
                assert share_mode == 0x3  # FILE_SHARE_READ | FILE_SHARE_WRITE (no DELETE)
                assert desired_access & 0x00010000  # DELETE
                if target not in meta:
                    return ctypes.c_void_p(-1).value or -1
                h = next_h[0]
                next_h[0] += 1
                open_handles[h] = target
                return h

            def GetFileInformationByHandle(self, h: int, info_ref: object) -> int:
                target = open_handles[h]
                attrs, fid = meta[target]
                info = info_ref._obj  # type: ignore[attr-defined]
                info.dwFileAttributes = attrs
                info.dwVolumeSerialNumber = fid[0]
                info.nFileIndexHigh = fid[1]
                info.nFileIndexLow = fid[2]
                return 1

            def SetFileInformationByHandle(
                self, h: int, info_class: int, disp_ref: object, _size: int
            ) -> int:
                assert info_class == 4  # FileDispositionInfo
                assert disp_ref._obj.DeleteFile == 1  # type: ignore[attr-defined]
                deleted_paths.append(open_handles[h])
                return 1

            def CloseHandle(self, h: int) -> int:
                closed_paths.append(open_handles.pop(h))
                return 1

        def _fake_scandir(cur: str) -> object:
            assert cur in open_handles.values(), f"scandir called without pinned handle: {cur}"
            scandir_calls.append(cur)
            if fail_scan_for and cur in fail_scan_for:
                raise OSError("scan failed")
            entries = [types.SimpleNamespace(name=name) for name in tree.get(cur, [])]
            return nullcontext(entries)

        monkeypatch.setattr(
            keeper_manifest_tf_bridge,
            "_win_load_private_plan_apis",
            lambda: {
                "kernel32": _FakeKernel32(),
                "ByHandleFileInformation": _FakeFileInfo,
                "FileDispositionInfo": _FakeFileDisp,
            },
        )
        monkeypatch.setattr(keeper_manifest_tf_bridge.os, "scandir", _fake_scandir)
        keeper_manifest_tf_bridge._win_remove_tree_no_follow("C:\\tmp\\root", expected_id)
        return scandir_calls, deleted_paths, set(open_handles), closed_paths

    sep = os.sep
    root = "C:\\tmp\\root"
    sub = f"{root}{sep}sub"
    junction = f"{root}{sep}junction"
    file_a = f"{root}{sep}a.txt"
    nested = f"{sub}{sep}nested.txt"

    meta = {
        root: (file_attr_dir, (1, 0, 1)),
        file_a: (0, (1, 0, 2)),
        junction: (file_attr_dir | file_attr_reparse, (1, 0, 3)),
        sub: (file_attr_dir, (1, 0, 4)),
        nested: (0, (1, 0, 5)),
    }
    tree = {root: ["a.txt", "junction", "sub"], sub: ["nested.txt"], junction: ["victim.txt"]}

    scanned, deleted, leaked, closed = _run_case(meta, tree, (1, 0, 1))
    assert scanned == [root, sub]
    assert junction not in scanned
    assert leaked == set()
    assert deleted == [file_a, junction, nested, sub, root]
    assert closed[-1] == root

    # Mismatched file id, reparse root, and non-dir root must never scan or delete
    for bad_meta, bad_id in (
        ({root: (file_attr_dir, (9, 9, 9))}, (1, 0, 1)),
        ({root: (file_attr_dir | file_attr_reparse, (1, 0, 1))}, (1, 0, 1)),
        ({root: (0, (1, 0, 1))}, (1, 0, 1)),
    ):
        scanned, deleted, leaked, _closed = _run_case(bad_meta, tree, bad_id)
        assert scanned == []
        assert deleted == []
        assert leaked == set()

    # Scan failure closes handle cleanly and does not mark un-scanned dir for deletion
    scanned, deleted, leaked, _closed = _run_case(meta, tree, (1, 0, 1), fail_scan_for={sub})
    assert leaked == set()
    assert sub not in deleted


@pytest.mark.parametrize("reported_sid_len", [4, 12])
def test_win_verify_private_path_rejects_invalid_sid_length(
    monkeypatch: pytest.MonkeyPatch,
    reported_sid_len: int,
) -> None:
    import ctypes

    user_sid = "S-1-5-21-1000-2000-3000-1001"
    file_attr_dir = keeper_manifest_tf_bridge._WIN_FILE_ATTRIBUTE_DIRECTORY
    ace_buf = ctypes.create_string_buffer(20)
    # AceType=0 (ALLOW), AceFlags=0, AceSize=16 (leaves only 8 bytes for SID)
    ace_buf[0] = b"\x00"
    ace_buf[1] = b"\x00"
    ace_buf[2] = b"\x10"
    ace_buf[3] = b"\x00"
    ace_ptr = ctypes.addressof(ace_buf)
    freed_sds: list[int] = []
    closed_handles: list[int] = []
    sid_to_str_calls: list[int] = []

    class _FakeAceHeader(ctypes.Structure):
        _fields_ = [
            ("AceType", ctypes.c_ubyte),
            ("AceFlags", ctypes.c_ubyte),
            ("AceSize", ctypes.c_ushort),
        ]

    class _FakeAclInfo(ctypes.Structure):
        _fields_ = [
            ("AceCount", ctypes.c_uint32),
            ("AclBytesInUse", ctypes.c_uint32),
            ("AclBytesFree", ctypes.c_uint32),
        ]

    class _FakeFileInfo(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", ctypes.c_uint32),
            ("nNumberOfLinks", ctypes.c_uint32),
            ("dwVolumeSerialNumber", ctypes.c_uint32),
            ("nFileIndexHigh", ctypes.c_uint32),
            ("nFileIndexLow", ctypes.c_uint32),
        ]

    class _FakeKernel32:
        def CreateFileW(self, *_args: object) -> int:
            return 77

        def GetFileInformationByHandle(self, _h: int, info_ref: object) -> int:
            info = info_ref._obj  # type: ignore[attr-defined]
            info.dwFileAttributes = file_attr_dir
            info.nNumberOfLinks = 1
            info.dwVolumeSerialNumber = 1
            info.nFileIndexHigh = 0
            info.nFileIndexLow = 1
            return 1

        def LocalFree(self, ptr: ctypes.c_void_p) -> int:
            freed_sds.append(int(ptr.value or 0))
            return 0

        def CloseHandle(self, h: int) -> int:
            closed_handles.append(h)
            return 1

    class _FakeAdvapi32:
        def GetSecurityInfo(
            self,
            _h: int,
            _obj_type: int,
            _sec_info: int,
            p_owner_ref: object,
            _p_group: object,
            p_dacl_ref: object,
            _p_sacl: object,
            p_sd_ref: object,
        ) -> int:
            p_owner_ref._obj.value = 111  # type: ignore[attr-defined]
            p_dacl_ref._obj.value = 222  # type: ignore[attr-defined]
            p_sd_ref._obj.value = 333  # type: ignore[attr-defined]
            return 0

        def GetSecurityDescriptorControl(self, _sd: object, ctrl_ref: object, _rev: object) -> int:
            ctrl_ref._obj.value = keeper_manifest_tf_bridge._WIN_SE_DACL_PROTECTED  # type: ignore[attr-defined]
            return 1

        def IsValidAcl(self, _dacl: object) -> int:
            return 1

        def GetAclInformation(self, _dacl: object, info_ref: object, _sz: int, _cls: int) -> int:
            info = info_ref._obj  # type: ignore[attr-defined]
            info.AceCount = 1
            info.AclBytesInUse = 64
            return 1

        def GetAce(self, _dacl: object, _idx: int, p_ace_ref: object) -> int:
            p_ace_ref._obj.value = ace_ptr  # type: ignore[attr-defined]
            return 1

        def IsValidSid(self, _p_sid: object) -> int:
            return 1

        def GetLengthSid(self, _p_sid: object) -> int:
            return reported_sid_len

    def _fake_sid_to_str(p_sid: ctypes.c_void_p) -> str | None:
        sid_to_str_calls.append(int(p_sid.value or 0))
        if p_sid.value == 111:
            return user_sid
        return "S-1-5-18"

    fake_wintypes = types.SimpleNamespace(WORD=ctypes.c_ushort, DWORD=ctypes.c_uint32)
    monkeypatch.setattr(
        keeper_manifest_tf_bridge,
        "_win_normalize_local_path",
        lambda _p: "C:\\tmp\\plan",
    )
    monkeypatch.setattr(keeper_manifest_tf_bridge, "_win_current_user_sid", lambda _apis: user_sid)
    monkeypatch.setattr(
        keeper_manifest_tf_bridge,
        "_win_reject_ancestor_reparse_points",
        lambda *_a, **_kw: None,
    )
    monkeypatch.setattr(
        keeper_manifest_tf_bridge,
        "_win_load_private_plan_apis",
        lambda: {
            "wintypes": fake_wintypes,
            "kernel32": _FakeKernel32(),
            "advapi32": _FakeAdvapi32(),
            "AclSizeInformation": _FakeAclInfo,
            "AceHeader": _FakeAceHeader,
            "ByHandleFileInformation": _FakeFileInfo,
            "sid_to_str": _fake_sid_to_str,
        },
    )

    with monkeypatch.context() as mp:
        mp.setattr(keeper_manifest_tf_bridge, "os", _OsNameProxy(os, "nt"))
        with pytest.raises(ValueError, match="invalid SID length"):
            keeper_manifest_tf_bridge._win_verify_private_path(
                "C:\\tmp\\plan", is_dir=True, label="temporary plan directory"
            )
    assert sid_to_str_calls == [111]
    assert freed_sds == [333]
    assert closed_handles == [77]
