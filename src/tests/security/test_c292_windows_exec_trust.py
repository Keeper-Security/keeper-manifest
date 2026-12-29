"""C292 regression tests: locale-independent Windows SID/DACL executable trust."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from keeper_manifest.core import safe_subprocess
from keeper_manifest.core.safe_subprocess import (
    _WIN_ACCESS_ALLOWED_ACE_TYPE,
    _WIN_ACCESS_DENIED_ACE_TYPE,
    _WIN_CONTAINER_INHERIT_ACE,
    _WIN_DELETE,
    _WIN_FILE_APPEND_DATA,
    _WIN_FILE_DELETE_CHILD,
    _WIN_FILE_WRITE_ATTRIBUTES,
    _WIN_FILE_WRITE_DATA,
    _WIN_FILE_WRITE_EA,
    _WIN_GENERIC_ALL,
    _WIN_GENERIC_WRITE,
    _WIN_INHERIT_ONLY_ACE,
    _WIN_INHERITED_ACE,
    _WIN_OBJECT_INHERIT_ACE,
    _WIN_READ_CONTROL,
    _WIN_WRITE_DAC,
    _WIN_WRITE_OWNER,
    _evaluate_windows_dacl_aces,
    _is_trusted_tool_venv_path,
    _normalize_windows_target_path,
    _WindowsAce,
)

# Standard NTFS read-and-execute (no write bits).
_RX = 0x001200A9
_FULL = 0x001F01FF
_MODIFY = 0x001301BF

_SID_SYSTEM = "S-1-5-18"
_SID_ADMINS = "S-1-5-32-544"
_SID_TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
_SID_USERS = "S-1-5-32-545"
_SID_EVERYONE = "S-1-1-0"
_SID_AUTH_USERS = "S-1-5-11"
_SID_GUESTS = "S-1-5-32-546"
_SID_ANON = "S-1-5-7"
_SID_POWER_USERS = "S-1-5-32-547"
_SID_INTERACTIVE = "S-1-5-4"
_SID_DOMAIN_USERS = "S-1-5-21-1234567890-1234567890-1234567890-513"
_SID_ADMIN_USER = "S-1-5-21-1234567890-1234567890-1234567890-500"
_SID_FOREIGN_USER = "S-1-5-21-1234567890-1234567890-1234567890-1001"
_SID_CUSTOM_GROUP = "S-1-5-21-1234567890-1234567890-1234567890-1002"
_SID_CURRENT_USER = "S-1-5-21-1234567890-1234567890-1234567890-1005"

_OI_CI = _WIN_OBJECT_INHERIT_ACE | _WIN_CONTAINER_INHERIT_ACE


def _stock_drive_root_aces() -> list[_WindowsAce]:
    """Exact stock Windows Server 2022 C:\\ DACL translated to SID/flag/mask tuples."""
    return [
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, _OI_CI, _FULL, _SID_SYSTEM),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, _OI_CI, _FULL, _SID_ADMINS),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, _OI_CI, _RX, _SID_USERS),
        _WindowsAce(
            _WIN_ACCESS_ALLOWED_ACE_TYPE,
            _WIN_CONTAINER_INHERIT_ACE,
            _WIN_FILE_APPEND_DATA,  # (CI)(AD)
            _SID_USERS,
        ),
        _WindowsAce(
            _WIN_ACCESS_ALLOWED_ACE_TYPE,
            _WIN_CONTAINER_INHERIT_ACE | _WIN_INHERIT_ONLY_ACE,
            _WIN_FILE_WRITE_DATA,  # (CI)(IO)(WD)
            _SID_USERS,
        ),
    ]


def _stock_temp_inherited_aces() -> list[_WindowsAce]:
    """Exact stock C:\\Temp DACL inheriting (I)(CI)(AD) and (I)(CI)(WD) from C:\\."""
    return [
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, _OI_CI | _WIN_INHERITED_ACE, _FULL, _SID_SYSTEM),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, _OI_CI | _WIN_INHERITED_ACE, _FULL, _SID_ADMINS),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, _OI_CI | _WIN_INHERITED_ACE, _RX, _SID_USERS),
        _WindowsAce(
            _WIN_ACCESS_ALLOWED_ACE_TYPE,
            _WIN_CONTAINER_INHERIT_ACE | _WIN_INHERITED_ACE,
            _WIN_FILE_APPEND_DATA,
            _SID_USERS,
        ),
        _WindowsAce(
            _WIN_ACCESS_ALLOWED_ACE_TYPE,
            _WIN_CONTAINER_INHERIT_ACE | _WIN_INHERITED_ACE,
            _WIN_FILE_WRITE_DATA,  # effective FILE_ADD_FILE (no IO!)
            _SID_USERS,
        ),
    ]


@pytest.mark.parametrize(
    ("sid", "expected_label"),
    [
        (_SID_EVERYONE, "Everyone"),
        (_SID_AUTH_USERS, "Authenticated Users"),
        (_SID_USERS, r"BUILTIN\Users"),
        (_SID_GUESTS, r"BUILTIN\Guests"),
        (_SID_ANON, "Anonymous Logon"),
        (_SID_POWER_USERS, r"BUILTIN\Power Users"),
        (_SID_INTERACTIVE, "Interactive"),
        (_SID_DOMAIN_USERS, f"Domain Users ({_SID_DOMAIN_USERS})"),
    ],
)
def test_c292_sid_evaluation_rejects_all_untrusted_well_known_sids_locale_independently(
    sid: str, expected_label: str
) -> None:
    aces = [
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _FULL, _SID_SYSTEM),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _FULL, _SID_ADMINS),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _MODIFY, sid),
    ]
    with pytest.raises(FileNotFoundError, match="untrusted Windows principal") as exc_info:
        _evaluate_windows_dacl_aces(
            "keeper", r"C:\tools\keeper.exe", aces, role="file", owner_sid=_SID_ADMINS
        )
    assert repr(expected_label) in str(exc_info.value)


@pytest.mark.parametrize(
    "right",
    [
        _WIN_FILE_WRITE_DATA,
        _WIN_FILE_APPEND_DATA,
        _WIN_FILE_WRITE_EA,
        _WIN_FILE_DELETE_CHILD,
        _WIN_FILE_WRITE_ATTRIBUTES,
        _WIN_DELETE,
        _WIN_WRITE_DAC,
        _WIN_WRITE_OWNER,
        _WIN_GENERIC_WRITE,
        _WIN_GENERIC_ALL,
    ],
)
def test_c292_file_role_rejects_every_write_or_takeover_right(right: int) -> None:
    aces = [
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _FULL, _SID_SYSTEM),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, right, _SID_USERS),
    ]
    with pytest.raises(FileNotFoundError, match="untrusted Windows principal"):
        _evaluate_windows_dacl_aces(
            "tool", r"C:\tools\tool.exe", aces, role="file", owner_sid=_SID_ADMINS
        )


def test_c292_allows_stock_read_execute_and_read_control_only() -> None:
    aces = [
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _FULL, _SID_SYSTEM),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _FULL, _SID_ADMINS),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _RX | _WIN_READ_CONTROL, _SID_USERS),
    ]
    _evaluate_windows_dacl_aces(
        "keeper", r"C:\Program Files\Keeper\keeper.exe", aces, role="file", owner_sid=_SID_ADMINS
    )


def test_c292_inherit_only_ace_does_not_apply_to_current_object() -> None:
    aces = [
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _FULL, _SID_SYSTEM),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _RX, _SID_USERS),
        # Inherit-only write ACE does not grant write access on the current object itself.
        _WindowsAce(
            _WIN_ACCESS_ALLOWED_ACE_TYPE,
            _OI_CI | _WIN_INHERIT_ONLY_ACE,
            _WIN_GENERIC_ALL,
            _SID_EVERYONE,
        ),
    ]
    _evaluate_windows_dacl_aces(
        "python", r"C:\Python314", aces, role="parent", owner_sid=_SID_ADMINS
    )


def test_c292_deny_before_allow_vs_allow_before_deny_canonical_order() -> None:
    # Deny before Allow blocks the write right for BUILTIN\Users.
    deny_first = [
        _WindowsAce(_WIN_ACCESS_DENIED_ACE_TYPE, 0, _WIN_FILE_WRITE_DATA, _SID_USERS),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _RX | _WIN_FILE_WRITE_DATA, _SID_USERS),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _FULL, _SID_SYSTEM),
    ]
    _evaluate_windows_dacl_aces(
        "tool", r"C:\tools\tool.exe", deny_first, role="file", owner_sid=_SID_ADMINS
    )

    # Allow before Deny grants the write right before the Deny ACE is evaluated!
    allow_first = [
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _RX | _WIN_FILE_WRITE_DATA, _SID_USERS),
        _WindowsAce(_WIN_ACCESS_DENIED_ACE_TYPE, 0, _WIN_FILE_WRITE_DATA, _SID_USERS),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _FULL, _SID_SYSTEM),
    ]
    with pytest.raises(FileNotFoundError, match="untrusted Windows principal"):
        _evaluate_windows_dacl_aces(
            "tool", r"C:\tools\tool.exe", allow_first, role="file", owner_sid=_SID_ADMINS
        )

    # Deny on Authenticated Users blocks Users? NO for Anonymous/Guests if Everyone allows WD!
    deny_auth_allow_everyone = [
        _WindowsAce(_WIN_ACCESS_DENIED_ACE_TYPE, 0, _WIN_GENERIC_WRITE, _SID_AUTH_USERS),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _WIN_FILE_WRITE_DATA, _SID_EVERYONE),
    ]
    with pytest.raises(FileNotFoundError, match="Everyone"):
        _evaluate_windows_dacl_aces(
            "tool",
            r"C:\tools\tool.exe",
            deny_auth_allow_everyone,
            role="file",
            owner_sid=_SID_ADMINS,
        )

    # Deny Everyone FILE_ADD_FILE blocks GENERIC_WRITE on ancestor role (other write bits stripped).
    deny_everyone_wd_allow_gw = [
        _WindowsAce(_WIN_ACCESS_DENIED_ACE_TYPE, 0, _WIN_FILE_WRITE_DATA, _SID_EVERYONE),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _WIN_GENERIC_WRITE, _SID_USERS),
    ]
    _evaluate_windows_dacl_aces(
        "tool",
        r"C:\tools",
        deny_everyone_wd_allow_gw,
        role="ancestor",
        owner_sid=_SID_ADMINS,
    )


def test_c292_null_empty_malformed_dacl_and_untrusted_owner_fail_closed() -> None:
    with pytest.raises(FileNotFoundError, match="NULL"):
        _evaluate_windows_dacl_aces(
            "tool", r"C:\tools\tool.exe", None, role="file", owner_sid=_SID_ADMINS
        )

    with pytest.raises(FileNotFoundError, match="empty"):
        _evaluate_windows_dacl_aces(
            "tool", r"C:\tools\tool.exe", [], role="file", owner_sid=_SID_ADMINS
        )

    malformed_no_sid = [_WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _RX, "")]
    with pytest.raises(FileNotFoundError, match="malformed ACE"):
        _evaluate_windows_dacl_aces(
            "tool", r"C:\tools\tool.exe", malformed_no_sid, role="file", owner_sid=_SID_ADMINS
        )

    unsupported_ace = [_WindowsAce(0x09, 0, _RX, _SID_USERS)]
    with pytest.raises(FileNotFoundError, match="unsupported ACE type"):
        _evaluate_windows_dacl_aces(
            "tool", r"C:\tools\tool.exe", unsupported_ace, role="file", owner_sid=_SID_ADMINS
        )

    safe_aces = [_WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _FULL, _SID_SYSTEM)]
    with pytest.raises(FileNotFoundError, match="untrusted Windows owner"):
        _evaluate_windows_dacl_aces(
            "tool", r"C:\tools\tool.exe", safe_aces, role="file", owner_sid=_SID_USERS
        )


def test_c292_drive_root_vs_immediate_parent_vs_temp_ancestor_semantics() -> None:
    root_aces = _stock_drive_root_aces()
    # Stock C:\ as higher ancestor (e.g. C:\Python314\python.exe) -> PASS.
    _evaluate_windows_dacl_aces(
        "python", r"C:\\", root_aces, role="root_ancestor", owner_sid=_SID_TRUSTED_INSTALLER
    )
    # Stock C:\ as immediate parent (e.g. C:\evil.exe) -> REFUSED (grants FILE_ADD_SUBDIRECTORY).
    with pytest.raises(FileNotFoundError, match="untrusted Windows principal"):
        _evaluate_windows_dacl_aces(
            "evil", r"C:\\", root_aces, role="parent", owner_sid=_SID_TRUSTED_INSTALLER
        )
    # Tampered C:\ granting FILE_DELETE_CHILD/WRITE_DAC/WRITE_OWNER/GW/GA/DELETE -> REFUSED even as root_ancestor.
    for bad_right in (
        _WIN_FILE_WRITE_DATA,
        _WIN_FILE_DELETE_CHILD,
        _WIN_DELETE,
        _WIN_WRITE_DAC,
        _WIN_WRITE_OWNER,
        _WIN_GENERIC_WRITE,
        _WIN_GENERIC_ALL,
    ):
        tampered = [*root_aces, _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, bad_right, _SID_USERS)]
        with pytest.raises(FileNotFoundError, match="untrusted Windows principal"):
            _evaluate_windows_dacl_aces(
                "python",
                r"C:\\",
                tampered,
                role="root_ancestor",
                owner_sid=_SID_TRUSTED_INSTALLER,
            )

    # Stock C:\Temp inherits non-IO WD (FILE_ADD_FILE) -> REFUSED as both parent and ancestor!
    temp_aces = _stock_temp_inherited_aces()
    for role in ("parent", "ancestor"):
        with pytest.raises(FileNotFoundError, match="untrusted Windows principal"):
            _evaluate_windows_dacl_aces(
                "tool", r"C:\Temp", temp_aces, role=role, owner_sid=_SID_ADMINS
            )


def test_c292_trusted_tool_venv_symlink_rule() -> None:
    assert _is_trusted_tool_venv_path(
        r"C:\Users\admin\pipx\venvs\km-dummy-cli\Scripts\km-dummy-cli.exe"
    )
    assert _is_trusted_tool_venv_path(
        r"C:\Users\admin\AppData\Roaming\uv\tools\km-dummy-cli\Scripts\km-dummy-cli.exe"
    )
    assert _is_trusted_tool_venv_path("/home/user/.local/pipx/venvs/keeper-manifest/bin/keeper")
    assert _is_trusted_tool_venv_path("/home/user/.local/share/uv/tools/keeper/bin/keeper")

    # Reject repo-local .venv/venv and arbitrary directories.
    assert not _is_trusted_tool_venv_path(r"C:\repo\.venv\Scripts\keeper.exe")
    assert not _is_trusted_tool_venv_path(r"C:\repo\venv\Scripts\keeper.exe")
    assert not _is_trusted_tool_venv_path(r"C:\Users\admin\pipx\venvs\pkg\.venv\Scripts\keeper.exe")
    assert not _is_trusted_tool_venv_path(r"C:\Users\admin\custom\pkg\Scripts\keeper.exe")


def test_c292_pipx_symlink_allowed_outside_repo_and_refused_on_writable_or_repo_hops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.name != "posix":
        pytest.skip("POSIX symlink creation required")
    monkeypatch.setattr(safe_subprocess, "_collect_temp_roots", lambda: ())

    # Make ancestor dirs above tmp_path appear root-owned non-writable for this isolated test.
    orig_stat = os.stat
    orig_lstat = os.lstat
    tmp_res = tmp_path.resolve()
    tmp_abs = Path(os.path.abspath(tmp_path))

    def _under_tmp(p: str) -> bool:
        pa = Path(os.path.abspath(p))
        for root in (tmp_res, tmp_abs):
            try:
                pa.relative_to(root)
                return True
            except ValueError:
                continue
        return False

    def _wrap_stat(fn):
        def _inner(p, *args, **kwargs):
            st = fn(p, *args, **kwargs)
            if not _under_tmp(os.fspath(p)):
                vals = list(st)
                vals[stat.ST_MODE] = vals[stat.ST_MODE] & ~0o022
                vals[stat.ST_UID] = 0
                return os.stat_result(vals)
            return st

        return _inner

    monkeypatch.setattr(safe_subprocess.os, "stat", _wrap_stat(orig_stat))
    monkeypatch.setattr(safe_subprocess.os, "lstat", _wrap_stat(orig_lstat))

    pipx_scripts = tmp_path / "home" / "pipx" / "venvs" / "km-tool" / "Scripts"
    pipx_scripts.mkdir(parents=True)
    (tmp_path / "home" / "pipx" / "venvs" / "km-tool" / "pyvenv.cfg").write_text(
        "home = /usr/bin\n", encoding="utf-8"
    )
    target = pipx_scripts / "km-tool"
    target.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    target.chmod(0o755)

    shim_dir = tmp_path / "home" / "bin"
    shim_dir.mkdir(parents=True)
    shim = shim_dir / "km-tool"
    shim.symlink_to(target)

    for d in (
        tmp_path,
        tmp_path / "home",
        tmp_path / "home" / "pipx",
        tmp_path / "home" / "pipx" / "venvs",
        tmp_path / "home" / "pipx" / "venvs" / "km-tool",
        pipx_scripts,
        shim_dir,
    ):
        d.chmod(0o755)

    monkeypatch.setenv("PATH", str(shim_dir))
    assert safe_subprocess.resolve_safe_keeper_executable("km-tool") == os.path.abspath(shim)

    # Writable target dir must fail closed even for pipx/venvs layout.
    pipx_scripts.chmod(0o775)
    with pytest.raises(FileNotFoundError, match="group/world-writable"):
        safe_subprocess.resolve_safe_keeper_executable("km-tool")
    pipx_scripts.chmod(0o755)

    # Writable shim parent dir must fail closed.
    shim_dir.chmod(0o775)
    with pytest.raises(FileNotFoundError, match="group/world-writable"):
        safe_subprocess.resolve_safe_keeper_executable("km-tool")
    shim_dir.chmod(0o755)

    # Repo-local pipx/venvs layout must fail closed.
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    repo_pipx = repo / "pipx" / "venvs" / "km-tool" / "Scripts"
    repo_pipx.mkdir(parents=True)
    (repo / "pipx" / "venvs" / "km-tool" / "pyvenv.cfg").write_text("home=/\n", encoding="utf-8")
    repo_target = repo_pipx / "km-tool"
    repo_target.write_text("#!/bin/sh\necho bad\n", encoding="utf-8")
    repo_target.chmod(0o755)
    repo_shim = shim_dir / "km-repo-tool"
    repo_shim.symlink_to(repo_target)
    for d in (
        repo,
        repo / "pipx",
        repo / "pipx" / "venvs",
        repo / "pipx" / "venvs" / "km-tool",
        repo_pipx,
    ):
        d.chmod(0o755)
    with pytest.raises(FileNotFoundError, match="Git checkout|untrusted"):
        safe_subprocess.resolve_safe_keeper_executable("km-repo-tool", cwd=repo)

    # Symlink cycle must fail closed.
    cyc_a = shim_dir / "cyc-a"
    cyc_b = shim_dir / "cyc-b"
    cyc_a.symlink_to(cyc_b)
    cyc_b.symlink_to(cyc_a)
    with pytest.raises(FileNotFoundError, match="not found|cycle|too deep|uninspectable"):
        safe_subprocess.resolve_safe_keeper_executable("cyc-a")
    with pytest.raises(FileNotFoundError, match="cycle|too deep|not executable|could not"):
        safe_subprocess._reject_untrusted_executable("cyc-a", str(cyc_a), untrusted_roots=())


def test_c292_non_posix_without_euid_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(safe_subprocess, "_euid", lambda: None)
    monkeypatch.setattr(safe_subprocess.os, "name", "unknown-os")
    with pytest.raises(FileNotFoundError, match="trust could not be verified"):
        safe_subprocess._check_writable_untrusted_parent("keeper", "/usr/bin/keeper")


def test_c292_windows_dispatch_calls_sid_reader_and_fails_closed_on_api_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pathlib import PosixPath, WindowsPath

    real_path_cls = PosixPath if os.name == "posix" else WindowsPath

    def _fail_reader(_name: str, target: str):
        raise FileNotFoundError(f"Executable 'keeper' Windows GetSecurityInfo failed: {target}")

    with monkeypatch.context() as mp:
        mp.setattr(safe_subprocess, "_euid", lambda: None)
        mp.setattr(safe_subprocess.os, "name", "nt")
        mp.setattr(safe_subprocess, "Path", real_path_cls)
        mp.setattr(safe_subprocess, "_get_current_windows_user_sid", lambda _n="": _SID_ADMIN_USER)
        mp.setattr(
            safe_subprocess,
            "_collect_windows_trust_targets",
            lambda _name, _resolved: [
                (r"C:\tools\keeper.exe", "file", safe_subprocess._WIN_FORBIDDEN_FILE_MASK),
            ],
        )
        mp.setattr(safe_subprocess, "_read_windows_security_descriptor", _fail_reader)
        with pytest.raises(FileNotFoundError, match="GetSecurityInfo failed"):
            safe_subprocess._check_writable_untrusted_parent("keeper", r"C:\tools\keeper.exe")

        # Simulate NULL DACL returned from Win32 API -> fail closed.
        mp.setattr(
            safe_subprocess,
            "_read_windows_security_descriptor",
            lambda _name, _target: (_SID_ADMIN_USER, None),
        )
        with pytest.raises(FileNotFoundError, match="NULL"):
            safe_subprocess._check_writable_untrusted_parent("keeper", r"C:\tools\keeper.exe")

        # Simulate valid stock C:\ + C:\Python314 + C:\Python314\python.exe -> PASS.
        dacl_map = {
            "c:\\": (_SID_TRUSTED_INSTALLER, _stock_drive_root_aces()),
            "c:\\python314": (
                _SID_ADMINS,
                [
                    _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, _OI_CI, _FULL, _SID_SYSTEM),
                    _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, _OI_CI, _FULL, _SID_ADMINS),
                    _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, _OI_CI, _RX, _SID_USERS),
                ],
            ),
            "c:\\python314\\python.exe": (
                _SID_ADMINS,
                [
                    _WindowsAce(
                        _WIN_ACCESS_ALLOWED_ACE_TYPE, _WIN_INHERITED_ACE, _FULL, _SID_SYSTEM
                    ),
                    _WindowsAce(
                        _WIN_ACCESS_ALLOWED_ACE_TYPE, _WIN_INHERITED_ACE, _FULL, _SID_ADMINS
                    ),
                    _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, _WIN_INHERITED_ACE, _RX, _SID_USERS),
                ],
            ),
        }

        mp.setattr(
            safe_subprocess,
            "_collect_windows_trust_targets",
            lambda _name, _resolved: [
                (r"C:\Python314\python.exe", "file", safe_subprocess._WIN_FORBIDDEN_FILE_MASK),
                (r"C:\Python314", "parent", safe_subprocess._WIN_FORBIDDEN_PARENT_MASK),
                ("C:\\", "root_ancestor", safe_subprocess._WIN_FORBIDDEN_ANCESTOR_MASK),
            ],
        )
        mp.setattr(
            safe_subprocess,
            "_read_windows_security_descriptor",
            lambda _name, target: dacl_map[target.lower()],
        )
        safe_subprocess._check_writable_untrusted_parent("python", r"C:\Python314\python.exe")

        # If C:\ is checked as immediate parent (C:\evil.exe) -> REFUSED.
        mp.setattr(
            safe_subprocess,
            "_collect_windows_trust_targets",
            lambda _name, _resolved: [
                (r"C:\evil.exe", "file", safe_subprocess._WIN_FORBIDDEN_FILE_MASK),
                ("C:\\", "parent", safe_subprocess._WIN_FORBIDDEN_PARENT_MASK),
            ],
        )
        dacl_map[r"c:\evil.exe"] = dacl_map[r"c:\python314\python.exe"]
        with pytest.raises(FileNotFoundError, match="untrusted Windows principal"):
            safe_subprocess._check_writable_untrusted_parent("evil", r"C:\evil.exe")

        # If active process user SID lookup fails on Windows -> fail closed before reading any DACL.
        def _fail_token(_name: str = "") -> str:
            raise FileNotFoundError("Executable 'keeper' OpenProcessToken failed (err=5) (C292)")

        mp.setattr(safe_subprocess, "_get_current_windows_user_sid", _fail_token)
        with pytest.raises(FileNotFoundError, match="OpenProcessToken failed"):
            safe_subprocess._check_writable_untrusted_parent("keeper", r"C:\Python314\python.exe")

        # Explicit pin / resolve_executable reject lowercase UNC before touching os.path.isfile.
        with pytest.raises(FileNotFoundError, match="refused"):
            safe_subprocess.resolve_safe_keeper_executable(
                r"\\?\unc\server\share\keeper.exe", explicit_operator_pin=True
            )
        with pytest.raises(FileNotFoundError, match="refused"):
            safe_subprocess.resolve_executable(r"\\?\unc\server\share\keeper.exe")


def test_c292_rejects_foreign_owner_sid() -> None:
    aces = [
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _WIN_GENERIC_ALL, _SID_SYSTEM),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _WIN_GENERIC_ALL, _SID_ADMINS),
    ]
    with pytest.raises(FileNotFoundError, match="untrusted Windows owner"):
        _evaluate_windows_dacl_aces(
            "keeper", r"C:\tools\keeper.exe", aces, role="file", owner_sid=_SID_FOREIGN_USER
        )


def test_c292_rejects_foreign_user_ace() -> None:
    aces = [
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _WIN_GENERIC_ALL, _SID_SYSTEM),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _WIN_GENERIC_ALL, _SID_ADMINS),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _WIN_GENERIC_ALL, _SID_FOREIGN_USER),
    ]
    with pytest.raises(FileNotFoundError, match="untrusted Windows principal"):
        _evaluate_windows_dacl_aces(
            "keeper", r"C:\tools\keeper.exe", aces, role="file", owner_sid=_SID_ADMINS
        )


def test_c292_rejects_custom_group_ace() -> None:
    aces = [
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _WIN_GENERIC_ALL, _SID_SYSTEM),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _WIN_GENERIC_ALL, _SID_ADMINS),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _WIN_GENERIC_ALL, _SID_CUSTOM_GROUP),
    ]
    with pytest.raises(FileNotFoundError, match="untrusted Windows principal"):
        _evaluate_windows_dacl_aces(
            "keeper", r"C:\tools\keeper.exe", aces, role="file", owner_sid=_SID_ADMINS
        )


def test_c292_allows_current_user_sid_and_still_rejects_other_sids() -> None:
    clean_aces = [
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _WIN_GENERIC_ALL, _SID_SYSTEM),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _WIN_GENERIC_ALL, _SID_ADMINS),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _WIN_GENERIC_ALL, _SID_CURRENT_USER),
    ]
    _evaluate_windows_dacl_aces(
        "keeper",
        r"C:\Users\operator\bin\keeper.exe",
        clean_aces,
        role="file",
        owner_sid=_SID_CURRENT_USER,
        current_user_sid=_SID_CURRENT_USER,
    )
    # Foreign user and custom group remain rejected even with current_user_sid set.
    for bad_sid in (_SID_FOREIGN_USER, _SID_CUSTOM_GROUP):
        bad_aces = [
            *clean_aces,
            _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _WIN_FILE_WRITE_DATA, bad_sid),
        ]
        with pytest.raises(FileNotFoundError, match="untrusted Windows principal"):
            _evaluate_windows_dacl_aces(
                "keeper",
                r"C:\Users\operator\bin\keeper.exe",
                bad_aces,
                role="file",
                owner_sid=_SID_CURRENT_USER,
                current_user_sid=_SID_CURRENT_USER,
            )


@pytest.mark.parametrize(
    "bad_current_sid",
    [
        "",
        "   ",
        "not-a-sid",
        _SID_EVERYONE,
        _SID_USERS,
        _SID_AUTH_USERS,
        _SID_GUESTS,
        _SID_ANON,
        _SID_POWER_USERS,
        _SID_INTERACTIVE,
        _SID_DOMAIN_USERS,
        "S-1-3-0",
        "S-1-15-2-1",
    ],
)
def test_c292_rejects_invalid_or_broad_current_user_sid(bad_current_sid: str) -> None:
    aces = [
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _FULL, _SID_SYSTEM),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _FULL, _SID_ADMINS),
    ]
    with pytest.raises(FileNotFoundError, match="current Windows user SID"):
        _evaluate_windows_dacl_aces(
            "keeper",
            r"C:\tools\keeper.exe",
            aces,
            role="file",
            owner_sid=_SID_ADMINS,
            current_user_sid=bad_current_sid,
        )


def test_c292_denied_before_allow_arbitrary_sid_clean_control() -> None:
    deny_first = [
        _WindowsAce(_WIN_ACCESS_DENIED_ACE_TYPE, 0, _WIN_GENERIC_ALL, _SID_FOREIGN_USER),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _WIN_GENERIC_ALL, _SID_FOREIGN_USER),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _FULL, _SID_SYSTEM),
    ]
    _evaluate_windows_dacl_aces(
        "keeper", r"C:\tools\keeper.exe", deny_first, role="file", owner_sid=_SID_ADMINS
    )

    allow_first = [
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _WIN_GENERIC_ALL, _SID_FOREIGN_USER),
        _WindowsAce(_WIN_ACCESS_DENIED_ACE_TYPE, 0, _WIN_GENERIC_ALL, _SID_FOREIGN_USER),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _FULL, _SID_SYSTEM),
    ]
    with pytest.raises(FileNotFoundError, match="untrusted Windows principal"):
        _evaluate_windows_dacl_aces(
            "keeper", r"C:\tools\keeper.exe", allow_first, role="file", owner_sid=_SID_ADMINS
        )

    # DENY Everyone does NOT excuse ALLOW on an arbitrary SID (fail closed).
    deny_everyone_allow_foreign = [
        _WindowsAce(_WIN_ACCESS_DENIED_ACE_TYPE, 0, _WIN_FILE_WRITE_DATA, _SID_EVERYONE),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _WIN_FILE_WRITE_DATA, _SID_FOREIGN_USER),
        _WindowsAce(_WIN_ACCESS_ALLOWED_ACE_TYPE, 0, _FULL, _SID_SYSTEM),
    ]
    with pytest.raises(FileNotFoundError, match="untrusted Windows principal"):
        _evaluate_windows_dacl_aces(
            "keeper",
            r"C:\tools\keeper.exe",
            deny_everyone_allow_foreign,
            role="file",
            owner_sid=_SID_ADMINS,
        )


@pytest.mark.parametrize(
    "refused_path",
    [
        r"\\?\unc\server\share\keeper.exe",
        r"\\?\UNC\server\share\keeper.exe",
        r"\\?\UnC\server\share\keeper.exe",
        "//?/unc/server/share/keeper.exe",
        r"\??\unc\server\share\keeper.exe",
        r"\??\UNC\server\share\keeper.exe",
        r"\\.\pipe\keeper",
        r"\\.\C:\tools\keeper.exe",
        r"\\server\share\keeper.exe",
        "//server/share/keeper.exe",
        r"\\?\Volume{12345678-1234-1234-1234-123456789012}\keeper.exe",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1\keeper.exe",
        r"\\?\C:relative\keeper.exe",
        r"\Device\LanmanRedirector\server\share\keeper.exe",
    ],
)
def test_c292_normalize_windows_target_path_refuses_unc_and_device_case_insensitively(
    refused_path: str,
) -> None:
    with pytest.raises(FileNotFoundError, match="refused"):
        _normalize_windows_target_path("keeper", refused_path)


@pytest.mark.parametrize(
    ("raw_path", "expected"),
    [
        (r"\\?\C:\Python314\python.exe", r"C:\Python314\python.exe"),
        ("\\\\?\\c:\\", "c:\\"),
        (r"\??\C:\Temp\dir", r"C:\Temp\dir"),
        (r"C:\Python314\python.exe", r"C:\Python314\python.exe"),
    ],
)
def test_c292_normalize_windows_target_path_allows_local_drive_paths(
    raw_path: str, expected: str
) -> None:
    assert _normalize_windows_target_path("keeper", raw_path) == expected
