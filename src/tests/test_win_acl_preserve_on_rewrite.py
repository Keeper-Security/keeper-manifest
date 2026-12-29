"""Tests for preserving protected Windows NTFS DACLs across atomic rewrites and rollback.

Includes:
- Pure-Python and mocked Win32 unit tests runnable on macOS/Linux/Windows.
- Native Windows ``@windows_only`` holdouts validating ``atomic_write_text``,
  ``scan_file -> build_plan -> save_plan -> apply_plan``, and rollback restore
  inside a ``BUILTIN\\Users``-readable parent directory.
"""

from __future__ import annotations

import ctypes
import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.core import path_guard
from keeper_manifest.core.boundaries import _win_ntfs
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.migrate import rewriter
from keeper_manifest.migrate.plan import build_plan, save_plan
from keeper_manifest.migrate.rewriter import apply_plan, load_rewrite_plan_sha256
from keeper_manifest.migrate.scanner import scan_file

windows_only = pytest.mark.skipif(os.name != "nt", reason="Windows native NTFS DACL test")

_OWNER_SID = "S-1-5-21-1000-2000-3000-1001"
_USERS_SID = "S-1-5-32-545"
_EVERYONE_SID = "S-1-1-0"
_SYSTEM_SID = "S-1-5-18"
_WIN_NTFS_PATH = Path(_win_ntfs.__file__)


def _load_win_ntfs_simulated(
    monkeypatch: pytest.MonkeyPatch,
    *,
    patch_parse_dacl: bool = True,
) -> tuple[types.ModuleType, dict[str, Any]]:
    """Load ``_win_ntfs.py`` with ``sys.platform='win32'`` and mocked Win32 DLLs."""
    state: dict[str, Any] = {
        "argtypes": {},
        "restypes": {},
        "local_free_calls": [],
        "sd_to_str_calls": 0,
        "str_to_sd_calls": [],
        "created_tmp_sd": [],
        "handle_dacl": {},  # handle -> dict(owner, dacl_present, is_protected, aces, sddl)
        "next_handle": 100,
        "leaf_handle": 101,
        "tmp_handle": 202,
        "final_handle": 303,
        "leaf_exists": True,
        "leaf_reparse": False,
        "leaf_dev_ino": (1, 10),
        "tmp_dev_ino": (1, 20),
        "final_dev_ino": (1, 20),
        "renamed": False,
        "capture_get_security_info_status": 0,
        "on_rename": None,
        "sd_store": {},  # ptr -> dict(is_protected, dacl_present, aces, sddl)
        "next_ptr": 5000,
    }

    class _FakeFunc:
        def __init__(self, name: str, impl: Any) -> None:
            self._name = name
            self._impl = impl
            self.argtypes: Any = None
            self.restype: Any = None

        def __setattr__(self, key: str, value: Any) -> None:
            super().__setattr__(key, value)
            if key == "argtypes":
                state["argtypes"][self._name] = value
            elif key == "restype":
                state["restypes"][self._name] = value

        def __call__(self, *args: Any) -> Any:
            return self._impl(*args)

    def _alloc_ptr(payload: Any) -> int:
        ptr = state["next_ptr"]
        state["next_ptr"] += 1
        state["sd_store"][ptr] = payload
        return ptr

    def _fake_local_free(ptr: Any) -> int:
        val = int(ptr.value if hasattr(ptr, "value") else ptr)
        state["local_free_calls"].append(val)
        return 0

    def _fake_get_security_info(
        handle: Any,
        _obj_type: int,
        _sec_info: int,
        p_owner: Any,
        _p_group: Any,
        p_dacl: Any,
        _p_sacl: Any,
        p_sd: Any,
    ) -> int:
        hval = int(handle.value if hasattr(handle, "value") else handle)
        if state["capture_get_security_info_status"] != 0:
            return int(state["capture_get_security_info_status"])
        info = state["handle_dacl"][hval]
        sd_ptr = _alloc_ptr({"kind": "sd", **info})
        p_sd._obj.value = sd_ptr
        if p_owner is not None:
            p_owner._obj.value = _alloc_ptr({"kind": "sid", "sid": info["owner"]})
        if p_dacl is not None:
            p_dacl._obj.value = (
                _alloc_ptr(
                    {
                        "kind": "dacl",
                        "aces": info["aces"],
                        "ace_details": info.get("ace_details"),
                    }
                )
                if info["dacl_present"]
                else None
            )
        return 0

    def _fake_get_sd_control(p_sd: Any, p_control: Any, _p_rev: Any) -> int:
        ptr = int(p_sd.value)
        info = state["sd_store"][ptr]
        p_control._obj.value = 0x1000 if info["is_protected"] else 0
        return 1

    def _fake_get_sd_dacl(p_sd: Any, p_present: Any, p_dacl: Any, _p_defaulted: Any) -> int:
        ptr = int(p_sd.value)
        info = state["sd_store"][ptr]
        p_present._obj.value = bool(info["dacl_present"])
        p_dacl._obj.value = (
            _alloc_ptr(
                {
                    "kind": "dacl",
                    "aces": info["aces"],
                    "ace_details": info.get("ace_details"),
                }
            )
            if info["dacl_present"]
            else None
        )
        return 1

    def _fake_convert_sd_to_str(p_sd: Any, _rev: int, _info: int, p_str: Any, _p_len: Any) -> int:
        state["sd_to_str_calls"] += 1
        ptr = int(p_sd.value)
        info = state["sd_store"][ptr]
        s_ptr = _alloc_ptr({"kind": "str", "value": info["sddl"]})
        p_str._obj.value = s_ptr
        return 1

    def _fake_convert_str_to_sd(sddl: str, _rev: int, p_sd: Any, _p_len: Any) -> int:
        rights_map = {
            "FA": 0x001F01FF,
            "FR": 0x00120089,
            "FW": 0x00120116,
            "FX": 0x001200A0,
            "GA": 0x10000000,
            "GR": 0x80000000,
            "GW": 0x40000000,
            "GX": 0x20000000,
        }
        flag_map = {"OI": 0x02, "CI": 0x01, "NP": 0x04, "IO": 0x08, "ID": 0x10}
        state["str_to_sd_calls"].append(sddl)
        is_prot = sddl.startswith("D:P")
        aces: list[tuple[int, str]] = []
        ace_details: list[tuple[int, int, int, str]] = []
        dacl_present = "NO_ACCESS_CONTROL" not in sddl
        for chunk in sddl.split("(")[1:]:
            body = chunk.split(")", 1)[0]
            parts = body.split(";")
            if len(parts) >= 6:
                ace_type = 0 if parts[0] == "A" else 1
                flags = 0
                raw_flags = parts[1]
                for idx in range(0, len(raw_flags), 2):
                    flags |= flag_map.get(raw_flags[idx : idx + 2], 0)
                mask = rights_map.get(parts[2], 0x001F01FF)
                sid = _SYSTEM_SID if parts[5] == "SY" else parts[5]
                aces.append((ace_type, sid))
                ace_details.append((ace_type, flags, mask, sid))
        sd_ptr = _alloc_ptr(
            {
                "kind": "sd",
                "is_protected": is_prot,
                "dacl_present": dacl_present,
                "aces": aces,
                "ace_details": ace_details,
                "sddl": sddl,
            }
        )
        p_sd._obj.value = sd_ptr
        return 1

    def _fake_nt_create_file(
        p_handle: Any,
        desired_access: int,
        p_oa: Any,
        _p_iosb: Any,
        _p_alloc: Any,
        _file_attrs: int,
        _share: int,
        create_disp: int,
        _create_opts: int,
        _ea: Any,
        _ea_len: int,
    ) -> int:
        oa = p_oa._obj
        obj_name = oa.ObjectName.contents.Buffer
        if create_disp == 2:  # FILE_CREATE (tmp file)
            sd_ptr = int(oa.SecurityDescriptor) if oa.SecurityDescriptor else None
            sd_sddl = state["sd_store"][sd_ptr]["sddl"] if sd_ptr in state["sd_store"] else None
            state["created_tmp_sd"].append((obj_name, sd_sddl, desired_access))
            h = state["tmp_handle"]
            if sd_ptr in state["sd_store"] and h not in state["handle_dacl"]:
                sd_info = state["sd_store"][sd_ptr]
                state["handle_dacl"][h] = {
                    "owner": _OWNER_SID,
                    "dacl_present": sd_info["dacl_present"],
                    "is_protected": sd_info["is_protected"],
                    "aces": list(sd_info["aces"]),
                    "ace_details": list(sd_info.get("ace_details", ())),
                    "sddl": sd_info["sddl"],
                }
            p_handle._obj.value = h
            return 0
        if not state["renamed"]:
            if not state["leaf_exists"]:
                return 0xC0000034  # STATUS_OBJECT_NAME_NOT_FOUND
            p_handle._obj.value = state["leaf_handle"]
            return 0
        p_handle._obj.value = state["final_handle"]
        return 0

    class _FakeDLL:
        def __init__(self, funcs: dict[str, _FakeFunc]) -> None:
            self._funcs = funcs

        def __getattr__(self, name: str) -> Any:
            if name in self._funcs:
                return self._funcs[name]
            return _FakeFunc(name, lambda *a: 1)

    fake_ntdll = _FakeDLL(
        {
            "NtCreateFile": _FakeFunc("NtCreateFile", _fake_nt_create_file),
            "NtQueryInformationFile": _FakeFunc("NtQueryInformationFile", lambda *a: 0),
            "NtSetInformationFile": _FakeFunc("NtSetInformationFile", lambda *a: 0),
            "NtFlushBuffersFile": _FakeFunc("NtFlushBuffersFile", lambda *a: 0),
            "NtClose": _FakeFunc("NtClose", lambda *a: 0),
        }
    )
    fake_kernel32 = _FakeDLL(
        {
            "LocalFree": _FakeFunc("LocalFree", _fake_local_free),
            "CloseHandle": _FakeFunc("CloseHandle", lambda *a: 1),
            "GetCurrentProcess": _FakeFunc("GetCurrentProcess", lambda: 1),
            "DuplicateHandle": _FakeFunc("DuplicateHandle", lambda *a: 1),
            "GetFinalPathNameByHandleW": _FakeFunc("GetFinalPathNameByHandleW", lambda *a: 0),
        }
    )
    fake_advapi32 = _FakeDLL(
        {
            "GetSecurityInfo": _FakeFunc("GetSecurityInfo", _fake_get_security_info),
            "GetSecurityDescriptorControl": _FakeFunc(
                "GetSecurityDescriptorControl", _fake_get_sd_control
            ),
            "GetSecurityDescriptorDacl": _FakeFunc("GetSecurityDescriptorDacl", _fake_get_sd_dacl),
            "ConvertSecurityDescriptorToStringSecurityDescriptorW": _FakeFunc(
                "ConvertSecurityDescriptorToStringSecurityDescriptorW", _fake_convert_sd_to_str
            ),
            "ConvertStringSecurityDescriptorToSecurityDescriptorW": _FakeFunc(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW", _fake_convert_str_to_sd
            ),
            "IsValidSid": _FakeFunc("IsValidSid", lambda *a: 1),
            "IsValidAcl": _FakeFunc("IsValidAcl", lambda *a: 1),
            "ConvertSidToStringSidW": _FakeFunc(
                "ConvertSidToStringSidW",
                lambda p_sid, p_str: (
                    setattr(
                        p_str._obj,
                        "value",
                        _alloc_ptr(
                            {"kind": "str", "value": state["sd_store"][int(p_sid.value)]["sid"]}
                        ),
                    )
                    or 1
                ),
            ),
        }
    )

    dlls = {"ntdll": fake_ntdll, "kernel32": fake_kernel32, "advapi32": fake_advapi32}

    fake_wintypes = types.SimpleNamespace(
        USHORT=ctypes.c_ushort,
        ULONG=ctypes.c_ulong,
        DWORD=ctypes.c_uint32,
        WORD=ctypes.c_uint16,
        BOOL=ctypes.c_int,
        HANDLE=ctypes.c_void_p,
        HLOCAL=ctypes.c_void_p,
        LPWSTR=ctypes.c_wchar_p,
        LPCWSTR=ctypes.c_wchar_p,
        WCHAR=ctypes.c_wchar,
    )
    fake_msvcrt = types.SimpleNamespace(open_osfhandle=lambda h, _f: 9)

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(
        ctypes, "WinDLL", lambda name, use_last_error=True: dlls[name], raising=False
    )
    monkeypatch.setattr(ctypes, "wintypes", fake_wintypes, raising=False)
    monkeypatch.setattr(
        ctypes,
        "wstring_at",
        lambda ptr: state["sd_store"][int(ptr)]["value"],
    )
    monkeypatch.setitem(sys.modules, "msvcrt", fake_msvcrt)

    spec = importlib.util.spec_from_file_location("_win_ntfs_sim", _WIN_NTFS_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_win_ntfs_sim"] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.modules.pop("_win_ntfs_sim", None)

    # Wire minimal kernel handle helpers for deterministic unit testing.
    def _fake_stat_child(_parent: int, _name: str, *, label: str = "file") -> tuple[Any, int]:
        if not state["leaf_exists"]:
            raise FileNotFoundError(_name)
        mode = stat.S_IFREG | 0o666
        attrs = 0x00000400 if state["leaf_reparse"] else 0x00000080
        st = types.SimpleNamespace(
            st_mode=mode, st_dev=state["leaf_dev_ino"][0], st_ino=state["leaf_dev_ino"][1]
        )
        return st, attrs

    def _fake_parse_dacl_aces_detailed(
        p_dacl: Any, *, label: str
    ) -> tuple[tuple[tuple[int, str], ...], tuple[tuple[int, int, int, str], ...]]:
        info = state["sd_store"][int(p_dacl.value)]
        aces = tuple(info["aces"])
        raw_details = info.get("ace_details")
        details = tuple(raw_details) if raw_details is not None else ()
        return aces, details

    def _fake_parse_dacl_aces(p_dacl: Any, *, label: str) -> tuple[tuple[int, str], ...]:
        aces, _details = _fake_parse_dacl_aces_detailed(p_dacl, label=label)
        return aces

    def _fake_handle_dev_ino(handle: int, *, label: str = "handle") -> tuple[int, int]:
        if handle == state["tmp_handle"]:
            return state["tmp_dev_ino"]
        if handle == state["final_handle"]:
            return state["final_dev_ino"]
        return state["leaf_dev_ino"]

    def _fake_reject_reparse(handle: int, *, expect_dir: bool, label: str, name: str) -> None:
        if handle == state["leaf_handle"] and state["leaf_reparse"]:
            raise ValueError(f"{label} refused symlink or junction: {name!r}")

    def _fake_rename(file_handle: int, dst_dir: int, new_name: str, *, label: str) -> None:
        state["renamed"] = True
        if callable(state["on_rename"]):
            state["on_rename"]()

    class _OsNameProxy:
        def __init__(self, real_os: Any, name: str) -> None:
            self._real_os = real_os
            self.name = name

        def __getattr__(self, attr: str) -> Any:
            return getattr(self._real_os, attr)

    monkeypatch.setattr(mod, "os", _OsNameProxy(os, "nt"))
    monkeypatch.setattr(mod, "stat_child", _fake_stat_child)
    if patch_parse_dacl:
        monkeypatch.setattr(mod, "_parse_dacl_aces_detailed", _fake_parse_dacl_aces_detailed)
        monkeypatch.setattr(mod, "_parse_dacl_aces", _fake_parse_dacl_aces)
    monkeypatch.setattr(mod, "handle_dev_ino", _fake_handle_dev_ino)
    monkeypatch.setattr(mod, "_reject_reparse_or_wrong_type", _fake_reject_reparse)
    monkeypatch.setattr(
        mod, "_query_standard_info", lambda *a, **k: types.SimpleNamespace(NumberOfLinks=1)
    )
    monkeypatch.setattr(mod, "_flush_handle", lambda *a, **k: None)
    monkeypatch.setattr(mod, "_delete_handle", lambda *a, **k: None)
    monkeypatch.setattr(mod, "_rename_handle_in_dir", _fake_rename)
    monkeypatch.setattr(mod, "duplicate_handle", lambda h, *, label="handle": h)
    monkeypatch.setattr(mod, "_wrap_handle_as_fd", lambda h, f: 9)
    monkeypatch.setattr(mod, "close_handle", lambda h: None)
    monkeypatch.setattr(os, "write", lambda fd, data: len(data))
    monkeypatch.setattr(os, "fsync", lambda fd: None)
    monkeypatch.setattr(os, "close", lambda fd: None)
    return mod, state


def test_sddl_is_protected_dacl_helper() -> None:
    assert _win_ntfs._sddl_is_protected_dacl(f"D:P(A;;FA;;;{_OWNER_SID})") is True
    assert _win_ntfs._sddl_is_protected_dacl(f"D:PAI(A;;FA;;;{_OWNER_SID})") is True
    assert _win_ntfs._sddl_is_protected_dacl("D:P") is False
    assert _win_ntfs._sddl_is_protected_dacl(f"D:(A;;FA;;;{_OWNER_SID})") is False
    assert _win_ntfs._sddl_is_protected_dacl(f"D:AI(A;;FA;;;{_OWNER_SID})") is False
    assert _win_ntfs._sddl_is_protected_dacl("") is False
    assert _win_ntfs._sddl_is_protected_dacl("D:PNO_ACCESS_CONTROL") is False
    assert _win_ntfs._sddl_is_protected_dacl(f"D:PNO_ACCESS_CONTROL(A;;FA;;;{_OWNER_SID})") is False
    assert _win_ntfs._sddl_is_protected_dacl(f"O:SYD:P(A;;FA;;;{_OWNER_SID})") is False
    assert _win_ntfs._sddl_is_protected_dacl(f"D:P(A;;FA;;;{_OWNER_SID})O:SY") is False
    assert _win_ntfs._sddl_is_protected_dacl(f"D:P(A;;FA;;;{_OWNER_SID})G:BA") is False
    assert _win_ntfs._sddl_is_protected_dacl(f"D:P(A;;FA;;;{_OWNER_SID})S:(AU;FA;;;WD)") is False
    assert _win_ntfs._sddl_is_protected_dacl(f"D:P(A;;FA;;;{_OWNER_SID}") is False
    assert _win_ntfs._sddl_is_protected_dacl(f"D:PX(A;;FA;;;{_OWNER_SID})") is False


def test_validate_dacl_only_sddl_strict_parser() -> None:
    # Valid protected DACL-only SDDLs, including conditional ACE with quoted '('.
    _win_ntfs._validate_dacl_only_sddl(f"D:P(A;;FA;;;{_OWNER_SID})")
    _win_ntfs._validate_dacl_only_sddl(f"D:PARI(A;;FA;;;{_OWNER_SID})(A;;FR;;;SY)")
    _win_ntfs._validate_dacl_only_sddl('D:P(XA;;FR;;;WD;(@USER.A == "("))')
    _win_ntfs._validate_dacl_only_sddl('D:P(XA;;FR;;;WD;(@USER.A == ")"))')
    _win_ntfs._validate_dacl_only_sddl('D:P(XA;;FR;;;WD;(@USER.City == "M\u00fcnchen"))')
    _win_ntfs._validate_dacl_only_sddl(
        'D:P(XA;;FR;;;WD;((@USER.Dept == "Eng") && (@USER.Level >= 3)))'
    )

    crafted_invalid = (
        "D:P",
        "D:P()",
        "D:PNO_ACCESS_CONTROL",
        "D:P(A;;FA;;;BA)GARBAGE",
        "D:P(A;;FA;;;BA) ",
        "D:P(A;;FA;;;S-1-5-18)D:(A;;FA;;;S-1-1-0)",
        "D:PAA(A;;FA;;;SY)",
        "D:PII(A;;FA;;;SY)",
        "D:P((A;;FA;;;SY))",
        'D:P(XA;;FR;;;WD;(@USER.A == "("))O:SY',
        'D:P(XA;;FR;;;WD;(@USER.A == "("))S:(AU;FA;;;WD)',
        'D:P(XA;;FR;;;WD;(@USER.A == "("))G:BA',
        'D:P(XA;;FR;;;WD;(@USER.A == "("))X:FOO',
        'D:P(XA;;FR;;;WD;(@USER.A == "("O:SY',
        r'D:P(XA;;FR;;;WD;(@USER.A == "\"))O:SY"))',
        'D:P(XA;;FR;;;WD;(@USER.A == "a\nb"))',
        'D:P(XA;;FR;;;WD;(@USER.A == "a\x1bb"))',
        "D:P(XA;;FR;;;WD;" + "(" * 16 + "@USER.A == 1" + ")" * 16 + ")",
        "D:P(A;;FA;;;BA)\uff2f:WD",
        "D:P\uff2f:WD",
        "D:P(A;;FA;;;\uff2f)",
        "D:P(A;;FA;;;BA)\x00O:SY",
        'D:P(XA;;FR;;;WD;(@USER.A == "unterminated))',
    )
    for bad in crafted_invalid:
        with pytest.raises(ValueError, match="SDDL"):
            _win_ntfs._validate_dacl_only_sddl(bad, label="test")


def test_verify_preserved_dacl_snapshot_rules() -> None:
    baseline = _win_ntfs._DaclSnapshot(
        label="baseline",
        owner_sid=_OWNER_SID,
        dacl_present=True,
        is_protected=True,
        aces=((1, _USERS_SID), (0, _OWNER_SID), (0, _SYSTEM_SID)),
        ace_details=(
            (1, 0x00, 0x001F01FF, _USERS_SID),
            (0, 0x00, 0x00120089, _OWNER_SID),
            (0, 0x00, 0x001F01FF, _SYSTEM_SID),
        ),
    )
    # Exact ordered sequence matches (including generic access bit normalization).
    snap_ok = _win_ntfs._DaclSnapshot(
        label="test",
        owner_sid=_OWNER_SID,
        dacl_present=True,
        is_protected=True,
        aces=((1, _USERS_SID), (0, _OWNER_SID), (0, _SYSTEM_SID)),
        ace_details=(
            (1, 0x00, 0x10000000, _USERS_SID),  # GENERIC_ALL == FILE_ALL_ACCESS
            (0, 0x00, 0x80000000, _OWNER_SID),  # GENERIC_READ == FILE_GENERIC_READ
            (0, 0x00, 0x001F01FF, _SYSTEM_SID),
        ),
    )
    _win_ntfs._verify_preserved_dacl_snapshot(baseline, snap_ok, label="test")

    # Dropped ACCESS_DENIED_ACE_TYPE (1) fails closed.
    snap_drop_deny = _win_ntfs._DaclSnapshot(
        label="test",
        owner_sid=_OWNER_SID,
        dacl_present=True,
        is_protected=True,
        aces=((0, _OWNER_SID), (0, _SYSTEM_SID)),
        ace_details=(
            (0, 0x00, 0x00120089, _OWNER_SID),
            (0, 0x00, 0x001F01FF, _SYSTEM_SID),
        ),
    )
    with pytest.raises(PermissionError, match="ACE sequence changed"):
        _win_ntfs._verify_preserved_dacl_snapshot(baseline, snap_drop_deny, label="test")

    # Reordered DENY after ALLOW fails closed.
    snap_reordered = _win_ntfs._DaclSnapshot(
        label="test",
        owner_sid=_OWNER_SID,
        dacl_present=True,
        is_protected=True,
        aces=((0, _OWNER_SID), (1, _USERS_SID), (0, _SYSTEM_SID)),
        ace_details=(
            (0, 0x00, 0x00120089, _OWNER_SID),
            (1, 0x00, 0x001F01FF, _USERS_SID),
            (0, 0x00, 0x001F01FF, _SYSTEM_SID),
        ),
    )
    with pytest.raises(PermissionError, match="ACE sequence changed"):
        _win_ntfs._verify_preserved_dacl_snapshot(baseline, snap_reordered, label="test")

    # Same SID escalated from FILE_GENERIC_READ (0x120089) to FILE_ALL_ACCESS (0x1F01FF) fails closed.
    snap_mask_escalated = _win_ntfs._DaclSnapshot(
        label="test",
        owner_sid=_OWNER_SID,
        dacl_present=True,
        is_protected=True,
        aces=((1, _USERS_SID), (0, _OWNER_SID), (0, _SYSTEM_SID)),
        ace_details=(
            (1, 0x00, 0x001F01FF, _USERS_SID),
            (0, 0x00, 0x001F01FF, _OWNER_SID),
            (0, 0x00, 0x001F01FF, _SYSTEM_SID),
        ),
    )
    with pytest.raises(PermissionError, match="ACE sequence changed"):
        _win_ntfs._verify_preserved_dacl_snapshot(baseline, snap_mask_escalated, label="test")

    # Same SID with added ACE flags fails closed.
    snap_flags_escalated = _win_ntfs._DaclSnapshot(
        label="test",
        owner_sid=_OWNER_SID,
        dacl_present=True,
        is_protected=True,
        aces=((1, _USERS_SID), (0, _OWNER_SID), (0, _SYSTEM_SID)),
        ace_details=(
            (1, 0x00, 0x001F01FF, _USERS_SID),
            (0, 0x03, 0x00120089, _OWNER_SID),
            (0, 0x00, 0x001F01FF, _SYSTEM_SID),
        ),
    )
    with pytest.raises(PermissionError, match="ACE sequence changed"):
        _win_ntfs._verify_preserved_dacl_snapshot(baseline, snap_flags_escalated, label="test")

    # Mutated extended type-9 (ACCESS_ALLOWED_CALLBACK) ACE body fails closed.
    base_ext = _win_ntfs._DaclSnapshot(
        label="baseline",
        owner_sid=_OWNER_SID,
        dacl_present=True,
        is_protected=True,
        aces=((9, ""),),
        ace_details=((9, 0x00, 0, "0900140089001200010100000000000100000000"),),
    )
    mutated_ext = _win_ntfs._DaclSnapshot(
        label="test",
        owner_sid=_OWNER_SID,
        dacl_present=True,
        is_protected=True,
        aces=((9, ""),),
        ace_details=((9, 0x00, 0, "09001400ff011f00010100000000000100000000"),),
    )
    with pytest.raises(PermissionError, match="ACE sequence changed"):
        _win_ntfs._verify_preserved_dacl_snapshot(base_ext, mutated_ext, label="test")

    # Two-ACE INHERIT_ONLY_ACE (0x08) flag swap fails closed:
    # (A;IO;FR;;;Users)+(A;;FW;;;Users) -> (A;;FR;;;Users)+(A;IO;FW;;;Users)
    base_io_swap = _win_ntfs._DaclSnapshot(
        label="baseline",
        owner_sid=_OWNER_SID,
        dacl_present=True,
        is_protected=True,
        aces=((0, _USERS_SID), (0, _USERS_SID)),
        ace_details=(
            (0, 0x08, 0x00120089, _USERS_SID),
            (0, 0x00, 0x00120116, _USERS_SID),
        ),
    )
    swapped_io = _win_ntfs._DaclSnapshot(
        label="test",
        owner_sid=_OWNER_SID,
        dacl_present=True,
        is_protected=True,
        aces=((0, _USERS_SID), (0, _USERS_SID)),
        ace_details=(
            (0, 0x00, 0x00120089, _USERS_SID),
            (0, 0x08, 0x00120116, _USERS_SID),
        ),
    )
    with pytest.raises(PermissionError, match="ACE sequence changed"):
        _win_ntfs._verify_preserved_dacl_snapshot(base_io_swap, swapped_io, label="test")

    # Two-ACE INHERIT_ONLY merge fails closed:
    # (A;IO;FA;;;Users)+(A;;FR;;;Users) -> (A;;FA;;;Users)
    base_io_merge = _win_ntfs._DaclSnapshot(
        label="baseline",
        owner_sid=_OWNER_SID,
        dacl_present=True,
        is_protected=True,
        aces=((0, _USERS_SID), (0, _USERS_SID)),
        ace_details=(
            (0, 0x08, 0x001F01FF, _USERS_SID),
            (0, 0x00, 0x00120089, _USERS_SID),
        ),
    )
    merged_io = _win_ntfs._DaclSnapshot(
        label="test",
        owner_sid=_OWNER_SID,
        dacl_present=True,
        is_protected=True,
        aces=((0, _USERS_SID),),
        ace_details=((0, 0x00, 0x001F01FF, _USERS_SID),),
    )
    with pytest.raises(PermissionError, match="ACE sequence changed"):
        _win_ntfs._verify_preserved_dacl_snapshot(base_io_merge, merged_io, label="test")

    # Empty ace_details with non-empty aces fails closed for both baseline and current.
    snap_missing_details = _win_ntfs._DaclSnapshot(
        label="test",
        owner_sid=_OWNER_SID,
        dacl_present=True,
        is_protected=True,
        aces=((0, _OWNER_SID),),
        ace_details=(),
    )
    with pytest.raises(PermissionError, match="missing detailed ACE records"):
        _win_ntfs._verify_preserved_dacl_snapshot(snap_missing_details, snap_ok, label="test")
    with pytest.raises(PermissionError, match="missing detailed ACE records"):
        _win_ntfs._verify_preserved_dacl_snapshot(baseline, snap_missing_details, label="test")

    snap_broad = _win_ntfs._DaclSnapshot(
        label="test",
        owner_sid=_OWNER_SID,
        dacl_present=True,
        is_protected=True,
        aces=((1, _USERS_SID), (0, _OWNER_SID), (0, _SYSTEM_SID), (0, _USERS_SID)),
        ace_details=(
            (1, 0x00, 0x001F01FF, _USERS_SID),
            (0, 0x00, 0x00120089, _OWNER_SID),
            (0, 0x00, 0x001F01FF, _SYSTEM_SID),
            (0, 0x00, 0x00120089, _USERS_SID),
        ),
    )
    with pytest.raises(PermissionError, match="ACE sequence changed"):
        _win_ntfs._verify_preserved_dacl_snapshot(baseline, snap_broad, label="test")

    snap_unprotected = _win_ntfs._DaclSnapshot(
        label="test",
        owner_sid=_OWNER_SID,
        dacl_present=True,
        is_protected=False,
        aces=((0, _OWNER_SID),),
        ace_details=((0, 0x00, 0x00120089, _OWNER_SID),),
    )
    with pytest.raises(PermissionError, match="SE_DACL_PROTECTED missing"):
        _win_ntfs._verify_preserved_dacl_snapshot(baseline, snap_unprotected, label="test")

    snap_null = _win_ntfs._DaclSnapshot(
        label="test",
        owner_sid=_OWNER_SID,
        dacl_present=False,
        is_protected=True,
        aces=(),
    )
    with pytest.raises(PermissionError, match="NULL DACL"):
        _win_ntfs._verify_preserved_dacl_snapshot(baseline, snap_null, label="test")

    # H1: Owner SID mismatch fails closed (prevents S-1-3-4 / S-1-3-0 escalation).
    other_owner_sid = "S-1-5-21-1000-2000-3000-9999"
    base_owner_rights = _win_ntfs._DaclSnapshot(
        label="baseline",
        owner_sid=_OWNER_SID,
        dacl_present=True,
        is_protected=True,
        aces=((0, "S-1-3-4"),),
        ace_details=((0, 0x00, 0x001F01FF, "S-1-3-4"),),
    )
    changed_owner_rights = _win_ntfs._DaclSnapshot(
        label="test",
        owner_sid=other_owner_sid,
        dacl_present=True,
        is_protected=True,
        aces=((0, "S-1-3-4"),),
        ace_details=((0, 0x00, 0x001F01FF, "S-1-3-4"),),
    )
    with pytest.raises(PermissionError, match="owner SID changed"):
        _win_ntfs._verify_preserved_dacl_snapshot(
            base_owner_rights, changed_owner_rights, label="test"
        )

    # Owner-relative S-1-3-4 / S-1-3-0 without baseline owner_sid must fail closed.
    for rel_sid in ("S-1-3-4", "S-1-3-0"):
        explicit_base = _win_ntfs._DaclSnapshot(
            label="baseline",
            owner_sid="",
            dacl_present=True,
            is_protected=True,
            aces=((0, rel_sid),),
            ace_details=((0, 0x00, 0x001F01FF, rel_sid),),
        )
        pinned_base = _win_ntfs._DaclSnapshot(
            label="baseline",
            owner_sid=_OWNER_SID,
            dacl_present=True,
            is_protected=True,
            aces=((0, rel_sid),),
            ace_details=((0, 0x00, 0x001F01FF, rel_sid),),
        )
        cur_same = _win_ntfs._DaclSnapshot(
            label="test",
            owner_sid=_OWNER_SID,
            dacl_present=True,
            is_protected=True,
            aces=((0, rel_sid),),
            ace_details=((0, 0x00, 0x001F01FF, rel_sid),),
        )
        cur_other = _win_ntfs._DaclSnapshot(
            label="test",
            owner_sid=other_owner_sid,
            dacl_present=True,
            is_protected=True,
            aces=((0, rel_sid),),
            ace_details=((0, 0x00, 0x001F01FF, rel_sid),),
        )
        with pytest.raises(PermissionError, match="requires explicit_owner_sid"):
            _win_ntfs._verify_preserved_dacl_snapshot(explicit_base, cur_same, label="test")
        with pytest.raises(PermissionError, match="requires explicit_owner_sid"):
            _win_ntfs._verify_preserved_dacl_snapshot(
                explicit_base, cur_same, expected_owner_sid=_OWNER_SID, label="test"
            )
        with pytest.raises(PermissionError, match="owner SID changed"):
            _win_ntfs._verify_preserved_dacl_snapshot(pinned_base, cur_other, label="test")
        _win_ntfs._verify_preserved_dacl_snapshot(pinned_base, cur_same, label="test")

    # Out-of-range ACE flags must fail closed instead of being masked with & 0xFF.
    for bad_flags in (0x100, -1):
        bad_flags_snap = _win_ntfs._DaclSnapshot(
            label="test",
            owner_sid=_OWNER_SID,
            dacl_present=True,
            is_protected=True,
            aces=((0, _OWNER_SID),),
            ace_details=((0, bad_flags, 0x001F01FF, _OWNER_SID),),
        )
        with pytest.raises(PermissionError, match="ACE flags out of valid byte range"):
            _win_ntfs._canonicalize_ace_sequence(bad_flags_snap)

    # L2: Empty aces=() with non-empty ace_details fails closed.
    empty_aces_mismatch = _win_ntfs._DaclSnapshot(
        label="test",
        owner_sid=_OWNER_SID,
        dacl_present=True,
        is_protected=True,
        aces=(),
        ace_details=((0, 0x00, 0x001F01FF, _OWNER_SID),),
    )
    with pytest.raises(PermissionError, match="details length mismatch"):
        _win_ntfs._canonicalize_ace_sequence(empty_aces_mismatch)


def test_simulated_win32_parse_dacl_aces_detailed_captures_raw_extended_ace_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod, _state = _load_win_ntfs_simulated(monkeypatch, patch_parse_dacl=False)
    # Build a synthetic type-9 (ACCESS_ALLOWED_CALLBACK) ACE: AceType=9, AceFlags=0x08, AceSize=12.
    raw_ace = bytes([9, 0x08, 12, 0, 0x89, 0x00, 0x12, 0x00, 0xAA, 0xBB, 0xCC, 0xDD])
    ace_buf = ctypes.create_string_buffer(raw_ace, len(raw_ace))

    def _fake_get_acl_info(_p_dacl: Any, p_info: Any, _size: int, _cls: int) -> int:
        info = p_info._obj
        info.AceCount = 1
        info.AclBytesInUse = 64
        info.AclBytesFree = 0
        return 1

    def _fake_get_ace(_p_dacl: Any, idx: int, p_ace: Any) -> int:
        assert idx == 0
        p_ace._obj.value = ctypes.addressof(ace_buf)
        return 1

    monkeypatch.setattr(mod._advapi32, "GetAclInformation", _fake_get_acl_info)
    monkeypatch.setattr(mod._advapi32, "GetAce", _fake_get_ace)

    p_dacl = ctypes.c_void_p(ctypes.addressof(ace_buf) - 8)
    aces, ace_details = mod._parse_dacl_aces_detailed(p_dacl, label="test")
    assert aces == ((9, ""),)
    assert ace_details == ((9, 0x08, 0, raw_ace.hex()),)

    # L3: ace_offset + AceSize > AclBytesInUse fails closed even when AceSize <= AclBytesInUse.
    def _fake_get_acl_info_tight(_p_dacl: Any, p_info: Any, _size: int, _cls: int) -> int:
        info = p_info._obj
        info.AceCount = 1
        info.AclBytesInUse = 19  # 8-byte header + 12-byte ACE == 20 > 19
        info.AclBytesFree = 0
        return 1

    monkeypatch.setattr(mod._advapi32, "GetAclInformation", _fake_get_acl_info_tight)
    with pytest.raises(PermissionError, match="malformed ACE size"):
        mod._parse_dacl_aces_detailed(p_dacl, label="test")


def test_simulated_win32_capture_and_atomic_rewrite_preserves_protected_dacl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod, state = _load_win_ntfs_simulated(monkeypatch)
    # Verify explicit 64-bit ctypes binding for ConvertSecurityDescriptorToStringSecurityDescriptorW.
    argtypes = state["argtypes"]["ConvertSecurityDescriptorToStringSecurityDescriptorW"]
    assert len(argtypes) == 5
    assert argtypes[0] is ctypes.c_void_p
    assert state["restypes"]["ConvertSecurityDescriptorToStringSecurityDescriptorW"] is ctypes.c_int

    sddl = f"D:P(A;;FA;;;{_OWNER_SID})"
    state["handle_dacl"][state["leaf_handle"]] = {
        "owner": _OWNER_SID,
        "dacl_present": True,
        "is_protected": True,
        "aces": [(0, _OWNER_SID)],
        "ace_details": [(0, 0, 0x001F01FF, _OWNER_SID)],
        "sddl": sddl,
    }

    captured_sddl, baseline_snap = mod._capture_existing_protected_dacl_sddl(
        10, ".env", label="env", expected_dev_ino=state["leaf_dev_ino"]
    )
    assert captured_sddl == sddl
    assert baseline_snap is not None
    assert baseline_snap.ace_details == ((0, 0, 0x001F01FF, _OWNER_SID),)
    assert state["local_free_calls"], "LocalFree must free returned SDDL string and SD"

    # Mismatched dev/ino (file swap between stat_child and capture) must fail closed.
    with pytest.raises(ValueError, match="changed during DACL capture"):
        mod._capture_existing_protected_dacl_sddl(
            10, ".env", label="env", expected_dev_ino=(99, 99)
        )

    # Rewrite with private=False (mimicking Windows 0o666 stat mode) must reuse captured D:P SDDL.
    state["handle_dacl"][state["final_handle"]] = dict(state["handle_dacl"][state["leaf_handle"]])
    mod.write_child_bytes_atomic(
        10,
        ".env",
        ".env.tmp",
        b"KEY=value\n",
        label="env",
        private=False,
        preserve_existing_dacl=True,
    )
    assert len(state["created_tmp_sd"]) == 1
    _tmp_name, used_sddl, desired_access = state["created_tmp_sd"][0]
    assert used_sddl == sddl
    assert desired_access & mod._READ_CONTROL


def test_simulated_win32_capture_edge_cases(monkeypatch: pytest.MonkeyPatch) -> None:
    mod, state = _load_win_ntfs_simulated(monkeypatch)

    # Missing target -> (None, None)
    state["leaf_exists"] = False
    assert mod._capture_existing_protected_dacl_sddl(10, ".env") == (None, None)

    # Unprotected target -> (None, None)
    state["leaf_exists"] = True
    state["handle_dacl"][state["leaf_handle"]] = {
        "owner": _OWNER_SID,
        "dacl_present": True,
        "is_protected": False,
        "aces": [(0, _OWNER_SID), (0, _USERS_SID)],
        "sddl": f"D:(A;;FA;;;{_OWNER_SID})(A;;FR;;;{_USERS_SID})",
    }
    assert mod._capture_existing_protected_dacl_sddl(10, ".env") == (None, None)

    # Reparse point target -> fail closed ValueError
    state["leaf_reparse"] = True
    with pytest.raises(ValueError, match="symlink or junction"):
        mod._capture_existing_protected_dacl_sddl(10, ".env")


def test_simulated_win32_post_rename_broadening_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod, state = _load_win_ntfs_simulated(monkeypatch)
    sddl = f"D:P(A;;FA;;;{_OWNER_SID})"
    state["handle_dacl"][state["leaf_handle"]] = {
        "owner": _OWNER_SID,
        "dacl_present": True,
        "is_protected": True,
        "aces": [(0, _OWNER_SID)],
        "ace_details": [(0, 0, 0x001F01FF, _OWNER_SID)],
        "sddl": sddl,
    }
    # Simulate final file unexpectedly picking up BUILTIN\Users read ACE after rename.
    state["handle_dacl"][state["final_handle"]] = {
        "owner": _OWNER_SID,
        "dacl_present": True,
        "is_protected": True,
        "aces": [(0, _OWNER_SID), (0, _USERS_SID)],
        "ace_details": [
            (0, 0, 0x001F01FF, _OWNER_SID),
            (0, 0, 0x00120089, _USERS_SID),
        ],
        "sddl": f"D:P(A;;FA;;;{_OWNER_SID})(A;;FR;;;{_USERS_SID})",
    }
    with pytest.raises(PermissionError, match="ACE sequence changed"):
        mod.write_child_bytes_atomic(
            10,
            ".env",
            ".env.tmp",
            b"KEY=value\n",
            label="env",
            private=False,
            preserve_existing_dacl=True,
        )

    # Simulate same-SID Read -> Full Control escalation after rename.
    state["handle_dacl"][state["leaf_handle"]] = {
        "owner": _OWNER_SID,
        "dacl_present": True,
        "is_protected": True,
        "aces": [(0, _OWNER_SID)],
        "ace_details": [(0, 0, 0x00120089, _OWNER_SID)],
        "sddl": f"D:P(A;;FR;;;{_OWNER_SID})",
    }
    state["handle_dacl"][state["tmp_handle"]] = dict(state["handle_dacl"][state["leaf_handle"]])
    state["handle_dacl"][state["final_handle"]] = {
        "owner": _OWNER_SID,
        "dacl_present": True,
        "is_protected": True,
        "aces": [(0, _OWNER_SID)],
        "ace_details": [(0, 0, 0x001F01FF, _OWNER_SID)],
        "sddl": f"D:P(A;;FA;;;{_OWNER_SID})",
    }
    state["renamed"] = False
    with pytest.raises(PermissionError, match="ACE sequence changed"):
        mod.write_child_bytes_atomic(
            10,
            ".env",
            ".env.tmp2",
            b"KEY=value\n",
            label="env",
            private=False,
            preserve_existing_dacl=True,
        )


def test_simulated_win32_explicit_sddl_used_and_unprotected_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod, state = _load_win_ntfs_simulated(monkeypatch)
    monkeypatch.setattr(mod, "_current_user_sid_string", lambda: _OWNER_SID)
    explicit = f"D:P(A;;FA;;;{_OWNER_SID})"
    state["handle_dacl"][state["final_handle"]] = {
        "owner": _OWNER_SID,
        "dacl_present": True,
        "is_protected": True,
        "aces": [(0, _OWNER_SID)],
        "ace_details": [(0, 0, 0x001F01FF, _OWNER_SID)],
        "sddl": explicit,
    }
    mod.write_child_bytes_atomic(
        10,
        ".env",
        ".env.tmp",
        b"RESTORED=1\n",
        label="rollback",
        private=False,
        explicit_sddl=explicit,
    )
    assert state["created_tmp_sd"][0][1] == explicit
    assert state["sd_to_str_calls"] == 0, "explicit_sddl must not need capture"

    with pytest.raises(ValueError, match="explicit_sddl cannot be combined with private=True"):
        mod.write_child_bytes_atomic(
            10,
            ".env",
            ".env.tmp_priv",
            b"RESTORED=1\n",
            label="rollback",
            private=True,
            explicit_sddl="D:P(A;;FA;;;S-1-1-0)",
        )

    with pytest.raises(ValueError, match="starting with 'D:P'"):
        mod.write_child_bytes_atomic(
            10,
            ".env",
            ".env.tmp2",
            b"RESTORED=1\n",
            label="rollback",
            private=False,
            explicit_sddl=f"D:(A;;FA;;;{_OWNER_SID})",
        )

    # M1: Reject O:/G:/S: sections and NO_ACCESS_CONTROL in _security_descriptor_from_sddl.
    for bad_sddl in (
        "D:PNO_ACCESS_CONTROL",
        f"D:PNO_ACCESS_CONTROL(A;;FA;;;{_OWNER_SID})",
        f"O:SYD:P(A;;FA;;;{_OWNER_SID})",
        f"D:P(A;;FA;;;{_OWNER_SID})O:SY",
        f"D:P(A;;FA;;;{_OWNER_SID})G:BA",
        f"D:P(A;;FA;;;{_OWNER_SID})S:(AU;FA;;;WD)",
    ):
        with pytest.raises(ValueError, match="SDDL"):
            with mod._security_descriptor_from_sddl(bad_sddl, label="test"):
                pass


def test_simulated_win32_explicit_owner_rights_checks_current_user_owner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod, state = _load_win_ntfs_simulated(monkeypatch)
    monkeypatch.setattr(mod, "_current_user_sid_string", lambda: _OWNER_SID)
    explicit = "D:P(A;;FA;;;S-1-3-4)"
    other_owner = "S-1-5-21-1000-2000-3000-9999"
    admins_sid = "S-1-5-32-544"

    state["handle_dacl"][state["tmp_handle"]] = {
        "owner": _OWNER_SID,
        "dacl_present": True,
        "is_protected": True,
        "aces": [(0, "S-1-3-4")],
        "ace_details": [(0, 0, 0x001F01FF, "S-1-3-4")],
        "sddl": explicit,
    }
    state["handle_dacl"][state["final_handle"]] = {
        "owner": other_owner,
        "dacl_present": True,
        "is_protected": True,
        "aces": [(0, "S-1-3-4")],
        "ace_details": [(0, 0, 0x001F01FF, "S-1-3-4")],
        "sddl": explicit,
    }
    # Owner-relative SIDs without explicit_owner_sid fail closed before creating temp file.
    for rel_sid in ("S-1-3-4", "S-1-3-0"):
        with pytest.raises(PermissionError, match="requires explicit_owner_sid"):
            mod.write_child_bytes_atomic(
                10,
                ".env",
                f".env.tmp_rel_{rel_sid}",
                b"KEY=1\n",
                label="env",
                private=False,
                explicit_sddl=f"D:P(A;;FA;;;{rel_sid})",
            )

    with pytest.raises(PermissionError, match="owner SID changed"):
        mod.write_child_bytes_atomic(
            10,
            ".env",
            ".env.tmp_h1",
            b"KEY=1\n",
            label="env",
            private=False,
            explicit_sddl=explicit,
            explicit_owner_sid=_OWNER_SID,
        )

    # Elevated Admin rollback with explicit_owner_sid=USER_A fails if temp file gets S-1-5-32-544.
    state["renamed"] = False
    state["handle_dacl"][state["tmp_handle"]]["owner"] = admins_sid
    state["handle_dacl"][state["final_handle"]]["owner"] = admins_sid
    with pytest.raises(PermissionError, match="owner SID changed"):
        mod.write_child_bytes_atomic(
            10,
            ".env",
            ".env.tmp_admin_mismatch",
            b"KEY=1\n",
            label="env",
            private=False,
            explicit_sddl=explicit,
            explicit_owner_sid=_OWNER_SID,
        )

    # Same-owner S-1-5-32-544 == S-1-5-32-544 passes.
    state["renamed"] = False
    mod.write_child_bytes_atomic(
        10,
        ".env",
        ".env.tmp_admin_same",
        b"KEY=1\n",
        label="env",
        private=False,
        explicit_sddl=explicit,
        explicit_owner_sid=admins_sid,
    )

    state["renamed"] = False
    state["handle_dacl"][state["tmp_handle"]]["owner"] = _OWNER_SID
    state["handle_dacl"][state["final_handle"]]["owner"] = _OWNER_SID
    mod.write_child_bytes_atomic(
        10,
        ".env",
        ".env.tmp_h1_ok",
        b"KEY=1\n",
        label="env",
        private=False,
        explicit_sddl=explicit,
        explicit_owner_sid=_OWNER_SID,
    )

    # Invalid/empty explicit_owner_sid and explicit_owner_sid without explicit_sddl raise ValueError.
    for bad_sid in ("", "not-a-sid", "S-2-5-18"):
        with pytest.raises(ValueError, match="not a valid Windows SID"):
            mod.write_child_bytes_atomic(
                10,
                ".env",
                ".env.tmp_bad_sid",
                b"KEY=1\n",
                label="env",
                private=False,
                explicit_sddl=explicit,
                explicit_owner_sid=bad_sid,
            )
    with pytest.raises(ValueError, match="requires explicit_sddl"):
        mod.write_child_bytes_atomic(
            10,
            ".env",
            ".env.tmp_no_sddl",
            b"KEY=1\n",
            label="env",
            private=False,
            explicit_owner_sid=_OWNER_SID,
        )


def test_simulated_win32_explicit_sddl_owner_sid_enforced(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod, state = _load_win_ntfs_simulated(monkeypatch)
    monkeypatch.setattr(mod, "_current_user_sid_string", lambda: _OWNER_SID)
    foreign_owner = "S-1-5-21-999-999-999-6666"
    admins_sid = "S-1-5-32-544"
    std_sddl = f"D:P(A;;FA;;;{_OWNER_SID})"

    # Standard ACE explicit_sddl with foreign owner_sid -> PermissionError.
    state["handle_dacl"][state["tmp_handle"]] = {
        "owner": foreign_owner,
        "dacl_present": True,
        "is_protected": True,
        "aces": [(0, _OWNER_SID)],
        "ace_details": [(0, 0, 0x001F01FF, _OWNER_SID)],
        "sddl": std_sddl,
    }
    state["handle_dacl"][state["final_handle"]] = dict(state["handle_dacl"][state["tmp_handle"]])
    with pytest.raises(PermissionError, match="not in trusted owner SIDs"):
        mod.write_child_bytes_atomic(
            10,
            ".env",
            ".env.tmp_std_foreign",
            b"KEY=1\n",
            label="env",
            private=False,
            explicit_sddl=std_sddl,
        )
    assert state["renamed"] is False

    # Standard ACE explicit_sddl with elevated BUILTIN\Administrators owner -> passes.
    state["handle_dacl"][state["tmp_handle"]]["owner"] = admins_sid
    state["handle_dacl"][state["final_handle"]]["owner"] = admins_sid
    mod.write_child_bytes_atomic(
        10,
        ".env",
        ".env.tmp_std_admin",
        b"KEY=1\n",
        label="env",
        private=False,
        explicit_sddl=std_sddl,
    )
    assert state["renamed"] is True

    # Extended type-9 (S-1-3-4 bytes) and type-5 (S-1-3-0 bytes) ACEs WITHOUT explicit_owner_sid
    # must fail closed before temp creation even when current.owner_sid is BUILTIN\Administrators.
    owner_rights_sid_bytes = bytes(
        [0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x04, 0x00, 0x00, 0x00]
    )
    creator_owner_sid_bytes = bytes(
        [0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00]
    )
    raw_type9_ace = bytes([9, 0x00, 20, 0, 0xFF, 0x01, 0x1F, 0x00]) + owner_rights_sid_bytes
    raw_type5_ace = bytes([5, 0x00, 20, 0, 0xFF, 0x01, 0x1F, 0x00]) + creator_owner_sid_bytes
    extended_cases = (
        (
            "type9",
            'D:P(XA;;FA;;;S-1-3-4;(@USER.Role == "dev"))',
            ((9, ""),),
            ((9, 0x00, 0, raw_type9_ace.hex()),),
        ),
        (
            "type5",
            "D:P(OA;;FA;;;S-1-3-0)",
            ((5, ""),),
            ((5, 0x00, 0, raw_type5_ace.hex()),),
        ),
    )
    for case_name, ext_sddl, ext_aces, ext_details in extended_cases:
        monkeypatch.setattr(
            mod,
            "_parse_dacl_aces_detailed",
            lambda _p, *, label, _a=ext_aces, _d=ext_details: (_a, _d),
        )

        # Direct _verify_preserved_dacl_snapshot enforcement without baseline.owner_sid.
        baseline_no_owner = mod._DaclSnapshot(
            label="baseline",
            owner_sid="",
            dacl_present=True,
            is_protected=True,
            aces=ext_aces,
            ace_details=ext_details,
        )
        current_admin = mod._DaclSnapshot(
            label="current",
            owner_sid=admins_sid,
            dacl_present=True,
            is_protected=True,
            aces=ext_aces,
            ace_details=ext_details,
        )
        with pytest.raises(PermissionError, match="extended ACE requires explicit_owner_sid"):
            mod._verify_preserved_dacl_snapshot(
                baseline_no_owner,
                current_admin,
                allowed_owner_sids=frozenset({_OWNER_SID, admins_sid}),
            )

        # Pre-temp-creation enforcement in write_child_bytes_atomic without explicit_owner_sid.
        state["renamed"] = False
        state["created_tmp_sd"].clear()
        state["handle_dacl"][state["tmp_handle"]] = {
            "owner": admins_sid,
            "dacl_present": True,
            "is_protected": True,
            "aces": list(ext_aces),
            "ace_details": list(ext_details),
            "sddl": ext_sddl,
        }
        state["handle_dacl"][state["final_handle"]] = dict(
            state["handle_dacl"][state["tmp_handle"]]
        )
        with pytest.raises(PermissionError, match="extended ACE requires explicit_owner_sid"):
            mod.write_child_bytes_atomic(
                10,
                ".env",
                f".env.tmp_ext_{case_name}_no_owner",
                b"KEY=1\n",
                label="env",
                private=False,
                explicit_sddl=ext_sddl,
            )
        assert state["created_tmp_sd"] == [], f"{case_name} must fail before temp creation"
        assert state["renamed"] is False

        # WITH explicit_owner_sid=BUILTIN\Administrators: foreign owner fails, same owner passes.
        state["handle_dacl"][state["tmp_handle"]]["owner"] = foreign_owner
        state["handle_dacl"][state["final_handle"]]["owner"] = foreign_owner
        with pytest.raises(PermissionError, match="owner SID changed"):
            mod.write_child_bytes_atomic(
                10,
                ".env",
                f".env.tmp_ext_{case_name}_foreign",
                b"KEY=1\n",
                label="env",
                private=False,
                explicit_sddl=ext_sddl,
                explicit_owner_sid=admins_sid,
            )
        assert state["renamed"] is False

        state["handle_dacl"][state["tmp_handle"]]["owner"] = admins_sid
        state["handle_dacl"][state["final_handle"]]["owner"] = admins_sid
        mod.write_child_bytes_atomic(
            10,
            ".env",
            f".env.tmp_ext_{case_name}_admin",
            b"KEY=1\n",
            label="env",
            private=False,
            explicit_sddl=ext_sddl,
            explicit_owner_sid=admins_sid,
        )
        assert state["renamed"] is True


def test_simulated_win32_concurrent_unlink_before_capture_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod, state = _load_win_ntfs_simulated(monkeypatch)
    orig_stat_child = mod.stat_child

    def _unlink_after_stat(parent: int, name: str, *, label: str = "file") -> tuple[Any, int]:
        res = orig_stat_child(parent, name, label=label)
        # Simulate concurrent unlink right after stat_child returned pre_target_id.
        state["leaf_exists"] = False
        return res

    monkeypatch.setattr(mod, "stat_child", _unlink_after_stat)

    with pytest.raises(PermissionError, match="disappeared during DACL capture"):
        mod.write_child_bytes_atomic(
            10,
            ".env",
            ".env.tmp_unlink_race",
            b"SECRET=1\n",
            label="env",
            private=False,
            preserve_existing_dacl=True,
        )
    assert state["created_tmp_sd"] == [], (
        "must never create temp file with security_descriptor=None"
    )
    assert state["renamed"] is False


def test_simulated_win32_concurrent_create_when_absent_raises_file_exists(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod, state = _load_win_ntfs_simulated(monkeypatch)
    state["leaf_exists"] = False
    stat_calls = {"count": 0}

    def _race_stat_child(_parent: int, name: str, *, label: str = "file") -> tuple[Any, int]:
        stat_calls["count"] += 1
        if stat_calls["count"] == 1:
            raise FileNotFoundError(name)
        st = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o666, st_dev=1, st_ino=77)
        return st, 0x00000080

    monkeypatch.setattr(mod, "stat_child", _race_stat_child)

    with pytest.raises(FileExistsError, match="appeared concurrently"):
        mod.write_child_bytes_atomic(
            10,
            ".env",
            ".env.tmp_m5",
            b"NEW=1\n",
            label="env",
            private=False,
            preserve_existing_dacl=True,
        )
    assert state["sd_to_str_calls"] == 0, "must not capture DACL when pre_target_id is None"
    assert state["renamed"] is False


def test_explicit_sddl_rejected_on_posix_and_private_mode(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    target = tmp_path / ".env"
    sddl = f"D:P(A;;FA;;;{_OWNER_SID})"
    if os.name != "nt":
        with pytest.raises(ValueError, match="only supported on Windows"):
            path_guard.atomic_write_text(target, "A=1\n", mode=0o644, explicit_sddl=sddl)
        with pytest.raises(ValueError, match="only supported on Windows"):
            path_guard.write_text_atomic_fallback(target, "A=1\n", mode=0o644, explicit_sddl=sddl)
        with pytest.raises(ValueError, match="only supported on Windows"):
            path_guard.atomic_write_text(
                target, "A=1\n", mode=0o644, explicit_sddl=sddl, explicit_owner_sid=_OWNER_SID
            )
        with pytest.raises(ValueError, match="only supported on Windows"):
            path_guard.write_text_atomic_fallback(
                target, "A=1\n", mode=0o644, explicit_sddl=sddl, explicit_owner_sid=_OWNER_SID
            )
        with pytest.raises(ValueError, match="only supported on Windows"):
            _win_ntfs.write_child_bytes_atomic(
                10,
                ".env",
                ".env.tmp",
                b"A=1\n",
                private=False,
                explicit_sddl=sddl,
                explicit_owner_sid=_OWNER_SID,
            )

    monkeypatch.setattr(path_guard, "os", types.SimpleNamespace(**{**os.__dict__, "name": "nt"}))
    with pytest.raises(ValueError, match="cannot be combined with private POSIX mode"):
        path_guard.atomic_write_text(target, "A=1\n", mode=0o600, explicit_sddl=sddl)
    with pytest.raises(ValueError, match="cannot be combined with private POSIX mode"):
        path_guard.write_text_atomic_fallback(target, "A=1\n", mode=0o600, explicit_sddl=sddl)
    with pytest.raises(ValueError, match="requires explicit_sddl"):
        path_guard.atomic_write_text(target, "A=1\n", mode=0o644, explicit_owner_sid=_OWNER_SID)
    with pytest.raises(ValueError, match="not a valid Windows SID"):
        path_guard.atomic_write_text(
            target, "A=1\n", mode=0o644, explicit_sddl=sddl, explicit_owner_sid=""
        )


def test_path_guard_fallback_forwards_preserve_and_explicit_sddl(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    calls: list[dict[str, Any]] = []
    target = tmp_path / ".env"

    monkeypatch.setattr(path_guard, "os", types.SimpleNamespace(**{**os.__dict__, "name": "nt"}))
    monkeypatch.setattr(_win_ntfs, "is_available", lambda: True)
    monkeypatch.setattr(
        _win_ntfs,
        "open_dir_handle_no_follow",
        lambda *a, **k: (tmp_path, 42, None),
    )
    monkeypatch.setattr(_win_ntfs, "close_handle", lambda _h: None)
    monkeypatch.setattr(
        _win_ntfs,
        "write_child_bytes_atomic",
        lambda parent_handle, leaf, tmp_name, data, **kwargs: calls.append(
            {"parent_handle": parent_handle, "leaf": leaf, "data": data, **kwargs}
        ),
    )

    path_guard.write_text_atomic_fallback(target, "A=1\n", mode=0o666)
    assert calls[-1]["private"] is False
    assert calls[-1]["preserve_existing_dacl"] is True
    assert "explicit_sddl" not in calls[-1]

    sddl = f"D:P(A;;FA;;;{_OWNER_SID})"
    path_guard.write_text_atomic_fallback(target, "A=2\n", mode=0o666, explicit_sddl=sddl)
    assert calls[-1]["private"] is False
    assert calls[-1]["preserve_existing_dacl"] is True
    assert calls[-1]["explicit_sddl"] == sddl

    path_guard.write_text_atomic_fallback(target, "A=3\n", mode=0o600)
    assert "private" not in calls[-1]

    # Without native NT handle APIs on Windows, explicit_sddl must fail closed.
    monkeypatch.setattr(_win_ntfs, "is_available", lambda: False)
    with pytest.raises(PermissionError, match="explicit Windows DACL"):
        path_guard.write_text_atomic_fallback(target, "A=4\n", mode=0o666, explicit_sddl=sddl)


@pytest.mark.skipif(
    os.name == "nt",
    reason=(
        "POSIX simulation; covered natively on Windows by "
        "test_windows_migrate_rollback_restores_protected_env_dacl"
    ),
)
def test_rewriter_rollback_captures_and_forwards_orig_sddl(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    env_file = project / ".env"
    env_file.write_text(
        "DATABASE_PASSWORD=supersecretpassword1\n"  # pragma: allowlist secret
        "UNRELATED_MARKER=keep-private\n",
        encoding="utf-8",
    )
    if os.name != "nt":
        env_file.chmod(0o644)
    candidates = scan_file(env_file)
    plan = build_plan(candidates, project)
    plan_dir = tmp_path / "plan"
    save_plan(plan, plan_dir)
    # Use a relative source_file so it stays valid when os.name is simulated as "nt" on POSIX.
    plan_json_path = plan_dir / "rewrite-plan.json"
    plan_data = json.loads(plan_json_path.read_text(encoding="utf-8"))
    for fp in plan_data["file_plans"]:
        fp["source_file"] = Path(fp["source_file"]).name
    plan_json_path.write_text(json.dumps(plan_data), encoding="utf-8")
    plan_sha = load_rewrite_plan_sha256(plan_dir)

    orig_sddl = f"D:P(A;;FA;;;{_OWNER_SID})"
    captured_paths: list[Path] = []
    write_calls: list[dict[str, Any]] = []

    def _spy_atomic_write(path: Path | str, content: str, **kwargs: Any) -> None:
        write_calls.append({"path": Path(path), "content": content, **kwargs})
        if Path(path).name == "ksm-env.sh":
            raise OSError("simulated mid-commit extra file write failure")
        pathlib.PosixPath(os.fspath(path).replace("\\", "/")).write_text(content, encoding="utf-8")

    # Use module-local os proxy so process-global os.name stays "posix" on POSIX hosts.
    monkeypatch.setattr(rewriter, "os", types.SimpleNamespace(**{**os.__dict__, "name": "nt"}))
    monkeypatch.setattr(_win_ntfs, "is_available", lambda: True)
    monkeypatch.setattr(
        _win_ntfs,
        "capture_protected_dacl_with_owner",
        lambda p: captured_paths.append(Path(p)) or (orig_sddl, _OWNER_SID),
    )
    monkeypatch.setattr(rewriter, "atomic_write_text", _spy_atomic_write)

    with pytest.raises(OSError, match="rolled back"):
        apply_plan(
            plan_dir,
            project_root=project,
            dry_run=False,
            backup=False,
            expected_plan_sha256=plan_sha,
        )

    assert captured_paths == [env_file]
    forward_calls = [c for c in write_calls if c["path"] == env_file and "content" in c]
    assert len(forward_calls) == 2
    assert forward_calls[0].get("explicit_sddl") == orig_sddl
    assert forward_calls[0].get("explicit_owner_sid") == _OWNER_SID
    assert forward_calls[0]["mode"] == 0o666
    assert forward_calls[1].get("explicit_sddl") == orig_sddl
    assert forward_calls[1].get("explicit_owner_sid") == _OWNER_SID
    assert forward_calls[1]["mode"] == 0o666
    assert (
        "DATABASE_PASSWORD=supersecretpassword1" in forward_calls[1]["content"]
    )  # pragma: allowlist secret


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX simulation of Windows orig_mode == 0o600 rollback",
)
def test_rewriter_rollback_preserves_orig_sddl_even_when_orig_mode_0600(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    env_file = project / ".env"
    env_file.write_text(
        "DATABASE_PASSWORD=supersecretpassword1\n",  # pragma: allowlist secret
        encoding="utf-8",
    )
    env_file.chmod(0o600)
    candidates = scan_file(env_file)
    plan = build_plan(candidates, project)
    plan_dir = tmp_path / "plan"
    save_plan(plan, plan_dir)
    plan_json_path = plan_dir / "rewrite-plan.json"
    plan_data = json.loads(plan_json_path.read_text(encoding="utf-8"))
    for fp in plan_data["file_plans"]:
        fp["source_file"] = Path(fp["source_file"]).name
    plan_json_path.write_text(json.dumps(plan_data), encoding="utf-8")
    plan_sha = load_rewrite_plan_sha256(plan_dir)

    orig_sddl = f"D:P(D;;FA;;;{_USERS_SID})(A;;FA;;;{_OWNER_SID})"
    write_calls: list[dict[str, Any]] = []

    def _spy_atomic_write(path: Path | str, content: str, **kwargs: Any) -> None:
        write_calls.append({"path": Path(path), "content": content, **kwargs})
        if Path(path).name == "ksm-env.sh":
            raise OSError("simulated mid-commit extra file write failure")
        pathlib.PosixPath(os.fspath(path).replace("\\", "/")).write_text(content, encoding="utf-8")

    monkeypatch.setattr(rewriter, "os", types.SimpleNamespace(**{**os.__dict__, "name": "nt"}))
    monkeypatch.setattr(_win_ntfs, "is_available", lambda: True)
    monkeypatch.setattr(
        _win_ntfs, "capture_protected_dacl_with_owner", lambda _p: (orig_sddl, _OWNER_SID)
    )
    monkeypatch.setattr(rewriter, "atomic_write_text", _spy_atomic_write)

    with pytest.raises(OSError, match="rolled back"):
        apply_plan(
            plan_dir,
            project_root=project,
            dry_run=False,
            backup=False,
            expected_plan_sha256=plan_sha,
        )

    env_writes = [c for c in write_calls if c["path"] == env_file]
    assert len(env_writes) == 2
    assert env_writes[0]["explicit_sddl"] == orig_sddl
    assert env_writes[0]["explicit_owner_sid"] == _OWNER_SID
    assert env_writes[0]["mode"] == 0o666
    assert env_writes[1]["explicit_sddl"] == orig_sddl
    assert env_writes[1]["explicit_owner_sid"] == _OWNER_SID
    assert env_writes[1]["mode"] == 0o666


def test_rewriter_rollback_value_error_continues_and_preserves_commit_exc(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    file_a = project / "a.env"
    file_b = project / "b.env"
    file_c = project / "c.env"
    orig_a = "DB_PASSWORD=AlphaRollbackValueErr123\n"  # pragma: allowlist secret
    orig_b = "API_TOKEN=BravoRollbackValueErr456\n"  # pragma: allowlist secret
    orig_c = "REDIS_PASSWORD=CharlieRollbackValueErr789\n"  # pragma: allowlist secret
    file_a.write_text(orig_a, encoding="utf-8")
    file_b.write_text(orig_b, encoding="utf-8")
    file_c.write_text(orig_c, encoding="utf-8")

    candidates = [*scan_file(file_a), *scan_file(file_b), *scan_file(file_c)]
    plan = build_plan(candidates, project)
    plan_dir = tmp_path / "plan"
    save_plan(plan, plan_dir)
    plan_data = json.loads((plan_dir / "rewrite-plan.json").read_text(encoding="utf-8"))
    assert len(plan_data["file_plans"]) == 3
    plan_sha = load_rewrite_plan_sha256(plan_dir)

    real_atomic_write = rewriter.atomic_write_text
    writes_b = 0

    def _fail_c_and_value_error_on_b_rollback(
        path: Path | str, content: str, **kwargs: Any
    ) -> None:
        nonlocal writes_b
        target = Path(path)
        if target == file_c:
            raise OSError("simulated mid-commit failure on c.env")
        if target == file_b:
            writes_b += 1
            if writes_b >= 2:
                raise ValueError("simulated ValueError during rollback of b.env")
        real_atomic_write(target, content, **kwargs)

    monkeypatch.setattr(rewriter, "atomic_write_text", _fail_c_and_value_error_on_b_rollback)

    with pytest.raises(OSError) as exc_info:
        apply_plan(
            plan_dir,
            project_root=project,
            dry_run=False,
            backup=True,
            expected_plan_sha256=plan_sha,
        )

    msg = str(exc_info.value)
    assert "simulated mid-commit failure on c.env" in msg
    assert "simulated ValueError during rollback of b.env" in msg
    assert "automatic rollback incomplete" in msg
    assert repr(str(file_a)) in msg or str(file_a) in msg
    assert file_a.read_text(encoding="utf-8") == orig_a
    assert file_c.read_text(encoding="utf-8") == orig_c


def test_rewriter_rollback_ignores_tampered_ksm_backup(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    file_a = project / "a.env"
    file_b = project / "b.env"
    orig_a = "DATABASE_PASSWORD=OriginalVerifiedSecret123\n"  # pragma: allowlist secret
    orig_b = "API_TOKEN=TriggerRollbackSecret456\n"  # pragma: allowlist secret
    file_a.write_text(orig_a, encoding="utf-8")
    file_b.write_text(orig_b, encoding="utf-8")
    backup_a = project / "a.env.ksm-backup"

    plan = build_plan([*scan_file(file_a), *scan_file(file_b)], project)
    plan_dir = tmp_path / "plan"
    save_plan(plan, plan_dir)
    plan_data = json.loads((plan_dir / "rewrite-plan.json").read_text(encoding="utf-8"))
    assert len(plan_data["file_plans"]) == 2
    plan_sha = load_rewrite_plan_sha256(plan_dir)

    real_atomic_write = rewriter.atomic_write_text

    def _tamper_backup_and_fail(path: Path | str, content: str, **kwargs: Any) -> None:
        target = Path(path)
        if target == file_b:
            # Simulate attacker tampering with .ksm-backup before rollback runs.
            backup_a.write_text("DATABASE_PASSWORD=TAMPERED_EVIL\n", encoding="utf-8")
            raise OSError("simulated mid-commit failure after backup tamper")
        real_atomic_write(target, content, **kwargs)

    monkeypatch.setattr(rewriter, "atomic_write_text", _tamper_backup_and_fail)

    with pytest.raises(OSError, match="rolled back"):
        apply_plan(
            plan_dir,
            project_root=project,
            dry_run=False,
            backup=True,
            expected_plan_sha256=plan_sha,
        )

    assert file_a.read_text(encoding="utf-8") == orig_a
    assert file_b.read_text(encoding="utf-8") == orig_b
    assert not backup_a.exists()


def test_fs_unlink_if_exists_allow_dot_filenames_scope(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    backup_file = proj / ".env.ksm-backup"
    env_file = proj / ".env"
    git_dir = proj / ".git"
    git_dir.mkdir()
    git_cfg = git_dir / "config"
    backup_file.write_text("backup", encoding="utf-8")
    env_file.write_text("secret", encoding="utf-8")
    git_cfg.write_text("[core]\n", encoding="utf-8")

    with km_fs.WorkspaceRoot(proj, label="test") as root:
        # Unlisted dotfile stays rejected.
        with pytest.raises(ValueError, match="dotfile"):
            km_fs.unlink_if_exists(root, ".env")
        with pytest.raises(ValueError, match="dotfile"):
            km_fs.unlink_if_exists(root, ".env", allow_dot_filenames=frozenset({".env.ksm-backup"}))
        # Dotted / forbidden parent directory stays rejected even when leaf is listed.
        with pytest.raises(ValueError):
            km_fs.unlink_if_exists(root, ".git/config", allow_dot_filenames=frozenset({"config"}))
        # Normalized variants of an allowlisted dotfile must still be rejected.
        for variant in (".env.ksm-backup.", ".env.ksm-backup ", " .env.ksm-backup"):
            with pytest.raises(ValueError, match="dotfile"):
                km_fs.unlink_if_exists(
                    root,
                    variant,
                    allow_dot_filenames=frozenset({".env.ksm-backup"}),
                )
        # Exact allowlisted leaf dotfile unlinks cleanly.
        assert (
            km_fs.unlink_if_exists(
                root,
                ".env.ksm-backup",
                allow_dot_filenames=frozenset({".env.ksm-backup"}),
            )
            is True
        )
        assert not backup_file.exists()
        assert env_file.exists()
        assert git_cfg.exists()


def test_rewriter_env_backup_cleanup_removes_backup_and_never_masks_error(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    env_file = proj / ".env"
    env_file.write_text("SECRET_KEY=val123\n", encoding="utf-8")  # pragma: allowlist secret
    backup_file = proj / ".env.ksm-backup"

    real_atomic_write = rewriter.atomic_write_text

    def _fail_target(path: Path | str, content: str, **kwargs: Any) -> None:
        if Path(path) == env_file:
            raise OSError("real target write failure")
        real_atomic_write(path, content, **kwargs)

    monkeypatch.setattr(rewriter, "atomic_write_text", _fail_target)

    with pytest.raises(OSError, match="real target write failure"):
        rewriter._apply_file_rewrites(
            env_file,
            [{"line_number": 1, "replacement": "SECRET_KEY=\n"}],
            backup=True,
            project_root=proj,
        )
    assert not backup_file.exists(), ".env.ksm-backup must be cleaned up on write failure"

    # Even if cleanup raises ValueError, the original write exception must propagate unmasked.
    monkeypatch.setattr(
        km_fs,
        "unlink_if_exists",
        lambda *_a, **_k: (_ for _ in ()).throw(ValueError("simulated cleanup policy failure")),
    )
    caplog.clear()
    with caplog.at_level("WARNING", logger=rewriter._logger.name):
        with pytest.raises(OSError, match="real target write failure"):
            rewriter._apply_file_rewrites(
                env_file,
                [{"line_number": 1, "replacement": "SECRET_KEY=\n"}],
                backup=True,
                project_root=proj,
            )
    assert any("ValueError" in rec.message for rec in caplog.records)


def test_rewriter_rollback_runtime_error_and_extras_value_error_do_not_abort(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    file_a = project / ".env"
    file_b = project / "b.env"
    file_c = project / "app.py"
    orig_a = "DB_PASSWORD=AlphaRuntimeErr123\n"  # pragma: allowlist secret
    orig_b = "API_TOKEN=BravoRuntimeErr456\n"  # pragma: allowlist secret
    orig_c = 'DB_SECRET = "CharlieRuntimeErr789"\n'  # pragma: allowlist secret
    file_a.write_text(orig_a, encoding="utf-8")
    file_b.write_text(orig_b, encoding="utf-8")
    file_c.write_text(orig_c, encoding="utf-8")

    plan = build_plan([*scan_file(file_a), *scan_file(file_b), *scan_file(file_c)], project)
    plan_dir = tmp_path / "plan"
    save_plan(plan, plan_dir)
    plan_data = json.loads((plan_dir / "rewrite-plan.json").read_text(encoding="utf-8"))
    # Trigger failure after ksm-env.sh is written so written_extras cleanup runs.
    extra_keys = [k for fp in plan_data["file_plans"] for k in fp.get("extra_files", {})]
    assert "ksm-env.sh" in extra_keys
    assert any(k != "ksm-env.sh" for k in extra_keys)
    fail_extra_name = next(Path(k).name for k in extra_keys if k != "ksm-env.sh")
    plan_sha = load_rewrite_plan_sha256(plan_dir)

    real_atomic_write = rewriter.atomic_write_text
    real_unlink = km_fs.unlink_if_exists
    writes_b = 0

    def _spy_atomic_write(path: Path | str, content: str, **kwargs: Any) -> None:
        nonlocal writes_b
        target = Path(path)
        if target.name == fail_extra_name:
            raise OSError("simulated mid-commit extra failure")
        if target == file_b:
            writes_b += 1
            if writes_b >= 2:
                raise RuntimeError("simulated RuntimeError during rollback of b.env")
        real_atomic_write(target, content, **kwargs)

    def _spy_unlink(root: Any, rel_path: Any, **kwargs: Any) -> bool:
        if Path(rel_path).name == "ksm-env.sh":
            raise ValueError("simulated ValueError during written_extras cleanup")
        return real_unlink(root, rel_path, **kwargs)

    monkeypatch.setattr(rewriter, "atomic_write_text", _spy_atomic_write)
    monkeypatch.setattr(km_fs, "unlink_if_exists", _spy_unlink)

    with pytest.raises(OSError) as exc_info:
        apply_plan(
            plan_dir,
            project_root=project,
            dry_run=False,
            backup=False,
            expected_plan_sha256=plan_sha,
        )

    msg = str(exc_info.value)
    assert "simulated mid-commit extra failure" in msg
    assert "simulated RuntimeError during rollback of b.env" in msg
    assert file_a.read_text(encoding="utf-8") == orig_a


def test_rewriter_rollback_preserves_preexisting_ksm_backup(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    file_a = project / ".env"
    orig_a = "DATABASE_PASSWORD=OriginalSecretPreexisting123\n"  # pragma: allowlist secret
    file_a.write_text(orig_a, encoding="utf-8")
    backup_a = project / ".env.ksm-backup"
    backup_a.write_text("PREEXISTING_BACKUP=keep-me\n", encoding="utf-8")

    plan = build_plan(scan_file(file_a), project)
    plan_dir = tmp_path / "plan"
    save_plan(plan, plan_dir)
    plan_sha = load_rewrite_plan_sha256(plan_dir)

    real_atomic_write = rewriter.atomic_write_text

    def _fail_on_extra(path: Path | str, content: str, **kwargs: Any) -> None:
        if Path(path).name == "ksm-env.sh":
            raise OSError("simulated mid-commit failure")
        real_atomic_write(path, content, **kwargs)

    monkeypatch.setattr(rewriter, "atomic_write_text", _fail_on_extra)

    with pytest.raises(OSError, match="rolled back"):
        apply_plan(
            plan_dir,
            project_root=project,
            dry_run=False,
            backup=True,
            expected_plan_sha256=plan_sha,
        )

    assert file_a.read_text(encoding="utf-8") == orig_a
    assert backup_a.exists(), "pre-existing .env.ksm-backup must NOT be unlinked on rollback"


@pytest.mark.skipif(os.name == "nt", reason="POSIX exclusive backup race simulation")
def test_rewriter_rollback_preserves_backup_created_right_before_rewrite(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    file_a = project / ".env"
    orig_a = "DATABASE_PASSWORD=OriginalSecretRace123\n"  # pragma: allowlist secret
    file_a.write_text(orig_a, encoding="utf-8")
    backup_a = project / ".env.ksm-backup"
    assert not backup_a.exists()

    plan = build_plan(scan_file(file_a), project)
    plan_dir = tmp_path / "plan"
    save_plan(plan, plan_dir)
    plan_sha = load_rewrite_plan_sha256(plan_dir)

    real_exclusive = rewriter.write_text_exclusive
    real_atomic_write = rewriter.atomic_write_text
    real_apply_file_rewrites = rewriter._apply_file_rewrites
    returned_flags: list[bool] = []

    def _race_create_backup(path: Path, content: str, *, mode: int = 0o600) -> None:
        if Path(path) == backup_a and not backup_a.exists():
            backup_a.write_text("CONCURRENT_BACKUP=keep-me\n", encoding="utf-8")
        real_exclusive(path, content, mode=mode)

    def _record_apply_file_rewrites(*args: Any, **kwargs: Any) -> bool:
        created = real_apply_file_rewrites(*args, **kwargs)
        returned_flags.append(created)
        return created

    def _fail_on_extra(path: Path | str, content: str, **kwargs: Any) -> None:
        if Path(path).name == "ksm-env.sh":
            raise OSError("simulated mid-commit failure")
        real_atomic_write(path, content, **kwargs)

    monkeypatch.setattr(rewriter, "write_text_exclusive", _race_create_backup)
    monkeypatch.setattr(rewriter, "_apply_file_rewrites", _record_apply_file_rewrites)
    monkeypatch.setattr(rewriter, "atomic_write_text", _fail_on_extra)

    with pytest.raises(OSError, match="rolled back"):
        apply_plan(
            plan_dir,
            project_root=project,
            dry_run=False,
            backup=True,
            expected_plan_sha256=plan_sha,
        )

    assert returned_flags == [False]
    assert file_a.read_text(encoding="utf-8") == orig_a
    assert backup_a.exists(), (
        ".env.ksm-backup created right before _apply_file_rewrites must NOT be deleted on rollback"
    )


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink source test")
def test_rewriter_rejects_symlink_source_before_stat(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    env_file = project / ".env"
    env_file.write_text(
        "DATABASE_PASSWORD=supersecretpassword1\n",  # pragma: allowlist secret
        encoding="utf-8",
    )
    plan = build_plan(scan_file(env_file), project)
    plan_dir = tmp_path / "plan"
    save_plan(plan, plan_dir)
    plan_sha = load_rewrite_plan_sha256(plan_dir)

    real_os_lstat = os.lstat
    real_path_lstat = Path.lstat
    real_stat = Path.stat
    stat_called = False
    swap_active = False

    def _spy_stat(self: Path, *args: Any, **kwargs: Any) -> os.stat_result:
        nonlocal stat_called
        if self == env_file and kwargs.get("follow_symlinks", True):
            stat_called = True
        return real_stat(self, *args, **kwargs)

    def _symlink_stat(st: os.stat_result) -> os.stat_result:
        return os.stat_result(
            (
                stat.S_IFLNK | 0o777,
                st.st_ino,
                st.st_dev,
                st.st_nlink,
                st.st_uid,
                st.st_gid,
                0,
                0,
                0,
                0,
            )
        )

    def _fake_os_lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        st = real_os_lstat(path, *args, **kwargs)
        if swap_active and not isinstance(path, int) and Path(path) == env_file:
            return _symlink_stat(st)
        return st

    def _fake_path_lstat(self: Path, *args: Any, **kwargs: Any) -> os.stat_result:
        st = real_path_lstat(self, *args, **kwargs)
        if swap_active and self == env_file:
            return _symlink_stat(st)
        return st

    # 1. Symlink present at validation time is rejected before source.stat().
    monkeypatch.setattr(Path, "stat", _spy_stat)
    monkeypatch.setattr(os, "lstat", _fake_os_lstat)
    monkeypatch.setattr(Path, "lstat", _fake_path_lstat)
    swap_active = True
    with pytest.raises(ValueError, match="symlink or junction"):
        apply_plan(
            plan_dir,
            project_root=project,
            dry_run=False,
            backup=False,
            expected_plan_sha256=plan_sha,
        )
    assert stat_called is False, "source.stat() must not be called before symlink rejection"

    # 2. TOCTOU symlink swap right after plan reload is rejected by source.lstat() before source.stat().
    swap_active = False
    real_compare = rewriter.hmac.compare_digest

    def _swap_after_plan_reload(a: Any, b: Any) -> bool:
        nonlocal swap_active
        res = real_compare(a, b)
        swap_active = True
        return res

    monkeypatch.setattr(rewriter.hmac, "compare_digest", _swap_after_plan_reload)
    stat_called = False
    with pytest.raises(ValueError, match="symlink or junction"):
        apply_plan(
            plan_dir,
            project_root=project,
            dry_run=False,
            backup=False,
            expected_plan_sha256=plan_sha,
        )
    assert stat_called is False, "source.stat() must not be called on TOCTOU-swapped symlink"


# ── Native Windows Server 2022 holdouts ──────────────────────────────────────


def _icacls_exe() -> str:
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "icacls.exe")


def _inspect_windows_dacl(path: Path) -> tuple[bool, set[str]]:
    """Return ``(is_protected, allowing_sids)`` via native Win32 security APIs."""
    _canon, parent_handle, _st = _win_ntfs.open_dir_handle_no_follow(
        path.parent,
        label="test dacl inspect",
        create_missing=False,
        private=False,
        verify_existing_target=False,
    )
    try:
        file_handle = _win_ntfs._open_child_file_handle(
            parent_handle,
            path.name,
            desired_access=_win_ntfs._READ_CONTROL
            | _win_ntfs._FILE_READ_ATTRIBUTES
            | _win_ntfs._SYNCHRONIZE,
            share_access=_win_ntfs._FILE_SHARE_ALL,
            create_disposition=_win_ntfs._FILE_OPEN,
            label="test dacl inspect",
        )
        try:
            snap = _win_ntfs._read_handle_dacl_snapshot(file_handle, label="test dacl inspect")
            allowing = {sid for ace_type, sid in snap.aces if ace_type == 0 and sid}
            return snap.is_protected, allowing
        finally:
            _win_ntfs.close_handle(file_handle)
    finally:
        _win_ntfs.close_handle(parent_handle)


def _setup_broad_dir_and_protected_env(tmp_path: Path, body: str) -> tuple[Path, Path]:
    project = tmp_path / "shared-project"
    project.mkdir()
    icacls = _icacls_exe()
    grant_dir = subprocess.run(  # noqa: S603
        [icacls, str(project), "/grant", f"*{_USERS_SID}:(OI)(CI)(R)"],
        capture_output=True,
        check=False,
    )
    assert grant_dir.returncode == 0, grant_dir.stderr

    env_file = project / ".env"
    env_file.write_text(body, encoding="utf-8")
    owner_sid = _win_ntfs._current_user_sid_string()
    protect_file = subprocess.run(  # noqa: S603
        [icacls, str(env_file), "/inheritance:r", "/grant:r", f"*{owner_sid}:(F)"],
        capture_output=True,
        check=False,
    )
    assert protect_file.returncode == 0, protect_file.stderr

    is_protected, allowing = _inspect_windows_dacl(env_file)
    assert is_protected is True
    assert _USERS_SID not in allowing
    assert _EVERYONE_SID not in allowing
    return project, env_file


@windows_only
def test_windows_atomic_write_text_preserves_protected_dacl_with_0666_mode(
    tmp_path: Path,
) -> None:
    project, env_file = _setup_broad_dir_and_protected_env(
        tmp_path,
        "SECRET_ONE=initial_value_123456\n",  # pragma: allowlist secret
    )
    reported_mode = stat.S_IMODE(env_file.stat().st_mode)
    path_guard.atomic_write_text(
        env_file,
        "SECRET_ONE=updated_value_123456\n",  # pragma: allowlist secret
        mode=reported_mode,
        root=project,
    )
    is_protected, allowing = _inspect_windows_dacl(env_file)
    assert is_protected is True
    assert _USERS_SID not in allowing
    assert _EVERYONE_SID not in allowing


@windows_only
def test_windows_migrate_plan_apply_preserves_protected_env_dacl(tmp_path: Path) -> None:
    project, env_file = _setup_broad_dir_and_protected_env(
        tmp_path,
        "DATABASE_PASSWORD=synthetic_db_secret_987654\n"  # pragma: allowlist secret
        "UNRELATED_PRIVATE_MARKER=synthetic_remaining_secret_456789\n",  # pragma: allowlist secret
    )
    candidates = scan_file(env_file)
    assert candidates
    plan = build_plan(candidates, project)
    plan_dir = tmp_path / "plan"
    save_plan(plan, plan_dir)
    plan_data = json.loads((plan_dir / "rewrite-plan.json").read_text(encoding="utf-8"))
    assert plan_data["file_plans"]
    plan_sha = load_rewrite_plan_sha256(plan_dir)

    apply_plan(
        plan_dir,
        project_root=project,
        dry_run=False,
        backup=False,
        expected_plan_sha256=plan_sha,
    )

    is_protected, allowing = _inspect_windows_dacl(env_file)
    assert is_protected is True
    assert _USERS_SID not in allowing
    assert _EVERYONE_SID not in allowing
    assert "synthetic_remaining_secret_456789" in env_file.read_text(encoding="utf-8")


@windows_only
def test_windows_migrate_rollback_restores_protected_env_dacl(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    original_body = (
        "DATABASE_PASSWORD=synthetic_db_secret_987654\n"  # pragma: allowlist secret
        "UNRELATED_PRIVATE_MARKER=synthetic_remaining_secret_456789\n"  # pragma: allowlist secret
    )
    project, env_file = _setup_broad_dir_and_protected_env(tmp_path, original_body)

    candidates = scan_file(env_file)
    plan = build_plan(candidates, project)
    plan_dir = tmp_path / "plan"
    save_plan(plan, plan_dir)
    # Use a relative source_file so it stays valid when os.name is simulated as "nt" on POSIX.
    plan_json_path = plan_dir / "rewrite-plan.json"
    plan_data = json.loads(plan_json_path.read_text(encoding="utf-8"))
    for fp in plan_data["file_plans"]:
        fp["source_file"] = Path(fp["source_file"]).name
    plan_json_path.write_text(json.dumps(plan_data), encoding="utf-8")
    plan_sha = load_rewrite_plan_sha256(plan_dir)

    real_atomic_write = rewriter.atomic_write_text

    def _fail_on_extra(path: Path | str, content: str, **kwargs: Any) -> None:
        if Path(path).name == "ksm-env.sh":
            raise OSError("simulated mid-commit extra file write failure")
        real_atomic_write(path, content, **kwargs)

    monkeypatch.setattr(rewriter, "atomic_write_text", _fail_on_extra)

    with pytest.raises(OSError, match="rolled back"):
        apply_plan(
            plan_dir,
            project_root=project,
            dry_run=False,
            backup=False,
            expected_plan_sha256=plan_sha,
        )

    assert env_file.read_text(encoding="utf-8") == original_body
    is_protected, allowing = _inspect_windows_dacl(env_file)
    assert is_protected is True
    assert _USERS_SID not in allowing
    assert _EVERYONE_SID not in allowing
