#!/usr/bin/env python3
"""Local dependency CVE auditing/mitigation and CI bundle validation.

Used by:
- Local developer workflow (`task cve-audit` / `task cve-mitigate` in ``Taskfile.yml``):
  CVE screening in production runs separately on Manifest Cyber, so ``pip-audit``
  is intentionally kept strictly local and never executed on GitHub Actions runners.
- ``.github/workflows/commander-bump.yml`` (``validate-commander-bump``):
  validates the unprivileged ``prepare`` job's allowlisted file bundle in the
  privileged ``publish`` job before GraphQL commit creation.
"""

from __future__ import annotations

import argparse
import base64
import collections
import ctypes
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name as _canonicalize_name
from packaging.version import InvalidVersion, Version

_SAFE_SUBPROCESS_ENV_KEYS: frozenset[str] = frozenset(
    {
        "APPDATA",
        "COMSPEC",
        "HOME",
        "HOMEDRIVE",
        "HOMEPATH",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "LOCALAPPDATA",
        "LOGNAME",
        "PATHEXT",
        "SYSTEMROOT",
        "TEMP",
        "TERM",
        "TMP",
        "TMPDIR",
        "TZ",
        "USER",
        "USERPROFILE",
        "WINDIR",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
    }
)
_TRUSTED_SYSTEM_PATH_DIRS_POSIX: tuple[str, ...] = (
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
    "/usr/local/bin",
    "/opt/homebrew/bin",
    "/home/linuxbrew/.linuxbrew/bin",
)
_DARWIN_TRUSTED_PREFIXES: tuple[Path, ...] = (
    Path("/opt/homebrew"),
    Path("/usr/local"),
    Path("/Library/Frameworks/Python.framework"),
)
_DARWIN_ADMIN_GIDS: frozenset[int] = frozenset({0, 80})
_MAX_SYMLINK_HOPS = 40
_SAFE_TOOL_EXTRA_ENV_KEYS: frozenset[str] = frozenset(
    {
        "CARGO_HOME",
        "CURL_CA_BUNDLE",
        "PIP_CACHE_DIR",
        "PIP_INDEX_URL",
        "REQUESTS_CA_BUNDLE",
        "SSL_CERT_DIR",
        "SSL_CERT_FILE",
        "UV_CACHE_DIR",
        "UV_INDEX_URL",
        "UV_NO_SYNC",
        "VIRTUAL_ENV",
    }
)


def _euid() -> int | None:
    if hasattr(os, "geteuid"):
        return os.geteuid()
    if hasattr(os, "getuid"):
        return os.getuid()
    return None


def _is_mode_writable_untrusted(path: str, st: os.stat_result) -> bool:
    if st.st_mode & 0o002:
        return True
    if st.st_mode & 0o020:
        if sys.platform == "darwin" and st.st_gid in _DARWIN_ADMIN_GIDS:
            cand = Path(os.path.abspath(path))
            if any(cand == p or cand.is_relative_to(p) for p in _DARWIN_TRUSTED_PREFIXES):
                return False
        return True
    return False


def _is_trusted_dir(raw_dir: str, *, allowed_owners: set[int]) -> bool:
    if not os.path.isabs(raw_dir):
        return False
    abs_dir = os.path.abspath(raw_dir)
    try:
        lst = os.lstat(abs_dir)
    except OSError:
        return False
    if not stat.S_ISDIR(lst.st_mode) or stat.S_ISLNK(lst.st_mode):
        return False
    try:
        if os.path.normcase(os.path.realpath(abs_dir)) != os.path.normcase(abs_dir):
            return False
    except OSError:
        return False
    return lst.st_uid in allowed_owners and not _is_mode_writable_untrusted(abs_dir, lst)


def _query_win32_system_dir(func: object) -> str | None:
    """Query a Win32 directory API safely; fail closed on errors or invalid paths."""
    if not callable(func):
        return None
    try:
        func.argtypes = [ctypes.c_wchar_p, ctypes.c_uint]  # type: ignore[attr-defined]
        func.restype = ctypes.c_uint  # type: ignore[attr-defined]
    except (AttributeError, TypeError):
        pass
    bufsize = 260
    for _ in range(2):
        buf = ctypes.create_unicode_buffer(bufsize)
        try:
            length = int(func(buf, bufsize))
        except (OSError, TypeError, ValueError):
            return None
        if length <= 0:
            return None
        if length < bufsize:
            raw = buf.value
            if not raw or "\x00" in raw or raw.startswith(("\\\\", "//")) or not os.path.isabs(raw):
                return None
            return raw
        if length > 32768:
            return None
        bufsize = length + 1
    return None


def _windows_os_system_dirs() -> tuple[str, ...]:
    """Return existing, non-symlink/non-reparse Windows system dirs via Win32 OS APIs."""
    windll = getattr(ctypes, "windll", None)
    kernel32 = getattr(windll, "kernel32", None) if windll is not None else None
    if kernel32 is None:
        return ()
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    dirs: list[str] = []
    seen: set[str] = set()
    for api_name in ("GetSystemDirectoryW", "GetWindowsDirectoryW"):
        raw = _query_win32_system_dir(getattr(kernel32, api_name, None))
        if not raw:
            continue
        abs_dir = os.path.abspath(raw)
        norm = os.path.normcase(abs_dir)
        if norm in seen:
            continue
        try:
            lst = os.lstat(abs_dir)
        except OSError:
            continue
        if not stat.S_ISDIR(lst.st_mode) or stat.S_ISLNK(lst.st_mode):
            continue
        if int(getattr(lst, "st_file_attributes", 0) or 0) & reparse_flag:
            continue
        try:
            if os.path.normcase(os.path.realpath(abs_dir)) != norm:
                continue
        except OSError:
            continue
        seen.add(norm)
        dirs.append(abs_dir)
    return tuple(dirs)


def _trusted_system_path_dirs() -> tuple[str, ...]:
    if os.name == "nt":
        return _windows_os_system_dirs()
    euid = _euid()
    if euid is None:
        return ()
    allowed = {0, euid}
    dirs: list[str] = []
    seen: set[str] = set()
    for raw_dir in _TRUSTED_SYSTEM_PATH_DIRS_POSIX:
        abs_dir = os.path.abspath(raw_dir)
        norm = os.path.normcase(abs_dir)
        if norm not in seen and _is_trusted_dir(abs_dir, allowed_owners=allowed):
            seen.add(norm)
            dirs.append(abs_dir)
    return tuple(dirs)


def _trusted_system_path() -> str:
    return os.pathsep.join(_trusted_system_path_dirs())


def _passwd_user_local_bin() -> str | None:
    """Return passwd-DB ``~/.local/bin`` (never ambient ``HOME``) if it passes trust checks."""
    if os.name != "posix":
        return None
    euid = _euid()
    if euid is None:
        return None
    try:
        import pwd

        pw_dir = pwd.getpwuid(euid).pw_dir
    except (ImportError, KeyError, OSError):
        return None
    if not pw_dir or not os.path.isabs(pw_dir):
        return None
    cand = os.path.join(pw_dir, ".local", "bin")
    return os.path.abspath(cand) if _is_trusted_dir(cand, allowed_owners={0, euid}) else None


def _collect_temp_roots() -> tuple[str, ...]:
    roots: list[str] = []
    for raw in ("/tmp", "/var/tmp", "/private/tmp", tempfile.gettempdir()):  # nosec B108
        if raw and os.path.isabs(raw):
            for variant in (os.path.abspath(raw), os.path.realpath(raw)):
                if variant not in roots and os.path.dirname(variant) != variant:
                    roots.append(variant)
    return tuple(roots)


_WIN_FILE_ATTRIBUTE_DIRECTORY = 0x00000010
_WIN_FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
_WIN_FILE_SHARE_ALL = 0x00000007
_WIN_OPEN_EXISTING = 3
_WIN_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_WIN_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_WIN_SE_FILE_OBJECT = 1
_WIN_OWNER_SECURITY_INFORMATION = 0x00000001
_WIN_DACL_SECURITY_INFORMATION = 0x00000004
_WIN_ACL_SIZE_INFORMATION_CLASS = 2
_WIN_ACCESS_ALLOWED_ACE_TYPE = 0x00
_WIN_ACCESS_DENIED_ACE_TYPE = 0x01
_WIN_INHERIT_ONLY_ACE = 0x08
_WIN_FILE_WRITE_DATA = 0x00000002
_WIN_FILE_APPEND_DATA = 0x00000004
_WIN_FILE_WRITE_EA = 0x00000010
_WIN_FILE_DELETE_CHILD = 0x00000040
_WIN_FILE_WRITE_ATTRIBUTES = 0x00000100
_WIN_DELETE = 0x00010000
_WIN_READ_CONTROL = 0x00020000
_WIN_WRITE_DAC = 0x00040000
_WIN_WRITE_OWNER = 0x00080000
_WIN_GENERIC_ALL = 0x10000000
_WIN_GENERIC_EXECUTE = 0x20000000
_WIN_GENERIC_WRITE = 0x40000000
_WIN_GENERIC_READ = 0x80000000
_WIN_GENERIC_BITS = _WIN_GENERIC_ALL | _WIN_GENERIC_EXECUTE | _WIN_GENERIC_WRITE | _WIN_GENERIC_READ
_WIN_FILE_GENERIC_WRITE_BITS = (
    _WIN_FILE_WRITE_DATA | _WIN_FILE_APPEND_DATA | _WIN_FILE_WRITE_EA | _WIN_FILE_WRITE_ATTRIBUTES
)
_WIN_FILE_ALL_ACCESS_BITS = (
    _WIN_FILE_GENERIC_WRITE_BITS
    | _WIN_FILE_DELETE_CHILD
    | _WIN_DELETE
    | _WIN_WRITE_DAC
    | _WIN_WRITE_OWNER
    | _WIN_READ_CONTROL
)
_WIN_FORBIDDEN_FILE_MASK = (
    _WIN_FILE_WRITE_DATA
    | _WIN_FILE_APPEND_DATA
    | _WIN_FILE_WRITE_EA
    | _WIN_FILE_DELETE_CHILD
    | _WIN_FILE_WRITE_ATTRIBUTES
    | _WIN_DELETE
    | _WIN_WRITE_DAC
    | _WIN_WRITE_OWNER
)
_WIN_FORBIDDEN_PARENT_MASK = (
    _WIN_FILE_WRITE_DATA
    | _WIN_FILE_APPEND_DATA
    | _WIN_FILE_DELETE_CHILD
    | _WIN_DELETE
    | _WIN_WRITE_DAC
    | _WIN_WRITE_OWNER
)
_WIN_FORBIDDEN_ANCESTOR_MASK = (
    _WIN_FILE_WRITE_DATA | _WIN_FILE_DELETE_CHILD | _WIN_DELETE | _WIN_WRITE_DAC | _WIN_WRITE_OWNER
)
_WIN_TOKEN_QUERY = 0x0008
_WIN_TOKEN_USER_CLASS = 1
_WIN_SID_RE = re.compile(r"S-1-\d+(?:-\d+)+")
_WIN_OWNER_RIGHTS_SID = "S-1-3-4"
_WIN_TRUSTED_SYSTEM_SIDS: frozenset[str] = frozenset(
    {
        "S-1-5-18",  # NT AUTHORITY\SYSTEM
        "S-1-5-32-544",  # BUILTIN\Administrators
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",  # TrustedInstaller
    }
)
_WIN_BROAD_SIDS: frozenset[str] = frozenset(
    {
        "S-1-1-0",
        "S-1-3-0",
        "S-1-3-1",
        "S-1-3-4",
        "S-1-5-2",
        "S-1-5-3",
        "S-1-5-4",
        "S-1-5-6",
        "S-1-5-7",
        "S-1-5-11",
        "S-1-5-13",
        "S-1-5-14",
        "S-1-5-15",
        "S-1-5-32-545",
        "S-1-5-32-546",
        "S-1-5-32-547",
        "S-1-15-2-1",
        "S-1-15-2-2",
    }
)
_WIN_EVERYONE_MEMBER_SIDS: frozenset[str] = frozenset(
    {"S-1-5-4", "S-1-5-11", "S-1-5-32-545", "S-1-5-32-546", "S-1-5-32-547"}
)


def _win_normalize_sid(raw_sid: str) -> str:
    return raw_sid.strip().upper()


def _win_is_broad_domain_sid(sid: str) -> bool:
    norm = _win_normalize_sid(sid)
    return norm.startswith("S-1-5-21-") and norm.endswith(("-513", "-514", "-515"))


def _win_is_domain_users_sid(sid: str) -> bool:
    norm = _win_normalize_sid(sid)
    return norm.startswith("S-1-5-21-") and norm.endswith("-513")


def _win_validate_current_user_sid(raw_sid: str) -> str | None:
    if not isinstance(raw_sid, str):
        return None
    sid = _win_normalize_sid(raw_sid)
    if (
        not sid
        or not _WIN_SID_RE.fullmatch(sid)
        or sid in _WIN_BROAD_SIDS
        or _win_is_broad_domain_sid(sid)
        or sid.startswith("S-1-15-")
    ):
        return None
    return sid


def _win_expand_access_mask(mask: int) -> int:
    expanded = mask & ~_WIN_GENERIC_BITS
    if mask & _WIN_GENERIC_ALL:
        expanded |= _WIN_FILE_ALL_ACCESS_BITS
    if mask & _WIN_GENERIC_WRITE:
        expanded |= _WIN_FILE_GENERIC_WRITE_BITS
    return expanded


def _win_forbidden_mask_for_role(role: str) -> int:
    if role == "file":
        return _WIN_FORBIDDEN_FILE_MASK
    if role == "parent":
        return _WIN_FORBIDDEN_PARENT_MASK
    if role in {"ancestor", "root_ancestor"}:
        return _WIN_FORBIDDEN_ANCESTOR_MASK
    raise ValueError(f"Unknown Windows trust role: {role!r}")


def _evaluate_windows_dacl(
    aces: list[tuple[int, int, int, str]] | None,
    *,
    owner_sid: str | None,
    current_user_sid: str | None,
    role: str,
) -> bool:
    """Return True only if owner is trusted and no untrusted SID holds forbidden rights."""
    validated_user = _win_validate_current_user_sid(current_user_sid or "")
    if validated_user is None:
        return False
    trusted_sids = _WIN_TRUSTED_SYSTEM_SIDS | {validated_user}
    if not owner_sid or not owner_sid.strip():
        return False
    owner_norm = _win_normalize_sid(owner_sid)
    if owner_norm not in trusted_sids:
        return False
    if aces is None or not aces:
        return False
    forbidden_mask = _win_forbidden_mask_for_role(role)
    active_aces: list[tuple[int, int, str]] = []
    untrusted_sids: list[str] = []
    seen_untrusted: set[str] = set()
    for ace_type, ace_flags, access_mask, raw_sid in aces:
        if ace_flags & _WIN_INHERIT_ONLY_ACE:
            continue
        if ace_type not in (_WIN_ACCESS_ALLOWED_ACE_TYPE, _WIN_ACCESS_DENIED_ACE_TYPE):
            return False
        if not raw_sid or not raw_sid.strip():
            return False
        ace_sid = _win_normalize_sid(raw_sid)
        # OWNER RIGHTS (S-1-3-4) applies only to the object owner verified above.
        if ace_sid == _WIN_OWNER_RIGHTS_SID:
            continue
        active_aces.append((ace_type, access_mask, ace_sid))
        if ace_sid not in trusted_sids and ace_sid not in seen_untrusted:
            seen_untrusted.add(ace_sid)
            untrusted_sids.append(ace_sid)

    for sid in untrusted_sids:
        deny_sids = (
            {sid, "S-1-1-0"}
            if (sid in _WIN_EVERYONE_MEMBER_SIDS or _win_is_domain_users_sid(sid))
            else {sid}
        )
        granted = 0
        denied = 0
        for ace_type, access_mask, ace_sid in active_aces:
            concrete = _win_expand_access_mask(access_mask)
            if ace_type == _WIN_ACCESS_DENIED_ACE_TYPE:
                if ace_sid in deny_sids:
                    denied |= concrete & ~granted
            elif ace_sid == sid:
                granted |= concrete & ~denied
        if granted & forbidden_mask:
            return False
    return True


def _win_normalize_local_path(raw_target: str) -> str | None:
    slash_norm = raw_target.replace("/", "\\")
    lowered = slash_norm.lower()
    if lowered.startswith("\\\\?\\") or lowered.startswith("\\??\\"):
        rest = raw_target[4:]
        if (
            len(rest) >= 2
            and rest[0].isascii()
            and rest[0].isalpha()
            and rest[1] == ":"
            and (len(rest) == 2 or rest[2] in ("\\", "/"))
        ):
            return rest
        return None
    if lowered.startswith("\\\\") or lowered.startswith("\\device\\"):
        return None
    return raw_target


def _win_has_trusted_dacl(path: Path, *, treat_drive_root_as_ancestor: bool = False) -> bool:
    """Fail-closed Win32 SID/DACL and reparse-point check for an executable and its ancestors."""
    if os.name != "nt":
        return False
    try:
        import ctypes.wintypes as wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined]
    except (ImportError, OSError, AttributeError):
        return False

    class _SidAndAttributes(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class _TokenUser(ctypes.Structure):
        _fields_ = [("User", _SidAndAttributes)]

    class _AclSizeInformation(ctypes.Structure):
        _fields_ = [
            ("AceCount", wintypes.DWORD),
            ("AclBytesInUse", wintypes.DWORD),
            ("AclBytesFree", wintypes.DWORD),
        ]

    class _AceHeader(ctypes.Structure):
        _fields_ = [
            ("AceType", ctypes.c_ubyte),
            ("AceFlags", ctypes.c_ubyte),
            ("AceSize", wintypes.WORD),
        ]

    class _FileTime(ctypes.Structure):
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    class _ByHandleFileInformation(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", _FileTime),
            ("ftLastAccessTime", _FileTime),
            ("ftLastWriteTime", _FileTime),
            ("dwVolumeSerialNumber", wintypes.DWORD),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("nNumberOfLinks", wintypes.DWORD),
            ("nFileIndexHigh", wintypes.DWORD),
            ("nFileIndexLow", wintypes.DWORD),
        ]

    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_ByHandleFileInformation),
    ]
    kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL

    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.GetSecurityInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetSecurityInfo.restype = wintypes.DWORD
    advapi32.IsValidAcl.argtypes = [ctypes.c_void_p]
    advapi32.IsValidAcl.restype = wintypes.BOOL
    advapi32.IsValidSid.argtypes = [ctypes.c_void_p]
    advapi32.IsValidSid.restype = wintypes.BOOL
    advapi32.GetAclInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_int,
    ]
    advapi32.GetAclInformation.restype = wintypes.BOOL
    advapi32.GetAce.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetAce.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    def _sid_to_str(sid_ptr: ctypes.c_void_p) -> str | None:
        if not sid_ptr.value or not advapi32.IsValidSid(sid_ptr):
            return None
        str_ptr = ctypes.c_void_p()
        if not advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(str_ptr)) or not str_ptr.value:
            return None
        try:
            return ctypes.wstring_at(str_ptr.value)
        finally:
            kernel32.LocalFree(str_ptr)

    token = wintypes.HANDLE()
    if (
        not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(), _WIN_TOKEN_QUERY, ctypes.byref(token)
        )
        or not token.value
    ):
        return False
    try:
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(token, _WIN_TOKEN_USER_CLASS, None, 0, ctypes.byref(needed))
        if needed.value < ctypes.sizeof(_TokenUser):
            return False
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(
            token, _WIN_TOKEN_USER_CLASS, buf, needed.value, ctypes.byref(needed)
        ):
            return False
        token_user = _TokenUser.from_buffer(buf)
        raw_user_sid = _sid_to_str(ctypes.c_void_p(token_user.User.Sid))
    finally:
        kernel32.CloseHandle(token)

    current_user_sid = _win_validate_current_user_sid(raw_user_sid or "")
    if current_user_sid is None:
        return False

    invalid_handle = ctypes.c_void_p(-1).value
    open_flags = _WIN_FILE_FLAG_BACKUP_SEMANTICS | _WIN_FILE_FLAG_OPEN_REPARSE_POINT

    def _check_one(target: str, role: str) -> bool:
        handle = kernel32.CreateFileW(
            target,
            _WIN_READ_CONTROL,
            _WIN_FILE_SHARE_ALL,
            None,
            _WIN_OPEN_EXISTING,
            open_flags,
            None,
        )
        if not handle or handle == invalid_handle:
            return False
        p_sd = ctypes.c_void_p()
        try:
            info = _ByHandleFileInformation()
            if not kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
                return False
            attrs = int(info.dwFileAttributes)
            if attrs & _WIN_FILE_ATTRIBUTE_REPARSE_POINT:
                return False
            is_dir = bool(attrs & _WIN_FILE_ATTRIBUTE_DIRECTORY)
            if role == "file" and is_dir:
                return False
            if role != "file" and not is_dir:
                return False
            p_owner = ctypes.c_void_p()
            p_dacl = ctypes.c_void_p()
            status = int(
                advapi32.GetSecurityInfo(
                    handle,
                    _WIN_SE_FILE_OBJECT,
                    _WIN_OWNER_SECURITY_INFORMATION | _WIN_DACL_SECURITY_INFORMATION,
                    ctypes.byref(p_owner),
                    None,
                    ctypes.byref(p_dacl),
                    None,
                    ctypes.byref(p_sd),
                )
            )
            if status != 0 or not p_sd.value:
                return False
            owner_sid = _sid_to_str(p_owner)
            if owner_sid is None or not p_dacl.value or not advapi32.IsValidAcl(p_dacl):
                return False
            acl_info = _AclSizeInformation()
            if not advapi32.GetAclInformation(
                p_dacl,
                ctypes.byref(acl_info),
                ctypes.sizeof(acl_info),
                _WIN_ACL_SIZE_INFORMATION_CLASS,
            ):
                return False
            aces: list[tuple[int, int, int, str]] = []
            for idx in range(acl_info.AceCount):
                p_ace = ctypes.c_void_p()
                if not advapi32.GetAce(p_dacl, idx, ctypes.byref(p_ace)) or not p_ace.value:
                    return False
                hdr = _AceHeader.from_address(p_ace.value)
                if hdr.AceSize < ctypes.sizeof(_AceHeader) or hdr.AceSize > acl_info.AclBytesInUse:
                    return False
                ace_type = int(hdr.AceType)
                ace_flags = int(hdr.AceFlags)
                if ace_type in (_WIN_ACCESS_ALLOWED_ACE_TYPE, _WIN_ACCESS_DENIED_ACE_TYPE):
                    if hdr.AceSize < 16:
                        return False
                    mask = int(wintypes.DWORD.from_address(p_ace.value + 4).value)
                    sid_str = _sid_to_str(ctypes.c_void_p(p_ace.value + 8))
                    if sid_str is None:
                        return False
                    aces.append((ace_type, ace_flags, mask, sid_str))
                else:
                    aces.append((ace_type, ace_flags, 0, ""))
            return _evaluate_windows_dacl(
                aces,
                owner_sid=owner_sid,
                current_user_sid=current_user_sid,
                role=role,
            )
        finally:
            if p_sd.value:
                kernel32.LocalFree(p_sd)
            kernel32.CloseHandle(handle)

    checked: dict[str, int] = {}
    for raw_cand in (os.path.abspath(path), os.path.realpath(path)):
        clean = _win_normalize_local_path(raw_cand)
        if not clean:
            return False
        norm = os.path.normcase(clean)
        if checked.get(norm, 0) < 3:
            if not _check_one(clean, "file"):
                return False
            checked[norm] = 3
        cur = os.path.dirname(clean)
        is_immediate_parent = True
        while cur:
            cur_clean = _win_normalize_local_path(cur)
            if not cur_clean:
                return False
            parent = os.path.dirname(cur_clean)
            is_root = parent == cur_clean
            if is_root and treat_drive_root_as_ancestor:
                role, rank = "root_ancestor", 1
            elif is_immediate_parent:
                role, rank = "parent", 2
            elif is_root:
                role, rank = "root_ancestor", 1
            else:
                role, rank = "ancestor", 1
            is_immediate_parent = False
            cnorm = os.path.normcase(cur_clean)
            if checked.get(cnorm, 0) < rank:
                if not _check_one(cur_clean, role):
                    return False
                checked[cnorm] = rank
            if is_root:
                break
            cur = parent
    return True


def _check_trusted_file_and_ancestors(name: str, candidate: str) -> str:
    """Validate regular executable, symlink chain, owner, non-writability, and non-temp path."""
    abs_cand = os.path.abspath(candidate)
    if not os.path.isfile(abs_cand) or not os.access(abs_cand, os.X_OK):
        raise FileNotFoundError(f"Executable not found or not executable: {name!r}")
    euid = _euid()
    if euid is None and os.name != "nt":
        raise FileNotFoundError(f"Executable {name!r} trust could not be verified")
    temp_roots = _collect_temp_roots()
    if euid is None:
        candidate_norms = tuple(
            dict.fromkeys(os.path.normcase(p) for p in (abs_cand, os.path.realpath(abs_cand)))
        )
        for cand_norm in candidate_norms:
            for troot in temp_roots:
                troot_norm = os.path.normcase(troot)
                try:
                    if os.path.commonpath([cand_norm, troot_norm]) == troot_norm:
                        raise FileNotFoundError(f"Executable {name!r} resides in temp dir: {troot}")
                except ValueError:
                    continue
        if not _win_has_trusted_dacl(Path(abs_cand)):
            raise FileNotFoundError(f"Executable {name!r} failed Windows DACL trust check")
        return abs_cand
    if euid is not None:
        allowed_owners = {0, euid}
        pending = [abs_cand]
        seen: set[str] = set()
        checked_dirs: set[str] = set()
        hops = 0
        while pending:
            cur = os.path.abspath(pending.pop(0))
            norm = os.path.normcase(cur)
            if norm in seen:
                continue
            seen.add(norm)
            for troot in temp_roots:
                try:
                    if os.path.commonpath([norm, os.path.normcase(troot)]) == os.path.normcase(
                        troot
                    ):
                        raise FileNotFoundError(f"Executable {name!r} resides in temp dir: {troot}")
                except ValueError:
                    continue
            try:
                lst = os.lstat(cur)
                fst = os.stat(cur) if stat.S_ISLNK(lst.st_mode) else lst
            except OSError as exc:
                raise FileNotFoundError(f"Executable {name!r} cannot be inspected: {cur}") from exc
            if lst.st_uid not in allowed_owners or fst.st_uid not in allowed_owners:
                raise FileNotFoundError(f"Executable {name!r} has untrusted owner: {cur}")
            if not stat.S_ISREG(fst.st_mode) or not os.access(cur, os.X_OK):
                raise FileNotFoundError(f"Executable {name!r} is not a regular executable: {cur}")
            target = os.path.realpath(cur) if stat.S_ISLNK(lst.st_mode) else cur
            if _is_mode_writable_untrusted(target, fst):
                raise FileNotFoundError(f"Executable {name!r} is group/world-writable: {cur}")
            d = os.path.dirname(cur)
            while d:
                dn = os.path.normcase(d)
                if dn not in checked_dirs:
                    checked_dirs.add(dn)
                    try:
                        dst = os.stat(d)
                    except OSError as exc:
                        raise FileNotFoundError(
                            f"Executable {name!r} ancestor dir cannot be inspected: {d}"
                        ) from exc
                    if dst.st_uid not in allowed_owners or _is_mode_writable_untrusted(d, dst):
                        raise FileNotFoundError(
                            f"Executable {name!r} has untrusted ancestor dir: {d}"
                        )
                parent = os.path.dirname(d)
                if parent == d:
                    break
                d = parent
            if stat.S_ISLNK(lst.st_mode):
                hops += 1
                if hops > _MAX_SYMLINK_HOPS:
                    raise FileNotFoundError(f"Executable {name!r} symlink chain too deep")
                link_target = os.readlink(cur)
                nxt = (
                    os.path.abspath(link_target)
                    if os.path.isabs(link_target)
                    else os.path.abspath(os.path.join(os.path.dirname(cur), link_target))
                )
                pending.append(nxt)
    return abs_cand


def _resolve_trusted_executable(
    name: str,
    *,
    allow_explicit_abs: bool = False,
    allow_user_local_bin: bool = False,
) -> str:
    """Resolve *name* strictly from fixed trusted directories (never ambient ``PATH``)."""
    if (
        not isinstance(name, str)
        or not name.strip()
        or any(c in name for c in ("\x00", "\n", "\r"))
    ):
        raise ValueError("Executable name must be a non-empty string without control bytes")
    if name.startswith("-"):
        raise ValueError(f"Executable name must not start with '-': {name!r}")
    has_sep = os.sep in name or (bool(os.altsep) and os.altsep in name)
    if has_sep:
        if not allow_explicit_abs or not os.path.isabs(name):
            raise ValueError(f"Refusing non-allowlisted executable path: {name!r}")
        return _check_trusted_file_and_ancestors(name, name)
    if name in {".", ".."} or ":" in name:
        raise ValueError(f"Invalid bare executable name: {name!r}")
    search_dirs = list(_trusted_system_path_dirs())
    if allow_user_local_bin:
        local_bin = _passwd_user_local_bin()
        if local_bin and local_bin not in search_dirs:
            search_dirs.append(local_bin)
    if not search_dirs:
        raise FileNotFoundError(f"Executable {name!r} not found: no trusted PATH directories")
    found = shutil.which(name, path=os.pathsep.join(search_dirs))
    if not found:
        raise FileNotFoundError(f"Executable {name!r} not found in trusted directories")
    return _check_trusted_file_and_ancestors(name, found)


def _scrubbed_subprocess_env(*, allow_tool_env: bool = False) -> dict[str, str]:
    """Build an allowlisted subprocess environment free of ambient loader/secret/PATH vars."""
    allowed = (
        _SAFE_SUBPROCESS_ENV_KEYS | _SAFE_TOOL_EXTRA_ENV_KEYS
        if allow_tool_env
        else _SAFE_SUBPROCESS_ENV_KEYS
    )
    env = {key: os.environ[key] for key in allowed if key in os.environ}
    safe_path = _trusted_system_path()
    if safe_path:
        env["PATH"] = safe_path
    return env


def _atomic_write_text(path: Path, content: str, *, mode: int | None = None) -> None:
    """Atomically write UTF-8 text to *path*, refusing symlink or non-regular targets."""
    if path.is_symlink():
        raise ValueError(f"refusing to write symlink target: {path}")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        st = None
    if st is not None and not stat.S_ISREG(st.st_mode):
        raise ValueError(f"refusing to overwrite non-regular target: {path}")
    write_mode = (
        mode
        if mode is not None
        else (stat.S_IMODE(st.st_mode) & 0o644 if st is not None else 0o644)
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        if os.name == "posix" and hasattr(os, "fchmod"):
            os.fchmod(fd, write_mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _append_text_atomic(path: Path, content: str, *, mode: int = 0o600) -> None:
    """Append UTF-8 text via atomic replace, refusing symlink or non-regular targets."""
    if path.is_symlink():
        raise ValueError(f"refusing to append to symlink target: {path}")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        existing = ""
    else:
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing to append to non-regular target: {path}")
        existing = path.read_text(encoding="utf-8")
    _atomic_write_text(path, existing + content, mode=mode)


def _run_git_head_sha(repo_root: Path) -> str:
    git_bin = _resolve_trusted_executable("git")
    return subprocess.run(
        [git_bin, "rev-parse", "HEAD"],
        cwd=str(repo_root),
        env=_scrubbed_subprocess_env(),
        shell=False,
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    ).stdout.strip()


def canonicalize_name(name: str) -> str:
    return str(_canonicalize_name(name))


WORKSPACE_SOURCES: dict[str, dict[str, str]] = {
    "keeper-manifest": {"editable": "."},
    "keeper-manifest-mcp-server": {"editable": "src/keeper-manifest-mcp-server"},
    "keeper-manifest-drift-watch": {"editable": "src/keeper-manifest-drift-watch"},
}
ALLOWED_PYPI_SOURCE: dict[str, str] = {"registry": "https://pypi.org/simple"}
EXACT_PIN_PACKAGES: frozenset[str] = frozenset({"keepercommander"})

CVE_MITIGATION_ALLOWLIST: frozenset[str] = frozenset(
    {
        "pyproject.toml",
        "uv.lock",
        "examples/deploy/requirements-pinned.txt",
    }
)
COMMANDER_BUMP_ALLOWLIST: frozenset[str] = frozenset(
    {
        ".commander-pin",
        "pyproject.toml",
        "examples/deploy/requirements-pinned.txt",
        "mkdocs.yml",
        "docs/documentation-index.md",
        "docs/capabilities/COMMANDER.md",
        "docs/capabilities/COMPATIBILITY.md",
        "uv.lock",
        ".internal/capability-snapshot.json",
        "docs/capabilities/CAPABILITY_MATRIX.md",
    }
)
COMMANDER_PIN_DOC_FILES: tuple[str, ...] = (
    "examples/deploy/requirements-pinned.txt",
    "mkdocs.yml",
    "docs/documentation-index.md",
    "docs/capabilities/COMMANDER.md",
    "docs/capabilities/COMPATIBILITY.md",
)

PACKAGE_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$")
VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+!_-]{0,63}$")
SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
ADVISORY_RE = re.compile(
    r"^(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|PYSEC-\d{4}-\d+)$"
)
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$")
BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9/_.-]{0,127}$")
PINNED_REQ_LINE_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)==(?P<version>[A-Za-z0-9][A-Za-z0-9.+!_-]*)$"
)

MAX_BUNDLE_BYTES = 12 * 1024 * 1024
MAX_SINGLE_FILE_BYTES = 8 * 1024 * 1024
ISSUE_MARKER = "<!-- keeper-manifest-dependency-cve-audit -->"
DCO_SIGNOFF = (
    "Signed-off-by: github-actions[bot] <41898282+github-actions[bot]@users.noreply.github.com>"
)


class BundleValidationError(RuntimeError):
    """Raised when an artifact bundle or CVE payload fails fail-closed checks."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise BundleValidationError(message)


@dataclass(frozen=True)
class VulnFinding:
    """Validated single vulnerability observation from pip-audit."""

    package: str
    installed_version: str
    vuln_id: str
    aliases: tuple[str, ...]
    fix_versions: tuple[str, ...]
    scope: str


@dataclass(frozen=True)
class MitigatedVuln:
    """CVE mitigated automatically via constraint floor + uv lock upgrade."""

    package: str
    vuln_id: str
    previous_version: str
    new_version: str
    constraint_floor: str
    scope: str


@dataclass(frozen=True)
class UnpatchedVuln:
    """CVE requiring manual engineering intervention (no automatic upgrade applied)."""

    package: str
    vuln_id: str
    installed_version: str
    scope: str
    reason: str


@dataclass(frozen=True)
class MitigationPlan:
    """Computed partitioning of vulnerabilities before running uv lock."""

    target_floors: dict[str, str]
    patchable_by_pkg: dict[str, list[VulnFinding]]
    unpatched: list[UnpatchedVuln]


def _validate_identifier(value: str, pattern: re.Pattern[str], label: str) -> str:
    _require(
        isinstance(value, str) and pattern.fullmatch(value) is not None,
        f"Invalid {label}: {value!r}",
    )
    return value


def extract_locked_requirements(
    lock_path: Path,
    *,
    exported_requirements: Path | None = None,
) -> dict[str, str]:
    """Return ``{canonical_name: exact_version}`` for all third-party locked packages."""
    lock_text = lock_path.read_text(encoding="utf-8")
    locked = validate_uv_lock_integrity(lock_text)
    if exported_requirements is not None:
        for raw_line in exported_requirements.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            _require(
                not line.startswith("-") and "@" not in line and "://" not in line,
                f"Disallowed requirement directive in export: {line!r}",
            )
            spec_part = line.split(";", 1)[0].strip()
            match = PINNED_REQ_LINE_RE.fullmatch(spec_part)
            _require(match is not None, f"Malformed exported requirement line: {line!r}")
            assert match is not None
            pkg = canonicalize_name(match.group("name"))
            ver = match.group("version")
            if pkg in WORKSPACE_SOURCES:
                continue
            _require(
                locked.get(pkg) == ver,
                f"Exported requirement {pkg}=={ver} disagrees with uv.lock ({locked.get(pkg)!r})",
            )
    return dict(sorted(locked.items()))


def classify_dependency_scopes(pyproject_path: Path, lock_path: Path) -> dict[str, str]:
    """Classify each locked package as ``core``, ``extra:<name>``, or ``dev/transitive``."""
    pyproject = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    lock_data = tomllib.loads(lock_path.read_text(encoding="utf-8"))

    adjacency: dict[str, set[str]] = collections.defaultdict(set)
    for pkg in lock_data.get("package", []):
        src_name = canonicalize_name(str(pkg["name"]))
        for dep in pkg.get("dependencies", []):
            adjacency[src_name].add(canonicalize_name(str(dep["name"])))
        for opt_deps in pkg.get("optional-dependencies", {}).values():
            for dep in opt_deps:
                adjacency[src_name].add(canonicalize_name(str(dep["name"])))

    def _reachable(seeds: Sequence[str]) -> set[str]:
        visited: set[str] = set()
        queue: collections.deque[str] = collections.deque()
        for raw_req in seeds:
            try:
                req_name = canonicalize_name(Requirement(raw_req).name)
            except InvalidRequirement:
                continue
            if req_name not in visited:
                visited.add(req_name)
                queue.append(req_name)
        while queue:
            current = queue.popleft()
            for neighbor in adjacency.get(current, ()):
                if neighbor not in visited:
                    visited.add(neighbor)
                    queue.append(neighbor)
        return visited

    project = pyproject.get("project", {})
    core_pkgs = _reachable(project.get("dependencies", []))
    optional_groups: dict[str, list[str]] = project.get("optional-dependencies", {})

    extra_hits: dict[str, list[str]] = collections.defaultdict(list)
    for extra_name, reqs in sorted(optional_groups.items()):
        if extra_name in {"dev", "full"}:
            continue
        for pkg_name in _reachable(reqs):
            if pkg_name not in core_pkgs:
                extra_hits[pkg_name].append(extra_name)

    dev_pkgs = _reachable(optional_groups.get("dev", []))
    scopes: dict[str, str] = {}
    for pkg in lock_data.get("package", []):
        name = canonicalize_name(str(pkg["name"]))
        if name in WORKSPACE_SOURCES:
            continue
        if name in core_pkgs:
            scopes[name] = "core"
        elif name in extra_hits:
            scopes[name] = f"extra:{','.join(sorted(extra_hits[name]))}"
        elif name in dev_pkgs:
            scopes[name] = "dev"
        else:
            scopes[name] = "transitive"
    return scopes


def _choose_primary_advisory(vuln_id: str, aliases: Sequence[str]) -> tuple[str, tuple[str, ...]]:
    all_ids: list[str] = []
    for candidate in (vuln_id, *aliases):
        validated = _validate_identifier(candidate, ADVISORY_RE, "advisory ID")
        if validated not in all_ids:
            all_ids.append(validated)
    _require(bool(all_ids), "Vulnerability entry missing advisory ID")
    cve_ids = [item for item in all_ids if item.startswith("CVE-")]
    primary = cve_ids[0] if cve_ids else all_ids[0]
    rest = tuple(item for item in all_ids if item != primary)
    return primary, rest


def parse_pip_audit_json(
    raw_json: str,
    scopes: Mapping[str, str] | None = None,
) -> list[VulnFinding]:
    """Parse and strictly validate ``pip-audit --format json`` output."""
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise BundleValidationError("pip-audit did not emit valid JSON") from exc

    if isinstance(parsed, dict):
        deps = parsed.get("dependencies")
    elif isinstance(parsed, list):
        deps = parsed
    else:
        raise BundleValidationError("Unexpected pip-audit top-level JSON structure")

    _require(isinstance(deps, list), "pip-audit dependencies field must be a list")
    assert isinstance(deps, list)

    findings: list[VulnFinding] = []
    scope_map = scopes or {}
    for entry in deps:
        _require(isinstance(entry, dict), "pip-audit dependency entry must be an object")
        raw_name = str(entry.get("name", ""))
        _validate_identifier(raw_name, PACKAGE_RE, "package name")
        pkg = canonicalize_name(raw_name)
        if pkg in WORKSPACE_SOURCES:
            continue
        vulns = entry.get("vulns", [])
        if not vulns:
            continue
        _require(isinstance(vulns, list), f"Invalid vulns list for {pkg}")
        installed = _validate_identifier(
            str(entry.get("version", "")), VERSION_RE, "installed version"
        )
        pkg_scope = scope_map.get(pkg, "locked")
        for vuln in vulns:
            _require(isinstance(vuln, dict), f"Invalid vuln object for {pkg}")
            raw_id = str(vuln.get("id", ""))
            raw_aliases = vuln.get("aliases", [])
            _require(
                isinstance(raw_aliases, list) and all(isinstance(a, str) for a in raw_aliases),
                f"Invalid aliases for {pkg}",
            )
            # Filter aliases to recognized advisory IDs while validating primary ID strictly.
            valid_aliases = [a for a in raw_aliases if ADVISORY_RE.fullmatch(a)]
            if ADVISORY_RE.fullmatch(raw_id):
                primary, rest = _choose_primary_advisory(raw_id, valid_aliases)
            elif valid_aliases:
                primary, rest = _choose_primary_advisory(valid_aliases[0], valid_aliases[1:])
            else:
                raise BundleValidationError(f"Unrecognized advisory identifier: {raw_id!r}")

            raw_fixes = vuln.get("fix_versions", [])
            _require(
                isinstance(raw_fixes, list) and all(isinstance(fv, str) for fv in raw_fixes),
                f"Invalid fix_versions for {pkg} ({primary})",
            )
            fixes = tuple(
                sorted(
                    {_validate_identifier(fv, VERSION_RE, "fix version") for fv in raw_fixes},
                    key=Version,
                )
            )
            findings.append(
                VulnFinding(
                    package=pkg,
                    installed_version=installed,
                    vuln_id=primary,
                    aliases=rest,
                    fix_versions=fixes,
                    scope=pkg_scope,
                )
            )
    findings.sort(key=lambda item: (item.package, item.vuln_id))
    return findings


def run_pip_audit(
    requirements: Mapping[str, str],
    *,
    scopes: Mapping[str, str] | None = None,
    pip_audit_bin: str = "uvx",
    audit_json_path: Path | None = None,
) -> list[VulnFinding]:
    """Audit locked ``name==version`` requirements via ``pip-audit --format json``."""
    if audit_json_path is not None:
        return parse_pip_audit_json(audit_json_path.read_text(encoding="utf-8"), scopes=scopes)

    fd, temp_name = tempfile.mkstemp(prefix="km-locked-reqs-", suffix=".txt")
    temp_path = Path(temp_name)
    try:
        os.chmod(temp_path, 0o600)
        lines = [
            f"{_validate_identifier(pkg, PACKAGE_RE, 'package')}=={_validate_identifier(ver, VERSION_RE, 'version')}\n"
            for pkg, ver in sorted(requirements.items())
            if pkg not in WORKSPACE_SOURCES
        ]
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.writelines(lines)

        resolved_bin = _resolve_trusted_executable(
            pip_audit_bin,
            allow_explicit_abs=True,
            allow_user_local_bin=(pip_audit_bin == "uvx"),
        )
        cmd_prefix = [resolved_bin, "pip-audit"] if pip_audit_bin == "uvx" else [resolved_bin]
        cmd = [
            *cmd_prefix,
            "--format",
            "json",
            "--no-deps",
            "--disable-pip",
            "--progress-spinner",
            "off",
            "-r",
            str(temp_path),
        ]
        clean_env = _scrubbed_subprocess_env(allow_tool_env=True)
        proc = subprocess.run(
            cmd,
            check=False,
            capture_output=True,
            text=True,
            env=clean_env,
            shell=False,
            timeout=300,
        )
        # pip-audit exits 0 when clean and 1 when vulnerabilities are found (emitting JSON on stdout).
        if proc.returncode not in (0, 1) or not proc.stdout.strip():
            raise BundleValidationError(
                f"pip-audit failed closed (exit {proc.returncode}); refusing to treat failed scan as clean"
            )
        return parse_pip_audit_json(proc.stdout, scopes=scopes)
    finally:
        temp_path.unlink(missing_ok=True)


def _existing_upper_specifiers(pyproject_text: str) -> dict[str, SpecifierSet]:
    data = tomllib.loads(pyproject_text)
    raw_constraints = data.get("tool", {}).get("uv", {}).get("constraint-dependencies", [])
    uppers: dict[str, SpecifierSet] = {}
    for item in raw_constraints:
        req = Requirement(str(item))
        upper_specs = [s for s in req.specifier if s.operator in {"<", "<=", "!="}]
        if upper_specs:
            uppers[canonicalize_name(req.name)] = SpecifierSet(
                ",".join(str(s) for s in upper_specs)
            )
    return uppers


def plan_mitigations(
    findings: Sequence[VulnFinding],
    locked: Mapping[str, str],
    pyproject_text: str,
) -> MitigationPlan:
    """Partition findings into auto-mitigatable floor upgrades vs manual/unpatched CVEs."""
    upper_bounds = _existing_upper_specifiers(pyproject_text)
    by_pkg: dict[str, list[VulnFinding]] = collections.defaultdict(list)
    for finding in findings:
        by_pkg[finding.package].append(finding)

    target_floors: dict[str, str] = {}
    patchable_by_pkg: dict[str, list[VulnFinding]] = {}
    unpatched: list[UnpatchedVuln] = []

    for pkg, pkg_findings in sorted(by_pkg.items()):
        installed_str = locked.get(pkg, pkg_findings[0].installed_version)
        try:
            installed_ver = Version(installed_str)
        except InvalidVersion as exc:
            raise BundleValidationError(
                f"Invalid installed version for {pkg}: {installed_str}"
            ) from exc

        if pkg in EXACT_PIN_PACKAGES:
            for item in pkg_findings:
                fix_hint = ", ".join(item.fix_versions) if item.fix_versions else "none"
                unpatched.append(
                    UnpatchedVuln(
                        package=pkg,
                        vuln_id=item.vuln_id,
                        installed_version=item.installed_version,
                        scope=item.scope,
                        reason=(
                            f"Exact SDK pin (fix: {fix_hint}) — bump via commander-bump.yml "
                            "and capability contract review"
                        ),
                    )
                )
            continue

        upper_spec = upper_bounds.get(pkg, SpecifierSet(""))
        chosen_fixes: list[Version] = []
        pkg_patchable: list[VulnFinding] = []

        for item in pkg_findings:
            candidates: list[Version] = []
            for fv_str in item.fix_versions:
                try:
                    fv = Version(fv_str)
                except InvalidVersion:
                    continue
                if fv.is_prerelease and not installed_ver.is_prerelease:
                    continue
                if fv > installed_ver and (not upper_spec or fv in upper_spec):
                    candidates.append(fv)

            if candidates:
                chosen_fixes.append(min(candidates))
                pkg_patchable.append(item)
            elif item.fix_versions:
                unpatched.append(
                    UnpatchedVuln(
                        package=pkg,
                        vuln_id=item.vuln_id,
                        installed_version=item.installed_version,
                        scope=item.scope,
                        reason=(
                            f"Fix versions ({', '.join(item.fix_versions)}) incompatible with "
                            f"current constraint bounds ({upper_spec or 'installed >= fix'})"
                        ),
                    )
                )
            else:
                scope_hint = (
                    f"scope={item.scope}; evaluate drop-in replacement, upstream patch, or extra isolation"
                    if item.scope.startswith("extra:")
                    else "no upstream PyPI fix published; evaluate drop-in replacement or upstream patch"
                )
                unpatched.append(
                    UnpatchedVuln(
                        package=pkg,
                        vuln_id=item.vuln_id,
                        installed_version=item.installed_version,
                        scope=item.scope,
                        reason=f"Unpatched upstream ({scope_hint})",
                    )
                )

        if chosen_fixes:
            target_floors[pkg] = str(max(chosen_fixes))
            patchable_by_pkg[pkg] = pkg_patchable

    return MitigationPlan(
        target_floors=target_floors,
        patchable_by_pkg=patchable_by_pkg,
        unpatched=unpatched,
    )


def _strip_constraints_for_ast_compare(parsed_toml: dict[str, Any]) -> dict[str, Any]:
    copied = json.loads(json.dumps(parsed_toml))
    uv_section = copied.get("tool", {}).get("uv")
    if isinstance(uv_section, dict):
        uv_section.pop("constraint-dependencies", None)
    return copied


def update_pyproject_constraints(pyproject_text: str, updates: Mapping[str, str]) -> str:
    """Update only ``[tool.uv].constraint-dependencies`` floors for ``updates``.

    Preserves every untouched constraint line (for example ``orjson>=3.13.0`` when
    ``orjson`` has no upstream fix) and verifies AST equality of all other TOML keys.
    """
    if not updates:
        return pyproject_text

    before_toml = tomllib.loads(pyproject_text)
    normalized_updates: dict[str, Version] = {}
    for raw_pkg, raw_ver in updates.items():
        pkg = canonicalize_name(_validate_identifier(raw_pkg, PACKAGE_RE, "package"))
        _require(
            pkg not in EXACT_PIN_PACKAGES and pkg not in WORKSPACE_SOURCES,
            f"Refusing constraint on {pkg}",
        )
        normalized_updates[pkg] = Version(
            _validate_identifier(raw_ver, VERSION_RE, "target version")
        )

    block_re = re.compile(
        r"(?ms)(^\[tool\.uv\]\s*\n(?:(?!\[)[^\n]*\n)*?^constraint-dependencies\s*=\s*\[\n)(?P<body>.*?)(\n\])"
    )
    match = block_re.search(pyproject_text)
    _require(
        match is not None,
        "Could not locate [tool.uv] constraint-dependencies array in pyproject.toml",
    )
    assert match is not None

    body_lines = match.group("body").splitlines()
    seen_pkgs: set[str] = set()
    rendered_entries: list[tuple[str, str]] = []

    item_re = re.compile(r'^(?P<indent>\s*)"(?P<req>[^"]+)"(?P<comma>,?)(?P<tail>\s*(?:#.*)?)$')
    default_indent = "    "

    for line in body_lines:
        stripped = line.strip()
        if not stripped:
            continue
        item_match = item_re.match(line)
        _require(
            item_match is not None, f"Unsupported constraint-dependencies line format: {line!r}"
        )
        assert item_match is not None
        default_indent = item_match.group("indent") or default_indent
        req = Requirement(item_match.group("req"))
        pkg = canonicalize_name(req.name)
        seen_pkgs.add(pkg)
        if pkg not in normalized_updates:
            # Keep untouched lines verbatim.
            rendered_entries.append((pkg, line))
            continue

        target_ver = normalized_updates[pkg]
        existing_lower: Version | None = None
        preserved_specs: list[str] = []
        for spec in req.specifier:
            if spec.operator in {">=", "=="}:
                cand = Version(spec.version)
                if existing_lower is None or cand > existing_lower:
                    existing_lower = cand
            else:
                preserved_specs.append(str(spec))

        effective_floor = (
            existing_lower
            if existing_lower is not None and existing_lower >= target_ver
            else target_ver
        )
        spec_parts = [f">={effective_floor}", *sorted(preserved_specs)]
        marker_suffix = f" ; {req.marker}" if req.marker else ""
        tail = item_match.group("tail")
        new_line = f'{default_indent}"{pkg}{",".join(spec_parts)}{marker_suffix}",{tail}'
        rendered_entries.append((pkg, new_line))

    for pkg, target_ver in sorted(normalized_updates.items()):
        if pkg not in seen_pkgs:
            rendered_entries.append((pkg, f'{default_indent}"{pkg}>={target_ver}",'))

    rendered_entries.sort(key=lambda pair: pair[0])
    new_body = "\n".join(line for _, line in rendered_entries)
    updated_text = (
        pyproject_text[: match.start("body")] + new_body + pyproject_text[match.end("body") :]
    )

    after_toml = tomllib.loads(updated_text)
    _require(
        _strip_constraints_for_ast_compare(before_toml)
        == _strip_constraints_for_ast_compare(after_toml),
        "pyproject.toml AST changed outside [tool.uv].constraint-dependencies",
    )
    return updated_text


def update_pinned_requirements_file(
    pinned_text: str,
    version_updates: Mapping[str, str],
) -> str:
    """Update exact ``pkg==version`` lines in ``examples/deploy/requirements-pinned.txt``."""
    if not version_updates:
        return pinned_text
    canonical_updates = {canonicalize_name(k): v for k, v in version_updates.items()}
    out_lines: list[str] = []
    for raw_line in pinned_text.splitlines(keepends=True):
        ending = "\r\n" if raw_line.endswith("\r\n") else ("\n" if raw_line.endswith("\n") else "")
        content = raw_line[: len(raw_line) - len(ending)] if ending else raw_line
        stripped = content.strip()
        if not stripped or stripped.startswith("#"):
            out_lines.append(raw_line)
            continue
        match = PINNED_REQ_LINE_RE.fullmatch(stripped)
        if match is None:
            out_lines.append(raw_line)
            continue
        orig_name = match.group("name")
        canon = canonicalize_name(orig_name)
        if canon in canonical_updates:
            out_lines.append(f"{orig_name}=={canonical_updates[canon]}{ending}")
        else:
            out_lines.append(raw_line)
    return "".join(out_lines)


def validate_uv_lock_integrity(
    lock_text: str,
    *,
    expected_commander_version: str | None = None,
) -> dict[str, str]:
    """Validate ``uv.lock`` structure, registry-only third-party sources, and SHA-256 hashes."""
    try:
        data = tomllib.loads(lock_text)
    except tomllib.TOMLDecodeError as exc:
        raise BundleValidationError("uv.lock is not valid TOML") from exc

    _require(data.get("version") == 1, "uv.lock must declare version = 1")
    manifest = data.get("manifest", {})
    _require(
        isinstance(manifest, dict)
        and sorted(manifest.get("members", [])) == sorted(WORKSPACE_SOURCES),
        "uv.lock workspace members changed unexpectedly",
    )

    packages = data.get("package")
    _require(isinstance(packages, list) and bool(packages), "uv.lock missing [[package]] entries")
    assert isinstance(packages, list)

    seen_workspace: set[str] = set()
    third_party_versions: dict[str, str] = {}

    for pkg in packages:
        _require(isinstance(pkg, dict), "uv.lock package entry must be a table")
        raw_name = str(pkg.get("name", ""))
        _validate_identifier(raw_name, PACKAGE_RE, "lock package name")
        name = canonicalize_name(raw_name)
        version = _validate_identifier(
            str(pkg.get("version", "")), VERSION_RE, f"lock version for {name}"
        )
        source = pkg.get("source")
        _require(isinstance(source, dict), f"uv.lock package {name} missing source table")

        if name in WORKSPACE_SOURCES:
            _require(name not in seen_workspace, f"Duplicate workspace package in uv.lock: {name}")
            seen_workspace.add(name)
            _require(
                source == WORKSPACE_SOURCES[name],
                f"Workspace package {name} source altered: {source!r}",
            )
            continue

        _require(
            source == ALLOWED_PYPI_SOURCE,
            f"Disallowed non-PyPI package source in uv.lock for {name}: {source!r}",
        )
        sdist = pkg.get("sdist")
        wheels = pkg.get("wheels", [])
        _require(isinstance(wheels, list), f"Invalid wheels list in uv.lock for {name}")
        hashes: list[str] = []
        if sdist is not None:
            _require(isinstance(sdist, dict) and "hash" in sdist, f"sdist missing hash for {name}")
            hashes.append(str(sdist["hash"]))
        for wheel in wheels:
            _require(isinstance(wheel, dict) and "hash" in wheel, f"wheel missing hash for {name}")
            hashes.append(str(wheel["hash"]))
        _require(
            bool(hashes), f"Third-party package {name}=={version} has no artifact hashes in uv.lock"
        )
        for digest in hashes:
            _require(
                SHA256_HASH_RE.fullmatch(digest) is not None,
                f"Invalid artifact hash for {name}=={version}: {digest!r}",
            )
        third_party_versions[name] = version

    _require(
        seen_workspace == set(WORKSPACE_SOURCES),
        f"Missing workspace members in uv.lock: {set(WORKSPACE_SOURCES) - seen_workspace}",
    )
    if expected_commander_version is not None:
        _require(
            third_party_versions.get("keepercommander") == expected_commander_version,
            f"uv.lock keepercommander=={third_party_versions.get('keepercommander')!r} "
            f"!= expected {expected_commander_version!r}",
        )
    return third_party_versions


def _assert_safe_bundle_tree(bundle_dir: Path, allowed_relpaths: frozenset[str]) -> list[Path]:
    _require(
        bundle_dir.is_dir() and not bundle_dir.is_symlink(), "Bundle directory missing or symlink"
    )
    total_bytes = 0
    found_files: list[Path] = []
    for root, dirs, files in os.walk(bundle_dir, followlinks=False):
        root_path = Path(root)
        for d_name in dirs:
            d_path = root_path / d_name
            _require(not d_path.is_symlink(), f"Symlink directory rejected in bundle: {d_name}")
        for f_name in files:
            f_path = root_path / f_name
            _require(
                not f_path.is_symlink() and f_path.is_file(), f"Non-regular file rejected: {f_name}"
            )
            rel = f_path.relative_to(bundle_dir).as_posix()
            _require(
                ".." not in Path(rel).parts and not rel.startswith("/"),
                f"Unsafe relative path in bundle: {rel}",
            )
            _require(rel in allowed_relpaths, f"Unallowlisted file in artifact bundle: {rel}")
            size = f_path.stat().st_size
            _require(size <= MAX_SINGLE_FILE_BYTES, f"File exceeds max size limit: {rel}")
            total_bytes += size
            _require(total_bytes <= MAX_BUNDLE_BYTES, "Artifact bundle exceeds total size cap")
            found_files.append(f_path)
    return found_files


def render_markdown_report(
    auto_mitigated: Sequence[MitigatedVuln],
    unpatched: Sequence[UnpatchedVuln],
    *,
    include_marker: bool = True,
) -> str:
    """Render a clean Markdown report separating auto-mitigated vs unpatched CVEs."""
    lines: list[str] = []
    if include_marker:
        lines.append(ISSUE_MARKER)
    lines.append("## Dependency & SBOM CVE Audit Summary")
    lines.append("")
    lines.append(
        f"- **Auto-mitigated advisories:** {len(auto_mitigated)}\n"
        f"- **Unpatched / manual-review advisories:** {len(unpatched)}"
    )
    lines.append("")

    if auto_mitigated:
        lines.append("### Auto-Mitigated CVEs (Constraint Floor + Lockfile Upgraded)")
        lines.append("")
        lines.append("| Package | Advisory | Previous | Upgraded | Constraint | Scope |")
        lines.append("|---|---|---|---|---|---|")
        for m in auto_mitigated:
            lines.append(
                f"| `{m.package}` | `{m.vuln_id}` | `{m.previous_version}` | "
                f"`{m.new_version}` | `{m.package}>={m.constraint_floor}` | `{m.scope}` |"
            )
        lines.append("")

    if unpatched:
        lines.append("### Unpatched / Manual-Action Upstream CVEs")
        lines.append("")
        lines.append("| Package | Advisory | Installed | Scope | Required Action |")
        lines.append("|---|---|---|---|---|")
        for u in unpatched:
            safe_reason = u.reason.replace("|", "/").replace("\n", " ")
            lines.append(
                f"| `{u.package}` | `{u.vuln_id}` | `{u.installed_version}` | "
                f"`{u.scope}` | {safe_reason} |"
            )
        lines.append("")

    if not auto_mitigated and not unpatched:
        lines.append("No known vulnerabilities detected in locked dependencies.")
        lines.append("")

    return "\n".join(lines)


def render_commander_cve_section(findings: Sequence[VulnFinding]) -> str:
    """Render the read-only ``pip-audit`` Markdown section for ``commander-bump.yml`` PRs."""
    lines = [
        "### Lockfile CVE Audit Summary (`pip-audit`)",
        "",
    ]
    if not findings:
        lines.append("No known vulnerabilities reported against the regenerated `uv.lock`.")
        return "\n".join(lines)

    lines.append("| Package | Installed | Advisory | Fix Versions | Scope |")
    lines.append("|---|---|---|---|---|")
    for item in findings:
        fixes = (
            ", ".join(f"`{fv}`" for fv in item.fix_versions)
            if item.fix_versions
            else "_unpatched upstream_"
        )
        lines.append(
            f"| `{item.package}` | `{item.installed_version}` | `{item.vuln_id}` | "
            f"{fixes} | `{item.scope}` |"
        )
    return "\n".join(lines)


def build_graphql_commit_payload(
    *,
    repo: str,
    branch: str,
    expected_head_oid: str,
    headline: str,
    additions: Sequence[dict[str, str]],
    deletions: Sequence[dict[str, str]] = (),
) -> dict[str, Any]:
    """Construct a ``createCommitOnBranch`` GraphQL mutation payload with DCO sign-off."""
    _validate_identifier(repo, REPO_RE, "repository")
    _validate_identifier(branch, BRANCH_RE, "branch")
    _validate_identifier(expected_head_oid, SHA40_RE, "expectedHeadOid")
    _require(bool(additions) or bool(deletions), "GraphQL commit requires at least one file change")

    file_changes: dict[str, Any] = {}
    if additions:
        file_changes["additions"] = list(additions)
    if deletions:
        file_changes["deletions"] = list(deletions)

    query = (
        "mutation($input: CreateCommitOnBranchInput!) {\n"
        "  createCommitOnBranch(input: $input) {\n"
        "    commit { oid url }\n"
        "  }\n"
        "}\n"
    )
    return {
        "query": query,
        "variables": {
            "input": {
                "branch": {
                    "repositoryNameWithOwner": repo,
                    "branchName": branch,
                },
                "expectedHeadOid": expected_head_oid,
                "message": {
                    "headline": headline,
                    "body": DCO_SIGNOFF,
                },
                "fileChanges": file_changes,
            }
        },
    }


def _write_github_outputs(path: Path | None, values: Mapping[str, str]) -> None:
    if path is None:
        return
    payload = "".join(f"{key}={value}\n" for key, value in values.items())
    _append_text_atomic(path, payload, mode=0o600)


def _run_uv_lock_upgrade(
    repo_root: Path,
    uv_bin: str,
    packages: Sequence[str],
) -> bool:
    resolved_uv = _resolve_trusted_executable(
        uv_bin,
        allow_explicit_abs=True,
        allow_user_local_bin=True,
    )
    cmd = [resolved_uv, "lock"]
    for pkg in packages:
        cmd.extend(["--upgrade-package", pkg])
    clean_env = _scrubbed_subprocess_env(allow_tool_env=True)
    proc = subprocess.run(
        cmd,
        cwd=str(repo_root),
        check=False,
        capture_output=True,
        text=True,
        env=clean_env,
        shell=False,
        timeout=300,
    )
    return proc.returncode == 0


def cmd_audit(args: argparse.Namespace) -> int:
    scopes = classify_dependency_scopes(args.pyproject, args.lockfile)
    locked = extract_locked_requirements(
        args.lockfile, exported_requirements=args.exported_requirements
    )
    findings = run_pip_audit(
        locked,
        scopes=scopes,
        pip_audit_bin=args.pip_audit_bin,
        audit_json_path=args.audit_json,
    )
    payload = {
        "vulnerability_count": len(findings),
        "findings": [asdict(f) for f in findings],
    }
    _atomic_write_text(
        args.output_json,
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
    )
    if args.output_markdown is not None:
        _atomic_write_text(
            args.output_markdown,
            render_commander_cve_section(findings) + "\n",
        )
    if getattr(args, "print_report", False):
        sys.stdout.write(render_commander_cve_section(findings) + "\n")
    return 0


def cmd_mitigate(args: argparse.Namespace) -> int:
    repo_root: Path = args.repo_root.resolve()
    pyproject_path = repo_root / "pyproject.toml"
    lock_path = repo_root / "uv.lock"
    pinned_path = repo_root / "examples/deploy/requirements-pinned.txt"

    orig_pyproject = pyproject_path.read_text(encoding="utf-8")
    orig_lock = lock_path.read_text(encoding="utf-8")
    orig_pinned = pinned_path.read_text(encoding="utf-8") if pinned_path.is_file() else None

    base_sha = _run_git_head_sha(repo_root)
    _validate_identifier(base_sha, SHA40_RE, "HEAD SHA")

    scopes = classify_dependency_scopes(pyproject_path, lock_path)
    locked_before = extract_locked_requirements(
        lock_path, exported_requirements=args.exported_requirements
    )
    findings = run_pip_audit(
        locked_before,
        scopes=scopes,
        pip_audit_bin=args.pip_audit_bin,
        audit_json_path=args.audit_json,
    )
    plan = plan_mitigations(findings, locked_before, orig_pyproject)

    unpatched: list[UnpatchedVuln] = list(plan.unpatched)
    accepted_floors: dict[str, str] = {}

    if plan.target_floors:
        candidate_pyproject = update_pyproject_constraints(orig_pyproject, plan.target_floors)
        _atomic_write_text(pyproject_path, candidate_pyproject)
        if _run_uv_lock_upgrade(repo_root, args.uv_bin, sorted(plan.target_floors)):
            accepted_floors = dict(plan.target_floors)
        else:
            # Fall back package-by-package so one unsatisfiable constraint does not block others.
            _atomic_write_text(pyproject_path, orig_pyproject)
            _atomic_write_text(lock_path, orig_lock)
            for pkg, floor in sorted(plan.target_floors.items()):
                trial_floors = {**accepted_floors, pkg: floor}
                _atomic_write_text(
                    pyproject_path,
                    update_pyproject_constraints(orig_pyproject, trial_floors),
                )
                if _run_uv_lock_upgrade(repo_root, args.uv_bin, [pkg]):
                    accepted_floors[pkg] = floor
                else:
                    _atomic_write_text(
                        pyproject_path,
                        update_pyproject_constraints(orig_pyproject, accepted_floors),
                    )
                    if accepted_floors:
                        _run_uv_lock_upgrade(repo_root, args.uv_bin, sorted(accepted_floors))
                    else:
                        _atomic_write_text(lock_path, orig_lock)
                    for blocked in plan.patchable_by_pkg.get(pkg, []):
                        unpatched.append(
                            UnpatchedVuln(
                                package=pkg,
                                vuln_id=blocked.vuln_id,
                                installed_version=blocked.installed_version,
                                scope=blocked.scope,
                                reason=(
                                    f"Resolution conflict upgrading {pkg}>={floor} "
                                    "(pinned lower by direct/transitive dependency)"
                                ),
                            )
                        )

    locked_after = validate_uv_lock_integrity(lock_path.read_text(encoding="utf-8"))
    version_updates: dict[str, str] = {}
    auto_mitigated: list[MitigatedVuln] = []

    for pkg, floor in sorted(accepted_floors.items()):
        new_ver = locked_after.get(pkg)
        old_ver = locked_before.get(pkg, "")
        if new_ver is None or Version(new_ver) < Version(floor):
            for blocked in plan.patchable_by_pkg.get(pkg, []):
                unpatched.append(
                    UnpatchedVuln(
                        package=pkg,
                        vuln_id=blocked.vuln_id,
                        installed_version=blocked.installed_version,
                        scope=blocked.scope,
                        reason=f"Lockfile remained at {new_ver!r} (< {floor})",
                    )
                )
            continue
        if new_ver != old_ver:
            version_updates[pkg] = new_ver
        for item in plan.patchable_by_pkg.get(pkg, []):
            auto_mitigated.append(
                MitigatedVuln(
                    package=pkg,
                    vuln_id=item.vuln_id,
                    previous_version=item.installed_version,
                    new_version=new_ver,
                    constraint_floor=floor,
                    scope=item.scope,
                )
            )

    if orig_pinned is not None and version_updates:
        updated_pinned = update_pinned_requirements_file(orig_pinned, version_updates)
        if updated_pinned != orig_pinned:
            _atomic_write_text(pinned_path, updated_pinned)

    changed_files: list[str] = []
    originals = {
        "pyproject.toml": orig_pyproject,
        "uv.lock": orig_lock,
    }
    if orig_pinned is not None:
        originals["examples/deploy/requirements-pinned.txt"] = orig_pinned

    bundle_dir: Path | None = args.bundle_dir
    if bundle_dir is not None:
        if bundle_dir.exists():
            shutil.rmtree(bundle_dir)
        (bundle_dir / "files").mkdir(parents=True, exist_ok=True)

    for rel_path, before_content in sorted(originals.items()):
        cur_path = repo_root / rel_path
        if cur_path.is_file():
            after_content = cur_path.read_text(encoding="utf-8")
            if after_content != before_content:
                changed_files.append(rel_path)
                if bundle_dir is not None:
                    dest = bundle_dir / "files" / rel_path
                    _atomic_write_text(dest, after_content)

    unpatched.sort(key=lambda u: (u.package, u.vuln_id))
    auto_mitigated.sort(key=lambda m: (m.package, m.vuln_id))
    has_file_changes = bool(changed_files and auto_mitigated)
    has_unpatched = bool(unpatched)
    action_needed = has_file_changes or has_unpatched

    report = render_markdown_report(auto_mitigated, unpatched)
    if bundle_dir is not None:
        metadata = {
            "schema": "keeper-cve-mitigation-bundle.v1",
            "base_sha": base_sha,
            "changed_files": changed_files if has_file_changes else [],
            "has_file_changes": has_file_changes,
            "has_unpatched": has_unpatched,
            "auto_mitigated": [asdict(m) for m in auto_mitigated],
            "unpatched": [asdict(u) for u in unpatched],
        }
        _atomic_write_text(
            bundle_dir / "metadata.json",
            json.dumps(metadata, indent=2, sort_keys=True) + "\n",
        )
        _atomic_write_text(bundle_dir / "report.md", report + "\n")

    if getattr(args, "print_report", False):
        sys.stdout.write(report + "\n")
    if args.step_summary is not None:
        _append_text_atomic(args.step_summary, report + "\n", mode=0o600)

    _write_github_outputs(
        args.github_output,
        {
            "action_needed": "true" if action_needed else "false",
            "has_file_changes": "true" if has_file_changes else "false",
            "has_unpatched": "true" if has_unpatched else "false",
        },
    )
    return 0


def _validate_pyproject_constraint_only_diff(before_text: str, after_text: str) -> None:
    try:
        before = tomllib.loads(before_text)
        after = tomllib.loads(after_text)
    except tomllib.TOMLDecodeError as exc:
        raise BundleValidationError("pyproject.toml is not valid TOML") from exc

    _require(
        _strip_constraints_for_ast_compare(before) == _strip_constraints_for_ast_compare(after),
        "Bundle modified pyproject.toml outside [tool.uv].constraint-dependencies",
    )
    before_reqs: dict[str, Requirement] = {}
    for raw in before.get("tool", {}).get("uv", {}).get("constraint-dependencies", []):
        req = Requirement(str(raw))
        before_reqs[canonicalize_name(req.name)] = req

    after_list = after.get("tool", {}).get("uv", {}).get("constraint-dependencies", [])
    _require(isinstance(after_list, list), "constraint-dependencies must be a list")
    seen_after: set[str] = set()
    for raw in after_list:
        _require(
            isinstance(raw, str) and "@" not in raw and "://" not in raw,
            f"Unsafe constraint: {raw!r}",
        )
        try:
            req = Requirement(raw)
        except InvalidRequirement as exc:
            raise BundleValidationError(f"Invalid PEP 508 constraint: {raw!r}") from exc
        pkg = canonicalize_name(req.name)
        _require(pkg not in seen_after, f"Duplicate constraint entry for {pkg}")
        seen_after.add(pkg)
        _require(
            pkg not in WORKSPACE_SOURCES and pkg not in EXACT_PIN_PACKAGES,
            f"Forbidden constraint target: {pkg}",
        )
        _require(bool(req.specifier), f"Constraint missing version specifier: {raw!r}")
        for spec in req.specifier:
            try:
                Version(spec.version)
            except InvalidVersion as exc:
                raise BundleValidationError(f"Invalid version in constraint {raw!r}") from exc

        if pkg in before_reqs:
            prev_req = before_reqs[pkg]
            prev_lowers = [
                Version(s.version) for s in prev_req.specifier if s.operator in {">=", "=="}
            ]
            new_lowers = [Version(s.version) for s in req.specifier if s.operator in {">=", "=="}]
            if prev_lowers:
                _require(
                    bool(new_lowers) and max(new_lowers) >= max(prev_lowers),
                    f"Constraint floor for {pkg} was downgraded",
                )

    for pkg in before_reqs:
        _require(pkg in seen_after, f"Existing constraint {pkg} was unexpectedly deleted")


def _validate_pinned_requirements_diff(
    before_text: str,
    after_text: str,
    locked_after: Mapping[str, str],
) -> None:
    before_lines = before_text.splitlines()
    after_lines = after_text.splitlines()
    _require(
        len(before_lines) == len(after_lines),
        "examples/deploy/requirements-pinned.txt line count changed unexpectedly",
    )
    for before_line, after_line in zip(before_lines, after_lines, strict=True):
        if before_line == after_line:
            continue
        b_match = PINNED_REQ_LINE_RE.fullmatch(before_line.strip())
        a_match = PINNED_REQ_LINE_RE.fullmatch(after_line.strip())
        _require(
            b_match is not None and a_match is not None,
            f"Non-pin line modified in requirements-pinned.txt: {after_line!r}",
        )
        assert b_match is not None and a_match is not None
        _require(
            b_match.group("name") == a_match.group("name"),
            f"Package name changed in requirements-pinned.txt: {before_line!r} -> {after_line!r}",
        )
        canon = canonicalize_name(a_match.group("name"))
        _require(
            canon not in EXACT_PIN_PACKAGES and locked_after.get(canon) == a_match.group("version"),
            f"requirements-pinned.txt {after_line!r} does not match uv.lock ({locked_after.get(canon)!r})",
        )


def cmd_validate_bundle(args: argparse.Namespace) -> int:
    repo_root: Path = args.repo_root.resolve()
    bundle_dir: Path = args.bundle_dir
    allowed_bundle_paths = frozenset(
        {"metadata.json", "report.md", *(f"files/{p}" for p in CVE_MITIGATION_ALLOWLIST)}
    )
    _assert_safe_bundle_tree(bundle_dir, allowed_bundle_paths)

    meta_path = bundle_dir / "metadata.json"
    _require(meta_path.is_file(), "Bundle missing metadata.json")
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise BundleValidationError("metadata.json is not valid JSON") from exc

    _require(isinstance(meta, dict), "metadata.json must be an object")
    _require(meta.get("schema") == "keeper-cve-mitigation-bundle.v1", "Unsupported bundle schema")

    head_sha = _run_git_head_sha(repo_root)
    _validate_identifier(str(meta.get("base_sha", "")), SHA40_RE, "bundle base_sha")
    _require(meta["base_sha"] == head_sha, f"Bundle base_sha {meta['base_sha']} != HEAD {head_sha}")

    raw_changed = meta.get("changed_files", [])
    _require(
        isinstance(raw_changed, list) and all(isinstance(p, str) for p in raw_changed),
        "Invalid changed_files list",
    )
    changed_files = list(dict.fromkeys(raw_changed))
    _require(
        len(changed_files) == len(raw_changed) and set(changed_files) <= CVE_MITIGATION_ALLOWLIST,
        f"Disallowed or duplicate paths in changed_files: {raw_changed!r}",
    )

    auto_mitigated: list[MitigatedVuln] = []
    for item in meta.get("auto_mitigated", []):
        _require(isinstance(item, dict), "Invalid auto_mitigated item")
        auto_mitigated.append(
            MitigatedVuln(
                package=canonicalize_name(
                    _validate_identifier(str(item.get("package", "")), PACKAGE_RE, "package")
                ),
                vuln_id=_validate_identifier(str(item.get("vuln_id", "")), ADVISORY_RE, "vuln_id"),
                previous_version=_validate_identifier(
                    str(item.get("previous_version", "")), VERSION_RE, "previous_version"
                ),
                new_version=_validate_identifier(
                    str(item.get("new_version", "")), VERSION_RE, "new_version"
                ),
                constraint_floor=_validate_identifier(
                    str(item.get("constraint_floor", "")), VERSION_RE, "constraint_floor"
                ),
                scope=re.sub(r"[^A-Za-z0-9:,/_-]", "", str(item.get("scope", "locked")))[:64]
                or "locked",
            )
        )

    unpatched: list[UnpatchedVuln] = []
    for item in meta.get("unpatched", []):
        _require(isinstance(item, dict), "Invalid unpatched item")
        safe_reason = re.sub(r"[^\x20-\x7E]", "", str(item.get("reason", "")))[:240]
        _require(bool(safe_reason), "Unpatched item missing reason")
        unpatched.append(
            UnpatchedVuln(
                package=canonicalize_name(
                    _validate_identifier(str(item.get("package", "")), PACKAGE_RE, "package")
                ),
                vuln_id=_validate_identifier(str(item.get("vuln_id", "")), ADVISORY_RE, "vuln_id"),
                installed_version=_validate_identifier(
                    str(item.get("installed_version", "")), VERSION_RE, "installed_version"
                ),
                scope=re.sub(r"[^A-Za-z0-9:,/_-]", "", str(item.get("scope", "locked")))[:64]
                or "locked",
                reason=safe_reason,
            )
        )

    main_lock = validate_uv_lock_integrity((repo_root / "uv.lock").read_text(encoding="utf-8"))
    commander_ver = main_lock["keepercommander"]

    actual_bundle_files = (
        sorted(
            p.relative_to(bundle_dir / "files").as_posix()
            for p in (bundle_dir / "files").rglob("*")
            if p.is_file()
        )
        if (bundle_dir / "files").exists()
        else []
    )
    _require(
        sorted(changed_files) == actual_bundle_files,
        f"Bundle files {actual_bundle_files} do not match metadata changed_files {changed_files}",
    )

    locked_after = main_lock
    if "uv.lock" in changed_files:
        locked_after = validate_uv_lock_integrity(
            (bundle_dir / "files/uv.lock").read_text(encoding="utf-8"),
            expected_commander_version=commander_ver,
        )
    if "pyproject.toml" in changed_files:
        _validate_pyproject_constraint_only_diff(
            (repo_root / "pyproject.toml").read_text(encoding="utf-8"),
            (bundle_dir / "files/pyproject.toml").read_text(encoding="utf-8"),
        )
    if "examples/deploy/requirements-pinned.txt" in changed_files:
        _validate_pinned_requirements_diff(
            (repo_root / "examples/deploy/requirements-pinned.txt").read_text(encoding="utf-8"),
            (bundle_dir / "files/examples/deploy/requirements-pinned.txt").read_text(
                encoding="utf-8"
            ),
            locked_after,
        )

    out_dir: Path = args.output_dir
    rendered_body = render_markdown_report(auto_mitigated, unpatched, include_marker=True)
    _atomic_write_text(out_dir / "report.md", rendered_body + "\n")

    has_file_changes = bool(changed_files)
    _require(
        has_file_changes == bool(auto_mitigated),
        "Bundle file changes must correspond to at least one validated auto-mitigated CVE",
    )

    if has_file_changes:
        additions = [
            {
                "path": rel,
                "contents": base64.b64encode((bundle_dir / "files" / rel).read_bytes()).decode(
                    "ascii"
                ),
            }
            for rel in changed_files
        ]
        commit_payload = build_graphql_commit_payload(
            repo=args.repo,
            branch=args.branch,
            expected_head_oid=head_sha,
            headline="chore(security): mitigate dependency CVEs",
            additions=additions,
        )
        _atomic_write_text(
            out_dir / "commit-payload.json",
            json.dumps(commit_payload),
        )

    _write_github_outputs(
        args.github_output,
        {
            "has_file_changes": "true" if has_file_changes else "false",
            "has_unpatched": "true" if bool(unpatched) else "false",
            "base_sha": head_sha,
        },
    )
    return 0


def _validate_commander_pyproject_diff(
    before_text: str,
    after_text: str,
    new_version: str,
) -> str:
    before = tomllib.loads(before_text)
    after = tomllib.loads(after_text)

    before_deps = list(before.get("project", {}).get("dependencies", []))
    after_deps = list(after.get("project", {}).get("dependencies", []))
    _require(
        len(before_deps) == len(after_deps), "pyproject.toml project.dependencies length changed"
    )

    old_version: str | None = None
    norm_before: list[str] = []
    norm_after: list[str] = []
    for b_dep, a_dep in zip(before_deps, after_deps, strict=True):
        if str(b_dep).startswith("keepercommander=="):
            old_version = str(b_dep).split("==", 1)[1]
            _require(
                a_dep == f"keepercommander=={new_version}",
                f"Expected keepercommander=={new_version}, got {a_dep!r}",
            )
            norm_before.append("keepercommander==<pinned>")
            norm_after.append("keepercommander==<pinned>")
        else:
            norm_before.append(str(b_dep))
            norm_after.append(str(a_dep))

    _require(old_version is not None, "keepercommander== pin missing from trusted pyproject.toml")
    assert old_version is not None

    before_copy = json.loads(json.dumps(before))
    after_copy = json.loads(json.dumps(after))
    before_copy["project"]["dependencies"] = norm_before
    after_copy["project"]["dependencies"] = norm_after
    _require(
        before_copy == after_copy,
        "Commander bump modified pyproject.toml outside keepercommander== pin",
    )
    return old_version


def _expected_commander_doc_replacement(
    before_text: str,
    *,
    old_sha: str,
    new_sha: str,
    old_version: str,
    new_version: str,
) -> str:
    updated: list[str] = []
    for line in before_text.splitlines(keepends=True):
        if "_DELTA.md" not in line:
            line = line.replace(old_sha, new_sha).replace(old_sha[:8], new_sha[:8])
            line = re.sub(rf"(?<![\d.]){re.escape(old_version)}(?![\d.])", new_version, line)
        updated.append(line)
    return "".join(updated)


def _validate_capability_snapshot(snapshot_text: str, expected_short_sha: str) -> None:
    try:
        snap = json.loads(snapshot_text)
    except json.JSONDecodeError as exc:
        raise BundleValidationError("capability-snapshot.json is not valid JSON") from exc

    expected_keys = {
        "commander_branch",
        "commander_sha",
        "commands",
        "enforcements",
        "generated_at",
        "groups",
        "record_types",
    }
    _require(
        isinstance(snap, dict) and set(snap.keys()) == expected_keys,
        "capability-snapshot.json top-level schema keys mismatch",
    )
    _require(
        snap.get("commander_sha") == expected_short_sha,
        f"capability-snapshot.json commander_sha {snap.get('commander_sha')!r} != {expected_short_sha!r}",
    )
    _require(
        isinstance(snap["commands"], list)
        and isinstance(snap["groups"], list)
        and isinstance(snap["enforcements"], list)
        and isinstance(snap["record_types"], dict),
        "capability-snapshot.json collection types invalid",
    )


def cmd_validate_commander_bump(args: argparse.Namespace) -> int:
    repo_root: Path = args.repo_root.resolve()
    bundle_dir: Path = args.bundle_dir
    allowed_bundle_paths = frozenset(
        {"metadata.json", *(f"files/{p}" for p in COMMANDER_BUMP_ALLOWLIST)}
    )
    _assert_safe_bundle_tree(bundle_dir, allowed_bundle_paths)

    meta_path = bundle_dir / "metadata.json"
    _require(meta_path.is_file(), "Commander bump bundle missing metadata.json")
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise BundleValidationError("Commander bump metadata.json is not valid JSON") from exc

    _require(
        isinstance(meta, dict) and meta.get("schema") == "keeper-commander-bump-bundle.v1",
        "Unsupported Commander bump bundle schema",
    )
    head_sha = _run_git_head_sha(repo_root)
    base_sha = _validate_identifier(str(meta.get("base_sha", "")), SHA40_RE, "base_sha")
    _require(base_sha == head_sha, f"Bundle base_sha {base_sha} != trusted HEAD {head_sha}")

    version = _validate_identifier(str(meta.get("version", "")), SEMVER_RE, "Commander version")
    new_sha = _validate_identifier(str(meta.get("sha", "")), SHA40_RE, "Commander SHA")
    tag = str(meta.get("tag", ""))
    _require(tag == f"v{version}", f"Unexpected Commander tag {tag!r} for version {version}")

    raw_changed = meta.get("changed_files", [])
    _require(
        isinstance(raw_changed, list)
        and bool(raw_changed)
        and all(isinstance(p, str) for p in raw_changed),
        "Commander bump changed_files must be a non-empty list",
    )
    changed_files = list(dict.fromkeys(raw_changed))
    _require(
        len(changed_files) == len(raw_changed) and set(changed_files) <= COMMANDER_BUMP_ALLOWLIST,
        f"Disallowed paths in Commander bump changed_files: {raw_changed!r}",
    )

    actual_bundle_files = (
        sorted(
            p.relative_to(bundle_dir / "files").as_posix()
            for p in (bundle_dir / "files").rglob("*")
            if p.is_file()
        )
        if (bundle_dir / "files").exists()
        else []
    )
    _require(
        sorted(changed_files) == actual_bundle_files,
        f"Bundle files {actual_bundle_files} != metadata changed_files {changed_files}",
    )

    old_sha = (repo_root / ".commander-pin").read_text(encoding="utf-8").strip()
    _validate_identifier(old_sha, SHA40_RE, "trusted .commander-pin")
    old_version = _validate_commander_pyproject_diff(
        (repo_root / "pyproject.toml").read_text(encoding="utf-8"),
        (bundle_dir / "files/pyproject.toml").read_text(encoding="utf-8")
        if "pyproject.toml" in changed_files
        else (repo_root / "pyproject.toml").read_text(encoding="utf-8"),
        version,
    )

    if ".commander-pin" in changed_files:
        pin_text = (bundle_dir / "files/.commander-pin").read_text(encoding="utf-8")
        _require(pin_text == f"{new_sha}\n", "Invalid .commander-pin content in bundle")

    if "uv.lock" in changed_files:
        validate_uv_lock_integrity(
            (bundle_dir / "files/uv.lock").read_text(encoding="utf-8"),
            expected_commander_version=version,
        )

    if ".internal/capability-snapshot.json" in changed_files:
        _validate_capability_snapshot(
            (bundle_dir / "files/.internal/capability-snapshot.json").read_text(encoding="utf-8"),
            new_sha[:8],
        )

    for doc_rel in COMMANDER_PIN_DOC_FILES:
        if doc_rel in changed_files:
            expected_doc = _expected_commander_doc_replacement(
                (repo_root / doc_rel).read_text(encoding="utf-8"),
                old_sha=old_sha,
                new_sha=new_sha,
                old_version=old_version,
                new_version=version,
            )
            actual_doc = (bundle_dir / "files" / doc_rel).read_text(encoding="utf-8")
            _require(
                actual_doc == expected_doc,
                f"Unexpected non-pin content diff in {doc_rel}",
            )

    if "docs/capabilities/CAPABILITY_MATRIX.md" in changed_files:
        matrix_text = (bundle_dir / "files/docs/capabilities/CAPABILITY_MATRIX.md").read_text(
            encoding="utf-8"
        )
        _require(
            matrix_text.startswith("#") and "<script" not in matrix_text.lower(),
            "CAPABILITY_MATRIX.md failed structural safety check",
        )

    _require(
        "cve_findings" not in meta,
        "Commander bump bundle must not carry runner-generated cve_findings",
    )

    branch = f"chore/commander-bump-{version}"
    additions = [
        {
            "path": rel,
            "contents": base64.b64encode((bundle_dir / "files" / rel).read_bytes()).decode("ascii"),
        }
        for rel in changed_files
    ]
    commit_payload = build_graphql_commit_payload(
        repo=args.repo,
        branch=branch,
        expected_head_oid=head_sha,
        headline=f"chore(upstream): bump Keeper Commander to {version}",
        additions=additions,
    )

    pr_body = "\n".join(
        [
            f"Updates the Commander pin to {version} ({new_sha}) and regenerates the upstream capability contracts.",
            "",
            "Per [MAINTAINERS.md](https://github.com/Keeper-Security/keeper-manifest/blob/main/MAINTAINERS.md), "
            "the named owner must review, run canonical gates, and merge or document blockers within "
            "**5 business days** of the upstream release or this bump PR.",
            "",
            f"- [ ] Author docs/capabilities/COMMANDER_{version}_DELTA.md and add navigation/release notes.",
            "- [ ] Update active pin contract tests while preserving historical delta checks.",
            "- [ ] Run scripts/sync_upstream.py and canonical scripts/local_gates/run_local_gates.sh against the pinned source.",
            "- [ ] Confirm capability-matrix accuracy and document blockers before the SLA expires.",
            "",
        ]
    )

    out_dir: Path = args.output_dir
    _atomic_write_text(out_dir / "commit-payload.json", json.dumps(commit_payload))
    _atomic_write_text(out_dir / "pr-body.md", pr_body)

    _write_github_outputs(
        args.github_output,
        {
            "version": version,
            "sha": new_sha,
            "branch": branch,
            "base_sha": head_sha,
        },
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_audit = sub.add_parser("audit", help="Run read-only pip-audit CVE check on uv.lock.")
    p_audit.add_argument("--lockfile", type=Path, default=Path("uv.lock"))
    p_audit.add_argument("--pyproject", type=Path, default=Path("pyproject.toml"))
    p_audit.add_argument("--exported-requirements", type=Path, default=None)
    p_audit.add_argument("--audit-json", type=Path, default=None)
    p_audit.add_argument("--pip-audit-bin", default="uvx")
    p_audit.add_argument("--output-json", type=Path, required=True)
    p_audit.add_argument("--output-markdown", type=Path, default=None)
    p_audit.add_argument("--print-report", action="store_true")

    p_mitigate = sub.add_parser(
        "mitigate", help="Audit, upgrade patchable constraints, and optionally stage bundle."
    )
    p_mitigate.add_argument("--repo-root", type=Path, default=Path("."))
    p_mitigate.add_argument("--exported-requirements", type=Path, default=None)
    p_mitigate.add_argument("--audit-json", type=Path, default=None)
    p_mitigate.add_argument("--pip-audit-bin", default="uvx")
    p_mitigate.add_argument("--uv-bin", default="uv")
    p_mitigate.add_argument("--bundle-dir", type=Path, default=None)
    p_mitigate.add_argument("--github-output", type=Path, default=None)
    p_mitigate.add_argument("--step-summary", type=Path, default=None)
    p_mitigate.add_argument("--print-report", action="store_true")

    p_val_cve = sub.add_parser(
        "validate-bundle", help="Validate CVE mitigation bundle in privileged job."
    )
    p_val_cve.add_argument("--bundle-dir", type=Path, required=True)
    p_val_cve.add_argument("--repo-root", type=Path, default=Path("."))
    p_val_cve.add_argument("--repo", required=True)
    p_val_cve.add_argument("--branch", default="chore/dependency-cve-mitigation")
    p_val_cve.add_argument("--output-dir", type=Path, required=True)
    p_val_cve.add_argument("--github-output", type=Path, default=None)

    p_val_cmd = sub.add_parser(
        "validate-commander-bump",
        help="Validate Commander bump bundle and render GraphQL payload + PR body.",
    )
    p_val_cmd.add_argument("--bundle-dir", type=Path, required=True)
    p_val_cmd.add_argument("--repo-root", type=Path, default=Path("."))
    p_val_cmd.add_argument("--repo", required=True)
    p_val_cmd.add_argument("--output-dir", type=Path, required=True)
    p_val_cmd.add_argument("--github-output", type=Path, default=None)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.subcommand == "audit":
            return cmd_audit(args)
        if args.subcommand == "mitigate":
            return cmd_mitigate(args)
        if args.subcommand == "validate-bundle":
            return cmd_validate_bundle(args)
        if args.subcommand == "validate-commander-bump":
            return cmd_validate_commander_bump(args)
    except BundleValidationError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
