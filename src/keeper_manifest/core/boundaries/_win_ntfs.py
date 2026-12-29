"""Windows NT handle-relative filesystem helpers using ``ntdll.NtCreateFile``.

Every directory traversal step and leaf operation on native Windows opens a
single validated path component strictly relative to an already-opened
``RootDirectory`` NT ``HANDLE`` with ``FILE_OPEN_REPARSE_POINT``. Reparse
points (symlinks and NTFS junctions) are rejected from the opened handle's
``FileBasicInformation`` attributes before returning or modifying anything, so
concurrently renaming a parent directory and replacing it with a junction
cannot redirect child creation, reads, renames, or deletes outside the pinned
directory inode.

All ``ctypes`` function prototypes declare explicit 64-bit-safe ``argtypes``
and ``restype``. Importing this module on POSIX is safe and performs no DLL
loading.
"""

from __future__ import annotations

import errno
import os
import re
import stat
import sys
import unicodedata
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# NTSTATUS values
_STATUS_SUCCESS = 0x00000000
_STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034
_STATUS_OBJECT_PATH_NOT_FOUND = 0xC000003A
_STATUS_OBJECT_NAME_COLLISION = 0xC0000035
_STATUS_OBJECT_NAME_INVALID = 0xC0000033
_STATUS_ACCESS_DENIED = 0xC0000022
_STATUS_SHARING_VIOLATION = 0xC0000043
_STATUS_FILE_IS_A_DIRECTORY = 0xC00000BA
_STATUS_NOT_A_DIRECTORY = 0xC0000103
_STATUS_DIRECTORY_NOT_EMPTY = 0xC0000101
_STATUS_REPARSE_POINT_ENCOUNTERED = 0xC000050B

# OBJECT_ATTRIBUTES.Attributes
_OBJ_CASE_INSENSITIVE = 0x00000040

# DesiredAccess masks
_FILE_READ_DATA = 0x00000001
_FILE_LIST_DIRECTORY = 0x00000001
_FILE_WRITE_DATA = 0x00000002
_FILE_APPEND_DATA = 0x00000004
_FILE_READ_EA = 0x00000008
_FILE_WRITE_EA = 0x00000010
_FILE_TRAVERSE = 0x00000020
_FILE_READ_ATTRIBUTES = 0x00000080
_FILE_WRITE_ATTRIBUTES = 0x00000100
_DELETE = 0x00010000
_READ_CONTROL = 0x00020000
_SYNCHRONIZE = 0x00100000

_DIR_TRAVERSE_ACCESS = _FILE_TRAVERSE | _FILE_READ_ATTRIBUTES | _SYNCHRONIZE
_DIR_TRAVERSE_PRIVATE_ACCESS = _DIR_TRAVERSE_ACCESS | _READ_CONTROL
_DIR_LIST_ACCESS = _FILE_LIST_DIRECTORY | _FILE_TRAVERSE | _FILE_READ_ATTRIBUTES | _SYNCHRONIZE

# Windows security / DACL constants
_SYSTEM_SID = "S-1-5-18"
_BUILTIN_ADMINS_SID = "S-1-5-32-544"
_OWNER_RIGHTS_SID = "S-1-3-4"
_SDDL_REVISION_1 = 1
_SE_FILE_OBJECT = 1
_OWNER_SECURITY_INFORMATION = 0x00000001
_DACL_SECURITY_INFORMATION = 0x00000004
_SE_DACL_PROTECTED = 0x1000
_TOKEN_QUERY = 0x0008
_TOKEN_USER_CLASS = 1
_ACL_SIZE_INFORMATION_CLASS = 2
_ACCESS_ALLOWED_ACE_TYPE = 0
_ACCESS_DENIED_ACE_TYPE = 1
_ALLOWING_EXTENDED_ACE_TYPES = frozenset({4, 5, 9, 11})
_MAX_ANCESTOR_DEPTH = 128

_SID_RE = re.compile(r"^S-1-[0-9]+(?:-[0-9]+)*$")


@dataclass(frozen=True)
class _DaclSnapshot:
    label: str
    owner_sid: str
    dacl_present: bool
    is_protected: bool
    aces: tuple[tuple[int, str], ...]


# ShareAccess flags
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_FILE_SHARE_DELETE = 0x00000004
_FILE_SHARE_ALL = _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE

# CreateDisposition values
_FILE_OPEN = 0x00000001
_FILE_CREATE = 0x00000002

# CreateOptions flags
_FILE_DIRECTORY_FILE = 0x00000001
_FILE_SYNCHRONOUS_IO_NONALERT = 0x00000020
_FILE_NON_DIRECTORY_FILE = 0x00000040
_FILE_OPEN_REPARSE_POINT = 0x00200000

# FileAttributes flags
_FILE_ATTRIBUTE_DIRECTORY = 0x00000010
_FILE_ATTRIBUTE_NORMAL = 0x00000080
_FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400

# FILE_INFORMATION_CLASS values
_CLASS_FILE_BASIC_INFORMATION = 4
_CLASS_FILE_STANDARD_INFORMATION = 5
_CLASS_FILE_RENAME_INFORMATION = 10
_CLASS_FILE_DISPOSITION_INFORMATION = 13
_CLASS_FILE_DISPOSITION_INFORMATION_EX = 64
_CLASS_FILE_RENAME_INFORMATION_EX = 65

# Rename / Disposition Ex flags
_FILE_RENAME_FLAG_REPLACE_IF_EXISTS = 0x00000001
_FILE_RENAME_FLAG_POSIX_SEMANTICS = 0x00000002
_FILE_DISPOSITION_DELETE = 0x00000001
_FILE_DISPOSITION_POSIX_SEMANTICS = 0x00000002

# DuplicateHandle option
_DUPLICATE_SAME_ACCESS = 0x00000002

# Invalid handle sentinel
_INVALID_HANDLE_VALUE = -1

_WINDOWS_RESERVED_DEVICE_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "CONOUT$",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


def is_available() -> bool:
    """Return True when native Windows NT handle-relative APIs are available."""
    return sys.platform == "win32" and os.name == "nt"


def _validate_sid_string(sid: str, *, label: str = "Windows SID") -> str:
    """Validate strict Windows SID string syntax matching ``^S-1-[0-9-]+$``."""
    if not isinstance(sid, str) or not _SID_RE.fullmatch(sid):
        raise PermissionError(f"{label} returned invalid Windows SID string: {sid!r}")
    return sid


def _allowed_private_sids(owner_sid: str) -> frozenset[str]:
    """Return the trusted principal SIDs allowed in a private NTFS DACL."""
    validated = _validate_sid_string(owner_sid, label="current Windows user")
    return frozenset({validated, _SYSTEM_SID, _BUILTIN_ADMINS_SID})


def _private_sddl(owner_sid: str, *, is_dir: bool) -> str:
    """Return a protected private SDDL string for a file or directory."""
    validated = _validate_sid_string(owner_sid, label="current Windows user")
    inherit = "OICI" if is_dir else ""
    return f"D:P(A;{inherit};FA;;;{validated})(A;{inherit};FA;;;SY)(A;{inherit};FA;;;BA)"


def _validate_dacl_snapshot(
    *,
    owner_sid: str,
    current_user_sid: str,
    dacl_present: bool,
    is_protected: bool,
    aces: list[tuple[int, str]],
    require_protected: bool,
    label: str,
) -> None:
    """Validate a parsed NTFS DACL snapshot and fail closed without rewriting ACLs."""
    allowed = _allowed_private_sids(current_user_sid)
    validated_owner = _validate_sid_string(owner_sid, label=f"{label} owner")
    if validated_owner not in allowed:
        raise PermissionError(
            f"{label} is owned by untrusted Windows principal {validated_owner!r}; "
            f"choose a private path owned by the current user, SYSTEM, or Administrators "
            f"(ACL left unchanged)"
        )
    if not dacl_present:
        raise PermissionError(
            f"{label} has a NULL DACL (grants unrestricted access); "
            f"choose a private directory or restrict permissions (ACL left unchanged)"
        )
    if require_protected and not is_protected:
        raise PermissionError(
            f"{label} DACL is not protected against inheritance (SE_DACL_PROTECTED missing); "
            f"ACL left unchanged"
        )
    # OWNER RIGHTS (S-1-3-4) grants rights only to the object owner, already
    # validated above as trusted; keep it out of _allowed_private_sids().
    allowed_ace_sids = allowed | {_OWNER_RIGHTS_SID}
    for ace_type, sid in aces:
        if ace_type == _ACCESS_DENIED_ACE_TYPE:
            continue
        if ace_type == _ACCESS_ALLOWED_ACE_TYPE:
            if sid not in allowed_ace_sids:
                raise PermissionError(
                    f"{label} grants access to untrusted Windows principal {sid!r}; "
                    f"choose a private directory restricted to the current user, SYSTEM, and "
                    f"Administrators (ACL left unchanged)"
                )
            continue
        if ace_type in _ALLOWING_EXTENDED_ACE_TYPES:
            raise PermissionError(
                f"{label} contains unsupported access-allowing ACE type {ace_type}; "
                f"choose a private directory restricted to the current user, SYSTEM, and "
                f"Administrators (ACL left unchanged)"
            )


def _validate_dacl_chain(
    *,
    target: _DaclSnapshot,
    ancestors_nearest_first: Sequence[_DaclSnapshot],
    current_user_sid: str,
    require_protected: bool,
    reached_volume_root: bool,
    max_depth: int = _MAX_ANCESTOR_DEPTH,
) -> None:
    """Validate *target* and, if unprotected, verify ancestors up to a protected boundary or root."""
    _validate_dacl_snapshot(
        owner_sid=target.owner_sid,
        current_user_sid=current_user_sid,
        dacl_present=target.dacl_present,
        is_protected=target.is_protected,
        aces=list(target.aces),
        require_protected=require_protected,
        label=target.label,
    )
    if target.is_protected:
        return
    if len(ancestors_nearest_first) > max_depth:
        raise PermissionError(
            f"{target.label} ancestor chain exceeds maximum verification depth ({max_depth}); "
            f"ACL left unchanged"
        )
    for anc in ancestors_nearest_first:
        _validate_dacl_snapshot(
            owner_sid=anc.owner_sid,
            current_user_sid=current_user_sid,
            dacl_present=anc.dacl_present,
            is_protected=anc.is_protected,
            aces=list(anc.aces),
            require_protected=False,
            label=f"{target.label} ancestor ({anc.label})",
        )
        if anc.is_protected:
            return
    if not reached_volume_root:
        raise PermissionError(
            f"{target.label} DACL is not protected and ancestor chain did not reach a "
            f"protected boundary or volume root; ACL left unchanged"
        )


def _validate_single_segment(segment: str, *, label: str) -> str:
    """Ensure *segment* is a single safe NTFS path component with no separators or ADS."""
    if not segment or segment in {".", ".."} or set(segment) == {"."}:
        raise ValueError(f"{label} invalid path segment: {segment!r}")
    if "\x00" in segment or "/" in segment or "\\" in segment or ":" in segment:
        raise ValueError(f"{label} invalid path segment: {segment!r}")
    if segment.endswith((".", " ")):
        raise ValueError(f"{label} trailing dot or space refused: {segment!r}")
    if any(
        ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F or unicodedata.category(ch) == "Cf"
        for ch in segment
    ):
        raise ValueError(f"{label} control or invisible character refused: {segment!r}")
    cleaned = "".join(
        ch for ch in unicodedata.normalize("NFKC", segment) if unicodedata.category(ch) != "Cf"
    )
    if not cleaned or cleaned in {".", ".."} or set(cleaned) == {"."}:
        raise ValueError(f"{label} invalid path segment: {segment!r}")
    if "/" in cleaned or "\\" in cleaned or ":" in cleaned:
        raise ValueError(f"{label} invalid path segment: {segment!r}")
    stem = cleaned.split(".", 1)[0].strip().rstrip(" .").casefold()
    if stem in {name.casefold() for name in _WINDOWS_RESERVED_DEVICE_NAMES}:
        raise ValueError(f"{label} reserved Windows device name refused: {segment!r}")
    return segment


def _ntstatus_u32(status: int) -> int:
    return status & 0xFFFFFFFF


def _raise_for_ntstatus(status: int, *, label: str, segment: str) -> None:
    code = _ntstatus_u32(status)
    if code == _STATUS_SUCCESS:
        return
    if code in {_STATUS_OBJECT_NAME_NOT_FOUND, _STATUS_OBJECT_PATH_NOT_FOUND}:
        raise FileNotFoundError(errno.ENOENT, f"{label} not found: {segment}", segment)
    if code == _STATUS_OBJECT_NAME_COLLISION:
        raise FileExistsError(errno.EEXIST, f"{label} already exists: {segment}", segment)
    if code == _STATUS_ACCESS_DENIED:
        raise PermissionError(errno.EACCES, f"{label} access denied: {segment}", segment)
    if code == _STATUS_SHARING_VIOLATION:
        raise PermissionError(errno.EACCES, f"{label} sharing violation: {segment}", segment)
    if code == _STATUS_FILE_IS_A_DIRECTORY:
        raise IsADirectoryError(errno.EISDIR, f"{label} is a directory: {segment}", segment)
    if code == _STATUS_NOT_A_DIRECTORY:
        raise NotADirectoryError(errno.ENOTDIR, f"{label} is not a directory: {segment}", segment)
    if code == _STATUS_REPARSE_POINT_ENCOUNTERED:
        raise ValueError(f"{label} refused symlink or junction: {segment!r}")
    if code == _STATUS_OBJECT_NAME_INVALID:
        raise ValueError(f"{label} invalid path segment: {segment!r}")
    if code == _STATUS_DIRECTORY_NOT_EMPTY:
        raise OSError(errno.ENOTEMPTY, f"{label} directory not empty: {segment}", segment)
    raise OSError(errno.EIO, f"{label} NT error 0x{code:08x}: {segment}", segment)


if sys.platform == "win32":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    class _UNICODE_STRING(ctypes.Structure):
        _fields_ = [
            ("Length", wintypes.USHORT),
            ("MaximumLength", wintypes.USHORT),
            ("Buffer", wintypes.LPWSTR),
        ]

    class _OBJECT_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("Length", wintypes.ULONG),
            ("RootDirectory", wintypes.HANDLE),
            ("ObjectName", ctypes.POINTER(_UNICODE_STRING)),
            ("Attributes", wintypes.ULONG),
            ("SecurityDescriptor", ctypes.c_void_p),
            ("SecurityQualityOfService", ctypes.c_void_p),
        ]

    class _IO_STATUS_UNION(ctypes.Union):
        _fields_ = [
            ("Status", ctypes.c_long),
            ("Pointer", ctypes.c_void_p),
        ]

    class _IO_STATUS_BLOCK(ctypes.Structure):
        _anonymous_ = ("_status",)
        _fields_ = [
            ("_status", _IO_STATUS_UNION),
            ("Information", ctypes.c_size_t),
        ]

    class _FILE_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("CreationTime", ctypes.c_longlong),
            ("LastAccessTime", ctypes.c_longlong),
            ("LastWriteTime", ctypes.c_longlong),
            ("ChangeTime", ctypes.c_longlong),
            ("FileAttributes", wintypes.ULONG),
            ("_pad", wintypes.ULONG),
        ]

    class _FILE_STANDARD_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("AllocationSize", ctypes.c_longlong),
            ("EndOfFile", ctypes.c_longlong),
            ("NumberOfLinks", wintypes.ULONG),
            ("DeletePending", ctypes.c_ubyte),
            ("Directory", ctypes.c_ubyte),
            ("_pad", ctypes.c_ubyte * 2),
        ]

    class _FILE_DISPOSITION_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("DeleteFile", ctypes.c_ubyte),
        ]

    class _FILE_DISPOSITION_INFORMATION_EX(ctypes.Structure):
        _fields_ = [
            ("Flags", wintypes.ULONG),
        ]

    class _FILE_RENAME_INFO_HEADER(ctypes.Structure):
        _fields_ = [
            ("ReplaceIfExists", ctypes.c_ubyte),
            ("RootDirectory", wintypes.HANDLE),
            ("FileNameLength", wintypes.ULONG),
            ("FileName", wintypes.WCHAR * 1),
        ]

    class _FILE_RENAME_INFO_EX_HEADER(ctypes.Structure):
        _fields_ = [
            ("Flags", wintypes.ULONG),
            ("RootDirectory", wintypes.HANDLE),
            ("FileNameLength", wintypes.ULONG),
            ("FileName", wintypes.WCHAR * 1),
        ]

    class _SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("Sid", ctypes.c_void_p),
            ("Attributes", wintypes.DWORD),
        ]

    class _TOKEN_USER(ctypes.Structure):
        _fields_ = [
            ("User", _SID_AND_ATTRIBUTES),
        ]

    class _ACL_SIZE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("AceCount", wintypes.DWORD),
            ("AclBytesInUse", wintypes.DWORD),
            ("AclBytesFree", wintypes.DWORD),
        ]

    class _ACE_HEADER(ctypes.Structure):
        _fields_ = [
            ("AceType", ctypes.c_ubyte),
            ("AceFlags", ctypes.c_ubyte),
            ("AceSize", wintypes.WORD),
        ]

    _ntdll: Any = ctypes.WinDLL("ntdll", use_last_error=True)
    _kernel32: Any = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32: Any = ctypes.WinDLL("advapi32", use_last_error=True)

    _ntdll.NtCreateFile.argtypes = [
        ctypes.POINTER(wintypes.HANDLE),
        wintypes.ULONG,
        ctypes.POINTER(_OBJECT_ATTRIBUTES),
        ctypes.POINTER(_IO_STATUS_BLOCK),
        ctypes.POINTER(ctypes.c_longlong),
        wintypes.ULONG,
        wintypes.ULONG,
        wintypes.ULONG,
        wintypes.ULONG,
        ctypes.c_void_p,
        wintypes.ULONG,
    ]
    _ntdll.NtCreateFile.restype = ctypes.c_long

    _ntdll.NtQueryInformationFile.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_IO_STATUS_BLOCK),
        ctypes.c_void_p,
        wintypes.ULONG,
        ctypes.c_int,
    ]
    _ntdll.NtQueryInformationFile.restype = ctypes.c_long

    _ntdll.NtSetInformationFile.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_IO_STATUS_BLOCK),
        ctypes.c_void_p,
        wintypes.ULONG,
        ctypes.c_int,
    ]
    _ntdll.NtSetInformationFile.restype = ctypes.c_long

    _ntdll.NtFlushBuffersFile.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_IO_STATUS_BLOCK),
    ]
    _ntdll.NtFlushBuffersFile.restype = ctypes.c_long

    _ntdll.NtClose.argtypes = [wintypes.HANDLE]
    _ntdll.NtClose.restype = ctypes.c_long

    _kernel32.GetCurrentProcess.argtypes = []
    _kernel32.GetCurrentProcess.restype = wintypes.HANDLE

    _kernel32.DuplicateHandle.argtypes = [
        wintypes.HANDLE,
        wintypes.HANDLE,
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.HANDLE),
        wintypes.DWORD,
        wintypes.BOOL,
        wintypes.DWORD,
    ]
    _kernel32.DuplicateHandle.restype = wintypes.BOOL

    _kernel32.GetFinalPathNameByHandleW.argtypes = [
        wintypes.HANDLE,
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    _kernel32.GetFinalPathNameByHandleW.restype = wintypes.DWORD

    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL

    _kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    _kernel32.LocalFree.restype = wintypes.HLOCAL

    _advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    _advapi32.OpenProcessToken.restype = wintypes.BOOL

    _advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _advapi32.GetTokenInformation.restype = wintypes.BOOL

    _advapi32.IsValidSid.argtypes = [ctypes.c_void_p]
    _advapi32.IsValidSid.restype = wintypes.BOOL

    _advapi32.IsValidAcl.argtypes = [ctypes.c_void_p]
    _advapi32.IsValidAcl.restype = wintypes.BOOL

    _advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

    _advapi32.GetSecurityInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _advapi32.GetSecurityInfo.restype = wintypes.DWORD

    _advapi32.GetSecurityDescriptorControl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.WORD),
        ctypes.POINTER(wintypes.DWORD),
    ]
    _advapi32.GetSecurityDescriptorControl.restype = wintypes.BOOL

    _advapi32.GetAclInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_int,
    ]
    _advapi32.GetAclInformation.restype = wintypes.BOOL

    _advapi32.GetAce.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _advapi32.GetAce.restype = wintypes.BOOL

    def _sid_ptr_to_string(sid_ptr: ctypes.c_void_p, *, label: str) -> str:
        if not sid_ptr.value or not _advapi32.IsValidSid(sid_ptr):
            raise PermissionError(f"{label} returned an invalid Windows SID")
        str_ptr = ctypes.c_void_p()
        if (
            not _advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(str_ptr))
            or not str_ptr.value
        ):
            err = ctypes.get_last_error()
            raise PermissionError(f"{label} ConvertSidToStringSidW failed (err={err})")
        try:
            return _validate_sid_string(ctypes.wstring_at(str_ptr.value), label=label)
        finally:
            _kernel32.LocalFree(str_ptr)

    def _current_user_sid_string() -> str:
        token = wintypes.HANDLE()
        if (
            not _advapi32.OpenProcessToken(
                _kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)
            )
            or not token.value
        ):
            err = ctypes.get_last_error()
            raise PermissionError(f"OpenProcessToken failed (err={err})")
        try:
            needed = wintypes.DWORD(0)
            _advapi32.GetTokenInformation(token, _TOKEN_USER_CLASS, None, 0, ctypes.byref(needed))
            if needed.value < ctypes.sizeof(_TOKEN_USER):
                err = ctypes.get_last_error()
                raise PermissionError(
                    f"GetTokenInformation(TokenUser) sizing failed (err={err}, size={needed.value})"
                )
            buf = ctypes.create_string_buffer(needed.value)
            if not _advapi32.GetTokenInformation(
                token, _TOKEN_USER_CLASS, buf, needed.value, ctypes.byref(needed)
            ):
                err = ctypes.get_last_error()
                raise PermissionError(f"GetTokenInformation(TokenUser) failed (err={err})")
            token_user = _TOKEN_USER.from_buffer(buf)
            return _sid_ptr_to_string(
                ctypes.c_void_p(token_user.User.Sid), label="current Windows user"
            )
        finally:
            _kernel32.CloseHandle(token)

    @contextmanager
    def _build_private_security_descriptor(is_dir: bool) -> Iterator[int]:
        """Allocate a protected private SECURITY_DESCRIPTOR freed via ``LocalFree``."""
        owner_sid = _current_user_sid_string()
        sddl = _private_sddl(owner_sid, is_dir=is_dir)
        p_sd = ctypes.c_void_p()
        if (
            not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, _SDDL_REVISION_1, ctypes.byref(p_sd), None
            )
            or not p_sd.value
        ):
            err = ctypes.get_last_error()
            raise PermissionError(
                f"ConvertStringSecurityDescriptorToSecurityDescriptorW failed (err={err})"
            )
        try:
            yield int(p_sd.value)
        finally:
            _kernel32.LocalFree(p_sd)

    def _read_handle_dacl_snapshot(handle: int, *, label: str) -> _DaclSnapshot:
        """Read the owner SID, protection flag, and ACE list bound to open NT *handle*."""
        p_owner = ctypes.c_void_p()
        p_dacl = ctypes.c_void_p()
        p_sd = ctypes.c_void_p()
        status = int(
            _advapi32.GetSecurityInfo(
                wintypes.HANDLE(handle),
                _SE_FILE_OBJECT,
                _DACL_SECURITY_INFORMATION | _OWNER_SECURITY_INFORMATION,
                ctypes.byref(p_owner),
                None,
                ctypes.byref(p_dacl),
                None,
                ctypes.byref(p_sd),
            )
        )
        if status != 0 or not p_sd.value:
            raise PermissionError(
                f"{label} Windows GetSecurityInfo failed (status={status}); ACL left unchanged"
            )
        try:
            owner_sid = _sid_ptr_to_string(p_owner, label=f"{label} owner")
            control = wintypes.WORD(0)
            revision = wintypes.DWORD(0)
            if not _advapi32.GetSecurityDescriptorControl(
                p_sd, ctypes.byref(control), ctypes.byref(revision)
            ):
                err = ctypes.get_last_error()
                raise PermissionError(
                    f"{label} GetSecurityDescriptorControl failed (err={err}); ACL left unchanged"
                )
            is_protected = bool(control.value & _SE_DACL_PROTECTED)
            if not p_dacl.value:
                return _DaclSnapshot(
                    label=label,
                    owner_sid=owner_sid,
                    dacl_present=False,
                    is_protected=is_protected,
                    aces=(),
                )
            if not _advapi32.IsValidAcl(p_dacl):
                raise PermissionError(f"{label} Windows DACL is malformed; ACL left unchanged")
            acl_info = _ACL_SIZE_INFORMATION()
            if not _advapi32.GetAclInformation(
                p_dacl,
                ctypes.byref(acl_info),
                ctypes.sizeof(acl_info),
                _ACL_SIZE_INFORMATION_CLASS,
            ):
                err = ctypes.get_last_error()
                raise PermissionError(
                    f"{label} Windows GetAclInformation failed (err={err}); ACL left unchanged"
                )
            aces: list[tuple[int, str]] = []
            for idx in range(acl_info.AceCount):
                p_ace = ctypes.c_void_p()
                if not _advapi32.GetAce(p_dacl, idx, ctypes.byref(p_ace)) or not p_ace.value:
                    err = ctypes.get_last_error()
                    raise PermissionError(
                        f"{label} Windows GetAce({idx}) failed (err={err}); ACL left unchanged"
                    )
                hdr = _ACE_HEADER.from_address(p_ace.value)
                if hdr.AceSize < ctypes.sizeof(_ACE_HEADER) or hdr.AceSize > acl_info.AclBytesInUse:
                    raise PermissionError(
                        f"{label} Windows DACL has malformed ACE size {hdr.AceSize}; "
                        f"ACL left unchanged"
                    )
                ace_type = int(hdr.AceType)
                if ace_type in (_ACCESS_ALLOWED_ACE_TYPE, _ACCESS_DENIED_ACE_TYPE):
                    if hdr.AceSize < 16:
                        raise PermissionError(
                            f"{label} Windows DACL has truncated ACE; ACL left unchanged"
                        )
                    sid_str = _sid_ptr_to_string(
                        ctypes.c_void_p(p_ace.value + 8), label=f"{label} ACE[{idx}]"
                    )
                    aces.append((ace_type, sid_str))
                else:
                    aces.append((ace_type, ""))
            return _DaclSnapshot(
                label=label,
                owner_sid=owner_sid,
                dacl_present=True,
                is_protected=is_protected,
                aces=tuple(aces),
            )
        finally:
            _kernel32.LocalFree(p_sd)

    def _final_path_for_handle(handle: int, *, label: str) -> str:
        """Return normalized DOS path for open NT *handle* via ``GetFinalPathNameByHandleW``."""
        buf_len = 512
        while buf_len <= 32768:
            buf = ctypes.create_unicode_buffer(buf_len)
            needed = int(
                _kernel32.GetFinalPathNameByHandleW(wintypes.HANDLE(handle), buf, buf_len, 0)
            )
            if needed == 0:
                err = ctypes.get_last_error()
                raise PermissionError(
                    f"{label} GetFinalPathNameByHandleW failed (err={err}); ACL left unchanged"
                )
            if needed < buf_len:
                raw = buf.value
                if raw[:8].upper() == "\\\\?\\UNC\\":
                    return f"\\\\{raw[8:]}"
                if raw.startswith("\\\\?\\"):
                    return raw[4:]
                return raw
            buf_len = max(buf_len * 2, needed + 1)
        raise PermissionError(
            f"{label} final path exceeded maximum verification length; ACL left unchanged"
        )

    def _open_dir_for_ancestor_check(
        name: str, *, root_handle: int | None, label: str
    ) -> tuple[int, PermissionError | None]:
        """Open one ancestor directory with ``FILE_OPEN_REPARSE_POINT``; tolerate missing READ_CONTROL."""
        opts = _FILE_DIRECTORY_FILE | _FILE_OPEN_REPARSE_POINT | _FILE_SYNCHRONOUS_IO_NONALERT
        try:
            handle, _info = _nt_create_file(
                name,
                root_handle=root_handle,
                desired_access=_DIR_TRAVERSE_PRIVATE_ACCESS,
                file_attributes=0,
                share_access=_FILE_SHARE_ALL,
                create_disposition=_FILE_OPEN,
                create_options=opts,
                label=label,
            )
            return handle, None
        except PermissionError as read_ctrl_exc:
            handle, _info = _nt_create_file(
                name,
                root_handle=root_handle,
                desired_access=_DIR_TRAVERSE_ACCESS,
                file_attributes=0,
                share_access=_FILE_SHARE_ALL,
                create_disposition=_FILE_OPEN,
                create_options=opts,
                label=label,
            )
            return handle, read_ctrl_exc

    def _verify_unprotected_handle_ancestors(
        handle: int,
        *,
        target: _DaclSnapshot,
        current_user_sid: str,
        require_protected: bool,
        label: str,
    ) -> None:
        """Walk ancestors of an unprotected handle up to a protected boundary or volume root."""
        final_path = Path(_final_path_for_handle(handle, label=label))
        if (
            "\x00" in os.fspath(final_path)
            or ".." in final_path.parts
            or not final_path.is_absolute()
        ):
            raise PermissionError(
                f"{label} resolved to invalid path while checking ancestor DACLs; ACL left unchanged"
            )
        clean_parts = [part for part in final_path.parts if part != "."]
        if not clean_parts:
            raise PermissionError(
                f"{label} resolved to empty path while checking ancestor DACLs; ACL left unchanged"
            )
        anchor = clean_parts[0]
        walk_parts = clean_parts[1:]
        if not walk_parts:
            return
        ancestor_parts = walk_parts[:-1]
        if len(ancestor_parts) > _MAX_ANCESTOR_DEPTH:
            raise PermissionError(
                f"{label} ancestor chain exceeds maximum verification depth "
                f"({_MAX_ANCESTOR_DEPTH}); ACL left unchanged"
            )
        nt_anchor = _anchor_to_nt_path(anchor)
        opened: list[tuple[int, str, PermissionError | None]] = []
        try:
            try:
                root_h, root_err = _open_dir_for_ancestor_check(
                    nt_anchor, root_handle=None, label=f"{label} ancestor ({anchor})"
                )
            except (OSError, ValueError) as exc:
                raise PermissionError(
                    f"{label} ancestor ({anchor}) could not be opened for DACL verification; "
                    f"ACL left unchanged"
                ) from exc
            opened.append((root_h, anchor, root_err))
            _reject_reparse_or_wrong_type(
                root_h, expect_dir=True, label=f"{label} ancestor", name=anchor
            )

            cur_path = anchor
            for seg in ancestor_parts:
                safe = _validate_single_segment(seg, label=f"{label} ancestor")
                cur_path = os.path.join(cur_path, safe)
                try:
                    anc_h, anc_err = _open_dir_for_ancestor_check(
                        safe, root_handle=opened[-1][0], label=f"{label} ancestor ({cur_path})"
                    )
                except (OSError, ValueError) as exc:
                    raise PermissionError(
                        f"{label} ancestor ({cur_path}) could not be opened for DACL verification; "
                        f"ACL left unchanged"
                    ) from exc
                opened.append((anc_h, cur_path, anc_err))
                _reject_reparse_or_wrong_type(
                    anc_h, expect_dir=True, label=f"{label} ancestor", name=safe
                )

            # Confirm the walked parent still contains the exact inode of *handle*.
            try:
                target_st, target_attrs = stat_child(
                    opened[-1][0], walk_parts[-1], label=f"{label} ancestor check"
                )
                target_id = handle_dev_ino(handle, label=label)
            except (OSError, ValueError) as exc:
                raise PermissionError(
                    f"{label} could not be re-verified during ancestor DACL verification; "
                    f"ACL left unchanged"
                ) from exc
            if target_attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
                raise PermissionError(
                    f"{label} became a symlink or junction during ancestor DACL verification; "
                    f"ACL left unchanged"
                )
            if (target_st.st_dev, target_st.st_ino) != target_id:
                raise PermissionError(
                    f"{label} moved during ancestor DACL verification; ACL left unchanged"
                )

            ancestors_nearest_first: list[_DaclSnapshot] = []
            for anc_h, anc_path, anc_err in reversed(opened):
                if anc_err is not None:
                    raise PermissionError(
                        f"{label} ancestor ({anc_path}) DACL is unreadable; ACL left unchanged"
                    ) from anc_err
                anc_snap = _read_handle_dacl_snapshot(anc_h, label=anc_path)
                ancestors_nearest_first.append(anc_snap)
                if anc_snap.is_protected:
                    break
            _validate_dacl_chain(
                target=target,
                ancestors_nearest_first=ancestors_nearest_first,
                current_user_sid=current_user_sid,
                require_protected=require_protected,
                reached_volume_root=len(ancestors_nearest_first) == len(opened),
            )
        finally:
            for anc_h, _anc_path, _anc_err in reversed(opened):
                close_handle(anc_h)

    def verify_private_handle_dacl(
        handle: int,
        *,
        require_protected: bool,
        label: str = "path",
    ) -> None:
        """Verify the DACL bound to open NT *handle* fails closed on broad or unprotected ACLs."""
        current_user_sid = _current_user_sid_string()
        snapshot = _read_handle_dacl_snapshot(handle, label=label)
        _validate_dacl_snapshot(
            owner_sid=snapshot.owner_sid,
            current_user_sid=current_user_sid,
            dacl_present=snapshot.dacl_present,
            is_protected=snapshot.is_protected,
            aces=list(snapshot.aces),
            require_protected=require_protected,
            label=label,
        )
        if not snapshot.is_protected:
            _verify_unprotected_handle_ancestors(
                handle,
                target=snapshot,
                current_user_sid=current_user_sid,
                require_protected=require_protected,
                label=label,
            )

    def _make_unicode_string(text: str) -> tuple[_UNICODE_STRING, Any]:
        byte_len = len(text.encode("utf-16-le"))
        if byte_len > 0xFFFD:
            raise ValueError("NT path segment exceeds UNICODE_STRING length limit")
        buf = ctypes.create_unicode_buffer(text)
        ustr = _UNICODE_STRING()
        ustr.Length = byte_len
        ustr.MaximumLength = byte_len + 2
        ustr.Buffer = ctypes.cast(buf, wintypes.LPWSTR)
        return ustr, buf

    def _init_object_attributes(
        ustr: _UNICODE_STRING,
        root_handle: int | None,
        *,
        security_descriptor: int | None = None,
    ) -> _OBJECT_ATTRIBUTES:
        oa = _OBJECT_ATTRIBUTES()
        oa.Length = ctypes.sizeof(_OBJECT_ATTRIBUTES)
        oa.RootDirectory = wintypes.HANDLE(root_handle) if root_handle is not None else None
        oa.ObjectName = ctypes.pointer(ustr)
        oa.Attributes = _OBJ_CASE_INSENSITIVE
        oa.SecurityDescriptor = (
            ctypes.c_void_p(security_descriptor) if security_descriptor is not None else None
        )
        oa.SecurityQualityOfService = None
        return oa

    def _nt_create_file(
        name: str,
        *,
        root_handle: int | None,
        desired_access: int,
        file_attributes: int,
        share_access: int,
        create_disposition: int,
        create_options: int,
        label: str,
        security_descriptor: int | None = None,
    ) -> tuple[int, int]:
        ustr, _buf = _make_unicode_string(name)
        oa = _init_object_attributes(ustr, root_handle, security_descriptor=security_descriptor)
        iosb = _IO_STATUS_BLOCK()
        handle = wintypes.HANDLE()
        status = int(
            _ntdll.NtCreateFile(
                ctypes.byref(handle),
                desired_access,
                ctypes.byref(oa),
                ctypes.byref(iosb),
                None,
                file_attributes,
                share_access,
                create_disposition,
                create_options,
                None,
                0,
            )
        )
        if _ntstatus_u32(status) != _STATUS_SUCCESS:
            _raise_for_ntstatus(status, label=label, segment=name)
        hval = handle.value
        if hval is None or hval == 0 or hval == _INVALID_HANDLE_VALUE:
            raise OSError(errno.EIO, f"{label} returned invalid NT handle: {name}")
        return int(hval), int(iosb.Information)

    def _query_basic_info(handle: int, *, label: str) -> _FILE_BASIC_INFORMATION:
        iosb = _IO_STATUS_BLOCK()
        info = _FILE_BASIC_INFORMATION()
        status = int(
            _ntdll.NtQueryInformationFile(
                wintypes.HANDLE(handle),
                ctypes.byref(iosb),
                ctypes.byref(info),
                ctypes.sizeof(info),
                _CLASS_FILE_BASIC_INFORMATION,
            )
        )
        _raise_for_ntstatus(status, label=label, segment="handle")
        return info

    def _query_standard_info(handle: int, *, label: str) -> _FILE_STANDARD_INFORMATION:
        iosb = _IO_STATUS_BLOCK()
        info = _FILE_STANDARD_INFORMATION()
        status = int(
            _ntdll.NtQueryInformationFile(
                wintypes.HANDLE(handle),
                ctypes.byref(iosb),
                ctypes.byref(info),
                ctypes.sizeof(info),
                _CLASS_FILE_STANDARD_INFORMATION,
            )
        )
        _raise_for_ntstatus(status, label=label, segment="handle")
        return info

    def _query_file_stat(handle: int, *, label: str) -> os.stat_result:
        """Return ``os.stat_result`` via CPython's ``os.fstat`` on a duplicated handle.

        Using ``os.fstat`` avoids the 32-bit vs 64-bit ``st_dev`` mismatch between
        ``GetFileInformationByHandle`` and Python 3.12+ ``os.lstat``.
        """
        dup = duplicate_handle(handle, label=label)
        fd = _wrap_handle_as_fd(dup, os.O_RDONLY | os.O_BINARY)
        try:
            return os.fstat(fd)
        finally:
            os.close(fd)

    def close_handle(handle: int) -> None:
        """Close an NT ``HANDLE`` safely (ignoring already-closed errors)."""
        if handle and handle != _INVALID_HANDLE_VALUE:
            _ntdll.NtClose(wintypes.HANDLE(handle))

    def duplicate_handle(handle: int, *, label: str = "handle") -> int:
        """Duplicate an NT ``HANDLE`` with the same access rights."""
        proc = _kernel32.GetCurrentProcess()
        dup = wintypes.HANDLE()
        ok = _kernel32.DuplicateHandle(
            proc,
            wintypes.HANDLE(handle),
            proc,
            ctypes.byref(dup),
            0,
            False,
            _DUPLICATE_SAME_ACCESS,
        )
        if not ok or not dup.value:
            err = ctypes.get_last_error()
            raise OSError(err or errno.EIO, f"{label} DuplicateHandle failed")
        return int(dup.value)

    def handle_file_attributes(handle: int, *, label: str = "handle") -> int:
        """Return raw NTFS ``FileAttributes`` for an open ``HANDLE``."""
        return int(_query_basic_info(handle, label=label).FileAttributes)

    def handle_stat(handle: int, *, label: str = "handle") -> os.stat_result:
        """Return an ``os.stat_result`` for an open NT ``HANDLE``."""
        return _query_file_stat(handle, label=label)

    def handle_dev_ino(handle: int, *, label: str = "handle") -> tuple[int, int]:
        """Return ``(st_dev, st_ino)`` matching ``os.lstat`` for an open NT ``HANDLE``."""
        st = _query_file_stat(handle, label=label)
        return (st.st_dev, st.st_ino)

    def handle_is_reparse_point(handle: int, *, label: str = "handle") -> bool:
        """Return True if *handle* refers to a symlink, junction, or other NTFS reparse point."""
        return bool(handle_file_attributes(handle, label=label) & _FILE_ATTRIBUTE_REPARSE_POINT)

    def _reject_reparse_or_wrong_type(
        handle: int, *, expect_dir: bool, label: str, name: str
    ) -> None:
        basic = _query_basic_info(handle, label=label)
        if basic.FileAttributes & _FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError(f"{label} refused symlink or junction: {name!r}")
        std = _query_standard_info(handle, label=label)
        is_dir = bool(std.Directory) or bool(basic.FileAttributes & _FILE_ATTRIBUTE_DIRECTORY)
        if expect_dir and not is_dir:
            raise NotADirectoryError(errno.ENOTDIR, f"{label} is not a directory: {name}", name)
        if not expect_dir and is_dir:
            raise IsADirectoryError(errno.EISDIR, f"{label} is a directory: {name}", name)

    def _anchor_to_nt_path(anchor: str) -> str:
        if anchor.startswith("\\\\?\\") or anchor.startswith("\\\\.\\"):
            raise ValueError(f"unsupported Windows device path anchor: {anchor!r}")
        if anchor.startswith("\\\\"):
            stripped = anchor.lstrip("\\")
            return f"\\??\\UNC\\{stripped}"
        if len(anchor) >= 2 and anchor[0].isalpha() and anchor[1] == ":":
            norm = anchor if anchor.endswith("\\") else f"{anchor}\\"
            return f"\\??\\{norm}"
        raise ValueError(f"unsupported Windows root anchor: {anchor!r}")

    def open_dir_handle_no_follow(
        root: Path,
        *,
        label: str = "workspace",
        create_missing: bool = False,
        private: bool = False,
        verify_existing_target: bool | None = None,
    ) -> tuple[Path, int, os.stat_result]:
        """Walk *root* from the NTFS volume anchor via handle-relative ``NtCreateFile``."""
        raw_root = Path(root)
        raw_str = os.fspath(raw_root)
        if "\x00" in raw_str or ".." in raw_root.parts:
            raise ValueError(f"{label} unreadable: invalid workspace root")
        if raw_root.drive and not raw_root.root:
            raise ValueError(f"{label} unreadable: drive-relative workspace root refused")
        abs_root = raw_root if raw_root.is_absolute() else Path.cwd() / raw_root
        if not abs_root.is_absolute():
            raise ValueError(f"{label} unreadable: workspace root must be absolute")
        clean_parts: list[str] = []
        for part in abs_root.parts:
            if part == ".":
                continue
            if part == "..":
                raise ValueError(f"{label} unreadable: invalid workspace root")
            clean_parts.append(part)
        if not clean_parts:
            raise ValueError(f"{label} unreadable: invalid workspace root")
        anchor = clean_parts[0]
        walk_parts = clean_parts[1:]
        nt_anchor = _anchor_to_nt_path(anchor)
        check_existing_target = (
            private if verify_existing_target is None else verify_existing_target
        )
        anchor_access = (
            _DIR_TRAVERSE_PRIVATE_ACCESS
            if (check_existing_target and not walk_parts)
            else _DIR_TRAVERSE_ACCESS
        )

        try:
            cur_handle, _info = _nt_create_file(
                nt_anchor,
                root_handle=None,
                desired_access=anchor_access,
                file_attributes=0,
                share_access=_FILE_SHARE_ALL,
                create_disposition=_FILE_OPEN,
                create_options=(
                    _FILE_DIRECTORY_FILE | _FILE_OPEN_REPARSE_POINT | _FILE_SYNCHRONOUS_IO_NONALERT
                ),
                label=label,
            )
        except ValueError:
            raise
        except OSError as exc:
            raise ValueError(f"{label} unreadable: {type(exc).__name__}") from exc

        try:
            _reject_reparse_or_wrong_type(cur_handle, expect_dir=True, label=label, name=anchor)
            if not walk_parts and check_existing_target:
                verify_private_handle_dacl(
                    cur_handle, require_protected=False, label=f"{label} ({anchor})"
                )
            for idx, seg in enumerate(walk_parts):
                is_target = idx == len(walk_parts) - 1
                try:
                    next_handle = open_child_dir_handle(
                        cur_handle,
                        seg,
                        create=create_missing,
                        private=private,
                        verify_existing=is_target and check_existing_target,
                        label=label,
                    )
                except PermissionError:
                    if private:
                        raise
                    raise ValueError(f"{label} unreadable: PermissionError") from None
                except ValueError:
                    raise
                except OSError as exc:
                    raise ValueError(f"{label} unreadable: {type(exc).__name__}") from exc
                close_handle(cur_handle)
                cur_handle = next_handle
            root_st = _query_file_stat(cur_handle, label=label)
        except BaseException:
            close_handle(cur_handle)
            raise

        canonical = Path(os.path.join(anchor, *walk_parts)) if walk_parts else Path(anchor)
        return canonical, cur_handle, root_st

    def create_private_child_dir_handle(
        parent_handle: int,
        segment: str,
        *,
        label: str = "private-temp",
    ) -> int:
        """Exclusively create a new child directory with a protected private DACL at creation."""
        safe = _validate_single_segment(segment, label=label)
        opts = _FILE_DIRECTORY_FILE | _FILE_OPEN_REPARSE_POINT | _FILE_SYNCHRONOUS_IO_NONALERT
        with _build_private_security_descriptor(is_dir=True) as sd_ptr:
            handle, _info = _nt_create_file(
                safe,
                root_handle=parent_handle,
                desired_access=_DIR_TRAVERSE_PRIVATE_ACCESS,
                file_attributes=_FILE_ATTRIBUTE_DIRECTORY,
                share_access=_FILE_SHARE_ALL,
                create_disposition=_FILE_CREATE,
                create_options=opts,
                label=label,
                security_descriptor=sd_ptr,
            )
        try:
            _reject_reparse_or_wrong_type(handle, expect_dir=True, label=label, name=safe)
            verify_private_handle_dacl(handle, require_protected=True, label=f"{label} ({safe})")
        except BaseException:
            close_handle(handle)
            raise
        return handle

    def open_child_dir_handle(
        parent_handle: int,
        segment: str,
        *,
        create: bool = False,
        private: bool = False,
        verify_existing: bool = False,
        label: str = "path",
    ) -> int:
        """Open (optionally creating) one child directory strictly beneath *parent_handle*."""
        safe = _validate_single_segment(segment, label=label)
        opts = _FILE_DIRECTORY_FILE | _FILE_OPEN_REPARSE_POINT | _FILE_SYNCHRONOUS_IO_NONALERT
        desired = (
            _DIR_TRAVERSE_PRIVATE_ACCESS if (private or verify_existing) else _DIR_TRAVERSE_ACCESS
        )
        created = False
        try:
            handle, _info = _nt_create_file(
                safe,
                root_handle=parent_handle,
                desired_access=desired,
                file_attributes=0,
                share_access=_FILE_SHARE_ALL,
                create_disposition=_FILE_OPEN,
                create_options=opts,
                label=label,
            )
        except FileNotFoundError:
            if not create:
                raise
            try:
                if private:
                    with _build_private_security_descriptor(is_dir=True) as sd_ptr:
                        handle, _info = _nt_create_file(
                            safe,
                            root_handle=parent_handle,
                            desired_access=desired,
                            file_attributes=_FILE_ATTRIBUTE_DIRECTORY,
                            share_access=_FILE_SHARE_ALL,
                            create_disposition=_FILE_CREATE,
                            create_options=opts,
                            label=label,
                            security_descriptor=sd_ptr,
                        )
                else:
                    handle, _info = _nt_create_file(
                        safe,
                        root_handle=parent_handle,
                        desired_access=desired,
                        file_attributes=_FILE_ATTRIBUTE_DIRECTORY,
                        share_access=_FILE_SHARE_ALL,
                        create_disposition=_FILE_CREATE,
                        create_options=opts,
                        label=label,
                    )
                created = True
            except FileExistsError:
                handle, _info = _nt_create_file(
                    safe,
                    root_handle=parent_handle,
                    desired_access=desired,
                    file_attributes=0,
                    share_access=_FILE_SHARE_ALL,
                    create_disposition=_FILE_OPEN,
                    create_options=opts,
                    label=label,
                )
        try:
            _reject_reparse_or_wrong_type(handle, expect_dir=True, label=label, name=safe)
            if created and private:
                verify_private_handle_dacl(
                    handle, require_protected=True, label=f"{label} ({safe})"
                )
            elif not created and verify_existing:
                verify_private_handle_dacl(
                    handle, require_protected=False, label=f"{label} ({safe})"
                )
        except BaseException:
            close_handle(handle)
            raise
        return handle

    def walk_dir_handle(
        root_handle: int,
        segments: tuple[str, ...],
        *,
        create: bool = False,
        private: bool = False,
        verify_existing: bool = False,
        label: str = "path",
    ) -> int:
        """Duplicate *root_handle* and walk *segments* one handle-relative step at a time."""
        cur_handle = duplicate_handle(root_handle, label=label)
        try:
            for seg in segments:
                if seg in {"", "."}:
                    continue
                if seg == "..":
                    raise ValueError(f"{label} contains forbidden '..' segment")
                next_handle = open_child_dir_handle(
                    cur_handle,
                    seg,
                    create=create,
                    private=private,
                    verify_existing=verify_existing,
                    label=label,
                )
                close_handle(cur_handle)
                cur_handle = next_handle
            return cur_handle
        except BaseException:
            close_handle(cur_handle)
            raise

    def stat_child(
        parent_handle: int,
        name: str,
        *,
        label: str = "file",
    ) -> tuple[os.stat_result, int]:
        """Return ``(stat_result, file_attributes)`` for *name* beneath *parent_handle*."""
        safe = _validate_single_segment(name, label=label)
        handle, _info = _nt_create_file(
            safe,
            root_handle=parent_handle,
            desired_access=_FILE_READ_ATTRIBUTES | _SYNCHRONIZE,
            file_attributes=0,
            share_access=_FILE_SHARE_ALL,
            create_disposition=_FILE_OPEN,
            create_options=_FILE_OPEN_REPARSE_POINT | _FILE_SYNCHRONOUS_IO_NONALERT,
            label=label,
        )
        try:
            attrs = handle_file_attributes(handle, label=label)
            st = _query_file_stat(handle, label=label)
            return st, attrs
        finally:
            close_handle(handle)

    def _open_child_file_handle(
        parent_handle: int,
        name: str,
        *,
        desired_access: int,
        share_access: int,
        create_disposition: int,
        reject_hardlinks: bool = False,
        security_descriptor: int | None = None,
        label: str = "file",
    ) -> int:
        safe = _validate_single_segment(name, label=label)
        opts = _FILE_NON_DIRECTORY_FILE | _FILE_OPEN_REPARSE_POINT | _FILE_SYNCHRONOUS_IO_NONALERT
        try:
            handle, _info = _nt_create_file(
                safe,
                root_handle=parent_handle,
                desired_access=desired_access,
                file_attributes=_FILE_ATTRIBUTE_NORMAL if create_disposition == _FILE_CREATE else 0,
                share_access=share_access,
                create_disposition=create_disposition,
                create_options=opts,
                label=label,
                security_descriptor=security_descriptor,
            )
        except IsADirectoryError as exc:
            raise ValueError(f"{label} target must be a regular file: {safe!r}") from exc
        try:
            _reject_reparse_or_wrong_type(handle, expect_dir=False, label=label, name=safe)
            if reject_hardlinks:
                std = _query_standard_info(handle, label=label)
                if std.NumberOfLinks != 1:
                    raise ValueError(f"{label} refused hardlinked target: {safe!r}")
        except BaseException:
            close_handle(handle)
            raise
        return handle

    def _wrap_handle_as_fd(handle: int, os_flags: int) -> int:
        try:
            return int(msvcrt.open_osfhandle(handle, os_flags))
        except BaseException:
            close_handle(handle)
            raise

    def open_child_read_fd(
        parent_handle: int,
        name: str,
        *,
        reject_hardlinks: bool = False,
        label: str = "file",
    ) -> tuple[int, os.stat_result]:
        """Open an existing regular file strictly beneath *parent_handle* for reading."""
        handle = _open_child_file_handle(
            parent_handle,
            name,
            desired_access=_FILE_READ_DATA | _FILE_READ_ATTRIBUTES | _FILE_READ_EA | _SYNCHRONIZE,
            share_access=_FILE_SHARE_ALL,
            create_disposition=_FILE_OPEN,
            reject_hardlinks=reject_hardlinks,
            label=label,
        )
        try:
            fst = _query_file_stat(handle, label=label)
        except BaseException:
            close_handle(handle)
            raise
        fd = _wrap_handle_as_fd(handle, os.O_RDONLY | os.O_BINARY)
        return fd, fst

    def open_child_rw_fd(
        parent_handle: int,
        name: str,
        *,
        access: str = "r+b",
        create: bool = False,
        truncate: bool = False,
        reject_hardlinks: bool = False,
        private: bool = False,
        label: str = "file",
    ) -> int:
        """Open or create a regular file strictly beneath *parent_handle* as a Python fd."""
        if access == "rb":
            desired = _FILE_READ_DATA | _FILE_READ_ATTRIBUTES | _FILE_READ_EA | _SYNCHRONIZE
            os_flags = os.O_RDONLY | os.O_BINARY
        elif access == "wb":
            desired = (
                _FILE_WRITE_DATA
                | _FILE_APPEND_DATA
                | _FILE_WRITE_EA
                | _FILE_WRITE_ATTRIBUTES
                | _FILE_READ_ATTRIBUTES
                | _SYNCHRONIZE
            )
            os_flags = os.O_WRONLY | os.O_BINARY
        elif access == "a+b":
            desired = (
                _FILE_READ_DATA
                | _FILE_WRITE_DATA
                | _FILE_APPEND_DATA
                | _FILE_READ_EA
                | _FILE_WRITE_EA
                | _FILE_READ_ATTRIBUTES
                | _FILE_WRITE_ATTRIBUTES
                | _SYNCHRONIZE
            )
            os_flags = os.O_RDWR | os.O_APPEND | os.O_BINARY
        elif access == "r+b":
            desired = (
                _FILE_READ_DATA
                | _FILE_WRITE_DATA
                | _FILE_APPEND_DATA
                | _FILE_READ_EA
                | _FILE_WRITE_EA
                | _FILE_READ_ATTRIBUTES
                | _FILE_WRITE_ATTRIBUTES
                | _SYNCHRONIZE
            )
            os_flags = os.O_RDWR | os.O_BINARY
        else:
            raise ValueError(f"Unsupported file access mode: {access!r}")

        if private:
            desired |= _READ_CONTROL

        handle: int | None = None
        created = False
        for _attempt in range(2):
            try:
                handle = _open_child_file_handle(
                    parent_handle,
                    name,
                    desired_access=desired,
                    share_access=_FILE_SHARE_ALL,
                    create_disposition=_FILE_OPEN,
                    reject_hardlinks=reject_hardlinks,
                    label=label,
                )
                break
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    if private:
                        with _build_private_security_descriptor(is_dir=False) as sd_ptr:
                            handle = _open_child_file_handle(
                                parent_handle,
                                name,
                                desired_access=desired,
                                share_access=_FILE_SHARE_ALL,
                                create_disposition=_FILE_CREATE,
                                reject_hardlinks=reject_hardlinks,
                                security_descriptor=sd_ptr,
                                label=label,
                            )
                    else:
                        handle = _open_child_file_handle(
                            parent_handle,
                            name,
                            desired_access=desired,
                            share_access=_FILE_SHARE_ALL,
                            create_disposition=_FILE_CREATE,
                            reject_hardlinks=reject_hardlinks,
                            label=label,
                        )
                    created = True
                    break
                except FileExistsError:
                    continue
        if handle is None:
            raise ValueError(f"{label} target changed concurrently during open: {name!r}")

        if private:
            try:
                verify_private_handle_dacl(
                    handle,
                    require_protected=created,
                    label=f"{label} ({name})",
                )
            except BaseException:
                close_handle(handle)
                raise

        fd = _wrap_handle_as_fd(handle, os_flags)
        if truncate:
            try:
                os.ftruncate(fd, 0)
            except BaseException:
                os.close(fd)
                raise
        return fd

    def _delete_handle(handle: int, *, label: str, name: str) -> None:
        iosb = _IO_STATUS_BLOCK()
        disp_ex = _FILE_DISPOSITION_INFORMATION_EX()
        disp_ex.Flags = _FILE_DISPOSITION_DELETE | _FILE_DISPOSITION_POSIX_SEMANTICS
        status = int(
            _ntdll.NtSetInformationFile(
                wintypes.HANDLE(handle),
                ctypes.byref(iosb),
                ctypes.byref(disp_ex),
                ctypes.sizeof(disp_ex),
                _CLASS_FILE_DISPOSITION_INFORMATION_EX,
            )
        )
        if _ntstatus_u32(status) == _STATUS_SUCCESS:
            return
        disp = _FILE_DISPOSITION_INFORMATION()
        disp.DeleteFile = 1
        status = int(
            _ntdll.NtSetInformationFile(
                wintypes.HANDLE(handle),
                ctypes.byref(iosb),
                ctypes.byref(disp),
                ctypes.sizeof(disp),
                _CLASS_FILE_DISPOSITION_INFORMATION,
            )
        )
        _raise_for_ntstatus(status, label=label, segment=name)

    def _rename_handle_in_dir(
        file_handle: int,
        dst_dir_handle: int,
        new_name: str,
        *,
        label: str,
    ) -> None:
        safe = _validate_single_segment(new_name, label=label)
        name_bytes = safe.encode("utf-16-le")
        iosb = _IO_STATUS_BLOCK()

        ex_name_offset = _FILE_RENAME_INFO_EX_HEADER.FileName.offset
        ex_total = max(ctypes.sizeof(_FILE_RENAME_INFO_EX_HEADER), ex_name_offset + len(name_bytes))
        ex_buf = ctypes.create_string_buffer(ex_total)
        ex_hdr = _FILE_RENAME_INFO_EX_HEADER.from_buffer(ex_buf)
        ex_hdr.Flags = _FILE_RENAME_FLAG_REPLACE_IF_EXISTS | _FILE_RENAME_FLAG_POSIX_SEMANTICS
        ex_hdr.RootDirectory = wintypes.HANDLE(dst_dir_handle)
        ex_hdr.FileNameLength = len(name_bytes)
        ctypes.memmove(ctypes.addressof(ex_buf) + ex_name_offset, name_bytes, len(name_bytes))
        status = int(
            _ntdll.NtSetInformationFile(
                wintypes.HANDLE(file_handle),
                ctypes.byref(iosb),
                ex_buf,
                ex_total,
                _CLASS_FILE_RENAME_INFORMATION_EX,
            )
        )
        if _ntstatus_u32(status) == _STATUS_SUCCESS:
            return

        name_offset = _FILE_RENAME_INFO_HEADER.FileName.offset
        total = max(ctypes.sizeof(_FILE_RENAME_INFO_HEADER), name_offset + len(name_bytes))
        buf = ctypes.create_string_buffer(total)
        hdr = _FILE_RENAME_INFO_HEADER.from_buffer(buf)
        hdr.ReplaceIfExists = 1
        hdr.RootDirectory = wintypes.HANDLE(dst_dir_handle)
        hdr.FileNameLength = len(name_bytes)
        ctypes.memmove(ctypes.addressof(buf) + name_offset, name_bytes, len(name_bytes))
        status = int(
            _ntdll.NtSetInformationFile(
                wintypes.HANDLE(file_handle),
                ctypes.byref(iosb),
                buf,
                total,
                _CLASS_FILE_RENAME_INFORMATION,
            )
        )
        _raise_for_ntstatus(status, label=label, segment=safe)

    def _flush_handle(handle: int, *, label: str, name: str) -> None:
        iosb = _IO_STATUS_BLOCK()
        status = int(_ntdll.NtFlushBuffersFile(wintypes.HANDLE(handle), ctypes.byref(iosb)))
        _raise_for_ntstatus(status, label=label, segment=name)

    def write_child_bytes_atomic(
        parent_handle: int,
        leaf: str,
        tmp_name: str,
        data: bytes,
        *,
        label: str = "output",
        private: bool = True,
    ) -> None:
        """Create, write, flush, verify target, and rename strictly inside *parent_handle*."""
        safe_leaf = _validate_single_segment(leaf, label=label)
        safe_tmp = _validate_single_segment(tmp_name, label=label)

        pre_target_id: tuple[int, int] | None = None
        try:
            pre_st, pre_attrs = stat_child(parent_handle, safe_leaf, label=label)
            if pre_attrs & _FILE_ATTRIBUTE_REPARSE_POINT or not stat.S_ISREG(pre_st.st_mode):
                raise ValueError(
                    f"refusing to overwrite symlink or non-regular target: {safe_leaf!r}"
                )
            pre_target_id = (pre_st.st_dev, pre_st.st_ino)
        except FileNotFoundError:
            pre_target_id = None

        desired = (
            _FILE_WRITE_DATA
            | _FILE_APPEND_DATA
            | _FILE_WRITE_EA
            | _FILE_WRITE_ATTRIBUTES
            | _FILE_READ_ATTRIBUTES
            | _DELETE
            | _SYNCHRONIZE
        )
        if private:
            desired |= _READ_CONTROL
            with _build_private_security_descriptor(is_dir=False) as sd_ptr:
                tmp_handle = _open_child_file_handle(
                    parent_handle,
                    safe_tmp,
                    desired_access=desired,
                    share_access=_FILE_SHARE_ALL,
                    create_disposition=_FILE_CREATE,
                    security_descriptor=sd_ptr,
                    label=label,
                )
        else:
            tmp_handle = _open_child_file_handle(
                parent_handle,
                safe_tmp,
                desired_access=desired,
                share_access=_FILE_SHARE_ALL,
                create_disposition=_FILE_CREATE,
                label=label,
            )
        renamed = False
        try:
            if private:
                verify_private_handle_dacl(
                    tmp_handle, require_protected=True, label=f"{label} temp ({safe_tmp})"
                )
            # Wrap a duplicate handle for CRT writes so we keep tmp_handle open for
            # handle-pinned flush, rename, and delete-on-failure without re-resolving by path.
            write_dup = duplicate_handle(tmp_handle, label=label)
            write_fd = _wrap_handle_as_fd(write_dup, os.O_WRONLY | os.O_BINARY)
            try:
                view = memoryview(data)
                written = 0
                while written < len(view):
                    written += os.write(write_fd, view[written:])
                os.fsync(write_fd)
            finally:
                os.close(write_fd)
            _flush_handle(tmp_handle, label=label, name=safe_tmp)

            if private:
                verify_private_handle_dacl(
                    tmp_handle, require_protected=True, label=f"{label} temp ({safe_tmp})"
                )

            # Re-verify existing destination strictly relative to parent_handle.
            try:
                post_st, post_attrs = stat_child(parent_handle, safe_leaf, label=label)
                if post_attrs & _FILE_ATTRIBUTE_REPARSE_POINT or not stat.S_ISREG(post_st.st_mode):
                    raise ValueError(
                        f"refusing to overwrite symlink or non-regular target: {safe_leaf!r}"
                    )
                if pre_target_id is not None and (post_st.st_dev, post_st.st_ino) != pre_target_id:
                    raise ValueError(f"{label} target file changed during write: {safe_leaf!r}")
            except FileNotFoundError:
                pass

            tmp_id = handle_dev_ino(tmp_handle, label=label)
            _rename_handle_in_dir(tmp_handle, parent_handle, safe_leaf, label=label)
            renamed = True

            if private:
                verify_private_handle_dacl(
                    tmp_handle, require_protected=True, label=f"{label} ({safe_leaf})"
                )
                final_handle = _open_child_file_handle(
                    parent_handle,
                    safe_leaf,
                    desired_access=_READ_CONTROL | _FILE_READ_ATTRIBUTES | _SYNCHRONIZE,
                    share_access=_FILE_SHARE_ALL,
                    create_disposition=_FILE_OPEN,
                    label=label,
                )
                try:
                    if handle_dev_ino(final_handle, label=label) != tmp_id:
                        raise ValueError(
                            f"{label} final file identity changed after rename: {safe_leaf!r}"
                        )
                    verify_private_handle_dacl(
                        final_handle, require_protected=True, label=f"{label} final ({safe_leaf})"
                    )
                finally:
                    close_handle(final_handle)
        except BaseException:
            if not renamed:
                try:
                    _delete_handle(tmp_handle, label=label, name=safe_tmp)
                except OSError:
                    pass
            raise
        finally:
            close_handle(tmp_handle)

    def unlink_child_if_exists(
        parent_handle: int,
        leaf: str,
        *,
        label: str = "file",
    ) -> bool:
        """Delete a regular non-reparse child file strictly beneath *parent_handle*."""
        safe_leaf = _validate_single_segment(leaf, label=label)
        try:
            handle = _open_child_file_handle(
                parent_handle,
                safe_leaf,
                desired_access=_DELETE | _FILE_READ_ATTRIBUTES | _SYNCHRONIZE,
                share_access=_FILE_SHARE_ALL,
                create_disposition=_FILE_OPEN,
                label=label,
            )
        except FileNotFoundError:
            return False
        except IsADirectoryError as exc:
            raise ValueError(f"refusing to unlink non-regular target: {label}") from exc
        except ValueError as exc:
            if "symlink" in str(exc) or "junction" in str(exc) or "regular" in str(exc):
                raise ValueError(f"refusing to unlink non-regular target: {label}") from exc
            raise
        try:
            _delete_handle(handle, label=label, name=safe_leaf)
            return True
        finally:
            close_handle(handle)

else:

    def close_handle(handle: int) -> None:
        raise RuntimeError("Windows NT handle helpers are unavailable on this platform")

    def duplicate_handle(handle: int, *, label: str = "handle") -> int:
        raise RuntimeError("Windows NT handle helpers are unavailable on this platform")

    def handle_file_attributes(handle: int, *, label: str = "handle") -> int:
        raise RuntimeError("Windows NT handle helpers are unavailable on this platform")

    def handle_stat(handle: int, *, label: str = "handle") -> os.stat_result:
        raise RuntimeError("Windows NT handle helpers are unavailable on this platform")

    def handle_dev_ino(handle: int, *, label: str = "handle") -> tuple[int, int]:
        raise RuntimeError("Windows NT handle helpers are unavailable on this platform")

    def handle_is_reparse_point(handle: int, *, label: str = "handle") -> bool:
        raise RuntimeError("Windows NT handle helpers are unavailable on this platform")

    def verify_private_handle_dacl(
        handle: int,
        *,
        require_protected: bool,
        label: str = "path",
    ) -> None:
        raise RuntimeError("Windows NT handle helpers are unavailable on this platform")

    def open_dir_handle_no_follow(
        root: Path,
        *,
        label: str = "workspace",
        create_missing: bool = False,
        private: bool = False,
        verify_existing_target: bool | None = None,
    ) -> tuple[Path, int, os.stat_result]:
        raise RuntimeError("Windows NT handle helpers are unavailable on this platform")

    def create_private_child_dir_handle(
        parent_handle: int,
        segment: str,
        *,
        label: str = "private-temp",
    ) -> int:
        raise RuntimeError("Windows NT handle helpers are unavailable on this platform")

    def open_child_dir_handle(
        parent_handle: int,
        segment: str,
        *,
        create: bool = False,
        private: bool = False,
        verify_existing: bool = False,
        label: str = "path",
    ) -> int:
        raise RuntimeError("Windows NT handle helpers are unavailable on this platform")

    def walk_dir_handle(
        root_handle: int,
        segments: tuple[str, ...],
        *,
        create: bool = False,
        private: bool = False,
        verify_existing: bool = False,
        label: str = "path",
    ) -> int:
        raise RuntimeError("Windows NT handle helpers are unavailable on this platform")

    def stat_child(
        parent_handle: int,
        name: str,
        *,
        label: str = "file",
    ) -> tuple[os.stat_result, int]:
        raise RuntimeError("Windows NT handle helpers are unavailable on this platform")

    def open_child_read_fd(
        parent_handle: int,
        name: str,
        *,
        reject_hardlinks: bool = False,
        label: str = "file",
    ) -> tuple[int, os.stat_result]:
        raise RuntimeError("Windows NT handle helpers are unavailable on this platform")

    def open_child_rw_fd(
        parent_handle: int,
        name: str,
        *,
        access: str = "r+b",
        create: bool = False,
        truncate: bool = False,
        reject_hardlinks: bool = False,
        private: bool = False,
        label: str = "file",
    ) -> int:
        raise RuntimeError("Windows NT handle helpers are unavailable on this platform")

    def write_child_bytes_atomic(
        parent_handle: int,
        leaf: str,
        tmp_name: str,
        data: bytes,
        *,
        label: str = "output",
        private: bool = True,
    ) -> None:
        raise RuntimeError("Windows NT handle helpers are unavailable on this platform")

    def unlink_child_if_exists(
        parent_handle: int,
        leaf: str,
        *,
        label: str = "file",
    ) -> bool:
        raise RuntimeError("Windows NT handle helpers are unavailable on this platform")
