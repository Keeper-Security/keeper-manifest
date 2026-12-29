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
_CREATOR_OWNER_SID = "S-1-3-0"
_OWNER_RIGHTS_SID = "S-1-3-4"
_OWNER_RELATIVE_SIDS = frozenset({_OWNER_RIGHTS_SID, _CREATOR_OWNER_SID})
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

_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000
_GENERIC_EXECUTE = 0x20000000
_GENERIC_ALL = 0x10000000
_FILE_GENERIC_READ = 0x00120089
_FILE_GENERIC_WRITE = 0x00120116
_FILE_GENERIC_EXECUTE = 0x001200A0
_FILE_ALL_ACCESS = 0x001F01FF

_SID_RE = re.compile(r"^S-1-[0-9]+(?:-[0-9]+)*$")
_SDDL_DACL_PREFIX_RE = re.compile(r"^D:([^()]*)\(")
_SDDL_DACL_FLAGS_RE = re.compile(r"^P[ARI]*$")
_SDDL_MAX_PAREN_DEPTH = 16


def _validate_dacl_only_sddl(sddl: str, *, label: str = "security descriptor") -> None:
    """Validate that *sddl* is a strict protected DACL-only SDDL string."""
    if not isinstance(sddl, str) or not sddl.startswith("D:P"):
        raise ValueError(f"{label} SDDL must be a protected DACL-only string starting with 'D:P'")
    if "\x00" in sddl:
        raise ValueError(f"{label} SDDL must not contain NUL bytes")
    if "NO_ACCESS_CONTROL" in sddl.upper():
        raise ValueError(f"{label} SDDL must not contain NO_ACCESS_CONTROL")
    match = _SDDL_DACL_PREFIX_RE.match(sddl)
    if not match:
        raise ValueError(f"{label} SDDL must contain at least one ACE block")
    flags = match.group(1)
    if not _SDDL_DACL_FLAGS_RE.fullmatch(flags) or len(flags) != len(set(flags)):
        raise ValueError(f"{label} SDDL has invalid protected DACL flags prefix")
    idx = match.end() - 1  # positioned at the first '('
    total_len = len(sddl)
    ace_count = 0
    depth = 0
    in_quote = False
    while idx < total_len:
        ch = sddl[idx]
        if ord(ch) < 0x20 or ord(ch) == 0x7F:
            raise ValueError(f"{label} SDDL contains forbidden control character")
        if in_quote:
            # MS-DTYP 2.5.1.1.3: backslash is literal inside conditional ACE string literals.
            if ch == '"':
                in_quote = False
            idx += 1
            continue
        # Reject non-ASCII outside quotes to prevent homoglyph/fullwidth SDDL section spoofing.
        if ord(ch) >= 0x80:
            raise ValueError(f"{label} SDDL contains non-ASCII character outside quoted ACE text")
        if depth == 0:
            if ch != "(":
                raise ValueError(
                    f"{label} SDDL contains unexpected non-ACE content at offset {idx}"
                )
            ace_count += 1
            depth = 1
            idx += 1
            if idx >= total_len or not ("A" <= sddl[idx] <= "Z"):
                raise ValueError(f"{label} SDDL ACE must begin with an ASCII uppercase ACE type")
            continue
        if ch == '"':
            in_quote = True
        elif ch == "(":
            depth += 1
            if depth > _SDDL_MAX_PAREN_DEPTH:
                raise ValueError(
                    f"{label} SDDL exceeds maximum parenthesis nesting depth "
                    f"({_SDDL_MAX_PAREN_DEPTH})"
                )
        elif ch == ")":
            depth -= 1
        idx += 1
    if in_quote:
        raise ValueError(f"{label} SDDL has an unterminated quoted string in ACE")
    if depth != 0:
        raise ValueError(f"{label} SDDL has unbalanced parentheses")
    if ace_count < 1:
        raise ValueError(f"{label} SDDL must contain at least one ACE block")


def _normalize_file_access_mask(mask: int) -> int:
    """Expand Win32 generic access bits to their NTFS file-object equivalents."""
    norm = mask & 0xFFFFFFFF
    if norm & _GENERIC_ALL:
        norm = (norm & ~_GENERIC_ALL) | _FILE_ALL_ACCESS
    if norm & _GENERIC_READ:
        norm = (norm & ~_GENERIC_READ) | _FILE_GENERIC_READ
    if norm & _GENERIC_WRITE:
        norm = (norm & ~_GENERIC_WRITE) | _FILE_GENERIC_WRITE
    if norm & _GENERIC_EXECUTE:
        norm = (norm & ~_GENERIC_EXECUTE) | _FILE_GENERIC_EXECUTE
    return norm


@dataclass(frozen=True)
class _DaclSnapshot:
    label: str
    owner_sid: str
    dacl_present: bool
    is_protected: bool
    aces: tuple[tuple[int, str], ...]
    ace_details: tuple[tuple[int, int, int, str], ...] = ()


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


def _sddl_is_protected_dacl(sddl: str) -> bool:
    """Return True if *sddl* describes a strict protected DACL-only string (``D:P...``)."""
    try:
        _validate_dacl_only_sddl(sddl)
    except ValueError:
        return False
    return True


def _snapshot_references_owner_relative_sid(snapshot: _DaclSnapshot) -> bool:
    """Return True if any ACE in *snapshot* references S-1-3-4 or S-1-3-0."""
    for _ace_type, sid in snapshot.aces:
        if sid in _OWNER_RELATIVE_SIDS:
            return True
    for _ace_type, _flags, _mask, sid_or_raw in snapshot.ace_details:
        if sid_or_raw in _OWNER_RELATIVE_SIDS:
            return True
    return False


def _snapshot_requires_explicit_owner_sid(snapshot: _DaclSnapshot) -> bool:
    """Return True if any ACE references an owner-relative SID or is an extended ACE."""
    if _snapshot_references_owner_relative_sid(snapshot):
        return True
    for ace_type, _sid in snapshot.aces:
        if int(ace_type) not in (_ACCESS_ALLOWED_ACE_TYPE, _ACCESS_DENIED_ACE_TYPE):
            return True
    for ace_type, _flags, _mask, _sid_or_raw in snapshot.ace_details:
        if int(ace_type) not in (_ACCESS_ALLOWED_ACE_TYPE, _ACCESS_DENIED_ACE_TYPE):
            return True
    return False


def _canonicalize_ace_sequence(snapshot: _DaclSnapshot) -> tuple[tuple[int, int, int, str], ...]:
    """Return exact ordered canonical ACE entries, failing closed if details are incomplete."""
    if snapshot.aces and not snapshot.ace_details:
        raise PermissionError(
            f"{snapshot.label} DACL snapshot is missing detailed ACE records; ACL left unchanged"
        )
    if len(snapshot.ace_details) != len(snapshot.aces):
        raise PermissionError(
            f"{snapshot.label} DACL snapshot ACE details length mismatch; ACL left unchanged"
        )
    canonical: list[tuple[int, int, int, str]] = []
    for ace_type, ace_flags, mask, sid_or_raw in snapshot.ace_details:
        norm_type = int(ace_type)
        norm_flags = int(ace_flags)
        if not (0 <= norm_flags <= 0xFF):
            raise PermissionError(
                f"{snapshot.label} DACL ACE flags out of valid byte range ({norm_flags}); "
                f"ACL left unchanged"
            )
        if norm_type in (_ACCESS_ALLOWED_ACE_TYPE, _ACCESS_DENIED_ACE_TYPE):
            canonical.append((norm_type, norm_flags, _normalize_file_access_mask(mask), sid_or_raw))
        else:
            canonical.append((norm_type, norm_flags, 0, sid_or_raw))
    return tuple(canonical)


def _verify_preserved_dacl_snapshot(
    baseline: _DaclSnapshot,
    current: _DaclSnapshot,
    *,
    expected_owner_sid: str | None = None,
    allowed_owner_sids: frozenset[str] | None = None,
    label: str | None = None,
) -> None:
    """Fail closed if a preserved protected DACL lost protection, changed owner, or changed ACEs."""
    target_label = label or current.label
    if not current.dacl_present:
        raise PermissionError(
            f"{target_label} lost its DACL (NULL DACL grants unrestricted access); ACL left unchanged"
        )
    if not current.is_protected:
        raise PermissionError(
            f"{target_label} DACL lost protection against inheritance (SE_DACL_PROTECTED missing); "
            f"ACL left unchanged"
        )
    if not baseline.dacl_present:
        raise PermissionError(
            f"{target_label} baseline DACL is missing (NULL DACL grants unrestricted access); "
            f"ACL left unchanged"
        )
    if not baseline.is_protected:
        raise PermissionError(
            f"{target_label} baseline DACL is not protected against inheritance "
            f"(SE_DACL_PROTECTED missing); ACL left unchanged"
        )
    if baseline.aces and not baseline.ace_details:
        raise PermissionError(
            f"{target_label} baseline DACL is missing detailed ACE records; ACL left unchanged"
        )
    if current.aces and not current.ace_details:
        raise PermissionError(
            f"{target_label} DACL is missing detailed ACE records; ACL left unchanged"
        )
    if baseline.owner_sid:
        if current.owner_sid != baseline.owner_sid:
            raise PermissionError(
                f"{target_label} owner SID changed "
                f"(expected {baseline.owner_sid!r}, got {current.owner_sid!r}); "
                f"ACL left unchanged"
            )
    else:
        if _snapshot_requires_explicit_owner_sid(baseline):
            raise PermissionError(
                "explicit_sddl with owner-relative SID or extended ACE requires explicit_owner_sid"
            )
        if allowed_owner_sids is not None:
            if not current.owner_sid or current.owner_sid not in allowed_owner_sids:
                raise PermissionError(
                    f"{target_label} owner SID {current.owner_sid!r} is not in trusted owner SIDs "
                    f"(does not match expected owner {sorted(allowed_owner_sids)!r}); "
                    f"ACL left unchanged"
                )
        elif not expected_owner_sid or current.owner_sid != expected_owner_sid:
            raise PermissionError(
                f"{target_label} owner SID {current.owner_sid!r} does not match expected owner "
                f"{expected_owner_sid!r}; ACL left unchanged"
            )
    baseline_canonical = _canonicalize_ace_sequence(baseline)
    current_canonical = _canonicalize_ace_sequence(current)
    if current_canonical != baseline_canonical:
        raise PermissionError(
            f"{target_label} DACL ACE sequence changed or broadened "
            f"(expected {len(baseline_canonical)} exact ACE(s), got {len(current_canonical)}); "
            f"ACL left unchanged"
        )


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

    _advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.DWORD),
    ]
    _advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL

    _advapi32.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.BOOL),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.BOOL),
    ]
    _advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL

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

    def _parse_dacl_aces_detailed(
        p_dacl: ctypes.c_void_p,
        *,
        label: str,
    ) -> tuple[tuple[tuple[int, str], ...], tuple[tuple[int, int, int, str], ...]]:
        """Parse and validate ACE entries including flags and access masks."""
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
        dacl_addr = int(p_dacl.value or 0)
        if not dacl_addr:
            raise PermissionError(f"{label} Windows DACL pointer is NULL; ACL left unchanged")
        acl_bytes_in_use = int(acl_info.AclBytesInUse)
        cumulative_end = 0
        aces: list[tuple[int, str]] = []
        ace_details: list[tuple[int, int, int, str]] = []
        for idx in range(acl_info.AceCount):
            p_ace = ctypes.c_void_p()
            if not _advapi32.GetAce(p_dacl, idx, ctypes.byref(p_ace)) or not p_ace.value:
                err = ctypes.get_last_error()
                raise PermissionError(
                    f"{label} Windows GetAce({idx}) failed (err={err}); ACL left unchanged"
                )
            hdr = _ACE_HEADER.from_address(p_ace.value)
            ace_size = int(hdr.AceSize)
            ace_offset = int(p_ace.value) - dacl_addr
            if (
                ace_size < ctypes.sizeof(_ACE_HEADER)
                or ace_offset < 0
                or ace_offset < cumulative_end
                or ace_offset + ace_size > acl_bytes_in_use
            ):
                raise PermissionError(
                    f"{label} Windows DACL has malformed ACE size {hdr.AceSize}; ACL left unchanged"
                )
            cumulative_end = ace_offset + ace_size
            ace_type = int(hdr.AceType)
            ace_flags = int(hdr.AceFlags)
            if ace_type in (_ACCESS_ALLOWED_ACE_TYPE, _ACCESS_DENIED_ACE_TYPE):
                if hdr.AceSize < 16:
                    raise PermissionError(
                        f"{label} Windows DACL has truncated ACE; ACL left unchanged"
                    )
                mask = int(ctypes.c_uint32.from_address(p_ace.value + 4).value)
                sid_str = _sid_ptr_to_string(
                    ctypes.c_void_p(p_ace.value + 8), label=f"{label} ACE[{idx}]"
                )
                aces.append((ace_type, sid_str))
                ace_details.append(
                    (ace_type, ace_flags, _normalize_file_access_mask(mask), sid_str)
                )
            else:
                raw_ace_bytes = ctypes.string_at(p_ace.value, int(hdr.AceSize))
                aces.append((ace_type, ""))
                ace_details.append((ace_type, ace_flags, 0, raw_ace_bytes.hex()))
        return tuple(aces), tuple(ace_details)

    def _parse_dacl_aces(p_dacl: ctypes.c_void_p, *, label: str) -> tuple[tuple[int, str], ...]:
        """Parse and validate ACE entries from a non-NULL Windows DACL pointer."""
        aces, _ace_details = _parse_dacl_aces_detailed(p_dacl, label=label)
        return aces

    def _sd_dacl_to_sddl(p_sd: ctypes.c_void_p, *, label: str) -> str:
        """Convert a Windows security descriptor's DACL to a string SDDL (freed via LocalFree)."""
        str_ptr = ctypes.c_void_p()
        if (
            not _advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                p_sd,
                _SDDL_REVISION_1,
                _DACL_SECURITY_INFORMATION,
                ctypes.byref(str_ptr),
                None,
            )
            or not str_ptr.value
        ):
            err = ctypes.get_last_error()
            raise PermissionError(
                f"{label} ConvertSecurityDescriptorToStringSecurityDescriptorW failed "
                f"(err={err}); ACL left unchanged"
            )
        try:
            return ctypes.wstring_at(str_ptr.value)
        finally:
            _kernel32.LocalFree(str_ptr)

    @contextmanager
    def _security_descriptor_from_sddl(
        sddl: str,
        *,
        label: str = "security descriptor",
    ) -> Iterator[tuple[int, _DaclSnapshot]]:
        """Allocate a validated protected DACL SECURITY_DESCRIPTOR and its baseline snapshot."""
        _validate_dacl_only_sddl(sddl, label=label)
        p_sd = ctypes.c_void_p()
        if (
            not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, _SDDL_REVISION_1, ctypes.byref(p_sd), None
            )
            or not p_sd.value
        ):
            err = ctypes.get_last_error()
            raise PermissionError(
                f"{label} ConvertStringSecurityDescriptorToSecurityDescriptorW failed (err={err})"
            )
        try:
            control = wintypes.WORD(0)
            revision = wintypes.DWORD(0)
            if not _advapi32.GetSecurityDescriptorControl(
                p_sd, ctypes.byref(control), ctypes.byref(revision)
            ):
                err = ctypes.get_last_error()
                raise PermissionError(
                    f"{label} GetSecurityDescriptorControl failed (err={err}); ACL left unchanged"
                )
            if not (control.value & _SE_DACL_PROTECTED):
                raise PermissionError(
                    f"{label} explicit SDDL DACL is not protected against inheritance "
                    f"(SE_DACL_PROTECTED missing)"
                )
            dacl_present = wintypes.BOOL(False)
            dacl_defaulted = wintypes.BOOL(False)
            p_dacl = ctypes.c_void_p()
            if not _advapi32.GetSecurityDescriptorDacl(
                p_sd,
                ctypes.byref(dacl_present),
                ctypes.byref(p_dacl),
                ctypes.byref(dacl_defaulted),
            ):
                err = ctypes.get_last_error()
                raise PermissionError(
                    f"{label} GetSecurityDescriptorDacl failed (err={err}); ACL left unchanged"
                )
            if not dacl_present.value or not p_dacl.value:
                raise PermissionError(
                    f"{label} explicit SDDL has a NULL or missing DACL (grants unrestricted access)"
                )
            aces, ace_details = _parse_dacl_aces_detailed(p_dacl, label=label)
            baseline_snapshot = _DaclSnapshot(
                label=label,
                owner_sid="",
                dacl_present=True,
                is_protected=True,
                aces=aces,
                ace_details=ace_details,
            )
            yield int(p_sd.value), baseline_snapshot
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
            aces, ace_details = _parse_dacl_aces_detailed(p_dacl, label=label)
            return _DaclSnapshot(
                label=label,
                owner_sid=owner_sid,
                dacl_present=True,
                is_protected=is_protected,
                aces=aces,
                ace_details=ace_details,
            )
        finally:
            _kernel32.LocalFree(p_sd)

    def _capture_existing_protected_dacl_sddl(
        dir_handle: int,
        leaf_name: str,
        *,
        label: str = "output",
        expected_dev_ino: tuple[int, int] | None = None,
    ) -> tuple[str | None, _DaclSnapshot | None]:
        """Capture protected DACL SDDL (``D:P(...)``) and canonical snapshot of an existing leaf.

        Binds the captured DACL to the opened handle's ``(st_dev, st_ino)`` when
        *expected_dev_ino* is provided. Returns ``(None, None)`` when the leaf does not
        exist (with *expected_dev_ino* unset) or its DACL is not protected. Fails closed on
        concurrent disappearance (when *expected_dev_ino* is set), reparse points, directories,
        target swaps, unreadable ACLs, or protected NULL DACLs.
        """
        safe_leaf = _validate_single_segment(leaf_name, label=label)
        try:
            handle = _open_child_file_handle(
                dir_handle,
                safe_leaf,
                desired_access=_READ_CONTROL | _FILE_READ_ATTRIBUTES | _SYNCHRONIZE,
                share_access=_FILE_SHARE_ALL,
                create_disposition=_FILE_OPEN,
                label=label,
            )
        except FileNotFoundError:
            if expected_dev_ino is not None:
                raise PermissionError(
                    f"{label} target file disappeared during DACL capture: {safe_leaf!r}"
                ) from None
            return None, None
        try:
            if expected_dev_ino is not None:
                actual_id = handle_dev_ino(handle, label=label)
                if actual_id != expected_dev_ino:
                    raise ValueError(
                        f"{label} target file changed during DACL capture: {safe_leaf!r}"
                    )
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
                control = wintypes.WORD(0)
                revision = wintypes.DWORD(0)
                if not _advapi32.GetSecurityDescriptorControl(
                    p_sd, ctypes.byref(control), ctypes.byref(revision)
                ):
                    err = ctypes.get_last_error()
                    raise PermissionError(
                        f"{label} GetSecurityDescriptorControl failed (err={err}); "
                        f"ACL left unchanged"
                    )
                if not (control.value & _SE_DACL_PROTECTED):
                    return None, None
                if not p_dacl.value:
                    raise PermissionError(
                        f"{label} has a protected NULL DACL (grants unrestricted access); "
                        f"ACL left unchanged"
                    )
                owner_sid = _sid_ptr_to_string(p_owner, label=f"{label} owner")
                aces, ace_details = _parse_dacl_aces_detailed(p_dacl, label=label)
                snapshot = _DaclSnapshot(
                    label=label,
                    owner_sid=owner_sid,
                    dacl_present=True,
                    is_protected=True,
                    aces=aces,
                    ace_details=ace_details,
                )
                sddl = _sd_dacl_to_sddl(p_sd, label=label)
                try:
                    _validate_dacl_only_sddl(sddl, label=label)
                except ValueError as exc:
                    if not sddl.startswith("D:P"):
                        raise PermissionError(
                            f"{label} captured SDDL did not preserve SE_DACL_PROTECTED: {sddl!r}"
                        ) from exc
                    raise PermissionError(
                        f"{label} captured protected DACL SDDL is invalid or empty "
                        f"({exc}): {sddl!r}"
                    ) from exc
                return sddl, snapshot
            finally:
                _kernel32.LocalFree(p_sd)
        finally:
            close_handle(handle)

    def capture_protected_dacl_with_owner(path: Path) -> tuple[str, str] | None:
        """Capture ``(sddl, owner_sid)`` for a protected DACL without following reparse points.

        Returns ``None`` if *path* does not exist or its DACL is not protected.
        """
        target = Path(path)
        _canonical_parent, parent_handle, _parent_st = open_dir_handle_no_follow(
            target.parent,
            label="dacl capture",
            create_missing=False,
            private=False,
            verify_existing_target=False,
        )
        try:
            sddl, snapshot = _capture_existing_protected_dacl_sddl(
                parent_handle, target.name, label="dacl capture"
            )
            if sddl is None or snapshot is None:
                return None
            return sddl, snapshot.owner_sid
        finally:
            close_handle(parent_handle)

    def capture_protected_dacl_sddl(path: Path) -> str | None:
        """Capture the protected DACL SDDL (``D:P(...)``) of *path* without following reparse points.

        Returns ``None`` if *path* does not exist or its DACL is not protected.
        """
        res = capture_protected_dacl_with_owner(path)
        return res[0] if res is not None else None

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
        fd = _wrap_handle_as_fd(dup, os.O_RDONLY | getattr(os, "O_BINARY", 0))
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
        fd = _wrap_handle_as_fd(handle, os.O_RDONLY | getattr(os, "O_BINARY", 0))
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
            os_flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        elif access == "wb":
            desired = (
                _FILE_WRITE_DATA
                | _FILE_APPEND_DATA
                | _FILE_WRITE_EA
                | _FILE_WRITE_ATTRIBUTES
                | _FILE_READ_ATTRIBUTES
                | _SYNCHRONIZE
            )
            os_flags = os.O_WRONLY | getattr(os, "O_BINARY", 0)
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
            os_flags = os.O_RDWR | os.O_APPEND | getattr(os, "O_BINARY", 0)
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
            os_flags = os.O_RDWR | getattr(os, "O_BINARY", 0)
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
        preserve_existing_dacl: bool = True,
        explicit_sddl: str | None = None,
        explicit_owner_sid: str | None = None,
    ) -> None:
        """Create, write, flush, verify target, and rename strictly inside *parent_handle*."""
        if private and explicit_sddl is not None:
            raise ValueError("explicit_sddl cannot be combined with private=True")
        if explicit_owner_sid is not None:
            if os.name != "nt":
                raise ValueError("explicit_owner_sid is only supported on Windows")
            if explicit_sddl is None:
                raise ValueError("explicit_owner_sid requires explicit_sddl")
            if not isinstance(explicit_owner_sid, str) or not _SID_RE.fullmatch(explicit_owner_sid):
                raise ValueError(
                    f"explicit_owner_sid is not a valid Windows SID: {explicit_owner_sid!r}"
                )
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

        preserved_sddl: str | None = explicit_sddl
        preserved_baseline: _DaclSnapshot | None = None
        expected_owner_sid: str | None = None
        allowed_owner_sids: frozenset[str] | None = None
        use_private_dacl = private
        if (
            not use_private_dacl
            and preserved_sddl is None
            and preserve_existing_dacl
            and pre_target_id is not None
        ):
            preserved_sddl, preserved_baseline = _capture_existing_protected_dacl_sddl(
                parent_handle,
                safe_leaf,
                label=label,
                expected_dev_ino=pre_target_id,
            )

        desired = (
            _FILE_WRITE_DATA
            | _FILE_APPEND_DATA
            | _FILE_WRITE_EA
            | _FILE_WRITE_ATTRIBUTES
            | _FILE_READ_ATTRIBUTES
            | _DELETE
            | _SYNCHRONIZE
        )
        if use_private_dacl:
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
        elif preserved_sddl is not None:
            desired |= _READ_CONTROL
            with _security_descriptor_from_sddl(preserved_sddl, label=label) as (
                sd_ptr,
                sd_baseline,
            ):
                if preserved_baseline is None:
                    preserved_baseline = _DaclSnapshot(
                        label=sd_baseline.label,
                        owner_sid=explicit_owner_sid or "",
                        dacl_present=sd_baseline.dacl_present,
                        is_protected=sd_baseline.is_protected,
                        aces=sd_baseline.aces,
                        ace_details=sd_baseline.ace_details,
                    )
                if not preserved_baseline.owner_sid:
                    if _snapshot_requires_explicit_owner_sid(preserved_baseline):
                        raise PermissionError(
                            "explicit_sddl with owner-relative SID or extended ACE "
                            "requires explicit_owner_sid"
                        )
                    expected_owner_sid = _current_user_sid_string()
                    allowed_owner_sids = _allowed_private_sids(expected_owner_sid)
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
            if use_private_dacl:
                verify_private_handle_dacl(
                    tmp_handle, require_protected=True, label=f"{label} temp ({safe_tmp})"
                )
            elif preserved_baseline is not None:
                _verify_preserved_dacl_snapshot(
                    preserved_baseline,
                    _read_handle_dacl_snapshot(tmp_handle, label=f"{label} temp ({safe_tmp})"),
                    expected_owner_sid=expected_owner_sid,
                    allowed_owner_sids=allowed_owner_sids,
                    label=f"{label} temp ({safe_tmp})",
                )
            # Wrap a duplicate handle for CRT writes so we keep tmp_handle open for
            # handle-pinned flush, rename, and delete-on-failure without re-resolving by path.
            write_dup = duplicate_handle(tmp_handle, label=label)
            write_fd = _wrap_handle_as_fd(write_dup, os.O_WRONLY | getattr(os, "O_BINARY", 0))
            try:
                view = memoryview(data)
                written = 0
                while written < len(view):
                    written += os.write(write_fd, view[written:])
                os.fsync(write_fd)
            finally:
                os.close(write_fd)
            _flush_handle(tmp_handle, label=label, name=safe_tmp)

            if use_private_dacl:
                verify_private_handle_dacl(
                    tmp_handle, require_protected=True, label=f"{label} temp ({safe_tmp})"
                )
            elif preserved_baseline is not None:
                _verify_preserved_dacl_snapshot(
                    preserved_baseline,
                    _read_handle_dacl_snapshot(tmp_handle, label=f"{label} temp ({safe_tmp})"),
                    expected_owner_sid=expected_owner_sid,
                    allowed_owner_sids=allowed_owner_sids,
                    label=f"{label} temp ({safe_tmp})",
                )

            # Re-verify existing destination strictly relative to parent_handle.
            try:
                post_st, post_attrs = stat_child(parent_handle, safe_leaf, label=label)
                if post_attrs & _FILE_ATTRIBUTE_REPARSE_POINT or not stat.S_ISREG(post_st.st_mode):
                    raise ValueError(
                        f"refusing to overwrite symlink or non-regular target: {safe_leaf!r}"
                    )
                if pre_target_id is None:
                    raise FileExistsError(
                        errno.EEXIST,
                        f"{label} target file appeared concurrently during write: {safe_leaf!r}",
                        safe_leaf,
                    )
                if (post_st.st_dev, post_st.st_ino) != pre_target_id:
                    raise ValueError(f"{label} target file changed during write: {safe_leaf!r}")
            except FileNotFoundError:
                pass

            tmp_id = handle_dev_ino(tmp_handle, label=label)
            _rename_handle_in_dir(tmp_handle, parent_handle, safe_leaf, label=label)
            renamed = True

            if use_private_dacl or preserved_baseline is not None:
                if use_private_dacl:
                    verify_private_handle_dacl(
                        tmp_handle, require_protected=True, label=f"{label} ({safe_leaf})"
                    )
                elif preserved_baseline is not None:
                    _verify_preserved_dacl_snapshot(
                        preserved_baseline,
                        _read_handle_dacl_snapshot(tmp_handle, label=f"{label} ({safe_leaf})"),
                        expected_owner_sid=expected_owner_sid,
                        allowed_owner_sids=allowed_owner_sids,
                        label=f"{label} ({safe_leaf})",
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
                    if use_private_dacl:
                        verify_private_handle_dacl(
                            final_handle,
                            require_protected=True,
                            label=f"{label} final ({safe_leaf})",
                        )
                    elif preserved_baseline is not None:
                        _verify_preserved_dacl_snapshot(
                            preserved_baseline,
                            _read_handle_dacl_snapshot(
                                final_handle, label=f"{label} final ({safe_leaf})"
                            ),
                            expected_owner_sid=expected_owner_sid,
                            allowed_owner_sids=allowed_owner_sids,
                            label=f"{label} final ({safe_leaf})",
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

    def write_child_bytes_exclusive(
        parent_handle: int,
        leaf: str,
        data: bytes,
        *,
        label: str = "file",
        private: bool = True,
    ) -> None:
        """Atomically create a new regular file strictly inside *parent_handle* (``FILE_CREATE``).

        Raises :class:`FileExistsError` without modifying or truncating the target if
        *leaf* already exists (including as a symlink, junction, or directory).
        """
        safe_leaf = _validate_single_segment(leaf, label=label)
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
                handle = _open_child_file_handle(
                    parent_handle,
                    safe_leaf,
                    desired_access=desired,
                    share_access=_FILE_SHARE_ALL,
                    create_disposition=_FILE_CREATE,
                    security_descriptor=sd_ptr,
                    label=label,
                )
        else:
            handle = _open_child_file_handle(
                parent_handle,
                safe_leaf,
                desired_access=desired,
                share_access=_FILE_SHARE_ALL,
                create_disposition=_FILE_CREATE,
                label=label,
            )
        completed = False
        try:
            if private:
                verify_private_handle_dacl(
                    handle, require_protected=True, label=f"{label} ({safe_leaf})"
                )
            write_dup = duplicate_handle(handle, label=label)
            write_fd = _wrap_handle_as_fd(write_dup, os.O_WRONLY | getattr(os, "O_BINARY", 0))
            try:
                view = memoryview(data)
                written = 0
                while written < len(view):
                    chunk = os.write(write_fd, view[written:])
                    if chunk == 0:
                        raise OSError(
                            errno.EIO,
                            "short write (0 bytes) while writing exclusive file",
                        )
                    written += chunk
                os.fsync(write_fd)
            finally:
                os.close(write_fd)
            _flush_handle(handle, label=label, name=safe_leaf)
            if private:
                verify_private_handle_dacl(
                    handle, require_protected=True, label=f"{label} ({safe_leaf})"
                )
            completed = True
        finally:
            if not completed:
                try:
                    _delete_handle(handle, label=label, name=safe_leaf)
                except (OSError, ValueError, PermissionError):
                    pass
            close_handle(handle)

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

    def capture_protected_dacl_with_owner(path: Path) -> tuple[str, str] | None:
        raise RuntimeError("Windows NT handle helpers are unavailable on this platform")

    def capture_protected_dacl_sddl(path: Path) -> str | None:
        raise RuntimeError("Windows NT handle helpers are unavailable on this platform")

    def write_child_bytes_atomic(
        parent_handle: int,
        leaf: str,
        tmp_name: str,
        data: bytes,
        *,
        label: str = "output",
        private: bool = True,
        preserve_existing_dacl: bool = True,
        explicit_sddl: str | None = None,
        explicit_owner_sid: str | None = None,
    ) -> None:
        if explicit_owner_sid is not None:
            raise ValueError("explicit_owner_sid is only supported on Windows")
        raise RuntimeError("Windows NT handle helpers are unavailable on this platform")

    def write_child_bytes_exclusive(
        parent_handle: int,
        leaf: str,
        data: bytes,
        *,
        label: str = "file",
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
