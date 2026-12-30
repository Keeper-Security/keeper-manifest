#!/usr/bin/env python3
"""
Terraform external data source bridge for Keeper Manifest.
100% Python standard library only (no `import keeper_manifest` required — works
with system `python3` and standalone Rust `keeper-manifest-rs` binaries).

Reads a bounded JSON query from stdin, runs `keeper-manifest plan --json` (or
`validate --json` when command == "validate"), and emits string-valued JSON to
stdout for Terraform's `data.external`.

Credentials are sourced exclusively from environment variables — never from the
Terraform query payload.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import secrets
import shlex
import stat
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

DEFAULT_QUERY_BYTES = 1_048_576
DEFAULT_STDOUT_BYTES = 5 * 1024 * 1024
DEFAULT_JSON_DEPTH = 64
DEFAULT_PLAN_TIMEOUT_SECONDS = 120


class ResourceLimitError(ValueError):
    """Raised when stdin query or CLI stdout exceeds byte/depth bounds."""


def positive_int_env(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ResourceLimitError(f"{name} must be a positive integer") from exc
    if value < 1:
        raise ResourceLimitError(f"{name} must be >= 1")
    return value


def _serialized_nesting_depth(raw: str | bytes | bytearray) -> int:
    """Compute maximum JSON container nesting depth without allocating parsed objects."""
    text = raw.decode("utf-8", errors="ignore") if isinstance(raw, (bytes, bytearray)) else raw
    depth = 0
    max_seen = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in ("{", "["):
            depth += 1
            if depth > max_seen:
                max_seen = depth
        elif ch in ("}", "]") and depth > 0:
            depth -= 1
    return max_seen


def _check_json_depth(node: Any, *, max_depth: int, depth_limit_name: str, depth: int = 1) -> None:
    stack: list[tuple[Any, int]] = [(node, depth)]
    while stack:
        current, cur_depth = stack.pop()
        if cur_depth > max_depth:
            raise ResourceLimitError(f"JSON nesting depth exceeded {depth_limit_name}={max_depth}")
        if isinstance(current, dict):
            for val in current.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, cur_depth + 1))
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, cur_depth + 1))


def json_loads_limited(
    raw: str | bytes,
    *,
    max_bytes: int,
    max_depth: int,
    label: str,
    byte_limit_name: str,
    depth_limit_name: str,
) -> Any:
    raw_bytes = raw if isinstance(raw, (bytes, bytearray)) else raw.encode("utf-8")
    if len(raw_bytes) > max_bytes:
        raise ResourceLimitError(f"{label} exceeds {byte_limit_name}={max_bytes} bytes")
    if _serialized_nesting_depth(raw_bytes) > max_depth:
        raise ResourceLimitError(f"{label} exceeds {depth_limit_name}={max_depth}")
    text = raw_bytes.decode("utf-8") if isinstance(raw_bytes, (bytes, bytearray)) else raw
    parsed = json.loads(text)
    _check_json_depth(parsed, max_depth=max_depth, depth_limit_name=depth_limit_name)
    return parsed


def _max_query_bytes() -> int:
    return positive_int_env("KEEPER_MANIFEST_TF_BRIDGE_MAX_QUERY_BYTES", DEFAULT_QUERY_BYTES)


def _max_stdout_bytes() -> int:
    return positive_int_env("KEEPER_MANIFEST_TF_BRIDGE_MAX_STDOUT_BYTES", DEFAULT_STDOUT_BYTES)


def _max_json_depth() -> int:
    return positive_int_env("KEEPER_MANIFEST_TF_BRIDGE_MAX_JSON_DEPTH", DEFAULT_JSON_DEPTH)


def _plan_timeout_seconds() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_TF_BRIDGE_TIMEOUT_SECONDS", DEFAULT_PLAN_TIMEOUT_SECONDS
    )


def _read_query() -> dict[str, Any]:
    stream = getattr(sys.stdin, "buffer", sys.stdin)
    raw = stream.read(_max_query_bytes() + 1)
    query = json_loads_limited(
        raw,
        max_bytes=_max_query_bytes(),
        max_depth=_max_json_depth(),
        label="Terraform bridge query",
        byte_limit_name="KEEPER_MANIFEST_TF_BRIDGE_MAX_QUERY_BYTES",
        depth_limit_name="KEEPER_MANIFEST_TF_BRIDGE_MAX_JSON_DEPTH",
    )
    if not isinstance(query, dict):
        raise ResourceLimitError("Terraform bridge query must be a JSON object")
    return query


def _emit_error(message: str, exit_code: int = 1) -> None:
    sys.stderr.write(f"{message}\n")
    json.dump(
        {
            "exit_code": str(exit_code),
            "create": "0",
            "update": "0",
            "delete": "0",
            "conflict": "0",
            "noop": "0",
            "skip": "0",
            "manifest_name": "",
            "plan_digest": "",
            "stderr": "",
            "json_parse_error": message,
        },
        sys.stdout,
    )
    sys.exit(exit_code)


def _query_string(query: dict[str, Any], key: str, default: str) -> str:
    value = query.get(key, default)
    if not isinstance(value, str):
        raise ResourceLimitError(f"Terraform bridge query field {key!r} must be a string")
    return value


def _truthy(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


_TOP_LEVEL_NAME_RE = re.compile(r"^(?:manifest_name|name)\s*:\s*(.+?)\s*$")


def _infer_manifest_name(manifest_path: str) -> str:
    """Infer effective manifest_name from a YAML/JSON manifest without third-party libs."""
    path = Path(manifest_path)
    max_bytes = _max_query_bytes()
    with path.open("rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ResourceLimitError(f"manifest path is not a regular file: {manifest_path}")
        raw = handle.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ResourceLimitError(
            f"manifest file exceeds KEEPER_MANIFEST_TF_BRIDGE_MAX_QUERY_BYTES={max_bytes} bytes"
        )
    text = raw.decode("utf-8")
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            doc = json_loads_limited(
                raw,
                max_bytes=max_bytes,
                max_depth=_max_json_depth(),
                label="Terraform bridge manifest",
                byte_limit_name="KEEPER_MANIFEST_TF_BRIDGE_MAX_QUERY_BYTES",
                depth_limit_name="KEEPER_MANIFEST_TF_BRIDGE_MAX_JSON_DEPTH",
            )
            if isinstance(doc, dict):
                explicit = doc.get("manifest_name") or doc.get("name")
                if isinstance(explicit, str) and explicit.strip():
                    return explicit.strip()
        except json.JSONDecodeError:
            pass
    for line in text.splitlines():
        if not line or line[0].isspace() or line.lstrip().startswith("#"):
            continue
        match = _TOP_LEVEL_NAME_RE.match(line)
        if not match:
            continue
        raw_val = match.group(1).strip()
        if raw_val and raw_val[0] in {"'", '"'}:
            quote = raw_val[0]
            end = raw_val.find(quote, 1)
            if end > 1:
                candidate = raw_val[1:end].strip()
                if candidate:
                    return candidate
        else:
            candidate = raw_val.split("#", 1)[0].strip()
            if candidate and candidate not in {"null", "~"}:
                return candidate
    return path.stem


def _validate_destroy_manifest_name(
    *,
    destroy_behavior: str,
    destroy_manifest_path: str,
    primary_manifest_name: str,
) -> str | None:
    """Return an error string if destroy_manifest_path cannot match primary manifest ownership."""
    if destroy_behavior != "apply_destroy_manifest" or not destroy_manifest_path:
        return None
    target = Path(destroy_manifest_path)
    if not target.is_file():
        return f"destroy_manifest_path {destroy_manifest_path!r} does not exist or is not a file"
    if not primary_manifest_name:
        return None
    try:
        destroy_name = _infer_manifest_name(destroy_manifest_path)
    except OSError as exc:
        return f"failed to read destroy_manifest_path {destroy_manifest_path!r}: {exc}"
    if destroy_name != primary_manifest_name:
        return (
            f"destroy_manifest_path manifest_name {destroy_name!r} does not match "
            f"manifest_path manifest_name {primary_manifest_name!r}; set matching "
            f"'name: {primary_manifest_name}' in {destroy_manifest_path} so "
            f"--allow-delete ownership checks do not silently skip records"
        )
    return None


def _plan_change_digest(summary: dict[str, Any], changes: Any) -> str:
    """Deterministic digest of planned deltas (excludes volatile stderr)."""
    normalized = {
        "create": int(summary.get("create", 0) or 0),
        "update": int(summary.get("update", 0) or 0),
        "delete": int(summary.get("delete", 0) or 0),
        "conflict": int(summary.get("conflict", 0) or 0),
        "noop": int(summary.get("noop", 0) or 0),
        "skip": int(summary.get("skip", 0) or 0),
        "changes": [
            {
                "kind": c.get("kind"),
                "uid_ref": c.get("uid_ref"),
                "resource_type": c.get("resource_type"),
                "after": c.get("after"),
            }
            for c in (changes if isinstance(changes, list) else [])
            if isinstance(c, dict) and c.get("kind") in {"create", "update", "delete", "conflict"}
        ],
    }
    return hashlib.sha256(
        json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


_ALLOWED_KM_BIN_NAMES = frozenset({"keeper-manifest", "keeper-manifest-rs"})
_ALLOWED_PROVIDERS = frozenset({"commander", "kpr", "service", "mock"})


def _enclosing_git_root(path: Path) -> Path | None:
    resolved = path.resolve(strict=False)
    for candidate in (resolved, *resolved.parents):
        if (candidate / ".git").exists():
            return candidate
    return None


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve(strict=False).relative_to(root.resolve(strict=False))
        return True
    except ValueError:
        return False


def _is_trusted_location(
    path: Path,
    *,
    cwd: Path,
    git_root: Path | None,
    temp_roots: set[Path],
) -> bool:
    if _is_within(path, cwd):
        return False
    if git_root is not None and _is_within(path, git_root):
        return False
    if any(_is_within(path, troot) for troot in temp_roots):
        return False
    return True


def _is_reparse_point(path: Path) -> bool:
    """Return True if *path* is a symlink or Windows NTFS reparse point (e.g. junction)."""
    try:
        if path.is_symlink():
            return True
        st = os.lstat(path)
    except OSError:
        return True
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(int(getattr(st, "st_file_attributes", 0) or 0) & reparse_flag)


def _symlink_chain_is_trusted(
    path: Path,
    *,
    cwd: Path,
    git_root: Path | None,
    temp_roots: set[Path],
) -> bool:
    """Ensure *path*, every symlink/reparse hop, and the resolved target stay in trusted locations."""
    current = path
    seen: set[str] = set()
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    for _ in range(32):
        key = os.path.abspath(current)
        if key in seen:
            return False
        seen.add(key)
        if not _is_trusted_location(Path(key), cwd=cwd, git_root=git_root, temp_roots=temp_roots):
            return False
        is_sym = current.is_symlink()
        if not is_sym:
            if os.name == "nt":
                try:
                    lst = os.lstat(current)
                except OSError:
                    return False
                if int(getattr(lst, "st_file_attributes", 0) or 0) & reparse_flag:
                    return False
            resolved = current.resolve(strict=False)
            return _is_trusted_location(resolved, cwd=cwd, git_root=git_root, temp_roots=temp_roots)
        try:
            link_target = os.readlink(current)
        except OSError:
            return False
        current = (
            Path(link_target) if os.path.isabs(link_target) else (current.parent / link_target)
        )
    return False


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
        if norm in seen:
            continue
        try:
            lst = os.lstat(abs_dir)
        except OSError:
            continue
        if not stat.S_ISDIR(lst.st_mode) or stat.S_ISLNK(lst.st_mode):
            continue
        try:
            if os.path.normcase(os.path.realpath(abs_dir)) != norm:
                continue
        except OSError:
            continue
        if lst.st_uid in allowed and not _is_mode_writable_untrusted(abs_dir, lst):
            seen.add(norm)
            dirs.append(abs_dir)
    return tuple(dirs)


def _trusted_system_path() -> str:
    return os.pathsep.join(_trusted_system_path_dirs())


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


def _win_has_trusted_dacl(
    path: Path,
    *,
    treat_drive_root_as_ancestor: bool = False,
    allow_file_symlink: bool = False,
) -> bool:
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

    def _check_one(target: str, role: str, *, allow_reparse_file: bool = False) -> bool:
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
                if not (
                    allow_reparse_file
                    and role == "file"
                    and not (attrs & _WIN_FILE_ATTRIBUTE_DIRECTORY)
                ):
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

    abs_cand = os.path.abspath(path)
    real_cand = os.path.realpath(path)
    checked: dict[str, int] = {}
    for idx, raw_cand in enumerate((abs_cand, real_cand)):
        clean = _win_normalize_local_path(raw_cand)
        if not clean:
            return False
        norm = os.path.normcase(clean)
        if checked.get(norm, 0) < 3:
            if not _check_one(
                clean,
                "file",
                allow_reparse_file=(
                    allow_file_symlink
                    and idx == 0
                    and os.path.normcase(abs_cand) != os.path.normcase(real_cand)
                ),
            ):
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


_WIN_FILE_READ_ATTRIBUTES = 0x00000080
_WIN_FILE_SHARE_READ_WRITE = 0x00000003
_WIN_SYNCHRONIZE = 0x00100000
_WIN_FILE_DISPOSITION_INFO_CLASS = 4
_WIN_SDDL_REVISION_1 = 1
_WIN_SE_DACL_PROTECTED = 0x1000
_WIN_ERROR_ALREADY_EXISTS = 183
_WIN_PRIVATE_TRUSTED_SYSTEM_SIDS: frozenset[str] = frozenset(
    {
        "S-1-5-18",  # NT AUTHORITY\SYSTEM
        "S-1-5-32-544",  # BUILTIN\Administrators
    }
)
# Explicit allowlist of non-granting Windows ACE types (deny/audit/alarm/label).
# ACCESS_ALLOWED_ACE_TYPE (0) is validated separately against the trusted SID set;
# all other types (including 4, 5, 9, 11 and unknown future types) fail closed.
_WIN_SAFE_NON_GRANTING_ACE_TYPES: frozenset[int] = frozenset(
    {
        1,  # ACCESS_DENIED_ACE_TYPE
        2,  # SYSTEM_AUDIT_ACE_TYPE
        3,  # SYSTEM_ALARM_ACE_TYPE
        6,  # ACCESS_DENIED_OBJECT_ACE_TYPE
        7,  # SYSTEM_AUDIT_OBJECT_ACE_TYPE
        8,  # SYSTEM_ALARM_OBJECT_ACE_TYPE
        10,  # ACCESS_DENIED_CALLBACK_ACE_TYPE
        12,  # ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE
        13,  # SYSTEM_AUDIT_CALLBACK_ACE_TYPE
        14,  # SYSTEM_ALARM_CALLBACK_ACE_TYPE
        15,  # SYSTEM_AUDIT_CALLBACK_OBJECT_ACE_TYPE
        16,  # SYSTEM_ALARM_CALLBACK_OBJECT_ACE_TYPE
        17,  # SYSTEM_MANDATORY_LABEL_ACE_TYPE
        18,  # SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE
        19,  # SYSTEM_SCOPED_POLICY_ID_ACE_TYPE
        20,  # SYSTEM_PROCESS_TRUST_LABEL_ACE_TYPE
        21,  # SYSTEM_ACCESS_FILTER_ACE_TYPE
    }
)


def _win_private_sddl(owner_sid: str, *, is_dir: bool) -> str:
    """Return a protected private SDDL string for a Windows file or directory."""
    validated = _win_validate_current_user_sid(owner_sid)
    if validated is None:
        raise ValueError(f"Invalid Windows user SID for private SDDL: {owner_sid!r}")
    inherit = "OICI" if is_dir else ""
    return f"D:P(A;{inherit};FA;;;{validated})(A;{inherit};FA;;;SY)(A;{inherit};FA;;;BA)"


def _evaluate_windows_private_dacl(
    aces: list[tuple[int, int, int, str]] | None,
    *,
    owner_sid: str | None,
    current_user_sid: str | None,
    dacl_present: bool,
    is_protected: bool,
    require_protected: bool = True,
) -> bool:
    """Return True only when owner is trusted, DACL is protected (if required), and no untrusted ACE exists."""
    validated_user = _win_validate_current_user_sid(current_user_sid or "")
    if validated_user is None:
        return False
    trusted_sids = _WIN_PRIVATE_TRUSTED_SYSTEM_SIDS | {validated_user}
    if not owner_sid or not owner_sid.strip():
        return False
    owner_norm = _win_normalize_sid(owner_sid)
    if owner_norm not in trusted_sids:
        return False
    if not dacl_present:
        return False
    if require_protected and not is_protected:
        return False
    if aces is None:
        return False
    # OWNER RIGHTS (S-1-3-4) applies only to the object owner verified above.
    allowed_ace_sids = trusted_sids | {_WIN_OWNER_RIGHTS_SID}
    for ace_type, _ace_flags, _access_mask, raw_sid in aces:
        if ace_type in _WIN_SAFE_NON_GRANTING_ACE_TYPES:
            continue
        if ace_type == _WIN_ACCESS_ALLOWED_ACE_TYPE:
            if not raw_sid or not raw_sid.strip():
                return False
            if _win_normalize_sid(raw_sid) not in allowed_ace_sids:
                return False
            continue
        return False
    return True


def _win_load_private_plan_apis() -> dict[str, Any]:
    """Load kernel32/advapi32 with 64-bit-safe prototypes for private plan dir/file handling."""
    import ctypes.wintypes as wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined]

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

    class _SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    class _FileDispositionInfo(ctypes.Structure):
        _fields_ = [("DeleteFile", ctypes.c_ubyte)]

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
    kernel32.CreateDirectoryW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.POINTER(_SecurityAttributes),
    ]
    kernel32.CreateDirectoryW.restype = wintypes.BOOL
    kernel32.RemoveDirectoryW.argtypes = [wintypes.LPCWSTR]
    kernel32.RemoveDirectoryW.restype = wintypes.BOOL
    kernel32.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_ByHandleFileInformation),
    ]
    kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
    kernel32.SetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    kernel32.SetFileInformationByHandle.restype = wintypes.BOOL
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
    advapi32.GetSecurityDescriptorControl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.WORD),
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetSecurityDescriptorControl.restype = wintypes.BOOL
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    advapi32.IsValidAcl.argtypes = [ctypes.c_void_p]
    advapi32.IsValidAcl.restype = wintypes.BOOL
    advapi32.IsValidSid.argtypes = [ctypes.c_void_p]
    advapi32.IsValidSid.restype = wintypes.BOOL
    advapi32.GetLengthSid.argtypes = [ctypes.c_void_p]
    advapi32.GetLengthSid.restype = wintypes.DWORD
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

    return {
        "wintypes": wintypes,
        "kernel32": kernel32,
        "advapi32": advapi32,
        "TokenUser": _TokenUser,
        "AclSizeInformation": _AclSizeInformation,
        "AceHeader": _AceHeader,
        "ByHandleFileInformation": _ByHandleFileInformation,
        "FileDispositionInfo": _FileDispositionInfo,
        "SecurityAttributes": _SecurityAttributes,
        "sid_to_str": _sid_to_str,
    }


def _win_current_user_sid(apis: dict[str, Any]) -> str:
    wintypes = apis["wintypes"]
    kernel32 = apis["kernel32"]
    advapi32 = apis["advapi32"]
    token_user_cls = apis["TokenUser"]
    sid_to_str = apis["sid_to_str"]

    token = wintypes.HANDLE()
    if (
        not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(), _WIN_TOKEN_QUERY, ctypes.byref(token)
        )
        or not token.value
    ):
        raise PermissionError("OpenProcessToken failed for private plan verification")
    try:
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(token, _WIN_TOKEN_USER_CLASS, None, 0, ctypes.byref(needed))
        if needed.value < ctypes.sizeof(token_user_cls):
            raise PermissionError("GetTokenInformation(TokenUser) sizing failed")
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(
            token, _WIN_TOKEN_USER_CLASS, buf, needed.value, ctypes.byref(needed)
        ):
            raise PermissionError("GetTokenInformation(TokenUser) failed")
        token_user = token_user_cls.from_buffer(buf)
        raw_sid = sid_to_str(ctypes.c_void_p(token_user.User.Sid))
    finally:
        kernel32.CloseHandle(token)

    validated = _win_validate_current_user_sid(raw_sid or "")
    if validated is None:
        raise PermissionError(f"Current Windows user SID is invalid or broad: {raw_sid!r}")
    return validated


def _win_reject_ancestor_reparse_points(
    clean_path: str, apis: dict[str, Any], *, label: str
) -> None:
    kernel32 = apis["kernel32"]
    file_info_cls = apis["ByHandleFileInformation"]
    invalid_handle = ctypes.c_void_p(-1).value
    open_flags = _WIN_FILE_FLAG_BACKUP_SEMANTICS | _WIN_FILE_FLAG_OPEN_REPARSE_POINT

    cur = os.path.dirname(clean_path)
    while cur:
        cur_clean = _win_normalize_local_path(cur)
        if not cur_clean:
            raise ValueError(f"{label} ancestor path is not a local drive path")
        handle = kernel32.CreateFileW(
            cur_clean,
            _WIN_FILE_READ_ATTRIBUTES,
            _WIN_FILE_SHARE_ALL,
            None,
            _WIN_OPEN_EXISTING,
            open_flags,
            None,
        )
        if not handle or handle == invalid_handle:
            raise ValueError(f"{label} ancestor directory could not be opened: {cur_clean}")
        try:
            info = file_info_cls()
            if not kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
                raise ValueError(f"{label} ancestor metadata check failed: {cur_clean}")
            attrs = int(info.dwFileAttributes)
            if attrs & _WIN_FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError(f"{label} refused reparse-point ancestor: {cur_clean}")
            if not (attrs & _WIN_FILE_ATTRIBUTE_DIRECTORY):
                raise ValueError(f"{label} ancestor is not a directory: {cur_clean}")
        finally:
            kernel32.CloseHandle(handle)
        parent = os.path.dirname(cur_clean)
        if parent == cur_clean:
            break
        cur = parent


def _win_verify_private_path(
    path: str,
    *,
    is_dir: bool,
    require_protected: bool = True,
    expected_file_id: tuple[int, int, int] | None = None,
    label: str = "temporary plan directory",
) -> tuple[int, int, int]:
    """Verify a Windows directory or file via open handle: non-reparse, owner, protected private DACL."""
    if os.name != "nt":
        raise RuntimeError("Windows private NTFS verification is unavailable on this platform")
    clean = _win_normalize_local_path(os.path.abspath(path))
    if not clean:
        raise ValueError(f"{label} must be a local drive path")

    apis = _win_load_private_plan_apis()
    wintypes = apis["wintypes"]
    kernel32 = apis["kernel32"]
    advapi32 = apis["advapi32"]
    acl_info_cls = apis["AclSizeInformation"]
    ace_header_cls = apis["AceHeader"]
    file_info_cls = apis["ByHandleFileInformation"]
    sid_to_str = apis["sid_to_str"]

    current_user_sid = _win_current_user_sid(apis)
    _win_reject_ancestor_reparse_points(clean, apis, label=label)

    invalid_handle = ctypes.c_void_p(-1).value
    open_flags = _WIN_FILE_FLAG_BACKUP_SEMANTICS | _WIN_FILE_FLAG_OPEN_REPARSE_POINT
    handle = kernel32.CreateFileW(
        clean,
        _WIN_READ_CONTROL,
        _WIN_FILE_SHARE_ALL,
        None,
        _WIN_OPEN_EXISTING,
        open_flags,
        None,
    )
    if not handle or handle == invalid_handle:
        err = ctypes.get_last_error()  # type: ignore[attr-defined]
        if err in (2, 3):  # ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND
            raise FileNotFoundError(f"{label} does not exist")
        raise ValueError(f"{label} could not be opened for Windows NTFS verification (err={err})")

    p_sd = ctypes.c_void_p()
    try:
        info = file_info_cls()
        if not kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            raise ValueError(f"{label} metadata query failed")
        attrs = int(info.dwFileAttributes)
        if attrs & _WIN_FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError(f"{label} refused symlink or junction reparse point")
        actual_is_dir = bool(attrs & _WIN_FILE_ATTRIBUTE_DIRECTORY)
        if is_dir and not actual_is_dir:
            raise ValueError(f"{label} must be a directory")
        if not is_dir and actual_is_dir:
            raise ValueError(f"{label} must be a regular file")
        if not is_dir and int(info.nNumberOfLinks) != 1:
            raise ValueError(f"{label} refused hardlinked file")

        file_id = (
            int(info.dwVolumeSerialNumber),
            int(info.nFileIndexHigh),
            int(info.nFileIndexLow),
        )
        if expected_file_id is not None and file_id != expected_file_id:
            raise ValueError(f"{label} identity changed")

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
            raise ValueError(f"{label} GetSecurityInfo failed (status={status})")
        owner_sid = sid_to_str(p_owner)
        if owner_sid is None:
            raise ValueError(f"{label} owner SID is invalid")
        control = wintypes.WORD(0)
        revision = wintypes.DWORD(0)
        if not advapi32.GetSecurityDescriptorControl(
            p_sd, ctypes.byref(control), ctypes.byref(revision)
        ):
            raise ValueError(f"{label} GetSecurityDescriptorControl failed")
        is_protected = bool(control.value & _WIN_SE_DACL_PROTECTED)
        dacl_present = bool(p_dacl.value)
        aces: list[tuple[int, int, int, str]] = []
        if dacl_present:
            if not advapi32.IsValidAcl(p_dacl):
                raise ValueError(f"{label} Windows DACL is malformed")
            acl_info = acl_info_cls()
            if not advapi32.GetAclInformation(
                p_dacl,
                ctypes.byref(acl_info),
                ctypes.sizeof(acl_info),
                _WIN_ACL_SIZE_INFORMATION_CLASS,
            ):
                raise ValueError(f"{label} GetAclInformation failed")
            for idx in range(acl_info.AceCount):
                p_ace = ctypes.c_void_p()
                if not advapi32.GetAce(p_dacl, idx, ctypes.byref(p_ace)) or not p_ace.value:
                    raise ValueError(f"{label} GetAce({idx}) failed")
                hdr = ace_header_cls.from_address(p_ace.value)
                if (
                    hdr.AceSize < ctypes.sizeof(ace_header_cls)
                    or hdr.AceSize > acl_info.AclBytesInUse
                ):
                    raise ValueError(f"{label} Windows DACL has malformed ACE size")
                ace_type = int(hdr.AceType)
                ace_flags = int(hdr.AceFlags)
                if ace_type in (_WIN_ACCESS_ALLOWED_ACE_TYPE, _WIN_ACCESS_DENIED_ACE_TYPE):
                    if hdr.AceSize < 16:
                        raise ValueError(f"{label} Windows DACL has truncated ACE")
                    mask = int(wintypes.DWORD.from_address(p_ace.value + 4).value)
                    p_sid = ctypes.c_void_p(p_ace.value + 8)
                    if not advapi32.IsValidSid(p_sid):
                        raise ValueError(f"{label} Windows DACL contains invalid SID")
                    sid_len = int(advapi32.GetLengthSid(p_sid))
                    if sid_len < 8 or 8 + sid_len > int(hdr.AceSize):
                        raise ValueError(f"{label} Windows DACL has invalid SID length")
                    sid_str = sid_to_str(p_sid)
                    if sid_str is None:
                        raise ValueError(f"{label} Windows DACL contains invalid SID")
                    aces.append((ace_type, ace_flags, mask, sid_str))
                else:
                    aces.append((ace_type, ace_flags, 0, ""))

        if not _evaluate_windows_private_dacl(
            aces,
            owner_sid=owner_sid,
            current_user_sid=current_user_sid,
            dacl_present=dacl_present,
            is_protected=is_protected,
            require_protected=require_protected,
        ):
            raise ValueError(f"{label} is not private (Windows NTFS DACL verification failed)")
        return file_id
    finally:
        if p_sd.value:
            kernel32.LocalFree(p_sd)
        kernel32.CloseHandle(handle)


def _win_create_private_temp_dir(prefix: str = "km-tf-plan-") -> tuple[str, tuple[int, int, int]]:
    """Create a fresh Windows temp directory with a protected D:P security descriptor."""
    if os.name != "nt":
        raise RuntimeError(
            "Windows private temp directory creation is unavailable on this platform"
        )
    apis = _win_load_private_plan_apis()
    kernel32 = apis["kernel32"]
    advapi32 = apis["advapi32"]
    sa_cls = apis["SecurityAttributes"]

    owner_sid = _win_current_user_sid(apis)
    sddl = _win_private_sddl(owner_sid, is_dir=True)
    p_sd = ctypes.c_void_p()
    if (
        not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, _WIN_SDDL_REVISION_1, ctypes.byref(p_sd), None
        )
        or not p_sd.value
    ):
        err = ctypes.get_last_error()  # type: ignore[attr-defined]
        raise PermissionError(
            f"ConvertStringSecurityDescriptorToSecurityDescriptorW failed (err={err})"
        )
    created_path = ""
    try:
        sa = sa_cls()
        sa.nLength = ctypes.sizeof(sa_cls)
        sa.lpSecurityDescriptor = p_sd
        sa.bInheritHandle = False
        base_dir = os.path.abspath(tempfile.gettempdir())
        for _attempt in range(32):
            candidate = os.path.join(base_dir, f"{prefix}{secrets.token_hex(8)}")
            if kernel32.CreateDirectoryW(candidate, ctypes.byref(sa)):
                created_path = candidate
                break
            err = ctypes.get_last_error()  # type: ignore[attr-defined]
            if err == _WIN_ERROR_ALREADY_EXISTS:
                continue
            raise OSError(f"CreateDirectoryW failed for private plan directory (err={err})")
        if not created_path:
            raise RuntimeError("failed to create a unique private temporary plan directory")
    finally:
        kernel32.LocalFree(p_sd)

    try:
        file_id = _win_verify_private_path(
            created_path,
            is_dir=True,
            require_protected=True,
            label="temporary plan directory",
        )
    except BaseException:
        try:
            kernel32.RemoveDirectoryW(created_path)
        except OSError:
            pass
        raise
    return created_path, file_id


def _win_remove_tree_no_follow(path: str, expected_file_id: tuple[int, int, int]) -> None:
    """Best-effort cleanup of a Windows temp directory via pinned non-reparse handles."""
    try:
        apis = _win_load_private_plan_apis()
        kernel32 = apis["kernel32"]
        file_info_cls = apis["ByHandleFileInformation"]
        file_disp_cls = apis["FileDispositionInfo"]
        invalid_handle = ctypes.c_void_p(-1).value
        desired_access = _WIN_FILE_READ_ATTRIBUTES | _WIN_DELETE | _WIN_SYNCHRONIZE
        open_flags = _WIN_FILE_FLAG_BACKUP_SEMANTICS | _WIN_FILE_FLAG_OPEN_REPARSE_POINT

        def _open_no_follow(target: str) -> Any | None:
            handle = kernel32.CreateFileW(
                target,
                desired_access,
                _WIN_FILE_SHARE_READ_WRITE,
                None,
                _WIN_OPEN_EXISTING,
                open_flags,
                None,
            )
            if not handle or handle == invalid_handle:
                return None
            return handle

        def _mark_delete(handle: Any) -> bool:
            disp = file_disp_cls(1)
            return bool(
                kernel32.SetFileInformationByHandle(
                    handle,
                    _WIN_FILE_DISPOSITION_INFO_CLASS,
                    ctypes.byref(disp),
                    ctypes.sizeof(disp),
                )
            )

        def _remove_dir_with_handle(cur_path: str, dir_handle: Any) -> None:
            scan_ok = False
            try:
                with os.scandir(cur_path) as entries:
                    for entry in entries:
                        child_path = os.path.join(cur_path, entry.name)
                        child_handle = _open_no_follow(child_path)
                        if child_handle is None:
                            continue
                        try:
                            child_info = file_info_cls()
                            if not kernel32.GetFileInformationByHandle(
                                child_handle, ctypes.byref(child_info)
                            ):
                                continue
                            child_attrs = int(child_info.dwFileAttributes)
                            if child_attrs & _WIN_FILE_ATTRIBUTE_REPARSE_POINT:
                                _mark_delete(child_handle)
                            elif child_attrs & _WIN_FILE_ATTRIBUTE_DIRECTORY:
                                _remove_dir_with_handle(child_path, child_handle)
                            else:
                                _mark_delete(child_handle)
                        finally:
                            kernel32.CloseHandle(child_handle)
                scan_ok = True
            except OSError:
                pass
            if scan_ok:
                _mark_delete(dir_handle)

        root_handle = _open_no_follow(path)
        if root_handle is None:
            return
        try:
            info = file_info_cls()
            if not kernel32.GetFileInformationByHandle(root_handle, ctypes.byref(info)):
                return
            attrs = int(info.dwFileAttributes)
            if attrs & _WIN_FILE_ATTRIBUTE_REPARSE_POINT:
                return
            if not (attrs & _WIN_FILE_ATTRIBUTE_DIRECTORY):
                return
            file_id = (
                int(info.dwVolumeSerialNumber),
                int(info.nFileIndexHigh),
                int(info.nFileIndexLow),
            )
            if file_id != expected_file_id:
                return
            _remove_dir_with_handle(path, root_handle)
        finally:
            kernel32.CloseHandle(root_handle)
    except OSError:
        pass


@contextmanager
def _private_plan_dir(
    prefix: str = "km-tf-plan-",
) -> Iterator[tuple[str, tuple[int, int, int] | None]]:
    if os.name == "nt":
        plan_dir, plan_dir_id = _win_create_private_temp_dir(prefix=prefix)
        try:
            yield plan_dir, plan_dir_id
        finally:
            _win_remove_tree_no_follow(plan_dir, plan_dir_id)
        return
    with tempfile.TemporaryDirectory(prefix=prefix) as plan_dir:
        dir_stat = os.lstat(plan_dir)
        if (
            not stat.S_ISDIR(dir_stat.st_mode)
            or (stat.S_IMODE(dir_stat.st_mode) & 0o077) != 0
            or (hasattr(os, "geteuid") and dir_stat.st_uid != os.geteuid())
        ):
            raise ValueError("temporary plan directory is not private (0700)")
        yield plan_dir, None


def _has_trusted_owner_and_mode(path: Path) -> bool:
    euid = _euid()
    if euid is None:
        if os.name == "nt":
            return _win_has_trusted_dacl(path, allow_file_symlink=True)
        return False
    allowed = {0, euid}
    checked_dirs: set[str] = set()
    for cand in (os.path.abspath(path), os.path.realpath(path)):
        try:
            lst = os.lstat(cand)
            fst = os.stat(cand) if stat.S_ISLNK(lst.st_mode) else lst
        except OSError:
            return False
        if lst.st_uid not in allowed or fst.st_uid not in allowed:
            return False
        target = os.path.realpath(cand) if stat.S_ISLNK(lst.st_mode) else cand
        if _is_mode_writable_untrusted(target, fst):
            return False
        d = os.path.dirname(cand)
        while d:
            dn = os.path.normcase(d)
            if dn not in checked_dirs:
                checked_dirs.add(dn)
                try:
                    dst = os.stat(d)
                except OSError:
                    return False
                if dst.st_uid not in allowed or _is_mode_writable_untrusted(d, dst):
                    return False
            parent = os.path.dirname(d)
            if parent == d:
                break
            d = parent
    return True


def _resolve_safe_km_bin(km_bin: str) -> str:
    """Validate bare executable name and resolve strictly from safe absolute PATH dirs."""
    if not km_bin or "\x00" in km_bin:
        raise ValueError("keeper_manifest_bin must be a non-empty bare executable name")
    if "/" in km_bin or "\\" in km_bin or os.sep in km_bin or (os.altsep and os.altsep in km_bin):
        raise ValueError(
            "keeper_manifest_bin must not contain path separators; pass a bare command name on PATH"
        )
    if os.path.isabs(km_bin) or km_bin.startswith(".") or ":" in km_bin:
        raise ValueError("keeper_manifest_bin must be a bare executable name on PATH")
    base_name = km_bin.removesuffix(".exe")
    if os.name == "nt":
        for suffix in (".cmd", ".bat"):
            if base_name.lower().endswith(suffix):
                base_name = base_name[: -len(suffix)]
                break
    if base_name not in _ALLOWED_KM_BIN_NAMES:
        raise ValueError(
            f"keeper_manifest_bin executable {km_bin!r} is not allowed; "
            f"expected one of {sorted(_ALLOWED_KM_BIN_NAMES)}"
        )

    cwd = Path.cwd().resolve(strict=False)
    git_root = _enclosing_git_root(cwd)
    temp_roots = {
        Path(tempfile.gettempdir()).resolve(strict=False),
        Path(tempfile.gettempdir()),
    }
    if os.name == "posix":
        temp_roots.add(Path("/tmp"))  # nosec B108
        temp_roots.add(Path("/tmp").resolve(strict=False))  # nosec B108

    if os.name == "nt" and Path(km_bin).suffix.lower() not in {".exe", ".cmd", ".bat"}:
        candidate_names = (km_bin, f"{km_bin}.exe", f"{km_bin}.cmd", f"{km_bin}.bat")
    else:
        candidate_names = (km_bin,)

    raw_path = os.environ.get("PATH", "")
    for entry in raw_path.split(os.pathsep):
        if not entry or entry == "." or not os.path.isabs(entry):
            continue
        entry_path = Path(entry)
        if not _symlink_chain_is_trusted(
            entry_path, cwd=cwd, git_root=git_root, temp_roots=temp_roots
        ):
            continue
        entry_resolved = entry_path.resolve(strict=False)
        for cand_name in candidate_names:
            candidate = entry_resolved / cand_name
            if not _symlink_chain_is_trusted(
                candidate, cwd=cwd, git_root=git_root, temp_roots=temp_roots
            ):
                continue
            cand_resolved = candidate.resolve(strict=False)
            if not cand_resolved.is_file() or not os.access(cand_resolved, os.X_OK):
                continue
            if not _has_trusted_owner_and_mode(candidate):
                continue
            return str(cand_resolved)
    raise FileNotFoundError(
        f"keeper-manifest executable {km_bin!r} not found in any safe absolute PATH directory "
        "(outside cwd, git root, and temp directories)"
    )


_ALLOWED_EXTRA_BOOL_FLAGS = frozenset(
    {"--strict", "--quiet", "-q", "--verbose", "-v", "--no-color"}
)
_ALLOWED_EXTRA_VALUE_FLAGS = frozenset({"--plan-ignore-fields", "--format", "--env"})


def _validate_extra_args(extra_args_raw: str) -> list[str]:
    """Parse and strictly allowlist ``extra_args`` so callers cannot inject
    ``--allow-delete``, ``--provider``, ``--folder-uid``, ``--config``, or
    arbitrary positional/flag overrides."""
    if not extra_args_raw:
        return []
    try:
        tokens = shlex.split(extra_args_raw)
    except ValueError as exc:
        raise ResourceLimitError(f"invalid extra_args quoting: {exc}") from exc
    validated: list[str] = []
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in _ALLOWED_EXTRA_BOOL_FLAGS:
            validated.append(tok)
            idx += 1
            continue
        if "=" in tok:
            flag, val = tok.split("=", 1)
            if flag in _ALLOWED_EXTRA_VALUE_FLAGS and val and not val.startswith("-"):
                validated.append(tok)
                idx += 1
                continue
        if tok in _ALLOWED_EXTRA_VALUE_FLAGS:
            if idx + 1 >= len(tokens) or tokens[idx + 1].startswith("-"):
                raise ResourceLimitError(f"extra_args flag {tok!r} requires a non-flag value")
            validated.extend([tok, tokens[idx + 1]])
            idx += 2
            continue
        raise ResourceLimitError(
            f"extra_args token {tok!r} is not allowed; only safe display/plan flags "
            f"({', '.join(sorted(_ALLOWED_EXTRA_BOOL_FLAGS | _ALLOWED_EXTRA_VALUE_FLAGS))}) "
            "are permitted"
        )
    return validated


_SAFE_CHILD_ENV_EXACT: frozenset[str] = frozenset(
    {
        "HOME",
        "USER",
        "LOGNAME",
        "TMPDIR",
        "TEMP",
        "TMP",
        "LANG",
        "TERM",
        "TZ",
        "VIRTUAL_ENV",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
    }
)
_SAFE_CHILD_ENV_PREFIXES: tuple[str, ...] = ("LC_", "KEEPER_", "KSM_")
_BLOCKED_CHILD_ENV_EXACT: frozenset[str] = frozenset({"KEEPER_MANIFEST_LOGIN_HELPER"})


def _build_scrubbed_child_env(
    source: dict[str, str] | os._Environ[str],
    *,
    config_path: str = "",
) -> dict[str, str]:
    """Build an allowlisted subprocess environment free of ambient loader/TLS/hook/PATH vars."""
    env: dict[str, str] = {}
    for key, value in source.items():
        upper = key.upper()
        if upper in _BLOCKED_CHILD_ENV_EXACT:
            continue
        if upper in _SAFE_CHILD_ENV_EXACT or upper.startswith(_SAFE_CHILD_ENV_PREFIXES):
            env[key] = value
    safe_path = _trusted_system_path()
    if safe_path:
        env["PATH"] = safe_path
    if config_path:
        env["KEEPER_CONFIG"] = config_path
    return env


def main() -> None:
    """Run ``keeper-manifest plan --json`` (or ``validate --json``) for Terraform's external data source."""
    try:
        query = _read_query()
        manifest_path = _query_string(query, "manifest_path", "")
        provider = _query_string(query, "provider", "commander")
        command = _query_string(query, "command", "plan").strip() or "plan"
        km_bin = (
            _query_string(query, "keeper_manifest_bin", "keeper-manifest").strip()
            or "keeper-manifest"
        )
        config_path = _query_string(query, "config_path", "").strip()
        folder_uid = _query_string(query, "folder_uid", "").strip()
        target_mc = _query_string(query, "target_mc", "").strip()
        extra_args_raw = _query_string(query, "extra_args", "").strip()
        allow_delete = _truthy(_query_string(query, "allow_delete", "false"))
        fail_on_conflict = _truthy(_query_string(query, "fail_on_conflict", "true"))
        destroy_behavior = _query_string(query, "destroy_behavior", "none").strip() or "none"
        destroy_manifest_path = _query_string(query, "destroy_manifest_path", "").strip()
    except (json.JSONDecodeError, ResourceLimitError) as exc:
        _emit_error(str(exc))

    if target_mc:
        _emit_error(
            "target_mc is not supported by keeper_pam_environment; leave target_mc empty "
            "and declare target_mc in the manifest YAML or use a target MC-scoped KEEPER_CONFIG",
            exit_code=1,
        )

    try:
        resolved_km_bin = _resolve_safe_km_bin(km_bin)
    except (ValueError, FileNotFoundError) as exc:
        _emit_error(str(exc), exit_code=1)

    if not manifest_path or manifest_path.startswith("-"):
        _emit_error(
            "manifest_path must be a non-empty path that does not start with '-'",
            exit_code=1,
        )

    if provider not in _ALLOWED_PROVIDERS:
        _emit_error(
            f"provider {provider!r} is not allowed; expected one of {sorted(_ALLOWED_PROVIDERS)}",
            exit_code=1,
        )

    if folder_uid.startswith("-"):
        _emit_error("folder_uid must not start with '-'", exit_code=1)

    try:
        extra_args = _validate_extra_args(extra_args_raw)
    except ResourceLimitError as exc:
        _emit_error(str(exc), exit_code=1)

    # Credentials must arrive via environment, not query payload (avoids Terraform state leakage)
    env = _build_scrubbed_child_env(os.environ, config_path=config_path)

    if command == "validate":
        cmd = [resolved_km_bin, "validate", manifest_path, "--json", *extra_args]
    else:
        cmd = [resolved_km_bin]
        if folder_uid:
            cmd.extend(["--folder-uid", folder_uid])
        cmd.extend(["plan", manifest_path, "--json", "--provider", provider])
        if allow_delete:
            cmd.append("--allow-delete")
        cmd.extend(extra_args)

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            env=env,
            timeout=_plan_timeout_seconds(),
        )
    except FileNotFoundError as exc:
        _emit_error(
            f"keeper-manifest executable {km_bin!r} not found on PATH: {exc}",
            exit_code=1,
        )
    except (subprocess.TimeoutExpired, ResourceLimitError, OSError) as exc:
        _emit_error(str(exc), exit_code=1)

    plan_data: dict[str, Any] = {}
    json_parse_error = ""
    summary: dict[str, Any] = {}
    has_summary = False
    try:
        plan_data = json_loads_limited(
            result.stdout,
            max_bytes=_max_stdout_bytes(),
            max_depth=_max_json_depth(),
            label=f"keeper-manifest {command} stdout",
            byte_limit_name="KEEPER_MANIFEST_TF_BRIDGE_MAX_STDOUT_BYTES",
            depth_limit_name="KEEPER_MANIFEST_TF_BRIDGE_MAX_JSON_DEPTH",
        )
        if not isinstance(plan_data, dict):
            raise ResourceLimitError(f"keeper-manifest {command} stdout must be a JSON object")
        if command == "validate":
            has_summary = True
            summary = {}
        else:
            raw_summary = plan_data.get("summary")
            if isinstance(raw_summary, dict):
                summary = raw_summary
                has_summary = True
            else:
                json_parse_error = "keeper-manifest plan JSON missing required 'summary' object"
    except json.JSONDecodeError as exc:
        summary = {}
        json_parse_error = (
            f"invalid JSON output from keeper-manifest {command} "
            f"(line {exc.lineno}, column {exc.colno})"
        )
    except (ValueError, ResourceLimitError) as exc:
        summary = {}
        json_parse_error = str(exc)

    primary_manifest_name = str(plan_data.get("manifest_name", "") or "").strip()
    if command != "validate" and not json_parse_error:
        destroy_err = _validate_destroy_manifest_name(
            destroy_behavior=destroy_behavior,
            destroy_manifest_path=destroy_manifest_path,
            primary_manifest_name=primary_manifest_name,
        )
        if destroy_err:
            _emit_error(destroy_err, exit_code=1)

    plan_digest = (
        _plan_change_digest(summary, plan_data.get("changes"))
        if has_summary and command != "validate"
        else ""
    )

    stderr_status = "suppressed" if result.stderr else ""
    output = {
        "exit_code": str(result.returncode),
        "create": str(summary.get("create", 0)),
        "update": str(summary.get("update", 0)),
        "delete": str(summary.get("delete", 0)),
        "conflict": str(summary.get("conflict", 0)),
        "noop": str(summary.get("noop", 0)),
        "skip": str(summary.get("skip", 0)),
        "manifest_name": primary_manifest_name,
        "plan_digest": plan_digest,
        # Never export raw child stderr into Terraform state-bound outputs.
        "stderr": stderr_status,
        "json_parse_error": json_parse_error,
    }

    # Terraform external data source requires all values to be strings
    json.dump(output, sys.stdout)

    # TF-05: Fail non-zero whenever stdout JSON could not be parsed or lacks `summary`
    # (prevents schema validation exit code 2 from masquerading as valid plan changes).
    if json_parse_error or (command != "validate" and not has_summary):
        sys.stderr.write(
            f"{json_parse_error or f'keeper-manifest {command} failed (exit_code={result.returncode}; child stderr suppressed)'}\n"
        )
        sys.exit(1)

    if command == "validate":
        if result.returncode != 0 or plan_data.get("valid") is False:
            sys.stderr.write(
                f"keeper-manifest validate failed (exit_code={result.returncode}; child stderr suppressed)\n"
            )
            sys.exit(result.returncode or 2)
        return

    # Exit 4 (conflicts): respect fail_on_conflict flag so `has_conflicts` output is reachable
    # when operators set fail_on_conflict = false.
    if result.returncode == 4 and not fail_on_conflict:
        return

    # Exit 0 (clean) and exit 2 (changes present with valid summary JSON) are informational.
    if result.returncode not in (0, 2):
        sys.stderr.write(
            f"keeper-manifest plan failed (exit_code={result.returncode}; child stderr suppressed)\n"
        )
        sys.exit(result.returncode)


def _validate_local_exec_value(value: str, *, label: str) -> str:
    if not value or "\x00" in value or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"{label} must be a non-empty string without control characters")
    if value.lstrip().startswith("-"):
        raise ValueError(f"{label} must not start with '-': {value!r}")
    return value


def _build_local_exec_command(
    mode: str,
    env: dict[str, str],
    *,
    plan_file: str | None = None,
    expected_plan_sha256: str | None = None,
) -> list[str] | None:
    """Validate local-exec environment inputs and build an argv list without shell splitting."""
    if mode == "apply":
        if _truthy(env.get("KM_REAPPLY_DRIFT", "false")) and env.get("KM_PLAN_EXIT_CODE") == "0":
            return None
        manifest = _validate_local_exec_value(env.get("KM_MANIFEST", ""), label="manifest_path")
        auto_approve = _truthy(env.get("KM_AUTO_APPROVE", "false"))
        allow_delete = _truthy(env.get("KM_ALLOW_DELETE", "false"))
        extra_args = _validate_extra_args(env.get("KM_EXTRA_ARGS", "").strip())
    elif mode == "destroy":
        if env.get("KM_DESTROY_BEHAVIOR", "") != "apply_destroy_manifest":
            return None
        raw_destroy = env.get("KM_DESTROY_MANIFEST", "")
        if not raw_destroy:
            return None
        manifest = _validate_local_exec_value(raw_destroy, label="destroy_manifest_path")
        auto_approve = True
        allow_delete = True
        extra_args = []
    else:
        raise ValueError(f"unsupported local-exec mode: {mode!r}")

    provider = env.get("KM_PROVIDER", "commander")
    if provider not in {"commander", "kpr", "service", "mock"}:
        raise ValueError(f"unsupported provider: {provider!r}")
    folder_uid = env.get("KM_FOLDER_UID", "")
    if folder_uid:
        _validate_local_exec_value(folder_uid, label="folder_uid")
    if auto_approve and provider != "mock":
        if not plan_file or not expected_plan_sha256:
            raise ValueError("live auto-approve requires plan_file and expected_plan_sha256")
        _validate_local_exec_value(plan_file, label="plan_file")
        if not re.fullmatch(r"[0-9a-f]{64}", expected_plan_sha256):
            raise ValueError("expected_plan_sha256 must be a 64-hex lowercase SHA-256 digest")

    resolved_km_bin = _resolve_safe_km_bin(env.get("KM_BIN", "keeper-manifest"))
    cmd = [resolved_km_bin]
    if folder_uid:
        cmd.extend(["--folder-uid", folder_uid])
    cmd.extend(["apply", manifest, "--provider", provider])
    if plan_file and expected_plan_sha256:
        cmd.extend(["--plan", plan_file, "--expected-plan-sha256", expected_plan_sha256])
    if auto_approve:
        cmd.append("--auto-approve")
    if allow_delete:
        cmd.append("--allow-delete")
    cmd.extend(extra_args)
    return cmd


def _build_local_exec_plan_command(
    mode: str,
    env: dict[str, str],
    *,
    plan_file: str,
) -> list[str] | None:
    """Build the ``keeper-manifest plan --json --out`` argv for live approved applies."""
    if mode == "apply":
        if _truthy(env.get("KM_REAPPLY_DRIFT", "false")) and env.get("KM_PLAN_EXIT_CODE") == "0":
            return None
        manifest = _validate_local_exec_value(env.get("KM_MANIFEST", ""), label="manifest_path")
        auto_approve = _truthy(env.get("KM_AUTO_APPROVE", "false"))
        allow_delete = _truthy(env.get("KM_ALLOW_DELETE", "false"))
    elif mode == "destroy":
        if env.get("KM_DESTROY_BEHAVIOR", "") != "apply_destroy_manifest":
            return None
        raw_destroy = env.get("KM_DESTROY_MANIFEST", "")
        if not raw_destroy:
            return None
        manifest = _validate_local_exec_value(raw_destroy, label="destroy_manifest_path")
        auto_approve = True
        allow_delete = True
    else:
        raise ValueError(f"unsupported local-exec mode: {mode!r}")

    provider = env.get("KM_PROVIDER", "commander")
    if provider not in {"commander", "kpr", "service", "mock"}:
        raise ValueError(f"unsupported provider: {provider!r}")
    if not auto_approve or provider == "mock":
        return None
    folder_uid = env.get("KM_FOLDER_UID", "")
    if folder_uid:
        _validate_local_exec_value(folder_uid, label="folder_uid")
    _validate_local_exec_value(plan_file, label="plan_file")

    resolved_km_bin = _resolve_safe_km_bin(env.get("KM_BIN", "keeper-manifest"))
    cmd = [resolved_km_bin]
    if folder_uid:
        cmd.extend(["--folder-uid", folder_uid])
    cmd.extend(["plan", manifest, "--provider", provider, "--json", "--out", plan_file])
    if allow_delete:
        cmd.append("--allow-delete")
    return cmd


def _run_local_exec(mode: str) -> None:
    env = dict(os.environ)
    child_env = _build_scrubbed_child_env(os.environ)
    try:
        with _private_plan_dir(prefix="km-tf-plan-") as (plan_dir, plan_dir_id):
            plan_path = os.path.join(plan_dir, "plan.json")
            plan_cmd = _build_local_exec_plan_command(mode, env, plan_file=plan_path)
            if plan_cmd is None:
                cmd = _build_local_exec_command(mode, env)
                if cmd is None:
                    sys.exit(0)
                result = subprocess.run(  # nosec B603
                    cmd,
                    env=child_env,
                    shell=False,
                    check=False,
                    timeout=_plan_timeout_seconds(),
                )
                sys.exit(result.returncode)

            plan_result = subprocess.run(  # nosec B603
                plan_cmd,
                capture_output=True,
                text=True,
                env=child_env,
                shell=False,
                check=False,
                timeout=_plan_timeout_seconds(),
            )
            if plan_result.returncode == 0:
                sys.exit(0)
            if plan_result.returncode != 2:
                sys.stderr.write(
                    f"keeper-manifest plan --out failed (exit_code={plan_result.returncode}; "
                    "child stderr suppressed)\n"
                )
                sys.exit(plan_result.returncode if plan_result.returncode != 0 else 1)

            parsed = json_loads_limited(
                plan_result.stdout or "{}",
                max_bytes=DEFAULT_STDOUT_BYTES,
                max_depth=DEFAULT_JSON_DEPTH,
                label="terraform keeper-manifest plan stdout",
                byte_limit_name="KEEPER_MANIFEST_TF_BRIDGE_MAX_STDOUT_BYTES",
                depth_limit_name="KEEPER_MANIFEST_TF_BRIDGE_MAX_JSON_DEPTH",
            )
            plan_sha256 = parsed.get("plan_sha256") if isinstance(parsed, dict) else None
            if not isinstance(plan_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", plan_sha256):
                raise ValueError(
                    "keeper-manifest plan --out did not return a valid 64-hex plan_sha256"
                )
            if os.name == "nt":
                _win_verify_private_path(
                    plan_dir,
                    is_dir=True,
                    require_protected=True,
                    expected_file_id=plan_dir_id,
                    label="temporary plan directory",
                )
                _win_verify_private_path(
                    plan_path,
                    is_dir=False,
                    require_protected=True,
                    label="keeper-manifest plan --out artifact",
                )
            else:
                plan_stat = os.lstat(plan_path)
                if (
                    not stat.S_ISREG(plan_stat.st_mode)
                    or (stat.S_IMODE(plan_stat.st_mode) & 0o077) != 0
                    or (hasattr(os, "geteuid") and plan_stat.st_uid != os.geteuid())
                ):
                    raise ValueError(
                        "keeper-manifest plan --out artifact must be a private (0600) regular file"
                    )
            cmd = _build_local_exec_command(
                mode,
                env,
                plan_file=plan_path,
                expected_plan_sha256=plan_sha256,
            )
            if cmd is None:
                sys.exit(0)
            result = subprocess.run(  # nosec B603
                cmd,
                env=child_env,
                shell=False,
                check=False,
                timeout=_plan_timeout_seconds(),
            )
            sys.exit(result.returncode)
    except (
        FileNotFoundError,
        subprocess.TimeoutExpired,
        OSError,
        ValueError,
        json.JSONDecodeError,
        ResourceLimitError,
    ) as exc:
        sys.stderr.write(f"{exc}\n")
        sys.exit(1)


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "--exec-apply":
        _run_local_exec("apply")
    elif len(sys.argv) == 2 and sys.argv[1] == "--exec-destroy":
        _run_local_exec("destroy")
    else:
        main()
