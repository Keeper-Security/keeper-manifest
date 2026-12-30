"""Fail-closed subprocess execution helper with allowlisted environment."""

from __future__ import annotations

import contextlib
import ctypes
import math
import os
import re
import stat
import subprocess
import sys
import tempfile
import unicodedata
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from keeper_manifest.core.path_guard import is_symlink_or_junction

_MAX_SYMLINK_HOPS = 40
_VENV_DIR_NAMES: frozenset[str] = frozenset({".venv", "venv"})
_SAME_VENV_SIBLING_NAMES: frozenset[str] = frozenset({"keeper", "keeper-manifest"})
_TRUSTED_TOOL_VENV_LAYOUTS: tuple[tuple[str, str], ...] = (
    ("pipx", "venvs"),
    ("uv", "tools"),
)
_DARWIN_TRUSTED_PREFIXES: tuple[Path, ...] = (
    Path("/opt/homebrew"),
    Path("/usr/local"),
    Path("/Library/Frameworks/Python.framework"),
)
# macOS wheel (0) and admin (80) groups: Homebrew and python.org installers use 0o775.
_DARWIN_ADMIN_GIDS: frozenset[int] = frozenset({0, 80})

DEFAULT_SAFE_ENV_KEYS: frozenset[str] = frozenset(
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
        "PATH",
        "PATHEXT",
        "SHELL",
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
_BLOCKED_ENV_KEYS: frozenset[str] = frozenset(
    {
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "BASH_ENV",
        "ENV",
        "GH_TOKEN",
        "GIT_ASKPASS",
        "GITHUB_TOKEN",
        "GIT_SSH_COMMAND",
        "IFS",
        "NODE_OPTIONS",
        "PROMPT_COMMAND",
        "PYTHONHOME",
        "PYTHONINSPECT",
        "PYTHONOPT",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONUSERBASE",
    }
)
_BLOCKED_ENV_PREFIXES: tuple[str, ...] = (
    "BASH_FUNC_",
    "DYLD_",
    "KEEPER_",
    "KSM_",
    "LD_",
    "TF_CLI_ARGS",
)


def _is_blocked_env_key(key: str) -> bool:
    upper = key.upper()
    return upper in _BLOCKED_ENV_KEYS or upper.startswith(_BLOCKED_ENV_PREFIXES)


# Exact Commander v18.2.2 top-level option strings from keepercommander/__main__.py:279-350.
COMMANDER_TOP_LEVEL_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "--config",
        "--batch-file",
        "--data-dir",
        "--server",
        "--proxy",
        "--user",
        "--password",
        "--launched-with-shortcut",
        "-ks",
        "-ku",
        "-kp",
        "-lwsc",
    }
)
COMMANDER_TOP_LEVEL_BOOL_FLAGS: frozenset[str] = frozenset(
    {
        "--version",
        "--debug",
        "--silent",
        "--batch-mode",
        "--skip-scan",
        "--unmask-all",
        "--fail-on-throttle",
        "--new-login",
        "--config-file",
    }
)
COMMANDER_TOP_LEVEL_FLAGS: frozenset[str] = (
    COMMANDER_TOP_LEVEL_VALUE_FLAGS | COMMANDER_TOP_LEVEL_BOOL_FLAGS
)
_COMMANDER_SHORT_VALUE_FLAGS: tuple[str, ...] = ("-ks", "-ku", "-kp", "-lwsc")
_ALLOWED_SUBCOMMAND_SHARED_FLAGS: dict[tuple[str, ...], frozenset[str]] = {
    ("pam", "project", "extend"): frozenset({"--config"}),
    ("pam", "project", "update"): frozenset({"--config"}),
    ("pam", "project", "import"): frozenset({"--config"}),
    ("pam", "project", "kcm-cleanup"): frozenset({"--config"}),
    ("pam", "rotation", "edit"): frozenset({"--config"}),
    ("pam", "saas", "set"): frozenset({"--user"}),
    ("pam", "action", "service", "add"): frozenset({"--user"}),
    ("pam", "action", "service", "remove"): frozenset({"--user"}),
}
_SUBCOMMAND_BOOL_FLAGS: frozenset[str] = frozenset(
    {
        "--force",
        "--dry-run",
        "--enable",
        "--disable",
        "--on-demand",
        "--schedule-only",
    }
)


def _normalize_commander_flag_token(token: str) -> str:
    """Normalize NFKC/whitespace/invisible characters on a CLI token for fail-closed matching."""
    nfkc = unicodedata.normalize("NFKC", token)
    cleaned = "".join(
        ch for ch in nfkc if unicodedata.category(ch) not in {"Cc", "Cf", "Zs", "Zl", "Zp"}
    )
    return cleaned.strip().lower()


def _match_commander_top_level_flag(token: str) -> str | None:
    """Return the matched Commander top-level flag name if *token* matches one, else None."""
    norm = _normalize_commander_flag_token(token)
    head, _, _ = norm.partition("=")
    if head in COMMANDER_TOP_LEVEL_FLAGS:
        return head
    for short_flag in _COMMANDER_SHORT_VALUE_FLAGS:
        if head.startswith(short_flag):
            return short_flag
    return None


def _allowed_shared_flags_for_argv(args: Sequence[str]) -> frozenset[str]:
    norm_tokens = [_normalize_commander_flag_token(tok) for tok in args[:4]]
    for prefix_len in (4, 3):
        if len(norm_tokens) >= prefix_len:
            prefix = tuple(norm_tokens[:prefix_len])
            if prefix in _ALLOWED_SUBCOMMAND_SHARED_FLAGS:
                return _ALLOWED_SUBCOMMAND_SHARED_FLAGS[prefix]
    return frozenset()


_FORBIDDEN_ARGV_LINEBREAK_CHARS: tuple[str, ...] = (
    "\x00",
    "\n",
    "\r",
    "\x0b",
    "\x0c",
    "\u0085",
    "\u2028",
    "\u2029",
)


def validate_commander_subcommand_argv(args: Sequence[str]) -> list[str]:
    """Fail-closed validation of Commander subcommand argv against top-level flag hoisting.

    Rejects empty argvs, non-subcommand first tokens (``-...`` or ``shell``),
    control/invisible chars in flag tokens, and any Commander top-level flag
    except explicitly allowlisted subcommand-scoped shared flags (``--config``
    for ``pam project`` / ``pam rotation edit``; ``--user`` for ``pam saas set``
    / ``pam action service``) appearing in option position rather than as an
    operand value.
    """
    if not args:
        raise ValueError("Commander subcommand argv must not be empty")
    validated: list[str] = []
    for idx, token in enumerate(args):
        if not isinstance(token, str) or any(ch in token for ch in _FORBIDDEN_ARGV_LINEBREAK_CHARS):
            raise ValueError(f"Commander argv[{idx}] must be a string without NUL or newline bytes")
        validated.append(token)

    first_norm = _normalize_commander_flag_token(validated[0])
    if not first_norm or first_norm.startswith("-") or first_norm == "shell":
        raise ValueError(
            f"Commander subcommand must begin with a subcommand verb, got {validated[0]!r}"
        )

    allowed_shared = _allowed_shared_flags_for_argv(validated)
    for idx, token in enumerate(validated):
        matched = _match_commander_top_level_flag(token)
        if matched is None:
            continue
        is_exact_unobfuscated = token == matched or token.startswith(f"{matched}=")
        prev_token = validated[idx - 1] if idx > 0 else ""
        prev_awaits_value = (
            bool(prev_token)
            and prev_token.startswith("-")
            and "=" not in prev_token
            and prev_token not in _SUBCOMMAND_BOOL_FLAGS
        )
        if matched in allowed_shared and is_exact_unobfuscated and not prev_awaits_value:
            continue
        raise ValueError(
            f"refused Commander top-level flag {matched!r} in subcommand argv token {token!r}"
        )
    return validated


def build_safe_commander_argv(base: Sequence[str], args: Sequence[str]) -> list[str]:
    """Validate *args* and return ``[*base, '--', *args]`` so Commander stops option parsing."""
    validated_args = validate_commander_subcommand_argv(args)
    base_list = list(base)
    if base_list and base_list[-1] == "--":
        return [*base_list, *validated_args]
    return [*base_list, "--", *validated_args]


def reject_leading_dash(value: str, *, label: str) -> str:
    """Reject strings starting with ``-`` or containing NUL/newlines to prevent option injection."""
    if not isinstance(value, str) or any(ch in value for ch in _FORBIDDEN_ARGV_LINEBREAK_CHARS):
        raise ValueError(f"{label} must be a string without NUL or newline bytes")
    if value.startswith("-") or _normalize_commander_flag_token(value).startswith("-"):
        raise ValueError(f"{label} must not start with '-'")
    return value


_TRUSTED_SYSTEM_PATH_DIRS_POSIX: tuple[str, ...] = (
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
    "/usr/local/bin",
    "/opt/homebrew/bin",
    "/home/linuxbrew/.linuxbrew/bin",
)


def _query_win32_system_dir(func: object) -> str | None:
    """Query a Win32 directory API (e.g. ``GetSystemDirectoryW``) safely; fail closed."""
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
    """Return Windows system directories from Win32 OS APIs (never ambient env vars)."""
    windll = getattr(ctypes, "windll", None)
    kernel32 = getattr(windll, "kernel32", None) if windll is not None else None
    if kernel32 is None:
        return ()
    raw_dirs: list[str] = []
    for api_name in ("GetSystemDirectoryW", "GetWindowsDirectoryW"):
        path = _query_win32_system_dir(getattr(kernel32, api_name, None))
        if path:
            raw_dirs.append(path)
    return tuple(raw_dirs)


def trusted_system_path_dirs() -> tuple[str, ...]:
    """Return existing, non-symlink, owner-trusted, non-writable system PATH directories."""
    if os.name == "nt":
        win_dirs: list[str] = []
        seen_win: set[str] = set()
        for raw_dir in _windows_os_system_dirs():
            abs_dir = os.path.abspath(raw_dir)
            norm = os.path.normcase(abs_dir)
            if norm in seen_win:
                continue
            try:
                if (
                    os.path.isdir(abs_dir)
                    and not is_symlink_or_junction(Path(abs_dir))
                    and os.path.normcase(os.path.realpath(abs_dir)) == norm
                ):
                    _check_windows_executable_trust(
                        abs_dir,
                        abs_dir,
                        treat_drive_root_as_ancestor=True,
                    )
                    seen_win.add(norm)
                    win_dirs.append(abs_dir)
            except (OSError, FileNotFoundError):
                continue
        return tuple(win_dirs)

    euid = _euid()
    if euid is None:
        return ()
    allowed_owners = {0, euid}
    trusted: list[str] = []
    seen: set[str] = set()
    for raw_dir in _TRUSTED_SYSTEM_PATH_DIRS_POSIX:
        if not os.path.isabs(raw_dir):
            continue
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
        if lst.st_uid not in allowed_owners or _is_mode_writable_untrusted(abs_dir, lst):
            continue
        seen.add(norm)
        trusted.append(abs_dir)
    return tuple(trusted)


def trusted_system_path() -> str:
    """Return a fixed allowlisted ``PATH`` string built solely from trusted system directories."""
    return os.pathsep.join(trusted_system_path_dirs())


def scrubbed_env(
    extra: Mapping[str, str] | None = None,
    *,
    keep: Collection[str] = DEFAULT_SAFE_ENV_KEYS,
) -> dict[str, str]:
    """Build an allowlisted subprocess environment free of ambient secret/loader/PATH vars."""
    env = {
        key: os.environ[key]
        for key in keep
        if key.upper() != "PATH" and not _is_blocked_env_key(key) and key in os.environ
    }
    if any(key.upper() == "PATH" for key in keep):
        safe_path = trusted_system_path()
        if safe_path:
            env["PATH"] = safe_path
    if extra:
        for key, value in extra.items():
            if _is_blocked_env_key(key):
                raise ValueError(f"Blocked environment variable refused: {key!r}")
            env[key] = value
    return env


def _is_path_within(path: str, root: str) -> bool:
    path_norm = os.path.normcase(os.path.abspath(path))
    root_norm = os.path.normcase(os.path.abspath(root))
    try:
        return os.path.commonpath([path_norm, root_norm]) == root_norm
    except ValueError:
        return False


def _find_git_root(path: str) -> str | None:
    current = Path(os.path.abspath(path))
    for candidate in (current, *current.parents):
        if candidate.parent == candidate:
            break
        dot_git = candidate / ".git"
        try:
            if dot_git.exists() or is_symlink_or_junction(dot_git):
                return str(candidate)
        except OSError:
            continue
    return None


def _collect_untrusted_roots(cwd: str | os.PathLike[str] | None) -> tuple[str, ...]:
    seeds: list[str] = [os.getcwd()]
    if cwd is not None:
        cwd_str = os.fspath(cwd)
        if "\x00" in cwd_str:
            raise ValueError("cwd must not contain NUL bytes")
        seeds.append(cwd_str)
    roots: list[str] = []
    seen: set[str] = set()

    def _add(raw_root: str) -> None:
        for variant in (os.path.abspath(raw_root), os.path.realpath(raw_root)):
            if Path(variant).parent == Path(variant):
                continue
            key = os.path.normcase(variant)
            if key not in seen:
                seen.add(key)
                roots.append(variant)

    for seed in seeds:
        _add(seed)
        for seed_variant in (os.path.abspath(seed), os.path.realpath(seed)):
            git_root = _find_git_root(seed_variant)
            if git_root is not None:
                _add(git_root)
    return tuple(roots)


def _is_in_active_interpreter_bin(candidate_path: str, *, via_symlink: bool = False) -> bool:
    """Return True only when *candidate_path* is a direct child of the active interpreter's bin/Scripts dir."""
    if not sys.executable:
        return False
    try:
        active_bin = os.path.abspath(os.path.dirname(os.path.abspath(sys.executable)))
        if Path(active_bin).name.lower() not in {"bin", "scripts"}:
            return False
        cand_parent = os.path.abspath(os.path.dirname(os.path.abspath(candidate_path)))
        if os.path.normcase(cand_parent) == os.path.normcase(active_bin):
            return True
        if via_symlink:
            active_bin_real = os.path.realpath(active_bin)
            cand_parent_real = os.path.realpath(cand_parent)
            return os.path.normcase(cand_parent_real) == os.path.normcase(active_bin_real)
        return False
    except OSError:
        return False


def _is_inside_virtualenv(path: str) -> bool:
    current = Path(os.path.abspath(path))
    for ancestor in current.parents:
        if ancestor.parent == ancestor:
            break
        if ancestor.name.lower() in _VENV_DIR_NAMES:
            return True
        try:
            pyvenv_cfg = ancestor / "pyvenv.cfg"
            if pyvenv_cfg.exists() or is_symlink_or_junction(pyvenv_cfg):
                return True
            conda_meta = ancestor / "conda-meta"
            if conda_meta.is_dir() or is_symlink_or_junction(conda_meta):
                return True
        except OSError:
            continue
    return False


_HOMEBREW_ROOTS: tuple[Path, ...] = (
    Path("/opt/homebrew"),
    Path("/home/linuxbrew/.linuxbrew"),
    Path("/usr/local"),
)
_HOMEBREW_MANAGED_SUBDIRS: frozenset[str] = frozenset({"bin", "Cellar", "opt"})


def _euid() -> int | None:
    if hasattr(os, "geteuid"):
        return os.geteuid()
    if hasattr(os, "getuid"):
        return os.getuid()
    return None


def _is_darwin_trusted_admin_path(path: str) -> bool:
    """Return True iff running on macOS and *path* is inside a canonical Homebrew/Python prefix."""
    if sys.platform != "darwin":
        return False
    cand = Path(os.path.abspath(path))
    for prefix in _DARWIN_TRUSTED_PREFIXES:
        if cand == prefix:
            return True
        try:
            cand.relative_to(prefix)
            return True
        except ValueError:
            continue
    return False


def _is_mode_writable_untrusted(path: str, st: os.stat_result) -> bool:
    """Return True when *st* grants untrusted group/world write permission.

    World-writable (``0o002``) is always rejected on every platform.
    Group-writable (``0o020``) is allowed only on macOS inside canonical
    Homebrew / Python.framework prefixes when group is ``wheel`` (0) or ``admin`` (80).
    """
    if st.st_mode & 0o002:
        return True
    if st.st_mode & 0o020:
        if _is_darwin_trusted_admin_path(path) and st.st_gid in _DARWIN_ADMIN_GIDS:
            return False
        return True
    return False


def _is_homebrew_root_git_exempt(candidate_path: str, git_root: str) -> bool:
    """Exempt only exact Homebrew root ``.git`` markers for binaries under ``bin``/``Cellar``/``opt``.

    Intel macOS ``/usr/local`` is additionally required to have a root/euid-owned,
    non-world-writable parent directory (allowing macOS ``admin``/``wheel`` group ``0o775``).
    """
    root_path = Path(os.path.abspath(git_root))
    cand_path = Path(os.path.abspath(candidate_path))
    for brew_root in _HOMEBREW_ROOTS:
        if root_path == brew_root:
            try:
                rel = cand_path.relative_to(brew_root)
            except ValueError:
                return False
            if not (bool(rel.parts) and rel.parts[0] in _HOMEBREW_MANAGED_SUBDIRS):
                return False
            if brew_root == Path("/usr/local"):
                euid = _euid()
                if euid is not None:
                    try:
                        parent_st = os.stat(cand_path.parent)
                    except OSError:
                        return False
                    if _is_mode_writable_untrusted(
                        str(cand_path.parent), parent_st
                    ) or parent_st.st_uid not in {0, euid}:
                        return False
            return True
    return False


def _is_active_same_venv_keeper_sibling(
    name: str,
    candidate_path: str,
    *,
    via_symlink: bool,
) -> bool:
    """True when *candidate_path* is Keeper's own sibling launcher in the active venv."""
    cand_name = os.path.basename(candidate_path)
    if os.name == "nt":
        cand_name = cand_name.lower().removesuffix(".exe")
    name_matches = name in _SAME_VENV_SIBLING_NAMES or (
        os.path.isabs(name)
        and cand_name in _SAME_VENV_SIBLING_NAMES
        and os.path.normcase(os.path.realpath(name))
        == os.path.normcase(os.path.realpath(candidate_path))
    )
    return (
        name_matches
        and _is_inside_virtualenv(candidate_path)
        and _is_in_active_interpreter_bin(candidate_path, via_symlink=via_symlink)
    )


def _is_trusted_tool_venv_path(path: str) -> bool:
    """Return True iff *path* matches an isolated ``pipx``/``uv tool`` venv (never ``.venv``/``venv``)."""
    norm = os.path.abspath(path).replace("\\", "/")
    parts = [part.lower() for part in norm.split("/") if part]
    if len(parts) < 5:
        return False
    if any(part in _VENV_DIR_NAMES for part in parts):
        return False
    if parts[-2] not in {"bin", "scripts"}:
        return False
    return (parts[-5], parts[-4]) in _TRUSTED_TOOL_VENV_LAYOUTS


def _check_single_candidate_path(
    name: str,
    candidate_path: str,
    *,
    untrusted_roots: tuple[str, ...],
    via_symlink: bool,
) -> None:
    kind = "symlink resolves" if via_symlink else "resides"
    in_active_keeper_venv = _is_active_same_venv_keeper_sibling(
        name, candidate_path, via_symlink=via_symlink
    )
    if not in_active_keeper_venv:
        for root in untrusted_roots:
            if _is_path_within(candidate_path, root):
                hint = ""
                if os.name != "nt":
                    try:
                        home_dir = os.path.realpath(os.path.expanduser("~"))
                        if os.path.normcase(os.path.realpath(root)) == os.path.normcase(home_dir):
                            hint = " (hint: cd into a project subdirectory outside $HOME)"
                    except OSError:
                        pass
                raise FileNotFoundError(
                    f"Executable {name!r} {kind} inside untrusted directory: {root}{hint}"
                )
        git_root = _find_git_root(candidate_path)
        if git_root is not None and not _is_homebrew_root_git_exempt(candidate_path, git_root):
            raise FileNotFoundError(f"Executable {name!r} {kind} inside a Git checkout: {git_root}")
    if _is_inside_virtualenv(candidate_path):
        is_trusted_tool_symlink = via_symlink and _is_trusted_tool_venv_path(candidate_path)
        if not is_trusted_tool_symlink and not _is_in_active_interpreter_bin(
            candidate_path, via_symlink=via_symlink
        ):
            raise FileNotFoundError(
                f"Executable {name!r} {kind} inside a virtualenv: {candidate_path}"
            )
        _check_writable_untrusted_parent(name, candidate_path)
        _reject_temp_root_executable(name, candidate_path)


# Windows security descriptor / ACE constants (winnt.h, aclapi.h).
_WIN_SE_FILE_OBJECT = 1
_WIN_OWNER_SECURITY_INFORMATION = 0x00000001
_WIN_DACL_SECURITY_INFORMATION = 0x00000004
_WIN_ACL_SIZE_INFORMATION_CLASS = 2

_WIN_ACCESS_ALLOWED_ACE_TYPE = 0x00
_WIN_ACCESS_DENIED_ACE_TYPE = 0x01

_WIN_OBJECT_INHERIT_ACE = 0x01
_WIN_CONTAINER_INHERIT_ACE = 0x02
_WIN_NO_PROPAGATE_INHERIT_ACE = 0x04
_WIN_INHERIT_ONLY_ACE = 0x08
_WIN_INHERITED_ACE = 0x10

_WIN_FILE_WRITE_DATA = 0x00000002  # FILE_ADD_FILE for directories
_WIN_FILE_APPEND_DATA = 0x00000004  # FILE_ADD_SUBDIRECTORY for directories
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

# Forbidden concrete effective rights by object role (generic bits are expanded before masking).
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
    _WIN_FILE_WRITE_DATA  # FILE_ADD_FILE
    | _WIN_FILE_APPEND_DATA  # FILE_ADD_SUBDIRECTORY (also rejects C:\ as immediate parent)
    | _WIN_FILE_DELETE_CHILD
    | _WIN_DELETE
    | _WIN_WRITE_DAC
    | _WIN_WRITE_OWNER
)
# Higher ancestors (including drive roots when child exists) must not allow altering,
# deleting, or taking over the path component, nor adding arbitrary files (blocks C:\Temp).
# Stock drive root C:\ grants only FILE_ADD_SUBDIRECTORY (0x04) and inherit-only (IO) WD.
_WIN_FORBIDDEN_ANCESTOR_MASK = (
    _WIN_FILE_WRITE_DATA  # FILE_ADD_FILE
    | _WIN_FILE_DELETE_CHILD
    | _WIN_DELETE
    | _WIN_WRITE_DAC
    | _WIN_WRITE_OWNER
)

_WIN_TOKEN_QUERY = 0x0008
_WIN_TOKEN_USER_CLASS = 1
_WIN_SID_RE = re.compile(r"S-1-\d+(?:-\d+)+")

# Explicit narrow trusted SID set; only these SIDs plus the validated active process
# user SID may own an executable/ancestor or hold forbidden write/takeover rights.
_WINDOWS_TRUSTED_SYSTEM_SIDS: frozenset[str] = frozenset(
    {
        "S-1-5-18",  # NT AUTHORITY\SYSTEM
        "S-1-5-32-544",  # BUILTIN\Administrators
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",  # NT SERVICE\TrustedInstaller
    }
)

# Canonical well-known untrusted SIDs (used for diagnostic labels and rejecting
# overly broad current_user_sid values; NOT a denylist).
_WINDOWS_UNTRUSTED_SID_LABELS: dict[str, str] = {
    "S-1-1-0": "Everyone",
    "S-1-5-4": "Interactive",
    "S-1-5-7": "Anonymous Logon",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-32-545": r"BUILTIN\Users",
    "S-1-5-32-546": r"BUILTIN\Guests",
    "S-1-5-32-547": r"BUILTIN\Power Users",
}
_WINDOWS_EXTRA_BROAD_SIDS: frozenset[str] = frozenset(
    {
        "S-1-3-0",  # CREATOR OWNER
        "S-1-3-1",  # CREATOR GROUP
        "S-1-3-4",  # OWNER RIGHTS
        "S-1-5-2",  # Network
        "S-1-5-3",  # Batch
        "S-1-5-6",  # Service
        "S-1-5-13",  # Terminal Server User
        "S-1-5-14",  # Remote Interactive Logon
        "S-1-5-15",  # This Organization
        "S-1-15-2-1",  # All Application Packages
        "S-1-15-2-2",  # All Restricted Application Packages
    }
)
# Well-known built-in principals guaranteed to include Everyone (S-1-1-0) for
# DENY Everyone ACE ordering. Unknown/arbitrary SIDs and Anonymous Logon are
# intentionally excluded so DENY Everyone never excuses an ALLOW on them.
_WINDOWS_EVERYONE_MEMBER_SIDS: frozenset[str] = frozenset(
    {
        "S-1-5-4",  # Interactive
        "S-1-5-11",  # Authenticated Users
        "S-1-5-32-545",  # BUILTIN\Users
        "S-1-5-32-546",  # BUILTIN\Guests
        "S-1-5-32-547",  # BUILTIN\Power Users
    }
)


@dataclass(frozen=True)
class _WindowsAce:
    """Parsed Windows DACL ACE entry evaluated strictly by SID and access bitmask."""

    ace_type: int
    ace_flags: int
    access_mask: int
    sid: str


def _normalize_windows_sid(raw_sid: str) -> str:
    return raw_sid.strip().upper()


def _is_domain_users_sid(sid: str) -> bool:
    norm = _normalize_windows_sid(sid)
    return norm.startswith("S-1-5-21-") and norm.endswith("-513")


def _is_broad_domain_sid(sid: str) -> bool:
    norm = _normalize_windows_sid(sid)
    return norm.startswith("S-1-5-21-") and norm.endswith(("-513", "-514", "-515"))


def _windows_sid_label(sid: str) -> str:
    norm = _normalize_windows_sid(sid)
    if norm in _WINDOWS_UNTRUSTED_SID_LABELS:
        return _WINDOWS_UNTRUSTED_SID_LABELS[norm]
    if _is_domain_users_sid(norm):
        return f"Domain Users ({norm})"
    return norm


def _validate_current_windows_user_sid(name: str, raw_sid: str) -> str:
    """Validate that *raw_sid* is a well-formed, non-broad single-principal SID."""
    if not isinstance(raw_sid, str):
        raise FileNotFoundError(
            f"Executable {name!r} current Windows user SID is invalid ({raw_sid!r}) (C292)"
        )
    sid = _normalize_windows_sid(raw_sid)
    if (
        not sid
        or not _WIN_SID_RE.fullmatch(sid)
        or sid in _WINDOWS_UNTRUSTED_SID_LABELS
        or sid in _WINDOWS_EXTRA_BROAD_SIDS
        or _is_broad_domain_sid(sid)
        or sid.startswith("S-1-15-")
    ):
        raise FileNotFoundError(
            f"Executable {name!r} current Windows user SID is invalid or too broad "
            f"({raw_sid!r}) (C292)"
        )
    return sid


def _build_trusted_windows_sids(name: str, current_user_sid: str | None) -> frozenset[str]:
    trusted = set(_WINDOWS_TRUSTED_SYSTEM_SIDS)
    if current_user_sid is not None:
        trusted.add(_validate_current_windows_user_sid(name, current_user_sid))
    return frozenset(trusted)


def _expand_windows_file_mask(mask: int) -> int:
    """Expand GENERIC_ALL/GENERIC_WRITE into concrete NTFS file/directory rights."""
    expanded = mask & ~_WIN_GENERIC_BITS
    if mask & _WIN_GENERIC_ALL:
        expanded |= _WIN_FILE_ALL_ACCESS_BITS
    if mask & _WIN_GENERIC_WRITE:
        expanded |= _WIN_FILE_GENERIC_WRITE_BITS
    return expanded


def _forbidden_mask_for_windows_role(role: str) -> int:
    if role == "file":
        return _WIN_FORBIDDEN_FILE_MASK
    if role == "parent":
        return _WIN_FORBIDDEN_PARENT_MASK
    if role in {"ancestor", "root_ancestor"}:
        return _WIN_FORBIDDEN_ANCESTOR_MASK
    raise ValueError(f"Unknown Windows trust role: {role!r}")


def _format_windows_rights(mask: int) -> str:
    flags: list[str] = []
    for bit, label in (
        (_WIN_FILE_WRITE_DATA, "WD/AD_FILE"),
        (_WIN_FILE_APPEND_DATA, "AD/SUBDIR"),
        (_WIN_FILE_WRITE_EA, "WEA"),
        (_WIN_FILE_DELETE_CHILD, "DC"),
        (_WIN_FILE_WRITE_ATTRIBUTES, "WA"),
        (_WIN_DELETE, "D"),
        (_WIN_WRITE_DAC, "WDAC"),
        (_WIN_WRITE_OWNER, "WO"),
    ):
        if mask & bit:
            flags.append(label)
    return ",".join(flags) or f"{mask:#x}"


def _evaluate_windows_dacl_aces(
    name: str,
    target: str,
    aces: Sequence[_WindowsAce] | None,
    *,
    role: str = "file",
    owner_sid: str | None = None,
    current_user_sid: str | None = None,
    forbidden_mask_override: int | None = None,
) -> None:
    """Evaluate a Windows DACL against an explicit narrow trusted SID allowlist (fail closed)."""
    trusted_sids = _build_trusted_windows_sids(name, current_user_sid)
    if owner_sid is None or not owner_sid.strip():
        raise FileNotFoundError(
            f"Executable {name!r} has missing Windows owner SID: {target} (C292)"
        )
    owner_norm = _normalize_windows_sid(owner_sid)
    if owner_norm not in trusted_sids:
        owner_label = _windows_sid_label(owner_norm)
        raise FileNotFoundError(
            f"Executable {name!r} has untrusted Windows owner "
            f"{owner_label!r} ({owner_sid}): {target} (C292)"
        )
    if aces is None:
        raise FileNotFoundError(
            f"Executable {name!r} Windows DACL is NULL (grants full access): {target} (C292)"
        )
    if not aces:
        raise FileNotFoundError(
            f"Executable {name!r} Windows DACL is empty or could not be verified: {target} (C292)"
        )
    forbidden_mask = (
        _forbidden_mask_for_windows_role(role)
        if forbidden_mask_override is None
        else forbidden_mask_override
    )
    active_aces: list[_WindowsAce] = []
    untrusted_sids: list[str] = []
    seen_untrusted: set[str] = set()
    for ace in aces:
        if ace.ace_flags & _WIN_INHERIT_ONLY_ACE:
            # Inherit-only ACEs do not apply to the current object; only child objects inherit them.
            continue
        if ace.ace_type not in (_WIN_ACCESS_ALLOWED_ACE_TYPE, _WIN_ACCESS_DENIED_ACE_TYPE):
            raise FileNotFoundError(
                f"Executable {name!r} Windows DACL contains unsupported ACE type "
                f"{ace.ace_type:#x}: {target} (C292)"
            )
        if not ace.sid or not ace.sid.strip():
            raise FileNotFoundError(
                f"Executable {name!r} Windows DACL contains malformed ACE without SID: "
                f"{target} (C292)"
            )
        ace_sid = _normalize_windows_sid(ace.sid)
        active_aces.append(ace)
        if ace_sid not in trusted_sids and ace_sid not in seen_untrusted:
            seen_untrusted.add(ace_sid)
            untrusted_sids.append(ace_sid)

    for sid in untrusted_sids:
        deny_sids = (
            {sid, "S-1-1-0"}
            if (sid in _WINDOWS_EVERYONE_MEMBER_SIDS or _is_domain_users_sid(sid))
            else {sid}
        )
        granted = 0
        denied = 0
        for ace in active_aces:
            ace_sid = _normalize_windows_sid(ace.sid)
            concrete = _expand_windows_file_mask(ace.access_mask)
            if ace.ace_type == _WIN_ACCESS_DENIED_ACE_TYPE:
                if ace_sid in deny_sids:
                    denied |= concrete & ~granted
            elif ace_sid == sid:
                granted |= concrete & ~denied
        bad_bits = granted & forbidden_mask
        if bad_bits:
            label = _windows_sid_label(sid)
            rights_text = _format_windows_rights(bad_bits)
            raise FileNotFoundError(
                f"Executable {name!r} is writable by untrusted Windows principal "
                f"{label!r} ({rights_text}): {target} (C292)"
            )


def _normalize_windows_target_path(name: str, raw_target: str) -> str:
    """Strip ``\\\\?\\`` / ``\\??\\`` local drive prefix and refuse UNC/device paths case-insensitively."""
    slash_norm = raw_target.replace("/", "\\")
    lowered = slash_norm.lower()
    if lowered.startswith("\\\\?\\") or lowered.startswith("\\??\\"):
        rest = raw_target[4:]
        is_local_drive = (
            len(rest) >= 2
            and rest[0].isascii()
            and rest[0].isalpha()
            and rest[1] == ":"
            and (len(rest) == 2 or rest[2] in ("\\", "/"))
        )
        if is_local_drive:
            return rest
        raise FileNotFoundError(
            f"Executable {name!r} Windows target path refused: {raw_target!r} (C292)"
        )
    if lowered.startswith("\\\\") or lowered.startswith("\\device\\"):
        raise FileNotFoundError(
            f"Executable {name!r} Windows target path refused: {raw_target!r} (C292)"
        )
    return raw_target


def _get_current_windows_user_sid(name: str = "") -> str:
    """Resolve the active process token's user SID string via Win32 APIs (fail closed)."""
    if os.name != "nt":
        raise FileNotFoundError(
            f"Executable {name!r} current Windows user SID check unavailable on this platform (C292)"
        )
    import ctypes.wintypes as wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined]

    class _SidAndAttributes(ctypes.Structure):
        _fields_ = [
            ("Sid", ctypes.c_void_p),
            ("Attributes", wintypes.DWORD),
        ]

    class _TokenUser(ctypes.Structure):
        _fields_ = [("User", _SidAndAttributes)]

    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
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
    advapi32.IsValidSid.argtypes = [ctypes.c_void_p]
    advapi32.IsValidSid.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.LPWSTR),
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    token = wintypes.HANDLE()
    if (
        not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(), _WIN_TOKEN_QUERY, ctypes.byref(token)
        )
        or not token.value
    ):
        err = ctypes.get_last_error()  # type: ignore[attr-defined]
        raise FileNotFoundError(f"Executable {name!r} OpenProcessToken failed (err={err}) (C292)")
    try:
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(token, _WIN_TOKEN_USER_CLASS, None, 0, ctypes.byref(needed))
        if needed.value < ctypes.sizeof(_TokenUser):
            err = ctypes.get_last_error()  # type: ignore[attr-defined]
            raise FileNotFoundError(
                f"Executable {name!r} GetTokenInformation(TokenUser) sizing failed "
                f"(err={err}, size={needed.value}) (C292)"
            )
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(
            token, _WIN_TOKEN_USER_CLASS, buf, needed.value, ctypes.byref(needed)
        ):
            err = ctypes.get_last_error()  # type: ignore[attr-defined]
            raise FileNotFoundError(
                f"Executable {name!r} GetTokenInformation(TokenUser) failed (err={err}) (C292)"
            )
        token_user = _TokenUser.from_buffer(buf)
        sid_ptr = ctypes.c_void_p(token_user.User.Sid)
        if not sid_ptr.value or not advapi32.IsValidSid(sid_ptr):
            raise FileNotFoundError(
                f"Executable {name!r} process token returned invalid user SID (C292)"
            )
        str_ptr = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(str_ptr)) or not str_ptr.value:
            err = ctypes.get_last_error()  # type: ignore[attr-defined]
            raise FileNotFoundError(
                f"Executable {name!r} ConvertSidToStringSidW(TokenUser) failed (err={err}) (C292)"
            )
        try:
            raw_sid = str(str_ptr.value)
        finally:
            kernel32.LocalFree(str_ptr)
    finally:
        kernel32.CloseHandle(token)
    return _validate_current_windows_user_sid(name, raw_sid)


def _read_windows_security_descriptor(
    name: str, target: str
) -> tuple[str, list[_WindowsAce] | None]:
    """Read owner SID and raw DACL ACEs on Windows via ``advapi32.dll`` without following links."""
    if os.name != "nt":
        raise FileNotFoundError(
            f"Executable {name!r} Windows DACL check unavailable on this platform (C292)"
        )
    import ctypes.wintypes as wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined]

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
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL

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
        ctypes.POINTER(wintypes.LPWSTR),
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    def _sid_to_str(sid_ptr: ctypes.c_void_p) -> str:
        if not sid_ptr.value or not advapi32.IsValidSid(sid_ptr):
            raise FileNotFoundError(
                f"Executable {name!r} Windows security descriptor has invalid SID: {target} (C292)"
            )
        str_ptr = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(str_ptr)) or not str_ptr.value:
            err = ctypes.get_last_error()  # type: ignore[attr-defined]
            raise FileNotFoundError(
                f"Executable {name!r} ConvertSidToStringSidW failed (err={err}): {target} (C292)"
            )
        try:
            return str(str_ptr.value)
        finally:
            kernel32.LocalFree(str_ptr)

    share_all = 0x00000001 | 0x00000002 | 0x00000004
    open_existing = 3
    flags = 0x02000000 | 0x00200000  # FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
    invalid_handle = ctypes.c_void_p(-1).value
    handle = kernel32.CreateFileW(
        target,
        _WIN_READ_CONTROL,
        share_all,
        None,
        open_existing,
        flags,
        None,
    )
    if not handle or handle == invalid_handle:
        err = ctypes.get_last_error()  # type: ignore[attr-defined]
        raise FileNotFoundError(
            f"Executable {name!r} Windows handle open failed (err={err}): {target} (C292)"
        )
    p_sd = ctypes.c_void_p()
    try:
        p_owner = ctypes.c_void_p()
        p_dacl = ctypes.c_void_p()
        status = advapi32.GetSecurityInfo(
            handle,
            _WIN_SE_FILE_OBJECT,
            _WIN_OWNER_SECURITY_INFORMATION | _WIN_DACL_SECURITY_INFORMATION,
            ctypes.byref(p_owner),
            None,
            ctypes.byref(p_dacl),
            None,
            ctypes.byref(p_sd),
        )
        if status != 0 or not p_sd.value:
            raise FileNotFoundError(
                f"Executable {name!r} Windows GetSecurityInfo failed (status={status}): "
                f"{target} (C292)"
            )
        owner_sid = _sid_to_str(p_owner)
        if not p_dacl.value:
            return owner_sid, None
        if not advapi32.IsValidAcl(p_dacl):
            raise FileNotFoundError(
                f"Executable {name!r} Windows DACL is malformed: {target} (C292)"
            )
        acl_info = _AclSizeInformation()
        if not advapi32.GetAclInformation(
            p_dacl,
            ctypes.byref(acl_info),
            ctypes.sizeof(acl_info),
            _WIN_ACL_SIZE_INFORMATION_CLASS,
        ):
            err = ctypes.get_last_error()  # type: ignore[attr-defined]
            raise FileNotFoundError(
                f"Executable {name!r} Windows GetAclInformation failed (err={err}): {target} (C292)"
            )
        aces: list[_WindowsAce] = []
        for idx in range(acl_info.AceCount):
            p_ace = ctypes.c_void_p()
            if not advapi32.GetAce(p_dacl, idx, ctypes.byref(p_ace)) or not p_ace.value:
                err = ctypes.get_last_error()  # type: ignore[attr-defined]
                raise FileNotFoundError(
                    f"Executable {name!r} Windows GetAce({idx}) failed (err={err}): {target} (C292)"
                )
            hdr = _AceHeader.from_address(p_ace.value)
            if hdr.AceSize < ctypes.sizeof(_AceHeader) or hdr.AceSize > acl_info.AclBytesInUse:
                raise FileNotFoundError(
                    f"Executable {name!r} Windows DACL has malformed ACE size {hdr.AceSize}: "
                    f"{target} (C292)"
                )
            if hdr.AceType in (_WIN_ACCESS_ALLOWED_ACE_TYPE, _WIN_ACCESS_DENIED_ACE_TYPE):
                if hdr.AceSize < 16:
                    raise FileNotFoundError(
                        f"Executable {name!r} Windows DACL has truncated ACE: {target} (C292)"
                    )
                mask = int(wintypes.DWORD.from_address(p_ace.value + 4).value)
                sid_ptr = ctypes.c_void_p(p_ace.value + 8)
                sid_str = _sid_to_str(sid_ptr)
                aces.append(
                    _WindowsAce(
                        ace_type=int(hdr.AceType),
                        ace_flags=int(hdr.AceFlags),
                        access_mask=mask,
                        sid=sid_str,
                    )
                )
            else:
                aces.append(
                    _WindowsAce(
                        ace_type=int(hdr.AceType),
                        ace_flags=int(hdr.AceFlags),
                        access_mask=0,
                        sid="",
                    )
                )
        return owner_sid, aces
    finally:
        if p_sd.value:
            kernel32.LocalFree(p_sd)
        kernel32.CloseHandle(handle)


def _collect_windows_trust_targets(
    name: str,
    resolved: str,
    *,
    treat_drive_root_as_ancestor: bool = False,
) -> list[tuple[str, str, int]]:
    """Collect ``(path, role, forbidden_mask)`` across *resolved*, all symlink/junction hops, and ancestors."""
    entries: dict[str, tuple[str, str, int]] = {}

    def _add(path: str, role: str) -> None:
        clean = _normalize_windows_target_path(name, os.path.abspath(path))
        norm = os.path.normcase(clean)
        mask = _forbidden_mask_for_windows_role(role)
        existing = entries.get(norm)
        if existing is None:
            entries[norm] = (clean, role, mask)
        else:
            prev_path, prev_role, prev_mask = existing
            merged_role = role if mask > prev_mask else prev_role
            entries[norm] = (prev_path, merged_role, prev_mask | mask)

    def _add_ancestors(path: str) -> None:
        cur = os.path.dirname(path)
        is_immediate_parent = True
        while cur:
            parent = os.path.dirname(cur)
            is_root = parent == cur
            if is_root and treat_drive_root_as_ancestor:
                _add(cur, "root_ancestor")
                is_immediate_parent = False
            elif is_immediate_parent:
                _add(cur, "parent")
                is_immediate_parent = False
            elif is_root:
                _add(cur, "root_ancestor")
            else:
                _add(cur, "ancestor")
            if is_root:
                break
            cur = parent

    start = _normalize_windows_target_path(name, resolved)
    start = _normalize_windows_target_path(name, os.path.abspath(start))
    pending: list[tuple[str, frozenset[str]]] = [(start, frozenset({os.path.normcase(start)}))]
    seen: set[str] = set()
    hops = 0

    while pending:
        current, active_chain = pending.pop(0)
        current = _normalize_windows_target_path(name, current)
        current = _normalize_windows_target_path(name, os.path.abspath(current))
        norm = os.path.normcase(current)
        if norm in seen:
            continue
        seen.add(norm)
        _add(current, "file")
        _add_ancestors(current)

        p = Path(current)
        for component in (p, *p.parents):
            if component.parent == component:
                break
            try:
                is_link = is_symlink_or_junction(component)
            except OSError as exc:
                raise FileNotFoundError(
                    f"Executable {name!r} Windows link state could not be inspected: "
                    f"{component}: {exc} (C292)"
                ) from exc
            if is_link:
                comp_str = str(component)
                _add(comp_str, "file")
                _add_ancestors(comp_str)
                hops += 1
                if hops > _MAX_SYMLINK_HOPS:
                    raise FileNotFoundError(f"Executable {name!r} symlink chain too deep (C292)")
                try:
                    raw_target = os.readlink(component)
                except OSError as exc:
                    raise FileNotFoundError(
                        f"Executable {name!r} symlink target could not be read: "
                        f"{component}: {exc} (C292)"
                    ) from exc
                target = _normalize_windows_target_path(name, raw_target)
                next_comp = (
                    os.path.abspath(target)
                    if os.path.isabs(target)
                    else os.path.abspath(os.path.join(str(component.parent), target))
                )
                if component == p:
                    next_path = next_comp
                else:
                    rel_tail = os.path.relpath(current, comp_str)
                    next_path = os.path.abspath(os.path.join(next_comp, rel_tail))
                next_norm = os.path.normcase(next_path)
                if next_norm in active_chain:
                    raise FileNotFoundError(
                        f"Executable {name!r} symlink cycle detected: {comp_str} -> {next_path} (C292)"
                    )
                pending.append((next_path, active_chain | {next_norm}))

        try:
            real = _normalize_windows_target_path(name, os.path.realpath(current))
        except OSError as exc:
            raise FileNotFoundError(
                f"Executable {name!r} real path could not be resolved: {current}: {exc} (C292)"
            ) from exc
        real_norm = os.path.normcase(real)
        if real_norm != norm and real_norm not in seen:
            if real_norm in active_chain:
                raise FileNotFoundError(
                    f"Executable {name!r} symlink cycle detected: {current} -> {real} (C292)"
                )
            pending.append((real, active_chain | {real_norm}))

    return list(entries.values())


def _check_windows_executable_trust(
    name: str,
    resolved: str,
    *,
    treat_drive_root_as_ancestor: bool = False,
) -> None:
    """Inspect Windows owner SID and DACLs on *resolved*, every link hop, and all ancestors (fail closed)."""
    current_user_sid = _get_current_windows_user_sid(name)
    if treat_drive_root_as_ancestor:
        targets = _collect_windows_trust_targets(
            name,
            resolved,
            treat_drive_root_as_ancestor=True,
        )
    else:
        targets = _collect_windows_trust_targets(name, resolved)
    for target, role, forbidden_mask in targets:
        owner_sid, aces = _read_windows_security_descriptor(name, target)
        _evaluate_windows_dacl_aces(
            name,
            target,
            aces,
            role=role,
            owner_sid=owner_sid,
            current_user_sid=current_user_sid,
            forbidden_mask_override=forbidden_mask,
        )


def _check_writable_untrusted_parent(name: str, resolved: str) -> None:
    """Reject untrusted executables, symlinks, or ancestor dirs on POSIX and Windows (fail closed)."""
    euid = _euid()
    if euid is None:
        if os.name == "nt":
            _check_windows_executable_trust(name, resolved)
            return
        raise FileNotFoundError(
            f"Executable {name!r} trust could not be verified on this platform (C292)"
        )
    allowed_owners = {0, euid}
    checked_dirs: set[str] = set()
    checked_files: set[str] = set()
    for candidate in (os.path.abspath(resolved), os.path.realpath(resolved)):
        norm_file = os.path.normcase(candidate)
        if norm_file not in checked_files:
            checked_files.add(norm_file)
            try:
                lst = os.lstat(candidate)
            except OSError as exc:
                raise FileNotFoundError(
                    f"Executable {name!r} could not be inspected: {candidate}"
                ) from exc
            if lst.st_uid not in allowed_owners:
                raise FileNotFoundError(f"Executable {name!r} has untrusted owner: {candidate}")
            if stat.S_ISLNK(lst.st_mode):
                try:
                    file_st = os.stat(candidate)
                except OSError as exc:
                    raise FileNotFoundError(
                        f"Executable {name!r} symlink target could not be inspected: {candidate}"
                    ) from exc
                target_path = os.path.realpath(candidate)
            else:
                file_st = lst
                target_path = candidate
            if not stat.S_ISREG(file_st.st_mode):
                raise FileNotFoundError(f"Executable {name!r} is not a regular file: {candidate}")
            if _is_mode_writable_untrusted(target_path, file_st):
                hint = f" (hint: run 'chmod go-w {candidate}')" if os.name != "nt" else ""
                raise FileNotFoundError(
                    f"Executable {name!r} is group/world-writable: {candidate}{hint}"
                )
            if file_st.st_uid not in allowed_owners:
                raise FileNotFoundError(f"Executable {name!r} has untrusted owner: {candidate}")
        cur = os.path.dirname(candidate)
        while cur:
            norm = os.path.normcase(cur)
            if norm not in checked_dirs:
                checked_dirs.add(norm)
                try:
                    st = os.stat(cur)
                except OSError as exc:
                    raise FileNotFoundError(
                        f"Executable {name!r} ancestor directory could not be inspected: {cur}"
                    ) from exc
                if _is_mode_writable_untrusted(cur, st):
                    hint = (
                        f" (hint: run 'chmod go-w {cur}' or set 'umask 0022')"
                        if os.name != "nt"
                        else ""
                    )
                    raise FileNotFoundError(
                        f"Executable {name!r} resides in group/world-writable directory: {cur}{hint}"
                    )
                if st.st_uid not in allowed_owners:
                    raise FileNotFoundError(
                        f"Executable {name!r} resides in untrusted-owner directory: {cur}"
                    )
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent


def _reject_untrusted_executable(
    name: str,
    resolved: str,
    *,
    untrusted_roots: tuple[str, ...],
) -> None:
    start = os.path.abspath(resolved)
    pending: list[tuple[str, bool, frozenset[str]]] = [
        (start, False, frozenset({os.path.normcase(start)}))
    ]
    seen: set[str] = set()
    hops = 0
    while pending:
        current, via_symlink, active_chain = pending.pop(0)
        norm = os.path.normcase(os.path.abspath(current))
        if norm in seen:
            continue
        seen.add(norm)
        _check_single_candidate_path(
            name, current, untrusted_roots=untrusted_roots, via_symlink=via_symlink
        )
        real = os.path.realpath(current)
        if os.path.normcase(real) != norm:
            _check_single_candidate_path(
                name, real, untrusted_roots=untrusted_roots, via_symlink=True
            )
        # Follow symlinked/junctioned file and ancestor components to catch intermediate hops.
        p = Path(os.path.abspath(current))
        for component in (p, *p.parents):
            if component.parent == component:
                break
            if is_symlink_or_junction(component):
                hops += 1
                if hops > _MAX_SYMLINK_HOPS:
                    raise FileNotFoundError(f"Executable {name!r} symlink chain too deep")
                try:
                    target = os.readlink(component)
                except OSError as exc:
                    raise FileNotFoundError(
                        f"Executable {name!r} symlink target could not be read: {component}"
                    ) from exc
                next_comp = (
                    os.path.abspath(target)
                    if os.path.isabs(target)
                    else os.path.abspath(os.path.join(str(component.parent), target))
                )
                if component == p:
                    next_path = next_comp
                else:
                    rel_tail = os.path.relpath(str(p), str(component))
                    next_path = os.path.abspath(os.path.join(next_comp, rel_tail))
                next_norm = os.path.normcase(next_path)
                if next_norm in active_chain:
                    raise FileNotFoundError(
                        f"Executable {name!r} symlink cycle detected: {component} -> {next_path}"
                    )
                pending.append((next_path, True, active_chain | {next_norm}))


def _which_in_dirs(name: str, dirs: Sequence[str]) -> str | None:
    """Resolve *name* strictly within *dirs* without implicitly searching ``cwd``."""
    if os.name == "nt":
        raw_pathext = os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD")
        pathext = [ext for ext in raw_pathext.split(os.pathsep) if ext]
        if not pathext:
            pathext = [".COM", ".EXE", ".BAT", ".CMD"]
        lower_name = name.lower()
        if any(lower_name.endswith(ext.lower()) for ext in pathext):
            candidates: tuple[str, ...] = (name,)
        else:
            candidates = tuple(f"{name}{ext.lower()}" for ext in pathext)
    else:
        candidates = (name,)
    for directory in dirs:
        if not directory or not os.path.isdir(directory):
            continue
        for cand_name in candidates:
            candidate = os.path.join(directory, cand_name)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
    return None


def resolve_executable(
    name: str,
    *,
    cwd: str | os.PathLike[str] | None = None,
    search_path: str | None = None,
) -> str:
    """Resolve *name* to an absolute executable path, refusing untrusted/relative origins."""
    if not isinstance(name, str) or not name.strip() or "\x00" in name:
        raise ValueError("Executable name must be a non-empty string without NUL bytes")
    if os.name == "nt" and ("\\" in name or "/" in name):
        _normalize_windows_target_path(name, name)
    untrusted_roots = _collect_untrusted_roots(cwd)
    if os.sep in name or (os.altsep and os.altsep in name):
        if not os.path.isabs(name):
            raise ValueError(f"Relative executable path refused: {name!r}")
        resolved = os.path.abspath(name)
        if not os.path.isfile(resolved) or not os.access(resolved, os.X_OK):
            raise FileNotFoundError(f"Executable not found or not executable: {name!r}")
        is_current_python = os.path.normcase(resolved) == os.path.normcase(
            os.path.abspath(sys.executable)
        )
        if not is_current_python:
            _reject_untrusted_executable(name, resolved, untrusted_roots=untrusted_roots)
        return resolved
    raw_path = os.environ.get("PATH", "") if search_path is None else search_path
    safe_dirs = [
        entry
        for entry in raw_path.split(os.pathsep)
        if entry and entry != "." and os.path.isabs(entry)
    ]
    if not safe_dirs:
        raise FileNotFoundError(f"Executable {name!r} not found in safe PATH")
    found = _which_in_dirs(name, safe_dirs)
    if not found:
        raise FileNotFoundError(f"Executable {name!r} not found in safe PATH")
    resolved = os.path.abspath(found)
    allowed_parents = {os.path.normcase(os.path.abspath(d)) for d in safe_dirs}
    if os.path.normcase(os.path.dirname(resolved)) not in allowed_parents:
        raise FileNotFoundError(f"Executable {name!r} resolved outside safe PATH")
    _reject_untrusted_executable(name, resolved, untrusted_roots=untrusted_roots)
    if is_symlink_or_junction(Path(resolved)):
        real = os.path.realpath(resolved)
        if not os.path.isfile(real) or not os.access(real, os.X_OK):
            raise FileNotFoundError(f"Executable {name!r} symlink target is not executable")
    return resolved


def _collect_temp_roots() -> tuple[str, ...]:
    """Return canonical system and environment temp roots for Keeper executable rejection."""
    roots: list[str] = []
    seen: set[str] = set()

    def _add(raw_root: str | None) -> None:
        if not raw_root or not raw_root.strip():
            return
        for cand in (os.path.abspath(raw_root), os.path.realpath(raw_root)):
            norm = os.path.normcase(cand)
            if norm not in seen and os.path.dirname(cand) != cand:
                seen.add(norm)
                roots.append(cand)

    if os.name == "posix":
        _add("/tmp")  # nosec B108
        _add("/var/tmp")  # nosec B108
        _add("/private/tmp")  # nosec B108
    try:
        _add(tempfile.gettempdir())
    except OSError:
        pass
    for var in ("TMPDIR", "TMP", "TEMP"):
        _add(os.environ.get(var))
    return tuple(roots)


def _reject_temp_root_executable(name: str, resolved: str) -> None:
    temp_roots = _collect_temp_roots()
    if not temp_roots:
        return
    pending: list[tuple[str, bool]] = [(os.path.abspath(resolved), False)]
    seen: set[str] = set()
    hops = 0
    while pending:
        current, via_symlink = pending.pop(0)
        norm = os.path.normcase(os.path.abspath(current))
        if norm in seen:
            continue
        seen.add(norm)
        kind = "symlink resolves" if via_symlink else "resides"
        for root in temp_roots:
            if _is_path_within(current, root):
                raise FileNotFoundError(f"Executable {name!r} {kind} inside temp directory: {root}")
        real = os.path.realpath(current)
        if os.path.normcase(real) != norm:
            for root in temp_roots:
                if _is_path_within(real, root):
                    raise FileNotFoundError(
                        f"Executable {name!r} symlink resolves inside temp directory: {root}"
                    )
        p = Path(os.path.abspath(current))
        for component in (p, *p.parents):
            if component.parent == component:
                break
            if is_symlink_or_junction(component):
                hops += 1
                if hops > _MAX_SYMLINK_HOPS:
                    raise FileNotFoundError(f"Executable {name!r} symlink chain too deep")
                try:
                    target = os.readlink(component)
                except OSError as exc:
                    raise FileNotFoundError(
                        f"Executable {name!r} symlink target could not be read: {component}"
                    ) from exc
                next_comp = (
                    os.path.abspath(target)
                    if os.path.isabs(target)
                    else os.path.abspath(os.path.join(str(component.parent), target))
                )
                if component == p:
                    pending.append((next_comp, True))
                else:
                    rel_tail = os.path.relpath(str(p), str(component))
                    pending.append((os.path.abspath(os.path.join(next_comp, rel_tail)), True))


def _is_explicit_keeper_pin(raw: str | None) -> bool:
    if not isinstance(raw, str) or not raw.strip():
        return False
    altsep = os.altsep
    return raw.strip() != "keeper" or os.sep in raw or (altsep is not None and altsep in raw)


def _check_explicit_pin_executable(name: str, resolved: str) -> None:
    """Validate an operator-pinned absolute Keeper executable.

    Allows separate virtualenvs (e.g. ``pipx`` / ``uv tool``) and active checkout
    ``.venv`` binaries while still enforcing:
    - regular executable file (and every symlink target)
    - symlink chain depth <= ``_MAX_SYMLINK_HOPS``
    - owner in ``{0, euid}`` for file, symlinks, and all ancestor dirs (POSIX)
    - NOT group/world-writable (``st_mode & 0o022 == 0``) on files, targets, and ancestors (POSIX)
    - Windows SID/DACL trust check via ``advapi32.dll`` (C292), fail-closed if unverifiable
    - NOT inside temp roots
    """
    if not os.path.isfile(resolved) or not os.access(resolved, os.X_OK):
        raise FileNotFoundError(f"Executable not found or not executable: {name!r}")
    euid = _euid()
    if euid is None and os.name != "nt":
        raise FileNotFoundError(
            f"Executable {name!r} trust could not be verified on this platform (C292)"
        )
    allowed_owners = {0, euid} if euid is not None else None
    pending: list[str] = [os.path.abspath(resolved)]
    seen: set[str] = set()
    checked_dirs: set[str] = set()
    checked_files: set[str] = set()
    checked_links: set[str] = set()
    hops = 0

    def _check_file_and_ancestors(cand: str) -> None:
        if euid is None:
            _check_windows_executable_trust(name, cand)
            return
        norm_file = os.path.normcase(cand)
        if norm_file not in checked_files:
            checked_files.add(norm_file)
            try:
                lst = os.lstat(cand)
            except OSError as exc:
                raise FileNotFoundError(
                    f"Executable {name!r} could not be inspected: {cand}"
                ) from exc
            if allowed_owners is not None and lst.st_uid not in allowed_owners:
                raise FileNotFoundError(f"Executable {name!r} has untrusted owner: {cand}")
            if stat.S_ISLNK(lst.st_mode):
                try:
                    file_st = os.stat(cand)
                except OSError as exc:
                    raise FileNotFoundError(
                        f"Executable {name!r} symlink target could not be inspected: {cand}"
                    ) from exc
                target_path = os.path.realpath(cand)
            else:
                file_st = lst
                target_path = cand
            if not stat.S_ISREG(file_st.st_mode):
                raise FileNotFoundError(f"Executable {name!r} is not a regular file: {cand}")
            if not os.access(cand, os.X_OK):
                raise FileNotFoundError(f"Executable {name!r} is not executable: {cand}")
            if _is_mode_writable_untrusted(target_path, file_st):
                hint = f" (hint: run 'chmod go-w {cand}')" if os.name != "nt" else ""
                raise FileNotFoundError(
                    f"Executable {name!r} is group/world-writable: {cand}{hint}"
                )
            if allowed_owners is not None and file_st.st_uid not in allowed_owners:
                raise FileNotFoundError(f"Executable {name!r} has untrusted owner: {cand}")
        cur = os.path.dirname(cand)
        while cur:
            norm_dir = os.path.normcase(cur)
            if norm_dir not in checked_dirs:
                checked_dirs.add(norm_dir)
                try:
                    st = os.stat(cur)
                except OSError as exc:
                    raise FileNotFoundError(
                        f"Executable {name!r} ancestor directory could not be inspected: {cur}"
                    ) from exc
                if _is_mode_writable_untrusted(cur, st):
                    hint = (
                        f" (hint: run 'chmod go-w {cur}' or set 'umask 0022')"
                        if os.name != "nt"
                        else ""
                    )
                    raise FileNotFoundError(
                        f"Executable {name!r} resides in group/world-writable directory: {cur}{hint}"
                    )
                if allowed_owners is not None and st.st_uid not in allowed_owners:
                    raise FileNotFoundError(
                        f"Executable {name!r} resides in untrusted-owner directory: {cur}"
                    )
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent

    while pending:
        current = os.path.abspath(pending.pop(0))
        norm = os.path.normcase(current)
        if norm in seen:
            continue
        seen.add(norm)
        _check_file_and_ancestors(current)
        real = os.path.realpath(current)
        if os.path.normcase(real) != norm:
            _check_file_and_ancestors(real)
        p = Path(current)
        for component in (p, *p.parents):
            if component.parent == component:
                break
            if is_symlink_or_junction(component):
                comp_norm = os.path.normcase(str(component))
                if comp_norm not in checked_links:
                    checked_links.add(comp_norm)
                    if allowed_owners is not None:
                        try:
                            link_st = os.lstat(component)
                        except OSError as exc:
                            raise FileNotFoundError(
                                f"Executable {name!r} symlink could not be inspected: {component}"
                            ) from exc
                        if link_st.st_uid not in allowed_owners:
                            raise FileNotFoundError(
                                f"Executable {name!r} symlink has untrusted owner: {component}"
                            )
                hops += 1
                if hops > _MAX_SYMLINK_HOPS:
                    raise FileNotFoundError(f"Executable {name!r} symlink chain too deep")
                try:
                    target = os.readlink(component)
                except OSError as exc:
                    raise FileNotFoundError(
                        f"Executable {name!r} symlink target could not be read: {component}"
                    ) from exc
                next_comp = (
                    os.path.abspath(target)
                    if os.path.isabs(target)
                    else os.path.abspath(os.path.join(str(component.parent), target))
                )
                if component == p:
                    pending.append(next_comp)
                else:
                    rel_tail = os.path.relpath(str(p), str(component))
                    pending.append(os.path.abspath(os.path.join(next_comp, rel_tail)))
    _reject_temp_root_executable(name, resolved)


def _with_keeper_bin_hint(exc: FileNotFoundError, name: str) -> FileNotFoundError:
    msg = str(exc)
    if name == "keeper":
        if "KEEPER_BIN" in msg:
            return exc
        return FileNotFoundError(f"{msg}; set KEEPER_BIN=/abs/path/to/keeper to pin explicitly")
    if "trusted owner-private" in msg:
        return exc
    return FileNotFoundError(
        f"{msg}; install {name!r} in a trusted owner-private non-writable directory "
        "(e.g. /usr/local/bin, /opt/homebrew/bin on macOS, or the active virtualenv)"
    )


def resolve_safe_keeper_executable(
    name: str,
    *,
    cwd: str | os.PathLike[str] | None = None,
    search_path: str | None = None,
    _allow_current_python: bool = False,
    explicit_operator_pin: bool = False,
) -> str:
    """Resolve a Keeper CLI binary, rejecting untrusted cwd/git/venv, temp-root, and writable paths."""
    if explicit_operator_pin:
        if not isinstance(name, str) or not name.strip() or "\x00" in name:
            raise ValueError("Executable name must be a non-empty string without NUL bytes")
        if os.name == "nt":
            _normalize_windows_target_path(name, name)
        if not os.path.isabs(name):
            raise ValueError(f"Relative executable path refused: {name!r}")
        resolved = os.path.abspath(name)
        _check_explicit_pin_executable(name, resolved)
        return resolved

    altsep = os.altsep
    has_sep = isinstance(name, str) and (os.sep in name or (altsep is not None and altsep in name))
    try:
        resolved = resolve_executable(name, cwd=cwd, search_path=search_path)
        if _allow_current_python and has_sep:
            if os.path.normcase(resolved) == os.path.normcase(os.path.abspath(sys.executable)):
                return resolved
        _check_writable_untrusted_parent(name, resolved)
        _reject_temp_root_executable(name, resolved)
        return resolved
    except FileNotFoundError as orig_exc:
        if has_sep or not isinstance(name, str):
            raise
        raw_path = os.environ.get("PATH", "") if search_path is None else search_path
        safe_dirs = [
            entry
            for entry in raw_path.split(os.pathsep)
            if entry and entry != "." and os.path.isabs(entry)
        ]
        first_hit = _which_in_dirs(name, safe_dirs) if safe_dirs else None
        if first_hit is not None:
            first_abs = os.path.abspath(first_hit)
            if _is_in_active_interpreter_bin(first_abs):
                first_parent = os.path.normcase(os.path.dirname(first_abs))
                for dir_entry in safe_dirs:
                    if os.path.normcase(os.path.abspath(dir_entry)) == first_parent:
                        continue
                    alt_hit = _which_in_dirs(name, [dir_entry])
                    if not alt_hit:
                        continue
                    try:
                        alt_resolved = resolve_executable(name, cwd=cwd, search_path=dir_entry)
                        _check_writable_untrusted_parent(name, alt_resolved)
                        _reject_temp_root_executable(name, alt_resolved)
                        return alt_resolved
                    except FileNotFoundError:
                        continue
                raise _with_keeper_bin_hint(orig_exc, name) from orig_exc
            raise
        if name in _SAME_VENV_SIBLING_NAMES and sys.executable:
            exe_name = f"{name}.exe" if os.name == "nt" else name
            candidate = Path(sys.executable).parent / exe_name
            if candidate.is_file() and os.access(candidate, os.X_OK):
                cand_str = os.path.abspath(str(candidate))
                untrusted_roots = _collect_untrusted_roots(cwd)
                try:
                    _reject_untrusted_executable(name, cand_str, untrusted_roots=untrusted_roots)
                    _check_writable_untrusted_parent(name, cand_str)
                    _reject_temp_root_executable(name, cand_str)
                    return cand_str
                except FileNotFoundError as cand_exc:
                    raise _with_keeper_bin_hint(cand_exc, name) from cand_exc
        raise


def resolve_trusted_executable(
    name: str,
    *,
    allow_explicit_abs: bool = False,
    extra_trusted_dirs: Sequence[str] = (),
    cwd: str | os.PathLike[str] | None = None,
) -> str:
    """Resolve *name* strictly from fixed trusted system directories (never ambient ``PATH``)."""
    if (
        not isinstance(name, str)
        or not name.strip()
        or any(c in name for c in ("\x00", "\n", "\r"))
    ):
        raise ValueError("Executable name must be a non-empty string without control bytes")
    if name.startswith("-"):
        raise ValueError(f"Executable name must not start with '-': {name!r}")
    altsep = os.altsep
    has_sep = os.sep in name or (altsep is not None and altsep in name)
    if has_sep:
        if not allow_explicit_abs:
            raise ValueError(f"Explicit executable path refused: {name!r}")
        return resolve_safe_keeper_executable(name, cwd=cwd, explicit_operator_pin=True)
    if name in {".", ".."} or ":" in name:
        raise ValueError(f"Invalid bare executable name: {name!r}")
    search_dirs: list[str] = list(trusted_system_path_dirs())
    for extra_dir in extra_trusted_dirs:
        if extra_dir and os.path.isabs(extra_dir):
            search_dirs.append(os.path.abspath(extra_dir))
    if not search_dirs:
        raise FileNotFoundError(f"Executable {name!r} not found: no trusted system PATH dirs")
    return resolve_safe_keeper_executable(
        name,
        cwd=cwd,
        search_path=os.pathsep.join(search_dirs),
    )


def resolve_keeper_cli(
    keeper_bin: str | None = None,
    *,
    cwd: str | os.PathLike[str] | None = None,
) -> str:
    """Resolve the Keeper CLI binary, honoring explicit ``keeper_bin`` / ``KEEPER_BIN`` pins."""
    raw = keeper_bin or os.environ.get("KEEPER_BIN")
    if _is_explicit_keeper_pin(raw):
        assert raw is not None
        return resolve_safe_keeper_executable(raw, cwd=cwd, explicit_operator_pin=True)
    return resolve_safe_keeper_executable("keeper", cwd=cwd)


def run_isolated(
    argv: Sequence[str],
    *,
    env_extra: Mapping[str, str] | None = None,
    cwd: str | os.PathLike[str] | None = None,
    timeout: float = 60.0,
    check: bool = False,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run an argv list with ``shell=False``, scrubbed env, absolute binary, and isolated CWD."""
    if isinstance(argv, (str, bytes)) or not argv:
        raise ValueError("argv must be a non-empty sequence of strings")
    args = [str(part) for part in argv]
    if any("\x00" in part for part in args):
        raise ValueError("argv entries must not contain NUL bytes")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a finite positive number")

    env = scrubbed_env(extra=env_extra)
    cwd_ctx: contextlib.AbstractContextManager[str]
    if cwd is None:
        cwd_ctx = tempfile.TemporaryDirectory(prefix="km-safe-proc-")
    else:
        cwd_str = os.fspath(cwd)
        if "\x00" in cwd_str:
            raise ValueError("cwd must not contain NUL bytes")
        if not Path(cwd_str).is_dir():
            raise FileNotFoundError(f"cwd does not exist or is not a directory: {cwd_str!r}")
        cwd_ctx = contextlib.nullcontext(cwd_str)
    with cwd_ctx as run_cwd:
        executable = resolve_safe_keeper_executable(
            args[0], cwd=run_cwd, _allow_current_python=True
        )
        return subprocess.run(
            [executable, *args[1:]],
            cwd=run_cwd,
            env=env,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=check,
            input=input_text,
        )


__all__ = [
    "COMMANDER_TOP_LEVEL_BOOL_FLAGS",
    "COMMANDER_TOP_LEVEL_FLAGS",
    "COMMANDER_TOP_LEVEL_VALUE_FLAGS",
    "DEFAULT_SAFE_ENV_KEYS",
    "build_safe_commander_argv",
    "reject_leading_dash",
    "resolve_executable",
    "resolve_keeper_cli",
    "resolve_safe_keeper_executable",
    "resolve_trusted_executable",
    "run_isolated",
    "scrubbed_env",
    "trusted_system_path",
    "trusted_system_path_dirs",
    "validate_commander_subcommand_argv",
]
