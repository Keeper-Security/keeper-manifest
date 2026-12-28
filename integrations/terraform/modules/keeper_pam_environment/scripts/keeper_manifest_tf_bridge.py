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
import shlex
import stat
import subprocess
import sys
import tempfile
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


def _symlink_chain_is_trusted(
    path: Path,
    *,
    cwd: Path,
    git_root: Path | None,
    temp_roots: set[Path],
) -> bool:
    """Ensure *path*, every symlink hop, and the resolved target stay in trusted locations."""
    current = path
    seen: set[str] = set()
    for _ in range(32):
        key = os.path.abspath(current)
        if key in seen:
            return False
        seen.add(key)
        if not _is_trusted_location(Path(key), cwd=cwd, git_root=git_root, temp_roots=temp_roots):
            return False
        if not current.is_symlink():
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


def _has_trusted_owner_and_mode(path: Path) -> bool:
    euid = _euid()
    if euid is None:
        return os.name == "nt"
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
        candidate = entry_resolved / km_bin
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
        with tempfile.TemporaryDirectory(prefix="km-tf-plan-") as plan_dir:
            dir_stat = os.lstat(plan_dir)
            if not stat.S_ISDIR(dir_stat.st_mode) or (stat.S_IMODE(dir_stat.st_mode) & 0o077) != 0:
                raise ValueError("temporary plan directory is not private (0700)")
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
            plan_stat = os.lstat(plan_path)
            if (
                not stat.S_ISREG(plan_stat.st_mode)
                or (stat.S_IMODE(plan_stat.st_mode) & 0o077) != 0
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
