"""Fail-closed helpers for paths supplied by manifests or remote callers."""

from __future__ import annotations

import errno
import os
import secrets
import stat
import sys
import unicodedata
from collections.abc import Iterable
from pathlib import Path, PurePosixPath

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

FORBIDDEN_REPO_WRITE_SEGMENTS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".bzr",
        "node_modules",
        "bower_components",
        "vendor",
        ".venv",
        "venv",
        "__pycache__",
        "site-packages",
        ".tox",
        ".nox",
        ".npm",
        ".yarn",
        ".pnpm-store",
        ".husky",
        ".githooks",
        ".vscode",
        ".idea",
        ".devcontainer",
        ".cargo",
        ".gradle",
        ".m2",
        ".terraform",
        ".terragrunt-cache",
    }
)

FORBIDDEN_REPO_WRITE_FILENAMES: frozenset[str] = frozenset(
    {
        ".bashrc",
        ".zshrc",
        ".profile",
        ".bash_profile",
        ".envrc",
        ".npmrc",
        ".yarnrc",
        ".yarnrc.yml",
        ".pypirc",
        ".netrc",
        ".gitmodules",
        ".gitattributes",
        ".pre-commit-config.yaml",
        "sitecustomize.py",
        "usercustomize.py",
        "conftest.py",
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "makefile",
        "gnumakefile",
        "rakefile",
        "justfile",
        "taskfile.yml",
        "taskfile.yaml",
    }
)

# Named dangerous directory segments always blocked for `migrate apply` source_file
# rewrites (VCS metadata, hooks, dependencies, virtualenvs, IaC caches, bytecode).
# Arbitrary dotted project config dirs (.circleci, .buildkite, .config, .docker,
# .streamlit, .vscode, .devcontainer, .github/actions, etc.) are allowed for
# tracked `source_file` edits.
FORBIDDEN_MIGRATE_SOURCE_SEGMENTS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".bzr",
        ".husky",
        ".githooks",
        "node_modules",
        "bower_components",
        "vendor",
        ".venv",
        "venv",
        "site-packages",
        "__pycache__",
        ".tox",
        ".nox",
        ".npm",
        ".yarn",
        ".pnpm-store",
        ".terraform",
        ".terragrunt-cache",
        ".cargo",
        ".gradle",
        ".m2",
    }
)

# Narrower filename deny-list for `migrate apply` source_file rewrites of already-tracked
# project config files. Shell RC and Python autoload hooks remain blocked.
FORBIDDEN_MIGRATE_SOURCE_FILENAMES: frozenset[str] = frozenset(
    {
        ".bashrc",
        ".zshrc",
        ".profile",
        ".bash_profile",
        ".gitmodules",
        ".gitattributes",
        ".pre-commit-config.yaml",
        "sitecustomize.py",
        "usercustomize.py",
    }
)


def normalize_path_name(name: str) -> str:
    """Normalize a path component for Unicode-, invisible-, and case-folded security checks."""
    cleaned = "".join(
        ch for ch in unicodedata.normalize("NFKC", name) if unicodedata.category(ch) != "Cf"
    )
    return cleaned.lstrip().rstrip(" .").casefold()


_WINDOWS_RESERVED_DEVICE_NAMES_NORM = frozenset(
    normalize_path_name(name) for name in _WINDOWS_RESERVED_DEVICE_NAMES
)
_FORBIDDEN_REPO_WRITE_SEGMENTS_NORM = frozenset(
    normalize_path_name(name) for name in FORBIDDEN_REPO_WRITE_SEGMENTS
)
_FORBIDDEN_REPO_WRITE_FILENAMES_NORM = frozenset(
    normalize_path_name(name) for name in FORBIDDEN_REPO_WRITE_FILENAMES
)
_FORBIDDEN_MIGRATE_SOURCE_SEGMENTS_NORM = frozenset(
    normalize_path_name(name) for name in FORBIDDEN_MIGRATE_SOURCE_SEGMENTS
)
_FORBIDDEN_MIGRATE_SOURCE_FILENAMES_NORM = frozenset(
    normalize_path_name(name) for name in FORBIDDEN_MIGRATE_SOURCE_FILENAMES
)


def _has_control_chars(value: str) -> bool:
    return any(
        ord(ch) < 0x20
        or 0x7F <= ord(ch) <= 0x9F
        or ch in {"\u2028", "\u2029"}
        or unicodedata.category(ch) == "Cf"
        for ch in value
    )


def _reject_windows_unsafe_components(path: str | os.PathLike[str], *, label: str) -> None:
    raw = os.fspath(path)
    for part in raw.replace("\\", "/").split("/"):
        if not part or part in {".", ".."}:
            continue
        reason = is_windows_unsafe_path_name(part)
        if reason is not None:
            raise ValueError(f"{label}: {reason}")


def is_windows_unsafe_path_name(path: str | os.PathLike[str]) -> str | None:
    """Return a refusal reason if *path* names a Windows reserved device or NTFS ADS."""
    raw = os.fspath(path)
    # Use the trailing path component across both POSIX and Windows separators.
    tail = raw.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    if not tail:
        return None
    # NTFS alternate data streams (e.g., file.txt:stream) embed ':' in the filename.
    # Ignore pure Windows drive prefixes like "C:".
    if ":" in tail and not (len(tail) == 2 and tail[0].isalpha() and tail[1] == ":"):
        return f"alternate data stream syntax refused: {tail!r}"
    stem = normalize_path_name(tail.split(".", 1)[0])
    if stem in _WINDOWS_RESERVED_DEVICE_NAMES_NORM:
        return f"reserved Windows device name refused: {tail!r}"
    return None


_INVISIBLE_EXTRA_CHARS = frozenset({"\u180e", "\u3164"})


def normalize_segment_for_match(segment: str) -> str:
    """Return NFKC-normalized, casefolded form for Unicode-safe segment comparison."""
    return unicodedata.normalize("NFKC", segment).casefold()


def unsafe_segment_spelling_reason(segment: str) -> str | None:
    """Refuse NBSP, invisible format chars, non-ASCII spaces, and trailing dots/spaces."""
    if not segment or segment in (".", ".."):
        return None
    for ch in segment:
        if ch == "\u00a0":
            return f"NBSP character refused in path segment: {segment!r}"
        if ch.isspace() and ch != " ":
            return f"non-ASCII whitespace refused in path segment: {segment!r}"
        if ch in _INVISIBLE_EXTRA_CHARS or unicodedata.category(ch) == "Cf":
            return f"invisible format character refused in path segment: {segment!r}"
    if segment.endswith((".", " ")):
        return f"trailing dot or space refused in path segment: {segment!r}"
    return None


def matches_protected_entry_on_disk(
    candidate: Path,
    protected_names: Iterable[str],
) -> str | None:
    """Return the protected sibling name if *candidate* refers to the same inode on disk."""
    try:
        if not candidate.exists():
            return None
    except OSError:
        return None
    parent = candidate.parent
    for name in protected_names:
        protected = parent / name
        try:
            if protected.exists() and os.path.samefile(candidate, protected):
                return name
        except OSError:
            continue
    return None


_OS_ROOT_ALIAS_NAMES = frozenset({"tmp", "var", "etc"})


def is_canonical_os_root_alias(candidate: Path) -> bool:
    """Return True when *candidate* is a canonical macOS root alias (/tmp, /var, /etc)."""
    if candidate.parent != Path("/") or candidate.name not in _OS_ROOT_ALIAS_NAMES:
        return False
    expected_target = Path("/private") / candidate.name
    try:
        link_dest = candidate.parent / os.readlink(candidate)
        return (
            link_dest == expected_target
            and not expected_target.is_symlink()
            and candidate.resolve(strict=True) == expected_target
        )
    except OSError:
        return False


def is_reparse_point_stat(st: os.stat_result) -> bool:
    """Return True if *st* is a symlink or Windows NTFS reparse point (including junctions)."""
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(attrs & reparse_flag)


def is_symlink_or_junction(path: Path) -> bool:
    """Return True if *path* is a symlink or (on Windows) an NTFS junction/reparse point."""
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction) and bool(is_junction()):
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return is_reparse_point_stat(st)


_MACOS_ROOT_ALIASES: tuple[tuple[str, str], ...] = (
    ("/tmp", "/private/tmp"),  # nosec B108 -- macOS symlink normalization table, not temp file creation
    ("/var", "/private/var"),
    ("/etc", "/private/etc"),
)


def expand_macos_root_alias(path: Path) -> Path:
    """Normalize macOS OS-level ``/tmp``, ``/var``, ``/etc`` symlinks to ``/private/*``.

    Leaves all other path components untouched so user-created symlinks and
    junctions are still detected and rejected by ancestor checks.
    """
    if sys.platform != "darwin" or not path.is_absolute():
        return path
    raw = os.fspath(path)
    for alias, real in _MACOS_ROOT_ALIASES:
        if raw == alias or raw.startswith(alias + "/"):
            alias_path = Path(alias)
            real_path = Path(real)
            try:
                if alias_path.is_symlink() and alias_path.resolve() == real_path:
                    return Path(real + raw[len(alias) :])
            except OSError:
                return path
    return path


def _relative_to_workspace(
    candidate: Path, root_abs: Path, root_res: Path, *, label: str
) -> tuple[Path, Path]:
    """Return ``(rel, base)`` allowing macOS OS-level ``/tmp`` <-> ``/private/tmp`` equivalence."""
    for cand_variant in (candidate, expand_macos_root_alias(candidate)):
        try:
            return cand_variant.relative_to(root_abs), root_abs
        except ValueError:
            try:
                return cand_variant.relative_to(root_res), root_res
            except ValueError:
                continue
    raise ValueError(f"{label} escapes the workspace")


def reject_symlink_ancestors(path: Path, root: Path, *, label: str) -> None:
    """Walk every component from *root* to *path* before ``.resolve()`` and refuse symlinks/junctions."""
    raw_path = os.fspath(path)
    if "\x00" in raw_path:
        raise ValueError(f"{label} contains a NUL byte")
    root_abs = root.expanduser().absolute()
    root_res = root_abs.resolve()
    if is_symlink_or_junction(root_abs):
        raise ValueError(f"{label} root is a symlink or junction: {root_abs}")
    candidate = path.expanduser()
    if not candidate.is_absolute():
        rel_parts = candidate.parts
        base = root_abs
    else:
        rel, base = _relative_to_workspace(candidate, root_abs, root_res, label=label)
        rel_parts = rel.parts
    current = base
    for part in rel_parts:
        if part in {"", "."}:
            continue
        if part == "..":
            current = current.parent
            try:
                current.relative_to(base)
            except ValueError as exc:
                raise ValueError(f"{label} escapes the workspace") from exc
            continue
        current = current / part
        if is_symlink_or_junction(current):
            raise ValueError(f"{label} traverses a symlink or junction: {current}")


def reject_virtualenv_ancestors(path: Path, root: Path, *, label: str) -> None:
    """Refuse *path* if any ancestor strictly between *root* and *path* is a virtualenv/conda env."""
    raw_path = os.fspath(path)
    if "\x00" in raw_path:
        raise ValueError(f"{label} contains a NUL byte")
    root_abs = root.expanduser().absolute()
    root_res = root_abs.resolve()
    candidate = path.expanduser()
    if not candidate.is_absolute():
        rel_parts = candidate.parts
        base = root_abs
    else:
        rel, base = _relative_to_workspace(candidate, root_abs, root_res, label=label)
        rel_parts = rel.parts
    # Only inspect directory ancestors strictly between root and leaf.
    current = base
    for part in rel_parts[:-1]:
        if part in {"", "."}:
            continue
        if part == "..":
            current = current.parent
            try:
                current.relative_to(base)
            except ValueError as exc:
                raise ValueError(f"{label} escapes the workspace") from exc
            continue
        current = current / part
        if (current / "pyvenv.cfg").exists() or is_symlink_or_junction(current / "pyvenv.cfg"):
            raise ValueError(f"{label} targets path inside a virtualenv: {current}")
        if (current / "conda-meta").is_dir():
            raise ValueError(f"{label} targets path inside a conda environment: {current}")


def reject_samefile_forbidden_targets(
    target: Path,
    root: Path,
    *,
    label: str,
    allow_project_config_files: bool = False,
) -> None:
    """Refuse existing entries that resolve via ``os.path.samefile`` to a protected name.

    Catches OS-specific case-folding or normalization aliases (such as APFS treating
    ``U+017F`` as ``s``) even if a spelling differs from Python string normalization.
    """
    root_res = root.expanduser().resolve()
    target_abs = target if target.is_absolute() else (root_res / target)
    try:
        rel_parts = target_abs.relative_to(root_res).parts
    except ValueError:
        try:
            rel_parts = target_abs.resolve(strict=False).relative_to(root_res).parts
        except ValueError:
            return
    if not rel_parts:
        return

    forbidden_segments = (
        FORBIDDEN_MIGRATE_SOURCE_SEGMENTS
        if allow_project_config_files
        else FORBIDDEN_REPO_WRITE_SEGMENTS
    )
    forbidden_filenames = (
        FORBIDDEN_MIGRATE_SOURCE_FILENAMES
        if allow_project_config_files
        else FORBIDDEN_REPO_WRITE_FILENAMES
    )

    def _is_same(a: Path, b: Path) -> bool:
        try:
            return b.exists() and os.path.samefile(a, b)
        except OSError:
            return False

    current = root_res
    in_vscode_dir = False
    last_idx = len(rel_parts) - 1
    for idx, part in enumerate(rel_parts):
        parent = current
        entry = parent / part
        if not entry.exists():
            break
        for protected in forbidden_segments:
            if _is_same(entry, parent / protected):
                raise ValueError(
                    f"{label} resolves to forbidden directory/segment {protected!r}: {target}"
                )
        if allow_project_config_files and in_vscode_dir and _is_same(entry, parent / "tasks.json"):
            raise ValueError(f"{label} resolves to forbidden VS Code tasks file: {target}")
        if idx == last_idx:
            for protected_file in forbidden_filenames:
                if _is_same(entry, parent / protected_file):
                    raise ValueError(
                        f"{label} resolves to forbidden filename {protected_file!r}: {target}"
                    )
        in_vscode_dir = allow_project_config_files and _is_same(entry, parent / ".vscode")
        current = entry


def validate_repo_write_target(
    rel_path: str | Path,
    *,
    label: str,
    allow_dot_filenames: frozenset[str] = frozenset(),
    allow_github_workflows: bool = False,
    allow_project_config_files: bool = False,
) -> PurePosixPath:
    """Validate a repo-relative write target against VCS/package-manager/hook/control-file paths."""
    raw = os.fspath(rel_path)
    if not raw or not raw.strip():
        raise ValueError(f"{label} must be a non-empty relative path")
    if _has_control_chars(raw):
        raise ValueError(f"{label} contains control characters")
    normalized = raw.replace("\\", "/")
    if (
        normalized.startswith("/")
        or normalized.endswith("/")
        or (len(normalized) >= 2 and normalized[0].isalpha() and normalized[1] == ":")
    ):
        raise ValueError(f"{label} must be relative: {raw!r}")
    raw_parts = normalized.split("/")
    if any(part == ".." for part in raw_parts):
        raise ValueError(f"{label} must not contain '..': {raw!r}")
    if any(part == "" for part in raw_parts):
        raise ValueError(f"{label} contains an empty path segment: {raw!r}")
    parts = tuple(part for part in raw_parts if part != ".")
    if not parts:
        raise ValueError(f"{label} must name a file: {raw!r}")

    candidate = PurePosixPath(*parts)
    if candidate.is_absolute():
        raise ValueError(f"{label} must be relative: {raw!r}")

    forbidden_segments = (
        _FORBIDDEN_MIGRATE_SOURCE_SEGMENTS_NORM
        if allow_project_config_files
        else _FORBIDDEN_REPO_WRITE_SEGMENTS_NORM
    )
    norm_parts = tuple(normalize_path_name(part) for part in parts)
    for part, norm_part in zip(parts, norm_parts):
        unsafe = is_windows_unsafe_path_name(part)
        if unsafe is not None:
            raise ValueError(f"{label}: {unsafe}")
        if norm_part in forbidden_segments:
            raise ValueError(f"{label} targets forbidden directory/segment {part!r}: {raw!r}")

    leaf = parts[-1]
    leaf_norm = norm_parts[-1]
    forbidden_filenames = (
        _FORBIDDEN_MIGRATE_SOURCE_FILENAMES_NORM
        if allow_project_config_files
        else _FORBIDDEN_REPO_WRITE_FILENAMES_NORM
    )
    if leaf_norm in forbidden_filenames:
        raise ValueError(f"{label} targets forbidden filename {leaf!r}: {raw!r}")

    if allow_project_config_files:
        if any(
            norm_parts[i : i + 2] == (".vscode", "tasks.json") for i in range(len(norm_parts) - 1)
        ):
            raise ValueError(f"{label} targets forbidden VS Code tasks file: {raw!r}")

    if not allow_project_config_files:
        is_allowed_github_workflow = (
            allow_github_workflows
            and len(parts) == 3
            and norm_parts[0] == ".github"
            and norm_parts[1] == "workflows"
            and PurePosixPath(leaf_norm).suffix in {".yml", ".yaml"}
            and not leaf_norm.startswith(".")
        )
        if not is_allowed_github_workflow:
            for dir_part, norm_dir in zip(parts[:-1], norm_parts[:-1]):
                if dir_part.startswith(".") or norm_dir.startswith("."):
                    raise ValueError(f"{label} may not traverse dotted directories: {raw!r}")

        if (leaf.startswith(".") or leaf_norm.startswith(".")) and leaf not in allow_dot_filenames:
            raise ValueError(f"{label} may not target dotfile {leaf!r}: {raw!r}")

    return candidate


def confined_path(raw: str | os.PathLike[str], root: Path, *, label: str) -> Path:
    """Return *raw* resolved beneath *root*; reject absolute/traversal/Windows-unsafe paths."""
    value = os.fspath(raw)
    if "\x00" in value:
        raise ValueError(f"{label} contains a NUL byte")
    if value.startswith(("/", "\\")) or (
        len(value) >= 2 and value[0].isalpha() and value[1] == ":"
    ):
        raise ValueError(f"{label} must be relative to the workspace")
    _reject_windows_unsafe_components(value, label=label)
    candidate = Path(value)
    if candidate.is_absolute():
        raise ValueError(f"{label} must be relative to the workspace")
    root = root.expanduser().resolve()
    resolved = (root / candidate).resolve(strict=False)
    try:
        rel_resolved = resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"{label} escapes the workspace") from exc
    _reject_windows_unsafe_components(rel_resolved, label=label)
    return resolved


def _assert_trusted_dir_owner_and_mode(
    st: os.stat_result,
    *,
    label: str,
    allow_sticky_shared: bool = True,
    require_exact_euid: bool = False,
) -> None:
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"refusing symlink or non-directory {label}")
    euid = os.geteuid() if hasattr(os, "geteuid") else None
    if euid is None:
        return
    allowed_owners = {euid} if require_exact_euid else {0, euid}
    if st.st_uid not in allowed_owners:
        raise ValueError(f"refusing untrusted-owner {label}")
    if st.st_mode & 0o022:
        if not (allow_sticky_shared and bool(st.st_mode & stat.S_ISVTX)):
            raise ValueError(f"refusing group/world-writable non-sticky {label}")


def _is_dirfd_symlink(name: str, *, dir_fd: int) -> bool:
    if os.stat not in os.supports_dir_fd:
        return False
    try:
        return stat.S_ISLNK(os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode)
    except (OSError, NotImplementedError):
        return False


def open_dir_fd_no_follow(
    root: Path,
    *,
    dir_flags: int,
    o_nofollow: int,
    label: str,
    require_trusted_ancestors: bool = False,
    create_missing: bool = False,
    create_mode: int = 0o700,
) -> tuple[Path, int]:
    """Walk *root* from the filesystem anchor using ``O_DIRECTORY | O_NOFOLLOW``.

    Only genuine macOS OS-level symlinks (``/var``, ``/tmp``, ``/etc`` pointing to
    ``/private/<name>``) are translated; any user-controlled symlink at *root* or an
    ancestor fails closed with :class:`ValueError`. When *require_trusted_ancestors*
    is true, every walked directory descriptor (including *root*) is also checked
    to be owned by root or the effective UID and not group/world-writable unless
    the sticky bit is set. When *create_missing* is true, missing segments are
    created relative to the pinned parent descriptor with *create_mode* and
    reopened with ``O_DIRECTORY | O_NOFOLLOW``.
    """
    raw_root = Path(root)
    if ".." in raw_root.parts:
        raise ValueError(f"{label} unreadable: invalid workspace root")
    abs_root = raw_root if raw_root.is_absolute() else Path.cwd() / raw_root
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
    if sys.platform == "darwin" and walk_parts and walk_parts[0] in {"var", "tmp", "etc"}:
        sys_link = Path(anchor) / walk_parts[0]
        try:
            if sys_link.is_symlink():
                target = os.readlink(sys_link)
                if target in {f"private/{walk_parts[0]}", f"/private/{walk_parts[0]}"}:
                    walk_parts = ["private", *walk_parts]
        except OSError:
            pass

    open_flags = dir_flags | o_nofollow
    if not _dir_fd_supported():
        raise ValueError(f"{label} unreadable: dir_fd is not supported on this platform")
    try:
        cur_fd = os.open(anchor, open_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"{label} unreadable: symlink or junction refused") from exc
        raise ValueError(f"{label} unreadable: {type(exc).__name__}") from exc

    try:
        if require_trusted_ancestors:
            _assert_trusted_dir_owner_and_mode(
                os.fstat(cur_fd),
                label=f"{label} ancestor: {anchor}",
                allow_sticky_shared=True,
            )
        cur_display = Path(anchor)
        for segment in walk_parts:
            if segment in {"", ".", ".."}:
                raise ValueError(f"{label} unreadable: invalid path segment")
            try:
                next_fd = os.open(segment, open_flags, dir_fd=cur_fd)
            except OSError as exc:
                if create_missing and exc.errno == errno.ENOENT:
                    try:
                        os.mkdir(segment, create_mode, dir_fd=cur_fd)
                    except FileExistsError:
                        pass
                    except OSError as mkdir_exc:
                        raise ValueError(
                            f"{label} unreadable: {type(mkdir_exc).__name__}"
                        ) from mkdir_exc
                    try:
                        next_fd = os.open(segment, open_flags, dir_fd=cur_fd)
                    except OSError as reopen_exc:
                        if reopen_exc.errno == errno.ELOOP:
                            raise ValueError(
                                f"{label} unreadable: symlink or junction refused"
                            ) from reopen_exc
                        if _is_dirfd_symlink(segment, dir_fd=cur_fd):
                            raise ValueError(
                                f"{label} unreadable: symlink or junction refused"
                            ) from reopen_exc
                        raise ValueError(
                            f"{label} unreadable: {type(reopen_exc).__name__}"
                        ) from reopen_exc
                else:
                    if exc.errno == errno.ELOOP:
                        raise ValueError(
                            f"{label} unreadable: symlink or junction refused"
                        ) from exc
                    if _is_dirfd_symlink(segment, dir_fd=cur_fd):
                        raise ValueError(
                            f"{label} unreadable: symlink or junction refused"
                        ) from exc
                    raise ValueError(f"{label} unreadable: {type(exc).__name__}") from exc
            os.close(cur_fd)
            cur_fd = next_fd
            cur_display = cur_display / segment
            if require_trusted_ancestors:
                _assert_trusted_dir_owner_and_mode(
                    os.fstat(cur_fd),
                    label=f"{label} ancestor: {cur_display}",
                    allow_sticky_shared=True,
                )
        if not stat.S_ISDIR(os.fstat(cur_fd).st_mode):
            raise ValueError(f"{label} unreadable: workspace root is not a directory")
    except BaseException:
        os.close(cur_fd)
        raise

    canonical_root = Path(os.path.join(anchor, *walk_parts)) if walk_parts else Path(anchor)
    return canonical_root, cur_fd


def open_dir_path_no_follow(
    root: Path,
    *,
    label: str,
    require_trusted_ancestors: bool = False,
    create_missing: bool = False,
    create_mode: int = 0o700,
) -> tuple[Path, os.stat_result]:
    """Walk *root* from the filesystem anchor without ``dir_fd``, refusing symlinks/junctions.

    Used on platforms (such as native Windows) or environments without ``dir_fd`` +
    ``O_DIRECTORY | O_NOFOLLOW``. Checks every non-root segment with ``os.lstat`` and
    :func:`is_reparse_point_stat` (covering symlinks and NTFS junctions/reparse points),
    refuses ``..`` traversal, and verifies canonical resolved identity matches the walked
    directory inode.
    """
    raw_root = Path(root)
    raw_str = os.fspath(raw_root)
    if "\x00" in raw_str or ".." in raw_root.parts:
        raise ValueError(f"{label} unreadable: invalid workspace root")
    abs_root = raw_root if raw_root.is_absolute() else Path.cwd() / raw_root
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
    if sys.platform == "darwin" and walk_parts and walk_parts[0] in {"var", "tmp", "etc"}:
        sys_link = Path(anchor) / walk_parts[0]
        try:
            if sys_link.is_symlink():
                target = os.readlink(sys_link)
                if target in {f"private/{walk_parts[0]}", f"/private/{walk_parts[0]}"}:
                    walk_parts = ["private", *walk_parts]
        except OSError:
            pass

    cur = Path(anchor)
    try:
        cur_st = os.lstat(cur)
    except OSError as exc:
        raise ValueError(f"{label} unreadable: {type(exc).__name__}") from exc
    if not stat.S_ISDIR(cur_st.st_mode):
        raise ValueError(f"{label} unreadable: workspace root is not a directory")
    if require_trusted_ancestors:
        _assert_trusted_dir_owner_and_mode(
            cur_st,
            label=f"{label} ancestor: {anchor}",
            allow_sticky_shared=True,
        )

    for segment in walk_parts:
        if segment in {"", ".", ".."}:
            raise ValueError(f"{label} unreadable: invalid path segment")
        if os.name == "nt":
            unsafe_reason = is_windows_unsafe_path_name(segment)
            if unsafe_reason is not None:
                raise ValueError(f"{label} unreadable: {unsafe_reason}")
        cur = cur / segment
        try:
            seg_st = os.lstat(cur)
        except FileNotFoundError as exc:
            if not create_missing:
                raise ValueError(f"{label} unreadable: FileNotFoundError") from exc
            try:
                os.mkdir(cur, create_mode)
            except FileExistsError:
                pass
            except OSError as mkdir_exc:
                raise ValueError(f"{label} unreadable: {type(mkdir_exc).__name__}") from mkdir_exc
            try:
                seg_st = os.lstat(cur)
            except OSError as restat_exc:
                raise ValueError(f"{label} unreadable: {type(restat_exc).__name__}") from restat_exc
        except OSError as exc:
            raise ValueError(f"{label} unreadable: {type(exc).__name__}") from exc
        if is_reparse_point_stat(seg_st) or is_symlink_or_junction(cur):
            raise ValueError(f"{label} unreadable: symlink or junction refused")
        if not stat.S_ISDIR(seg_st.st_mode):
            raise ValueError(f"{label} unreadable: workspace root is not a directory")
        if require_trusted_ancestors:
            _assert_trusted_dir_owner_and_mode(
                seg_st,
                label=f"{label} ancestor: {cur}",
                allow_sticky_shared=True,
            )
        cur_st = seg_st

    canonical_root = Path(os.path.join(anchor, *walk_parts)) if walk_parts else Path(anchor)
    try:
        real_root = Path(os.path.realpath(canonical_root))
        real_st = os.lstat(real_root)
    except OSError as exc:
        raise ValueError(f"{label} unreadable: {type(exc).__name__}") from exc
    if not stat.S_ISDIR(real_st.st_mode) or (real_st.st_dev, real_st.st_ino) != (
        cur_st.st_dev,
        cur_st.st_ino,
    ):
        raise ValueError(f"{label} unreadable: symlink or junction refused")
    return canonical_root, cur_st


def ensure_private_dir(path: Path, *, root: Path | None = None) -> Path:
    """Create or tighten *path* to owner-only mode ``0o700`` without following symlinks/junctions.

    When *root* is supplied, refuses any symlink or junction ancestor between *root* and
    *path* as well as escapes outside *root*.
    """
    raw_path = os.fspath(path)
    if "\x00" in raw_path:
        raise ValueError("private directory contains a NUL byte")
    _reject_windows_unsafe_components(raw_path, label="private directory")
    if root is not None:
        reject_symlink_ancestors(path, root, label="private directory")
        root_abs = root.expanduser().absolute()
        root_res = root_abs.resolve()
        candidate = path.expanduser()
        if candidate.is_absolute():
            try:
                rel = candidate.relative_to(root_abs)
            except ValueError:
                try:
                    rel = candidate.relative_to(root_res)
                except ValueError as exc:
                    raise ValueError("private directory escapes the workspace") from exc
        else:
            rel = candidate
        confined_path(rel, root_res, label="private directory")
        o_dir = getattr(os, "O_DIRECTORY", 0)
        o_nofollow = getattr(os, "O_NOFOLLOW", 0)
        o_cloexec = getattr(os, "O_CLOEXEC", 0)
        if _dir_fd_supported():
            rel_parts = [p for p in rel.parts if p not in ("", ".")]
            if any(p == ".." for p in rel_parts):
                raise ValueError("private directory escapes the workspace")
            dir_flags = os.O_RDONLY | o_dir | o_nofollow | o_cloexec
            root_canon, cur_fd = open_dir_fd_no_follow(
                root_abs,
                dir_flags=dir_flags,
                o_nofollow=o_nofollow,
                label="private directory",
            )
            try:
                for part in rel_parts:
                    try:
                        next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                    except FileNotFoundError:
                        os.mkdir(part, 0o700, dir_fd=cur_fd)
                        next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                    except NotADirectoryError as exc:
                        if _is_dirfd_symlink(part, dir_fd=cur_fd):
                            raise ValueError(
                                f"refusing symlink or junction directory: {path}"
                            ) from exc
                        raise ValueError(
                            f"private directory path is not a directory: {path}"
                        ) from exc
                    except OSError as exc:
                        if exc.errno == errno.ELOOP:
                            raise ValueError(
                                f"refusing symlink or junction directory: {path}"
                            ) from exc
                        raise
                    os.close(cur_fd)
                    cur_fd = next_fd
                if hasattr(os, "fchmod"):
                    os.fchmod(cur_fd, 0o700)
            finally:
                os.close(cur_fd)
            return root_canon.joinpath(*rel_parts)
    if is_symlink_or_junction(path):
        raise ValueError(f"refusing symlink or junction directory: {path}")
    _reject_ancestors_symlink_or_junction(path, label="private directory")
    if path.exists() and not path.is_dir():
        raise ValueError(f"private directory path is not a directory: {path}")
    if os.name == "nt":
        from keeper_manifest.core.boundaries import _win_ntfs  # noqa: PLC0415

        if _win_ntfs.is_available():
            canonical, win_handle, _st = _win_ntfs.open_dir_handle_no_follow(
                path,
                label="private directory",
                create_missing=True,
                private=True,
            )
            _win_ntfs.close_handle(win_handle)
            return canonical
    _mkdir_parents_checked(path, label="private directory")
    if is_symlink_or_junction(path) or not path.is_dir():
        raise ValueError(f"refusing non-directory or symlinked private directory: {path}")
    if os.name == "posix" and hasattr(os, "fchmod"):  # POSIX-only; Py3.14 Windows exposes stub
        dir_fd_flags = (
            os.O_RDONLY
            | (getattr(os, "O_DIRECTORY", 0) if _dir_fd_supported() else 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        dir_fd = os.open(path, dir_fd_flags)
        try:
            if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
                raise ValueError(f"refusing non-directory or symlinked private directory: {path}")
            os.fchmod(dir_fd, 0o700)
        finally:
            os.close(dir_fd)
    return path


def _check_target_via_root_fd(
    root_fd: int,
    rel: Path,
    *,
    display_path: Path,
    dir_flags: int,
) -> None:
    """Validate an existing target leaf relative to a pinned *root_fd* without following symlinks."""
    rel_parts = [part for part in rel.parts if part not in {"", "."}]
    if not rel_parts:
        raise IsADirectoryError(errno.EISDIR, "refusing to overwrite directory", str(display_path))
    if any(part == ".." for part in rel_parts):
        raise ValueError("write target escapes the workspace")
    cur_fd = os.dup(root_fd)
    try:
        for part in rel_parts[:-1]:
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                return
            os.close(cur_fd)
            cur_fd = next_fd
        leaf = rel_parts[-1]
        try:
            lst = os.stat(leaf, dir_fd=cur_fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(lst.st_mode):
            raise ValueError(f"refusing to write to symlink: {display_path}")
        if stat.S_ISDIR(lst.st_mode):
            raise IsADirectoryError(
                errno.EISDIR, "refusing to overwrite directory", str(display_path)
            )
        if not stat.S_ISREG(lst.st_mode):
            raise ValueError(f"refusing to overwrite non-regular file: {display_path}")
    finally:
        os.close(cur_fd)


def atomic_write_text(
    path: Path | str,
    content: str,
    *,
    mode: int = 0o600,
    root: Path | None = None,
    label: str = "write target",
    preserve_existing_dacl: bool = True,
    explicit_sddl: str | None = None,
    explicit_owner_sid: str | None = None,
) -> None:
    """Write text through a unique same-directory temporary file.

    Refuses symlink/junction targets, non-regular existing targets, and Windows
    reserved/ADS path components. When *root* is supplied, refuses any symlink
    or junction ancestor between *root* and *path* as well as root escapes, and
    binds POSIX ``dir_fd`` writes to a single opened and inode-verified root handle.
    On POSIX ``dir_fd`` writes (with or without *root*), rejects non-sticky
    group/world-writable or untrusted-owner ancestor directories up to the anchor.
    """
    raw_path = os.fspath(path)
    if not raw_path or not raw_path.strip():
        raise ValueError(f"{label} path must be non-empty")
    if "\x00" in raw_path:
        raise ValueError(f"{label} contains a NUL byte")
    if _has_control_chars(raw_path):
        raise ValueError(f"{label} path contains control characters")
    if raw_path.endswith(("/", "\\")):
        raise ValueError(f"{label} path must name a file, not a directory")
    target_path = Path(raw_path)
    _reject_windows_unsafe_components(raw_path, label=label)
    if explicit_sddl is not None:
        if os.name != "nt":
            raise ValueError("explicit_sddl is only supported on Windows")
        if (mode & 0o077) == 0:
            raise ValueError("explicit_sddl cannot be combined with private POSIX mode")
    if explicit_owner_sid is not None:
        if os.name != "nt":
            raise ValueError("explicit_owner_sid is only supported on Windows")
        if explicit_sddl is None:
            raise ValueError("explicit_owner_sid requires explicit_sddl")
        from keeper_manifest.core.boundaries import _win_ntfs  # noqa: PLC0415

        if not isinstance(explicit_owner_sid, str) or not _win_ntfs._SID_RE.fullmatch(
            explicit_owner_sid
        ):
            raise ValueError(
                f"explicit_owner_sid is not a valid Windows SID: {explicit_owner_sid!r}"
            )
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    if root is not None:
        reject_symlink_ancestors(target_path, root, label=label)
        root_abs = root.expanduser().absolute()
        root_res = root_abs.resolve()
        candidate = target_path.expanduser()
        if candidate.is_absolute():
            rel, _base = _relative_to_workspace(candidate, root_abs, root_res, label=label)
        else:
            rel = candidate
        confined_path(rel, root_res, label=label)
        if _dir_fd_supported():
            try:
                root_pre_stat = os.lstat(root_abs)
            except FileNotFoundError:
                root_pre_stat = None
            if root_pre_stat is not None:
                if stat.S_ISLNK(root_pre_stat.st_mode) or not stat.S_ISDIR(root_pre_stat.st_mode):
                    raise ValueError(f"refusing symlink or non-directory root: {root}")
                dir_flags = os.O_RDONLY | o_dir | o_nofollow | o_cloexec
                root_canon, root_fd = open_dir_fd_no_follow(
                    root_abs,
                    dir_flags=dir_flags,
                    o_nofollow=o_nofollow,
                    label=label,
                    require_trusted_ancestors=True,
                )
                try:
                    root_fd_stat = os.fstat(root_fd)
                    if not stat.S_ISDIR(root_fd_stat.st_mode) or (
                        root_fd_stat.st_dev,
                        root_fd_stat.st_ino,
                    ) != (root_pre_stat.st_dev, root_pre_stat.st_ino):
                        raise ValueError(f"{label} root directory changed during open: {root}")
                    display_target = root_canon / rel
                    _check_target_via_root_fd(
                        root_fd,
                        rel,
                        display_path=display_target,
                        dir_flags=dir_flags,
                    )
                    write_text_atomic_dirfd(
                        rel,
                        content,
                        label=label,
                        mode=mode,
                        root_fd=root_fd,
                        root_display=root_canon,
                    )
                finally:
                    os.close(root_fd)
                return
            dir_flags = os.O_RDONLY | o_dir | o_nofollow | o_cloexec
            existing_ancestor = root_abs.parent
            while existing_ancestor != existing_ancestor.parent and not os.path.lexists(
                existing_ancestor
            ):
                existing_ancestor = existing_ancestor.parent
            _anc_canon, anc_fd = open_dir_fd_no_follow(
                existing_ancestor,
                dir_flags=dir_flags,
                o_nofollow=o_nofollow,
                label=label,
                require_trusted_ancestors=True,
            )
            os.close(anc_fd)
    elif ".." in target_path.parts:
        raise ValueError(f"{label} path must not contain '..' segments")

    if is_symlink_or_junction(target_path):
        raise ValueError(f"refusing to write to symlink or junction: {target_path}")
    try:
        lst = os.lstat(target_path)
    except FileNotFoundError:
        lst = None
    if lst is not None:
        if stat.S_ISLNK(lst.st_mode):
            raise ValueError(f"refusing to write to symlink: {target_path}")
        if stat.S_ISDIR(lst.st_mode):
            raise IsADirectoryError(
                errno.EISDIR, "refusing to overwrite directory", str(target_path)
            )
        if not stat.S_ISREG(lst.st_mode):
            raise ValueError(f"refusing to overwrite non-regular file: {target_path}")

    target = root_res / rel if root is not None else target_path
    if _dir_fd_supported():
        write_text_atomic_dirfd(target, content, label=label, mode=mode)
        return

    write_text_atomic_fallback(
        target,
        content,
        mode=mode,
        root=root_res if root is not None else None,
        label=label,
        preserve_existing_dacl=preserve_existing_dacl,
        explicit_sddl=explicit_sddl,
        explicit_owner_sid=explicit_owner_sid,
    )


def _reject_ancestors_symlink_or_junction(path: Path, *, label: str) -> None:
    """Reject symlink/junction components along *path* (except macOS /var, /tmp, /etc)."""
    abs_path = path if path.is_absolute() else Path.cwd() / path
    parts = abs_path.parts
    if not parts:
        return
    cur = Path(parts[0])
    for idx, part in enumerate(parts[1:]):
        if part in ("", "."):
            continue
        if part == "..":
            raise ValueError(f"{label} path must not contain '..' segments")
        cur = cur / part
        if idx == 0 and sys.platform == "darwin" and part in {"var", "tmp", "etc"}:
            try:
                if cur.is_symlink() and os.readlink(cur) in {
                    f"private/{part}",
                    f"/private/{part}",
                }:
                    continue
            except OSError:
                pass
        if is_symlink_or_junction(cur):
            raise ValueError(f"refusing symlink or junction in {label} path: {cur}")


def _mkdir_parents_checked(parent: Path, *, label: str) -> None:
    """Create missing directories along *parent* one segment at a time with symlink checks."""
    abs_parent = parent if parent.is_absolute() else Path.cwd() / parent
    parts = abs_parent.parts
    if not parts:
        return
    cur = Path(parts[0])
    for idx, part in enumerate(parts[1:]):
        if part in ("", "."):
            continue
        if part == "..":
            raise ValueError(f"{label} path must not contain '..' segments")
        cur = cur / part
        if idx == 0 and sys.platform == "darwin" and part in {"var", "tmp", "etc"}:
            try:
                if cur.is_symlink() and os.readlink(cur) in {
                    f"private/{part}",
                    f"/private/{part}",
                }:
                    continue
            except OSError:
                pass
        if is_symlink_or_junction(cur):
            raise ValueError(f"refusing symlink or junction in {label} path: {cur}")
        if not cur.exists():
            cur.mkdir(mode=0o700)
        if is_symlink_or_junction(cur) or not cur.is_dir():
            raise ValueError(f"refusing non-directory or symlink in {label} path: {cur}")


def _relative_to_root(path: Path, root: Path, *, label: str) -> tuple[Path, Path]:
    root_abs = root.expanduser().absolute()
    root_res = root_abs.resolve()
    candidate = path.expanduser()
    if candidate.is_absolute():
        try:
            rel = candidate.relative_to(root_abs)
        except ValueError:
            try:
                rel = candidate.relative_to(root_res)
            except ValueError as exc:
                raise ValueError(f"{label} escapes the workspace") from exc
    else:
        rel = candidate
    return rel, root_res


def write_text_atomic_fallback(
    path: Path,
    content: str,
    *,
    mode: int = 0o600,
    root: Path | None = None,
    label: str = "write target",
    preserve_existing_dacl: bool = True,
    explicit_sddl: str | None = None,
    explicit_owner_sid: str | None = None,
) -> None:
    """Hardened non-``dir_fd`` atomic writer (e.g. native Windows).

    Checks symlink/junction status across the target and every ancestor before and after
    directory creation and again before replace, uses ``O_CREAT | O_EXCL`` temp creation,
    and verifies ``os.lstat`` device/inode identity of the parent directory, temp file,
    and pre-existing target before ``os.replace``.
    """
    raw_path = os.fspath(path)
    if "\x00" in raw_path:
        raise ValueError(f"{label} contains a NUL byte")
    _reject_windows_unsafe_components(raw_path, label=label)
    if explicit_sddl is not None:
        if os.name != "nt":
            raise ValueError("explicit_sddl is only supported on Windows")
        if (mode & 0o077) == 0:
            raise ValueError("explicit_sddl cannot be combined with private POSIX mode")
    if explicit_owner_sid is not None:
        if os.name != "nt":
            raise ValueError("explicit_owner_sid is only supported on Windows")
        if explicit_sddl is None:
            raise ValueError("explicit_owner_sid requires explicit_sddl")
        from keeper_manifest.core.boundaries import _win_ntfs  # noqa: PLC0415

        if not isinstance(explicit_owner_sid, str) or not _win_ntfs._SID_RE.fullmatch(
            explicit_owner_sid
        ):
            raise ValueError(
                f"explicit_owner_sid is not a valid Windows SID: {explicit_owner_sid!r}"
            )
    if root is not None:
        rel, root_res = _relative_to_root(path, root, label=label)
        reject_symlink_ancestors(path, root, label=label)
        confined_path(rel, root_res, label=label)
    _reject_ancestors_symlink_or_junction(path, label=label)
    if os.name == "nt":
        from keeper_manifest.core.boundaries import _win_ntfs  # noqa: PLC0415

        if _win_ntfs.is_available():
            is_private = (mode & 0o077) == 0
            canonical_parent, parent_handle, _parent_st = _win_ntfs.open_dir_handle_no_follow(
                path.parent,
                label=label,
                create_missing=True,
                private=is_private,
                verify_existing_target=False,
            )
            try:
                tmp_name = f".{path.name}.{secrets.token_hex(8)}.tmp"
                if explicit_sddl is not None:
                    extra_kwargs: dict[str, str] = {}
                    if explicit_owner_sid is not None:
                        extra_kwargs["explicit_owner_sid"] = explicit_owner_sid
                    _win_ntfs.write_child_bytes_atomic(
                        parent_handle,
                        path.name,
                        tmp_name,
                        content.encode("utf-8"),
                        label=label,
                        private=False,
                        preserve_existing_dacl=preserve_existing_dacl,
                        explicit_sddl=explicit_sddl,
                        **extra_kwargs,
                    )
                elif is_private:
                    _win_ntfs.write_child_bytes_atomic(
                        parent_handle,
                        path.name,
                        tmp_name,
                        content.encode("utf-8"),
                        label=label,
                    )
                else:
                    _win_ntfs.write_child_bytes_atomic(
                        parent_handle,
                        path.name,
                        tmp_name,
                        content.encode("utf-8"),
                        label=label,
                        private=False,
                        preserve_existing_dacl=preserve_existing_dacl,
                    )
            finally:
                _win_ntfs.close_handle(parent_handle)
            _ = canonical_parent
            return
        if explicit_sddl is not None:
            raise PermissionError(
                f"{label} cannot enforce explicit Windows DACL without native NT handle APIs"
            )
    _mkdir_parents_checked(path.parent, label=label)
    _reject_ancestors_symlink_or_junction(path, label=label)
    if root is not None:
        rel, root_res = _relative_to_root(path, root, label=label)
        reject_symlink_ancestors(path, root, label=label)
        confined_path(rel, root_res, label=label)

    parent_stat = os.lstat(path.parent)
    if is_reparse_point_stat(parent_stat) or not stat.S_ISDIR(parent_stat.st_mode):
        raise ValueError(f"refusing symlink or non-directory parent for {label}: {path.parent}")
    parent_real_before = Path(os.path.realpath(path.parent))

    pre_target_stat: os.stat_result | None
    try:
        pre_target_stat = os.lstat(path)
    except FileNotFoundError:
        pre_target_stat = None
    if pre_target_stat is not None:
        if is_reparse_point_stat(pre_target_stat) or not stat.S_ISREG(pre_target_stat.st_mode):
            raise ValueError(f"refusing to overwrite symlink or non-regular {label}: {path}")

    tmp_name = f".{path.name}.{secrets.token_hex(8)}.tmp"
    temporary_path = path.parent / tmp_name
    tmp_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(temporary_path, tmp_flags, 0o600)
    tmp_fst: os.stat_result | None = None
    created_id: tuple[int, int] | None = None
    try:
        # Verify parent identity, realpath, ancestors, and opened fd BEFORE writing a single byte.
        tmp_fst = os.fstat(fd)
        if not stat.S_ISREG(tmp_fst.st_mode) or tmp_fst.st_nlink != 1:
            raise ValueError(
                f"{label} temporary file is not a regular single-link file: {temporary_path}"
            )
        created_id = (tmp_fst.st_dev, tmp_fst.st_ino)
        _reject_ancestors_symlink_or_junction(path, label=label)
        if root is not None:
            rel, root_res = _relative_to_root(path, root, label=label)
            reject_symlink_ancestors(path, root, label=label)
            confined_path(rel, root_res, label=label)
        parent_pre_write = os.lstat(path.parent)
        parent_real_pre_write = Path(os.path.realpath(path.parent))
        if (
            is_reparse_point_stat(parent_pre_write)
            or not stat.S_ISDIR(parent_pre_write.st_mode)
            or (parent_pre_write.st_dev, parent_pre_write.st_ino)
            != (parent_stat.st_dev, parent_stat.st_ino)
            or parent_real_pre_write != parent_real_before
        ):
            raise ValueError(f"{label} parent directory changed during open: {path.parent}")
        tmp_pre_write = os.lstat(temporary_path)
        if (
            is_reparse_point_stat(tmp_pre_write)
            or not stat.S_ISREG(tmp_pre_write.st_mode)
            or tmp_pre_write.st_nlink != 1
            or (tmp_pre_write.st_dev, tmp_pre_write.st_ino) != created_id
        ):
            raise ValueError(f"{label} temporary file changed during open: {temporary_path}")

        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            if os.name == "posix" and hasattr(
                os, "fchmod"
            ):  # POSIX-only; Py3.14 Windows exposes stub
                os.fchmod(handle.fileno(), mode)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            tmp_fst = os.fstat(handle.fileno())
            created_id = (tmp_fst.st_dev, tmp_fst.st_ino)

        # Re-verify ancestors, root confinement, parent identity, temp identity, and target.
        _reject_ancestors_symlink_or_junction(path, label=label)
        if root is not None:
            rel, root_res = _relative_to_root(path, root, label=label)
            reject_symlink_ancestors(path, root, label=label)
            confined_path(rel, root_res, label=label)
        parent_after = os.lstat(path.parent)
        parent_real_after = Path(os.path.realpath(path.parent))
        if (
            is_reparse_point_stat(parent_after)
            or not stat.S_ISDIR(parent_after.st_mode)
            or (parent_after.st_dev, parent_after.st_ino)
            != (parent_stat.st_dev, parent_stat.st_ino)
            or parent_real_after != parent_real_before
        ):
            raise ValueError(f"{label} parent directory changed during write: {path.parent}")
        tmp_after = os.lstat(temporary_path)
        if (
            is_reparse_point_stat(tmp_after)
            or not stat.S_ISREG(tmp_after.st_mode)
            or tmp_fst is None
            or (tmp_after.st_dev, tmp_after.st_ino) != (tmp_fst.st_dev, tmp_fst.st_ino)
        ):
            raise ValueError(f"{label} temporary file changed before replace: {temporary_path}")
        try:
            target_after = os.lstat(path)
        except FileNotFoundError:
            target_after = None
        if target_after is not None:
            if is_reparse_point_stat(target_after) or not stat.S_ISREG(target_after.st_mode):
                raise ValueError(f"refusing to overwrite symlink or non-regular {label}: {path}")
            if pre_target_stat is not None and (
                (target_after.st_dev, target_after.st_ino)
                != (pre_target_stat.st_dev, pre_target_stat.st_ino)
            ):
                raise ValueError(f"{label} target file changed during write: {path}")

        os.replace(temporary_path, path)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if created_id is not None:
            try:
                cur_tmp = os.lstat(temporary_path)
                if (
                    not is_reparse_point_stat(cur_tmp)
                    and stat.S_ISREG(cur_tmp.st_mode)
                    and (cur_tmp.st_dev, cur_tmp.st_ino) == created_id
                ):
                    temporary_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


_SUPPORTS_DIR_FD = (
    os.open in os.supports_dir_fd
    and os.mkdir in os.supports_dir_fd
    and os.rename in os.supports_dir_fd
    and os.unlink in os.supports_dir_fd
    and os.stat in os.supports_dir_fd
)


def _dir_fd_supported() -> bool:
    """Return True when the current platform/environment supports ``dir_fd`` + no-follow flags.

    Uses the import-time ``_SUPPORTS_DIR_FD`` capability flag rather than checking
    ``os.open in os.supports_dir_fd`` directly so monkeypatching/wrapping ``os.open``
    cannot silently disable ``dir_fd`` confinement on POSIX. Tests simulating
    non-``dir_fd`` platforms may clear ``os.supports_dir_fd``, remove ``O_DIRECTORY`` /
    ``O_NOFOLLOW``, or patch ``_SUPPORTS_DIR_FD = False``.
    """
    return (
        _SUPPORTS_DIR_FD
        and bool(os.supports_dir_fd)
        and bool(getattr(os, "O_DIRECTORY", 0))
        and bool(getattr(os, "O_NOFOLLOW", 0))
    )


def write_text_atomic_dirfd(
    out_path: str | Path,
    content: str,
    *,
    label: str = "output",
    mode: int = 0o600,
    root_fd: int | None = None,
    root_display: Path | None = None,
) -> Path:
    """Atomically write UTF-8 *content* with permissions *mode* anchored on ``dir_fd``.

    When *root_fd* is provided, *out_path* must be relative and is walked directly
    from a duplicate of that already-opened directory descriptor without re-resolving
    the root path (the caller remains responsible for closing *root_fd*). Otherwise,
    walks every directory component from the filesystem root with
    ``O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`` (mapping only macOS ``/var``, ``/tmp``,
    and ``/etc`` system prefixes) and rejects untrusted-owner or non-sticky
    group/world-writable ancestor directories on POSIX so swapping or renaming an
    ancestor cannot redirect temp-file creation or rename outside the pinned directory.
    """
    raw = os.fspath(out_path)
    if not raw or not raw.strip():
        raise ValueError(f"{label} path must be non-empty")
    if _has_control_chars(raw):
        raise ValueError(f"{label} path contains control characters")
    if raw.endswith(("/", "\\")):
        raise ValueError(f"{label} path must name a file, not a directory")
    raw_path = Path(raw)
    if ".." in raw_path.parts:
        raise ValueError(f"{label} path must not contain '..' segments")
    if os.name == "nt":
        unsafe_reason = is_windows_unsafe_path_name(raw_path)
        if unsafe_reason is not None:
            raise ValueError(f"refusing to write {label}: {unsafe_reason}")

    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    if not o_dir or not o_nofollow or not _SUPPORTS_DIR_FD:
        raise ValueError("dir_fd atomic confinement is unavailable on this platform")

    dir_flags = os.O_RDONLY | o_dir | o_nofollow | o_cloexec
    check_ancestors = root_fd is None
    cur_display: Path | None = None
    if root_fd is not None:
        if raw_path.is_absolute():
            raise ValueError(f"{label} path must be relative when root_fd is supplied")
        clean_parts: list[str] = []
        for part in raw_path.parts:
            if part in {"", "."}:
                continue
            if part == "..":
                raise ValueError(f"{label} path must not contain '..' segments")
            clean_parts.append(part)
        if not clean_parts:
            raise ValueError(f"{label} path must name a file")
        parent_parts, leaf = clean_parts[:-1], clean_parts[-1]
        if not leaf or leaf in {".", ".."}:
            raise ValueError(f"{label} path must name a regular file")
        if not stat.S_ISDIR(os.fstat(root_fd).st_mode):
            raise ValueError(f"{label} root descriptor is not a directory")
        cur_fd = os.dup(root_fd)
        abs_path = (
            root_display.joinpath(*clean_parts) if root_display is not None else Path(*clean_parts)
        )
    else:
        expanded = raw_path.expanduser()
        if expanded.is_absolute():
            abs_path = expanded
        else:
            abs_path = Path.cwd() / expanded

        # Collapse '.' without resolving symlinks.
        clean_parts = []
        for part in abs_path.parts:
            if part == ".":
                continue
            if part == "..":
                raise ValueError(f"{label} path must not contain '..' segments")
            clean_parts.append(part)
        if len(clean_parts) < 2:
            raise ValueError(f"{label} path must name a file")

        anchor = clean_parts[0]
        walk_parts = clean_parts[1:]
        # On macOS, /var, /tmp, and /etc are OS-level symlinks to /private/*.
        if (
            sys.platform == "darwin"
            and len(walk_parts) >= 2
            and walk_parts[0] in {"var", "tmp", "etc"}
        ):
            sys_link = Path(anchor) / walk_parts[0]
            try:
                if sys_link.is_symlink():
                    link_target = os.readlink(sys_link)
                    if link_target in {f"private/{walk_parts[0]}", f"/private/{walk_parts[0]}"}:
                        walk_parts = ["private", *walk_parts]
            except OSError:
                pass

        parent_parts, leaf = walk_parts[:-1], walk_parts[-1]
        if not leaf or leaf in {".", ".."}:
            raise ValueError(f"{label} path must name a regular file")

        cur_display = Path(anchor)
        cur_fd = os.open(anchor, dir_flags)
    tmp_name: str | None = None
    tmp_fd: int | None = None
    try:
        if check_ancestors and cur_display is not None:
            _assert_trusted_dir_owner_and_mode(
                os.fstat(cur_fd),
                label=f"{label} ancestor: {cur_display}",
                allow_sticky_shared=True,
            )
        for part in parent_parts:
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                os.mkdir(part, 0o700, dir_fd=cur_fd)
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            old_fd = cur_fd
            cur_fd = next_fd
            os.close(old_fd)
            if check_ancestors and cur_display is not None:
                cur_display = cur_display / part
                _assert_trusted_dir_owner_and_mode(
                    os.fstat(cur_fd),
                    label=f"{label} ancestor: {cur_display}",
                    allow_sticky_shared=True,
                )

        try:
            existing = os.stat(leaf, dir_fd=cur_fd, follow_symlinks=False)
            if stat.S_ISLNK(existing.st_mode) or not stat.S_ISREG(existing.st_mode):
                raise ValueError(f"refusing to write {label} to symlink or non-regular path")
        except FileNotFoundError:
            pass

        tmp_name = f".{leaf}.{secrets.token_hex(8)}.tmp"
        tmp_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow | o_cloexec
        tmp_fd = os.open(tmp_name, tmp_flags, 0o600, dir_fd=cur_fd)
        if hasattr(os, "fchmod"):
            os.fchmod(tmp_fd, mode)
        payload = memoryview(content.encode("utf-8"))
        written = 0
        while written < len(payload):
            written += os.write(tmp_fd, payload[written:])
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = None

        try:
            existing_after = os.stat(leaf, dir_fd=cur_fd, follow_symlinks=False)
            if stat.S_ISLNK(existing_after.st_mode) or not stat.S_ISREG(existing_after.st_mode):
                raise ValueError(f"refusing to write {label} to symlink or non-regular path")
        except FileNotFoundError:
            pass

        os.rename(tmp_name, leaf, src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
        tmp_name = None
        try:
            os.fsync(cur_fd)
        except OSError:
            pass
        return abs_path
    finally:
        if tmp_fd is not None:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=cur_fd)
            except OSError:
                pass
        try:
            os.close(cur_fd)
        except OSError:
            pass


_INVISIBLE_GUARD_EXTRA_CHARS: frozenset[str] = frozenset(
    {"\u034f", "\u180e", "\u2028", "\u2029", "\u3164"}
)


def strip_git_config_value(raw: str) -> str:
    """Strip surrounding quotes/escapes or inline comments from a git config value."""
    value = raw.strip()
    if value.startswith('"'):
        out: list[str] = []
        escaped = False
        for ch in value[1:]:
            if escaped:
                out.append(ch)
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                break
            else:
                out.append(ch)
        return "".join(out)
    for idx, ch in enumerate(value):
        if ch in ("#", ";"):
            return value[:idx].rstrip()
    return value


def is_safe_git_subsection(name: str) -> bool:
    """Return True when a git config subsection name is safe for ``-c`` overrides."""
    return bool(name) and not any(ch in name for ch in ("=", "\n", "\r", "\x00"))


def normalize_guard_segment(name: str, *, label: str, allow_dotdot: bool = False) -> str:
    """Normalize a path segment with NFKC + casefold; reject invisible/unsafe whitespace."""
    for ch in name:
        code = ord(ch)
        if (
            code < 0x20
            or 0x7F <= code <= 0x9F
            or ch in _INVISIBLE_GUARD_EXTRA_CHARS
            or unicodedata.category(ch) == "Cf"
            or (ch.isspace() and ch != " ")
        ):
            raise ValueError(f"{label} contains invisible or unsafe whitespace character: {name!r}")
    if not (allow_dotdot and name in (".", "..")) and name.rstrip(" .") != name:
        raise ValueError(f"{label} must not end with trailing dot or space: {name!r}")
    return unicodedata.normalize("NFKC", name).casefold()


def write_text_exclusive(
    path: Path,
    content: str,
    *,
    mode: int = 0o600,
) -> None:
    """Create *path* atomically with ``O_CREAT | O_EXCL | O_NOFOLLOW`` and write UTF-8 text.

    Raises :class:`FileExistsError` when *path* already exists (including as a
    symlink or dangling symlink) without following or overwriting the target.
    """
    raw_path = os.fspath(path)
    if "\x00" in raw_path:
        raise ValueError("write target contains a NUL byte")
    _reject_windows_unsafe_components(raw_path, label="write target")
    if is_symlink_or_junction(path):
        raise FileExistsError(f"refusing existing symlink target: {path}")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(path, flags, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            if os.name == "posix" and hasattr(os, "fchmod"):
                os.fchmod(handle.fileno(), mode)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise


def reject_forbidden_segments(
    parts: tuple[str, ...],
    *,
    label: str,
    forbidden_segments: frozenset[str],
    raw: Path | None = None,
    allow_dotdot: bool = False,
) -> None:
    """Reject Windows-unsafe, invisible-char, trailing-dot, or forbidden path segments."""
    suffix = f": {raw}" if raw is not None else ""
    for part in parts:
        if not part or part in (".", os.sep):
            continue
        unsafe = is_windows_unsafe_path_name(part)
        if unsafe is not None:
            raise ValueError(f"{label}: {unsafe}")
        norm_part = normalize_guard_segment(part, label=label, allow_dotdot=allow_dotdot)
        if norm_part in forbidden_segments:
            raise ValueError(f"{label} targets forbidden directory/segment {part!r}{suffix}")
