"""Keeper Secrets Manager (KSM) consumer for SDK-side credential pulls.

See :mod:`keeper_manifest.secrets` for the package-level rationale.

Public surface
--------------

- :class:`KsmSecretStore` - thin façade over
  ``keeper_secrets_manager_core.SecretsManager`` with field-value caching
  scoped to a single store instance. Callers that need a long-lived
  cache should hold the store; callers that need fresh reads after a
  rotation should construct a new store.

- :class:`KsmLoginCreds` - the three values the Commander login flow
  needs, returned by :func:`load_keeper_login_from_ksm`.

- :func:`load_keeper_login_from_ksm` - the convenience wrapper used by
  :class:`keeper_manifest.auth.KsmLoginHelper`. Lives here so SDK callers
  building their own login flows can reuse it without depending on
  ``keeper_manifest.auth``.

Configuration
-------------

The store accepts an explicit ``config_path``; otherwise it walks the
following list (first usable wins):

1. ``$KEEPER_MANIFEST_KSM_CONFIG``
2. ``$KSM_CONFIG`` (common Keeper tooling override)
3. ``~/.keeper/ksm-config.json``

Different KSM applications see different shared-folder grants; the
caller is expected to know which application owns the records they want
to read. ``KsmSecretStore.config_path`` exposes the resolved choice for
auditing / logging.

Field-name conventions
----------------------

The Commander admin-login record produced by the Keeper Vault browser carries
typed fields ``login`` (email), ``password``, and ``oneTimeCode``
(``otpauth://`` URI). :func:`load_keeper_login_from_ksm` defaults to
those names but accepts overrides via the ``KEEPER_MANIFEST_KSM_*_FIELD``
env vars listed below - useful when the operator wants to pin a
different record schema (e.g. a ``custom`` field labelled ``svc-admin-totp``).

| Env var                                | Default        |
|----------------------------------------|----------------|
| ``KEEPER_MANIFEST_KSM_LOGIN_FIELD``         | ``login``      |
| ``KEEPER_MANIFEST_KSM_PASSWORD_FIELD``      | ``password``   |
| ``KEEPER_MANIFEST_KSM_TOTP_FIELD``          | ``oneTimeCode``|
| ``KEEPER_MANIFEST_KSM_CREDS_RECORD_UID``    | (no default)   |

The TOTP value is normalised to a base32 secret (the ``secret=``
parameter of an ``otpauth://`` URI) so callers can drop it straight into
``pyotp.TOTP``. If the field already holds a bare base32 string the
parser passes it through; the heuristic only converts ``otpauth://``
inputs.
"""

from __future__ import annotations

import errno
import json
import os
import re
import stat
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from keeper_manifest.core.boundaries import _win_ntfs
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.field_names import strict_field_name_matches
from keeper_manifest.core.path_guard import (
    is_canonical_os_root_alias,
    is_symlink_or_junction,
)
from keeper_manifest.core.redact import extract_structured_secrets, redact_command_output
from keeper_manifest.core.resource_limits import read_json_file_limited
from keeper_manifest.secrets._ksm_oidc_shim import build_ksm_client, ksm_oidc_env_secrets

_KSM_CONFIG_MAX_BYTES = 1 * 1024 * 1024
_KSM_CONFIG_MAX_DEPTH = 64

KSM_CONFIG_ENV = "KEEPER_MANIFEST_KSM_CONFIG"
"""Primary env var an operator sets to point the SDK at a KSM app config.

Independent from ``KSM_CONFIG`` so SDK consumers can co-exist with the
other Keeper tooling without fighting over a shared variable. If both are
unset the auto-discovery probes fire.
"""

KSM_TOTP_ENV_PARSE_FALLBACK = "KEEPER_MANIFEST_KSM_ALLOW_OTPAUTH_PASSTHROUGH"
"""When set to a truthy value, :func:`load_keeper_login_from_ksm` will
return the raw ``otpauth://`` URI for callers that prefer to parse it
themselves. Default behaviour (env unset / ``"0"``) extracts the
``secret`` query param so the value drops straight into ``pyotp.TOTP``.
"""


def _default_config_probes() -> tuple[Path, ...]:
    try:
        return (Path.home() / ".keeper" / "ksm-config.json",)
    except RuntimeError:
        return ()


DEFAULT_CONFIG_PROBES: tuple[Path, ...] = _default_config_probes()
"""Standard locations checked when no explicit ``config_path`` is given.

Production adopters should drop their KSM client config under
``~/.keeper/`` (the same convention Commander uses) rather than relying on
a path the SDK guesses. Override via ``KEEPER_MANIFEST_KSM_CONFIG`` for
ad-hoc runs.
"""

DEFAULT_CLIENT_FIRST_ACCESS_EXPIRES_IN_MIN = 60
"""Commander ``secrets-manager client add`` default first-access timeout."""


def _decode_inline_ksm_json(raw: str) -> list[Any]:
    """Best-effort decode of inline JSON or base64-encoded JSON KSM config values."""
    import base64  # noqa: PLC0415

    decoded: list[Any] = []
    text = raw.strip()
    if not text:
        return decoded
    try:
        from keeper_manifest.core.resource_limits import json_loads_limited  # noqa: PLC0415

        decoded.append(
            json_loads_limited(
                text,
                max_bytes=1 * 1024 * 1024,
                max_depth=32,
                label="KSM config",
                byte_limit_name="KSM_CONFIG_MAX_BYTES",
                depth_limit_name="KSM_CONFIG_MAX_DEPTH",
            )
        )
    except Exception:  # noqa: BLE001
        pass
    try:
        padded = text + ("=" * (-len(text) % 4))
        b64_text = base64.b64decode(padded, validate=False).decode("utf-8")
        decoded.append(json.loads(b64_text))
    except Exception:  # noqa: BLE001
        pass
    return decoded


def _ksm_known_secrets(config_path: str | os.PathLike[str] | None = None) -> set[str]:
    """Collect structural secret values from KSM config file/env for diagnostic scrubbing."""
    secrets: set[str] = set()
    candidates: list[Path] = []
    if config_path:
        candidates.append(Path(config_path).expanduser())
    for env_name in (KSM_CONFIG_ENV, "KSM_CONFIG", "KSM_CONFIG_BASE64"):
        env_val = os.environ.get(env_name)
        if not env_val:
            continue
        if env_name == "KSM_CONFIG_BASE64":
            is_file = False
        else:
            maybe_path = Path(env_val).expanduser()
            try:
                is_file = maybe_path.is_file()
            except OSError:
                is_file = False
        if is_file:
            candidates.append(maybe_path)
        else:
            secrets.add(env_val)
            for inline_obj in _decode_inline_ksm_json(env_val):
                secrets.update(extract_structured_secrets(inline_obj))
    if not config_path:
        for probe in DEFAULT_CONFIG_PROBES:
            probe_path = Path(probe).expanduser()
            try:
                if probe_path.is_file():
                    candidates.append(probe_path)
            except OSError:
                continue
    for path in candidates:
        try:
            parsed = read_json_file_limited(
                path,
                max_bytes=_KSM_CONFIG_MAX_BYTES,
                max_depth=_KSM_CONFIG_MAX_DEPTH,
                label="KSM config",
                byte_limit_name="KSM_CONFIG_MAX_BYTES",
                depth_limit_name="KSM_CONFIG_MAX_DEPTH",
            )
        except Exception:  # noqa: BLE001
            continue
        secrets.update(extract_structured_secrets(parsed))
    return secrets


def _resolve_config_path(config_path: str | os.PathLike[str] | None) -> Path:
    if config_path:
        candidate = Path(config_path).expanduser()
        if not candidate.is_file():
            raise CapabilityError(
                reason=f"KSM config not found at {candidate}",
                next_action=(
                    f"create the KSM client config at {candidate} or pass a "
                    "different config_path / set KEEPER_MANIFEST_KSM_CONFIG"
                ),
            )
        return candidate
    for env_name in (KSM_CONFIG_ENV, "KSM_CONFIG"):
        env_val = os.environ.get(env_name)
        if not env_val:
            continue
        candidate = Path(env_val).expanduser()
        if candidate.is_file():
            return candidate
    for probe in DEFAULT_CONFIG_PROBES:
        if probe.is_file():
            return probe
    raise CapabilityError(
        reason="no KSM client config found",
        next_action=(
            f"set {KSM_CONFIG_ENV} to your ksm-config.json path, or place the "
            f"file at one of: {', '.join(str(p) for p in DEFAULT_CONFIG_PROBES)}"
        ),
    )


_BOUND_STORAGE_CLASSES: dict[type[Any], type[Any]] = {}


def _key_name(key: Any) -> str:
    return str(key.value if hasattr(key, "value") else key)


_KSM_SYMLINK_MIGRATION_HINT = (
    "resolve the symlink or junction to its canonical target (for example with `realpath`) "
    "and point config_path / KSM_CONFIG_FILE (or KEEPER_MANIFEST_KSM_CONFIG) at that "
    "canonical non-symlink private file (mode 0600 on POSIX / protected NTFS DACL on Windows)"
)


_MAX_KSM_SYMLINK_HOPS = 40


def _validate_trusted_ksm_ancestor_dir_stat(
    path: Path, st: os.stat_result, *, euid: int, label: str = "ancestor"
) -> None:
    if not stat.S_ISDIR(st.st_mode):
        raise PermissionError(
            f"KSM config symlink {label} is not a directory: {path}; {_KSM_SYMLINK_MIGRATION_HINT}"
        )
    if st.st_uid not in (0, euid):
        raise PermissionError(
            f"KSM config symlink {label} has untrusted owner: {path}; {_KSM_SYMLINK_MIGRATION_HINT}"
        )
    mode = stat.S_IMODE(st.st_mode)
    if (mode & 0o022) != 0 and not (st.st_uid == 0 and bool(mode & stat.S_ISVTX)):
        raise PermissionError(
            f"KSM config symlink {label} permissions are too open ({oct(mode)}): "
            f"{path}; {_KSM_SYMLINK_MIGRATION_HINT}"
        )


def _validate_trusted_ksm_alias_dir(directory: Path, *, euid: int, role: str) -> None:
    """Validate that *directory* is an owner-only non-symlink dir with safe ancestors."""
    directory = Path(os.path.abspath(directory))
    try:
        dir_st = os.lstat(directory)
    except OSError as exc:
        raise PermissionError(
            f"KSM config {role} directory could not be inspected: {directory}; "
            f"{_KSM_SYMLINK_MIGRATION_HINT}"
        ) from exc
    if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
        raise PermissionError(
            f"KSM config {role} directory must be a non-symlink directory: {directory}; "
            f"{_KSM_SYMLINK_MIGRATION_HINT}"
        )
    if dir_st.st_uid != euid:
        raise PermissionError(
            f"KSM config {role} directory must be owned by the current user: {directory}; "
            f"{_KSM_SYMLINK_MIGRATION_HINT}"
        )
    dir_mode = stat.S_IMODE(dir_st.st_mode)
    if (dir_mode & 0o022) != 0:
        raise PermissionError(
            f"KSM config {role} directory permissions are too open ({oct(dir_mode)}): "
            f"{directory}; {_KSM_SYMLINK_MIGRATION_HINT}"
        )

    parent = directory.parent
    if parent == directory:
        return

    hops_used = 0
    active_links: set[Path] = set()
    validated_dirs: set[Path] = set()

    def _inspect_lstat(path: Path, err_label: str) -> os.stat_result:
        try:
            return os.lstat(path)
        except OSError as exc:
            raise PermissionError(
                f"KSM config {err_label} could not be inspected: {path}; "
                f"{_KSM_SYMLINK_MIGRATION_HINT}"
            ) from exc

    def _validate_dir_path(path: Path) -> None:
        if path in validated_dirs:
            return
        st = _inspect_lstat(path, "symlink ancestor")
        if stat.S_ISLNK(st.st_mode):
            raise PermissionError(
                f"KSM config symlink ancestor must be a non-symlink directory: {path}; "
                f"{_KSM_SYMLINK_MIGRATION_HINT}"
            )
        _validate_trusted_ksm_ancestor_dir_stat(path, st, euid=euid, label="ancestor")
        validated_dirs.add(path)

    def _walk_components(start: Path, parts: tuple[str, ...]) -> Path:
        cur = start
        for part in parts:
            if part in ("", "."):
                continue
            if part == "..":
                cur = cur.parent
                _validate_dir_path(cur)
                continue
            next_path = cur / part
            st = _inspect_lstat(next_path, "symlink ancestor")
            if stat.S_ISLNK(st.st_mode):
                cur = _resolve_root_symlink(next_path, st, base_dir=cur)
            else:
                _validate_trusted_ksm_ancestor_dir_stat(next_path, st, euid=euid, label="ancestor")
                validated_dirs.add(next_path)
                cur = next_path
        return cur

    def _resolve_root_symlink(link_path: Path, link_st: os.stat_result, *, base_dir: Path) -> Path:
        nonlocal hops_used
        if link_st.st_uid != 0:
            raise PermissionError(
                f"KSM config symlink ancestor must be root-owned: {link_path}; "
                f"{_KSM_SYMLINK_MIGRATION_HINT}"
            )
        if link_path in active_links:
            raise PermissionError(
                f"KSM config symlink ancestor loop detected: {link_path}; "
                f"{_KSM_SYMLINK_MIGRATION_HINT}"
            )
        if hops_used >= _MAX_KSM_SYMLINK_HOPS:
            raise PermissionError(
                f"KSM config symlink ancestor chain too deep: {link_path}; "
                f"{_KSM_SYMLINK_MIGRATION_HINT}"
            )
        hops_used += 1
        active_links.add(link_path)
        try:
            try:
                raw_target = os.readlink(link_path)
            except OSError as exc:
                raise PermissionError(
                    f"KSM config symlink ancestor could not be read: {link_path}; "
                    f"{_KSM_SYMLINK_MIGRATION_HINT}"
                ) from exc
            if not raw_target:
                raise PermissionError(
                    f"KSM config symlink ancestor target is empty: {link_path}; "
                    f"{_KSM_SYMLINK_MIGRATION_HINT}"
                )
            target_path = Path(raw_target)
            if target_path.is_absolute():
                anchor = Path(target_path.anchor)
                _validate_dir_path(anchor)
                resolved_target = _walk_components(anchor, target_path.parts[1:])
            else:
                _validate_dir_path(base_dir)
                resolved_target = _walk_components(base_dir, target_path.parts)
        finally:
            active_links.discard(link_path)

        tgt_st = _inspect_lstat(resolved_target, "symlink ancestor target")
        tgt_mode = stat.S_IMODE(tgt_st.st_mode)
        if (
            stat.S_ISLNK(tgt_st.st_mode)
            or not stat.S_ISDIR(tgt_st.st_mode)
            or tgt_st.st_uid != 0
            or ((tgt_mode & 0o022) != 0 and not bool(tgt_mode & stat.S_ISVTX))
        ):
            raise PermissionError(
                f"KSM config symlink ancestor target is not a trusted root directory: "
                f"{link_path}; {_KSM_SYMLINK_MIGRATION_HINT}"
            )
        for tgt_parent in reversed(resolved_target.parents):
            _validate_dir_path(tgt_parent)
        validated_dirs.add(resolved_target)
        return resolved_target

    anchor = Path(parent.anchor)
    _validate_dir_path(anchor)
    _walk_components(anchor, parent.parts[1:])


def _resolve_trusted_ksm_config_alias(config_path: Path) -> Path:
    """Resolve an owner-controlled POSIX KSM config symlink to its canonical 0600 target.

    Windows paths, non-existent paths, and non-symlink leaf paths are returned
    untouched so :class:`PrivateFileKeyValueStorage` enforces strict handling.
    """
    if os.name == "nt" or not hasattr(os, "geteuid"):
        return config_path
    candidate = config_path.expanduser()
    if not candidate.is_absolute():
        candidate = Path.cwd() / candidate
    try:
        link_st = os.lstat(candidate)
    except FileNotFoundError:
        return config_path
    except OSError as exc:
        raise PermissionError(
            f"KSM config symlink could not be inspected: {config_path}; "
            f"{_KSM_SYMLINK_MIGRATION_HINT}"
        ) from exc
    if not stat.S_ISLNK(link_st.st_mode):
        return config_path

    euid = os.geteuid()
    current = candidate
    seen: set[Path] = set()
    final_cur_st: os.stat_result | None = None
    for _ in range(40):
        if current in seen:
            raise PermissionError(
                f"KSM config symlink loop detected: {config_path}; {_KSM_SYMLINK_MIGRATION_HINT}"
            )
        seen.add(current)
        if ".." in current.parts:
            raise PermissionError(
                f"KSM config symlink path must not contain '..': {config_path}; "
                f"{_KSM_SYMLINK_MIGRATION_HINT}"
            )
        try:
            cur_st = os.lstat(current)
        except OSError as exc:
            raise PermissionError(
                f"KSM config symlink target could not be resolved: {config_path}; "
                f"{_KSM_SYMLINK_MIGRATION_HINT}"
            ) from exc
        if not stat.S_ISLNK(cur_st.st_mode):
            final_cur_st = cur_st
            break
        if cur_st.st_uid != euid:
            raise PermissionError(
                f"KSM config symlink must be owned by the current user: {config_path}; "
                f"{_KSM_SYMLINK_MIGRATION_HINT}"
            )
        _validate_trusted_ksm_alias_dir(current.parent, euid=euid, role="symlink parent")
        try:
            raw_dest = Path(os.readlink(current))
        except OSError as exc:
            raise PermissionError(
                f"KSM config symlink could not be read: {config_path}; "
                f"{_KSM_SYMLINK_MIGRATION_HINT}"
            ) from exc
        if ".." in raw_dest.parts:
            raise PermissionError(
                f"KSM config symlink target must not contain '..': {config_path}; "
                f"{_KSM_SYMLINK_MIGRATION_HINT}"
            )
        joined = raw_dest if raw_dest.is_absolute() else (current.parent / raw_dest)
        current = Path(os.path.normpath(joined))
    else:
        raise PermissionError(
            f"KSM config symlink chain too deep: {config_path}; {_KSM_SYMLINK_MIGRATION_HINT}"
        )

    if final_cur_st is None:
        raise PermissionError(
            f"KSM config symlink target could not be resolved: {config_path}; "
            f"{_KSM_SYMLINK_MIGRATION_HINT}"
        )
    _validate_trusted_ksm_alias_dir(current.parent, euid=euid, role="symlink target parent")
    try:
        current_resolved = Path(os.path.realpath(current))
        target = candidate.resolve(strict=True)
        target_st = os.lstat(target)
    except (OSError, RuntimeError) as exc:
        raise PermissionError(
            f"KSM config symlink target could not be resolved: {config_path}; "
            f"{_KSM_SYMLINK_MIGRATION_HINT}"
        ) from exc
    if target != current_resolved or (target_st.st_dev, target_st.st_ino) != (
        final_cur_st.st_dev,
        final_cur_st.st_ino,
    ):
        raise PermissionError(
            f"KSM config symlink target diverged from validated hop chain: {config_path}; "
            f"{_KSM_SYMLINK_MIGRATION_HINT}"
        )
    if stat.S_ISLNK(target_st.st_mode) or not stat.S_ISREG(target_st.st_mode):
        raise PermissionError(
            f"KSM config symlink target must be a regular non-symlink file: {config_path}; "
            f"{_KSM_SYMLINK_MIGRATION_HINT}"
        )
    if target_st.st_uid != euid:
        raise PermissionError(
            f"KSM config symlink target must be owned by the current user: {config_path}; "
            f"{_KSM_SYMLINK_MIGRATION_HINT}"
        )
    target_mode = stat.S_IMODE(target_st.st_mode)
    if (target_mode & 0o077) != 0:
        raise PermissionError(
            f"KSM config symlink target permissions are too open ({oct(target_mode)}): "
            f"{config_path}; {_KSM_SYMLINK_MIGRATION_HINT}"
        )
    if target_st.st_nlink != 1:
        raise PermissionError(
            f"KSM config symlink target must not be hardlinked: {config_path}; "
            f"{_KSM_SYMLINK_MIGRATION_HINT}"
        )
    _validate_trusted_ksm_alias_dir(target.parent, euid=euid, role="symlink target parent")
    return target


def _reject_ksm_config_symlink_path(config_path: Path) -> None:
    """Reject symlink/junction targets (including dangling links) and symlink ancestors."""
    if is_symlink_or_junction(config_path):
        raise PermissionError(
            f"KSM config path must not be a symlink or junction: {config_path}; "
            f"{_KSM_SYMLINK_MIGRATION_HINT}"
        )
    probe = config_path if config_path.is_absolute() else (Path.cwd() / config_path)
    probe = Path(os.path.normpath(probe)) if ".." in probe.parts else probe
    for parent in probe.parents:
        if is_symlink_or_junction(parent) and not is_canonical_os_root_alias(parent):
            raise PermissionError(
                f"KSM config path must not traverse a symlink or junction: {parent}; "
                f"{_KSM_SYMLINK_MIGRATION_HINT}"
            )


class PrivateFileKeyValueStorage:
    """Keeper Manifest-owned ``KeyValueStorage`` adapter with zero subprocess calls.

    Replaces the KSM SDK's file storage implementation so neither ``icacls.exe``
    nor ``cmd.exe`` (nor any other subprocess) is ever executed during config
    creation, permission verification, reads, or writes.
    """

    def __init__(self, config_file_location: str | os.PathLike[str] | None = None) -> None:
        raw = (
            os.environ.get("KSM_CONFIG_FILE", "client-config.json")
            if config_file_location is None
            else os.fspath(config_file_location)
        )
        if not raw or not str(raw).strip():
            raise ValueError("KSM config path must not be empty")
        if "\x00" in raw:
            raise ValueError("KSM config path contains a NUL byte")
        candidate = Path(raw).expanduser()
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        self._path = candidate
        self.default_config_file_location = str(candidate)
        self.config_file_location = str(candidate)

    @property
    def path(self) -> Path:
        """Resolved config path (not resolved through symlinks)."""
        return self._path

    def _open_parent_root(self) -> km_fs.WorkspaceRoot:
        _reject_ksm_config_symlink_path(self._path)
        return km_fs.WorkspaceRoot(self._path.parent, label="ksm config")

    def _validate_posix_stat(self, fst: os.stat_result) -> None:
        if not stat.S_ISREG(fst.st_mode):
            raise PermissionError(f"KSM config path must be a regular file: {self._path}")
        if os.name == "posix" and hasattr(os, "geteuid") and fst.st_uid != os.geteuid():
            raise PermissionError(
                f"KSM config file must be owned by the current user: {self._path}"
            )
        mode = stat.S_IMODE(fst.st_mode)
        if os.name == "posix" and (mode & 0o077) != 0:
            raise PermissionError(
                f"KSM config file permissions are too open ({oct(mode)}); "
                f"run chmod 0600 {self._path}"
            )

    def _read_private_bytes_windows(self, root: km_fs.WorkspaceRoot, leaf: str) -> bytes:
        import msvcrt  # type: ignore[import-not-found]  # noqa: PLC0415

        parent_handle = _win_ntfs.walk_dir_handle(
            root._pinned_win_handle(), (), create=False, label="ksm config"
        )
        try:
            fd = _win_ntfs.open_child_rw_fd(
                parent_handle,
                leaf,
                access="rb",
                create=False,
                truncate=False,
                reject_hardlinks=True,
                private=True,
                label="ksm config",
            )
        finally:
            _win_ntfs.close_handle(parent_handle)
        try:
            get_osfhandle = getattr(msvcrt, "get_osfhandle")  # noqa: B009
            os_handle = int(get_osfhandle(fd))
            _win_ntfs.verify_private_handle_dacl(
                os_handle,
                require_protected=True,
                label=f"ksm config ({leaf})",
            )
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                data = handle.read(_KSM_CONFIG_MAX_BYTES + 1)
            if len(data) > _KSM_CONFIG_MAX_BYTES:
                raise ValueError(
                    f"KSM config exceeds KSM_CONFIG_MAX_BYTES={_KSM_CONFIG_MAX_BYTES} bytes"
                )
            return data
        finally:
            if fd >= 0:
                os.close(fd)

    def _read_private_bytes(self) -> bytes:
        with self._open_parent_root() as root:
            leaf = self._path.name
            if _win_ntfs.is_available():
                return self._read_private_bytes_windows(root, leaf)
            try:
                data, fst = km_fs.read_bytes_with_stat(
                    root,
                    leaf,
                    max_bytes=_KSM_CONFIG_MAX_BYTES,
                    reject_hardlinks=True,
                    nonblock=True,
                    label="ksm config",
                    limit_name="KSM_CONFIG_MAX_BYTES",
                )
            except km_fs.MissingLeafError:
                raise FileNotFoundError(
                    errno.ENOENT, os.strerror(errno.ENOENT), self.default_config_file_location
                ) from None
            except ValueError as exc:
                msg = str(exc).lower()
                if "symlink" in msg or "junction" in msg:
                    raise PermissionError(f"{exc}; {_KSM_SYMLINK_MIGRATION_HINT}") from exc
                if "regular file" in msg:
                    raise PermissionError(str(exc)) from exc
                raise
            self._validate_posix_stat(fst)
            return data

    def create_config_file_if_missing(self) -> None:
        """Create an empty private config file if absent without following symlinks."""
        with self._open_parent_root() as root:
            leaf = self._path.name
            try:
                km_fs.assert_regular_or_missing_no_follow(root, leaf, label="ksm config")
            except ValueError as exc:
                raise PermissionError(str(exc)) from exc
            if _win_ntfs.is_available():
                if km_fs.exists(root, leaf):
                    return
                with km_fs.open_regular_rw_no_follow(
                    root,
                    leaf,
                    file_mode=0o600,
                    reject_hardlinks=True,
                    label="ksm config",
                ) as handle:
                    fst = os.fstat(handle.fileno())
                    if fst.st_size == 0:
                        handle.write(b"{}")
                        handle.flush()
                        os.fsync(handle.fileno())
                return
            try:
                km_fs.write_bytes_exclusive(
                    root,
                    leaf,
                    b"{}",
                    mode=0o600,
                    label="ksm config",
                )
            except FileExistsError:
                return

    def read_storage(self) -> dict[str, Any]:
        """Read and validate the private JSON config mapping."""
        self.create_config_file_if_missing()
        raw_bytes = self._read_private_bytes()
        try:
            config_data = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(
                f"{self.default_config_file_location} is not a utf-8 encoded file"
            ) from exc
        if config_data.strip() == "":
            empty: dict[str, Any] = {}
            self.save_storage(empty)
            return empty
        try:
            parsed = json.loads(config_data)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"{self.default_config_file_location} may contain JSON format problems "
                f"or is not utf-8 encoded: {exc}"
            ) from exc
        if not isinstance(parsed, dict):
            raise ValueError(f"{self.default_config_file_location} must contain a JSON object")
        return parsed

    def save_storage(self, updated_config: Mapping[str, Any]) -> None:
        """Atomically persist the config mapping with owner-only permissions / DACL."""
        if not isinstance(updated_config, Mapping):
            raise TypeError("KSM config must be a mapping")
        payload = json.dumps(dict(updated_config), indent=4, sort_keys=True).encode("utf-8")
        if len(payload) > _KSM_CONFIG_MAX_BYTES:
            raise ValueError(
                f"KSM config exceeds KSM_CONFIG_MAX_BYTES={_KSM_CONFIG_MAX_BYTES} bytes"
            )
        with self._open_parent_root() as root:
            leaf = self._path.name
            try:
                km_fs.assert_regular_or_missing_no_follow(root, leaf, label="ksm config")
            except ValueError as exc:
                raise PermissionError(str(exc)) from exc
            km_fs.write_bytes_atomic(
                root,
                leaf,
                payload,
                mode=0o600,
                label="ksm config",
            )

    def get(self, key: Any) -> Any:
        config = self.read_storage()
        return config.get(_key_name(key))

    def set(self, key: Any, value: Any) -> dict[str, Any]:
        config = self.read_storage()
        config[_key_name(key)] = value
        self.save_storage(config)
        return config

    def delete(self, key: Any) -> dict[str, Any]:
        config = self.read_storage()
        kv = _key_name(key)
        if kv in config:
            del config[kv]
        self.save_storage(config)
        return config

    def delete_all(self) -> dict[str, Any]:
        config = self.read_storage()
        config.clear()
        self.save_storage(config)
        return config

    def contains(self, key: Any) -> bool:
        config = self.read_storage()
        return _key_name(key) in config

    def is_empty(self) -> bool:
        config = self.read_storage()
        return not config


def _private_storage_cls() -> type[PrivateFileKeyValueStorage]:
    """Return ``PrivateFileKeyValueStorage``, subclassing SDK ``KeyValueStorage`` when present."""
    storage_mod: Any = sys.modules.get("keeper_secrets_manager_core.storage")
    if storage_mod is None:
        try:
            import keeper_secrets_manager_core.storage as imported_storage  # noqa: PLC0415
        except ImportError:
            return PrivateFileKeyValueStorage
        storage_mod = imported_storage
    base_cls = getattr(storage_mod, "KeyValueStorage", None)
    if not isinstance(base_cls, type) or issubclass(PrivateFileKeyValueStorage, base_cls):
        return PrivateFileKeyValueStorage
    bound = _BOUND_STORAGE_CLASSES.get(base_cls)
    if bound is None:

        class _BoundPrivateFileKeyValueStorage(PrivateFileKeyValueStorage, base_cls):  # type: ignore[valid-type,misc]
            pass

        bound = _BoundPrivateFileKeyValueStorage
        _BOUND_STORAGE_CLASSES[base_cls] = bound
    return bound


def _import_ksm_core() -> Any:
    """Import ``keeper_secrets_manager_core`` lazily.

    Raises :class:`CapabilityError` with a copy-pasteable next-action when
    the optional extra is missing - keeps the rest of the SDK importable
    without the heavy KSM dep.
    """
    try:
        import keeper_secrets_manager_core
    except ImportError as exc:
        raise CapabilityError(
            reason=f"keeper_secrets_manager_core is required for KSM-backed access: {exc}",
            next_action="uv pip install 'keeper-manifest[ksm]' (or pip install keeper-secrets-manager-core>=18)",
        ) from exc
    return keeper_secrets_manager_core, _private_storage_cls()


_OTPAUTH_URI = re.compile(r"^otpauth://", re.IGNORECASE)


def _coerce_totp_secret(value: str) -> str:
    """Return a base32 TOTP secret, parsing ``otpauth://`` URIs if needed.

    Pass-through behaviour is suppressed when
    ``KEEPER_MANIFEST_KSM_ALLOW_OTPAUTH_PASSTHROUGH`` is truthy - useful for
    callers that prefer to consume the URI shape directly (e.g. mobile
    enrolment flows).
    """
    if not isinstance(value, str) or not value:
        raise CapabilityError(
            reason="KSM TOTP field is empty",
            next_action="populate the record's oneTimeCode field with a TOTP URI or base32 secret",
        )
    if _is_truthy(os.environ.get(KSM_TOTP_ENV_PARSE_FALLBACK, "")):
        return value
    if not _OTPAUTH_URI.match(value):
        return value
    qs = parse_qs(urlparse(value).query)
    secrets = qs.get("secret") or []
    if not secrets:
        raise CapabilityError(
            reason="KSM TOTP otpauth:// URI has no `secret` query parameter",
            next_action="re-enrol the TOTP factor or store the base32 secret directly in the field",
        )
    return secrets[0]


def _is_truthy(s: str | None) -> bool:
    return (s or "").strip().lower() in {"1", "true", "yes", "on"}


def ksm_client_add_kwargs(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Return sanitized kwargs for ``KSMCommand.add_client`` from a plan payload.

    The Commander API names are historical (``first_access_expire_on``), while
    manifests/plans prefer explicit minute-based names. This helper keeps the
    conversion in one place and raises provider-grade errors for invalid values.
    """
    first_access = _positive_int(
        _first_present(
            payload,
            "first_access_expires_in_min",
            "first_access_expire_in_min",
            "first_access_expire_on",
        ),
        default=DEFAULT_CLIENT_FIRST_ACCESS_EXPIRES_IN_MIN,
        field="first_access_expires_in_min",
    )
    if first_access > 1440:
        raise CapabilityError(
            reason="KSM client first-access expiry cannot exceed 1440 minutes",
            next_action="set first_access_expires_in_min to a value from 1 to 1440",
        )

    return {
        "count": _positive_int(payload.get("count"), default=1, field="count"),
        "unlock_ip": _coerce_payload_bool(
            _first_present(payload, "unlock_ip", "unlockIp"),
            default=False,
        ),
        "first_access_expire_on": first_access,
        "access_expire_in_min": _optional_positive_int(
            _first_present(payload, "access_expires_in_min", "access_expire_in_min"),
            field="access_expires_in_min",
        ),
        "client_name": _optional_str(_first_present(payload, "client_name", "name")),
        "config_init": _optional_str(payload.get("config_init")),
        "client_type": _positive_int(payload.get("client_type"), default=1, field="client_type"),
    }


def ksm_client_token_summary(tokens: Any) -> dict[str, int | bool]:
    """Summarise Commander client-add output without returning token material."""
    if tokens is None:
        rows: list[Any] = []
    elif isinstance(tokens, Sequence) and not isinstance(tokens, str | bytes | bytearray):
        rows = list(tokens)
    else:
        rows = [tokens]

    one_time = 0
    configs = 0
    devices = 0
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        one_time += int(bool(row.get("oneTimeToken")))
        configs += int(bool(row.get("config")))
        devices += int(bool(row.get("deviceToken")))
    return {
        "tokens_created": len(rows),
        "one_time_tokens_redacted": one_time,
        "configs_redacted": configs,
        "device_tokens_redacted": devices,
        "redacted": bool(rows),
    }


def _first_present(payload: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in payload and payload[key] is not None:
            return payload[key]
    return None


def _positive_int(value: Any, *, default: int, field: str) -> int:
    if value is None or value == "":
        value = default
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise CapabilityError(
            reason=f"KSM client field {field!r} must be an integer",
            next_action=f"set {field} to a positive integer",
        ) from exc
    if parsed < 1:
        raise CapabilityError(
            reason=f"KSM client field {field!r} must be positive",
            next_action=f"set {field} to a positive integer",
        )
    return parsed


def _optional_positive_int(value: Any, *, field: str) -> int | None:
    if value is None or value == "":
        return None
    return _positive_int(value, default=1, field=field)


def _optional_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _coerce_payload_bool(value: Any, *, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return _is_truthy(value)
    return bool(value)


@dataclass(frozen=True)
class KsmLoginCreds:
    """Frozen credential bundle returned by :func:`load_keeper_login_from_ksm`.

    Mirrors the dict shape :class:`keeper_manifest.auth.LoginHelper` produces
    so the result can be unpacked directly into
    :meth:`keeper_manifest.auth.LoginHelper.keeper_login` callsites.
    """

    email: str
    password: str
    totp_secret: str
    config_path: str = ""
    server: str = ""

    def as_helper_dict(self) -> dict[str, str]:
        """Return the dict form expected by ``LoginHelper.load_keeper_creds``."""
        out = {
            "email": self.email,
            "password": self.password,
            "totp_secret": self.totp_secret,
            "config_path": self.config_path,
        }
        if self.server:
            out["server"] = self.server
        return out


class KsmSecretStore:
    """Lazily-initialised reader for a single KSM application config.

    The store is intentionally minimal - it does NOT cache decrypted
    values across instances and does NOT attempt to refresh on schedule.
    Callers that want long-lived caching wrap it; callers that want
    fresh reads construct a new store. This keeps the SDK from holding
    decrypted credentials in process memory longer than the caller's
    apply / plan loop.

    Example::

        store = KsmSecretStore()  # auto-discovers config
        password = store.field("<record-uid>", "password")

    Multi-app deployments::

        lab = KsmSecretStore(config_path="/path/to/lab/ksm-config.json")
        prod = KsmSecretStore(config_path="/path/to/prod/ksm-config.json")
    """

    def __init__(
        self,
        *,
        config_path: str | os.PathLike[str] | None = None,
        oidc_token: str | Callable[[], str] | None = None,
    ) -> None:
        self._explicit_config_path = config_path
        self._oidc_token = oidc_token
        self._client: Any | None = None
        self._resolved_config_path: Path | None = None

    @property
    def config_path(self) -> Path:
        """Resolved config path (lazy; raises until first access)."""
        if self._resolved_config_path is None:
            self._resolved_config_path = _resolve_config_path(self._explicit_config_path)
        return self._resolved_config_path

    def _known_config_secrets(self) -> set[str]:
        secrets = _ksm_known_secrets(self._resolved_config_path or self._explicit_config_path)
        secrets.update(ksm_oidc_env_secrets())
        return secrets

    def client(self) -> Any:
        """Return the cached :class:`SecretsManager` instance.

        Construction is deferred to first use so importing the SDK
        without setting up KSM does not crash.
        """
        if self._client is None:
            ksm_core, storage_cls = _import_ksm_core()
            cfg = self.config_path
            try:
                resolved_cfg = _resolve_trusted_ksm_config_alias(Path(cfg))
                self._client = build_ksm_client(
                    ksm_core,
                    storage_cls,
                    resolved_cfg,
                    oidc_token=self._oidc_token,
                )
            except CapabilityError:
                raise
            except Exception as exc:
                clean = redact_command_output(
                    None,
                    str(exc),
                    extra_secrets=self._known_config_secrets(),
                )
                msg_lower = str(exc).lower()
                if isinstance(exc, PermissionError) and (
                    "symlink" in msg_lower or "junction" in msg_lower
                ):
                    next_action = _KSM_SYMLINK_MIGRATION_HINT
                else:
                    next_action = "verify the KSM client configuration JSON and file permissions"
                raise CapabilityError(
                    reason=f"KSM client initialization failed: {type(exc).__name__}: {clean}",
                    next_action=next_action,
                ) from exc
        return self._client

    def get_record(self, uid: str) -> Any:
        """Return the raw KSM record object for ``uid``.

        Raises :class:`CapabilityError` (rather than ``LookupError``) so
        the SDK's CLI surface can map it to exit-code 5 with a concrete
        next-action - most "no record" errors are config-mismatch bugs
        the operator can fix in 30 seconds.
        """
        return self.get_records([uid])[uid]

    def get_records(self, uids: Sequence[str]) -> dict[str, Any]:
        """Fetch one bounded UID-keyed batch without retaining decrypted records."""
        requested = list(dict.fromkeys(uids))
        if len(requested) > 100_000 or any(not uid for uid in requested):
            raise CapabilityError(
                reason="KSM record batch exceeds the record budget or has an empty UID"
            )
        if not requested:
            return {}
        try:
            records = self.client().get_secrets(requested)
        except CapabilityError:
            raise
        except Exception as exc:
            clean = redact_command_output(
                None,
                str(exc),
                extra_secrets=self._known_config_secrets(),
            )
            raise CapabilityError(
                reason=f"KSM record fetch failed: {type(exc).__name__}: {clean}",
                next_action="check KSM config, network connectivity, and shared-folder permissions",
            ) from exc
        by_uid: dict[str, Any] = {}
        expected = set(requested)
        for record in records or []:
            identity = getattr(record, "uid", None)
            if not isinstance(identity, str) or identity not in expected:
                raise CapabilityError(reason="KSM response contains an unrequested record identity")
            if identity in by_uid:
                raise CapabilityError(reason="KSM response contains a duplicate record identity")
            by_uid[identity] = record
        if set(by_uid) != expected:
            raise CapabilityError(
                reason=(
                    "KSM response missing requested records "
                    "(wrong KSM application or no shared-folder grant)"
                ),
                next_action=(
                    "verify the KSM application has the record's shared folder, or "
                    "point KEEPER_MANIFEST_KSM_CONFIG at the application that does"
                ),
            )
        return by_uid

    def field(
        self,
        uid: str,
        field_type: str,
        *,
        label: str | None = None,
        single: bool = True,
    ) -> Any:
        """Return one field value from a record.

        ``field_type`` matches Keeper's typed-field names (``login``,
        ``password``, ``oneTimeCode``, ``url`` ...). When multiple
        fields share a type, pass ``label`` to disambiguate against
        either the typed or the custom block.
        """
        record = self.get_record(uid)
        return self._field_from_record(record, field_type, label=label, single=single)

    _field_implementation = field

    def _field_from_record(
        self, record: Any, field_type: str, *, label: str | None = None, single: bool = True
    ) -> Any:
        uid = record.uid
        try:
            if label is None:
                return record.field(field_type, single=single)
            for source in (record.dict.get("fields", []), record.dict.get("custom", [])):
                for entry in source or []:
                    if strict_field_name_matches(
                        entry.get("type"), field_type
                    ) and strict_field_name_matches(entry.get("label"), label):
                        values = entry.get("value") or []
                        return (values[0] if values else None) if single else values
        except CapabilityError:
            raise
        except Exception as exc:
            clean = redact_command_output(
                None,
                str(exc),
                extra_secrets=self._known_config_secrets(),
            )
            raise CapabilityError(
                reason=(
                    f"KSM field read failed for {uid[:6]}... ({field_type!r}): "
                    f"{type(exc).__name__}: {clean}"
                ),
                next_action="verify the KSM record schema and field type/label",
            ) from exc
        raise CapabilityError(
            reason=(f"KSM record {uid[:6]}... has no field type={field_type!r} label={label!r}"),
            next_action=(
                "verify the field exists on the record (Keeper Vault browser → record → fields), "
                "or drop the label to take the first matching typed field"
            ),
        )

    def describe(self, uid: str) -> dict[str, Any]:
        """Return shape-only metadata for a record (no values).

        Useful for audit logging or for wiring custom helpers to verify
        a record carries the expected fields before attempting a login.
        """
        record = self.get_record(uid)
        try:
            return {
                "uid_prefix": uid[:6] + "..." if len(uid) > 6 else uid,
                "title_prefix": (record.title or "")[:8] + "..." if record.title else "(no title)",
                "fields": [
                    {
                        "type": entry.get("type"),
                        "label": entry.get("label") or "",
                        "has_value": bool(entry.get("value")),
                    }
                    for entry in record.dict.get("fields", [])
                ],
                "custom": [
                    {
                        "type": entry.get("type"),
                        "label": entry.get("label") or "",
                        "has_value": bool(entry.get("value")),
                    }
                    for entry in record.dict.get("custom", [])
                ],
            }
        except CapabilityError:
            raise
        except Exception as exc:
            clean = redact_command_output(
                None,
                str(exc),
                extra_secrets=self._known_config_secrets(),
            )
            raise CapabilityError(
                reason=f"KSM record describe failed for {uid[:6]}...: {type(exc).__name__}: {clean}",
                next_action="verify the KSM record format and permissions",
            ) from exc


def load_keeper_login_from_ksm(
    record_uid: str,
    *,
    config_path: str | os.PathLike[str] | None = None,
    oidc_token: str | Callable[[], str] | None = None,
    login_field: str = "login",
    password_field: str = "password",
    totp_field: str = "oneTimeCode",
    server: str | None = None,
    config_path_for_login: str = "",
) -> KsmLoginCreds:
    """Read a Commander admin-login record from KSM.

    ``record_uid`` is the KSM record holding the typed fields
    ``login`` / ``password`` / ``oneTimeCode``. Field names may be
    overridden if the operator stores credentials under custom labels.

    The TOTP value is normalised to a base32 secret unless
    ``KEEPER_MANIFEST_KSM_ALLOW_OTPAUTH_PASSTHROUGH`` is truthy.

    ``config_path_for_login`` and ``server`` are passed through to the
    returned :class:`KsmLoginCreds` so callers can pre-populate the
    Commander config-load path / explicit server (the KSM record
    itself does not own those - they're per-machine).
    """
    store = KsmSecretStore(config_path=config_path, oidc_token=oidc_token)
    email = store.field(record_uid, login_field)
    password = store.field(record_uid, password_field)
    totp_raw = store.field(record_uid, totp_field)

    if not (email and password and totp_raw):
        raise CapabilityError(
            reason=(
                f"KSM record {record_uid[:6]}... missing one of "
                f"{login_field!r} / {password_field!r} / {totp_field!r}"
            ),
            next_action=(
                "populate the record's typed fields via Keeper Vault browser, or override "
                "field names via KEEPER_MANIFEST_KSM_LOGIN_FIELD / "
                "KEEPER_MANIFEST_KSM_PASSWORD_FIELD / KEEPER_MANIFEST_KSM_TOTP_FIELD"
            ),
        )

    return KsmLoginCreds(
        email=email,
        password=password,
        totp_secret=_coerce_totp_secret(totp_raw),
        config_path=config_path_for_login,
        server=server or "",
    )
