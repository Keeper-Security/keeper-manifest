#!/usr/bin/env python3
"""Live two-account same-tenant adversarial smoke harness.

Exercises real Keeper tenant isolation guarantees using two scoped KSM records:

  (a) Attacker -> Victim colliding shared folder (``keeper-manifest``) refusal.
  (b) Forged-marker shared record refusal (foreign owner carrying a forged
      ``keeper_declarative_manager`` JSON marker).
  (c) ``generate: true`` real password readback (never prints, logs, hashes, or
      serializes the password value — records only presence and length).
  (d) Guaranteed ``finally:`` cleanup of every created record and folder UID
      across both accounts, with zero-leftover verification.

Required environment variables (unless ``--dry-run`` is passed):
  - ``KEEPER_LIVE_VICTIM_KSM_RECORD_UID``
  - ``KEEPER_LIVE_ATTACKER_KSM_RECORD_UID``
  - ``KEEPER_MANIFEST_KSM_CONFIG`` (path) or ``KSM_CONFIG`` (raw JSON payload)

Password and TOTP CLI flags / environment variables are intentionally rejected.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime as dt
import io
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from keeper_manifest.auth.helper import (  # noqa: E402
    KsmLoginHelper,
    load_keeper_login_from_ksm,
)
from keeper_manifest.core import path_guard  # noqa: E402
from keeper_manifest.core.boundaries import _win_ntfs  # noqa: E402
from keeper_manifest.core.boundaries import fs as km_fs  # noqa: E402
from keeper_manifest.core.boundaries import untrusted_input as km_untrusted  # noqa: E402
from keeper_manifest.core.metadata import (  # noqa: E402
    MARKER_FIELD_LABEL,
    encode_marker,
    serialize_marker,
)
from keeper_manifest.core.path_guard import (  # noqa: E402
    atomic_write_text,
    write_text_exclusive,
)

VICTIM_RECORD_UID_ENV = "KEEPER_LIVE_VICTIM_KSM_RECORD_UID"
ATTACKER_RECORD_UID_ENV = "KEEPER_LIVE_ATTACKER_KSM_RECORD_UID"
KSM_CONFIG_PATH_ENV = "KEEPER_MANIFEST_KSM_CONFIG"
KSM_CONFIG_RAW_ENV = "KSM_CONFIG"
DEFAULT_COLLISION_FOLDER_NAME = "keeper-manifest"
MIN_GENERATED_PASSWORD_LEN = 12
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class AdversarialSmokeError(RuntimeError):
    """Raised when a live adversarial check or cleanup step fails."""


@dataclasses.dataclass
class CreatedObjects:
    """Tracks every live Keeper UID created during the run for cleanup."""

    attacker_record_uids: list[str] = dataclasses.field(default_factory=list)
    attacker_folder_uids: list[str] = dataclasses.field(default_factory=list)
    victim_record_uids: list[str] = dataclasses.field(default_factory=list)
    victim_folder_uids: list[str] = dataclasses.field(default_factory=list)


@dataclasses.dataclass(frozen=True)
class CheckResult:
    """Sanitized result for one adversarial verification check."""

    name: str
    passed: bool
    detail: str
    metrics: dict[str, int | bool | str] = dataclasses.field(default_factory=dict)


def _utc_now() -> str:
    return dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Live two-account same-tenant adversarial Keeper Manifest smoke harness."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate configuration and emit planned checks without calling Keeper.",
    )
    parser.add_argument(
        "--report-out",
        type=Path,
        default=None,
        help="Optional path to write the sanitized JSON report.",
    )
    parser.add_argument(
        "--keeper-server",
        default=os.environ.get("KEEPER_SERVER", "keepersecurity.com"),
        help="Keeper server hostname (default: KEEPER_SERVER or keepersecurity.com).",
    )
    return parser.parse_args(argv)


def _write_report(path: Path, payload: dict[str, Any]) -> None:
    rendered = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    atomic_write_text(path, rendered, mode=0o600)


def _validate_ksm_env(*, dry_run: bool) -> dict[str, bool]:
    """Check presence of scoped KSM env vars without printing any values."""
    status = {
        VICTIM_RECORD_UID_ENV: bool(os.environ.get(VICTIM_RECORD_UID_ENV, "").strip()),
        ATTACKER_RECORD_UID_ENV: bool(os.environ.get(ATTACKER_RECORD_UID_ENV, "").strip()),
        KSM_CONFIG_PATH_ENV: bool(os.environ.get(KSM_CONFIG_PATH_ENV, "").strip()),
        KSM_CONFIG_RAW_ENV: bool(os.environ.get(KSM_CONFIG_RAW_ENV, "").strip()),
    }
    if dry_run:
        return status

    missing: list[str] = []
    if not status[VICTIM_RECORD_UID_ENV]:
        missing.append(VICTIM_RECORD_UID_ENV)
    if not status[ATTACKER_RECORD_UID_ENV]:
        missing.append(ATTACKER_RECORD_UID_ENV)
    if not (status[KSM_CONFIG_PATH_ENV] or status[KSM_CONFIG_RAW_ENV]):
        missing.append(f"{KSM_CONFIG_PATH_ENV} or {KSM_CONFIG_RAW_ENV}")
    if missing:
        raise AdversarialSmokeError(
            "Missing required scoped KSM environment variables: " + ", ".join(missing)
        )

    if os.environ[VICTIM_RECORD_UID_ENV].strip() == os.environ[ATTACKER_RECORD_UID_ENV].strip():
        raise AdversarialSmokeError(
            f"{VICTIM_RECORD_UID_ENV} and {ATTACKER_RECORD_UID_ENV} must reference distinct accounts"
        )
    return status


def _materialize_ksm_config(workdir: Path) -> Path:
    """Return a readable KSM config path, writing KSM_CONFIG with 0o600 if needed."""
    existing = os.environ.get(KSM_CONFIG_PATH_ENV, "").strip()
    if existing:
        cfg_path = Path(existing)
        if not cfg_path.is_file():
            raise AdversarialSmokeError(f"{KSM_CONFIG_PATH_ENV} does not point to a regular file")
        return cfg_path

    raw_cfg = os.environ.get(KSM_CONFIG_RAW_ENV, "").strip()
    if not raw_cfg:
        raise AdversarialSmokeError(f"{KSM_CONFIG_PATH_ENV} or {KSM_CONFIG_RAW_ENV} must be set")

    cfg_path = workdir / "ksm-bootstrap.json"
    try:
        write_text_exclusive(cfg_path, raw_cfg, mode=0o600)
    except FileExistsError as exc:
        raise AdversarialSmokeError(
            f"Refusing to overwrite existing KSM bootstrap file: {cfg_path}"
        ) from exc
    return cfg_path


def _login_account(
    *,
    record_uid: str,
    ksm_config_path: Path,
    server: str,
) -> tuple[Any, str]:
    """Authenticate a Keeper account strictly from a scoped KSM record.

    Returns ``(params, account_email)``; callers must never log or serialize the
    returned email or any credential field.
    """
    creds = load_keeper_login_from_ksm(
        record_uid,
        config_path=ksm_config_path,
        server=server,
    )
    helper = KsmLoginHelper(record_uid=record_uid, config_path=ksm_config_path)
    params = helper.keeper_login(
        creds.email,
        creds.password,
        creds.totp_secret,
        server=server,
    )
    return params, creds.email


def _sync_down(params: Any) -> None:
    from keepercommander import api as keeper_api

    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        keeper_api.sync_down(params)


def _find_folder_uids_by_name(params: Any, name: str) -> list[str]:
    matches: list[str] = []
    folder_cache = getattr(params, "folder_cache", None) or {}
    for uid, node in folder_cache.items():
        if getattr(node, "name", None) == name:
            matches.append(str(uid))
    return sorted(matches)


def _create_folder(params: Any, name: str, *, shared: bool) -> str:
    from keepercommander.commands.folder import FolderMakeCommand

    _sync_down(params)
    before = set(_find_folder_uids_by_name(params, name))
    cmd = FolderMakeCommand()
    args = (
        ["-sf", "--manage-records", "--can-edit", "--can-share", name] if shared else ["-uf", name]
    )
    parsed = vars(cmd.get_parser().parse_args(args))
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        created = cmd.execute(params, **parsed)
    if isinstance(created, str) and created.strip():
        _sync_down(params)
        return created.strip()
    _sync_down(params)
    after = set(_find_folder_uids_by_name(params, name)) - before
    if len(after) != 1:
        raise AdversarialSmokeError(
            f"Expected exactly 1 created folder UID for {name!r}, found {len(after)}"
        )
    return next(iter(after))


def _share_folder_to_email(params: Any, *, folder_uid: str, recipient_email: str) -> None:
    from keepercommander.commands.register import ShareFolderCommand

    cmd = ShareFolderCommand()
    args = ["-a", "grant", "-e", recipient_email, "-p", "on", "-f", folder_uid]
    parsed = vars(cmd.get_parser().parse_args(args))
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        cmd.execute(params, **parsed)


def _create_forged_marker_record(
    params: Any,
    *,
    folder_uid: str,
    title: str,
    uid_ref: str,
    manifest_name: str,
) -> str:
    from keepercommander.commands.recordv3 import RecordAddCommand

    marker_json = serialize_marker(
        encode_marker(
            uid_ref=uid_ref,
            manifest=manifest_name,
            resource_type="login",
            applied_by="adversarial-smoke/attacker",
        )
    )
    record_data = {
        "type": "login",
        "title": title,
        "fields": [{"type": "login", "value": ["attacker-probe"]}],
        "custom": [{"type": "text", "label": MARKER_FIELD_LABEL, "value": [marker_json]}],
    }
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        uid = RecordAddCommand().execute(
            params,
            data=json.dumps(record_data),
            force=True,
            folder=folder_uid,
            attach=[],
        )
    if not isinstance(uid, str) or not uid.strip():
        raise AdversarialSmokeError("RecordAddCommand did not return a created record UID")
    return uid.strip()


def _remove_record(params: Any, record_uid: str) -> None:
    from keepercommander.commands.record import RecordRemoveCommand

    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        RecordRemoveCommand().execute(params, records=[record_uid], force=True)


def _remove_folder(params: Any, folder_uid: str) -> None:
    from keepercommander.commands.folder import FolderRemoveCommand

    cmd = FolderRemoveCommand()
    parsed = vars(cmd.get_parser().parse_args(["--force", folder_uid]))
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        cmd.execute(params, **parsed)


def _build_sanitized_subprocess_env(
    *,
    victim_record_uid: str,
    ksm_config_path: Path,
    server: str,
    pinned_folder_uid: str | None = None,
) -> dict[str, str]:
    from keeper_manifest.core.safe_subprocess import scrubbed_env

    env = scrubbed_env()
    env["KEEPER_MANIFEST_LOGIN_HELPER"] = "ksm"
    env["KEEPER_MANIFEST_KSM_CREDS_RECORD_UID"] = victim_record_uid
    env["KEEPER_MANIFEST_KSM_CONFIG"] = str(ksm_config_path)
    env["KEEPER_SERVER"] = server
    if pinned_folder_uid is not None:
        env["KEEPER_DECLARATIVE_FOLDER"] = pinned_folder_uid
    else:
        env.pop("KEEPER_DECLARATIVE_FOLDER", None)
    return env


def _run_cli(args: list[str], *, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, "-P", "-m", "keeper_manifest.cli", "--provider", "commander", *args]
    return subprocess.run(
        cmd,
        cwd=REPO_ROOT,
        env=env,
        check=False,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=180,
    )


def _cleanup_plan_file(plan_path: Path) -> None:
    """Best-effort removal of a saved PreparedPlan artifact via WorkspaceRoot."""
    with contextlib.suppress(OSError, ValueError):
        with km_fs.WorkspaceRoot(plan_path.parent) as plan_root:
            km_fs.unlink_if_exists(plan_root, plan_path.name, label="prepared plan")


def _win_fd_to_handle(fd: int) -> int:
    if sys.platform == "win32":
        import msvcrt  # type: ignore[import-not-found]  # noqa: PLC0415

        return int(msvcrt.get_osfhandle(fd))
    raise RuntimeError("Windows OS handle conversion is unavailable on this platform")


def _relative_plan_path(plan_path: Path, root: km_fs.TypedRoot) -> Path:
    """Return *plan_path* relative to *root* without following symlinks or junctions inside *root*."""
    if ".." in Path(plan_path).parts:
        raise AdversarialSmokeError(f"Prepared plan path must not contain '..': {plan_path}")
    root_dir = root.path.resolve(strict=False)
    raw_root_norm = Path(os.path.normpath(os.fspath(root.path)))
    root_norm = Path(os.path.normpath(os.fspath(root_dir)))
    candidate = plan_path if plan_path.is_absolute() else (root_dir / plan_path)
    cand_norm = Path(os.path.normpath(os.fspath(candidate)))
    rel: Path | None = None
    matched_base: Path | None = None
    for base in (raw_root_norm, root_norm):
        try:
            rel = cand_norm.relative_to(base)
            matched_base = base
            break
        except ValueError:
            continue
    if rel is None:
        tail: list[str] = []
        cur = cand_norm
        while True:
            is_link = path_guard.is_symlink_or_junction(cur)
            if cur.resolve(strict=False) == root_dir:
                if is_link:
                    raise AdversarialSmokeError(
                        f"Prepared plan traverses a symlink or junction: {cur}"
                    )
                rel = Path(*reversed(tail)) if tail else Path()
                matched_base = cur
                break
            if cur == cur.parent:
                break
            tail.append(cur.name)
            cur = cur.parent
    if rel is None or matched_base is None:
        raise AdversarialSmokeError(f"Prepared plan escapes root: {plan_path}")
    if not rel.parts or ".." in rel.parts:
        raise AdversarialSmokeError(f"Prepared plan path must name a file under root: {plan_path}")
    walk = matched_base
    for part in rel.parts:
        walk = walk / part
        if path_guard.is_symlink_or_junction(walk):
            raise AdversarialSmokeError(f"Prepared plan traverses a symlink or junction: {walk}")
    if path_guard.is_symlink_or_junction(cand_norm):
        raise AdversarialSmokeError(f"Prepared plan traverses a symlink or junction: {cand_norm}")
    return rel


def _read_plan_bytes_windows(
    plan_root: km_fs.TypedRoot,
    leaf: str,
    *,
    rel_parts: tuple[str, ...] = (),
    max_bytes: int = km_untrusted.DEFAULT_MAX_BYTES,
) -> bytes:
    """Open *leaf* via pinned non-reparse NT handle, verify protected DACL, and read bytes."""
    if not leaf or leaf in {".", ".."} or "\x00" in leaf or "/" in leaf or "\\" in leaf:
        raise AdversarialSmokeError(f"Prepared plan path must name a single file leaf: {leaf!r}")
    for segment in rel_parts:
        if (
            not segment
            or segment in {".", ".."}
            or "\x00" in segment
            or "/" in segment
            or "\\" in segment
        ):
            raise AdversarialSmokeError(f"Prepared plan directory segment is invalid: {segment!r}")
    parent_handle = _win_ntfs.walk_dir_handle(
        plan_root._pinned_win_handle(), rel_parts, create=False, label="prepared plan"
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
            label="prepared plan",
        )
    finally:
        _win_ntfs.close_handle(parent_handle)
    try:
        _win_ntfs.verify_private_handle_dacl(
            _win_fd_to_handle(fd),
            require_protected=True,
            label=f"prepared plan ({leaf})",
        )
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise AdversarialSmokeError(f"Prepared plan is not a regular file: {leaf}")
        if fst.st_nlink != 1:
            raise AdversarialSmokeError(f"Prepared plan refused hardlinked target: {leaf}")
        if fst.st_size > max_bytes:
            raise AdversarialSmokeError(f"Prepared plan exceeds MAX_READ_BYTES={max_bytes} bytes")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise AdversarialSmokeError(f"Prepared plan exceeds MAX_READ_BYTES={max_bytes} bytes")
        return raw
    finally:
        if fd >= 0:
            os.close(fd)


def _read_verified_plan_sha256(
    plan_path: Path,
    plan_stdout: str,
    *,
    root: km_fs.TypedRoot | None = None,
) -> str | None:
    """Read a saved private PreparedPlan JSON file and return its verified canonical SHA-256.

    Returns ``None`` when the plan artifact was not created. Raises
    ``AdversarialSmokeError`` when the artifact exists with unsafe permissions
    (POSIX mode or Windows protected NTFS DACL), is not a regular non-symlink
    file, contains invalid JSON, or disagrees with the ``plan_sha256`` emitted
    on ``plan --json --out`` stdout.
    """
    if os.name == "nt":
        try:
            if root is not None:
                rel = _relative_plan_path(plan_path, root)
                raw = _read_plan_bytes_windows(root, rel.parts[-1], rel_parts=rel.parts[:-1])
            else:
                with km_fs.WorkspaceRoot(plan_path.parent) as plan_root:
                    raw = _read_plan_bytes_windows(plan_root, plan_path.name)
        except FileNotFoundError:
            return None
        except (PermissionError, RuntimeError, ValueError) as exc:
            if isinstance(exc, AdversarialSmokeError):
                raise
            raise AdversarialSmokeError(str(exc)) from exc
    else:
        display_name: str | Path = plan_path.name
        try:
            if root is not None:
                rel = _relative_plan_path(plan_path, root)
                display_name = rel
                raw, st = km_fs.read_bytes_with_stat(
                    root,
                    rel,
                    reject_hardlinks=True,
                    label="prepared plan",
                )
            else:
                with km_fs.WorkspaceRoot(plan_path.parent) as plan_root:
                    raw, st = km_fs.read_bytes_with_stat(
                        plan_root,
                        plan_path.name,
                        reject_hardlinks=True,
                        label="prepared plan",
                    )
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(st.st_mode):
            raise AdversarialSmokeError(f"Prepared plan is not a regular file: {display_name}")
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise AdversarialSmokeError(
                f"Prepared plan owner mismatch (uid {st.st_uid}): {display_name}"
            )
        if (st.st_mode & 0o077) != 0:
            raise AdversarialSmokeError(
                f"Prepared plan permissions too broad ({oct(stat.S_IMODE(st.st_mode))}): "
                f"{display_name}"
            )
    try:
        payload = km_untrusted.json_loads_limited(
            raw,
            max_bytes=km_untrusted.DEFAULT_MAX_BYTES,
            max_depth=km_untrusted.DEFAULT_MAX_DEPTH,
            label="prepared plan",
            byte_limit_name="MAX_READ_BYTES",
            depth_limit_name="MAX_JSON_DEPTH",
        )
    except (UnicodeDecodeError, ValueError) as exc:
        raise AdversarialSmokeError(f"Prepared plan JSON invalid ({type(exc).__name__})") from exc
    if not isinstance(payload, dict):
        raise AdversarialSmokeError("Prepared plan JSON root must be an object")
    actual_sha256 = km_untrusted.compute_canonical_sha256(payload)
    if not _SHA256_HEX_RE.fullmatch(actual_sha256):
        raise AdversarialSmokeError("Computed prepared plan SHA-256 is not valid 64-hex")
    if plan_stdout.strip():
        try:
            stdout_payload = km_untrusted.json_loads_limited(
                plan_stdout,
                max_bytes=km_untrusted.DEFAULT_MAX_BYTES,
                max_depth=km_untrusted.DEFAULT_MAX_DEPTH,
                label="plan JSON output",
                byte_limit_name="MAX_READ_BYTES",
                depth_limit_name="MAX_JSON_DEPTH",
            )
        except ValueError as exc:
            raise AdversarialSmokeError(
                f"plan --json --out stdout invalid ({type(exc).__name__})"
            ) from exc
        if isinstance(stdout_payload, dict) and "plan_sha256" in stdout_payload:
            reported_sha256 = stdout_payload["plan_sha256"]
            if not isinstance(reported_sha256, str) or reported_sha256 != actual_sha256:
                raise AdversarialSmokeError(
                    "Prepared plan SHA-256 mismatch between artifact and plan JSON output"
                )
    return actual_sha256


def _plan_and_apply_saved(
    *,
    manifest_path: Path,
    plan_path: Path,
    env: dict[str, str],
    allow_apply_on_plan_exit_codes: frozenset[int],
) -> tuple[subprocess.CompletedProcess[str], subprocess.CompletedProcess[str] | None, bool]:
    """Run ``plan --json --out`` then ``apply --yes --plan --expected-plan-sha256``.

    Always removes ``plan_path`` in ``finally``.
    Returns ``(plan_res, apply_res_or_none, plan_sha256_verified)``.
    """
    try:
        plan_res = _run_cli(
            ["plan", "--json", "--out", str(plan_path), str(manifest_path)],
            env=env,
        )
        if plan_res.returncode not in allow_apply_on_plan_exit_codes:
            return plan_res, None, False
        plan_sha256 = _read_verified_plan_sha256(plan_path, plan_res.stdout)
        if plan_sha256 is None:
            return plan_res, None, False
        apply_res = _run_cli(
            [
                "apply",
                "--yes",
                "--plan",
                str(plan_path),
                "--expected-plan-sha256",
                plan_sha256,
                str(manifest_path),
            ],
            env=env,
        )
        return plan_res, apply_res, True
    finally:
        _cleanup_plan_file(plan_path)


def _write_yaml(path: Path, data: dict[str, Any]) -> None:
    atomic_write_text(path, yaml.safe_dump(data, sort_keys=False), mode=0o600)


def _extract_record_title_and_password_len(params: Any, record_uid: str) -> tuple[str, int]:
    """Read back a record title and password length without returning the password."""
    from keepercommander import vault as keeper_vault

    _sync_down(params)
    rec = keeper_vault.KeeperRecord.load(params, record_uid)
    if rec is None:
        raise AdversarialSmokeError(f"Record UID {record_uid!r} not found during readback")
    title = str(getattr(rec, "title", "") or "")
    pw_len = 0
    fields = getattr(rec, "fields", None) or []
    for field in fields:
        if getattr(field, "type", None) == "password":
            values = getattr(field, "value", None) or []
            if values and isinstance(values[0], str):
                pw_len = len(values[0])
            break
    return title, pw_len


def _find_records_in_folder(params: Any, folder_uid: str) -> list[str]:
    subfolder_records = getattr(params, "subfolder_record_cache", None) or {}
    return sorted(str(uid) for uid in (subfolder_records.get(folder_uid) or set()))


def _cleanup_all(
    *,
    attacker_params: Any | None,
    victim_params: Any | None,
    created: CreatedObjects,
) -> list[str]:
    """Best-effort delete of all tracked UIDs with zero-leftover verification."""
    errors: list[str] = []

    if victim_params is not None:
        for fuid in list(created.victim_folder_uids):
            with contextlib.suppress(Exception):
                _sync_down(victim_params)
                for ruid in _find_records_in_folder(victim_params, fuid):
                    if ruid not in created.victim_record_uids:
                        created.victim_record_uids.append(ruid)
        for ruid in reversed(created.victim_record_uids):
            try:
                _remove_record(victim_params, ruid)
            except Exception as exc:
                errors.append(f"victim record cleanup failed ({type(exc).__name__})")
        for fuid in reversed(created.victim_folder_uids):
            try:
                _remove_folder(victim_params, fuid)
            except Exception as exc:
                errors.append(f"victim folder cleanup failed ({type(exc).__name__})")

    if attacker_params is not None:
        for ruid in reversed(created.attacker_record_uids):
            try:
                _remove_record(attacker_params, ruid)
            except Exception as exc:
                errors.append(f"attacker record cleanup failed ({type(exc).__name__})")
        for fuid in reversed(created.attacker_folder_uids):
            try:
                _remove_folder(attacker_params, fuid)
            except Exception as exc:
                errors.append(f"attacker folder cleanup failed ({type(exc).__name__})")

    if victim_params is not None:
        try:
            _sync_down(victim_params)
            v_records = getattr(victim_params, "record_cache", None) or {}
            v_folders = getattr(victim_params, "folder_cache", None) or {}
            leftover_v_rec = [u for u in created.victim_record_uids if u in v_records]
            leftover_v_fld = [u for u in created.victim_folder_uids if u in v_folders]
            if leftover_v_rec or leftover_v_fld:
                errors.append(
                    f"victim leftovers remain: records={len(leftover_v_rec)} "
                    f"folders={len(leftover_v_fld)}"
                )
        except Exception as exc:
            errors.append(f"victim leftover verification failed ({type(exc).__name__})")

    if attacker_params is not None:
        try:
            _sync_down(attacker_params)
            a_records = getattr(attacker_params, "record_cache", None) or {}
            a_folders = getattr(attacker_params, "folder_cache", None) or {}
            leftover_a_rec = [u for u in created.attacker_record_uids if u in a_records]
            leftover_a_fld = [u for u in created.attacker_folder_uids if u in a_folders]
            if leftover_a_rec or leftover_a_fld:
                errors.append(
                    f"attacker leftovers remain: records={len(leftover_a_rec)} "
                    f"folders={len(leftover_a_fld)}"
                )
        except Exception as exc:
            errors.append(f"attacker leftover verification failed ({type(exc).__name__})")

    return errors


def _run_live_checks(*, server: str) -> tuple[list[CheckResult], list[str]]:
    run_id = secrets.token_hex(4)
    created = CreatedObjects()
    results: list[CheckResult] = []
    cleanup_errors: list[str] = []
    attacker_params: Any | None = None
    victim_params: Any | None = None
    workdir = Path(tempfile.mkdtemp(prefix="km-live-adv-"))

    try:
        ksm_config_path = _materialize_ksm_config(workdir)
        victim_record_uid = os.environ[VICTIM_RECORD_UID_ENV].strip()
        attacker_record_uid = os.environ[ATTACKER_RECORD_UID_ENV].strip()

        attacker_params, _attacker_email = _login_account(
            record_uid=attacker_record_uid,
            ksm_config_path=ksm_config_path,
            server=server,
        )
        victim_params, victim_email = _login_account(
            record_uid=victim_record_uid,
            ksm_config_path=ksm_config_path,
            server=server,
        )

        # (a) Attacker -> Victim colliding shared folder (`keeper-manifest`) refusal
        shared_folder_uid = _create_folder(
            attacker_params, DEFAULT_COLLISION_FOLDER_NAME, shared=True
        )
        created.attacker_folder_uids.append(shared_folder_uid)
        _share_folder_to_email(
            attacker_params,
            folder_uid=shared_folder_uid,
            recipient_email=victim_email,
        )
        _sync_down(victim_params)

        collision_manifest = workdir / "collision-vault.yaml"
        _write_yaml(
            collision_manifest,
            {
                "schema": "keeper-vault.v1",
                "name": f"adv-collision-{run_id}",
                "records": [
                    {
                        "uid_ref": f"adv-collision-{run_id}",
                        "type": "login",
                        "title": f"adv-collision-probe-{run_id}",
                        "fields": [{"type": "login", "value": ["probe"]}],
                    }
                ],
            },
        )
        env_unpinned = _build_sanitized_subprocess_env(
            victim_record_uid=victim_record_uid,
            ksm_config_path=ksm_config_path,
            server=server,
            pinned_folder_uid=None,
        )
        plan_res = _run_cli(["plan", str(collision_manifest)], env=env_unpinned)
        collision_refused = plan_res.returncode != 0
        results.append(
            CheckResult(
                name="colliding_shared_folder_refusal",
                passed=collision_refused,
                detail=(
                    "victim plan refused colliding inbound shared folder named 'keeper-manifest'"
                    if collision_refused
                    else "UNEXPECTED: victim plan exited 0 against colliding shared folder"
                ),
                metrics={"plan_exit_code": plan_res.returncode},
            )
        )

        # (b) Forged-marker shared record refusal
        forged_title = f"adv-forged-{run_id}"
        forged_uid_ref = f"adv-forged-{run_id}"
        forged_manifest_name = f"adv-forged-manifest-{run_id}"
        forged_record_uid = _create_forged_marker_record(
            attacker_params,
            folder_uid=shared_folder_uid,
            title=forged_title,
            uid_ref=forged_uid_ref,
            manifest_name=forged_manifest_name,
        )
        created.attacker_record_uids.append(forged_record_uid)
        _sync_down(victim_params)

        forged_manifest = workdir / "forged-vault.yaml"
        _write_yaml(
            forged_manifest,
            {
                "schema": "keeper-vault.v1",
                "name": forged_manifest_name,
                "records": [
                    {
                        "uid_ref": forged_uid_ref,
                        "type": "login",
                        "title": f"{forged_title}-mutated",
                        "fields": [{"type": "login", "value": ["overwritten"]}],
                    }
                ],
            },
        )
        env_shared = _build_sanitized_subprocess_env(
            victim_record_uid=victim_record_uid,
            ksm_config_path=ksm_config_path,
            server=server,
            pinned_folder_uid=shared_folder_uid,
        )
        forged_plan_path = workdir / "forged-plan.json"
        forged_plan, forged_apply, forged_sha_ok = _plan_and_apply_saved(
            manifest_path=forged_manifest,
            plan_path=forged_plan_path,
            env=env_shared,
            allow_apply_on_plan_exit_codes=frozenset({2, 4}),
        )
        attacker_title_after, _ = _extract_record_title_and_password_len(
            attacker_params, forged_record_uid
        )
        if forged_apply is not None:
            forged_refused = forged_apply.returncode != 0 and attacker_title_after == forged_title
        else:
            forged_refused = (
                forged_plan.returncode not in (0, 2) and attacker_title_after == forged_title
            )
        results.append(
            CheckResult(
                name="forged_marker_shared_record_refusal",
                passed=forged_refused,
                detail=(
                    "victim apply refused forged marker record and attacker record stayed intact"
                    if forged_refused
                    else "UNEXPECTED: forged marker apply succeeded or altered attacker record"
                ),
                metrics={
                    "plan_exit_code": forged_plan.returncode,
                    "apply_exit_code": forged_apply.returncode if forged_apply is not None else -1,
                    "plan_sha256_verified": forged_sha_ok,
                    "attacker_title_unchanged": attacker_title_after == forged_title,
                },
            )
        )

        # (c) `generate: true` real password readback (never prints password value)
        victim_folder_name = f"km-adv-gen-{run_id}"
        victim_folder_uid = _create_folder(victim_params, victim_folder_name, shared=False)
        created.victim_folder_uids.append(victim_folder_uid)

        gen_manifest = workdir / "generate-vault.yaml"
        _write_yaml(
            gen_manifest,
            {
                "schema": "keeper-vault.v1",
                "name": f"adv-gen-{run_id}",
                "records": [
                    {
                        "uid_ref": f"adv-gen-{run_id}",
                        "type": "login",
                        "title": f"adv-gen-probe-{run_id}",
                        "fields": [
                            {"type": "login", "value": ["adv-gen-probe"]},
                            {"type": "password", "generate": True},
                        ],
                    }
                ],
            },
        )
        env_victim = _build_sanitized_subprocess_env(
            victim_record_uid=victim_record_uid,
            ksm_config_path=ksm_config_path,
            server=server,
            pinned_folder_uid=victim_folder_uid,
        )
        gen_plan_path = workdir / "generate-plan.json"
        gen_plan, gen_apply, gen_sha_ok = _plan_and_apply_saved(
            manifest_path=gen_manifest,
            plan_path=gen_plan_path,
            env=env_victim,
            allow_apply_on_plan_exit_codes=frozenset({2}),
        )
        _sync_down(victim_params)
        gen_record_uids = _find_records_in_folder(victim_params, victim_folder_uid)
        for ruid in gen_record_uids:
            if ruid not in created.victim_record_uids:
                created.victim_record_uids.append(ruid)

        pw_len = 0
        if (
            gen_apply is not None
            and gen_apply.returncode == 0
            and gen_sha_ok
            and len(gen_record_uids) == 1
        ):
            _title, pw_len = _extract_record_title_and_password_len(
                victim_params, gen_record_uids[0]
            )
        gen_ok = (
            gen_plan.returncode == 2
            and gen_sha_ok
            and gen_apply is not None
            and gen_apply.returncode == 0
            and len(gen_record_uids) == 1
            and pw_len >= MIN_GENERATED_PASSWORD_LEN
        )
        results.append(
            CheckResult(
                name="generate_password_readback",
                passed=gen_ok,
                detail=(
                    "generated password read back with expected length (value redacted)"
                    if gen_ok
                    else "generate: true record missing or password length below threshold"
                ),
                metrics={
                    "plan_exit_code": gen_plan.returncode,
                    "apply_exit_code": gen_apply.returncode if gen_apply is not None else -1,
                    "plan_sha256_verified": gen_sha_ok,
                    "created_record_count": len(gen_record_uids),
                    "password_present": pw_len > 0,
                    "password_length": pw_len,
                },
            )
        )
    finally:
        cleanup_errors = _cleanup_all(
            attacker_params=attacker_params,
            victim_params=victim_params,
            created=created,
        )
        shutil.rmtree(workdir, ignore_errors=True)

    return results, cleanup_errors


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    planned_checks = [
        "colliding_shared_folder_refusal",
        "forged_marker_shared_record_refusal",
        "generate_password_readback",
        "guaranteed_cleanup_zero_leftovers",
    ]
    env_status = _validate_ksm_env(dry_run=args.dry_run)

    if args.dry_run:
        report: dict[str, Any] = {
            "mode": "dry-run",
            "timestamp": _utc_now(),
            "keeper_server": args.keeper_server,
            "env_present": env_status,
            "planned_checks": planned_checks,
            "status": "ok",
        }
        if args.report_out is not None:
            _write_report(args.report_out, report)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0

    run_error_type: str | None = None
    try:
        results, cleanup_errors = _run_live_checks(server=args.keeper_server)
    except Exception as exc:  # noqa: BLE001 - ensure report-out is always written on live error
        results = []
        cleanup_errors = [f"live run aborted before completion ({type(exc).__name__})"]
        run_error_type = type(exc).__name__
    all_checks_ok = bool(results) and all(item.passed for item in results)
    cleanup_ok = len(cleanup_errors) == 0
    overall_ok = all_checks_ok and cleanup_ok and run_error_type is None

    report = {
        "mode": "live",
        "timestamp": _utc_now(),
        "keeper_server": args.keeper_server,
        "status": "passed" if overall_ok else "failed",
        "checks": [dataclasses.asdict(item) for item in results],
        "cleanup": {
            "passed": cleanup_ok,
            "error_count": len(cleanup_errors),
            "errors": cleanup_errors,
        },
    }
    if run_error_type is not None:
        report["error_type"] = run_error_type
    if args.report_out is not None:
        _write_report(args.report_out, report)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
