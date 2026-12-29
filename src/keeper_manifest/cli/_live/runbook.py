"""Live smoke runbook - bootstrap → login → apply → diff → cleanup.

Bundles the live-tenant smoke loop so the parent doesn't have to
remember the order or the per-phase verification. Each phase yields a
:class:`Phase` that the caller appends to a :class:`Transcript`.

The functions here DO NOT read any secret material directly. Credentials
flow in via env vars (or a path to a KSM config file); on failure they
are NOT included in the error message - only the phase name + a
truncated stderr summary.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import stat
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from pathlib import Path

from keeper_manifest.core import path_guard
from keeper_manifest.core.boundaries import _win_ntfs
from keeper_manifest.core.boundaries import exec as km_exec
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.boundaries import untrusted_input as km_untrusted

from .transcript import Phase

DEFAULT_PHASES = ("bootstrap", "login", "apply", "diff", "cleanup")
_ALLOWED_PROVIDERS = frozenset({"mock", "commander", "service"})
_SAVED_PLAN_FILENAME = "prepared-plan.json"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class LiveSmokePlanError(ValueError):
    """Raised when a saved prepared plan artifact fails integrity verification."""


def _global_cli_args(
    *,
    provider: str | None = None,
    folder_uid: str | None = None,
    ksm_creds_record_uid: str | None = None,
) -> list[str]:
    """Build root-level CLI flags placed before the subcommand."""
    args: list[str] = []
    if provider is not None:
        if provider not in _ALLOWED_PROVIDERS:
            raise ValueError(f"unsupported provider: {provider!r}")
        args.extend(["--provider", provider])
    if folder_uid is not None:
        cleaned_folder = folder_uid.strip()
        if not cleaned_folder or "\x00" in cleaned_folder:
            raise ValueError("--folder-uid must not be blank")
        args.extend(["--folder-uid", cleaned_folder])
    if ksm_creds_record_uid is not None:
        cleaned_uid = ksm_creds_record_uid.strip()
        if not cleaned_uid or "\x00" in cleaned_uid:
            raise ValueError("--ksm-creds-record-uid must not be blank")
        args.extend(["--ksm-creds-record-uid", cleaned_uid])
    return args


def _win_fd_to_handle(fd: int) -> int:
    if sys.platform == "win32":
        import msvcrt  # type: ignore[import-not-found]  # noqa: PLC0415

        return int(msvcrt.get_osfhandle(fd))
    raise RuntimeError("Windows OS handle conversion is unavailable on this platform")


def _relative_plan_path(plan_path: Path, root: km_fs.TypedRoot) -> Path:
    """Return *plan_path* relative to *root* without following symlinks or junctions inside *root*."""
    if ".." in Path(plan_path).parts:
        raise LiveSmokePlanError(f"Prepared plan path must not contain '..': {plan_path}")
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
                    raise LiveSmokePlanError(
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
        raise LiveSmokePlanError(f"Prepared plan escapes root: {plan_path}")
    if not rel.parts or ".." in rel.parts:
        raise LiveSmokePlanError(f"Prepared plan path must name a file under root: {plan_path}")
    walk = matched_base
    for part in rel.parts:
        walk = walk / part
        if path_guard.is_symlink_or_junction(walk):
            raise LiveSmokePlanError(f"Prepared plan traverses a symlink or junction: {walk}")
    if path_guard.is_symlink_or_junction(cand_norm):
        raise LiveSmokePlanError(f"Prepared plan traverses a symlink or junction: {cand_norm}")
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
        raise LiveSmokePlanError(f"Prepared plan path must name a single file leaf: {leaf!r}")
    for segment in rel_parts:
        if (
            not segment
            or segment in {".", ".."}
            or "\x00" in segment
            or "/" in segment
            or "\\" in segment
        ):
            raise LiveSmokePlanError(f"Prepared plan directory segment is invalid: {segment!r}")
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
            raise LiveSmokePlanError(f"Prepared plan is not a regular file: {leaf}")
        if fst.st_nlink != 1:
            raise LiveSmokePlanError(f"Prepared plan refused hardlinked target: {leaf}")
        if fst.st_size > max_bytes:
            raise LiveSmokePlanError(f"Prepared plan exceeds MAX_READ_BYTES={max_bytes} bytes")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise LiveSmokePlanError(f"Prepared plan exceeds MAX_READ_BYTES={max_bytes} bytes")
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
    :class:`LiveSmokePlanError` when the artifact is not a regular non-symlink
    file, has hardlinks or overly broad permissions (POSIX mode or Windows
    protected NTFS DACL), contains invalid JSON, or disagrees with (or lacks)
    ``plan_sha256`` in ``plan --json --out`` stdout.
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
            if isinstance(exc, LiveSmokePlanError):
                raise
            raise LiveSmokePlanError(str(exc)) from exc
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
            raise LiveSmokePlanError(f"Prepared plan is not a regular file: {display_name}")
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise LiveSmokePlanError(
                f"Prepared plan owner mismatch (uid {st.st_uid}): {display_name}"
            )
        if (st.st_mode & 0o077) != 0:
            raise LiveSmokePlanError(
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
        raise LiveSmokePlanError(f"Prepared plan JSON invalid ({type(exc).__name__})") from exc
    if not isinstance(payload, dict):
        raise LiveSmokePlanError("Prepared plan JSON root must be an object")
    actual_sha256 = km_untrusted.compute_canonical_sha256(payload)
    if not _SHA256_HEX_RE.fullmatch(actual_sha256):
        raise LiveSmokePlanError("Computed prepared plan SHA-256 is not valid 64-hex")
    if not plan_stdout.strip():
        raise LiveSmokePlanError("plan --json --out stdout missing plan_sha256")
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
        raise LiveSmokePlanError(
            f"plan --json --out stdout invalid ({type(exc).__name__})"
        ) from exc
    if not isinstance(stdout_payload, dict) or "plan_sha256" not in stdout_payload:
        raise LiveSmokePlanError("plan --json --out stdout missing plan_sha256")
    reported_sha256 = stdout_payload["plan_sha256"]
    if (
        not isinstance(reported_sha256, str)
        or not _SHA256_HEX_RE.fullmatch(reported_sha256)
        or reported_sha256 != actual_sha256
    ):
        raise LiveSmokePlanError(
            "Prepared plan SHA-256 mismatch between artifact and plan JSON output"
        )
    return actual_sha256


def _km_exe() -> list[str]:
    from keeper_manifest.core.boundaries.exec import resolve_safe_keeper_executable

    try:
        return [resolve_safe_keeper_executable("keeper-manifest")]
    except (FileNotFoundError, ValueError):
        return [sys.executable, "-P", "-m", "keeper_manifest"]


def _run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 120,
) -> tuple[int, str, str]:
    """Run a subprocess; return (rc, stdout, stderr).

    Stderr is truncated to 2 KB so a verbose tool can't blow up the
    transcript. Stdout is returned in full because phases that want to
    parse it (e.g. plan/diff JSON output) need the whole thing.
    """
    resolved = km_exec.UserCommandExec.resolve_and_audit(cmd, cwd=cwd)
    with tempfile.TemporaryFile(mode="w+b") as out_f, tempfile.TemporaryFile(mode="w+b") as err_f:
        from keeper_manifest.core.child_cwd import child_env_for_private_cwd  # noqa: PLC0415

        proc = km_exec.UserCommandExec.run(
            resolved,
            env=child_env_for_private_cwd(env),
            stdout=out_f.fileno(),
            stderr=err_f.fileno(),
            timeout=timeout,
        )
        out_f.seek(0)
        err_f.seek(0)
        stdout = out_f.read().decode("utf-8", errors="replace")
        stderr = err_f.read().decode("utf-8", errors="replace")
    if len(stderr) > 2048:
        stderr = stderr[:2048] + "...<truncated>"
    return proc.returncode, stdout, stderr


def phase_bootstrap(
    *,
    ksm_record_uid: str,
    ksm_config_path: Path | None = None,
    workdir: Path,
    app_name: str | None = None,
    login_helper: str | None = None,
    provider: str | None = None,
    folder_uid: str | None = None,
    ksm_creds_record_uid: str | None = None,
) -> Phase:
    """Run `keeper-manifest bootstrap-ksm`. Records app UID fingerprint."""
    started = time.monotonic()
    global_args = _global_cli_args(
        provider=provider,
        folder_uid=folder_uid,
        ksm_creds_record_uid=ksm_creds_record_uid,
    )
    out = (ksm_config_path or (workdir / "ksm.config")).resolve()
    # Unique app name per workdir so parallel test tmp dirs never collide on KSM app title.
    name = (
        app_name
        or (
            "keeper-manifest-live-" + hashlib.sha256(str(workdir).encode("utf-8")).hexdigest()[:20]
        )[:64]
    )
    helper = login_helper or os.environ.get("KEEPER_LIVE_BOOTSTRAP_LOGIN_HELPER") or "commander"
    cmd = [
        *_km_exe(),
        *global_args,
        "bootstrap-ksm",
        "--app-name",
        name,
        "--admin-record-uid",
        ksm_record_uid,
        "--config-out",
        str(out),
        "--overwrite",
        "--login-helper",
        helper,
    ]
    rc, stdout, stderr = _run(cmd, cwd=workdir, timeout=300)
    elapsed = int((time.monotonic() - started) * 1000)
    phase = Phase(name="bootstrap", elapsed_ms=elapsed)
    if rc != 0:
        stdout_capped = stdout or ""
        if len(stdout_capped) > 2048:
            stdout_capped = stdout_capped[:2048] + "...<truncated>"
        phase.status = "failed"
        phase.error = (stderr or "") + stdout_capped
        return phase
    phase.status = "ok"
    phase.details = {"stdout_len": len(stdout)}
    return phase


def phase_login(
    *,
    helper_path: Path,
    workdir: Path,
    provider: str | None = None,
    folder_uid: str | None = None,
    ksm_creds_record_uid: str | None = None,
) -> Phase:
    """Verify the KSM-derived login helper resolves to a working session.

    Runs `keeper-manifest validate --online` against an empty manifest as a cheap
    "the session works" check - `validate --online` already exercises
    `pam config list` + `pam gateway list`.
    """
    started = time.monotonic()
    global_args = _global_cli_args(
        provider=provider,
        folder_uid=folder_uid,
        ksm_creds_record_uid=ksm_creds_record_uid,
    )
    rc, stdout, stderr = _run(
        [*_km_exe(), *global_args, "validate", "--online", str(workdir / "_smoke_empty.yml")],
        cwd=workdir,
    )
    elapsed = int((time.monotonic() - started) * 1000)
    phase = Phase(name="login", elapsed_ms=elapsed)
    # rc 0 (clean), 4 (conflict), 5 (capability) all mean "session worked".
    # rc 1 (generic) or 2 (schema) mean we couldn't even reach the tenant.
    if rc in (0, 4, 5):
        phase.status = "ok"
        phase.details = {"validate_rc": rc, "stdout_chars": len(stdout)}
    else:
        phase.status = "failed"
        phase.error = stderr
    return phase


def phase_apply(
    *,
    manifest_path: Path,
    workdir: Path,
    provider: str | None = None,
    folder_uid: str | None = None,
    ksm_creds_record_uid: str | None = None,
) -> Phase:
    """Run two-step `plan --json --out` + verified `apply --yes --plan --expected-plan-sha256`."""
    started = time.monotonic()
    global_args = _global_cli_args(
        provider=provider,
        folder_uid=folder_uid,
        ksm_creds_record_uid=ksm_creds_record_uid,
    )
    exe = _km_exe()
    with km_fs.private_temp_root(prefix="km-live-smoke-plan-") as plan_root:
        plan_path = plan_root.path / _SAVED_PLAN_FILENAME
        try:
            plan_rc, plan_stdout, plan_stderr = _run(
                [
                    *exe,
                    *global_args,
                    "plan",
                    "--json",
                    "--out",
                    str(plan_path),
                    str(manifest_path),
                ],
                cwd=workdir,
                timeout=300,
            )
            if plan_rc not in (0, 2):
                elapsed = int((time.monotonic() - started) * 1000)
                return Phase(
                    name="apply",
                    status="failed",
                    elapsed_ms=elapsed,
                    error=plan_stderr or f"plan --json --out failed (rc={plan_rc})",
                    details={"plan_rc": plan_rc, "plan_sha256_verified": False},
                )
            try:
                plan_sha256 = _read_verified_plan_sha256(plan_path, plan_stdout, root=plan_root)
            except (LiveSmokePlanError, OSError, ValueError) as exc:
                elapsed = int((time.monotonic() - started) * 1000)
                return Phase(
                    name="apply",
                    status="failed",
                    elapsed_ms=elapsed,
                    error=str(exc)[:2048],
                    details={"plan_rc": plan_rc, "plan_sha256_verified": False},
                )
            if plan_sha256 is None:
                elapsed = int((time.monotonic() - started) * 1000)
                return Phase(
                    name="apply",
                    status="failed",
                    elapsed_ms=elapsed,
                    error="plan --json --out did not produce a prepared plan artifact",
                    details={"plan_rc": plan_rc, "plan_sha256_verified": False},
                )
            rc, stdout, stderr = _run(
                [
                    *exe,
                    *global_args,
                    "apply",
                    "--yes",
                    "--plan",
                    str(plan_path),
                    "--expected-plan-sha256",
                    plan_sha256,
                    str(manifest_path),
                ],
                cwd=workdir,
                timeout=300,
            )
        finally:
            with contextlib.suppress(OSError, ValueError):
                km_fs.unlink_if_exists(plan_root, _SAVED_PLAN_FILENAME, label="prepared plan")
    elapsed = int((time.monotonic() - started) * 1000)
    phase = Phase(name="apply", elapsed_ms=elapsed)
    if rc == 0:
        phase.status = "ok"
        phase.details = {
            "stdout_chars": len(stdout),
            "plan_rc": plan_rc,
            "plan_sha256_verified": True,
        }
    else:
        phase.status = "failed"
        phase.error = stderr
        phase.details = {"plan_rc": plan_rc, "plan_sha256_verified": True}
    return phase


def phase_diff(
    *,
    manifest_path: Path,
    workdir: Path,
    provider: str | None = None,
    folder_uid: str | None = None,
    ksm_creds_record_uid: str | None = None,
) -> Phase:
    """Re-plan the same manifest. Clean re-plan == 0 changes."""
    started = time.monotonic()
    global_args = _global_cli_args(
        provider=provider,
        folder_uid=folder_uid,
        ksm_creds_record_uid=ksm_creds_record_uid,
    )
    rc, stdout, stderr = _run(
        [*_km_exe(), *global_args, "diff", str(manifest_path)],
        cwd=workdir,
    )
    elapsed = int((time.monotonic() - started) * 1000)
    phase = Phase(name="diff", elapsed_ms=elapsed)
    if rc == 0:
        phase.status = "ok"
        phase.details = {"clean_replan": True}
    elif rc == 2:
        phase.status = "failed"
        phase.error = "diff shows pending changes after apply (rc=2)"
        phase.details = {"clean_replan": False, "diff_chars": len(stdout)}
    else:
        phase.status = "failed"
        phase.error = stderr
    return phase


def phase_cleanup(*, cleanup_callable: Callable[[], None]) -> Phase:
    """Run the test-supplied cleanup function. Failure here is loud."""
    started = time.monotonic()
    phase = Phase(name="cleanup")
    try:
        cleanup_callable()
        phase.status = "ok"
    except Exception as exc:  # noqa: BLE001 - intentional broad catch: cleanup boundary records failure
        phase.status = "failed"
        phase.error = str(exc)[:500]
    phase.elapsed_ms = int((time.monotonic() - started) * 1000)
    return phase


def make_workdir_cleanup(workdir: Path, ksm_app_name: str) -> Callable[[], None]:
    """Return a cleanup callable that removes the local workdir artifacts.

    The KSM application created during bootstrap must be deleted manually
    via Keeper Admin Console or Commander (``ksm app delete <app_name>``).
    This callable logs the app name so the operator knows what to clean up.
    """
    from keeper_manifest.core.boundaries import fs as km_fs

    def _cleanup() -> None:
        import sys

        sys.stderr.write(
            f"[live-smoke] cleanup: KSM app '{ksm_app_name}' was created during "
            "bootstrap. Delete it via Keeper Admin Console or:\n"
            f"  keeper commander ksm app delete '{ksm_app_name}'\n"
        )
        if workdir.exists():
            km_fs.rmtree_no_follow(workdir, ignore_errors=True)
            sys.stderr.write(f"[live-smoke] cleanup: workdir {workdir} removed\n")

    return _cleanup


def iter_default_phases(
    *,
    ksm_record_uid: str,
    ksm_config_path: Path | None,
    manifest_path: Path,
    workdir: Path,
    cleanup_callable: Callable[[], None] | None = None,
    provider: str | None = None,
    folder_uid: str | None = None,
    ksm_creds_record_uid: str | None = None,
) -> Iterator[Phase]:
    """Yield phases in order; **always** run cleanup when a cleanup callable is supplied.

    Even when an early phase (bootstrap, login, apply) fails, any KSM
    application created by ``phase_bootstrap`` would otherwise leak.  This
    iterator therefore runs ``cleanup_callable`` (if supplied) in every
    early-exit branch, not just the success path.  Later phases that did
    not run are still yielded as ``skipped`` so the transcript shape is
    constant regardless of where the smoke loop stopped.

    The caller (CLI verb or pytest) is responsible for adding each
    yielded phase to the Transcript.
    """
    helper_path = workdir / "ksm.config"
    scope_kwargs = {
        "provider": provider,
        "folder_uid": folder_uid,
        "ksm_creds_record_uid": ksm_creds_record_uid,
    }

    def _cleanup_then_skip(remaining: tuple[str, ...]) -> Iterator[Phase]:
        """Run cleanup first (so created resources are removed) then yield
        skipped placeholders for the phases that never ran."""
        if cleanup_callable is not None:
            yield phase_cleanup(cleanup_callable=cleanup_callable)
        else:
            yield Phase(
                name="cleanup",
                status="skipped",
                details={"reason": "no cleanup_callable supplied"},
            )
        for name in remaining:
            if name == "cleanup":
                continue  # already yielded
            yield Phase(name=name, status="skipped")

    p = phase_bootstrap(
        ksm_record_uid=ksm_record_uid,
        ksm_config_path=ksm_config_path,
        workdir=workdir,
        **scope_kwargs,
    )
    yield p
    if p.status != "ok":
        yield from _cleanup_then_skip(("login", "apply", "diff"))
        return

    p = phase_login(helper_path=helper_path, workdir=workdir, **scope_kwargs)
    yield p
    if p.status != "ok":
        yield from _cleanup_then_skip(("apply", "diff"))
        return

    p = phase_apply(manifest_path=manifest_path, workdir=workdir, **scope_kwargs)
    yield p
    if p.status != "ok":
        yield from _cleanup_then_skip(("diff",))
        return

    p = phase_diff(manifest_path=manifest_path, workdir=workdir, **scope_kwargs)
    yield p

    if cleanup_callable is not None:
        yield phase_cleanup(cleanup_callable=cleanup_callable)
    else:
        yield Phase(
            name="cleanup",
            status="skipped",
            details={"reason": "no cleanup_callable supplied"},
        )
