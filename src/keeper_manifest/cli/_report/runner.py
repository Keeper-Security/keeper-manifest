"""Subprocess invocation of ``keeper`` in batch mode (shared by report verbs)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile

# Keep in sync with ``CommanderCliProvider`` session retry heuristics.
_SESSION_EXPIRED_CODE = "session_token_expired"
_KEEPER_REPORT_TIMEOUT_SECONDS = 60
_MAX_KEEPER_OUTPUT_BYTES = 5 * 1024 * 1024


def _run_bounded(
    cmd: list[str], *, timeout: int, env: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    """Run Commander with output spooled outside process memory."""
    with (
        tempfile.TemporaryFile(mode="w+b") as stdout_file,
        tempfile.TemporaryFile(mode="w+b") as stderr_file,
    ):
        result = subprocess.run(
            cmd,
            check=False,
            stdout=stdout_file,
            stderr=stderr_file,
            text=False,
            stdin=subprocess.DEVNULL,
            env=env,
            timeout=timeout,
        )
        if result.stdout is not None or result.stderr is not None:
            # Test doubles and compatible wrappers may return captured text
            # directly; retain that contract while bounding real subprocesses.
            stdout = (
                result.stdout.decode("utf-8", errors="replace")
                if isinstance(result.stdout, bytes)
                else (result.stdout or "")
            )
            stderr = (
                result.stderr.decode("utf-8", errors="replace")
                if isinstance(result.stderr, bytes)
                else (result.stderr or "")
            )
        else:
            stdout_file.seek(0)
            stderr_file.seek(0)
            stdout = stdout_file.read(_MAX_KEEPER_OUTPUT_BYTES + 1).decode(
                "utf-8", errors="replace"
            )
            stderr = stderr_file.read(_MAX_KEEPER_OUTPUT_BYTES + 1).decode(
                "utf-8", errors="replace"
            )
    return subprocess.CompletedProcess(
        result.args,
        result.returncode,
        stdout[:_MAX_KEEPER_OUTPUT_BYTES],
        stderr[:_MAX_KEEPER_OUTPUT_BYTES],
    )


def extract_json_array_stdout(stdout: str) -> str:
    """Return the first JSON array embedded in Commander stdout, if present."""
    text = (stdout or "").strip()
    if not text:
        return ""
    if text.startswith("[") and text.endswith("]"):
        return text
    decoder = json.JSONDecoder()
    for index, char in enumerate(text):
        if char != "[":
            continue
        try:
            parsed, end = decoder.raw_decode(text[index:])
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, list):
            return text[index : index + end].strip()
    return text


def _is_retryable_keeper_session_text(stdout: str | None, stderr: str | None) -> bool:
    text = f"{stdout or ''}\n{stderr or ''}".casefold()
    return _SESSION_EXPIRED_CODE in text or ("session token" in text and "expired" in text)


def run_keeper_batch(
    argv: list[str],
    *,
    keeper_bin: str | None,
    config_file: str | None,
    password: str | None,
) -> str:
    """Run ``keeper --batch-mode … argv``; return stdout (trimmed).

    Mirrors ``CommanderCliProvider._run_cmd``: ``--batch-mode``, optional
    ``--config``, ``KEEPER_PASSWORD`` in env, ``stdin=DEVNULL``, and up to
    **two** attempts when stderr/stdout indicates a refreshable session error.
    """
    from keeper_manifest.core.errors import CapabilityError

    bin_name = keeper_bin or os.environ.get("KEEPER_BIN", "keeper")
    if not shutil.which(bin_name):
        raise CapabilityError(
            reason=f"keeper CLI not found on PATH (looked up '{bin_name}')",
            next_action="install Keeper Commander or set KEEPER_BIN",
        )
    base = [bin_name, "--batch-mode"]
    cfg = config_file or os.environ.get("KEEPER_CONFIG")
    if cfg:
        base += ["--config", cfg]
    env = os.environ.copy()
    pwd = password or os.environ.get("KEEPER_PASSWORD")
    if pwd:
        env["KEEPER_PASSWORD"] = pwd
    result: subprocess.CompletedProcess[str] | None = None
    try:
        for attempt in range(2):
            result = _run_bounded(base + argv, timeout=_KEEPER_REPORT_TIMEOUT_SECONDS, env=env)
            if result.returncode == 0 or attempt == 1:
                break
            if not _is_retryable_keeper_session_text(result.stdout, result.stderr):
                break
    except subprocess.TimeoutExpired as exc:
        raise CapabilityError(
            reason=f"keeper {' '.join(argv)} timed out after {_KEEPER_REPORT_TIMEOUT_SECONDS}s",
            next_action="inspect Commander session health and retry the report",
        ) from exc
    assert result is not None
    if result.returncode != 0:
        raise CapabilityError(
            reason=f"keeper {' '.join(argv)} failed (rc={result.returncode})",
            context={
                "stdout": (result.stdout or "")[-6000:],
                "stderr": (result.stderr or "")[-4000:],
            },
            next_action="inspect Commander stderr; ensure session is logged in",
        )
    return (result.stdout or "").strip()


def run_keeper_passthrough(
    argv: list[str],
    *,
    keeper_bin: str | None,
    config_file: str | None,
    password: str | None,
) -> subprocess.CompletedProcess[str]:
    """Run ``keeper --batch-mode … argv`` and return Commander's raw exit result.

    Used by ``keeper-manifest run`` where non-zero Commander exits are intentional passthrough
    results, not SDK capability failures. Missing local Commander remains a
    capability error because there is no command to delegate to.
    """
    from keeper_manifest.core.errors import CapabilityError

    bin_name = keeper_bin or os.environ.get("KEEPER_BIN", "keeper")
    if not shutil.which(bin_name):
        raise CapabilityError(
            reason=f"keeper CLI not found on PATH (looked up '{bin_name}')",
            next_action="install Keeper Commander or set KEEPER_BIN",
        )
    base = [bin_name, "--batch-mode"]
    cfg = config_file or os.environ.get("KEEPER_CONFIG")
    if cfg:
        base += ["--config", cfg]
    env = os.environ.copy()
    pwd = password or os.environ.get("KEEPER_PASSWORD")
    if pwd:
        env["KEEPER_PASSWORD"] = pwd
    result: subprocess.CompletedProcess[str] | None = None
    try:
        for attempt in range(2):
            result = _run_bounded(base + argv, timeout=_KEEPER_REPORT_TIMEOUT_SECONDS, env=env)
            if result.returncode == 0 or attempt == 1:
                break
            if not _is_retryable_keeper_session_text(result.stdout, result.stderr):
                break
    except subprocess.TimeoutExpired as exc:
        raise CapabilityError(
            reason=f"keeper {' '.join(argv)} timed out after {_KEEPER_REPORT_TIMEOUT_SECONDS}s",
            next_action="inspect Commander session health and retry the report",
        ) from exc
    assert result is not None
    return result
