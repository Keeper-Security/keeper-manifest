"""Audit record serialisation and sink write for `keeper-manifest run`.

The audit record is written **before** ``os.execvpe`` replaces the process.
Because exec replaces the process image, ``exit_code`` and
``duration_seconds`` are unavailable and are recorded as ``null``.  See
``docs/KEEPER_MANIFEST_RUN.md`` for the full design rationale.

Sink destinations
-----------------
- Default (no ``--audit-sink``): write one-line JSON to **stderr**.
- ``file://path`` or a plain filesystem path: append to that file.
- ``https?://...``: POST JSON body via ``urllib.request`` (stdlib only -
  no network dependency added).

Default stderr audit failure is best-effort. Explicit ``--audit-sink`` failure
is fail-closed and aborts before the child process runs.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from keeper_manifest.core.boundaries.net import (
    format_url_origin,
    safe_urlopen,
    validate_outbound_url,
)
from keeper_manifest.core.path_guard import (
    _SUPPORTS_DIR_FD as _SUPPORTS_DIR_FD,
)
from keeper_manifest.core.path_guard import (
    _has_control_chars,
)
from keeper_manifest.core.redact import (
    _redact_argv,
    redact_command_output,
    scrub_diagnostic_context,
)

PRE_EXEC_AUDIT_PHASE = "pre_exec_intent"


def _normalize_extra_secrets(extra_secrets: Iterable[str | None]) -> tuple[str, ...]:
    seen: dict[str, None] = {}
    for item in extra_secrets:
        if isinstance(item, str) and item:
            seen.setdefault(item, None)
    return tuple(seen)


def build_audit_record(
    *,
    identity_id: str,
    manifest_sha256: str,
    bound_principal: str | None,
    scope_resolved: list[str],
    expires_at: str | None,
    child_argv: list[str],
    extra_secrets: Iterable[str | None] = (),
) -> dict[str, Any]:
    """Return the pre-exec audit record with ``exit_code`` and ``duration_seconds`` as null.

    ``child_argv`` values following sensitive flags (``--password``, ``--token``,
    etc.) as well as any provenance-bounded ``extra_secrets`` (both high-entropy
    tokens and low-entropy passphrases) are replaced with ``<redacted>`` before
    the record is written, while preserving benign paths and metadata.
    """
    secrets_tuple = _normalize_extra_secrets(extra_secrets)
    redacted_argv = _redact_argv(child_argv)
    if secrets_tuple:
        redacted_argv = [
            redact_command_output(child_argv, arg, extra_secrets=secrets_tuple)
            for arg in redacted_argv
        ]

    return {
        "ts": datetime.now(UTC).isoformat(timespec="seconds"),
        "audit_phase": PRE_EXEC_AUDIT_PHASE,
        "identity_id": identity_id,
        "manifest_sha256": manifest_sha256,
        "bound_principal": bound_principal,
        "scope_resolved": list(scope_resolved),
        "expires_at": expires_at,
        "child_argv": redacted_argv,
        "exit_code": None,
        "duration_seconds": None,
    }


class AuditSinkError(RuntimeError):
    """Raised when an explicit audit sink fails to write the pre-exec record.

    Stderr-only writes (the implicit default) remain best-effort to preserve
    the legacy "audit failure never fails the run" guarantee for un-configured
    deployments. An explicit ``--audit-sink`` opt-in is treated as a hard
    operator commitment; failing to record the audit row before exec means
    the operator's compliance posture is broken, so the run is aborted.
    """


def write_audit_record(
    record: dict[str, Any],
    *,
    sink: str | None = None,
    extra_secrets: Iterable[str | None] = (),
) -> None:
    """Write ``record`` to the configured sink.

    Parameters
    ----------
    record:
        Dict from ``build_audit_record``.
    sink:
        Audit sink specification.  ``None`` or empty → stderr (best-effort
        write).  A URL (``http://`` / ``https://``) → HTTP POST. Anything
        else → file append.
    extra_secrets:
        Provenance-bounded secret values scrubbed from sink paths/URLs and
        error diagnostics on failure.

    Behaviour:
        - **Default (no sink)**: write to stderr; failure is logged + swallowed
          (best-effort) so a TTY without write access never blocks the run.
        - **Explicit sink (file:// or http(s)://)**: write must succeed before
          the child process exec proceeds.  On failure, raise ``AuditSinkError``
          so the caller can abort the run with a non-zero exit and a precise
          error message.  This is the fail-closed contract for compliance.
    """
    secrets_tuple = _normalize_extra_secrets(extra_secrets)
    safe_record = scrub_diagnostic_context(record, extra_secrets=secrets_tuple)
    if not sink:
        try:
            _write(safe_record, sink=None)
        except Exception as exc:  # noqa: BLE001
            safe_err = redact_command_output(None, str(exc), extra_secrets=secrets_tuple)
            try:
                sys.stderr.write(
                    f"[keeper-manifest run] audit write failed (best-effort): {safe_err}\n"
                )
            except Exception:  # noqa: BLE001
                pass
        return

    try:
        _write(safe_record, sink=sink)
    except Exception as exc:  # noqa: BLE001
        safe_sink = _safe_sink_for_error(sink, extra_secrets=secrets_tuple)
        safe_err = redact_command_output(
            None,
            str(exc),
            extra_secrets=(*secrets_tuple, sink),
        )
        raise AuditSinkError(
            f"explicit audit sink {safe_sink!r} failed: {safe_err}; "
            "child process not executed (fail-closed for compliance)"
        ) from None


def _is_remote_audit_sink(sink: str) -> bool:
    lowered = sink.strip().lower()
    return lowered.startswith(("http://", "https://")) or (
        "://" in lowered and not lowered.startswith("file://")
    )


def _safe_sink_for_error(sink: str, *, extra_secrets: tuple[str, ...]) -> str:
    if _is_remote_audit_sink(sink):
        return redact_command_output(
            None,
            _scrub_url_for_error(sink),
            extra_secrets=(*extra_secrets, sink),
        )
    return redact_command_output(None, sink, extra_secrets=extra_secrets)


def _normalize_windows_dev_null_candidate(raw_path: str) -> str:
    """Normalize Windows prefixes, drive letters, slashes, and '.' segments for /dev/null guard."""
    norm = raw_path.strip().replace("\\", "/")
    if norm.lower().startswith(("//?/", "//./")):
        rest = norm[4:]
        if len(rest) >= 2 and rest[0].isalpha() and rest[1] == ":":
            norm = rest
        else:
            norm = "/" + rest.lstrip("/")
    if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ":":
        norm = norm[2:]
    if norm.startswith("/"):
        parts = [part for part in norm.split("/") if part not in ("", ".")]
        norm = "/" + "/".join(parts)
    return norm.lower()


def _write(record: dict[str, Any], *, sink: str | None) -> None:
    line = json.dumps(record, separators=(",", ":"))
    if not sink:
        sys.stderr.write(line + "\n")
        return

    if _is_remote_audit_sink(sink):
        _http_post(sink, line)
        return

    # Treat as a file path - strip optional case-insensitive "file://" prefix
    cleaned_sink = sink.strip()
    path_str = cleaned_sink[7:] if cleaned_sink[:7].lower() == "file://" else sink
    if not path_str or not path_str.strip():
        raise ValueError("audit sink path must be non-empty")
    if _has_control_chars(path_str):
        raise ValueError("audit sink path contains control characters")
    if os.name == "nt":
        norm_posix = _normalize_windows_dev_null_candidate(path_str)
        if norm_posix == "/dev/null" or norm_posix.startswith("/dev/null/"):
            raise ValueError("audit sink path cannot use POSIX '/dev/null' on Windows")
    if path_str.endswith(("/", "\\")):
        raise ValueError("audit sink path must name a file, not a directory")
    dest = Path(path_str).expanduser()
    leaf = dest.name
    if not leaf or leaf in {".", ".."} or ".." in dest.parts:
        raise ValueError("audit sink path must name a regular file")

    # Audit records can carry redacted-but-sensitive child argv, so create the sink
    # owner-only rather than at the ambient umask (commonly 0o644), walk and pin every
    # parent directory without following symlinks, and refuse non-regular leaf targets.
    from keeper_manifest.core.boundaries import fs as km_fs  # noqa: PLC0415

    with km_fs.open_audit_sink_root(
        dest.parent,
        label="audit sink parent",
        supports_dir_fd=_SUPPORTS_DIR_FD,
    ) as parent_root:
        with km_fs.open_locked_binary(
            parent_root,
            leaf,
            mode="a+b",
            file_mode=0o600,
            label="audit sink",
        ) as fh:
            fh.write((line + "\n").encode("utf-8"))


def _scrub_url_for_error(url: str) -> str:
    """Return origin-only form (no userinfo, path, query, or fragment) before erroring."""
    return format_url_origin(url)


def _require_http_url(url: str) -> None:
    """Validate *url* for outbound audit POST (HTTPS public endpoints only)."""
    validate_outbound_url(
        url,
        allow_http=False,
        allow_localhost=False,
        allow_private_targets=False,
        context="audit sink URL",
    )


def _http_post(url: str, body: str) -> None:
    _require_http_url(url)
    data = body.encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with safe_urlopen(req, timeout=5, allow_http=False, allow_localhost=False) as resp:
            _ = resp.read()
    except urllib.error.URLError as exc:
        safe_url = _scrub_url_for_error(url)
        safe_exc = redact_command_output(None, str(exc), extra_secrets=(url,))
        raise RuntimeError(f"audit HTTP POST to {safe_url} failed: {safe_exc}") from None
