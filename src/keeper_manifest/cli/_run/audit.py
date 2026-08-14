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
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from keeper_manifest.core.redact import _redact_argv


def build_audit_record(
    *,
    identity_id: str,
    manifest_sha256: str,
    bound_principal: str | None,
    scope_resolved: list[str],
    expires_at: str | None,
    child_argv: list[str],
) -> dict[str, Any]:
    """Return the pre-exec audit record with ``exit_code`` and ``duration_seconds`` as null.

    ``child_argv`` values following sensitive flags (``--password``, ``--token``,
    etc.) are replaced with ``<redacted>`` before the record is written.
    """
    return {
        "ts": datetime.now(UTC).isoformat(timespec="seconds"),
        "identity_id": identity_id,
        "manifest_sha256": manifest_sha256,
        "bound_principal": bound_principal,
        "scope_resolved": scope_resolved,
        "expires_at": expires_at,
        "child_argv": _redact_argv(child_argv),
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

    Behaviour:
        - **Default (no sink)**: write to stderr; failure is logged + swallowed
          (best-effort) so a TTY without write access never blocks the run.
        - **Explicit sink (file:// or http(s)://)**: write must succeed before
          the child process exec proceeds.  On failure, raise ``AuditSinkError``
          so the caller can abort the run with a non-zero exit and a precise
          error message.  This is the fail-closed contract for compliance.
    """
    if not sink:
        try:
            _write(record, sink=None)
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"[keeper-manifest run] audit write failed (best-effort): {exc}\n")
        return

    try:
        _write(record, sink=sink)
    except Exception as exc:  # noqa: BLE001
        raise AuditSinkError(
            f"explicit audit sink {sink!r} failed: {exc}; "
            "child process not executed (fail-closed for compliance)"
        ) from exc


def _write(record: dict[str, Any], *, sink: str | None) -> None:
    line = json.dumps(record, separators=(",", ":"))
    if not sink:
        sys.stderr.write(line + "\n")
        return

    if sink.startswith("http://") or sink.startswith("https://"):
        _http_post(sink, line)
        return

    # Treat as a file path - strip optional "file://" prefix
    path_str = sink.removeprefix("file://")
    dest = Path(path_str).expanduser()
    dest.parent.mkdir(parents=True, exist_ok=True)
    # Audit records can carry redacted-but-sensitive child argv, so create the sink
    # owner-only rather than at the ambient umask (commonly 0o644), and refuse to
    # follow a symlink planted at the operator-supplied sink path on a shared host.
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(dest, flags, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def _require_http_url(url: str) -> None:
    """Raise ValueError when *url* does not use an http/https scheme.

    URL is validated via _require_http_url before request - only http/https
    scheme allowed, preventing open-redirect to file:/ or custom schemes.
    """
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"audit sink URL must use http or https scheme, got {parsed.scheme!r}")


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
        with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310  # nosec B310 - URL validated via _require_http_url above
            _ = resp.read()
    except urllib.error.URLError as exc:
        raise RuntimeError(f"audit HTTP POST to {url} failed: {exc}") from exc
