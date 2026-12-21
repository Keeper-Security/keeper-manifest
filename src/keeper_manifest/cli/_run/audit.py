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
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from keeper_manifest.core.redact import _redact_argv, redact_command_output
from keeper_manifest.core.url_guard import safe_urlopen, validate_outbound_url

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
    if not sink:
        try:
            _write(record, sink=None)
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
        _write(record, sink=sink)
    except Exception as exc:  # noqa: BLE001
        safe_sink = redact_command_output(None, sink, extra_secrets=secrets_tuple)
        safe_err = redact_command_output(None, str(exc), extra_secrets=secrets_tuple)
        raise AuditSinkError(
            f"explicit audit sink {safe_sink!r} failed: {safe_err}; "
            "child process not executed (fail-closed for compliance)"
        ) from None


def _write(record: dict[str, Any], *, sink: str | None) -> None:
    line = json.dumps(record, separators=(",", ":"))
    if not sink:
        sys.stderr.write(line + "\n")
        return

    if sink.startswith(("http://", "https://")) or (
        "://" in sink and not sink.startswith("file://")
    ):
        _http_post(sink, line)
        return

    # Treat as a file path - strip optional "file://" prefix
    path_str = sink.removeprefix("file://")
    dest = Path(path_str).expanduser()
    dest.parent.mkdir(parents=True, exist_ok=True)
    # Audit records can carry redacted-but-sensitive child argv, so create the sink
    # owner-only rather than at the ambient umask (commonly 0o644), and refuse to
    # follow a symlink planted at the operator-supplied sink path on a shared host.
    if not hasattr(os, "O_NOFOLLOW") and dest.is_symlink():
        raise ValueError("audit sink path must not be a symlink")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(dest, flags, 0o600)
    if hasattr(os, "fchmod"):
        os.fchmod(fd, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def _scrub_url_for_error(url: str) -> str:
    """Strip userinfo, query parameters, and fragment from a URL before erroring."""
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return "<invalid-url>"
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parsed.port}" if parsed.port else host
    if not parsed.scheme or not netloc:
        return redact_command_output(None, url, extra_secrets=())
    return urllib.parse.urlunparse((parsed.scheme, netloc, parsed.path, "", "", ""))


def _require_http_url(url: str) -> bool:
    """Validate *url* for outbound audit POST (HTTPS public endpoints only)."""
    validate_outbound_url(
        url,
        allow_http=False,
        allow_localhost=False,
        allow_private_targets=False,
        context="audit sink URL",
    )
    return False


def _http_post(url: str, body: str) -> None:
    is_loopback = _require_http_url(url)
    data = body.encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with safe_urlopen(req, timeout=5, allow_localhost=is_loopback) as resp:
            _ = resp.read()
    except urllib.error.URLError as exc:
        safe_url = _scrub_url_for_error(url)
        safe_exc = redact_command_output(None, str(exc), extra_secrets=())
        raise RuntimeError(f"audit HTTP POST to {safe_url} failed: {safe_exc}") from None
