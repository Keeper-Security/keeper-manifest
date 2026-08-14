"""Secret sanitization utilities shared by the report and live-transcript surfaces.

This module used to hold a *copy* of the sanitizers in
``keeper_manifest.cli._live.transcript``. The two copies drifted: hardening applied
to the transcript versions (widening the UID fingerprint window to 20-256 chars and
the leak-check from hex-only to any 40+ char high-entropy base64/mixed-case run) was
never mirrored here. Because ``cli/_report/common.py`` uses *this* module as the
fail-closed gate for every ``keeper-manifest report`` output, a base64 or mixed-case
token passed the report gate while the transcript gate caught it.

The canonical implementations now live in ``_live.transcript`` and are re-exported
here so the two surfaces cannot diverge again. ``_live.transcript`` deliberately has
no dependency on this module, so the import direction is safe.
"""

from __future__ import annotations

from keeper_manifest.cli._live.transcript import (
    _SECRET_ASSIGNMENT_RE,
    _SECRET_KEYS,
    _UID_RE,
    _fingerprint,
    _is_secret_key_name,
    _sanitize_text,
    _sanitize_value,
    sanitize_secret_keys_only,
    secret_leak_check,
)

__all__ = [
    "_SECRET_ASSIGNMENT_RE",
    "_SECRET_KEYS",
    "_UID_RE",
    "_fingerprint",
    "_is_secret_key_name",
    "_sanitize_text",
    "_sanitize_value",
    "sanitize_secret_keys_only",
    "secret_leak_check",
]
