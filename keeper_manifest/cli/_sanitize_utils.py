"""Secret sanitization utilities extracted from _live/transcript for report use."""

from __future__ import annotations

import hashlib
import os
import re
from typing import Any

_UID_RE = re.compile(r"\b[A-Za-z0-9_-]{20,28}\b")
_SECRET_KEYS = {
    "password",
    "secret",
    "token",
    "key",
    "private_key",
    "access_key",
    "secret_key",
    "api_key",
    "auth_token",
    "bearer",
    "credential",
    "totp",
    "config",
}


def _fingerprint(value: str, prefix: str = "sha256") -> str:
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]
    return f"<{prefix}:{digest}>"


def secret_leak_check(text: str, *, env_keys: tuple[str, ...] = ()) -> list[str]:
    """Return list of leak warnings if `text` contains secret-like strings."""
    warnings: list[str] = []
    if "BEGIN PRIVATE KEY" in text or "BEGIN RSA PRIVATE KEY" in text:
        warnings.append("transcript contains a PEM private-key block")
    if "BEGIN ENCRYPTED PRIVATE KEY" in text:
        warnings.append("transcript contains an encrypted PEM block")
    for key in env_keys:
        val = os.environ.get(key)
        if not val or len(val) < 8:
            continue
        if val in text:
            warnings.append(f"transcript leaks raw value of env var {key!r}")
    if re.search(r"\b[A-Fa-f0-9]{40,64}\b", text):
        warnings.append("transcript contains a long hex run (possible raw key)")
    return warnings


def sanitize_secret_keys_only(value: Any) -> Any:
    """Redact _SECRET_KEYS dict entries recursively; leave other strings intact."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if k.lower() in _SECRET_KEYS:
                out[k] = "<redacted>"
                continue
            out[k] = sanitize_secret_keys_only(v)
        return out
    if isinstance(value, (list, tuple)):
        return [sanitize_secret_keys_only(v) for v in value]
    return value


def _sanitize_value(value: Any, key_path: tuple[str, ...] = ()) -> Any:
    """Recursively scrub value for leakable content."""
    base = sanitize_secret_keys_only(value)
    if isinstance(base, str):
        return _UID_RE.sub(lambda m: _fingerprint(m.group(0), "uid"), base)
    if isinstance(base, dict):

        def _fp_strings(v: Any) -> Any:
            if isinstance(v, str):
                return _UID_RE.sub(lambda m: _fingerprint(m.group(0), "uid"), v)
            if isinstance(v, dict):
                return {k2: _fp_strings(v2) for k2, v2 in v.items()}
            if isinstance(v, list):
                return [_fp_strings(x) for x in v]
            return v

        return _fp_strings(base)
    if isinstance(base, list):
        return [_sanitize_value(v, key_path) for v in base]
    return base
