"""
External Secrets Operator (ESO) webhook bridge for Keeper Manifest.

Exposes an HTTP endpoint that ESO's Webhook provider calls to resolve
Keeper Manifest uid_refs to Keeper secret values.

Fetch backends (auto-detected): prefer KSM Python SDK when ``KSM_CONFIG_FILE`` or
``KEEPER_CREDENTIAL`` is set; otherwise fall back to Commander ``keeper get``.

Run: python3 -m keeper_manifest.integrations.eso_bridge
Env (KSM): KSM_CONFIG_FILE or KEEPER_CREDENTIAL
Env (Commander fallback): KEEPER_EMAIL, KEEPER_PASSWORD, KEEPER_TOTP_SECRET
Env (server): ESO_BRIDGE_PORT (default 8080)
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any
from urllib.parse import unquote, urlparse

from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    json_loads_limited,
    positive_int_env,
)

logger = logging.getLogger(__name__)


def _sanitize_log(value: object, max_len: int = 200) -> str:
    """Strip control characters and truncate user-controlled values before logging/reflecting."""
    raw = str(value)[:max_len].replace("\n", "\\n").replace("\r", "\\r")
    return "".join(ch if (32 <= ord(ch) < 127 or ord(ch) > 159) else "?" for ch in raw)


_COMMANDER_TIMEOUT_SECONDS = 60
_MAX_SEGMENT_LENGTH = 256
_TOKEN_ENV = "ESO_BRIDGE_TOKEN"  # nosec B105 - env var *name*, not a credential value
# Minimum shared-secret length. 32 chars is `secrets.token_urlsafe(24)`-sized.
_MIN_TOKEN_LENGTH = 32
DEFAULT_RECORD_JSON_BYTES = 1_048_576
DEFAULT_RECORD_JSON_DEPTH = 32


def _validate_eso_segment(value: object, *, label: str) -> str | None:
    """Return an error reason if *value* is not a safe ESO path segment, else None."""
    if not isinstance(value, str) or not value.strip():
        return f"invalid {label}: must be a non-empty string"
    if len(value) > _MAX_SEGMENT_LENGTH:
        return f"invalid {label}: exceeds maximum length of {_MAX_SEGMENT_LENGTH}"
    if value.startswith("-"):
        return f"invalid {label}: must not start with '-'"
    if (
        any(
            ord(ch) < 32
            or ord(ch) == 127
            or ch in {"\u0085", "\u2028", "\u2029", "/", "\\"}
            for ch in value
        )
        or value in {".", ".."}
    ):
        return f"invalid {label}: contains forbidden characters"
    return None


def _max_record_json_bytes() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_ESO_BRIDGE_MAX_RECORD_JSON_BYTES", DEFAULT_RECORD_JSON_BYTES
    )


def _max_record_json_depth() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_ESO_BRIDGE_MAX_RECORD_JSON_DEPTH", DEFAULT_RECORD_JSON_DEPTH
    )


def _load_record_json(raw: str | bytes | bytearray, *, label: str) -> Any:
    return json_loads_limited(
        raw,
        max_bytes=_max_record_json_bytes(),
        max_depth=_max_record_json_depth(),
        label=label,
        byte_limit_name="KEEPER_MANIFEST_ESO_BRIDGE_MAX_RECORD_JSON_BYTES",
        depth_limit_name="KEEPER_MANIFEST_ESO_BRIDGE_MAX_RECORD_JSON_DEPTH",
    )


def _detect_fetch_mode() -> str:
    """Detect which fetch backend is available. Returns 'ksm' or 'commander'."""
    if os.environ.get("KSM_CONFIG_FILE") or os.environ.get("KEEPER_CREDENTIAL"):
        return "ksm"
    return "commander"


def _resolve_via_ksm(uid_ref: str) -> dict[str, str] | None:
    """
    Fetch a Keeper record via KSM Python SDK.
    uid_ref must be a Keeper record UID (22 chars) for KSM path.
    """
    try:
        from keeper_secrets_manager_core import SecretsManager
        from keeper_secrets_manager_core.storage import FileKeyValueStorage
    except ImportError:
        logger.warning("keeper_secrets_manager_core not installed - cannot use KSM path")
        return None

    config_file = os.environ.get("KSM_CONFIG_FILE", "")
    credential = os.environ.get("KEEPER_CREDENTIAL", "")

    try:
        if config_file:
            sm = SecretsManager(config=FileKeyValueStorage(config_file))
        elif credential:
            sm = SecretsManager(token=credential)
        else:
            return None

        secrets = sm.get_secrets([uid_ref])
        if not secrets:
            return None
        record = secrets[0]
        fields: dict[str, str] = {}
        # Parse raw JSON - KSM SDK <17.3 lacks .fields attribute
        raw = (
            _load_record_json(record.raw_json, label="KSM record raw_json")
            if hasattr(record, "raw_json") and record.raw_json
            else {}
        )
        for fld in raw.get("fields", []) + raw.get("custom", []):
            label = (fld.get("label") or fld.get("type") or "unknown").lower()
            value = fld.get("value", [])
            if isinstance(value, list):
                value = value[0] if value else ""
            if isinstance(value, str):
                fields[label] = value
        return fields if fields else None
    except Exception as exc:  # noqa: BLE001
        logger.warning("KSM fetch failed for '%s': %s", _sanitize_log(uid_ref), _sanitize_log(exc))
        return None


def _resolve_via_commander(uid_ref: str) -> dict[str, str] | None:
    """Fetch a Keeper record via Commander CLI subprocess."""
    if _validate_eso_segment(uid_ref, label="uid_ref") is not None:
        logger.warning("Refusing invalid uid_ref for Commander get: '%s'", _sanitize_log(uid_ref))
        return None
    env = os.environ.copy()
    try:
        result = subprocess.run(
            ["keeper", "get", "--format", "json", "--", uid_ref],
            capture_output=True,
            text=True,
            env=env,
            timeout=_COMMANDER_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        logger.warning(
            "keeper get timed out for '%s' after %ss",
            _sanitize_log(uid_ref),
            _COMMANDER_TIMEOUT_SECONDS,
        )
        return None
    if result.returncode != 0:
        logger.warning(
            "keeper get failed for '%s': %s",
            _sanitize_log(uid_ref),
            _sanitize_log(result.stderr[:100]),
        )
        return None
    try:
        data = _load_record_json(result.stdout, label="Commander record JSON")
        fields: dict[str, str] = {}
        for field in data.get("fields", []):
            label = field.get("label", field.get("type", "unknown")).lower()
            value = field.get("value", [""])[0] if field.get("value") else ""
            if isinstance(value, str):
                fields[label] = value
        return fields
    except (json.JSONDecodeError, KeyError, ResourceLimitError):
        return None


def _resolve_uid_ref(uid_ref: str) -> dict[str, str] | None:
    """
    Resolve a uid_ref (Keeper record UID or title) to a field map.
    Auto-detects KSM or Commander based on available env vars.
    KSM: set KSM_CONFIG_FILE or KEEPER_CREDENTIAL.
    Commander: set KEEPER_EMAIL + KEEPER_PASSWORD + KEEPER_TOTP_SECRET.
    """
    if _validate_eso_segment(uid_ref, label="uid_ref") is not None:
        logger.warning("Refusing invalid uid_ref: '%s'", _sanitize_log(uid_ref))
        return None
    mode = _detect_fetch_mode()
    logger.debug("ESO bridge fetch mode: %s", mode)
    if mode == "ksm":
        result = _resolve_via_ksm(uid_ref)
        if result is not None:
            return result
        if os.environ.get("ESO_BRIDGE_ALLOW_COMMANDER_FALLBACK") != "1":
            logger.warning(
                "KSM fetch failed for '%s'; refusing ambient Commander fallback",
                _sanitize_log(uid_ref),
            )
            return None
        logger.warning(
            "KSM fetch failed, using explicitly opted-in Commander fallback for '%s'",
            _sanitize_log(uid_ref),
        )
    return _resolve_via_commander(uid_ref)


class _EsoBridgeHandler(BaseHTTPRequestHandler):
    bridge_token: str = ""

    def log_message(self, fmt: str, *args: object) -> None:
        logger.debug(fmt, *args)

    def do_GET(self) -> None:
        supplied = self.headers.get("Authorization", "")
        expected = f"Bearer {self.bridge_token}"
        if not self.bridge_token or not hmac.compare_digest(supplied, expected):
            # Log at WARNING with the peer address: this endpoint serves Keeper
            # secret material, so repeated auth failures are exactly the signal an
            # operator needs. They were previously invisible (log_message -> debug).
            logger.warning(
                "ESO bridge rejected unauthenticated request from %s for %s",
                (getattr(self, "client_address", None) or ("unknown",))[0],
                _sanitize_log(self.path),
            )
            self._respond(401, {"error": "bridge authentication required"})
            return
        parsed = urlparse(self.path)
        raw_parts = parsed.path.lstrip("/").split("/")

        # Expected: /secrets/<uid_ref> or /secrets/<uid_ref>/<field>
        if not raw_parts or raw_parts[0] != "secrets":
            self._respond(404, {"error": "path must be /secrets/<uid_ref>"})
            return

        if len(raw_parts) not in (2, 3):
            self._respond(
                400,
                {"error": "invalid path: expected /secrets/<uid_ref> or /secrets/<uid_ref>/<field>"},
            )
            return

        uid_ref = unquote(raw_parts[1])
        uid_error = _validate_eso_segment(uid_ref, label="uid_ref")
        if uid_error is not None:
            self._respond(400, {"error": uid_error})
            return

        explicit_field = len(raw_parts) == 3
        raw_field = unquote(raw_parts[2]) if explicit_field else "password"
        if explicit_field:
            field_error = _validate_eso_segment(raw_field, label="field")
            if field_error is not None:
                self._respond(400, {"error": field_error})
                return
        field = raw_field.lower()

        fields = _resolve_uid_ref(uid_ref)
        if fields is None:
            self._respond(404, {"error": f"uid_ref '{_sanitize_log(uid_ref)}' not found"})
            return

        if explicit_field:
            # An explicit field segment was requested. The field map is
            # keyed by lower-cased labels; if the (now-normalized) field
            # isn't present, fail closed with a 404 rather than silently
            # falling back to the account password - a caller asking for
            # e.g. `/secrets/<uid>/username` must never be handed the
            # password instead.
            if field not in fields:
                self._respond(404, {"error": f"field '{_sanitize_log(raw_field)}' not found"})
                return
            value = fields[field]
        else:
            # No field segment supplied - "whole record" case defaults to
            # the password.
            value = fields.get("password", "")
        self._respond(200, {"value": value})

    def _respond(self, status: int, body: dict[str, str]) -> None:
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)



def run_bridge(port: int = 8080, host: str | None = None) -> None:
    """Start the ESO bridge HTTP server.

    Defaults to ``127.0.0.1`` so secrets are only served to in-cluster
    sidecars on the loopback interface. To accept off-host traffic
    explicitly opt in with ``ESO_BRIDGE_HOST=0.0.0.0`` (kubernetes pod
    DNS) and front the bridge with a TLS-terminating proxy + auth.
    """
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    bind_host = host or os.environ.get("ESO_BRIDGE_HOST", "127.0.0.1")
    token = os.environ.get(_TOKEN_ENV, "")
    if not token:
        raise RuntimeError(f"{_TOKEN_ENV} must be set; refusing to serve Keeper secret fields")
    # A short token is guessable, and this listener returns Keeper secret values.
    # There is no rate limiting here, so token entropy is the whole control.
    if len(token) < _MIN_TOKEN_LENGTH:
        raise RuntimeError(
            f"{_TOKEN_ENV} must be at least {_MIN_TOKEN_LENGTH} characters; "
            "generate one with `python -c 'import secrets; print(secrets.token_urlsafe(32))'`"
        )
    if bind_host not in ("127.0.0.1", "::1", "localhost") and not os.environ.get(
        "ESO_BRIDGE_ALLOW_NONLOOPBACK"
    ):
        raise RuntimeError(
            "refusing non-loopback ESO bridge bind without ESO_BRIDGE_ALLOW_NONLOOPBACK=1"
        )
    handler = type("AuthenticatedEsoBridgeHandler", (_EsoBridgeHandler,), {"bridge_token": token})
    server = HTTPServer((bind_host, port), handler)
    logger.info("Keeper Manifest ESO bridge listening on %s:%d", bind_host, port)
    if bind_host in ("0.0.0.0", "::"):  # nosec B104 - intentional bridge listener; caller must front with TLS + auth proxy before exposing off-host
        logger.warning(
            "ESO bridge bound to %s - front with TLS + auth before exposing off-host. "
            "Default is 127.0.0.1 for safer-by-default deployment.",
            bind_host,
        )
    server.serve_forever()


if __name__ == "__main__":
    port = int(os.environ.get("ESO_BRIDGE_PORT", "8080"))
    run_bridge(port)
