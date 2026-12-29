"""
External Secrets Operator (ESO) webhook bridge for Keeper Manifest.

Exposes an HTTP endpoint that ESO's Webhook provider calls to resolve
Keeper Manifest uid_refs to Keeper secret values.

Fetch backends (auto-detected): prefer KSM Python SDK when ``KSM_CONFIG_FILE`` or
``KEEPER_CREDENTIAL`` is set; otherwise fall back to Commander ``keeper get``.

Run: python3 -P -m keeper_manifest.integrations.eso_bridge
Env (KSM): KSM_CONFIG_FILE or KEEPER_CREDENTIAL
Env (Commander fallback): KEEPER_EMAIL, KEEPER_PASSWORD, KEEPER_TOTP_SECRET
Env (server): ESO_BRIDGE_PORT (default 8080)
"""

from __future__ import annotations

import hmac
import importlib.util
import json
import logging
import math
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar
from http.server import BaseHTTPRequestHandler
from http.server import HTTPServer as _StdlibHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from keeper_manifest.core.boundaries.exec import UserCommandExec, resolve_safe_keeper_executable
from keeper_manifest.core.child_cwd import child_env_for_private_cwd, private_child_cwd
from keeper_manifest.core.redact import redact
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    json_loads_limited,
    positive_int_env,
)

logger = logging.getLogger(__name__)


def _configured_scoped_tokens() -> tuple[str, ...]:
    """Return configured scoped client tokens without raising or leaking raw env values."""
    tokens: list[str] = []
    for name in _CLIENT_SCOPES_ENVS:
        raw = os.environ.get(name)
        if not raw or not raw.strip():
            continue
        try:
            parsed = json_loads_limited(
                raw,
                max_bytes=DEFAULT_RECORD_JSON_BYTES,
                max_depth=16,
                label=name,
                byte_limit_name="KEEPER_MANIFEST_ESO_BRIDGE_MAX_RECORD_JSON_BYTES",
                depth_limit_name="KEEPER_MANIFEST_ESO_BRIDGE_MAX_RECORD_JSON_DEPTH",
            )
        except (ResourceLimitError, TypeError, ValueError):
            continue
        if isinstance(parsed, dict):
            for key in parsed:
                if isinstance(key, str) and len(key) >= 8 and key not in tokens:
                    tokens.append(key)
    return tuple(tokens)


def _mask_configured_values(raw_text: str, candidates: tuple[str, ...]) -> str:
    """Replace known configured values (longest first) before generic regex redaction."""
    masked = raw_text
    for candidate in sorted(
        {item for item in candidates if item and len(item) >= 8},
        key=len,
        reverse=True,
    ):
        if candidate in masked:
            masked = masked.replace(candidate, "***REDACTED***")
    return masked


def _format_exception_log(exc: BaseException) -> str:
    """Format an exception as error class plus safe numeric status/errno fields only."""
    parts = [type(exc).__name__]
    for attr in ("errno", "returncode", "status_code"):
        attr_val = getattr(exc, attr, None)
        if isinstance(attr_val, int) and not isinstance(attr_val, bool):
            parts.append(f"{attr}={attr_val}")
    return " ".join(parts)


def _sanitize_log(
    value: object,
    max_len: int = 200,
    *,
    extra_secrets: tuple[str, ...] = (),
) -> str:
    """Strip control/bidi/escape chars, redact secrets, and truncate values before logging."""
    from keeper_manifest.core.safe_text import safe_text  # noqa: PLC0415

    target = _format_exception_log(value) if isinstance(value, BaseException) else str(value)
    candidates = (
        *(
            os.environ.get(secret_env, "")
            for secret_env in (
                "KEEPER_CREDENTIAL",
                "ESO_BRIDGE_TOKEN",
                "KEEPER_PASSWORD",
                "KEEPER_TOTP_SECRET",
            )
        ),
        *_configured_scoped_tokens(),
        *extra_secrets,
    )
    redacted_raw = redact(_mask_configured_values(target, candidates))
    raw = redacted_raw[:max_len].replace("\n", "\\n").replace("\r", "\\r")
    return safe_text(raw, mode="log", allow_newlines=False)


def _sanitize_prefetch_log(
    value: object,
    max_len: int = 200,
    *,
    extra_secret: str = "",
    extra_secrets: tuple[str, ...] = (),
) -> str:
    """Sanitize pre-fetch log values without reading backend credential env vars."""
    target = _format_exception_log(value) if isinstance(value, BaseException) else str(value)
    candidates = (os.environ.get(_TOKEN_ENV, ""), extra_secret, *extra_secrets)
    redacted_raw = redact(_mask_configured_values(target, candidates))
    raw = redacted_raw[:max_len].replace("\n", "\\n").replace("\r", "\\r")
    return "".join(ch if (32 <= ord(ch) < 127 or ord(ch) > 159) else "?" for ch in raw)


_COMMANDER_TIMEOUT_SECONDS = 60
_MAX_SEGMENT_LENGTH = 256
_TOKEN_ENV = "ESO_BRIDGE_TOKEN"  # nosec B105 - env var *name*, not a credential value
_CLIENT_SCOPES_ENVS = ("ESO_BRIDGE_CLIENT_SCOPES", "KEEPER_ESO_CLIENT_SCOPES")
# Minimum shared-secret length. 32 chars is `secrets.token_urlsafe(24)`-sized.
_MIN_TOKEN_LENGTH = 32
DEFAULT_RECORD_JSON_BYTES = 1_048_576
DEFAULT_RECORD_JSON_DEPTH = 32
DEFAULT_MAX_CONCURRENT_REQUESTS = 8
DEFAULT_REQUEST_QUEUE_SIZE = 16
DEFAULT_SOCKET_TIMEOUT_SECONDS = 5.0
DEFAULT_REQUEST_TIMEOUT_SECONDS = 15.0

_REQUEST_DEADLINE: ContextVar[float | None] = ContextVar(
    "eso_bridge_request_deadline", default=None
)
_DEADLINE_EXCEEDED: ContextVar[bool] = ContextVar("eso_bridge_deadline_exceeded", default=False)
_KSM_BACKEND_FAILED: ContextVar[bool] = ContextVar("_eso_ksm_backend_failed", default=False)


def _positive_int_env_multi(names: tuple[str, ...], default: int) -> int:
    for name in names:
        raw = os.environ.get(name)
        if raw is not None and raw.strip() != "":
            return positive_int_env(name, default)
    return default


def _nonnegative_int_env_multi(names: tuple[str, ...], default: int) -> int:
    for name in names:
        raw = os.environ.get(name)
        if raw is not None and raw.strip() != "":
            try:
                parsed = int(raw.strip())
            except ValueError as exc:
                raise ResourceLimitError(f"{name} must be a non-negative integer") from exc
            if parsed < 0:
                raise ResourceLimitError(f"{name} must be >= 0")
            return parsed
    return default


def _positive_float_env_multi(names: tuple[str, ...], default: float) -> float:
    for name in names:
        raw = os.environ.get(name)
        if raw is not None and raw.strip() != "":
            try:
                parsed = float(raw.strip())
            except ValueError as exc:
                raise ResourceLimitError(f"{name} must be a positive finite number") from exc
            if not math.isfinite(parsed) or parsed <= 0:
                raise ResourceLimitError(f"{name} must be > 0 and finite")
            return parsed
    return default


def _max_concurrent_requests() -> int:
    return _positive_int_env_multi(
        ("ESO_BRIDGE_MAX_CONCURRENT_REQUESTS", "KEEPER_ESO_MAX_CONCURRENT_REQUESTS"),
        DEFAULT_MAX_CONCURRENT_REQUESTS,
    )


def _request_queue_size() -> int:
    return _nonnegative_int_env_multi(
        ("ESO_BRIDGE_REQUEST_QUEUE_SIZE", "KEEPER_ESO_REQUEST_QUEUE_SIZE"),
        DEFAULT_REQUEST_QUEUE_SIZE,
    )


def _socket_timeout_seconds() -> float:
    return _positive_float_env_multi(
        ("ESO_BRIDGE_SOCKET_TIMEOUT_SECONDS", "KEEPER_ESO_SOCKET_TIMEOUT_SECONDS"),
        DEFAULT_SOCKET_TIMEOUT_SECONDS,
    )


def _request_timeout_seconds() -> float:
    return _positive_float_env_multi(
        ("ESO_BRIDGE_REQUEST_TIMEOUT_SECONDS", "KEEPER_ESO_REQUEST_TIMEOUT_SECONDS"),
        DEFAULT_REQUEST_TIMEOUT_SECONDS,
    )


def _load_client_scopes() -> dict[str, dict[str, frozenset[str]]] | None:
    raw: str | None = None
    env_used = _CLIENT_SCOPES_ENVS[0]
    for name in _CLIENT_SCOPES_ENVS:
        candidate = os.environ.get(name)
        if candidate is not None and candidate.strip() != "":
            raw = candidate
            env_used = name
            break
    if raw is None:
        return None
    parsed = json_loads_limited(
        raw,
        max_bytes=DEFAULT_RECORD_JSON_BYTES,
        max_depth=16,
        label=env_used,
        byte_limit_name="KEEPER_MANIFEST_ESO_BRIDGE_MAX_RECORD_JSON_BYTES",
        depth_limit_name="KEEPER_MANIFEST_ESO_BRIDGE_MAX_RECORD_JSON_DEPTH",
    )
    if not isinstance(parsed, dict):
        raise ValueError(f"{env_used} must be a JSON object mapping client tokens to UID scopes")
    scopes: dict[str, dict[str, frozenset[str]]] = {}
    for client_token, uid_map in parsed.items():
        if not isinstance(client_token, str) or len(client_token) < _MIN_TOKEN_LENGTH:
            raise ValueError(
                f"{env_used} client tokens must be strings of at least {_MIN_TOKEN_LENGTH} chars"
            )
        if not isinstance(uid_map, dict):
            raise ValueError(f"{env_used} entry must map uid_ref to allowed field list")
        normalized_uids: dict[str, frozenset[str]] = {}
        for uid_key, allowed_fields in uid_map.items():
            if _validate_eso_segment(uid_key, label="uid_ref") is not None:
                raise ValueError(f"{env_used} contains invalid uid_ref scope key")
            if not isinstance(allowed_fields, list) or not allowed_fields:
                raise ValueError(f"{env_used} allowed fields must be a non-empty list")
            field_set: set[str] = set()
            for fld_name in allowed_fields:
                if not isinstance(fld_name, str) or not fld_name.strip():
                    raise ValueError(f"{env_used} allowed field names must be non-empty strings")
                field_set.add(fld_name.strip().lower())
            normalized_uids[uid_key] = frozenset(field_set)
        scopes[client_token] = normalized_uids
    return scopes


def _validate_eso_segment(value: object, *, label: str) -> str | None:
    """Return an error reason if *value* is not a safe ESO path segment, else None."""
    if not isinstance(value, str) or not value.strip():
        return f"invalid {label}: must be a non-empty string"
    if len(value) > _MAX_SEGMENT_LENGTH:
        return f"invalid {label}: exceeds maximum length of {_MAX_SEGMENT_LENGTH}"
    if value.startswith("-"):
        return f"invalid {label}: must not start with '-'"
    if any(
        ord(ch) < 32 or ord(ch) == 127 or ch in {"\u0085", "\u2028", "\u2029", "/", "\\"}
        for ch in value
    ) or value in {".", ".."}:
        return f"invalid {label}: contains forbidden characters"
    if unquote(value) != value:
        return f"invalid {label}: contains encoded characters"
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


def _extract_record_fields(data: Any) -> dict[str, str]:
    """Normalize KSM raw_json and Commander v2/v3 record JSON into lowered field map."""
    if not isinstance(data, dict):
        return {}
    fields: dict[str, str] = {}

    # Commander v2 top-level scalar fields
    pw_val = data.get("password")
    if isinstance(pw_val, str):
        fields["password"] = pw_val
    for scalar_key in ("login", "login_url", "totp", "notes"):
        s_val = data.get(scalar_key)
        if isinstance(s_val, str) and s_val != "":
            fields[scalar_key] = s_val
    if "login_url" in fields:
        fields.setdefault("url", fields["login_url"])

    # Commander v2 custom_fields: [{"name": "...", "value": "..."}]
    custom_fields_v2 = data.get("custom_fields")
    if isinstance(custom_fields_v2, list):
        for item in custom_fields_v2:
            if not isinstance(item, dict):
                continue
            raw_name = item.get("name") or item.get("label")
            if not isinstance(raw_name, str) or not raw_name.strip():
                continue
            c_val = item.get("value")
            if isinstance(c_val, list):
                c_val = c_val[0] if c_val else ""
            if isinstance(c_val, str):
                fields[raw_name.strip().lower()] = c_val
            elif c_val is not None:
                fields[raw_name.strip().lower()] = str(c_val)

    # KSM and Commander v3 fields + custom arrays
    for section in ("fields", "custom"):
        arr = data.get(section)
        if not isinstance(arr, list):
            continue
        for fld in arr:
            if not isinstance(fld, dict):
                continue
            raw_label = fld.get("label")
            raw_type = fld.get("type")
            if isinstance(raw_label, str) and raw_label.strip():
                primary_key = raw_label.strip().lower()
            elif isinstance(raw_type, str) and raw_type.strip():
                primary_key = raw_type.strip().lower()
            else:
                primary_key = "unknown"
            value = fld.get("value", [])
            if isinstance(value, list):
                value = value[0] if value else ""
            if isinstance(value, str):
                if section == "custom":
                    fields.setdefault(primary_key, value)
                else:
                    fields[primary_key] = value
                    if isinstance(raw_type, str) and raw_type.strip():
                        fields.setdefault(raw_type.strip().lower(), value)

    if "login" in fields:
        fields.setdefault("username", fields["login"])
    return fields


def _resolve_via_ksm_inproc(
    uid_ref: str,
    *,
    config_file: str,
    credential: str,
) -> dict[str, str] | None:
    try:
        from keeper_secrets_manager_core import SecretsManager
    except ImportError:
        _KSM_BACKEND_FAILED.set(True)
        logger.warning("keeper_secrets_manager_core not installed - cannot use KSM path")
        return None

    try:
        if config_file:
            from keeper_manifest.secrets.ksm import _private_storage_cls

            sm = SecretsManager(config=_private_storage_cls()(config_file))
        elif credential:
            from keeper_secrets_manager_core.storage import InMemoryKeyValueStorage

            sm = SecretsManager(token=credential, config=InMemoryKeyValueStorage())
        else:
            return None

        secrets = sm.get_secrets([uid_ref])
        if not secrets:
            return None
        record = secrets[0]
        raw = (
            _load_record_json(record.raw_json, label="KSM record raw_json")
            if hasattr(record, "raw_json") and record.raw_json
            else {}
        )
        fields = _extract_record_fields(raw)
        return fields if fields else None
    except Exception as exc:  # noqa: BLE001
        _KSM_BACKEND_FAILED.set(True)
        logger.warning("KSM fetch failed for '%s': %s", _sanitize_log(uid_ref), _sanitize_log(exc))
        return None


_KSM_WORKER_SCRIPT = (
    "import json, sys\n"
    "req = json.loads(sys.stdin.read())\n"
    "sys.path[:] = list(dict.fromkeys([*(req.get('sys_path') or []), *sys.path]))\n"
    "from keeper_secrets_manager_core import SecretsManager\n"
    "cfg = req.get('config_file') or ''\n"
    "cred = req.get('credential') or ''\n"
    "uid = req.get('uid_ref') or ''\n"
    "if cfg:\n"
    "    from keeper_manifest.secrets.ksm import _private_storage_cls\n"
    "    sm = SecretsManager(config=_private_storage_cls()(cfg))\n"
    "else:\n"
    "    from keeper_secrets_manager_core.storage import InMemoryKeyValueStorage\n"
    "    sm = SecretsManager(token=cred, config=InMemoryKeyValueStorage())\n"
    "res = sm.get_secrets([uid])\n"
    "raw = (getattr(res[0], 'raw_json', None) or '{}') if res else None\n"
    "sys.stdout.write(json.dumps({'raw_json': raw}))\n"
    "sys.stdout.flush()\n"
)


def _resolve_via_ksm(uid_ref: str) -> dict[str, str] | None:
    """
    Fetch a Keeper record via KSM Python SDK.
    Uses an owned stdin-piped worker subprocess when KSM is a disk-backed package so
    request deadlines can deterministically terminate and reap hung network calls.
    """
    config_file = os.environ.get("KSM_CONFIG_FILE", "")
    credential = os.environ.get("KEEPER_CREDENTIAL", "")
    has_ksm_config = bool(config_file or credential)

    mod_file: str | None = None
    if "keeper_secrets_manager_core" in sys.modules:
        loaded_mod = sys.modules["keeper_secrets_manager_core"]
        if loaded_mod is None:
            if has_ksm_config:
                _KSM_BACKEND_FAILED.set(True)
            logger.warning("keeper_secrets_manager_core not installed - cannot use KSM path")
            return None
        mod_file = getattr(loaded_mod, "__file__", None)
    else:
        try:
            spec = importlib.util.find_spec("keeper_secrets_manager_core")
        except (ImportError, ValueError):
            spec = None
        if spec is None:
            if has_ksm_config:
                _KSM_BACKEND_FAILED.set(True)
            logger.warning("keeper_secrets_manager_core not installed - cannot use KSM path")
            return None
        mod_file = spec.origin

    if not has_ksm_config:
        return None

    deadline = _REQUEST_DEADLINE.get()
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _DEADLINE_EXCEEDED.set(True)
            return None
    else:
        remaining = _request_timeout_seconds()

    # In-memory test doubles (`__file__` absent) run in-process on the current slot-holding thread.
    if not mod_file or mod_file in ("built-in", "frozen"):
        inproc_res = _resolve_via_ksm_inproc(
            uid_ref,
            config_file=config_file,
            credential=credential,
        )
        if deadline is not None and time.monotonic() >= deadline:
            _DEADLINE_EXCEEDED.set(True)
            return None
        return inproc_res

    _KSM_WORKER_SAFE_ENV_EXACT = frozenset(
        {
            "PATH",
            "HOME",
            "USER",
            "LOGNAME",
            "TMPDIR",
            "TEMP",
            "TMP",
            "LANG",
            "TERM",
            "TZ",
            "VIRTUAL_ENV",
            "SYSTEMROOT",
            "WINDIR",
            "COMSPEC",
            "PATHEXT",
            "APPDATA",
            "LOCALAPPDATA",
            "PROGRAMDATA",
        }
    )
    child_env = {
        key: value
        for key, value in os.environ.items()
        if key.upper() in _KSM_WORKER_SAFE_ENV_EXACT or key.upper().startswith("LC_")
    }
    child_env["PYTHONDONTWRITEBYTECODE"] = "1"
    child_env = child_env_for_private_cwd(child_env)

    current_dir = os.path.realpath(os.getcwd())
    worker_sys_path: list[str] = []
    for p in sys.path:
        if not p:
            continue
        real_p = os.path.realpath(p)
        if real_p != current_dir and not real_p.startswith(current_dir + os.sep):
            if p not in worker_sys_path:
                worker_sys_path.append(p)
    pp_env = os.environ.get("PYTHONPATH", "")
    if pp_env:
        for p in pp_env.split(os.pathsep):
            if not p or not os.path.isabs(p):
                continue
            real_p = os.path.realpath(p)
            if real_p != current_dir and not real_p.startswith(current_dir + os.sep):
                if p not in worker_sys_path:
                    worker_sys_path.append(p)

    stdin_payload = json.dumps(
        {
            "uid_ref": uid_ref,
            "config_file": config_file,
            "credential": credential,
            "sys_path": worker_sys_path,
        }
    )
    try:
        with (
            private_child_cwd() as worker_cwd,
            tempfile.TemporaryFile(mode="w+b") as stdin_file,
            tempfile.TemporaryFile(mode="w+b") as stdout_file,
            tempfile.TemporaryFile(mode="w+b") as stderr_file,
        ):
            stdin_file.write(stdin_payload.encode("utf-8"))
            stdin_file.flush()
            stdin_file.seek(0)
            resolved = UserCommandExec.resolve_and_audit(
                [sys.executable, "-S", "-P", "-B", "-c", _KSM_WORKER_SCRIPT],
                cwd=worker_cwd,
            )
            proc = UserCommandExec.run(
                resolved,
                env=child_env,
                stdin=stdin_file.fileno(),
                stdout=stdout_file.fileno(),
                stderr=stderr_file.fileno(),
                timeout=remaining,
            )
            stdout_file.seek(0)
            stderr_file.seek(0)
            stdout_text = stdout_file.read(DEFAULT_RECORD_JSON_BYTES * 2).decode(
                "utf-8", errors="replace"
            )
            stderr_text = stderr_file.read(4096).decode("utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        _DEADLINE_EXCEEDED.set(True)
        logger.warning(
            "KSM worker timed out for '%s' after %.2fs",
            _sanitize_log(uid_ref),
            remaining,
        )
        return None
    except (OSError, ValueError) as exc:
        _KSM_BACKEND_FAILED.set(True)
        logger.warning(
            "KSM worker spawn failed for '%s': %s", _sanitize_log(uid_ref), _sanitize_log(exc)
        )
        return None

    if deadline is not None and time.monotonic() >= deadline:
        _DEADLINE_EXCEEDED.set(True)
        return None
    if proc.returncode != 0:
        _KSM_BACKEND_FAILED.set(True)
        logger.warning(
            "KSM worker failed for '%s': %s",
            _sanitize_log(uid_ref),
            _sanitize_log((stderr_text or "")[:100]),
        )
        return None
    try:
        worker_out = _load_record_json(stdout_text, label="KSM worker JSON")
        if not isinstance(worker_out, dict):
            _KSM_BACKEND_FAILED.set(True)
            return None
        raw_record_json = worker_out.get("raw_json")
        if raw_record_json is None:
            return None
        if not isinstance(raw_record_json, str):
            _KSM_BACKEND_FAILED.set(True)
            return None
        raw_obj = (
            _load_record_json(raw_record_json, label="KSM record raw_json")
            if raw_record_json
            else {}
        )
        fields = _extract_record_fields(raw_obj)
        return fields if fields else None
    except (json.JSONDecodeError, ResourceLimitError, ValueError):
        _KSM_BACKEND_FAILED.set(True)
        return None


_SAFE_ESO_UID_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.:@-"
_SAFE_ESO_UID_CHAR_MAP: dict[str, str] = {ch: ch for ch in _SAFE_ESO_UID_CHARS}


_COMMANDER_SAFE_ENV_EXACT = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "TMPDIR",
        "TEMP",
        "TMP",
        "LANG",
        "TERM",
        "VIRTUAL_ENV",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "KEEPER_SSL_CERT_FILE",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
    }
)
_COMMANDER_SAFE_ENV_PREFIXES = ("LC_", "SSL_CERT_", "KEEPER_")
_COMMANDER_STRIP_EXACT = frozenset({"KEEPER_CREDENTIAL", "KEEPER_MANIFEST_LOGIN_HELPER"})


def _commander_subprocess_env() -> dict[str, str]:
    """Return a scrubbed environment for Commander fallback subprocesses."""
    env: dict[str, str] = {}
    for key, value in os.environ.items():
        upper = key.upper()
        if upper in _COMMANDER_STRIP_EXACT:
            continue
        if upper in _COMMANDER_SAFE_ENV_EXACT or any(
            upper.startswith(prefix) for prefix in _COMMANDER_SAFE_ENV_PREFIXES
        ):
            env[key] = value
    return env


def _resolve_via_commander(uid_ref: str) -> dict[str, str] | None:
    """Fetch a native UID via Commander, rejecting any title/path resolution."""
    if _validate_eso_segment(uid_ref, label="uid_ref") is not None:
        logger.warning("Refusing invalid uid_ref for Commander get: '%s'", _sanitize_log(uid_ref))
        return None
    if re.fullmatch(r"[A-Za-z0-9_-]{21}[AQgw]", uid_ref) is None:
        logger.warning("Refusing invalid uid_ref for Commander get: '%s'", _sanitize_log(uid_ref))
        return None
    safe_uid = "".join(_SAFE_ESO_UID_CHAR_MAP[ch] for ch in uid_ref)

    deadline = _REQUEST_DEADLINE.get()
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _DEADLINE_EXCEEDED.set(True)
            return None
        eff_timeout: float = min(float(_COMMANDER_TIMEOUT_SECONDS), remaining)
    else:
        eff_timeout = float(_COMMANDER_TIMEOUT_SECONDS)

    env = child_env_for_private_cwd(_commander_subprocess_env())
    # Typed JSON output merges editable record data over record_uid in the SDK.
    # Legacy projection builds identity separately instead of merging that data.
    cmd = ["keeper", "get", "--format", "json", "--legacy", "--", safe_uid]
    try:
        keeper_exe = resolve_safe_keeper_executable("keeper")
    except (FileNotFoundError, ValueError) as exc:
        logger.warning("keeper CLI binary rejected or not found in safe PATH: %s", exc)
        return None
    try:
        with (
            private_child_cwd() as cwd,
            tempfile.TemporaryFile(mode="w+b") as stdout_file,
            tempfile.TemporaryFile(mode="w+b") as stderr_file,
        ):
            resolved = UserCommandExec.resolve_and_audit([keeper_exe, *cmd[1:]], cwd=cwd)
            proc = UserCommandExec.run(
                resolved,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=stdout_file.fileno(),
                stderr=stderr_file.fileno(),
                timeout=eff_timeout,
            )
            stdout_file.seek(0)
            stderr_file.seek(0)
            stdout_data = stdout_file.read(DEFAULT_RECORD_JSON_BYTES * 2).decode(
                "utf-8", errors="replace"
            )
            stderr_data = stderr_file.read(4096).decode("utf-8", errors="replace")
            rc = proc.returncode
    except subprocess.TimeoutExpired:
        if deadline is not None:
            _DEADLINE_EXCEEDED.set(True)
        logger.warning(
            "keeper get timed out for '%s' after %.2fs",
            _sanitize_log(uid_ref),
            eff_timeout,
        )
        return None
    except (OSError, ValueError) as exc:
        logger.warning(
            "keeper get spawn failed for '%s': %s", _sanitize_log(uid_ref), _sanitize_log(exc)
        )
        return None

    if deadline is not None and time.monotonic() >= deadline:
        _DEADLINE_EXCEEDED.set(True)
        return None
    if rc != 0:
        logger.warning(
            "keeper get failed for '%s': %s",
            _sanitize_log(uid_ref),
            _sanitize_log((stderr_data or "")[:100]),
        )
        return None
    try:
        data = _load_record_json(stdout_data, label="Commander record JSON")
        # Commander get also resolves titles/paths. Only its native top-level
        # record_uid is identity evidence; editable fields/markers are not.
        if not isinstance(data, dict) or data.get("record_uid") != uid_ref:
            logger.warning("Commander record UID verification failed")
            return None
        fields = _extract_record_fields(data)
        return fields
    except (json.JSONDecodeError, KeyError, ResourceLimitError, ValueError):
        return None


def _resolve_uid_ref(uid_ref: str) -> dict[str, str] | None:
    """
    Resolve a Keeper record UID to a field map (no Commander title lookup).
    Auto-detects KSM or Commander based on available env vars.
    KSM: set KSM_CONFIG_FILE or KEEPER_CREDENTIAL.
    Commander: set KEEPER_EMAIL + KEEPER_PASSWORD + KEEPER_TOTP_SECRET.
    """
    _KSM_BACKEND_FAILED.set(False)
    if _validate_eso_segment(uid_ref, label="uid_ref") is not None:
        logger.warning("Refusing invalid uid_ref: '%s'", _sanitize_log(uid_ref))
        return None
    mode = _detect_fetch_mode()
    logger.debug("ESO bridge fetch mode: %s", mode)
    if mode == "ksm":
        result = _resolve_via_ksm(uid_ref)
        if result is not None:
            return result
        if _DEADLINE_EXCEEDED.get():
            return None
        if not _KSM_BACKEND_FAILED.get():
            # KSM is healthy and simply did not return this UID (e.g. not shared
            # with the KSM app). Never fall through to broader Commander authority.
            return None
        if os.environ.get("ESO_BRIDGE_ALLOW_COMMANDER_FALLBACK") != "1":
            logger.warning(
                "KSM fetch failed for '%s'; refusing ambient Commander fallback",
                _sanitize_log(uid_ref),
            )
            return None
        if not os.environ.get("ESO_BRIDGE_CLIENT_SCOPES", "").strip():
            logger.warning(
                "KSM fetch failed for '%s'; refusing Commander fallback without ESO_BRIDGE_CLIENT_SCOPES",
                _sanitize_log(uid_ref),
            )
            return None
        _KSM_BACKEND_FAILED.set(False)
        logger.warning(
            "KSM fetch failed, using explicitly opted-in Commander fallback for '%s'",
            _sanitize_log(uid_ref),
        )
    return _resolve_via_commander(uid_ref)


class _FetchGate:
    """Bounded concurrency + bounded wait-queue gate for backend secret fetches."""

    def __init__(self, max_concurrent: int, queue_size: int) -> None:
        self._max_concurrent = max(1, int(max_concurrent))
        self._queue_size = max(0, int(queue_size))
        self._cond = threading.Condition()
        self._active = 0
        self._waiting = 0

    def try_acquire(self, *, deadline: float) -> str:
        """Return 'acquired', 'busy', or 'timeout'."""
        with self._cond:
            if self._active < self._max_concurrent and self._waiting == 0:
                self._active += 1
                return "acquired"
            if self._waiting >= self._queue_size:
                return "busy"
            self._waiting += 1
            try:
                while self._active >= self._max_concurrent:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return "timeout"
                    self._cond.wait(timeout=remaining)
                self._active += 1
                return "acquired"
            finally:
                self._waiting -= 1
                if self._active < self._max_concurrent and self._waiting > 0:
                    self._cond.notify_all()

    def release(self) -> None:
        with self._cond:
            if self._active > 0:
                self._active -= 1
            self._cond.notify_all()


class _BoundedEsoHTTPServer(_StdlibHTTPServer):
    """HTTPServer with bounded worker pool, socket timeout, and bounded fetch queue."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[BaseHTTPRequestHandler],
        bind_and_activate: bool = True,
    ) -> None:
        max_concurrent = _max_concurrent_requests()
        queue_size = _request_queue_size()
        self._socket_timeout = _socket_timeout_seconds()
        self._fetch_gate = _FetchGate(max_concurrent=max_concurrent, queue_size=queue_size)
        conn_budget = max(8, max_concurrent + queue_size + 8)
        self.request_queue_size = conn_budget
        self._conn_sem = threading.BoundedSemaphore(conn_budget)
        self._executor = ThreadPoolExecutor(
            max_workers=conn_budget,
            thread_name_prefix="eso-bridge-http",
        )
        super().__init__(server_address, RequestHandlerClass, bind_and_activate=bind_and_activate)

    def _process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            self.finish_request(request, client_address)
        except Exception:  # noqa: BLE001
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)
            self._conn_sem.release()

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_sem.acquire(blocking=False):
            try:
                request.settimeout(min(0.5, self._socket_timeout))
                body = b'{"error": "server busy"}'
                resp = (
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Cache-Control: no-store\r\n"
                    b"Connection: close\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                    + body
                )
                request.sendall(resp)
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            self._executor.submit(self._process_request_thread, request, client_address)
        except RuntimeError:
            self._conn_sem.release()
            self.shutdown_request(request)

    def server_close(self) -> None:
        try:
            self._executor.shutdown(wait=False, cancel_futures=True)
        except Exception:  # noqa: BLE001
            pass
        super().server_close()


HTTPServer = _BoundedEsoHTTPServer


class _EsoBridgeHandler(BaseHTTPRequestHandler):
    bridge_token: str = ""

    def setup(self) -> None:
        sock = getattr(self, "request", None)
        if sock is not None and hasattr(sock, "settimeout"):
            srv_timeout = getattr(getattr(self, "server", None), "_socket_timeout", None)
            sock.settimeout(
                float(srv_timeout) if srv_timeout is not None else _socket_timeout_seconds()
            )
        super().setup()

    def log_message(self, fmt: str, *args: object) -> None:
        secret_candidates = (self.bridge_token, *_configured_scoped_tokens())
        safe_args = tuple(
            _sanitize_prefetch_log(arg, extra_secrets=secret_candidates) for arg in args
        )
        logger.debug(fmt, *safe_args)

    def send_error(
        self,
        code: int,
        message: str | None = None,
        explain: str | None = None,
    ) -> None:
        """Return non-echoing JSON errors with no-store headers instead of stdlib HTML."""
        del message, explain
        status = int(code)
        safe_messages = {
            400: "bad request",
            405: "method not allowed",
            408: "request timeout",
            414: "request uri too long",
            431: "request header fields too large",
            501: "method not allowed",
            505: "http version not supported",
        }
        if getattr(self, "request_version", "HTTP/0.9") not in ("HTTP/1.0", "HTTP/1.1"):
            self.request_version = "HTTP/1.1"
        try:
            self._respond(status, {"error": safe_messages.get(status, "request error")})
        except OSError:
            pass

    def _reject_method_not_allowed(self) -> None:
        self._respond(405, {"error": "method not allowed"})

    do_POST = _reject_method_not_allowed
    do_PUT = _reject_method_not_allowed
    do_DELETE = _reject_method_not_allowed
    do_PATCH = _reject_method_not_allowed
    do_HEAD = _reject_method_not_allowed
    do_OPTIONS = _reject_method_not_allowed
    do_TRACE = _reject_method_not_allowed
    do_CONNECT = _reject_method_not_allowed

    def _authenticate_bearer(
        self,
        *,
        client_scopes: dict[str, dict[str, frozenset[str]]] | None,
    ) -> tuple[bool, str | None]:
        supplied = self.headers.get("Authorization", "")
        matched_token: str | None = None
        authenticated = False

        if self.bridge_token:
            expected_primary = f"Bearer {self.bridge_token}"
            if hmac.compare_digest(supplied, expected_primary):
                authenticated = True
                matched_token = self.bridge_token

        if client_scopes is not None:
            for scoped_token in client_scopes:
                if hmac.compare_digest(supplied, f"Bearer {scoped_token}"):
                    authenticated = True
                    matched_token = scoped_token

        return authenticated, matched_token

    def do_GET(self) -> None:
        try:
            client_scopes = _load_client_scopes()
        except (ValueError, ResourceLimitError) as exc:
            logger.error(
                "Invalid ESO client scopes configuration: %s",
                _sanitize_prefetch_log(type(exc).__name__),
            )
            self._respond(500, {"error": "invalid bridge client scope configuration"})
            return

        authenticated, matched_token = self._authenticate_bearer(client_scopes=client_scopes)
        if not authenticated:
            logger.warning(
                "ESO bridge rejected unauthenticated request from %s for %s",
                (getattr(self, "client_address", None) or ("unknown",))[0],
                _sanitize_prefetch_log(
                    urlparse(self.path).path,
                    extra_secrets=(self.bridge_token, *_configured_scoped_tokens()),
                ),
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
                {
                    "error": "invalid path: expected /secrets/<uid_ref> or /secrets/<uid_ref>/<field>"
                },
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

        if parsed.query != "":
            query_params = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=False)
            if set(query_params.keys()) - {"field"}:
                self._respond(400, {"error": "unsupported query parameter"})
                return
            if "field" in query_params:
                q_vals = query_params["field"]
                if len(q_vals) != 1:
                    self._respond(400, {"error": "duplicate field query parameter"})
                    return
                q_field = q_vals[0]
                q_err = _validate_eso_segment(q_field, label="field")
                if q_err is not None:
                    self._respond(400, {"error": q_err})
                    return
                if explicit_field and raw_field.lower() != q_field.lower():
                    self._respond(400, {"error": "conflicting path and query field"})
                    return
                explicit_field = True
                raw_field = q_field

        field = raw_field.lower()

        if client_scopes is not None:
            allowed_uid_map = client_scopes.get(matched_token or "")
            allowed_fields = allowed_uid_map.get(uid_ref) if allowed_uid_map is not None else None
            if allowed_fields is None or field not in allowed_fields:
                scoped_candidates = (self.bridge_token, *_configured_scoped_tokens())
                logger.warning(
                    "ESO bridge denied scoped client request for '%s' field '%s'",
                    _sanitize_prefetch_log(
                        uid_ref,
                        extra_secret=matched_token or "",
                        extra_secrets=scoped_candidates,
                    ),
                    _sanitize_prefetch_log(
                        field,
                        extra_secret=matched_token or "",
                        extra_secrets=scoped_candidates,
                    ),
                )
                self._respond(
                    403,
                    {"error": "client token is not authorized for this secret or field"},
                )
                return

        req_timeout = _request_timeout_seconds()
        deadline = time.monotonic() + req_timeout
        fetch_gate: _FetchGate | None = getattr(getattr(self, "server", None), "_fetch_gate", None)
        if fetch_gate is not None:
            gate_state = fetch_gate.try_acquire(deadline=deadline)
            if gate_state == "busy":
                self._respond(503, {"error": "server busy"})
                return
            if gate_state == "timeout":
                self._respond(504, {"error": "secret resolution timed out"})
                return

        dl_tok = _REQUEST_DEADLINE.set(deadline)
        ex_tok = _DEADLINE_EXCEEDED.set(False)
        bf_tok = _KSM_BACKEND_FAILED.set(False)
        try:
            fields = _resolve_uid_ref(uid_ref)
            timed_out = _DEADLINE_EXCEEDED.get() or (
                fields is None and time.monotonic() >= deadline
            )
            ksm_backend_failed = _KSM_BACKEND_FAILED.get()
        finally:
            _KSM_BACKEND_FAILED.reset(bf_tok)
            _DEADLINE_EXCEEDED.reset(ex_tok)
            _REQUEST_DEADLINE.reset(dl_tok)
            if fetch_gate is not None:
                fetch_gate.release()

        if timed_out:
            self._respond(504, {"error": "secret resolution timed out"})
            return

        if fields is None and ksm_backend_failed:
            self._respond(502, {"error": "upstream secret backend error"})
            return

        active_secrets = (self.bridge_token, matched_token or "")
        if fields is None:
            self._respond(
                404,
                {
                    "error": (
                        f"uid_ref '{_sanitize_log(uid_ref, extra_secrets=active_secrets)}' not found"
                    )
                },
            )
            return

        if explicit_field:
            if field not in fields:
                self._respond(
                    404,
                    {
                        "error": (
                            f"field '{_sanitize_log(raw_field, extra_secrets=active_secrets)}' not found"
                        )
                    },
                )
                return
            value = fields[field]
        elif "password" not in fields:
            self._respond(404, {"error": "field 'password' not found"})
            return
        else:
            value = fields["password"]
        self._respond(200, {"value": value})

    def _respond(self, status: int, body: dict[str, str]) -> None:
        payload = json.dumps(body).encode("utf-8")
        if hasattr(self, "close_connection"):
            self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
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
    if len(token) < _MIN_TOKEN_LENGTH:
        raise RuntimeError(
            f"{_TOKEN_ENV} must be at least {_MIN_TOKEN_LENGTH} characters; "
            "generate one with `python -c 'import secrets; print(secrets.token_urlsafe(32))'`"
        )
    try:
        _max_concurrent_requests()
        _request_queue_size()
        _socket_timeout_seconds()
        _request_timeout_seconds()
        _load_client_scopes()
    except (ValueError, ResourceLimitError) as exc:
        raise RuntimeError(f"invalid ESO bridge configuration: {redact(str(exc))}") from exc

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
