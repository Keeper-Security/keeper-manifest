"""Small structured-logging and opt-in bounded telemetry helpers for Keeper Manifest."""

from __future__ import annotations

import contextlib
import contextvars
import copy
import json
import logging
import os
import re
import sys
import time
import uuid
from collections.abc import Iterator, Mapping
from typing import Any

STAGE_LABELS: frozenset[str] = frozenset(
    {
        "discover",
        "plan",
        "apply",
        "validate",
        "report",
        "role_report",
        "bundle",
        "transport",
        "sync_down",
        "enterprise_query",
        "pace",
        "service_http",
        "migrate",
        "run",
        "other",
    }
)

OUTCOME_LABELS: frozenset[str] = frozenset(
    {
        "ok",
        "error",
        "coalesced",
        "cache_hit",
        "cache_miss",
        "paced",
        "pace_skipped",
        "retried",
        "truncated",
        "timeout",
        "other",
    }
)

COUNTER_NAMES: frozenset[str] = frozenset(
    {
        "commander_subprocess_calls",
        "commander_in_process_calls",
        "commander_retries",
        "sync_down_executed",
        "sync_down_coalesced",
        "enterprise_queries_executed",
        "enterprise_queries_coalesced",
        "cache_hits",
        "cache_misses",
        "pace_waits",
        "pace_skipped_local",
        "service_http_requests",
        "service_http_429_retries",
        "service_http_polls",
        "stdout_bytes",
        "stderr_bytes",
        "request_bytes",
        "response_bytes",
        "output_truncated_count",
        "errors_count",
    }
)

_TRUTHY_ENV_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})

_CORRELATION_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "keeper_manifest_correlation_id", default=None
)
_CURRENT_TELEMETRY: contextvars.ContextVar[RunTelemetry | None] = contextvars.ContextVar(
    "keeper_manifest_current_telemetry", default=None
)

_RESERVED_LOG_RECORD_KEYS = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__.keys())
_SECRET_KEY_RE = re.compile(
    r"(token|password|secret|api[_-]?key|private[_-]?key|authorization|bearer|"
    r"credential|mfa|otp|totp|one[_-]?time[_-]?code|onetimecode|pin)",
    re.I,
)
_SECRET_TEXT_PATTERNS = (
    re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]+", re.I),
    re.compile(
        r"(?i)(account[_-]?number|activation[_-]?code|admin[_-]?private[_-]?key|"
        r"app(?:lication)?[_-]?key|access[_-]?key(?:[_-]?id)?|api[_-]?key|"
        r"auth[_-]?key|aws[_-]?access[_-]?key(?:[_-]?id)?|"
        r"aws[_-]?secret(?:[_-]?access)?[_-]?key|backup[_-]?code|card[_-]?number|"
        r"client[_-]?secret|credential|cvc|cvv|encryption[_-]?key|"
        r"gcp[_-]?service[_-]?account[_-]?key|license[_-]?key|mfa[_-]?(?:code|seed)|"
        r"oci[_-]?admin[_-]?private[_-]?key|one[_-]?time[_-]?code|onetimecode|"
        r"otp(?:[_-]?(?:code|seed|secret))?|(?<![A-Za-z])pass(?:wd|word)?|pem[_-]?key|pin(?:[_-]?code)?|"
        r"private(?:[_-]?pem)?[_-]?key|product[_-]?key|(?<![A-Za-z])pwd|"
        r"recovery[_-]?(?:code|key|phrase)|routing[_-]?number|secret(?:[_-]?key)?|"
        r"serial[_-]?number|service[_-]?account[_-]?key|signing[_-]?key|ssh[_-]?key|"
        r"token|totp(?:[_-]?(?:code|seed|secret))?)"
        r"[\"']?\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|[^,\s]+)"
    ),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{16,}\b"),
)
_REDACTED = "<redacted>"


class JSONFormatter(logging.Formatter):
    """Format log records as compact JSON with correlation IDs."""

    def format(self, record: logging.LogRecord) -> str:
        raw_corr = getattr(record, "correlation_id", None) or get_correlation_id()
        payload: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record.created)),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": _redact_text(record.getMessage()),
            "correlation_id": _redact_text(str(raw_corr)),
        }
        event = getattr(record, "event", None)
        if isinstance(event, str) and event:
            payload["event"] = _redact_text(event)
        for key, value in record.__dict__.items():
            if key in _RESERVED_LOG_RECORD_KEYS or key in payload:
                continue
            payload[key] = _json_safe(value, key=key)
        if record.exc_info:
            payload["exc_info"] = _redact_text(self.formatException(record.exc_info))
        return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def configure_json_logging(*, level: int | None = None) -> None:
    """Install a stderr JSON handler when `KEEPER_MANIFEST_JSON_LOGS=1` is set."""

    if not _env_flag("KEEPER_MANIFEST_JSON_LOGS"):
        return
    root = logging.getLogger("keeper_manifest")
    effective_level = level if level is not None else _log_level_from_env()
    for existing in root.handlers:
        if getattr(existing, "_keeper_manifest_json_handler", False):
            if isinstance(existing, logging.StreamHandler):
                existing.setStream(sys.stderr)
            root.setLevel(effective_level)
            return
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JSONFormatter())
    handler._keeper_manifest_json_handler = True  # type: ignore[attr-defined]
    root.addHandler(handler)
    root.setLevel(effective_level)


def get_logger(name: str | None = None) -> logging.Logger:
    """Return a Keeper Manifest logger without changing application output behavior."""

    return logging.getLogger(name or "keeper_manifest")


def get_correlation_id() -> str:
    current = _CORRELATION_ID.get()
    if current:
        redacted_current = _redact_text(str(current))
        if redacted_current != current:
            _CORRELATION_ID.set(redacted_current)
        return redacted_current
    generated = _redact_text(
        str(os.environ.get("KEEPER_MANIFEST_CORRELATION_ID") or uuid.uuid4().hex)
    )
    _CORRELATION_ID.set(generated)
    return generated


def set_correlation_id(value: str | None = None) -> str:
    raw_id = value or os.environ.get("KEEPER_MANIFEST_CORRELATION_ID") or uuid.uuid4().hex
    correlation_id = _redact_text(str(raw_id))
    _CORRELATION_ID.set(correlation_id)
    return correlation_id


def log_event(logger: logging.Logger, event: str, **fields: Any) -> None:
    """Emit one structured event on an existing logger."""

    extra = {"event": event, "correlation_id": get_correlation_id(), **fields}
    logger.info(event, extra=extra)


def _log_level_from_env() -> int:
    raw = os.environ.get("KEEPER_MANIFEST_LOG_LEVEL", "INFO").strip().upper()
    level = logging.getLevelName(raw)
    return level if isinstance(level, int) else logging.INFO


def _json_safe(value: Any, *, key: str | None = None) -> Any:
    if key and _is_secret_log_key(key):
        return _REDACTED
    if isinstance(value, (str, int, float, bool)) or value is None:
        return _redact_text(value) if isinstance(value, str) else value
    if isinstance(value, Mapping):
        value = _redact_structured(value)
        return {
            _redact_text(str(item_key)): _json_safe(item, key=str(item_key))
            for item_key, item in value.items()
        }
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item) for item in value]
    return _redact_text(repr(value))


def _is_secret_log_key(key: str) -> bool:
    try:
        from keeper_manifest.core.redact import is_secret_key
    except ImportError:  # pragma: no cover - defensive import isolation
        return bool(_SECRET_KEY_RE.search(key))
    return is_secret_key(key) or bool(_SECRET_KEY_RE.search(key))


def _redact_structured(value: Any) -> Any:
    try:
        from keeper_manifest.core.redact import redact
    except ImportError:  # pragma: no cover - defensive import isolation
        return value
    return redact(value)


def _redact_text(value: str) -> str:
    redacted = value
    for pattern in _SECRET_TEXT_PATTERNS:
        redacted = pattern.sub(_REDACTED, redacted)
    try:
        from keeper_manifest.core.redact import redact
    except ImportError:  # pragma: no cover - defensive import isolation
        core_redacted: Any = redacted
    else:
        core_redacted = redact(redacted)
    if isinstance(core_redacted, str):
        redacted = core_redacted
    try:
        from keeper_manifest.core.safe_text import safe_text
    except ImportError:  # pragma: no cover - defensive import isolation
        return redacted
    # Preserve \n for JSONFormatter (JSON escapes it in the single-line record);
    # strip ANSI/C1 escapes, bidi overrides, invisible spoofing chars, \r, and other controls.
    return safe_text(redacted, mode="log", allow_newlines=True)


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUTHY_ENV_VALUES


def _coerce_stage(stage: str | None) -> str:
    return stage if isinstance(stage, str) and stage in STAGE_LABELS else "other"


def _coerce_outcome(outcome: str | None) -> str:
    return outcome if isinstance(outcome, str) and outcome in OUTCOME_LABELS else "other"


class RunTelemetry:
    """Bounded, opt-in per-run telemetry collector with finite label allowlists."""

    def __init__(
        self,
        enabled: bool = True,
        correlation_id: str | None = None,
    ) -> None:
        self.enabled: bool = bool(enabled)
        raw_corr = correlation_id if correlation_id is not None else get_correlation_id()
        self.correlation_id: str = _redact_text(str(raw_corr))
        self._counters: dict[str, int] = {}
        self._stages: list[dict[str, Any]] = []
        self._tel_token: contextvars.Token[RunTelemetry | None] | None = None
        self._corr_token: contextvars.Token[str | None] | None = None

    def __enter__(self) -> RunTelemetry:
        self._tel_token = _CURRENT_TELEMETRY.set(self)
        self._corr_token = _CORRELATION_ID.set(self.correlation_id)
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            if self._corr_token is not None:
                _CORRELATION_ID.reset(self._corr_token)
                self._corr_token = None
        except Exception:
            # Fault isolation: never fail context teardown if ContextVar state shifted.
            pass
        try:
            if self._tel_token is not None:
                _CURRENT_TELEMETRY.reset(self._tel_token)
                self._tel_token = None
        except Exception:
            # Fault isolation: never fail context teardown if ContextVar state shifted.
            pass

    def increment(
        self,
        name: str,
        amount: int = 1,
        *,
        stage: str | None = None,
        outcome: str | None = None,
    ) -> None:
        del stage, outcome
        if not self.enabled:
            return
        if not isinstance(name, str) or name not in COUNTER_NAMES:
            return
        self._counters[name] = self._counters.get(name, 0) + int(amount)

    def record_stage(
        self,
        stage: str,
        elapsed_ms: float,
        *,
        outcome: str = "ok",
    ) -> None:
        if not self.enabled:
            return
        safe_stage = _coerce_stage(stage)
        safe_outcome = _coerce_outcome(outcome)
        safe_ms = round(max(0.0, float(elapsed_ms)), 3)
        self._stages.append(
            {
                "stage": safe_stage,
                "elapsed_ms": safe_ms,
                "outcome": safe_outcome,
            }
        )

    def reset(self) -> None:
        self._counters.clear()
        self._stages.clear()

    def snapshot(self) -> dict[str, Any]:
        raw: dict[str, Any] = {
            "enabled": bool(self.enabled),
            "correlation_id": _redact_text(str(self.correlation_id)),
            "counters": {k: int(v) for k, v in self._counters.items() if k in COUNTER_NAMES},
            "stages": [
                {
                    "stage": _coerce_stage(item.get("stage")),
                    "elapsed_ms": float(item.get("elapsed_ms", 0.0)),
                    "outcome": _coerce_outcome(item.get("outcome")),
                }
                for item in self._stages
            ],
        }
        cleaned = _json_safe(raw)
        if isinstance(cleaned, dict):
            return copy.deepcopy(cleaned)
        return copy.deepcopy(raw)


def current_telemetry() -> RunTelemetry | None:
    """Return the active RunTelemetry collector in this execution context, if any."""
    try:
        return _CURRENT_TELEMETRY.get()
    except Exception:
        return None


def is_telemetry_enabled() -> bool:
    """Return True when an enabled RunTelemetry scope or opt-in env flag is active."""
    try:
        active = _CURRENT_TELEMETRY.get()
        if active is not None:
            return bool(active.enabled)
        return _env_flag("KEEPER_MANIFEST_JSON_LOGS") or _env_flag("KEEPER_MANIFEST_TELEMETRY")
    except Exception:
        return False


def telemetry_scope(
    telemetry: RunTelemetry | None = None,
    *,
    enabled: bool = True,
    correlation_id: str | None = None,
) -> RunTelemetry:
    """Context-managed RunTelemetry scope isolated via ContextVar."""
    if telemetry is not None:
        return telemetry
    return RunTelemetry(enabled=enabled, correlation_id=correlation_id)


def record_metric(
    name: str,
    amount: int = 1,
    *,
    stage: str | None = None,
    outcome: str | None = None,
) -> None:
    """Increment a finite-cardinality counter on the active RunTelemetry scope."""
    try:
        active = _CURRENT_TELEMETRY.get()
        if active is None or not active.enabled:
            return
        active.increment(
            name,
            amount,
            stage=_coerce_stage(stage) if stage is not None else None,
            outcome=_coerce_outcome(outcome) if outcome is not None else None,
        )
    except Exception:
        # Fault isolation: telemetry errors must never affect operational callers.
        pass


increment_counter = record_metric


def _emit_stage_log(stage: str, outcome: str, elapsed_ms: float) -> None:
    if not _env_flag("KEEPER_MANIFEST_JSON_LOGS"):
        return
    active = _CURRENT_TELEMETRY.get()
    if active is not None and not active.enabled:
        return
    root = logging.getLogger("keeper_manifest")
    if any(getattr(handler, "_keeper_manifest_json_handler", False) for handler in root.handlers):
        log_event(
            get_logger("keeper_manifest.telemetry"),
            "telemetry.stage",
            stage=stage,
            outcome=outcome,
            elapsed_ms=elapsed_ms,
        )
        return
    record = logging.LogRecord(
        "keeper_manifest.telemetry",
        logging.INFO,
        __file__,
        0,
        "telemetry.stage",
        (),
        None,
    )
    record.event = "telemetry.stage"
    record.correlation_id = get_correlation_id()
    record.stage = stage
    record.outcome = outcome
    record.elapsed_ms = elapsed_ms
    sys.stderr.write(JSONFormatter().format(record) + "\n")


@contextlib.contextmanager
def phase_span(
    stage: str,
    *,
    outcome: str | None = None,
    outcome_on_ok: str = "ok",
    outcome_on_error: str = "error",
) -> Iterator[None]:
    """Measure stage elapsed_ms into active RunTelemetry and opt-in stderr JSON logs."""
    started = time.perf_counter()
    span_outcome = outcome if outcome is not None else outcome_on_ok
    try:
        yield
    except BaseException:
        span_outcome = outcome_on_error
        raise
    finally:
        try:
            elapsed_ms = round(max(0.0, (time.perf_counter() - started) * 1000.0), 3)
            safe_stage = _coerce_stage(stage)
            safe_outcome = _coerce_outcome(span_outcome)
            active = _CURRENT_TELEMETRY.get()
            if active is not None and active.enabled:
                active.record_stage(safe_stage, elapsed_ms, outcome=safe_outcome)
            _emit_stage_log(safe_stage, safe_outcome, elapsed_ms)
        except Exception:
            # Fault isolation: broken telemetry hooks must never mask operational results.
            pass


__all__ = [
    "COUNTER_NAMES",
    "JSONFormatter",
    "OUTCOME_LABELS",
    "RunTelemetry",
    "STAGE_LABELS",
    "_CORRELATION_ID",
    "configure_json_logging",
    "current_telemetry",
    "get_correlation_id",
    "get_logger",
    "increment_counter",
    "is_telemetry_enabled",
    "log_event",
    "phase_span",
    "record_metric",
    "set_correlation_id",
    "telemetry_scope",
]
