"""HTTP client for Keeper Commander Service Mode REST API v2."""

from __future__ import annotations

import base64
import inspect
import json
import math
import shlex
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

import keeper_manifest._obs as _obs
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.redact import redact_command_output, scrub_diagnostic_context
from keeper_manifest.core.url_guard import (
    require_safe_url as _require_safe_url,
)
from keeper_manifest.core.url_guard import (
    safe_urlopen,
)

_DONE_STATUSES = {"completed", "complete", "success", "succeeded", "done"}
_FAIL_STATUSES = {"failed", "failure", "error", "expired", "cancelled", "canceled"}

# Hardening: prevent SSRF / scheme-abuse (file://, gopher://, ftp://, etc.) AND
# cloud IMDS endpoints (169.254.169.254 etc.).  Both are blocked by url_guard.
_MAX_RESPONSE_BYTES = 1_048_576
_RESPONSE_CHUNK_BYTES = 65_536
# Service Mode can perform tenant-scale operations; five minutes avoids
# premature timeout while still bounding stuck service-mode workers.
DEFAULT_SERVICE_TIMEOUT_SECONDS = 300
DEFAULT_POLL_INTERVAL_SECONDS = 1.0
DEFAULT_RATE_LIMIT_PER_MINUTE = 60
# Retry only transient 429 responses; higher counts can amplify rate limiting.
SERVICE_MODE_MAX_RETRIES = 3
HTTP_TOO_MANY_REQUESTS = 429
RETRY_AFTER_BASE_BACKOFF_SECONDS = 0.5
RETRY_AFTER_MAX_BACKOFF_SECONDS = 2.0

_READONLY_VERBS = frozenset(
    {
        "ls",
        "list",
        "get",
        "search",
        "find-duplicate",
        "whoami",
        "this-device",
        "enterprise-info",
        "audit-report",
        "audit-log",
        "service-status",
        "version",
        "help",
    }
)
_READONLY_SUBVERBS = frozenset({"list", "view", "info", "status", "get"})
_SUBCOMMAND_GROUPS: dict[str, frozenset[str]] = {
    "pam": frozenset(
        {
            "gateway",
            "g",
            "config",
            "c",
            "rotation",
            "r",
            "action",
            "a",
            "tunnel",
            "t",
            "connection",
            "n",
            "rbi",
            "b",
            "project",
            "p",
            "workflow",
            "w",
            "access",
            "ac",
            "universal-sync-config",
            "usc",
            "cnapp",
            "cn",
            "recording",
            "rec",
            "cloud",
            "cl",
            "user",
        }
    ),
    "pedm": frozenset(
        {
            "deployment",
            "d",
            "agent",
            "a",
            "policy",
            "p",
            "collection",
            "c",
            "approval",
            "offline",
            "report",
        }
    ),
    "secrets-manager": frozenset({"app", "client", "share", "token"}),
}


class ServiceOperationTimeoutError(CapabilityError):
    """Raised when a Commander Service Mode operation exceeds its monotonic deadline."""

    def __init__(
        self,
        *,
        phase: str,
        timeout_seconds: float,
        elapsed_seconds: float,
        request_id: str | None = None,
        reason: str | None = None,
        next_action: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> None:
        self.phase = phase
        self.request_id = request_id
        self.timeout_seconds = float(timeout_seconds)
        self.elapsed_seconds = float(elapsed_seconds)
        merged_context: dict[str, Any] = {
            "phase": phase,
            "request_id": request_id,
            "timeout_seconds": self.timeout_seconds,
            "elapsed_seconds": self.elapsed_seconds,
        }
        if context:
            merged_context.update(context)
        default_reason = (
            f"Commander Service Mode operation timed out during {phase} "
            f"after {self.elapsed_seconds:.3f}s (budget {self.timeout_seconds:.3f}s)"
        )
        default_next_action = (
            "inspect Commander Service Mode request status/logs before retrying "
            "or increase KEEPER_SERVICE_TIMEOUT"
        )
        super().__init__(
            reason=reason or default_reason,
            next_action=next_action or default_next_action,
            context=merged_context,
        )


def _validate_non_negative_number(value: int | float, *, name: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < 0
    ):
        raise CapabilityError(
            reason=f"Commander Service Mode {name} must be a finite number >= 0",
            next_action=f"configure a finite non-negative {name}",
        )
    return float(value)


def _accepts_explicit_kwarg(fn: Any, name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    param = sig.parameters.get(name)
    if param is None:
        return False
    return param.kind in (
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.KEYWORD_ONLY,
    )


def _explicit_kwargs(fn: Any, **candidates: Any) -> dict[str, Any]:
    return {name: val for name, val in candidates.items() if _accepts_explicit_kwarg(fn, name)}


def _is_readonly_service_command(command: str) -> bool:
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()
    leading: list[str] = []
    for tok in tokens:
        if not tok:
            continue
        if tok.startswith("-") or "=" in tok:
            break
        leading.append(tok.lower())
    if not leading:
        return False
    verb = leading[0]
    if verb in _READONLY_VERBS:
        return True
    if verb in _SUBCOMMAND_GROUPS:
        if len(leading) < 2:
            return False
        second = leading[1]
        if second in _READONLY_SUBVERBS or (verb == "secrets-manager" and second == "usage"):
            return True
        if second in _SUBCOMMAND_GROUPS[verb] and len(leading) >= 3:
            third = leading[2]
            if third in _READONLY_SUBVERBS:
                return True
            if (
                verb == "pam"
                and second in {"action", "a"}
                and third == "discover"
                and len(leading) >= 4
            ):
                return leading[3] in _READONLY_SUBVERBS
    return False


def _validate_base_url(base_url: str) -> str:
    """Reject non-http(s) schemes, missing hosts, and IMDS endpoints."""
    parsed = urllib.parse.urlparse(base_url)
    is_loopback_http = parsed.hostname in ("localhost", "127.0.0.1", "::1")
    try:
        _require_safe_url(
            base_url,
            context="Commander Service Mode base_url",
            allow_http=is_loopback_http,
            allow_localhost=True,
            allow_private_targets=True,
        )
    except ValueError as exc:
        raise CapabilityError(
            reason=str(exc),
            next_action=(
                "set KEEPER_SERVICE_URL to an http:// or https:// URL with a real host - "
                "file://, gopher://, ftp://, and cloud IMDS addresses are blocked"
            ),
        ) from exc
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise CapabilityError(
            reason="http:// service-mode URLs are only allowed for localhost; use https:// for remote hosts",
            next_action="switch KEEPER_SERVICE_URL to https:// or run the service locally",
        )
    return base_url.rstrip("/")


class CommanderServiceClient:
    """Thin client for Commander's async service-mode queue."""

    def __init__(
        self,
        base_url: str = "http://localhost:4020",
        api_key: str | None = None,
        *,
        timeout: int = DEFAULT_SERVICE_TIMEOUT_SECONDS,
        poll_interval: float = DEFAULT_POLL_INTERVAL_SECONDS,
        rate_limit_per_minute: int = DEFAULT_RATE_LIMIT_PER_MINUTE,
        encrypted: bool = False,
        encryption_key: bytes | str | None = None,
        clock: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> None:
        _validate_non_negative_number(timeout, name="timeout")
        _validate_non_negative_number(poll_interval, name="poll_interval")
        self.base_url = _validate_base_url(base_url)
        self.api_key = api_key or ""
        self.timeout = timeout
        self.poll_interval = poll_interval
        self.rate_limit_per_minute = rate_limit_per_minute
        self.encrypted = encrypted
        self.encryption_key = encryption_key
        self._clock = clock
        self._sleep_fn = sleep_fn

    def _now(self) -> float:
        return self._clock() if self._clock is not None else time.monotonic()

    def _sleep(self, seconds: float) -> None:
        fn = self._sleep_fn if self._sleep_fn is not None else time.sleep
        fn(max(0.0, seconds))

    def _scrub_error(
        self,
        err: CapabilityError,
        *,
        command: str | None = None,
    ) -> CapabilityError:
        extra_secrets = {self.api_key} if self.api_key else set()
        if command or extra_secrets:
            cmd_ref = command or ""
            err.reason = redact_command_output(cmd_ref, err.reason, extra_secrets=extra_secrets)
            if err.next_action:
                err.next_action = redact_command_output(
                    cmd_ref,
                    err.next_action,
                    extra_secrets=extra_secrets,
                )
            err.context = scrub_diagnostic_context(
                err.context,
                command=cmd_ref,
                extra_secrets=extra_secrets,
            )
        return err

    def _timeout_error(
        self,
        *,
        phase: str,
        started_at: float,
        timeout_seconds: float,
        request_id: str | None = None,
        reason: str | None = None,
        next_action: str | None = None,
        context: dict[str, Any] | None = None,
        command: str | None = None,
    ) -> ServiceOperationTimeoutError:
        elapsed = max(0.0, self._now() - started_at)
        err = ServiceOperationTimeoutError(
            phase=phase,
            timeout_seconds=timeout_seconds,
            elapsed_seconds=elapsed,
            request_id=request_id,
            reason=reason,
            next_action=next_action,
            context=context,
        )
        self._scrub_error(err, command=command)
        _obs.record_metric("errors_count", 1, stage="service_http", outcome="timeout")
        return err

    def execute_command(
        self,
        command: str,
        filedata: dict[str, Any] | None = None,
        *,
        timeout: int | float | None = None,
    ) -> dict[str, Any]:
        """Execute a full async submit -> poll -> result operation under one monotonic budget."""
        op_timeout = _validate_non_negative_number(
            self.timeout if timeout is None else timeout,
            name="timeout",
        )
        started_at = self._now()
        deadline = started_at + op_timeout
        if _accepts_explicit_kwarg(self._post_async, "deadline"):
            request_id = self._post_async(
                command,
                filedata,
                **_explicit_kwargs(
                    self._post_async,
                    deadline=deadline,
                    started_at=started_at,
                    op_timeout=op_timeout,
                ),
            )
        else:
            request_id = self._post_async(command, filedata)
        if _accepts_explicit_kwarg(self._poll_status, "deadline"):
            status_payload = self._poll_status(
                request_id,
                timeout=op_timeout,
                **_explicit_kwargs(
                    self._poll_status,
                    deadline=deadline,
                    started_at=started_at,
                    op_timeout=op_timeout,
                    command=command,
                ),
            )
        else:
            status_payload = self._poll_status(request_id, timeout=op_timeout)
        status = _status(status_payload)
        if status in _FAIL_STATUSES:
            _obs.record_metric("errors_count", 1, stage="service_http", outcome="error")
            raise self._scrub_error(
                CapabilityError(
                    reason=f"Commander Service Mode command failed ({status})",
                    next_action="inspect Commander Service Mode request logs",
                    context={"request_id": request_id, "status": status_payload},
                ),
                command=command,
            )
        if status not in _DONE_STATUSES:
            _obs.record_metric("errors_count", 1, stage="service_http", outcome="error")
            raise self._scrub_error(
                CapabilityError(
                    reason=f"Commander Service Mode returned unknown status {status!r}",
                    next_action="check service-mode API v2 compatibility",
                    context={"request_id": request_id, "status": status_payload},
                ),
                command=command,
            )
        if self._now() >= deadline:
            raise self._timeout_error(
                phase="result",
                started_at=started_at,
                timeout_seconds=op_timeout,
                request_id=request_id,
                command=command,
            )
        if _accepts_explicit_kwarg(self._get_result, "deadline"):
            return self._get_result(
                request_id,
                **_explicit_kwargs(
                    self._get_result,
                    deadline=deadline,
                    started_at=started_at,
                    op_timeout=op_timeout,
                    command=command,
                ),
            )
        return self._get_result(request_id)

    def _call_request_json(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        deadline: float | None = None,
        phase: str = "request",
        request_id: str | None = None,
        started_at: float | None = None,
        op_timeout: float | None = None,
        mutating_submit: bool = False,
        command: str | None = None,
    ) -> dict[str, Any]:
        req_fn = self._request_json
        if _accepts_explicit_kwarg(req_fn, "deadline"):
            return req_fn(
                method,
                path,
                body,
                **_explicit_kwargs(
                    req_fn,
                    deadline=deadline,
                    phase=phase,
                    request_id=request_id,
                    started_at=started_at,
                    op_timeout=op_timeout,
                    mutating_submit=mutating_submit,
                    command=command,
                ),
            )
        if body is None:
            return req_fn(method, path)
        return req_fn(method, path, body)

    def _post_async(
        self,
        command: str,
        filedata: dict[str, Any] | None = None,
        *,
        deadline: float | None = None,
        started_at: float | None = None,
        op_timeout: float | None = None,
    ) -> str:
        body: dict[str, Any] = {"command": command}
        if filedata is not None:
            body["filedata"] = filedata
        mutating_submit = not _is_readonly_service_command(command)
        payload = self._call_request_json(
            "POST",
            "/api/v2/executecommand-async",
            body,
            deadline=deadline,
            phase="submit",
            started_at=started_at,
            op_timeout=op_timeout,
            mutating_submit=mutating_submit,
            command=command,
        )
        request_id = _first_str(payload, "request_id", "requestId", "id")
        if not request_id:
            raise self._scrub_error(
                CapabilityError(
                    reason="Commander Service Mode response did not include request_id",
                    next_action="check service-mode API v2 compatibility",
                    context={"response": payload},
                ),
                command=command,
            )
        return request_id

    def _poll_status(
        self,
        request_id: str,
        timeout: int | float | None = None,
        *,
        deadline: float | None = None,
        started_at: float | None = None,
        op_timeout: float | None = None,
        command: str | None = None,
    ) -> dict[str, Any]:
        if deadline is not None:
            started = self._now() if started_at is None else started_at
            budget = float(self.timeout if op_timeout is None else op_timeout)
            while True:
                if self._now() >= deadline:
                    raise self._timeout_error(
                        phase="poll",
                        started_at=started,
                        timeout_seconds=budget,
                        request_id=request_id,
                        command=command,
                    )
                _obs.record_metric("service_http_polls", 1, stage="service_http", outcome="ok")
                payload = self._call_request_json(
                    "GET",
                    f"/api/v2/status/{request_id}",
                    deadline=deadline,
                    phase="poll",
                    request_id=request_id,
                    started_at=started,
                    op_timeout=budget,
                    command=command,
                )
                status = _status(payload)
                if status in _DONE_STATUSES or status in _FAIL_STATUSES:
                    return payload
                remaining = deadline - self._now()
                if remaining <= 0:
                    raise self._timeout_error(
                        phase="poll",
                        started_at=started,
                        timeout_seconds=budget,
                        request_id=request_id,
                        command=command,
                    )
                self._sleep(min(float(self.poll_interval), remaining))

        eff_timeout = _validate_non_negative_number(
            self.timeout if timeout is None else timeout,
            name="timeout",
        )
        local_deadline = self._now() + eff_timeout
        last_payload: dict[str, Any] = {}
        while self._now() <= local_deadline:
            _obs.record_metric("service_http_polls", 1, stage="service_http", outcome="ok")
            payload = self._call_request_json(
                "GET",
                f"/api/v2/status/{request_id}",
                command=command,
            )
            last_payload = payload
            status = _status(payload)
            if status in _DONE_STATUSES or status in _FAIL_STATUSES:
                return payload
            remaining = local_deadline - self._now()
            if eff_timeout == 0 or remaining <= 0:
                break
            self._sleep(min(float(self.poll_interval), remaining))
        return {
            "status": "expired",
            "request_id": request_id,
            "last_status": last_payload,
            "message": f"timed out after {timeout if timeout is not None else self.timeout}s",
        }

    def _get_result(
        self,
        request_id: str,
        *,
        deadline: float | None = None,
        started_at: float | None = None,
        op_timeout: float | None = None,
        command: str | None = None,
    ) -> dict[str, Any]:
        payload = self._call_request_json(
            "GET",
            f"/api/v2/result/{request_id}",
            deadline=deadline,
            phase="result",
            request_id=request_id,
            started_at=started_at,
            op_timeout=op_timeout,
            command=command,
        )
        if self.encrypted:
            return self._decrypt_response(payload)
        return payload

    def _request_json(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        deadline: float | None = None,
        phase: str = "request",
        request_id: str | None = None,
        started_at: float | None = None,
        op_timeout: float | None = None,
        mutating_submit: bool = False,
        command: str | None = None,
    ) -> dict[str, Any]:
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "api-key": self.api_key,
        }
        request = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers=headers,
            method=method,
        )
        started = self._now() if started_at is None else started_at
        budget = float(self.timeout if op_timeout is None else op_timeout)
        eff_deadline = (started + budget) if (deadline is None and budget > 0) else deadline
        with _obs.phase_span("service_http"):
            for attempt in range(SERVICE_MODE_MAX_RETRIES):
                if deadline is not None or (eff_deadline is not None and attempt > 0):
                    assert eff_deadline is not None
                    remaining = eff_deadline - self._now()
                    if remaining <= 0:
                        raise self._timeout_error(
                            phase=phase,
                            started_at=started,
                            timeout_seconds=budget,
                            request_id=request_id,
                            command=command,
                        )
                    req_timeout: int | float = remaining
                else:
                    req_timeout = self.timeout
                _obs.record_metric("service_http_requests", 1, stage="service_http", outcome="ok")
                if data is not None:
                    _obs.record_metric(
                        "request_bytes", len(data), stage="service_http", outcome="ok"
                    )
                try:
                    try:
                        urlopen_ctx = safe_urlopen(
                            request, timeout=req_timeout, allow_private_targets=True
                        )
                    except TypeError:
                        urlopen_ctx = safe_urlopen(request, timeout=req_timeout)
                    with urlopen_ctx as response:
                        raw_bytes = _read_response_bytes(
                            response,
                            on_chunk=(
                                (
                                    lambda: self._check_stream_deadline(
                                        deadline=eff_deadline,
                                        phase=phase,
                                        started_at=started,
                                        timeout_seconds=budget,
                                        request_id=request_id,
                                        command=command,
                                    )
                                )
                                if eff_deadline is not None
                                else None
                            ),
                        )
                    _obs.record_metric(
                        "response_bytes", len(raw_bytes), stage="service_http", outcome="ok"
                    )
                    if eff_deadline is not None and self._now() > eff_deadline:
                        raise self._timeout_error(
                            phase=phase,
                            started_at=started,
                            timeout_seconds=budget,
                            request_id=request_id,
                            command=command,
                        )

                    raw = raw_bytes.decode("utf-8")
                    if not raw.strip():
                        return {}
                    parsed = json.loads(raw)
                    if not isinstance(parsed, dict):
                        return {"result": parsed}
                    return parsed
                except urllib.error.HTTPError as exc:
                    err_body = _http_error_json_body(exc)
                    next_action = _service_mode_next_action(exc.code, err_body)
                    can_retry_429 = (
                        exc.code == HTTP_TOO_MANY_REQUESTS
                        and attempt < SERVICE_MODE_MAX_RETRIES - 1
                        and (
                            not mutating_submit
                            or (
                                err_body.get("result_code") == "rate_limited"
                                and _first_str(err_body, "request_id", "requestId", "id") is None
                            )
                        )
                    )
                    if can_retry_429:
                        hdrs = getattr(exc, "headers", None)
                        retry_after = hdrs.get("Retry-After") if hdrs is not None else None
                        delay = _retry_delay(retry_after, attempt=attempt)
                        if eff_deadline is not None:
                            remaining = eff_deadline - self._now()
                            if remaining <= 0 or delay >= remaining:
                                raw_code = err_body.get("result_code")
                                safe_code = (
                                    raw_code.strip()
                                    if isinstance(raw_code, str) and raw_code.strip()
                                    else "rate_limited"
                                )
                                raise self._timeout_error(
                                    phase=phase,
                                    started_at=started,
                                    timeout_seconds=budget,
                                    request_id=request_id,
                                    next_action=(
                                        f"Commander Service Mode rate limit (HTTP 429, "
                                        f"result_code={safe_code}) retry delay ({delay:.3f}s) "
                                        "exceeds remaining operation budget; backoff and retry "
                                        "or increase KEEPER_SERVICE_TIMEOUT"
                                    ),
                                    context={
                                        "http_status": exc.code,
                                        "path": path,
                                        "result_code": safe_code,
                                        "retry_after_seconds": delay,
                                    },
                                    command=command,
                                ) from exc
                        _obs.record_metric(
                            "service_http_429_retries",
                            1,
                            stage="service_http",
                            outcome="retried",
                        )
                        self._sleep(delay)
                        continue
                    _obs.record_metric("errors_count", 1, stage="service_http", outcome="error")
                    raise self._scrub_error(
                        CapabilityError(
                            reason=f"Commander Service Mode HTTP {exc.code} for {method} {path}",
                            next_action=next_action,
                            context={
                                "http_status": exc.code,
                                "path": path,
                                "body": err_body or None,
                            },
                        ),
                        command=command,
                    ) from exc
                except urllib.error.URLError as exc:
                    if isinstance(exc.reason, TimeoutError) or (
                        eff_deadline is not None and self._now() >= eff_deadline
                    ):
                        raise self._timeout_error(
                            phase=phase,
                            started_at=started,
                            timeout_seconds=budget,
                            request_id=request_id,
                            command=command,
                        ) from exc
                    _obs.record_metric("errors_count", 1, stage="service_http", outcome="error")
                    raise self._scrub_error(
                        CapabilityError(
                            reason=f"Commander Service Mode request failed for {method} {path}: {exc}",
                            next_action="start `keeper server --service-mode` and verify KEEPER_SERVICE_URL",
                            context={"path": path},
                        ),
                        command=command,
                    ) from exc
                except TimeoutError as exc:
                    raise self._timeout_error(
                        phase=phase,
                        started_at=started,
                        timeout_seconds=budget,
                        request_id=request_id,
                        command=command,
                    ) from exc
                except json.JSONDecodeError as exc:
                    _obs.record_metric("errors_count", 1, stage="service_http", outcome="error")
                    raise self._scrub_error(
                        CapabilityError(
                            reason=f"Commander Service Mode returned non-JSON for {method} {path}",
                            next_action="check service-mode API v2 compatibility",
                        ),
                        command=command,
                    ) from exc
            _obs.record_metric("errors_count", 1, stage="service_http", outcome="error")
            raise self._scrub_error(
                CapabilityError(
                    reason=f"Commander Service Mode rate limit retry exhausted for {method} {path}",
                    next_action="reduce request rate or raise service-mode limits",
                    context={"rate_limit_per_minute": self.rate_limit_per_minute},
                ),
                command=command,
            )

    def _check_stream_deadline(
        self,
        *,
        deadline: float,
        phase: str,
        started_at: float,
        timeout_seconds: float,
        request_id: str | None,
        command: str | None,
    ) -> None:
        if self._now() > deadline:
            raise self._timeout_error(
                phase=phase,
                started_at=started_at,
                timeout_seconds=timeout_seconds,
                request_id=request_id,
                command=command,
            )

    def _decrypt_response(self, payload: dict[str, Any]) -> dict[str, Any]:
        ciphertext_b64 = _first_str(payload, "ciphertext", "encrypted_data", "data")
        nonce_b64 = _first_str(payload, "nonce", "iv")
        tag_b64 = _first_str(payload, "tag")
        if not ciphertext_b64 or not nonce_b64:
            return payload
        if self.encryption_key is None:
            raise CapabilityError(
                reason="encrypted Commander Service Mode response needs encryption_key",
                next_action="configure AES-256 GCM key or disable encrypted response mode",
            )
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as exc:
            raise CapabilityError(
                reason="AES-GCM response decryption needs cryptography installed",
                next_action="pip install cryptography or disable encrypted response mode",
            ) from exc

        key = _decode_key(self.encryption_key)
        ciphertext = base64.b64decode(ciphertext_b64)
        if tag_b64:
            ciphertext += base64.b64decode(tag_b64)
        nonce = base64.b64decode(nonce_b64)
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
        parsed = json.loads(plaintext.decode("utf-8"))
        if not isinstance(parsed, dict):
            return {"result": parsed}
        return parsed


def _first_str(payload: dict[str, Any], *keys: str) -> str | None:
    for key in keys:
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _http_error_json_body(exc: urllib.error.HTTPError) -> dict[str, Any]:
    try:
        raw = exc.read(_MAX_RESPONSE_BYTES + 1)
    except Exception:  # noqa: BLE001
        return {}
    if not raw:
        return {}
    if len(raw) > _MAX_RESPONSE_BYTES:
        return {}
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _service_mode_next_action(http_status: int, body: dict[str, Any]) -> str:
    """Prefer Commander release-tip JSON 429 fields (``error`` / ``result_code``)."""
    for key in ("next_action", "error", "message"):
        value = body.get(key)
        if isinstance(value, str) and value.strip():
            text = value.strip()
            if http_status == HTTP_TOO_MANY_REQUESTS:
                result_code = body.get("result_code")
                if isinstance(result_code, str) and result_code.strip():
                    return (
                        f"{text} (result_code={result_code.strip()}); "
                        "backoff and retry, or raise service-mode rate limits"
                    )
                return f"{text}; backoff and retry, or raise service-mode rate limits"
            return text
    if http_status == HTTP_TOO_MANY_REQUESTS:
        return "Commander Service Mode rate limit (HTTP 429); backoff and retry"
    return "check service-mode logs, API key, and rate limits"


def _read_response_bytes(
    response: Any,
    *,
    on_chunk: Callable[[], None] | None = None,
) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        try:
            chunk = response.read(_RESPONSE_CHUNK_BYTES)
        except TypeError:
            chunk = response.read()
            if on_chunk is not None:
                on_chunk()
            if len(chunk) > _MAX_RESPONSE_BYTES:
                _obs.record_metric(
                    "output_truncated_count", 1, stage="service_http", outcome="truncated"
                )
                _obs.record_metric("errors_count", 1, stage="service_http", outcome="truncated")
                raise CapabilityError(
                    reason=f"Commander Service Mode response exceeded {_MAX_RESPONSE_BYTES} bytes",
                    next_action="reduce service-mode response size or page the request",
                )
            return chunk
        if on_chunk is not None:
            on_chunk()
        if not chunk:
            break
        total += len(chunk)
        if total > _MAX_RESPONSE_BYTES:
            _obs.record_metric(
                "output_truncated_count", 1, stage="service_http", outcome="truncated"
            )
            _obs.record_metric("errors_count", 1, stage="service_http", outcome="truncated")
            raise CapabilityError(
                reason=f"Commander Service Mode response exceeded {_MAX_RESPONSE_BYTES} bytes",
                next_action="reduce service-mode response size or page the request",
            )
        chunks.append(chunk)
        if len(chunk) < _RESPONSE_CHUNK_BYTES:
            break
    return b"".join(chunks)


def _status(payload: dict[str, Any]) -> str:
    value = payload.get("status") or payload.get("state") or payload.get("request_status")
    return str(value or "").strip().lower()


def _retry_delay(retry_after: str | None, *, attempt: int) -> float:
    if retry_after:
        try:
            delay = float(retry_after)
            if math.isfinite(delay):
                return max(0.0, delay)
        except ValueError:
            pass
    return min(RETRY_AFTER_MAX_BACKOFF_SECONDS, RETRY_AFTER_BASE_BACKOFF_SECONDS * (2**attempt))


def _decode_key(value: bytes | str) -> bytes:
    if isinstance(value, bytes):
        return value
    try:
        return base64.b64decode(value)
    except ValueError:
        return value.encode("utf-8")


__all__ = ["CommanderServiceClient", "ServiceOperationTimeoutError"]
