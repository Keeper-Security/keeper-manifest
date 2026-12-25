"""Service Mode transport helpers for CommanderCliProvider.

:internal: Imported by ``transport._TransportMixin``; not a public API.
"""

from __future__ import annotations

import os
import subprocess
import time
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.redact import (
    _redact_argv,
    extract_structured_secrets,
    redact_command_output,
    scrub_diagnostic_context,
)
from keeper_manifest.providers._commander_cli_helpers import _service_mode_command_payload
from keeper_manifest.providers.commander_cli import (
    _SERVICE_MODE_DONE_STATUSES,
    _SERVICE_MODE_FAIL_STATUSES,
    _service_mode_failure_reason,
    _service_mode_output,
    _service_mode_status,
)
from keeper_manifest.providers.service_client import (
    ServiceOperationTimeoutError,
    _accepts_explicit_kwarg,
    _explicit_kwargs,
    _validate_non_negative_number,
)

if TYPE_CHECKING:
    pass


def _scrub_service_mode_capability_error(
    exc: CapabilityError,
    *,
    command: list[str],
    extra_secrets: set[str],
) -> None:
    exc.reason = redact_command_output(command, exc.reason, extra_secrets=extra_secrets)
    if exc.next_action:
        exc.next_action = redact_command_output(
            command,
            exc.next_action,
            extra_secrets=extra_secrets,
        )
    exc.context = scrub_diagnostic_context(
        exc.context,
        command=command,
        extra_secrets=extra_secrets,
    )


class _ServiceModeTransportMixin:
    """Method carrier for Commander Service Mode command transport."""

    if TYPE_CHECKING:
        _bin_path: str | None
        _config: str | None
        _password: str | None
        _service_api_key: str | None
        _service_autostart: bool
        _service_client: Any | None
        _service_ready: bool
        _service_start_timeout: float
        _service_timeout: int
        _service_url: str

    def _get_service_mode_client(self, *, require_api_key: bool) -> Any:
        if require_api_key and not self._service_api_key and self._service_client is None:
            raise CapabilityError(
                reason="Commander Service Mode API key is required when KEEPER_SERVICE_MODE=1",
                next_action="set KEEPER_SERVICE_API_KEY, or unset KEEPER_SERVICE_MODE",
            )
        if self._service_client is None:
            from keeper_manifest.providers.service_client import CommanderServiceClient

            self._service_client = CommanderServiceClient(
                self._service_url,
                self._service_api_key or "",
                timeout=self._service_timeout,
            )
        return self._service_client

    def _service_mode_health_ok(
        self,
        *,
        deadline: float | None = None,
        started_at: float | None = None,
        op_timeout: float | None = None,
    ) -> bool:
        try:
            client = self._get_service_mode_client(require_api_key=False)
            req_fn = client._request_json
            if deadline is not None and _accepts_explicit_kwarg(req_fn, "deadline"):
                payload = req_fn(
                    "GET",
                    "/health",
                    **_explicit_kwargs(
                        req_fn,
                        deadline=deadline,
                        phase="health",
                        started_at=started_at,
                        op_timeout=op_timeout,
                    ),
                )
            else:
                payload = req_fn("GET", "/health")
        except (CapabilityError, TimeoutError):
            return False
        return _service_mode_status(payload) == "ok"

    def _ensure_service_mode_ready(self) -> None:
        if self._service_ready:
            return
        start_budget = _validate_non_negative_number(
            self._service_start_timeout,
            name="service_start_timeout",
        )
        client = self._service_client
        clock_fn = (
            client._now
            if (
                client is not None
                and getattr(client, "_clock", None) is not None
                and callable(getattr(client, "_now", None))
            )
            else time.monotonic
        )
        sleep_fn = (
            client._sleep
            if (
                client is not None
                and getattr(client, "_sleep_fn", None) is not None
                and callable(getattr(client, "_sleep", None))
            )
            else time.sleep
        )
        probe_started = float(clock_fn())
        probe_deadline = probe_started + max(0.05, start_budget)
        if self._service_mode_health_ok(
            deadline=probe_deadline,
            started_at=probe_started,
            op_timeout=max(0.05, start_budget),
        ):
            self._service_ready = True
            return
        if not self._service_autostart:
            raise CapabilityError(
                reason="Commander Service Mode is not reachable",
                next_action=(
                    "start `keeper service-start`, verify KEEPER_SERVICE_URL, "
                    "or unset KEEPER_SERVICE_MODE"
                ),
            )
        self._start_service_mode()
        ready_started = float(clock_fn())
        deadline = ready_started + start_budget
        while True:
            if self._service_mode_health_ok(
                deadline=deadline,
                started_at=ready_started,
                op_timeout=start_budget,
            ):
                self._service_ready = True
                return
            remaining = deadline - float(clock_fn())
            if remaining <= 0:
                break
            sleep_fn(min(0.25, remaining))
        raise CapabilityError(
            reason="Commander Service Mode did not become healthy after service-start",
            next_action=(
                "run `keeper service-status`, inspect Commander service logs, "
                "and verify KEEPER_SERVICE_URL matches the configured port"
            ),
        )

    def _start_service_mode(self) -> None:
        if not self._bin_path:
            raise CapabilityError(
                reason="Commander Service Mode is not reachable and keeper CLI is not on PATH",
                next_action=(
                    "start Commander Service Mode separately, set KEEPER_SERVICE_URL / "
                    "KEEPER_SERVICE_API_KEY, or install Keeper Commander and set KEEPER_BIN"
                ),
            )
        base = [self._bin_path, "--batch-mode"]
        if self._config:
            base += ["--config", self._config]
        env = os.environ.copy()
        if self._password:
            env["KEEPER_PASSWORD"] = self._password
        # Imported lazily: `transport` imports this module, so a top-level import
        # would be circular.
        from keeper_manifest.providers._commander_mixins.transport import (  # noqa: PLC0415
            _bounded_subprocess_run,
        )

        try:
            # Route through the bounded helper like every other Commander call in
            # this layer: `capture_output=True` buffered the child's entire output in
            # memory with no ceiling.
            result = _bounded_subprocess_run(
                base + ["service-start"],
                timeout=self._service_timeout,
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            raise CapabilityError(
                reason=f"keeper service-start timed out after {self._service_timeout}s",
                next_action="inspect Commander service logs and retry service-start manually",
            ) from exc
        if result.returncode != 0:
            extra_start_secrets = [
                s
                for s in (getattr(self, "_password", None), getattr(self, "_service_api_key", None))
                if isinstance(s, str) and s
            ]
            clean_stdout = redact_command_output(
                ["service-start"],
                result.stdout or "",
                extra_secrets=extra_start_secrets,
            )[-4000:]
            clean_stderr = redact_command_output(
                ["service-start"],
                result.stderr or "",
                extra_secrets=extra_start_secrets,
            )[-4000:]
            raise CapabilityError(
                reason=f"keeper service-start failed (rc={result.returncode})",
                context={"stdout": clean_stdout, "stderr": clean_stderr},
                next_action=(
                    "run `keeper service-create` once, then `keeper service-start`; "
                    "set KEEPER_SERVICE_API_KEY for Keeper Manifest"
                ),
            )

    def _run_service_mode_cmd(self, args: list[str]) -> str:
        client = self._get_service_mode_client(require_api_key=True)
        command, filedata = _service_mode_command_payload(args)
        extra_secrets = extract_structured_secrets(filedata)
        for attr in ("_password", "_service_api_key"):
            val = getattr(self, attr, None)
            if isinstance(val, str) and val:
                extra_secrets.add(val)
        for client_attr in ("api_key", "_api_key"):
            client_val = getattr(client, client_attr, None)
            if isinstance(client_val, str) and client_val:
                extra_secrets.add(client_val)
        self._ensure_service_mode_ready()
        op_timeout = _validate_non_negative_number(self._service_timeout, name="service_timeout")
        clock_fn = getattr(client, "_now", None) or time.monotonic
        started_at = float(clock_fn())
        deadline = started_at + op_timeout
        deadline_aware = hasattr(client, "_now") or _accepts_explicit_kwarg(
            client._post_async, "deadline"
        )
        safe_cmd = " ".join(_redact_argv(args))
        request_id: str | None = None
        try:
            if _accepts_explicit_kwarg(client._post_async, "deadline"):
                request_id = client._post_async(
                    command,
                    filedata,
                    **_explicit_kwargs(
                        client._post_async,
                        deadline=deadline,
                        started_at=started_at,
                        op_timeout=op_timeout,
                    ),
                )
            else:
                request_id = client._post_async(command, filedata)
            if _accepts_explicit_kwarg(client._poll_status, "deadline"):
                status_payload = client._poll_status(
                    request_id,
                    self._service_timeout,
                    **_explicit_kwargs(
                        client._poll_status,
                        deadline=deadline,
                        started_at=started_at,
                        op_timeout=op_timeout,
                    ),
                )
            else:
                status_payload = client._poll_status(request_id, self._service_timeout)
        except CapabilityError as exc:
            _scrub_service_mode_capability_error(exc, command=args, extra_secrets=extra_secrets)
            raise
        except TimeoutError as exc:
            timeout_err = ServiceOperationTimeoutError(
                phase="submit" if request_id is None else "poll",
                timeout_seconds=op_timeout,
                elapsed_seconds=max(0.0, float(clock_fn()) - started_at),
                request_id=request_id,
            )
            _scrub_service_mode_capability_error(
                timeout_err, command=args, extra_secrets=extra_secrets
            )
            raise timeout_err from exc
        except Exception as exc:
            clean = redact_command_output(args, str(exc), extra_secrets=extra_secrets)
            raise CapabilityError(
                reason=f"Commander Service Mode request failed: {type(exc).__name__}: {clean}",
                next_action="inspect Commander Service Mode connectivity and request logs",
            ) from exc
        status = _service_mode_status(status_payload)
        if status in _SERVICE_MODE_FAIL_STATUSES:
            raw_reason = _service_mode_failure_reason(
                status_payload,
                fallback=f"Commander Service Mode command {safe_cmd!r} {status}",
            )
            raise CapabilityError(
                reason=redact_command_output(args, raw_reason, extra_secrets=extra_secrets),
                next_action="inspect Commander Service Mode request logs and retry after fixing the command",
                context=scrub_diagnostic_context(
                    {"request_id": request_id, "status": status_payload},
                    command=args,
                    extra_secrets=extra_secrets,
                ),
            )
        if status not in _SERVICE_MODE_DONE_STATUSES:
            clean_status = redact_command_output(args, str(status), extra_secrets=extra_secrets)
            raise CapabilityError(
                reason=f"Commander Service Mode returned unknown status {clean_status!r}",
                next_action="check service-mode API v2 compatibility",
                context=scrub_diagnostic_context(
                    {"request_id": request_id, "status": status_payload},
                    command=args,
                    extra_secrets=extra_secrets,
                ),
            )
        try:
            if deadline_aware and float(clock_fn()) >= deadline:
                raise ServiceOperationTimeoutError(
                    phase="result",
                    timeout_seconds=op_timeout,
                    elapsed_seconds=max(0.0, float(clock_fn()) - started_at),
                    request_id=request_id,
                )
            if _accepts_explicit_kwarg(client._get_result, "deadline"):
                result = client._get_result(
                    request_id,
                    **_explicit_kwargs(
                        client._get_result,
                        deadline=deadline,
                        started_at=started_at,
                        op_timeout=op_timeout,
                    ),
                )
            else:
                result = client._get_result(request_id)
        except CapabilityError as exc:
            _scrub_service_mode_capability_error(exc, command=args, extra_secrets=extra_secrets)
            raise
        except TimeoutError as exc:
            timeout_err = ServiceOperationTimeoutError(
                phase="result",
                timeout_seconds=op_timeout,
                elapsed_seconds=max(0.0, float(clock_fn()) - started_at),
                request_id=request_id,
            )
            _scrub_service_mode_capability_error(
                timeout_err, command=args, extra_secrets=extra_secrets
            )
            raise timeout_err from exc
        except Exception as exc:
            clean = redact_command_output(args, str(exc), extra_secrets=extra_secrets)
            raise CapabilityError(
                reason=f"Commander Service Mode result fetch failed: {type(exc).__name__}: {clean}",
                next_action="inspect Commander Service Mode result output",
            ) from exc
        result_status = _service_mode_status(result) if isinstance(result, dict) else ""
        if result_status in _SERVICE_MODE_FAIL_STATUSES:
            raw_reason = _service_mode_failure_reason(
                result,
                fallback=f"command {safe_cmd!r} failed",
            )
            raise CapabilityError(
                reason=redact_command_output(args, raw_reason, extra_secrets=extra_secrets),
                next_action="inspect Commander Service Mode result output",
                context=scrub_diagnostic_context(
                    {"request_id": request_id, "result": result},
                    command=args,
                    extra_secrets=extra_secrets,
                ),
            )
        return _service_mode_output(result)
