"""Tests for Keeper Manifest structured logging helpers."""

from __future__ import annotations

import json
import logging
import sys
from typing import Any

import pytest

import keeper_manifest._obs as obs
from keeper_manifest._obs import (
    JSONFormatter,
    configure_json_logging,
    get_correlation_id,
    log_event,
    set_correlation_id,
)


def _format(message: str, *, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    record = logging.LogRecord("keeper_manifest.test", logging.INFO, __file__, 1, message, (), None)
    for key, value in (extra or {}).items():
        setattr(record, key, value)
    return json.loads(JSONFormatter().format(record))


def test_json_formatter_outputs_well_formed_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_CORRELATION_ID", "corr-json")
    obs._CORRELATION_ID.set(None)

    payload = _format("hello")

    assert payload["message"] == "hello"
    assert payload["level"] == "info"
    assert payload["correlation_id"] == "corr-json"


def test_json_formatter_escapes_special_chars() -> None:
    payload = _format('line1\nquote " slash \\')

    encoded = json.dumps(payload)
    assert "\\n" in encoded
    assert payload["message"] == 'line1\nquote " slash \\'


def test_json_formatter_redacts_known_secret_fields() -> None:
    payload = _format("event", extra={"api_key": "sk-testSECRETSECRETSECRET", "safe": "visible"})

    assert payload["api_key"] == "<redacted>"
    assert payload["safe"] == "visible"


def test_env_log_level_respects_keeper_manifest_log_level(monkeypatch: pytest.MonkeyPatch) -> None:
    logger = logging.getLogger("keeper_manifest")
    logger.handlers.clear()
    monkeypatch.setenv("KEEPER_MANIFEST_JSON_LOGS", "1")
    monkeypatch.setenv("KEEPER_MANIFEST_LOG_LEVEL", "DEBUG")

    configure_json_logging()

    assert logger.level == logging.DEBUG
    logger.handlers.clear()


def test_env_log_level_falls_back_to_info(monkeypatch: pytest.MonkeyPatch) -> None:
    logger = logging.getLogger("keeper_manifest")
    logger.handlers.clear()
    monkeypatch.setenv("KEEPER_MANIFEST_JSON_LOGS", "1")
    monkeypatch.setenv("KEEPER_MANIFEST_LOG_LEVEL", "not-a-level")

    configure_json_logging()

    assert logger.level == logging.INFO
    logger.handlers.clear()


def test_correlation_id_propagates_through_nested_calls() -> None:
    set_correlation_id("outer-correlation")

    def nested() -> str:
        return get_correlation_id()

    assert nested() == "outer-correlation"


def test_correlation_id_generates_when_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KEEPER_MANIFEST_CORRELATION_ID", raising=False)
    obs._CORRELATION_ID.set(None)

    generated = get_correlation_id()

    assert generated
    assert get_correlation_id() == generated


def test_log_event_includes_correlation_id(caplog: pytest.LogCaptureFixture) -> None:
    set_correlation_id("event-correlation")
    logger = logging.getLogger("keeper_manifest.test.event")

    with caplog.at_level(logging.INFO, logger="keeper_manifest.test.event"):
        log_event(logger, "unit.event", subject="value")

    assert caplog.records[0].correlation_id == "event-correlation"
    assert caplog.records[0].subject == "value"


def test_nested_secret_records_are_redacted() -> None:
    payload = _format(
        "nested", extra={"record": {"password": "hunter2", "child": {"token": "abc"}}}
    )

    assert payload["record"]["password"] == "<redacted>"
    assert payload["record"]["child"]["token"] == "<redacted>"


def test_json_formatter_redacts_event_exception_and_repr() -> None:
    class SecretRepr:
        def __repr__(self) -> str:
            return "SecretRepr(token=abc123)"

    record = logging.LogRecord("keeper_manifest.test", logging.ERROR, __file__, 1, "boom", (), None)
    record.event = "api_key=abc123"
    record.obj = SecretRepr()
    try:
        raise RuntimeError("failed")
    except RuntimeError:
        record.exc_info = sys.exc_info()

    payload = json.loads(JSONFormatter().format(record))

    assert payload["event"] == "<redacted>"
    assert payload["obj"] == "SecretRepr(<redacted>"
    assert "RuntimeError" in payload["exc_info"]


def test_configure_json_logging_is_idempotent(monkeypatch: pytest.MonkeyPatch) -> None:
    logger = logging.getLogger("keeper_manifest")
    logger.handlers.clear()
    monkeypatch.setenv("KEEPER_MANIFEST_JSON_LOGS", "1")

    configure_json_logging()
    configure_json_logging()

    assert (
        sum(
            1
            for handler in logger.handlers
            if getattr(handler, "_keeper_manifest_json_handler", False)
        )
        == 1
    )
    logger.handlers.clear()


# ---------------------------------------------------------------------------
# Slice 3D (KM-21 / KM-22): Opt-in bounded RunTelemetry & seam instrumentation
# ---------------------------------------------------------------------------


def _extract_stage_records(stages: Any) -> list[dict[str, Any]]:
    """Normalize ``snapshot()['stages']`` whether keyed by stage or stored as a list."""
    if isinstance(stages, list):
        return [dict(item) for item in stages if isinstance(item, dict)]
    if isinstance(stages, dict):
        out: list[dict[str, Any]] = []
        for stage_name, entry in stages.items():
            if isinstance(entry, dict):
                merged = {"stage": stage_name, **entry}
                out.append(merged)
            elif isinstance(entry, (int, float)):
                out.append({"stage": stage_name, "elapsed_ms": float(entry)})
        return out
    return []


def test_km21_obs_contract_exports_and_finite_label_sets() -> None:
    expected_stages = frozenset(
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
    expected_outcomes = frozenset(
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
    expected_counters = frozenset(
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

    stage_labels = getattr(obs, "STAGE_LABELS", None)
    outcome_labels = getattr(obs, "OUTCOME_LABELS", None)
    counter_names = getattr(obs, "COUNTER_NAMES", None)

    assert isinstance(stage_labels, frozenset)
    assert stage_labels == expected_stages
    assert isinstance(outcome_labels, frozenset)
    assert outcome_labels == expected_outcomes
    assert isinstance(counter_names, frozenset)
    assert counter_names == expected_counters

    for symbol in (
        "RunTelemetry",
        "current_telemetry",
        "is_telemetry_enabled",
        "telemetry_scope",
        "record_metric",
        "increment_counter",
        "phase_span",
    ):
        assert hasattr(obs, symbol), f"missing _obs export: {symbol}"

    assert getattr(obs, "increment_counter") is getattr(obs, "record_metric")


def test_km21_telemetry_default_off_zero_stdio_and_env_activation(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("KEEPER_MANIFEST_JSON_LOGS", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_TELEMETRY", raising=False)

    current_telemetry = getattr(obs, "current_telemetry")
    is_telemetry_enabled = getattr(obs, "is_telemetry_enabled")
    record_metric = getattr(obs, "record_metric")
    increment_counter = getattr(obs, "increment_counter")
    phase_span = getattr(obs, "phase_span")
    telemetry_scope = getattr(obs, "telemetry_scope")

    assert current_telemetry() is None
    assert is_telemetry_enabled() is False

    record_metric("commander_subprocess_calls", 1, stage="transport", outcome="ok")
    increment_counter("stdout_bytes", 512, stage="transport", outcome="ok")
    with phase_span("discover"):
        pass

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""

    monkeypatch.setenv("KEEPER_MANIFEST_TELEMETRY", "1")
    assert is_telemetry_enabled() is True
    with telemetry_scope(enabled=False) as disabled_tel:
        assert disabled_tel.enabled is False
        assert is_telemetry_enabled() is False
        record_metric("commander_subprocess_calls", 3, stage="transport", outcome="ok")
        assert disabled_tel.snapshot()["counters"].get("commander_subprocess_calls", 0) == 0


def test_km21_run_telemetry_scope_nesting_deepcopy_and_reset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("KEEPER_MANIFEST_JSON_LOGS", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_TELEMETRY", raising=False)

    RunTelemetry = getattr(obs, "RunTelemetry")
    current_telemetry = getattr(obs, "current_telemetry")
    is_telemetry_enabled = getattr(obs, "is_telemetry_enabled")
    telemetry_scope = getattr(obs, "telemetry_scope")
    record_metric = getattr(obs, "record_metric")
    phase_span = getattr(obs, "phase_span")

    with RunTelemetry(correlation_id="corr-outer") as outer:
        assert current_telemetry() is outer
        assert is_telemetry_enabled() is True
        record_metric("sync_down_executed", 1, stage="sync_down", outcome="ok")

        with telemetry_scope(correlation_id="corr-inner") as inner:
            assert current_telemetry() is inner
            record_metric("cache_hits", 4, stage="bundle", outcome="cache_hit")
            with phase_span("bundle"):
                pass
            with pytest.raises(ValueError, match="synthetic stage failure"):
                with phase_span("apply"):
                    raise ValueError("synthetic stage failure")

            inner_snap = inner.snapshot()
            assert inner_snap["correlation_id"] == "corr-inner"
            assert inner_snap["enabled"] is True
            assert inner_snap["counters"]["cache_hits"] == 4
            stage_rows = _extract_stage_records(inner_snap["stages"])
            stage_names = {row["stage"] for row in stage_rows}
            assert {"bundle", "apply"} <= stage_names

            # Mutating returned snapshot must never mutate internal state.
            inner_snap["counters"]["cache_hits"] = 9999
            inner_snap["stages"].clear()
            assert inner.snapshot()["counters"]["cache_hits"] == 4
            assert len(_extract_stage_records(inner.snapshot()["stages"])) >= 2

            inner.reset()
            reset_snap = inner.snapshot()
            assert reset_snap["counters"].get("cache_hits", 0) == 0
            assert _extract_stage_records(reset_snap["stages"]) == []

        assert current_telemetry() is outer
        assert outer.snapshot()["counters"]["sync_down_executed"] == 1
        assert outer.snapshot()["counters"].get("cache_hits", 0) == 0

    assert current_telemetry() is None


def test_km21_finite_label_coercion_and_zero_canary_leak_in_snapshot_and_stderr(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    logger = logging.getLogger("keeper_manifest")
    logger.handlers.clear()
    monkeypatch.setenv("KEEPER_MANIFEST_JSON_LOGS", "1")
    configure_json_logging(level=logging.INFO)

    telemetry_scope = getattr(obs, "telemetry_scope")
    record_metric = getattr(obs, "record_metric")
    phase_span = getattr(obs, "phase_span")

    uid_canary = "AbCdEfGhIjKlMnOpQrStUv"
    email_canary = "secops-canary@acme-internal.example"
    secret_canary = "sk-liveSecretCanaryValue1234567890"  # pragma: allowlist secret
    argv_canary = "--password=PlaintextArgvCanary99!"  # pragma: allowlist secret
    path_canary = "/Users/alice/.keeper/secret-config-canary.json"

    try:
        with telemetry_scope(correlation_id=f"corr token={secret_canary}") as tel:
            tel.increment(
                f"unbounded_counter_{uid_canary}",
                1,
                stage=f"stage_{email_canary}",
                outcome=f"outcome_{argv_canary}",
            )
            record_metric(
                "commander_subprocess_calls",
                2,
                stage=f"custom_{path_canary}",
                outcome=f"custom_{uid_canary}",
            )
            tel.record_stage(
                f"raw_stage_{uid_canary}",
                12.5,
                outcome=f"raw_outcome_{secret_canary}",
            )
            with phase_span(f"dynamic_{email_canary}"):
                pass
            log_event(
                logger,
                "transport.cmd.complete",
                api_key=secret_canary,
                detail=f"ran {argv_canary}",
            )
            snap = tel.snapshot()
    finally:
        logger.handlers.clear()

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.strip() != ""

    serialized_snap = json.dumps(snap, sort_keys=True)
    for canary in (uid_canary, email_canary, secret_canary, argv_canary, path_canary):
        assert canary not in serialized_snap
    for canary in (secret_canary, "PlaintextArgvCanary99!"):
        assert canary not in captured.err

    assert snap["counters"]["commander_subprocess_calls"] == 2
    stage_rows = _extract_stage_records(snap["stages"])
    assert any(row["stage"] == "other" for row in stage_rows)
    stage_allowlist = getattr(obs, "STAGE_LABELS")
    outcome_allowlist = getattr(obs, "OUTCOME_LABELS")
    for row in stage_rows:
        assert row["stage"] in stage_allowlist
        if "outcome" in row and isinstance(row["outcome"], str):
            assert row["outcome"] in outcome_allowlist


def test_km21_telemetry_fault_isolation_never_alters_success_or_masks_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core.errors import CapabilityError

    telemetry_scope = getattr(obs, "telemetry_scope")
    record_metric = getattr(obs, "record_metric")
    phase_span = getattr(obs, "phase_span")

    with telemetry_scope() as tel:
        monkeypatch.setattr(
            tel,
            "increment",
            lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("broken increment hook")),
        )
        monkeypatch.setattr(
            tel,
            "record_stage",
            lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("broken stage hook")),
        )

        # Operational success must succeed even when telemetry hooks raise.
        record_metric("commander_subprocess_calls", 1, stage="transport", outcome="ok")
        with phase_span("discover"):
            operational_result = "healthy-discovery"
        assert operational_result == "healthy-discovery"

        # Operational failure must raise its original exception, never masked or replaced.
        with pytest.raises(CapabilityError, match="remote endpoint unavailable"):
            with phase_span("service_http"):
                raise CapabilityError(
                    reason="remote endpoint unavailable",
                    next_action="retry later",
                )


def test_km21_transport_helpers_bounded_subprocess_records_bytes_and_truncation() -> None:
    import subprocess as sp

    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers._commander.transport_helpers import _bounded_subprocess_run

    telemetry_scope = getattr(obs, "telemetry_scope")

    def fake_ok_runner(args: list[str], **kwargs: Any) -> sp.CompletedProcess[bytes]:
        kwargs["stdout"].write(b'{"records":[1,2,3]}')
        kwargs["stderr"].write(b"warn-line")
        return sp.CompletedProcess(args, 0, None, None)

    with telemetry_scope() as tel:
        res = _bounded_subprocess_run(["keeper", "ls"], run_fn=fake_ok_runner)
        assert res.returncode == 0
        assert res.stdout == '{"records":[1,2,3]}'
        snap = tel.snapshot()
        assert snap["counters"]["commander_subprocess_calls"] == 1
        assert snap["counters"]["stdout_bytes"] == len(b'{"records":[1,2,3]}')
        assert snap["counters"]["stderr_bytes"] == len(b"warn-line")
        assert snap["counters"].get("output_truncated_count", 0) == 0

    def fake_oversize_runner(args: list[str], **kwargs: Any) -> sp.CompletedProcess[bytes]:
        kwargs["stdout"].write(b"x" * 128)
        return sp.CompletedProcess(args, 0, None, None)

    with telemetry_scope() as tel_over:
        with pytest.raises(CapabilityError, match="exceeded 32 bytes"):
            _bounded_subprocess_run(
                ["keeper", "ls"],
                run_fn=fake_oversize_runner,
                max_output_bytes=32,
            )
        over_snap = tel_over.snapshot()
        assert over_snap["counters"]["commander_subprocess_calls"] == 1
        assert over_snap["counters"]["output_truncated_count"] >= 1


def test_km21_service_client_records_http_retry_poll_and_byte_counters_preserving_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import io
    import urllib.error

    from keeper_manifest.providers import service_client as sc
    from keeper_manifest.providers.service_client import (
        CommanderServiceClient,
        ServiceOperationTimeoutError,
    )

    telemetry_scope = getattr(obs, "telemetry_scope")

    now = [500.0]

    def clock() -> float:
        return now[0]

    def sleep_fn(seconds: float) -> None:
        now[0] += max(0.0, seconds)

    class _Resp:
        def __init__(self, raw: bytes) -> None:
            self._buf = io.BytesIO(raw)

        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

        def read(self, size: int = -1) -> bytes:
            return self._buf.read(size)

    seen_timeouts: list[float] = []
    submit_attempts = [0]
    poll_attempts = [0]
    api_secret = "svc-api-secret-canary-7788"  # pragma: allowlist secret

    submit_ok_bytes = b'{"request_id":"REQ-KM21-1"}'
    poll_running_bytes = b'{"status":"running"}'
    poll_done_bytes = b'{"status":"completed"}'
    result_ok_bytes = b'{"status":"success","stdout":"{\\"ok\\":true}"}'

    def fake_urlopen(request: Any, *, timeout: float, **_kw: object) -> _Resp:
        seen_timeouts.append(float(timeout))
        url = request.full_url
        if url.endswith("/executecommand-async"):
            submit_attempts[0] += 1
            now[0] += 1.0
            if submit_attempts[0] == 1:
                err_body = b'{"result_code":"rate_limited","error":"slow down"}'
                raise urllib.error.HTTPError(
                    url=url,
                    code=429,
                    msg="Too Many Requests",
                    hdrs={"Retry-After": "1.0"},  # type: ignore[arg-type]
                    fp=io.BytesIO(err_body),
                )
            return _Resp(submit_ok_bytes)
        if "/status/" in url:
            poll_attempts[0] += 1
            now[0] += 1.0
            if poll_attempts[0] == 1:
                return _Resp(poll_running_bytes)
            return _Resp(poll_done_bytes)
        now[0] += 0.5
        return _Resp(result_ok_bytes)

    monkeypatch.setattr(sc, "safe_urlopen", fake_urlopen)
    client = CommanderServiceClient(
        base_url="http://127.0.0.1:4020",
        api_key=api_secret,
        timeout=12,
        poll_interval=0.5,
        clock=clock,
        sleep_fn=sleep_fn,
    )

    with telemetry_scope() as tel:
        payload = client.execute_command("ls --format=json", timeout=12)
        snap = tel.snapshot()

    assert payload["status"] == "success"
    # 2 submit attempts (429 + 200) + 2 status polls + 1 result fetch = 5 HTTP requests.
    assert snap["counters"]["service_http_requests"] == 5
    assert snap["counters"]["service_http_429_retries"] == 1
    assert snap["counters"]["service_http_polls"] == 2
    expected_post_bytes = len(json.dumps({"command": "ls --format=json"}).encode("utf-8"))
    assert snap["counters"]["request_bytes"] >= expected_post_bytes
    expected_resp_bytes = (
        len(submit_ok_bytes) + len(poll_running_bytes) + len(poll_done_bytes) + len(result_ok_bytes)
    )
    assert snap["counters"]["response_bytes"] >= expected_resp_bytes
    assert api_secret not in json.dumps(snap)

    # Verify M2 KM-23 single monotonic deadline was never reset across retries/polls/result.
    assert seen_timeouts == sorted(seen_timeouts, reverse=True)
    assert seen_timeouts[0] == pytest.approx(12.0)
    assert seen_timeouts[-1] < seen_timeouts[0]

    # Verify deadline expiry still raises ServiceOperationTimeoutError under active telemetry.
    def timeout_urlopen(request: Any, *, timeout: float, **_kw: object) -> _Resp:
        del timeout
        if request.full_url.endswith("/executecommand-async"):
            now[0] += 2.0
            return _Resp(b'{"request_id":"REQ-KM21-TIMEOUT"}')
        now[0] += 5.0
        return _Resp(b'{"status":"running"}')

    monkeypatch.setattr(sc, "safe_urlopen", timeout_urlopen)
    with telemetry_scope() as tel_timeout:
        with pytest.raises(ServiceOperationTimeoutError):
            client.execute_command("ls --format=json", timeout=4)
        timeout_snap = tel_timeout.snapshot()
    assert timeout_snap["counters"]["service_http_requests"] >= 2
    assert timeout_snap["counters"]["errors_count"] >= 1


def test_km21_json_logging_redacts_correlation_id_from_env_and_setter_outside_telemetry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """KEEPER_MANIFEST_CORRELATION_ID and set_correlation_id redact secrets before stderr JSON output."""
    import io

    bearer_canary = "sk-SecretCanary1234567890"  # pragma: allowlist secret
    setter_canary = "SetterTokenSecret987654321"  # pragma: allowlist secret
    record_canary = "ghp_RecordOverrideSecret12345678"  # pragma: allowlist secret

    buf = io.StringIO()
    monkeypatch.setattr(obs.sys, "stderr", buf)
    monkeypatch.setenv("KEEPER_MANIFEST_JSON_LOGS", "1")
    monkeypatch.setenv("KEEPER_MANIFEST_CORRELATION_ID", f"Bearer {bearer_canary}")
    obs._CORRELATION_ID.set("")

    obs.configure_json_logging()
    assert bearer_canary not in obs.get_correlation_id()
    obs.log_event(obs.get_logger("keeper_manifest.c4"), "env_corr_probe")

    returned_set = obs.set_correlation_id(f"token={setter_canary}")
    assert setter_canary not in returned_set
    assert setter_canary not in obs.get_correlation_id()
    obs.log_event(obs.get_logger("keeper_manifest.c4"), "setter_corr_probe")

    obs.get_logger("keeper_manifest.c4").info(
        "record_override_probe",
        extra={"correlation_id": f"secret={record_canary}"},
    )

    emitted = buf.getvalue()
    assert emitted.strip()
    for canary in (bearer_canary, setter_canary, record_canary):
        assert canary not in emitted
    for line in emitted.strip().splitlines():
        parsed = json.loads(line)
        assert "<redacted>" in parsed["correlation_id"]
