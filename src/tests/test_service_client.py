"""Offline tests for CommanderServiceClient."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers.service_client import _MAX_RESPONSE_BYTES, CommanderServiceClient


def _client(**kw) -> CommanderServiceClient:
    return CommanderServiceClient(base_url="http://localhost:4020", api_key="test-key", **kw)


def test_client_default_construction() -> None:
    """CommanderServiceClient can be constructed with defaults."""
    c = CommanderServiceClient()
    assert c.base_url == "http://localhost:4020"
    assert c.timeout == 300


def test_client_custom_base_url_strips_trailing_slash(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "socket.getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))]
    )
    c = CommanderServiceClient(base_url="https://srv:9090/")
    assert c.base_url == "https://srv:9090"


def test_decrypt_response_passthrough_without_ciphertext() -> None:
    """_decrypt_response returns payload unchanged if ciphertext key is missing."""
    c = _client()
    result = c._decrypt_response({"foo": "bar"})
    assert result == {"foo": "bar"}


def test_decrypt_response_raises_without_encryption_key() -> None:
    """_decrypt_response raises CapabilityError if ciphertext present but no key."""
    c = _client()
    with pytest.raises(CapabilityError, match="encryption_key"):
        c._decrypt_response({"ciphertext": "abc123", "nonce": "nonce123"})


def test_request_json_http_error_raises_capability_error() -> None:
    """_request_json raises CapabilityError on HTTP 403."""
    import urllib.error

    c = _client()

    class FakeHTTPError(urllib.error.HTTPError):
        def __init__(self):
            pass

        code = 403
        headers: dict = {}  # type: ignore[assignment]

    with patch(
        "keeper_manifest.providers.service_client.safe_urlopen", side_effect=FakeHTTPError()
    ):
        with pytest.raises(CapabilityError, match="403"):
            c._request_json("GET", "/test")


def test_request_json_url_error_raises_capability_error() -> None:
    """_request_json raises CapabilityError on URLError."""
    import urllib.error

    c = _client()
    with patch(
        "keeper_manifest.providers.service_client.safe_urlopen",
        side_effect=urllib.error.URLError("no route"),
    ):
        with pytest.raises(CapabilityError, match="request failed"):
            c._request_json("GET", "/test")


def test_poll_status_returns_timeout_when_deadline_exceeded() -> None:
    """_poll_status returns status=expired when deadline passes before completion."""
    c = _client(timeout=0, poll_interval=0.0)

    with patch.object(c, "_request_json", return_value={"status": "pending"}):
        result = c._poll_status("req-123", timeout=0)
    assert result["status"] in ("expired", "pending")


# ── Additional helper coverage ───────────────────────────────────────────


def test_first_str_returns_none_when_no_match() -> None:
    """_first_str returns None when none of the keys have a string value."""
    from keeper_manifest.providers.service_client import _first_str

    assert _first_str({}, "a", "b") is None
    assert _first_str({"a": 123, "b": None}, "a", "b") is None


def test_first_str_returns_stripped_first_match() -> None:
    """_first_str returns stripped value of first matching key."""
    from keeper_manifest.providers.service_client import _first_str

    assert _first_str({"a": "  hello  ", "b": "world"}, "a", "b") == "hello"


def test_status_helper_state_fallback() -> None:
    """_status falls back to 'state' key when 'status' is absent."""
    from keeper_manifest.providers.service_client import _status

    assert _status({"state": "Completed"}) == "completed"
    assert _status({}) == ""


def test_retry_delay_parses_retry_after_header() -> None:
    """_retry_delay returns parsed float from retry_after string."""
    from keeper_manifest.providers.service_client import _retry_delay

    assert _retry_delay("3.0", attempt=0) == 3.0
    assert _retry_delay("0", attempt=5) == 0.0


@pytest.mark.parametrize("header", ["inf", "-inf", "nan", "1e309"])
def test_retry_after_nonfinite_values_use_finite_backoff(header: str) -> None:
    from keeper_manifest.providers.service_client import _retry_delay

    assert _retry_delay(header, attempt=0) == 0.5


def test_http_error_body_uses_bounded_read_and_drops_oversized_json() -> None:
    import io
    import urllib.error

    from keeper_manifest.providers.service_client import _http_error_json_body

    class Body(io.BytesIO):
        def __init__(self, value: bytes) -> None:
            super().__init__(value)
            self.sizes: list[int] = []

        def read(self, size: int = -1) -> bytes:
            self.sizes.append(size)
            return super().read(size)

    normal = Body(b'{"error":"try later"}')
    error = urllib.error.HTTPError("https://example.test", 500, "error", {}, normal)
    assert _http_error_json_body(error) == {"error": "try later"}
    assert normal.sizes == [_MAX_RESPONSE_BYTES + 1]
    large = Body(b'{"error":"' + b"x" * _MAX_RESPONSE_BYTES + b'"}')
    error = urllib.error.HTTPError("https://example.test", 500, "error", {}, large)
    assert _http_error_json_body(error) == {}
    assert large.sizes == [_MAX_RESPONSE_BYTES + 1]


def test_http_error_reader_never_falls_back_to_unbounded_read() -> None:
    import urllib.error

    from keeper_manifest.providers.service_client import _http_error_json_body

    class RefusesSize:
        unlimited = False

        def read(self, size: int | None = None) -> bytes:
            if size is not None:
                raise TypeError("bounded reads unsupported")
            self.unlimited = True
            return b"{}"

        def close(self) -> None:
            pass

    body = RefusesSize()
    error = urllib.error.HTTPError("https://example.test", 500, "error", {}, body)
    assert _http_error_json_body(error) == {}
    assert body.unlimited is False


def test_retry_delay_uses_exponential_backoff_on_invalid() -> None:
    """_retry_delay falls back to exponential backoff when retry_after is invalid."""
    from keeper_manifest.providers.service_client import _retry_delay

    delay = _retry_delay("not-a-number", attempt=2)
    assert delay > 0.0


def test_retry_delay_caps_at_2_seconds() -> None:
    """_retry_delay caps at 2.0 when retry_after is None and attempt is high."""
    from keeper_manifest.providers.service_client import _retry_delay

    assert _retry_delay(None, attempt=20) == 2.0


def test_decode_key_passes_through_bytes() -> None:
    """_decode_key returns bytes unchanged."""
    from keeper_manifest.providers.service_client import _decode_key

    key = b"rawbytes"
    assert _decode_key(key) is key


def test_decode_key_decodes_base64_string() -> None:
    """_decode_key decodes base64-encoded string to bytes."""
    import base64

    from keeper_manifest.providers.service_client import _decode_key

    encoded = base64.b64encode(b"secret").decode("utf-8")
    assert _decode_key(encoded) == b"secret"


def test_decode_key_falls_back_to_utf8_on_invalid_base64() -> None:
    """_decode_key encodes to UTF-8 when base64 decode fails."""
    from keeper_manifest.providers.service_client import _decode_key

    result = _decode_key("not@@base64!!!")
    assert isinstance(result, bytes)


def test_post_async_raises_on_missing_request_id() -> None:
    """_post_async raises CapabilityError when response lacks request_id."""
    from unittest.mock import patch

    from keeper_manifest.core.errors import CapabilityError

    c = _client()
    with patch.object(c, "_request_json", return_value={"status": "ok"}):
        with pytest.raises(CapabilityError, match="request_id"):
            c._post_async("commander.get-enterprise-data")


def test_get_result_non_encrypted_returns_payload() -> None:
    """_get_result returns payload directly when encrypted=False."""
    from unittest.mock import patch

    c = _client()
    payload = {"result": "ok", "data": [1, 2, 3]}
    with patch.object(c, "_request_json", return_value=payload):
        result = c._get_result("req-abc")
    assert result == payload


# ── coverage: lines 74, 100, 103, 122-127, 144-161 ────────────────────────


def test_get_result_encrypted_calls_decrypt() -> None:
    """_get_result calls _decrypt_response when encrypted=True."""
    c = CommanderServiceClient(base_url="http://localhost", api_key="k", encrypted=True)
    raw = {"ciphertext": "abc", "nonce": "nonce"}
    with (
        patch.object(c, "_request_json", return_value=raw),
        patch.object(c, "_decrypt_response", return_value={"ok": 1}) as mock_dec,
    ):
        result = c._get_result("req-1")
    assert result == {"ok": 1}
    mock_dec.assert_called_once_with(raw)


def test_request_json_empty_response_returns_empty_dict() -> None:
    """_request_json returns {} when response body is blank."""
    c = _client()
    resp = type(
        "R",
        (),
        {"read": lambda self: b"  ", "__enter__": lambda s: s, "__exit__": lambda s, *a: None},
    )()
    with patch("keeper_manifest.providers.service_client.safe_urlopen", return_value=resp):
        result = c._request_json("GET", "/api/v2/status")
    assert result == {}


def test_request_json_list_response_wrapped() -> None:
    """_request_json wraps list responses as {'result': list}."""
    import json

    c = _client()
    body = json.dumps([1, 2, 3]).encode()
    resp = type(
        "R",
        (),
        {"read": lambda self: body, "__enter__": lambda s: s, "__exit__": lambda s, *a: None},
    )()
    with patch("keeper_manifest.providers.service_client.safe_urlopen", return_value=resp):
        result = c._request_json("GET", "/api/v2/list")
    assert result == {"result": [1, 2, 3]}


def test_request_json_rejects_oversized_response() -> None:
    c = _client()
    body = b"x" * (_MAX_RESPONSE_BYTES + 1)
    resp = type(
        "R",
        (),
        {
            "read": lambda self, _size=-1: body,
            "__enter__": lambda s: s,
            "__exit__": lambda s, *a: None,
        },
    )()

    with patch("keeper_manifest.providers.service_client.safe_urlopen", return_value=resp):
        with pytest.raises(CapabilityError, match="response exceeded"):
            c._request_json("GET", "/api/v2/large")


def test_request_json_429_retries_then_raises() -> None:
    """HTTP 429 triggers retry up to 3 attempts then raises CapabilityError."""
    import http.client
    import urllib.error

    c = _client()

    headers = http.client.HTTPMessage()
    err = urllib.error.HTTPError(url="/", code=429, msg="Too Many Requests", hdrs=headers, fp=None)
    with (
        patch("keeper_manifest.providers.service_client.safe_urlopen", side_effect=err),
        patch("time.sleep"),
    ):  # don't actually sleep in tests
        with pytest.raises(CapabilityError, match="429"):
            c._request_json("GET", "/api/v2/health")


def test_decrypt_response_no_ciphertext_returns_raw() -> None:
    """_decrypt_response returns payload as-is if no ciphertext field."""
    c = CommanderServiceClient(
        base_url="http://localhost", api_key="k", encrypted=True, encryption_key=None
    )
    payload = {"status": "ok"}
    result = c._decrypt_response(payload)
    assert result == payload


def test_decrypt_response_no_key_raises_capability() -> None:
    """_decrypt_response raises CapabilityError when encryption_key is None but data is present."""
    import base64

    c = CommanderServiceClient(
        base_url="http://localhost", api_key="k", encrypted=True, encryption_key=None
    )
    payload = {
        "ciphertext": base64.b64encode(b"data").decode(),
        "nonce": base64.b64encode(b"iv123456").decode(),
    }
    with pytest.raises(CapabilityError, match="encryption_key"):
        c._decrypt_response(payload)


# ── KM-23: Single execution-local monotonic deadline & retry safety ────────


class _FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.current = start
        self.sleeps: list[float] = []

    def now(self) -> float:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current += seconds

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.current += max(0.0, seconds)


class _JsonBytesResponse:
    def __init__(self, payload: bytes, *, on_read=None) -> None:
        self._buf = payload
        self._offset = 0
        self._on_read = on_read

    def __enter__(self) -> _JsonBytesResponse:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def read(self, size: int = -1) -> bytes:
        if self._on_read is not None:
            self._on_read(size)
        if self._offset >= len(self._buf):
            return b""
        if size is None or size < 0:
            chunk = self._buf[self._offset :]
            self._offset = len(self._buf)
            return chunk
        chunk = self._buf[self._offset : self._offset + size]
        self._offset += len(chunk)
        return chunk


def test_km23_shared_monotonic_budget_across_submit_poll_and_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """10s budget: submit costs 3s, poll+sleep costs 4s -> result gets <=3s, never fresh 10s."""
    import json

    clock = _FakeClock()
    seen_calls: list[tuple[str, str, float]] = []
    poll_count = 0

    def fake_urlopen(request, *, timeout: float, **_kwargs):
        nonlocal poll_count
        method = request.get_method()
        url = request.full_url
        seen_calls.append((method, url, float(timeout)))
        if url.endswith("/api/v2/executecommand-async"):
            clock.advance(3.0)
            return _JsonBytesResponse(json.dumps({"request_id": "REQ-SHARED"}).encode("utf-8"))
        if "/api/v2/status/" in url:
            poll_count += 1
            clock.advance(1.5)
            state = "running" if poll_count == 1 else "completed"
            return _JsonBytesResponse(json.dumps({"status": state}).encode("utf-8"))
        if "/api/v2/result/" in url:
            clock.advance(1.0)
            return _JsonBytesResponse(
                json.dumps({"status": "success", "stdout": '{"ok":true}'}).encode("utf-8")
            )
        raise AssertionError(f"unexpected URL {url}")

    monkeypatch.setattr("keeper_manifest.providers.service_client.safe_urlopen", fake_urlopen)
    client = CommanderServiceClient(
        base_url="http://127.0.0.1:4020",
        api_key="test-key",
        timeout=10,
        poll_interval=1.0,
        clock=clock.now,
        sleep_fn=clock.sleep,
    )

    result = client.execute_command("ls --format=json")
    assert result["status"] == "success"
    assert len(seen_calls) == 4
    submit_t = seen_calls[0][2]
    poll1_t = seen_calls[1][2]
    poll2_t = seen_calls[2][2]
    result_t = seen_calls[3][2]
    assert submit_t == pytest.approx(10.0)
    assert poll1_t == pytest.approx(7.0)
    assert clock.sleeps == [pytest.approx(1.0)]
    assert poll2_t == pytest.approx(4.5)
    assert result_t <= 3.0 + 1e-6
    assert result_t == pytest.approx(3.0)


def test_km23_expiry_immediately_after_poll_starts_zero_result_requests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When budget expires right as terminal status arrives, /result/ is never called."""
    import json

    from keeper_manifest.providers.service_client import ServiceOperationTimeoutError

    clock = _FakeClock()
    paths: list[str] = []

    def fake_urlopen(request, *, timeout: float, **_kwargs):
        assert timeout > 0
        paths.append(request.full_url)
        if request.full_url.endswith("/api/v2/executecommand-async"):
            clock.advance(4.0)
            return _JsonBytesResponse(json.dumps({"request_id": "REQ-EXP"}).encode("utf-8"))
        if "/api/v2/status/" in request.full_url:
            clock.advance(6.2)
            return _JsonBytesResponse(json.dumps({"status": "completed"}).encode("utf-8"))
        raise AssertionError("result endpoint must not be called after deadline expiry")

    monkeypatch.setattr("keeper_manifest.providers.service_client.safe_urlopen", fake_urlopen)
    client = CommanderServiceClient(
        base_url="http://127.0.0.1:4020",
        api_key="test-key",
        timeout=10,
        poll_interval=0.5,
        clock=clock.now,
        sleep_fn=clock.sleep,
    )

    with pytest.raises(ServiceOperationTimeoutError) as exc_info:
        client.execute_command("ls --format=json")

    exc = exc_info.value
    assert isinstance(exc, CapabilityError)
    assert isinstance(exc.phase, str) and exc.phase
    assert exc.request_id == "REQ-EXP"
    assert exc.timeout_seconds == pytest.approx(10.0)
    assert exc.elapsed_seconds >= 10.0
    assert not any("/api/v2/result/" in p for p in paths)


def test_km23_429_huge_retry_after_sleeps_at_most_remaining_and_makes_no_followup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """429 Retry-After=1000 with 2s left sleeps <=2s and starts 0 follow-up requests."""
    import io
    import json
    import urllib.error

    from keeper_manifest.providers.service_client import ServiceOperationTimeoutError

    clock = _FakeClock()
    status_calls = 0

    def fake_urlopen(request, *, timeout: float, **_kwargs):
        nonlocal status_calls
        if request.full_url.endswith("/api/v2/executecommand-async"):
            clock.advance(8.0)
            return _JsonBytesResponse(json.dumps({"request_id": "REQ-429"}).encode("utf-8"))
        status_calls += 1
        raise urllib.error.HTTPError(
            url=request.full_url,
            code=429,
            msg="Too Many Requests",
            hdrs={"Retry-After": "1000"},  # type: ignore[arg-type]
            fp=io.BytesIO(b'{"error":"rate limited","result_code":"rate_limited"}'),
        )

    monkeypatch.setattr("keeper_manifest.providers.service_client.safe_urlopen", fake_urlopen)
    client = CommanderServiceClient(
        base_url="http://127.0.0.1:4020",
        api_key="test-key",
        timeout=10,
        clock=clock.now,
        sleep_fn=clock.sleep,
    )

    with pytest.raises(ServiceOperationTimeoutError) as exc_info:
        client.execute_command("ls --format=json")

    assert status_calls == 1
    assert sum(clock.sleeps) <= 2.0
    assert exc_info.value.request_id == "REQ-429"


@pytest.mark.parametrize(
    "failure_kind",
    ["http_500", "http_401", "value_error", "resource_limit_error", "invalid_json"],
)
def test_km23_non_429_failures_make_one_call_and_zero_retry_sleeps(
    monkeypatch: pytest.MonkeyPatch,
    failure_kind: str,
) -> None:
    """HTTP 500/401, ValueError, ResourceLimitError, and invalid JSON never retry or sleep."""
    import io
    import urllib.error

    from keeper_manifest.core.resource_limits import ResourceLimitError

    clock = _FakeClock()
    calls = 0

    def fake_urlopen(request, *, timeout: float, **_kwargs):
        nonlocal calls
        calls += 1
        if failure_kind == "http_500":
            raise urllib.error.HTTPError(
                url=request.full_url,
                code=500,
                msg="Server Error",
                hdrs={},  # type: ignore[arg-type]
                fp=io.BytesIO(b'{"error":"internal"}'),
            )
        if failure_kind == "http_401":
            raise urllib.error.HTTPError(
                url=request.full_url,
                code=401,
                msg="Unauthorized",
                hdrs={},  # type: ignore[arg-type]
                fp=io.BytesIO(b'{"error":"bad api key"}'),
            )
        if failure_kind == "value_error":
            raise ValueError("malformed transport state")
        if failure_kind == "resource_limit_error":
            raise ResourceLimitError("payload exceeded limit")
        return _JsonBytesResponse(b"{not-valid-json")

    monkeypatch.setattr("keeper_manifest.providers.service_client.safe_urlopen", fake_urlopen)
    client = CommanderServiceClient(
        base_url="http://127.0.0.1:4020",
        api_key="test-key",
        timeout=10,
        clock=clock.now,
        sleep_fn=clock.sleep,
    )

    with pytest.raises((CapabilityError, ValueError, ResourceLimitError)):
        client.execute_command("ls --format=json")

    assert calls == 1
    assert clock.sleeps == []


def test_km23_slow_streamed_body_cannot_outlive_operation_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Chunked response body advancing fake clock past deadline raises ServiceOperationTimeoutError."""
    import json

    from keeper_manifest.providers.service_client import ServiceOperationTimeoutError

    clock = _FakeClock()
    large_json = json.dumps({"request_id": "REQ-STREAM", "pad": "a" * (256 * 1024)}).encode("utf-8")

    def fake_urlopen(_request, *, timeout: float, **_kwargs):
        assert timeout > 0
        return _JsonBytesResponse(large_json, on_read=lambda _n: clock.advance(3.5))

    monkeypatch.setattr("keeper_manifest.providers.service_client.safe_urlopen", fake_urlopen)
    client = CommanderServiceClient(
        base_url="http://127.0.0.1:4020",
        api_key="test-key",
        timeout=8,
        clock=clock.now,
        sleep_fn=clock.sleep,
    )

    with pytest.raises(ServiceOperationTimeoutError):
        client.execute_command("ls --format=json")

    # Healthy bounded chunked stream within deadline succeeds.
    fast_clock = _FakeClock()
    monkeypatch.setattr(
        "keeper_manifest.providers.service_client.safe_urlopen",
        lambda req, *, timeout, **_kw: _JsonBytesResponse(
            (
                large_json
                if req.full_url.endswith("/executecommand-async")
                else b'{"status":"completed"}'
                if "/status/" in req.full_url
                else b'{"status":"success","stdout":"[]"}'
            ),
            on_read=lambda _n: fast_clock.advance(0.2),
        ),
    )
    ok_client = CommanderServiceClient(
        base_url="http://127.0.0.1:4020",
        api_key="test-key",
        timeout=10,
        clock=fast_clock.now,
        sleep_fn=fast_clock.sleep,
    )
    assert ok_client.execute_command("ls --format=json")["status"] == "success"


def test_km23_overlapping_operations_keep_independent_budgets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Concurrent A (short budget) and B (ample budget) on one client do not share mutable state."""
    import json
    import threading
    import time

    from keeper_manifest.providers.service_client import ServiceOperationTimeoutError

    barrier = threading.Barrier(2)

    def fake_urlopen(request, *, timeout: float, **_kwargs):
        body = json.loads(request.data.decode("utf-8")) if request.data else {}
        cmd = body.get("command", "")
        if request.full_url.endswith("/executecommand-async"):
            barrier.wait(timeout=2.0)
            if "op-short" in cmd:
                assert timeout <= 0.12
                time.sleep(0.16)
                return _JsonBytesResponse(b'{"request_id":"REQ-A"}')
            assert timeout >= 2.0
            return _JsonBytesResponse(b'{"request_id":"REQ-B"}')
        if request.full_url.endswith("/status/REQ-B"):
            return _JsonBytesResponse(b'{"status":"completed"}')
        if request.full_url.endswith("/result/REQ-B"):
            return _JsonBytesResponse(b'{"status":"success","stdout":"ok-b"}')
        raise AssertionError(f"unexpected call {request.full_url}")

    monkeypatch.setattr("keeper_manifest.providers.service_client.safe_urlopen", fake_urlopen)
    client = CommanderServiceClient(
        base_url="http://127.0.0.1:4020",
        api_key="test-key",
        timeout=5,
        poll_interval=0.02,
    )

    outcomes: dict[str, object] = {}

    def run_a() -> None:
        try:
            client.execute_command("ls op-short", timeout=0.1)
        except BaseException as exc:  # noqa: BLE001
            outcomes["a"] = exc

    def run_b() -> None:
        outcomes["b"] = client.execute_command("ls op-long", timeout=5.0)

    t1 = threading.Thread(target=run_a)
    t2 = threading.Thread(target=run_b)
    t1.start()
    t2.start()
    t1.join(timeout=3.0)
    t2.join(timeout=3.0)

    assert isinstance(outcomes.get("a"), ServiceOperationTimeoutError)
    assert isinstance(outcomes.get("b"), dict)
    assert outcomes["b"]["stdout"] == "ok-b"  # type: ignore[index]
    assert client.timeout == 5


@pytest.mark.parametrize(
    ("error_body", "expect_retry"),
    [
        ({"error": "upstream throttled", "result_code": "throttled"}, False),
        ({}, False),
        ({"error": "rate limited", "result_code": "rate_limited", "request_id": "REQ-1"}, False),
        ({"error": "queue rate limited", "result_code": "rate_limited"}, True),
    ],
)
def test_km23_mutating_post_429_retries_only_on_explicit_pre_acceptance(
    monkeypatch: pytest.MonkeyPatch,
    error_body: dict[str, str],
    expect_retry: bool,
) -> None:
    """Mutating POST 429 without explicit pre-acceptance makes 1 POST and 0 retries."""
    import io
    import json
    import urllib.error

    clock = _FakeClock()
    post_calls = 0

    def fake_urlopen(request, *, timeout: float, **_kwargs):
        nonlocal post_calls
        if request.full_url.endswith("/executecommand-async"):
            post_calls += 1
            if post_calls == 1:
                raise urllib.error.HTTPError(
                    url=request.full_url,
                    code=429,
                    msg="Too Many Requests",
                    hdrs={"Retry-After": "0.5"},  # type: ignore[arg-type]
                    fp=io.BytesIO(json.dumps(error_body).encode("utf-8")),
                )
            return _JsonBytesResponse(b'{"request_id":"REQ-MUT"}')
        if "/status/" in request.full_url:
            return _JsonBytesResponse(b'{"status":"completed"}')
        return _JsonBytesResponse(b'{"status":"success","stdout":"{\\"record_uid\\":\\"U1\\"}"}')

    monkeypatch.setattr("keeper_manifest.providers.service_client.safe_urlopen", fake_urlopen)
    client = CommanderServiceClient(
        base_url="http://127.0.0.1:4020",
        api_key="test-key",
        timeout=10,
        clock=clock.now,
        sleep_fn=clock.sleep,
    )

    if expect_retry:
        res = client.execute_command("record-add --title=demo --record-type=login")
        assert res["status"] == "success"
        assert post_calls == 2
        assert clock.sleeps == [pytest.approx(0.5)]
    else:
        with pytest.raises(CapabilityError):
            client.execute_command("record-add --title=demo --record-type=login")
        assert post_calls == 1
        assert clock.sleeps == []


def test_km23_real_tcp_pre_header_and_mid_body_stall_raise_service_operation_timeout() -> None:
    """Real loopback TCP stalls (pre-header and mid-body) wrap Python TimeoutError into ServiceOperationTimeoutError."""
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from keeper_manifest.providers.commander_service import CommanderServiceProvider
    from keeper_manifest.providers.service_client import ServiceOperationTimeoutError

    stall_release = threading.Event()
    stall_mode = ["pre_header"]

    class _StallHandler(BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: object) -> None:
            return

        def do_POST(self) -> None:
            content_len = int(self.headers.get("Content-Length") or "0")
            if content_len > 0:
                self.rfile.read(content_len)
            if stall_mode[0] == "pre_header":
                stall_release.wait(timeout=1.5)
                return
            partial = b'{"request_id":"REQ-TCP",'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(partial) + 64))
            self.end_headers()
            self.wfile.write(partial)
            self.wfile.flush()
            stall_release.wait(timeout=1.5)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _StallHandler)
    server.daemon_threads = True
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()
    pw_canary = "TcpStallSecretPw777!"  # pragma: allowlist secret
    key_canary = "tcp-stall-api-key-777"  # pragma: allowlist secret
    try:
        client = CommanderServiceClient(
            base_url=f"http://127.0.0.1:{port}",
            api_key=key_canary,
            timeout=5,
            poll_interval=0.05,
        )
        for mode in ("pre_header", "mid_body"):
            stall_mode[0] = mode
            started = time.monotonic()
            with pytest.raises(ServiceOperationTimeoutError) as exc_info:
                client.execute_command(
                    f"record-add --title=stall --password {pw_canary}",
                    timeout=0.18,
                )
            elapsed = time.monotonic() - started
            assert elapsed < 1.0
            assert exc_info.value.phase == "submit"
            assert pw_canary not in str(exc_info.value)
            assert key_canary not in str(exc_info.value)

        # Provider path over real loopback TCP stall must also preserve ServiceOperationTimeoutError.
        stall_mode[0] = "pre_header"
        provider_client = CommanderServiceClient(
            base_url=f"http://127.0.0.1:{port}",
            api_key=key_canary,
            timeout=0.18,  # type: ignore[arg-type]
            poll_interval=0.05,
        )
        provider = CommanderServiceProvider(
            base_url=f"http://127.0.0.1:{port}",
            api_key=key_canary,
            timeout=0.18,  # type: ignore[arg-type]
            client=provider_client,
        )
        with pytest.raises(ServiceOperationTimeoutError):
            provider._execute("ls --format=json")
    finally:
        stall_release.set()
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=1.5)


def test_km23_explicit_op_timeout_is_never_clamped_by_smaller_client_default_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """execute_command(timeout=50) on a client with timeout=2 passes ~50s (never clamped to 2s)."""
    import urllib.error

    from keeper_manifest.providers.service_client import ServiceOperationTimeoutError

    clock = _FakeClock()
    seen_timeouts: list[float] = []

    def fake_urlopen(request, *, timeout: float, **_kwargs):
        seen_timeouts.append(float(timeout))
        if request.full_url.endswith("/executecommand-async"):
            clock.advance(5.0)
            return _JsonBytesResponse(b'{"request_id":"REQ-BIG"}')
        if "/status/" in request.full_url:
            clock.advance(10.0)
            return _JsonBytesResponse(b'{"status":"completed"}')
        return _JsonBytesResponse(b'{"status":"success","stdout":"ok"}')

    monkeypatch.setattr("keeper_manifest.providers.service_client.safe_urlopen", fake_urlopen)
    client = CommanderServiceClient(
        base_url="http://127.0.0.1:4020",
        api_key="k",
        timeout=2,
        clock=clock.now,
        sleep_fn=clock.sleep,
    )
    res = client.execute_command("ls --format=json", timeout=50)
    assert res["stdout"] == "ok"
    assert seen_timeouts[0] == pytest.approx(50.0)
    assert seen_timeouts[1] == pytest.approx(45.0)
    assert seen_timeouts[2] == pytest.approx(35.0)

    # URLError wrapping TimeoutError must also convert to ServiceOperationTimeoutError.
    monkeypatch.setattr(
        "keeper_manifest.providers.service_client.safe_urlopen",
        lambda *_a, **_kw: (_ for _ in ()).throw(urllib.error.URLError(TimeoutError("timed out"))),
    )
    with pytest.raises(ServiceOperationTimeoutError):
        client.execute_command("ls --format=json", timeout=5)


def test_km23_direct_client_http_and_url_errors_scrub_command_secrets_and_api_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Direct CommanderServiceClient errors scrub echoed command secrets and api_key everywhere."""
    import io
    import json
    import urllib.error

    pw_secret = "DirectClientPwSecret999!"  # pragma: allowlist secret
    api_secret = "direct-client-api-key-secret-888"  # pragma: allowlist secret
    cmd = f"record-add --title=demo --password {pw_secret}"

    client = CommanderServiceClient(
        base_url="http://127.0.0.1:4020",
        api_key=api_secret,
        timeout=10,
    )

    # 1. HTTP 400 echoing both command password and api_key in JSON error body.
    err_payload = json.dumps(
        {
            "error": f"invalid argument near {pw_secret} for key {api_secret}",
            "message": f"rejected {pw_secret}",
        }
    ).encode("utf-8")
    monkeypatch.setattr(
        "keeper_manifest.providers.service_client.safe_urlopen",
        lambda req, **_kw: (_ for _ in ()).throw(
            urllib.error.HTTPError(
                url=req.full_url,
                code=400,
                msg="Bad Request",
                hdrs={},  # type: ignore[arg-type]
                fp=io.BytesIO(err_payload),
            )
        ),
    )
    with pytest.raises(CapabilityError) as http_exc:
        client.execute_command(cmd)
    http_dump = json.dumps(
        {
            "str": str(http_exc.value),
            "reason": http_exc.value.reason,
            "next_action": http_exc.value.next_action,
            "context": http_exc.value.context,
        },
        default=str,
    )
    assert pw_secret not in http_dump
    assert api_secret not in http_dump

    # 2. Non-timeout URLError echoing command password and api_key in reason string.
    monkeypatch.setattr(
        "keeper_manifest.providers.service_client.safe_urlopen",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            urllib.error.URLError(f"proxy rejected {api_secret} while sending {pw_secret}")
        ),
    )
    with pytest.raises(CapabilityError) as url_exc:
        client.execute_command(cmd)
    url_dump = json.dumps(
        {
            "str": str(url_exc.value),
            "reason": url_exc.value.reason,
            "next_action": url_exc.value.next_action,
            "context": url_exc.value.context,
        },
        default=str,
    )
    assert pw_secret not in url_dump
    assert api_secret not in url_dump


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("list", True),
        ("get --format=json UID123", True),
        ("ls --records --list --format=json FOLDER1", True),
        ("pam config list --config CFG1", True),
        ("pam gateway list", True),
        ("pam action status --job JOB1", True),
        ("secrets-manager app get APP1", True),
        ("pedm policy list", True),
        ("pam project extend --project status", False),
        ("pam project extend status", False),
        ("pam launch status", False),
        ("pam unknownverb status", False),
        ("secrets-manager share add --app list", False),
        ("pedm policy edit --name status", False),
        ("record-add --title status --record-type login", False),
    ],
)
def test_km23_is_readonly_service_command_inspects_only_leading_positional_verbs(
    command: str,
    expected: bool,
) -> None:
    from keeper_manifest.providers.service_client import _is_readonly_service_command

    assert _is_readonly_service_command(command) is expected


def test_service_client_rejects_remote_http_without_dispatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dispatched: list[object] = []
    monkeypatch.setattr(
        "keeper_manifest.providers.service_client.safe_urlopen",
        lambda *a, **kw: dispatched.append((a, kw)),
    )
    for bad_url in (
        "http://example.com:4020",
        "http://169.254.169.254/latest/meta-data/",
    ):
        with pytest.raises(CapabilityError):
            CommanderServiceClient(base_url=bad_url, api_key="k")
    assert dispatched == []
