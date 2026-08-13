"""Tests and benchmarks for Commander API throttling mitigation strategies."""

from __future__ import annotations

import time
from collections import deque
from typing import Any


class SimulatedKeeperServer:
    """Simulates a Keeper Server with rolling sub-bucket rate limiting.

    Enforces a strict limit of 100 requests per 60-second window, accounted for
    by tracking the previous 60 seconds in rolling 10-second buckets.

    To keep unit tests fast and responsive, all parameters are scaled down by a
    factor of 10:
    - 60-second sliding window -> 6.0 seconds
    - 10-second accounting buckets -> 1.0 second
    - 100 API calls limit -> 10 API calls limit
    """

    def __init__(
        self, max_requests: int = 10, window_sec: float = 6.0, bucket_sec: float = 1.0
    ) -> None:
        self.max_requests = max_requests
        self.window_sec = window_sec
        self.bucket_sec = bucket_sec
        # Tracks historical request timestamps
        self.request_timestamps: deque[float] = deque()
        self.throttled_count = 0
        self.success_count = 0

    def make_request(self) -> dict[str, Any]:
        """Process an API request, returning status 200 (Success) or 403 (Throttled)."""
        now = time.monotonic()

        # Evict timestamps older than the sliding window
        while self.request_timestamps and now - self.request_timestamps[0] >= self.window_sec:
            self.request_timestamps.popleft()

        # Check rolling total across sliding window
        if len(self.request_timestamps) >= self.max_requests:
            self.throttled_count += 1
            return {"status": 403, "error": "throttled"}

        # Simulate the rolling bucket accounting:
        # If we spike too many calls within a single 10-second bucket (scaled to 1.0s),
        # the server flags a micro-burst throttle to protect database sanity.
        # Micro-burst limit: proportional share of the window limit (e.g. 10 requests / 6 buckets = ~1.67, let's allow up to 3)
        micro_limit = max(2, int(self.max_requests / (self.window_sec / self.bucket_sec) * 1.5))
        recent_calls = sum(1 for t in self.request_timestamps if now - t < self.bucket_sec)
        if recent_calls >= micro_limit:
            self.throttled_count += 1
            return {"status": 403, "error": "throttled (micro-burst limit)"}

        self.request_timestamps.append(now)
        self.success_count += 1
        return {"status": 200, "message": "success"}


# ---------------------------------------------------------------------------
# Throttling Mitigation & Batching Algorithms
# ---------------------------------------------------------------------------


def run_cooperative_pacing(server: SimulatedKeeperServer, num_calls: int, pace_sec: float) -> float:
    """Algorithm 1: Static Cooperative Pacing.

    Enforces a strict, static wait time between consecutive API touches.
    """
    start_time = time.monotonic()
    for i in range(num_calls):
        if i > 0:
            time.sleep(pace_sec)
        server.make_request()
    return time.monotonic() - start_time


def run_batched_pacing(
    server: SimulatedKeeperServer, total_commands: int, batch_size: int, cooldown_sec: float = 1.1
) -> float:
    """Algorithm 2: Command Batching with bucket-aware spacing.

    Groups multiple command payloads into a single, unified API request.
    Spacers batches by cooldown_sec to prevent hitting the micro-burst bucket limits.
    """
    start_time = time.monotonic()
    batches = (total_commands + batch_size - 1) // batch_size

    for i in range(batches):
        if i > 0:
            time.sleep(cooldown_sec)
        server.make_request()

    return time.monotonic() - start_time


def run_spaced_pacing(server: SimulatedKeeperServer, num_calls: int) -> float:
    """Algorithm 3: Spaced Pacing outbound rate limiting.

    Strictly spaces requests so the interval is always window_sec / max_requests.
    This guarantees we never exceed either the aggregate window limit or the
    proportional micro-burst bucket limit.
    """
    start_time = time.monotonic()
    min_interval = (server.window_sec / server.max_requests) * 1.05
    last_request_time = 0.0

    for _ in range(num_calls):
        now = time.monotonic()
        elapsed = now - last_request_time
        if elapsed < min_interval:
            time.sleep(min_interval - elapsed)

        last_request_time = time.monotonic()
        server.make_request()

    return time.monotonic() - start_time


# ---------------------------------------------------------------------------
# Verification Tests
# ---------------------------------------------------------------------------


def test_cooperative_pacing_is_safe_but_slow() -> None:
    """Verify static cooperative pacing succeeds completely but is slow."""
    server = SimulatedKeeperServer(max_requests=10, window_sec=6.0, bucket_sec=1.0)
    # Slow and safe pacing: 0.61s between 10 calls.
    duration = run_cooperative_pacing(server, num_calls=10, pace_sec=0.61)

    assert server.throttled_count == 0, f"Got {server.throttled_count} throttles"
    assert server.success_count == 10
    assert duration >= 5.0, f"Should take ~5.5s, took {duration:.2f}s"


def test_command_batching_maximizes_throughput() -> None:
    """Verify that batching commands completely avoids throttling while finishing fast."""
    server = SimulatedKeeperServer(max_requests=10, window_sec=6.0, bucket_sec=1.0)
    # 30 commands executed in batches of 10 (only 3 total API calls, spaced by 1.1s to avoid micro-burst limits)
    duration = run_batched_pacing(server, total_commands=30, batch_size=10, cooldown_sec=1.1)

    assert server.throttled_count == 0, f"Got {server.throttled_count} throttles"
    assert server.success_count == 3
    # Spaced batch execution finishes all 30 commands in ~2.2 seconds!
    assert duration < 3.0, f"Batching should be extremely fast, took {duration:.2f}s"


def test_spaced_pacing_prevents_rolling_bucket_throttles() -> None:
    """Verify spaced pacing allows maximum non-batched throughput with zero throttles."""
    server = SimulatedKeeperServer(max_requests=10, window_sec=6.0, bucket_sec=1.0)
    # Spaces 12 calls perfectly, never tripping the rolling bucket limiter.
    duration = run_spaced_pacing(server, num_calls=12)

    assert server.throttled_count == 0, f"Got {server.throttled_count} throttles"
    assert server.success_count == 12
    # Spaced pacing handles sequential calls beautifully and quickly compared to static pacing
    assert duration < 8.0
