"""Unit tests for GatewayExecutor middleware and ReadSnapshotCache."""

from __future__ import annotations

import threading
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.providers._gateway import (
    PARTIAL_FAILURE_MARKERS,
    GatewayExecutor,
    ReadSnapshotCache,
    dry_run_outcome,
)
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def test_executor_dry_run_skips_runner_and_readback() -> None:
    cache = ReadSnapshotCache()
    cache.get_or_load("scope-a", "k1", lambda: "cached")
    executor = GatewayExecutor(read_cache=cache)
    calls: list[str] = []

    expected = dry_run_outcome(uid_ref="wf-1", keeper_uid="UID1", action="create")
    result = executor.run(
        lambda: calls.append("runner"),
        dry_run=True,
        dry_run_value=expected,
        readback=lambda _out, *, bypass_cache=False: calls.append(f"readback:{bypass_cache}"),
        invalidate_all=True,
    )

    assert result == expected
    assert result.details["dry_run"] is True
    assert calls == []
    assert cache.stats()["entries"] == 1


@pytest.mark.parametrize(
    "raw",
    [None, "", "   ", "not-json", "[1, 2, 3]", '"just-a-string"', "42"],
)
def test_executor_expect_json_rejects_empty_or_non_object_output(raw: Any) -> None:
    executor = GatewayExecutor()

    with pytest.raises(CapabilityError):
        executor.run(lambda: raw, expect_json=True, label="unit-json-check")


def test_executor_partial_failure_marker_raises_and_invalidates_cache() -> None:
    cache = ReadSnapshotCache()
    cache.get_or_load("tenant-1", "snap", lambda: "stale-value")
    executor = GatewayExecutor(read_cache=cache)
    readback_called = False

    def _readback(_out: Any, *, bypass_cache: bool = False) -> None:
        nonlocal readback_called
        readback_called = True

    with pytest.raises(CapabilityError, match="partial failure"):
        executor.run(
            lambda: "Created workflow; Failed to add approvers: missing@example.com",
            partial_failure_markers=PARTIAL_FAILURE_MARKERS,
            readback=_readback,
            invalidate_scope="tenant-1",
            label="workflow create",
        )

    assert not readback_called
    assert cache.stats()["entries"] == 0


def test_executor_readback_always_bypasses_cache_and_builds_outcome() -> None:
    cache = ReadSnapshotCache()
    version = {"n": 1}
    cache.get_or_load("tenant-1", "state", lambda: f"v{version['n']}")
    executor = GatewayExecutor(read_cache=cache)
    seen: dict[str, Any] = {}

    def _write() -> str:
        version["n"] = 2
        return '{"ok": true, "uid": "ABC123"}'

    def _readback(out: dict[str, Any], *, bypass_cache: bool = False) -> str:
        seen["bypass_cache"] = bypass_cache
        seen["out"] = out
        # Even without explicitly passing bypass_cache=True here, cache.bypass()
        # context must force a live reload.
        return cache.get_or_load("tenant-1", "state", lambda: f"v{version['n']}")

    outcome = executor.run(
        _write,
        expect_json=True,
        readback=_readback,
        invalidate_scope="tenant-1",
        outcome_builder=lambda out, live: ApplyOutcome(
            uid_ref="res-1",
            keeper_uid=out["uid"],
            action="create",
            details={"live": live},
        ),
    )

    assert seen["bypass_cache"] is True
    assert seen["out"] == {"ok": True, "uid": "ABC123"}
    assert isinstance(outcome, ApplyOutcome)
    assert outcome.keeper_uid == "ABC123"
    assert outcome.details == {"live": "v2"}


def test_executor_wrap_exceptions_preserves_capability_error_and_wraps_declared() -> None:
    executor = GatewayExecutor()
    cap = CapabilityError(reason="already typed")

    with pytest.raises(CapabilityError) as exc_info:
        executor.run(lambda: (_ for _ in ()).throw(cap), wrap_exceptions=(RuntimeError,))
    assert exc_info.value is cap

    with pytest.raises(CapabilityError, match="RuntimeError"):
        executor.run(
            lambda: (_ for _ in ()).throw(RuntimeError("boom")),
            wrap_exceptions=(RuntimeError,),
            label="wrapped op",
        )


def test_read_snapshot_cache_hits_isolates_scopes_and_invalidates() -> None:
    cache = ReadSnapshotCache()
    counts = {"a": 0, "b": 0, "ns2": 0}

    def _load(name: str) -> str:
        counts[name] += 1
        return f"{name}:{counts[name]}"

    assert cache.get_or_load("tenant-a|mc=1", "k", lambda: _load("a")) == "a:1"
    assert cache.get_or_load("tenant-a|mc=1", "k", lambda: _load("a")) == "a:1"
    assert cache.get_or_load("tenant-a|mc=2", "k", lambda: _load("b")) == "b:1"
    assert cache.get_or_load("tenant-a|mc=1", "k", lambda: _load("ns2"), namespace="ns2") == "ns2:1"
    assert counts == {"a": 1, "b": 1, "ns2": 1}

    cache.invalidate_scope("tenant-a|mc=1")
    assert cache.get_or_load("tenant-a|mc=1", "k", lambda: _load("a")) == "a:2"
    assert cache.get_or_load("tenant-a|mc=2", "k", lambda: _load("b")) == "b:1"

    cache.invalidate_all()
    assert cache.get_or_load("tenant-a|mc=2", "k", lambda: _load("b")) == "b:2"


def test_read_snapshot_cache_skips_storing_stale_inflight_load() -> None:
    cache = ReadSnapshotCache()

    def _loader_with_concurrent_write() -> str:
        cache.invalidate_scope("s1")
        return "stale-pre-write"

    assert cache.get_or_load("s1", "k", _loader_with_concurrent_write) == "stale-pre-write"
    # Entry must NOT have been stored because scope version changed during load.
    assert cache.get_or_load("s1", "k", lambda: "fresh-post-write") == "fresh-post-write"


def test_read_snapshot_cache_bypass_is_thread_local() -> None:
    cache = ReadSnapshotCache()
    cache.get_or_load("s1", "k", lambda: "cached")
    other_result: list[str] = []

    def _other_thread() -> None:
        other_result.append(cache.get_or_load("s1", "k", lambda: "should-not-load"))

    with cache.bypass():
        assert cache.get_or_load("s1", "k", lambda: "live") == "live"
        t = threading.Thread(target=_other_thread)
        t.start()
        t.join(timeout=5)

    assert other_result == ["cached"]


def _make_stub_provider() -> CommanderCliProvider:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._config = "/tmp/cfg.json"
    provider._folder_uid = "F1"
    provider._session_generation = 0
    provider._service_mode = False
    provider._bin_path = None
    provider._keeper_params = SimpleNamespace(
        enterprise_id="1001",
        mc_enterprise_id="2001",
        session_token="secret-session-token-1",
    )
    provider._last_in_process_params = None
    provider._stub_vault_sync_entry = None
    provider._active_prebatched_share_uids = frozenset()
    return provider


def test_commander_provider_read_cache_scope_redacts_token_and_isolates_mc() -> None:
    provider = _make_stub_provider()
    scope_1 = provider._read_cache_scope()
    assert "secret-session-token-1" not in scope_1
    assert "mc=2001" in scope_1

    provider._keeper_params.mc_enterprise_id = "2002"
    scope_2 = provider._read_cache_scope()
    assert scope_2 != scope_1

    provider._session_generation = 1
    scope_3 = provider._read_cache_scope()
    assert scope_3 != scope_2


def test_commander_provider_snapshot_cache_hits_and_invalidates_on_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _make_stub_provider()
    calls: list[list[str]] = []
    version = {"n": 0}

    monkeypatch.setattr(provider, "_enqueue_sharing_cmd_if_queued", lambda _args: None)
    monkeypatch.setattr(provider, "_is_warm_local_vault_read", lambda _args: False)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.transport.pace_before_commander_api",
        lambda: None,
    )

    def _fake_service_cmd(args: list[str]) -> str:
        calls.append(list(args))
        if args[0] == "enterprise-info":
            return f'{{"v": {version["n"]}}}'
        version["n"] += 1
        return "ok"

    provider._service_mode = True
    monkeypatch.setattr(provider, "_run_service_mode_cmd", _fake_service_cmd)

    assert provider._run_cmd(["enterprise-info", "-n", "--format", "json"]) == '{"v": 0}'
    assert provider._run_cmd(["enterprise-info", "-n", "--format", "json"]) == '{"v": 0}'
    assert len(calls) == 1

    # Non-readonly command must invalidate cached snapshot immediately.
    assert provider._run_cmd(["mkdir", "new-folder"]) == "ok"
    assert provider._run_cmd(["enterprise-info", "-n", "--format", "json"]) == '{"v": 1}'
    assert len(calls) == 3

    # Explicit bypass via ReadSnapshotCache must also skip cache.
    with provider._get_read_cache().bypass():
        version["n"] = 2
        assert provider._run_cmd(["enterprise-info", "-n", "--format", "json"]) == '{"v": 2}'
    assert len(calls) == 4


def test_commander_provider_cached_readonly_helper_refuses_to_cache_writes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _make_stub_provider()
    calls: list[list[str]] = []
    monkeypatch.setattr(provider, "_run_cmd", lambda args: (calls.append(list(args)), "ok")[1])

    provider._run_cached_readonly_cmd(["ls", "F1", "--format", "json"])
    provider._run_cached_readonly_cmd(["ls", "F1", "--format", "json"])
    assert len(calls) == 1

    provider._run_cached_readonly_cmd(["ls", "F1", "--format", "json"], bypass_cache=True)
    assert len(calls) == 2

    provider._run_cached_readonly_cmd(["rm", "UID1"])
    provider._run_cached_readonly_cmd(["rm", "UID1"])
    assert len(calls) == 4
