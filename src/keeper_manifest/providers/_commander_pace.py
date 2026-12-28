"""Cooperative rate limiting for Commander / Keeper REST API calls.

Keeper returns HTTP 403 ``error: throttled`` from ``keepercommander.rest_api.execute_rest``.
Commander retries with long sleeps (default 60s, up to 3 attempts). This module reduces
how often we hit the limiter during ``keeper-vault-sharing`` plan/apply bursts by:

1. Enforcing a minimum interval between API-touching operations (``_run_cmd``, etc.).
2. Coalescing redundant ``api.sync_down`` calls within a sharing scope (the heaviest
   source of REST traffic during folder create + ``share-folder`` grants).

Environment variables (sharing scope):

- ``KEEPER_MANIFEST_SHARING_PACE_SEC`` - seconds between API touches (default 4).
  Legacy alias: ``KEEPER_MANIFEST_SHARING_APPLY_PACE_SEC``.
- ``KEEPER_MANIFEST_SHARING_SYNC_COALESCE_SEC`` - minimum seconds between
  ``sync_down`` while scope is active (default 20). Set ``0`` to disable coalescing.
- ``KEEPER_MANIFEST_SHARING_DISCOVER_ACL`` - when ``0``, skip live ACL discovery
  during plan (faster plan; grantee rows may show as CREATE until sidecars exist).
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

_SHARING_PACE_ENV = "KEEPER_MANIFEST_SHARING_PACE_SEC"
_SHARING_PACE_LEGACY_ENV = "KEEPER_MANIFEST_SHARING_APPLY_PACE_SEC"
_DEFAULT_SHARING_PACE_SEC = 4.0

_SYNC_COALESCE_ENV = "KEEPER_MANIFEST_SHARING_SYNC_COALESCE_SEC"
_DEFAULT_SYNC_COALESCE_SEC = 20.0

_DISCOVER_ACL_ENV = "KEEPER_MANIFEST_SHARING_DISCOVER_ACL"

_tls = threading.local()
_pace_lock = threading.Lock()
_last_api_request_monotonic: float | None = None
_last_sync_down_monotonic: float | None = None
_active_sync_state: tuple[int, tuple[str, str, str, str, str, str, int], float] | None = None


def sharing_pace_sec() -> float:
    for key in (_SHARING_PACE_ENV, _SHARING_PACE_LEGACY_ENV):
        raw = os.environ.get(key, "").strip()
        if raw:
            try:
                return max(0.0, float(raw))
            except ValueError:
                break
    return _DEFAULT_SHARING_PACE_SEC


def sharing_sync_coalesce_sec() -> float:
    raw = os.environ.get(_SYNC_COALESCE_ENV, "").strip()
    if not raw:
        return _DEFAULT_SYNC_COALESCE_SEC
    try:
        return max(0.0, float(raw))
    except ValueError:
        return _DEFAULT_SYNC_COALESCE_SEC


def sharing_discover_acl_enabled() -> bool:
    raw = os.environ.get(_DISCOVER_ACL_ENV, "").strip().lower()
    if raw in {"0", "false", "no", "off"}:
        return False
    return True


def pace_scope_active() -> bool:
    return getattr(_tls, "pace_sec", None) is not None


def active_pace_sec() -> float | None:
    value = getattr(_tls, "pace_sec", None)
    return None if value is None else float(value)


@contextmanager
def commander_pace_scope(*, pace_sec: float | None = None) -> Iterator[None]:
    """Enable API pacing (and sync_down coalescing) for the current thread."""
    prev = getattr(_tls, "pace_sec", None)
    _tls.pace_sec = sharing_pace_sec() if pace_sec is None else max(0.0, pace_sec)
    try:
        yield
    finally:
        if prev is None:
            if hasattr(_tls, "pace_sec"):
                delattr(_tls, "pace_sec")
        else:
            _tls.pace_sec = prev


def pace_before_commander_api() -> None:
    """Sleep if the previous API-touching call was too recent (sharing scope only)."""
    from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
        _record_obs_metric,
    )

    sec = active_pace_sec()
    if sec is None or sec <= 0:
        return
    global _last_api_request_monotonic
    slept = False
    with _pace_lock:
        now = time.monotonic()
        if _last_api_request_monotonic is not None:
            wait = sec - (now - _last_api_request_monotonic)
            if wait > 0:
                time.sleep(wait)
                slept = True
        _last_api_request_monotonic = time.monotonic()
    if slept:
        _record_obs_metric("pace_waits", 1, stage="pace", outcome="paced")


def record_local_pace_skip() -> None:
    """Record a local in-memory cache read that safely bypassed remote API pacing."""
    from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
        _record_obs_metric,
    )

    _record_obs_metric("pace_skipped_local", 1, stage="pace", outcome="pace_skipped")


def sync_down_coalesced(
    params: Any,
    *,
    force: bool = False,
    context: Any | None = None,
) -> bool:
    """Call ``api.sync_down`` at most once per coalesce window for the active context.

    Returns True if sync_down ran, False if skipped (coalesced).
    """
    from keeper_manifest.core.interfaces import SessionReadiness  # noqa: PLC0415
    from keeper_manifest.providers._commander_facade import keeper_api_module  # noqa: PLC0415
    from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
        _SYNC_DOWN_TS_ATTR,
        _VAULT_SYNCED_ATTR,
        _clear_vault_plane_before_refresh,
        _effective_context,
        _get_session_tracking,
        _is_live_commander_params,
        _record_obs_metric,
    )

    api = keeper_api_module()

    global _last_sync_down_monotonic, _last_api_request_monotonic, _active_sync_state

    state = _get_session_tracking(params)
    eff_ctx = _effective_context(params, context, state)
    owner_id = state.instance_id if state is not None else id(params)

    if not force and pace_scope_active():
        coalesce = sharing_sync_coalesce_sec()
        if coalesce > 0 and state is not None and not state.vault_invalidated:
            with _pace_lock:
                now = time.monotonic()
                existing = state.readiness_by_context.get(eff_ctx.cache_key)
                if (
                    _active_sync_state is not None
                    and _active_sync_state[0] == owner_id
                    and _active_sync_state[1] == eff_ctx.cache_key
                    and 0.0 <= (now - _active_sync_state[2]) < coalesce
                    and state.active_vault_owner == eff_ctx.cache_key
                    and existing is not None
                    and existing.is_vault_fresh(eff_ctx, now_monotonic=now, ttl_seconds=coalesce)
                ):
                    _record_obs_metric(
                        "sync_down_coalesced", 1, stage="sync_down", outcome="coalesced"
                    )
                    _record_obs_metric("cache_hits", 1, stage="sync_down", outcome="cache_hit")
                    return False

    with _pace_lock:
        _active_sync_state = None
    _clear_vault_plane_before_refresh(params, state, eff_ctx)

    pace_before_commander_api()
    api.sync_down(params)
    with _pace_lock:
        now = time.monotonic()
        post_ctx = _effective_context(params, context, state)
        if state is not None:
            for target_ctx in {eff_ctx, post_ctx}:
                entry = state.readiness_by_context.get(target_ctx.cache_key)
                if entry is None:
                    entry = SessionReadiness(context=target_ctx)
                    state.readiness_by_context[target_ctx.cache_key] = entry
                if _is_live_commander_params(params):
                    entry.mark_authenticated(now_monotonic=now)
                entry.mark_vault_ready(now_monotonic=now)
            state.vault_invalidated = False
            state.active_vault_owner = post_ctx.cache_key
        for attr, val in ((_SYNC_DOWN_TS_ATTR, now), (_VAULT_SYNCED_ATTR, True)):
            try:
                setattr(params, attr, val)
            except (AttributeError, TypeError):
                pass
        _last_sync_down_monotonic = now
        _last_api_request_monotonic = now
        _active_sync_state = (owner_id, post_ctx.cache_key, now)
    _record_obs_metric("sync_down_executed", 1, stage="sync_down", outcome="ok")
    _record_obs_metric("cache_misses", 1, stage="sync_down", outcome="cache_miss")
    return True


def reset_pace_clocks_for_tests() -> None:
    """Test helper - reset module-level monotonic clocks and active context owner."""
    global _last_api_request_monotonic, _last_sync_down_monotonic, _active_sync_state
    with _pace_lock:
        _last_api_request_monotonic = None
        _last_sync_down_monotonic = None
        _active_sync_state = None
    if hasattr(_tls, "pace_sec"):
        delattr(_tls, "pace_sec")
