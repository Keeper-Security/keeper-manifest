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
    sec = active_pace_sec()
    if sec is None or sec <= 0:
        return
    global _last_api_request_monotonic
    with _pace_lock:
        now = time.monotonic()
        if _last_api_request_monotonic is not None:
            wait = sec - (now - _last_api_request_monotonic)
            if wait > 0:
                time.sleep(wait)
        _last_api_request_monotonic = time.monotonic()


def sync_down_coalesced(params: Any, *, force: bool = False) -> bool:
    """Call ``api.sync_down`` at most once per coalesce window while pacing is active.

    Returns True if sync_down ran, False if skipped (coalesced).
    """
    from keepercommander import api

    global _last_sync_down_monotonic, _last_api_request_monotonic

    if not force and pace_scope_active():
        coalesce = sharing_sync_coalesce_sec()
        if coalesce > 0:
            with _pace_lock:
                now = time.monotonic()
                if (
                    _last_sync_down_monotonic is not None
                    and (now - _last_sync_down_monotonic) < coalesce
                ):
                    return False

    pace_before_commander_api()
    api.sync_down(params)
    with _pace_lock:
        now = time.monotonic()
        _last_sync_down_monotonic = now
        _last_api_request_monotonic = now
    return True


def reset_pace_clocks_for_tests() -> None:
    """Test helper - reset module-level monotonic clocks."""
    global _last_api_request_monotonic, _last_sync_down_monotonic
    with _pace_lock:
        _last_api_request_monotonic = None
        _last_sync_down_monotonic = None
    if hasattr(_tls, "pace_sec"):
        delattr(_tls, "pace_sec")
