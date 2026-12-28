"""Thread-safe per-run read snapshot cache with strict write invalidation."""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import TypeVar

T = TypeVar("T")


class ReadSnapshotCache:
    """In-memory per-run cache for immutable read-only provider snapshots.

    Keys are strictly partitioned by ``(scope, namespace, key)`` so tenant or
    managed-company contexts never share cached snapshots. Any mutation invalidates
    the affected scope (or all scopes), and ``bypass()`` forces direct live reads
    for post-write readbacks and pre-apply ownership/security checks.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._entries: dict[tuple[str, str, str], object] = {}
        self._scope_versions: dict[str, int] = {}
        self._global_version = 0
        self._bypass_local = threading.local()
        self._hits = 0
        self._misses = 0
        self._bypasses = 0
        self._invalidations = 0

    def _bypass_depth(self) -> int:
        return int(getattr(self._bypass_local, "depth", 0))

    @contextmanager
    def bypass(self) -> Iterator[None]:
        """Force all nested ``get_or_load`` calls on this thread to read live state."""
        self._bypass_local.depth = self._bypass_depth() + 1
        try:
            yield
        finally:
            self._bypass_local.depth = max(0, self._bypass_depth() - 1)

    def get_or_load(
        self,
        scope: str,
        key: str,
        loader: Callable[[], T],
        *,
        namespace: str = "default",
        bypass_cache: bool = False,
    ) -> T:
        """Return a cached snapshot or invoke ``loader()`` outside the lock."""
        if not scope or not namespace or not key:
            raise ValueError("ReadSnapshotCache requires non-empty scope, namespace, and key")
        if bypass_cache or self._bypass_depth() > 0:
            with self._lock:
                self._bypasses += 1
            return loader()

        full_key = (scope, namespace, key)
        with self._lock:
            if full_key in self._entries:
                self._hits += 1
                return self._entries[full_key]  # type: ignore[return-value]
            self._misses += 1
            global_ver = self._global_version
            scope_ver = self._scope_versions.get(scope, 0)

        value = loader()

        with self._lock:
            if (
                self._global_version == global_ver
                and self._scope_versions.get(scope, 0) == scope_ver
            ):
                self._entries[full_key] = value
        return value

    def invalidate_scope(self, scope: str) -> None:
        """Drop all cached snapshots for ``scope`` and bump its version."""
        with self._lock:
            stale_keys = [k for k in self._entries if k[0] == scope]
            for k in stale_keys:
                del self._entries[k]
            self._scope_versions[scope] = self._scope_versions.get(scope, 0) + 1
            self._invalidations += 1

    def invalidate_all(self) -> None:
        """Drop all cached snapshots across every scope."""
        with self._lock:
            self._entries.clear()
            self._global_version += 1
            self._invalidations += 1

    def stats(self) -> dict[str, int]:
        """Return cache counters for verification and diagnostics."""
        with self._lock:
            return {
                "hits": self._hits,
                "misses": self._misses,
                "bypasses": self._bypasses,
                "invalidations": self._invalidations,
                "entries": len(self._entries),
            }


__all__ = ["ReadSnapshotCache"]
