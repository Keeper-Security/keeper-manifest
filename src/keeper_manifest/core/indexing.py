"""Strict unique-key indexing helpers that reject duplicate twin inputs."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import TypeVar, cast

_K = TypeVar("_K")
_V = TypeVar("_V")
_T = TypeVar("_T")


def insert_unique(
    mapping: dict[_K, _V],
    key: _K,
    value: _V,
    *,
    error_factory: Callable[[_K, _V, _V], Exception],
) -> None:
    """Insert ``(key, value)`` into ``mapping``, raising via ``error_factory`` on collision."""
    if key in mapping:
        raise error_factory(key, mapping[key], value)
    mapping[key] = value


def index_unique(
    items: Iterable[_T],
    *,
    key_fn: Callable[[_T], _K],
    value_fn: Callable[[_T], _V] | None = None,
    error_factory: Callable[[_K, _V, _V], Exception],
) -> dict[_K, _V]:
    """Build a dict from ``items``, failing closed on duplicate keys."""
    out: dict[_K, _V] = {}
    for item in items:
        key = key_fn(item)
        value: _V = value_fn(item) if value_fn is not None else cast(_V, item)
        insert_unique(out, key, value, error_factory=error_factory)
    return out
