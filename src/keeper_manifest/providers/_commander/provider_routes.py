"""Preserve existing provider overrides across extracted handler boundaries."""

from __future__ import annotations

import inspect
import threading
from typing import Any, TypeVar

_Handler = TypeVar("_Handler")
_ACTIVE_ROUTES = threading.local()


def bind_provider_overrides(handler: _Handler, provider: Any, mixin: type[Any]) -> _Handler:
    """Route overridden historical helpers; leave default handler dispatch local.

    Default wrapper methods construct handlers themselves. Routing those defaults
    back through the provider would recurse, so only instance overrides or class
    methods that differ from the defining mixin are installed on the handler.
    A probe may delegate to its captured default wrapper; that nested handler
    must keep its local implementation while the same route is active.
    """
    for name, _method in inspect.getmembers(type(handler), predicate=inspect.isfunction):
        if name.startswith("__"):
            continue
        for provider_name in (name, "_" + name):
            route = (id(provider), provider_name)
            if route in getattr(_ACTIVE_ROUTES, "routes", set()):
                continue
            default = getattr(mixin, provider_name, None)
            current = getattr(type(provider), provider_name, None)
            bound = getattr(provider, provider_name, None)
            if not callable(default) or not callable(bound):
                continue
            default_function = getattr(default, "__func__", default)
            current_function = getattr(current, "__func__", current)
            if (
                provider_name not in getattr(provider, "__dict__", {})
                and current_function is default_function
            ):
                continue

            def dispatch(*args: Any, _name: str = provider_name, **kwargs: Any) -> Any:
                route = (id(provider), _name)
                active = getattr(_ACTIVE_ROUTES, "routes", None)
                if active is None:
                    active = _ACTIVE_ROUTES.routes = set()
                active.add(route)
                try:
                    return getattr(provider, _name)(*args, **kwargs)
                finally:
                    active.remove(route)

            setattr(handler, name, dispatch)
            break
    return handler
