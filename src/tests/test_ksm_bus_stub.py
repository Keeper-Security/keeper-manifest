from __future__ import annotations

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.secrets.bus import BusClient


def _bus() -> BusClient:
    """Bypass sealed construction so unconfigured bus refusals can be tested directly."""
    return object.__new__(BusClient)


def test_bus_client_imports() -> None:
    assert BusClient.__name__ == "BusClient"


def test_publish_raises_capability_error_with_next_action() -> None:
    with pytest.raises(CapabilityError, match="next_action|KSM inter-agent bus"):
        _bus().publish(to="*", subject="topic", payload={"ok": True})


def test_subscribe_raises_capability_error_with_next_action() -> None:
    with pytest.raises(CapabilityError, match="next_action|KSM inter-agent bus"):
        _bus().subscribe(consumer="*")


def test_ack_raises_capability_error() -> None:
    with pytest.raises(CapabilityError):
        _bus().ack(last_id="msg-001", consumer="worker")


def test_fetch_raises_capability_error() -> None:
    with pytest.raises(CapabilityError):
        _bus().fetch(since_id=None, consumer="*")


def test_gc_raises_capability_error() -> None:
    with pytest.raises(CapabilityError):
        _bus().gc()
