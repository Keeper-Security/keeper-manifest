"""Tests for transport service-mode apply command paths."""

from __future__ import annotations

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers.commander_cli import CommanderCliProvider


class _Client:
    def __init__(self, *, status: str = "done") -> None:
        self.status = status

    def _post_async(self, command: str, filedata: object) -> str:
        self.command = command
        self.filedata = filedata
        return "req-1"

    def _poll_status(self, request_id: str, timeout: int) -> dict[str, str]:
        self.request_id = request_id
        self.timeout = timeout
        return {"status": self.status, "stderr": "boom"}

    def _get_result(self, request_id: str) -> dict[str, str]:
        return {"status": "done", "stdout": f"output:{request_id}"}


def _provider(client: _Client | None = None) -> CommanderCliProvider:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    setattr(provider, "_service_api_key", "key")
    setattr(provider, "_service_client", client)
    setattr(provider, "_service_ready", True)
    setattr(provider, "_service_timeout", 5)
    setattr(provider, "_service_url", "http://127.0.0.1:8765")
    return provider


def test_apply_transport_service_mode_run_returns_output() -> None:
    provider = _provider(_Client())

    assert provider._run_service_mode_cmd(["whoami"]) == "output:req-1"


def test_apply_transport_service_mode_missing_key_raises_capability_error() -> None:
    provider = _provider(None)
    setattr(provider, "_service_api_key", None)

    with pytest.raises(CapabilityError, match="API key"):
        provider._get_service_mode_client(require_api_key=True)


def test_apply_transport_service_mode_failed_status_raises_capability_error() -> None:
    provider = _provider(_Client(status="failed"))

    with pytest.raises(CapabilityError, match="boom"):
        provider._run_service_mode_cmd(["whoami"])
