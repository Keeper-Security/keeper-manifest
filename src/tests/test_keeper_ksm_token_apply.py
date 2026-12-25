"""Offline OTAT parsing and fail-closed unsupported token creation tests."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_mixins import ksm as ksm_mod
from keeper_manifest.providers._commander_mixins.ksm import (
    _extract_otat_url,
    _KsmMixin,
)


@pytest.fixture(autouse=True)
def reset_otat_inter_request_clock() -> None:
    """Isolate OTAT rate-limit module state so tests do not chain real 8s sleeps."""
    ksm_mod._last_otat_request_start_monotonic = None
    yield


# -----------------------------------------------------------------------
# _extract_otat_url unit tests
# -----------------------------------------------------------------------


def test_extract_otat_url_from_plain_output() -> None:
    """Commander outputs the URL as plain text."""
    output = "One-Time Access Token: https://keepersecurity.com/otat/abc123xyz\n"
    url = _extract_otat_url(output)
    assert url.startswith("https://keepersecurity.com/otat/")


def test_extract_otat_url_from_json_output() -> None:
    """Commander may output JSON with the URL inside."""
    output = '{"token_url": "https://keepersecurity.com/token/def456", "expires": "2026-06-01"}'
    url = _extract_otat_url(output)
    from urllib.parse import urlparse as _urlparse

    assert _urlparse(url).netloc == "keepersecurity.com"


def test_extract_otat_url_empty_output() -> None:
    """No URL in output → empty string returned."""
    assert _extract_otat_url("") == ""
    assert _extract_otat_url("error: app not found") == ""
    assert _extract_otat_url("Token created successfully.") == ""


def test_extract_otat_url_strips_trailing_punctuation() -> None:
    """Trailing commas/periods after the URL are stripped."""
    output = "URL: https://keepersecurity.com/otat/ghi789, valid for 5 min"
    url = _extract_otat_url(output)
    assert not url.endswith(",")
    assert url.startswith("https://")


def test_extract_otat_url_returns_first_url_only() -> None:
    """If multiple URLs appear, only the first is returned."""
    output = "https://keepersecurity.com/otat/first\nhttps://keepersecurity.com/otat/second"
    url = _extract_otat_url(output)
    assert "first" in url
    assert "second" not in url


# -----------------------------------------------------------------------
# _apply_ksm_token_add integration tests
# -----------------------------------------------------------------------


class _Provider(_KsmMixin):
    """Minimal test stand-in for _KsmMixin token-add tests."""

    def __init__(self, cmd_output: str = "") -> None:
        self._ksm_app_rows_cache: list[dict[str, str]] | None = None
        self._cmd_output = cmd_output
        self.run_cmd_calls: list[list[str]] = []

    def _get_keeper_params(self) -> Any:
        return MagicMock()

    def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any:
        return fn()

    def _with_mc_context(self, mc: str | int, fn: Any) -> Any:
        return fn(MagicMock())

    def _run_cmd(self, args: list[str]) -> str:
        self.run_cmd_calls.append(args)
        return self._cmd_output

    def _write_marker(self, uid: str, marker: Any) -> None:
        pass

    def _vault_record_ref_for_uid(self, uid: str) -> Any:
        return None


def _token_change(name: str = "Test Token", app_uid_ref: str = "APP-UID-001") -> Change:
    uid_ref = f"keeper-ksm:tokens:{name.lower().replace(' ', '-')}"
    return Change(
        uid_ref=uid_ref,
        resource_type="ksm_token",
        kind=ChangeKind.CREATE,
        title=name,
        before={},
        after={
            "name": name,
            "app_uid_ref": f"keeper-ksm:apps:{app_uid_ref}",
            "one_time": True,
        },
    )


@pytest.mark.parametrize(
    "cmd_output",
    [
        "Token URL: https://keepersecurity.com/otat/SHOULD_NOT_APPEAR",
        "Token created successfully.",
        "",
    ],
)
def test_token_add_refuses_before_command_or_secret_output(
    cmd_output: str, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    provider = _Provider(cmd_output=cmd_output)
    change = _token_change()
    plan = Plan("ksm-test", [change], [])

    with pytest.raises(CapabilityError, match="no verified UID-bound native mutation route") as exc:
        provider._apply_ksm_token_add(change, plan, dry_run=False)

    assert provider.run_cmd_calls == []
    assert ksm_mod._last_otat_request_start_monotonic is None
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""
    assert "SHOULD_NOT_APPEAR" not in str(exc.value) + caplog.text
    assert "token_created" not in str(exc.value)
    assert "stashed_uid" not in str(exc.value)


@pytest.mark.parametrize("resolved", [False, True])
def test_token_add_dry_run_preserves_command_preview_without_mutation(resolved: bool) -> None:
    provider = _Provider(cmd_output="SHOULD_NOT_APPEAR")
    change = _token_change(app_uid_ref="app-ref")
    plan = Plan("ksm-test", [change], [])
    mapping = {"app-ref": "AAAAAAAAAAAAAAAAAAAAAA"} if resolved else None

    result = provider._apply_ksm_token_add(change, plan, dry_run=True, app_uid_by_uid_ref=mapping)

    assert provider.run_cmd_calls == []
    assert result.details == {
        "dry_run": True,
        "command": [
            "secrets-manager",
            "token",
            "add",
            "AAAAAAAAAAAAAAAAAAAAAA" if resolved else "app-ref",
        ],
    }
    assert not result.keeper_uid
    assert ksm_mod._last_otat_request_start_monotonic is None
