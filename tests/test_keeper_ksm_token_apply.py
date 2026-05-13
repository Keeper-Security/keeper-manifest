"""Y₁.4 TDD: OTAT URL capture in _apply_ksm_token_add.

Tests verify that:
1. When Commander outputs a URL, otat_present=True and stashed_uid is derived.
2. When Commander outputs no URL, otat_present=False and stashed_uid is empty.
3. stashed_uid is a deterministic SHA-256 prefix — different URLs produce different UIDs.
4. Dry-run bypasses _run_cmd entirely.
5. The actual URL is never present in ApplyOutcome.details values.
6. _extract_otat_url parses various Commander output formats correctly.
"""
from __future__ import annotations

import hashlib
from typing import Any
from unittest.mock import MagicMock

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers._commander_mixins import ksm as ksm_mod
from keeper_manifest.providers._commander_mixins.ksm import (
    _KsmMixin,
    _extract_otat_url,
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
    assert "keepersecurity.com" in url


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
    output = (
        "https://keepersecurity.com/otat/first\n"
        "https://keepersecurity.com/otat/second"
    )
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


def test_token_add_with_url_output_sets_otat_present_true() -> None:
    """When Commander outputs a URL, otat_present is True and stashed_uid is set."""
    otat_url = "https://keepersecurity.com/otat/test123abc"
    provider = _Provider(cmd_output=f"Token URL: {otat_url}")
    change = _token_change()
    plan = Plan("ksm-test", [change], [])

    outcome = provider._apply_ksm_token_add(change, plan, dry_run=False)

    assert outcome.details["otat_present"] is True
    assert outcome.details["stashed_uid"] != ""
    assert outcome.details["token_created"] is True


def test_token_add_stashed_uid_is_sha256_prefix_of_url() -> None:
    """stashed_uid is deterministic SHA-256 prefix — matches expected hash."""
    otat_url = "https://keepersecurity.com/otat/predictable123"
    expected_uid = "otat-" + hashlib.sha256(otat_url.encode()).hexdigest()[:16]

    provider = _Provider(cmd_output=f"Access URL: {otat_url}\n")
    change = _token_change()
    plan = Plan("ksm-test", [change], [])

    outcome = provider._apply_ksm_token_add(change, plan, dry_run=False)

    assert outcome.details["stashed_uid"] == expected_uid


def test_token_add_without_url_output_sets_otat_present_false() -> None:
    """When Commander output has no URL, otat_present is False."""
    provider = _Provider(cmd_output="Token created successfully.")
    change = _token_change()
    plan = Plan("ksm-test", [change], [])

    outcome = provider._apply_ksm_token_add(change, plan, dry_run=False)

    assert outcome.details["otat_present"] is False
    assert outcome.details["stashed_uid"] == ""
    assert outcome.details["token_created"] is True


def test_token_add_otat_url_never_in_details() -> None:
    """L063 redaction: the raw OTAT URL must NOT appear in ApplyOutcome.details."""
    otat_url = "https://keepersecurity.com/otat/SHOULD_NOT_APPEAR"
    provider = _Provider(cmd_output=f"URL: {otat_url}")
    change = _token_change()
    plan = Plan("ksm-test", [change], [])

    outcome = provider._apply_ksm_token_add(change, plan, dry_run=False)

    # Check that the URL doesn't appear in any detail value
    for key, value in outcome.details.items():
        assert otat_url not in str(value), (
            f"OTAT URL leaked into details[{key!r}] — L063 violation!"
        )


def test_token_add_keeper_uid_is_stashed_uid_when_url_found() -> None:
    """outcome.keeper_uid holds the stashed_uid (SHA prefix) when URL captured."""
    otat_url = "https://keepersecurity.com/otat/keeper_uid_test"
    provider = _Provider(cmd_output=f"Token: {otat_url}")
    change = _token_change()
    plan = Plan("ksm-test", [change], [])

    outcome = provider._apply_ksm_token_add(change, plan, dry_run=False)

    assert outcome.keeper_uid == outcome.details["stashed_uid"]
    assert outcome.keeper_uid.startswith("otat-")


def test_token_add_dry_run_skips_run_cmd() -> None:
    """dry_run=True returns immediately without calling _run_cmd."""
    provider = _Provider(cmd_output="should not appear")
    change = _token_change()
    plan = Plan("ksm-test", [change], [])

    outcome = provider._apply_ksm_token_add(change, plan, dry_run=True)

    assert len(provider.run_cmd_calls) == 0
    assert outcome.details.get("dry_run") is True


def test_token_add_different_urls_produce_different_stashed_uids() -> None:
    """Two different OTAT URLs produce different stashed_uids."""
    url1 = "https://keepersecurity.com/otat/app1"
    url2 = "https://keepersecurity.com/otat/app2"

    provider1 = _Provider(cmd_output=f"URL: {url1}")
    provider2 = _Provider(cmd_output=f"URL: {url2}")
    change = _token_change()
    plan = Plan("ksm-test", [change], [])

    outcome1 = provider1._apply_ksm_token_add(change, plan, dry_run=False)
    # Two standalone commander stand-ins — not a real back-to-back unfurl; skip inter-OTAT sleep.
    ksm_mod._last_otat_request_start_monotonic = None
    outcome2 = provider2._apply_ksm_token_add(change, plan, dry_run=False)

    assert outcome1.details["stashed_uid"] != outcome2.details["stashed_uid"]
