"""Updating a vault record must never drop credentials the manifest does not set."""

from __future__ import annotations

from typing import Any

import pytest

from keeper_manifest.core.diff import _field_diff_vault_login
from keeper_manifest.providers.commander_cli import CommanderCliProvider

LOGIN = {"type": "login", "value": ["svc"]}
PASSWORD = {"type": "password", "value": ["live-value"]}
OTP = {"type": "oneTimeCode", "value": ["otpauth://totp/x"]}
FILE = {"type": "fileRef", "value": ["AAAAAAAAAAAAAAAAAAAAAA"]}


def _url(value: str) -> dict[str, Any]:
    return {"type": "url", "value": [value]}


def _patched(live: list[Any], declared: list[Any]) -> dict[str, Any]:
    out = CommanderCliProvider._vault_patch_login_record_data(
        {"type": "login", "title": "t", "fields": live}, {"fields": declared}
    )
    return {field["type"]: field["value"] for field in out["fields"]}


@pytest.mark.parametrize(
    "declared",
    [
        [],
        [{"type": "password", "generate": True}],
        [{"type": "password", "label": "Password", "generate": True}],
        [{"type": "password", "value": [{"generate": True}]}],
        [{"type": "password", "value": []}],
    ],
)
def test_update_keeps_live_password_otp_and_files(declared: list[Any]) -> None:
    fields = _patched([LOGIN, PASSWORD, OTP, FILE, _url("a")], [LOGIN, *declared, _url("b")])
    assert fields == {
        "login": ["svc"],
        "password": ["live-value"],
        "oneTimeCode": OTP["value"],
        "fileRef": FILE["value"],
        "url": ["b"],
    }


def test_explicit_password_still_replaces_the_live_one() -> None:
    fields = _patched([LOGIN, PASSWORD], [LOGIN, {"type": "password", "value": ["new"]}])
    assert fields["password"] == ["new"]


def test_non_credential_fields_are_still_removed() -> None:
    assert set(_patched([LOGIN, _url("a"), PASSWORD], [LOGIN])) == {"login", "password"}


def test_generate_fills_an_empty_live_password_and_never_leaks_metadata() -> None:
    out = CommanderCliProvider._vault_patch_login_record_data(
        {"fields": [LOGIN, {"type": "password", "value": []}]},
        {"fields": [LOGIN, {"type": "password", "generate": True}]},
    )
    password = next(field for field in out["fields"] if field["type"] == "password")
    assert len(password["value"][0]) >= 16
    assert "generate" not in password


def test_plan_is_clean_when_only_undeclared_credentials_differ() -> None:
    live = {"title": "t", "fields": [LOGIN, PASSWORD, OTP, FILE, _url("a")]}
    assert _field_diff_vault_login(live, {"title": "t", "fields": [LOGIN, _url("a")]}) == []
    assert _field_diff_vault_login(live, {"title": "t", "fields": [LOGIN]}) == ["fields"]
    declared = {"title": "t", "fields": [LOGIN, _url("a"), {"type": "password", "value": ["x"]}]}
    assert _field_diff_vault_login(live, declared) == ["fields"]
