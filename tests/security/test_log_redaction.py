"""Adversarial log-redaction tests."""

from __future__ import annotations

import json
import logging
from typing import Any

from keeper_manifest._obs import JSONFormatter


def _render(message: str, **extra: Any) -> str:
    record = logging.LogRecord(
        "keeper_manifest.security", logging.INFO, __file__, 1, message, (), None
    )
    for key, value in extra.items():
        setattr(record, key, value)
    return JSONFormatter().format(record)


def test_bearer_token_in_message_is_redacted() -> None:
    rendered = _render("Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345")

    assert "abcdefghijklmnopqrstuvwxyz012345" not in rendered
    assert "<redacted>" in rendered


def test_api_key_field_is_redacted() -> None:
    rendered = _render("api", api_key="sk-abcdefghijklmnopqrstuvwxyz012345")
    payload = json.loads(rendered)

    assert payload["api_key"] == "<redacted>"
    assert "abcdefghijklmnopqrstuvwxyz012345" not in rendered


def test_password_in_nested_record_is_redacted() -> None:
    rendered = _render("nested", user={"name": "alice", "password": "correct-horse"})
    payload = json.loads(rendered)

    assert payload["user"]["name"] == "alice"
    assert payload["user"]["password"] == "<redacted>"
    assert "correct-horse" not in rendered


def test_multiline_private_key_block_is_redacted() -> None:
    secret = "-----BEGIN PRIVATE KEY-----\nabc123\n-----END PRIVATE KEY-----"
    rendered = _render(f"pem={secret}")

    assert "abc123" not in rendered
    assert "<redacted>" in rendered


def test_token_like_message_assignment_is_redacted() -> None:
    rendered = _render("token=ghp_abcdefghijklmnopqrstuvwxyz012345")

    assert "ghp_abcdefghijklmnopqrstuvwxyz012345" not in rendered
    assert "<redacted>" in rendered


def test_private_key_nested_field_is_redacted() -> None:
    rendered = _render(
        "nested", ssh={"private_key": "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"}
    )
    payload = json.loads(rendered)

    assert payload["ssh"]["private_key"] == "<redacted>"
    assert "BEGIN PRIVATE KEY" not in rendered


def test_secret_list_items_are_redacted_by_pattern() -> None:
    rendered = _render("values", values=["safe", "Bearer zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"])
    payload = json.loads(rendered)

    assert payload["values"][0] == "safe"
    assert payload["values"][1] == "<redacted>"


def test_safe_fields_remain_visible() -> None:
    rendered = _render("safe message", path="/tmp/example", count=3)
    payload = json.loads(rendered)

    assert payload["path"] == "/tmp/example"
    assert payload["count"] == 3
