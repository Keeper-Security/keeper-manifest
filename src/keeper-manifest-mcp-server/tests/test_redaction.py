"""Redaction tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from helpers import call_tool, write_manifest

from keeper_manifest_mcp_server.redact import REDACTION, redact, redact_text

SECRET_VALUES = [
    "DUMMY_PASSWORD_123",
    "DUMMY_SECRET_456",
    "DUMMY_TOKEN_789",
    "DUMMY_TOTP_SEED",
    "-----BEGIN PRIVATE KEY-----abc-----END PRIVATE KEY-----",
]


@pytest.mark.parametrize("label_key", ["label", "name", "key"])
def test_mcp_redacts_text_field_identified_by_sensitive_label(label_key: str) -> None:
    field = {"type": "text", label_key: "database_password", "value": ["synthetic-canary-123"]}
    assert "synthetic-canary-123" not in json.dumps(redact(field))
    ordinary = {"type": "text", label_key: "description", "value": ["visible"]}
    assert redact(ordinary)["value"] == ["visible"]


def test_inspect_record_redacts_nested_sensitive_label(tmp_path: Path, monkeypatch) -> None:
    from keeper_manifest_mcp_server.tools.manifest_inspect import inspect_record

    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    manifest = write_manifest(
        tmp_path / "labelled.yaml",
        {
            "records": [
                {
                    "uid": "canary",
                    "rotation_settings": {
                        "type": "text",
                        "label": "api_token",
                        "value": "synthetic-canary-123",
                    },
                }
            ],
        },
    )
    result = inspect_record("canary", str(manifest))
    assert "synthetic-canary-123" not in json.dumps(result)


def test_redact_masks_sensitive_keys() -> None:
    data = {
        "password": "hunter2",
        "token": "abc123",
        "normal_field": "visible",
    }
    result = redact(data)
    assert result["password"] == REDACTION
    assert result["token"] == REDACTION
    assert result["normal_field"] == "visible"


def test_redact_text_masks_private_key() -> None:
    assert redact_text("-----BEGIN PRIVATE KEY-----abc") == REDACTION


def test_redact_text_passes_normal_strings() -> None:
    assert redact_text("hello world") == "hello world"


def test_every_tool_redacts_secret_manifest_outputs(tmp_path: Path, monkeypatch) -> None:
    manifest = write_manifest(
        tmp_path / "secret-manifest.yaml",
        {
            "principals": [{"uid": "p.secret", "name": "Secret Holder", "kind": "user"}],
            "records": [
                {
                    "uid": "rec.secret",
                    "title": "Sensitive demo record",
                    "kind": "credential",
                    "scope": "lab",
                    "last_rotated": "2026-04-01",
                    "password": SECRET_VALUES[0],
                    "secret_value": SECRET_VALUES[1],
                    "token": SECRET_VALUES[2],
                    "totp_seed": SECRET_VALUES[3],
                    "private_key": SECRET_VALUES[4],
                    "grants": {"users": ["p.secret", "p2", "p3", "p4"]},
                }
            ],
        },
    )
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_MANIFEST", str(manifest))
    calls = [
        ("keeper-manifest.list_records", {}),
        ("keeper-manifest.inspect_record", {"record_uid": "rec.secret"}),
        ("keeper-manifest.list_principals", {}),
        ("keeper-manifest.blast_radius", {"record_uid": "rec.secret"}),
        ("keeper-manifest.propose_rotation", {"record_uid": "rec.secret", "reason": "test"}),
        ("keeper-manifest.propose_revoke", {"principal_uid": "p.secret", "reason": "test"}),
        ("keeper-manifest.propose_offboard", {"principal_uid": "p.secret"}),
    ]
    for name, args in calls:
        output = json.dumps(call_tool(name, args), sort_keys=True)
        for secret in SECRET_VALUES:
            assert secret not in output, f"tool={name} leaked secret"
        assert call_tool(name, args)["redacted"] is True, f"tool={name} missing redacted=True"
