"""Tests for the standardized CapabilityError.from_command factory (P2 #15)."""

from __future__ import annotations

from keeper_manifest.core.errors import CapabilityError


def test_from_command_builds_reason_from_exception() -> None:
    err = CapabilityError.from_command(
        family="keeper-vault.v1",
        action="vault record discovery",
        command="ls --format json",
        exc=ValueError("boom"),
    )
    assert "vault record discovery failed" in err.reason
    assert "ValueError" in err.reason
    assert err.resource_type == "keeper-vault.v1"
    assert err.context["family"] == "keeper-vault.v1"
    assert err.context["command"] == "ls --format json"
    assert "ls --format json" in (err.next_action or "")


def test_from_command_min_version_drives_next_action() -> None:
    err = CapabilityError.from_command(
        family="pam-environment.v1",
        command="pam project list",
        min_version="18.0.5",
    )
    assert err.context["min_commander_version"] == "18.0.5"
    assert "18.0.5" in (err.next_action or "")


def test_from_command_explicit_reason_and_context_win() -> None:
    err = CapabilityError.from_command(
        family="keeper-ksm.v1",
        reason="custom reason",
        next_action="custom next",
        context={"family": "explicit-wins"},
    )
    assert err.reason == "custom reason"
    assert err.next_action == "custom next"
    assert err.context["family"] == "explicit-wins"


def test_from_command_redaction_still_applies() -> None:
    err = CapabilityError.from_command(
        family="keeper-vault.v1",
        reason="password=SuperSecretValue123456",
    )
    assert "SuperSecretValue123456" not in err.reason


def test_from_command_resource_type_overrides_family() -> None:
    """Explicit resource_type takes priority over family for resource_type field."""
    err = CapabilityError.from_command(
        family="rotation-policy.v1",
        resource_type="rotation_policy",
        command="PAMCreateRecordRotationCommand",
    )
    assert err.resource_type == "rotation_policy"
    assert err.context["family"] == "rotation-policy.v1"


def test_from_command_resource_type_defaults_to_family() -> None:
    """resource_type falls back to family when omitted (existing behaviour preserved)."""
    err = CapabilityError.from_command(family="keeper-vault.v1")
    assert err.resource_type == "keeper-vault.v1"


def test_from_command_live_identifier_forwarded() -> None:
    err = CapabilityError.from_command(
        family="keeper-vault.v1",
        live_identifier="rec-abc123",
    )
    assert err.live_identifier == "rec-abc123"
