from __future__ import annotations

from typing import Any

from keeper_manifest.core.diff import (
    ChangeKind,
    _pam_remote_browser_settings_equivalent,
    _pam_resource_settings_equivalent,
    compute_diff,
)
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.models import Manifest


def test_pam_resource_settings_none_live_is_write_only_noop() -> None:
    assert _pam_resource_settings_equivalent(None, {"options": {"connections": "on"}}) is True


def test_pam_remote_browser_settings_none_live_is_write_only_noop() -> None:
    assert (
        _pam_remote_browser_settings_equivalent(None, {"connection": {"protocol": "http"}}) is True
    )


def test_empty_live_pam_resource_settings_still_detects_drift() -> None:
    assert _pam_resource_settings_equivalent({}, {"options": {"connections": "on"}}) is False


def test_empty_live_pam_remote_browser_settings_still_detects_drift() -> None:
    assert (
        _pam_remote_browser_settings_equivalent({}, {"connection": {"protocol": "http"}}) is False
    )


def test_autofill_targets_absent_from_live_connection_is_noop() -> None:
    """Commander returns the connection section but omits autofill_targets (write-only key)."""
    live_ps = {
        "options": {"remote_browser_isolation": "on", "graphical_session_recording": "on"},
        "connection": {
            "protocol": "http",
            "autofill_credentials_uid_ref": "SOME_UID",
            "allow_url_manipulation": False,
            "allowed_url_patterns": ["*"],
            "allowed_resource_url_patterns": ["*"],
            # autofill_targets intentionally absent - not returned by Commander
        },
    }
    desired_ps = {
        "options": {"remote_browser_isolation": "on", "graphical_session_recording": "on"},
        "connection": {
            "protocol": "http",
            "autofill_credentials_uid_ref": "SOME_UID",
            "autofill_targets": ["input#bearerTokenDrawer"],
            "allow_url_manipulation": False,
            "allowed_url_patterns": ["*"],
            "allowed_resource_url_patterns": ["*"],
        },
    }
    assert _pam_remote_browser_settings_equivalent(live_ps, desired_ps) is True


def test_partial_options_and_absent_connection_section_is_noop() -> None:
    """Commander returns options but no connection section - treat connection as write-only."""
    live_ps = {"options": {"remote_browser_isolation": "on", "graphical_session_recording": "on"}}
    desired_ps = {
        "options": {"remote_browser_isolation": "on"},
        "connection": {"protocol": "http", "autofill_targets": ["input#bearerTokenDrawer"]},
    }
    assert _pam_remote_browser_settings_equivalent(live_ps, desired_ps) is True


def _manifest(resource: dict[str, Any]) -> Manifest:
    return Manifest.model_validate(
        {
            "version": "1",
            "name": "write-only-guard",
            "pam_configurations": [
                {
                    "uid_ref": "cfg.test",
                    "environment": "local",
                    "title": "Test Config",
                }
            ],
            "resources": [resource],
        }
    )


def _live_machine(payload: dict[str, Any]) -> LiveRecord:
    return LiveRecord(
        keeper_uid="MACHINEUID",
        title="test-machine",
        resource_type="pamMachine",
        payload=payload,
        marker=encode_marker(
            uid_ref="res.machine",
            manifest="write-only-guard",
            resource_type="pamMachine",
        ),
    )


def test_pam_settings_none_live_payload_replans_as_noop() -> None:
    manifest = _manifest(
        {
            "uid_ref": "res.machine",
            "type": "pamMachine",
            "title": "test-machine",
            "host": "10.0.0.1",
            "pam_settings": {
                "options": {"connections": "on"},
                "connection": {"protocol": "ssh"},
            },
        }
    )
    live = _live_machine(
        {
            "uid_ref": "res.machine",
            "type": "pamMachine",
            "title": "test-machine",
            "host": "10.0.0.1",
            "pam_settings": None,
        }
    )

    changes = compute_diff(manifest, [live])

    assert [c.kind for c in changes if c.uid_ref == "res.machine"] == [ChangeKind.NOOP]


def test_write_only_ssl_verification_none_live_payload_replans_as_noop() -> None:
    manifest = _manifest(
        {
            "uid_ref": "res.machine",
            "type": "pamMachine",
            "title": "test-machine",
            "host": "10.0.0.1",
            "ssl_verification": True,
        }
    )
    live = _live_machine(
        {
            "uid_ref": "res.machine",
            "type": "pamMachine",
            "title": "test-machine",
            "host": "10.0.0.1",
            "ssl_verification": None,
        }
    )

    changes = compute_diff(manifest, [live])

    assert [c.kind for c in changes if c.uid_ref == "res.machine"] == [ChangeKind.NOOP]


def test_rbi_repeatable_lists_equivalent_when_live_matches_two_elements() -> None:
    lists = {
        "autofill_targets": ["#a", "#b"],
        "allowed_url_patterns": ["https://one/*", "https://two/*"],
        "allowed_resource_url_patterns": ["res://a", "res://b"],
    }
    live_ps = {"connection": {"protocol": "http", **lists}}
    desired_ps = {"connection": {"protocol": "http", **lists}}
    assert _pam_remote_browser_settings_equivalent(live_ps, desired_ps) is True
