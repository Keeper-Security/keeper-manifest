"""Ownership metadata encode/decode."""

from __future__ import annotations

from keeper_manifest.core.metadata import (
    MANAGER_NAME,
    MARKER_FIELD_LABEL,
    MARKER_VERSION,
    decode_marker,
    encode_marker,
    serialize_marker,
    utc_timestamp,
)


def test_encode_contains_required_fields() -> None:
    marker = encode_marker(uid_ref="x", manifest="env", resource_type="pamMachine")
    assert marker["manager"] == MANAGER_NAME
    assert marker["version"] == MARKER_VERSION
    assert marker["uid_ref"] == "x"
    assert marker["manifest"] == "env"
    assert marker["resource_type"] == "pamMachine"
    assert marker["parent_uid_ref"] is None
    assert marker["first_applied_at"] == marker["last_applied_at"]
    assert marker["applied_by"] == "commander/unknown"


def test_roundtrip() -> None:
    original = encode_marker(uid_ref="x", manifest="env", resource_type="pamMachine")
    raw = serialize_marker(original)
    decoded = decode_marker(raw)
    assert decoded == original


def test_decode_handles_empty() -> None:
    assert decode_marker(None) is None
    assert decode_marker("") is None
    assert decode_marker("not-json") is None


def test_foreign_marker_preserved() -> None:
    """Markers from other managers should still decode so diff can flag them."""
    data = decode_marker('{"manager":"someone-else","uid_ref":"x","version":"1"}')
    assert data is not None
    assert data["manager"] == "someone-else"


def test_marker_field_label_matches_record_column_name() -> None:
    """Ownership payload is stored under a single well-known custom field label."""
    assert MARKER_FIELD_LABEL == "keeper_declarative_manager"


def test_encode_marker_honors_explicit_timestamps_and_applied_by() -> None:
    """Callers can replay historical apply metadata without fabricating times."""
    marker = encode_marker(
        uid_ref="x",
        manifest="env",
        resource_type="pamMachine",
        first_applied_at="2020-01-01T00:00:00Z",
        last_applied_at="2020-01-02T00:00:00Z",
        applied_by="ci/test-runner",
    )
    assert marker["first_applied_at"] == "2020-01-01T00:00:00Z"
    assert marker["last_applied_at"] == "2020-01-02T00:00:00Z"
    assert marker["applied_by"] == "ci/test-runner"


def test_utc_timestamp_matches_iso8601_z_suffix() -> None:
    stamp = utc_timestamp()
    assert stamp.endswith("Z")
    assert stamp[10] == "T"
    assert len(stamp) >= 19
