"""Tests for keeper_manifest/cli/_report/vault_health.py - internal helpers.

Covers the line ranges not exercised by test_vault_health_report.py.
All tests are pure-unit (no subprocess, no live Keeper connections).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timezone

import pytest

from keeper_manifest.cli._report.vault_health import (
    _coerce_utc,
    _count_value,
    _field_is_password,
    _field_sources,
    _first_list_value,
    _first_value,
    _has_password,
    _has_rotation_policy,
    _has_weak_password_indicator,
    _is_empty,
    _looks_like_user_share,
    _modified_at,
    _parse_datetime,
    _parse_list_records,
    _rotation_value_enabled,
    _shared_user_count,
    _truthy,
    _value_indicates_weak,
)
from keeper_manifest.core.errors import CapabilityError

# ---------------------------------------------------------------------------
# _parse_list_records
# ---------------------------------------------------------------------------


def test_parse_list_records_dict_with_items_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """line 194: rows = maybe_rows branch for dict with 'items' key."""
    raw = json.dumps({"items": [{"record_uid": "AAA", "title": "t1"}]})

    def fake_extract(s: str) -> str:
        return s

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.extract_json_array_stdout", fake_extract
    )
    result = _parse_list_records(raw)
    assert len(result) == 1
    assert result[0]["record_uid"] == "AAA"


def test_parse_list_records_scalar_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """line 196: non-array, non-object JSON raises CapabilityError."""
    raw = json.dumps(42)

    def fake_extract(s: str) -> str:
        return s

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.extract_json_array_stdout", fake_extract
    )
    with pytest.raises(CapabilityError) as exc_info:
        _parse_list_records(raw)
    assert "not an array or object" in exc_info.value.reason


def test_parse_list_records_non_dict_items_wrapped_as_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """line 207: non-dict items in the list are wrapped in {"value": item}."""
    raw = json.dumps(["plain-string", 99])

    def fake_extract(s: str) -> str:
        return s

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.extract_json_array_stdout", fake_extract
    )
    result = _parse_list_records(raw)
    assert result == [{"value": "plain-string"}, {"value": 99}]


# ---------------------------------------------------------------------------
# _first_list_value
# ---------------------------------------------------------------------------


def test_first_list_value_returns_matching_list() -> None:
    """line 215: returns the first value that is a list."""
    data = {"other": "x", "items": [1, 2, 3]}
    assert _first_list_value(data, ("records", "items")) == [1, 2, 3]


def test_first_list_value_returns_none_when_no_match() -> None:
    data = {"other": "x"}
    assert _first_list_value(data, ("records", "items")) is None


# ---------------------------------------------------------------------------
# _has_password
# ---------------------------------------------------------------------------


def test_has_password_via_has_password_key() -> None:
    """line 265: truthy value under a has-password key."""
    assert _has_password({"has_password": True}) is True
    assert _has_password({"hasPassword": False}) is False


def test_has_password_via_password_key() -> None:
    """line 268: non-empty value under a password key."""
    assert _has_password({"password": "s3cr3t"}) is True
    assert _has_password({"password": ""}) is False
    assert _has_password({"Password": "abc"}) is True


def test_has_password_no_password_keys_returns_false() -> None:
    assert _has_password({"title": "no pw here"}) is False


# ---------------------------------------------------------------------------
# _has_weak_password_indicator - field dict branch
# ---------------------------------------------------------------------------


def test_has_weak_password_via_field_strength_label() -> None:
    """lines 282-283: field whose label contains 'strength' with weak value."""
    row = {
        "fields": [
            {"label": "password_strength", "value": 1},
        ]
    }
    assert _has_weak_password_indicator(row) is True


def test_has_weak_password_via_field_weak_label() -> None:
    row = {
        "fields": [
            {"label": "weak_indicator", "value": True},
        ]
    }
    assert _has_weak_password_indicator(row) is True


def test_has_weak_password_field_strong_returns_false() -> None:
    row = {
        "fields": [
            {"label": "password_strength", "value": 100},
        ]
    }
    assert _has_weak_password_indicator(row) is False


# ---------------------------------------------------------------------------
# _shared_user_count
# ---------------------------------------------------------------------------


def test_shared_user_count_via_count_key() -> None:
    """line 291: integer count key."""
    assert _shared_user_count({"shared_user_count": 5}) == 5


def test_shared_user_count_via_shared_bool_true() -> None:
    """line 298: shared == True → 1."""
    assert _shared_user_count({"shared": True}) == 1


def test_shared_user_count_via_shared_bool_false() -> None:
    assert _shared_user_count({"shared": False}) == 0


def test_shared_user_count_via_shared_string_true() -> None:
    """line 300: shared == 'true' → 1."""
    assert _shared_user_count({"shared": "true"}) == 1


def test_shared_user_count_no_keys_returns_zero() -> None:
    assert _shared_user_count({"title": "x"}) == 0


# ---------------------------------------------------------------------------
# _has_rotation_policy
# ---------------------------------------------------------------------------


def test_has_rotation_policy_via_rotation_enabled_key() -> None:
    """line 307: rotation_enabled truthy key."""
    assert _has_rotation_policy({"rotation_enabled": True}) is True
    assert _has_rotation_policy({"rotation_enabled": False}) is False


def test_has_rotation_policy_via_rotation_keys() -> None:
    assert _has_rotation_policy({"rotation_policy": {"name": "quarterly"}}) is True


def test_has_rotation_policy_no_keys_returns_false() -> None:
    assert _has_rotation_policy({"title": "x"}) is False


# ---------------------------------------------------------------------------
# _modified_at
# ---------------------------------------------------------------------------


def test_modified_at_no_keys_returns_none() -> None:
    """line 319: returns None when no modified key is present."""
    assert _modified_at({"title": "no date"}) is None


def test_modified_at_via_modified_key() -> None:
    result = _modified_at({"modified": "2024-06-15T12:00:00Z"})
    assert result is not None
    assert result.year == 2024


# ---------------------------------------------------------------------------
# _field_sources
# ---------------------------------------------------------------------------


def test_field_sources_yields_row_and_data_dict() -> None:
    """lines 337-338: 'data' key that is a dict is yielded as an extra source."""
    inner = {"fields": [{"type": "password", "value": "pw"}]}
    row = {"data": inner}
    sources = list(_field_sources(row))
    assert row in sources
    assert inner in sources


def test_field_sources_parses_json_string_data() -> None:
    """lines 340-345: 'data' key that is a JSON-encoded dict is parsed and yielded."""
    inner = {"fields": [{"type": "password", "value": "pw"}]}
    row = {"data": json.dumps(inner)}
    sources = list(_field_sources(row))
    assert any(s.get("fields") == inner["fields"] for s in sources)


def test_field_sources_ignores_invalid_json_string() -> None:
    """lines 342-343: invalid JSON string under 'data' is silently skipped."""
    row = {"data": "{not valid json"}
    sources = list(_field_sources(row))
    assert sources == [row]


# ---------------------------------------------------------------------------
# _field_is_password
# ---------------------------------------------------------------------------


def test_field_is_password_by_type() -> None:
    assert _field_is_password({"type": "password"}) is True


def test_field_is_password_by_label() -> None:
    """line 354: label containing 'password' is treated as password field."""
    assert _field_is_password({"label": "My Password"}) is True
    assert _field_is_password({"name": "password_field"}) is True
    assert _field_is_password({"key": "user_password"}) is True


def test_field_is_password_returns_false_for_unrelated() -> None:
    assert _field_is_password({"type": "login", "label": "username"}) is False


# ---------------------------------------------------------------------------
# _first_value
# ---------------------------------------------------------------------------


def test_first_value_returns_none_when_no_keys_match() -> None:
    """line 363: all keys absent or empty → None."""
    assert _first_value({"other": "x"}, ("title", "name")) is None


def test_first_value_skips_empty_string() -> None:
    assert _first_value({"title": "", "name": "ok"}, ("title", "name")) == "ok"


# ---------------------------------------------------------------------------
# _is_empty
# ---------------------------------------------------------------------------


def test_is_empty_non_empty_dict_returns_false() -> None:
    """line 379: non-empty dict with non-empty value → False."""
    assert _is_empty({"key": "value"}) is False


def test_is_empty_empty_dict_returns_true() -> None:
    assert _is_empty({}) is True


def test_is_empty_non_collection_non_none_returns_false() -> None:
    assert _is_empty(42) is False
    assert _is_empty(3.14) is False


# ---------------------------------------------------------------------------
# _truthy
# ---------------------------------------------------------------------------


def test_truthy_bool() -> None:
    """line 384."""
    assert _truthy(True) is True
    assert _truthy(False) is False


def test_truthy_str_false_strings() -> None:
    """line 386."""
    assert _truthy("false") is False
    assert _truthy("off") is False
    assert _truthy("disabled") is False
    assert _truthy("no") is False
    assert _truthy("0") is False
    assert _truthy("yes") is True


def test_truthy_numeric() -> None:
    """line 387-388."""
    assert _truthy(0) is False
    assert _truthy(1) is True
    assert _truthy(0.0) is False
    assert _truthy(0.1) is True


def test_truthy_other_types() -> None:
    """line 389: falls through to _is_empty check."""
    assert _truthy({"k": "v"}) is True
    assert _truthy({}) is False


# ---------------------------------------------------------------------------
# _value_indicates_weak
# ---------------------------------------------------------------------------


def test_value_indicates_weak_bool() -> None:
    assert _value_indicates_weak(True, numeric_score=False) is True
    assert _value_indicates_weak(False, numeric_score=False) is False


def test_value_indicates_weak_str_weak() -> None:
    assert _value_indicates_weak("weak", numeric_score=False) is True
    assert _value_indicates_weak("strong", numeric_score=False) is False


def test_value_indicates_weak_numeric_score_true() -> None:
    """lines 399-400: numeric_score=True → weak if 0≤v≤2 or 0<v≤40."""
    assert _value_indicates_weak(1, numeric_score=True) is True
    assert _value_indicates_weak(40, numeric_score=True) is True
    assert _value_indicates_weak(41, numeric_score=True) is False
    assert _value_indicates_weak(0, numeric_score=True) is True


def test_value_indicates_weak_numeric_score_false() -> None:
    """line 401: numeric_score=False → weak if non-zero."""
    assert _value_indicates_weak(0, numeric_score=False) is False
    assert _value_indicates_weak(5, numeric_score=False) is True


def test_value_indicates_weak_list() -> None:
    """lines 402-403."""
    assert _value_indicates_weak(["weak", "ok"], numeric_score=False) is True
    assert _value_indicates_weak(["ok", "good"], numeric_score=False) is False


def test_value_indicates_weak_dict() -> None:
    """lines 404-407."""
    assert _value_indicates_weak({"status": "weak"}, numeric_score=False) is True
    assert _value_indicates_weak({"status": "strong"}, numeric_score=False) is False


def test_value_indicates_weak_other_type_returns_false() -> None:
    """line 408."""
    assert _value_indicates_weak(None, numeric_score=False) is False


# ---------------------------------------------------------------------------
# _count_value
# ---------------------------------------------------------------------------


def test_count_value_bool() -> None:
    """line 413."""
    assert _count_value(True) == 1
    assert _count_value(False) == 0


def test_count_value_int() -> None:
    """line 415: max(value, 0)."""
    assert _count_value(3) == 3
    assert _count_value(-1) == 0


def test_count_value_str_with_digit() -> None:
    """lines 417-419."""
    assert _count_value("5 users") == 5
    assert _count_value("shared by 3") == 3


def test_count_value_str_true() -> None:
    """line 420."""
    assert _count_value("true") == 1
    assert _count_value("false") == 0
    assert _count_value("no match") == 0


def test_count_value_list_of_users() -> None:
    """lines 421-423."""
    assert _count_value(["a@x.com", "b@x.com"]) == 2


def test_count_value_dict_with_nested_users_key() -> None:
    """lines 424-428."""
    assert _count_value({"users": ["a@x.com", "b@x.com"]}) == 2


def test_count_value_dict_without_special_key() -> None:
    """line 429."""
    assert _count_value({"x": 1, "y": 2}) == 2


def test_count_value_other_type_returns_zero() -> None:
    """line 430."""
    assert _count_value(None) == 0  # type: ignore[arg-type]
    assert _count_value(3.5) == 0  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# _looks_like_user_share
# ---------------------------------------------------------------------------


def test_looks_like_user_share_str() -> None:
    """line 435: string → True."""
    assert _looks_like_user_share("user@example.com") is True


def test_looks_like_user_share_non_dict_non_str() -> None:
    """lines 436-437: non-dict, non-str → False."""
    assert _looks_like_user_share(42) is False
    assert _looks_like_user_share(None) is False


def test_looks_like_user_share_dict_team_type() -> None:
    """lines 441-442: share_type containing 'team' → False."""
    assert _looks_like_user_share({"type": "team_share"}) is False


def test_looks_like_user_share_dict_user_type() -> None:
    """lines 443-444: share_type containing 'user' → True."""
    assert _looks_like_user_share({"type": "user_share"}) is True


def test_looks_like_user_share_dict_with_username_key() -> None:
    """line 445: dict with 'username' key → True."""
    assert _looks_like_user_share({"username": "alice", "uid": "123"}) is True


def test_looks_like_user_share_dict_without_user_keys() -> None:
    assert _looks_like_user_share({"some_field": "val"}) is False


# ---------------------------------------------------------------------------
# _rotation_value_enabled
# ---------------------------------------------------------------------------


def test_rotation_value_enabled_bool() -> None:
    """line 450."""
    assert _rotation_value_enabled(True) is True
    assert _rotation_value_enabled(False) is False


def test_rotation_value_enabled_str() -> None:
    """line 452."""
    assert _rotation_value_enabled("enabled") is True
    assert _rotation_value_enabled("false") is False
    assert _rotation_value_enabled("disabled") is False


def test_rotation_value_enabled_list() -> None:
    """line 454."""
    assert _rotation_value_enabled([True]) is True
    assert _rotation_value_enabled([False]) is False
    assert _rotation_value_enabled([]) is False


def test_rotation_value_enabled_dict_disabled_flag() -> None:
    """lines 456-457: 'disabled' key → False."""
    assert _rotation_value_enabled({"disabled": True}) is False
    assert _rotation_value_enabled({"is_disabled": True}) is False


def test_rotation_value_enabled_dict_with_enabled_key() -> None:
    """lines 458-460."""
    assert _rotation_value_enabled({"enabled": True}) is True
    assert _rotation_value_enabled({"rotation_enabled": False}) is False


def test_rotation_value_enabled_dict_non_empty_no_explicit_key() -> None:
    """line 461: non-empty dict with no enabled key → True."""
    assert _rotation_value_enabled({"schedule": "quarterly"}) is True


def test_rotation_value_enabled_dict_empty() -> None:
    assert _rotation_value_enabled({}) is False


def test_rotation_value_enabled_other() -> None:
    """line 462: other non-empty values."""
    assert _rotation_value_enabled({"custom": "val"}) is True


# ---------------------------------------------------------------------------
# _parse_datetime
# ---------------------------------------------------------------------------


def test_parse_datetime_none_returns_none() -> None:
    """line 467."""
    assert _parse_datetime(None) is None
    assert _parse_datetime("") is None


def test_parse_datetime_int_seconds() -> None:
    """lines 468-474: int in seconds range."""
    result = _parse_datetime(1_700_000_000)
    assert result is not None
    assert result.tzinfo == UTC


def test_parse_datetime_int_milliseconds() -> None:
    """lines 470-471: large int treated as milliseconds."""
    result = _parse_datetime(1_700_000_000_000)
    assert result is not None
    assert result.tzinfo == UTC


def test_parse_datetime_float() -> None:
    result = _parse_datetime(1_700_000_000.5)
    assert result is not None


def test_parse_datetime_empty_string_variant() -> None:
    """line 478: string that maps to _EMPTY_STRINGS → None."""
    assert _parse_datetime("-") is None
    assert _parse_datetime("none") is None


def test_parse_datetime_digit_string_delegates() -> None:
    """line 480: all-digit string is parsed as int."""
    result = _parse_datetime("1700000000")
    assert result is not None
    assert result.tzinfo == UTC


def test_parse_datetime_iso_string() -> None:
    """lines 482-484."""
    result = _parse_datetime("2024-06-15T12:00:00Z")
    assert result is not None
    assert result.year == 2024


def test_parse_datetime_invalid_string_returns_none() -> None:
    """line 483-484: ValueError → None."""
    assert _parse_datetime("not-a-date") is None


def test_parse_datetime_overflow_int_returns_none() -> None:
    """lines 473-475: OSError/OverflowError/ValueError → None."""
    assert _parse_datetime(99_999_999_999_999_999) is None


# ---------------------------------------------------------------------------
# _coerce_utc
# ---------------------------------------------------------------------------


def test_coerce_utc_naive_datetime_adds_utc() -> None:
    """line 490: naive datetime gets UTC tzinfo."""
    naive = datetime(2024, 1, 1, 12, 0, 0)
    result = _coerce_utc(naive)
    assert result.tzinfo == UTC
    assert result.year == 2024


def test_coerce_utc_aware_datetime_converts() -> None:
    """line 491: aware datetime is converted to UTC."""
    from datetime import timedelta as td

    eastern = timezone(td(hours=-5))
    aware = datetime(2024, 1, 1, 7, 0, 0, tzinfo=eastern)
    result = _coerce_utc(aware)
    assert result.tzinfo == UTC
    assert result.hour == 12


def test_reused_password_record_uids_groups_in_memory_without_weak_hash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import hashlib
    import hmac
    import inspect

    import keeper_manifest.cli._report.vault_health as vh

    src = inspect.getsource(vh._reused_password_record_uids)
    assert "pbkdf2_hmac" not in src
    assert "hmac.new" not in src
    assert "hashlib.sha256" not in src

    def _forbid_hash(*_a: object, **_kw: object) -> object:
        raise AssertionError("password hashing must not be called")

    monkeypatch.setattr(hashlib, "pbkdf2_hmac", _forbid_hash)
    monkeypatch.setattr(hmac, "new", _forbid_hash)
    rows = [
        {"record_uid": "R1", "password": "SharedPassword123!"},  # pragma: allowlist secret
        {"record_uid": "R2", "password": "SharedPassword123!"},  # pragma: allowlist secret
        {"record_uid": "R3", "password": "UniquePassword456!"},  # pragma: allowlist secret
    ]
    assert vh._reused_password_record_uids(rows) == {"R1", "R2"}
