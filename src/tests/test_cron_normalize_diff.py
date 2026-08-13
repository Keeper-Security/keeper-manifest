from __future__ import annotations

from keeper_manifest.core.diff import _normalize_cron, _normalize_rotation_schedule_tuple


def test_normalize_cron_six_part_leading_zero_matches_five_part() -> None:
    assert _normalize_cron("0 0 2 * * ?") == _normalize_cron("0 2 * * ?")


def test_normalize_cron_non_trivial_seconds_does_not_collapse() -> None:
    assert _normalize_cron("30 0 2 * * ?") != _normalize_cron("0 2 * * ?")


def test_rotation_schedule_tuple_uses_cron_normalization() -> None:
    six = _normalize_rotation_schedule_tuple({"type": "CRON", "cron": "0 0 2 * * ?"})
    five = _normalize_rotation_schedule_tuple({"type": "CRON", "cron": "0 2 * * ?"})
    assert six == five
