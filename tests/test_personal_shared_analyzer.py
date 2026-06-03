"""Unit tests for keeper_manifest.core.personal_shared_analyzer.

Covers scoring logic, each individual signal, edge cases (empty inputs,
missing keys, camelCase vs snake_case), and candidate ranking.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from keeper_manifest.core.personal_shared_analyzer import (
    Candidate,
    analyze,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_NOW = datetime(2024, 6, 1, 12, 0, 0, tzinfo=UTC)
_RECENT = (_NOW - timedelta(days=5)).isoformat().replace("+00:00", "Z")
_OLD = (_NOW - timedelta(days=60)).isoformat().replace("+00:00", "Z")


def _record(
    uid: str = "REC001",
    title: str = "My Login",
    rtype: str = "login",
    sf_uid: str = "",
    url: str = "",
    rotation: Any = None,
) -> dict[str, Any]:
    r: dict[str, Any] = {
        "record_uid": uid,
        "title": title,
        "type": rtype,
    }
    if sf_uid:
        r["shared_folder_uid"] = sf_uid
    if url:
        r["url"] = url
    if rotation is not None:
        r["rotation_policy"] = rotation
    return r


def _audit(uid: str, user: str, ts: str = _RECENT, etype: str = "open_record") -> dict[str, Any]:
    return {
        "record_uid": uid,
        "username": user,
        "created": ts,
        "audit_event_type": etype,
    }


def _sf(uid: str) -> dict[str, Any]:
    return {"shared_folder_uid": uid, "name": f"Folder-{uid}"}


# ---------------------------------------------------------------------------
# Empty / trivial inputs
# ---------------------------------------------------------------------------


def test_empty_inputs_returns_empty() -> None:
    result = analyze(audit_events=[], records=[], shared_folders=[], now=_NOW)
    assert result == []


def test_no_signals_below_min_score() -> None:
    """A record with no matching signals gets score 0 — excluded at default min_score=2."""
    records = [_record("R1", title="My Personal Note", sf_uid="SF_SHARED")]
    sf = [_sf("SF_SHARED")]
    result = analyze(
        audit_events=[],
        records=records,
        shared_folders=sf,
        min_score=2.0,
        now=_NOW,
    )
    assert result == []


def test_min_score_zero_includes_all_records_with_any_signal() -> None:
    """With min_score=0, records with any positive score are included."""
    # Use an 'encryptedNotes' type which is NOT in rotation targets, and a known SF link
    # so it scores 0 (no personal_root, no title signal, no rotation, no multi-user)
    records = [_record("R1", title="My Personal Note", rtype="encryptedNotes", sf_uid="SF_SHARED")]
    sf = [_sf("SF_SHARED")]
    result = analyze(
        audit_events=[],
        records=records,
        shared_folders=sf,
        min_score=0.0,
        now=_NOW,
    )
    assert len(result) == 1
    assert result[0].score == 0.0


# ---------------------------------------------------------------------------
# Signal 1: multi-user access
# ---------------------------------------------------------------------------


def test_signal1_two_distinct_users_scores_one() -> None:
    records = [_record("R1", title="My Login")]
    events = [
        _audit("R1", "alice@example.com"),
        _audit("R1", "bob@example.com"),
    ]
    result = analyze(
        audit_events=events,
        records=records,
        shared_folders=[],
        days=30,
        min_score=1.0,
        now=_NOW,
    )
    assert len(result) == 1
    assert result[0].distinct_accessor_count == 2
    assert "multi_user_access" in result[0].signals


def test_signal1_same_user_twice_no_signal() -> None:
    records = [_record("R1", title="My Login")]
    events = [
        _audit("R1", "alice@example.com"),
        _audit("R1", "Alice@Example.COM"),  # case-insensitive dedup
    ]
    result = analyze(
        audit_events=events,
        records=records,
        shared_folders=[],
        days=30,
        min_score=1.0,
        now=_NOW,
    )
    # Only 1 distinct user → signal not triggered (score=1 from personal_root only)
    hits = [c for c in result if "multi_user_access" in c.signals]
    assert hits == []


def test_signal1_old_events_outside_window_ignored() -> None:
    records = [_record("R1", title="My Login")]
    events = [
        _audit("R1", "alice@example.com", ts=_OLD),
        _audit("R1", "bob@example.com", ts=_OLD),
    ]
    result = analyze(
        audit_events=events,
        records=records,
        shared_folders=[],
        days=30,
        min_score=1.0,
        now=_NOW,
    )
    hits = [c for c in result if "multi_user_access" in c.signals]
    assert hits == []


def test_signal1_camelCase_keys_accepted() -> None:
    records = [_record("R1", title="My Login")]
    events = [
        {"recordUid": "R1", "userName": "alice@x.com", "created": _RECENT},
        {"recordUid": "R1", "userName": "bob@x.com", "created": _RECENT},
    ]
    result = analyze(
        audit_events=events,
        records=records,
        shared_folders=[],
        days=30,
        min_score=1.0,
        now=_NOW,
    )
    hits = [c for c in result if "multi_user_access" in c.signals]
    assert len(hits) == 1


def test_signal1_unix_ms_timestamp_parsed() -> None:
    ts_ms = int(_NOW.timestamp() * 1000) - 100_000  # 100 seconds ago → within 30-day window
    records = [_record("R1", title="My Login")]
    events = [
        {"record_uid": "R1", "username": "alice@x.com", "created": ts_ms},
        {"record_uid": "R1", "username": "bob@x.com", "created": ts_ms},
    ]
    result = analyze(
        audit_events=events,
        records=records,
        shared_folders=[],
        days=30,
        min_score=1.0,
        now=_NOW,
    )
    hits = [c for c in result if "multi_user_access" in c.signals]
    assert len(hits) == 1


# ---------------------------------------------------------------------------
# Signal 2: shared-asset naming patterns
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "title",
    [
        "prod-db",
        "Production RDS",
        "shared-infra-login",
        "team-github-token",
        "infra-service-account",
        "devops-ssh-key",
        "platform-api-key",
        "staging-redis",
    ],
)
def test_signal2_shared_asset_title_triggers(title: str) -> None:
    records = [_record("R1", title=title)]
    result = analyze(
        audit_events=[],
        records=records,
        shared_folders=[],
        min_score=1.0,
        now=_NOW,
    )
    hits = [c for c in result if "shared_asset_name" in c.signals]
    assert hits, f"Expected shared_asset_name signal for title={title!r}"


@pytest.mark.parametrize(
    "title",
    [
        "My Gmail",
        "Personal LinkedIn",
        "Netflix password",
    ],
)
def test_signal2_personal_title_no_trigger(title: str) -> None:
    records = [_record("R1", title=title, sf_uid="SF1")]
    sf = [_sf("SF1")]
    result = analyze(
        audit_events=[],
        records=records,
        shared_folders=sf,
        min_score=1.0,
        now=_NOW,
    )
    hits = [c for c in result if "shared_asset_name" in c.signals]
    assert hits == [], f"Unexpected shared_asset_name signal for title={title!r}"


def test_signal2_url_title_triggers() -> None:
    records = [_record("R1", title="https://internal.example.com")]
    result = analyze(
        audit_events=[],
        records=records,
        shared_folders=[],
        min_score=1.0,
        now=_NOW,
    )
    hits = [c for c in result if "shared_asset_name" in c.signals]
    assert hits


def test_signal2_domain_style_title_triggers() -> None:
    records = [_record("R1", title="vault.internal.corp")]
    result = analyze(
        audit_events=[],
        records=records,
        shared_folders=[],
        min_score=1.0,
        now=_NOW,
    )
    hits = [c for c in result if "shared_asset_name" in c.signals]
    assert hits


def test_signal2_prod_url_triggers() -> None:
    records = [_record("R1", title="DB Secret", url="https://prod.db.example.com/")]
    result = analyze(
        audit_events=[],
        records=records,
        shared_folders=[],
        min_score=1.0,
        now=_NOW,
    )
    hits = [c for c in result if "shared_asset_name" in c.signals]
    assert hits


# ---------------------------------------------------------------------------
# Signal 3: personal root (no shared-folder link)
# ---------------------------------------------------------------------------


def test_signal3_no_sf_uid_is_personal_root() -> None:
    records = [_record("R1", title="Anything")]
    result = analyze(
        audit_events=[],
        records=records,
        shared_folders=[],
        min_score=1.0,
        now=_NOW,
    )
    hits = [c for c in result if "personal_root" in c.signals]
    assert hits
    assert hits[0].in_personal_root is True


def test_signal3_known_sf_uid_not_personal_root() -> None:
    records = [_record("R1", title="Anything", sf_uid="SF_KNOWN")]
    sf = [_sf("SF_KNOWN")]
    result = analyze(
        audit_events=[],
        records=records,
        shared_folders=sf,
        min_score=1.0,
        now=_NOW,
    )
    hits = [c for c in result if "personal_root" in c.signals]
    assert hits == []


def test_signal3_unknown_sf_uid_treated_as_personal() -> None:
    """If the linked SF UID is not in the shared_folders list, treat as personal."""
    records = [_record("R1", title="Anything", sf_uid="SF_UNKNOWN")]
    sf = [_sf("SF_DIFFERENT")]
    result = analyze(
        audit_events=[],
        records=records,
        shared_folders=sf,
        min_score=1.0,
        now=_NOW,
    )
    hits = [c for c in result if "personal_root" in c.signals]
    assert hits


# ---------------------------------------------------------------------------
# Signal 4: unprotected rotation target
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "rtype",
    ["login", "sshKeys", "databaseCredentials", "pamUser", "serverPassword"],
)
def test_signal4_rotation_target_type_no_policy_triggers(rtype: str) -> None:
    records = [_record("R1", title="Anything", rtype=rtype)]
    result = analyze(
        audit_events=[],
        records=records,
        shared_folders=[],
        min_score=1.0,
        now=_NOW,
    )
    hits = [c for c in result if "unprotected_rotation_target" in c.signals]
    assert hits, f"Expected signal for rtype={rtype!r}"


def test_signal4_rotation_policy_suppresses() -> None:
    records = [_record("R1", title="Anything", rtype="login", rotation={"name": "quarterly"})]
    result = analyze(
        audit_events=[],
        records=records,
        shared_folders=[],
        min_score=1.0,
        now=_NOW,
    )
    hits = [c for c in result if "unprotected_rotation_target" in c.signals]
    assert hits == []


def test_signal4_ssh_url_triggers() -> None:
    records = [_record("R1", title="Anything", rtype="unknown_type", url="ssh://10.0.0.1")]
    result = analyze(
        audit_events=[],
        records=records,
        shared_folders=[],
        min_score=1.0,
        now=_NOW,
    )
    hits = [c for c in result if "unprotected_rotation_target" in c.signals]
    assert hits


# ---------------------------------------------------------------------------
# Score combination and ranking
# ---------------------------------------------------------------------------


def test_max_score_four_all_signals() -> None:
    """A record that triggers all four signals should score 4.0."""
    records = [
        _record(
            "R1",
            title="prod-db-credentials",  # signal 2
            rtype="login",  # signal 4 (+ no rotation)
            # no sf_uid → signal 3
        )
    ]
    events = [
        _audit("R1", "alice@example.com"),  # signal 1 (two users)
        _audit("R1", "bob@example.com"),
    ]
    result = analyze(
        audit_events=events,
        records=records,
        shared_folders=[],
        min_score=0.0,
        now=_NOW,
    )
    assert len(result) == 1
    assert result[0].score == 4.0
    assert len(result[0].signals) == 4


def test_candidates_sorted_by_score_desc_then_title_asc() -> None:
    # Use titles that clearly won't match the env-service or shared-asset patterns:
    # "xyz personal login" → no shared word, not env-service, no URL
    records = [
        _record("RA", title="xyz personal login", rtype="encryptedNotes"),  # personal_root only
        _record("RB", title="abc personal login", rtype="encryptedNotes"),  # same (ties with RA)
        _record(
            "RC", title="z-infra-creds", rtype="encryptedNotes"
        ),  # personal_root + shared_asset
    ]
    result = analyze(
        audit_events=[],
        records=records,
        shared_folders=[],
        min_score=0.0,
        now=_NOW,
    )
    scores = [c.score for c in result]
    # RC scores higher (has shared_asset_name), then alphabetical among ties
    assert scores[0] > scores[1], f"Expected RC first: {[c.title for c in result]}"
    tied = [c for c in result if c.score == scores[1]]
    if len(tied) > 1:
        titles = [c.title.casefold() for c in tied]
        assert titles == sorted(titles)


def test_min_score_filters_below_threshold() -> None:
    # R1: encryptedNotes type in a known SF → only no signal at all → score=0
    # R2: login type, no SF, shared-asset title → score=3 (personal_root + shared_asset + rotation)
    records = [
        _record("R1", title="My Personal Note", rtype="encryptedNotes", sf_uid="SF1"),
        _record("R2", title="prod-db"),  # personal_root + shared_asset_name + rotation_target
    ]
    sf = [_sf("SF1")]
    result = analyze(
        audit_events=[],
        records=records,
        shared_folders=sf,
        min_score=2.0,
        now=_NOW,
    )
    uids = [c.record_uid for c in result]
    assert "R2" in uids
    assert "R1" not in uids


# ---------------------------------------------------------------------------
# as_dict shape
# ---------------------------------------------------------------------------


def test_candidate_as_dict_has_expected_keys() -> None:
    c = Candidate(
        record_uid="U1",
        title="prod-db",
        record_type="login",
        score=2.0,
        signals=["personal_root", "shared_asset_name"],
        distinct_accessor_count=0,
        in_personal_root=True,
        has_rotation_signal=False,
        record_url="",
    )
    d = c.as_dict()
    for key in (
        "record_uid",
        "title",
        "record_type",
        "score",
        "signals",
        "distinct_accessor_count",
        "in_personal_root",
        "has_rotation_signal",
        "record_url",
    ):
        assert key in d, f"Missing key {key!r} in as_dict()"


# ---------------------------------------------------------------------------
# Records with no UID are skipped
# ---------------------------------------------------------------------------


def test_record_without_uid_skipped() -> None:
    records = [{"title": "No UID record", "type": "login"}]
    result = analyze(
        audit_events=[],
        records=records,
        shared_folders=[],
        min_score=0.0,
        now=_NOW,
    )
    assert result == []


# ---------------------------------------------------------------------------
# camelCase record keys accepted
# ---------------------------------------------------------------------------


def test_camelCase_record_keys_parsed_correctly() -> None:
    records = [
        {
            "recordUid": "R1",
            "title": "prod-service",
            "recordType": "login",
        }
    ]
    result = analyze(
        audit_events=[],
        records=records,
        shared_folders=[],
        min_score=1.0,
        now=_NOW,
    )
    assert len(result) == 1
    assert result[0].record_uid == "R1"
    assert result[0].record_type == "login"
